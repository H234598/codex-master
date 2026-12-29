"""Worker-side entry point for the broker-owned executor stream."""

import errno
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
from collections.abc import Iterator
from contextlib import contextmanager, ExitStack, suppress
from threading import Thread

from the_hive.fleet_home_broker_protocol import WORKER_EXECUTOR_ENVIRONMENT_ID, agent_unit_name_for_mcs
from the_hive.fleet_worker_order_ingress import _require_worker_order_broker
from the_hive.native_original import NativeBindingError


WORKER_EXECUTOR_CONFIG = "environments.toml"
WORKER_EXECUTOR_SOCKET_NAME = "worker-executor.sock"
_RUNTIME = Path("/run/the-hive-home-broker")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_EXECUTOR_DIRECTORY_LOCK = ".worker-executor.lock"


def worker_executor_socket(mcs_pair: str) -> Path:
    agent_unit_name_for_mcs(mcs_pair)
    return _RUNTIME / f"executor-{mcs_pair}" / WORKER_EXECUTOR_SOCKET_NAME


def worker_executor_stdio_command(mcs_pair: str) -> tuple[str, str, str]:
    worker_executor_socket(mcs_pair)
    return "/usr/libexec/the-hive-agent-launcher", "worker-executor-stdio", mcs_pair


def worker_executor_config(mcs_pair: str) -> bytes:
    program, *arguments = worker_executor_stdio_command(mcs_pair)
    return (
        f'default = "{WORKER_EXECUTOR_ENVIRONMENT_ID}"\n'
        'include_local = false\n'
        '[[environments]]\n'
        f'id = "{WORKER_EXECUTOR_ENVIRONMENT_ID}"\n'
        f"program = {json.dumps(program)}\n"
        f"args = {json.dumps(arguments)}\n"
        'cwd = "/"\n'
    ).encode("ascii")


def require_worker_executor_listener_scope(listener: socket.socket, broker_pid: int, mcs_pair: str) -> None:
    """Match the handed-off listener to the broker's held directory for this Worker."""
    address = listener.getsockname()
    endpoint = worker_executor_socket(mcs_pair)
    if not isinstance(address, str):
        raise NativeBindingError("native_worker_executor_listener_unverified")
    path = Path(address)
    directory = path.parent.name
    if (
        path.name != endpoint.name or path.parent.parent != Path("/proc/self/fd")
        or not directory.isascii() or not directory.isdecimal() or int(directory) <= 2
    ):
        raise NativeBindingError("native_worker_executor_listener_unverified")
    try:
        held = os.stat(f"/proc/{broker_pid}/fd/{directory}")
        expected = endpoint.parent.stat(follow_symlinks=False)
    except OSError as error:
        raise NativeBindingError("native_worker_executor_listener_unverified") from error
    if not stat.S_ISDIR(expected.st_mode) or not os.path.samestat(held, expected):
        raise NativeBindingError("native_worker_executor_listener_unverified")


def require_worker_executor_config(home: int, mcs_pair: str, uid: int, gid: int) -> None:
    """Verify the staged, per-Worker environment before the native app starts."""
    expected = worker_executor_config(mcs_pair)
    label = f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}".encode("ascii")
    descriptor = os.open(
        WORKER_EXECUTOR_CONFIG, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=home,
    )
    try:
        info = os.fstat(descriptor)
        if (
            info.st_mode != (stat.S_IFREG | 0o600)
            or (info.st_uid, info.st_gid, info.st_nlink, info.st_size) != (uid, gid, 1, len(expected))
            or os.getxattr(descriptor, "security.selinux").rstrip(b"\0") != label
            or os.pread(descriptor, len(expected) + 1, 0) != expected
            or not os.path.samestat(info, os.stat(WORKER_EXECUTOR_CONFIG, dir_fd=home, follow_symlinks=False))
        ):
            raise NativeBindingError("native_worker_executor_config_unverified")
    finally:
        os.close(descriptor)


@contextmanager
def _hold_executor_directory_update(runtime: int) -> Iterator[None]:
    descriptor = os.open(
        _EXECUTOR_DIRECTORY_LOCK, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600, dir_fd=runtime,
    )
    try:
        info = os.fstat(descriptor)
        if (
            info.st_uid != os.geteuid() or info.st_mode != (stat.S_IFREG | 0o600)
            or info.st_nlink != 1 or info.st_size
        ):
            raise NativeBindingError("native_worker_executor_directory_unverified")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        if not os.path.samestat(info, os.stat(_EXECUTOR_DIRECTORY_LOCK, dir_fd=runtime, follow_symlinks=False)):
            raise NativeBindingError("native_worker_executor_directory_unverified")
        yield
    finally:
        os.close(descriptor)


def _retire_stale_executor_directory(runtime: int, endpoint: Path, group: int) -> None:
    name = endpoint.parent.name
    try:
        directory = os.open(name, _DIRECTORY_FLAGS, dir_fd=runtime)
    except FileNotFoundError:
        return
    try:
        opened = os.fstat(directory)
        if (
            opened.st_dev != os.fstat(runtime).st_dev
            or opened.st_uid != os.geteuid()
            or opened.st_gid not in (os.getegid(), group)
            or opened.st_mode not in (stat.S_IFDIR | 0o700, stat.S_IFDIR | 0o750)
        ):
            raise NativeBindingError("native_worker_executor_directory_unverified")
        entries = os.listdir(directory)
        if entries:
            if entries != [endpoint.name]:
                raise NativeBindingError("native_worker_executor_directory_unverified")
            node = os.stat(endpoint.name, dir_fd=directory, follow_symlinks=False)
            if (
                node.st_uid != os.geteuid() or node.st_nlink != 1
                or node.st_gid not in (os.getegid(), group)
                or node.st_mode not in (stat.S_IFSOCK | 0o700, stat.S_IFSOCK | 0o660)
            ):
                raise NativeBindingError("native_worker_executor_socket_unverified")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK) as probe:
                status = probe.connect_ex(f"/proc/self/fd/{directory}/{endpoint.name}")
            if status != errno.ECONNREFUSED:
                raise FileExistsError(errno.EEXIST, "Worker executor socket may still be active", name)
            if not os.path.samestat(node, os.stat(endpoint.name, dir_fd=directory, follow_symlinks=False)):
                raise NativeBindingError("native_worker_executor_socket_changed")
            os.unlink(endpoint.name, dir_fd=directory)
        if not os.path.samestat(opened, os.stat(name, dir_fd=runtime, follow_symlinks=False)):
            raise NativeBindingError("native_worker_executor_directory_unverified")
        os.rmdir(name, dir_fd=runtime)
    finally:
        os.close(directory)


@contextmanager
def lease_worker_executor_listener(runtime: int, mcs_pair: str, group: int) -> Iterator[socket.socket]:
    """Own one non-replaceable socket node in the authenticated broker directory."""
    endpoint = worker_executor_socket(mcs_pair)
    owner = os.geteuid()
    root = os.fstat(runtime)
    if (
        (root.st_uid, root.st_gid, root.st_mode) != (owner, group, stat.S_IFDIR | 0o750)
        or not os.path.samestat(root, _RUNTIME.stat(follow_symlinks=False))
    ):
        raise NativeBindingError("native_worker_executor_directory_unverified")
    name = endpoint.parent.name
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, ExitStack() as cleanup:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        node = None

        def remove_endpoint() -> None:
            with _hold_executor_directory_update(runtime):
                listener.close()
                if not os.path.samestat(opened, os.stat(name, dir_fd=runtime, follow_symlinks=False)):
                    raise NativeBindingError("native_worker_executor_directory_unverified")
                if node is not None:
                    current = os.stat(endpoint.name, dir_fd=directory, follow_symlinks=False)
                    if not os.path.samestat(node, current):
                        raise NativeBindingError("native_worker_executor_socket_changed")
                    os.unlink(endpoint.name, dir_fd=directory)
                os.rmdir(name, dir_fd=runtime)

        with _hold_executor_directory_update(runtime):
            _retire_stale_executor_directory(runtime, endpoint, group)
            os.mkdir(name, 0o700, dir_fd=runtime)
            directory = os.open(name, _DIRECTORY_FLAGS, dir_fd=runtime)
            cleanup.callback(os.close, directory)
            opened = os.fstat(directory)
            if (
                opened.st_dev != root.st_dev
                or opened.st_uid != owner
                or opened.st_mode != (stat.S_IFDIR | 0o700)
                or not os.path.samestat(opened, os.stat(name, dir_fd=runtime, follow_symlinks=False))
            ):
                raise NativeBindingError("native_worker_executor_directory_unverified")
            cleanup.callback(remove_endpoint)
            os.fchown(directory, -1, group)
            os.fchmod(directory, 0o750)  # nosec B103: only the verified broker group may traverse.
            listener.bind(f"/proc/self/fd/{directory}/{endpoint.name}")
            descriptor = os.open(endpoint.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                created = os.fstat(descriptor)
                if not stat.S_ISSOCK(created.st_mode) or created.st_nlink != 1 or created.st_uid != owner:
                    raise NativeBindingError("native_worker_executor_socket_unverified")
                node = created
                alias = f"/proc/self/fd/{descriptor}"
                os.chown(alias, -1, group)
                os.chmod(alias, 0o660)  # nosec B103: connecting requires the broker group and Worker label.
                observed = os.stat(endpoint.name, dir_fd=directory, follow_symlinks=False)
                if (
                    not os.path.samestat(node, observed)
                    or (observed.st_gid, observed.st_mode) != (group, stat.S_IFSOCK | 0o660)
                    or not os.path.samestat(opened, endpoint.parent.stat(follow_symlinks=False))
                ):
                    raise NativeBindingError("native_worker_executor_socket_unverified")
            finally:
                os.close(descriptor)
            listener.listen(1)
        yield listener


@contextmanager
def lease_worker_executor_connection(mcs_pair: str) -> Iterator[socket.socket]:
    """Connect a Worker only to its own independently attested executor."""
    endpoint = worker_executor_socket(mcs_pair)
    label = f"system_u:system_r:the_hive_agent_t:s0:{mcs_pair}".encode("ascii")
    if os.geteuid() <= 0 or Path("/proc/self/attr/current").read_bytes().rstrip(b"\0\n") != label:
        raise NativeBindingError("native_worker_executor_connector_unverified")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(endpoint))
        _require_worker_order_broker(connection)
        yield connection


def serve_worker_executor_stdio(mcs_pair: str) -> int:
    """Keep App Server stdio inside its own authenticated Worker endpoint."""
    with lease_worker_executor_connection(mcs_pair) as connection:

        def forward_input() -> None:
            try:
                while chunk := os.read(0, 65536):
                    connection.sendall(chunk)
            except OSError:
                pass
            finally:
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_WR)

        # A disconnect must not leave the launcher waiting on App Server stdin.
        Thread(target=forward_input, name="hive-worker-executor-input", daemon=True).start()
        while chunk := connection.recv(65536):
            output = memoryview(chunk)
            while output:
                output = output[os.write(1, output):]
    return 0
