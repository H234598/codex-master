"""Worker-side entry point for the broker-owned executor stream."""

import json
import os
from pathlib import Path
import socket
import stat
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from threading import Thread

from the_hive.fleet_home_broker_protocol import WORKER_EXECUTOR_ENVIRONMENT_ID, agent_unit_name_for_mcs
from the_hive.fleet_worker_order_ingress import _require_worker_order_broker
from the_hive.native_original import NativeBindingError


WORKER_EXECUTOR_CONFIG = "environments.toml"
WORKER_EXECUTOR_SOCKET_NAME = "worker-executor.sock"
_RUNTIME = Path("/run/the-hive-home-broker")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def worker_executor_socket(mcs_pair: str) -> Path:
    agent_unit_name_for_mcs(mcs_pair)
    return _RUNTIME / f"executor-{mcs_pair}" / WORKER_EXECUTOR_SOCKET_NAME


def worker_executor_config(mcs_pair: str) -> bytes:
    worker_executor_socket(mcs_pair)
    return (
        f'default = "{WORKER_EXECUTOR_ENVIRONMENT_ID}"\n'
        'include_local = false\n'
        '[[environments]]\n'
        f'id = "{WORKER_EXECUTOR_ENVIRONMENT_ID}"\n'
        'program = "/usr/libexec/the-hive-agent-launcher"\n'
        f'args = ["worker-executor-stdio", {json.dumps(mcs_pair)}]\n'
        'cwd = "/"\n'
    ).encode("ascii")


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
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        os.mkdir(name, 0o700, dir_fd=runtime)
        directory = os.open(name, _DIRECTORY_FLAGS, dir_fd=runtime)
        opened = os.fstat(directory)
        node = None
        try:
            if (
                opened.st_dev != root.st_dev
                or opened.st_uid != owner
                or opened.st_mode != (stat.S_IFDIR | 0o700)
                or not os.path.samestat(opened, os.stat(name, dir_fd=runtime, follow_symlinks=False))
            ):
                raise NativeBindingError("native_worker_executor_directory_unverified")
            os.fchown(directory, -1, group)
            os.fchmod(directory, 0o750)
            listener.bind(f"/proc/self/fd/{directory}/{endpoint.name}")
            descriptor = os.open(endpoint.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                created = os.fstat(descriptor)
                if not stat.S_ISSOCK(created.st_mode) or created.st_nlink != 1 or created.st_uid != owner:
                    raise NativeBindingError("native_worker_executor_socket_unverified")
                node = created
                alias = f"/proc/self/fd/{descriptor}"
                os.chown(alias, -1, group)
                os.chmod(alias, 0o660)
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
        finally:
            listener.close()
            try:
                if node is not None:
                    current = os.stat(endpoint.name, dir_fd=directory, follow_symlinks=False)
                    if not os.path.samestat(node, current):
                        raise NativeBindingError("native_worker_executor_socket_changed")
                    os.unlink(endpoint.name, dir_fd=directory)
                if not os.path.samestat(opened, os.stat(name, dir_fd=runtime, follow_symlinks=False)):
                    raise NativeBindingError("native_worker_executor_directory_unverified")
                os.rmdir(name, dir_fd=runtime)
            finally:
                os.close(directory)


def serve_worker_executor_stdio(mcs_pair: str) -> int:
    """Keep App Server stdio inside its own authenticated Worker endpoint."""
    endpoint = worker_executor_socket(mcs_pair)
    label = f"system_u:system_r:the_hive_agent_t:s0:{mcs_pair}".encode("ascii")
    if os.geteuid() <= 0 or Path("/proc/self/attr/current").read_bytes().rstrip(b"\0\n") != label:
        raise NativeBindingError("native_worker_executor_connector_unverified")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(endpoint))
        _require_worker_order_broker(connection)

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
