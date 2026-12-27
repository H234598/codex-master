"""Launch the Codex executor in a private view of a leased Worker worktree."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import ctypes
import os
from pathlib import PurePosixPath
import secrets
import socket
import stat
import subprocess

from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
from the_hive.native_original import NativeBindingError


_BWRAP = "/usr/bin/bwrap"
_EXECUTOR_ROOT = "/run/the-hive-executor"
_EXECUTOR_PROGRAM = f"{_EXECUTOR_ROOT}/codex"
_EXECUTOR_SCRATCH = "/tmp"  # nosec B108: this is a destination for the held private mount.
_EXECUTOR_HOME = f"{_EXECUTOR_SCRATCH}/codex-home"
_EXECUTOR_TMP = f"{_EXECUTOR_SCRATCH}/codex-tmp"
WORKER_EXECUTOR_ENVIRONMENT = (
    ("PATH", "/usr/bin:/bin"),
    ("HOME", _EXECUTOR_HOME),
    ("CODEX_HOME", _EXECUTOR_HOME),
    ("TMPDIR", _EXECUTOR_TMP),
    ("LANG", "C.UTF-8"),
)
_SYSTEM_TOOLS = ("/usr/bin", "/usr/lib", "/usr/lib64")
_RESERVED_ROOTS = ("/usr", "/bin", "/lib", "/lib64", _EXECUTOR_SCRATCH, "/proc", "/dev", _EXECUTOR_ROOT)
_WAIT_FOR_WORKER_SCOPE = (
    "import os, sys\n"
    "gate = int(sys.argv[1])\n"
    "if os.read(gate, 2) != b'1':\n"
    "    raise SystemExit(78)\n"
    "os.close(gate)\n"
    "os.execv(sys.argv[2], sys.argv[2:])\n"
)


@contextmanager
def lease_executor_scratch(producer_fd: int, identity: tuple[int, int]) -> Iterator[int]:
    """Create the private disk leaf inside the Lifecycle owner's held producer."""
    if (
        type(identity) is not tuple or len(identity) != 2
        or any(type(number) is not int or not 1 <= number < 2**32 - 1 for number in identity)
        or type(producer_fd) is not int or producer_fd <= 2
        or (os.geteuid() != 0 and identity != (os.geteuid(), os.getegid()))
    ):
        raise NativeBindingError("native_worker_executor_scratch_unverified")
    uid, gid = identity
    producer = os.fstat(producer_fd)
    if not stat.S_ISDIR(producer.st_mode) or stat.S_IMODE(producer.st_mode) != 0o700 or producer.st_uid == 0:
        raise NativeBindingError("native_worker_executor_scratch_unverified")
    name = "executor-" + secrets.token_hex(16)
    os.mkdir(name, 0o700, dir_fd=producer_fd)
    descriptor = os.open(
        name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=producer_fd,
    )
    try:
        original = os.fstat(descriptor)
        mount_id = LocalFleetHomeV2Filesystem.mount_id
        if (
            original.st_uid != os.geteuid()
            or stat.S_IMODE(original.st_mode) != 0o700
            or mount_id(descriptor) != mount_id(producer_fd)
        ):
            raise NativeBindingError("native_worker_executor_scratch_unverified")
        if os.geteuid() == 0:
            os.fchown(descriptor, uid, gid)
        current = os.stat(name, dir_fd=producer_fd, follow_symlinks=False)
        if not os.path.samestat(original, current) or (current.st_uid, current.st_gid) != identity:
            raise NativeBindingError("native_worker_executor_scratch_unverified")
        os.fsync(descriptor)
        os.fsync(producer_fd)
        yield descriptor
    finally:
        # Leave the registered tree to the normal Worker end and maintenance
        # path, including any logs the executor left before a failure.
        os.close(descriptor)


def return_executor_scratch(producer_fd: int, scratch_fd: int, identity: tuple[int, int]) -> None:
    """Return a stopped executor's disk leaf to the registered producer owner."""
    producer = os.fstat(producer_fd)
    mount_id = LocalFleetHomeV2Filesystem.mount_id(producer_fd)
    owner = producer.st_uid, producer.st_gid
    scratch = os.fstat(scratch_fd)
    if (
        os.geteuid() != 0
        or 0 in owner
        or producer.st_mode != (stat.S_IFDIR | 0o700)
        or scratch.st_mode != (stat.S_IFDIR | 0o700)
        or (scratch.st_uid, scratch.st_gid) not in (identity, owner)
        or os.path.samestat(producer, scratch)
    ):
        raise NativeBindingError("native_worker_executor_scratch_return_unverified")
    _return_scratch_directory(scratch_fd, mount_id, identity, owner)
    os.fsync(producer_fd)


def _return_scratch_directory(
    directory: int, mount_id: int, identity: tuple[int, int], owner: tuple[int, int],
) -> None:
    if LocalFleetHomeV2Filesystem.mount_id(directory) != mount_id:
        raise NativeBindingError("native_worker_executor_scratch_return_unverified")
    scan = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=directory)
    try:
        names = os.listdir(scan)
    finally:
        os.close(scan)
    for name in names:
        child = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            _return_scratch_child(child, mount_id, identity, owner)
        finally:
            os.close(child)
    os.fchown(directory, *owner)
    os.fsync(directory)


def _return_scratch_child(child: int, mount_id: int, identity: tuple[int, int], owner: tuple[int, int]) -> None:
    info = os.fstat(child)
    if (
        (info.st_uid, info.st_gid) not in (identity, owner)
        or LocalFleetHomeV2Filesystem.mount_id(child) != mount_id
    ):
        raise NativeBindingError("native_worker_executor_scratch_return_unverified")
    if stat.S_ISDIR(info.st_mode):
        directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=child)
        try:
            _return_scratch_directory(directory, mount_id, identity, owner)
        finally:
            os.close(directory)
        return
    if info.st_nlink != 1 or not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        raise NativeBindingError("native_worker_executor_scratch_return_unverified")
    kernel = ctypes.CDLL(None, use_errno=True)
    # Bind the ownership change to the checked inode, including for a symlink.
    if kernel.fchownat(child, b"", *owner, 0x1000 | 0x100) != 0:  # AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


@contextmanager
def lease_worker_executor(
    workspace: NativeWorkerWorkspace, project_fd: int, executable_fd: int, scratch_fd: int,
    *, identity: tuple[int, int] | None = None,
    project_gid: int | None = None,
    admit: Callable[[int], None] | None = None,
    transport: socket.socket | None = None,
    return_scratch: Callable[[], None] | None = None,
) -> Iterator[subprocess.Popen[bytes]]:
    """Keep the executor's stdio and private PID namespace scoped to one owner.

    The caller supplies the approved worktree, pinned Codex executable and
    separate disk scratch already registered to this run. A privileged owner
    must also supply the verified, unprivileged executor UID and GID. When
    requested, the child waits for admission to the runtime scope before
    executing Bubblewrap or starting any descendants.
    """
    project = PurePosixPath(workspace.path)
    if project_gid is not None and (
        identity is None or type(project_gid) is not int or not 1 <= project_gid < 2**32 - 1
    ):
        raise NativeBindingError("native_worker_executor_inputs_unverified")
    if identity is None:
        uid, gid = os.geteuid(), os.getegid()
        if 0 in os.getgroups():
            raise NativeBindingError("native_worker_executor_inputs_unverified")
        drop_credentials = {}
    else:
        if os.geteuid() != 0 or type(identity) is not tuple or len(identity) != 2 or admit is None:
            raise NativeBindingError("native_worker_executor_inputs_unverified")
        uid, gid = identity
        # Preserve only the broker group's granted Worktree ACL in the child.
        extra_groups = (project_gid,) if project_gid is not None and project_gid != gid else ()
        drop_credentials = {"user": uid, "group": gid, "extra_groups": extra_groups}
    if (
        any(type(number) is not int or not 1 <= number < 2**32 - 1 for number in (uid, gid))
        or not project.is_absolute()
        or len(project.parts) <= 1
        or ".." in project.parts
        or project.as_posix() != workspace.path
        or any(project.is_relative_to(root) for root in _RESERVED_ROOTS)
        or project == PurePosixPath("/run")
        or any(type(fd) is not int or fd <= 2 for fd in (project_fd, executable_fd, scratch_fd))
        or len({project_fd, executable_fd, scratch_fd}) != 3
        or (
            transport is not None
            and (transport.family != socket.AF_UNIX or transport.type != socket.SOCK_STREAM)
        )
    ):
        raise NativeBindingError("native_worker_executor_inputs_unverified")
    with ExitStack() as lifetime:
        try:
            process = _start_worker_executor(
                workspace, project_fd, executable_fd, scratch_fd, uid, gid,
                project, drop_credentials, admit=admit, transport=transport,
                return_scratch=return_scratch, lifetime=lifetime,
            )
        except OSError as exc:
            raise NativeBindingError("native_worker_executor_launch_failed") from exc
        yield process


def _start_worker_executor(
    workspace: NativeWorkerWorkspace, project_fd: int, executable_fd: int, scratch_fd: int,
    uid: int, gid: int, project: PurePosixPath, drop_credentials: dict[str, object], *,
    admit: Callable[[int], None] | None, transport: socket.socket | None,
    return_scratch: Callable[[], None] | None, lifetime: ExitStack,
) -> subprocess.Popen[bytes]:
    with ExitStack() as gate:
        executable = os.fstat(executable_fd)
        scratch = os.fstat(scratch_fd)
        if (
            not stat.S_ISREG(executable.st_mode)
            or not executable.st_mode & 0o111
            or not stat.S_ISDIR(scratch.st_mode)
            or (scratch.st_uid, scratch.st_gid) != (uid, gid)
            or stat.S_IMODE(scratch.st_mode) != 0o700
            or os.path.samestat(scratch, os.fstat(project_fd))
        ):
            raise NativeBindingError("native_worker_executor_inputs_unverified")
        # Snapshot only the assignment's approved roots. The mount source for
        # each writable overlay is its held descriptor, never a pathname lookup.
        with workspace.lease_writable_roots(project_fd) as write_fds:
            argv = [
                _BWRAP, "--unshare-user", "--unshare-pid", "--unshare-ipc",
                "--unshare-net", "--unshare-uts", "--disable-userns",
                "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
                "--dev", "/dev", "--proc", "/proc",
                "--bind-fd", str(scratch_fd), _EXECUTOR_SCRATCH,
                "--dir", _EXECUTOR_HOME, "--dir", _EXECUTOR_TMP,
            ]
            for name, value in WORKER_EXECUTOR_ENVIRONMENT:
                argv.extend(("--setenv", name, value))
            for path in _SYSTEM_TOOLS:
                argv.extend(("--ro-bind", path, path))
            for link, target in (("/bin", "usr/bin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")):
                argv.extend(("--symlink", target, link))
            argv.extend(("--ro-bind-fd", str(project_fd), workspace.path))
            for (target, _dev, _ino, _kind), fd in zip(workspace.write_roots, write_fds, strict=True):
                if not PurePosixPath(target).is_relative_to(project) or target == workspace.path:
                    raise NativeBindingError("native_worker_executor_inputs_unverified")
                argv.extend(("--bind-fd", str(fd), target))
            argv.extend((
                "--ro-bind-fd", str(executable_fd), _EXECUTOR_PROGRAM,
                "--remount-ro", "/", "--chdir", workspace.path, "--", _EXECUTOR_PROGRAM,
                "exec-server", "--listen", "stdio",
            ))
            pass_fds = (project_fd, executable_fd, scratch_fd, *write_fds)
            if admit is not None:
                receive, release = os.pipe2(os.O_CLOEXEC)
                gate.callback(os.close, receive)
                gate.callback(os.close, release)
                argv = ["/usr/bin/python3", "-ISB", "-c", _WAIT_FOR_WORKER_SCOPE, str(receive), *argv]
                pass_fds = (*pass_fds, receive)
            stream = subprocess.PIPE if transport is None else transport
            process = subprocess.Popen(
                argv, stdin=stream, stdout=stream,
                env={}, cwd="/", pass_fds=pass_fds,
                **drop_credentials,
            )
            lifetime.callback(_reap_worker_executor, process, return_scratch)
            if admit is not None:
                admit(process.pid)
                os.write(release, b"1")
    return process


def _reap_worker_executor(process: subprocess.Popen[bytes], return_scratch: Callable[[], None] | None) -> None:
    status = None
    try:
        if process.stdin is not None:
            process.stdin.close()
    finally:
        try:
            status = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
        finally:
            if process.stdout is not None:
                process.stdout.close()
        if status is not None and status >= 0 and return_scratch is not None:
            return_scratch()
