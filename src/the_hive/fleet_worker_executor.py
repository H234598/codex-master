"""Launch the Codex executor in a private view of a leased Worker worktree."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import PurePosixPath
import secrets
import stat
import subprocess

from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
from the_hive.native_original import NativeBindingError


_BWRAP = "/usr/bin/bwrap"
_EXECUTOR_ROOT = "/run/the-hive-executor"
_EXECUTOR_PROGRAM = f"{_EXECUTOR_ROOT}/codex"
_EXECUTOR_HOME = "/tmp/codex-home"
_EXECUTOR_TMP = "/tmp/codex-tmp"
WORKER_EXECUTOR_ENVIRONMENT = (
    ("PATH", "/usr/bin:/bin"),
    ("HOME", _EXECUTOR_HOME),
    ("CODEX_HOME", _EXECUTOR_HOME),
    ("TMPDIR", _EXECUTOR_TMP),
    ("LANG", "C.UTF-8"),
)
_SYSTEM_TOOLS = ("/usr/bin", "/usr/lib", "/usr/lib64")
_RESERVED_ROOTS = ("/usr", "/bin", "/lib", "/lib64", "/tmp", "/proc", "/dev", _EXECUTOR_ROOT)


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


@contextmanager
def lease_worker_executor(
    workspace: NativeWorkerWorkspace, project_fd: int, executable_fd: int, scratch_fd: int,
    *, identity: tuple[int, int] | None = None,
) -> Iterator[subprocess.Popen[bytes]]:
    """Keep the executor's stdio and private PID namespace scoped to one owner.

    The caller supplies the approved worktree, pinned Codex executable and
    separate disk scratch already registered to this run. A privileged owner
    must also supply the verified, unprivileged executor UID and GID.
    """
    project = PurePosixPath(workspace.path)
    if identity is None:
        uid, gid = os.geteuid(), os.getegid()
        if 0 in os.getgroups():
            raise NativeBindingError("native_worker_executor_inputs_unverified")
        drop_credentials = {}
    else:
        if os.geteuid() != 0 or type(identity) is not tuple or len(identity) != 2:
            raise NativeBindingError("native_worker_executor_inputs_unverified")
        uid, gid = identity
        # Popen applies these in the child before exec. The privileged owner
        # keeps its own credentials while the executor inherits no groups.
        drop_credentials = {"user": uid, "group": gid, "extra_groups": ()}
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
    ):
        raise NativeBindingError("native_worker_executor_inputs_unverified")
    try:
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
                "--bind", f"/proc/self/fd/{scratch_fd}", "/tmp",
                "--dir", _EXECUTOR_HOME, "--dir", _EXECUTOR_TMP,
            ]
            for name, value in WORKER_EXECUTOR_ENVIRONMENT:
                argv.extend(("--setenv", name, value))
            for path in _SYSTEM_TOOLS:
                argv.extend(("--ro-bind", path, path))
            for link, target in (("/bin", "usr/bin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")):
                argv.extend(("--symlink", target, link))
            argv.extend(("--ro-bind", f"/proc/self/fd/{project_fd}", workspace.path))
            for (target, _dev, _ino, _kind), fd in zip(workspace.write_roots, write_fds, strict=True):
                if not PurePosixPath(target).is_relative_to(project) or target == workspace.path:
                    raise NativeBindingError("native_worker_executor_inputs_unverified")
                argv.extend(("--bind", f"/proc/self/fd/{fd}", target))
            argv.extend((
                "--ro-bind", f"/proc/self/fd/{executable_fd}", _EXECUTOR_PROGRAM,
                "--remount-ro", "/", "--chdir", workspace.path, "--", _EXECUTOR_PROGRAM,
                "exec-server", "--listen", "stdio",
            ))
            process = subprocess.Popen(
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                env={}, cwd="/", pass_fds=(project_fd, executable_fd, scratch_fd, *write_fds),
                **drop_credentials,
            )
    except OSError as exc:
        raise NativeBindingError("native_worker_executor_launch_failed") from exc

    try:
        yield process
    finally:
        try:
            if process.stdin is not None:
                process.stdin.close()
        finally:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
            finally:
                if process.stdout is not None:
                    process.stdout.close()
