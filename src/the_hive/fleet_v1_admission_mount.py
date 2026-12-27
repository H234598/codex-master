"""Validate bounded project and legacy lock views in the root-owned boot runtime."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
import fcntl
import os
import secrets
import stat
from typing import TypeVar

from the_hive.fleet_home_v2_cutover import FleetHomeV2CutoverError, LocalFleetHomeV2Filesystem
from the_hive.fleet_home_broker_protocol import DirectoryIdentity, agent_unit_name_for_mcs
from the_hive.fleet_home_broker_system import DIRECTORY_PATH
from the_hive.hive.repositories import _mount_table


_LEGACY_ADMISSION_FILE = "legacy-admission.lock"
_PLACEHOLDER_MODE = 0o400
_AT_EMPTY_PATH = 0x1000
_OPEN_TREE_CLONE = 1
_MOVE_MOUNT_BOTH_EMPTY_PATHS = 0x04 | 0x40
_MOUNT_ATTR_READONLY = 0x01
_MOUNT_ATTR_NOSUID = 0x02
_MOUNT_ATTR_NODEV = 0x04
_MOUNT_ATTR_NOEXEC = 0x08
_UMOUNT_NOFOLLOW = 8
_PATH_FLAGS = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_PROTECTED_VIEW_FLAGS = {"nosuid", "nodev", "noexec"}
_WORKER_PLACEHOLDER_MODE = stat.S_IFDIR | 0o500
_MOUNT_RESULT = TypeVar("_MOUNT_RESULT")


class LegacyAdmissionMountError(ValueError):
    """The root-owned legacy admission mount could not be verified."""


@contextmanager
def lease_worker_project_mount(
    runtime_fd: int, mcs_pair: str, expected: DirectoryIdentity, *, writable: bool = False,
) -> Iterator[int]:
    """Borrow the exact Worker worktree with the mount permissions of its destination."""
    agent_unit_name_for_mcs(mcs_pair)
    name = f"worker-{'view' if writable else 'source'}-{mcs_pair}"
    expected_mode = "rw" if writable else "ro"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=runtime_fd)
    except OSError:
        raise ValueError("root_worker_project_mount_unverified") from None
    try:
        try:
            found = os.fstat(descriptor)
            parent_id = LocalFleetHomeV2Filesystem.mount_id(runtime_fd)
            mount = LocalFleetHomeV2Filesystem.mount_id(descriptor)
            row = _mount_table()[mount]
            label = f"system_u:object_r:the_hive_review_project_t:s0:{mcs_pair}".encode("ascii")
            if (
                mount == parent_id
                or int(row[1]) != parent_id
                or row[4] != f"{DIRECTORY_PATH}/{name}"
                or expected_mode not in row[5]
                or not _PROTECTED_VIEW_FLAGS.issubset(row[5])
                or DirectoryIdentity(found.st_dev, found.st_ino, found.st_mode) != expected
                or os.getxattr(descriptor, "security.selinux").rstrip(b"\0") != label
            ):
                raise ValueError("root_worker_project_mount_unverified")
        except (OSError, KeyError, ValueError, FleetHomeV2CutoverError):
            raise ValueError("root_worker_project_mount_unverified") from None
        yield descriptor
    finally:
        os.close(descriptor)


class _MountAttributes(ctypes.Structure):
    _fields_ = [
        ("attr_set", ctypes.c_uint64),
        ("attr_clr", ctypes.c_uint64),
        ("propagation", ctypes.c_uint64),
        ("userns_fd", ctypes.c_uint64),
    ]


def _pid1_runtime(runtime_fd: int) -> None:
    own = os.stat("/proc/thread-self/ns/mnt")
    pid1 = os.stat("/proc/1/ns/mnt")
    runtime = os.fstat(runtime_fd)
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or (own.st_dev, own.st_ino) != (pid1.st_dev, pid1.st_ino)
        or runtime.st_uid != 0
        or runtime.st_mode != (stat.S_IFDIR | 0o750)
    ):
        raise LegacyAdmissionMountError("legacy_admission_mount_unverified")


def run_worker_host_mount_operation(operation: Callable[[], _MOUNT_RESULT]) -> _MOUNT_RESULT:
    """Run one verified Worker mount operation in PID 1's namespace."""
    namespace = os.open("/proc/1/ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
    try:
        target = os.fstat(namespace)
        if os.path.samestat(target, os.stat("/proc/thread-self/ns/mnt")):
            return operation()

        def in_host_namespace() -> _MOUNT_RESULT:
            kernel = ctypes.CDLL(None, use_errno=True)
            # setns(CLONE_NEWNS) requires an unshared fs_struct. The worker
            # thread exits with that copy, so other service threads keep their view.
            _require_kernel_success(kernel.unshare(0x00000200))  # CLONE_FS
            _require_kernel_success(kernel.setns(namespace, 0x00020000))  # CLONE_NEWNS
            if not os.path.samestat(target, os.stat("/proc/thread-self/ns/mnt")):
                raise LegacyAdmissionMountError("root_worker_project_mount_unverified")
            return operation()

        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="hive-worker-host-mount") as worker:
            return worker.submit(in_host_namespace).result()
    finally:
        os.close(namespace)


def run_worker_executor_mount_operation(operation: Callable[[], None]) -> None:
    """Keep the live project views and any temporary bind mounts off the host."""
    def private_operation() -> None:
        kernel = ctypes.CDLL(None, use_errno=True)
        _require_kernel_success(kernel.unshare(0x00020000))  # CLONE_NEWNS
        _require_kernel_success(kernel.mount(None, b"/", None, 0x4000 | 0x40000, None))  # MS_REC | MS_PRIVATE
        operation()

    run_worker_host_mount_operation(private_operation)


@contextmanager
def lease_executor_runtime(expected_fd: int) -> Iterator[int]:
    """Reopen the broker's runtime on the current thread's cloned mount."""
    runtime = os.open(DIRECTORY_PATH, _PATH_FLAGS | os.O_DIRECTORY)
    try:
        if not os.path.samestat(os.fstat(runtime), os.fstat(expected_fd)):
            raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
        yield runtime
    finally:
        os.close(runtime)


def _bind_executor_scratch(source_fd: int, target_fd: int) -> int:
    from the_hive.fleet_root_system_bus import _openat2

    # open_tree needs a descriptor on a mount in this thread's namespace.
    path = os.readlink(f"/proc/thread-self/fd/{source_fd}")
    if not path.startswith("/"):
        raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
    root = os.open("/", _PATH_FLAGS | os.O_DIRECTORY)
    try:
        source = _openat2(root, path[1:], _PATH_FLAGS | os.O_DIRECTORY)
        try:
            if not os.path.samestat(os.fstat(source), os.fstat(source_fd)):
                raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
            return _bind_project_view(source, target_fd, writable=True)
        finally:
            os.close(source)
    finally:
        os.close(root)


@contextmanager
def lease_executor_scratch_mount(runtime_fd: int, scratch_fd: int, broker_gid: int) -> Iterator[int]:
    """Expose the registered scratch leaf through a traversable private mount."""
    runtime = os.fstat(runtime_fd)
    if (
        runtime.st_uid != 0 or runtime.st_gid != broker_gid
        or runtime.st_mode != (stat.S_IFDIR | 0o750)
        or os.path.samestat(os.stat("/proc/thread-self/ns/mnt"), os.stat("/proc/1/ns/mnt"))
    ):
        raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
    name = "executor-scratch-" + secrets.token_hex(16)
    os.mkdir(name, 0o700, dir_fd=runtime_fd)
    placeholder = os.stat(name, dir_fd=runtime_fd, follow_symlinks=False)
    path = f"{DIRECTORY_PATH}/{name}"
    attached = None
    try:
        target = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=runtime_fd)
        try:
            if not os.path.samestat(os.fstat(target), placeholder):
                raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
            attached = _bind_executor_scratch(scratch_fd, target)
        finally:
            os.close(target)
        mounted = os.open(name, _PATH_FLAGS | os.O_DIRECTORY, dir_fd=runtime_fd)
        try:
            if (
                LocalFleetHomeV2Filesystem.mount_id(mounted) != attached
                or not os.path.samestat(os.fstat(mounted), os.fstat(scratch_fd))
            ):
                raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
            yield mounted
        finally:
            os.close(mounted)
    finally:
        if attached is not None:
            mounted = os.open(name, _PATH_FLAGS | os.O_DIRECTORY, dir_fd=runtime_fd)
            try:
                if LocalFleetHomeV2Filesystem.mount_id(mounted) != attached:
                    raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
            finally:
                os.close(mounted)
            _unmount_worker_view(path)
        if not os.path.samestat(os.stat(name, dir_fd=runtime_fd, follow_symlinks=False), placeholder):
            raise LegacyAdmissionMountError("root_worker_executor_mount_unverified")
        os.rmdir(name, dir_fd=runtime_fd)


def _require_worker_runtime(runtime_fd: int) -> None:
    _pid1_runtime(runtime_fd)
    if (
        os.readlink(f"/proc/self/fd/{runtime_fd}") != DIRECTORY_PATH
        or not os.path.samestat(os.fstat(runtime_fd), os.stat(DIRECTORY_PATH, follow_symlinks=False))
    ):
        raise LegacyAdmissionMountError("root_worker_project_mount_unverified")


def _legacy_file(info: os.stat_result, expected: tuple[int, int, int, int]) -> bool:
    return (
        info.st_mode == (stat.S_IFREG | 0o600)
        and info.st_nlink == 1
        and (info.st_dev, info.st_ino, info.st_uid, info.st_gid) == expected
    )


def _placeholder(info: os.stat_result) -> bool:
    return (
        info.st_mode == (stat.S_IFREG | _PLACEHOLDER_MODE)
        and (info.st_uid, info.st_gid) == (0, 0)
        and info.st_nlink == 1
        and info.st_size == 0
    )


def _worker_placeholder(info: os.stat_result) -> bool:
    return (info.st_uid, info.st_gid, info.st_mode) == (0, 0, _WORKER_PLACEHOLDER_MODE)


def _verify_target(
    runtime_fd: int, target_fd: int, expected: tuple[int, int, int, int]
) -> bool:
    info = os.fstat(target_fd)
    mounted = LocalFleetHomeV2Filesystem.mount_id(target_fd) != (
        LocalFleetHomeV2Filesystem.mount_id(runtime_fd)
    )
    if mounted:
        if _legacy_file(info, expected) and os.fstatvfs(target_fd).f_flag & os.ST_RDONLY:
            return True
    elif _placeholder(info):
        return False
    raise LegacyAdmissionMountError("legacy_admission_mount_unverified")


def _require_kernel_success(result: int) -> int:
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


def _clone_worker_view(source_fd: int, *, writable: bool = False) -> int:
    kernel = ctypes.CDLL(None, use_errno=True)
    detached = _require_kernel_success(
        kernel.open_tree(source_fd, b"", _AT_EMPTY_PATH | _OPEN_TREE_CLONE | os.O_CLOEXEC)
    )
    try:
        flags = _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NODEV | _MOUNT_ATTR_NOEXEC
        if not writable:
            flags |= _MOUNT_ATTR_READONLY
        attributes = _MountAttributes(flags, 0, 0, 0)
        _require_kernel_success(
            kernel.mount_setattr(
                detached, b"", _AT_EMPTY_PATH, ctypes.byref(attributes), ctypes.sizeof(attributes)
            )
        )
        return detached
    except BaseException:
        os.close(detached)
        raise


def _attach_worker_view(detached: int, target_fd: int) -> int:
    mount_id = LocalFleetHomeV2Filesystem.mount_id(detached)
    kernel = ctypes.CDLL(None, use_errno=True)
    _require_kernel_success(kernel.move_mount(detached, b"", target_fd, b"", _MOVE_MOUNT_BOTH_EMPTY_PATHS))
    return mount_id


def _bind_project_view(source_fd: int, target_fd: int, *, writable: bool = False) -> int:
    detached = _clone_worker_view(source_fd, writable=writable)
    try:
        return _attach_worker_view(detached, target_fd)
    finally:
        os.close(detached)


def _unmount_worker_view(path: str) -> None:
    kernel = ctypes.CDLL(None, use_errno=True)
    _require_kernel_success(kernel.umount2(os.fsencode(path), _UMOUNT_NOFOLLOW))


@contextmanager
def _lock_worker_mounts(runtime_fd: int) -> Iterator[None]:
    lock = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=runtime_fd)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(lock)


def publish_worker_project_mount(
    runtime_fd: int, mcs_pair: str, source_fd: int, expected: DirectoryIdentity, *, writable: bool = False,
) -> int | None:
    """Publish a verified view and return the mount ID of a newly attached view."""
    try:
        with _lock_worker_mounts(runtime_fd):
            return _publish_worker_project_mount(runtime_fd, mcs_pair, source_fd, expected, writable=writable)
    except OSError as error:
        raise ValueError("root_worker_project_mount_unverified") from error


def _publish_worker_project_mount(
    runtime_fd: int, mcs_pair: str, source_fd: int, expected: DirectoryIdentity, *, writable: bool,
) -> int | None:
    agent_unit_name_for_mcs(mcs_pair)
    name = f"worker-{'view' if writable else 'source'}-{mcs_pair}"
    published_mount_id = None
    try:
        _require_worker_runtime(runtime_fd)
        source = os.fstat(source_fd)
        label = f"system_u:object_r:the_hive_review_project_t:s0:{mcs_pair}".encode("ascii")
        if (
            DirectoryIdentity(source.st_dev, source.st_ino, source.st_mode) != expected
            or not stat.S_ISDIR(source.st_mode)
            or os.getxattr(source_fd, "security.selinux").rstrip(b"\0") != label
            or (writable and os.fstatvfs(source_fd).f_flag & os.ST_RDONLY)
        ):
            raise ValueError("root_worker_project_mount_unverified")
        try:
            os.mkdir(name, 0o500, dir_fd=runtime_fd)
        except FileExistsError:
            pass
        target = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_DIRECTORY, dir_fd=runtime_fd)
        try:
            if LocalFleetHomeV2Filesystem.mount_id(target) == LocalFleetHomeV2Filesystem.mount_id(runtime_fd):
                placeholder = os.fstat(target)
                if not _worker_placeholder(placeholder) or os.listdir(target):
                    raise ValueError("root_worker_project_mount_unverified")
                published_mount_id = _bind_project_view(source_fd, target, writable=writable)
        finally:
            os.close(target)
        with lease_worker_project_mount(runtime_fd, mcs_pair, expected, writable=writable) as mounted:
            if published_mount_id is not None and LocalFleetHomeV2Filesystem.mount_id(mounted) != published_mount_id:
                raise ValueError("root_worker_project_mount_unverified")
            os.fsync(runtime_fd)
    except (OSError, AttributeError, FleetHomeV2CutoverError, ValueError):
        failure = ValueError("root_worker_project_mount_unverified")
        if published_mount_id is not None:
            try:
                _remove_worker_project_mount(
                    runtime_fd, mcs_pair, expected, writable=writable, expected_mount_id=published_mount_id,
                )
            except ValueError:
                failure.add_note("Worker project mount rollback could not be confirmed")
        raise failure from None
    return published_mount_id


def remove_worker_project_mount(
    runtime_fd: int, mcs_pair: str, expected: DirectoryIdentity, *,
    writable: bool = False, expected_mount_id: int | None = None,
) -> None:
    """Remove only the mount for the settled Worker assignment."""
    try:
        with _lock_worker_mounts(runtime_fd):
            _remove_worker_project_mount(
                runtime_fd, mcs_pair, expected, writable=writable, expected_mount_id=expected_mount_id,
            )
    except OSError as error:
        raise ValueError("root_worker_project_mount_unverified") from error


def _remove_worker_project_mount(
    runtime_fd: int, mcs_pair: str, expected: DirectoryIdentity, *,
    writable: bool, expected_mount_id: int | None,
) -> None:
    agent_unit_name_for_mcs(mcs_pair)
    name = f"worker-{'view' if writable else 'source'}-{mcs_pair}"
    try:
        _require_worker_runtime(runtime_fd)
        try:
            target = os.open(name, _PATH_FLAGS | os.O_DIRECTORY, dir_fd=runtime_fd)
        except FileNotFoundError:
            return
        try:
            mount_id = LocalFleetHomeV2Filesystem.mount_id(target)
            mounted = mount_id != LocalFleetHomeV2Filesystem.mount_id(runtime_fd)
            if expected_mount_id is not None:
                if not mounted:
                    return
                info = os.fstat(target)
                if mount_id != expected_mount_id or DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode) != expected:
                    raise ValueError("root_worker_project_mount_unverified")
            elif mounted:
                with lease_worker_project_mount(runtime_fd, mcs_pair, expected, writable=writable) as verified:
                    if LocalFleetHomeV2Filesystem.mount_id(verified) != mount_id:
                        raise ValueError("root_worker_project_mount_unverified")
        finally:
            os.close(target)
        if mounted:
            # The caller still holds the mount lock. An open descriptor on
            # the verified view would make the kernel reject unmount with EBUSY.
            _unmount_worker_view(f"/proc/self/fd/{runtime_fd}/{name}")
        placeholder = os.stat(name, dir_fd=runtime_fd, follow_symlinks=False)
        if not _worker_placeholder(placeholder):
            raise ValueError("root_worker_project_mount_unverified")
        os.rmdir(name, dir_fd=runtime_fd)
        os.fsync(runtime_fd)
    except (OSError, AttributeError, FleetHomeV2CutoverError, LegacyAdmissionMountError):
        raise ValueError("root_worker_project_mount_unverified") from None


def require_worker_project_mounts_detached(runtime_fd: int, mcs_pair: str) -> None:
    """Confirm neither slot view is attached before undoing project permissions."""
    agent_unit_name_for_mcs(mcs_pair)
    _require_worker_runtime(runtime_fd)
    parent = LocalFleetHomeV2Filesystem.mount_id(runtime_fd)
    for kind in ("source", "view"):
        try:
            target = os.open(f"worker-{kind}-{mcs_pair}", _PATH_FLAGS | os.O_DIRECTORY, dir_fd=runtime_fd)
        except FileNotFoundError:
            continue
        try:
            if LocalFleetHomeV2Filesystem.mount_id(target) != parent or not _worker_placeholder(os.fstat(target)):
                raise ValueError("root_worker_project_mount_unverified")
        finally:
            os.close(target)


def publish_admission_mount(
    runtime_fd: int, source_fd: int, expected: tuple[int, int, int, int]
) -> None:
    """Expose the held lock inode to PID 1 without a lookup in the user's tree."""
    try:
        _pid1_runtime(runtime_fd)
        source = os.fstat(source_fd)
        if not _legacy_file(source, expected) or source.st_size != 0:
            raise LegacyAdmissionMountError("legacy_admission_mount_unverified")
        try:
            target = os.open(_LEGACY_ADMISSION_FILE, _PATH_FLAGS, dir_fd=runtime_fd)
        except FileNotFoundError:
            placeholder_fd = os.open(
                _LEGACY_ADMISSION_FILE,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                _PLACEHOLDER_MODE,
                dir_fd=runtime_fd,
            )
            os.close(placeholder_fd)
            target = os.open(_LEGACY_ADMISSION_FILE, _PATH_FLAGS, dir_fd=runtime_fd)
        try:
            if not _verify_target(runtime_fd, target, expected):
                _bind_project_view(source_fd, target)
        finally:
            os.close(target)
        current = os.open(_LEGACY_ADMISSION_FILE, _PATH_FLAGS, dir_fd=runtime_fd)
        try:
            if not _verify_target(runtime_fd, current, expected):
                raise LegacyAdmissionMountError("legacy_admission_mount_unverified")
            os.fsync(runtime_fd)
        finally:
            os.close(current)
    except (OSError, AttributeError, FleetHomeV2CutoverError):
        raise LegacyAdmissionMountError("legacy_admission_mount_unverified") from None


def require_admission_mount(runtime_fd: int, expected: tuple[int, int, int, int]) -> None:
    """Verify the existing read-only lock mount without taking it down or replacing it."""
    try:
        _pid1_runtime(runtime_fd)
        target = os.open(_LEGACY_ADMISSION_FILE, _PATH_FLAGS, dir_fd=runtime_fd)
        try:
            if not _verify_target(runtime_fd, target, expected):
                raise LegacyAdmissionMountError("legacy_admission_mount_unverified")
        finally:
            os.close(target)
    except (OSError, FleetHomeV2CutoverError):
        raise LegacyAdmissionMountError("legacy_admission_mount_unverified") from None


def remove_admission_mount(runtime_fd: int, expected: tuple[int, int, int, int]) -> None:
    """Remove only the mount and placeholder belonging to the masked rollback."""
    try:
        _pid1_runtime(runtime_fd)
        try:
            target = os.open(_LEGACY_ADMISSION_FILE, _PATH_FLAGS, dir_fd=runtime_fd)
        except FileNotFoundError:
            return
        try:
            mounted = _verify_target(runtime_fd, target, expected)
        finally:
            os.close(target)
        if mounted:
            kernel = ctypes.CDLL(None, use_errno=True)
            path = os.fsencode(f"/proc/self/fd/{runtime_fd}/{_LEGACY_ADMISSION_FILE}")
            _require_kernel_success(kernel.umount2(path, _UMOUNT_NOFOLLOW))
        item = os.stat(_LEGACY_ADMISSION_FILE, dir_fd=runtime_fd, follow_symlinks=False)
        if not _placeholder(item):
            raise LegacyAdmissionMountError("legacy_admission_mount_unverified")
        os.unlink(_LEGACY_ADMISSION_FILE, dir_fd=runtime_fd)
        os.fsync(runtime_fd)
    except (OSError, AttributeError, FleetHomeV2CutoverError):
        raise LegacyAdmissionMountError("legacy_admission_mount_unverified") from None
