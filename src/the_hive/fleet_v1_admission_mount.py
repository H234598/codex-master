"""Publish the already pinned legacy lock in the root-owned boot runtime."""

import ctypes
import os
import stat

from the_hive.fleet_home_v2_cutover import FleetHomeV2CutoverError, LocalFleetHomeV2Filesystem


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


class LegacyAdmissionMountError(ValueError):
    """The root-owned legacy admission mount could not be verified."""


class _MountAttributes(ctypes.Structure):
    _fields_ = [
        ("attr_set", ctypes.c_uint64),
        ("attr_clr", ctypes.c_uint64),
        ("propagation", ctypes.c_uint64),
        ("userns_fd", ctypes.c_uint64),
    ]


def _pid1_runtime(runtime_fd: int) -> None:
    own = os.stat("/proc/self/ns/mnt")
    pid1 = os.stat("/proc/1/ns/mnt")
    runtime = os.fstat(runtime_fd)
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or (own.st_dev, own.st_ino) != (pid1.st_dev, pid1.st_ino)
        or runtime.st_uid != 0
        or runtime.st_mode != (stat.S_IFDIR | 0o750)
    ):
        raise LegacyAdmissionMountError("legacy_admission_mount_unverified")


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


def _bind_read_only(source_fd: int, target_fd: int) -> None:
    kernel = ctypes.CDLL(None, use_errno=True)
    detached = _require_kernel_success(
        kernel.open_tree(source_fd, b"", _AT_EMPTY_PATH | _OPEN_TREE_CLONE | os.O_CLOEXEC)
    )
    try:
        attributes = _MountAttributes(
            _MOUNT_ATTR_READONLY | _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NODEV | _MOUNT_ATTR_NOEXEC,
            0, 0, 0,
        )
        _require_kernel_success(
            kernel.mount_setattr(
                detached, b"", _AT_EMPTY_PATH, ctypes.byref(attributes), ctypes.sizeof(attributes)
            )
        )
        _require_kernel_success(
            kernel.move_mount(detached, b"", target_fd, b"", _MOVE_MOUNT_BOTH_EMPTY_PATHS)
        )
    finally:
        os.close(detached)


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
                _bind_read_only(source_fd, target)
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
