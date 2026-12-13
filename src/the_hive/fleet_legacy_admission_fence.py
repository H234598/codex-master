"""Use the root-owned Broker installation directory to serialize the handoff."""

from collections.abc import Iterator
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat


_PACKAGE_ROOT = Path("/usr/lib/the-hive-home-broker")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class LegacyAdmissionFenceError(ValueError):
    """The root-owned directory or its admission lock was unavailable."""


def _verify_package_directory(fd: int) -> tuple[int, int]:
    info = os.fstat(fd)
    if (
        (info.st_uid, info.st_gid) != (0, 0)
        or info.st_mode not in (stat.S_IFDIR | 0o755, stat.S_IFDIR | 0o555)
    ):
        raise LegacyAdmissionFenceError("legacy_installation_fence_unavailable")
    return info.st_dev, info.st_ino


@contextmanager
def lease_legacy_admission_fence(install_fd: int | None = None) -> Iterator[None]:
    """Legacy sinks borrow the shared lock. The verified installer takes it exclusively."""
    try:
        if install_fd is None:
            fd = os.open(_PACKAGE_ROOT, _DIRECTORY_FLAGS)
        else:
            fd = os.open(".", _DIRECTORY_FLAGS, dir_fd=install_fd)
    except FileNotFoundError:
        if install_fd is None:
            yield
            return
        raise LegacyAdmissionFenceError("legacy_installation_fence_unavailable") from None
    except OSError:
        raise LegacyAdmissionFenceError("legacy_installation_fence_unavailable") from None
    try:
        try:
            identity = _verify_package_directory(fd)
            lock_mode = fcntl.LOCK_SH if install_fd is None else fcntl.LOCK_EX
            fcntl.flock(fd, lock_mode | fcntl.LOCK_NB)
            if install_fd is None:
                observed = os.stat(_PACKAGE_ROOT, follow_symlinks=False)
            else:
                observed = os.fstat(install_fd)
            if (observed.st_dev, observed.st_ino) != identity:
                raise LegacyAdmissionFenceError("legacy_installation_fence_unavailable")
        except BlockingIOError:
            raise LegacyAdmissionFenceError("legacy_installation_fence_busy") from None
        except OSError:
            raise LegacyAdmissionFenceError("legacy_installation_fence_unavailable") from None
        yield
    finally:
        os.close(fd)
