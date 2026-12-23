"""Linux memfd sealing through the kernel ABI, independent of Python's headers."""

import errno
import fcntl
import sys


# Linux UAPI values from linux/fcntl.h and asm-generic/fcntl.h.
F_ADD_SEALS = 1033
_GET_SEALS = 1034
IMMUTABLE_SEALS = 0x000F  # SEAL, SHRINK, GROW, WRITE


def seal_immutable(descriptor: int) -> None:
    if sys.platform != "linux":
        raise OSError(errno.ENOTSUP, "Linux memfd sealing unavailable")
    fcntl.fcntl(descriptor, F_ADD_SEALS, IMMUTABLE_SEALS)


def read_seals(descriptor: int) -> int:
    if sys.platform != "linux":
        raise OSError(errno.ENOTSUP, "Linux memfd sealing unavailable")
    return fcntl.fcntl(descriptor, _GET_SEALS)
