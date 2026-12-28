"""Held source files shared by runtime assembly and lifecycle certificates."""

from __future__ import annotations

import os
import stat

from the_hive.hive.repositories import _OpenedDirectory, _fd_identity


class HiveRuntimeError(ValueError):
    """Raised when the authoritative local Hive bundle cannot be assembled."""


class _SourceInput:
    """One exact source/config/helper file, read relative to a pinned directory."""

    def __init__(
        self, parent: _OpenedDirectory, name: str, *, revalidate_parent: bool = True
    ) -> None:
        self.parent = parent
        self.name = name
        self.fd: int | None = None
        if revalidate_parent:
            parent.revalidate()
        if parent.fd is None:
            raise HiveRuntimeError("source_context_closed")
        self.fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=parent.fd,
        )
        try:
            self.identity = _fd_identity(self.fd)
            if (
                not stat.S_ISREG(self.identity.mode)
                or self.identity.uid not in {0, os.getuid()}
                or self.identity.mode & 0o022
            ):
                raise HiveRuntimeError("source_input_untrusted")
            self.content = self._read(self.fd)
            if revalidate_parent:
                parent.revalidate()
            self._revalidate_file()
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _read(fd: int) -> bytes:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = bytearray()
        while part := os.read(fd, 65536):
            raw.extend(part)
            if len(raw) > 2 * 1024 * 1024:
                raise HiveRuntimeError("source_input_too_large")
        return bytes(raw)

    def revalidate(self) -> None:
        self.parent.revalidate()
        self._revalidate_file()

    def _revalidate_file(self) -> None:
        """Check the file and its name relative to an already checked parent."""
        if self.fd is None or self.parent.fd is None:
            raise HiveRuntimeError("source_context_closed")
        if (
            _fd_identity(self.fd) != self.identity
            or self._read(self.fd) != self.content
        ):
            raise HiveRuntimeError("source_input_changed")
        fd = os.open(
            self.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=self.parent.fd,
        )
        try:
            if _fd_identity(fd) != self.identity or self._read(fd) != self.content:
                raise HiveRuntimeError("source_input_changed")
        finally:
            os.close(fd)

    def close(self) -> None:
        if self.fd is not None:
            descriptor, self.fd = self.fd, None
            os.close(descriptor)
