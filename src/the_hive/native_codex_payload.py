"""Root-approved, execute-only Codex image carried by the protected MCP owner."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

from the_hive.fleet_codex_system_cache import CodexSystemCacheError, native_codex_payload_digest
from the_hive.native_original import NativeBindingError


def _payload_identity(status: os.stat_result) -> tuple[int, ...]:
    return (status.st_dev, status.st_ino, status.st_uid, status.st_gid, status.st_mode,
            status.st_nlink, status.st_size, status.st_mtime_ns, status.st_ctime_ns)


def _protected_path(path: Path, sha256: str) -> os.stat_result:
    if not path.is_absolute() or ".." in path.parts or not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise NativeBindingError("native_codex_payload_binding")
    try:
        for directory in path.parents:
            status = directory.lstat()
            if (not stat.S_ISDIR(status.st_mode) or status.st_uid != 0
                    or status.st_mode & 0o022):
                raise NativeBindingError("native_codex_payload_directory")
        observed = path.lstat()
        if (not stat.S_ISREG(observed.st_mode) or observed.st_uid != 0
                or observed.st_nlink != 1 or stat.S_IMODE(observed.st_mode) != 0o111):
            raise NativeBindingError("native_codex_payload_binding")
        return observed
    except OSError as exc:
        raise NativeBindingError("native_codex_payload_binding") from exc


@dataclass(frozen=True)
class NativeCodexPayload:
    path: Path
    reader: int
    sha256: str
    identity: tuple[int, ...]

    def checked_stat(self) -> os.stat_result:
        try:
            observed = _protected_path(self.path, self.sha256)
            held = os.fstat(self.reader)
            if (_payload_identity(observed) != self.identity
                    or _payload_identity(held) != self.identity):
                raise NativeBindingError("native_codex_payload_binding")
            return held
        except OSError as exc:
            raise NativeBindingError("native_codex_payload_binding") from exc

    def open_execution(self) -> tuple[int, os.stat_result]:
        """Return O_PATH, never the root reader, to the native G5 gate."""
        expected = self.checked_stat()
        try:
            fd = os.open(self.path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            raise NativeBindingError("native_codex_payload_binding") from exc
        try:
            if not (os.path.samestat(os.fstat(fd), expected)
                    and os.path.samestat(self.checked_stat(), expected)):
                raise NativeBindingError("native_codex_payload_binding")
        except BaseException:
            os.close(fd)
            raise
        return fd, expected


@contextmanager
def hold_root_native_codex(path: Path, sha256: str) -> Iterator[NativeCodexPayload]:
    if os.geteuid() != 0:
        raise NativeBindingError("native_codex_payload_root")
    identity = _payload_identity(_protected_path(path, sha256))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise NativeBindingError("native_codex_payload_binding") from exc
    try:
        payload = NativeCodexPayload(path, fd, sha256, identity)
        payload.checked_stat()
        try:
            digest = native_codex_payload_digest(fd)
        except CodexSystemCacheError as exc:
            raise NativeBindingError("native_codex_payload_content") from exc
        if digest != sha256:
            raise NativeBindingError("native_codex_payload_content")
        payload.checked_stat()
        yield payload
    finally:
        os.close(fd)
