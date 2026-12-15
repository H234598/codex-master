"""Root-approved, execute-only Codex image carried by the protected MCP owner."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

from the_hive.fleet_codex_system_cache import (
    CodexSystemCacheError, CodexSystemCacheProof, native_codex_payload_digest,
)
from the_hive.native_original import NativeBindingError


def _payload_identity(status: os.stat_result) -> tuple[int, ...]:
    return (status.st_dev, status.st_ino, status.st_uid, status.st_gid, status.st_mode,
            status.st_nlink, status.st_size, status.st_mtime_ns, status.st_ctime_ns)


def _protected_path(path: Path, sha256: str, *, search_gids: frozenset[int] | None = None) -> os.stat_result:
    if not path.is_absolute() or ".." in path.parts or not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise NativeBindingError("native_codex_payload_binding")
    try:
        for directory in path.parents:
            status = directory.lstat()
            if (not stat.S_ISDIR(status.st_mode) or status.st_uid != 0
                    or status.st_mode & 0o022):
                raise NativeBindingError("native_codex_payload_directory")
            if search_gids is not None:
                search_bit = stat.S_IXGRP if status.st_gid in search_gids else stat.S_IXOTH
                if not status.st_mode & search_bit:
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
    cache_proof: CodexSystemCacheProof | None = None

    def checked_stat(self, *, search_gids: frozenset[int] | None = None) -> os.stat_result:
        try:
            observed = _protected_path(self.path, self.sha256, search_gids=search_gids)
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
    with _hold_root_native_payload(path, sha256, read_cache_proof=True) as payload:
        yield payload


def verify_root_code_mode_host(codex: Path, sha256: str) -> None:
    """Validate the fixed companion path Codex uses when starting its host."""
    host = codex.with_name("codex-code-mode-host")
    try:
        with _hold_root_native_payload(host, sha256, read_cache_proof=False):
            return
    except NativeBindingError as exc:
        raise NativeBindingError("native_codex_code_mode_host_binding") from exc


@contextmanager
def _hold_root_native_payload(
    path: Path, sha256: str, *, read_cache_proof: bool,
) -> Iterator[NativeCodexPayload]:
    if os.geteuid() != 0:
        raise NativeBindingError("native_codex_payload_root")
    identity = _payload_identity(_protected_path(path, sha256))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        raise NativeBindingError("native_codex_payload_binding") from exc
    try:
        proof = _cache_proof(path, sha256) if read_cache_proof else None
        payload = NativeCodexPayload(path, fd, sha256, identity, proof)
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


def _cache_proof(path: Path, sha256: str) -> CodexSystemCacheProof | None:
    """Only the fixed sibling in the already checked root directory can supply proof."""
    receipt = path.with_name("system-skill-cache-proof.json")
    try:
        before = receipt.lstat()
    except FileNotFoundError:
        return None
    try:
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or before.st_nlink != 1 or before.st_mode & 0o022
                or not 0 < before.st_size <= 4096):
            raise NativeBindingError("native_codex_cache_proof")
        fd = os.open(receipt, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as reader:
            if _payload_identity(os.fstat(reader.fileno())) != _payload_identity(before):
                raise NativeBindingError("native_codex_cache_proof")
            raw = reader.read(4097)
            if (len(raw) != before.st_size
                    or _payload_identity(receipt.lstat()) != _payload_identity(before)):
                raise NativeBindingError("native_codex_cache_proof")
        return CodexSystemCacheProof.from_wire(json.loads(raw), executable_sha256=sha256)
    except (OSError, ValueError) as exc:
        raise NativeBindingError("native_codex_cache_proof") from exc
