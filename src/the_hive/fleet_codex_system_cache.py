"""Bound the exact native Codex system skill-cache tree without executing it."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import re
import stat
from typing import Literal


_ERROR = "fleet_codex_system_cache_invalid"
_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_MAX_FILE = 1024 * 1024
_MAX_BYTES = 16 * _MAX_FILE
_MAX_ENTRIES = 256
_MAX_DEPTH = 8


# Release-tree comparison plus offline native regeneration establishes the
# sole 0.174.0 Linux x64 payload that may consume the two retained vendor caches.
# Source commits 2d42293 (target), be6e8ea and 3ba0f71 (predecessors).
_NATIVE_X64_0174_SHA256 = (
    "3ad531ae35b6619a9a6545d8d337aefb6efe9a63c7595da813a2c1e837944c1f"
)
_CURRENT_TREE = "df36360d554f01e949d0f6934aec037ce609f37355fd3875d1eac1c7f51ebc0a"
# The protected 0.177.4 client from af7bfaeaa6 regenerates a different
# tree in app-server skills/list, both fresh and from the two retained seeds.
_REPLACEMENT_CACHE_TREES = {
    "64551dbab93e744827a5d92c3ec5387d0df1fa0551b7350096c25e711bb4b4e6":
        "f441654060e0bf12765d35f4adfeea91be593317e008657224ac9c86f7cfda8d",
}
_TREE_0147 = "1b21bd2c4272569d19125c30345e6b63f90bf4a04fe00e1eece6d81fd7e8ef60"
_TREE_0148 = "b361fa63c62752def92945a339011fef592d2f483c942d1a453adc8bfa4f2974"
_PREDECESSOR_BY_HOME = {
    "o-a1": _TREE_0147,
    "o-b1": _TREE_0147,
    "q1": _TREE_0148,
    "q2": _TREE_0147,
    "q3": _TREE_0147,
}


class CodexSystemCacheError(ValueError):
    def __init__(self) -> None:
        super().__init__(_ERROR)


@dataclass(frozen=True)
class CodexSystemCacheProof:
    """Root-provisioned equivalence for one exact non-vendor binary."""

    executable_sha256: str
    current_tree_sha256: str
    refreshed_trees: frozenset[str]

    def wire(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "executable_sha256": self.executable_sha256,
            "system_skill_cache_sha256": self.current_tree_sha256,
            "app_server_skills_list": True,
            "refreshed_trees": sorted(self.refreshed_trees),
        }

    @classmethod
    def from_wire(cls, value: object, *, executable_sha256: str) -> CodexSystemCacheProof:
        _require(type(value) is dict and set(value) == {
            "schema_version", "executable_sha256", "system_skill_cache_sha256",
            "app_server_skills_list", "refreshed_trees",
        })
        current_tree = _REPLACEMENT_CACHE_TREES.get(executable_sha256, _CURRENT_TREE)
        _require(type(value["schema_version"]) is int and value["schema_version"] == 1
                 and value["executable_sha256"] == executable_sha256
                 and re.fullmatch(r"[a-f0-9]{64}", executable_sha256) is not None
                 and value["app_server_skills_list"] is True
                 and value["system_skill_cache_sha256"] == current_tree)
        refreshed = value["refreshed_trees"]
        _require(type(refreshed) is list and len(refreshed) <= 2
                 and all(type(tree) is str and tree in {_TREE_0147, _TREE_0148} for tree in refreshed)
                 and len(set(refreshed)) == len(refreshed))
        return cls(executable_sha256, current_tree, frozenset(refreshed))


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _require(condition: bool) -> None:
    if not condition:
        raise CodexSystemCacheError()


def _lstat(fd: int, name: str) -> os.stat_result:
    return os.stat(name, dir_fd=fd, follow_symlinks=False)


@contextmanager
def _directory_at(
    parent: int, name: str, mode: int, device: int, *, missing_ok: bool = False
) -> Iterator[int | None]:
    try:
        before = _lstat(parent, name)
    except FileNotFoundError:
        if missing_ok:
            yield None
            try:
                _lstat(parent, name)
            except FileNotFoundError:
                return
            raise CodexSystemCacheError()
        raise
    _require(
        stat.S_ISDIR(before.st_mode)
        and stat.S_IMODE(before.st_mode) == mode
        and before.st_uid == os.geteuid()
        and before.st_dev == device
    )
    fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
    try:
        _require(_identity(os.fstat(fd)) == _identity(before))
        yield fd
        _require(
            _identity(os.fstat(fd))
            == _identity(_lstat(parent, name))
            == _identity(before)
        )
    finally:
        os.close(fd)


def codex_system_cache_digest(home_fd: int) -> str | None:
    """Measure the canonical manifest digest or absence without trusting cache metadata."""

    records: list[tuple[str, str, str, str | None]] = []
    home = os.fstat(home_fd)
    _require(stat.S_ISDIR(home.st_mode) and home.st_uid == os.geteuid())
    device = home.st_dev
    total = 0

    def collect(
        parent: int,
        prefix: str,
        depth: int,
        observed: dict[str, tuple[int, ...]],
        *,
        read_bytes: bool,
    ) -> None:
        nonlocal total
        _require(depth <= _MAX_DEPTH)
        os.lseek(parent, 0, os.SEEK_SET)
        with os.scandir(parent) as entries:
            for entry in entries:
                _require(len(observed) < _MAX_ENTRIES)
                name = entry.name
                _require(_NAME.fullmatch(name) is not None and name not in {".", ".."})
                current = _lstat(parent, name)
                binding = _identity(current)
                _require(current.st_uid == os.geteuid() and current.st_dev == device)
                path = f"{prefix}/{name}" if prefix else name
                _require(path not in observed)
                mode = stat.S_IMODE(current.st_mode)
                observed[path] = binding
                if stat.S_ISDIR(current.st_mode):
                    with _directory_at(parent, name, 0o755, device) as child:
                        assert child is not None
                        _require(_identity(os.fstat(child)) == binding)
                        if read_bytes:
                            records.append((path, "directory", oct(mode), None))
                        collect(child, path, depth + 1, observed, read_bytes=read_bytes)
                else:
                    _require(
                        stat.S_ISREG(current.st_mode)
                        and current.st_nlink == 1
                        and mode in {0o644, 0o755}
                        and 0 <= current.st_size <= _MAX_FILE
                    )
                    if read_bytes:
                        total += current.st_size
                        _require(total <= _MAX_BYTES)
                        fd = os.open(name, _FILE_FLAGS, dir_fd=parent)
                        with os.fdopen(fd, "rb") as stream:
                            _require(_identity(os.fstat(fd)) == binding)
                            content = stream.read(current.st_size + 1)
                            _require(
                                len(content) == current.st_size
                                and _identity(os.fstat(fd)) == binding
                            )
                        records.append(
                            (
                                path,
                                "file",
                                oct(mode),
                                hashlib.sha256(content).hexdigest(),
                            )
                        )
                    _require(_identity(_lstat(parent, name)) == binding)

    try:
        with _directory_at(home_fd, "skills", 0o700, device, missing_ok=True) as skills:
            if skills is None:
                return None
            with _directory_at(
                skills, ".system", 0o755, device, missing_ok=True
            ) as system:
                if system is None:
                    return None
                initial: dict[str, tuple[int, ...]] = {}
                confirmed: dict[str, tuple[int, ...]] = {}
                collect(system, "", 0, initial, read_bytes=True)
                collect(system, "", 0, confirmed, read_bytes=False)
                _require(initial == confirmed)
    except OSError as exc:
        raise CodexSystemCacheError() from exc
    payload = json.dumps(
        sorted(records), separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def native_codex_payload_digest(fd: int) -> str:
    """Measure the exact executable through the FD used by the Fleet runner."""

    try:
        before = os.fstat(fd)
        _require(
            stat.S_ISREG(before.st_mode)
            and before.st_uid == 0
            and before.st_nlink == 1
            and not before.st_mode & 0o022
            and bool(before.st_mode & 0o111)
            and 4 <= before.st_size <= 512 * _MAX_FILE
            and os.pread(fd, 4, 0) == b"\x7fELF"
        )
        digest = hashlib.sha256()
        for offset in range(0, before.st_size, _MAX_FILE):
            size = min(_MAX_FILE, before.st_size - offset)
            chunk = os.pread(fd, size, offset)
            _require(len(chunk) == size)
            digest.update(chunk)
        _require(_identity(os.fstat(fd)) == _identity(before))
        return digest.hexdigest()
    except OSError as exc:
        raise CodexSystemCacheError() from exc


def require_vendor_codex_payload(fd: int) -> None:
    """Verify the exact stock payload for which a managed replacement is supported."""
    _require(native_codex_payload_digest(fd) == _NATIVE_X64_0174_SHA256)


def is_known_replacement_cache_tree(cache_digest: str) -> bool:
    """Recognize the fully measured bytes of an approved replacement tree."""
    return cache_digest in _REPLACEMENT_CACHE_TREES.values()


def codex_system_cache_state(
    home_id: str, cache_digest: str | None, native_digest: str | None,
    *, proof: CodexSystemCacheProof | None = None,
) -> Literal["absent", "current", "vendor_refresh"]:
    """Classify a measured tree only for the selected, attested native payload."""

    if cache_digest is None:
        return "absent"
    current_tree = _REPLACEMENT_CACHE_TREES.get(native_digest or "", _CURRENT_TREE)
    if native_digest != _NATIVE_X64_0174_SHA256:
        _require(type(proof) is CodexSystemCacheProof
                 and proof.executable_sha256 == native_digest
                 and proof.current_tree_sha256 == current_tree
                 and (cache_digest == current_tree or cache_digest in proof.refreshed_trees))
    if cache_digest == current_tree:
        return "current"
    _require(_PREDECESSOR_BY_HOME.get(home_id) == cache_digest)
    return "vendor_refresh"
