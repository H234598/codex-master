"""Crash-safe in-place updates for designated Fleet home files."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

from the_hive.fleet_home_v2_cutover import (
    FleetHomeV2CutoverError,
    LocalFleetHomeV2Filesystem,
)

from the_hive.fleet_q_cache_retirement import (
    QCacheRetirementError,
    prepare_q_archive,
    reconcile_q_cache_retirement,
    validate_q_cache_retirement,
)


__all__ = [
    "CodexCommonUpdate",
    "GeminiCommonUpdate",
    "InplaceError",
    "OllamaCommonUpdate",
    "QHomeUpdate",
    "apply_series_update",
    "recover_series_update",
]

MAX_Q_HOMES = 3
MAX_JOURNAL_BYTES = 128 * 1024
_TX_RE = re.compile(r"[0-9a-f]{32}\Z")
_HOME_ID_RE = re.compile(r"(?:q(?:[1-9]|[1-9][0-9]|100)|v1)\Z")
_OLLAMA_HOME_ID_RE = re.compile(r"o-[a-e][12]\Z")
_CODEX_COMMON_HOME_ID_RE = re.compile(r"(?:q[123]|v1|o-[a-e][12])\Z")
_GEMINI_HOME_ID_RE = re.compile(r"[g-pr-t]1\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_TEMP_RE = re.compile(r"\.codex-inplace-[0-9a-f]{32}\Z")
_SPECS = (
    ("codex", "wrapper", 0o700, 512 * 1024),
    ("config.toml", "config", 0o600, 256 * 1024),
    ("AGENTS.md", "instructions", 0o600, 256 * 1024),
    ("AGENTS.class-teamleiterin.md", "class_instructions", 0o600, 256 * 1024),
    (".codex-fleet-agent.json", "marker", 0o600, 64 * 1024),
)
_OLLAMA_SPECS = (
    _SPECS[1],
    _SPECS[2],
    ("AGENTS.class-worker.md", "class_instructions", 0o600, 256 * 1024),
    _SPECS[4],
)
_GEMINI_COMMON_SPEC = (".gemini/GEMINI.md", "instructions", 0o600, 256 * 1024)
_GEMINI_CLASS_SPECS = {
    name: (name, "class_instructions", 0o600, 256 * 1024)
    for name in (".gemini/AGENTS.class-worker.md", ".gemini/AGENTS.class-teamlead.md")
}
_SPEC_BY_NAME = {
    item[0]: item
    for item in (*_SPECS, *_OLLAMA_SPECS, _GEMINI_COMMON_SPEC, *_GEMINI_CLASS_SPECS.values())
}
_PHASES = {
    "prepared",
    "materializing",
    "materialized",
    "committed",
    "rolling_back",
    "rolling_forward",
}


class InplaceError(RuntimeError):
    """Path- and content-free error at the fleet integration boundary."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class QHomeUpdate:
    home_id: str
    home: Path = field(repr=False)
    wrapper: bytes = field(repr=False)
    config: bytes = field(repr=False)
    instructions: bytes = field(repr=False)
    marker: bytes = field(repr=False)
    class_instructions: bytes = field(default=b"", repr=False)
    expected_source_digests: tuple[tuple[str, str], ...] = ()
    expected_home: os.stat_result | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class OllamaCommonUpdate:
    home_id: str
    home: Path = field(repr=False)
    config: bytes = field(repr=False)
    instructions: bytes = field(repr=False)
    class_instructions: bytes = field(repr=False)
    marker: bytes = field(repr=False)
    expected_source_digests: tuple[tuple[str, str], ...]
    expected_home: os.stat_result = field(repr=False)


@dataclass(frozen=True, slots=True)
class GeminiCommonUpdate:
    home_id: str
    home: Path = field(repr=False)
    instructions: bytes = field(repr=False)
    class_instructions: bytes = field(repr=False)
    class_name: str
    marker: bytes = field(repr=False)
    expected_source_digests: tuple[tuple[str, str], ...]
    expected_home: os.stat_result = field(repr=False)
    expected_provider_directory: os.stat_result = field(repr=False)


@dataclass(frozen=True, slots=True)
class CodexCommonUpdate(QHomeUpdate):
    class_name: str = ""


_HomeUpdate = QHomeUpdate | OllamaCommonUpdate | GeminiCommonUpdate
_Identity = tuple[int, ...]


@dataclass(frozen=True, slots=True)
class _FileState:
    dev: int
    ino: int
    mode: int
    uid: int
    gid: int
    nlink: int
    size: int
    mtime_ns: int
    digest: str


RegistryCAS = Callable[[int, int], bool]
FaultHook = Callable[[str], None]


def _fail(code: str) -> None:
    raise InplaceError(code)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dir_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _directory(path: Path, code: str) -> os.stat_result:
    try:
        current = path.lstat()
    except OSError:
        _fail(code)
    if (
        not stat.S_ISDIR(current.st_mode)
        or current.st_uid != os.geteuid()
        or current.st_mode & 0o077
    ):
        _fail(code)
    return current


def _home_identity(current: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        current.st_dev,
        current.st_ino,
        current.st_mode,
        current.st_uid,
        current.st_gid,
    )


def _metadata(current: os.stat_result) -> tuple[int, ...]:
    return (
        current.st_dev,
        current.st_ino,
        current.st_mode,
        current.st_uid,
        current.st_gid,
        current.st_nlink,
        current.st_size,
        current.st_mtime_ns,
    )


def _open_home(
    path: Path, expected: _Identity | None = None
) -> int:
    _directory(path, "unsafe_home")
    try:
        descriptor = os.open(path, _dir_flags())
        current = os.fstat(descriptor)
    except OSError:
        _fail("unsafe_home")
    identity = _home_identity(current)
    if (
        not stat.S_ISDIR(current.st_mode)
        or current.st_uid != os.geteuid()
        or current.st_mode & 0o077
        or (expected is not None and identity != expected)
    ):
        os.close(descriptor)
        _fail("home_drift" if expected is not None else "unsafe_home")
    return descriptor


@contextmanager
def _leaf_parent(
    home_fd: int, name: str, identity: _Identity
) -> Iterator[tuple[int, str]]:
    parent, separator, leaf = name.partition("/")
    if len(identity) == 5 and not separator:
        yield home_fd, name
        return
    if len(identity) != 10 or (separator and (parent != ".gemini" or "/" in leaf or not leaf)):
        _fail("invalid_request")
    parent = ".gemini"
    expected = identity[5:]
    try:
        descriptor = os.open(parent, _dir_flags(), dir_fd=home_fd)
    except OSError:
        _fail("home_drift")
    try:
        try:
            current = os.fstat(descriptor)
        except OSError:
            _fail("home_drift")
        if (
            not stat.S_ISDIR(current.st_mode)
            or current.st_uid != os.geteuid()
            or current.st_mode & 0o077
            or _home_identity(current) != expected
        ):
            _fail("home_drift")
        yield (descriptor, leaf) if separator else (home_fd, name)
        try:
            current = os.stat(parent, dir_fd=home_fd, follow_symlinks=False)
        except OSError:
            _fail("home_drift")
        if _home_identity(current) != expected:
            _fail("home_drift")
    finally:
        os.close(descriptor)


def _state(current: os.stat_result, data: bytes) -> _FileState:
    return _FileState(
        current.st_dev,
        current.st_ino,
        stat.S_IMODE(current.st_mode),
        current.st_uid,
        current.st_gid,
        current.st_nlink,
        len(data),
        current.st_mtime_ns,
        _digest(data),
    )


def _bounded_read(descriptor: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit + 1
    while remaining:
        chunk = os.read(descriptor, min(65536, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_leaf(
    home_fd: int, name: str, limit: int, *, missing_ok: bool
) -> tuple[_FileState | None, bytes | None]:
    try:
        before = os.stat(name, dir_fd=home_fd, follow_symlinks=False)
    except FileNotFoundError:
        if missing_ok:
            return None, None
        _fail("unsafe_managed_leaf")
    except OSError:
        _fail("unsafe_managed_leaf")
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.geteuid()
        or before.st_nlink != 1
        or before.st_mode & 0o077
        or before.st_size > limit
    ):
        _fail("unsafe_managed_leaf")
    try:
        descriptor = os.open(
            name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=home_fd
        )
        opened = os.fstat(descriptor)
        if _metadata(opened) != _metadata(before):
            _fail("managed_drift")
        data = _bounded_read(descriptor, limit)
        after = os.fstat(descriptor)
    except InplaceError:
        raise
    except OSError:
        _fail("unsafe_managed_leaf")
    finally:
        if "descriptor" in locals():
            os.close(descriptor)
    if len(data) > limit or _metadata(after) != _metadata(opened):
        _fail("managed_drift")
    return _state(after, data), data


def _same(left: _FileState | None, right: _FileState | None) -> bool:
    return left == right


def _same_payload(state: _FileState | None, other: _FileState | None) -> bool:
    if state is None or other is None:
        return state is other
    return state.mode == other.mode and state.digest == other.digest


def _revalidate_leaf(
    home_fd: int, name: str, limit: int, expected: _FileState | None
) -> None:
    current, _ = _read_leaf(home_fd, name, limit, missing_ok=True)
    if not _same(current, expected):
        _fail("managed_drift")


def _replace_leaf(
    home_fd: int,
    name: str,
    expected: _FileState | None,
    data: bytes,
    mode: int,
    limit: int,
) -> None:
    _atomic_at(
        home_fd,
        name,
        data,
        mode,
        before=lambda: _revalidate_leaf(home_fd, name, limit, expected),
    )


def _atomic_at(
    parent_fd: int,
    name: str,
    data: bytes,
    mode: int,
    *,
    before: Callable[[], None] | None = None,
) -> None:
    temporary = f".codex-inplace-{uuid.uuid4().hex}"
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=parent_fd,
        )
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            offset += os.write(descriptor, view[offset:])
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        if before is not None:
            before()
        os.replace(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except FileNotFoundError:
            pass


def _unlink_leaf(home_fd: int, name: str, expected: _FileState, limit: int) -> None:
    _revalidate_leaf(home_fd, name, limit, expected)
    os.unlink(name, dir_fd=home_fd)
    os.fsync(home_fd)


def _fsync_dir(path: Path) -> None:
    descriptor = os.open(path, _dir_flags())
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic_private(path: Path, data: bytes) -> None:
    parent_fd = os.open(path.parent, _dir_flags())
    try:
        _atomic_at(parent_fd, path.name, data, 0o600)
    finally:
        os.close(parent_fd)


def _read_private(path: Path, limit: int, code: str) -> bytes:
    descriptor: int | None = None
    try:
        current = path.lstat()
        if (
            not stat.S_ISREG(current.st_mode)
            or current.st_uid != os.geteuid()
            or current.st_nlink != 1
            or stat.S_IMODE(current.st_mode) != 0o600
            or current.st_size > limit
        ):
            _fail(code)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        opened = os.fstat(descriptor)
        data = _bounded_read(descriptor, limit)
        after = os.fstat(descriptor)
    except InplaceError:
        raise
    except OSError:
        _fail(code)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if (
        len(data) > limit
        or _metadata(opened) != _metadata(current)
        or _metadata(after) != _metadata(opened)
    ):
        _fail(code)
    return data


def _state_doc(value: _FileState | None) -> dict[str, object] | None:
    return None if value is None else asdict(value)


def _parse_state(value: object) -> _FileState | None:
    if value is None:
        return None
    fields = {"dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "digest"}
    if not isinstance(value, dict) or set(value) != fields:
        _fail("invalid_journal")
    numbers = [
        value[key]
        for key in ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns")
    ]
    if any(
        isinstance(item, bool) or not isinstance(item, int) or item < 0
        for item in numbers
    ):
        _fail("invalid_journal")
    digest = value["digest"]
    if (
        not isinstance(digest, str)
        or not _DIGEST_RE.fullmatch(digest)
        or numbers[2] & 0o077
        or numbers[5] != 1
        or numbers[6] > 512 * 1024
    ):
        _fail("invalid_journal")
    return _FileState(*numbers, digest)


def _journal_bytes(journal: dict[str, object]) -> bytes:
    def encode(value: object) -> object:
        if isinstance(value, _FileState):
            return _state_doc(value)
        raise TypeError

    payload = (
        json.dumps(
            journal, sort_keys=True, separators=(",", ":"), default=encode
        ).encode()
        + b"\n"
    )
    if len(payload) > MAX_JOURNAL_BYTES:
        _fail("invalid_request")
    return payload


def _store_journal(transaction: Path, journal: dict[str, object]) -> None:
    _atomic_private(transaction / "journal.json", _journal_bytes(journal))


def _ordered(
    updates: tuple[_HomeUpdate, ...],
) -> list[tuple[_HomeUpdate, tuple[str, str, int, int]]]:
    first = updates[0]
    if isinstance(first, GeminiCommonUpdate):
        specs = _gemini_specs(first.class_name)
    elif isinstance(first, CodexCommonUpdate):
        specs = _codex_common_specs(tuple(update.home_id for update in updates), first.class_name, "invalid_request")
    else:
        specs = _OLLAMA_SPECS if isinstance(first, OllamaCommonUpdate) else _SPECS
    return [(update, spec) for spec in specs for update in updates]


def _gemini_specs(class_name: str) -> tuple[tuple[str, str, int, int], ...]:
    if not isinstance(class_name, str) or class_name not in _GEMINI_CLASS_SPECS:
        _fail("invalid_request")
    return _GEMINI_COMMON_SPEC, _GEMINI_CLASS_SPECS[class_name], _SPECS[-1]


def _codex_common_specs(ids: tuple[str, ...], class_name: object, error: str):
    if ids == ("v1",) or all(home_id in {"q1", "q2", "q3"} for home_id in ids):
        expected, specs = "AGENTS.class-teamleiterin.md", _SPECS
    elif all(_OLLAMA_HOME_ID_RE.fullmatch(home_id) and home_id[:-1] == ids[0][:-1] for home_id in ids):
        expected, specs = "AGENTS.class-worker.md", (_SPECS[0], *_OLLAMA_SPECS)
    else:
        _fail(error)
    if class_name != expected:
        _fail(error)
    return specs


def _migration_name(home_id: str) -> str | None:
    if home_id == "v1":
        return "v1"
    if _OLLAMA_HOME_ID_RE.fullmatch(home_id):
        return "ollama-common"
    if _GEMINI_HOME_ID_RE.fullmatch(home_id):
        return "gemini-common"
    return None


def _validate_apply(
    updates: object,
    transaction_root: object,
    transaction_id: object,
    old_generation: object,
    new_generation: object,
    registry_cas: object,
    allow_v1: bool,
) -> tuple[_HomeUpdate, ...]:
    if (
        not isinstance(updates, tuple)
        or not 1 <= len(updates) <= MAX_Q_HOMES
        or not isinstance(transaction_root, Path)
        or not isinstance(transaction_id, str)
        or not _TX_RE.fullmatch(transaction_id)
        or isinstance(old_generation, bool)
        or not isinstance(old_generation, int)
        or old_generation < 0
        or isinstance(new_generation, bool)
        or not isinstance(new_generation, int)
        or new_generation < 0
        or old_generation == new_generation
        or not callable(registry_cas)
    ):
        _fail("invalid_request")
    result: tuple[_HomeUpdate, ...] = updates
    first = result[0]
    if isinstance(first, GeminiCommonUpdate):
        if len(result) != 1 or not isinstance(first.expected_provider_directory, os.stat_result):
            _fail("invalid_request")
        update_type = GeminiCommonUpdate
        home_id_re = _GEMINI_HOME_ID_RE
        specs = _gemini_specs(first.class_name)
    elif isinstance(first, CodexCommonUpdate):
        if not all(type(update) is CodexCommonUpdate and isinstance(update.home_id, str) and update.class_name == first.class_name for update in result):
            _fail("invalid_request")
        update_type = CodexCommonUpdate
        home_id_re = _CODEX_COMMON_HOME_ID_RE
        specs = _codex_common_specs(tuple(update.home_id for update in result), first.class_name, "invalid_request")
    elif isinstance(first, OllamaCommonUpdate):
        update_type = OllamaCommonUpdate
        home_id_re = _OLLAMA_HOME_ID_RE
        specs = _OLLAMA_SPECS
    else:
        update_type = QHomeUpdate
        home_id_re = _HOME_ID_RE
        specs = _SPECS
    requires_bound_source = update_type is not QHomeUpdate
    ids: set[str] = set()
    paths: set[Path] = set()
    for update in result:
        if (
            type(update) is not update_type
            or not home_id_re.fullmatch(update.home_id)
            or update.home_id in ids
            or not isinstance(update.home, Path)
        ):
            _fail("invalid_request")
        ids.add(update.home_id)
        if (requires_bound_source or update.home_id == "v1") and not isinstance(
            update.expected_home, os.stat_result
        ):
            _fail("invalid_request")
        if update.expected_source_digests or requires_bound_source or update.home_id == "v1":
            expected = dict(update.expected_source_digests)
            if (
                len(update.expected_source_digests) != len(specs)
                or set(expected) != {spec[0] for spec in specs}
                or any(
                    not isinstance(value, str) or not _DIGEST_RE.fullmatch(value)
                    for value in expected.values()
                )
            ):
                _fail("invalid_request")
        for _name, attribute, _mode, limit in specs:
            content = getattr(update, attribute)
            if not isinstance(content, bytes) or len(content) > limit:
                _fail("invalid_request")
        try:
            resolved = update.home.resolve(strict=True)
        except OSError:
            _fail("unsafe_home")
        if resolved in paths:
            _fail("invalid_request")
        paths.add(resolved)
    _directory(transaction_root, "unsafe_transaction_root")
    root = transaction_root.resolve(strict=True)
    if ("v1" in ids and ids != {"v1"}) or ("v1" in ids and update_type is QHomeUpdate) != allow_v1:
        _fail("invalid_request")
    if any(root == path or path in root.parents for path in paths):
        _fail("unsafe_transaction_root")
    return result


def _prepare(
    updates: tuple[_HomeUpdate, ...],
    transaction_root: Path,
    transaction_id: str,
    old_generation: int,
    new_generation: int,
    q_cache_retirement: dict[str, object] | None = None,
) -> tuple[Path, dict[str, object], dict[str, Path]]:
    homes: dict[str, Path] = {}
    identities: dict[str, _Identity] = {}
    snapshots: list[
        tuple[_HomeUpdate, tuple[str, str, int, int], _FileState | None, bytes | None]
    ] = []
    for update in updates:
        home_fd = _open_home(update.home)
        identity = _home_identity(os.fstat(home_fd))
        homes[update.home_id] = update.home
        try:
            if update.expected_home is not None and identity != _home_identity(
                update.expected_home
            ):
                _fail("home_drift")
            if isinstance(update, GeminiCommonUpdate):
                identity += _home_identity(update.expected_provider_directory)
            identities[update.home_id] = identity
            expected = dict(update.expected_source_digests)
            for item, spec in (
                (candidate, spec) for candidate, spec in _ordered((update,))
            ):
                name, _attribute, _mode, limit = spec
                with _leaf_parent(home_fd, name, identity) as (parent_fd, leaf):
                    old, data = _read_leaf(parent_fd, leaf, limit, missing_ok=True)
                if expected and (old is None or old.digest != expected[name]):
                    _fail("managed_drift")
                snapshots.append((item, spec, old, data))
        finally:
            os.close(home_fd)
    active = transaction_root / transaction_id
    migration = "codex-common" if isinstance(updates[0], CodexCommonUpdate) else _migration_name(updates[0].home_id)
    transaction = (
        transaction_root.parent / f".{migration}-prepare-{transaction_id}"
        if migration
        else active
    )
    if migration:
        _directory(transaction.parent, "unsafe_transaction_root")
    try:
        transaction.mkdir(mode=0o700)
        transaction.chmod(0o700)
        _fsync_dir(transaction.parent)
    except FileExistsError:
        _fail("transaction_exists")
    except OSError:
        _fail("transaction_prepare_failed")
    entries: list[dict[str, object]] = []
    try:
        lookup = {
            (item.home_id, spec[0]): (item, spec, old, data)
            for item, spec, old, data in snapshots
        }
        for index, (update, spec) in enumerate(_ordered(updates)):
            name, attribute, mode, _limit = spec
            _item, _spec, old, old_data = lookup[(update.home_id, name)]
            desired = getattr(update, attribute)
            stage = f"new-{index:02d}"
            _atomic_private(transaction / stage, desired)
            backup: str | None = None
            if old_data is not None:
                backup = f"old-{index:02d}"
                _atomic_private(transaction / backup, old_data)
            entries.append(
                {
                    "home_id": update.home_id,
                    "name": name,
                    "mode": mode,
                    "digest": _digest(desired),
                    "stage": stage,
                    "old": _state_doc(old),
                    "backup": backup,
                    "applied": False,
                    "installed": None,
                    "restored": None,
                }
            )
        journal: dict[str, object] = {
            "version": 3 if isinstance(updates[0], CodexCommonUpdate) else 2 if isinstance(updates[0], GeminiCommonUpdate) else 1,
            "transaction_id": transaction_id,
            "old_generation": old_generation,
            "new_generation": new_generation,
            "phase": "prepared",
            "homes": [
                {"home_id": key, "identity": list(value)}
                for key, value in identities.items()
            ],
            "entries": entries,
        }
        if q_cache_retirement is not None:
            journal.update(version=4, q_cache_retirement=q_cache_retirement)
        _store_journal(transaction, journal)
        prepared = _parse_journal(transaction, transaction_id)
        if migration:
            _move_inplace_journal(transaction, active)
        return active, prepared, homes
    except Exception:
        _cleanup_partial(transaction, entries)
        raise


def _parse_journal(transaction: Path, transaction_id: str) -> dict[str, object]:
    try:
        raw = json.loads(
            _read_private(
                transaction / "journal.json", MAX_JOURNAL_BYTES, "invalid_journal"
            )
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("invalid_journal")
    root_fields = {
        "version",
        "transaction_id",
        "old_generation",
        "new_generation",
        "phase",
        "homes",
        "entries",
    }
    if isinstance(raw, dict) and raw.get("version") == 4:
        root_fields.add("q_cache_retirement")
    if (
        not isinstance(raw, dict)
        or set(raw) != root_fields
        or type(raw["version"]) is not int
        or raw["version"] not in {1, 2, 3, 4}
        or raw["transaction_id"] != transaction_id
    ):
        _fail("invalid_journal")
    if raw["phase"] not in _PHASES:
        _fail("invalid_journal")
    generations = (raw["old_generation"], raw["new_generation"])
    if (
        any(
            isinstance(value, bool) or not isinstance(value, int) or value < 0
            for value in generations
        )
        or generations[0] == generations[1]
    ):
        _fail("invalid_journal")
    homes_raw = raw["homes"]
    if not isinstance(homes_raw, list) or not 1 <= len(homes_raw) <= MAX_Q_HOMES:
        _fail("invalid_journal")
    gemini_common = raw["version"] == 2
    codex_common = raw["version"] in {3, 4}
    if gemini_common and len(homes_raw) != 1:
        _fail("invalid_journal")
    ids: list[str] = []
    for item in homes_raw:
        if not isinstance(item, dict) or set(item) != {"home_id", "identity"}:
            _fail("invalid_journal")
        home_id, identity = item["home_id"], item["identity"]
        if (
            not isinstance(home_id, str)
            or not (
                _GEMINI_HOME_ID_RE.fullmatch(home_id)
                if gemini_common
                else _CODEX_COMMON_HOME_ID_RE.fullmatch(home_id)
                if codex_common
                else (_HOME_ID_RE.fullmatch(home_id) or _OLLAMA_HOME_ID_RE.fullmatch(home_id))
            )
            or home_id in ids
            or not isinstance(identity, list)
            or len(identity) != (10 if gemini_common else 5)
            or any(
                isinstance(value, bool) or not isinstance(value, int) or value < 0
                for value in identity
            )
        ):
            _fail("invalid_journal")
        ids.append(home_id)
    if raw["version"] == 4:
        try:
            q_plan = validate_q_cache_retirement(raw["q_cache_retirement"], transaction_id)
        except QCacheRetirementError:
            _fail("invalid_journal")
        if q_plan["homes"] != {item["home_id"]: item["identity"] for item in homes_raw}:
            _fail("invalid_journal")
    if "v1" in ids and len(ids) != 1:
        _fail("invalid_journal")
    ollama_common = bool(_OLLAMA_HOME_ID_RE.fullmatch(ids[0]))
    if any(
        bool(_OLLAMA_HOME_ID_RE.fullmatch(home_id)) != ollama_common for home_id in ids
    ):
        _fail("invalid_journal")
    entries = raw["entries"]
    if gemini_common:
        if not isinstance(entries, list) or len(entries) != 3 or not isinstance(entries[1], dict):
            _fail("invalid_journal")
        class_name = entries[1].get("name")
        if not isinstance(class_name, str) or class_name not in _GEMINI_CLASS_SPECS:
            _fail("invalid_journal")
        specs = _gemini_specs(class_name)
    elif codex_common:
        class_index = 3 * len(ids)
        if not isinstance(entries, list) or len(entries) != 5 * len(ids) or not isinstance(entries[class_index], dict):
            _fail("invalid_journal")
        specs = _codex_common_specs(tuple(ids), entries[class_index].get("name"), "invalid_journal")
    else:
        specs = _OLLAMA_SPECS if ollama_common else _SPECS
    fields = {
        "home_id",
        "name",
        "mode",
        "digest",
        "stage",
        "old",
        "backup",
        "applied",
        "installed",
        "restored",
    }
    expected = [(home_id, spec[0]) for spec in specs for home_id in ids]
    if not isinstance(entries, list) or len(entries) != len(expected):
        _fail("invalid_journal")
    for index, (entry, coordinate) in enumerate(zip(entries, expected)):
        if (
            not isinstance(entry, dict)
            or set(entry) != fields
            or (entry["home_id"], entry["name"]) != coordinate
        ):
            _fail("invalid_journal")
        spec = _SPEC_BY_NAME[coordinate[1]]
        if (
            entry["mode"] != spec[2]
            or not isinstance(entry["digest"], str)
            or not _DIGEST_RE.fullmatch(entry["digest"])
            or entry["stage"] != f"new-{index:02d}"
            or not isinstance(entry["applied"], bool)
        ):
            _fail("invalid_journal")
        old = _parse_state(entry["old"])
        if (gemini_common or codex_common) and old is None:
            _fail("invalid_journal")
        if entry["backup"] != (None if old is None else f"old-{index:02d}"):
            _fail("invalid_journal")
        installed, restored = (
            _parse_state(entry["installed"]),
            _parse_state(entry["restored"]),
        )
        if (entry["applied"] and installed is None) or (
            not entry["applied"] and installed is not None
        ):
            _fail("invalid_journal")
        if installed is not None and (
            installed.mode != entry["mode"] or installed.digest != entry["digest"]
        ):
            _fail("invalid_journal")
        if restored is not None and (old is None or not _same_payload(restored, old)):
            _fail("invalid_journal")
        entry["old"], entry["installed"], entry["restored"] = old, installed, restored
    return raw


def _identities(
    journal: dict[str, object],
) -> dict[str, _Identity]:
    result: dict[str, _Identity] = {}
    for item in journal["homes"]:  # type: ignore[union-attr]
        result[item["home_id"]] = tuple(item["identity"])
    return result


def _entry_names(journal: dict[str, object]) -> set[str]:
    names = {"journal.json"}
    for entry in journal["entries"]:  # type: ignore[union-attr]
        names.add(entry["stage"])
        if entry["backup"] is not None:
            names.add(entry["backup"])
    return names


def _scan_transaction(transaction: Path, journal: dict[str, object]) -> list[str]:
    expected = _entry_names(journal)
    temps: list[str] = []
    try:
        children = list(transaction.iterdir())
    except OSError:
        _fail("invalid_journal")
    for child in children:
        if child.name in expected:
            continue
        if not _TEMP_RE.fullmatch(child.name):
            _fail("transaction_contains_foreign_entry")
        try:
            current = child.lstat()
        except OSError:
            _fail("transaction_contains_foreign_entry")
        if (
            not stat.S_ISREG(current.st_mode)
            or current.st_uid != os.geteuid()
            or current.st_nlink != 1
            or stat.S_IMODE(current.st_mode) != 0o600
        ):
            _fail("transaction_contains_foreign_entry")
        temps.append(child.name)
    return temps


def _cleanup_partial(transaction: Path, entries: list[dict[str, object]]) -> None:
    allowed = {
        value
        for entry in entries
        for key in ("stage", "backup")
        if isinstance((value := entry.get(key)), str)
    }
    try:
        for child in transaction.iterdir():
            if child.name not in allowed and not _TEMP_RE.fullmatch(child.name):
                _fail("transaction_contains_foreign_entry")
        for child in list(transaction.iterdir()):
            child.unlink()
        transaction.rmdir()
        _fsync_dir(transaction.parent)
    except InplaceError:
        raise
    except OSError:
        _fail("transaction_cleanup_failed")


def _cleanup(transaction: Path, journal: dict[str, object]) -> None:
    temps = _scan_transaction(transaction, journal)
    names = (_entry_names(journal) - {"journal.json"}) | set(temps)
    try:
        migration = (
            "codex-common" if journal["version"] in {3, 4}
            else _migration_name(next(iter(_identities(journal))))
        )
        if migration:
            retired = transaction.parent.parent / f".{migration}-retired-{transaction.name}"
            _move_inplace_journal(transaction, retired)
            transaction = retired
        for name in names:
            (transaction / name).unlink(missing_ok=True)
        (transaction / "journal.json").unlink()
        _fsync_dir(transaction)
        transaction.rmdir()
        _fsync_dir(transaction.parent)
    except OSError:
        _fail("transaction_cleanup_failed")


def _move_inplace_journal(source: Path, target: Path) -> None:
    expected = _home_identity(_directory(source, "invalid_journal"))
    with ExitStack() as stack:
        parents = []
        for parent in (source.parent, target.parent):
            pinned = _directory(parent, "unsafe_transaction_root")
            parents.append(_open_home(parent, _home_identity(pinned)))
            stack.callback(os.close, parents[-1])
        source_fd, target_fd = parents
        if (
            _home_identity(
                os.stat(source.name, dir_fd=source_fd, follow_symlinks=False)
            )
            != expected
        ):
            _fail("invalid_journal")
        try:
            LocalFleetHomeV2Filesystem().rename_noreplace_between_at(
                source_fd, source.name, target_fd, target.name
            )
        except FleetHomeV2CutoverError as exc:
            if str(exc) == "fleet_home_v2_cutover_collision":
                _fail("transaction_exists")
            _fail("transaction_move_failed")
        if (
            _home_identity(
                os.stat(target.name, dir_fd=target_fd, follow_symlinks=False)
            )
            != expected
        ):
            _fail("invalid_journal")
        os.fsync(target_fd)
        os.fsync(source_fd)


def _load_aux(transaction: Path, name: str, limit: int, digest: str) -> bytes:
    data = _read_private(transaction / name, limit, "invalid_journal")
    if _digest(data) != digest:
        _fail("invalid_journal")
    return data


def _paths_for_recovery(
    homes: Mapping[str, Path],
    transaction_root: Path,
    identities: dict[str, _Identity],
) -> dict[str, Path]:
    if not isinstance(homes, Mapping) or set(homes) != set(identities):
        _fail("invalid_request")
    result: dict[str, Path] = {}
    resolved: set[Path] = set()
    root = transaction_root.resolve(strict=True)
    for home_id, identity in identities.items():
        path = homes[home_id]
        if not isinstance(path, Path):
            _fail("invalid_request")
        descriptor = _open_home(path, identity[:5])
        try:
            if len(identity) == 10:
                with _leaf_parent(descriptor, _GEMINI_COMMON_SPEC[0], identity):
                    pass
        finally:
            os.close(descriptor)
        location = path.resolve(strict=True)
        if location in resolved:
            _fail("invalid_request")
        if root == location or location in root.parents:
            _fail("unsafe_transaction_root")
        resolved.add(location)
        result[home_id] = path
    _directory(transaction_root, "unsafe_transaction_root")
    return result


@contextmanager
def _open_leaf(home: Path, name: str, identity: _Identity) -> Iterator[tuple[int, str]]:
    descriptor = _open_home(home, identity[:5])
    try:
        with _leaf_parent(descriptor, name, identity) as leaf:
            yield leaf
    finally:
        os.close(descriptor)


def _current(
    homes: Mapping[str, Path],
    identities: Mapping[str, _Identity],
    entry: dict[str, object],
) -> _FileState | None:
    name = entry["name"]
    home_id = entry["home_id"]
    spec = _SPEC_BY_NAME[name]
    with _open_leaf(homes[home_id], name, identities[home_id]) as (descriptor, leaf):
        state, _ = _read_leaf(descriptor, leaf, spec[3], missing_ok=True)
        return state


def _materialize(
    homes: Mapping[str, Path],
    identities: Mapping[str, _Identity],
    transaction: Path,
    journal: dict[str, object],
    fault: FaultHook | None,
) -> None:
    journal["phase"] = "materializing"
    _store_journal(transaction, journal)
    for entry in journal["entries"]:  # type: ignore[union-attr]
        name, home_id = entry["name"], entry["home_id"]
        spec = _SPEC_BY_NAME[name]
        current = _current(homes, identities, entry)
        if not _same(current, entry["old"]):
            _fail("managed_drift")
        desired = _load_aux(transaction, entry["stage"], spec[3], entry["digest"])
        if (
            (journal["version"] in {3, 4} or (name == "config.toml" and _OLLAMA_HOME_ID_RE.fullmatch(home_id)))
            and current is not None
            and current.mode == entry["mode"]
            and current.digest == entry["digest"]
        ):
            installed = current
        else:
            with _open_leaf(homes[home_id], name, identities[home_id]) as (descriptor, leaf):
                _replace_leaf(descriptor, leaf, current, desired, entry["mode"], spec[3])
                installed, _ = _read_leaf(descriptor, leaf, spec[3], missing_ok=False)
        entry["applied"], entry["installed"] = True, installed
        _store_journal(transaction, journal)
        if fault is not None:
            fault(f"after:{home_id}:{name}")
    journal["phase"] = "materialized"
    _store_journal(transaction, journal)


def _bound_unchanged_leaf(journal: Mapping[str, object], entry: Mapping[str, object]) -> bool:
    old = entry["old"]
    return (
        journal["version"] in {3, 4}
        and isinstance(old, _FileState)
        and old.mode == entry["mode"]
        and old.digest == entry["digest"]
    )


def _rollback(
    homes: Mapping[str, Path],
    identities: Mapping[str, _Identity],
    transaction: Path,
    journal: dict[str, object],
    *,
    strict: bool,
) -> None:
    journal["phase"] = "rolling_back"
    _store_journal(transaction, journal)
    for entry in reversed(journal["entries"]):  # type: ignore[union-attr]
        name, home_id = entry["name"], entry["home_id"]
        spec, old = _SPEC_BY_NAME[name], entry["old"]
        current = _current(homes, identities, entry)
        if _bound_unchanged_leaf(journal, entry) and not _same(current, old):
            _fail("rollback_diverged")
        if _same(current, old) or _same(current, entry["restored"]):
            continue
        if _same_payload(current, old):
            entry["restored"] = current
            _store_journal(transaction, journal)
            continue
        installed = entry["installed"]
        if strict:
            allowed = entry["applied"] and _same(current, installed)
        else:
            allowed = (
                _same(current, installed)
                if entry["applied"]
                else (
                    current is not None
                    and current.mode == entry["mode"]
                    and current.digest == entry["digest"]
                )
            )
        if not allowed or current is None:
            _fail("rollback_diverged")
        with _open_leaf(homes[home_id], name, identities[home_id]) as (descriptor, leaf):
            if old is None:
                _unlink_leaf(descriptor, leaf, current, spec[3])
                restored = None
            else:
                backup = _load_aux(transaction, entry["backup"], spec[3], old.digest)
                _replace_leaf(descriptor, leaf, current, backup, old.mode, spec[3])
                restored, _ = _read_leaf(descriptor, leaf, spec[3], missing_ok=False)
        entry["restored"] = restored
        _store_journal(transaction, journal)
    for entry in journal["entries"]:  # type: ignore[union-attr]
        current = _current(homes, identities, entry)
        matches = _same if _bound_unchanged_leaf(journal, entry) else _same_payload
        if not matches(current, entry["old"]):
            _fail("rollback_diverged")


def _roll_forward(
    homes: Mapping[str, Path],
    identities: Mapping[str, _Identity],
    transaction: Path,
    journal: dict[str, object],
) -> None:
    journal["phase"] = "rolling_forward"
    _store_journal(transaction, journal)
    for entry in journal["entries"]:  # type: ignore[union-attr]
        name, home_id = entry["name"], entry["home_id"]
        spec = _SPEC_BY_NAME[name]
        current = _current(homes, identities, entry)
        if _bound_unchanged_leaf(journal, entry) and not _same(current, entry["old"]):
            _fail("roll_forward_diverged")
        if (
            current is not None
            and current.mode == entry["mode"]
            and current.digest == entry["digest"]
        ):
            entry["applied"], entry["installed"] = True, current
            _store_journal(transaction, journal)
            continue
        if not (_same(current, entry["old"]) or _same(current, entry["restored"])):
            _fail("roll_forward_diverged")
        desired = _load_aux(transaction, entry["stage"], spec[3], entry["digest"])
        with _open_leaf(homes[home_id], name, identities[home_id]) as (descriptor, leaf):
            _replace_leaf(descriptor, leaf, current, desired, entry["mode"], spec[3])
            installed, _ = _read_leaf(descriptor, leaf, spec[3], missing_ok=False)
        entry["applied"], entry["installed"] = True, installed
        _store_journal(transaction, journal)
    for entry in journal["entries"]:  # type: ignore[union-attr]
        current = _current(homes, identities, entry)
        if (
            current is None
            or current.mode != entry["mode"]
            or current.digest != entry["digest"]
            or (_bound_unchanged_leaf(journal, entry) and not _same(current, entry["old"]))
        ):
            _fail("roll_forward_diverged")


def _reconcile_q_cache(
    journal: Mapping[str, object],
    homes: Mapping[str, Path],
    archive_root: Path | None,
    verify_references: Callable[[set[tuple[int, int]]], None] | None,
    *,
    archived: bool,
    fault: FaultHook | None = None,
    move_allowed: bool = True,
    preflight_only: bool = False,
) -> None:
    if journal["version"] != 4:
        return
    if not isinstance(archive_root, Path) or not callable(verify_references):
        _fail("invalid_request")
    # Include the exact old wrappers in the move-time census. New direct
    # wrappers consult this WAL, but a legacy shell might still hold the old
    # script FD after its name was replaced.
    old_wrappers = {
        (entry["old"].dev, entry["old"].ino)
        for entry in journal["entries"] if entry["name"] == "codex"
    }
    try:
        reconcile_q_cache_retirement(
            archive_root, homes, journal["q_cache_retirement"],
            archived=archived, verify_references=lambda identities: verify_references(identities | old_wrappers),
            move_allowed=move_allowed, preflight_only=preflight_only,
            fault=(lambda index: fault(f"q_cache_moved:{index}")) if fault is not None else None,
        )
    except Exception:
        _fail("q_cache_retirement_binding_invalid")


def apply_series_update(
    updates: tuple[_HomeUpdate, ...],
    *,
    transaction_root: Path,
    transaction_id: str,
    old_generation: int,
    new_generation: int,
    registry_cas: RegistryCAS,
    _fault: FaultHook | None = None,
    _allow_v1: bool = False,
    _q_archive_root: Path | None = None,
    _q_archive_plan: dict[str, object] | None = None,
    _q_verify_references: Callable[[set[tuple[int, int]]], None] | None = None,
) -> int:
    """Update designated Codex homes in place and invoke registry CAS once."""

    try:
        updates = _validate_apply(
            updates,
            transaction_root,
            transaction_id,
            old_generation,
            new_generation,
            registry_cas,
            _allow_v1,
        )
        if _q_archive_plan is not None:
            if (
                not isinstance(_q_archive_root, Path)
                or not callable(_q_verify_references)
                or {item.home_id for item in updates} != {"q1", "q2", "q3"}
                or not all(isinstance(item, CodexCommonUpdate) for item in updates)
            ):
                _fail("invalid_request")
            try:
                q_plan = prepare_q_archive(
                    _q_archive_root,
                    validate_q_cache_retirement(_q_archive_plan, transaction_id, prepared=False),
                )
            except QCacheRetirementError:
                _fail("q_cache_retirement_binding_invalid")
        elif _q_archive_root is not None or _q_verify_references is not None:
            _fail("invalid_request")
        else:
            q_plan = None
        transaction, journal, homes = _prepare(
            updates, transaction_root, transaction_id, old_generation, new_generation, q_plan
        )
        identities = _identities(journal)

        def reconcile_q(archived: bool, fault: FaultHook | None = None, *, move_allowed: bool = True) -> None:
            _reconcile_q_cache(
                journal, homes, _q_archive_root, _q_verify_references,
                archived=archived, fault=fault, move_allowed=move_allowed,
            )

        try:
            if _fault is not None:
                _fault("prepared")
            for entry in journal["entries"]:  # type: ignore[union-attr]
                if not _same(_current(homes, identities, entry), entry["old"]):
                    _fail("managed_drift")
            # Install the direct-entry fence before the first cache can move.
            _materialize(homes, identities, transaction, journal, _fault)
            reconcile_q(True, _fault)
            if _fault is not None:
                _fault("before_cas")
            reconcile_q(True, move_allowed=False)
            if journal["version"] in {2, 3, 4}:
                for entry in journal["entries"]:  # type: ignore[union-attr]
                    if not _same(_current(homes, identities, entry), entry["installed"]):
                        _fail("managed_drift")
        except Exception as error:
            materializing_bound = journal["version"] in {2, 3, 4} and journal["phase"] != "prepared"
            if q_plan is not None or materializing_bound or any(entry["applied"] for entry in journal["entries"]):  # type: ignore[union-attr]
                try:
                    # A directory binding can fail after atomic replace, before recording install.
                    reconcile_q(False)
                    _rollback(homes, identities, transaction, journal, strict=not materializing_bound)
                    _cleanup(transaction, journal)
                except InplaceError:
                    raise InplaceError("rollback_diverged") from None
            else:
                _cleanup(transaction, journal)
            if isinstance(error, InplaceError):
                raise error
            raise InplaceError("materialization_failed") from None
        try:
            committed = registry_cas(old_generation, new_generation)
        except Exception:
            raise InplaceError("registry_cas_uncertain") from None
        if committed is not True:
            try:
                reconcile_q(False)
                _rollback(homes, identities, transaction, journal, strict=True)
                _cleanup(transaction, journal)
            except InplaceError:
                raise InplaceError("rollback_diverged") from None
            _fail("registry_conflict")
        journal["phase"] = "committed"
        _store_journal(transaction, journal)
        if _fault is not None:
            _fault("after_cas")
        _roll_forward(homes, identities, transaction, journal)
        reconcile_q(True, move_allowed=False)
        _cleanup(transaction, journal)
        return new_generation
    except InplaceError:
        raise
    except Exception:
        raise InplaceError("update_failed") from None


def _pending_home_ids(transaction_root: Path, transaction_id: str) -> frozenset[str]:
    if not _TX_RE.fullmatch(transaction_id):
        _fail("invalid_request")
    _directory(transaction_root, "unsafe_transaction_root")
    transaction = transaction_root / transaction_id
    _directory(transaction, "invalid_journal")
    return frozenset(_identities(_parse_journal(transaction, transaction_id)))


def _pending_q_archive(transaction_root: Path, transaction_id: str) -> bool:
    if not _TX_RE.fullmatch(transaction_id):
        _fail("invalid_request")
    _directory(transaction_root, "unsafe_transaction_root")
    transaction = transaction_root / transaction_id
    _directory(transaction, "invalid_journal")
    return _parse_journal(transaction, transaction_id)["version"] == 4


def recover_series_update(
    homes: Mapping[str, Path],
    *,
    transaction_root: Path,
    transaction_id: str,
    authoritative_generation: int,
    _allow_v1: bool = False,
    _authoritative_model: str | None = None,
    _verify_ollama_common: Callable[[bool], None] | None = None,
    _verify_gemini_common: Callable[[bool], None] | None = None,
    _verify_codex_common: Callable[[bool], None] | None = None,
    _q_archive_root: Path | None = None,
    _q_verify_references: Callable[[set[tuple[int, int]]], None] | None = None,
) -> int:
    """Recover a retained in-place update from the authoritative generation."""

    try:
        if (
            not isinstance(transaction_root, Path)
            or not isinstance(transaction_id, str)
            or not _TX_RE.fullmatch(transaction_id)
            or isinstance(authoritative_generation, bool)
            or not isinstance(authoritative_generation, int)
            or authoritative_generation < 0
        ):
            _fail("invalid_request")
        _directory(transaction_root, "unsafe_transaction_root")
        transaction = transaction_root / transaction_id
        _directory(transaction, "invalid_journal")
        journal = _parse_journal(transaction, transaction_id)
        q_retirement = journal["version"] == 4
        if q_retirement and (
            not isinstance(_q_archive_root, Path) or not callable(_q_verify_references)
        ):
            _fail("invalid_request")
        if (journal["version"] == 2) != callable(_verify_gemini_common):
            _fail("invalid_request")
        if (journal["version"] in {3, 4}) != callable(_verify_codex_common):
            _fail("invalid_request")
        if (journal["version"] == 1 and "v1" in _identities(journal)) != _allow_v1:
            _fail("invalid_request")
        if (
            (journal["version"] == 1 and any(_OLLAMA_HOME_ID_RE.fullmatch(home_id) for home_id in _identities(journal)))
            != callable(_verify_ollama_common)
        ):
            _fail("invalid_request")
        if not _allow_v1 and authoritative_generation not in {
            journal["old_generation"],
            journal["new_generation"],
        }:
            _fail("generation_ambiguous")
        direction = authoritative_generation
        identities = _identities(journal)
        paths = _paths_for_recovery(homes, transaction_root, identities)
        _scan_transaction(transaction, journal)
        for entry in journal["entries"]:  # type: ignore[union-attr]
            spec = _SPEC_BY_NAME[entry["name"]]
            desired = _load_aux(transaction, entry["stage"], spec[3], entry["digest"])
            previous = None
            if entry["old"] is not None:
                previous = _load_aux(
                    transaction, entry["backup"], spec[3], entry["old"].digest
                )
            if _allow_v1 and spec[0] == ".codex-fleet-agent.json":
                if previous is None or not isinstance(_authoritative_model, str):
                    _fail("generation_ambiguous")
                old_model = json.loads(previous).get("model")
                new_model = json.loads(desired).get("model")
                if old_model == new_model:
                    _fail("invalid_journal")
                if _authoritative_model == old_model:
                    direction = journal["old_generation"]
                elif _authoritative_model == new_model:
                    direction = journal["new_generation"]
                else:
                    _fail("generation_ambiguous")
                if authoritative_generation < direction:
                    _fail("generation_ambiguous")
        _reconcile_q_cache(
            journal, paths, _q_archive_root, _q_verify_references,
            archived=direction == journal["new_generation"],
            preflight_only=True,
        )
        if direction == journal["old_generation"]:
            if journal["phase"] == "committed":
                _fail("recovery_diverged")
            # Leave the direct guard installed until all legacy caches have
            # been returned. Old wrapper bytes can be restored only last.
            _reconcile_q_cache(journal, paths, _q_archive_root, _q_verify_references, archived=False)
            _rollback(paths, identities, transaction, journal, strict=False)
        else:
            _roll_forward(paths, identities, transaction, journal)
            _reconcile_q_cache(journal, paths, _q_archive_root, _q_verify_references, archived=True)
        verifier = _verify_codex_common if journal["version"] in {3, 4} else _verify_gemini_common if journal["version"] == 2 else _verify_ollama_common
        if verifier is not None:
            verifier(direction == journal["new_generation"])
        _cleanup(transaction, journal)
        return authoritative_generation
    except InplaceError:
        raise
    except Exception:
        raise InplaceError("recovery_failed") from None
