"""One fixed Q cache relocation for the Fleet Common write-ahead journal."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from the_hive.fleet_home_v2_cutover import (
    FleetHomeV2CutoverError,
    LocalFleetHomeV2Filesystem,
)


_HOMES = ("q1", "q2", "q3")
_LEAVES = ("plugins", "skills/.portable")
_FS = LocalFleetHomeV2Filesystem()
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_RECEIPT = "receipt.json"
_MAX_ITEMS = 1024
_MAX_BYTES = 64 * 1024 * 1024
_TX_RE = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


class QCacheRetirementError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("q_cache_retirement_binding_invalid")


def _check(condition: bool) -> None:
    if not condition:
        raise QCacheRetirementError()


def _data(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _stat_key(value: os.stat_result) -> list[int]:
    return [value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid]


def _metadata(value: os.stat_result) -> tuple[int, ...]:
    return (
        *_stat_key(value),
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_nlink,
        value.st_size,
    )


def _lookup(parent: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _opened_directory(fd: int, modes: set[int] = frozenset({0o700})) -> os.stat_result:
    st = os.fstat(fd)
    _check(
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == os.geteuid()
        and stat.S_IMODE(st.st_mode) in modes
    )
    return st


def _root(stack: ExitStack, path: Path) -> int:
    _check(path.is_absolute() and path.resolve(strict=True) == path)
    fd = os.open(path, _DIR)
    stack.callback(os.close, fd)
    _check(_stat_key(_opened_directory(fd)) == _stat_key(path.lstat()))
    return fd


def _source_parent(
    stack: ExitStack, home: Path, relative: str, expected_home: list[int]
) -> tuple[int, str]:
    fd = _root(stack, home)
    _check(_stat_key(os.fstat(fd)) == expected_home)
    if relative == "plugins":
        return fd, "plugins"
    skills = os.open("skills", _DIR, dir_fd=fd)
    stack.callback(os.close, skills)
    st = _lookup(fd, "skills")
    _check(
        st is not None
        and _stat_key(_opened_directory(skills)) == _stat_key(st)
        and _FS.mount_id(skills) == _FS.mount_id(fd)
    )
    return skills, ".portable"


def _manifest(
    parent: int, name: str, *, observer_ids: set[tuple[int, int]] | None = None
) -> tuple[list[int], str]:
    initial = _lookup(parent, name)
    _check(initial is not None)
    root = os.open(name, _DIR, dir_fd=parent)
    mount = _FS.mount_id(parent)
    count, total = 0, 0
    rows: dict[str, list[Any]] = {}
    observed: dict[str, tuple[int, ...]] = {}

    def walk(fd: int, path: str, depth: int, before: os.stat_result) -> None:
        nonlocal count, total
        count += 1
        _check(depth <= 12 and count <= _MAX_ITEMS and path not in observed)
        folder = stat.S_ISDIR(before.st_mode)
        mode = stat.S_IMODE(before.st_mode)
        _check(
            before.st_uid == os.geteuid()
            and before.st_dev == initial.st_dev
            and mode in ({0o700, 0o755} if folder else {0o600, 0o644, 0o700, 0o755})
            and _FS.mount_id(fd) == mount
            and _metadata(os.fstat(fd)) == _metadata(before)
        )
        xattrs = os.listxattr(fd)
        _check(len(xattrs) <= 64)
        attrs = {key: os.getxattr(fd, key).hex() for key in xattrs}
        content = None
        if folder:
            with os.scandir(fd) as entries:
                for entry in entries:
                    info = entry.stat(follow_symlinks=False)
                    child_is_directory = stat.S_ISDIR(info.st_mode)
                    _check(
                        child_is_directory
                        or stat.S_ISREG(info.st_mode)
                        and info.st_nlink == 1
                    )
                    child = os.open(
                        entry.name, _DIR if child_is_directory else _FILE, dir_fd=fd
                    )
                    try:
                        if not child_is_directory:
                            total += info.st_size
                            _check(total <= _MAX_BYTES)
                        walk(
                            child,
                            f"{path}/{entry.name}" if path else entry.name,
                            depth + 1,
                            info,
                        )
                        again = _lookup(fd, entry.name)
                        _check(
                            again is not None and _metadata(again) == _metadata(info)
                        )
                    finally:
                        os.close(child)
        else:
            digest = hashlib.sha256()
            for offset in range(0, before.st_size, 1024 * 1024):
                size = min(before.st_size - offset, 1024 * 1024)
                block = os.pread(fd, size, offset)
                _check(len(block) == size)
                digest.update(block)
            content = digest.hexdigest()
        _check(_metadata(os.fstat(fd)) == _metadata(before))
        observed[path] = _metadata(before)
        rows[path] = [
            "dir" if folder else "file",
            mode,
            before.st_uid,
            before.st_gid,
            before.st_ino,
            before.st_mtime_ns,
            attrs,
            content,
        ]

    try:
        walk(root, "", 0, initial)
        # Re-read by bound parents before returning. Do not retain open cache
        # descriptors while the external reference observer is called.
        for path, expected in observed.items():
            if not path:
                continue
            parts = path.split("/")
            with ExitStack() as stack:
                fd = root
                for index, part in enumerate(parts[:-1]):
                    fd = os.open(part, _DIR, dir_fd=fd)
                    stack.callback(os.close, fd)
                    _check(
                        _metadata(os.fstat(fd))
                        == observed["/".join(parts[: index + 1])]
                        and _FS.mount_id(fd) == mount
                    )
                observed_leaf = _lookup(fd, parts[-1])
                _check(
                    observed_leaf is not None and _metadata(observed_leaf) == expected
                )
        after = _lookup(parent, name)
        _check(after is not None and _metadata(after) == _metadata(initial))
        if observer_ids is not None:
            observer_ids.update((item[0], item[1]) for item in observed.values())
        return _stat_key(initial), hashlib.sha256(_data(rows)).hexdigest()
    finally:
        os.close(root)


def _check_key(value: object, modes: set[int]) -> None:
    _check(
        type(value) is list
        and len(value) == 5
        and all(type(item) is int and item >= 0 for item in value)
    )
    _check(value[2] in {stat.S_IFDIR | mode for mode in modes} and value[1] > 0)


def validate_q_cache_retirement(
    data: object, transaction_id: str, *, prepared: bool = True
) -> dict[str, Any]:
    _check(
        type(data) is dict
        and set(data)
        == {
            "schema",
            "transaction_id",
            "archive_root",
            "homes",
            "skills_parents",
            "members",
        }
        | ({"archive_identity"} if prepared else set())
    )
    _check(
        type(data["schema"]) is int
        and data["schema"] == 1
        and _TX_RE.fullmatch(transaction_id) is not None
        and data["transaction_id"] == transaction_id
    )
    _check_key(data["archive_root"], {0o700})
    for group in ("homes", "skills_parents"):
        bindings = data[group]
        _check(type(bindings) is dict and set(bindings) == set(_HOMES))
        for key in bindings.values():
            _check_key(key, {0o700})
            _check(key[0] == data["archive_root"][0])
    _check(type(data["members"]) is list and len(data["members"]) == 6)
    if prepared:
        _check_key(data["archive_identity"], {0o700})
        _check(data["archive_identity"][0] == data["archive_root"][0])
    for item in data["members"]:
        _check(type(item) is dict and set(item) == {"identity", "sha256"})
        _check_key(item["identity"], {0o700, 0o755})
        _check(
            type(item["sha256"]) is str
            and _DIGEST_RE.fullmatch(item["sha256"]) is not None
        )
    ids = {tuple(item["identity"][:2]) for item in data["members"]}
    _check(
        len(ids) == 6
        and all(
            item["identity"][0] == data["archive_root"][0] for item in data["members"]
        )
    )
    return data


def bind_q_cache_retirement(
    archive_root: Path, homes: Mapping[str, Path], transaction_id: str
) -> dict[str, Any]:
    _check(_TX_RE.fullmatch(transaction_id) is not None and set(homes) == set(_HOMES))
    try:
        with ExitStack() as stack:
            archive_fd = _root(stack, archive_root)
            offsets, home_ids, skills_ids = [], {}, {}
            for id_ in _HOMES:
                home = homes[id_]
                _check(home.name == id_)
                with ExitStack() as active:
                    home_fd = _root(active, home)
                    home_ids[id_] = _stat_key(os.fstat(home_fd))
                for relative in _LEAVES:
                    with ExitStack() as active:
                        parent, leaf = _source_parent(
                            active, home, relative, home_ids[id_]
                        )
                        if relative == "skills/.portable":
                            skills_ids[id_] = _stat_key(os.fstat(parent))
                        _check(_FS.mount_id(parent) == _FS.mount_id(archive_fd))
                        identity, digest = _manifest(parent, leaf)
                    offsets.append({"identity": identity, "sha256": digest})
            plan = {
                "schema": 1,
                "transaction_id": transaction_id,
                "archive_root": _stat_key(os.fstat(archive_fd)),
                "homes": home_ids,
                "skills_parents": skills_ids,
                "members": offsets,
            }
            return validate_q_cache_retirement(plan, transaction_id, prepared=False)
    except (OSError, FleetHomeV2CutoverError) as exc:
        raise QCacheRetirementError() from exc


def _archive_name(plan: Mapping[str, Any]) -> str:
    return f"q-legacy-cache-{plan['transaction_id']}"


def prepare_q_archive(archive_root: Path, plan: dict[str, Any]) -> dict[str, Any]:
    validate_q_cache_retirement(plan, plan["transaction_id"], prepared=False)
    try:
        with ExitStack() as stack:
            parent = _root(stack, archive_root)
            _check(_stat_key(os.fstat(parent)) == plan["archive_root"])
            name = _archive_name(plan)
            os.mkdir(name, 0o700, dir_fd=parent)
            directory = os.open(name, _DIR, dir_fd=parent)
            stack.callback(os.close, directory)
            plan = {**plan, "archive_identity": _stat_key(_opened_directory(directory))}
            validate_q_cache_retirement(plan, plan["transaction_id"])
            receipt = os.open(
                _RECEIPT,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory,
            )
            with os.fdopen(receipt, "wb") as handle:
                handle.write(_data(plan))
                handle.flush()
                os.fsync(handle.fileno())
            os.fsync(directory)
            os.fsync(parent)
            return plan
    except (OSError, FleetHomeV2CutoverError) as exc:
        raise QCacheRetirementError() from exc


def reconcile_q_cache_retirement(
    archive_root: Path,
    homes: Mapping[str, Path],
    plan: dict[str, Any],
    *,
    archived: bool,
    verify_references: Callable[[set[tuple[int, int]]], None],
    fault: Callable[[int], None] | None = None,
    move_allowed: bool = True,
    preflight_only: bool = False,
) -> None:
    """Reconcile six exact source inodes to one side of the Fleet decision."""

    validate_q_cache_retirement(plan, plan["transaction_id"])
    _check(set(homes) == set(_HOMES))
    try:
        with ExitStack() as stack:
            root_fd = _root(stack, archive_root)
            _check(_stat_key(os.fstat(root_fd)) == plan["archive_root"])
            target_name = _archive_name(plan)
            target = os.open(target_name, _DIR, dir_fd=root_fd)
            stack.callback(os.close, target)
            target_id = _stat_key(_opened_directory(target))
            _check(target_id == plan["archive_identity"])
            receipt = os.open(_RECEIPT, _FILE, dir_fd=target)
            with os.fdopen(receipt, "rb") as handle:
                st = os.fstat(handle.fileno())
                _check(
                    stat.S_ISREG(st.st_mode)
                    and st.st_nlink == 1
                    and st.st_uid == os.geteuid()
                    and stat.S_IMODE(st.st_mode) == 0o600
                )
                expected = _data(plan)
                _check(handle.read(len(expected) + 1) == expected)
            coords = [(id_, rel) for id_ in _HOMES for rel in _LEAVES]

            def reconcile_one(
                position: int, id_: str, rel: str, *, move: bool, final: bool
            ) -> None:
                home = homes[id_]
                _check(
                    home.name == id_ and _stat_key(home.lstat()) == plan["homes"][id_]
                )
                with ExitStack() as active:
                    parent, name = _source_parent(active, home, rel, plan["homes"][id_])
                    parent_id = plan[
                        "skills_parents" if rel == "skills/.portable" else "homes"
                    ][id_]
                    _check(_stat_key(os.fstat(parent)) == parent_id)
                    _check(
                        _FS.mount_id(parent)
                        == _FS.mount_id(target)
                        == _FS.mount_id(root_fd)
                    )
                    slot = f"cache-{position}"
                    local, parked = _lookup(parent, name), _lookup(target, slot)
                    _check((local is None) != (parked is None))
                    from_fd, from_name = (
                        (parent, name) if local is not None else (target, slot)
                    )
                    to_fd, to_name = (target, slot) if archived else (parent, name)
                    expected_cache = plan["members"][position]
                    observer_ids = set() if move and from_fd != to_fd else None
                    _check(
                        _manifest(from_fd, from_name, observer_ids=observer_ids)
                        == (expected_cache["identity"], expected_cache["sha256"])
                    )
                    if final:
                        _check(from_fd == to_fd)
                        os.fsync(parent)
                        os.fsync(target)
                        _check(
                            _lookup(target, slot) is None
                            if not archived
                            else _lookup(parent, name) is None
                        )
                        _check(
                            _manifest(to_fd, to_name)
                            == (expected_cache["identity"], expected_cache["sha256"])
                        )
                        with ExitStack() as recheck:
                            current_parent, _ = _source_parent(
                                recheck, home, rel, plan["homes"][id_]
                            )
                            _check(_stat_key(os.fstat(current_parent)) == parent_id)
                    if observer_ids is not None:
                        verify_references(observer_ids)
                        with ExitStack() as recheck:
                            current_parent, _ = _source_parent(
                                recheck, home, rel, plan["homes"][id_]
                            )
                            _check(_stat_key(os.fstat(current_parent)) == parent_id)
                        _check(
                            _stat_key(home.lstat()) == plan["homes"][id_]
                            and _stat_key(archive_root.lstat()) == plan["archive_root"]
                        )
                        observed_target = _lookup(root_fd, target_name)
                        _check(
                            observed_target is not None
                            and _stat_key(observed_target) == target_id
                            and _lookup(to_fd, to_name) is None
                        )
                        _check(
                            _manifest(from_fd, from_name)
                            == (expected_cache["identity"], expected_cache["sha256"])
                        )
                        _FS.rename_noreplace_between_at(
                            from_fd, from_name, to_fd, to_name
                        )
                        os.fsync(from_fd)
                        os.fsync(to_fd)
                        _check(
                            _lookup(from_fd, from_name) is None
                            and _manifest(to_fd, to_name)
                            == (expected_cache["identity"], expected_cache["sha256"])
                        )
                        if fault is not None:
                            fault(position + 1)

            passes = (
                ((False, False), (True, False), (False, True))
                if move_allowed
                else ((False, True),)
            )
            if preflight_only:
                passes = ((False, False),)
            for move, final in passes:
                for position, (id_, rel) in enumerate(coords):
                    reconcile_one(position, id_, rel, move=move, final=final)
            observed_target = _lookup(root_fd, target_name)
            _check(
                _stat_key(archive_root.lstat()) == plan["archive_root"]
                and observed_target is not None
                and _stat_key(observed_target) == target_id
            )
    except (OSError, FleetHomeV2CutoverError) as exc:
        if isinstance(exc, InterruptedError):
            raise
        raise QCacheRetirementError() from exc
