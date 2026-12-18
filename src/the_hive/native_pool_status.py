"""Publish aggregate Pool-V2 data through the Native supervisor status."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
import stat

from the_hive.fleet_overview import FleetPoolCounts
from the_hive.fleet_registry import MAX_DOCUMENT_BYTES, MAX_GENERATION

STATUS_PREFIX = "Hive pool v2 "
UNAVAILABLE_STATUS = STATUS_PREFIX + "unavailable"
_INSTALL = Path("/usr/lib/the-hive-home-broker")
_STATE = Path("/var/lib/codex-master-home-broker")
_POINTER = _INSTALL / "current-v2"
_REGISTRY = _STATE / "registry.json"
_COUNTS = re.compile(r"[0-9]{1,19}(?: [0-9]{1,19}){4}", re.ASCII)
_RELEASE_POINTER = re.compile(r"generations/([0-9a-f]{64})", re.ASCII)


def decode_native_pool_status(status: str) -> tuple[int, FleetPoolCounts]:
    counters = status.removeprefix(STATUS_PREFIX)
    if not status.startswith(STATUS_PREFIX) or _COUNTS.fullmatch(counters) is None:
        raise ValueError("native_pool_status_unavailable")
    generation, accounts, enabled_accounts, principals, enabled_principals = map(
        int, counters.split()
    )
    if (
        generation > MAX_GENERATION
        or enabled_accounts > accounts
        or enabled_principals > principals
    ):
        raise ValueError("native_pool_status_unavailable")
    return generation, FleetPoolCounts(accounts, enabled_accounts, principals, enabled_principals)


def pool_source_stamp() -> tuple[tuple[int, ...], ...]:
    """Use inexpensive metadata only as a refresh hint."""
    paths = [_POINTER, _REGISTRY]
    if _POINTER.is_symlink():
        target = _RELEASE_POINTER.fullmatch(os.readlink(_POINTER))
        if target is not None:
            paths.extend((
                Path("/run") / f"the-hive-v1-regular-{target[1]}.json",
                _INSTALL / target[0] / "codex-master-control-release-v2.json",
                _STATE / ".hive-state.lock",
            ))
    stamp = []
    for path in paths:
        try:
            info = path.lstat()
        except FileNotFoundError:
            stamp.append(())
        else:
            stamp.append((info.st_dev, info.st_ino, info.st_ctime_ns))
    return tuple(stamp)


def read_native_pool_status() -> str:
    """Use the current boot-local Root registration and its held Registry lock."""
    from the_hive.dynamic_teamlead_a3_registry import RootFleetV2RegistryStore
    from the_hive.fleet_home_broker_install_stage_v2 import (
        _CURRENT_POINTER, _DIRECTORY_FLAGS, _MANIFEST_NAME, _open_at,
        _read_generation_file, _read_pointer_at,
    )
    from the_hive.fleet_v1_boot_preparation import read_regular_v1_preparation

    start = pool_source_stamp()
    if len(start) != 5 or not all(start):
        return UNAVAILABLE_STATUS
    with ExitStack() as held:
        root = held.enter_context(_open_at(None, "/", _DIRECTORY_FLAGS))
        install = held.enter_context(_open_at(None, str(_INSTALL), _DIRECTORY_FLAGS))
        owner = (0, 0)
        info = os.fstat(install)
        if (info.st_uid, info.st_gid) != owner or info.st_mode & 0o022:
            raise ValueError("native_pool_status_unavailable")
        pointer = _read_pointer_at(install, _CURRENT_POINTER, owner)
        if pointer is None:
            return UNAVAILABLE_STATUS
        release_digest, _ = pointer
        generations = held.enter_context(_open_at(install, "generations", _DIRECTORY_FLAGS))
        release = held.enter_context(_open_at(generations, release_digest, _DIRECTORY_FLAGS))
        for directory in (generations, release):
            info = os.fstat(directory)
            if (info.st_uid, info.st_gid) != owner or stat.S_IMODE(info.st_mode) != 0o755:
                raise ValueError("native_pool_status_unavailable")
        manifest = _read_generation_file(release, _MANIFEST_NAME, owner, MAX_DOCUMENT_BYTES)
        if sha256(manifest).hexdigest() != release_digest:
            raise ValueError("native_pool_status_unavailable")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        prepared = read_regular_v1_preparation(root, boot_id=boot, release_sha256=release_digest)
        if prepared is None:
            return UNAVAILABLE_STATUS
        registry = RootFleetV2RegistryStore(
            _STATE, expected_lock_identity=tuple(prepared.inputs["state_lock_identity"]),
        )
        if registry._state._root_identity != tuple(prepared.inputs["state_root_identity"]):
            raise ValueError("native_pool_status_unavailable")
        with registry._lease_current_snapshot() as snapshot:
            counts = FleetPoolCounts.from_snapshot(snapshot)
            result = (
                f"{STATUS_PREFIX}{snapshot.generation} {counts.accounts} {counts.enabled_accounts} "
                f"{counts.runtime_principals} {counts.enabled_runtime_principals}"
            )
            if _read_pointer_at(install, _CURRENT_POINTER, owner) != pointer or pool_source_stamp() != start:
                raise ValueError("native_pool_status_unavailable")
            return result
