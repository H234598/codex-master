"""Reversible first installation of the inactive V2 broker's host files."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
import re
from secrets import token_hex
import stat

from the_hive.fleet_home_broker_install_stage_v2 import (
    _ControlReleaseHostAsset,
    _ControlReleaseHostAssetPin,
    _DIRECTORY_FLAGS,
    _GENERATION_DIGEST,
    _InstallStageError,
    _host_file_stamp,
    _identity,
    _install_host_asset_projection,
    _lease_installation,
    _open_at,
    _project_control_release_host_assets,
    _read_host_asset_pin,
    _read_pointer_at,
    _require_directory,
    _require_host_asset_directory,
    _require_published_generation,
)
from the_hive.fleet_home_v2_cutover import (
    FleetHomeV2CutoverError,
    LocalFleetHomeV2Filesystem,
)


_RECEIPT = "host-assets-v2.json"
_LIMIT = 16 * 1024
_TEMPORARY = re.compile(r"\.the-hive-v2-[0-9a-f]{32}")
_ROLLBACK_SUFFIX = ".rollback"


def _encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _read_receipt(directory: int, owner: tuple[int, int]) -> dict | None:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(_RECEIPT, flags, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if (
            info.st_mode != (stat.S_IFREG | 0o600)
            or (info.st_uid, info.st_gid) != owner
            or info.st_nlink != 1
            or not 0 < info.st_size <= _LIMIT
        ):
            raise _InstallStageError("host_asset_receipt_unverified")
        raw = os.pread(fd, _LIMIT + 1, 0)
        named = os.stat(_RECEIPT, dir_fd=directory, follow_symlinks=False)
        if (
            len(raw) != info.st_size
            or _host_file_stamp(info) != _host_file_stamp(os.fstat(fd))
            or _host_file_stamp(info) != _host_file_stamp(named)
        ):
            raise _InstallStageError("host_asset_receipt_unverified")
        value = json.loads(raw)
        if type(value) is not dict or _encoded(value) != raw:
            raise _InstallStageError("host_asset_receipt_unverified")
        return value
    finally:
        os.close(fd)


def _write_receipt(directory: int, owner: tuple[int, int], value: dict) -> None:
    raw = _encoded(value)
    if len(raw) > _LIMIT:
        raise _InstallStageError("host_asset_receipt_unverified")
    temporary = ".host-assets-v2-" + token_hex(16)
    filesystem = LocalFleetHomeV2Filesystem()
    with filesystem.lease_written_file_at(directory, temporary, raw, 0o600, *owner) as fd:
        expected = _identity(os.fstat(fd))
        st = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        if _identity(st) != expected:
            raise _InstallStageError("host_asset_receipt_unverified")
        os.replace(temporary, _RECEIPT, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    if _read_receipt(directory, owner) != value:
        raise _InstallStageError("host_asset_receipt_unverified")


def _valid_identity(value: object) -> bool:
    return (
        type(value) is list
        and len(value) == 2
        and all(type(number) is int and number >= 0 for number in value)
        and value[1] > 0
    )


@contextmanager
def _lease_parent(root: int, target: str, owner: tuple[int, int]):
    *parents, name = target.removeprefix("/").split("/")
    with ExitStack() as lease:
        directory = root
        for component in parents:
            directory = lease.enter_context(_open_at(directory, component, _DIRECTORY_FLAGS))
            _require_host_asset_directory(directory, owner)
        yield directory, name


def _located_asset(
    root: int, owner: tuple[int, int], asset: _ControlReleaseHostAsset, record: dict
) -> str | None:
    """Find the one recorded inode at its staging, live, or rollback name."""
    location = None
    with _lease_parent(root, asset.target, owner) as (parent, name):
        if list(_identity(os.fstat(parent))) != record["parent"]:
            raise _InstallStageError("host_asset_recovery_conflict")
        directory, _, _ = asset.target.rpartition("/")
        for candidate in (name, record["temporary"], record["temporary"] + _ROLLBACK_SUFFIX):
            try:
                os.stat(candidate, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                continue
            observed = _read_host_asset_pin(
                root, replace(asset, target=f"{directory}/{candidate}"), owner
            )
            if location is not None or list(observed.identity) != record["file"]:
                raise _InstallStageError("host_asset_recovery_conflict")
            location = candidate
    return location


def _rollback_asset(
    root: int, owner: tuple[int, int], asset: _ControlReleaseHostAsset, record: dict
) -> None:
    location = _located_asset(root, owner, asset, record)
    with _lease_parent(root, asset.target, owner) as (parent, _):
        if list(_identity(os.fstat(parent))) != record["parent"]:
            raise _InstallStageError("host_asset_recovery_conflict")
        retired = record["temporary"] + _ROLLBACK_SUFFIX
        if location is not None and location != retired:
            original = os.stat(location, dir_fd=parent, follow_symlinks=False)
            if list(_identity(original)) != record["file"]:
                raise _InstallStageError("host_asset_recovery_conflict")
            filesystem = LocalFleetHomeV2Filesystem()
            filesystem.rename_noreplace_at(parent, location, retired)
            os.fsync(parent)
            if _located_asset(root, owner, asset, record) != retired:
                raise _InstallStageError("host_asset_recovery_conflict")
        if location is not None:
            removed = os.stat(retired, dir_fd=parent, follow_symlinks=False)
            if list(_identity(removed)) != record["file"]:
                raise _InstallStageError("host_asset_recovery_conflict")
            os.unlink(retired, dir_fd=parent)
        os.fsync(parent)


def _host_asset_transaction(
    root: int,
    journal: int,
    assets: tuple[_ControlReleaseHostAsset, ...],
    owner: tuple[int, int],
    *,
    expected_manifest_sha256: str,
    rollback: bool = False,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Record each new inode durably before renaming it to a system path."""
    _require_directory(journal, owner, _identity(os.fstat(journal)), 0o700)
    scope = {
        "root": list(_identity(_require_host_asset_directory(root, owner))),
        "release": expected_manifest_sha256,
        "targets": [
            [
                asset.target,
                asset.member.mode,
                sha256(asset.member.data).hexdigest(),
                asset.selinux_context.hex() if asset.selinux_context is not None else None,
            ]
            for asset in assets
        ],
    }
    state = _read_receipt(journal, owner)
    if state is None:
        if rollback:
            return ()
        state = {"scope": scope, "owned": {}}
        _write_receipt(journal, owner, state)
    if set(state) != {"scope", "owned"} or state["scope"] != scope:
        raise _InstallStageError("host_asset_receipt_unverified")
    owned = state["owned"]
    by_target = {asset.target: asset for asset in assets}
    if type(owned) is not dict or not owned.keys() <= by_target.keys():
        raise _InstallStageError("host_asset_receipt_unverified")
    for target, record in owned.items():
        if (
            type(record) is not dict
            or set(record) != {"temporary", "file", "parent"}
            or not _valid_identity(record["file"])
            or not _valid_identity(record["parent"])
            or type(record["temporary"]) is not str
            or _TEMPORARY.fullmatch(record["temporary"]) is None
        ):
            raise _InstallStageError("host_asset_receipt_unverified")
        observed = _located_asset(root, owner, by_target[target], record)
        if not rollback and observed != target.rsplit("/", 1)[1]:
            raise _InstallStageError("host_asset_recovery_required")

    if rollback:
        for target, record in reversed(tuple(owned.items())):
            _rollback_asset(root, owner, by_target[target], record)
        os.unlink(_RECEIPT, dir_fd=journal)
        os.fsync(journal)
        return ()

    def record_publication(asset, parent, temporary, identity):
        if asset.target in owned:
            raise _InstallStageError("host_asset_recovery_required")
        owned[asset.target] = {
            "temporary": temporary,
            "file": list(identity),
            "parent": list(_identity(os.fstat(parent))),
        }
        _write_receipt(journal, owner, state)

    return _install_host_asset_projection(
        root, assets, owner, before_publication=record_publication
    )


def apply_prepared_control_release_v2_host_assets(
    *,
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
    rollback: bool = False,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Apply or undo the verified, inactive first release's fixed host files.

    The exclusive Root operator provisions the relevant parent directories
    and holds the broker and agents inactive.
    """
    owner = (0, 0)
    if (
        (os.geteuid(), os.getegid()) != owner
        or type(expected_manifest_sha256) is not str
        or _GENERATION_DIGEST.fullmatch(expected_manifest_sha256) is None
        or type(rollback) is not bool
    ):
        raise _InstallStageError("host_asset_receipt_unverified")
    try:
        with (
            _open_at(None, "/proc/1/root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            as root,
            _open_at(root, "usr", _DIRECTORY_FLAGS) as usr,
            _open_at(usr, "lib", _DIRECTORY_FLAGS) as lib,
        ):
            for path in (root, usr, lib):
                _require_host_asset_directory(path, owner)
            with (
                _open_at(lib, "the-hive-home-broker", _DIRECTORY_FLAGS) as base,
                _lease_installation(base, _identity(os.fstat(base)), owner)
                as (install, journal, _),
            ):
                if _read_pointer_at(install, "current-v2", owner) is not None:
                    raise _InstallStageError("host_asset_recovery_requires_inactive_release")
                with _open_at(install, "generations", _DIRECTORY_FLAGS) as generations:
                    _, tree = _require_published_generation(
                        generations, expected_manifest_sha256, owner
                    )
                return _host_asset_transaction(
                    root,
                    journal,
                    _project_control_release_host_assets(tree, canary_mcs_pair),
                    owner,
                    expected_manifest_sha256=expected_manifest_sha256,
                    rollback=rollback,
                )
    except (OSError, FleetHomeV2CutoverError, json.JSONDecodeError):
        raise _InstallStageError("host_asset_transaction_unconfirmed") from None
