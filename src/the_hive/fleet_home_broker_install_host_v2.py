"""Reversible first installation of the inactive V2 broker's host files."""

from collections.abc import Callable
from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import replace
import errno
from hashlib import sha256
import json
import os
import re
from secrets import token_hex
import stat
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns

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
from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
from the_hive.fleet_openai_canary_boot import _boot_command, _systemctl
from the_hive.fleet_openai_canary_proxy import CanaryProxyError


_RECEIPT = "host-assets-v2.json"
_POLICY_RECEIPT = "host-policy-v2.json"
_POLICY_MODULE = "the_hive_home_broker"
_POLICY_PACKAGE = _POLICY_MODULE + ".pp"
_POLICY_CONTEXT = b"system_u:object_r:the_hive_v2_broker_unit_t:s0"
_POLICY_PRIORITIES = ("-X", "400")
_LIMIT = 16 * 1024
_TEMPORARY = re.compile(r"\.the-hive-v2-[0-9a-f]{32}")
_ROLLBACK_SUFFIX = ".rollback"
_AGENT_TEMPLATE = "the-hive-agent@.service"
_AGENT_INSTANCES = "the-hive-agent@*.service"
_MASKED_UNITS = (
    "the-hive-home-broker.service",
    "the-hive-home-broker.socket",
    "the-hive-control-gateway.service",
    "the-hive-control-gateway.socket",
    "the-hive-v1-openai-relay.service",
    "the-hive-v1-openai-relay.socket",
    "the-hive-v1-openai-namespace.service",
    _AGENT_TEMPLATE,
)


def _encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _read_receipt(
    directory: int, owner: tuple[int, int], *, name: str = _RECEIPT
) -> dict | None:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=directory)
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
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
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


def _write_receipt(
    directory: int, owner: tuple[int, int], value: dict, *, name: str = _RECEIPT
) -> None:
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
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    if _read_receipt(directory, owner, name=name) != value:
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


def _mask_pins(root: int, owner: tuple[int, int]) -> tuple:
    with _lease_parent(root, "/run/systemd/system/placeholder", owner) as (parent, _):
        pins = [_identity(os.fstat(parent))]
        for unit in _MASKED_UNITS:
            mask = os.stat(unit, dir_fd=parent, follow_symlinks=False)
            if (
                not stat.S_ISLNK(mask.st_mode)
                or (mask.st_uid, mask.st_gid) != owner
                or mask.st_nlink != 1
                or os.readlink(unit, dir_fd=parent) != "/dev/null"
                or _host_file_stamp(mask) != _host_file_stamp(
                    os.stat(unit, dir_fd=parent, follow_symlinks=False)
                )
            ):
                raise _InstallStageError("host_asset_runtime_masks_unverified")
            pins.append(_host_file_stamp(mask))
        return tuple(pins)


def _check_systemd_inactivity(canary_mcs_pair: str) -> None:
    deadline = monotonic_ns() + 10_000_000_000
    expected = (*_MASKED_UNITS[:-1], agent_unit_name_for_mcs(canary_mcs_pair))
    states = _systemctl(
        deadline,
        "show",
        "--property=Id,LoadState,ActiveState,SubState",
        "--",
        *expected,
    )
    seen = set()
    for block in states.decode("ascii").strip().split("\n\n"):
        fields = {}
        for line in block.splitlines():
            key, separator, value = line.partition("=")
            if not separator or key in fields:
                raise _InstallStageError("host_asset_units_not_quiescent")
            fields[key] = value
        name = fields.pop("Id", None)
        if name in seen or fields != {
            "LoadState": "masked", "ActiveState": "inactive", "SubState": "dead"
        }:
            raise _InstallStageError("host_asset_units_not_quiescent")
        seen.add(name)
    if seen != set(expected):
        raise _InstallStageError("host_asset_units_not_quiescent")

    patterns = (*_MASKED_UNITS, _AGENT_INSTANCES)
    loaded = _systemctl(
        deadline, "list-units", "--all", "--plain", "--no-legend", "--", *patterns
    )
    for line in loaded.decode("ascii").splitlines():
        if line.split(maxsplit=4)[1:4] != ["masked", "inactive", "dead"]:
            raise _InstallStageError("host_asset_units_not_quiescent")
    if _systemctl(deadline, "list-jobs", "--no-legend", "--", *patterns).strip():
        raise _InstallStageError("host_asset_units_not_quiescent")
    unit_files = _systemctl(
        deadline, "list-unit-files", "--no-legend", "--", _AGENT_INSTANCES
    )
    for line in unit_files.decode("ascii").splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[1] not in ("masked", "masked-runtime"):
            raise _InstallStageError("host_asset_agent_override_unverified")


@contextmanager
def _lease_masked_units(root: int, owner: tuple[int, int], canary_mcs_pair: str):
    observed = _mask_pins(root, owner)
    _check_systemd_inactivity(canary_mcs_pair)

    def require_masks():
        if _mask_pins(root, owner) != observed:
            raise _InstallStageError("host_asset_runtime_masks_unverified")

    require_masks()
    yield require_masks
    require_masks()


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
    require_quiescence: Callable[[], None] | None = None,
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
            os.fsync(journal)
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
            if require_quiescence is not None:
                require_quiescence()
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
        if require_quiescence is not None:
            require_quiescence()

    return _install_host_asset_projection(
        root, assets, owner, before_publication=record_publication
    )


@contextmanager
def _lease_prepared_host_install(expected_manifest_sha256: str, canary_mcs_pair: str):
    owner = (0, 0)
    if (
        (os.geteuid(), os.getegid()) != owner
        or type(expected_manifest_sha256) is not str
        or _GENERATION_DIGEST.fullmatch(expected_manifest_sha256) is None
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
                assets = _project_control_release_host_assets(tree, canary_mcs_pair)
                with _lease_masked_units(root, owner, canary_mcs_pair) as require_masks:
                    yield root, journal, assets, tree, require_masks
    except (
        OSError, FleetHomeV2CutoverError, json.JSONDecodeError, CanaryProxyError, UnicodeError
    ):
        raise _InstallStageError("host_asset_transaction_unconfirmed") from None


def apply_prepared_control_release_v2_host_assets(
    *,
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
    rollback: bool = False,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Apply or undo the inactive first release's fixed host files."""
    if type(rollback) is not bool:
        raise _InstallStageError("host_asset_receipt_unverified")
    with _lease_prepared_host_install(expected_manifest_sha256, canary_mcs_pair) as (
        root,
        journal,
        assets,
        _,
        require_masks,
    ):
        if _read_receipt(journal, (0, 0), name=_POLICY_RECEIPT) is not None:
            raise _InstallStageError("host_policy_transaction_required")
        return _host_asset_transaction(
            root,
            journal,
            assets,
            (0, 0),
            expected_manifest_sha256=expected_manifest_sha256,
            rollback=rollback,
            require_quiescence=require_masks,
        )


def _policy_loaded() -> bool:
    selinux = ctypes.CDLL("libselinux.so.1", use_errno=True)
    if selinux.security_getenforce() != 1:
        raise _InstallStageError("host_policy_requires_enforcing_selinux")
    ctypes.set_errno(0)
    if selinux.security_check_context_raw(_POLICY_CONTEXT) == 0:
        return True
    if ctypes.get_errno() == errno.EINVAL:
        return False
    raise _InstallStageError("host_policy_kernel_readback_unverified")


def _policy_command(*arguments: str, scratch: int | None = None) -> bytes:
    try:
        result = subprocess.run(
            ("/usr/bin/semodule", *arguments),
            cwd=f"/proc/self/fd/{scratch}" if scratch is not None else "/",
            pass_fds=(scratch,) if scratch is not None else (),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
            timeout=90,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise _InstallStageError("host_policy_semodule_unconfirmed") from None
    if len(result.stdout) > 1024 * 1024:
        raise _InstallStageError("host_policy_store_readback_unverified")
    return result.stdout


@contextmanager
def _policy_scratch(journal: int):
    with TemporaryDirectory(prefix="policy-", dir=f"/proc/self/fd/{journal}") as path:
        with _open_at(None, path, _DIRECTORY_FLAGS) as scratch:
            _require_directory(scratch, (0, 0), _identity(os.fstat(scratch)), 0o700)
            yield scratch


def _policy_in_store(journal: int, package: bytes) -> bool:
    records = [
        fields for line in _policy_command("-lfull").splitlines()
        if len(fields := line.split()) >= 2 and fields[1] == _POLICY_MODULE.encode()
    ]
    if not records:
        return False
    if records != [[b"400", _POLICY_MODULE.encode(), b"pp"]]:
        raise _InstallStageError("host_policy_store_conflict")
    with _policy_scratch(journal) as scratch:
        _policy_command(*_POLICY_PRIORITIES, "-H", "-E", _POLICY_MODULE, scratch=scratch)
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
        with _open_at(scratch, _POLICY_PACKAGE, flags) as fd:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or (info.st_uid, info.st_gid) != (0, 0)
                or info.st_nlink != 1
                or info.st_size != len(package)
                or os.pread(fd, len(package) + 1, 0) != package
            ):
                raise _InstallStageError("host_policy_store_conflict")
    return True


def _change_policy(journal: int, package: bytes, *, install: bool) -> None:
    present = _policy_in_store(journal, package)
    if install and not present:
        with _policy_scratch(journal) as scratch:
            filesystem = LocalFleetHomeV2Filesystem()
            filesystem.write_file_at(scratch, _POLICY_PACKAGE, package, 0o600, 0, 0)
            _policy_command(*_POLICY_PRIORITIES, "-i", _POLICY_PACKAGE, scratch=scratch)
    elif not install and present:
        _policy_command(*_POLICY_PRIORITIES, "-r", _POLICY_MODULE)
    elif _policy_loaded() != install:
        _policy_command("-B")
    if _policy_in_store(journal, package) != install or _policy_loaded() != install:
        raise _InstallStageError("host_policy_effect_unconfirmed")


def _reload_host_configuration(canary_mcs_pair: str) -> None:
    deadline = monotonic_ns() + 30_000_000_000
    _systemctl(deadline, "daemon-reload")
    _boot_command(deadline, (
        "/usr/bin/busctl", "--system", "call", "org.freedesktop.DBus",
        "/org/freedesktop/DBus", "org.freedesktop.DBus", "ReloadConfig",
    ))
    _check_systemd_inactivity(canary_mcs_pair)


def apply_prepared_control_release_v2_host_configuration(
    *,
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
    rollback: bool = False,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Install or undo the first inactive release's files and SELinux module."""
    if type(rollback) is not bool:
        raise _InstallStageError("host_asset_receipt_unverified")
    with _lease_prepared_host_install(expected_manifest_sha256, canary_mcs_pair) as (
        root, journal, assets, tree, require_masks,
    ):
        root_identity = _identity(os.fstat(root))
        if (
            root_identity != _identity(os.stat("/"))
            or _identity(os.stat("/proc/self/ns/mnt")) != _identity(os.stat("/proc/1/ns/mnt"))
        ):
            raise _InstallStageError("host_policy_pid1_view_unverified")
        package = tree.get(("systemd", "selinux"), {}).get(_POLICY_PACKAGE)
        if package is None or package.mode != 0o644 or not package.data:
            raise _InstallStageError("host_policy_package_unverified")
        owner = (0, 0)
        claim = {
            "root": list(root_identity),
            "release": expected_manifest_sha256,
            "package": sha256(package.data).hexdigest(),
        }
        record = _read_receipt(journal, owner, name=_POLICY_RECEIPT)
        if record is None:
            if (
                _read_receipt(journal, owner) is not None
                or _policy_in_store(journal, package.data)
                or _policy_loaded()
            ):
                raise _InstallStageError("host_policy_existing_configuration_unowned")
            if rollback:
                os.fsync(journal)
                return ()
            require_masks()
            _write_receipt(journal, owner, claim, name=_POLICY_RECEIPT)
        elif record != claim:
            raise _InstallStageError("host_policy_receipt_unverified")
        else:
            _policy_in_store(journal, package.data)
            _policy_loaded()

        def transact_files(undo: bool) -> tuple[_ControlReleaseHostAssetPin, ...]:
            return _host_asset_transaction(
                root, journal, assets, owner,
                expected_manifest_sha256=expected_manifest_sha256,
                rollback=undo, require_quiescence=require_masks,
            )

        def revert() -> None:
            require_masks()
            _change_policy(journal, package.data, install=False)
            transact_files(True)
            require_masks()
            _reload_host_configuration(canary_mcs_pair)
            require_masks()
            os.unlink(_POLICY_RECEIPT, dir_fd=journal)
            os.fsync(journal)

        if rollback:
            revert()
            return ()
        try:
            require_masks()
            pins = transact_files(False)
            require_masks()
            _change_policy(journal, package.data, install=True)
            require_masks()
            _reload_host_configuration(canary_mcs_pair)
            require_masks()
            return pins
        except (_InstallStageError, CanaryProxyError, FleetHomeV2CutoverError, OSError):
            try:
                revert()
            except (_InstallStageError, CanaryProxyError, FleetHomeV2CutoverError, OSError):
                raise _InstallStageError("host_configuration_rollback_unconfirmed") from None
            raise
