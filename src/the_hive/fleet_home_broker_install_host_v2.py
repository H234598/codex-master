"""Reversible first installation of the inactive V2 broker's host files."""

from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import fcntl
from hashlib import sha256
import json
import os
import re
from secrets import token_hex
import stat
from time import monotonic_ns

from the_hive.fleet_home_broker_install_labels_v2 import (
    _BOOT_ID,
    _STATE_LOCK_ASSET,
    _STATE_LOCK_PATH,
    _STATE_PATH,
    _label_boot_id,
    _read_retained_labels,
    _reconcile_retained_labels,
    _restore_retained_labels,
    _state_volume,
    _valid_state_volume,
    _validate_retained_label_record,
    _verify_retained_label_receipt,
)
from the_hive.fleet_home_broker_install_layout_v2 import (
    _provision_host_layout,
    _require_effective_layout_rules,
    _require_host_layout,
    _require_unshadowed_layout,
)
from the_hive.fleet_home_broker_install_selinux_v2 import (
    _POLICY_FILE_CONTEXTS,
    _POLICY_PACKAGE,
    _lease_file_context_api,
    _lease_policy_store,
    _policy_file_contexts,
    _policy_loaded,
)
from the_hive.fleet_home_broker_install_stage_v2 import (
    _attest_host_asset_projection,
    _ControlReleaseHostAsset,
    _ControlReleaseHostAssetPin,
    _DIRECTORY_FLAGS,
    _FILE_FLAGS,
    _GENERATION_DIGEST,
    _POOL_SELECTION_RECEIPT,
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
from the_hive.fleet_root_system_commands import (
    _run_system_command,
    _SystemCommandError,
    _systemctl_arguments,
)


_RECEIPT = "host-assets-v2.json"
_POLICY_RECEIPT = "host-policy-v2.json"
_LIMIT = 16 * 1024
_POLICY_RECEIPT_LIMIT = 8 * 1024 * 1024
_TEMPORARY = re.compile(r"\.the-hive-v2-[0-9a-f]{32}")
_ROLLBACK_SUFFIX = ".rollback"
_AGENT_TEMPLATE = "the-hive-agent@.service"
_AGENT_INSTANCES = "the-hive-agent@*.service"
_WORKER_RELAY_INSTANCES = (
    "the-hive-worker-openai-relay@*.socket",
    "the-hive-worker-openai-relay@*.service",
    "the-hive-worker-openai-namespace@*.service",
)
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


def _systemctl(deadline_ns: int, *arguments: str) -> bytes:
    return _run_system_command(deadline_ns, _systemctl_arguments(*arguments))


def _encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _read_receipt(
    directory: int,
    owner: tuple[int, int],
    *,
    name: str = _RECEIPT,
    limit: int = _LIMIT,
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
            or not 0 < info.st_size <= limit
        ):
            raise _InstallStageError("host_asset_receipt_unverified")
        raw = os.pread(fd, info.st_size + 1, 0)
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
    directory: int,
    owner: tuple[int, int],
    value: dict,
    *,
    name: str = _RECEIPT,
    limit: int = _LIMIT,
) -> None:
    raw = _encoded(value)
    if len(raw) > limit:
        raise _InstallStageError("host_asset_receipt_unverified")
    temporary = ".host-assets-v2-" + token_hex(16)
    filesystem = LocalFleetHomeV2Filesystem()
    with filesystem.lease_written_file_at(
        directory, temporary, raw, 0o600, *owner
    ) as fd:
        expected = _identity(os.fstat(fd))
        st = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        if _identity(st) != expected:
            raise _InstallStageError("host_asset_receipt_unverified")
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    if _read_receipt(directory, owner, name=name, limit=limit) != value:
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

    patterns = (*_MASKED_UNITS, _AGENT_INSTANCES, *_WORKER_RELAY_INSTANCES)
    loaded = _systemctl(
        deadline, "list-units", "--all", "--plain", "--no-legend", "--", *patterns
    )
    for line in loaded.decode("ascii").splitlines():
        fields = line.split(maxsplit=4)
        if fields[0].startswith("the-hive-worker-openai-") and (
            fields[1:4] == ["loaded", "inactive", "dead"]
        ):
            continue
        if fields[1:4] != ["masked", "inactive", "dead"]:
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


def _host_asset_scope(
    root: int,
    assets: tuple[_ControlReleaseHostAsset, ...],
    owner: tuple[int, int],
    release: str,
    authority: dict | None,
) -> dict:
    scope = {
        "root": list(_identity(_require_host_asset_directory(root, owner))),
        "release": release,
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
    if authority is not None:
        scope["authority"] = authority
    return scope


def _host_asset_transaction(
    root: int,
    journal: int,
    assets: tuple[_ControlReleaseHostAsset, ...],
    owner: tuple[int, int],
    *,
    expected_manifest_sha256: str,
    rollback: bool = False,
    require_quiescence: Callable[[], None] | None = None,
    receipt_name: str = _RECEIPT,
    authority: dict | None = None,
    before_rollback: Callable[[], None] | None = None,
    rebind_rollback: Callable[[dict, dict], dict] | None = None,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Record each new inode durably before renaming it to a system path."""
    _require_directory(journal, owner, _identity(os.fstat(journal)), 0o700)
    scope = _host_asset_scope(root, assets, owner, expected_manifest_sha256, authority)
    state = _read_receipt(journal, owner, name=receipt_name)
    if state is None:
        if rollback:
            os.fsync(journal)
            return ()
        state = {"scope": scope, "owned": {}}
        _write_receipt(journal, owner, state, name=receipt_name)
    fields = {"scope", "owned"}
    if receipt_name == _POOL_SELECTION_RECEIPT and "pointer" in state:
        fields.add("pointer")
    if set(state) != fields:
        raise _InstallStageError("host_asset_receipt_unverified")
    if (
        rollback
        and receipt_name == _POOL_SELECTION_RECEIPT
        and state["scope"] != scope
        and rebind_rollback is not None
    ):
        state = rebind_rollback(state, scope)
    if state["scope"] != scope:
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
        if before_rollback is not None:
            before_rollback()
        for target, record in reversed(tuple(owned.items())):
            if require_quiescence is not None:
                require_quiescence()
            _rollback_asset(root, owner, by_target[target], record)
        os.unlink(receipt_name, dir_fd=journal)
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
        _write_receipt(journal, owner, state, name=receipt_name)
        if require_quiescence is not None:
            require_quiescence()

    return _install_host_asset_projection(
        root, assets, owner, before_publication=record_publication
    )


@contextmanager
def _lease_prepared_host_install(
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
    *,
    for_pool_selection: bool = False,
):
    owner = (0, 0)
    if (
        (os.geteuid(), os.getegid()) != owner
        or type(expected_manifest_sha256) is not str
        or _GENERATION_DIGEST.fullmatch(expected_manifest_sha256) is None
    ):
        raise _InstallStageError("host_asset_receipt_unverified")
    try:
        with (
            _open_at(
                None, "/proc/1/root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            ) as root,
            _open_at(root, "usr", _DIRECTORY_FLAGS) as usr,
            _open_at(usr, "lib", _DIRECTORY_FLAGS) as lib,
        ):
            for path in (root, usr, lib):
                _require_host_asset_directory(path, owner)
            with (
                _open_at(lib, "the-hive-home-broker", _DIRECTORY_FLAGS) as base,
                _lease_installation(base, _identity(os.fstat(base)), owner) as (
                    install,
                    journal,
                    _,
                ),
            ):
                if not for_pool_selection and (
                    _read_pointer_at(install, "current-v2", owner) is not None
                    or _read_receipt(journal, owner, name=_POOL_SELECTION_RECEIPT)
                    is not None
                ):
                    raise _InstallStageError(
                        "host_asset_recovery_requires_inactive_release"
                    )
                with _open_at(install, "generations", _DIRECTORY_FLAGS) as generations:
                    _, tree = _require_published_generation(
                        generations, expected_manifest_sha256, owner
                    )
                assets = _project_control_release_host_assets(tree, canary_mcs_pair)
                with _lease_masked_units(root, owner, canary_mcs_pair) as require_masks:
                    yield root, install, journal, assets, tree, require_masks
    except (
        OSError,
        FleetHomeV2CutoverError,
        json.JSONDecodeError,
        _SystemCommandError,
        UnicodeError,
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
        _,
        journal,
        assets,
        _,
        require_masks,
    ):
        if (
            _read_receipt(
                journal, (0, 0), name=_POLICY_RECEIPT, limit=_POLICY_RECEIPT_LIMIT
            )
            is not None
        ):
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


def _reload_host_configuration(canary_mcs_pair: str) -> None:
    deadline = monotonic_ns() + 30_000_000_000
    _systemctl(deadline, "daemon-reload")
    _run_system_command(deadline, (
        "/usr/bin/busctl", "--system", "call", "org.freedesktop.DBus",
        "/org/freedesktop/DBus", "org.freedesktop.DBus", "ReloadConfig",
    ))
    _check_systemd_inactivity(canary_mcs_pair)


def _labeled_host_assets(
    assets: tuple[_ControlReleaseHostAsset, ...], contexts: object,
) -> tuple[_ControlReleaseHostAsset, ...]:
    if (
        type(contexts) is not dict
        or contexts.keys() != {asset.target for asset in assets}
        or any(
            type(label) is not str or re.fullmatch(r"[A-Za-z0-9_:,.-]{1,256}", label) is None
            for label in contexts.values()
        )
    ):
        raise _InstallStageError("host_policy_file_contexts_unverified")
    return tuple(
        replace(asset, selinux_context=contexts[asset.target].encode("ascii"))
        for asset in assets
    )


def _require_pid1_view(root: int) -> tuple[int, int]:
    root_identity = _identity(os.fstat(root))
    if (
        root_identity != _identity(os.stat("/"))
        or _identity(os.stat("/proc/self/ns/mnt")) != _identity(os.stat("/proc/1/ns/mnt"))
    ):
        raise _InstallStageError("host_policy_pid1_view_unverified")
    return root_identity


def prepare_control_release_v2_host_layout(
    *,
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
) -> None:
    """Prepare the systemd group, directories, and broker's state lock."""
    with _lease_prepared_host_install(expected_manifest_sha256, canary_mcs_pair) as (
        root,
        _,
        _,
        _,
        tree,
        require_masks,
    ):
        _require_pid1_view(root)
        _provision_host_layout(root, tree, canary_mcs_pair, require_masks)
        require_masks()
        owner = (os.geteuid(), os.getegid())
        (pin,) = _install_host_asset_projection(
            root,
            (_STATE_LOCK_ASSET,),
            owner,
            before_publication=lambda *_: require_masks(),
        )
        with _lease_parent(root, pin.target, owner) as (parent, _):
            if pin.identity[0] != os.fstat(parent).st_dev:
                raise _InstallStageError("host_state_lock_unverified")
        require_masks()


def _lease_policy_state_owner(
    root: int, leases: ExitStack, owner: tuple[int, int]
) -> tuple[Callable[[], None], dict]:
    pin = _read_host_asset_pin(root, _STATE_LOCK_ASSET, owner)
    directory, name = leases.enter_context(_lease_parent(root, pin.target, owner))
    directory_pin = _identity(os.fstat(directory))
    lock = leases.enter_context(
        _open_at(directory, name, _FILE_FLAGS | os.O_RDONLY | os.O_NONBLOCK)
    )
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def verify_state_lock() -> None:
        with _lease_parent(root, pin.target, owner) as (current, _):
            _require_directory(current, owner, directory_pin, 0o700)
            if (
                pin.identity[0] != directory_pin[0]
                or _identity(os.fstat(lock)) != pin.identity
                or _read_host_asset_pin(root, _STATE_LOCK_ASSET, owner) != pin
            ):
                raise _InstallStageError("host_state_lock_unverified")

    verify_state_lock()
    volume = _state_volume(directory)
    return verify_state_lock, {
        "boot_id": _label_boot_id(),
        "root": list(directory_pin),
        "lock": list(pin.identity),
        "volume": list(volume) if volume is not None else None,
    }


def _validate_policy_state_binding(binding: object, retained: dict | None) -> None:
    if (
        type(binding) is not dict
        or binding.keys() != {"boot_id", "root", "lock", "volume"}
        or type(binding["boot_id"]) is not str
        or _BOOT_ID.fullmatch(binding["boot_id"]) is None
        or not _valid_identity(binding["root"])
        or not _valid_identity(binding["lock"])
        or binding["root"][0] != binding["lock"][0]
        or binding["root"] == binding["lock"]
        or not _valid_state_volume(binding["volume"])
    ):
        raise _InstallStageError("host_policy_receipt_unverified")
    if retained is not None and (
        binding["boot_id"] != retained["boot_id"]
        or binding["volume"] != retained["state_volume"]
        or _STATE_LOCK_PATH not in retained["nodes"]
        or binding["lock"] != retained["nodes"][_STATE_LOCK_PATH][0]
        or binding["root"] != retained["nodes"][_STATE_PATH][0]
    ):
        raise _InstallStageError("host_policy_receipt_unverified")


def _require_policy_state_binding(recorded: dict, live: dict, *, rollback: bool) -> None:
    if recorded == live:
        return
    same_devices = recorded["root"][0] == live["root"][0]
    if (
        not rollback
        or recorded["boot_id"] == live["boot_id"]
        or recorded["volume"] != live["volume"]
        or recorded["root"][1] != live["root"][1]
        or recorded["lock"][1] != live["lock"][1]
        or (not same_devices and live["volume"] is None)
    ):
        raise _InstallStageError("host_state_lock_unverified")


def apply_prepared_control_release_v2_host_configuration(
    *,
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
    rollback: bool = False,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Install or undo the first inactive release's files, labels and SELinux module."""
    if type(rollback) is not bool:
        raise _InstallStageError("host_asset_receipt_unverified")
    with (
        _lease_prepared_host_install(expected_manifest_sha256, canary_mcs_pair) as (
            root, package_root, journal, assets, tree, verify_masks
        ),
        ExitStack() as state_lock,
    ):
        root_identity = _require_pid1_view(root)
        if not rollback:
            _require_host_layout(root, canary_mcs_pair)
            _require_unshadowed_layout(root)
        policy_members = tree.get(("systemd", "selinux"), {})
        package = policy_members.get(_POLICY_PACKAGE)
        profile = policy_members.get(_POLICY_FILE_CONTEXTS)
        if any(
            member is None or member.mode != 0o644 or not member.data
            for member in (package, profile)
        ):
            raise _InstallStageError("host_policy_package_unverified")
        owner = (0, 0)
        scope = {
            "root": list(root_identity),
            "release": expected_manifest_sha256,
            "package": sha256(package.data).hexdigest(),
        }
        verify_state_lock = None

        def require_masks() -> None:
            verify_masks()
            if verify_state_lock is not None:
                verify_state_lock()

        def transact_files(
            labeled, *, undo: bool
        ) -> tuple[_ControlReleaseHostAssetPin, ...]:
            return _host_asset_transaction(
                root,
                journal,
                labeled,
                owner,
                expected_manifest_sha256=expected_manifest_sha256,
                rollback=undo,
                require_quiescence=require_masks,
            )

        def read_policy_record() -> dict | None:
            record = _read_receipt(
                journal, owner, name=_POLICY_RECEIPT, limit=_POLICY_RECEIPT_LIMIT
            )
            if record is None:
                return None
            if set(record) == {"scope", "contexts"}:
                record["retained"] = (
                    None  # Older inactive installations changed only host assets.
                )
            required = {"scope", "contexts", "retained"}
            if (
                record.keys() not in (required, required | {"state_lock"})
                or record["scope"] != scope
            ):
                raise _InstallStageError("host_policy_receipt_unverified")
            if record["contexts"] is None and record["retained"] is not None:
                raise _InstallStageError("host_policy_receipt_unverified")
            retained = record["retained"]
            if retained is not None:
                _validate_retained_label_record(retained)
            if (
                rollback
                and "state_lock" not in record
                and retained is not None
                and _STATE_LOCK_PATH in retained["nodes"]
            ):
                record["state_lock"] = {
                    "boot_id": retained["boot_id"],
                    "root": retained["nodes"][_STATE_PATH][0],
                    "lock": retained["nodes"][_STATE_LOCK_PATH][0],
                    "volume": retained["state_volume"],
                }
            if "state_lock" in record:
                _validate_policy_state_binding(record["state_lock"], retained)
            return record

        def write_policy_record(record: dict) -> None:
            _write_receipt(
                journal,
                owner,
                record,
                name=_POLICY_RECEIPT,
                limit=_POLICY_RECEIPT_LIMIT,
            )

        existing = read_policy_record()
        bound_lock = existing.get("state_lock") if existing is not None else None
        if not rollback and existing is not None:
            if bound_lock is None:
                raise _InstallStageError("host_retained_state_lock_requires_rollback")
            if bound_lock["boot_id"] != _label_boot_id():
                raise _InstallStageError("host_retained_label_restart_requires_rollback")
        live_lock = None
        if not rollback or bound_lock is not None:
            try:
                verify_state_lock, live_lock = _lease_policy_state_owner(
                    root, state_lock, owner
                )
            except OSError:
                raise _InstallStageError("host_state_lock_unverified") from None
            if bound_lock is not None:
                _require_policy_state_binding(bound_lock, live_lock, rollback=rollback)

        def revert(store) -> None:
            record = read_policy_record()
            if record is None:
                raise _InstallStageError("host_policy_receipt_unverified")
            recorded_lock = record.get("state_lock")
            if (recorded_lock is None) != (live_lock is None):
                raise _InstallStageError("host_state_lock_unverified")
            if recorded_lock is not None:
                _require_policy_state_binding(recorded_lock, live_lock, rollback=rollback)
            store.contains(scope["package"])
            require_masks()
            if record["retained"] is not None:
                _restore_retained_labels(
                    root,
                    package_root,
                    expected_manifest_sha256,
                    tree,
                    record["retained"],
                    require_masks,
                )
            if record["contexts"] is not None:
                transact_files(
                    _labeled_host_assets(assets, record["contexts"]), undo=True
                )
            elif _read_receipt(journal, owner) is not None:
                raise _InstallStageError("host_policy_receipt_unverified")
            require_masks()
            store.change(journal, package.data, install=False)
            _reload_host_configuration(canary_mcs_pair)
            require_masks()
            os.unlink(_POLICY_RECEIPT, dir_fd=journal)
            os.fsync(journal)

        admitted = False
        with _lease_file_context_api(root) as selinux:
            try:
                with _lease_policy_store() as store:
                    record = read_policy_record()
                    if record != existing:
                        raise _InstallStageError("host_policy_receipt_unverified")
                    if record is None:
                        if (
                            _read_receipt(journal, owner) is not None
                            or store.contains(scope["package"])
                            or _policy_loaded()
                        ):
                            raise _InstallStageError(
                                "host_policy_existing_configuration_unowned"
                            )
                        if rollback:
                            os.fsync(journal)
                            return ()
                        require_masks()
                        record = {
                            "scope": scope,
                            "contexts": None,
                            "retained": None,
                            "state_lock": live_lock,
                        }
                        write_policy_record(record)
                    os.fsync(journal)
                    if read_policy_record() != record:
                        raise _InstallStageError("host_policy_receipt_unverified")

                    if rollback:
                        revert(store)
                        return ()
                    if record["contexts"] is not None:
                        _labeled_host_assets(assets, record["contexts"])
                    elif _read_receipt(journal, owner) is not None:
                        raise _InstallStageError("host_policy_receipt_unverified")
                    store.contains(scope["package"])
                    admitted = True

                    require_masks()
                    store.change(journal, package.data, install=True)
                    observed = _read_retained_labels(
                        root, package_root, expected_manifest_sha256, tree
                    )
                    resolved = _policy_file_contexts(
                        selinux,
                        journal,
                        profile.data,
                        {
                            asset.target: stat.S_IFREG | asset.member.mode
                            for asset in assets
                        }
                        | {path: entry.mode for path, entry in observed.items()},
                        required={
                            path: entry.required for path, entry in observed.items()
                        },
                    )
                    file_contexts = {
                        asset.target: resolved[asset.target] for asset in assets
                    }
                    labeled = _labeled_host_assets(assets, file_contexts)
                    if (
                        record["contexts"] is not None
                        and record["contexts"] != file_contexts
                    ):
                        raise _InstallStageError("host_policy_file_contexts_changed")
                    if record["retained"] is None:
                        state_volume = observed[_STATE_PATH].state_volume
                        record["retained"] = {
                            "boot_id": live_lock["boot_id"],
                            "state_volume": (
                                list(state_volume) if state_volume is not None else None
                            ),
                            "nodes": {
                                path: [list(entry.identity), entry.observed, entry.required]
                                for path, entry in observed.items()
                            },
                        }
                        record["contexts"] = file_contexts
                        _validate_policy_state_binding(live_lock, record["retained"])
                        write_policy_record(record)
                    retained_nodes = record["retained"]["nodes"]
                    _verify_retained_label_receipt(observed, retained_nodes)

                    require_masks()
                    pins = transact_files(labeled, undo=False)
                    _require_effective_layout_rules(root)
                    _reconcile_retained_labels(
                        root,
                        package_root,
                        expected_manifest_sha256,
                        tree,
                        retained_nodes,
                        require_masks,
                        rollback=False,
                    )
                    require_masks()
                    _reload_host_configuration(canary_mcs_pair)
                    require_masks()
                    if _attest_host_asset_projection(root, labeled) != pins:
                        raise _InstallStageError("host_policy_file_contexts_unverified")
                    confirmed = _read_retained_labels(
                        root, package_root, expected_manifest_sha256, tree
                    )
                    _verify_retained_label_receipt(confirmed, retained_nodes)
                    if any(
                        entry.observed != entry.required for entry in confirmed.values()
                    ):
                        raise _InstallStageError("host_retained_label_unverified")
                    return pins
            except (
                _InstallStageError,
                _SystemCommandError,
                FleetHomeV2CutoverError,
                OSError,
            ):
                if admitted:
                    try:
                        with _lease_policy_store() as store:
                            revert(store)
                    except (
                        _InstallStageError,
                        _SystemCommandError,
                        FleetHomeV2CutoverError,
                        OSError,
                    ):
                        raise _InstallStageError(
                            "host_configuration_rollback_unconfirmed"
                        ) from None
                raise
