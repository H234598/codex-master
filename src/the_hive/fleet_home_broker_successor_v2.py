"""Switch an installed V2 Broker while its Pool and legacy admission remain held."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import os
import stat

from the_hive import fleet_home_broker_install_host_v2 as host
from the_hive import fleet_home_broker_install_stage_v2 as stage
from the_hive import fleet_home_broker_selection_v2 as selection
from the_hive.fleet_control_release_v2 import ReleasePayloadSourceV2
from the_hive.fleet_home_broker_install_journal_v2 import _InstallJournalOwner
from the_hive.fleet_home_broker_install_labels_v2 import (
    _STATE_CONTEXT,
    _STATE_PATH,
    _read_retained_labels,
    _reconcile_retained_labels,
)
from the_hive.fleet_home_broker_install_layout_v2 import _require_layout_rules
from the_hive.fleet_home_broker_install_selinux_v2 import (
    _POLICY_FILE_CONTEXTS,
    _POLICY_PACKAGE,
    _lease_file_context_api,
    _lease_policy_store,
    _policy_file_contexts,
)
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_legacy_admission_fence import lease_legacy_admission_fence
from the_hive.fleet_registry import MAX_DOCUMENT_BYTES
from the_hive.fleet_v1_admission_mount import require_admission_mount


_OWNER = (0, 0)
_RECEIPT = "host-successor-v2.json"
_LIMIT = 32 * 1024 * 1024
_PENDING_POINTER = "current-v2.successor"
_ERROR = "host_successor_receipt_unverified"


def _read(journal: int, name: str) -> dict | None:
    return host._read_receipt(journal, _OWNER, name=name, limit=_LIMIT)


def _write(journal: int, name: str, record: dict) -> None:
    host._write_receipt(journal, _OWNER, record, name=name, limit=_LIMIT)


def _registry_asset(root: int) -> stage._ControlReleaseHostAsset:
    target = f"{_STATE_PATH}/registry.json"
    with host._lease_parent(root, target, _OWNER) as (parent, name):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        with stage._open_at(parent, name, flags) as fd:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_DOCUMENT_BYTES:
                raise stage._InstallStageError(_ERROR)
            raw = os.pread(fd, info.st_size + 1, 0)
            if len(raw) != info.st_size:
                raise stage._InstallStageError(_ERROR)
    asset = stage._ControlReleaseHostAsset(
        target, ReleasePayloadSourceV2("registry.json", 0o600, raw), _STATE_CONTEXT.encode("ascii"),
    )
    stage._read_host_asset_pin(root, asset, _OWNER)
    return asset


def _successor_labels(root: int, install: int, incoming: str, tree: dict, prior: dict) -> dict:
    observed = _read_retained_labels(root, install, incoming, tree)
    retained = {
        path: prior["nodes"].get(path, [list(node.identity), node.observed, node.required])
        for path, node in observed.items()
    }
    for path, node in observed.items():
        pin, previous, required = retained[path]
        if pin != list(node.identity) or required != node.required or node.observed not in (previous, required):
            raise stage._InstallStageError(_ERROR)
    return {**prior, "nodes": retained}


def _advance_asset(
    root: int, journal: int, record: dict, old: stage._ControlReleaseHostAsset,
    new: stage._ControlReleaseHostAsset, verify: Callable[[], None],
) -> dict | None:
    owned = record["host"]["owned"].get(old.target)
    if old == new:
        pin = stage._read_host_asset_pin(root, old, _OWNER)
        if owned is not None and list(pin.identity) != owned["file"]:
            raise stage._InstallStageError(_ERROR)
        return owned
    if owned is None:
        raise stage._InstallStageError("host_successor_asset_not_owned")
    directory_path, _, name = new.target.rpartition("/")
    # A recorded new inode permits recognizing an interrupted exchange by
    # readback, without adopting an identical file with unknown ownership.
    pending = record["replacements"].get(new.target)
    if pending is not None:
        try:
            current = stage._read_host_asset_pin(root, new, _OWNER)
        except stage._InstallStageError:
            pass
        else:
            with host._lease_parent(root, new.target, _OWNER) as (parent, name):
                if (
                    list(stage._identity(os.fstat(parent))) != pending["parent"]
                    or list(current.identity) != pending["file"]
                    or stage._identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != current.identity
                ):
                    raise stage._InstallStageError(_ERROR)
                if not record["committed"]:
                    verify()
                    os.fsync(parent)
            return pending
    if record["committed"]:
        raise stage._InstallStageError(_ERROR)
    original = stage._read_host_asset_pin(root, old, _OWNER)
    if list(original.identity) != owned["file"]:
        raise stage._InstallStageError(_ERROR)
    temporary = ".the-hive-v2-" + sha256((record["incoming"] + new.target).encode()).hexdigest()[:32]
    staged_asset = replace(new, target=f"{directory_path}/{temporary}")
    (prepared,) = stage._install_host_asset_projection(root, (staged_asset,), _OWNER)
    with host._lease_parent(root, new.target, _OWNER) as (parent, _):
        if list(stage._identity(os.fstat(parent))) != owned["parent"]:
            raise stage._InstallStageError(_ERROR)
        next_owned = {"temporary": temporary, "file": list(prepared.identity), "parent": owned["parent"]}
        if pending is None:
            record["replacements"][new.target] = next_owned
            _write(journal, _RECEIPT, record)
        elif pending != next_owned:
            raise stage._InstallStageError(_ERROR)
        verify()
        if (
            stage._read_host_asset_pin(root, old, _OWNER) != original
            or stage._read_host_asset_pin(root, staged_asset, _OWNER) != prepared
        ):
            raise stage._InstallStageError(_ERROR)
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        if stage._read_host_asset_pin(root, new, _OWNER).identity != prepared.identity:
            raise stage._InstallStageError(_ERROR)
    return next_owned


def _bind_successor_pointer(install: int, journal: int, record: dict) -> tuple[str, tuple[int, int]]:
    target = record["incoming"]
    previous_pin = selection._recorded_pool_pointer(record["pool"])
    if previous_pin is None:
        raise stage._InstallStageError(_ERROR)
    previous = record["previous"], previous_pin[1]
    current = stage._read_pointer_at(install, stage._CURRENT_POINTER, _OWNER)
    staged = stage._read_pointer_at(install, _PENDING_POINTER, _OWNER)
    saved = record["pointer"]
    if saved is not None:
        if not host._valid_identity(saved):
            raise stage._InstallStageError(_ERROR)
        successor = target, tuple(saved)
        if (current, staged) not in ((previous, successor), (successor, previous), (successor, None)):
            raise stage._InstallStageError(_ERROR)
        return successor
    if current != previous:
        raise stage._InstallStageError(_ERROR)
    if staged is None:
        os.symlink(f"generations/{target}", _PENDING_POINTER, dir_fd=install)
        os.fsync(install)
        staged = stage._read_pointer_at(install, _PENDING_POINTER, _OWNER)
    if staged is None or staged[0] != target:
        raise stage._InstallStageError(_ERROR)
    record["pointer"] = list(staged[1])
    _write(journal, _RECEIPT, record)
    return staged


def apply_prepared_control_release_successor(
    *, previous_manifest_sha256: str, expected_manifest_sha256: str, canary_mcs_pair: str,
) -> str:
    """Resume or commit an exact successor under the existing installation owner.

    The predecessor registry inode and the read-only Legacy lock mount stay in
    place. A durable receipt records the old authority before effects, and the
    package pointer is exchanged last while the normal units remain masked.
    An interrupted operation resumes with the same two releases in this boot.
    """
    previous, incoming = previous_manifest_sha256, expected_manifest_sha256
    if (
        type(previous) is not str or stage._GENERATION_DIGEST.fullmatch(previous) is None
        or previous == incoming
    ):
        raise stage._InstallStageError(_ERROR)
    with (
        host._lease_prepared_host_install(incoming, canary_mcs_pair, for_pool_selection=True) as (
            root, install, journal, incoming_assets, incoming_tree, require_masks,
        ),
        lease_legacy_admission_fence(install),
        _lease_file_context_api(root) as selinux,
        ExitStack() as held,
    ):
        _require_layout_rules(incoming_tree)
        root_identity = host._require_pid1_view(root)
        state_verify, state_lock = host._lease_policy_state_owner(root, held, _OWNER)
        registry = _registry_asset(root)
        registry_pin = stage._read_host_asset_pin(root, registry, _OWNER)
        with stage._open_at(install, "generations", stage._DIRECTORY_FLAGS) as generations:
            _, old_tree = stage._require_published_generation(generations, previous, _OWNER)
        old_assets = stage._project_control_release_host_assets(old_tree, canary_mcs_pair)
        current = stage._read_pointer_at(install, stage._CURRENT_POINTER, _OWNER)
        record = _read(journal, _RECEIPT)
        binding = {"previous": previous, "incoming": incoming, "mcs_pair": canary_mcs_pair, "state_lock": state_lock, "registry": list(registry_pin.identity)}
        state_owner = _InstallJournalOwner(0, tuple(state_lock["root"]), tuple(state_lock["lock"]))
        if record is None or (record.get("committed") is True and record.get("incoming") == previous):
            pool = _read(journal, stage._POOL_SELECTION_RECEIPT)
            policy = _read(journal, host._POLICY_RECEIPT)
            old_host = _read(journal, host._RECEIPT)
            if pool is None or policy is None or old_host is None:
                raise stage._InstallStageError(_ERROR)
            authority = pool["scope"]["authority"]
            selection._require_selected_v1_stage(
                install, journal, _OWNER, previous, state_lock["boot_id"], registry_pin.sha256,
                authority["v1_stage"],
            )
            selection._require_selected_host_assets(root, install, journal, old_assets, old_tree, previous, canary_mcs_pair, state_owner)
            record = {
                **binding, "pool": pool, "host": old_host, "policy": policy,
                "retained": _successor_labels(root, install, incoming, incoming_tree, policy["retained"]),
                "pointer": None, "replacements": {}, "committed": False,
            }
        if any(record.get(field) != value for field, value in binding.items()):
            raise stage._InstallStageError(_ERROR)

        authority = record["pool"]["scope"]["authority"]
        stage_scope = authority["v1_stage"]
        owned_registry = record["pool"]["owned"].get(registry.target)
        if (
            authority["boot"] != state_lock["boot_id"] or stage_scope["mcs_pair"] != canary_mcs_pair
            or authority["state_source"] != {
                "volume": state_lock["volume"], "objects": [state_lock["root"], state_lock["lock"]],
            }
            or (owned_registry is not None and owned_registry.get("file") != list(registry_pin.identity))
            or record["pool"]["scope"] != host._host_asset_scope(root, (registry,), _OWNER, previous, authority)
        ):
            raise stage._InstallStageError(_ERROR)
        legacy = selection._legacy_source_from_selection(authority)
        read_legacy, _ = held.enter_context(selection._lease_legacy_source(root, legacy))
        with host._lease_parent(root, "/run/the-hive-home-broker", _OWNER) as (run, name):
            runtime = held.enter_context(stage._open_at(run, name, stage._DIRECTORY_FLAGS))

        def verify() -> None:
            require_masks()
            state_verify()
            read_legacy()
            require_admission_mount(runtime, legacy.admission_lock_identity + legacy.owner)
            selection._require_protected_v1_stage(root, _OWNER, stage_scope)
            if stage._read_host_asset_pin(root, registry, _OWNER) != registry_pin:
                raise stage._InstallStageError(_ERROR)

        verify()
        old_policy = old_tree[("systemd", "selinux")][_POLICY_PACKAGE]
        policy_members = incoming_tree[("systemd", "selinux")]
        package, profile = policy_members[_POLICY_PACKAGE], policy_members[_POLICY_FILE_CONTEXTS]
        previous_policy_sha = sha256(old_policy.data).hexdigest()
        old_policy_scope = {"root": list(root_identity), "release": previous, "package": previous_policy_sha}
        if record["policy"]["scope"] != old_policy_scope:
            raise stage._InstallStageError(_ERROR)
        contexts = record["policy"]["contexts"]
        old = host._labeled_host_assets(old_assets, contexts)
        new = host._labeled_host_assets(incoming_assets, contexts)
        if record["host"]["scope"] != host._host_asset_scope(root, old, _OWNER, previous, None):
            raise stage._InstallStageError(_ERROR)
        if [asset.target for asset in old] != [asset.target for asset in new]:
            raise stage._InstallStageError("host_successor_layout_changed")
        observed = _read_retained_labels(root, install, incoming, incoming_tree)
        modes = {asset.target: stat.S_IFREG | asset.member.mode for asset in new} | {
            path: node.mode for path, node in observed.items()
        }
        required = {path: node.required for path, node in observed.items()}

        def verify_file_contexts() -> None:
            resolved = _policy_file_contexts(selinux, journal, profile.data, modes, required=required)
            if {asset.target: resolved[asset.target] for asset in new} != contexts:
                raise stage._InstallStageError("host_policy_file_contexts_changed")

        verify_file_contexts()
        if any(before != after and before.target not in record["host"]["owned"]
               for before, after in zip(old, new, strict=True)):
            raise stage._InstallStageError("host_successor_asset_not_owned")
        if not record["committed"]:
            _write(journal, _RECEIPT, record)
        pointer = _bind_successor_pointer(install, journal, record)
        if record["committed"] and current != pointer:
            raise stage._InstallStageError(_ERROR)
        verify()
        with _lease_policy_store() as store:
            if not record["committed"]:
                store.replace(journal, package.data, previous_policy_sha)
                verify_file_contexts()
        owned = {}
        for before, after in zip(old, new, strict=True):
            pin = _advance_asset(root, journal, record, before, after, verify)
            if pin is not None:
                owned[after.target] = pin
        if not record["committed"]:
            _reconcile_retained_labels(
                root, install, incoming, incoming_tree, record["retained"]["nodes"], verify, rollback=False,
            )
            host._reload_host_configuration(canary_mcs_pair)
        verify()

        policy = {
            "scope": {"root": list(root_identity), "release": incoming, "package": sha256(package.data).hexdigest()},
            "contexts": contexts, "retained": record["retained"], "state_lock": state_lock,
        }
        host_receipt = {"scope": host._host_asset_scope(root, new, _OWNER, incoming, None), "owned": owned}
        pool = {
            **record["pool"], "scope": {**record["pool"]["scope"], "release": incoming},
            "pointer": {**record["pool"]["pointer"], "identity": list(pointer[1])},
        }
        for name, old_receipt, new_receipt in (
            (host._POLICY_RECEIPT, record["policy"], policy),
            (host._RECEIPT, record["host"], host_receipt),
            (stage._POOL_SELECTION_RECEIPT, record["pool"], pool),
        ):
            loaded = _read(journal, name)
            if loaded == new_receipt:
                continue
            if loaded != old_receipt or record["committed"]:
                raise stage._InstallStageError(_ERROR)
            _write(journal, name, new_receipt)
        verify()
        selection._require_selected_host_assets(root, install, journal, incoming_assets, incoming_tree, incoming, canary_mcs_pair, state_owner)

        if stage._read_pointer_at(install, stage._CURRENT_POINTER, _OWNER) != pointer:
            if record["committed"] or current == pointer:
                raise stage._InstallStageError(_ERROR)
            _bind_successor_pointer(install, journal, record)
            LocalFleetHomeV2Filesystem().exchange_at(install, _PENDING_POINTER, stage._CURRENT_POINTER)
        selection._confirm_pointer(install, _OWNER, pointer)
        previous_pin = selection._recorded_pool_pointer(record["pool"])
        parked = stage._read_pointer_at(install, _PENDING_POINTER, _OWNER)
        if parked is not None:
            if previous_pin is None or parked != (previous, previous_pin[1]):
                raise stage._InstallStageError(_ERROR)
            os.unlink(_PENDING_POINTER, dir_fd=install)
        if not record["committed"]:
            os.fsync(install)
            record["committed"] = True
            _write(journal, _RECEIPT, record)
        verify()
        return incoming
