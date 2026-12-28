"""Switch an installed V2 Broker while its Pool and legacy admission remain held."""

from collections.abc import Callable
from contextlib import ExitStack, suppress
from dataclasses import replace
from hashlib import sha256
import os
from secrets import token_hex
import stat
from time import time
from typing import TYPE_CHECKING

from the_hive import fleet_home_broker_install_host_v2 as host
from the_hive import fleet_home_broker_install_stage_v2 as stage
from the_hive import fleet_home_broker_selection_v2 as selection
from the_hive.codex_usage_credential_authority import (
    MAX_AUTH_BYTES,
    ProfileCredentialBinding,
    _STATE_DIRECTORY_BACKING_ID,
    _has_v1_gpt1_auth_context,
    _v1_gpt1_auth_context,
)
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ReleasePayloadSourceV2,
    WORKER_OPENAI_AGENT_OVERLAY,
    WORKER_PROJECT_REQUIREMENTS_TARGET,
    _CANARY_SYSTEMD_MODES,
    _WORKER_SYSTEMD_MODES,
    encode_control_release_v2,
)
from the_hive.fleet_home_broker_install_journal_v2 import _InstallJournalOwner
from the_hive.fleet_home_broker_protocol import ManagedTeamleadSlot, agent_start_home_path_for_mcs, agent_unit_name_for_mcs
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
from the_hive.fleet_worker_credential_enrollment import (
    _MAX_BYTES as _WORKER_CREDENTIAL_ENROLLMENT_MAX_BYTES,
    _PATH as _WORKER_CREDENTIAL_ENROLLMENT_PATH,
    decode_worker_credential_enrollments,
    worker_credential_route_conflicts,
)
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.worker_spawn_ledger import SpawnLedgerStateV2
from the_hive.worker_spawn_ledger_store import _LEDGER_PATH, _decode_state, _encode_state

if TYPE_CHECKING:
    from the_hive.fleet_v1_boot_owner import _PlannedTeamleadPoolEnrollment


_OWNER = (0, 0)
_V1_BACKING_OWNER = (_STATE_DIRECTORY_BACKING_ID, _STATE_DIRECTORY_BACKING_ID)
_RECEIPT = "host-successor-v2.json"
_WORKER_LEDGER_RECEIPT = "host-worker-ledger-v2.json"
_LIMIT = 32 * 1024 * 1024
_PENDING_POINTER = "current-v2.successor"
_ERROR = "host_successor_receipt_unverified"
_LEDGER_ERROR = "host_worker_ledger_unverified"
_TEAMLEAD_POOL_ERROR = "host_teamlead_pool_publication_unverified"
_WORKER_RELAY_TEMPLATES = frozenset(
    "/usr/lib/systemd/system/" + path.rsplit("/", 1)[1]
    for path in _WORKER_SYSTEMD_MODES.keys() - _CANARY_SYSTEMD_MODES.keys()
    if path.startswith("systemd/system/")
)
_WORKER_RELAY_UNIT_CONTEXT = "system_u:object_r:the_hive_v2_managed_unit_t:s0"


def _read(journal: int, name: str) -> dict | None:
    return host._read_receipt(journal, _OWNER, name=name, limit=_LIMIT)


def _write(journal: int, name: str, record: dict) -> None:
    host._write_receipt(journal, _OWNER, record, name=name, limit=_LIMIT)


def _read_pool_state_asset(
    root: int, name: str, *, max_bytes: int,
) -> stage._ControlReleaseHostAsset | None:
    target = f"{_STATE_PATH}/{name}"
    with host._lease_parent(root, target, _OWNER) as (parent, name):
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return None
        with stage._open_at(parent, name, flags) as fd:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= max_bytes:
                raise stage._InstallStageError(_ERROR)
            raw = os.pread(fd, info.st_size + 1, 0)
            if len(raw) != info.st_size:
                raise stage._InstallStageError(_ERROR)
    asset = stage._ControlReleaseHostAsset(
        target, ReleasePayloadSourceV2(name, 0o600, raw), _STATE_CONTEXT.encode("ascii"),
    )
    stage._read_host_asset_pin(root, asset, _OWNER)
    return asset


def _registry_asset(root: int) -> stage._ControlReleaseHostAsset:
    asset = _read_pool_state_asset(root, "registry.json", max_bytes=MAX_DOCUMENT_BYTES)
    if asset is None:
        raise stage._InstallStageError(_ERROR)
    return asset


def _enroll_worker_ledger(
    root: int, journal: int, state_lock: dict, *, allow_initialize: bool, verify: Callable[[], None],
) -> None:
    """Provision the ledger once while the installed Pool and runner stop are held."""
    verify()
    state_source = {
        "volume": state_lock["volume"], "objects": [state_lock["root"], state_lock["lock"]],
    }
    receipt = _read(journal, _WORKER_LEDGER_RECEIPT)
    name = _LEDGER_PATH.name
    initial = _encode_state(SpawnLedgerStateV2.empty())
    asset = _read_pool_state_asset(root, name, max_bytes=MAX_HIVE_STATE_BYTES)
    if receipt is None:
        if not allow_initialize or asset is not None:
            raise stage._InstallStageError(_LEDGER_ERROR)
        receipt = {"schema": 1, "state_source": state_source, "complete": False}
        _write(journal, _WORKER_LEDGER_RECEIPT, receipt)
    if (
        receipt.keys() != {"schema", "state_source", "complete"}
        or type(receipt["schema"]) is not int or receipt["schema"] != 1
        or type(receipt["complete"]) is not bool
    ):
        raise stage._InstallStageError(_LEDGER_ERROR)
    if receipt["state_source"] != state_source:
        try:
            selection._rollback_source_device(receipt["state_source"], state_source)
        except stage._InstallStageError as exc:
            raise stage._InstallStageError(_LEDGER_ERROR) from exc
    if receipt["complete"]:
        if asset is None:
            raise stage._InstallStageError(_LEDGER_ERROR)
        try:
            _decode_state(asset.member.data)
        except ValueError as exc:
            raise stage._InstallStageError(_LEDGER_ERROR) from exc
        verify()
        return
    if not allow_initialize or (asset is not None and asset.member.data != initial):
        raise stage._InstallStageError(_LEDGER_ERROR)
    expected = stage._ControlReleaseHostAsset(
        f"{_STATE_PATH}/{name}", ReleasePayloadSourceV2(name, 0o600, initial),
        _STATE_CONTEXT.encode("ascii"),
    )
    stage._install_host_asset_projection(
        root, (expected,), _OWNER, before_publication=lambda *_: verify(),
    )
    verify()
    _write(journal, _WORKER_LEDGER_RECEIPT, {**receipt, "complete": True})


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
    root: int, journal: int, record: dict, old: stage._ControlReleaseHostAsset | None,
    new: stage._ControlReleaseHostAsset, verify: Callable[[], None],
) -> dict | None:
    def record_replacement(replacement: dict) -> None:
        record["replacements"][new.target] = replacement
        _write(journal, _RECEIPT, record)

    return _advance_journaled_asset(
        root, old, new,
        owned=record["host"]["owned"].get(new.target),
        pending=record["replacements"].get(new.target),
        transaction_id=record["incoming"], committed=record["committed"],
        verify=verify, record_replacement=record_replacement,
    )


def _advance_teamlead_overlays(
    root: int, journal: int, record: dict, old_tree: stage._StageTree, new_tree: stage._StageTree,
    verify: Callable[[], None],
) -> None:
    routes = record["pool"]["scope"]["authority"].get("teamlead_enrollments", {})
    if not routes:
        return
    from the_hive.fleet_root_system_bus import _worker_openai_drop_in_path

    *directory, filename = WORKER_OPENAI_AGENT_OVERLAY.split("/")
    old_member, new_member = old_tree[tuple(directory)][filename], new_tree[tuple(directory)][filename]
    if type(old_member) is not ReleasePayloadSourceV2 or type(new_member) is not ReleasePayloadSourceV2:
        raise stage._InstallStageError("host_successor_layout_changed")
    if old_member == new_member:
        return
    context = b"system_u:object_r:systemd_unit_file_t:s0"
    targets = sorted(_worker_openai_drop_in_path(agent_unit_name_for_mcs(route["mcs_pair"])) for route in routes.values())
    originals = record.get("teamlead_overlay_previous")
    if originals is None:
        if record["committed"]:
            raise stage._InstallStageError(_ERROR)
        originals = {}
        for target in targets:
            old = stage._ControlReleaseHostAsset(target, old_member, context)
            try:
                pin = stage._read_host_asset_pin(root, old, _OWNER)
            except FileNotFoundError:
                continue
            with host._lease_parent(root, target, _OWNER) as (parent, name):
                if stage._identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != pin.identity:
                    raise stage._InstallStageError(_ERROR)
                originals[target] = {"file": list(pin.identity), "parent": list(stage._identity(os.fstat(parent)))}
        verify()
        record["teamlead_overlay_previous"] = originals
        _write(journal, _RECEIPT, record)
    if type(originals) is not dict or originals.keys() - set(targets):
        raise stage._InstallStageError(_ERROR)
    for target, old_pin in originals.items():
        old = stage._ControlReleaseHostAsset(target, old_member, context)
        new = replace(old, member=new_member)

        def remember(pin: dict, target: str = target) -> None:
            record["replacements"][target] = pin
            _write(journal, _RECEIPT, record)

        _advance_journaled_asset(
            root, old, new, owned=old_pin, pending=record["replacements"].get(target),
            transaction_id=record["incoming"], committed=record["committed"],
            verify=verify, record_replacement=remember,
        )


def _journaled_asset_staging_name(transaction_id: str, target: str) -> str:
    return ".the-hive-v2-" + sha256((transaction_id + target).encode()).hexdigest()[:32]


def _advance_journaled_asset(
    root: int, old: stage._ControlReleaseHostAsset | None, new: stage._ControlReleaseHostAsset, *,
    owned: dict | None, pending: dict | None, transaction_id: str, committed: bool,
    verify: Callable[[], None], record_replacement: Callable[[dict], None],
) -> dict | None:
    """Run the existing inode-pinned publish protocol for one journaled replacement."""
    filesystem = LocalFleetHomeV2Filesystem()
    if old == new:
        pin = stage._read_host_asset_pin(root, old, _OWNER)
        if owned is not None and list(pin.identity) != owned["file"]:
            raise stage._InstallStageError(_ERROR)
        return owned
    if old is not None and owned is None:
        raise stage._InstallStageError("host_successor_asset_not_owned")
    directory_path, _, name = new.target.rpartition("/")
    if pending is not None and _confirm_journaled_replacement(
        root, new, pending, verify=None if committed else verify,
    ):
        return pending
    if committed:
        raise stage._InstallStageError(_ERROR)
    original = _original_journaled_asset(root, old, new.target, owned)
    temporary = _journaled_asset_staging_name(transaction_id, new.target)
    staged_asset = replace(new, target=f"{directory_path}/{temporary}")
    (prepared,) = stage._install_host_asset_projection(root, (staged_asset,), _OWNER)
    with host._lease_parent(root, new.target, _OWNER) as (parent, _):
        parent_pin = list(stage._identity(os.fstat(parent)))
        if owned is not None and parent_pin != owned["parent"]:
            raise stage._InstallStageError(_ERROR)
        next_owned = {"temporary": temporary, "file": list(prepared.identity), "parent": parent_pin}
        if pending is None:
            record_replacement(next_owned)
        elif pending != next_owned:
            raise stage._InstallStageError(_ERROR)
        verify()
        if stage._read_host_asset_pin(root, staged_asset, _OWNER) != prepared:
            raise stage._InstallStageError(_ERROR)
        if old is None:
            filesystem.rename_noreplace_at(parent, temporary, name)
        else:
            if stage._read_host_asset_pin(root, old, _OWNER) != original:
                raise stage._InstallStageError(_ERROR)
            os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        if stage._read_host_asset_pin(root, new, _OWNER).identity != prepared.identity:
            raise stage._InstallStageError(_ERROR)
    return next_owned


def _confirm_journaled_replacement(
    root: int, asset: stage._ControlReleaseHostAsset, pending: dict, *, verify: Callable[[], None] | None,
) -> bool:
    """Recognize a completed rename by its recorded inode."""
    try:
        current = stage._read_host_asset_pin(root, asset, _OWNER)
    except stage._InstallStageError:
        return False
    with host._lease_parent(root, asset.target, _OWNER) as (parent, name):
        if (
            list(stage._identity(os.fstat(parent))) != pending["parent"]
            or list(current.identity) != pending["file"]
            or stage._identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != current.identity
        ):
            raise stage._InstallStageError(_ERROR)
        if verify is not None:
            verify()
            os.fsync(parent)
    return True


def _original_journaled_asset(
    root: int, old: stage._ControlReleaseHostAsset | None, target: str, owned: dict | None,
) -> stage._ControlReleaseHostAssetPin | None:
    if old is None:
        with host._lease_parent(root, target, _OWNER) as (parent, name):
            if not LocalFleetHomeV2Filesystem()._lstat_absent(parent, name):
                raise stage._InstallStageError("host_successor_asset_not_owned")
        return None
    if owned is None:
        raise stage._InstallStageError("host_successor_asset_not_owned")
    original = stage._read_host_asset_pin(root, old, _OWNER)
    if list(original.identity) != owned["file"]:
        raise stage._InstallStageError(_ERROR)
    return original


def _pending_teamlead_registry_swap(
    pending: dict | None, pin: stage._ControlReleaseHostAssetPin, parent: list[int],
    plan_sha256: str, original_sha256: str, candidate_sha256: str,
) -> tuple[list[int], dict | None]:
    if pending is None:
        if pin.sha256 != original_sha256:
            raise stage._InstallStageError(_TEAMLEAD_POOL_ERROR)
        return list(pin.identity), None
    old_inode, replacement = pending["previous"], pending["replacement"]
    if (
        pending["plan_sha256"] != plan_sha256
        or not host._valid_identity(old_inode)
        or not host._valid_identity(replacement.get("file"))
        or replacement.get("parent") != parent
        or (list(pin.identity), pin.sha256) not in (
            (old_inode, original_sha256), (replacement["file"], candidate_sha256),
        )
    ):
        raise stage._InstallStageError(_TEAMLEAD_POOL_ERROR)
    return old_inode, replacement


def _require_teamlead_worker_route_available(root: int, route: dict) -> None:
    asset = _read_pool_state_asset(
        root, _WORKER_CREDENTIAL_ENROLLMENT_PATH.name, max_bytes=_WORKER_CREDENTIAL_ENROLLMENT_MAX_BYTES,
    )
    if asset is None:
        return
    try:
        enrollments = decode_worker_credential_enrollments(asset.member.data)
    except (ValueError, RecursionError):
        raise stage._InstallStageError(_TEAMLEAD_POOL_ERROR) from None
    if worker_credential_route_conflicts(
        enrollments, account_id=route["account_id"], profile_id=route["profile_id"],
        usage_account_id=route["usage_account_id"], backend_account_sha256=route["backend_account_sha256"],
    ):
        raise stage._InstallStageError(_TEAMLEAD_POOL_ERROR)


def _publish_prepared_teamlead_enrollment(
    root: int, journal: int, prepared: "_PlannedTeamleadPoolEnrollment", *,
    verify: Callable[[], None],
) -> dict:
    """Publish the new Registry inode and base in the existing selection journal."""
    from the_hive.fleet_v1_boot_owner import _PlannedTeamleadPoolEnrollment

    error = _TEAMLEAD_POOL_ERROR
    if type(prepared) is not _PlannedTeamleadPoolEnrollment:
        raise stage._InstallStageError(error)
    evidence = prepared.evidence
    expected_live = evidence["candidate_registry_sha256"]
    expected_base = evidence["candidate_base_sha256"]
    if sha256(prepared.registry).hexdigest() != expected_live or sha256(prepared.base).hexdigest() != expected_base:
        raise stage._InstallStageError(error)

    verify()
    pool = _read(journal, stage._POOL_SELECTION_RECEIPT)
    if pool is None or selection._recorded_pool_pointer(pool) is None:
        raise stage._InstallStageError(error)
    if pool.keys() - {"scope", "owned", "pointer", "pending_teamlead_enrollment"}:
        raise stage._InstallStageError(error)
    scope = pool["scope"]
    authority = scope["authority"]
    if (scope["release"], authority["boot"]) != (evidence["release_sha256"], evidence["boot_id"]):
        raise stage._InstallStageError(error)
    routes = authority.get("teamlead_enrollments", {})
    if type(routes) is not dict:
        raise stage._InstallStageError(error)
    principal = evidence["principal_id"]
    route = {
        "account_id": evidence["account_id"],
        "profile_id": evidence["profile_id"],
        "mcs_pair": evidence["mcs_pair"],
        "backend_account_sha256": evidence["backend_account_sha256"],
        "usage_account_id": evidence["usage_account_id"],
        "plan_sha256": sha256(host._encoded(evidence)).hexdigest(),
    }
    _require_teamlead_worker_route_available(root, route)

    registry = _registry_asset(root)
    pin = stage._read_host_asset_pin(root, registry, _OWNER)
    selected_sha256 = selection._selected_registry_sha256(scope)
    pending = pool.get("pending_teamlead_enrollment")
    if principal in routes:
        if (
            pending is not None or routes[principal] != route or selected_sha256 != expected_base
            or pin.sha256 != expected_live or list(pin.identity) != pool["owned"][registry.target]["file"]
        ):
            raise stage._InstallStageError(error)
        return pool
    if (
        selected_sha256 != evidence["selected_base_sha256"]
        or route["mcs_pair"] == authority["v1_stage"]["mcs_pair"]
        or route["backend_account_sha256"] == authority["v1_stage"]["account_sha256"]
        or route["usage_account_id"] == "GPT1"
        or any(
            any(item[field] == route[field]
                for field in ("account_id", "profile_id", "mcs_pair", "backend_account_sha256", "usage_account_id"))
            for item in routes.values()
        )
    ):
        raise stage._InstallStageError(error)
    parent = authority["state_source"]["objects"][0]
    old_inode, replacement = _pending_teamlead_registry_swap(
        pending, pin, parent, route["plan_sha256"], evidence["registry_sha256"], expected_live,
    )

    new = replace(registry, member=replace(registry.member, data=prepared.registry))
    old = registry if pin.sha256 != expected_live else None

    def record_replacement(record: dict) -> None:
        _write(journal, stage._POOL_SELECTION_RECEIPT, {
            **pool, "pending_teamlead_enrollment": {
                "plan_sha256": route["plan_sha256"], "previous": old_inode, "replacement": record,
            },
        })

    owned = _advance_journaled_asset(
        root, old, new, owned={"file": old_inode, "parent": parent}, pending=replacement,
        transaction_id=str(route["plan_sha256"]), committed=False, verify=verify,
        record_replacement=record_replacement,
    )
    targets = host._host_asset_scope(
        root, (replace(registry, member=replace(registry.member, data=prepared.base)),),
        _OWNER, str(scope["release"]), None,
    )["targets"]
    committed = {
        "scope": {**scope, "targets": targets,
                  "authority": {
                      **authority, "teamlead_enrollments": {**routes, principal: route},
                      "selected_registry_generation": evidence["registry_generation"] + 1,
                  }},
        "owned": {**pool["owned"], registry.target: owned},
        "pointer": pool["pointer"],
    }
    verify()
    if list(stage._read_host_asset_pin(root, new, _OWNER).identity) != owned["file"]:
        raise stage._InstallStageError(error)
    _write(journal, stage._POOL_SELECTION_RECEIPT, committed)
    return committed


def _idle_masked_teamlead_unit(unit: str, deadline_ns: int) -> bool:
    properties = host._systemctl(
        deadline_ns, "show", "--property=LoadState,ActiveState,SubState,MainPID,ControlGroup,InvocationID,Job",
        "--", unit,
    )
    fields = properties.decode("ascii").splitlines()
    states = dict(field.split("=", 1) for field in fields)
    return len(fields) == 7 and states.pop("LoadState", None) in {"masked", "not-found"} and states == {
        "ActiveState": "inactive", "SubState": "dead", "MainPID": "0", "ControlGroup": "",
        "InvocationID": "", "Job": "",
    }


def apply_prepared_teamlead_enrollment(
    release: ControlReleaseSpecV2, *, canary_mcs_pair: str, evidence: dict, deadline_ns: int,
) -> None:
    """Revalidate the approved plan under the existing masked install and Registry locks."""
    from the_hive.dynamic_teamlead_a3_registry import _decode_pool_snapshot
    from the_hive.fleet_root_system_bus import _pid1_now
    from the_hive.fleet_v1_boot_owner import (
        _PlannedTeamleadPoolEnrollment,
        _managed_runner_overlay_absent,
        _plan_teamlead_pool_enrollment,
        _require_worker_home_parent,
    )

    error = _TEAMLEAD_POOL_ERROR
    release_sha = sha256(encode_control_release_v2(release)).hexdigest()
    if type(evidence) is not dict or evidence.get("release_sha256") != release_sha:
        raise stage._InstallStageError(error)
    plan_sha = sha256(host._encoded(evidence)).hexdigest()
    with (
        host._lease_prepared_host_install(release_sha, canary_mcs_pair, for_pool_selection=True) as (
            root, install, journal, assets, tree, require_masks,
        ),
        lease_legacy_admission_fence(install),
        ExitStack() as held,
    ):
        state_verify, state_lock = host._lease_policy_state_owner(root, held, _OWNER)
        if evidence.get("boot_id") != state_lock["boot_id"]:
            raise stage._InstallStageError(error)
        state_owner = _InstallJournalOwner(0, tuple(state_lock["root"]), tuple(state_lock["lock"]))
        pool = _read(journal, stage._POOL_SELECTION_RECEIPT)
        if pool is None:
            raise stage._InstallStageError(error)
        authority = pool["scope"]["authority"]
        if (
            authority["v1_stage"]["mcs_pair"] != canary_mcs_pair
            or authority["state_source"] != {
                "volume": state_lock["volume"], "objects": [state_lock["root"], state_lock["lock"]],
            }
        ):
            raise stage._InstallStageError(error)
        legacy, selected_sha = selection._require_selected_v1_stage(
            install, journal, _OWNER, release_sha, state_lock["boot_id"], None, authority["v1_stage"],
            resume_enrollment_sha256=plan_sha,
        )
        selection._require_selected_host_assets(root, install, journal, assets, tree, release_sha, canary_mcs_pair, state_owner)
        read_legacy, _ = held.enter_context(selection._lease_legacy_source(root, legacy))
        with host._lease_parent(root, "/run/the-hive-home-broker", _OWNER) as (run, name):
            runtime = held.enter_context(stage._open_at(run, name, stage._DIRECTORY_FLAGS))

        def verify() -> None:
            _pid1_now(deadline_ns)
            require_masks()
            state_verify()
            read_legacy()
            require_admission_mount(runtime, legacy.admission_lock_identity + legacy.owner)
            selection._require_protected_v1_stage(root, _OWNER, authority["v1_stage"])

        def read_worker_ledger() -> bytes:
            ledger = _read_pool_state_asset(root, _LEDGER_PATH.name, max_bytes=MAX_HIVE_STATE_BYTES)
            if ledger is None:
                raise stage._InstallStageError(_LEDGER_ERROR)
            return ledger.member.data

        verify()
        registry = _registry_asset(root)
        current = registry.member.data
        current_sha = sha256(current).hexdigest()
        pending = pool.get("pending_teamlead_enrollment")
        if pending is not None and current_sha == evidence["registry_sha256"]:
            pin = stage._read_host_asset_pin(root, registry, _OWNER)
            parent = authority["state_source"]["objects"][0]
            _, replacement = _pending_teamlead_registry_swap(
                pending, pin, parent, plan_sha, current_sha, evidence["candidate_registry_sha256"],
            )
            temporary = _journaled_asset_staging_name(plan_sha, registry.target)
            if replacement["temporary"] != temporary or selected_sha != evidence["selected_base_sha256"]:
                raise stage._InstallStageError(error)
            staged = _read_pool_state_asset(root, temporary, max_bytes=MAX_DOCUMENT_BYTES)
            if staged is None:
                raise stage._InstallStageError(error)
            staged_pin = stage._read_host_asset_pin(root, staged, _OWNER)
            unit = agent_unit_name_for_mcs(evidence["mcs_pair"])
            if (
                list(staged_pin.identity) != replacement["file"]
                or staged_pin.sha256 != evidence["candidate_registry_sha256"]
                or not _managed_runner_overlay_absent(root, unit)
                or not _idle_masked_teamlead_unit(unit, deadline_ns)
            ):
                raise stage._InstallStageError(error)
            base = selection._regular_pool_base_bytes(
                staged.member.data, evidence["candidate_base_sha256"], read_legacy, read_worker_ledger,
                selected_registry_generation=evidence["registry_generation"] + 1,
            )
            prepared = _PlannedTeamleadPoolEnrollment(evidence, staged.member.data, base)
        elif current_sha == evidence["registry_sha256"] and selected_sha == evidence["selected_base_sha256"]:
            base = selection._regular_pool_base_bytes(
                current, selected_sha, read_legacy, read_worker_ledger,
                selected_registry_generation=legacy.selected_registry_generation,
            )
            slot = ManagedTeamleadSlot(evidence["principal_id"], evidence["profile_id"], evidence["mcs_pair"])
            unit = agent_unit_name_for_mcs(slot.mcs_pair)
            if not _idle_masked_teamlead_unit(unit, deadline_ns):
                raise stage._InstallStageError(error)
            with host._lease_parent(root, agent_start_home_path_for_mcs(slot.mcs_pair), _OWNER) as (home_parent, name):
                _require_worker_home_parent(home_parent)
                if not LocalFleetHomeV2Filesystem()._lstat_absent(home_parent, name):
                    raise stage._InstallStageError(error)
                prepared = _plan_teamlead_pool_enrollment(
                    root, home_parent, legacy.owner, release, _decode_pool_snapshot(current), current, base,
                    account_id=evidence["account_id"], profile_id=evidence["profile_id"],
                    principal_id=evidence["principal_id"], model=evidence["model"], reasoning=evidence["reasoning"],
                    deadline_ns=deadline_ns, confirmed_masked_slot=slot.mcs_pair,
                )
            if prepared.evidence != evidence:
                raise stage._InstallStageError(error)
        elif current_sha == evidence["candidate_registry_sha256"] and selected_sha in (
            evidence["selected_base_sha256"], evidence["candidate_base_sha256"],
        ):
            base = selection._regular_pool_base_bytes(
                current, evidence["candidate_base_sha256"], read_legacy, read_worker_ledger,
                selected_registry_generation=evidence["registry_generation"] + 1,
            )
            prepared = _PlannedTeamleadPoolEnrollment(evidence, current, base)
        else:
            raise stage._InstallStageError(error)
        _publish_prepared_teamlead_enrollment(root, journal, prepared, verify=verify)


def _v1_auth_file_pin(home: int, name: str, digest: str | None, mcs_pair: str) -> tuple[int, int]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with stage._open_at(home, name, flags) as fd:
        before = os.fstat(fd)
        if (
            before.st_mode != (stat.S_IFREG | 0o400)
            or (before.st_uid, before.st_gid) != _V1_BACKING_OWNER
            or before.st_nlink != 1
            or not 1 <= before.st_size <= MAX_AUTH_BYTES
            or not _has_v1_gpt1_auth_context(fd, mcs_pair)
        ):
            raise stage._InstallStageError("host_v1_auth_renewal_unverified")
        raw = os.pread(fd, MAX_AUTH_BYTES + 1, 0)
        named = os.stat(name, dir_fd=home, follow_symlinks=False)
        if (
            len(raw) != before.st_size
            or (digest is not None and sha256(raw).hexdigest() != digest)
            or stage._host_file_stamp(before) != stage._host_file_stamp(os.fstat(fd))
            or stage._host_file_stamp(before) != stage._host_file_stamp(named)
        ):
            raise stage._InstallStageError("host_v1_auth_renewal_unverified")
        return stage._identity(before)


def _stage_v1_auth(
    home: int, name: str, payload: bytes, digest: str, mcs_pair: str,
) -> tuple[int, int]:
    filesystem = LocalFleetHomeV2Filesystem()
    scratch = ".the-hive-v1-auth-writing-" + token_hex(16)
    with filesystem.lease_written_file_at(home, scratch, payload, 0o400, *_V1_BACKING_OWNER) as fd:
        identity = stage._identity(os.fstat(fd))
        try:
            os.setxattr(fd, "security.selinux", _v1_gpt1_auth_context(mcs_pair) + b"\0")
            os.fsync(fd)
            if _v1_auth_file_pin(home, scratch, digest, mcs_pair) != identity:
                raise stage._InstallStageError("host_v1_auth_renewal_unverified")
            filesystem.rename_noreplace_at(home, scratch, name)
            os.fsync(home)
        except BaseException:
            with suppress(FileNotFoundError):
                if stage._identity(os.stat(name, dir_fd=home, follow_symlinks=False)) == identity:
                    os.unlink(name, dir_fd=home)
                    os.fsync(home)
            raise
        finally:
            with suppress(FileNotFoundError):
                if stage._identity(os.stat(scratch, dir_fd=home, follow_symlinks=False)) == identity:
                    os.unlink(scratch, dir_fd=home)
    return identity


def _continued_pool_receipt(record: dict, pointer_identity: list[int], stage_scope: dict) -> dict:
    pool = record["pool"]
    scope = pool["scope"]
    authority = scope["authority"]
    renewal = record.get("v1_auth_renewal")
    if renewal is not None:
        authority = {
            **authority, "v1_stage": stage_scope,
            "v1_auth_source_binding": renewal["source_binding"],
        }
    return {
        **pool,
        "scope": {**scope, "release": record["incoming"], "authority": authority},
        "pointer": {**pool["pointer"], "identity": pointer_identity},
    }


def _retain_interrupted_pool_receipt(journal: int, record: dict, installed_stage: dict) -> None:
    observed = _read(journal, stage._POOL_SELECTION_RECEIPT)
    if observed == record["pool"]:
        record.pop("interrupted_pool_receipt", None)
        return
    expected = _continued_pool_receipt(record, record["pointer"], installed_stage)
    if observed is None:
        raise stage._InstallStageError("host_v1_auth_renewal_unverified")
    observed_digest = sha256(host._encoded(observed)).hexdigest()
    if observed != expected and observed_digest != record.get("interrupted_pool_receipt"):
        raise stage._InstallStageError("host_v1_auth_renewal_unverified")
    record["interrupted_pool_receipt"] = observed_digest


def _advance_v1_auth(
    root: int,
    journal: int,
    record: dict,
    previous_scope: dict,
    require_masks: Callable[[], None],
    project_access: Callable[[], tuple[ProfileCredentialBinding, bytes, int]],
) -> dict:
    mcs_pair = previous_scope["mcs_pair"]
    target = agent_start_home_path_for_mcs(mcs_pair)
    with (
        host._lease_parent(root, target, _OWNER) as (parent, name),
        stage._open_at(parent, name, stage._DIRECTORY_FLAGS) as home,
    ):
        home_pin = tuple(previous_scope["home"][:2])
        stage._require_directory(home, _V1_BACKING_OWNER, home_pin, 0o700)

        def verify_home() -> None:
            require_masks()
            if stage._identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != home_pin:
                raise stage._InstallStageError("host_v1_auth_renewal_unverified")

        def verify_expiry(expires_at: int) -> None:
            if type(expires_at) is not int or expires_at <= time():
                raise stage._InstallStageError("host_v1_auth_renewal_expired")

        verify_home()
        renewal = record.get("v1_auth_renewal")
        payload = None
        if renewal is None:
            if record["committed"]:
                raise stage._InstallStageError("host_v1_auth_renewal_unverified")
            old_file = _v1_auth_file_pin(home, "auth.json", previous_scope["auth_sha256"], mcs_pair)
            source, payload, expires_at = project_access()
            verify_expiry(expires_at)
            digest = sha256(payload).hexdigest()
            if digest == previous_scope["auth_sha256"]:
                return previous_scope
            renewal = {
                "auth_sha256": digest,
                "source_binding": source.binding_id,
                "expires_at": expires_at,
                "previous_auth_sha256": previous_scope["auth_sha256"],
                "previous_file": list(old_file),
                "file": None,
            }
            record["v1_auth_renewal"] = renewal
            _write(journal, _RECEIPT, record)

        if renewal["file"] is not None:
            digest = renewal["auth_sha256"]
            try:
                installed = _v1_auth_file_pin(home, "auth.json", digest, mcs_pair)
            except stage._InstallStageError:
                pass
            else:
                installed_pin = list(installed)
                is_previous = (
                    digest == renewal.get("previous_auth_sha256", previous_scope["auth_sha256"])
                    and installed_pin == renewal["previous_file"]
                )
                if installed_pin != renewal["file"] and not is_previous:
                    raise stage._InstallStageError("host_v1_auth_renewal_unverified")
                if installed_pin == renewal["file"]:
                    verify_home()
                    installed_scope = {**previous_scope, "auth_sha256": digest}
                    if renewal.get("expires_at", 0) > time():
                        os.fsync(home)
                        return installed_scope
                    if record["committed"]:
                        raise stage._InstallStageError("host_v1_auth_renewal_expired")
                    source, payload, expires_at = project_access()
                    verify_expiry(expires_at)
                    _retain_interrupted_pool_receipt(journal, record, installed_scope)
                    next_digest = sha256(payload).hexdigest()
                    renewal.update(source_binding=source.binding_id, expires_at=expires_at)
                    if next_digest == digest:
                        os.fsync(home)
                        verify_home()
                        _write(journal, _RECEIPT, record)
                        return installed_scope
                    renewal.update(
                        auth_sha256=next_digest,
                        previous_auth_sha256=digest,
                        previous_file=installed_pin,
                        file=None,
                    )
                    _write(journal, _RECEIPT, record)
        if record["committed"]:
            raise stage._InstallStageError("host_v1_auth_renewal_unverified")

        def verify_previous_file() -> None:
            verify_home()
            original_digest = renewal.get("previous_auth_sha256", previous_scope["auth_sha256"])
            old_file = _v1_auth_file_pin(home, "auth.json", original_digest, mcs_pair)
            if list(old_file) != renewal["previous_file"]:
                raise stage._InstallStageError("host_v1_auth_renewal_unverified")

        verify_previous_file()
        digest = renewal["auth_sha256"]
        temporary = ".the-hive-v1-auth-" + digest
        if renewal.get("expires_at", 0) <= time():
            source, payload, expires_at = project_access()
            verify_expiry(expires_at)
            try:
                expired_file = _v1_auth_file_pin(home, temporary, digest, mcs_pair)
            except FileNotFoundError:
                pass
            else:
                if renewal["file"] not in (None, list(expired_file)):
                    raise stage._InstallStageError("host_v1_auth_renewal_unverified")
                verify_previous_file()
                if _v1_auth_file_pin(home, temporary, digest, mcs_pair) != expired_file:
                    raise stage._InstallStageError("host_v1_auth_renewal_unverified")
                os.unlink(temporary, dir_fd=home)
                os.fsync(home)
            digest = sha256(payload).hexdigest()
            temporary = ".the-hive-v1-auth-" + digest
            renewal.update(auth_sha256=digest, source_binding=source.binding_id, expires_at=expires_at, file=None)
            _write(journal, _RECEIPT, record)

        try:
            staged_file = _v1_auth_file_pin(home, temporary, digest, mcs_pair)
        except FileNotFoundError:
            if renewal["file"] is not None:
                raise stage._InstallStageError("host_v1_auth_renewal_unverified") from None
            if payload is None:
                source, payload, expires_at = project_access()
                verify_expiry(expires_at)
                digest = sha256(payload).hexdigest()
                temporary = ".the-hive-v1-auth-" + digest
                if (renewal["auth_sha256"], renewal["source_binding"], renewal.get("expires_at")) != (
                    digest, source.binding_id, expires_at,
                ):
                    renewal.update(auth_sha256=digest, source_binding=source.binding_id, expires_at=expires_at)
                    _write(journal, _RECEIPT, record)
            staged_file = _stage_v1_auth(home, temporary, payload, digest, mcs_pair)
        if renewal["file"] is None:
            renewal["file"] = list(staged_file)
            _write(journal, _RECEIPT, record)
        elif renewal["file"] != list(staged_file):
            raise stage._InstallStageError("host_v1_auth_renewal_unverified")

        verify_previous_file()
        if _v1_auth_file_pin(home, temporary, digest, mcs_pair) != staged_file:
            raise stage._InstallStageError("host_v1_auth_renewal_unverified")
        verify_expiry(renewal["expires_at"])
        os.replace(temporary, "auth.json", src_dir_fd=home, dst_dir_fd=home)
        os.fsync(home)
        verify_home()
        if _v1_auth_file_pin(home, "auth.json", digest, mcs_pair) != staged_file:
            raise stage._InstallStageError("host_v1_auth_renewal_unverified")
        return {**previous_scope, "auth_sha256": digest}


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
    renew_v1_gpt1: bool = False,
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
        or type(renew_v1_gpt1) is not bool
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
        if record is not None and type(record.get("worker_ledger_enrolled", False)) is not bool:
            raise stage._InstallStageError(_ERROR)
        binding = {
            "previous": previous, "incoming": incoming, "mcs_pair": canary_mcs_pair,
            "state_lock": state_lock, "registry": list(registry_pin.identity),
            "registry_payload": registry_pin.sha256,
        }
        state_owner = _InstallJournalOwner(0, tuple(state_lock["root"]), tuple(state_lock["lock"]))
        if record is None or (record.get("committed") is True and record.get("incoming") == previous):
            pool = _read(journal, stage._POOL_SELECTION_RECEIPT)
            policy = _read(journal, host._POLICY_RECEIPT)
            old_host = _read(journal, host._RECEIPT)
            if pool is None or policy is None or old_host is None:
                raise stage._InstallStageError(_ERROR)
            authority = pool["scope"]["authority"]
            selection._require_selected_v1_stage(
                install, journal, _OWNER, previous, state_lock["boot_id"],
                selection._selected_registry_sha256(pool["scope"]), authority["v1_stage"],
            )
            selection._require_selected_host_assets(root, install, journal, old_assets, old_tree, previous, canary_mcs_pair, state_owner)
            record = {
                **binding, "pool": pool, "host": old_host, "policy": policy,
                "retained": _successor_labels(root, install, incoming, incoming_tree, policy["retained"]),
                "pointer": None, "replacements": {}, "committed": False,
                "worker_ledger_enrolled": bool(record and record.get("worker_ledger_enrolled")),
                "renew_v1_gpt1": renew_v1_gpt1,
            }
        pool_scope = record["pool"]["scope"]
        selected_sha256 = selection._selected_registry_sha256(pool_scope)
        if "registry_payload" not in record and registry_pin.sha256 == selected_sha256:
            # Older interrupted successors could only carry the original registry.
            record["registry_payload"] = selected_sha256
        if (
            any(record.get(field) != value for field, value in binding.items())
            or record.get("renew_v1_gpt1", False) is not renew_v1_gpt1
        ):
            raise stage._InstallStageError(_ERROR)

        authority = pool_scope["authority"]
        previous_stage = authority["v1_stage"]
        stage_scope = previous_stage
        owned_registry = record["pool"]["owned"].get(registry.target)
        if (
            authority["boot"] != state_lock["boot_id"] or stage_scope["mcs_pair"] != canary_mcs_pair
            or authority["state_source"] != {
                "volume": state_lock["volume"], "objects": [state_lock["root"], state_lock["lock"]],
            }
            or (
                registry_pin.sha256 == selected_sha256 and owned_registry is not None
                and owned_registry.get("file") != list(registry_pin.identity)
            )
        ):
            raise stage._InstallStageError(_ERROR)
        legacy = selection._legacy_source_from_selection(authority)
        read_legacy, _ = held.enter_context(selection._lease_legacy_source(root, legacy))

        def project_access() -> tuple[ProfileCredentialBinding, bytes, int]:
            from the_hive.fleet_root_system_bus import _decode_pool_snapshot
            from the_hive.fleet_v1_boot_owner import _project_renewed_v1_access

            return _project_renewed_v1_access(
                root, legacy.owner, _decode_pool_snapshot(registry.member.data), previous_stage,
            )
        worker_ledger: tuple[stage._ControlReleaseHostAsset, stage._ControlReleaseHostAssetPin] | None = None

        def read_worker_ledger() -> bytes:
            nonlocal worker_ledger
            asset = _read_pool_state_asset(root, _LEDGER_PATH.name, max_bytes=MAX_HIVE_STATE_BYTES)
            if asset is None:
                raise stage._InstallStageError(_LEDGER_ERROR)
            worker_ledger = asset, stage._read_host_asset_pin(root, asset, _OWNER)
            return asset.member.data

        try:
            selected_bytes = selection._regular_pool_base_bytes(
                registry.member.data, selected_sha256, read_legacy, read_worker_ledger,
                selected_registry_generation=legacy.selected_registry_generation,
            )
        except (OSError, ValueError, RecursionError) as exc:
            raise stage._InstallStageError(_ERROR) from exc
        selected_registry = replace(registry, member=replace(registry.member, data=selected_bytes))
        if pool_scope != host._host_asset_scope(root, (selected_registry,), _OWNER, previous, authority):
            raise stage._InstallStageError(_ERROR)
        with host._lease_parent(root, "/run/the-hive-home-broker", _OWNER) as (run, name):
            runtime = held.enter_context(stage._open_at(run, name, stage._DIRECTORY_FLAGS))

        def verify() -> None:
            require_masks()
            state_verify()
            read_legacy()
            require_admission_mount(runtime, legacy.admission_lock_identity + legacy.owner)
            selection._require_protected_v1_stage(root, _OWNER, stage_scope)
            renewal = record.get("v1_auth_renewal")
            if renewal is not None and renewal.get("expires_at", 0) <= time():
                raise stage._InstallStageError("host_v1_auth_renewal_expired")
            if stage._read_host_asset_pin(root, registry, _OWNER) != registry_pin:
                raise stage._InstallStageError(_ERROR)
            if worker_ledger is not None:
                asset, pin = worker_ledger
                if stage._read_host_asset_pin(root, asset, _OWNER) != pin:
                    raise stage._InstallStageError(_LEDGER_ERROR)

        if renew_v1_gpt1 and "v1_auth_renewal" in record:
            stage_scope = _advance_v1_auth(
                root, journal, record, previous_stage, require_masks, project_access,
            )
        verify()
        old_policy = old_tree[("systemd", "selinux")][_POLICY_PACKAGE]
        policy_members = incoming_tree[("systemd", "selinux")]
        package, profile = policy_members[_POLICY_PACKAGE], policy_members[_POLICY_FILE_CONTEXTS]
        previous_policy_sha = sha256(old_policy.data).hexdigest()
        old_policy_scope = {"root": list(root_identity), "release": previous, "package": previous_policy_sha}
        if record["policy"]["scope"] != old_policy_scope:
            raise stage._InstallStageError(_ERROR)
        previous_contexts = record["policy"]["contexts"]
        old = host._labeled_host_assets(old_assets, previous_contexts)
        if record["host"]["scope"] != host._host_asset_scope(root, old, _OWNER, previous, None):
            raise stage._InstallStageError(_ERROR)
        previous_assets = {asset.target: asset for asset in old}
        incoming_targets = {asset.target for asset in incoming_assets}
        additions = incoming_targets - previous_assets.keys()
        new_relay_units = additions - {WORKER_PROJECT_REQUIREMENTS_TARGET}
        if previous_assets.keys() - incoming_targets or new_relay_units not in (set(), _WORKER_RELAY_TEMPLATES):
            raise stage._InstallStageError("host_successor_layout_changed")
        for path in sorted(additions - record["replacements"].keys()):
            with host._lease_parent(root, path, _OWNER) as (parent, name):
                if not LocalFleetHomeV2Filesystem()._lstat_absent(parent, name):
                    raise stage._InstallStageError("host_successor_asset_not_owned")
        contexts = previous_contexts | dict.fromkeys(new_relay_units, _WORKER_RELAY_UNIT_CONTEXT)
        if WORKER_PROJECT_REQUIREMENTS_TARGET in additions:
            contexts[WORKER_PROJECT_REQUIREMENTS_TARGET] = previous_contexts[
                "/etc/the-hive/home-broker/openai-gpt1-requirements.toml"
            ]
        new = host._labeled_host_assets(incoming_assets, contexts)
        observed = _read_retained_labels(root, install, incoming, incoming_tree)
        modes = {asset.target: stat.S_IFREG | asset.member.mode for asset in new} | {
            path: node.mode for path, node in observed.items()
        }
        required = {path: node.required for path, node in observed.items()}

        def verify_file_contexts() -> None:
            resolved = _policy_file_contexts(selinux, journal, profile.data, modes, required=required)
            if {asset.target: resolved[asset.target] for asset in new} != contexts:
                raise stage._InstallStageError("host_policy_file_contexts_changed")

        # New unit paths resolve to their expected type only under the incoming policy.
        if not additions or record["committed"]:
            verify_file_contexts()
        if any(
            asset.target in previous_assets and previous_assets[asset.target] != asset
            and asset.target not in record["host"]["owned"]
            for asset in new
        ):
            raise stage._InstallStageError("host_successor_asset_not_owned")
        if not record["committed"]:
            _write(journal, _RECEIPT, record)
        legacy_replay_without_ledger = (
            record["committed"]
            and "worker_ledger_enrolled" not in record
            and _read(journal, _WORKER_LEDGER_RECEIPT) is None
            and _read_pool_state_asset(root, _LEDGER_PATH.name, max_bytes=MAX_HIVE_STATE_BYTES) is None
        )
        if not legacy_replay_without_ledger:
            _enroll_worker_ledger(
                root, journal, state_lock,
                allow_initialize=not record["committed"] and not record.get("worker_ledger_enrolled"),
                verify=verify,
            )
        if not record["committed"] and not record.get("worker_ledger_enrolled"):
            record["worker_ledger_enrolled"] = True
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
        for after in new:
            pin = _advance_asset(root, journal, record, previous_assets.get(after.target), after, verify)
            if pin is not None:
                owned[after.target] = pin
        _advance_teamlead_overlays(root, journal, record, old_tree, incoming_tree, verify)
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
        if renew_v1_gpt1 and not record["committed"] and "v1_auth_renewal" not in record:
            stage_scope = _advance_v1_auth(
                root, journal, record, previous_stage, require_masks, project_access,
            )
        pool = _continued_pool_receipt(record, list(pointer[1]), stage_scope)
        for name, old_receipt, new_receipt in (
            (host._POLICY_RECEIPT, record["policy"], policy),
            (host._RECEIPT, record["host"], host_receipt),
            (stage._POOL_SELECTION_RECEIPT, record["pool"], pool),
        ):
            loaded = _read(journal, name)
            if loaded == new_receipt:
                continue
            previous_pool_renewal = (
                name == stage._POOL_SELECTION_RECEIPT and loaded is not None
                and sha256(host._encoded(loaded)).hexdigest() == record.get("interrupted_pool_receipt")
            )
            if (loaded != old_receipt and not previous_pool_renewal) or record["committed"]:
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
