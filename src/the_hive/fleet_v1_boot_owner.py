"""Prepare and publish one installed v1 activation in the privileged install owner."""

from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext, suppress
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
import fcntl
from functools import partial
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import pwd
from secrets import token_hex
import socket
import stat
from typing import TYPE_CHECKING
from zipfile import ZipFile

from dbus import DBusException

if TYPE_CHECKING:
    from the_hive.fleet_gemini_worker_evidence import GeminiWorkerModelProof

from the_hive import fleet_home_broker_install_journal_v2 as journal
from the_hive import fleet_root_system_bus as root
from the_hive.dynamic_teamlead import (
    DynamicTeamleadRequest, ProfileBinding, _eligible_account, _valid_profile_id,
    prepare_dynamic_teamlead, registered_worker_account_profiles,
)
from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketPeer,
    require_gateway_socket_peer,
)
from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
from the_hive.dynamic_worker_coordinator import (
    _DynamicWorkerHomePortV1, _WorkerHomeLeaseEnded, _WorkerHomeNotPublished, _WORKER_HOME_REFUSAL_CODES,
)
from the_hive.dynamic_teamlead_a3_registry import (
    PreparedRootReviewAssignment,
    _REGISTRY_PATH,
    _decode_pool_snapshot,
    _unique_registry_object,
)
from the_hive.codex_usage_credential_authority import (
    CodexUsageCredentialAuthority,
    CredentialAuthorityError,
    ProfileCredentialBinding,
    _OpenAIAccessTokenVerifier,
    _OpenAIProfileQualificationInput,
    _STATE_DIRECTORY_BACKING_ID,
    _StagedV1CanaryAuth,
    _decode_base64url,
    _binding_id as _valid_worker_binding_id,
)
from the_hive.fleet_agent_launcher import _check_v2_program, _check_v2_staged_auth_file
from the_hive.hive_policy import load_common_policy
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    WORKER_OPENAI_AGENT_OVERLAY,
    WORKER_PROJECT_AGENT_OVERLAY,
    WORKER_PROJECT_REQUIREMENTS,
    WORKER_PROJECT_REQUIREMENTS_TARGET,
    ReleasePayloadSourceV2,
    decode_control_release_v2,
    encode_control_release_v2,
    verify_systemd_units_payload,
)
from the_hive.fleet_home_broker_install_host_v2 import _lease_masked_units, _lease_parent, _read_receipt, _systemctl
from the_hive.fleet_home_broker_install_labels_v2 import _STATE_CONTEXT
from the_hive.fleet_home_broker_install_stage_v2 import (
    _DIRECTORY_FLAGS as _INSTALL_DIRECTORY_FLAGS,
    _ControlReleaseHostAsset,
    _ControlReleaseHostAssetPin,
    _InstallStageError,
    _attest_active_control_release_with_systemd_archive,
    _attest_host_asset_projection,
    _install_host_asset_projection,
    _open_at,
    _read_host_asset_pin,
)
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem, _FilesystemIdentity
from the_hive.fleet_home_broker_protocol import (
    AgentStartGeminiSelection,
    ManagedTeamleadEnrollment,
    ManagedTeamleadSlot,
    validate_agent_start_gemini_selection,
)
from the_hive.fleet_worker_executor_endpoint import WORKER_EXECUTOR_CONFIG, worker_executor_config
from the_hive.fleet_worker_credential_enrollment import (
    GeminiWorkerEnrollmentRequest,
    WorkerCredentialEnrollment,
    _read_gemini_enrollments_locked,
    gemini_worker_account_digest,
    publish_gemini_worker_enrollment_locked,
    publish_worker_credential_enrollment_locked,
    read_worker_credential_enrollments_locked,
    worker_credential_route_conflicts,
)
from the_hive.fleet_home_broker_selection_v2 import (
    _POOL_SELECTION_RECEIPT,
    _lease_legacy_source,
    _read_legacy_gemini_credential,
    _read_legacy_gemini_quota,
    _regular_pool_base_bytes,
    _require_protected_v1_stage,
    _require_selected_v1_stage,
    _require_worker_registry_intent,
    _v1_stage_scope,
    read_worker_project_start,
    require_worker_project_start,
)
from the_hive.fleet_registry import (
    MAX_DOCUMENT_BYTES, AuthKind, FleetDynamicWorkerPrincipalV2, FleetRuntimePrincipalV2,
    FleetSnapshot, FleetSnapshotV2, LimitState, Provider, RunnerKind, SecretState,
    plan_runtime_principal_upsert,
)
from the_hive.fleet_registry_v2_migration import _canonical_bytes
from the_hive.fleet_openai_canary_boot import (
    OpenAICanaryInstalledUnit,
    _unit_is_quiescent,
    qualify_openai_canary_boot_units,
    qualify_v1_gateway_boot_units,
)
from the_hive.fleet_legacy_admission_fence import (
    LegacyAdmissionFenceError,
    lease_legacy_admission_fence,
)
from the_hive.fleet_v1_admission_mount import (
    LegacyAdmissionMountError, publish_admission_mount, publish_worker_project_mount, remove_worker_project_mount,
    require_worker_project_mounts_detached, run_worker_host_mount_operation,
)
from the_hive.fleet_v1_boot_preparation import (
    RegularV1Preparation,
    _SELINUX_CONTEXT,
    _decode,
    encode_v1_boot_preparation,
    legacy_admission_identity,
    read_regular_v1_preparation,
    read_v1_boot_preparation,
    regular_v1_preparation_name,
    v1_boot_inputs_sha256,
)
from the_hive.usage_snapshot import UsageEvidenceV2, _check_pool_start_directory, current_account_quota
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.fleet_worker_project_permissions import (
    _decode_worker_permission_plan, _verified_worker_source, apply_worker_project_permissions,
    require_prepared_worker_source, require_worker_return_binding,
    restore_retired_pending_worker_source, restore_worker_project_source,
)
from the_hive.fleet_worker_project_handoff import (
    WORKER_HOME_CLEANUP_FRAME, WORKER_HOME_COMMIT_FRAME, WorkerProjectHandoff, WorkerRuntimeUse,
    lease_worker_project_handoff, send_worker_project_prepared,
)
from the_hive.fleet_worker_assignment_handoff import WorkerProjectReservationQuery
from the_hive.worker_resolution_carrier import WorkerRegistryReservationV2
from the_hive.runtime_account_allocator import AllocationDenied, RuntimeAccountAllocator, _lease_binding_reference_to_document
from the_hive.runtime_process import BoundedProcessError, worker_service_unit_snapshot
from the_hive.worker_spawn_ledger import (
    teamlead_assignment_request_id,
    CompensationStatusV1, FenceEpoch, SpawnPhase, WorkerFailureJournalV1, WorkerFailureOriginV1, WorkerPermissionReceipt,
    WorkerSpawnLedger, WorkerSpawnTicketV2, worker_quarantine_has_a3_journal,
)
from the_hive.worker_spawn_ledger_store import WorkerSpawnLedgerStore, _LEDGER_PATH, _decode_state as _decode_worker_ledger
from the_hive.worktree_lifecycle import RuntimeEndEvidence, UseLease, WorkerUseCompletion
from the_hive.native_worker_project_owner import WorkerProjectReturn


_WORKER_HOME_PARENT = "/var/lib/private"
_WORKER_HOME_OWNER_XATTR = "trusted.the_hive_worker_owner"
_TEAMLEAD_HOME_OWNER_XATTR = "trusted.the_hive_teamlead_owner"


def _worker_home_rejection(order: bytes, reason: str) -> bytes:
    code = _WORKER_HOME_REFUSAL_CODES[reason].encode("ascii")
    return b"worker-home-rejected:" + sha256(order).digest() + b":" + code


@contextmanager
def _require_installed_v1_selection(
    pid1_root: int,
    release: str,
    boot: str,
    registry_sha256: str | None,
    stage: dict,
    *,
    publish: bool = False,
    accept_renewed_access: bool = False,
    shared_admission: bool = False,
):
    if publish and shared_admission:
        root._fail("control2_boot_activation_selection_mismatch")
    owner = (0, 0)
    with ExitStack() as locked:
        try:
            install, name = locked.enter_context(
                _lease_parent(
                    pid1_root, "/usr/lib/the-hive-home-broker/.install-v2", owner
                )
            )
            if publish:
                locked.enter_context(lease_legacy_admission_fence(install))
            receipts = locked.enter_context(
                _open_at(install, name, _INSTALL_DIRECTORY_FLAGS)
            )
            fcntl.flock(receipts, fcntl.LOCK_SH | fcntl.LOCK_NB)
            selected_stage = stage
            if accept_renewed_access:
                receipt = _read_receipt(receipts, owner, name=_POOL_SELECTION_RECEIPT)
                if receipt is not None:
                    authority = receipt["scope"]["authority"]
                    current_stage = authority["v1_stage"]
                    if current_stage != stage:
                        if (
                            {**current_stage, "auth_sha256": stage["auth_sha256"]} != stage
                            or not _valid_worker_binding_id(authority["v1_auth_source_binding"])
                        ):
                            root._fail("control2_boot_activation_selection_mismatch")
                        selected_stage = current_stage
            legacy, selected_sha256 = _require_selected_v1_stage(
                install, receipts, owner, release, boot, registry_sha256, selected_stage
            )
            read_legacy_source, admission_fd = locked.enter_context(
                _lease_legacy_source(pid1_root, legacy, shared_admission=shared_admission)
            )
            _require_protected_v1_stage(pid1_root, owner, selected_stage)
            if selected_stage is not stage:
                stage["auth_sha256"] = selected_stage["auth_sha256"]
        except (KeyError, OSError, TypeError, ValueError, _InstallStageError, LegacyAdmissionFenceError):
            root._fail("control2_boot_activation_selection_mismatch")

        def verify_legacy_source() -> FleetSnapshot:
            try:
                return read_legacy_source()
            except _InstallStageError:
                root._fail("control2_boot_activation_selection_mismatch")

        yield verify_legacy_source, legacy, admission_fd, selected_sha256


def _regular_pool_snapshot(
    registry: root.RootFleetV2RegistryStore,
    raw: bytes,
    selected_sha256: str,
    read_legacy: Callable[[], FleetSnapshot],
    *,
    error_code: str,
    selected_registry_generation: int | None = None,
) -> FleetSnapshotV2:
    """Keep the original pool authority and admit only journaled Worker rows."""
    try:
        _regular_pool_base_bytes(
            raw, selected_sha256, read_legacy,
            lambda: registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
            selected_registry_generation=selected_registry_generation,
        )
        return root._decode_pool_snapshot(raw)
    except (OSError, ValueError, RecursionError, _InstallStageError):
        root._fail(error_code)


@contextmanager
def _lease_matching_activation_registry(
    store: journal._V2InstallActivationJournal,
    owner: journal._InstallJournalOwner,
    binding: journal._V1ActivationBinding,
):
    with ExitStack() as locked:
        try:
            locked.enter_context(
                store._state.existing_pinned_locked(
                    owner.lock_identity, exclusive=True, nonblocking=True
                )
            )
            raw = store._state._read_private_bytes_locked(
                _REGISTRY_PATH, max_bytes=MAX_DOCUMENT_BYTES
            )
            if (
                sha256(raw).hexdigest() != binding.registry_sha256
                or root._decode_pool_snapshot(raw).generation != binding.registry_generation
            ):
                raise ValueError
        except (OSError, ValueError):
            root._fail("control2_boot_activation_selection_mismatch")
        yield


def _require_pid1_state_owner(pid1_state: int, owner: journal._InstallJournalOwner) -> None:
    state = os.fstat(pid1_state)
    lock = os.stat(".hive-state.lock", dir_fd=pid1_state, follow_symlinks=False)
    if (
        (state.st_dev, state.st_ino) != owner.root_identity
        or (lock.st_dev, lock.st_ino) != owner.lock_identity
    ):
        root._fail("control2_boot_activation_invalid")


def prepare_installed_v1_boot(
    *,
    host: root.FleetRootRuntimeHost,
    owner: journal._InstallJournalOwner,
    expected_manifest_sha256: str,
    activation_id: str,
    pending: PendingStartBinding,
    home_parent: root.DirectoryIdentity,
    profile: ProfileBinding,
    usage: UsageEvidenceV2,
    staged_auth: _StagedV1CanaryAuth,
    queen_mcp_peer: GatewaySocketPeer,
    broker_group: int,
    vendor_drop_in: _ControlReleaseHostAsset | None,
    deadline_ns: int,
) -> tuple[journal._V1ActivationBinding, str, bytes]:
    """Qualify the owner's evidence and return exact bytes for independent approval.

    The Home and Queen owners supply their qualified binding and peer. The
    installed state, active release, PID1 view and fresh quota are rechecked
    here. PID1 may load the installed unit definitions to expose their paths.
    Publication rechecks the selected stage under the shared install lock.
    """
    started = root._pid1_now(deadline_ns)
    wall_time = datetime.now(UTC)
    quota = current_account_quota(usage, account_id="GPT1", now=wall_time)
    if (
        quota is None
        or deadline_ns - started
        >= (quota.expires_at - wall_time).total_seconds() * 10**9
    ):
        root._fail("control2_boot_activation_invalid")
    require_gateway_socket_peer(queen_mcp_peer)
    binding, inputs, _slots = _qualify_installed_v1(
        host=host, owner=owner, expected_manifest_sha256=expected_manifest_sha256,
        activation_id=activation_id, pending=pending, home_parent=home_parent,
        profile=profile, staged_auth=staged_auth, queen_mcp_peer=queen_mcp_peer,
        broker_group=broker_group, vendor_drop_in=vendor_drop_in, deadline_ns=deadline_ns,
    )
    inputs.update(deadline_ns=deadline_ns, mcp_peer=asdict(queen_mcp_peer))
    root._installed_boot_participants(inputs)
    completed = replace(binding, preparation_sha256=v1_boot_inputs_sha256(inputs))
    approved = sha256(
        journal._activation_journal_bytes(owner, completed, consumed=False)
    ).hexdigest()
    return completed, approved, encode_v1_boot_preparation(approved, inputs)


def prepare_installed_v1_regular(
    *,
    host: root.FleetRootRuntimeHost,
    owner: journal._InstallJournalOwner,
    expected_manifest_sha256: str,
    preparation_id: str,
    pending: PendingStartBinding,
    home_parent: root.DirectoryIdentity,
    profile: ProfileBinding,
    staged_auth: _StagedV1CanaryAuth,
    broker_group: int,
    vendor_drop_in: _ControlReleaseHostAsset | None,
    deadline_ns: int,
) -> bytes:
    """Prepare the selected Home and installed release for later live Queen requests."""
    binding, inputs, slots = _qualify_installed_v1(
        host=host, owner=owner, expected_manifest_sha256=expected_manifest_sha256,
        activation_id=preparation_id, pending=pending, home_parent=home_parent,
        profile=profile, staged_auth=staged_auth, queen_mcp_peer=None,
        broker_group=broker_group, vendor_drop_in=vendor_drop_in, deadline_ns=deadline_ns,
    )
    root._installed_preparation_participants(inputs, fields=root._V1_REGULAR_FIELDS)
    return RegularV1Preparation(
        preparation_id, binding.boot_id, expected_manifest_sha256, binding.principal_id,
        binding.registry_sha256, inputs, slots,
    ).encode()


def _qualify_installed_v1(
    *,
    host: root.FleetRootRuntimeHost,
    owner: journal._InstallJournalOwner,
    expected_manifest_sha256: str,
    activation_id: str,
    pending: PendingStartBinding,
    home_parent: root.DirectoryIdentity,
    profile: ProfileBinding,
    staged_auth: _StagedV1CanaryAuth,
    queen_mcp_peer: GatewaySocketPeer | None,
    broker_group: int,
    vendor_drop_in: _ControlReleaseHostAsset | None,
    deadline_ns: int,
) -> tuple[journal._V1ActivationBinding, dict, tuple[ManagedTeamleadEnrollment, ...]]:
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or type(host) is not root.FleetRootRuntimeHost
        or type(pending) is not PendingStartBinding
        or type(profile) is not ProfileBinding
        or profile.profile_id != "GPT1"
        or type(broker_group) is not int
        or not 0 < broker_group < 2**32 - 1
    ):
        root._fail("control2_boot_activation_invalid")
    root._pid1_now(deadline_ns)
    if type(staged_auth) is not _StagedV1CanaryAuth or staged_auth.home != pending.home:
        root._fail("control2_boot_activation_invalid")
    try:
        selected_stage = _v1_stage_scope(
            staged_auth,
            ProfileCredentialBinding(profile.profile_id, profile.credential_binding_id),
            pending.identity.mcs_pair,
        )
    except _InstallStageError:
        root._fail("control2_boot_activation_invalid")
    initial = host.snapshot()
    if (
        not initial.reconciled
        or initial.admission_stopped
        or initial.host_generation != 1
        or initial.active_principals_or_agents
        or initial.active_leases_or_reservations
        or initial.pending_registry_or_broker_transactions
        or initial.pending_recoveries
    ):
        root._fail("control2_boot_activation_invalid")
    with host._lock:
        participants = host._bindings
    runner = next(
        item
        for item in participants
        if item.participant is root.RootHostParticipant.RUNNER_UNITS
    )

    journal._validate_owner(owner)
    registry = root.RootFleetV2RegistryStore(
        root._V1_BOOT_STATE_ROOT, expected_lock_identity=owner.lock_identity
    )
    if registry._state._root_identity != owner.root_identity:
        root._fail("control2_boot_activation_invalid")
    with registry._lease_current_snapshot() as snapshot:
        raw_registry = registry._read_bytes()
        if (
            root._decode_pool_snapshot(raw_registry) != snapshot
            or pending.snapshot_generation != snapshot.generation
        ):
            root._fail("control2_activation_selection_mismatch")
        registry._state._verify_held_existing_locks()
    executable = root._validate_executable_pin(pending.executable)
    if (
        pending.identity.agent_id != pending.logical_principal_id
        or pending.identity.executable_fingerprint != executable.fingerprint
        or (pending.backing_uid, pending.backing_gid) != (65534, 65534)
        or pending.home.dev != home_parent.dev
    ):
        root._fail("control2_boot_activation_invalid")

    process = root._NativePid1ProcessOperations()
    unit_name = root.agent_unit_name_for_mcs(pending.identity.mcs_pair)
    with (
        process._lease(os.open, "/proc/1/root", root._DIRECTORY_FLAGS) as pid1_root,
        process._lease(
            root._openat2,
            pid1_root,
            "usr/lib/the-hive-home-broker",
            root._DIRECTORY_FLAGS,
        ) as installed,
        (process.lease_pidfd(queen_mcp_peer.pid) if queen_mcp_peer is not None else nullcontext()) as peer,
        root._RootAgentStartAttempt._lease_native_system_bus() as bus,
        root._lease_installed_v1_home_parent(pid1_root, pending, home_parent),
        root._lease_installed_v1_runtime(pid1_root, broker_group) as (_, runtime),
    ):
        info = os.fstat(installed)
        release, installed_assets, archive = (
            _attest_active_control_release_with_systemd_archive(
                installed,
                (info.st_dev, info.st_ino),
                pid1_root,
                expected_manifest_sha256,
                canary_mcs_pair=pending.identity.mcs_pair,
            )
        )
        boot = root._read_pid1_unit_boot_id(pid1_root)
        if (
            release != pending.release
            or boot != root._control2_boot_id()
            or executable.path == release.launcher_path
        ):
            root._fail("control2_boot_activation_invalid")
        with _require_installed_v1_selection(
            pid1_root,
            expected_manifest_sha256,
            boot,
            sha256(raw_registry).hexdigest() if queen_mcp_peer is not None else None,
            selected_stage,
            accept_renewed_access=queen_mcp_peer is None,
        ) as (read_legacy, legacy, _, selected_sha256):
            legacy_admission = legacy.admission_lock_identity + legacy.owner
            if queen_mcp_peer is None:
                with registry._lease_current_snapshot() as current:
                    if registry._read_bytes() != raw_registry or current != snapshot:
                        root._fail("control2_regular_preparation_invalid")
                    _regular_pool_snapshot(
                        registry, raw_registry, selected_sha256, read_legacy,
                        error_code="control2_regular_preparation_invalid",
                        selected_registry_generation=legacy.selected_registry_generation,
                    )
        if queen_mcp_peer is not None:
            if root.pidfs_identity(peer) != (queen_mcp_peer.pidfs_device, queen_mcp_peer.pidfs_inode):
                root._fail("control2_boot_activation_invalid")
            with (
                process.lease_proc_root() as proc_root,
                process.lease_proc_pid(proc_root, queen_mcp_peer.pid) as proc,
            ):
                credentials = process.read_pid1_start_proc(proc)
                if (credentials.effective_uid, credentials.effective_gid) != (
                    queen_mcp_peer.uid, queen_mcp_peer.gid,
                ):
                    root._fail("control2_boot_activation_invalid")
            root._require_control2_pidfd(peer, queen_mcp_peer.pid)
        with process._lease(
            root._openat2,
            pid1_root,
            executable.path[1:],
            root._FILE_FLAGS | os.O_NONBLOCK,
        ) as fd:
            before = os.fstat(fd)
            mode = stat.S_IMODE(before.st_mode)
            if mode not in (0o555, 0o755) or before.st_nlink != 1:
                root._fail("control2_boot_activation_invalid")
            _check_v2_program(fd, executable, mode)

        if (
            vendor_drop_in is not None
            and vendor_drop_in.target != root._FEDORA_SERVICE_DROP_IN
        ):
            root._fail("control2_boot_activation_invalid")
        vendor = (
            _read_host_asset_pin(pid1_root, vendor_drop_in, (0, 0))
            if vendor_drop_in is not None
            else None
        )
        manager = root._Pid1BootManager(
            root._Pid1StartObserver(
                bus, str(bus.get_name_owner(root._SYSTEMD_NAME)), host, runner
            )
        )
        relay = qualify_openai_canary_boot_units(
            installed_assets,
            service_drop_in=vendor,
            deadline_ns=deadline_ns,
            manager=manager,
        )
        gateway = qualify_v1_gateway_boot_units(
            installed_assets,
            service_drop_in=vendor,
            deadline_ns=deadline_ns,
            manager=manager,
        )
        fragment = root._PRODUCT_UNIT_DIRECTORY + release.agent_unit_template
        instance_drop_in = (
            f"/etc/systemd/system/{unit_name}.d/50-the-hive-v1-openai.conf"
        )
        pins = {asset.target: asset for asset in installed_assets}
        if vendor is not None:
            pins[vendor.target] = vendor
        drop_ins = ((vendor.target,) if vendor is not None else ()) + (
            instance_drop_in,
        )
        agent = manager.unit_state(
            OpenAICanaryInstalledUnit(unit_name, fragment, drop_ins), deadline_ns
        )
        if (agent.active, agent.substate) != ("inactive", "dead") or agent.job_present:
            root._fail("control2_boot_activation_invalid")
        view = root._qualify_pid1_unit_view(
            pid1_root_fd=pid1_root,
            host=host,
            runner_units=runner,
            release=release,
            release_manifest=root.encode_control_release_v2(release),
            expected_manifest_sha256=expected_manifest_sha256,
            systemd_units_payload=archive,
            mcs_pair=pending.identity.mcs_pair,
            approved_host_drop_ins=tuple(
                root._Pid1UnitFileSpec(path, pins[path].mode, pins[path].sha256, "host")
                for path in drop_ins
            ),
            observed_fragment_path=fragment,
            observed_drop_in_paths=drop_ins,
            deadline_ns=deadline_ns,
        )
        if view.boot_id != boot or view.file_identities != tuple(
            pins[path].identity for path in (fragment, *drop_ins)
        ):
            root._fail("control2_boot_activation_invalid")

        binding = journal._V1ActivationBinding(
            activation_id,
            boot,
            release,
            initial.host_generation,
            snapshot.generation,
            selected_sha256,
            pending.logical_principal_id,
        )
        if queen_mcp_peer is None:
            with registry._lease_current_snapshot() as current:
                if current != snapshot or registry._read_bytes() != raw_registry:
                    root._fail("control2_regular_preparation_invalid")
                plan = root._prepare_selected_v1_plan(current, binding.principal_id, profile)
        else:
            plan = root._read_approved_v1_pool_plan(
                registry, binding, profile, deadline_ns=deadline_ns
            )
        if (
            pending.codex_selection
            != root.AgentStartCodexSelection(plan.request.model, plan.request.reasoning)
            or host.snapshot() != initial
        ):
            root._fail("control2_boot_activation_invalid")
        paths = {
            fragment,
            root._CONTROL2_GATEWAY_HELPER,
            *drop_ins,
            *(unit.fragment for unit in (*relay, *gateway)),
        }
        if queen_mcp_peer is None:
            paths.update(root._WORKER_OPENAI_RELAY_PATHS & pins.keys())
        inputs = {
            "schema_version": 1,
            "participants": {
                item.participant.value: item.generation for item in participants
            },
            "state_root_identity": owner.root_identity,
            "state_lock_identity": owner.lock_identity,
            "legacy_admission": legacy_admission,
            "broker_group": broker_group,
            "runtime_directory": asdict(runtime),
            "credential_binding_id": profile.credential_binding_id,
            "staged_auth_sha256": selected_stage["auth_sha256"],
            "backend_account_sha256": staged_auth.account_sha256,
            "home_parent": asdict(home_parent),
            "home": asdict(pending.home),
            "identity": asdict(pending.identity),
            "preparation_ref": pending.preparation_ref,
            "executable_path": executable.path,
            "executable_mode": mode,
            "files": [asdict(pins[path]) for path in sorted(paths)],
        }
        if queen_mcp_peer is not None:
            root._require_control2_pidfd(peer, queen_mcp_peer.pid)
        root._pid1_now(deadline_ns)
        return binding, inputs, () if queen_mcp_peer is not None else legacy.teamlead_slots


def publish_installed_v1_regular(
    *,
    owner: journal._InstallJournalOwner,
    preparation: bytes,
    expected_preparation_sha256: str,
    expected_previous_sha256: str | None = None,
) -> _ControlReleaseHostAssetPin:
    """Publish the approved regular scope while the selected pool and fence are held."""
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or type(owner) is not journal._InstallJournalOwner
        or owner.uid != 0
        or type(preparation) is not bytes
        or sha256(preparation).hexdigest() != expected_preparation_sha256
        or (expected_previous_sha256 is not None and (
            type(expected_previous_sha256) is not str
            or root._UNIT_FILE_SHA256.fullmatch(expected_previous_sha256) is None
        ))
    ):
        root._fail("control2_regular_preparation_invalid")
    scope = RegularV1Preparation.decode(preparation)
    inputs = scope.inputs
    root._installed_preparation_participants(inputs, fields=root._V1_REGULAR_FIELDS)
    try:
        identity = root.BrokerIdentity(**inputs["identity"])
        profile = ProfileCredentialBinding("GPT1", inputs["credential_binding_id"])
        staged = _StagedV1CanaryAuth(
            profile, root.DirectoryIdentity(**inputs["home"]), identity.mcs_pair,
            inputs["staged_auth_sha256"], inputs["backend_account_sha256"],
        )
        selected_stage = _v1_stage_scope(staged, profile, identity.mcs_pair)
        if (
            scope.principal_id != identity.agent_id
            or inputs["state_root_identity"] != list(owner.root_identity)
            or inputs["state_lock_identity"] != list(owner.lock_identity)
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError, _InstallStageError):
        root._fail("control2_regular_preparation_invalid")

    registry = root.RootFleetV2RegistryStore(
        root._V1_BOOT_STATE_ROOT, expected_lock_identity=owner.lock_identity,
    )
    if registry._state._root_identity != owner.root_identity:
        root._fail("control2_regular_preparation_invalid")
    process = root._NativePid1ProcessOperations()
    with (
        process._lease(os.open, "/proc/1/root", root._DIRECTORY_FLAGS) as pid1_root,
        process._lease(
            root._openat2, pid1_root, str(root._V1_BOOT_STATE_ROOT).removeprefix("/"),
            root._DIRECTORY_FLAGS,
        ) as pid1_state,
        process._lease(root._openat2, pid1_root, root._POOL_USAGE_DIRECTORY, root._DIRECTORY_FLAGS) as usage_fd,
        root._lease_installed_v1_runtime(pid1_root, inputs["broker_group"]) as (runtime_fd, runtime),
        _require_installed_v1_selection(
            pid1_root, scope.release_sha256, scope.boot_id, scope.registry_sha256,
            selected_stage, publish=True,
        ) as (verify_legacy_source, legacy, admission_fd, _),
        registry._state.existing_pinned_locked(owner.lock_identity, exclusive=True, nonblocking=True),
    ):
        _require_pid1_state_owner(pid1_state, owner)
        _check_pool_start_directory(usage_fd, legacy.owner[0], inputs["broker_group"])
        raw_registry = registry._read_bytes()
        if (
            scope.boot_id != root._read_pid1_unit_boot_id(pid1_root)
            or runtime != root.DirectoryIdentity(**inputs["runtime_directory"])
            or legacy_admission_identity(inputs) != legacy.admission_lock_identity + legacy.owner
            or scope.teamlead_slots != legacy.teamlead_slots
        ):
            root._fail("control2_regular_preparation_invalid")
        root._prepare_selected_v1_plan(
            _regular_pool_snapshot(
                registry, raw_registry, scope.registry_sha256, verify_legacy_source,
                error_code="control2_regular_preparation_invalid",
                selected_registry_generation=legacy.selected_registry_generation,
            ),
            scope.principal_id,
            ProfileBinding(profile.profile_id, profile.binding_id),
        )
        previous = read_regular_v1_preparation(pid1_root, boot_id=scope.boot_id, release_sha256=scope.release_sha256)
        previous_bytes = None if previous is None else previous.encode()
        if previous_bytes != preparation and (
            None if previous_bytes is None else sha256(previous_bytes).hexdigest()
        ) != expected_previous_sha256:
            root._fail("control2_regular_preparation_changed")
        # A regular authorization uses the existing legacy admission fence. It
        # never reads, consumes, or changes the one-use Boot journal or witness.
        verify_legacy_source()
        try:
            publish_admission_mount(runtime_fd, admission_fd, legacy_admission_identity(inputs))
        except LegacyAdmissionMountError:
            root._fail("control2_regular_preparation_invalid")
        name = regular_v1_preparation_name(scope.release_sha256)
        asset = _ControlReleaseHostAsset(
            f"/run/{name}", ReleasePayloadSourceV2(name, 0o400, preparation), _SELINUX_CONTEXT,
        )

        def verify_publication(*_args: object) -> None:
            registry._state._verify_held_existing_locks()
            if registry._read_bytes() != raw_registry:
                root._fail("control2_regular_preparation_invalid")
            verify_legacy_source()

        if previous_bytes is not None and previous_bytes != preparation:
            return _replace_regular_preparation(
                pid1_root, identity.mcs_pair, asset, previous_bytes,
                expected_preparation_sha256, verify_publication,
            )
        (published,) = _install_host_asset_projection(
            pid1_root, (asset,), (0, 0), before_publication=verify_publication,
        )
        return published


def _replace_regular_preparation(
    root_fd: int,
    mcs_pair: str,
    asset: _ControlReleaseHostAsset,
    previous: bytes,
    next_digest: str,
    verify_publication: Callable[[], None],
) -> _ControlReleaseHostAssetPin:
    """Publish the new bytes atomically under the existing masked-unit window."""
    owner = (0, 0)
    previous_asset = replace(asset, member=replace(asset.member, data=previous))
    staged_name = f".the-hive-regular-v1-{next_digest}.next"
    staged_asset = replace(asset, target=f"/run/{staged_name}")
    with (
        _lease_masked_units(root_fd, owner, mcs_pair) as require_masks,
        _lease_parent(root_fd, asset.target, owner) as (directory, final_name),
    ):
        prior = _read_host_asset_pin(root_fd, previous_asset, owner)
        (staged,) = _install_host_asset_projection(root_fd, (staged_asset,), owner)
        verify_publication()
        require_masks()
        if (
            _read_host_asset_pin(root_fd, previous_asset, owner) != prior
            or _read_host_asset_pin(root_fd, staged_asset, owner) != staged
        ):
            root._fail("control2_regular_preparation_changed")
        os.replace(staged_name, final_name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
        published = _read_host_asset_pin(root_fd, asset, owner)
        if published.identity != staged.identity:
            root._fail("control2_regular_preparation_changed")
        return published


@dataclass(frozen=True, slots=True, repr=False)
class _StagedGeminiWorkerHome:
    principal_id: str
    home: root.DirectoryIdentity
    mcs_pair: str
    selection: AgentStartGeminiSelection

    def __post_init__(self) -> None:
        validate_agent_start_gemini_selection(self.selection, principal_id=self.principal_id)
        root.agent_unit_name_for_mcs(self.mcs_pair)


_WorkerHomeBinding = _StagedV1CanaryAuth | _StagedGeminiWorkerHome


def _decode_worker_home_binding(fields: dict) -> _WorkerHomeBinding:
    home = root.DirectoryIdentity(**fields["home"])
    if "selection" in fields:
        return _StagedGeminiWorkerHome(
            fields["principal_id"], home, fields["mcs_pair"],
            AgentStartGeminiSelection(**fields["selection"]),
        )
    auth = _StagedV1CanaryAuth(
        ProfileCredentialBinding(**fields["profile"]), home, fields["mcs_pair"],
        fields["auth_sha256"], fields["account_sha256"],
    )
    if any(root._UNIT_FILE_SHA256.fullmatch(item) is None for item in (auth.auth_sha256, auth.account_sha256)):
        raise ValueError("root_worker_home_scope_unverified")
    return auth


def _check_worker_home_binding(
    home_fd: int, auth: _WorkerHomeBinding, owner: tuple[int, int],
) -> None:
    if type(auth) is _StagedGeminiWorkerHome:
        if not LocalFleetHomeV2Filesystem()._lstat_absent(home_fd, "auth.json"):
            root._fail("root_worker_home_scope_unverified")
    else:
        _check_v2_staged_auth_file(home_fd, auth.auth_sha256, auth.mcs_pair, owner=owner)


@dataclass(frozen=True, slots=True, repr=False)
class _CommittedWorkerHome:
    ticket_id: str
    fence_epoch: FenceEpoch
    boot_id: str
    identity: _FilesystemIdentity
    auth: _WorkerHomeBinding

    def encode(self) -> bytes:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "_CommittedWorkerHome":
        try:
            data = json.loads(raw.decode("utf-8"))
            identity = _FilesystemIdentity(**data["identity"])
            result = cls(
                data["ticket_id"], FenceEpoch(**data["fence_epoch"]), data["boot_id"], identity,
                _decode_worker_home_binding(data["auth"]),
            )
            if (
                result.encode() != raw
                or type(result.ticket_id) is not str
                or not result.ticket_id
                or root._UNIT_BOOT_ID.fullmatch(result.boot_id) is None
                or any(type(value) is not int or value < 0 for value in asdict(identity).values())
                or identity.inode <= 0
                or identity.mode != (stat.S_IFDIR | 0o700)
                or (identity.uid, identity.gid) != (_STATE_DIRECTORY_BACKING_ID, _STATE_DIRECTORY_BACKING_ID)
                or result.auth.home != root.DirectoryIdentity(identity.device, identity.inode, identity.mode)
            ):
                raise ValueError
            return result
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise root.RootSystemBusError("root_worker_home_scope_unverified") from exc


@dataclass(frozen=True, slots=True, repr=False)
class _TeamleadRunnerOrder:
    release: ControlReleaseSpecV2
    request: DynamicTeamleadRequest

    def encode(self) -> bytes:
        return json.dumps({
            "release": encode_control_release_v2(self.release).decode("utf-8"),
            "request": asdict(self.request),
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "_TeamleadRunnerOrder":
        try:
            fields = json.loads(raw.decode("utf-8"))
            manifest = fields["release"].encode("utf-8")
            order = cls(
                decode_control_release_v2(manifest, json.loads(manifest)["payload_version"]),
                DynamicTeamleadRequest(**fields["request"]),
            )
            if order.encode() == raw:
                return order
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            pass
        root._fail("root_teamlead_runner_order_unverified")


@dataclass(frozen=True, slots=True, repr=False)
class _WorkerHomeCommitOrder:
    release: ControlReleaseSpecV2
    snapshot_generation: int
    identity: root.BrokerIdentity
    request_id: str
    ledger_revision: int
    lease_reference: str
    profile_id: str | None
    usage_account_id: str | None = None
    renewed_binding_id: str | None = None
    lease_expires_at_utc: str | None = None
    gemini_selection: AgentStartGeminiSelection | None = None

    def encode(self) -> bytes:
        document = {
            "release": encode_control_release_v2(self.release).decode("utf-8"),
            "snapshot_generation": self.snapshot_generation,
            "identity": asdict(self.identity),
            "request_id": self.request_id,
            "ledger_revision": self.ledger_revision,
            "lease_reference": self.lease_reference,
            "profile_id": self.profile_id,
            "usage_account_id": self.usage_account_id,
        }
        if self.renewed_binding_id is not None:
            document["renewed_binding_id"] = self.renewed_binding_id
        if self.lease_expires_at_utc is not None:
            document["lease_expires_at_utc"] = self.lease_expires_at_utc
        if self.gemini_selection is not None:
            document["gemini_selection"] = asdict(self.gemini_selection)
        return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "_WorkerHomeCommitOrder":
        try:
            fields = json.loads(raw.decode("utf-8"))
            manifest = fields.pop("release").encode("utf-8")
            fields["identity"] = root.BrokerIdentity(**fields["identity"])
            if "gemini_selection" in fields:
                fields["gemini_selection"] = AgentStartGeminiSelection(**fields["gemini_selection"])
            order = cls(decode_control_release_v2(manifest, json.loads(manifest)["payload_version"]), **fields)
            if order.gemini_selection is None:
                _valid_profile_id(order.profile_id)
            else:
                validate_agent_start_gemini_selection(order.gemini_selection, principal_id=order.identity.agent_id)
                if (
                    order.profile_id is not None or order.usage_account_id is not None
                    or order.renewed_binding_id is not None or order.lease_expires_at_utc is None
                ):
                    raise ValueError
            if order.usage_account_id is not None:
                _valid_profile_id(order.usage_account_id)
            if order.renewed_binding_id is not None:
                _valid_worker_binding_id(order.renewed_binding_id)
            if order.lease_expires_at_utc is not None:
                expires = datetime.fromisoformat(order.lease_expires_at_utc)
                if expires.tzinfo is None or expires.astimezone(UTC).isoformat() != order.lease_expires_at_utc:
                    raise ValueError
            if (
                not order.identity.agent_id.startswith("dw-")
                or (order.renewed_binding_id is not None and order.lease_expires_at_utc is None)
                or type(order.request_id) is not str
                or not 1 <= len(order.request_id) <= 256
                or type(order.snapshot_generation) is not int
                or not 1 <= order.snapshot_generation <= root.MAX_CHPB_GENERATION
                or type(order.ledger_revision) is not int
                or order.ledger_revision <= 0
                or not isinstance(order.lease_reference, str)
                or order.encode() != raw
            ):
                raise ValueError
            return order
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise root.RootSystemBusError("root_worker_home_scope_unverified") from exc


@dataclass(frozen=True, slots=True, repr=False)
class _WorkerHomeCleanupOrder:
    release: ControlReleaseSpecV2
    revision: int
    home: _CommittedWorkerHome

    def encode(self) -> bytes:
        return json.dumps({
            "release": encode_control_release_v2(self.release).decode("utf-8"),
            "revision": self.revision,
            "home": self.home.encode().decode("utf-8"),
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "_WorkerHomeCleanupOrder":
        try:
            data = json.loads(raw.decode("utf-8"))
            manifest = data["release"].encode("utf-8")
            order = cls(
                decode_control_release_v2(manifest, json.loads(manifest)["payload_version"]),
                data["revision"], _CommittedWorkerHome.decode(data["home"].encode("utf-8")),
            )
            if type(order.revision) is not int or order.revision <= 0 or order.encode() != raw:
                raise ValueError
            return order
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise root.RootSystemBusError("root_worker_home_scope_unverified") from exc


def _read_worker_home_grant(
    snapshot: FleetSnapshotV2, ledger_bytes: bytes, order: _WorkerHomeCommitOrder,
) -> WorkerSpawnTicketV2:
    state = _decode_worker_ledger(ledger_bytes)
    ticket = next((item for item in state.tickets if item.request_id == order.request_id), None)
    if (
        snapshot.generation != order.snapshot_generation
        or ticket is None
        or ticket.phase is not SpawnPhase.PROJECTED
        or ticket.fence_epoch.value != order.identity.fencing_epoch
        or ticket.ledger_revision.value != order.ledger_revision
        or ticket.lease_binding_reference is None
        or _lease_binding_reference_to_document(ticket.lease_binding_reference) != order.lease_reference
        or any(row.principal_id == order.identity.agent_id for row in snapshot.runtime_principals)
    ):
        root._fail("root_worker_home_scope_unverified")
    return ticket


def _read_worker_home_commit(
    snapshot: FleetSnapshotV2, ledger_bytes: bytes, order: _WorkerHomeCommitOrder,
) -> tuple[WorkerSpawnTicketV2, str, ProfileCredentialBinding]:
    ticket = _read_worker_home_grant(snapshot, ledger_bytes, order)
    matches = [
        row for row in snapshot.accounts
        if root._RootWorkerUsageProvider._digest("account", row.account_id) == ticket.account_binding_digest
    ]
    if len(matches) != 1 or not _eligible_account(matches[0]).credential_binding_id:
        root._fail("root_worker_home_scope_unverified")
    account = matches[0]
    return ticket, account.account_id, ProfileCredentialBinding(order.profile_id, account.credential_binding_id)


def _read_gemini_worker_home_commit(
    registry: root.RootFleetV2RegistryStore,
    snapshot: FleetSnapshotV2,
    ledger_bytes: bytes,
    order: _WorkerHomeCommitOrder,
) -> WorkerSpawnTicketV2:
    ticket = _read_worker_home_grant(snapshot, ledger_bytes, order)
    selected = order.gemini_selection
    if selected is None or ticket.account_binding_digest != gemini_worker_account_digest(selected):
        root._fail("root_worker_home_scope_unverified")
    account = next((row for row in snapshot.accounts if row.account_id == selected.account_id), None)
    if (
        account is None or not account.enabled or account.provider is not Provider.GEMINI_API
        or account.auth_kind is not AuthKind.API_KEY or account.secret_state is not SecretState.CONFIGURED
        or _read_gemini_enrollments_locked(registry)[1].get(selected.account_id) != selected.credential_binding_id
    ):
        raise _WorkerHomeNotPublished("Worker credential changed")
    return ticket


@dataclass(frozen=True, slots=True, repr=False)
class _WorkerProjectHomeOrder:
    release: ControlReleaseSpecV2
    snapshot_generation: int
    identity: root.BrokerIdentity
    preparation_ref: str
    executable: root.AgentStartExecutablePin
    ticket_id: str
    fence_epoch: FenceEpoch
    boot_id: str
    auth: _WorkerHomeBinding

    def encode(self) -> bytes:
        return json.dumps({
            "release": encode_control_release_v2(self.release).decode("utf-8"),
            "snapshot_generation": self.snapshot_generation,
            "identity": asdict(self.identity),
            "preparation_ref": self.preparation_ref,
            "executable": asdict(self.executable),
            "ticket_id": self.ticket_id,
            "fence_epoch": self.fence_epoch.value,
            "boot_id": self.boot_id,
            "auth": asdict(self.auth),
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "_WorkerProjectHomeOrder":
        try:
            fields = json.loads(raw.decode("utf-8"))
            manifest = fields["release"].encode("utf-8")
            release = decode_control_release_v2(manifest, json.loads(manifest)["payload_version"])
            order = cls(
                release, fields["snapshot_generation"], root.BrokerIdentity(**fields["identity"]),
                fields["preparation_ref"], root._validate_executable_pin(root.AgentStartExecutablePin(**fields["executable"])),
                fields["ticket_id"], FenceEpoch(fields["fence_epoch"]), fields["boot_id"],
                _decode_worker_home_binding(fields["auth"]),
            )
            if (
                order.encode() != raw
                or type(order.snapshot_generation) is not int
                or not 1 <= order.snapshot_generation <= root.MAX_CHPB_GENERATION
                or type(order.preparation_ref) is not str
                or not order.preparation_ref
                or type(order.ticket_id) is not str
                or not order.ticket_id
                or root._UNIT_BOOT_ID.fullmatch(order.boot_id) is None
                or order.identity.executable_fingerprint != order.executable.fingerprint
                or order.identity.mcs_pair != order.auth.mcs_pair
                or order.auth.home.mode != (stat.S_IFDIR | 0o700)
                or (
                    type(order.auth) is _StagedGeminiWorkerHome
                    and order.auth.principal_id != order.identity.agent_id
                )
            ):
                raise ValueError
            return order
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise root.RootSystemBusError("root_worker_home_scope_unverified") from exc


def _encode_worker_project_home(binding: PendingStartBinding, home: object) -> bytes:
    if type(home) is not _CommittedWorkerHome or binding.home != home.auth.home:
        root._fail("root_worker_home_scope_unverified")
    if type(home.auth) is _StagedGeminiWorkerHome:
        if (
            binding.gemini_selection != home.auth.selection
            or binding.codex_selection is not None
            or binding.logical_principal_id != home.auth.principal_id
        ):
            root._fail("root_worker_home_scope_unverified")
    elif binding.gemini_selection is not None:
        root._fail("root_worker_home_scope_unverified")
    return _WorkerProjectHomeOrder(
        binding.release, binding.snapshot_generation, binding.identity, binding.preparation_ref,
        binding.executable, home.ticket_id, home.fence_epoch, home.boot_id, home.auth,
    ).encode()


def _reopen_worker_project_home(
    parent_fd: int, order: _WorkerProjectHomeOrder, worker: FleetDynamicWorkerPrincipalV2, generation: int,
    ticket: WorkerSpawnTicketV2,
) -> tuple[PendingStartBinding, _CommittedWorkerHome]:
    """Re-attest the selected Home against the durable Worker lease."""
    if (
        order.identity.agent_id != worker.principal_id
        or order.ticket_id != worker.ticket_id
        or order.fence_epoch.value != worker.ticket_fence_epoch
        or order.snapshot_generation != generation
        or order.boot_id != root._control2_boot_id()
        or ticket.ticket_id != worker.ticket_id
        or ticket.lease_binding_reference != worker.lease_binding_reference
    ):
        root._fail("root_worker_home_scope_unverified")
    gemini = order.auth.selection if type(order.auth) is _StagedGeminiWorkerHome else None
    if gemini is not None and (
        order.auth.principal_id != worker.principal_id
        or (gemini.model, gemini.reasoning) != (worker.model, worker.reasoning)
        or ticket.account_binding_digest != gemini_worker_account_digest(gemini)
    ):
        root._fail("root_worker_home_scope_unverified")
    _require_worker_home_parent(parent_fd)
    mcs_pair = order.identity.mcs_pair
    name = root.agent_start_home_path_for_mcs(mcs_pair).rsplit("/", 1)[-1]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with _open_at(parent_fd, name, flags) as home_fd:
        inspected = LocalFleetHomeV2Filesystem.parent_identity(home_fd)
        if (
            root.DirectoryIdentity(inspected.device, inspected.inode, inspected.mode) != order.auth.home
            or (inspected.uid, inspected.gid) != (_STATE_DIRECTORY_BACKING_ID, _STATE_DIRECTORY_BACKING_ID)
            or os.getxattr(home_fd, "security.selinux").rstrip(b"\0")
            != f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}".encode("ascii")
            or os.getxattr(home_fd, _WORKER_HOME_OWNER_XATTR)
            != _worker_home_owner(ticket, order.boot_id, order.auth)
        ):
            root._fail("root_worker_home_scope_unverified")
        _check_worker_home_binding(home_fd, order.auth, (inspected.uid, inspected.gid))
    binding = PendingStartBinding(
        order.release, generation, worker.principal_id, order.identity, order.auth.home, order.preparation_ref,
        inspected.uid, inspected.gid, order.executable,
        root.AgentStartCodexSelection(worker.model, worker.reasoning) if gemini is None else None,
        gemini_selection=gemini,
    )
    return binding, _CommittedWorkerHome(order.ticket_id, order.fence_epoch, order.boot_id, inspected, order.auth)


def _worker_selection_matches(binding: PendingStartBinding, worker: FleetDynamicWorkerPrincipalV2) -> bool:
    gemini = binding.gemini_selection
    if gemini is None:
        return binding.codex_selection == root.AgentStartCodexSelection(worker.model, worker.reasoning)
    return binding.codex_selection is None and (gemini.model, gemini.reasoning) == (worker.model, worker.reasoning)


def _require_worker_home_parent(parent_fd: int) -> None:
    parent = os.fstat(parent_fd)
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or os.readlink(f"/proc/self/fd/{parent_fd}") != _WORKER_HOME_PARENT
        or (parent.st_uid, parent.st_gid, parent.st_mode) != (0, 0, stat.S_IFDIR | 0o700)
    ):
        root._fail("root_worker_home_scope_unverified")


def _publish_installed_worker_slot_overlay(
    pid1_root: int, parent_fd: int, registry: root.RootFleetV2RegistryStore,
    binding: PendingStartBinding, home: _CommittedWorkerHome,
    permissions: WorkerPermissionReceipt, systemd_archive: bytes, *, deadline_ns: int,
) -> tuple[_ControlReleaseHostAssetPin, RegularV1Preparation]:
    """Project the active release's signed drop-in onto one granted Worker slot."""
    root._pid1_now(deadline_ns)
    if (
        os.geteuid() != 0
        or os.getegid() != 0
        or type(registry) is not root.RootFleetV2RegistryStore
        or type(binding) is not PendingStartBinding
        or type(binding.identity) is not root.BrokerIdentity
        or type(home) is not _CommittedWorkerHome
        or binding.logical_principal_id != binding.identity.agent_id
        or not binding.logical_principal_id.startswith("dw-")
        or binding.home != home.auth.home
        or binding.identity.mcs_pair != home.auth.mcs_pair
        or not os.path.samestat(os.fstat(pid1_root), os.stat("/proc/1/root"))
    ):
        root._fail("root_worker_unit_scope_unverified")
    _require_worker_home_parent(parent_fd)
    boot = root._read_pid1_unit_boot_id(pid1_root)
    release_sha = sha256(encode_control_release_v2(binding.release)).hexdigest()
    scope = read_regular_v1_preparation(pid1_root, boot_id=boot, release_sha256=release_sha)
    if (
        scope is None
        or boot != home.boot_id
        or tuple(scope.inputs["state_root_identity"]) != registry._state._root_identity
        or tuple(scope.inputs["state_lock_identity"]) != registry._lock_identity
        or scope.inputs["identity"]["mcs_pair"] == binding.identity.mcs_pair
    ):
        root._fail("root_worker_unit_scope_unverified")
    parent = os.fstat(parent_fd)
    parent_identity = root.DirectoryIdentity(parent.st_dev, parent.st_ino, parent.st_mode)
    root._require_root_prepared_home(parent_fd, parent_identity, binding)
    with registry._lease_current_snapshot() as snapshot:
        worker = require_worker_project_start(
            snapshot, registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
            binding.logical_principal_id, permissions,
        )
        if (
            binding.snapshot_generation != snapshot.generation
            or not _worker_selection_matches(binding, worker)
            or home.ticket_id != worker.ticket_id
            or home.fence_epoch.value != worker.ticket_fence_epoch
        ):
            root._fail("root_worker_unit_scope_unverified")
        pin = _publish_managed_runner_overlay(
            pid1_root, binding.release, binding.identity.mcs_pair, systemd_archive,
            deadline_ns=deadline_ns, worker_project=True,
        )
    return pin, scope


def _publish_managed_runner_overlay(
    pid1_root: int, release: ControlReleaseSpecV2, mcs_pair: str, systemd_archive: bytes, *,
    deadline_ns: int, worker_project: bool = False,
) -> _ControlReleaseHostAssetPin:
    """Project the signed OpenAI drop-in while the caller holds its role reservation."""
    root._pid1_now(deadline_ns)
    unit = root.agent_unit_name_for_mcs(mcs_pair)
    inactive = (("", "", "retired"), ("", "", "not-found"))
    if worker_service_unit_snapshot(unit) not in inactive:
        root._fail("root_worker_unit_scope_unverified")
    members = {
        item.relative_path: item
        for item in verify_systemd_units_payload(release, systemd_archive, include_worker_overlay=True)
    }
    overlay_path = WORKER_PROJECT_AGENT_OVERLAY if worker_project else WORKER_OPENAI_AGENT_OVERLAY
    member = members.get(overlay_path)
    requirements = members.get(WORKER_PROJECT_REQUIREMENTS) if worker_project else None
    if member is None or (worker_project and requirements is None):
        root._fail("root_worker_unit_scope_unverified")
    policy_asset = None
    policy_pin = None
    with ZipFile(BytesIO(systemd_archive), allowZip64=False) as archive:
        contents = archive.read(member.relative_path)
        if requirements is not None:
            policy_asset = _ControlReleaseHostAsset(
                WORKER_PROJECT_REQUIREMENTS_TARGET,
                ReleasePayloadSourceV2(
                    requirements.relative_path, requirements.mode, archive.read(requirements.relative_path),
                ),
                b"system_u:object_r:etc_t:s0",
            )
            policy_pin = _read_host_asset_pin(pid1_root, policy_asset, (0, 0))
    asset = _ControlReleaseHostAsset(
        root._worker_openai_drop_in_path(unit),
        ReleasePayloadSourceV2(member.relative_path, member.mode, contents),
        b"system_u:object_r:systemd_unit_file_t:s0",
    )
    root._pid1_now(deadline_ns)
    with _lease_parent(pid1_root, f"/etc/systemd/system/{unit}.d", (0, 0)) as (directory, name):
        try:
            os.mkdir(name, 0o755, dir_fd=directory)
        except FileExistsError:
            pass
        (pin,) = _install_host_asset_projection(pid1_root, (asset,), (0, 0))
        os.fsync(directory)
    reload_needed = _systemctl(deadline_ns, "show", "--value", "--property=NeedDaemonReload", "--", unit)
    if reload_needed == b"yes\n":
        _systemctl(deadline_ns, "daemon-reload")
        reload_needed = _systemctl(deadline_ns, "show", "--value", "--property=NeedDaemonReload", "--", unit)
    if (
        reload_needed != b"no\n"
        or worker_service_unit_snapshot(unit) not in inactive
        or _read_host_asset_pin(pid1_root, asset, (0, 0)) != pin
        or (policy_asset is not None and _read_host_asset_pin(pid1_root, policy_asset, (0, 0)) != policy_pin)
    ):
        root._fail("root_worker_unit_scope_unverified")
    return pin


@dataclass(frozen=True, slots=True, repr=False)
class _InstalledWorkerProjectAuthority:
    pid1_root: int
    home_parent: int
    runtime_fd: int
    registry: root.RootFleetV2RegistryStore
    systemd_archive: bytes
    inspect_unit: Callable[[OpenAICanaryInstalledUnit, int], root._BootUnitState]
    operator_owner: tuple[int, int]
    gpt1_auth: _StagedV1CanaryAuth | None = None
    read_selected_pool_base: Callable[[bytes], bytes] | None = None
    teamlead_slots: tuple[ManagedTeamleadEnrollment, ...] = ()
    regular_scope: RegularV1Preparation | None = None
    read_legacy_gemini_credential: Callable[[str], bytes] | None = None
    read_legacy_gemini_quota: Callable[[], dict[str, bytes | None]] | None = None


@contextmanager
def _lease_worker_unit_inspection(
    deadline_ns: int,
) -> Iterator[Callable[[OpenAICanaryInstalledUnit, int], root._BootUnitState]]:
    with root._RootAgentStartAttempt._lease_native_system_bus() as bus:
        sender = bus.call_blocking(
            root._DBUS_NAME, root._DBUS_PATH, root._DBUS_INTERFACE, "GetNameOwner", "s", (root._SYSTEMD_NAME,),
            timeout=(deadline_ns - root._pid1_now(deadline_ns)) / 1e9,
        )
        observer = root._Pid1StartObserver(bus, str(sender), None, None)
        observer._check_owner(deadline_ns)
        yield root._Pid1BootManager(observer).unit_state


@contextmanager
def _lease_installed_worker_project_authority(
    release: ControlReleaseSpecV2, *, deadline_ns: int,
) -> Iterator[_InstalledWorkerProjectAuthority]:
    """Reopen the privileged preparation inputs from the approved installed generation."""
    root._pid1_now(deadline_ns)
    if type(release) is not ControlReleaseSpecV2:
        root._fail("root_worker_unit_scope_unverified")
    release_sha = sha256(encode_control_release_v2(release)).hexdigest()
    process = root._NativePid1ProcessOperations()
    with ExitStack() as held:
        pid1_root = held.enter_context(process._lease(os.open, "/proc/1/root", root._DIRECTORY_FLAGS))
        boot = root._read_pid1_unit_boot_id(pid1_root)
        scope = read_regular_v1_preparation(pid1_root, boot_id=boot, release_sha256=release_sha)
        if scope is None or boot != root._control2_boot_id():
            root._fail("root_worker_unit_scope_unverified")
        inputs = scope.inputs
        root._installed_preparation_participants(inputs, fields=root._V1_REGULAR_FIELDS)
        owner = journal._InstallJournalOwner(
            0, tuple(inputs["state_root_identity"]), tuple(inputs["state_lock_identity"]),
        )
        registry = root.RootFleetV2RegistryStore(root._V1_BOOT_STATE_ROOT, expected_lock_identity=owner.lock_identity)
        pid1_state = held.enter_context(process._lease(
            root._openat2, pid1_root, str(root._V1_BOOT_STATE_ROOT).removeprefix("/"), root._DIRECTORY_FLAGS,
        ))
        _require_pid1_state_owner(pid1_state, owner)
        if registry._state._root_identity != owner.root_identity:
            root._fail("root_worker_unit_scope_unverified")

        identity = root.BrokerIdentity(**inputs["identity"])
        if scope.principal_id != identity.agent_id:
            root._fail("root_worker_unit_scope_unverified")
        profile = ProfileCredentialBinding("GPT1", inputs["credential_binding_id"])
        auth = _StagedV1CanaryAuth(
            profile,
            root.DirectoryIdentity(**inputs["home"]), identity.mcs_pair,
            inputs["staged_auth_sha256"], inputs["backend_account_sha256"],
        )
        verify_legacy_source, legacy, _, selected_sha = held.enter_context(_require_installed_v1_selection(
            pid1_root, release_sha, boot, scope.registry_sha256, _v1_stage_scope(auth, profile, identity.mcs_pair),
            shared_admission=True,
        ))
        if (
            legacy_admission_identity(inputs) != legacy.admission_lock_identity + legacy.owner
            or scope.teamlead_slots != legacy.teamlead_slots
        ):
            root._fail("root_worker_unit_scope_unverified")
        with registry._lease_current_snapshot():
            _regular_pool_snapshot(
                registry, registry._read_bytes(), selected_sha, verify_legacy_source,
                error_code="root_worker_unit_scope_unverified",
                selected_registry_generation=legacy.selected_registry_generation,
            )

        def read_selected_pool_base(raw: bytes) -> bytes:
            return _regular_pool_base_bytes(
                raw, selected_sha, verify_legacy_source,
                lambda: registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
                selected_registry_generation=legacy.selected_registry_generation,
            )
        installed = held.enter_context(process._lease(
            root._openat2, pid1_root, "usr/lib/the-hive-home-broker", root._DIRECTORY_FLAGS,
        ))
        installed_info = os.fstat(installed)
        confirmed, _, archive = _attest_active_control_release_with_systemd_archive(
            installed, (installed_info.st_dev, installed_info.st_ino), pid1_root, release_sha,
            canary_mcs_pair=identity.mcs_pair,
        )
        runtime_fd, runtime = held.enter_context(root._lease_installed_v1_runtime(pid1_root, inputs["broker_group"]))
        # Home publication syncs the parent directory after the atomic rename.
        home_parent = held.enter_context(process._lease(
            root._openat2, pid1_root, _WORKER_HOME_PARENT.removeprefix("/"),
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
        ))
        _require_worker_home_parent(home_parent)
        if (
            confirmed != release
            or runtime != root.DirectoryIdentity(**inputs["runtime_directory"])
            or read_regular_v1_preparation(pid1_root, boot_id=boot, release_sha256=release_sha) != scope
        ):
            root._fail("root_worker_unit_scope_unverified")
        inspect_unit = held.enter_context(_lease_worker_unit_inspection(deadline_ns))

        def read_gemini_credential(account_id: str) -> bytes:
            root._pid1_now(deadline_ns)
            key = _read_legacy_gemini_credential(
                pid1_root, legacy, verify_legacy_source, account_id
            )
            root._pid1_now(deadline_ns)
            return key

        def read_gemini_quota() -> dict[str, bytes | None]:
            root._pid1_now(deadline_ns)
            quota = _read_legacy_gemini_quota(pid1_root, legacy, verify_legacy_source)
            root._pid1_now(deadline_ns)
            return quota

        yield _InstalledWorkerProjectAuthority(
            pid1_root,
            home_parent,
            runtime_fd,
            registry,
            archive,
            inspect_unit,
            legacy.owner,
            auth,
            read_selected_pool_base,
            legacy.teamlead_slots,
            scope,
            read_legacy_gemini_credential=read_gemini_credential,
            read_legacy_gemini_quota=read_gemini_quota,
        )


def prepare_worker_project_handoff_once(
    connection: socket.socket,
    borrow_worktree: Callable[
        [WorkerProjectHandoff, int, int], AbstractContextManager[tuple[UseLease, int, Callable[[], None]]],
    ],
    *, deadline_ns: int,
) -> tuple[root._PrivilegedPid1UnitView, root.DirectoryIdentity]:
    """Prepare a granted Worker using only the registered lease named by the broker."""
    with lease_worker_project_handoff(
        connection, root._NativePid1ProcessOperations(), deadline_ns=deadline_ns,
    ) as (request, owner_pidfd, home_bytes, read_permissions):
        order = _WorkerProjectHomeOrder.decode(home_bytes)
        if request.principal_id != order.identity.agent_id:
            root._fail("root_worker_project_start_unverified")
        with (
            borrow_worktree(request, owner_pidfd, deadline_ns) as (lease, source_fd, require_owner),
            _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority,
        ):
            if request != WorkerProjectHandoff.from_lease(lease):
                root._fail("root_worker_project_start_unverified")
            registry = authority.registry
            with registry._lease_current_snapshot() as snapshot:
                worker, permissions, ticket = read_worker_project_start(
                    snapshot, registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
                    lease.principal_id, assignment_id=lease.assignment_id,
                )
                binding, home = _reopen_worker_project_home(authority.home_parent, order, worker, snapshot.generation, ticket)
            permission_bytes = read_permissions(permissions)
            _decode_worker_permission_plan(permission_bytes, lease, binding.identity.mcs_pair)
            prepared = prepare_installed_worker_start(
                authority.pid1_root, authority.home_parent, authority.runtime_fd, registry,
                authority.inspect_unit, binding, home, lease, permissions, permission_bytes, source_fd, authority.systemd_archive,
                require_owner=require_owner, deadline_ns=deadline_ns,
            )
        send_worker_project_prepared(
            connection, root._encode_worker_project_prepared(request, *prepared), deadline_ns=deadline_ns,
        )
        return prepared


def encode_worker_runtime_order(observed: WorkerRuntimeUse, home: bytes) -> bytes:
    return json.dumps({
        "observed": observed.encode().decode("utf-8"), "home": home.decode("utf-8"),
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True, slots=True, repr=False)
class WorkerExecutorBinding:
    permissions: WorkerPermissionReceipt
    mcs_pair: str
    executable_fd: int
    runtime_fd: int


def bind_worker_project_once(
    raw: bytes, *,
    bind: Callable[[WorkerRuntimeUse, int, int, int], bytes] | None = None,
    bind_executor: Callable[[WorkerRuntimeUse, int, int, int, WorkerExecutorBinding], bytes] | None = None,
    require_broker: Callable[[], None], deadline_ns: int,
) -> bytes:
    """Witness the actual systemd main process and pass only its verified descriptors."""
    try:
        fields = json.loads(raw.decode("utf-8"))
        observed = WorkerRuntimeUse.decode(fields["observed"].encode("utf-8"))
        home_bytes = fields["home"].encode("utf-8")
        order = _WorkerProjectHomeOrder.decode(home_bytes)
        if encode_worker_runtime_order(observed, home_bytes) != raw:
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
        raise root.RootSystemBusError("root_worker_runtime_unverified") from error
    if (bind is None) == (bind_executor is None):
        root._fail("root_worker_runtime_unverified")
    post, request = observed.process, observed.project
    mcs_pair = order.identity.mcs_pair
    unit = root.agent_unit_name_for_mcs(mcs_pair)
    if post.unit_name != unit or request.principal_id != order.identity.agent_id:
        root._fail("root_worker_runtime_unverified")
    group = f"/system.slice/{unit}"
    pid = post.main_process.pid
    process = root._NativePid1ProcessOperations()
    with (
        _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority,
        process.lease_pidfd(pid) as worker_fd,
        process.lease_proc_root() as proc_root,
        process.lease_proc_pid(proc_root, pid) as proc_fd,
        process.lease_cgroup_root() as cgroup_root,
        process.lease_cgroup(cgroup_root, group) as group_fd,
        process._lease(partial(os.open, "root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=proc_fd)) as worker_root,
        process._lease(root._openat2, worker_root, root.WORKER_WORKSPACE_PATH.removeprefix("/"),
                       root._DIRECTORY_FLAGS) as workspace_fd,
    ):
        registry = authority.registry
        with registry._lease_current_snapshot() as snapshot:
            worker, permissions, ticket = read_worker_project_start(
                snapshot, registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
                request.principal_id, assignment_id=request.assignment_id,
            )
            _reopen_worker_project_home(authority.home_parent, order, worker, snapshot.generation, ticket)

            def revalidate() -> None:
                root._pid1_now(deadline_ns)
                require_broker()
                root._require_control2_pidfd(worker_fd, pid)
                if (
                    root.pidfs_identity(worker_fd) != observed.pidfs
                    or process.read_pid1_start_proc(proc_fd) != root._Pid1StartProcObservation(
                        post.main_process.start_time, post.agent_uid, post.agent_gid, group,
                    )
                    or process.cgroup_identity(group_fd) != (post.cgroup_dev, post.cgroup_ino)
                    or process.read_proc_label(proc_fd) != f"system_u:system_r:the_hive_agent_t:s0:{mcs_pair}".encode()
                    or worker_service_unit_snapshot(unit) != (group, post.invocation_id, "loaded")
                    or _systemctl(deadline_ns, "show", "--value", "--property=MainPID", "--", unit)
                    != f"{pid}\n".encode("ascii")
                ):
                    root._fail("root_worker_runtime_unverified")

            revalidate()
            if bind_executor is None:
                assert bind is not None
                result = bind(observed, worker_fd, group_fd, workspace_fd)
            else:
                from the_hive.fleet_agent_launcher import _check_v2_program, _check_v2_python_interpreter

                gemini = type(order.auth) is _StagedGeminiWorkerHome
                flags = os.O_PATH if gemini else os.O_RDONLY

                with (
                    process._lease(partial(os.open, "exe", flags | os.O_CLOEXEC, dir_fd=proc_fd)) as program,
                    ExitStack() as executor_lease,
                ):
                    executable = os.fstat(program)
                    mode = stat.S_IMODE(executable.st_mode)
                    if mode not in (0o555, 0o755):
                        root._fail("root_worker_runtime_unverified")
                    executor_program = program
                    if gemini:
                        scope = authority.regular_scope
                        if type(scope) is not RegularV1Preparation:
                            root._fail("root_worker_executor_scope_unverified")
                        _check_v2_python_interpreter(
                            executable, os.stat("usr/bin/python3", dir_fd=authority.pid1_root),
                        )
                        executor_pin = root._validate_executable_pin(root.AgentStartExecutablePin(
                            scope.inputs["executable_path"], scope.inputs["identity"]["executable_fingerprint"],
                        ))
                        if executor_pin != order.executable:
                            root._fail("root_worker_executor_scope_unverified")
                        executor_program = executor_lease.enter_context(process._lease(
                            root._openat2, authority.pid1_root, executor_pin.path.removeprefix("/"),
                            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                        ))
                        _check_v2_program(executor_program, executor_pin, scope.inputs["executable_mode"])
                    else:
                        _check_v2_program(program, order.executable, mode)
                    result = bind_executor(
                        observed, worker_fd, group_fd, workspace_fd, WorkerExecutorBinding(
                            permissions, mcs_pair, executor_program, authority.runtime_fd,
                        ),
                    )
                    if not os.path.samestat(executable, os.stat("exe", dir_fd=proc_fd)):
                        root._fail("root_worker_runtime_unverified")
            revalidate()
            return result


def admit_worker_executor(
    pid: int, worker: root.Pid1PostStart, group_fd: int, *, require_current: Callable[[], None],
    project_gid: int | None = None,
) -> None:
    """Put the held executor in the verified Worker cgroup before it can fork."""
    if type(pid) is not int or pid <= 1 or pid == worker.main_process.pid:
        root._fail("root_worker_executor_scope_unverified")
    if project_gid is not None and (type(project_gid) is not int or not 1 <= project_gid < 2**32 - 1):
        root._fail("root_worker_executor_scope_unverified")
    allowed_groups = tuple(sorted({worker.agent_gid, project_gid} if project_gid is not None else {worker.agent_gid}))
    control_group = f"/system.slice/{worker.unit_name}"
    expected_group = (worker.cgroup_dev, worker.cgroup_ino)
    process = root._NativePid1ProcessOperations()
    with (
        process.lease_pidfd(pid) as pidfd,
        process.lease_proc_root() as proc_root,
        process.lease_proc_pid(proc_root, pid) as proc_fd,
        process.lease_cgroup_root() as cgroup_root,
        process.lease_cgroup(cgroup_root, control_group) as current_group,
    ):
        require_current()
        root._require_control2_pidfd(pidfd, pid)
        before = process.read_pid1_start_proc(proc_fd)
        if (
            process.cgroup_identity(group_fd) != expected_group
            or process.cgroup_identity(current_group) != expected_group
            or (before.effective_uid, before.effective_gid) != (worker.agent_uid, worker.agent_gid)
            or process.read_proc_groups(proc_fd) != allowed_groups
        ):
            root._fail("root_worker_executor_scope_unverified")
        payload = f"{pid}\n".encode("ascii")
        fd = os.open("cgroup.procs", os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=group_fd)
        try:
            if os.write(fd, payload) != len(payload):
                root._fail("root_worker_executor_scope_unverified")
        finally:
            os.close(fd)
        observed = process.read_pid1_start_proc(proc_fd)
        if observed != root._Pid1StartProcObservation(
            before.start_time, worker.agent_uid, worker.agent_gid, control_group,
        ):
            root._fail("root_worker_executor_scope_unverified")
        root._require_control2_pidfd(pidfd, pid)
        require_current()


def encode_worker_return_order(release: ControlReleaseSpecV2, request: WorkerProjectReturn) -> bytes:
    return json.dumps({
        "release": encode_control_release_v2(release).decode("utf-8"), "return": request.encode().decode("utf-8"),
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode_worker_return_order(
    raw: bytes, *, allow_retired_pending: bool = False,
) -> tuple[ControlReleaseSpecV2, WorkerProjectReturn]:
    try:
        body = json.loads(raw.decode("utf-8"))
        manifest = body["release"].encode("utf-8")
        release = decode_control_release_v2(manifest, json.loads(manifest)["payload_version"])
        request = WorkerProjectReturn.decode(
            body["return"].encode("utf-8"), allow_retired_pending=allow_retired_pending,
        )
        if encode_worker_return_order(release, request) != raw:
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
        raise root.RootSystemBusError("root_worker_project_return_unverified") from error
    return release, request


def _require_retired_worker_slot(pid1_root: int, mcs_pair: str) -> None:
    unit = root.agent_unit_name_for_mcs(mcs_pair)
    idle = (("", "", "retired"), ("", "", "not-found"))
    if worker_service_unit_snapshot(unit) not in idle:
        root._fail("root_worker_project_return_unverified")
    with _lease_parent(pid1_root, f"/sys/fs/cgroup/system.slice/{unit}", (0, 0)) as (parent, name):
        if not LocalFleetHomeV2Filesystem()._lstat_absent(parent, name):
            root._fail("root_worker_project_return_unverified")
    if worker_service_unit_snapshot(unit) not in idle:
        root._fail("root_worker_project_return_unverified")


def _require_worker_return_phase(
    ticket: WorkerSpawnTicketV2, failure_journals: tuple[WorkerFailureJournalV1, ...], *, bound: bool,
    retire_quarantine: bool, retire_ended: bool,
) -> bool:
    quarantined = worker_quarantine_has_a3_journal(ticket, failure_journals)
    phases = (SpawnPhase.RUNNING, SpawnPhase.DRAINING, SpawnPhase.CHECKPOINTED)
    if retire_ended:
        if (
            not bound or ticket.phase not in (*phases, SpawnPhase.STOPPED)
            or any(row.ticket_id == ticket.ticket_id for row in failure_journals)
        ):
            root._fail("root_worker_project_return_unverified")
        WorkerSpawnLedger._require_terminal_binding(ticket)
        return True
    if not quarantined and (retire_quarantine or ticket.phase not in phases):
        root._fail("root_worker_project_return_unverified")
    return quarantined


def return_worker_project_once(
    raw: bytes, *,
    finish: Callable[[WorkerProjectReturn, Callable[[int, bytes], None]], bytes],
    require_broker: Callable[[], None], deadline_ns: int,
    retire_quarantine: bool = False, retire_ended: bool = False,
) -> bytes:
    from time import time
    from the_hive.runtime_process import WorkerServiceScopeIdentity

    if retire_quarantine and retire_ended:
        root._fail("root_worker_project_return_unverified")
    release, request = _decode_worker_return_order(raw, allow_retired_pending=retire_quarantine)
    lease = request.lease
    scope = lease.runtime_scope
    if request.bound is not None and (
        type(scope) is not WorkerServiceScopeIdentity or scope.worker_uid is None or scope.worker_gid is None
    ):
        root._fail("root_worker_project_return_unverified")
    with _lease_installed_worker_project_authority(release, deadline_ns=deadline_ns) as authority:
        registry = authority.registry
        with registry._lease_current_snapshot() as snapshot:
            ledger = _decode_worker_ledger(
                registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
            )
            worker = next((row for row in snapshot.runtime_principals if (
                type(row) is FleetDynamicWorkerPrincipalV2 and row.principal_id == lease.principal_id
            )), None)
            if worker is None:
                root._fail("root_worker_project_return_unverified")
            ticket, intent = _require_worker_registry_intent(
                worker,
                next((row for row in ledger.tickets if row.ticket_id == worker.ticket_id), None),
                next((row for row in ledger.registry_intents if row.ticket_id == worker.ticket_id), None),
            )
            if (
                ticket.work_package_id != lease.assignment_id
                or ticket.request_id != teamlead_assignment_request_id(lease.session_id)
                or intent.project_permissions != request.permissions
            ):
                root._fail("root_worker_project_return_unverified")
            needs_exit_evidence = _require_worker_return_phase(
                ticket, ledger.failure_journals, bound=request.bound is not None,
                retire_quarantine=retire_quarantine, retire_ended=retire_ended,
            )
            if request.bound is None:
                _require_retired_worker_slot(authority.pid1_root, request.mcs_pair)
            elif needs_exit_evidence:
                RuntimeEndEvidence.observe(lease, now=int(time()))

            def restore(source: int, plan: bytes) -> None:
                require_broker()
                root._pid1_now(deadline_ns)
                if request.bound is None:
                    _require_retired_worker_slot(authority.pid1_root, request.mcs_pair)
                    restore_retired_pending_worker_source(
                        plan, request.prepared, request.mcs_pair, request.permissions, source,
                        retire_views=lambda identity: _retire_worker_project_views(
                            authority.runtime_fd, request.mcs_pair, identity,
                        ),
                    )
                    _require_retired_worker_slot(authority.pid1_root, request.mcs_pair)
                else:
                    _return_worker_project_views(
                        authority.runtime_fd, request.prepared, request.bound, request.permissions,
                        plan, source, mcs_pair=request.mcs_pair, worker_owner=(scope.worker_uid, scope.worker_gid),
                        now=int(time()),
                    )

            require_broker()
            result = finish(request, restore)
            require_broker()
            if result != request.completion():
                root._fail("root_worker_project_return_unverified")
            if request.bound is None:
                _require_retired_worker_slot(authority.pid1_root, request.mcs_pair)
        if retire_quarantine or retire_ended:
            completion = WorkerUseCompletion._issue(lease)
            require_broker()
            if retire_ended:
                store = WorkerSpawnLedgerStore(registry._state._root, expected_lock_identity=registry._lock_identity)
                store.complete_returned_worker(
                    ticket, intent, completion, principal_id=worker.principal_id, require_owner=require_broker,
                )
            require_broker()
            registry.retire_completed_worker(worker, completion, recover_quarantined=retire_quarantine)
        return result


@dataclass(frozen=True, slots=True, repr=False)
class _WorkerProjectPlanOrder:
    release: ControlReleaseSpecV2
    query: WorkerProjectReservationQuery
    revision: int
    fence: int
    cancel: bool = False
    deadline_ns: int | None = None

    def bounded_deadline(self, default_ns: int, maximum_ns: int) -> int:
        if self.deadline_ns is None:
            return default_ns
        return min(self.deadline_ns, maximum_ns)

    def encode(self) -> bytes:
        document = {
            "release": encode_control_release_v2(self.release).decode("utf-8"),
            "query": self.query.encode().decode("utf-8"),
            "revision": self.revision,
            "fence": self.fence,
        }
        if self.cancel:
            document["cancel"] = self.cancel
        if self.deadline_ns is not None:
            document["deadline_ns"] = self.deadline_ns
        return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "_WorkerProjectPlanOrder":
        try:
            data = json.loads(raw.decode("utf-8"))
            release = data["release"].encode("utf-8")
            order = cls(
                decode_control_release_v2(release, json.loads(release)["payload_version"]),
                WorkerProjectReservationQuery.decode(data["query"].encode("utf-8")),
                data["revision"], data["fence"], data.get("cancel", False),
                data.get("deadline_ns"),
            )
            if (
                any(type(counter) is not int or not 1 <= counter < 2**63 for counter in (order.revision, order.fence))
                or (
                    order.deadline_ns is not None and (
                        order.cancel or type(order.deadline_ns) is not int
                        or not 1 <= order.deadline_ns < 2**63
                    )
                )
                or type(order.cancel) is not bool or order.encode() != raw
            ):
                raise ValueError
            return order
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise root.RootSystemBusError("root_worker_project_plan_unverified") from error


def _managed_runner_overlay_absent(pid1_root: int, unit: str) -> bool:
    try:
        with _lease_parent(pid1_root, root._worker_openai_drop_in_path(unit), (0, 0)) as (parent, name):
            return LocalFleetHomeV2Filesystem()._lstat_absent(parent, name)
    except FileNotFoundError:
        return True


def _available_managed_runner_slot(
    principal_id: str, home_parent: int, pid1_root: int, *,
    deadline_ns: int, excluded: frozenset[str] = frozenset(),
    allow_masked: bool = False,
) -> str | None:
    """Find a slot with no Home, prior role overlay or live unit under the owner lease."""
    filesystem = LocalFleetHomeV2Filesystem()
    for attempt in range(32):
        root._pid1_now(deadline_ns)
        candidate = sha256(f"{principal_id}:{attempt}".encode("ascii")).digest()
        low, high = sorted((
            int.from_bytes(candidate[:2], "big") % (root.MAX_CHPB_MCS_CATEGORY + 1),
            int.from_bytes(candidate[2:4], "big") % (root.MAX_CHPB_MCS_CATEGORY + 1),
        ))
        if low == high:
            continue
        pair = f"c{low},c{high}"
        if pair in excluded:
            continue
        home = root.agent_start_home_path_for_mcs(pair).rsplit("/", 1)[-1]
        if not filesystem._lstat_absent(home_parent, home):
            continue
        unit = root.agent_unit_name_for_mcs(pair)
        if not _managed_runner_overlay_absent(pid1_root, unit):
            continue
        try:
            idle = worker_service_unit_snapshot(unit) in (("", "", "retired"), ("", "", "not-found"))
        except BoundedProcessError:
            if not allow_masked:
                raise
            from the_hive.fleet_home_broker_successor_v2 import _idle_masked_teamlead_unit
            idle = _idle_masked_teamlead_unit(unit, deadline_ns)
        if idle:
            return pair
    return None


def plan_worker_project_once(
    raw: bytes, *,
    plan: Callable[[bytes, tuple[int, int, str]], bytes],
    require_broker: Callable[[], None], deadline_ns: int,
) -> bytes:
    """Plan an allocated order or withdraw its project after confirmed pre-start rollback."""
    order = _WorkerProjectPlanOrder.decode(raw)
    deadline_ns = order.bounded_deadline(deadline_ns, deadline_ns)
    query = order.query
    request = query.assignment.order
    with _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority:
        registry = authority.registry
        with registry._lease_current_snapshot() as snapshot:
            state = _decode_worker_ledger(
                registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
            )
            ledger_id = teamlead_assignment_request_id(request.request_id)
            ticket = next((row for row in state.tickets if row.request_id == ledger_id), None)
            if (
                ticket is None
                or ticket.work_package_id != request.work_package_id or ticket.topic_digest != query.topic_digest
                or ticket.authorized_teamlead_authority_digest != query.teamlead_authority_digest
                or ticket.fence_epoch.value != order.fence
                or ticket.lease_binding_reference is None
            ):
                root._fail("root_worker_project_plan_unverified")
            principal = next((row for row in snapshot.runtime_principals if row.principal_id == query.worker_id), None)
            broker_group = os.fstat(authority.runtime_fd).st_gid
            if broker_group <= 0:
                root._fail("root_worker_project_plan_unverified")
            if order.cancel:
                journal = next((row for row in state.failure_journals if row.ticket_id == ticket.ticket_id), None)
                compensation = {
                    SpawnPhase.ROLLED_BACK: CompensationStatusV1.COMPENSATED,
                    SpawnPhase.QUARANTINED: CompensationStatusV1.QUARANTINED,
                }.get(ticket.phase)
                if (
                    compensation is None
                    or journal is None or journal.fence_epoch != ticket.fence_epoch
                    or journal.ledger_revision.value + 1 != ticket.ledger_revision.value
                    or journal.ledger_revision.value <= order.revision
                    or journal.primary_failure_origin is not WorkerFailureOriginV1.PRE_A3
                    or journal.compensation_status is not compensation
                    or principal is not None and (
                        ticket.phase is not SpawnPhase.QUARANTINED
                        or type(principal) is not FleetDynamicWorkerPrincipalV2 or principal.ticket_id != ticket.ticket_id
                    )
                ):
                    root._fail("root_worker_project_plan_unverified")
                require_broker()
                root._pid1_now(deadline_ns)
                return plan(query.encode(), (broker_group, order.fence, ""))
            if (
                principal is not None or ticket.phase is not SpawnPhase.LEASE_RESERVED
                or ticket.ledger_revision.value != order.revision
            ):
                root._fail("root_worker_project_plan_unverified")
            require_broker()
            pair = _available_managed_runner_slot(
                query.worker_id, authority.home_parent, authority.pid1_root, deadline_ns=deadline_ns,
                excluded=frozenset(entry.slot.mcs_pair for entry in authority.teamlead_slots),
            )
            if pair is None:
                root._fail("root_worker_project_plan_slot_unavailable")
            require_broker()
            response = plan(query.encode(), (broker_group, order.fence, pair))
            require_broker()
            root._pid1_now(deadline_ns)
            return pair.encode("ascii") + b"\n" + response


@contextmanager
def _lease_worker_credentials(
    authority: _InstalledWorkerProjectAuthority, operator_home: Path, operator_uid: int, operator_gid: int,
) -> Iterator[tuple[Path, CodexUsageCredentialAuthority]]:
    if authority.operator_owner != (operator_uid, operator_gid):
        root._fail("root_worker_home_scope_unverified")
    with _lease_codex_usage_credentials(
        authority.pid1_root, operator_home, operator_uid, operator_gid,
    ) as credentials:
        yield credentials


@contextmanager
def _lease_codex_usage_credentials(
    pid1_root: int, operator_home: Path, operator_uid: int, operator_gid: int,
) -> Iterator[tuple[Path, CodexUsageCredentialAuthority]]:
    if not operator_home.is_absolute():
        root._fail("root_worker_home_scope_unverified")
    usage = operator_home / ".local/share/codex-usage"
    with ExitStack() as held:
        profiles = root._openat2(pid1_root, str(usage / "profiles").removeprefix("/"), root._DIRECTORY_FLAGS)
        held.callback(os.close, profiles)
        key = root._openat2(
            pid1_root, "var/lib/codex-master-home-broker/.v1-gpt1-qualification/binding.key",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
        held.callback(os.close, key)
        credentials = CodexUsageCredentialAuthority(
            profiles, key, expected_uid=operator_uid, expected_gid=operator_gid,
        )
        held.callback(credentials.close)
        yield usage, credentials


@dataclass(frozen=True, slots=True, repr=False)
class _PlannedTeamleadPoolEnrollment:
    evidence: dict[str, str | int]
    registry: bytes
    base: bytes


def plan_installed_teamlead_enrollment(
    release: ControlReleaseSpecV2, *, account_id: str, profile_id: str, principal_id: str,
    model: str, reasoning: str, deadline_ns: int,
) -> dict[str, str | int]:
    """Qualify the pool delta without publishing Registry, Home or unit state."""
    with _lease_installed_worker_project_authority(release, deadline_ns=deadline_ns) as authority:
        registry = authority.registry
        read_base = authority.read_selected_pool_base
        if read_base is None:
            root._fail("root_teamlead_pool_scope_unverified")
        with registry._lease_current_snapshot() as snapshot:
            current = registry._read_bytes()
            evidence = _plan_teamlead_pool_enrollment(
                authority.pid1_root, authority.home_parent, authority.operator_owner,
                release, snapshot, current, read_base(current), account_id=account_id,
                profile_id=profile_id, principal_id=principal_id, model=model, reasoning=reasoning,
                excluded_slots=frozenset(entry.slot.mcs_pair for entry in authority.teamlead_slots),
                deadline_ns=deadline_ns,
            ).evidence
            if worker_credential_route_conflicts(
                read_worker_credential_enrollments_locked(registry), account_id=account_id, profile_id=profile_id,
                usage_account_id=evidence["usage_account_id"], backend_account_sha256=evidence["backend_account_sha256"],
            ):
                root._fail("root_teamlead_pool_scope_unverified")
            return evidence


def _plan_teamlead_pool_enrollment(
    pid1_root: int, home_parent: int, operator_owner: tuple[int, int], release: ControlReleaseSpecV2,
    snapshot: FleetSnapshotV2, current: bytes, selected_base: bytes, *,
    account_id: str, profile_id: str, principal_id: str, model: str, reasoning: str, deadline_ns: int,
    confirmed_masked_slot: str | None = None,
    excluded_slots: frozenset[str] = frozenset(),
) -> _PlannedTeamleadPoolEnrollment:
    from the_hive.queen_launch import _queen_usage_account, _usage_account_for_profile

    _valid_profile_id(profile_id)
    base = root._decode_pool_snapshot(selected_base)
    account = next((row for row in snapshot.accounts if row.account_id == account_id), None)
    if (
        account is None or account not in base.accounts
        or account.provider is not Provider.OPENAI_CHATGPT
        or account.auth_kind is not AuthKind.CHATGPT_SESSION
        or account.secret_state is not SecretState.CONFIGURED
        or account.enabled or account.credential_binding_id is not None
        or any(
            row.principal_id == principal_id
            or (type(row) is FleetRuntimePrincipalV2
                and (row.account_id == account_id or row.profile_id == profile_id))
            for row in snapshot.runtime_principals
        )
    ):
        root._fail("root_teamlead_pool_scope_unverified")

    operator_uid, operator_gid = operator_owner
    operator = pwd.getpwuid(operator_uid)
    if operator.pw_gid != operator_gid:
        root._fail("root_teamlead_pool_scope_unverified")
    with _lease_codex_usage_credentials(pid1_root, Path(operator.pw_dir), operator_uid, operator_gid) as (
        usage, credentials,
    ):
        usage_account = _usage_account_for_profile(usage, profile_id, operator_uid)
        record = _queen_usage_account(usage, usage_account, operator_uid)
        qualification = _OpenAIProfileQualificationInput(
            account_id, profile_id, record["backend_account_id"], False,
            access_verifier=_worker_openai_access_verifier(pid1_root),
        )
        ((selected_account, credential),) = credentials._qualify_openai_profile_batch((qualification,))
    if (
        (selected_account, credential.profile_id) != (account_id, profile_id)
        or any(row.credential_binding_id == credential.binding_id for row in snapshot.accounts)
    ):
        root._fail("root_teamlead_pool_scope_unverified")

    enrolled = FleetRuntimePrincipalV2(
        principal_id, account_id, profile_id, credential.binding_id, "teamleiterin", "persistent",
        account.provider, RunnerKind.CODEX_CLI, model, reasoning, True,
    )
    updated_account = replace(account, credential_binding_id=credential.binding_id, enabled=True,
                              limit_state=LimitState.READY)
    candidate = plan_runtime_principal_upsert(
        replace(snapshot, accounts=tuple(updated_account if row == account else row for row in snapshot.accounts)),
        enrolled, expected_generation=snapshot.generation,
    )
    prepare_dynamic_teamlead(
        candidate,
        DynamicTeamleadRequest(principal_id, account_id, candidate.generation, model, reasoning),
        ProfileBinding(profile_id, credential.binding_id),
    )
    next_base = replace(
        base, generation=candidate.generation, accounts=candidate.accounts,
        runtime_principals=tuple(
            row for row in candidate.runtime_principals if type(row) is not FleetDynamicWorkerPrincipalV2
        ),
    )
    slot = confirmed_masked_slot
    if slot is None:
        slot = _available_managed_runner_slot(
            principal_id, home_parent, pid1_root, deadline_ns=deadline_ns, allow_masked=True,
            excluded=excluded_slots,
        )
    elif not _managed_runner_overlay_absent(pid1_root, root.agent_unit_name_for_mcs(slot)):
        root._fail("root_teamlead_pool_slot_unavailable")
    if slot is None:
        root._fail("root_teamlead_pool_slot_unavailable")
    slot_binding = ManagedTeamleadSlot(principal_id, profile_id, slot)
    candidate_bytes = root.RootFleetV2RegistryStore._encode_pool_update(candidate, snapshot.generation)
    next_base_bytes = _canonical_bytes(next_base)
    evidence = {
        "account_id": account_id, "profile_id": profile_id, "principal_id": principal_id,
        "mcs_pair": slot_binding.mcs_pair, "model": model, "reasoning": reasoning,
        "backend_account_sha256": sha256(qualification.expected_backend_account_id.encode("ascii")).hexdigest(),
        "usage_account_id": usage_account,
        "boot_id": root._read_pid1_unit_boot_id(pid1_root),
        "release_sha256": sha256(encode_control_release_v2(release)).hexdigest(),
        "registry_generation": snapshot.generation, "registry_sha256": sha256(current).hexdigest(),
        "selected_base_sha256": sha256(_canonical_bytes(base)).hexdigest(),
        "candidate_registry_sha256": sha256(candidate_bytes).hexdigest(),
        "candidate_base_sha256": sha256(next_base_bytes).hexdigest(),
    }
    return _PlannedTeamleadPoolEnrollment(evidence, candidate_bytes, next_base_bytes)


def _teamlead_runner_binding(
    order: _TeamleadRunnerOrder, slot: ManagedTeamleadSlot, auth: _StagedV1CanaryAuth,
    regular: RegularV1Preparation,
) -> PendingStartBinding:
    request = order.request
    inputs = regular.inputs
    projection = sha256(json.dumps(asdict(slot), sort_keys=True).encode("ascii")).hexdigest()
    identity = replace(
        root.BrokerIdentity(**inputs["identity"]), agent_id=slot.principal_id, mcs_pair=slot.mcs_pair,
        slot_snapshot=slot.principal_id, projection_digest=projection,
        fencing_epoch=request.registry_generation,
    )
    return PendingStartBinding(
        order.release, request.registry_generation, slot.principal_id, identity, auth.home, projection,
        _STATE_DIRECTORY_BACKING_ID, _STATE_DIRECTORY_BACKING_ID,
        root.AgentStartExecutablePin(inputs["executable_path"], identity.executable_fingerprint),
        root.AgentStartCodexSelection(request.model, request.reasoning),
    )


def _encode_teamlead_home_owner(enrollment: ManagedTeamleadEnrollment, home: root.DirectoryIdentity) -> bytes:
    return json.dumps(
        {"enrollment": asdict(enrollment), "home": asdict(home)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _refresh_teamlead_home_auth(
    parent: int, name: str, enrollment: ManagedTeamleadEnrollment,
    profile: ProfileCredentialBinding, payload: bytes, verify: Callable[[], None],
) -> _StagedV1CanaryAuth:
    from the_hive.fleet_home_broker_successor_v2 import _stage_v1_auth, _v1_auth_file_pin

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    pair = enrollment.slot.mcs_pair
    digest = sha256(payload).hexdigest()
    filesystem = LocalFleetHomeV2Filesystem()
    with _open_at(parent, name, flags) as home:
        pin = filesystem.parent_identity(home)
        identity = root.DirectoryIdentity(pin.device, pin.inode, pin.mode)
        marker = _encode_teamlead_home_owner(enrollment, identity)

        def require_home() -> None:
            verify()
            if (
                (pin.uid, pin.gid, pin.mode) != (
                    _STATE_DIRECTORY_BACKING_ID, _STATE_DIRECTORY_BACKING_ID, stat.S_IFDIR | 0o700,
                )
                or not filesystem._same_object(filesystem.parent_identity(home), pin)
                or not filesystem._same_object(filesystem.identity_at(parent, name), pin)
                or os.getxattr(home, _TEAMLEAD_HOME_OWNER_XATTR) != marker
                or os.getxattr(home, "security.selinux").rstrip(b"\0")
                != f"system_u:object_r:the_hive_agent_home_t:s0:{pair}".encode("ascii")
            ):
                root._fail("root_teamlead_home_scope_unverified")

        require_home()
        target = "auth.json"
        current = None
        try:
            _v1_auth_file_pin(home, target, digest, pair)
        except FileNotFoundError:
            pass
        except _InstallStageError:
            current = _v1_auth_file_pin(home, target, None, pair)
        else:
            os.fsync(home)
            return _StagedV1CanaryAuth(profile, identity, pair, digest, enrollment.backend_account_sha256)

        staged_name = ".the-hive-teamlead-auth-" + token_hex(16)
        staged = _stage_v1_auth(home, staged_name, payload, digest, pair)
        try:
            require_home()
            if _v1_auth_file_pin(home, staged_name, digest, pair) != staged:
                root._fail("root_teamlead_home_scope_unverified")
            if current is None:
                filesystem.rename_noreplace_at(home, staged_name, target)
            else:
                if _v1_auth_file_pin(home, target, None, pair) != current:
                    root._fail("root_teamlead_home_scope_unverified")
                os.replace(staged_name, target, src_dir_fd=home, dst_dir_fd=home)
            os.fsync(home)
            if _v1_auth_file_pin(home, target, digest, pair) != staged:
                root._fail("root_teamlead_home_scope_unverified")
        finally:
            with suppress(FileNotFoundError):
                candidate = os.stat(staged_name, dir_fd=home, follow_symlinks=False)
                if (candidate.st_dev, candidate.st_ino) == staged:
                    os.unlink(staged_name, dir_fd=home)
    return _StagedV1CanaryAuth(profile, identity, pair, digest, enrollment.backend_account_sha256)


def prepare_teamlead_runner_once(
    raw: bytes, *, require_broker: Callable[[], None], deadline_ns: int,
) -> bytes:
    """Prepare a registered Teamleader slot for the authenticated regular broker."""
    from the_hive.queen_launch import _queen_usage_account, _usage_account_for_profile

    order = _TeamleadRunnerOrder.decode(raw)
    request = order.request
    with _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority:
        scope, registry = authority.regular_scope, authority.registry
        enrolled = next((entry for entry in authority.teamlead_slots if entry.slot.principal_id == request.agent_id), None)
        if scope is None or enrolled is None or enrolled.account_id != request.account_id:
            root._fail("root_teamlead_runner_order_unverified")
        account_id, slot = enrolled.account_id, enrolled.slot
        unit = root.agent_unit_name_for_mcs(slot.mcs_pair)

        def verify() -> None:
            root._pid1_now(deadline_ns)
            require_broker()
            if worker_service_unit_snapshot(unit) not in (("", "", "retired"), ("", "", "not-found")):
                root._fail("root_teamlead_runner_not_idle")

        with registry._lease_current_snapshot() as snapshot:
            principal = next((row for row in snapshot.runtime_principals if row.principal_id == slot.principal_id), None)
            if type(principal) is not FleetRuntimePrincipalV2 or principal.profile_id != slot.profile_id:
                root._fail("root_teamlead_runner_order_unverified")
            prepare_dynamic_teamlead(
                snapshot, request, ProfileBinding(slot.profile_id, principal.credential_binding_id),
                allow_sol_revision=True,
            )
            verify()
            uid, gid = authority.operator_owner
            operator = pwd.getpwuid(uid)
            if operator.pw_gid != gid:
                root._fail("root_teamlead_home_scope_unverified")
            with _lease_worker_credentials(authority, Path(operator.pw_dir), uid, gid) as (usage, credentials):
                usage_account = _usage_account_for_profile(usage, slot.profile_id, uid)
                if usage_account != enrolled.usage_account_id:
                    root._fail("root_teamlead_home_scope_unverified")
                record = _queen_usage_account(usage, usage_account, uid)
                backend = record["backend_account_id"]
                if sha256(backend.encode("ascii")).hexdigest() != enrolled.backend_account_sha256:
                    root._fail("root_teamlead_home_scope_unverified")
                qualified = _OpenAIProfileQualificationInput(
                    account_id, slot.profile_id, backend, False,
                    access_verifier=_worker_openai_access_verifier(authority.pid1_root),
                )
                ((qualified_account, profile),) = credentials._qualify_openai_profile_batch((qualified,))
                if qualified_account != account_id or profile.profile_id != slot.profile_id:
                    root._fail("root_teamlead_home_scope_unverified")

                def materialize(fd: int, home: root.DirectoryIdentity) -> _StagedV1CanaryAuth:
                    return credentials._materialize_worker_auth(qualified, profile, fd, home, mcs_pair=slot.mcs_pair)

                def seal(fd: int, _boot: str, auth: _StagedV1CanaryAuth) -> None:
                    os.setxattr(fd, _TEAMLEAD_HOME_OWNER_XATTR, _encode_teamlead_home_owner(enrolled, auth.home))

                name = root.agent_start_home_path_for_mcs(slot.mcs_pair).rsplit("/", 1)[-1]
                if LocalFleetHomeV2Filesystem()._lstat_absent(authority.home_parent, name):
                    _, _, auth = _publish_managed_home(
                        authority.home_parent, slot.mcs_pair, stage_auth=materialize, seal_home=seal,
                        lease_publication=nullcontext, require_current=verify,
                    )
                else:
                    with credentials._lock:
                        credentials._require_open()
                        payload = credentials._managed_access_only_auth(qualified, profile.binding_id)
                    auth = _refresh_teamlead_home_auth(authority.home_parent, name, enrolled, profile, payload, verify)
            binding = _teamlead_runner_binding(order, slot, auth, scope)
            verify()
            overlay = _publish_managed_runner_overlay(
                authority.pid1_root, order.release, slot.mcs_pair, authority.systemd_archive, deadline_ns=deadline_ns,
            )
            view = _attest_managed_runner_view(
                authority.pid1_root, authority.inspect_unit, binding, overlay, scope,
                authority.systemd_archive, deadline_ns=deadline_ns,
            )
            verify()
            return _encode_teamlead_runner_prepared(raw, slot, auth, view)


def _encode_teamlead_runner_prepared(
    request: bytes, slot: ManagedTeamleadSlot, auth: _StagedV1CanaryAuth, view: root._PrivilegedPid1UnitView,
) -> bytes:
    return json.dumps(
        {"request_sha256": sha256(request).hexdigest(), "slot": asdict(slot), "auth": asdict(auth), "view": asdict(view)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _require_gpt1_backend(
    registered: ProfileCredentialBinding, backend_account_id: str, installed: _StagedV1CanaryAuth | None,
) -> None:
    if (
        installed is None or registered.profile_id != "GPT1"
        or registered != installed.profile
        or sha256(backend_account_id.encode("ascii")).hexdigest() != installed.account_sha256
    ):
        root._fail("root_worker_gpt1_backend_unverified")


def _require_worker_renewal_backend(
    authority: _InstalledWorkerProjectAuthority, account_ref: str,
    registered: ProfileCredentialBinding, usage_account: str, backend: str,
) -> None:
    if registered.profile_id == "GPT1":
        _require_gpt1_backend(registered, backend, authority.gpt1_auth)
        return
    enrolled = [
        entry for entry in authority.teamlead_slots
        if entry.account_id == account_ref or entry.slot.profile_id == registered.profile_id
    ]
    backend_sha256 = sha256(backend.encode("ascii")).hexdigest()
    if enrolled:
        if len(enrolled) == 1 and (
            enrolled[0].account_id, enrolled[0].slot.profile_id,
            enrolled[0].usage_account_id, enrolled[0].backend_account_sha256,
        ) == (account_ref, registered.profile_id, usage_account, backend_sha256):
            return
    elif (
        authority.gpt1_auth is not None and authority.gpt1_auth.account_sha256 != backend_sha256
        and not any(
            entry.usage_account_id == usage_account or entry.backend_account_sha256 == backend_sha256
            for entry in authority.teamlead_slots
        )
    ):
        try:
            worker = WorkerCredentialEnrollment(
                account_ref, registered.profile_id, registered.binding_id, usage_account, backend_sha256,
            )
            if worker in read_worker_credential_enrollments_locked(authority.registry):
                return
        except (OSError, ValueError, RecursionError):
            pass
    root._fail("root_worker_renewal_backend_unverified")


def enroll_installed_worker_credentials(
    release: ControlReleaseSpecV2, enrollment: WorkerCredentialEnrollment, *, deadline_ns: int,
) -> None:
    """Anchor a registered Worker profile to a backend explicitly verified by the Root operator."""
    from the_hive.queen_launch import _queen_usage_account, _usage_account_for_profile

    error = "root_worker_credential_enrollment_unverified"
    if (os.geteuid(), os.getegid()) != (0, 0) or type(enrollment) is not WorkerCredentialEnrollment:
        root._fail(error)
    with _lease_installed_worker_project_authority(release, deadline_ns=deadline_ns) as authority:
        registry = authority.registry
        operator_uid, operator_gid = authority.operator_owner
        operator = pwd.getpwuid(operator_uid)
        if operator.pw_gid != operator_gid or authority.gpt1_auth is None or authority.read_selected_pool_base is None:
            root._fail(error)
        with (
            registry._state.existing_pinned_locked(registry._lock_identity, exclusive=True, nonblocking=True),
            _lease_worker_credentials(authority, Path(operator.pw_dir), operator_uid, operator_gid) as (usage, credentials),
        ):
            base = _decode_pool_snapshot(authority.read_selected_pool_base(registry._read_bytes()))
            routes = registered_worker_account_profiles(base)
            route = (enrollment.account_id, enrollment.profile_id, enrollment.registered_binding_id)
            if (
                [item for item in routes if item[0] == enrollment.account_id or item[1] == enrollment.profile_id] != [route]
                or enrollment.backend_account_sha256 == authority.gpt1_auth.account_sha256
                or any(
                    entry.account_id == enrollment.account_id or entry.slot.profile_id == enrollment.profile_id
                    or entry.usage_account_id == enrollment.usage_account_id
                    or entry.backend_account_sha256 == enrollment.backend_account_sha256
                    for entry in authority.teamlead_slots
                )
            ):
                root._fail(error)
            usage_account = _usage_account_for_profile(usage, enrollment.profile_id, operator_uid)
            backend = _queen_usage_account(usage, usage_account, operator_uid)["backend_account_id"]
            if (
                usage_account != enrollment.usage_account_id
                or sha256(backend.encode("ascii")).hexdigest() != enrollment.backend_account_sha256
            ):
                root._fail(error)
            credentials._qualify_openai_profile_batch(
                (
                    _OpenAIProfileQualificationInput(
                        enrollment.account_id,
                        enrollment.profile_id,
                        backend,
                        False,
                        access_verifier=_worker_openai_access_verifier(
                            authority.pid1_root
                        ),
                    ),
                )
            )
            root._pid1_now(deadline_ns)

            publish_worker_credential_enrollment_locked(
                registry,
                enrollment,
                prepare_staged=_label_worker_credential_enrollment,
            )


def _label_worker_credential_enrollment(descriptor: int) -> None:
    context = _STATE_CONTEXT.encode("ascii")
    os.setxattr(descriptor, "security.selinux", context + b"\0")
    if os.getxattr(descriptor, "security.selinux").rstrip(b"\0") != context:
        root._fail("root_worker_credential_enrollment_unverified")


def enroll_installed_gemini_worker_credentials(
    release: ControlReleaseSpecV2,
    enrollment: GeminiWorkerEnrollmentRequest,
    *,
    deadline_ns: int,
) -> "GeminiWorkerModelProof | None":
    """Anchor a configured legacy Gemini key for an existing native Pool account."""
    from the_hive.fleet_gemini_worker_evidence import (
        initialize_root_gemini_quota_locked, qualify_root_gemini_model,
    )
    from the_hive.fleet_runners import generate_gemini_worker_qualification
    from the_hive.fleet_worker_credential_enrollment import require_gemini_worker_enrollment_locked

    error = "root_worker_gemini_credential_enrollment_unverified"
    if (os.geteuid(), os.getegid()) != (0, 0) or type(
        enrollment
    ) is not GeminiWorkerEnrollmentRequest:
        root._fail(error)
    with _lease_installed_worker_project_authority(
        release, deadline_ns=deadline_ns
    ) as authority:
        read_base = authority.read_selected_pool_base
        read_key = authority.read_legacy_gemini_credential
        read_quota = authority.read_legacy_gemini_quota
        if read_base is None or read_key is None or read_quota is None:
            root._fail(error)
        registry = authority.registry
        with registry._state.existing_pinned_locked(
            registry._lock_identity, exclusive=True, nonblocking=True
        ):
            base = _decode_pool_snapshot(read_base(registry._read_bytes()))
            account = next(
                (
                    row
                    for row in base.accounts
                    if row.account_id == enrollment.account_id
                ),
                None,
            )
            if (
                account is None
                or account.provider is not Provider.GEMINI_API
                or account.auth_kind is not AuthKind.API_KEY
                or account.secret_state is not SecretState.CONFIGURED
                or not account.enabled
            ):
                root._fail(error)
            key = read_key(account.account_id)
            root._pid1_now(deadline_ns)
            publish_gemini_worker_enrollment_locked(
                registry,
                enrollment,
                key,
                prepare_staged=_label_worker_credential_enrollment,
            )
            initialize_root_gemini_quota_locked(
                registry, base, read_legacy=read_quota,
                prepare_staged=_label_worker_credential_enrollment,
            )
            if enrollment.probe_model is None:
                return None
            binding = require_gemini_worker_enrollment_locked(registry, account.account_id, key)
        selection = AgentStartGeminiSelection(
            account.account_id, binding, enrollment.probe_model, enrollment.probe_reasoning,
        )

        def generate(secret: str) -> dict[str, object]:
            remaining = (deadline_ns - root._pid1_now(deadline_ns)) / 1e9
            return generate_gemini_worker_qualification(
                secret, model=selection.model, reasoning=selection.reasoning, timeout_seconds=remaining,
            )

        return qualify_root_gemini_model(
            registry, selection, read_legacy_key=read_key,
            prepare_staged=_label_worker_credential_enrollment,
            generate=generate, require_current=partial(root._pid1_now, deadline_ns),
        )


def read_running_gemini_credential_once(
    raw: bytes, *, require_broker: Callable[[], None], deadline_ns: int,
) -> bytes:
    """Provide one current key to the authenticated broker for its active request."""
    from the_hive.fleet_gemini_worker_evidence import GeminiWorkerCredentialOrder, root_gemini_quota_service

    order = GeminiWorkerCredentialOrder.decode(raw)
    with _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority:
        registry = authority.registry
        read_key = authority.read_legacy_gemini_credential
        if read_key is None:
            root._fail("root_worker_gemini_credential_unverified")

        def require_current_broker() -> None:
            root._pid1_now(deadline_ns)
            require_broker()

        require_current_broker()
        quota = root_gemini_quota_service(
            registry, order.selection, read_legacy_key=read_key,
            prepare_staged=_label_worker_credential_enrollment, require_credential_scope=require_current_broker,
            running_worker=(order.principal_id, order.ticket_id),
        )
        key = quota.read_gemini_pool_secret(order.reservation)
        require_broker()
        root._pid1_now(deadline_ns)
        return key.encode("ascii")


def _worker_openai_access_verifier(pid1_root: int) -> _OpenAIAccessTokenVerifier:
    path = "/var/lib/codex-master-home-broker/.v1-gpt1-qualification/openai-signing-keys.json"
    with (
        _lease_parent(pid1_root, path, (0, 0)) as (parent, name),
        _open_at(
            parent, name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        ) as jwks,
    ):
        return _OpenAIAccessTokenVerifier(jwks)


def _project_renewed_v1_access(
    pid1_root: int,
    operator_owner: tuple[int, int],
    snapshot: FleetSnapshotV2,
    stage: dict,
) -> tuple[ProfileCredentialBinding, bytes, int]:
    """Project renewed access for the same enrolled GPT1 backend."""
    from the_hive.queen_launch import _queen_usage_account, _usage_account_for_profile

    uid, gid = operator_owner
    operator = pwd.getpwuid(uid)
    if operator.pw_gid != gid or stage["profile"] != "GPT1":
        root._fail("control2_v1_credential_renewal_unverified")
    registered_binding = stage["credential_binding_id"]
    routes = [
        account_ref
        for account_ref, profile_id, binding in registered_worker_account_profiles(snapshot)
        if profile_id == "GPT1" and binding == registered_binding
    ]
    if len(routes) != 1:
        root._fail("control2_v1_credential_renewal_unverified")
    with _lease_codex_usage_credentials(
        pid1_root, Path(operator.pw_dir), uid, gid,
    ) as (usage, credentials):
        account_id = _usage_account_for_profile(usage, "GPT1", uid)
        backend = _queen_usage_account(usage, account_id, uid)["backend_account_id"]
        if sha256(backend.encode("ascii")).hexdigest() != stage["account_sha256"]:
            root._fail("control2_v1_credential_renewal_unverified")
        entry = _OpenAIProfileQualificationInput(
            routes[0], "GPT1", backend, True,
            access_verifier=_worker_openai_access_verifier(pid1_root),
        )
        ((_, qualified),) = credentials._qualify_openai_profile_batch((entry,))
        with credentials._lock:
            credentials._require_open()
            payload = credentials._managed_access_only_auth(entry, qualified.binding_id)
        token = json.loads(payload)["tokens"]["access_token"]
        expiry = json.loads(_decode_base64url(token.split(".")[1]))["exp"]
        return qualified, payload, expiry


def qualify_worker_credentials(
    release: ControlReleaseSpecV2, *, operator_home: Path, operator_uid: int, operator_gid: int,
    require_broker: Callable[[], None], deadline_ns: int,
) -> dict[str, str]:
    """Qualify the current credentials before the broker creates a Worker lease."""
    from the_hive.queen_launch import _queen_usage_account, _usage_account_for_profile

    require_broker()
    with (
        _lease_installed_worker_project_authority(release, deadline_ns=deadline_ns) as authority,
        authority.registry._lease_current_snapshot() as snapshot,
        _lease_worker_credentials(authority, operator_home, operator_uid, operator_gid) as (usage, credentials),
    ):
        routes = registered_worker_account_profiles(snapshot)
        profile_counts = Counter(profile_id for _, profile_id, _ in routes)
        accounts = {row.account_id: row for row in snapshot.accounts}
        bindings = {}
        for account_ref, profile_id, registered_binding in routes:
            require_broker()
            root._pid1_now(deadline_ns)
            if profile_counts[profile_id] != 1:
                continue
            try:
                if _eligible_account(accounts[account_ref]).credential_binding_id != registered_binding:
                    continue
                usage_account = _usage_account_for_profile(usage, profile_id, operator_uid)
                backend = _queen_usage_account(usage, usage_account, operator_uid)["backend_account_id"]
                registered = ProfileCredentialBinding(profile_id, registered_binding)
                entry = _OpenAIProfileQualificationInput(account_ref, profile_id, backend, False)
                ((_, qualified),) = credentials._qualify_openai_profile_batch((entry,))
                if profile_id == "GPT1" or qualified != registered:
                    _require_worker_renewal_backend(authority, account_ref, registered, usage_account, backend)
                if qualified != registered:
                    entry = replace(entry, access_verifier=_worker_openai_access_verifier(authority.pid1_root))
                with credentials._lock:
                    credentials._require_open()
                    credentials._managed_access_only_auth(entry, qualified.binding_id)
            except (ImportError, KeyError, OSError, root.RootSystemBusError, RuntimeError, ValueError):
                continue
            bindings[profile_id] = qualified.binding_id
        require_broker()
        root._pid1_now(deadline_ns)
        return bindings


def _worker_home_credential(
    authority: _InstalledWorkerProjectAuthority, order: _WorkerHomeCommitOrder,
    usage: Path, operator_uid: int, account_ref: str, profile: ProfileCredentialBinding,
) -> tuple[ProfileCredentialBinding, _OpenAIProfileQualificationInput]:
    from the_hive.queen_launch import _queen_usage_account, _usage_account_for_profile

    account_id = profile.profile_id
    if order.usage_account_id is not None:
        account_id = _usage_account_for_profile(usage, profile.profile_id, operator_uid)
        if account_id != order.usage_account_id:
            raise _WorkerHomeNotPublished("Worker backend binding unverified")
    backend = _queen_usage_account(usage, account_id, operator_uid)["backend_account_id"]
    qualification = _OpenAIProfileQualificationInput(account_ref, profile.profile_id, backend, False)
    if order.renewed_binding_id is None:
        return profile, qualification
    try:
        _require_worker_renewal_backend(authority, account_ref, profile, account_id, backend)
    except root.RootSystemBusError as error:
        raise _WorkerHomeNotPublished("Worker backend binding unverified") from error
    try:
        verifier = _worker_openai_access_verifier(authority.pid1_root)
    except (CredentialAuthorityError, ImportError, OSError, _InstallStageError) as error:
        raise _WorkerHomeNotPublished("Worker signing keys unavailable") from error
    return ProfileCredentialBinding(profile.profile_id, order.renewed_binding_id), replace(
        qualification, access_verifier=verifier,
    )


def commit_worker_home_once(
    raw: bytes, *, operator_home: Path, operator_uid: int, operator_gid: int,
    require_broker: Callable[[], None], deadline_ns: int,
) -> bytes:
    """Publish a Home using the installed journal and profile credential authority."""
    order = _WorkerHomeCommitOrder.decode(raw)
    mcs_pair = order.identity.mcs_pair
    lease_expiry = datetime.fromisoformat(order.lease_expires_at_utc) if order.lease_expires_at_utc else None
    with (
        _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority,
        ExitStack() as credentials_lease,
    ):
        if order.gemini_selection is None:
            usage, credentials = credentials_lease.enter_context(
                _lease_worker_credentials(authority, operator_home, operator_uid, operator_gid)
            )
        registry = authority.registry
        with registry._lease_current_snapshot() as snapshot:
            ledger_bytes = registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
            unit = root.agent_unit_name_for_mcs(mcs_pair)
            parent_fd = authority.home_parent

            def require_current() -> None:
                root._pid1_now(deadline_ns)
                if worker_service_unit_snapshot(unit) not in (("", "", "retired"), ("", "", "not-found")):
                    root._fail("root_worker_home_scope_unverified")
                require_broker()
                root._pid1_now(deadline_ns)

            def require_live_publication() -> None:
                require_current()
                if lease_expiry is not None and datetime.now(UTC) >= lease_expiry:
                    raise _WorkerHomeNotPublished("Worker lease expired before Home publication")

            require_current()

            def stage_auth(home_fd: int, home: root.DirectoryIdentity) -> _WorkerHomeBinding:
                if order.gemini_selection is not None:
                    return _StagedGeminiWorkerHome(order.identity.agent_id, home, mcs_pair, order.gemini_selection)
                try:
                    return credentials._materialize_worker_auth(qualification, profile, home_fd, home, mcs_pair=mcs_pair)
                except CredentialAuthorityError as error:
                    if error.code in {"credential_binding_mismatch", "credential_openai_token_account_unverified"}:
                        raise _WorkerHomeNotPublished("Worker credential changed") from error
                    raise

            try:
                if order.gemini_selection is None:
                    ticket, account_ref, profile = _read_worker_home_commit(snapshot, ledger_bytes, order)
                    profile, qualification = _worker_home_credential(
                        authority, order, usage, operator_uid, account_ref, profile,
                    )
                else:
                    ticket = _read_gemini_worker_home_commit(registry, snapshot, ledger_bytes, order)
                committed = _publish_worker_home(
                    parent_fd, ticket, mcs_pair, stage_auth=stage_auth,
                    lease_publication=nullcontext, require_current=require_live_publication,
                )
            except _WorkerHomeNotPublished as error:
                require_current()
                target = root.agent_start_home_path_for_mcs(mcs_pair).rsplit("/", 1)[-1]
                _require_worker_home_parent(parent_fd)
                if not LocalFleetHomeV2Filesystem()._lstat_absent(parent_fd, target):
                    root._fail("root_worker_home_scope_unverified")
                return _worker_home_rejection(raw, str(error))
    return committed.encode()


def cleanup_worker_home_once(raw: bytes, *, require_broker: Callable[[], None], deadline_ns: int) -> bytes:
    order = _WorkerHomeCleanupOrder.decode(raw)
    home = order.home
    with _lease_installed_worker_project_authority(order.release, deadline_ns=deadline_ns) as authority:
        registry = authority.registry
        with registry._lease_current_snapshot() as snapshot:
            data = registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
            state = _decode_worker_ledger(data)
            ticket = next((item for item in state.tickets if item.ticket_id == home.ticket_id), None)
            journal = next((item for item in state.failure_journals if item.ticket_id == home.ticket_id), None)
            if (
                ticket is None
                or journal is None
                or ticket.fence_epoch != home.fence_epoch
                or ticket.ledger_revision.value != order.revision
                or journal.fence_epoch != ticket.fence_epoch
                or journal.ledger_revision != ticket.ledger_revision
                or journal.primary_failure_origin is not WorkerFailureOriginV1.PRE_A3
                or journal.compensation_status is not CompensationStatusV1.REGISTRY_RELEASED
                or any(
                    type(row) is FleetDynamicWorkerPrincipalV2 and row.ticket_id == ticket.ticket_id
                    for row in snapshot.runtime_principals
                )
            ):
                root._fail("root_worker_home_scope_unverified")

            def require_current() -> None:
                root._pid1_now(deadline_ns)
                require_broker()

            _discard_worker_home(authority.home_parent, ticket, home, require_current=require_current)
    return sha256(raw).hexdigest().encode("ascii")


def prepare_installed_worker_start(
    pid1_root: int, parent_fd: int, runtime_fd: int,
    registry: root.RootFleetV2RegistryStore,
    inspect_unit: Callable[[OpenAICanaryInstalledUnit, int], root._BootUnitState],
    binding: PendingStartBinding, home: _CommittedWorkerHome,
    lease: UseLease, permissions: WorkerPermissionReceipt, permission_bytes: bytes,
    source_fd: int, systemd_archive: bytes, *,
    require_owner: Callable[[], None], deadline_ns: int,
) -> tuple[root._PrivilegedPid1UnitView, root.DirectoryIdentity]:
    """Prepare the verified PID1 unit and project views for a granted Worker."""
    if (
        not callable(inspect_unit)
        or not callable(require_owner)
        or type(source_fd) is not int
        or source_fd < 0
    ):
        root._fail("root_worker_unit_scope_unverified")
    require_owner()
    overlay, regular = _publish_installed_worker_slot_overlay(
        pid1_root, parent_fd, registry, binding, home, permissions, systemd_archive,
        deadline_ns=deadline_ns,
    )
    if regular.boot_id != home.boot_id:
        root._fail("root_worker_unit_scope_unverified")
    view = _attest_managed_runner_view(
        pid1_root, inspect_unit, binding, overlay, regular, systemd_archive,
        deadline_ns=deadline_ns, worker_project=True,
    )
    project = _publish_worker_project_views(
        runtime_fd, registry, binding, lease, permissions, permission_bytes, source_fd,
        require_owner=require_owner,
    )
    return view, project


def _attest_managed_runner_view(
    pid1_root: int, inspect_unit: Callable[[OpenAICanaryInstalledUnit, int], root._BootUnitState],
    binding: PendingStartBinding, overlay: _ControlReleaseHostAssetPin,
    regular: RegularV1Preparation, systemd_archive: bytes, *, deadline_ns: int, worker_project: bool = False,
) -> root._PrivilegedPid1UnitView:
    """Check PID1 loaded the exact overlay and current release template for the slot."""
    unit_name = root.agent_unit_name_for_mcs(binding.identity.mcs_pair)
    if overlay.target != root._worker_openai_drop_in_path(unit_name):
        root._fail("root_worker_unit_scope_unverified")
    installed = root._installed_v1_file_pins(regular.inputs)
    vendor = installed.get(root._FEDORA_SERVICE_DROP_IN)
    drop_ins = (overlay,) if vendor is None else (vendor, overlay)
    unit = OpenAICanaryInstalledUnit(
        unit_name,
        root._PRODUCT_UNIT_DIRECTORY + binding.release.agent_unit_template,
        tuple(pin.target for pin in drop_ins),
    )
    if not _unit_is_quiescent(inspect_unit(unit, deadline_ns), allow_failed=True):
        root._fail("root_worker_unit_scope_unverified")
    view = root._read_privileged_pid1_unit_view(
        pid1_root_fd=pid1_root,
        release=binding.release,
        release_manifest=encode_control_release_v2(binding.release),
        expected_manifest_sha256=regular.release_sha256,
        systemd_units_payload=systemd_archive,
        mcs_pair=binding.identity.mcs_pair,
        approved_host_drop_ins=tuple(
            root._Pid1UnitFileSpec(pin.target, pin.mode, pin.sha256, "host") for pin in drop_ins
        ),
        observed_fragment_path=unit.fragment,
        observed_drop_in_paths=unit.drop_ins,
        deadline_ns=deadline_ns,
        worker_project=worker_project,
    )
    if view.boot_id != regular.boot_id or view.file_identities[1:] != tuple(pin.identity for pin in drop_ins):
        root._fail("root_worker_unit_scope_unverified")
    return view


def remote_worker_home_port(
    ledger: WorkerSpawnLedger, *, provider: root._RootWorkerUsageProvider, release: ControlReleaseSpecV2,
    require_current_slot: Callable[[WorkerSpawnTicketV2, root.BrokerIdentity], None], deadline_ns: int,
) -> _DynamicWorkerHomePortV1:
    """Bind one Worker reservation to the installed Native Home owner."""
    if type(ledger) is not WorkerSpawnLedger or type(provider) is not root._RootWorkerUsageProvider:
        root._fail("root_worker_home_scope_unverified")

    def commit(
        ticket: WorkerSpawnTicketV2, projection: object, reservation: WorkerRegistryReservationV2,
    ) -> _CommittedWorkerHome:
        if (
            type(ticket) is not WorkerSpawnTicketV2
            or type(projection) is not root.BrokerIdentity
            or type(reservation) is not WorkerRegistryReservationV2
            or projection.agent_id != provider._principal_id
            or projection.agent_id != reservation.principal_id
            or projection.fencing_epoch != ticket.fence_epoch.value
            or ticket.phase is not SpawnPhase.PROJECTED
            or ticket.ticket_id != reservation.resolution.ticket_id
            or ticket.fence_epoch != reservation.ticket_fence_epoch
            or ticket.ledger_revision.value != reservation.ticket_ledger_revision.value + 1
            or ticket.lease_binding_reference != reservation._binding_reference()
        ):
            root._fail("root_worker_home_scope_unverified")
        account = reservation._binding_input()

        def verify(*, known_unpublished: bool = False) -> None:
            if ledger.read(ticket.request_id) is not ticket:
                root._fail("root_worker_home_scope_unverified")
            try:
                require_current_slot(ticket, projection)
            except root.RootSystemBusError as error:
                if known_unpublished and error.code == "pid1_read_deadline":
                    raise _WorkerHomeNotPublished("Worker Home publication excluded after budget expiry") from error
                raise

        verify(known_unpublished=True)
        with ExitStack() as held:
            try:
                selected, reference = held.enter_context(
                    provider.lease_account_binding(ledger._allocator, account.lease, account.receipt),
                )
            except (AllocationDenied, root.RootSystemBusError) as error:
                verify(known_unpublished=True)
                raise _WorkerHomeNotPublished("Worker Home request was not sent") from error
            if reference != ticket.lease_binding_reference:
                root._fail("root_worker_home_scope_unverified")
            gemini = selected.gemini_selection
            profile = None
            if gemini is None:
                profile = ProfileCredentialBinding(selected.profile.profile_id, selected.profile.credential_binding_id)
            elif (
                selected.profile is not None or selected.registered_profile is not None
                or gemini.account_id != selected.account_id
                or gemini_worker_account_digest(gemini) != ticket.account_binding_digest
            ):
                root._fail("root_worker_home_scope_unverified")
            with provider._registry._lease_current_snapshot() as snapshot:
                generation = snapshot.generation
            order = _WorkerHomeCommitOrder(
                release, generation, projection, ticket.request_id, ticket.ledger_revision.value,
                _lease_binding_reference_to_document(reference),
                profile.profile_id if profile is not None else None,
                selected.profile.usage_account_id if profile is not None else None,
                renewed_binding_id=(
                    profile.binding_id if profile is not None
                    and profile.binding_id != selected.registered_profile.credential_binding_id else None
                ),
                lease_expires_at_utc=account.lease.expires_at_utc.astimezone(UTC).isoformat(),
                gemini_selection=gemini,
            )
            encoded = order.encode()
            with ExitStack() as transport:
                try:
                    connection, owner_pidfd = transport.enter_context(
                        root._lease_worker_project_receiver(deadline_ns=deadline_ns),
                    )
                except (DBusException, OSError) as error:
                    verify(known_unpublished=True)
                    raise _WorkerHomeNotPublished("Worker Home request was not sent") from error
                verify(known_unpublished=True)
                if datetime.now(UTC) >= account.lease.expires_at_utc:
                    raise _WorkerHomeNotPublished("Worker Home request was not sent")
                root.send_worker_owner_request(
                    connection, owner_pidfd, WORKER_HOME_COMMIT_FRAME, encoded, deadline_ns=deadline_ns,
                )
                raw = root.receive_worker_project_prepared(connection, owner_pidfd, deadline_ns=deadline_ns)
            for reason in _WORKER_HOME_REFUSAL_CODES:
                if raw == _worker_home_rejection(encoded, reason):
                    verify(known_unpublished=True)
                    raise _WorkerHomeNotPublished(reason)
            committed = _CommittedWorkerHome.decode(raw)
            if (
                committed.ticket_id != ticket.ticket_id
                or committed.fence_epoch != ticket.fence_epoch
                or committed.boot_id != root._control2_boot_id()
                or committed.auth.mcs_pair != projection.mcs_pair
            ):
                root._fail("root_worker_home_scope_unverified")
            if gemini is None:
                if type(committed.auth) is not _StagedV1CanaryAuth or committed.auth.profile != profile:
                    root._fail("root_worker_home_scope_unverified")
            elif (
                type(committed.auth) is not _StagedGeminiWorkerHome
                or committed.auth.principal_id != projection.agent_id
                or committed.auth.selection != gemini
            ):
                root._fail("root_worker_home_scope_unverified")
            try:
                verify()
            except root.RootSystemBusError as error:
                if error.code != "pid1_read_deadline":
                    raise
                with suppress(AllocationDenied):
                    held.close()
                raise _WorkerHomeLeaseEnded(committed) from error
            try:
                held.close()
            except AllocationDenied as error:
                raise _WorkerHomeLeaseEnded(committed) from error
            return committed

    def cleanup(ticket: WorkerSpawnTicketV2, committed: object) -> None:
        if type(committed) is not _CommittedWorkerHome or not (
            committed.ticket_id == ticket.ticket_id
            and committed.fence_epoch == ticket.fence_epoch
            and ledger.read(ticket.request_id) is ticket
        ):
            root._fail("root_worker_home_scope_unverified")
        raw = _WorkerHomeCleanupOrder(release, ticket.ledger_revision.value, committed).encode()
        cleanup_deadline = root.monotonic_ns() + root._REGULAR_REQUEST_BUDGET_NS
        with root._lease_worker_project_receiver(deadline_ns=cleanup_deadline) as (connection, owner_pidfd):
            root.send_worker_owner_request(
                connection, owner_pidfd, WORKER_HOME_CLEANUP_FRAME, raw, deadline_ns=cleanup_deadline,
            )
            reply = root.receive_worker_project_prepared(connection, owner_pidfd, deadline_ns=cleanup_deadline)
        if reply != sha256(raw).hexdigest().encode("ascii") or ledger.read(ticket.request_id) is not ticket:
            root._fail("root_worker_home_scope_unverified")

    return _DynamicWorkerHomePortV1(commit, cleanup)


def worker_home_port(
    parent_fd: int, ledger: WorkerSpawnLedger, provider: root._RootWorkerUsageProvider,
    authority: CodexUsageCredentialAuthority, qualifications: tuple[_OpenAIProfileQualificationInput, ...],
    *, require_current_slot: Callable[[WorkerSpawnTicketV2, root.BrokerIdentity], None],
) -> _DynamicWorkerHomePortV1:
    """Provide the coordinator with Home staging and rollback from the existing Root owner."""
    if type(ledger) is not WorkerSpawnLedger or not callable(require_current_slot):
        root._fail("root_worker_home_scope_unverified")
    allocator = ledger._allocator

    def require_current(ticket: WorkerSpawnTicketV2) -> None:
        if ledger.read(ticket.request_id) is not ticket:
            root._fail("root_worker_home_scope_unverified")

    def commit(
        ticket: WorkerSpawnTicketV2, projection: object, reservation: WorkerRegistryReservationV2,
    ) -> _CommittedWorkerHome:
        if type(projection) is not root.BrokerIdentity:
            root._fail("root_worker_home_scope_unverified")

        def verify() -> None:
            require_current(ticket)
            require_current_slot(ticket, projection)

        return _commit_worker_home(
            parent_fd, projection, ticket, reservation, provider=provider, allocator=allocator,
            authority=authority, qualifications=qualifications, require_current=verify,
        )

    def cleanup(ticket: WorkerSpawnTicketV2, committed: object) -> None:
        if type(committed) is not _CommittedWorkerHome:
            root._fail("root_worker_home_scope_unverified")
        _discard_worker_home(parent_fd, ticket, committed, require_current=lambda: require_current(ticket))

    return _DynamicWorkerHomePortV1(commit, cleanup)


def _commit_worker_home(
    parent_fd: int, identity: root.BrokerIdentity,
    ticket: WorkerSpawnTicketV2, reservation: WorkerRegistryReservationV2,
    *, provider: root._RootWorkerUsageProvider, allocator: RuntimeAccountAllocator,
    authority: CodexUsageCredentialAuthority, qualifications: tuple[_OpenAIProfileQualificationInput, ...],
    require_current: Callable[[], None],
) -> _CommittedWorkerHome:
    """Create one reserved Worker Home and publish it only after staging succeeds."""
    if (
        type(identity) is not root.BrokerIdentity
        or type(ticket) is not WorkerSpawnTicketV2
        or type(reservation) is not WorkerRegistryReservationV2
        or type(provider) is not root._RootWorkerUsageProvider
        or type(allocator) is not RuntimeAccountAllocator
        or allocator._provider_adapter is not provider
        or type(authority) is not CodexUsageCredentialAuthority
        or ticket.phase is not SpawnPhase.PROJECTED
        or ticket.ticket_id != reservation.resolution.ticket_id
        or ticket.fence_epoch != reservation.ticket_fence_epoch
        or ticket.ledger_revision.value != reservation.ticket_ledger_revision.value + 1
        or ticket.lease_binding_reference != reservation._binding_reference()
        or identity.agent_id != reservation.principal_id
        or identity.agent_id != provider._principal_id
        or not identity.agent_id.startswith("dw-")
    ):
        root._fail("root_worker_home_scope_unverified")
    account = reservation._binding_input()

    def stage_auth(home_fd: int, home: root.DirectoryIdentity) -> _StagedV1CanaryAuth:
        return provider.stage_worker_auth(
            allocator, account.lease, account.receipt, authority, qualifications,
            home_fd, home, mcs_pair=identity.mcs_pair,
        )

    @contextmanager
    def lease_publication() -> Iterator[None]:
        with provider.lease_account_binding(allocator, account.lease, account.receipt) as (_, reference):
            if reference != ticket.lease_binding_reference:
                root._fail("root_worker_home_scope_unverified")
            yield

    return _publish_worker_home(
        parent_fd, ticket, identity.mcs_pair, stage_auth=stage_auth,
        lease_publication=lease_publication, require_current=require_current,
    )


def _publish_worker_home(
    parent_fd: int, ticket: WorkerSpawnTicketV2, mcs_pair: str,
    *, stage_auth: Callable[[int, root.DirectoryIdentity], _WorkerHomeBinding],
    lease_publication: Callable[[], AbstractContextManager[None]],
    require_current: Callable[[], None],
) -> _CommittedWorkerHome:
    """Publish one verified Home under the calling owner's current authority."""
    _require_worker_home_parent(parent_fd)
    if type(ticket) is not WorkerSpawnTicketV2 or ticket.phase is not SpawnPhase.PROJECTED:
        root._fail("root_worker_home_scope_unverified")

    def seal_worker(home_fd: int, boot: str, auth: _WorkerHomeBinding) -> None:
        if type(auth) is _StagedGeminiWorkerHome and ticket.account_binding_digest != gemini_worker_account_digest(auth.selection):
            root._fail("root_worker_home_scope_unverified")
        uid = gid = _STATE_DIRECTORY_BACKING_ID
        filesystem = LocalFleetHomeV2Filesystem()
        with filesystem.lease_written_file_at(
            home_fd, WORKER_EXECUTOR_CONFIG, worker_executor_config(mcs_pair), 0o600, uid, gid,
        ) as config:
            label = f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}\0".encode("ascii")
            os.setxattr(config, "security.selinux", label)
            os.fsync(config)
        os.setxattr(home_fd, _WORKER_HOME_OWNER_XATTR, _worker_home_owner(ticket, boot, auth))

    boot, original, auth = _publish_managed_home(
        parent_fd, mcs_pair, stage_auth=stage_auth, seal_home=seal_worker,
        lease_publication=lease_publication, require_current=require_current,
    )
    return _CommittedWorkerHome(ticket.ticket_id, ticket.fence_epoch, boot, original, auth)


def _publish_managed_home(
    parent_fd: int, mcs_pair: str,
    *, stage_auth: Callable[[int, root.DirectoryIdentity], _WorkerHomeBinding],
    seal_home: Callable[[int, str, _WorkerHomeBinding], None],
    lease_publication: Callable[[], AbstractContextManager[None]],
    require_current: Callable[[], None],
) -> tuple[str, _FilesystemIdentity, _WorkerHomeBinding]:
    """Stage an isolated Home, then publish it under its role owner's current lease."""
    target = root.agent_start_home_path_for_mcs(mcs_pair).rsplit("/", 1)[-1]
    require_current()
    filesystem = LocalFleetHomeV2Filesystem()
    if not filesystem._lstat_absent(parent_fd, target):
        root._fail("root_worker_home_already_present")
    stage = ".hive-worker-home-" + token_hex(16)
    uid = gid = _STATE_DIRECTORY_BACKING_ID
    home_fd = filesystem.mkdir_private_at(parent_fd, stage, uid, gid)
    published = False
    original = None
    try:
        original = filesystem.parent_identity(home_fd)
        boot = root._control2_boot_id()
        home = root.DirectoryIdentity(original.device, original.inode, original.mode)
        label = f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}".encode("ascii")
        os.setxattr(home_fd, "security.selinux", label + b"\0")
        auth = stage_auth(home_fd, home)
        if (
            type(auth) not in (_StagedV1CanaryAuth, _StagedGeminiWorkerHome)
            or auth.home != home
            or auth.mcs_pair != mcs_pair
            or not filesystem._same_object(filesystem.identity_at(parent_fd, stage), original)
            or os.getxattr(home_fd, "security.selinux").rstrip(b"\0") != label
        ):
            root._fail("root_worker_home_scope_unverified")
        _check_worker_home_binding(home_fd, auth, (uid, gid))
        with filesystem.lease_written_file_at(
            home_fd, "AGENTS.md", load_common_policy().common_bytes, 0o600, uid, gid,
        ) as instructions:
            os.setxattr(instructions, "security.selinux", label + b"\0")
            os.fsync(instructions)
        seal_home(home_fd, boot, auth)
        filesystem.fsync_directory(home_fd)
        with lease_publication():
            require_current()
            filesystem.rename_noreplace_at(parent_fd, stage, target)
            published = True
            filesystem.fsync_directory(parent_fd)
            if not filesystem._same_object(filesystem.identity_at(parent_fd, target), original):
                root._fail("root_worker_home_scope_unverified")
        return boot, original, auth
    finally:
        os.close(home_fd)
        if not published and original is not None:
            filesystem.remove_tree_at(parent_fd, stage, original, stage + ".retire", uid, gid)


def _worker_home_owner(
    ticket: WorkerSpawnTicketV2, boot_id: str, auth: _WorkerHomeBinding | None = None,
) -> bytes:
    fields = [ticket.ticket_id, ticket.fence_epoch.value, boot_id,
              _lease_binding_reference_to_document(ticket.lease_binding_reference)]
    if type(auth) is _StagedGeminiWorkerHome:
        fields.extend(("the-hive-worker-home/v3-gemini", asdict(auth)))
    elif auth is not None:
        fields.extend(("the-hive-worker-home/v2", asdict(auth)))
    return sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")).digest()


def _check_unstarted_worker_instructions(
    home_fd: int, owner: tuple[int, int], mcs_pair: str,
) -> None:
    """Verify the optional instructions before discarding an unlaunched Home."""
    data = load_common_policy().common_bytes
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    label = f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}".encode("ascii")
    with _open_at(home_fd, "AGENTS.md", flags) as instructions:
        info = os.fstat(instructions)
        if (
            info.st_mode != (stat.S_IFREG | 0o600)
            or (info.st_uid, info.st_gid) != owner
            or info.st_nlink != 1
            or info.st_size != len(data)
            or os.getxattr(instructions, "security.selinux").rstrip(b"\0") != label
            or os.pread(instructions, len(data) + 1, 0) != data
        ):
            root._fail("root_worker_home_scope_unverified")


def _require_unstarted_worker_home(home_fd: int, committed: _CommittedWorkerHome) -> None:
    from the_hive.fleet_worker_executor_endpoint import require_worker_executor_config

    names = set(os.listdir(home_fd))
    gemini = type(committed.auth) is _StagedGeminiWorkerHome
    if ("auth.json" in names) == gemini or names - {"auth.json", "AGENTS.md", WORKER_EXECUTOR_CONFIG}:
        root._fail("root_worker_home_scope_unverified")
    owner = (committed.identity.uid, committed.identity.gid)
    _check_worker_home_binding(home_fd, committed.auth, owner)
    if "AGENTS.md" in names:
        _check_unstarted_worker_instructions(home_fd, owner, committed.auth.mcs_pair)
    if WORKER_EXECUTOR_CONFIG in names:
        require_worker_executor_config(home_fd, committed.auth.mcs_pair, *owner)


def _discard_worker_home(
    parent_fd: int, ticket: WorkerSpawnTicketV2, committed: _CommittedWorkerHome,
    *, require_current: Callable[[], None],
) -> None:
    """Compensate an unlaunched Home without touching any replacement."""
    _require_worker_home_parent(parent_fd)
    if (
        type(ticket) is not WorkerSpawnTicketV2
        or type(committed) is not _CommittedWorkerHome
        or ticket.phase not in (SpawnPhase.PROJECTED, SpawnPhase.HOME_COMMITTED, SpawnPhase.REGISTRY_RESERVED)
        or ticket.ticket_id != committed.ticket_id
        or ticket.fence_epoch != committed.fence_epoch
        or root._control2_boot_id() != committed.boot_id
    ):
        root._fail("root_worker_home_scope_unverified")
    mcs_pair = committed.auth.mcs_pair
    unit = root.agent_unit_name_for_mcs(mcs_pair)
    target = root.agent_start_home_path_for_mcs(mcs_pair).rsplit("/", 1)[-1]
    expected = committed.identity
    grave = f".hive-worker-home-retire-{mcs_pair}-{expected.device:x}-{expected.inode:x}"
    filesystem = LocalFleetHomeV2Filesystem()
    gemini = type(committed.auth) is _StagedGeminiWorkerHome
    owners = {_worker_home_owner(ticket, committed.boot_id, committed.auth)}
    if not gemini:
        owners.add(_worker_home_owner(ticket, committed.boot_id))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    def require_owned(home_fd: int) -> None:
        if (
            not filesystem._same_object(filesystem.parent_identity(home_fd), expected)
            or os.getxattr(home_fd, _WORKER_HOME_OWNER_XATTR) not in owners
        ):
            root._fail("root_worker_home_scope_unverified")

    def require_unused() -> None:
        require_current()
        if worker_service_unit_snapshot(unit) not in (("", "", "retired"), ("", "", "not-found")):
            root._fail("root_worker_home_scope_unverified")

    require_unused()
    absent = filesystem._lstat_absent(parent_fd, target)
    grave_absent = filesystem._lstat_absent(parent_fd, grave)
    if absent and grave_absent:
        if not filesystem._lstat_absent(parent_fd, grave + ".poison"):
            root._fail("root_worker_home_scope_unverified")
        return
    if not absent:
        with _open_at(parent_fd, target, flags) as home_fd:
            require_owned(home_fd)
            if not grave_absent:
                root._fail("root_worker_home_scope_unverified")
            _require_unstarted_worker_home(home_fd, committed)
    else:
        with _open_at(parent_fd, grave, flags) as grave_fd:
            if not filesystem._lstat_absent(grave_fd, "root"):
                with _open_at(grave_fd, "root", flags) as home_fd:
                    require_owned(home_fd)
    require_unused()
    filesystem.remove_tree_at(parent_fd, target, expected, grave, expected.uid, expected.gid)


def _publish_worker_project_views(
    runtime_fd: int, registry: root.RootFleetV2RegistryStore,
    binding: PendingStartBinding, lease: UseLease, receipt: WorkerPermissionReceipt,
    permission_bytes: bytes, source_fd: int, *, require_owner: Callable[[], None],
) -> root.DirectoryIdentity:
    """Publish both views under the current Root Registry start grant."""
    if (
        type(registry) is not root.RootFleetV2RegistryStore
        or type(binding) is not PendingStartBinding
        or type(binding.identity) is not root.BrokerIdentity
        or type(lease) is not UseLease
        or binding.logical_principal_id != lease.principal_id
        or binding.identity.agent_id != lease.principal_id
    ):
        root._fail("root_worker_project_start_unverified")
    with registry._lease_current_snapshot() as snapshot:
        worker = require_worker_project_start(
            snapshot, registry._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES),
            lease.principal_id, receipt, assignment_id=lease.assignment_id,
        )
        if (
            binding.snapshot_generation != snapshot.generation
            or not _worker_selection_matches(binding, worker)
        ):
            root._fail("root_worker_project_start_unverified")
        mcs_pair = binding.identity.mcs_pair
        require_owner()
        _, plan = _verified_worker_source(permission_bytes, lease, mcs_pair, receipt, source_fd)

        def publish() -> root.DirectoryIdentity:
            mounts = []
            try:
                apply_worker_project_permissions(source_fd, plan)
                source = require_prepared_worker_source(permission_bytes, lease, mcs_pair, receipt, source_fd)
                for writable in (False, True):
                    require_owner()
                    mount_id = publish_worker_project_mount(runtime_fd, mcs_pair, source_fd, source, writable=writable)
                    if mount_id is not None:
                        mounts.append((writable, mount_id))
                require_owner()
            except (OSError, ValueError) as exc:
                for writable, mount_id in reversed(mounts):
                    try:
                        remove_worker_project_mount(
                            runtime_fd, mcs_pair, source, writable=writable, expected_mount_id=mount_id,
                        )
                    except ValueError:
                        exc.add_note("Worker project mount rollback could not be confirmed")
                try:
                    require_worker_project_mounts_detached(runtime_fd, mcs_pair)
                    apply_worker_project_permissions(source_fd, plan, restore=True)
                except (OSError, ValueError):
                    exc.add_note("Worker project permission rollback could not be confirmed")
                raise
            return source

        return run_worker_host_mount_operation(publish)


def _retire_worker_project_views(runtime_fd: int, mcs_pair: str, identity: root.DirectoryIdentity) -> None:
    def unmount() -> None:
        remove_worker_project_mount(runtime_fd, mcs_pair, identity, writable=True)
        remove_worker_project_mount(runtime_fd, mcs_pair, identity)

    run_worker_host_mount_operation(unmount)


def _return_worker_project_views(
    runtime_fd: int, prepared: UseLease, bound: UseLease, receipt: WorkerPermissionReceipt,
    permission_bytes: bytes, source_fd: int,
    *, mcs_pair: str, worker_owner: tuple[int, int], now: int,
) -> bool:
    """Return a settled assignment while the Worktree owner holds its active lease."""
    require_worker_return_binding(prepared, bound, mcs_pair)
    RuntimeEndEvidence.observe(bound, now=now)

    restore_worker_project_source(
        permission_bytes, prepared, mcs_pair, receipt, source_fd,
        worker_owner=worker_owner,
        retire_views=lambda identity: _retire_worker_project_views(runtime_fd, mcs_pair, identity),
    )
    RuntimeEndEvidence.observe(bound, now=now)
    return True


def publish_installed_v1_review(
    *,
    release_sha256: str,
    manifest: bytes,
    patch: bytes,
    expected_manifest_sha256: str,
) -> PreparedRootReviewAssignment:
    """Bind the install owner's approved committed diff to the running v1 release."""
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or type(manifest) is not bytes
        or type(patch) is not bytes
        or not 1 <= len(manifest) <= 48_000
        or not 1 <= len(patch) <= 48_000
        or sha256(manifest).hexdigest() != expected_manifest_sha256
    ):
        root._fail("root_review_project_input_invalid")
    try:
        fields = json.loads(manifest, object_pairs_hook=_unique_registry_object)
        if (
            type(fields) is not dict
            or fields["release_sha256"] != release_sha256
            or fields["diff_sha256"] != sha256(patch).hexdigest()
        ):
            raise ValueError
        patch.decode("utf-8")
    except (ValueError, KeyError, RecursionError):
        root._fail("root_review_project_input_invalid")

    process = root._NativePid1ProcessOperations()
    with ExitStack() as held:
        pid1_root = held.enter_context(
            process._lease(os.open, "/proc/1/root", root._DIRECTORY_FLAGS)
        )
        boot_id = root._read_pid1_unit_boot_id(pid1_root)
        scope = read_regular_v1_preparation(pid1_root, boot_id=boot_id, release_sha256=release_sha256)
        if scope is None or fields.get("boot_id") != boot_id or fields.get("agent_id") != scope.principal_id:
            root._fail("root_review_assignment_unavailable")
        inputs = scope.inputs
        root._installed_preparation_participants(inputs, fields=root._V1_REGULAR_FIELDS)
        owner = journal._InstallJournalOwner(
            0, tuple(inputs["state_root_identity"]), tuple(inputs["state_lock_identity"]),
        )
        registry = root.RootFleetV2RegistryStore(
            root._V1_BOOT_STATE_ROOT, expected_lock_identity=owner.lock_identity,
        )
        identity = root.BrokerIdentity(**inputs["identity"])
        profile = ProfileCredentialBinding("GPT1", inputs["credential_binding_id"])
        staged = _StagedV1CanaryAuth(
            profile, root.DirectoryIdentity(**inputs["home"]), identity.mcs_pair,
            inputs["staged_auth_sha256"], inputs["backend_account_sha256"],
        )
        runtime_fd, runtime = held.enter_context(
            root._lease_installed_v1_runtime(pid1_root, inputs["broker_group"])
        )
        verify_legacy_source, legacy, _, _ = held.enter_context(
            _require_installed_v1_selection(
                pid1_root, release_sha256, boot_id, scope.registry_sha256,
                _v1_stage_scope(staged, profile, identity.mcs_pair),
            )
        )
        pid1_state = held.enter_context(process._lease(
            root._openat2, pid1_root, str(root._V1_BOOT_STATE_ROOT).removeprefix("/"),
            root._DIRECTORY_FLAGS,
        ))

        def verify_scope() -> None:
            _require_pid1_state_owner(pid1_state, owner)
            raw_registry = registry._read_bytes()
            if (
                scope.principal_id != identity.agent_id
                or registry._state._root_identity != owner.root_identity
                or runtime != root.DirectoryIdentity(**inputs["runtime_directory"])
                or legacy_admission_identity(inputs) != legacy.admission_lock_identity + legacy.owner
                or root._read_pid1_unit_boot_id(pid1_root) != boot_id
                or read_regular_v1_preparation(pid1_root, boot_id=boot_id, release_sha256=release_sha256) != scope
            ):
                root._fail("root_review_assignment_unavailable")
            _regular_pool_snapshot(
                registry, raw_registry, scope.registry_sha256, verify_legacy_source,
                error_code="root_review_assignment_unavailable",
                selected_registry_generation=legacy.selected_registry_generation,
            )
            verify_legacy_source()

        return _publish_review_projection(
            runtime_fd, registry, identity.mcs_pair, fields, manifest, patch, verify_scope,
        )


def _publish_review_projection(
    runtime_fd: int,
    registry: root.RootFleetV2RegistryStore,
    mcs_pair: str,
    manifest_fields: dict,
    manifest: bytes,
    patch: bytes,
    verify_scope: Callable[[], None],
) -> PreparedRootReviewAssignment:
    root.agent_unit_name_for_mcs(mcs_pair)
    try:
        scope = {
            key: manifest_fields[key]
            for key in ("assignment_id", "repository_id", "queen_id", "agent_id", "boot_id", "task")
        }
        PreparedRootReviewAssignment.validate_scope(**scope)
    except (KeyError, ValueError):
        root._fail("root_review_assignment_unavailable")
    final = f"review-view-{mcs_pair}"
    staged = f".review-view-{scope['assignment_id']}"
    label = f"system_u:object_r:the_hive_review_project_t:s0:{mcs_pair}".encode("ascii")
    assets = tuple(
        _ControlReleaseHostAsset("/" + name, ReleasePayloadSourceV2(name, 0o444, data), label)
        for name, data in (("manifest.json", manifest), ("review.diff", patch))
    )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as held:
        private = held.enter_context(root._lease_root_review_evidence(runtime_fd, create=True))
        try:
            directory = held.enter_context(_open_at(runtime_fd, final, flags))
            parent, source = runtime_fd, final
        except FileNotFoundError:
            try:
                os.mkdir(staged, 0o700, dir_fd=private)
            except FileExistsError:
                pass
            directory = held.enter_context(_open_at(private, staged, flags))
            parent, source = private, staged
        if source == staged:
            _install_host_asset_projection(directory, assets, (0, 0))
            if os.getxattr(directory, "security.selinux").rstrip(b"\0") != label:
                os.setxattr(directory, "security.selinux", label + b"\0")
            # Dynamic users read this Root-owned bind under the exact review MCS label.
            os.fchmod(directory, 0o555)  # nosec B103
            os.fsync(directory)
            os.fsync(private)
            os.fsync(runtime_fd)
        info = os.fstat(directory)
        assignment = PreparedRootReviewAssignment(
            **scope, view_sha256=sha256(manifest).hexdigest(),
            view_directory=root.DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode),
        )

        def verify_projection() -> None:
            verify_scope()
            named = os.stat(source, dir_fd=parent, follow_symlinks=False)
            with _open_at(directory, ".", flags) as scan:
                entries = set(os.listdir(scan))
            if (
                root.DirectoryIdentity(named.st_dev, named.st_ino, named.st_mode) != assignment.view_directory
                or os.getxattr(directory, "security.selinux").rstrip(b"\0") != label
                or entries != {"manifest.json", "review.diff"}
            ):
                root._fail("root_review_project_view_unbound")
            _attest_host_asset_projection(directory, assets)

        def publish() -> None:
            verify_projection()
            if source == staged:
                LocalFleetHomeV2Filesystem().rename_noreplace_between_at(private, staged, runtime_fd, final)
                os.fsync(private)
            os.fsync(runtime_fd)
            root._verify_root_review_view(runtime_fd, mcs_pair, assignment)

        registry.prepare_review_assignment(assignment, before_create=verify_projection, publish_view=publish)
        return assignment


def publish_installed_v1_boot(
    *,
    owner: journal._InstallJournalOwner,
    binding: journal._V1ActivationBinding,
    preparation: bytes,
    expected_approved_sha256: str,
) -> _ControlReleaseHostAssetPin:
    """Make the independently approved preparation visible to the broker last.

    An interruption after committing the journal can resume with the exact
    unconsumed approval. An existing configuration must already have that
    approval and the same bytes.
    """
    if (
        (os.geteuid(), os.getegid()) != (0, 0)
        or type(owner) is not journal._InstallJournalOwner
        or owner.uid != 0
        or type(binding) is not journal._V1ActivationBinding
        or type(preparation) is not bytes
    ):
        root._fail("control2_boot_activation_invalid")
    approved_sha256, preparation_sha256, inputs = _decode(preparation)
    root._installed_boot_participants(inputs)
    journal_bytes = journal._activation_journal_bytes(owner, binding, consumed=False)
    if (
        approved_sha256 != expected_approved_sha256
        or preparation_sha256 != binding.preparation_sha256
        or sha256(journal_bytes).hexdigest() != expected_approved_sha256
        or inputs["state_root_identity"] != list(owner.root_identity)
        or inputs["state_lock_identity"] != list(owner.lock_identity)
    ):
        root._fail("control2_boot_activation_invalid")

    peer = GatewaySocketPeer(**inputs["mcp_peer"])
    require_gateway_socket_peer(peer)
    try:
        profile = ProfileCredentialBinding("GPT1", inputs["credential_binding_id"])
        mcs_pair = inputs["identity"]["mcs_pair"]
        staged_auth = _StagedV1CanaryAuth(
            profile,
            root.DirectoryIdentity(**inputs["home"]),
            mcs_pair,
            inputs["staged_auth_sha256"],
            inputs["backend_account_sha256"],
        )
        selected_stage = _v1_stage_scope(staged_auth, profile, mcs_pair)
    except (KeyError, TypeError, _InstallStageError):
        root._fail("control2_boot_activation_invalid")
    store = journal._V2InstallActivationJournal(root._V1_BOOT_STATE_ROOT, owner=owner)
    asset = _ControlReleaseHostAsset(
        "/etc/the-hive/home-broker/v1-boot.json",
        ReleasePayloadSourceV2("v1-boot.json", 0o400, preparation),
        _SELINUX_CONTEXT,
    )
    process = root._NativePid1ProcessOperations()
    with (
        process._lease(os.open, "/proc/1/root", root._DIRECTORY_FLAGS) as pid1_root,
        process._lease(
            root._openat2,
            pid1_root,
            str(root._V1_BOOT_STATE_ROOT).removeprefix("/"),
            root._DIRECTORY_FLAGS,
        ) as pid1_state,
        process.lease_pidfd(peer.pid) as peer_fd,
        root._lease_installed_v1_runtime(pid1_root, inputs["broker_group"]) as (
            runtime_fd,
            runtime,
        ),
        _require_installed_v1_selection(
            pid1_root,
            sha256(encode_control_release_v2(binding.release)).hexdigest(),
            binding.boot_id,
            binding.registry_sha256,
            selected_stage,
            publish=True,
        ) as (verify_legacy_source, legacy, admission_fd, _),
        _lease_matching_activation_registry(store, owner, binding),
    ):
        _require_pid1_state_owner(pid1_state, owner)
        if (
            binding.boot_id != root._read_pid1_unit_boot_id(pid1_root)
            or legacy_admission_identity(inputs) != legacy.admission_lock_identity + legacy.owner
            or runtime != root.DirectoryIdentity(**inputs["runtime_directory"])
            or root.pidfs_identity(peer_fd) != (peer.pidfs_device, peer.pidfs_inode)
        ):
            root._fail("control2_boot_activation_invalid")
        try:
            os.stat(root._V1_BOOT_WITNESS, dir_fd=runtime_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            root._fail("control2_boot_activation_already_witnessed")

        configured = read_v1_boot_preparation(pid1_root)
        root._require_control2_pidfd(peer_fd, peer.pid)
        root._pid1_now(inputs["deadline_ns"])
        if configured is None:
            verify_legacy_source()
            try:
                store.publish_initial_approval(
                    binding,
                    expected_approved_sha256=expected_approved_sha256,
                    _lock_held=True,
                    _before_publication=verify_legacy_source,
                )
            except journal._InstallActivationError as exc:
                if exc.code != "install_activation_journal_exists":
                    raise
        elif configured != (approved_sha256, preparation_sha256, inputs):
            root._fail("control2_boot_activation_invalid")
        expected_identity = store.confirm_durable_approval(
            binding,
            expected_approved_sha256=expected_approved_sha256,
            _lock_held=True,
        )
        observed = os.stat(journal._JOURNAL, dir_fd=pid1_state, follow_symlinks=False)
        if (observed.st_dev, observed.st_ino) != expected_identity:
            root._fail("control2_boot_activation_invalid")
        root._require_control2_pidfd(peer_fd, peer.pid)
        root._pid1_now(inputs["deadline_ns"])
        verify_legacy_source()
        try:
            publish_admission_mount(runtime_fd, admission_fd, legacy_admission_identity(inputs))
        except LegacyAdmissionMountError:
            root._fail("control2_boot_activation_selection_mismatch")
        (published,) = _install_host_asset_projection(
            pid1_root, (asset,), (0, 0),
            before_publication=lambda *_: verify_legacy_source(),
        )
        return published
