"""Concrete fail-closed system-bus ingress for root-host admission."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import (
    AbstractContextManager,
    ExitStack,
    closing,
    contextmanager,
    nullcontext,
)
from dataclasses import asdict, dataclass, replace, field as dataclass_field
from datetime import UTC, datetime, timedelta
import ctypes
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from posixpath import normpath
import re
from secrets import token_hex
import select
import signal
import socket
import stat
import sys
from threading import Event, Lock, Thread, current_thread, main_thread
from time import monotonic_ns, sleep
from typing import TYPE_CHECKING, Callable, Iterator, Literal, Protocol, TypeGuard
from uuid import UUID

import dbus
import dbus.service
from dbus.lowlevel import (
    HANDLER_RESULT_HANDLED,
    HANDLER_RESULT_NOT_YET_HANDLED,
    MESSAGE_TYPE_METHOD_CALL,
    MESSAGE_TYPE_METHOD_RETURN,
    Message,
    MethodCallMessage,
    MethodReturnMessage,
)
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

import the_hive.fleet_home_broker_runtime as broker_runtime
from the_hive.codex_usage_credential_authority import (
    CodexUsageCredentialAuthority,
    ProfileCredentialBinding,
    _OpenAIProfileQualificationInput,
    _StagedV1CanaryAuth,
    _binding_id as _validate_credential_binding_id,
    _validate_openai_profile_batch,
)
from the_hive.fleet_agent_launch_service_v2 import (
    AgentLauncherPreparationV2,
    pidfs_identity,
)
from the_hive.fleet_agent_stdio_v2 import (
    _V1StdioListener,
    _require_open_peer,
    lease_v1_stdio_listener,
)
from the_hive import fleet_home_broker_install_journal_v2 as _activation_journal
from the_hive.dynamic_teamlead import (
    DynamicTeamleadPlan,
    DynamicTeamleadRequest,
    ProfileBinding,
    _valid_profile_id,
    prepare_dynamic_teamlead,
    rank_registered_teamleads,
    rank_worker_account_profiles,
    registered_worker_account_profiles,
    require_committed_home_attestation,
)
from the_hive.dynamic_teamlead_gateway_mcp import (
    GatewayMCPBinding,
    RegularGatewayMCPBinding,
)
from the_hive.dynamic_teamlead_model_evidence import BOOT_START_EVIDENCE_SOL_MODELS
from the_hive.dynamic_teamlead_gateway_service import (
    GatewayBootBinding,
    GatewayRegularBinding,
)
from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketPeer,
    _REGULAR_REQUEST_BUDGET_NS,
    _REQUEST_BUDGET_NS,
    _ROOT_START_RESERVE_NS,
    _receive as _receive_gateway_peer_packet,
    _send as _send_gateway_peer_packet,
    require_gateway_socket_peer,
)
from the_hive.dynamic_teamlead_root_ipc import (
    RegularModelChallenge,
    _MODEL_CHALLENGE,
    confirmed_thread_id,
)
from the_hive.dynamic_worker_coordinator import (
    DynamicWorkerCoordinatorDenied,
    DynamicWorkerPreStartPortV1,
    PreStartReceiptV1,
    WorkerStartProjection,
    _WorkerHomeNotPublished,
    _WORKER_HOME_REFUSAL_CODES,
    _DynamicWorkerAllocationPortV1,
    _DynamicWorkerHomePortV1,
    _DynamicWorkerProjectionPortV1,
)
from the_hive.dynamic_worker_start import start_reserved_worker
from the_hive.queen_start_authorization import (
    QueenStartAuthorization,
    _LIFETIME_NS as _QUEEN_SCOPE_LIFETIME_NS,
    decode_queen_start_authorization,
)
from the_hive.usage_snapshot import (
    ONE_HOUR_MODEL_EVIDENCE_PRODUCER,
    UsageEvidenceV2,
    _check_pool_start_directory,
    current_account_quota,
    read_pool_start_usage,
)
from the_hive.dynamic_teamlead_a3_runner import (
    DynamicTeamleadRunnerOperations,
    RootDynamicTeamleadRunnerBindingEvidence,
    RootDynamicTeamleadRunnerPermit,
    RootDynamicTeamleadStartComposition,
)
from the_hive.dynamic_teamlead_a3_registry import (
    PreparedRootReviewAssignment,
    FleetV2RegistryOperations,
    RootFleetV2RegistryError,
    RootFleetV2RegistryStore,
    WorkerTerminalAnswer,
    _decode_pool_snapshot,
)
from the_hive.dynamic_teamlead_a3_runtime_provider import (
    DynamicTeamleadA3RuntimeContext,
    build_root_owned_dynamic_teamlead_start_port,
    validate_dynamic_teamlead_a3_runtime_context,
)
from the_hive.dynamic_teamlead_pending_start import (
    PendingStart,
    PendingStartBinding,
    PendingStartOperations,
    Pid1PostStart,
    Pid1PreStart,
)
from the_hive.dynamic_teamlead_systemd_dbus import _DBusSystemdJobConnection
from the_hive.dynamic_teamlead_systemd_job import _SystemdJobOperations
from the_hive.dynamic_teamlead_start import dynamic_teamlead_start
from the_hive.fleet_home_broker_selection_v2 import require_worker_project_start
from the_hive.fleet_v1_admission_mount import lease_worker_project_mount
from the_hive.fleet_worker_executor_endpoint import lease_worker_executor_listener
from the_hive.native_original import NativeBindingError
from the_hive.fleet_control_release_v2 import (
    WORKER_OPENAI_AGENT_OVERLAY,
    WORKER_PROJECT_AGENT_OVERLAY,
    SystemdUnitMemberV2,
    WORKER_OPENAI_RELAY_UNITS,
    ControlReleaseSpecV2,
    ControlReleaseV2Error,
    decode_control_release_v2,
    encode_control_release_v2,
    verify_systemd_units_payload,
)
from the_hive.fleet_openai_canary_proxy import CanaryProxyError
from the_hive.fleet_openai_canary_relay_service import (
    OpenAICanaryRelayBinding,
    RelayUpstream,
    encode_openai_canary_relay_binding,
)
from the_hive.fleet_home_broker_client import AttestedHome
from the_hive.fleet_home_broker_client_seqpacket import (
    SeqpacketBrokerClientOperations,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_install_stage_v2 import _ControlReleaseHostAssetPin
from the_hive.fleet_home_broker_linux import (
    AgentStartPeerObservation,
    FdStat,
    LinuxOperations,
    PidfdIdentity,
    _validate_directory_identity,
)
from the_hive.fleet_home_broker_system import (
    BrokerStartReceipt,
    BrokerSystemBoundary,
    BrokerSystemError,
    DIRECTORY_PATH,
    build_broker_system_plan,
)
from the_hive.fleet_home_broker_protocol import (
    AgentStartCodexSelection,
    AgentStartEnvelope,
    AgentStartExecutablePin,
    AgentStartGeminiSelection,
    BindingExpectation,
    DirectoryIdentity,
    ManagedTeamleadEnrollment,
    ManagedTeamleadSlot,
    MAX_CHPB_DEVICE,
    MAX_CHPB_GENERATION,
    MAX_CHPB_INODE,
    MAX_CHPB_MCS_CATEGORY,
    MAX_CHPB_MESSAGE_BYTES,
    MAX_CHPB_OBJECT_FIELDS,
    PrincipalBinding,
    WORKER_WORKSPACE_PATH,
    _validate_agent_start_release,
    _validate_executable_pin,
    agent_start_home_path_for_mcs,
    agent_unit_name_for_mcs,
    validate_agent_start_codex_selection,
    validate_agent_start_gemini_selection,
)
from the_hive.fleet_home_broker_runtime import (
    BrokerReleaseSpec,
    CredentialProjectionProvider,
    KernelPeerEvidence,
    RuntimePrincipalResolver,
    TrustedPrincipalGrantContext,
    _validate_release_spec,
)
from the_hive.fleet_home_broker_seqpacket import (
    _ConnectedSeqpacketSocketOptions,
    _SeqpacketEnforcementOperations,
    _agent_start_security_context,
    lease_agent_start_listener,
    serve_connected_agent_start_once,
)
from the_hive.fleet_home_broker_transport import BrokerPeer
from the_hive.fleet_home_v2_cutover import (
    FleetHomeV2CutoverError,
    LocalFleetHomeV2Filesystem,
)
from the_hive.fleet_native_codex_readback import (
    NativeCodexCanaryProof,
    NativeCodexManagedThread,
    NativeCodexReadbackError,
    NativeWorkerWorkspace,
    proof_canary_model_turn,
    proof_readback,
    read_managed_review_result,
    require_native_review_input_fits,
    start_managed_thread,
    submit_managed_review_turn,
    submit_managed_teamlead_order,
    submit_managed_worker_turn,
    wait_managed_worker_turn,
    verify_canary_resume,
)
from the_hive.fleet_openai_canary_boot import (
    OpenAICanaryInstalledUnit,
    _BootStartNotSubmitted,
    _BootUnitState,
    _FEDORA_SERVICE_DROP_IN,
    _lease_openai_relay,
    _lease_openai_v1_relay,
    lease_regular_gateway,
    lease_regular_gateway_client_binding,
    lease_openai_canary_boot_attempt,
    lease_v1_agent_launcher_credential,
    lease_v1_gateway_boot_attempt,
    lease_v1_gateway_client_binding,
    qualify_openai_canary_boot_units,
    qualify_worker_openai_boot_units,
    qualify_v1_gateway_boot_units,
)
from the_hive.fleet_registry import (
    AuthKind,
    FleetDynamicWorkerPrincipalV2,
    FleetRuntimePrincipalV2,
    FleetSnapshotV2,
    GEMINI_MODEL_ID_RE,
    MAX_FLEET_SECRET_BYTES,
    Provider,
    SecretState,
    _RUNTIME_PRINCIPAL_ID_RE,
    is_dynamic_teamlead_sol_model,
)

if TYPE_CHECKING:
    from the_hive.worker_model_resolution import QualifiedGeminiWorkerRoute
from the_hive.fleet_root_runtime_host import (
    FleetRootRuntimeHost,
    FleetRootRuntimeHostError,
    RootHostParticipant,
    RootHostParticipantBinding,
    RootRuntimeActivityOwnership,
    _ActivityKind,
)
from the_hive.fleet_runners import DynamicTeamleadRunnerPlan
from the_hive.fleet_v1_boot_preparation import (
    RegularV1Preparation,
    legacy_admission_identity,
    read_regular_v1_preparation,
    read_v1_boot_preparation,
)
from the_hive.fleet_v1_openai_stream_scope import allow_prequalified_v1_proxy
from the_hive.hive.authority import AuthorityEngine
from the_hive.hive.dispatch import WorkPackage
from the_hive.hive.state import MAX_HIVE_STATE_BYTES, _ExistingReadContext
from the_hive.hive.work_dispatcher import HiveWorkDispatcher
from the_hive.runtime_account_allocator import (
    AccountReservation,
    AllocationDenied,
    CapacityEvidence,
    CredentialLease,
    LeaseBindingReceiptV1,
    LeaseBindingReferenceV1,
    ResolutionDecision,
    RuntimeAccountAllocator,
    ValidatedAllocationTicket,
)
from the_hive.worker_spawn_ledger import (
    LeaseBindingConsumerInputV1,
    LedgerRevision,
    PrincipalRole,
    SpawnDenied,
    SpawnPhase,
    TeamleadWorkerOrder,
    VerifiedPrincipalV2,
    WorkerPermissionReceipt,
    WorkerProjectStartConfirmation,
    WorkerSpawnLedger,
    WorkerSpawnTicketV2,
    teamlead_assignment_request_id,
    worker_quarantine_has_a3_journal,
)
from the_hive.worker_spawn_ledger_store import WorkerSpawnLedgerStore, _LEDGER_PATH
from the_hive.worker_resolution_carrier import (
    WorkerResolutionCarrierV2,
    WorkerResolutionEvidenceV2,
)
from the_hive.fleet_worker_project_handoff import (
    ROOT_WORKER_PROJECT_SOCKET,
    TEAMLEAD_RUNNER_PREPARE_FRAME,
    WORKER_AUTHORIZATION_FRAME,
    WORKER_BIND_EXECUTOR_FRAME,
    WORKER_CAPACITY_FRAME,
    WORKER_CAPACITY_READY,
    WORKER_CAPACITY_RELEASE,
    WORKER_CAPACITY_RELEASED,
    WORKER_CAPACITY_REQUEST,
    WORKER_GEMINI_CREDENTIAL_FRAME,
    WORKER_PLAN_PROJECT_FRAME,
    WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE,
    WORKER_RETURN_PROJECT_FRAME,
    WorkerProjectDiskReserveUnavailable,
    WorkerProjectHandoff,
    WorkerProjectHandoffError,
    WorkerRuntimeUse,
    _require_project_owner_peer,
    receive_worker_project_prepared,
    receive_worker_authorization,
    send_worker_executor_listener,
    send_worker_owner_request,
    send_worker_project_handoff,
    worker_project_diagnostic_code,
)
from the_hive.fleet_worker_assignment_handoff import (
    WorkerAssignmentAuthorization,
    WorkerAssignmentQuery,
    WorkerProjectReservationQuery,
)
from the_hive.fleet_worker_order_ingress import (
    WORKER_ORDER_BUDGET_NS,
    WORKER_ORDER_PACKET_MAX_BYTES,
    WORKER_ORDER_REPLY_RESERVE_SECONDS,
    WORKER_ORDER_REQUEST_ID,
    WORKER_ORDER_SOCKET,
    WORKER_ORDER_SOCKET_CONTEXT,
    read_worker_order_request,
    send_worker_answer,
    send_worker_order_result,
)
from the_hive.queen_role import _NATIVE_MCP_UNIT
from the_hive.runtime_process import WorkerServiceScopeIdentity
from the_hive.worktree_lifecycle import (
    UseLease,
    WorkerUseCompletion,
    WorktreeLifecycleStore,
)


BUS_NAME = "org.the_hive.HomeBrokerControl"
BUS_PATH = "/org/the_hive/HomeBrokerControl"
BUS_INTERFACE = "org.the_hive.HomeBrokerControl1"
BUS_METHOD = "StartDynamicTeamlead"

_DBUS_NAME = "org.freedesktop.DBus"
_DBUS_PATH = "/org/freedesktop/DBus"
_DBUS_INTERFACE = "org.freedesktop.DBus"
_SYSTEMD_NAME = "org.freedesktop.systemd1"
_SYSTEMD_PATH = "/org/freedesktop/systemd1"
_SYSTEMD_MANAGER = "org.freedesktop.systemd1.Manager"
_PROPERTIES = "org.freedesktop.DBus.Properties"
_UNIT_INTERFACE = "org.freedesktop.systemd1.Unit"
_SERVICE_INTERFACE = "org.freedesktop.systemd1.Service"
_NATIVE_REVIEW_RUNTIME_LIMIT_NS = 60 * 60 * 1_000_000_000
_UINT32_MAX = 2**32 - 1
_RESOLVE = 0x08 | 0x04 | 0x02
_DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW


class RootSystemBusError(dbus.DBusException):
    """Sparse system-bus ingress failure."""

    __slots__ = ("code",)
    _dbus_error_name = BUS_INTERFACE + ".Error.Failed"

    def __init__(self, code: str) -> None:
        self.code = code
        Exception.__init__(self, code)

    def __repr__(self) -> str:
        return "<RootSystemBusError redacted>"


class _NonTransferable:
    __slots__ = ()

    def __init__(self, *_args: object, **_kwargs: object) -> None:
        raise TypeError("root_system_bus_attestation_factory_required")

    def __copy__(self):
        raise TypeError("root_system_bus_attestation_not_cloneable")

    def __deepcopy__(self, _memo):
        raise TypeError("root_system_bus_attestation_not_cloneable")

    def __reduce_ex__(self, _protocol):
        raise TypeError("root_system_bus_attestation_not_serializable")

    def __repr__(self) -> str:
        return f"<{type(self).__name__} redacted>"

    __str__ = __repr__


@dataclass(frozen=True, slots=True, init=False, repr=False)
class RootSystemBusPeerAttestation(_NonTransferable):
    bus_unique_name: str
    pid: int
    uid: int
    effective_gid: int
    groups: tuple[int, ...]
    start_time: int
    cgroup_device: int
    cgroup_inode: int
    unit_name: str
    invocation_id: str
    selinux_context: bytes
    mcs_pair: str
    service_generation: int


@dataclass(frozen=True, slots=True)
class _BusCredentials:
    pid: int
    uid: int
    groups: tuple[int, ...]
    security_label: bytes


@dataclass(frozen=True, slots=True)
class _ProcObservation:
    start_time: int
    effective_gid: int
    cgroup_path: str
    security_label: bytes


@dataclass(frozen=True, slots=True)
class _UnitObservation:
    object_path: str
    name: str
    invocation_id: bytes
    control_group: str


@dataclass(frozen=True, slots=True)
class _PeerObservation:
    pid: int
    uid: int
    effective_gid: int
    groups: tuple[int, ...]
    start_time: int
    cgroup_device: int
    cgroup_inode: int
    unit_name: str
    invocation_id: str
    selinux_context: bytes
    mcs_pair: str


@dataclass(frozen=True, slots=True, init=False, repr=False)
class _IssuedAttestation(_NonTransferable):
    issuer: object
    sender: str
    attestation: RootSystemBusPeerAttestation
    ownership: RootRuntimeActivityOwnership


@dataclass(frozen=True, slots=True)
class _ActiveStart:
    receipt: BrokerStartReceipt
    ownership: RootRuntimeActivityOwnership
    attestation: RootSystemBusPeerAttestation


@dataclass(frozen=True, slots=True)
class _DynamicTeamleadRunnerBinding:
    runtime_principal: tuple[object, ...]
    expected_principal: tuple[object, ...]
    expectation: tuple[object, ...]
    identity: tuple[object, ...]
    selection: tuple[object, ...]
    profile_binding: tuple[object, ...]
    snapshot_generation: int
    release: tuple[object, ...]
    root_generation: int
    receipt: tuple[object, ...]
    ownership: tuple[int, int]


@dataclass(slots=True)
class _DynamicTeamleadRunnerRecord:
    permit: RootDynamicTeamleadRunnerPermit
    reference: object
    executor: object
    evidence: RootDynamicTeamleadRunnerBindingEvidence
    operations: DynamicTeamleadRunnerOperations
    active: _ActiveStart
    binding: _DynamicTeamleadRunnerBinding
    composition: RootDynamicTeamleadStartComposition | None = None
    terminal: bool = False


class _ConsumerDynamicTeamleadRunnerExecutor:
    __slots__ = ("_binding_evidence", "_consumer", "_permit", "_operations")

    def __init__(self) -> None:
        raise TypeError("root_dynamic_teamlead_runner_executor_factory_required")

    def execute_dynamic_teamlead_runner(self, plan: DynamicTeamleadRunnerPlan) -> None:
        try:
            consumer = self._consumer
        except AttributeError:
            _fail("dynamic_teamlead_runner_permit_invalid")
        if type(consumer) is not TrustedPrincipalGrantConsumer:
            _fail("dynamic_teamlead_runner_permit_invalid")
        consumer._execute_issued_dynamic_teamlead_runner(self, plan)

    @property
    def binding_evidence(self) -> RootDynamicTeamleadRunnerBindingEvidence:
        try:
            return self._binding_evidence
        except AttributeError:
            _fail("dynamic_teamlead_runner_permit_invalid")


def _unavailable_dynamic_teamlead_result() -> dict[str, int | str]:
    return {
        "schema_version": 1,
        "status": "unavailable",
        "reason": "dynamic_teamlead_runtime_unavailable",
        "raw_output": "not_returned",
    }


def _normalize_dynamic_teamlead_result(value: object) -> dict[str, int | str]:
    if type(value) is not dict:
        return _unavailable_dynamic_teamlead_result()
    if any(type(key) is not str for key in value):
        return _unavailable_dynamic_teamlead_result()
    if type(value.get("schema_version")) is not int:
        return _unavailable_dynamic_teamlead_result()
    if (
        value["schema_version"] != 1
        or type(value.get("status")) is not str
        or type(value.get("raw_output")) is not str
    ):
        return _unavailable_dynamic_teamlead_result()
    if value["status"] == "started":
        if set(value) != {"schema_version", "status", "raw_output"}:
            return _unavailable_dynamic_teamlead_result()
    elif value["status"] == "unavailable":
        if set(value) != {
            "schema_version",
            "status",
            "reason",
            "raw_output",
        }:
            return _unavailable_dynamic_teamlead_result()
        if (
            type(value.get("reason")) is not str
            or value.get("reason") != "dynamic_teamlead_runtime_unavailable"
        ):
            return _unavailable_dynamic_teamlead_result()
    else:
        return _unavailable_dynamic_teamlead_result()
    if value.get("raw_output") != "not_returned":
        return _unavailable_dynamic_teamlead_result()
    if value["status"] == "started":
        return {
            "schema_version": 1,
            "status": "started",
            "raw_output": "not_returned",
        }
    return _unavailable_dynamic_teamlead_result()


_CONTROL2_UNAVAILABLE_REASON = "dynamic_teamlead_runtime_unavailable"
_CONTROL2_RELAY_REFUSAL_CODES = frozenset(
    {
        "relay_boot_attempt_unverified",
        "relay_boot_credential_changed",
        "relay_boot_credential_expired",
        "relay_boot_credential_label_unverified",
        "relay_boot_credential_unavailable",
        "relay_boot_unit_changed",
        "relay_boot_unit_cleanup_unconfirmed",
        "relay_boot_unit_not_inactive",
        "relay_boot_unit_not_ready",
        "relay_boot_unit_occupied",
        "relay_boot_unit_unverified",
        "relay_boot_witness_invalid",
    }
)


def _started_dynamic_teamlead_control2_result() -> tuple[int, str, str]:
    return (2, "started", "none")


def _unavailable_dynamic_teamlead_control2_result() -> tuple[int, str, str]:
    return (2, "unavailable", _CONTROL2_UNAVAILABLE_REASON)


class _RootDynamicTeamleadStartControl(_NonTransferable):
    __slots__ = (
        "_consumer",
        "_context",
        "_registry_operations",
        "_broker_operations",
        "_operations",
        "_used",
        "_lock",
    )

    def __init__(
        self,
        consumer: TrustedPrincipalGrantConsumer,
        context: DynamicTeamleadA3RuntimeContext,
        registry_operations: FleetV2RegistryOperations,
        broker_operations: SeqpacketBrokerClientOperations,
        operations: DynamicTeamleadRunnerOperations,
    ) -> None:
        self._consumer = consumer
        self._context = context
        self._registry_operations = registry_operations
        self._broker_operations = broker_operations
        self._operations = operations
        self._used = False
        self._lock = Lock()

    def start_dynamic_teamlead(self) -> dict[str, int | str]:
        with self._lock:
            if self._used:
                return _unavailable_dynamic_teamlead_result()
            self._used = True
            consumer = self._consumer
            context = self._context
            registry_operations = self._registry_operations
            broker_operations = self._broker_operations
            operations = self._operations
            self._consumer = None
            self._context = None
            self._registry_operations = None
            self._broker_operations = None
            self._operations = None
        try:
            if type(consumer) is not TrustedPrincipalGrantConsumer:
                raise ValueError
            service = consumer._bound_service
            if (
                type(service) is not HomeBrokerControlService
                or consumer._closed is not False
                or service._active is not True
                or service._closed is not False
                or service._consumer is not consumer
            ):
                raise ValueError
            active = consumer._active_start
            if (
                type(active) is not _ActiveStart
                or type(active.receipt) is not BrokerStartReceipt
                or type(active.ownership) is not RootRuntimeActivityOwnership
                or active.receipt.ownership is not active.ownership
                or type(active.attestation) is not RootSystemBusPeerAttestation
                or active.attestation.service_generation != service._generation
            ):
                raise ValueError
            state = service._host.snapshot()
            if (
                state.reconciled is not True
                or state.participant_generation != service._generation
                or state.host_generation != active.ownership.host_generation
                or state.active_principals_or_agents < 1
            ):
                raise ValueError
            with consumer._boundary._lock:
                receipt_record = consumer._boundary._receipts.get(id(active.receipt))
                if (
                    receipt_record is None
                    or receipt_record.receipt is not active.receipt
                    or receipt_record.terminal
                ):
                    raise ValueError
            if (
                active.receipt.release_id != service._release.release_id
                or active.receipt.socket_unit != service._release.socket_unit
            ):
                raise ValueError
            if type(context) is not DynamicTeamleadA3RuntimeContext:
                raise ValueError
            if (
                validate_dynamic_teamlead_a3_runtime_context(context) is not context
                or context.context is not consumer._context
                or context.release is not service._release
                or type(registry_operations) is not FleetV2RegistryOperations
                or registry_operations._snapshot is not context.context.snapshot
                or type(broker_operations) is not SeqpacketBrokerClientOperations
                or broker_operations.a3_context_identity is not context
                or broker_operations.release_identity is not service._release
                or not callable(operations.execute)
            ):
                raise ValueError
            with consumer._runner_lock:
                if any(
                    record.active is active
                    for record in consumer._runner_records.values()
                ):
                    raise ValueError
            composition = consumer.issue_root_owned_dynamic_teamlead_start_composition(
                context,
                registry_operations,
                broker_operations,
                operations,
            )
            port = build_root_owned_dynamic_teamlead_start_port(composition)
            return _normalize_dynamic_teamlead_result(dynamic_teamlead_start(port))
        except BaseException:
            return _unavailable_dynamic_teamlead_result()


class _PeerOperations(Protocol):
    def pidfd_open(self, pid: int) -> int: ...
    def require_alive(self, pidfd: int) -> None: ...
    def open_proc_root(self) -> int: ...
    def open_cgroup_root(self) -> int: ...
    def open_proc_pid(self, proc_root: int, pid: int) -> int: ...
    def read_proc(self, proc_fd: int) -> _ProcObservation: ...
    def open_cgroup(self, cgroup_root: int, path: str) -> int: ...
    def cgroup_identity(self, cgroup_fd: int) -> tuple[int, int]: ...
    def read_unit(self, pidfd: int) -> _UnitObservation: ...
    def read_enforcing(self) -> bool: ...
    def read_self_label(self, proc_root: int) -> bytes: ...
    def close(self, fd: int) -> None: ...


class _OpenHow(ctypes.Structure):
    _fields_ = (
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    )


_LIBC = ctypes.CDLL(None, use_errno=True)
_SYSCALL = _LIBC.syscall
_SYSCALL.argtypes = (
    ctypes.c_long,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(_OpenHow),
    ctypes.c_size_t,
)
_SYSCALL.restype = ctypes.c_long
_OPENAT2_SYSCALL = (
    437
    if (platform.system() == "Linux" and platform.machine() in {"x86_64", "aarch64"})
    else None
)


def _fail(code: str) -> None:
    raise RootSystemBusError(code) from None


def _openat2(parent_fd: int, name: str, flags: int) -> int:
    if (
        type(parent_fd) is not int
        or _OPENAT2_SYSCALL is None
        or type(name) is not str
        or not name
        or name.startswith("/")
        or "\x00" in name
    ):
        _fail("path_binding_invalid")
    encoded = name.encode("utf-8")
    if len(encoded) > MAX_CHPB_MESSAGE_BYTES:
        _fail("path_binding_invalid")
    how = _OpenHow(flags, 0, _RESOLVE)
    fd = _SYSCALL(
        _OPENAT2_SYSCALL, parent_fd, encoded, ctypes.byref(how), ctypes.sizeof(how)
    )
    if fd < 0:
        _fail("path_binding_invalid")
    return fd


def _read_bounded(fd: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = os.read(fd, min(4096, MAX_CHPB_MESSAGE_BYTES + 1 - size))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_CHPB_MESSAGE_BYTES:
            _fail("observation_too_large")


def _read_at(parent_fd: int, name: str) -> bytes:
    fd = None
    try:
        fd = _openat2(parent_fd, name, _FILE_FLAGS)
        return _read_bounded(fd)
    finally:
        if fd is not None:
            os.close(fd)


def _strict_text(value: object, code: str) -> str:
    if type(value) is not str or not value or value != value.strip() or "\x00" in value:
        _fail(code)
    if len(value.encode("utf-8")) > MAX_CHPB_MESSAGE_BYTES:
        _fail(code)
    return value


def _canonical_cgroup(value: object) -> str:
    text = _strict_text(value, "cgroup_binding_invalid")
    if not text.startswith("/") or "//" in text:
        _fail("cgroup_binding_invalid")
    if any(part in {".", ".."} for part in text.split("/")):
        _fail("cgroup_binding_invalid")
    return text


def _validate_credentials(value: object) -> _BusCredentials:
    if type(value) is not dbus.Dictionary:
        _fail("credentials_invalid")
    try:
        pid = value["ProcessID"]
        uid = value["UnixUserID"]
        groups_value = value["UnixGroupIDs"]
        label_value = value["LinuxSecurityLabel"]
    except (KeyError, TypeError):
        _fail("credentials_invalid")
    if type(pid) is not dbus.UInt32 or not 1 <= int(pid) <= _UINT32_MAX:
        _fail("credentials_invalid")
    if type(uid) is not dbus.UInt32 or not 0 <= int(uid) <= _UINT32_MAX:
        _fail("credentials_invalid")
    if (
        type(groups_value) is not dbus.Array
        or str(groups_value.signature) != "u"
        or not 1 <= len(groups_value) <= MAX_CHPB_OBJECT_FIELDS
        or any(type(group) is not dbus.UInt32 for group in groups_value)
    ):
        _fail("credentials_invalid")
    groups = tuple(int(group) for group in groups_value)
    if len(groups) != len(set(groups)):
        _fail("credentials_invalid")
    if type(label_value) is not dbus.Array or str(label_value.signature) != "y":
        _fail("credentials_invalid")
    label = bytes(label_value)
    if (
        not 2 <= len(label) <= MAX_CHPB_MESSAGE_BYTES
        or not label.endswith(b"\0")
        or b"\0" in label[:-1]
    ):
        _fail("credentials_invalid")
    return _BusCredentials(int(pid), int(uid), groups, label[:-1])


def _read_credentials(sender: str, reader: Callable[[str], object]) -> _BusCredentials:
    if (
        type(sender) not in (str, dbus.String)
        or not str(sender).startswith(":")
        or len(str(sender).encode("utf-8")) > MAX_CHPB_MESSAGE_BYTES
    ):
        _fail("sender_invalid")
    try:
        return _validate_credentials(reader(str(sender)))
    except RootSystemBusError:
        raise
    except Exception:
        _fail("credentials_unavailable")


_SELINUX_PART = re.compile(rb"[A-Za-z0-9_.-]+\Z")
_SELINUX_RANGE = re.compile(rb"s0:c(0|[1-9][0-9]{0,3}),c(0|[1-9][0-9]{0,3})\Z")


def _selinux_context(value: bytes, *, peer: bool) -> tuple[str, str]:
    if type(value) is not bytes or not value or len(value) > MAX_CHPB_MESSAGE_BYTES:
        _fail("selinux_peer_invalid" if peer else "selinux_gateway_invalid")
    parts = value.split(b":", 3)
    code = "selinux_peer_invalid" if peer else "selinux_gateway_invalid"
    if len(parts) != 4 or any(
        _SELINUX_PART.fullmatch(part) is None for part in parts[:3]
    ):
        _fail(code)
    domain = parts[2].decode("ascii")
    if not peer:
        if parts[3] != b"s0":
            _fail(code)
        return domain, ""
    match = _SELINUX_RANGE.fullmatch(parts[3])
    if match is None:
        _fail(code)
    low, high = int(match[1]), int(match[2])
    if not 0 <= low < high <= MAX_CHPB_MCS_CATEGORY:
        _fail(code)
    if peer and (domain == "unconfined_t" or "permissive" in domain):
        _fail(code)
    return domain, f"c{low},c{high}"


def _validate_proc(value: object) -> _ProcObservation:
    if type(value) is not _ProcObservation:
        _fail("proc_binding_invalid")
    if (
        type(value.start_time) is not int
        or not 1 <= value.start_time <= MAX_CHPB_GENERATION
        or type(value.effective_gid) is not int
        or not 0 <= value.effective_gid <= _UINT32_MAX
        or type(value.security_label) is not bytes
    ):
        _fail("proc_binding_invalid")
    _canonical_cgroup(value.cgroup_path)
    return value


def _validate_unit(value: object) -> _UnitObservation:
    if type(value) is not _UnitObservation:
        _fail("unit_binding_invalid")
    path = _strict_text(value.object_path, "unit_binding_invalid")
    name = _strict_text(value.name, "unit_binding_invalid")
    if (
        not path.startswith("/org/freedesktop/systemd1/unit/")
        or "/" in name
        or type(value.invocation_id) is not bytes
        or len(value.invocation_id) != 16
    ):
        _fail("unit_binding_invalid")
    _canonical_cgroup(value.control_group)
    return value


def _attest_peer(
    sender: str,
    credential_reader: Callable[[str], object],
    operations: _PeerOperations,
    release: BrokerReleaseSpec,
) -> _PeerObservation:
    try:
        _validate_release_spec(release)
    except Exception:
        _fail("release_invalid")
    first = _read_credentials(sender, credential_reader)
    opened: list[int] = []

    def take(fd: int) -> int:
        if type(fd) is not int or fd < 0:
            _fail("fd_invalid")
        opened.append(fd)
        return fd

    try:
        pidfd = take(operations.pidfd_open(first.pid))
        operations.require_alive(pidfd)
        second = _read_credentials(sender, credential_reader)
        if second != first:
            _fail("credential_drift")
        operations.require_alive(pidfd)
        proc_root = take(operations.open_proc_root())
        cgroup_root = take(operations.open_cgroup_root())
        proc_fd = take(operations.open_proc_pid(proc_root, first.pid))
        operations.require_alive(pidfd)
        proc_before = _validate_proc(operations.read_proc(proc_fd))
        operations.require_alive(pidfd)
        if proc_before.effective_gid not in first.groups:
            _fail("credentials_invalid")
        cgroup_fd = take(operations.open_cgroup(cgroup_root, proc_before.cgroup_path))
        cgroup_before = operations.cgroup_identity(cgroup_fd)
        operations.require_alive(pidfd)
        unit_before = _validate_unit(operations.read_unit(pidfd))
        operations.require_alive(pidfd)
        if unit_before.control_group != proc_before.cgroup_path:
            _fail("cgroup_binding_drift")
        operations.require_alive(pidfd)
        if not operations.read_enforcing():
            _fail("selinux_not_enforcing")
        own_label = operations.read_self_label(proc_root)
        operations.require_alive(pidfd)
        operations.require_alive(pidfd)
        proc_after = _validate_proc(operations.read_proc(proc_fd))
        cgroup_after = operations.cgroup_identity(cgroup_fd)
        operations.require_alive(pidfd)
        operations.require_alive(pidfd)
        unit_after = _validate_unit(operations.read_unit(pidfd))
        operations.require_alive(pidfd)
        third = _read_credentials(sender, credential_reader)
        operations.require_alive(pidfd)
        if third != first:
            _fail("credential_drift")
        if proc_after.start_time != proc_before.start_time:
            _fail("pid_identity_drift")
        if (
            proc_after.effective_gid != proc_before.effective_gid
            or proc_after.effective_gid not in first.groups
        ):
            _fail("credential_drift")
        if proc_after.security_label != proc_before.security_label:
            _fail("security_label_drift")
        if proc_after.cgroup_path != proc_before.cgroup_path:
            _fail("cgroup_binding_drift")
        if cgroup_after != cgroup_before:
            _fail("cgroup_binding_drift")
        if unit_after != unit_before:
            _fail("unit_binding_drift")
        if unit_after.control_group != proc_after.cgroup_path:
            _fail("cgroup_binding_drift")
        if proc_before.security_label != first.security_label:
            _fail("security_label_drift")
        if (
            type(cgroup_before) is not tuple
            or len(cgroup_before) != 2
            or type(cgroup_before[0]) is not int
            or type(cgroup_before[1]) is not int
            or not 0 <= cgroup_before[0] <= MAX_CHPB_DEVICE
            or not 1 <= cgroup_before[1] <= MAX_CHPB_INODE
        ):
            _fail("cgroup_binding_invalid")
        own_domain, _own_mcs = _selinux_context(own_label, peer=False)
        if own_domain != release.gateway_domain:
            _fail("selinux_gateway_invalid")
        _peer_domain, mcs = _selinux_context(first.security_label, peer=True)
        return _PeerObservation(
            first.pid,
            first.uid,
            proc_before.effective_gid,
            first.groups,
            proc_before.start_time,
            cgroup_before[0],
            cgroup_before[1],
            unit_before.name,
            unit_before.invocation_id.hex(),
            first.security_label,
            mcs,
        )
    except RootSystemBusError:
        raise
    except Exception:
        _fail("peer_attestation_failed")
    finally:
        cleanup_failed = False
        while opened:
            fd = opened.pop()
            try:
                operations.close(fd)
            except Exception:
                cleanup_failed = True
        if cleanup_failed:
            _fail("peer_cleanup_failed")


def _parse_stat(value: bytes) -> int:
    close = value.rfind(b") ")
    open_at = value.find(b" (")
    if open_at <= 0 or close <= open_at:
        _fail("proc_binding_invalid")
    fields = value[close + 2 :].split()
    try:
        start = int(fields[19])
    except (IndexError, ValueError):
        _fail("proc_binding_invalid")
    if not 1 <= start <= MAX_CHPB_GENERATION:
        _fail("proc_binding_invalid")
    return start


def _parse_status(value: bytes) -> int:
    return _parse_effective_id(value, b"Gid:")


def _parse_effective_id(value: bytes, field: bytes) -> int:
    lines = [line for line in value.splitlines() if line.startswith(field)]
    if len(lines) != 1:
        _fail("proc_binding_invalid")
    fields = lines[0].split()
    try:
        effective = int(fields[2])
    except (IndexError, ValueError):
        _fail("proc_binding_invalid")
    if not 0 <= effective <= _UINT32_MAX:
        _fail("proc_binding_invalid")
    return effective


def _parse_cgroup(value: bytes) -> str:
    lines = [line for line in value.splitlines() if line]
    if len(lines) != 1 or not lines[0].startswith(b"0::"):
        _fail("cgroup_binding_invalid")
    try:
        return _canonical_cgroup(lines[0][3:].decode("utf-8"))
    except UnicodeDecodeError:
        _fail("cgroup_binding_invalid")


@dataclass(frozen=True, slots=True)
class _Pid1StartProcObservation:
    start_time: int
    effective_uid: int
    effective_gid: int
    cgroup_path: str


class _LinuxProcessOperations:
    """Descriptor-relative process and cgroup observations."""

    __slots__ = ()

    def pidfd_open(self, pid: int) -> int:
        try:
            return os.pidfd_open(pid, 0)
        except OSError:
            _fail("peer_exited")

    def require_alive(self, pidfd: int) -> None:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        if poller.poll(0):
            _fail("peer_exited")

    def open_proc_root(self) -> int:
        try:
            return os.open("/proc", _DIRECTORY_FLAGS)
        except OSError:
            _fail("proc_binding_invalid")

    def open_cgroup_root(self) -> int:
        try:
            return os.open("/sys/fs/cgroup", _DIRECTORY_FLAGS)
        except OSError:
            _fail("cgroup_binding_invalid")

    def open_proc_pid(self, proc_root: int, pid: int) -> int:
        return _openat2(proc_root, str(pid), _DIRECTORY_FLAGS)

    def read_pid1_start_proc(self, proc_fd: int) -> _Pid1StartProcObservation:
        stat = _read_at(proc_fd, "stat")
        status = _read_at(proc_fd, "status")
        cgroup = _read_at(proc_fd, "cgroup")
        return _Pid1StartProcObservation(
            _parse_stat(stat),
            _parse_effective_id(status, b"Uid:"),
            _parse_effective_id(status, b"Gid:"),
            _parse_cgroup(cgroup),
        )

    def open_cgroup(self, cgroup_root: int, path: str) -> int:
        canonical = _canonical_cgroup(path)
        return _openat2(
            cgroup_root,
            canonical.removeprefix("/") or ".",
            _DIRECTORY_FLAGS,
        )

    def cgroup_identity(self, cgroup_fd: int) -> tuple[int, int]:
        try:
            stat_result = os.fstat(cgroup_fd)
        except OSError:
            _fail("cgroup_binding_invalid")
        return stat_result.st_dev, stat_result.st_ino

    def read_proc_label(self, proc_fd: int) -> bytes:
        return _read_at(proc_fd, "attr/current").rstrip(b"\0\n")

    def read_proc_groups(self, proc_fd: int) -> tuple[int, ...]:
        return _control2_proc_groups(_read_at(proc_fd, "status"))

    def read_enforcing(self) -> bool:
        try:
            root = os.open("/sys/fs/selinux", _DIRECTORY_FLAGS)
        except OSError:
            _fail("selinux_not_enforcing")
        try:
            return _read_at(root, "enforce") == b"1"
        finally:
            os.close(root)

    def close(self, fd: int) -> None:
        os.close(fd)


class _LinuxPeerOperations(_LinuxProcessOperations):
    """Concrete pidfd/proc/cgroup/systemd/SELinux observations."""

    __slots__ = ("_manager", "_system_bus")

    def __init__(self, system_bus: dbus.bus.BusConnection) -> None:
        self._system_bus = system_bus
        self._manager = dbus.Interface(
            system_bus.get_object(_SYSTEMD_NAME, _SYSTEMD_PATH),
            _SYSTEMD_MANAGER,
        )

    def read_proc(self, proc_fd: int) -> _ProcObservation:
        stat = _read_at(proc_fd, "stat")
        status = _read_at(proc_fd, "status")
        cgroup = _read_at(proc_fd, "cgroup")
        label = _read_at(proc_fd, "attr/current").rstrip(b"\0\n")
        return _ProcObservation(
            _parse_stat(stat),
            _parse_status(status),
            _parse_cgroup(cgroup),
            label,
        )

    def read_unit(self, pidfd: int) -> _UnitObservation:
        try:
            object_path, name, invocation = self._manager.GetUnitByPIDFD(
                dbus.types.UnixFd(pidfd)
            )
            properties = dbus.Interface(
                self._system_bus.get_object(_SYSTEMD_NAME, object_path),
                _PROPERTIES,
            )
            control_group = properties.Get(_UNIT_INTERFACE, "ControlGroup")
        except dbus.DBusException:
            _fail("unit_binding_invalid")
        if (
            type(object_path) is not dbus.ObjectPath
            or type(name) is not dbus.String
            or type(control_group) is not dbus.String
        ):
            _fail("unit_binding_invalid")
        if type(invocation) is dbus.ByteArray:
            invocation_bytes = bytes(invocation)
        elif type(invocation) is dbus.Array and str(invocation.signature) == "y":
            invocation_bytes = bytes(invocation)
        else:
            _fail("unit_binding_invalid")
        if len(invocation_bytes) != 16:
            _fail("unit_binding_invalid")
        return _UnitObservation(
            str(object_path),
            str(name),
            invocation_bytes,
            str(control_group),
        )

    def read_self_label(self, proc_root: int) -> bytes:
        own = _openat2(proc_root, str(os.getpid()), _DIRECTORY_FLAGS)
        try:
            return _read_at(own, "attr/current").rstrip(b"\0\n")
        finally:
            os.close(own)


class _Pid1ReadConnection(Protocol):
    def send_message_with_reply_and_block(
        self, message: MethodCallMessage, timeout: float
    ) -> Message: ...

    def close(self) -> None: ...


class _Pid1ProcessOperations(Protocol):
    """Own each leased descriptor through context exit and preserve any unwind."""

    def lease_pidfd(self, pid: int) -> AbstractContextManager[int]: ...
    def require_alive(self, pidfd: int) -> None: ...
    def lease_proc_root(self) -> AbstractContextManager[int]: ...
    def lease_proc_pid(
        self, proc_root: int, pid: int
    ) -> AbstractContextManager[int]: ...
    def read_pid1_start_proc(self, proc_fd: int) -> _Pid1StartProcObservation: ...
    def lease_cgroup_root(self) -> AbstractContextManager[int]: ...
    def lease_cgroup(
        self, cgroup_root: int, path: str
    ) -> AbstractContextManager[int]: ...
    def cgroup_identity(self, cgroup_fd: int) -> tuple[int, int]: ...


@dataclass(frozen=True, slots=True)
class _Pid1ServiceObservation:
    object_path: str
    invocation_id: str
    main_pid: int
    control_group: str
    started_at_ns: int


_PID1_UNIQUE_NAME = re.compile(r":[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+")
_PID1_UNIT_PATH_PREFIX = _SYSTEMD_PATH + "/unit/"


def _pid1_now(deadline_ns: int) -> int:
    now = monotonic_ns()
    if (
        type(deadline_ns) is not int
        or not 0 <= now < deadline_ns <= MAX_CHPB_GENERATION
    ):
        _fail("pid1_read_deadline")
    return now


def _worker_account_start_deadline(deadline_ns: int, expires_at: datetime) -> int:
    now_ns = _pid1_now(deadline_ns)
    remaining = expires_at - datetime.now(UTC)
    if remaining <= timedelta():
        _fail("root_worker_account_lease_expired")
    remaining_ns = remaining // timedelta(microseconds=1) * 1_000
    return min(deadline_ns, now_ns + remaining_ns)


def _pid1_invocation(value: object, *, allow_empty: bool) -> str | None:
    if type(value) is dbus.ByteArray:
        if len(value) not in (0, 16):
            _fail("pid1_invocation_invalid")
    elif type(value) is dbus.Array and str(value.signature) == "y":
        if len(value) not in (0, 16) or any(
            type(byte) is not dbus.Byte for byte in value
        ):
            _fail("pid1_invocation_invalid")
    else:
        _fail("pid1_invocation_invalid")
    if not value and allow_empty:
        return None
    invocation = bytes(value)
    if not invocation or invocation == b"\0" * 16:
        _fail("pid1_invocation_invalid")
    return invocation.hex()


def _validate_pid1_main_proc(
    value: object, group: str, *, root_identity: bool = False
) -> _Pid1StartProcObservation:
    if (
        type(value) is not _Pid1StartProcObservation
        or type(value.start_time) is not int
        or not 1 <= value.start_time <= MAX_CHPB_GENERATION
        or type(value.effective_uid) is not int
        or not 0 <= value.effective_uid < _UINT32_MAX
        or type(value.effective_gid) is not int
        or not 0 <= value.effective_gid < _UINT32_MAX
        or (value.effective_uid == 0) != root_identity
        or (value.effective_gid == 0) != root_identity
        or type(value.cgroup_path) is not str
        or value.cgroup_path != group
    ):
        _fail("pid1_main_process_invalid")
    return value


def _validate_pid1_cgroup_identity(value: object) -> tuple[int, int]:
    if (
        type(value) is not tuple
        or len(value) != 2
        or type(value[0]) is not int
        or not 0 <= value[0] <= MAX_CHPB_DEVICE
        or type(value[1]) is not int
        or not 1 <= value[1] <= MAX_CHPB_INODE
    ):
        _fail("pid1_cgroup_invalid")
    return value


def _pid1_fd_valid(fd: object) -> TypeGuard[int]:
    return type(fd) is int and 0 <= fd <= 2**31 - 1


class _NativePid1ProcessOperations(_LinuxProcessOperations):
    """Own native acquisitions on the observation worker."""

    __slots__ = ("_owned",)

    def __init__(self) -> None:
        self._owned: set[int] = set()

    def selinux_enforcing(self) -> bool:
        return self.read_enforcing()

    @staticmethod
    def monotonic_ns() -> int:
        return monotonic_ns()

    @staticmethod
    def fstat(fd: int) -> FdStat:
        info = os.fstat(fd)
        return FdStat(info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)

    @contextmanager
    def _lease(self, acquire: Callable[..., int], *args: object) -> Iterator[int]:
        fd = None
        previous_fds = frozenset(self._owned)
        failure = None
        try:
            fd = acquire(*args)
            if not _pid1_fd_valid(fd) or fd in previous_fds:
                _fail("pid1_fd_invalid")
            self._owned.add(fd)
            yield fd
        except BaseException as exc:
            failure = exc
            raise
        finally:
            if _pid1_fd_valid(fd) and fd not in previous_fds:
                try:
                    self.close(fd)
                except BaseException:
                    if failure is None:
                        raise
                    BaseException.add_note(
                        failure, "PID 1 observation fd cleanup failed"
                    )
                finally:
                    self._owned.discard(fd)

    def lease_pidfd(self, pid: int) -> AbstractContextManager[int]:
        return self._lease(self.pidfd_open, pid)

    def lease_proc_root(self) -> AbstractContextManager[int]:
        return self._lease(self.open_proc_root)

    def lease_proc_pid(self, proc_root: int, pid: int) -> AbstractContextManager[int]:
        return self._lease(self.open_proc_pid, proc_root, pid)

    def lease_cgroup_root(self) -> AbstractContextManager[int]:
        return self._lease(self.open_cgroup_root)

    def lease_system_root(self) -> AbstractContextManager[int]:
        return self._lease(os.open, "/", _DIRECTORY_FLAGS | os.O_NOFOLLOW)

    def lease_cgroup(self, cgroup_root: int, path: str) -> AbstractContextManager[int]:
        return self._lease(self.open_cgroup, cgroup_root, path)


@contextmanager
def _borrow_pid1_fd(
    deadline_ns: int, borrowed: set[int], lease: AbstractContextManager[int]
) -> Iterator[int]:
    _pid1_now(deadline_ns)
    with lease as fd:
        _pid1_now(deadline_ns)
        if not _pid1_fd_valid(fd) or fd in borrowed:
            _fail("pid1_fd_invalid")
        try:
            borrowed.add(fd)
            yield fd
        finally:
            borrowed.discard(fd)


_PRODUCT_UNIT_DIRECTORY = "/usr/lib/systemd/system/"
_WORKER_OPENAI_RELAY_PATHS = frozenset(
    _PRODUCT_UNIT_DIRECTORY + unit for unit in WORKER_OPENAI_RELAY_UNITS
)
_HOST_UNIT_DIRECTORIES = (
    _PRODUCT_UNIT_DIRECTORY,
    "/usr/local/lib/systemd/system/",
    "/etc/systemd/system/",
    "/run/systemd/system/",
)
_UNIT_FILE_SHA256 = re.compile(r"[0-9a-f]{64}")
_UNIT_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


@dataclass(frozen=True, slots=True)
class _Pid1UnitFileSpec:
    path: str
    mode: int
    sha256: str
    source: Literal["release", "host"]


@dataclass(frozen=True, slots=True)
class _Pid1UnitFileProfile:
    """Expected files from the Root release and host-input verifier.

    The role digest is the hash of the untouched release ZIP. File digests and
    the ordered host drop-ins are independently verified input to this profile.
    """

    unit_name: str
    systemd_units_archive_sha256: str
    fragment: _Pid1UnitFileSpec
    drop_ins: tuple[_Pid1UnitFileSpec, ...]


@dataclass(frozen=True, slots=True)
class _Pid1UnitViewAttestation:
    """Verified input from the privileged install/boot owner, outside this observer.

    The file identities come from PID1's filesystem view, ordered as fragment
    then profile drop-ins. The native broker has no authority to issue this input.
    """

    boot_id: str
    release: ControlReleaseSpecV2
    runner_units: RootHostParticipantBinding
    profile: _Pid1UnitFileProfile
    file_identities: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class _PrivilegedPid1UnitView:
    """PID1 file evidence that can be bound to the broker's own runner authority."""

    boot_id: str
    release_sha256: str
    profile: _Pid1UnitFileProfile
    file_identities: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class _Pid1VerifiedUnitFiles:
    release: ControlReleaseSpecV2
    profile: _Pid1UnitFileProfile
    view: _Pid1UnitViewAttestation | None
    generation: tuple[int, int]
    root_fd: int | None
    root_identity: tuple[int, int, int]
    file_identities: tuple[tuple[int, ...], ...]


@dataclass(frozen=True, slots=True)
class _Pid1UnitReleasePin:
    """Exact unit file paths and their verified filesystem binding."""

    release: ControlReleaseSpecV2
    unit_name: str
    fragment_path: str
    drop_in_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Pid1QualifiedUnitReleasePin(_Pid1UnitReleasePin):
    """Distinguish issued pins from the metadata-only observer fixtures."""


def _worker_openai_drop_in_path(unit: str) -> str:
    return f"/etc/systemd/system/{unit}.d/50-the-hive-worker-openai.conf"


def _pid1_unit_file_path(path: object) -> bool:
    return (
        type(path) is str
        and 1 < len(path) <= MAX_CHPB_MESSAGE_BYTES
        and path.startswith("/")
        and not path.startswith("//")
        and normpath(path) == path
        and all(character >= " " and character != "\x7f" for character in path)
    )


def _validate_pid1_unit_file_spec(spec: object) -> None:
    if (
        type(spec) is not _Pid1UnitFileSpec
        or not _pid1_unit_file_path(spec.path)
        or type(spec.mode) is not int
        or not 0 <= spec.mode <= 0o777
        or spec.mode & 0o022
        or type(spec.sha256) is not str
        or _UNIT_FILE_SHA256.fullmatch(spec.sha256) is None
        or type(spec.source) is not str
        or spec.source not in ("release", "host")
    ):
        _fail("pid1_unit_file_profile_invalid")


def _validate_pid1_unit_file_profile(
    release: ControlReleaseSpecV2, unit: str, profile: _Pid1UnitFileProfile
) -> None:
    _validate_agent_start_release(release)
    role = next(entry for entry in release.payloads if entry.role == "systemd_units")
    if (
        type(profile) is not _Pid1UnitFileProfile
        or type(profile.unit_name) is not str
        or profile.unit_name != unit
        or type(profile.systemd_units_archive_sha256) is not str
        or profile.systemd_units_archive_sha256 != role.sha256
        or type(profile.drop_ins) is not tuple
        or len(profile.drop_ins) > MAX_CHPB_OBJECT_FIELDS
    ):
        _fail("pid1_unit_file_profile_invalid")
    _validate_pid1_unit_file_spec(profile.fragment)
    if (
        profile.fragment.source != "release"
        or profile.fragment.path
        != _PRODUCT_UNIT_DIRECTORY + release.agent_unit_template
    ):
        _fail("pid1_unit_file_profile_invalid")
    seen = set()
    for spec in profile.drop_ins:
        _validate_pid1_unit_file_spec(spec)
        directories = (
            (_PRODUCT_UNIT_DIRECTORY,)
            if spec.source == "release"
            else _HOST_UNIT_DIRECTORIES
        )
        parent, name = spec.path.rsplit("/", 1)
        if (
            spec.path in seen
            or not any(parent.startswith(directory) for directory in directories)
            or not parent.endswith(".d")
            or not name.endswith(".conf")
        ):
            _fail("pid1_unit_file_profile_invalid")
        seen.add(spec.path)


def _valid_pid1_unit_view_file_identities(identities: object, count: int) -> bool:
    return (
        type(identities) is tuple
        and len(identities) == count
        and all(
            type(identity) is tuple
            and len(identity) == 2
            and type(identity[0]) is int
            and 0 <= identity[0] <= MAX_CHPB_DEVICE
            and type(identity[1]) is int
            and 1 <= identity[1] <= MAX_CHPB_INODE
            for identity in identities
        )
    )


def _pid1_unit_root_identity(root_fd: int) -> tuple[int, int, int]:
    if not _pid1_fd_valid(root_fd):
        _fail("pid1_unit_root_invalid")
    state = os.fstat(root_fd)
    if (
        not stat.S_ISDIR(state.st_mode)
        or state.st_uid != 0
        or state.st_gid != 0
        or state.st_mode & 0o022
    ):
        _fail("pid1_unit_root_invalid")
    return state.st_dev, state.st_ino, state.st_mode


@contextmanager
def _lease_pid1_unit_file(root_fd: int, path: str, flags: int) -> Iterator[int]:
    fd = None
    failure = None
    try:
        fd = _openat2(root_fd, path.removeprefix("/"), flags)
        if not _pid1_fd_valid(fd) or fd == root_fd:
            _fail("pid1_unit_file_fd_invalid")
        yield fd
    except BaseException as exc:
        failure = exc
        raise
    finally:
        if _pid1_fd_valid(fd) and fd != root_fd:
            try:
                os.close(fd)
            except BaseException:
                if failure is None:
                    raise
                BaseException.add_note(
                    failure, "PID1 unit file descriptor close failed"
                )


def _read_pid1_unit_boot_id(root_fd: int) -> str:
    with _lease_pid1_unit_file(
        root_fd, "/proc/sys/kernel/random/boot_id", _FILE_FLAGS
    ) as fd:
        boot_id = _read_bounded(fd).removesuffix(b"\n").decode("ascii")
    if _UNIT_BOOT_ID.fullmatch(boot_id) is None:
        _fail("pid1_unit_view_boot_invalid")
    return boot_id


def _pid1_unit_file_identity(
    state: os.stat_result, spec: _Pid1UnitFileSpec
) -> tuple[int, ...]:
    if (
        not stat.S_ISREG(state.st_mode)
        or stat.S_IMODE(state.st_mode) != spec.mode
        or state.st_uid != 0
        or state.st_gid != 0
        or state.st_nlink != 1
        or not 0 <= state.st_size <= MAX_CHPB_MESSAGE_BYTES
    ):
        _fail("pid1_unit_file_invalid")
    return (
        state.st_dev,
        state.st_ino,
        state.st_mode,
        state.st_uid,
        state.st_gid,
        state.st_nlink,
        state.st_size,
        state.st_mtime_ns,
        state.st_ctime_ns,
    )


def _read_pid1_unit_file(root_fd: int, spec: _Pid1UnitFileSpec) -> tuple[int, ...]:
    # Avoid waiting on a replaced FIFO while checking the actual file type.
    with _lease_pid1_unit_file(root_fd, spec.path, _FILE_FLAGS | os.O_NONBLOCK) as fd:
        before = os.fstat(fd)
        identity = _pid1_unit_file_identity(before, spec)
        content = _read_bounded(fd)
        if (
            len(content) != before.st_size
            or sha256(content).hexdigest() != spec.sha256
            or _pid1_unit_file_identity(os.fstat(fd), spec) != identity
        ):
            _fail("pid1_unit_file_drift")
        return identity


def _pid1_runner_binding(
    host: FleetRootRuntimeHost | None, binding: RootHostParticipantBinding | None
) -> tuple[int, int]:
    if (
        type(host) is not FleetRootRuntimeHost
        or type(binding) is not RootHostParticipantBinding
        or binding.participant is not RootHostParticipant.RUNNER_UNITS
        or type(binding.generation) is not int
        or not 1 <= binding.generation <= MAX_CHPB_GENERATION
    ):
        _fail("pid1_runner_binding_invalid")
    state = host.snapshot()
    if (
        state.reconciled is not True
        or state.participant_generation != binding.generation
    ):
        _fail("pid1_runner_binding_invalid")
    return state.host_generation, state.participant_generation


def _inspect_pid1_unit_files(
    root_fd: int,
    profile: _Pid1UnitFileProfile,
    deadline_ns: int,
    *,
    check_boot: bool = False,
    expected_root: tuple[int, int, int] | None = None,
    expected_view: _Pid1UnitViewAttestation | None = None,
) -> tuple[tuple[int, int, int], tuple[tuple[int, ...], ...], str | None]:
    root_identity = _pid1_unit_root_identity(root_fd)
    if expected_root is not None and root_identity != expected_root:
        _fail("pid1_unit_root_drift")
    boot_id = None
    if check_boot:
        _pid1_now(deadline_ns)
    if check_boot or expected_view is not None:
        boot_id = _read_pid1_unit_boot_id(root_fd)
    if expected_view is not None and boot_id != expected_view.boot_id:
        _fail("pid1_unit_view_boot_drift")

    specs = (profile.fragment, *profile.drop_ins)
    files = []
    for spec in specs:
        _pid1_now(deadline_ns)
        files.append(_read_pid1_unit_file(root_fd, spec))
    # Reopen the whole expected path set after the content reads.
    for spec, identity in zip(specs, files, strict=True):
        _pid1_now(deadline_ns)
        with _lease_pid1_unit_file(
            root_fd, spec.path, os.O_PATH | os.O_CLOEXEC
        ) as path_fd:
            if _pid1_unit_file_identity(os.fstat(path_fd), spec) != identity:
                _fail("pid1_unit_file_drift")

    if _pid1_unit_root_identity(root_fd) != root_identity:
        _fail("pid1_unit_root_drift")
    if expected_view is not None and (
        tuple(stamp[:2] for stamp in files) != expected_view.file_identities
    ):
        _fail("pid1_unit_view_file_drift")
    if check_boot:
        _pid1_now(deadline_ns)
    if boot_id is not None and _read_pid1_unit_boot_id(root_fd) != boot_id:
        _fail("pid1_unit_view_boot_drift")
    if check_boot and _pid1_unit_root_identity(root_fd) != root_identity:
        _fail("pid1_unit_root_drift")
    return root_identity, tuple(files), boot_id


def _require_managed_runner_overlay(
    profile: _Pid1UnitFileProfile,
    members: tuple[SystemdUnitMemberV2, ...],
    *,
    worker_project: bool,
) -> None:
    drop_in = next(
        (
            spec
            for spec in profile.drop_ins
            if spec.path == _worker_openai_drop_in_path(profile.unit_name)
        ),
        None,
    )
    if drop_in is None:
        if worker_project:
            _fail("pid1_worker_openai_overlay_unverified")
        return
    overlay_path = (
        WORKER_PROJECT_AGENT_OVERLAY if worker_project else WORKER_OPENAI_AGENT_OVERLAY
    )
    overlay = next(
        (entry for entry in members if entry.relative_path == overlay_path), None
    )
    if overlay is None or (drop_in.mode, drop_in.sha256) != (
        overlay.mode,
        overlay.sha256,
    ):
        _fail("pid1_worker_openai_overlay_unverified")


def _read_privileged_pid1_unit_view(
    *,
    pid1_root_fd: int,
    release: ControlReleaseSpecV2,
    release_manifest: bytes,
    expected_manifest_sha256: str,
    systemd_units_payload: bytes,
    mcs_pair: str,
    approved_host_drop_ins: tuple[_Pid1UnitFileSpec, ...],
    observed_fragment_path: str,
    observed_drop_in_paths: tuple[str, ...],
    deadline_ns: int,
    worker_project: bool = False,
) -> _PrivilegedPid1UnitView:
    """Verify one unit view for the privileged install or boot owner.

    The caller retains its independently pinned PID1 root FD. The manifest
    pins and the complete approved drop-in list come from that owner. The
    observed path order comes from its authenticated manager observation for
    this target unit. This helper verifies the files in the supplied view.
    """
    _pid1_now(deadline_ns)
    if (
        type(release) is not ControlReleaseSpecV2
        or type(release_manifest) is not bytes
        or not 0 < len(release_manifest) <= MAX_CHPB_MESSAGE_BYTES
        or type(expected_manifest_sha256) is not str
        or _UNIT_FILE_SHA256.fullmatch(expected_manifest_sha256) is None
        or sha256(release_manifest).hexdigest() != expected_manifest_sha256
    ):
        _fail("pid1_unit_view_manifest_invalid")
    try:
        confirmed = decode_control_release_v2(release_manifest, release.payload_version)
        if confirmed != release:
            _fail("pid1_unit_view_release_invalid")
        members = verify_systemd_units_payload(
            release,
            systemd_units_payload,
            include_worker_overlay=True,
        )
    except ControlReleaseV2Error:
        _fail("pid1_unit_view_release_invalid")
    try:
        unit = agent_unit_name_for_mcs(mcs_pair)
    except ValueError:
        _fail("pid1_unit_invalid")

    member = next(
        (
            member
            for member in members
            if member.relative_path == "systemd/system/" + release.agent_unit_template
        ),
        None,
    )
    if member is None:
        _fail("pid1_unit_view_release_invalid")
    role = next(entry for entry in release.payloads if entry.role == "systemd_units")
    profile = _Pid1UnitFileProfile(
        unit,
        role.sha256,
        _Pid1UnitFileSpec(
            _PRODUCT_UNIT_DIRECTORY + release.agent_unit_template,
            member.mode,
            member.sha256,
            "release",
        ),
        approved_host_drop_ins,
    )
    _validate_pid1_unit_file_profile(release, unit, profile)
    _require_managed_runner_overlay(profile, members, worker_project=worker_project)
    if (
        any(spec.source != "host" for spec in profile.drop_ins)
        or type(observed_fragment_path) is not str
        or observed_fragment_path != profile.fragment.path
        or type(observed_drop_in_paths) is not tuple
        or len(observed_drop_in_paths) != len(profile.drop_ins)
        or any(type(path) is not str for path in observed_drop_in_paths)
        or observed_drop_in_paths != tuple(spec.path for spec in profile.drop_ins)
    ):
        _fail("pid1_unit_view_paths_invalid")

    try:
        _, files, boot_id = _inspect_pid1_unit_files(
            pid1_root_fd, profile, deadline_ns, check_boot=True
        )
    except RootSystemBusError:
        raise
    except Exception:
        _fail("pid1_unit_file_read_failed")
    _pid1_now(deadline_ns)
    if boot_id is None:
        _fail("pid1_unit_view_boot_invalid")
    identities = tuple((stamp[0], stamp[1]) for stamp in files)
    if not _valid_pid1_unit_view_file_identities(identities, 1 + len(profile.drop_ins)):
        _fail("pid1_unit_view_invalid")
    return _PrivilegedPid1UnitView(
        boot_id, expected_manifest_sha256, profile, identities
    )


def _qualify_pid1_unit_view(
    *,
    pid1_root_fd: int,
    host: FleetRootRuntimeHost,
    runner_units: RootHostParticipantBinding,
    release: ControlReleaseSpecV2,
    release_manifest: bytes,
    expected_manifest_sha256: str,
    systemd_units_payload: bytes,
    mcs_pair: str,
    approved_host_drop_ins: tuple[_Pid1UnitFileSpec, ...],
    observed_fragment_path: str,
    observed_drop_in_paths: tuple[str, ...],
    deadline_ns: int,
) -> _Pid1UnitViewAttestation:
    _pid1_now(deadline_ns)
    generation = _pid1_runner_binding(host, runner_units)
    view = _read_privileged_pid1_unit_view(
        pid1_root_fd=pid1_root_fd,
        release=release,
        release_manifest=release_manifest,
        expected_manifest_sha256=expected_manifest_sha256,
        systemd_units_payload=systemd_units_payload,
        mcs_pair=mcs_pair,
        approved_host_drop_ins=approved_host_drop_ins,
        observed_fragment_path=observed_fragment_path,
        observed_drop_in_paths=observed_drop_in_paths,
        deadline_ns=deadline_ns,
    )
    if _pid1_runner_binding(host, runner_units) != generation:
        _fail("pid1_runner_binding_invalid")
    _pid1_now(deadline_ns)
    return _Pid1UnitViewAttestation(
        view.boot_id, release, runner_units, view.profile, view.file_identities
    )


def _encode_worker_project_prepared(
    request: WorkerProjectHandoff,
    view: _PrivilegedPid1UnitView,
    project: DirectoryIdentity,
) -> bytes:
    return json.dumps(
        {"request": asdict(request), "view": asdict(view), "project": asdict(project)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _decode_privileged_pid1_unit_view(raw_view: dict) -> _PrivilegedPid1UnitView:
    raw_profile = raw_view["profile"]
    profile = _Pid1UnitFileProfile(
        raw_profile["unit_name"],
        raw_profile["systemd_units_archive_sha256"],
        _Pid1UnitFileSpec(**raw_profile["fragment"]),
        tuple(_Pid1UnitFileSpec(**item) for item in raw_profile["drop_ins"]),
    )
    return _PrivilegedPid1UnitView(
        raw_view["boot_id"],
        raw_view["release_sha256"],
        profile,
        tuple(tuple(identity) for identity in raw_view["file_identities"]),
    )


def _bind_isolated_runner_view(
    view: _PrivilegedPid1UnitView,
    binding: PendingStartBinding,
    host: FleetRootRuntimeHost,
    runner_units: RootHostParticipantBinding,
) -> _Pid1UnitViewAttestation:
    profile = view.profile
    unit = agent_unit_name_for_mcs(binding.identity.mcs_pair)
    _validate_pid1_unit_file_profile(binding.release, unit, profile)
    overlay = _worker_openai_drop_in_path(unit)
    if tuple(spec.path for spec in profile.drop_ins) not in (
        (overlay,),
        (_FEDORA_SERVICE_DROP_IN, overlay),
    ):
        _fail("pid1_worker_openai_overlay_unverified")
    _pid1_runner_binding(host, runner_units)
    return _Pid1UnitViewAttestation(
        view.boot_id, binding.release, runner_units, profile, view.file_identities
    )


def _bind_worker_project_prepared(
    raw: bytes,
    lease: UseLease,
    binding: PendingStartBinding,
    host: FleetRootRuntimeHost,
    runner_units: RootHostParticipantBinding,
) -> tuple[_Pid1UnitViewAttestation, DirectoryIdentity]:
    request = WorkerProjectHandoff.from_lease(lease)
    try:
        fields = json.loads(raw.decode("utf-8"))
        view = _decode_privileged_pid1_unit_view(fields["view"])
        project = DirectoryIdentity(**fields["project"])
        if (
            _encode_worker_project_prepared(request, view, project) != raw
            or view.boot_id != _control2_boot_id()
            or view.release_sha256
            != sha256(encode_control_release_v2(binding.release)).hexdigest()
            or lease.principal_id != binding.logical_principal_id
            or any(
                type(value) is not int
                for value in (project.dev, project.ino, project.mode)
            )
            or (project.dev, project.ino) != (lease.binding.device, lease.binding.inode)
            or not 0 <= project.mode <= 0o177777
            or not stat.S_ISDIR(project.mode)
            or not _valid_pid1_unit_view_file_identities(
                view.file_identities, 1 + len(view.profile.drop_ins)
            )
        ):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RootSystemBusError("root_worker_project_preparation_unverified") from exc
    return _bind_isolated_runner_view(view, binding, host, runner_units), project


@dataclass(frozen=True, slots=True)
class _Pid1UnitReference:
    pre_start: Pid1PreStart
    _pin: _Pid1UnitReleasePin
    _path: str
    _generation: tuple[int, int]
    _deadline_ns: int
    _observer: _Pid1StartObserver
    _managed_start: bool = False

    @property
    def release(self) -> ControlReleaseSpecV2:
        return self._pin.release

    def require_pre_start_current(self) -> None:
        """Requalify the held inactive unit before queuing StartUnit."""
        self._observer._require_referenced_pre_start(self)

    def read_post_start(self) -> Pid1PostStart:
        with self.lease_post_start() as (post, _):
            return post

    def lease_post_start(self) -> AbstractContextManager[tuple[Pid1PostStart, int]]:
        """Borrow the same PIDFD used to establish this invocation."""
        return self._observer._lease_referenced_post_start(self)

    def wait_for_completed_invocation(
        self, post: Pid1PostStart, pidfd: int, cancelled: Event
    ) -> None:
        self._observer._wait_for_referenced_completion(self, post, pidfd, cancelled)


class _Pid1StartObserver:
    """Read the exact unit through the caller's authenticated private connection.

    The caller pins the systemd owner's unique name and supplies a deadline in
    the local monotonic clock domain. Use a dedicated observation worker and
    cancel it cooperatively by deadline so a start job can wait for the agent.
    """

    def __init__(
        self,
        connection: _Pid1ReadConnection,
        pid1_owner: str,
        host: FleetRootRuntimeHost | None,
        runner_units: RootHostParticipantBinding | None,
        *,
        process: _Pid1ProcessOperations | None = None,
        pid1_unit_view: _Pid1UnitViewAttestation | None = None,
    ) -> None:
        if (
            type(pid1_owner) is not str
            or len(pid1_owner) > 255
            or _PID1_UNIQUE_NAME.fullmatch(pid1_owner) is None
        ):
            _fail("pid1_owner_invalid")
        self._connection = connection
        self._owner = pid1_owner
        self._host = host
        self._runner_units = runner_units
        self._process = _NativePid1ProcessOperations() if process is None else process
        self._reference_lock = Lock()
        self._reference_attempted = False
        self._pid1_unit_view = pid1_unit_view
        self._unit_pin_attempted = False
        self._issued_unit_pin: (
            tuple[_Pid1UnitReleasePin, _Pid1VerifiedUnitFiles] | None
        ) = None
        self._unit_reference: _Pid1UnitReference | None = None

    def _read(
        self,
        target: str,
        path: str,
        interface: str,
        method: str,
        signature: str,
        reply_signature: str,
        args: tuple[object, ...],
        deadline_ns: int,
        *,
        connection: _Pid1ReadConnection | None = None,
    ) -> object:
        remaining_ns = deadline_ns - _pid1_now(deadline_ns)
        try:
            request = MethodCallMessage(
                destination=target, path=path, interface=interface, method=method
            )
            request.append(*args, signature=signature)
            transport = self._connection if connection is None else connection
            reply = transport.send_message_with_reply_and_block(
                request, min(remaining_ns / 10**9, 2_147_483)
            )
            if (
                reply.get_sender() != target
                or reply.get_type() != MESSAGE_TYPE_METHOD_RETURN
                or reply.get_signature() != reply_signature
            ):
                _fail("pid1_reply_invalid")
            values = reply.get_args_list(byte_arrays=True)
        except RootSystemBusError:
            raise
        except Exception:
            _fail("pid1_read_failed")
        finally:
            # Release message-owned copies even if an exception retains this frame.
            request = None
            reply = None
        expected_count = {"": 0, "osay": 3}.get(reply_signature, 1)
        if type(values) is not list or len(values) != expected_count:
            _fail("pid1_reply_invalid")
        return values[0] if expected_count == 1 else tuple(values)

    def _read_daemon(
        self,
        method: str,
        reply_signature: str,
        args: tuple[str, ...],
        deadline_ns: int,
        *,
        connection: _Pid1ReadConnection | None = None,
    ) -> object:
        return self._read(
            _DBUS_NAME,
            _DBUS_PATH,
            _DBUS_INTERFACE,
            method,
            "s" if args else "",
            reply_signature,
            args,
            deadline_ns,
            connection=connection,
        )

    def _read_unix_identity(
        self, sender: str, deadline_ns: int, *, invalid_code: str
    ) -> tuple[int, int]:
        pid = self._read_daemon(
            "GetConnectionUnixProcessID", "u", (sender,), deadline_ns
        )
        uid = self._read_daemon("GetConnectionUnixUser", "u", (sender,), deadline_ns)
        if (
            type(pid) is not dbus.UInt32
            or not 1 <= pid <= 2**31 - 1
            or type(uid) is not dbus.UInt32
        ):
            _fail(invalid_code)
        return int(pid), int(uid)

    def _check_owner(self, deadline_ns: int) -> None:
        owner = self._read_daemon("GetNameOwner", "s", (_SYSTEMD_NAME,), deadline_ns)
        if type(owner) is not dbus.String or owner != self._owner:
            _fail("pid1_owner_invalid")
        identity = self._read_unix_identity(
            self._owner, deadline_ns, invalid_code="pid1_owner_invalid"
        )
        if identity != (1, 0):
            _fail("pid1_owner_invalid")

    def _runner_binding(self) -> tuple[int, int]:
        return _pid1_runner_binding(self._host, self._runner_units)

    def _require_observation_thread(self) -> None:
        if (
            type(self._process) is _NativePid1ProcessOperations
            and current_thread() is main_thread()
        ):
            _fail("pid1_observation_thread_invalid")

    def _start_read(
        self, mcs_pair: str, deadline_ns: int
    ) -> tuple[str, tuple[int, int]]:
        self._require_observation_thread()
        _pid1_now(deadline_ns)
        try:
            unit = agent_unit_name_for_mcs(mcs_pair)
        except ValueError:
            _fail("pid1_unit_invalid")
        generation = self._runner_binding()
        self._check_owner(deadline_ns)
        return unit, generation

    def _finish_read(self, generation: tuple[int, int], deadline_ns: int) -> None:
        self._check_owner(deadline_ns)
        if self._runner_binding() != generation:
            _fail("pid1_runner_binding_invalid")

    def _property(
        self, path: str, interface: str, name: str, deadline_ns: int
    ) -> object:
        return self._read(
            self._owner,
            path,
            _PROPERTIES,
            "Get",
            "ss",
            "v",
            (interface, name),
            deadline_ns,
        )

    def _get_unit(self, unit: str, deadline_ns: int) -> str:
        path = self._read(
            self._owner,
            _SYSTEMD_PATH,
            _SYSTEMD_MANAGER,
            "GetUnit",
            "s",
            "o",
            (unit,),
            deadline_ns,
        )
        if type(path) is not dbus.ObjectPath or not path.startswith(
            _PID1_UNIT_PATH_PREFIX
        ):
            _fail("pid1_unit_invalid")
        suffix = path.removeprefix(_PID1_UNIT_PATH_PREFIX)
        if not suffix or "/" in suffix or len(path) > MAX_CHPB_MESSAGE_BYTES:
            _fail("pid1_unit_invalid")
        name = self._property(str(path), _UNIT_INTERFACE, "Id", deadline_ns)
        if type(name) is not dbus.String or name != unit:
            _fail("pid1_unit_invalid")
        return str(path)

    def _pre_unit(
        self,
        unit: str,
        deadline_ns: int,
        *,
        managed_start: bool = False,
    ) -> tuple[str, str | None]:
        path = self._get_unit(unit, deadline_ns)
        load_state = self._property(path, _UNIT_INTERFACE, "LoadState", deadline_ns)
        state = self._property(path, _UNIT_INTERFACE, "ActiveState", deadline_ns)
        if (
            type(load_state) is not dbus.String
            or load_state != "loaded"
            or type(state) is not dbus.String
            or (state != "inactive" and not (managed_start and state == "failed"))
        ):
            _fail("pid1_pre_state_invalid")
        invocation = _pid1_invocation(
            self._property(path, _UNIT_INTERFACE, "InvocationID", deadline_ns),
            allow_empty=True,
        )
        return path, invocation

    def read_pre_start(self, mcs_pair: str, *, deadline_ns: int) -> Pid1PreStart:
        if self._reference_attempted:
            _fail("pid1_reference_already_used")
        unit, generation = self._start_read(mcs_pair, deadline_ns)
        first = self._pre_unit(unit, deadline_ns)
        if self._pre_unit(unit, deadline_ns) != first:
            _fail("pid1_unit_drift")
        self._finish_read(generation, deadline_ns)
        return Pid1PreStart(unit, "inactive", first[1], _pid1_now(deadline_ns))

    def _check_unit_view(
        self, release: ControlReleaseSpecV2, profile: _Pid1UnitFileProfile
    ) -> _Pid1UnitViewAttestation | None:
        view = self._pid1_unit_view
        if view is None and type(self._process) is not _NativePid1ProcessOperations:
            return None
        if (
            type(view) is not _Pid1UnitViewAttestation
            or view.release is not release
            or type(view.runner_units) is not RootHostParticipantBinding
            or view.runner_units != self._runner_units
            or view.profile is not profile
            or type(view.boot_id) is not str
            or _UNIT_BOOT_ID.fullmatch(view.boot_id) is None
            or not _valid_pid1_unit_view_file_identities(
                view.file_identities, 1 + len(profile.drop_ins)
            )
        ):
            _fail("pid1_unit_view_invalid")
        return view

    def _observe_unit_files(
        self,
        root_fd: int | None,
        profile: _Pid1UnitFileProfile,
        view: _Pid1UnitViewAttestation | None,
        generation: tuple[int, int],
        deadline_ns: int,
        *,
        expected_root: tuple[int, int, int] | None = None,
    ) -> tuple[tuple[int, int, int], tuple[tuple[int, ...], ...]]:
        if type(self._process) is _NativePid1ProcessOperations:
            if root_fd is not None:
                _fail("pid1_unit_root_invalid")
            root = self._process.lease_system_root()
        else:
            if not _pid1_fd_valid(root_fd):
                _fail("pid1_unit_root_invalid")
            root = nullcontext(root_fd)
        try:
            with root as directory:
                root_identity, files, _ = _inspect_pid1_unit_files(
                    directory,
                    profile,
                    deadline_ns,
                    expected_root=expected_root,
                    expected_view=view,
                )
        except RootSystemBusError:
            raise
        except Exception:
            _fail("pid1_unit_file_read_failed")
        if self._runner_binding() != generation:
            _fail("pid1_runner_binding_invalid")
        _pid1_now(deadline_ns)
        return root_identity, files

    def qualify_unit_release_pin(
        self,
        root_fd: int | None,
        release: ControlReleaseSpecV2,
        profile: _Pid1UnitFileProfile,
        mcs_pair: str,
        *,
        deadline_ns: int,
    ) -> _Pid1QualifiedUnitReleasePin:
        """Qualify one pin. Native observation always opens its own fixed system root.

        Only the existing injected observation fixtures borrow a supplied root FD.
        """
        self._require_observation_thread()
        with self._reference_lock:
            if self._unit_pin_attempted or self._reference_attempted:
                _fail("pid1_unit_file_pin_invalid")
            self._unit_pin_attempted = True
        _pid1_now(deadline_ns)
        try:
            unit = agent_unit_name_for_mcs(mcs_pair)
            _validate_pid1_unit_file_profile(release, unit, profile)
        except ValueError:
            _fail("pid1_unit_file_profile_invalid")
        generation = self._runner_binding()
        view = self._check_unit_view(release, profile)
        root_identity, identities = self._observe_unit_files(
            root_fd, profile, view, generation, deadline_ns
        )
        files = _Pid1VerifiedUnitFiles(
            release, profile, view, generation, root_fd, root_identity, identities
        )
        pin = _Pid1QualifiedUnitReleasePin(
            release,
            unit,
            profile.fragment.path,
            tuple(spec.path for spec in profile.drop_ins),
        )
        with self._reference_lock:
            if self._reference_attempted:
                _fail("pid1_unit_file_pin_invalid")
            self._issued_unit_pin = (pin, files)
        return pin

    def _recheck_unit_release_pin(
        self, pin: _Pid1UnitReleasePin, deadline_ns: int
    ) -> None:
        issued = self._issued_unit_pin
        if (
            issued is None
            and type(pin) is _Pid1UnitReleasePin
            and not self._unit_pin_attempted
            and self._pid1_unit_view is None
            and type(self._process) is not _NativePid1ProcessOperations
        ):
            # The existing injected observer fixtures supply metadata-only pins.
            return
        if issued is None or issued[0] is not pin:
            _fail("pid1_unit_file_pin_invalid")
        _, files = issued
        if (
            pin.release is not files.release
            or pin.unit_name != files.profile.unit_name
            or pin.fragment_path != files.profile.fragment.path
            or pin.drop_in_paths != tuple(spec.path for spec in files.profile.drop_ins)
        ):
            _fail("pid1_unit_file_pin_invalid")
        if self._runner_binding() != files.generation:
            _fail("pid1_runner_binding_invalid")
        view = self._check_unit_view(pin.release, files.profile)
        if view is not files.view:
            _fail("pid1_unit_view_invalid")
        _, identities = self._observe_unit_files(
            files.root_fd,
            files.profile,
            view,
            files.generation,
            deadline_ns,
            expected_root=files.root_identity,
        )
        if identities != files.file_identities:
            _fail("pid1_unit_file_drift")

    def _check_released_unit_files(
        self, path: str, pin: _Pid1UnitReleasePin, deadline_ns: int
    ) -> None:
        fragment = self._property(path, _UNIT_INTERFACE, "FragmentPath", deadline_ns)
        drop_ins = self._property(path, _UNIT_INTERFACE, "DropInPaths", deadline_ns)
        reload_needed = self._property(
            path, _UNIT_INTERFACE, "NeedDaemonReload", deadline_ns
        )
        if (
            type(fragment) is not dbus.String
            or fragment != pin.fragment_path
            or type(drop_ins) is not dbus.Array
            or str(drop_ins.signature) != "s"
            or len(drop_ins) != len(pin.drop_in_paths)
            or any(type(item) is not dbus.String for item in drop_ins)
            or tuple(drop_ins) != pin.drop_in_paths
            or type(reload_needed) is not dbus.Boolean
            or bool(reload_needed)
        ):
            _fail("pid1_unit_release_drift")
        self._recheck_unit_release_pin(pin, deadline_ns)

    def _unit_reference_call(
        self, method: Literal["RefUnit", "UnrefUnit"], unit: str, deadline_ns: int
    ) -> None:
        self._read(
            self._owner,
            _SYSTEMD_PATH,
            _SYSTEMD_MANAGER,
            method,
            "s",
            "",
            (unit,),
            deadline_ns,
        )

    def _release_unit_reference(
        self, unit: str | None, deadline_ns: int, failure: BaseException | None
    ) -> None:
        try:
            if unit is not None:
                try:
                    self._require_observation_thread()
                    self._unit_reference_call("UnrefUnit", unit, deadline_ns)
                except RootSystemBusError:
                    # Closing this exclusive connection also releases its references.
                    pass
        except BaseException as exc:
            if failure is None:
                failure = exc
                raise
            BaseException.add_note(failure, "PID1 UnrefUnit was interrupted")
        finally:
            try:
                self._connection.close()
            except BaseException as exc:
                if failure is not None:
                    BaseException.add_note(
                        failure, "PID1 reference connection close failed"
                    )
                elif isinstance(exc, Exception):
                    _fail("pid1_reference_close_failed")
                else:
                    raise

    @contextmanager
    def lease_start_unit(
        self,
        mcs_pair: str,
        pin: _Pid1UnitReleasePin,
        *,
        deadline_ns: int,
        prior_invocation_id: str | None = None,
        managed_start: bool = False,
    ) -> Iterator[_Pid1UnitReference]:
        """Own one private connection through preparation, observation and terminal close.

        The trusted Root release verifier supplies the exact unit payload binding.
        The caller coordinates sequential observation and context exit on the
        exclusive connection. The reference stays live across the start job on
        the separate Job transport.
        """
        self._require_observation_thread()
        with self._reference_lock:
            if self._reference_attempted:
                _fail("pid1_reference_already_used")
            self._reference_attempted = True
        referenced_unit = None
        failure = None
        try:
            try:
                unit = agent_unit_name_for_mcs(mcs_pair)
                if (
                    type(managed_start) is not bool
                    or (managed_start and prior_invocation_id is not None)
                    or type(pin)
                    not in (_Pid1UnitReleasePin, _Pid1QualifiedUnitReleasePin)
                    or type(pin.unit_name) is not str
                    or pin.unit_name != unit
                    or not _pid1_unit_file_path(pin.fragment_path)
                    or type(pin.drop_in_paths) is not tuple
                    or len(pin.drop_in_paths) > MAX_CHPB_OBJECT_FIELDS
                    or any(not _pid1_unit_file_path(path) for path in pin.drop_in_paths)
                    or len(set(pin.drop_in_paths)) != len(pin.drop_in_paths)
                    or (
                        prior_invocation_id is not None
                        and (
                            type(prior_invocation_id) is not str
                            or re.fullmatch(r"[0-9a-f]{32}", prior_invocation_id)
                            is None
                            or prior_invocation_id == "0" * 32
                        )
                    )
                ):
                    _fail("pid1_unit_release_invalid")
                _validate_agent_start_release(pin.release)
            except ValueError:
                _fail("pid1_unit_release_invalid")
            self._recheck_unit_release_pin(pin, deadline_ns)
            unit, generation = self._start_read(mcs_pair, deadline_ns)
            self._unit_reference_call("RefUnit", unit, deadline_ns)
            referenced_unit = unit
            first_path = None
            for _ in range(2):
                path, invocation = self._pre_unit(
                    unit, deadline_ns, managed_start=managed_start
                )
                if managed_start and first_path is None:
                    prior_invocation_id = invocation
                if invocation != prior_invocation_id:
                    _fail("pid1_pre_state_invalid")
                if managed_start or prior_invocation_id is not None:
                    self._require_completed_invocation(
                        path,
                        deadline_ns,
                        require_success=not managed_start,
                    )
                if first_path is not None and path != first_path:
                    _fail("pid1_unit_drift")
                self._check_released_unit_files(path, pin, deadline_ns)
                first_path = path
            self._finish_read(generation, deadline_ns)
            pre = Pid1PreStart(
                unit, "inactive", prior_invocation_id, _pid1_now(deadline_ns)
            )
            self._unit_reference = _Pid1UnitReference(
                pre,
                pin,
                path,
                generation,
                deadline_ns,
                self,
                managed_start,
            )
            yield self._unit_reference
        except BaseException as exc:
            failure = exc
            raise
        finally:
            self._unit_reference = None
            self._release_unit_reference(referenced_unit, deadline_ns, failure)

    def _service(self, unit: str, deadline_ns: int) -> _Pid1ServiceObservation:
        path = self._get_unit(unit, deadline_ns)
        invocation = _pid1_invocation(
            self._property(path, _UNIT_INTERFACE, "InvocationID", deadline_ns),
            allow_empty=False,
        )
        pid = self._property(path, _SERVICE_INTERFACE, "MainPID", deadline_ns)
        group = self._property(path, _SERVICE_INTERFACE, "ControlGroup", deadline_ns)
        start = self._property(
            path, _SERVICE_INTERFACE, "ExecMainStartTimestampMonotonic", deadline_ns
        )
        if (
            invocation is None
            or type(pid) is not dbus.UInt32
            or not 1 <= pid <= 2**31 - 1
            or type(group) is not dbus.String
            or group.endswith("/")
            or type(start) is not dbus.UInt64
            or not 1 <= start <= MAX_CHPB_GENERATION // 1000
        ):
            _fail("pid1_service_invalid")
        return _Pid1ServiceObservation(
            path, invocation, int(pid), _canonical_cgroup(str(group)), int(start) * 1000
        )

    def _check_pidfd_unit(
        self, pidfd: int, unit: str, first: _Pid1ServiceObservation, deadline_ns: int
    ) -> None:
        # An integer with signature h lets libdbus take its own close-on-exec copy.
        reply = self._read(
            self._owner,
            _SYSTEMD_PATH,
            _SYSTEMD_MANAGER,
            "GetUnitByPIDFD",
            "h",
            "osay",
            (pidfd,),
            deadline_ns,
        )
        if (
            type(reply) is not tuple
            or len(reply) != 3
            or type(reply[0]) is not dbus.ObjectPath
            or reply[0] != first.object_path
            or type(reply[1]) is not dbus.String
            or reply[1] != unit
            or _pid1_invocation(reply[2], allow_empty=False) != first.invocation_id
        ):
            _fail("pid1_main_unit_drift")

    def _checked_main_process(
        self,
        unit: str,
        first: _Pid1ServiceObservation,
        pidfd: int,
        deadline_ns: int,
        borrow_fd: Callable[[AbstractContextManager[int]], AbstractContextManager[int]],
        *,
        check_proc: Callable[[int], None] | None = None,
        root_identity: bool = False,
    ) -> tuple[_Pid1StartProcObservation, tuple[int, int]]:
        process = self._process
        with (
            borrow_fd(process.lease_proc_root()) as proc_root,
            borrow_fd(process.lease_proc_pid(proc_root, first.main_pid)) as proc_fd,
            borrow_fd(process.lease_cgroup_root()) as cgroup_root,
        ):
            process.require_alive(pidfd)
            proc = _validate_pid1_main_proc(
                process.read_pid1_start_proc(proc_fd),
                first.control_group,
                root_identity=root_identity,
            )
            if check_proc is not None:
                check_proc(proc_fd)
            with borrow_fd(
                process.lease_cgroup(cgroup_root, first.control_group)
            ) as cgroup:
                cgroup_id = _validate_pid1_cgroup_identity(
                    process.cgroup_identity(cgroup)
                )
                self._check_pidfd_unit(pidfd, unit, first, deadline_ns)
                process.require_alive(pidfd)
                if self._service(unit, deadline_ns) != first:
                    _fail("pid1_service_drift")
                self._check_pidfd_unit(pidfd, unit, first, deadline_ns)
                proc_again = _validate_pid1_main_proc(
                    process.read_pid1_start_proc(proc_fd),
                    first.control_group,
                    root_identity=root_identity,
                )
                if proc_again != proc:
                    _fail("pid1_main_process_drift")
                if check_proc is not None:
                    check_proc(proc_fd)
                with borrow_fd(
                    process.lease_cgroup(cgroup_root, first.control_group)
                ) as reopened:
                    current_id = _validate_pid1_cgroup_identity(
                        process.cgroup_identity(reopened)
                    )
                    if current_id != cgroup_id:
                        _fail("pid1_cgroup_drift")
        return proc, cgroup_id

    def read_post_start(self, mcs_pair: str, *, deadline_ns: int) -> Pid1PostStart:
        if self._reference_attempted:
            _fail("pid1_reference_already_used")
        unit, generation = self._start_read(mcs_pair, deadline_ns)
        with self._lease_post_start(unit, generation, deadline_ns) as (post, _):
            return post

    @contextmanager
    def _read_bound_reference(self, reference: _Pid1UnitReference) -> Iterator[int]:
        if self._unit_reference is not reference:
            _fail("pid1_reference_inactive")
        self._require_observation_thread()
        deadline_ns = reference._deadline_ns
        try:
            _pid1_now(deadline_ns)
            if self._runner_binding() != reference._generation:
                _fail("pid1_runner_binding_invalid")
            self._check_owner(deadline_ns)
            yield deadline_ns
        except BaseException:
            self._unit_reference = None
            raise

    def _require_referenced_pre_start(self, reference: _Pid1UnitReference) -> None:
        with self._read_bound_reference(reference) as deadline_ns:
            path, invocation = self._pre_unit(
                reference.pre_start.unit_name,
                deadline_ns,
                managed_start=reference._managed_start,
            )
            if (
                path != reference._path
                or invocation != reference.pre_start.prior_invocation_id
            ):
                _fail("pid1_unit_drift")
            if reference._managed_start or invocation is not None:
                self._require_completed_invocation(
                    path,
                    deadline_ns,
                    require_success=not reference._managed_start,
                )
            self._check_released_unit_files(path, reference._pin, deadline_ns)
            self._finish_read(reference._generation, deadline_ns)
            _pid1_now(deadline_ns)

    def _require_completed_invocation(
        self,
        path: str,
        deadline_ns: int,
        *,
        require_success: bool = True,
    ) -> None:
        substate = self._property(path, _UNIT_INTERFACE, "SubState", deadline_ns)
        main_pid = self._property(path, _SERVICE_INTERFACE, "MainPID", deadline_ns)
        job = self._property(path, _UNIT_INTERFACE, "Job", deadline_ns)
        result = self._property(path, _SERVICE_INTERFACE, "Result", deadline_ns)
        if (
            type(substate) is not dbus.String
            or (
                substate != "dead"
                and not (not require_success and substate == "failed")
            )
            or type(main_pid) is not dbus.UInt32
            or main_pid != 0
            or type(job) is not dbus.Struct
            or len(job) != 2
            or type(job[0]) is not dbus.UInt32
            or job[0] != 0
            or type(job[1]) is not dbus.ObjectPath
            or job[1] != "/"
            or type(result) is not dbus.String
            or (require_success and result != "success")
        ):
            _fail("pid1_prior_invocation_incomplete")

    def _wait_for_referenced_completion(
        self,
        reference: _Pid1UnitReference,
        post: Pid1PostStart,
        pidfd: int,
        cancelled: Event,
    ) -> None:
        with self._read_bound_reference(reference) as deadline_ns:
            if (
                type(post) is not Pid1PostStart
                or post.unit_name != reference.pre_start.unit_name
                or post.invocation_id == reference.pre_start.prior_invocation_id
                or not _pid1_fd_valid(pidfd)
            ):
                _fail("pid1_invocation_completion_invalid")
            self._wait_for_invocation_completion(
                post.unit_name,
                reference._path,
                post.invocation_id,
                pidfd,
                deadline_ns,
                cancelled,
            )
            self._check_released_unit_files(
                reference._path, reference._pin, deadline_ns
            )
            self._finish_read(reference._generation, deadline_ns)

    def _wait_for_invocation_completion(
        self,
        unit: str,
        expected_path: str,
        expected_invocation: str,
        pidfd: int,
        deadline_ns: int,
        cancelled: Event,
    ) -> None:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        while not cancelled.is_set():
            remaining = deadline_ns - _pid1_now(deadline_ns)
            events = poller.poll(min(50, (remaining + 999_999) // 1_000_000))
            if events:
                if not events[0][1] & select.POLLIN:
                    _fail("pid1_invocation_completion_invalid")
                break
        while not cancelled.is_set():
            path = self._get_unit(unit, deadline_ns)
            invocation = _pid1_invocation(
                self._property(path, _UNIT_INTERFACE, "InvocationID", deadline_ns),
                allow_empty=False,
            )
            if path != expected_path or invocation != expected_invocation:
                _fail("pid1_unit_drift")
            state = self._property(path, _UNIT_INTERFACE, "ActiveState", deadline_ns)
            if type(state) is not dbus.String:
                _fail("pid1_invocation_completion_invalid")
            if state == "inactive":
                self._require_completed_invocation(path, deadline_ns)
                return
            if state not in ("active", "deactivating"):
                _fail("pid1_invocation_completion_invalid")
            remaining = deadline_ns - _pid1_now(deadline_ns)
            cancelled.wait(min(0.05, remaining / 10**9))
        _fail("pid1_invocation_completion_cancelled")

    def worker_family_ended(self, post: Pid1PostStart, deadline_ns: int) -> bool:
        """Check the referenced unit through authenticated PID 1."""
        self._require_observation_thread()
        generation = self._runner_binding()
        if generation[1] != post.unit_generation:
            _fail("pid1_runner_binding_invalid")
        self._check_owner(deadline_ns)
        path = self._get_unit(post.unit_name, deadline_ns)
        read = partial(self._property, path, _UNIT_INTERFACE)
        invocation = _pid1_invocation(
            read("InvocationID", deadline_ns), allow_empty=True
        )
        state = read("ActiveState", deadline_ns)
        if (
            type(state) is not dbus.String
            or invocation not in (post.invocation_id, None)
            or (invocation is None and state not in ("inactive", "failed"))
        ):
            _fail("pid1_unit_drift")
        if state not in ("inactive", "failed"):
            self._finish_read(generation, deadline_ns)
            return False
        self._require_completed_invocation(path, deadline_ns, require_success=False)
        rows = self._read(
            self._owner,
            _SYSTEMD_PATH,
            _SYSTEMD_MANAGER,
            "GetUnitProcesses",
            "s",
            "a(sus)",
            (post.unit_name,),
            deadline_ns,
        )
        if type(rows) is not dbus.Array or str(rows.signature) != "(sus)":
            _fail("pid1_reply_invalid")
        if (
            _pid1_invocation(read("InvocationID", deadline_ns), allow_empty=True)
            != invocation
        ):
            _fail("pid1_unit_drift")
        self._require_completed_invocation(path, deadline_ns, require_success=False)
        self._finish_read(generation, deadline_ns)
        return not rows

    def wait_for_aborted_worker_exit(
        self, post: Pid1PostStart, deadline_ns: int
    ) -> None:
        while not self.worker_family_ended(post, deadline_ns):
            remaining = deadline_ns - _pid1_now(deadline_ns)
            sleep(min(0.05, remaining / 1e9))

    @contextmanager
    def _lease_referenced_post_start(
        self, reference: _Pid1UnitReference
    ) -> Iterator[tuple[Pid1PostStart, int]]:
        with self._read_bound_reference(reference) as deadline_ns:
            with self._lease_post_start(
                reference.pre_start.unit_name,
                reference._generation,
                deadline_ns,
                reference,
            ) as observed:
                yield observed

    @contextmanager
    def _lease_post_start(
        self,
        unit: str,
        generation: tuple[int, int],
        deadline_ns: int,
        reference: _Pid1UnitReference | None = None,
    ) -> Iterator[tuple[Pid1PostStart, int]]:
        first = self._service(unit, deadline_ns)
        if reference is not None:
            if first.object_path != reference._path:
                _fail("pid1_unit_drift")
            self._check_released_unit_files(
                first.object_path, reference._pin, deadline_ns
            )
        process = self._process
        borrow_fd = partial(_borrow_pid1_fd, deadline_ns, set())
        consumer_failed = False
        try:
            with borrow_fd(process.lease_pidfd(first.main_pid)) as pidfd:
                process.require_alive(pidfd)
                proc, cgroup_id = self._checked_main_process(
                    unit, first, pidfd, deadline_ns, borrow_fd
                )
                if reference is not None:
                    self._check_released_unit_files(
                        first.object_path, reference._pin, deadline_ns
                    )
                self._finish_read(generation, deadline_ns)
                process.require_alive(pidfd)
                if first.started_at_ns > _pid1_now(deadline_ns):
                    _fail("pid1_start_time_invalid")
                post = Pid1PostStart(
                    unit,
                    first.invocation_id,
                    *cgroup_id,
                    generation[1],
                    first.started_at_ns,
                    proc.effective_uid,
                    proc.effective_gid,
                    PidfdIdentity(first.main_pid, proc.start_time),
                )
                try:
                    yield post, pidfd
                except BaseException:
                    consumer_failed = True
                    raise
        except RootSystemBusError:
            raise
        except Exception:
            if consumer_failed:
                raise
            _fail("pid1_observation_failed")


class _Pid1BootManager:
    """Use a separate authenticated system bus for the fixed Boot units."""

    def __init__(
        self,
        observer: _Pid1StartObserver,
        start_guard: Callable[[], AbstractContextManager[None]] = nullcontext,
        *,
        gateway_recover_failed: bool = False,
    ) -> None:
        self._observer = observer
        self._start_guard = start_guard
        self._recover_failed_gateway = gateway_recover_failed

    @contextmanager
    def lease_unit(
        self, unit: OpenAICanaryInstalledUnit, deadline_ns: int
    ) -> Iterator[None]:
        observer = self._observer
        observer._check_owner(deadline_ns)
        observer._unit_reference_call("RefUnit", unit.name, deadline_ns)
        try:
            yield
        finally:
            cleanup_deadline = monotonic_ns() + 10_000_000_000
            observer._check_owner(cleanup_deadline)
            observer._unit_reference_call("UnrefUnit", unit.name, cleanup_deadline)

    def unit_state(
        self, unit: OpenAICanaryInstalledUnit, deadline_ns: int
    ) -> _BootUnitState:
        observer = self._observer
        observer._check_owner(deadline_ns)
        path = observer._read(
            observer._owner,
            _SYSTEMD_PATH,
            _SYSTEMD_MANAGER,
            "LoadUnit",
            "s",
            "o",
            (unit.name,),
            deadline_ns,
        )
        if type(path) is not dbus.ObjectPath or not path.startswith(
            _PID1_UNIT_PATH_PREFIX
        ):
            _fail("control2_boot_unit_unverified")
        read = partial(observer._property, str(path), _UNIT_INTERFACE)
        name = read("Id", deadline_ns)
        loaded = read("LoadState", deadline_ns)
        fragment = read("FragmentPath", deadline_ns)
        drop_ins = read("DropInPaths", deadline_ns)
        reload_needed = read("NeedDaemonReload", deadline_ns)
        if (
            type(name) is not dbus.String
            or name != unit.name
            or type(loaded) is not dbus.String
            or loaded != "loaded"
            or type(fragment) is not dbus.String
            or fragment != unit.fragment
            or type(drop_ins) is not dbus.Array
            or str(drop_ins.signature) != "s"
            or any(type(value) is not dbus.String for value in drop_ins)
            or tuple(drop_ins) != unit.drop_ins
            or type(reload_needed) is not dbus.Boolean
            or bool(reload_needed)
        ):
            _fail("control2_boot_unit_unverified")
        active = read("ActiveState", deadline_ns)
        substate = read("SubState", deadline_ns)
        invocation = _pid1_invocation(
            read("InvocationID", deadline_ns), allow_empty=True
        )
        job = read("Job", deadline_ns)
        status = (
            observer._property(str(path), _SERVICE_INTERFACE, "StatusText", deadline_ns)
            if unit.name.endswith(".service")
            else dbus.String("")
        )
        if (
            type(active) is not dbus.String
            or type(substate) is not dbus.String
            or type(job) is not dbus.Struct
            or len(job) != 2
            or type(job[0]) is not dbus.UInt32
            or type(job[1]) is not dbus.ObjectPath
            or (job[0] == 0) != (job[1] == "/")
            or type(status) is not dbus.String
            or len(status) > MAX_CHPB_MESSAGE_BYTES
        ):
            _fail("control2_boot_unit_unverified")
        observer._check_owner(deadline_ns)
        return _BootUnitState(
            str(active), str(substate), invocation or "", bool(job[0]), str(status)
        )

    def change_unit(
        self,
        unit: OpenAICanaryInstalledUnit,
        start: bool,
        deadline_ns: int,
    ) -> None:
        observer = self._observer
        try:
            before = self.unit_state(unit, deadline_ns)
        except BaseException as error:
            if start:
                raise _BootStartNotSubmitted("control2_boot_unit_unverified") from error
            raise
        if start:
            quiescent = (before.active, before.substate) == ("inactive", "dead")
            recoverable = (
                self._recover_failed_gateway
                and unit.name == _CONTROL2_GATEWAY_UNIT
                and (before.active, before.substate) == ("failed", "failed")
            )
            if before.job_present or not (quiescent or recoverable):
                raise _BootStartNotSubmitted("control2_boot_unit_occupied")
            job = self._submit_start(unit.name, deadline_ns)
        else:
            job = observer._read(
                observer._owner,
                _SYSTEMD_PATH,
                _SYSTEMD_MANAGER,
                "StopUnit",
                "ss",
                "o",
                (unit.name, "fail"),
                deadline_ns,
            )
        if (
            type(job) is not dbus.ObjectPath
            or re.fullmatch(r"/org/freedesktop/systemd1/job/[1-9][0-9]*", job) is None
        ):
            _fail("control2_boot_job_unverified")
        while self.unit_state(unit, deadline_ns).job_present:
            remaining = deadline_ns - _pid1_now(deadline_ns)
            sleep(min(0.025, remaining / 10**9))

    def _submit_start(self, unit: str, deadline_ns: int) -> object:
        observer = self._observer
        submission_possible = False
        try:
            request = MethodCallMessage(
                observer._owner, _SYSTEMD_PATH, _SYSTEMD_MANAGER, "StartUnit"
            )
            request.append(unit, "fail", signature="ss")
            replies = []
            with self._start_guard():
                remaining = deadline_ns - _pid1_now(deadline_ns)
                submit = observer._connection.send_message_with_reply
                handle = replies.append
                timeout = min(remaining / 10**9, 2_147_483)
                submission_possible = True
                pending = submit(request, handle, timeout_s=timeout)
                serial = request.get_serial()
        except _BootStartNotSubmitted:
            raise
        except BaseException as error:
            if not submission_possible:
                raise _BootStartNotSubmitted(
                    "control2_boot_start_not_submitted"
                ) from error
            raise
        if type(serial) is not int or serial <= 0:
            pending.cancel()
            _fail("control2_boot_job_unverified")
        pending.block()
        if len(replies) != 1:
            _fail("control2_boot_job_unverified")
        reply = replies[0]
        if (
            reply.get_sender() != observer._owner
            or reply.get_type() != MESSAGE_TYPE_METHOD_RETURN
            or reply.get_signature() != "o"
            or reply.get_reply_serial() != serial
        ):
            _fail("control2_boot_job_unverified")
        (job,) = reply.get_args_list(byte_arrays=True)
        return job


_CONTROL2_BUS_ID = re.compile(r"[0-9a-f]{32}")
_CONTROL2_CALLER_UNIT = re.compile(r"[A-Za-z0-9_.@:-]{1,240}\.service")
_CONTROL2_GATEWAY_UNIT = "the-hive-control-gateway.service"
_CONTROL2_GATEWAY_HELPER = "/usr/libexec/the-hive-control-gateway"
_CONTROL2_GATEWAY_LABEL = b"system_u:system_r:the_hive_control_t:s0"


@dataclass(frozen=True, slots=True)
class _Control2CallerIdentity:
    pid: int
    uid: int
    groups: tuple[int, ...]
    security_label: bytes


def _control2_proc_groups(status: bytes) -> tuple[int, ...]:
    lines = [line for line in status.splitlines() if line.startswith(b"Groups:")]
    if len(lines) != 1:
        _fail("control2_requester_groups_invalid")
    fields = lines[0].removeprefix(b"Groups:").split()
    if len(fields) > MAX_CHPB_OBJECT_FIELDS or any(
        not 1 <= len(field) <= 10 or not field.isdigit() for field in fields
    ):
        _fail("control2_requester_groups_invalid")
    groups = {int(field) for field in fields}
    groups.add(_parse_effective_id(status, b"Gid:"))
    if len(groups) > MAX_CHPB_OBJECT_FIELDS or any(gid > _UINT32_MAX for gid in groups):
        _fail("control2_requester_groups_invalid")
    return tuple(sorted(groups))


@dataclass(frozen=True, slots=True, repr=False)
class _Control2GatewayInvocationPermit(_NonTransferable):
    """Boot-owner input approved independently of the D-Bus request.

    The install/boot owner binds the approved helper digest to the gateway
    invocation. This reader does not open or qualify the live executable.
    """

    release: ControlReleaseSpecV2
    boot_id: str
    admission: RootHostParticipantBinding
    host_generation: int
    bus_id: str
    service_sender: str
    gateway_sender: str
    method: str
    activation_id: str
    canary_principal_id: str
    role: str
    helper_sha256: str
    unit_name: str
    service: _Pid1ServiceObservation
    process: _Pid1StartProcObservation
    cgroup_id: tuple[int, int]
    credentials: _Control2CallerIdentity
    expires_at_ns: int


@dataclass(frozen=True, slots=True, init=False, repr=False)
class _Control2RequesterEvidence(_NonTransferable):
    permit: _Control2GatewayInvocationPermit
    observed_at_ns: int
    _pidfd: int | None


def _control2_boot_id() -> str:
    with _NativePid1ProcessOperations().lease_system_root() as root:
        return _read_pid1_unit_boot_id(root)


def _require_control2_admission(
    host: FleetRootRuntimeHost, permit: _Control2GatewayInvocationPermit
) -> None:
    if type(host) is not FleetRootRuntimeHost:
        _fail("control2_requester_admission_invalid")
    state = host.snapshot()
    if (
        state.reconciled is not True
        or state.admission_stopped
        or state.host_generation != permit.host_generation
        or state.participant_generation != permit.admission.generation
    ):
        _fail("control2_requester_admission_invalid")


def _control2_permit_deadline(
    permit: _Control2GatewayInvocationPermit,
    release: ControlReleaseSpecV2,
    deadline_ns: int,
) -> int:
    _pid1_now(deadline_ns)
    if (
        type(permit) is not _Control2GatewayInvocationPermit
        or permit.release is not release
    ):
        _fail("control2_requester_permit_invalid")
    _validate_agent_start_release(release)
    if (
        type(permit.admission) is not RootHostParticipantBinding
        or permit.admission.participant is not RootHostParticipant.SYSTEM_BUS_ADMISSION
        or type(permit.admission.generation) is not int
        or type(permit.host_generation) is not int
        or not 1 <= permit.admission.generation <= MAX_CHPB_GENERATION
        or not 1 <= permit.host_generation <= MAX_CHPB_GENERATION
        or type(permit.method) is not str
        or permit.method != release.system_bus_method
        or type(permit.role) is not str
        or permit.role != "koenigin"
    ):
        _fail("control2_requester_permit_invalid")
    for value, pattern in (
        (permit.bus_id, _CONTROL2_BUS_ID),
        (permit.service_sender, _PID1_UNIQUE_NAME),
        (permit.gateway_sender, _PID1_UNIQUE_NAME),
        (permit.activation_id, _CONTROL2_BUS_ID),
        (permit.canary_principal_id, _RUNTIME_PRINCIPAL_ID_RE),
        (permit.helper_sha256, _UNIT_FILE_SHA256),
        (permit.unit_name, _CONTROL2_CALLER_UNIT),
        (permit.boot_id, _UNIT_BOOT_ID),
    ):
        if (
            type(value) is not str
            or len(value) > 255
            or pattern.fullmatch(value) is None
        ):
            _fail("control2_requester_permit_invalid")
    if (
        permit.service_sender == permit.gateway_sender
        or type(permit.credentials) is not _Control2CallerIdentity
        or type(permit.service) is not _Pid1ServiceObservation
        or type(permit.process) is not _Pid1StartProcObservation
    ):
        _fail("control2_requester_permit_invalid")
    credentials = permit.credentials
    label = credentials.security_label
    if type(label) is not bytes:
        _fail("control2_requester_permit_invalid")
    domain, _ = _selinux_context(label, peer=not label.endswith(b":s0"))
    if (
        domain != "the_hive_control_t"
        or type(credentials.groups) is not tuple
        or not 1 <= len(credentials.groups) <= MAX_CHPB_OBJECT_FIELDS
        or any(
            type(gid) is not int or not 0 <= gid <= _UINT32_MAX
            for gid in credentials.groups
        )
        or tuple(sorted(set(credentials.groups))) != credentials.groups
        or type(credentials.uid) is not int
        or credentials.uid != permit.process.effective_uid
        or type(credentials.pid) is not int
        or credentials.pid != permit.service.main_pid
        or permit.process.effective_gid not in credentials.groups
    ):
        _fail("control2_requester_permit_invalid")
    _validate_pid1_main_proc(permit.process, permit.service.control_group)
    _validate_pid1_cgroup_identity(permit.cgroup_id)
    _pid1_now(permit.expires_at_ns)
    return min(deadline_ns, permit.expires_at_ns)


def _require_control2_bus(
    server: dbus.bus.BusConnection,
    observer: _Pid1StartObserver,
    permit: _Control2GatewayInvocationPermit,
    deadline_ns: int,
) -> None:
    _require_control2_bus_owners(
        server,
        observer,
        deadline_ns,
        bus_id=permit.bus_id,
        root_sender=permit.service_sender,
        gateway_sender=permit.gateway_sender,
    )


def _require_control2_bus_owners(
    server: dbus.bus.BusConnection,
    observer: _Pid1StartObserver,
    deadline_ns: int,
    *,
    bus_id: str,
    root_sender: str,
    gateway_sender: str,
) -> None:
    if not server.get_is_connected() or server.get_unique_name() != root_sender:
        _fail("control2_requester_bus_invalid")
    server_id = observer._read_daemon("GetId", "s", (), deadline_ns, connection=server)
    if type(server_id) is not dbus.String or server_id != bus_id:
        _fail("control2_requester_bus_invalid")
    for method, argument, expected in (
        ("GetId", (), bus_id),
        ("GetNameOwner", (BUS_NAME,), root_sender),
        ("GetNameOwner", (gateway_sender,), gateway_sender),
    ):
        observed = observer._read_daemon(method, "s", argument, deadline_ns)
        if type(observed) is not dbus.String or observed != expected:
            _fail("control2_requester_bus_invalid")


def _require_control2_pidfd(pidfd: int, expected_pid: int) -> None:
    native = _NativePid1ProcessOperations()
    if os.get_inheritable(pidfd):
        _fail("control2_requester_pidfd_invalid")
    native.require_alive(pidfd)
    with native.lease_proc_root() as proc_root:
        raw = _read_at(proc_root, f"{os.getpid()}/fdinfo/{pidfd}")
    fields = [line for line in raw.splitlines() if line.startswith(b"Pid:")]
    if fields != [f"Pid:\t{expected_pid}".encode("ascii")]:
        _fail("control2_requester_pidfd_invalid")
    native.require_alive(pidfd)


@contextmanager
def _lease_control2_gateway_process(
    observer: _Pid1StartObserver,
    gateway_sender: str,
    helper: _Pid1UnitFileSpec,
    *,
    deadline_ns: int,
) -> Iterator[
    tuple[
        _Pid1ServiceObservation,
        _Pid1StartProcObservation,
        tuple[int, int],
        _Control2CallerIdentity,
        int,
    ]
]:
    """Keep the live Gateway pinned while its caller checks request authority."""
    observer._require_observation_thread()
    _pid1_now(deadline_ns)
    if (
        type(gateway_sender) is not str
        or _PID1_UNIQUE_NAME.fullmatch(gateway_sender) is None
        or type(helper) is not _Pid1UnitFileSpec
        or helper.path != _CONTROL2_GATEWAY_HELPER
        or helper.source != "release"
        or helper.mode not in (0o555, 0o755)
        or observer._process.read_enforcing() is not True
    ):
        _fail("control2_gateway_boot_invalid")
    _validate_pid1_unit_file_spec(helper)

    def binding() -> tuple[_Pid1ServiceObservation, int, int]:
        observer._check_owner(deadline_ns)
        service = observer._service(_CONTROL2_GATEWAY_UNIT, deadline_ns)
        command = observer._property(
            service.object_path, _SERVICE_INTERFACE, "ExecStart", deadline_ns
        )
        if (
            service.control_group != f"/system.slice/{_CONTROL2_GATEWAY_UNIT}"
            or type(command) is not dbus.Array
            or len(command) != 1
            or type(command[0]) is not dbus.Struct
            or len(command[0]) != 10
            or command[0][0] != helper.path
            or type(command[0][1]) is not dbus.Array
            or tuple(command[0][1]) != (helper.path,)
            or command[0][2]
        ):
            _fail("control2_gateway_boot_invalid")
        pid, uid = observer._read_unix_identity(
            gateway_sender, deadline_ns, invalid_code="control2_gateway_boot_invalid"
        )
        label = observer._read_daemon(
            "GetConnectionSELinuxSecurityContext", "ay", (gateway_sender,), deadline_ns
        )
        if (
            pid != service.main_pid
            or uid == 0
            or type(label) is not dbus.ByteArray
            or bytes(label) != _CONTROL2_GATEWAY_LABEL
        ):
            _fail("control2_gateway_boot_invalid")
        return service, pid, uid

    groups = None

    def check_proc(proc_fd: int) -> None:
        nonlocal groups
        if observer._process.read_proc_label(proc_fd) != _CONTROL2_GATEWAY_LABEL:
            _fail("control2_gateway_boot_invalid")
        observed = observer._process.read_proc_groups(proc_fd)
        if groups is not None and observed != groups:
            _fail("control2_gateway_boot_invalid")
        groups = observed

    service, pid, uid = binding()
    borrow = partial(_borrow_pid1_fd, deadline_ns, set())
    with (
        borrow(observer._process.lease_system_root()) as root_fd,
        borrow(_lease_control2_requester_pidfd(pid)) as pidfd,
    ):
        file_pin = _read_pid1_unit_file(root_fd, helper)
        process, cgroup_id = observer._checked_main_process(
            _CONTROL2_GATEWAY_UNIT,
            service,
            pidfd,
            deadline_ns,
            borrow,
            check_proc=check_proc,
        )
        if (
            groups is None
            or process.effective_uid != uid
            or process.effective_gid not in groups
            or binding() != (service, pid, uid)
            or _read_pid1_unit_file(root_fd, helper) != file_pin
        ):
            _fail("control2_gateway_boot_invalid")
        _require_control2_pidfd(pidfd, pid)
        yield (
            service,
            process,
            cgroup_id,
            _Control2CallerIdentity(
                pid,
                uid,
                groups,
                _CONTROL2_GATEWAY_LABEL,
            ),
            pidfd,
        )


def _qualify_control2_gateway_boot_permit(
    server: dbus.bus.BusConnection,
    observer: _Pid1StartObserver,
    activation: _activation_journal._V1ActivationBinding,
    gateway_sender: str,
    helper: _Pid1UnitFileSpec,
    *,
    deadline_ns: int,
) -> _Control2GatewayInvocationPermit:
    """Bind the install owner's approval to one Gateway invocation."""
    observer._require_observation_thread()
    _pid1_now(deadline_ns)
    if (
        type(activation) is not _activation_journal._V1ActivationBinding
        or activation.boot_id != _control2_boot_id()
    ):
        _fail("control2_gateway_boot_invalid")
    state = observer._host.snapshot()
    if (
        state.host_generation != activation.host_generation
        or state.reconciled is not True
        or state.admission_stopped
    ):
        _fail("control2_gateway_boot_invalid")
    with _lease_control2_gateway_process(
        observer,
        gateway_sender,
        helper,
        deadline_ns=deadline_ns,
    ) as (service, process, cgroup_id, credentials, pidfd):
        bus_id = observer._read_daemon("GetId", "s", (), deadline_ns)
        if type(bus_id) is not dbus.String:
            _fail("control2_gateway_boot_invalid")
        permit = _Control2GatewayInvocationPermit(
            release=activation.release,
            boot_id=activation.boot_id,
            admission=RootHostParticipantBinding(
                RootHostParticipant.SYSTEM_BUS_ADMISSION, state.participant_generation
            ),
            host_generation=state.host_generation,
            bus_id=str(bus_id),
            service_sender=server.get_unique_name(),
            gateway_sender=gateway_sender,
            method=activation.release.system_bus_method,
            activation_id=activation.activation_id,
            canary_principal_id=activation.principal_id,
            role="koenigin",
            helper_sha256=helper.sha256,
            unit_name=_CONTROL2_GATEWAY_UNIT,
            service=service,
            process=process,
            cgroup_id=cgroup_id,
            credentials=credentials,
            expires_at_ns=deadline_ns,
        )
        _control2_permit_deadline(permit, activation.release, deadline_ns)
        _require_control2_bus(server, observer, permit, deadline_ns)
        _require_control2_pidfd(pidfd, credentials.pid)
        _require_control2_admission(observer._host, permit)
        return permit


@contextmanager
def _lease_regular_control2_request(
    server: dbus.bus.BusConnection,
    message: MethodCallMessage,
    observer: _Pid1StartObserver,
    release: ControlReleaseSpecV2,
    helper: _Pid1UnitFileSpec,
    gateway_sender: str,
    *,
    deadline_ns: int,
) -> Iterator[tuple[QueenStartAuthorization, int, Callable[[], None]]]:
    """Borrow the verified Queen MCP process for a regular Root request."""
    root_sender = server.get_unique_name()
    if (
        GLib.MainContext.default().is_owner()
        or type(message) is not MethodCallMessage
        or message.get_type() != MESSAGE_TYPE_METHOD_CALL
        or message.get_path() != BUS_PATH
        or message.get_interface() != release.system_bus_interface
        or message.get_member() != BUS_METHOD
        or message.get_destination() != root_sender
        or message.get_sender() != gateway_sender
        or root_sender == gateway_sender
        or message.get_signature() != "ay"
        or message.get_no_reply()
        or message.get_allow_interactive_authorization()
        or message.get_serial() <= 0
    ):
        _fail("control2_requester_message_invalid")
    owner_at_start = observer._read_daemon("GetId", "s", (), deadline_ns)
    if (
        type(owner_at_start) is not dbus.String
        or _CONTROL2_BUS_ID.fullmatch(owner_at_start) is None
    ):
        _fail("control2_requester_bus_invalid")
    require_bus = partial(
        _require_control2_bus_owners,
        server,
        observer,
        deadline_ns,
        bus_id=str(owner_at_start),
        root_sender=root_sender,
        gateway_sender=gateway_sender,
    )
    require_bus()
    with _lease_control2_gateway_process(
        observer,
        gateway_sender,
        helper,
        deadline_ns=deadline_ns,
    ) as (_, _, _, gateway, gateway_fd):
        body = message.get_args_list(byte_arrays=True)
        if (
            type(body) is not list
            or len(body) != 1
            or type(body[0]) is not dbus.ByteArray
        ):
            _fail("control2_requester_message_invalid")
        raw = bytes(body[0])
        proof = decode_queen_start_authorization(raw)
        peer = proof.worker
        if peer.pid == gateway.pid:
            _fail("control2_requester_process_invalid")
        with _lease_control2_requester_pidfd(peer.pid) as worker_fd:
            _require_control2_pidfd(worker_fd, peer.pid)
            if pidfs_identity(worker_fd) != (peer.pidfs_device, peer.pidfs_inode):
                _fail("control2_requester_process_invalid")

            def revalidate() -> None:
                require_bus()
                _require_control2_pidfd(gateway_fd, gateway.pid)
                _require_control2_pidfd(worker_fd, peer.pid)

            revalidate()
            decode_queen_start_authorization(raw)
            yield proof, worker_fd, revalidate


@contextmanager
def _lease_control2_requester_pidfd(pid: int) -> Iterator[int]:
    with _NativePid1ProcessOperations().lease_pidfd(pid) as fd:
        _require_control2_pidfd(fd, pid)
        yield fd


def _qualify_control2_requester(
    permit: _Control2GatewayInvocationPermit,
    server: dbus.bus.BusConnection,
    message: MethodCallMessage,
    observer: _Pid1StartObserver,
    release: ControlReleaseSpecV2,
    *,
    deadline_ns: int,
    pidfd_owner: ExitStack | None = None,
) -> _Control2RequesterEvidence:
    """Observe the approved gateway off-dispatch. Borrow the owner's buses.

    The caller must pass the message delivered by this exact server connection.
    Qualification leaves later consumption and effect revalidation to the owner.
    """
    if (
        current_thread() is main_thread()
        or GLib.MainContext.default().is_owner()
        or type(observer) is not _Pid1StartObserver
        or observer._reference_attempted
        or type(server) not in (dbus.bus.BusConnection, dbus.SystemBus)
        or type(message) is not MethodCallMessage
    ):
        _fail("control2_requester_invalid")
    try:
        deadline_ns = _control2_permit_deadline(permit, release, deadline_ns)
        if (
            message.get_type() != MESSAGE_TYPE_METHOD_CALL
            or message.get_sender() != permit.gateway_sender
            or server.get_unique_name() != permit.service_sender
            or message.get_destination() != permit.service_sender
            or message.get_path() != BUS_PATH
            or message.get_interface() != release.system_bus_interface
            or message.get_member() != permit.method
            or message.get_signature()
            or message.get_args_list()
        ):
            _fail("control2_requester_message_invalid")

        def check_authority() -> None:
            _require_control2_admission(observer._host, permit)
            if _control2_boot_id() != permit.boot_id:
                _fail("control2_requester_boot_invalid")
            _require_control2_bus(server, observer, permit, deadline_ns)
            observer._check_owner(deadline_ns)
            _require_control2_admission(observer._host, permit)

        def check_credentials() -> int:
            pid, uid = observer._read_unix_identity(
                permit.gateway_sender,
                deadline_ns,
                invalid_code="control2_requester_credentials_invalid",
            )
            label = observer._read_daemon(
                "GetConnectionSELinuxSecurityContext",
                "ay",
                (permit.gateway_sender,),
                deadline_ns,
            )
            expected = permit.credentials
            if (
                pid != expected.pid
                or uid != expected.uid
                or type(label) is not dbus.ByteArray
                or bytes(label) != expected.security_label
                or observer._process.read_enforcing() is not True
            ):
                _fail("control2_requester_credentials_invalid")
            return pid

        def check_proc(proc_fd: int) -> None:
            if (
                observer._process.read_proc_label(proc_fd)
                != permit.credentials.security_label
                or observer._process.read_proc_groups(proc_fd)
                != permit.credentials.groups
            ):
                _fail("control2_requester_process_invalid")

        check_authority()
        pid = check_credentials()
        borrow_fd = partial(_borrow_pid1_fd, deadline_ns, set())
        owner = ExitStack() if pidfd_owner is None else nullcontext(pidfd_owner)
        with owner as leases:
            pidfd = leases.enter_context(
                borrow_fd(_lease_control2_requester_pidfd(pid))
            )
            service = observer._service(permit.unit_name, deadline_ns)
            if service != permit.service or service.started_at_ns > _pid1_now(
                deadline_ns
            ):
                _fail("control2_requester_unit_invalid")
            proc, cgroup_id = observer._checked_main_process(
                permit.unit_name,
                service,
                pidfd,
                deadline_ns,
                borrow_fd,
                check_proc=check_proc,
            )
            if proc != permit.process or cgroup_id != permit.cgroup_id:
                _fail("control2_requester_process_invalid")
            check_credentials()
            check_authority()
            _require_control2_pidfd(pidfd, pid)
        _require_control2_admission(observer._host, permit)
        if not server.get_is_connected():
            _fail("control2_requester_bus_invalid")
        observed_at = _pid1_now(deadline_ns)
        result = object.__new__(_Control2RequesterEvidence)
        object.__setattr__(result, "permit", permit)
        object.__setattr__(result, "observed_at_ns", observed_at)
        object.__setattr__(result, "_pidfd", pidfd if pidfd_owner is not None else None)
        return result
    except RootSystemBusError:
        raise
    except Exception:
        _fail("control2_requester_invalid")


def _read_approved_v1_pool_plan(
    registry: RootFleetV2RegistryStore,
    activation: _activation_journal._V1ActivationBinding,
    profile: ProfileBinding,
    *,
    deadline_ns: int,
) -> DynamicTeamleadPlan:
    """Resolve the approved v1 principal against the current protected Pool."""
    _pid1_now(deadline_ns)
    if (
        type(registry) is not RootFleetV2RegistryStore
        or type(activation) is not _activation_journal._V1ActivationBinding
        or type(profile) is not ProfileBinding
        or profile.profile_id != "GPT1"
    ):
        _fail("control2_activation_selection_mismatch")
    with registry._lease_current_snapshot() as snapshot:
        raw = registry._read_bytes()
        if (
            snapshot.generation != activation.registry_generation
            or sha256(raw).hexdigest() != activation.registry_sha256
            or _decode_pool_snapshot(raw) != snapshot
        ):
            _fail("control2_activation_selection_mismatch")
        plan = _prepare_selected_v1_plan(snapshot, activation.principal_id, profile)
        if plan.request.model not in BOOT_START_EVIDENCE_SOL_MODELS:
            _fail("control2_activation_selection_mismatch")
        registry._state._verify_held_existing_locks()
        _pid1_now(deadline_ns)
        return plan


def _prepare_selected_v1_plan(
    snapshot: FleetSnapshotV2,
    principal_id: str,
    profile: ProfileBinding,
) -> DynamicTeamleadPlan:
    principal = next(
        (
            item
            for item in snapshot.runtime_principals
            if type(item) is FleetRuntimePrincipalV2
            and item.principal_id == principal_id
        ),
        None,
    )
    if principal is None or not is_dynamic_teamlead_sol_model(principal.model):
        _fail("control2_activation_selection_mismatch")
    requested = DynamicTeamleadRequest(
        principal.principal_id,
        principal.account_id,
        snapshot.generation,
        principal.model,
        "low",
    )
    return prepare_dynamic_teamlead(snapshot, requested, profile)


class _RootAgentStartSource(Protocol):
    """The authorized Root selection and prepared Home owner.

    The attempt owns the selection lease on its cooperative I/O worker.
    """

    def lease_current_selection(
        self, *, deadline_ns: int
    ) -> AbstractContextManager[None]: ...

    def verify_current_selection(self, *, deadline_ns: int) -> None: ...

    def read_current_binding(self, *, deadline_ns: int) -> PendingStartBinding: ...

    def lease_home_parent(
        self, *, deadline_ns: int
    ) -> AbstractContextManager[tuple[int, DirectoryIdentity]]: ...


@dataclass(frozen=True, slots=True, repr=False)
class _PreparedRootWorkerSelection:
    principal: FleetDynamicWorkerPrincipalV2
    registry_generation: int
    permissions: WorkerPermissionReceipt
    profile: ProfileBinding | None
    lease_reference: LeaseBindingReferenceV1
    gemini_selection: AgentStartGeminiSelection | None = None


@contextmanager
def _lease_worker_project_receiver(
    *, deadline_ns: int
) -> Iterator[tuple[socket.socket, int]]:
    """Connect only to the project endpoint of PID1's current Native MCP service."""
    with (
        _RootAgentStartAttempt._lease_native_system_bus() as bus,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection,
    ):
        sender = bus.call_blocking(
            _DBUS_NAME,
            _DBUS_PATH,
            _DBUS_INTERFACE,
            "GetNameOwner",
            "s",
            (_SYSTEMD_NAME,),
            timeout=(deadline_ns - _pid1_now(deadline_ns)) / 1e9,
        )
        observer = _Pid1StartObserver(bus, str(sender), None, None)

        def observe_service() -> _Pid1ServiceObservation:
            observer._check_owner(deadline_ns)
            service = observer._service(_NATIVE_MCP_UNIT, deadline_ns)
            if service.control_group != f"/system.slice/{_NATIVE_MCP_UNIT}":
                _fail("root_worker_project_receiver_unverified")
            return service

        service = observe_service()
        connection.settimeout((deadline_ns - _pid1_now(deadline_ns)) / 1e9)
        connection.connect(str(ROOT_WORKER_PROJECT_SOCKET))
        connection.setblocking(False)
        options = _ConnectedSeqpacketSocketOptions(connection, observer._process)
        if not options.selinux_enforcing() or options.peer_credentials() != (
            service.main_pid,
            0,
            0,
        ):
            _fail("root_worker_project_receiver_unverified")
        _require_project_owner_peer(connection)
        with options.acquire_peer_pidfd() as pidfd:

            def revalidate() -> None:
                _require_control2_pidfd(pidfd, service.main_pid)
                if observe_service() != service:
                    _fail("root_worker_project_receiver_unverified")
                observer._check_pidfd_unit(
                    pidfd, _NATIVE_MCP_UNIT, service, deadline_ns
                )
                _require_control2_pidfd(pidfd, service.main_pid)

            revalidate()
            yield connection, pidfd
            revalidate()


@dataclass(frozen=True, slots=True, repr=False)
class _ManagedWorkerStartAuthorization(_NonTransferable):
    """Local launch authority issued from the Teamleader's current Worker grant."""

    request_id: str
    worker: GatewaySocketPeer
    selection: _PreparedRootWorkerSelection
    _coordinator: DynamicWorkerPreStartPortV1
    _start: PreStartReceiptV1
    _require_requester: Callable[[], None]

    @classmethod
    def from_grant(
        cls,
        coordinator: DynamicWorkerPreStartPortV1,
        start: PreStartReceiptV1,
        selection: _PreparedRootWorkerSelection,
        peer: GatewaySocketPeer,
        *,
        require_requester: Callable[[], None],
    ) -> _ManagedWorkerStartAuthorization:
        require_gateway_socket_peer(peer)
        if (
            type(coordinator) is not DynamicWorkerPreStartPortV1
            or type(selection) is not _PreparedRootWorkerSelection
            or not callable(require_requester)
        ):
            _fail("root_worker_project_start_unverified")
        worker = coordinator.granted_worker(start)
        if (
            worker != selection.principal
            or worker.lease_binding_reference != selection.lease_reference
        ):
            _fail("root_worker_project_start_unverified")
        if start._attempt.project_permissions != selection.permissions:
            _fail("root_worker_project_start_unverified")
        request_id = sha256(worker.ticket_id.encode("utf-8")).hexdigest()[:32]
        return cls(request_id, peer, selection, coordinator, start, require_requester)

    def require_current(self, *, running: bool = False) -> None:
        self._require_requester()
        try:
            worker = self._coordinator.granted_worker(self._start, running=running)
        except DynamicWorkerCoordinatorDenied as exc:
            raise RootSystemBusError("root_worker_project_start_unverified") from exc
        if (
            worker != self.selection.principal
            or self._start._attempt.project_permissions != self.selection.permissions
        ):
            _fail("root_worker_project_start_unverified")

    def handoff_project(
        self,
        lease: UseLease,
        owner_pidfd: int,
        permission_bytes: bytes,
        *,
        binding: PendingStartBinding,
        host: FleetRootRuntimeHost,
        runner_units: RootHostParticipantBinding,
        runtime_fd: int,
        deadline_ns: int,
    ) -> tuple[
        _Pid1UnitViewAttestation, tuple[DirectoryIdentity, NativeWorkerWorkspace]
    ]:
        """Return the privileged preparation bound to the current local start grant."""
        self.require_current()
        if (
            type(lease) is not UseLease
            or type(binding) is not PendingStartBinding
            or lease.principal_id != self.selection.principal.principal_id
            or binding.logical_principal_id != lease.principal_id
            or binding.snapshot_generation != self.selection.registry_generation
            or lease.assignment_id != self._start._attempt.ticket.work_package_id
            or lease.runtime_process is not None
            or lease.runtime_scope is not None
            or type(permission_bytes) is not bytes
            or len(permission_bytes) != self.selection.permissions.size
            or sha256(permission_bytes).hexdigest() != self.selection.permissions.sha256
        ):
            _fail("root_worker_project_start_unverified")
        from the_hive.fleet_v1_boot_owner import _encode_worker_project_home
        from the_hive.fleet_worker_project_permissions import (
            _decode_worker_permission_plan,
        )

        home = _encode_worker_project_home(binding, self._start._attempt.home_receipt)
        # Reauthorization uses the same Native owner, which handles one connection at a time.
        self.require_current()
        with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
            connection,
            receiver_pidfd,
        ):
            send_worker_project_handoff(
                connection,
                lease,
                owner_pidfd,
                receiver_pidfd,
                home,
                permission_bytes,
                deadline_ns=deadline_ns,
            )
            raw = receive_worker_project_prepared(
                connection, receiver_pidfd, deadline_ns=deadline_ns
            )
        self.require_current()
        view, project = _bind_worker_project_prepared(
            raw, lease, binding, host, runner_units
        )
        mcs_pair = binding.identity.mcs_pair
        plan = _decode_worker_permission_plan(permission_bytes, lease, mcs_pair)
        with lease_worker_project_mount(runtime_fd, mcs_pair, project) as descriptor:
            workspace = NativeWorkerWorkspace.from_project_view(
                lease, plan, mcs_pair, descriptor
            )
        self.require_current()
        return view, (project, workspace)

    def bind_project_runtime(
        self,
        lease: UseLease,
        session: _RootManagedAgentSession,
        *,
        binding: PendingStartBinding,
        executor_listener: socket.socket,
        deadline_ns: int,
    ) -> UseLease:
        from the_hive.fleet_v1_boot_owner import (
            encode_worker_runtime_order,
            _encode_worker_project_home,
        )
        from the_hive.native_worker_project_owner import _decode_lease

        self.require_current()
        if (
            type(lease) is not UseLease
            or type(session) is not _RootManagedAgentSession
            or lease.principal_id != self.selection.principal.principal_id
            or lease.assignment_id != self._start._attempt.ticket.work_package_id
            or session.worker_permissions != self.selection.permissions
            or session.worker_project_identity
            != (lease.binding.device, lease.binding.inode)
            or session.process.unit_name
            != agent_unit_name_for_mcs(binding.identity.mcs_pair)
        ):
            _fail("root_worker_runtime_unverified")
        _require_control2_pidfd(session.pidfd, session.process.main_process.pid)
        observed = WorkerRuntimeUse(
            WorkerProjectHandoff.from_lease(lease),
            session.process,
            pidfs_identity(session.pidfd),
        )
        order = encode_worker_runtime_order(
            observed,
            _encode_worker_project_home(binding, self._start._attempt.home_receipt),
        )
        with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
            connection,
            owner_pidfd,
        ):
            send_worker_owner_request(
                connection,
                owner_pidfd,
                WORKER_BIND_EXECUTOR_FRAME,
                order,
                deadline_ns=deadline_ns,
            )
            send_worker_executor_listener(
                connection, owner_pidfd, executor_listener, deadline_ns=deadline_ns
            )
            raw = receive_worker_authorization(
                connection, owner_pidfd, deadline_ns=deadline_ns
            )
        self.require_current()
        _require_control2_pidfd(session.pidfd, session.process.main_process.pid)
        use = _decode_lease(raw, bound=True)
        if (
            type(use.runtime_scope) is not WorkerServiceScopeIdentity
            or (use.runtime_scope.worker_uid, use.runtime_scope.worker_gid)
            != (session.process.agent_uid, session.process.agent_gid)
            or use.revision <= lease.revision
            or use.fence <= lease.fence
            or replace(
                use,
                runtime_scope=None,
                runtime_process=None,
                revision=lease.revision,
                fence=lease.fence,
            )
            != lease
        ):
            _fail("root_worker_runtime_unverified")
        return use

    def finish_project_runtime(
        self,
        prepared: UseLease,
        bound: UseLease,
        *,
        binding: PendingStartBinding,
        recover_quarantined: bool = False,
    ) -> WorkerUseCompletion:
        from the_hive.fleet_v1_boot_owner import encode_worker_return_order
        from the_hive.native_worker_project_owner import WorkerProjectReturn

        attempt = self._start._attempt

        def require_return_ticket() -> None:
            ticket = attempt.ticket
            can_return = (
                worker_quarantine_has_a3_journal(
                    ticket, self._coordinator.state_port.read().failure_journals
                )
                if recover_quarantined
                else ticket.phase
                in (SpawnPhase.RUNNING, SpawnPhase.DRAINING, SpawnPhase.CHECKPOINTED)
            )
            if (
                not can_return
                or self._coordinator.ledger.read(ticket.request_id) is not ticket
                or bound.principal_id != self.selection.principal.principal_id
                or bound.assignment_id != ticket.work_package_id
            ):
                _fail("root_worker_completion_receipt_unverified")

        require_return_ticket()
        request = WorkerProjectReturn(
            prepared, bound, self.selection.permissions, binding.identity.mcs_pair
        )
        deadline_ns = monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS
        with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
            connection,
            owner_pidfd,
        ):
            send_worker_owner_request(
                connection,
                owner_pidfd,
                WORKER_RETURN_PROJECT_FRAME,
                encode_worker_return_order(binding.release, request),
                deadline_ns=deadline_ns,
            )
            result = receive_worker_authorization(
                connection, owner_pidfd, deadline_ns=deadline_ns
            )
        require_return_ticket()
        if result != request.completion():
            _fail("root_worker_completion_receipt_unverified")
        return WorkerUseCompletion._issue(bound)


class _RootRegistryAgentStartSource(_NonTransferable):
    """Borrow the preparation and pin its Pool selection on the attempt worker.

    The privileged caller retains its exclusive prepared parent lease until
    the attempt joins. The shared Registry lease blocks its cooperating CAS
    writer until the worker finishes the job, claim and prepared Home cleanup.
    """

    def __init__(
        self,
        registry: RootFleetV2RegistryStore,
        selection: DynamicTeamleadRequest | _PreparedRootWorkerSelection,
        profile: ProfileBinding | None,
        binding: PendingStartBinding,
        parent_fd: int,
        parent_identity: DirectoryIdentity,
        *,
        runner_view: _Pid1UnitViewAttestation | None = None,
        allow_sol_revision: bool = False,
        teamlead_slot: ManagedTeamleadSlot | None = None,
        teamlead_auth: _StagedV1CanaryAuth | None = None,
        teamlead_enrollment: ManagedTeamleadEnrollment | None = None,
    ) -> None:
        if type(registry) is not RootFleetV2RegistryStore:
            _fail("root_agent_start_selection_invalid")
        if teamlead_slot is not None and (
            type(teamlead_slot) is not ManagedTeamleadSlot
            or type(selection) is not DynamicTeamleadRequest
            or type(profile) is not ProfileBinding
            or type(binding) is not PendingStartBinding
            or type(binding.identity) is not BrokerIdentity
            or teamlead_slot.principal_id != selection.agent_id
            or teamlead_slot.principal_id != binding.logical_principal_id
            or teamlead_slot.profile_id != profile.profile_id
            or teamlead_slot.mcs_pair != binding.identity.mcs_pair
        ):
            _fail("root_agent_start_selection_invalid")
        if teamlead_auth is not None and (
            teamlead_slot is None
            or type(teamlead_auth) is not _StagedV1CanaryAuth
            or type(teamlead_enrollment) is not ManagedTeamleadEnrollment
            or teamlead_enrollment.slot != teamlead_slot
            or teamlead_enrollment.account_id != selection.account_id
            or teamlead_enrollment.usage_account_id != profile.metered_account_id
            or teamlead_auth.home != binding.home
            or teamlead_auth.mcs_pair != teamlead_slot.mcs_pair
            or teamlead_auth.profile.profile_id != profile.profile_id
            or teamlead_auth.account_sha256
            != teamlead_enrollment.backend_account_sha256
        ):
            _fail("root_agent_start_selection_invalid")
        self._registry = registry
        self._selection = selection
        self._profile = profile
        self._binding = binding
        self._parent_fd = parent_fd
        self._parent_identity = parent_identity
        self._runner_view = runner_view
        self._allow_sol_revision = allow_sol_revision
        self._teamlead_slot = teamlead_slot
        self._teamlead_auth = teamlead_auth
        self._use_lock = Lock()
        self._used = False
        self._owner: tuple[int, Thread] | None = None
        self._registry_bytes: bytes | None = None

    def lease_current_selection(self, *, deadline_ns: int) -> _ExistingReadContext:
        return _ExistingReadContext(self._current_selection(deadline_ns))

    def require_plan_binding(
        self, plan: DynamicTeamleadPlan
    ) -> AgentStartCodexSelection:
        binding = self._binding
        selection = AgentStartCodexSelection(plan.request.model, plan.request.reasoning)
        if (
            self._selection != plan.request
            or self._profile != plan.profile_binding
            or type(binding) is not PendingStartBinding
            or type(binding.identity) is not BrokerIdentity
            or type(binding.snapshot_generation) is not int
            or binding.snapshot_generation != plan.request.registry_generation
            or type(binding.logical_principal_id) is not str
            or binding.logical_principal_id != plan.principal.principal_id
            or type(binding.identity.agent_id) is not str
            or binding.identity.agent_id != plan.principal.principal_id
            or validate_agent_start_codex_selection(binding.codex_selection)
            != selection
        ):
            _fail("root_agent_start_selection_invalid")
        return selection

    def require_worker_selection(
        self,
        snapshot: FleetSnapshotV2,
    ) -> AgentStartCodexSelection | AgentStartGeminiSelection:
        expected = self._selection
        binding = self._binding
        if type(expected) is not _PreparedRootWorkerSelection:
            raise RootSystemBusError("root_worker_project_start_unverified")
        try:
            worker = require_worker_project_start(
                snapshot,
                self._registry._state._read_private_bytes_locked(
                    _LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES
                ),
                binding.logical_principal_id,
                expected.permissions,
            )
        except (OSError, ValueError, RecursionError):
            raise RootSystemBusError("root_worker_project_start_unverified") from None
        if (
            worker != expected.principal
            or self._profile != expected.profile
            or worker.lease_binding_reference != expected.lease_reference
            or snapshot.generation != expected.registry_generation
            or binding.snapshot_generation != snapshot.generation
            or binding.identity.agent_id != worker.principal_id
        ):
            _fail("root_worker_project_start_unverified")
        gemini = expected.gemini_selection
        if gemini is not None:
            from the_hive.fleet_worker_credential_enrollment import (
                _read_gemini_enrollments_locked,
            )

            validate_agent_start_gemini_selection(
                gemini, principal_id=worker.principal_id
            )
            account = next(
                (
                    row
                    for row in snapshot.accounts
                    if row.account_id == gemini.account_id
                ),
                None,
            )
            _, enrolled = _read_gemini_enrollments_locked(self._registry)
            if (
                expected.profile is not None
                or binding.codex_selection is not None
                or binding.gemini_selection != gemini
                or (worker.model, worker.reasoning) != (gemini.model, gemini.reasoning)
                or account is None
                or account.enabled is not True
                or account.provider is not Provider.GEMINI_API
                or account.auth_kind is not AuthKind.API_KEY
                or account.secret_state is not SecretState.CONFIGURED
                or enrolled.get(gemini.account_id) != gemini.credential_binding_id
            ):
                _fail("root_worker_project_start_unverified")
            return gemini
        selection = AgentStartCodexSelection(worker.model, worker.reasoning)
        if (
            type(expected.profile) is not ProfileBinding
            or getattr(binding, "gemini_selection", None) is not None
            or validate_agent_start_codex_selection(
                binding.codex_selection,
                principal_id=worker.principal_id,
            )
            != selection
        ):
            _fail("root_worker_project_start_unverified")
        return selection

    def allows_openai_relay(
        self,
        principal_id: str,
        permissions: WorkerPermissionReceipt | None,
    ) -> bool:
        if permissions is None:
            if self._teamlead_slot is None:
                return (
                    type(self._profile) is ProfileBinding
                    and self._profile.profile_id == "GPT1"
                )
            return self._teamlead_slot.principal_id == principal_id
        selection = self._selection
        return (
            type(selection) is _PreparedRootWorkerSelection
            and selection.gemini_selection is None
            and selection.permissions == permissions
            and selection.principal.principal_id == principal_id
            and selection.principal.lease_binding_reference == selection.lease_reference
            and selection.profile == self._profile
        )

    def allows_gemini_worker_relay(
        self,
        binding: PendingStartBinding,
        permissions: WorkerPermissionReceipt,
    ) -> bool:
        selection = self._selection
        return (
            type(selection) is _PreparedRootWorkerSelection
            and selection.gemini_selection is not None
            and binding.gemini_selection == selection.gemini_selection
            and binding.codex_selection is None
            and selection.profile is None
            and self._profile is None
            and self._teamlead_slot is None
            and selection.permissions == permissions
            and selection.principal.principal_id == binding.logical_principal_id
            and selection.principal.lease_binding_reference == selection.lease_reference
        )

    def require_prepared_home(self, *, deadline_ns: int) -> None:
        """Check the held Home reservation with directory metadata alone."""
        _pid1_now(deadline_ns)
        _require_root_prepared_home(
            self._parent_fd, self._parent_identity, self._binding
        )
        _pid1_now(deadline_ns)

    def idle_runner(self, host: FleetRootRuntimeHost, *, deadline_ns: int) -> bool:
        """Check the released Systemd unit before requesting model evidence."""
        binding, view = self._binding, self._runner_view
        unit = agent_unit_name_for_mcs(binding.identity.mcs_pair)
        if (
            type(view) is not _Pid1UnitViewAttestation
            or view.release is not binding.release
            or view.profile.unit_name != unit
        ):
            _fail("pid1_unit_view_invalid")
        with _RootAgentStartAttempt._lease_native_system_bus() as bus:
            owner = bus.call_blocking(
                _DBUS_NAME,
                _DBUS_PATH,
                _DBUS_INTERFACE,
                "GetNameOwner",
                "s",
                (_SYSTEMD_NAME,),
                timeout=(deadline_ns - _pid1_now(deadline_ns)) / 1e9,
            )
            observer = _Pid1StartObserver(
                bus,
                str(owner),
                host,
                view.runner_units,
                pid1_unit_view=view,
            )
            observer._check_owner(deadline_ns)
            observer.qualify_unit_release_pin(
                None,
                binding.release,
                view.profile,
                binding.identity.mcs_pair,
                deadline_ns=deadline_ns,
            )
            state = _Pid1BootManager(observer).unit_state(
                OpenAICanaryInstalledUnit(
                    unit,
                    view.profile.fragment.path,
                    tuple(item.path for item in view.profile.drop_ins),
                ),
                deadline_ns,
            )
            return (state.active, state.substate) in {
                ("inactive", "dead"),
                ("failed", "failed"),
            } and not state.job_present

    @contextmanager
    def _current_selection(self, deadline_ns: int) -> Iterator[None]:
        thread = current_thread()
        if thread is main_thread() or GLib.MainContext.default().is_owner():
            _fail("root_agent_start_selection_owner_invalid")
        _pid1_now(deadline_ns)
        with self._use_lock:
            if self._used:
                _fail("root_agent_start_selection_already_used")
            self._used = True
        with self._registry._lease_current_snapshot() as snapshot:
            if type(self._selection) is _PreparedRootWorkerSelection:
                selection = self.require_worker_selection(snapshot)
            else:
                plan = prepare_dynamic_teamlead(
                    snapshot,
                    self._selection,
                    self._profile,
                    allow_sol_revision=self._allow_sol_revision,
                )
                selection = self.require_plan_binding(plan)
            raw = self._registry._read_bytes()
            if _decode_pool_snapshot(raw) != snapshot:
                _fail("root_agent_start_selection_changed")
            _pid1_now(deadline_ns)
            self._binding = replace(
                self._binding,
                codex_selection=selection
                if type(selection) is AgentStartCodexSelection
                else None,
                gemini_selection=selection
                if type(selection) is AgentStartGeminiSelection
                else None,
            )
            self._owner = (os.getpid(), thread)
            self._registry_bytes = raw
            try:
                yield
            finally:
                self._registry_bytes = None
                self._owner = None

    def _require_owner(self, deadline_ns: int) -> None:
        _pid1_now(deadline_ns)
        if self._owner != (os.getpid(), current_thread()):
            _fail("root_agent_start_selection_owner_invalid")

    def verify_current_selection(self, *, deadline_ns: int) -> None:
        self._require_owner(deadline_ns)
        if self._registry._read_bytes() != self._registry_bytes:
            _fail("root_agent_start_selection_changed")
        self._registry._state._verify_held_existing_locks()
        _pid1_now(deadline_ns)

    def read_current_binding(self, *, deadline_ns: int) -> PendingStartBinding:
        self.verify_current_selection(deadline_ns=deadline_ns)
        return self._binding

    @contextmanager
    def lease_home_parent(
        self, *, deadline_ns: int
    ) -> Iterator[tuple[int, DirectoryIdentity]]:
        self._require_owner(deadline_ns)
        yield self._parent_fd, self._parent_identity


class _RootAgentStartResources(_NonTransferable):
    """Caller lease for the two exclusive buses until worker adoption."""

    def __init__(
        self,
        observer: _Pid1StartObserver,
        job_bus: dbus.bus.BusConnection,
    ) -> None:
        if (
            type(observer) is not _Pid1StartObserver
            or observer._reference_attempted
            or type(job_bus) not in (dbus.bus.BusConnection, dbus.SystemBus)
            or observer._connection is job_bus
        ):
            _fail("root_agent_start_resources_invalid")
        self.observer = observer
        self.job_bus = job_bus
        self._lock = Lock()
        self._entered = False
        self._available = False

    def __enter__(self) -> _RootAgentStartResources:
        with self._lock:
            if self._entered:
                _fail("root_agent_start_resources_already_used")
            self._entered = True
            self._available = True
        return self

    def _take(self) -> bool:
        with self._lock:
            if not self._available:
                return False
            self._available = False
            return True

    def __exit__(self, _kind, _error, _traceback) -> None:
        if self._take():
            with ExitStack() as cleanup:
                cleanup.callback(self.observer._connection.close)
                cleanup.callback(self.job_bus.close)


@dataclass(frozen=True, slots=True, repr=False)
class _RootV1StdioHandoff:
    directory: DirectoryIdentity
    group_id: int
    logical_principal_id: str
    openai_relay: OpenAICanaryRelayBinding | None = None
    native_executable_mode: int | None = None
    staged_auth_sha256: str | None = None
    review_assignment: PreparedRootReviewAssignment | None = None
    worker_project: tuple[DirectoryIdentity, NativeWorkerWorkspace] | None = None
    worker_permissions: WorkerPermissionReceipt | None = None
    worker_relay_deadline_ns: int | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _RootNativeCanaryProof:
    native: NativeCodexCanaryProof
    invocation_id: str
    turn_invocation_id: str | None = None


@dataclass(frozen=True, slots=True)
class _RootManagedGeminiWorker:
    selection: AgentStartGeminiSelection


def _collect_managed_gemini_worker(
    session: _RootManagedAgentSession,
    worker: FleetDynamicWorkerPrincipalV2,
    order: TeamleadWorkerOrder,
    objective: str,
    cancelled: Event,
    *,
    registry: RootFleetV2RegistryStore,
    release: ControlReleaseSpecV2,
    deadline_ns: int,
    authorize: Callable[[], AbstractContextManager[None]],
) -> None:
    from the_hive.fleet_gemini_worker_evidence import (
        GeminiWorkerCredentialOrder,
        root_gemini_quota_service,
    )
    from the_hive.fleet_gemini_worker_stream import GeminiWorkerStreamClient
    from the_hive.fleet_service import FleetSecretError, GeminiRequestReservation

    use = session.worker_use
    if (
        not isinstance(session.thread, _RootManagedGeminiWorker)
        or type(use) is not UseLease
    ):
        raise NativeCodexReadbackError("native_gemini_worker_scope_unconfirmed")
    selection = session.thread.selection
    post = session.process

    def deny_direct_key_read(_account: str) -> bytes:
        raise FleetSecretError("gemini_credential_unverified")

    def read_reserved_credential(reservation: GeminiRequestReservation) -> str:
        credential_order = GeminiWorkerCredentialOrder(
            release,
            worker.principal_id,
            worker.ticket_id,
            selection,
            reservation.reservation_id,
            reservation.expires_at_utc,
        )
        with authorize():
            with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
                connection,
                owner_pidfd,
            ):
                send_worker_owner_request(
                    connection,
                    owner_pidfd,
                    WORKER_GEMINI_CREDENTIAL_FRAME,
                    credential_order.encode(),
                    deadline_ns=deadline_ns,
                )
                raw = receive_worker_authorization(
                    connection, owner_pidfd, deadline_ns=deadline_ns
                )
        if not 1 <= len(raw) <= MAX_FLEET_SECRET_BYTES or not all(
            32 < byte < 127 for byte in raw
        ):
            raise FleetSecretError("gemini_credential_unverified")
        with authorize():
            return raw.decode("ascii")

    def wait_for_capacity(seconds: int) -> None:
        if monotonic_ns() + seconds * 1_000_000_000 >= deadline_ns or cancelled.wait(
            seconds
        ):
            raise NativeCodexReadbackError(
                "native_gemini_worker_capacity_window_expired"
            )
        with authorize():
            _pid1_now(deadline_ns)

    try:
        client = GeminiWorkerStreamClient(
            session.stream,
            (post.main_process.pid, post.agent_uid, post.agent_gid),
            selection,
            agent_pidfd=session.pidfd,
            deadline_ns=deadline_ns,
            cancelled=cancelled,
            authorize=authorize,
        )
        quota = root_gemini_quota_service(
            registry,
            selection,
            read_legacy_key=deny_direct_key_read,
            running_worker=(worker.principal_id, worker.ticket_id),
        )
        with authorize():
            _pid1_now(deadline_ns)
        answer = quota.run_gemini_pool_turn(
            objective,
            account_id=selection.account_id,
            model=selection.model,
            credential_binding_id=selection.credential_binding_id,
            files=client,
            wait_for_capacity=wait_for_capacity,
            timeout_seconds=120,
            read_reserved_credential=read_reserved_credential,
        )
        invocation = UUID(post.invocation_id)
        with authorize():
            registry.retain_worker_answer(
                worker,
                use,
                WorkerTerminalAnswer(
                    str(invocation), f"gemini-{invocation.hex}", answer
                ),
                order=order,
            )
        client.finish()
    except NativeCodexReadbackError:
        raise
    except (ValueError, RootSystemBusError, OSError):
        raise NativeCodexReadbackError(
            "native_gemini_worker_turn_unconfirmed"
        ) from None


@dataclass(slots=True, repr=False, eq=False)
class _RootManagedAgentSession(_NonTransferable):
    """The authenticated native transport and process pin after start cleanup."""

    thread: NativeCodexManagedThread | _RootManagedGeminiWorker
    process: Pid1PostStart
    stream: socket.socket
    pidfd: int
    _resources: ExitStack
    _launch_resources: ExitStack = dataclass_field(default_factory=ExitStack)
    verify_review_view: Callable[[], None] | None = None
    retire_review_view: Callable[[], None] | None = None
    review_claimed: bool = False
    review_input: str | None = dataclass_field(default=None, repr=False)
    collect_review: Callable[[Event], None] | None = None
    collect_worker: Callable[[Event], None] | None = None
    submit_worker_task: Callable[[], None] | None = None
    stop_failed_worker: Callable[[Pid1PostStart], None] | None = None
    confirm_worker_exit: Callable[[], None] | None = None
    worker_cgroup_fd: int | None = None
    observe_worker_family_end: Callable[[int], bool] | None = None
    worker_project_identity: tuple[int, int] | None = None
    worker_permissions: WorkerPermissionReceipt | None = None
    worker_use: UseLease | None = None
    finish_worker_project: Callable[[], WorkerUseCompletion] | None = None
    teamlead_identity: BrokerIdentity | None = None
    teamlead_scope: tuple[str, str] | None = None
    delivery_fd: int | None = None
    pending_delivery: _TeamleadDelivery | None = None
    delivery_receipts: dict[tuple[str, bool], Future[bool]] = dataclass_field(
        default_factory=dict
    )
    delivery_available: bool = True
    _adopted: bool = False

    def retain_launch_resources(self, resources: ExitStack) -> None:
        """Take the installed owner's running-unit and network leases."""
        self._launch_resources.callback(resources.pop_all().close)

    def abort_worker(self) -> None:
        if self.stop_failed_worker is None:
            return
        try:
            self.stream.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.stop_failed_worker(self.process)

    def close(self) -> None:
        try:
            self._resources.close()
            if self.review_claimed and self.retire_review_view is not None:
                self.retire_review_view()
                self.review_claimed = False
        finally:
            self._launch_resources.close()


@dataclass(frozen=True, slots=True)
class _RegularPoolStarted:
    thread_id: str


def _require_worker_family_exit(session: _RootManagedAgentSession, stop: int) -> None:
    group = session.worker_cgroup_fd
    post = session.process
    observe = session.observe_worker_family_end
    if not _pid1_fd_valid(group) or observe is None:
        raise RootSystemBusError("root_agent_managed_cleanup_unconfirmed")
    current = os.fstat(group)
    if (current.st_dev, current.st_ino) != (post.cgroup_dev, post.cgroup_ino):
        raise RootSystemBusError("root_agent_managed_cleanup_unconfirmed")
    control_group = Path("/sys/fs/cgroup/system.slice") / post.unit_name
    poller = select.poll()
    poller.register(stop, select.POLLIN)
    while not poller.poll(0):
        if observe(monotonic_ns() + 5_000_000_000) is True:
            try:
                found = control_group.lstat()
            except FileNotFoundError:
                return
            if (found.st_dev, found.st_ino) == (post.cgroup_dev, post.cgroup_ino):
                return
            break
        if poller.poll(250):
            break
    raise RootSystemBusError("root_agent_managed_cleanup_unconfirmed")


@dataclass(frozen=True, slots=True, repr=False)
class _AcceptedWorkerOrder:
    order: TeamleadWorkerOrder
    runtime_teamlead_id: str
    peer: GatewaySocketPeer
    pidfd: int
    owner: _RootManagedPoolSessions
    deadline_ns: int | None = None
    read_answer: bool = False

    def retain_origin(self, lifetime: ExitStack) -> _AcceptedWorkerOrder:
        pidfd = os.dup(self.pidfd)
        lifetime.callback(os.close, pidfd)
        return replace(self, pidfd=pidfd)


@dataclass(frozen=True, slots=True, repr=False)
class _TeamleadDelivery:
    order: TeamleadWorkerOrder
    teamlead_id: str
    deadline_ns: int
    require_current: Callable[[], None]
    accepted: Future[bool]
    answer_available: Callable[[TeamleadWorkerOrder, str], bool] | None = None


class _RootManagedPoolSessions:
    """Keep the Root reservation through process exit or broker shutdown."""

    def __init__(self, host: FleetRootRuntimeHost) -> None:
        self._host = host
        self._lock = Lock()
        self._reservations: dict[str, object] = {}
        self._watchers: dict[str, tuple[Thread, _RootManagedAgentSession]] = {}
        self._closing = False
        self._cancel_reviews = Event()
        self._stop = os.eventfd(0, os.EFD_CLOEXEC | os.EFD_NONBLOCK)

    def claim(self, account_id: str) -> object | None:
        """Reserve one account before any Home preparation or model request."""
        with self._lock:
            if (
                self._closing
                or account_id in self._reservations
                or account_id in self._watchers
            ):
                return None
            reservation = object()
            self._reservations[account_id] = reservation
            return reservation

    def release(self, account_id: str, reservation: object) -> bool:
        with self._lock:
            if (
                account_id in self._reservations
                and self._reservations[account_id] is reservation
            ):
                del self._reservations[account_id]
                return True
            return False

    def holds_reservation(self, account_id: str, reservation: object) -> bool:
        with self._lock:
            return (
                not self._closing and self._reservations.get(account_id) is reservation
            )

    def worker_account_available(self, account_id: str) -> bool:
        with self._lock:
            return (
                not self._closing
                and account_id not in self._reservations
                and account_id not in self._watchers
            )

    def free_worker_profiles(
        self,
        profiles: tuple[tuple[str, ProfileBinding], ...],
    ) -> tuple[tuple[str, ProfileBinding], ...]:
        with self._lock:
            if self._closing:
                return ()
            return tuple(
                (account_id, profile)
                for account_id, profile in profiles
                if account_id not in self._reservations
                and account_id not in self._watchers
            )

    @contextmanager
    def lease_worker_order(
        self,
        connection: socket.socket,
        teamlead_id: str | None,
        *,
        deadline_ns: int,
    ) -> Iterator[_AcceptedWorkerOrder]:
        """Receive one order from the original kernel peer and hold it through launch."""
        with ExitStack() as held:
            try:
                options = _ConnectedSeqpacketSocketOptions(
                    connection, _NativePid1ProcessOperations()
                )
                if (
                    options.socket_family() != socket.AF_UNIX
                    or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                    != socket.SOCK_SEQPACKET
                    or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
                    or not options.selinux_enforcing()
                ):
                    _fail("root_worker_requester_unverified")
                credentials = options.peer_credentials()
                pidfd = held.enter_context(options.acquire_peer_pidfd())
                peer = GatewaySocketPeer(*credentials, *pidfs_identity(pidfd))

                if teamlead_id is None:
                    teamlead_id = self._identify_worker_order_teamlead(peer, pidfd)
                self.require_teamlead_origin(teamlead_id, peer, pidfd)
                payload = _receive_gateway_peer_packet(
                    connection,
                    peer,
                    pidfd,
                    deadline_ns,
                    limit=WORKER_ORDER_PACKET_MAX_BYTES,
                )
                self.require_teamlead_origin(teamlead_id, peer, pidfd)
                order, request_deadline, read_answer = read_worker_order_request(
                    payload,
                    now_ns=monotonic_ns(),
                    maximum_deadline_ns=deadline_ns,
                )
                if WORKER_ORDER_REQUEST_ID.fullmatch(order.request_id) is None:
                    _fail("root_worker_requester_unverified")
            except (OSError, ValueError) as exc:
                raise RootSystemBusError("root_worker_requester_unverified") from exc
            yield _AcceptedWorkerOrder(
                order,
                teamlead_id,
                peer,
                pidfd,
                self,
                request_deadline,
                read_answer,
            )

    def _identify_worker_order_teamlead(
        self, peer: GatewaySocketPeer, pidfd: int
    ) -> str:
        """Find the adopted Teamleiterin from kernel identity before reading the order."""
        require_gateway_socket_peer(peer)
        _require_control2_pidfd(pidfd, peer.pid)
        process = _NativePid1ProcessOperations()
        with (
            process.lease_proc_root() as proc_root,
            process.lease_proc_pid(proc_root, peer.pid) as proc,
        ):
            origin = process.read_pid1_start_proc(proc)
        with self._lock:
            matches = [
                identity.agent_id
                for _, session in self._watchers.values()
                if (identity := session.teamlead_identity) is not None
                and session.teamlead_scope is not None
                and (session.process.agent_uid, session.process.agent_gid)
                == (peer.uid, peer.gid)
                and origin.cgroup_path == f"/system.slice/{session.process.unit_name}"
            ]
            if self._closing or len(matches) != 1:
                _fail("root_worker_requester_unverified")
        return matches[0]

    def require_teamlead_origin(
        self, teamlead_id: str, peer: GatewaySocketPeer, pidfd: int
    ) -> tuple[str, str] | None:
        """Bind the origin of a Worker order to the live Teamleader's native unit."""
        require_gateway_socket_peer(peer)
        with self._lock:
            matches = [
                (account_id, watcher, session, identity)
                for account_id, (watcher, session) in self._watchers.items()
                if (identity := session.teamlead_identity) is not None
                and identity.agent_id == teamlead_id
            ]
            if self._closing or len(matches) != 1:
                _fail("root_worker_requester_unverified")
        account_id, watcher, session, identity = matches[0]
        post = session.process
        group_path = f"/system.slice/{post.unit_name}"
        agent_label = (
            f"system_u:system_r:the_hive_agent_t:s0:{identity.mcs_pair}".encode("ascii")
        )
        _require_control2_pidfd(pidfd, peer.pid)
        _require_control2_pidfd(session.pidfd, post.main_process.pid)
        process = _NativePid1ProcessOperations()
        with (
            process.lease_proc_root() as proc_root,
            process.lease_proc_pid(proc_root, peer.pid) as proc,
            process.lease_cgroup_root() as cgroup_root,
            process.lease_cgroup(cgroup_root, group_path) as cgroup,
        ):
            origin = process.read_pid1_start_proc(proc)
            if (
                post.unit_name != agent_unit_name_for_mcs(identity.mcs_pair)
                or pidfs_identity(pidfd) != (peer.pidfs_device, peer.pidfs_inode)
                or (origin.effective_uid, origin.effective_gid) != (peer.uid, peer.gid)
                or (peer.uid, peer.gid) != (post.agent_uid, post.agent_gid)
                or origin.cgroup_path != group_path
                or process.cgroup_identity(cgroup) != (post.cgroup_dev, post.cgroup_ino)
                or process.read_proc_label(proc) != agent_label
                or process.read_pid1_start_proc(proc) != origin
            ):
                _fail("root_worker_requester_unverified")
            _require_control2_pidfd(pidfd, peer.pid)
            _require_control2_pidfd(session.pidfd, post.main_process.pid)
        with self._lock:
            if self._closing or self._watchers.get(account_id) != (watcher, session):
                _fail("root_worker_requester_unverified")
            return session.teamlead_scope

    def read_worker_assignment(
        self,
        request: _AcceptedWorkerOrder,
        *,
        deadline_ns: int,
        profile_ids: tuple[str, ...] = (),
    ) -> WorkerAssignmentAuthorization:
        return self._read_worker_assignment(
            partial(self._worker_assignment_query, request),
            deadline_ns=deadline_ns,
            profile_ids=profile_ids,
        )

    def _read_worker_assignment(
        self,
        current_scope: Callable[[], WorkerAssignmentQuery],
        *,
        deadline_ns: int,
        profile_ids: tuple[str, ...] = (),
    ) -> WorkerAssignmentAuthorization:
        scope = current_scope()
        query = replace(scope, profile_ids=profile_ids)
        with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
            connection,
            owner_pidfd,
        ):
            send_worker_owner_request(
                connection,
                owner_pidfd,
                WORKER_AUTHORIZATION_FRAME,
                query.encode(),
                deadline_ns=deadline_ns,
            )
            raw = receive_worker_authorization(
                connection, owner_pidfd, deadline_ns=deadline_ns
            )
        if current_scope() != scope:
            _fail("root_worker_requester_unverified")
        return WorkerAssignmentAuthorization.decode(raw, query)

    def _worker_assignment_query(
        self, request: _AcceptedWorkerOrder
    ) -> WorkerAssignmentQuery:
        if type(request) is not _AcceptedWorkerOrder or request.owner is not self:
            _fail("root_worker_requester_unverified")
        return self._verified_worker_assignment_scope(
            request.runtime_teamlead_id,
            request.order,
            request.peer,
            request.pidfd,
        )

    def _verified_worker_assignment_scope(
        self,
        source_id: str,
        order: TeamleadWorkerOrder,
        peer: GatewaySocketPeer,
        pidfd: int,
    ) -> WorkerAssignmentQuery:
        scope = self.require_teamlead_origin(source_id, peer, pidfd)
        if scope is None or scope[0] != order.repo_id:
            _fail("root_worker_requester_unverified")
        return WorkerAssignmentQuery(order, source_id, scope[1])

    def deliver_teamlead_order(
        self,
        proof: QueenStartAuthorization,
        deadline_ns: int,
        require_current: Callable[[], None],
        *,
        completed_answer_available: Callable[[TeamleadWorkerOrder, str], bool]
        | None = None,
    ) -> bool:
        """Queue a verified Queen handoff on the already running Teamleiterin."""
        delivery = proof.worker_delivery
        if delivery is None or (
            delivery.answer_only and completed_answer_available is None
        ):
            _fail("native_teamlead_delivery_unavailable")
        answer_available = completed_answer_available if delivery.answer_only else None
        require_current()
        with self._lock:
            sessions = [
                session
                for _, session in self._watchers.values()
                if session.teamlead_scope == (proof.repository_id, proof.principal_id)
                and session.teamlead_identity is not None
                and session.teamlead_identity.agent_id == delivery.teamlead_id
            ]
            if self._closing or len(sessions) != 1:
                _fail("native_teamlead_delivery_unavailable")
            session = sessions[0]
            if session.delivery_fd is None:
                _fail("native_teamlead_delivery_unavailable")
            _require_control2_pidfd(session.pidfd, session.process.main_process.pid)
            accepted = session.delivery_receipts.get(
                (delivery.request_id, delivery.answer_only)
            )
            if accepted is None:
                if not session.delivery_available:
                    _fail("native_teamlead_delivery_unavailable")
                accepted = self._queue_teamlead_delivery(
                    session, proof, deadline_ns, require_current, answer_available
                )
        return accepted.result(timeout=(deadline_ns - _pid1_now(deadline_ns)) / 1e9)

    def _queue_teamlead_delivery(
        self, session, proof, deadline_ns, require_current, answer_available
    ) -> Future[bool]:
        """Enqueue one action while holding the pool lock."""
        delivery = proof.worker_delivery
        if session.delivery_fd is None or session.pending_delivery is not None:
            _fail("native_teamlead_delivery_unavailable")
        order = TeamleadWorkerOrder(
            delivery.request_id, proof.repository_id, f"work-{delivery.request_id}", 1
        )
        accepted: Future[bool] = Future()
        session.pending_delivery = _TeamleadDelivery(
            order,
            delivery.teamlead_id,
            deadline_ns,
            require_current,
            accepted,
            answer_available,
        )
        key = delivery.request_id, delivery.answer_only
        session.delivery_receipts[key] = accepted
        try:
            os.eventfd_write(session.delivery_fd, 1)
        except OSError:
            session.pending_delivery = None
            del session.delivery_receipts[key]
            raise
        return accepted

    def _run_teamlead_delivery(self, session: _RootManagedAgentSession) -> None:
        """Use the watcher's exclusive App Server stream through turn completion."""
        with self._lock:
            delivery = session.pending_delivery
        if delivery is None:
            _fail("native_teamlead_delivery_unavailable")
        post = session.process
        credentials = (post.main_process.pid, post.agent_uid, post.agent_gid)
        attempted = False

        try:
            peer = GatewaySocketPeer(*credentials, *pidfs_identity(session.pidfd))
            scope = partial(
                self._verified_worker_assignment_scope,
                delivery.teamlead_id,
                delivery.order,
                peer,
                session.pidfd,
            )
            approval = self._read_worker_assignment(
                scope, deadline_ns=delivery.deadline_ns
            )
            answer_available = delivery.answer_available
            if answer_available is not None and not answer_available(
                delivery.order, approval.teamlead.principal_id
            ):
                _fail("native_teamlead_answer_unavailable")

            @contextmanager
            def authorize():
                nonlocal attempted
                scope()
                delivery.require_current()
                attempted = True
                yield

            turn = submit_managed_teamlead_order(
                session.stream,
                credentials,
                session.thread,
                delivery.order,
                deadline_ns=delivery.deadline_ns,
                cancelled=self._cancel_reviews,
                authorize=authorize,
                agent_pidfd=session.pidfd,
                answer_only=answer_available is not None,
            )
            delivery.accepted.set_result(True)
            notifications, buffered = wait_managed_worker_turn(
                session.stream,
                credentials,
                session.thread.thread_id,
                turn,
                cancelled=self._cancel_reviews,
                agent_pidfd=session.pidfd,
            )
            session.thread = replace(
                session.thread,
                notifications=notifications,
                buffered=buffered,
                pending_worker_tool_status=None,
            )
        except Exception as error:
            _report_control2_failure(error)
            stage = error.stage if isinstance(error, NativeCodexReadbackError) else None
            unsent = stage == "native_codex_authorized_send_not_attempted"
            stream_unconfirmed = stage == "native_codex_worker_tool_stream_unconfirmed"
            with self._lock:
                if (
                    isinstance(error, NativeCodexReadbackError)
                    and error.thread is not None
                ):
                    session.thread = error.thread
                if (attempted and not unsent) or stream_unconfirmed:
                    session.delivery_available = False
                else:
                    session.delivery_receipts.pop(
                        (
                            delivery.order.request_id,
                            delivery.answer_available is not None,
                        )
                    )
        finally:
            with self._lock:
                session.pending_delivery = None
                if not delivery.accepted.done():
                    delivery.accepted.set_result(False)

    def plan_worker_project(
        self,
        request: _AcceptedWorkerOrder,
        approval: WorkerAssignmentAuthorization,
        ticket: WorkerSpawnTicketV2,
        build_identity: Callable[[str], BrokerIdentity],
        *,
        release: ControlReleaseSpecV2,
        deadline_ns: int,
        rollback: ExitStack,
    ) -> tuple[UseLease, WorkerStartProjection, bytes]:
        """Return the existing B5 projection and the exact inputs for Native handoff."""
        from the_hive.fleet_v1_boot_owner import _WorkerProjectPlanOrder
        from the_hive.fleet_worker_project_permissions import (
            _decode_worker_permission_plan,
        )
        from the_hive.native_worker_project_owner import _decode_lease

        query = self._worker_assignment_query(request)
        if (
            type(approval) is not WorkerAssignmentAuthorization
            or approval.package.workpackage_id != query.order.work_package_id
            or approval.package.version != query.order.expected_version
            or type(ticket) is not WorkerSpawnTicketV2
            or ticket.phase is not SpawnPhase.LEASE_RESERVED
            or ticket.request_id
            != teamlead_assignment_request_id(query.order.request_id)
            or ticket.topic_digest != approval.topic_digest
            or not callable(build_identity)
        ):
            _fail("root_worker_project_start_unverified")
        reservation = WorkerProjectReservationQuery(
            query,
            approval.topic_digest,
            approval.teamlead.authority_digest,
            approval.worker_id,
        )
        order = _WorkerProjectPlanOrder(
            release,
            reservation,
            ticket.ledger_revision.value,
            ticket.fence_epoch.value,
            deadline_ns=deadline_ns,
        )
        rollback.callback(
            self._cancel_worker_project,
            replace(order, cancel=True, deadline_ns=None).encode(),
        )
        with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
            connection,
            owner_pidfd,
        ):
            send_worker_owner_request(
                connection,
                owner_pidfd,
                WORKER_PLAN_PROJECT_FRAME,
                order.encode(),
                deadline_ns=deadline_ns,
            )
            raw = receive_worker_authorization(
                connection, owner_pidfd, deadline_ns=deadline_ns
            )
        pair, separator, body = raw.partition(b"\n")
        if not separator or len(pair) > 11 or not pair.isascii():
            _fail("root_worker_project_start_unverified")
        mcs_pair = pair.decode("ascii")
        agent_unit_name_for_mcs(mcs_pair)
        identity = build_identity(mcs_pair)
        if (
            type(identity) is not BrokerIdentity
            or identity.agent_id != approval.worker_id
            or identity.fencing_epoch != ticket.fence_epoch.value
            or identity.mcs_pair != mcs_pair
        ):
            _fail("root_worker_project_start_unverified")
        if body == WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE:
            raise WorkerProjectDiskReserveUnavailable()
        header, _, plan = body.partition(b"\n")
        lease = _decode_lease(header)
        if (
            self._worker_assignment_query(request) != query
            or lease.principal_id != approval.worker_id
            or lease.session_id != query.order.request_id
            or lease.assignment_id != query.order.work_package_id
        ):
            _fail("root_worker_project_start_unverified")
        WorktreeLifecycleStore._require_worker_source_owner(lease, None)
        _decode_worker_permission_plan(plan, lease, identity.mcs_pair)
        permissions = WorkerPermissionReceipt(sha256(plan).hexdigest(), len(plan))
        return lease, WorkerStartProjection(ticket, identity, permissions), plan

    def _cancel_worker_project(self, order: bytes) -> None:
        deadline = monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS
        try:
            with _lease_worker_project_receiver(deadline_ns=deadline) as (
                connection,
                owner_pidfd,
            ):
                send_worker_owner_request(
                    connection,
                    owner_pidfd,
                    WORKER_PLAN_PROJECT_FRAME,
                    order,
                    deadline_ns=deadline,
                )
                if (
                    receive_worker_authorization(
                        connection, owner_pidfd, deadline_ns=deadline
                    )
                    != b"OK"
                ):
                    _fail("root_worker_project_rollback_unconfirmed")
        except Exception as error:
            _report_control2_failure(error)

    def adopt(
        self,
        account_id: str,
        reservation: object,
        session: _RootManagedAgentSession,
        activity: RootRuntimeActivityOwnership,
        *,
        worker_exit: Callable[[], None] | None = None,
    ) -> bool:
        """Confirm the native process has a Root watcher and owns the account."""
        _require_control2_pidfd(session.pidfd, session.process.main_process.pid)
        _require_open_peer(session.stream)
        watcher = Thread(
            target=self._watch,
            args=(account_id, session, activity),
            name="hive-managed-agent-exit",
        )
        with self._lock:
            if (
                self._closing
                or account_id in self._watchers
                or session._adopted
                or account_id not in self._reservations
                or self._reservations[account_id] is not reservation
            ):
                _fail("root_agent_managed_session_unavailable")
            if (
                session.teamlead_scope is not None
                and session.thread.teamlead_worker_orders
            ):
                session.delivery_fd = os.eventfd(0, os.EFD_CLOEXEC | os.EFD_NONBLOCK)
                session._resources.callback(os.close, session.delivery_fd)
            session._adopted = True
            session.confirm_worker_exit = worker_exit
            self._watchers[account_id] = watcher, session
            try:
                watcher.start()
            except BaseException:
                del self._watchers[account_id]
                session._adopted = False
                session.confirm_worker_exit = None
                raise
            del self._reservations[account_id]
        return True

    def _watch(
        self,
        account_id: str,
        session: _RootManagedAgentSession,
        activity: RootRuntimeActivityOwnership,
    ) -> None:
        try:
            worker_exit = session.confirm_worker_exit
            try:
                if session.collect_review is not None:
                    try:
                        session.collect_review(self._cancel_reviews)
                    except Exception as error:
                        _report_control2_failure(error)
                else:
                    if session.collect_worker is not None:
                        try:
                            session.collect_worker(self._cancel_reviews)
                        except (NativeCodexReadbackError, OSError) as error:
                            _report_control2_failure(error)
                        try:
                            session.stream.shutdown(socket.SHUT_WR)
                        except OSError as error:
                            _report_control2_failure(error)
                    # The transport can disappear before PID and cgroup exit are observable.
                    exited = self._wait_managed_exit(session)
                    if worker_exit is not None and not exited:
                        _fail("root_agent_managed_cleanup_unconfirmed")
                    if worker_exit is not None:
                        _require_worker_family_exit(session, self._stop)
            finally:
                with self._lock:
                    session.delivery_available = False
                    delivery = session.pending_delivery
                    if delivery is not None and not delivery.accepted.done():
                        delivery.accepted.set_result(False)
                session.close()
            if worker_exit is not None:
                worker_exit()
            self._host.end_principal_or_agent(activity)
        except Exception as error:
            # The account stays occupied while its cleanup is unconfirmed.
            _report_control2_failure(error)
        else:
            with self._lock:
                del self._watchers[account_id]

    def _wait_managed_exit(self, session: _RootManagedAgentSession) -> bool:
        poller = select.poll()
        for descriptor in (session.pidfd, self._stop, session.delivery_fd):
            if descriptor is not None:
                poller.register(descriptor, select.POLLIN)
        while True:
            ready = dict(poller.poll())
            exited = bool(ready.get(session.pidfd, 0) & select.POLLIN)
            if exited or ready.get(self._stop, 0) & select.POLLIN:
                return exited
            if (
                session.delivery_fd is None
                or not ready.get(session.delivery_fd, 0) & select.POLLIN
            ):
                _fail("root_agent_managed_cleanup_unconfirmed")
            os.eventfd_read(session.delivery_fd)
            self._run_teamlead_delivery(session)

    def close(self) -> None:
        with self._lock:
            if self._closing:
                return
            self._closing = True
            self._cancel_reviews.set()
            watchers = tuple(watcher for watcher, _ in self._watchers.values())
        try:
            os.eventfd_write(self._stop, 1)
            for watcher in watchers:
                watcher.join()
            with self._lock:
                if self._watchers:
                    _fail("root_agent_managed_cleanup_unconfirmed")
        finally:
            os.close(self._stop)


@dataclass(frozen=True, slots=True, repr=False)
class _WorkerPoolReservation:
    account_id: str
    profile: ProfileBinding | None
    registered_profile: ProfileBinding | None
    claim: object
    reservation: AccountReservation
    gemini_selection: AgentStartGeminiSelection | None = None


def _record_completed_worker(
    coordinator: DynamicWorkerPreStartPortV1,
    receipt: PreStartReceiptV1,
    completion: WorkerUseCompletion,
) -> None:
    """Close a started Worker after its lifecycle owner has returned the worktree."""
    if (
        type(receipt) is not PreStartReceiptV1
        or receipt._port_token is not coordinator._token
        or coordinator._receipt_states.get(id(receipt)) != "starting"
        or type(completion) is not WorkerUseCompletion
        or not completion.confirms(completion.lease)
    ):
        _fail("root_worker_completion_receipt_unverified")
    attempt = receipt._attempt
    ticket = attempt.ticket
    phases = (
        SpawnPhase.RUNNING,
        SpawnPhase.DRAINING,
        SpawnPhase.CHECKPOINTED,
        SpawnPhase.STOPPED,
    )
    if (
        attempt.project_permissions is None
        or completion.lease.principal_id != coordinator.principal_id
        or completion.lease.assignment_id != ticket.work_package_id
        or ticket.phase not in phases
        or coordinator.ledger.read(ticket.request_id) is not ticket
    ):
        _fail("root_worker_completion_receipt_unverified")
    # A session that requires a recovery capsule retains its reservation
    # until the existing checkpoint owner records that capsule.
    coordinator.ledger._require_terminal_binding(ticket)
    for phase in phases[phases.index(ticket.phase) + 1 :]:
        try:
            ticket = coordinator.ledger.append_phase(
                ticket,
                phase,
                expected_revision=ticket.ledger_revision,
                expected_fence_epoch=ticket.fence_epoch,
                teamlead=coordinator.teamlead,
            )
        except SpawnDenied:
            expected = replace(
                ticket,
                phase=phase,
                ledger_revision=LedgerRevision(ticket.ledger_revision.value + 1),
            )
            observed = coordinator.ledger.read(ticket.request_id)
            if observed != expected:
                raise
            ticket = observed
        object.__setattr__(attempt, "ticket", ticket)


class _RootWorkerUsageProvider(_NonTransferable):
    """Reserve one evidenced Worker account through the existing Root pool."""

    adapter_id = "codex-usage-openai"
    _gemini_adapter_id = "hive-gemini-worker"

    def __init__(
        self,
        registry: RootFleetV2RegistryStore,
        sessions: _RootManagedPoolSessions,
        read_usage: Callable[[], UsageEvidenceV2],
        profiles: tuple[tuple[str, ProfileBinding], ...],
        principal_id: str,
        *,
        release: ControlReleaseSpecV2 | None = None,
        read_gemini_routes: Callable[
            [FleetSnapshotV2], tuple[QualifiedGeminiWorkerRoute, ...]
        ]
        | None = None,
    ) -> None:
        self._registry = registry
        self._sessions = sessions
        self._read_usage = read_usage
        self._profiles = profiles
        self._principal_id = principal_id
        self._release = release
        self._read_gemini_routes = read_gemini_routes
        self._offered_gemini_routes: tuple[QualifiedGeminiWorkerRoute, ...] = ()
        self._ticket: ValidatedAllocationTicket | None = None
        self._lock = Lock()
        self._attempted = False
        self._binding: _WorkerPoolReservation | None = None
        self._released = False
        self._process_ended = False
        self._capacity_deadline_ns: int | None = None

    def _qualified_gemini_routes(
        self,
        snapshot: FleetSnapshotV2,
        now: datetime,
    ) -> tuple[tuple[QualifiedGeminiWorkerRoute, ...], dict[str, str]]:
        from the_hive.fleet_worker_credential_enrollment import (
            _read_gemini_enrollments_locked,
        )
        from the_hive.worker_model_resolution import qualified_gemini_worker_routes

        read_routes = self._read_gemini_routes
        if read_routes is None:
            return (), {}
        _, enrolled = _read_gemini_enrollments_locked(self._registry)
        if not enrolled:
            return (), {}
        routes = qualified_gemini_worker_routes(
            snapshot,
            read_routes(snapshot),
            now,
            enrolled_bindings=enrolled,
        )
        return routes, enrolled

    def _current_gemini_candidates(
        self,
        snapshot: FleetSnapshotV2,
        now: datetime,
        *,
        model: str,
        reasoning: str,
        registry_advanced: bool = False,
    ) -> tuple[QualifiedGeminiWorkerRoute, ...]:
        routes, _ = self._qualified_gemini_routes(snapshot, now)
        offered = {
            replace(row, registry_generation=snapshot.generation)
            for row in self._offered_gemini_routes
            if (row.model, row.reasoning) == (model, reasoning)
            and (row.registry_generation == snapshot.generation or registry_advanced)
        }
        return tuple(
            sorted(
                (row for row in routes if row in offered),
                key=lambda row: row.account_id,
            )
        )

    def _issue_worker_capacity(
        self, ticket: ValidatedAllocationTicket
    ) -> CapacityEvidence:
        deadline = self._capacity_deadline_ns
        decision = ticket.resolution_decision
        gemini = GEMINI_MODEL_ID_RE.fullmatch(decision.model) is not None
        with self._registry._lease_current_snapshot() as snapshot:
            evidence = None if gemini else self._read_usage()
            now = datetime.now(UTC)
            remaining = deadline - _pid1_now(deadline)
            if gemini:
                routes = self._current_gemini_candidates(
                    snapshot,
                    now,
                    model=decision.model,
                    reasoning=decision.reasoning,
                )
                expiries = tuple(
                    row.expires_at
                    for row in routes
                    if self._sessions.worker_account_available(row.account_id)
                )
                self.adapter_id = self._gemini_adapter_id
            else:
                available = self._sessions.free_worker_profiles(self._profiles)
                ranked = rank_worker_account_profiles(
                    snapshot,
                    evidence,
                    available,
                    decision,
                    principal_id=self._principal_id,
                    now=now,
                )
                quotas = tuple(
                    current_account_quota(
                        evidence, account_id=profile.metered_account_id, now=now
                    )
                    for _, profile in ranked
                )
                expiries = (
                    tuple(quota.expires_at for quota in quotas)
                    if all(quota is not None for quota in quotas)
                    else ()
                )
            if not expiries:
                _fail("root_worker_pool_capacity_unavailable")
            expires = min(now + timedelta(microseconds=remaining // 1_000), *expiries)
            return CapacityEvidence(
                ticket_id=str(ticket.ticket_id),
                resolver_offer_generation=str(ticket.resolver_offer_generation),
                policy_generation=ticket.policy_generation,
                capability_binding_digest=str(ticket.capability_binding_digest),
                ledger_revision=ticket.ledger_revision,
                fencing_token=str(ticket.fencing_token),
                fence_epoch=ticket.fence_epoch,
                provider_adapter_id=self.adapter_id,
                capacity_units=1,
                quota_units=1,
                cost_units=1,
                resource_units=1,
                evidence_revision=snapshot.generation,
                observed_at_utc=now,
                expires_at_utc=expires,
            )

    @contextmanager
    def _lease_worker_capacity(
        self,
        deadline_ns: int,
        *,
        qualify_profiles: bool = True,
    ) -> Iterator[dict[str, str] | None]:
        """Hold the owner preflight and return bindings qualified for this start."""
        request = WORKER_CAPACITY_REQUEST
        if qualify_profiles and self._release is not None:
            request += b"\n" + encode_control_release_v2(self._release)
        with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
            connection,
            owner_pidfd,
        ):
            send_worker_owner_request(
                connection,
                owner_pidfd,
                WORKER_CAPACITY_FRAME,
                request,
                deadline_ns=deadline_ns,
            )
            bindings = None
            if qualify_profiles and self._release is not None:
                ready = receive_worker_authorization(
                    connection, owner_pidfd, deadline_ns=deadline_ns
                )
                status, separator, raw = ready.partition(b"\n")
                if status != WORKER_CAPACITY_READY or not separator:
                    _fail("root_worker_capacity_unavailable")
                try:
                    bindings = json.loads(raw)
                    if (
                        type(bindings) is not dict
                        or any(
                            _valid_profile_id(profile) != profile
                            or type(binding) is not str
                            or re.fullmatch(r"hmac-sha256:[0-9a-f]{64}", binding)
                            is None
                            for profile, binding in bindings.items()
                        )
                        or json.dumps(
                            bindings, sort_keys=True, separators=(",", ":")
                        ).encode("ascii")
                        != raw
                    ):
                        _fail("root_worker_capacity_unavailable")
                except (ValueError, RecursionError):
                    _fail("root_worker_capacity_unavailable")
            elif (
                receive_worker_project_prepared(
                    connection, owner_pidfd, deadline_ns=deadline_ns
                )
                != WORKER_CAPACITY_READY
            ):
                _fail("root_worker_capacity_unavailable")
            try:
                yield bindings
            finally:
                _send_gateway_peer_packet(
                    connection, owner_pidfd, WORKER_CAPACITY_RELEASE, deadline_ns
                )
                if (
                    receive_worker_project_prepared(
                        connection, owner_pidfd, deadline_ns=deadline_ns
                    )
                    != WORKER_CAPACITY_RELEASED
                ):
                    _fail("root_worker_capacity_release_unconfirmed")

    def coordinator(
        self,
        teamlead: VerifiedPrincipalV2,
        *,
        delegable_classes: frozenset[str],
        issue_capacity: Callable[[ValidatedAllocationTicket], CapacityEvidence],
        projection: _DynamicWorkerProjectionPortV1,
        home: _DynamicWorkerHomePortV1
        | Callable[[WorkerSpawnLedger], _DynamicWorkerHomePortV1],
    ) -> DynamicWorkerPreStartPortV1:
        """Bind the existing Root registry, Worker ledger and account allocator for one request."""
        if (
            type(self._registry) is not RootFleetV2RegistryStore
            or type(teamlead) is not VerifiedPrincipalV2
            or teamlead.role is not PrincipalRole.TEAMLEADER
            or not callable(issue_capacity)
            or type(projection) is not _DynamicWorkerProjectionPortV1
            or (type(home) is not _DynamicWorkerHomePortV1 and not callable(home))
        ):
            _fail("root_worker_project_start_unverified")
        registry_port = self._registry.worker_port(self._principal_id)
        state = self._registry._state
        state_port = WorkerSpawnLedgerStore(
            state._root, expected_lock_identity=self._registry._lock_identity
        )
        if state_port._state._root_identity != state._root_identity:
            _fail("root_worker_project_start_unverified")
        state_port.read()
        allocator = RuntimeAccountAllocator(self)
        ledger = WorkerSpawnLedger(
            state_port=state_port,
            delegable_nonleadership_class_ids=delegable_classes,
            allocator=allocator,
        )
        if callable(home):
            home = home(ledger)
        if type(home) is not _DynamicWorkerHomePortV1:
            _fail("root_worker_home_scope_unverified")

        def issue(
            ticket: WorkerSpawnTicketV2,
            resolution: WorkerResolutionCarrierV2,
        ) -> tuple[ValidatedAllocationTicket, CapacityEvidence]:
            offer = ValidatedAllocationTicket(
                ticket_id=ticket.ticket_id,
                resolution_decision=resolution.decision,
                selection_offer=resolution.offer,
                resolver_offer_generation=resolution.resolver_offer_generation,
                policy_generation=ticket.policy_generation.value,
                policy_digest=ticket.policy_digest,
                capability_binding_digest=resolution.capability_binding_digest,
                ledger_revision=ticket.ledger_revision.value,
                phase=ticket.phase.value,
                fencing_token=token_hex(16),
                fence_epoch=ticket.fence_epoch.value,
            )
            capacity = issue_capacity(offer)
            if (
                not RuntimeAccountAllocator._allocation_binding_invariant(
                    offer, capacity
                )
                or capacity.provider_adapter_id != self.adapter_id
            ):
                _fail("root_worker_account_binding_unverified")
            ledger._require_allocation_ticket(ticket, offer, capacity)
            self.bind_allocation_ticket(offer)
            return offer, capacity

        return DynamicWorkerPreStartPortV1(
            ledger,
            state_port,
            allocator,
            _DynamicWorkerAllocationPortV1(issue),
            projection,
            home,
            registry_port,
            teamlead,
            self._principal_id,
        )

    def bind_allocation_ticket(self, ticket: ValidatedAllocationTicket) -> None:
        """Bind the offer validated by the Worker ledger before reserving an account."""
        with self._lock:
            if (
                type(ticket) is not ValidatedAllocationTicket
                or ticket.phase != "OFFER_VALIDATED"
                or self._ticket is not None
            ):
                _fail("root_worker_account_binding_unverified")
            self._ticket = ticket

    def reserve_capability_atomically(
        self,
        capability_binding_digest: str,
        capacity_evidence: CapacityEvidence,
    ) -> AccountReservation | None:
        with self._lock:
            ticket = self._ticket
            if (
                ticket is None
                or capability_binding_digest != ticket.capability_binding_digest
                or not RuntimeAccountAllocator._allocation_binding_invariant(
                    ticket, capacity_evidence
                )
                or capacity_evidence.provider_adapter_id != self.adapter_id
            ):
                return None
            if self._attempted:
                _fail("root_worker_account_reservation_already_attempted")
            self._attempted = True
            deadline = self._capacity_deadline_ns
            decision = ticket.resolution_decision
            gemini = self.adapter_id == self._gemini_adapter_id
            selected = None
            try:
                guard = nullcontext()
                if deadline is not None:
                    guard = (
                        self._lease_worker_capacity(deadline, qualify_profiles=False)
                        if gemini
                        else self._lease_worker_capacity(deadline)
                    )
                with (
                    guard as qualified,
                    self._registry._lease_current_snapshot() as snapshot,
                ):
                    evidence = None if gemini else self._read_usage()
                    now = datetime.now(UTC)
                    if capacity_evidence.expires_at_utc <= now:
                        return None
                    if gemini:
                        selected = self._claim_gemini_worker_account(
                            snapshot, decision, capacity_evidence, now
                        )
                    else:
                        selected = self._claim_codex_worker_account(
                            snapshot,
                            decision,
                            capacity_evidence,
                            now,
                            evidence,
                            qualified,
                        )
            except BaseException as error:
                released = selected is None or self._sessions.release(
                    selected.account_id, selected.claim
                )
                if not released:
                    error.add_note(
                        "worker account claim release could not be confirmed"
                    )
                    raise
                if not isinstance(error, Exception):
                    raise
                _report_control2_failure(error)
                return None
            self._binding = selected
            return selected.reservation if selected is not None else None

    def _claim_gemini_worker_account(
        self,
        snapshot: FleetSnapshotV2,
        decision: ResolutionDecision,
        evidence: CapacityEvidence,
        now: datetime,
    ) -> _WorkerPoolReservation | None:
        if evidence.evidence_revision != snapshot.generation:
            return None
        routes = self._current_gemini_candidates(
            snapshot, now, model=decision.model, reasoning=decision.reasoning
        )
        for row in routes:
            if evidence.expires_at_utc > row.expires_at:
                continue
            selection = AgentStartGeminiSelection(
                row.account_id, row.credential_binding_id, row.model, row.reasoning
            )
            selected = self._claim_worker_account(
                row.account_id, evidence, gemini_selection=selection
            )
            if selected is not None:
                return selected
        return None

    def _claim_codex_worker_account(
        self,
        snapshot: FleetSnapshotV2,
        decision: ResolutionDecision,
        capacity: CapacityEvidence,
        now: datetime,
        evidence: UsageEvidenceV2,
        qualified: dict[str, str] | None,
    ) -> _WorkerPoolReservation | None:
        ranked = rank_worker_account_profiles(
            snapshot,
            evidence,
            self._profiles,
            decision,
            principal_id=self._principal_id,
            now=now,
        )
        for account_id, profile in ranked:
            effective_profile = profile
            if qualified is not None:
                binding = qualified.get(profile.profile_id)
                if binding is None:
                    continue
                effective_profile = replace(profile, credential_binding_id=binding)
            quota = current_account_quota(
                evidence, account_id=profile.metered_account_id, now=now
            )
            if quota is None or capacity.expires_at_utc > quota.expires_at:
                continue
            selected = self._claim_worker_account(
                account_id,
                capacity,
                profile=effective_profile,
                registered_profile=profile,
            )
            if selected is not None:
                return selected
        return None

    def _claim_worker_account(
        self,
        account_id: str,
        capacity_evidence: CapacityEvidence,
        *,
        profile: ProfileBinding | None = None,
        registered_profile: ProfileBinding | None = None,
        gemini_selection: AgentStartGeminiSelection | None = None,
    ) -> _WorkerPoolReservation | None:
        if gemini_selection is None:
            if (
                type(profile) is not ProfileBinding
                or type(registered_profile) is not ProfileBinding
            ):
                _fail("root_worker_account_binding_unverified")
            account_digest = self._digest("account", account_id)
            profile_digest = self._digest(
                "profile", profile.profile_id, profile.credential_binding_id
            )
        else:
            from the_hive.fleet_worker_credential_enrollment import (
                gemini_worker_account_digest,
            )

            validate_agent_start_gemini_selection(
                gemini_selection, principal_id=self._principal_id
            )
            account_digest = profile_digest = gemini_worker_account_digest(
                gemini_selection
            )
        reservation = AccountReservation(
            reservation_id=token_hex(16),
            account_binding_digest=account_digest,
            profile_binding_digest=profile_digest,
            provider_adapter_id=self.adapter_id,
            capacity_evidence=capacity_evidence,
            lease_revision=capacity_evidence.evidence_revision,
            evidence_revision=capacity_evidence.evidence_revision,
            fencing_token=str(capacity_evidence.fencing_token),
            fence_epoch=capacity_evidence.fence_epoch,
            expires_at_utc=capacity_evidence.expires_at_utc,
        )
        claim = self._sessions.claim(account_id)
        if claim is None:
            return None
        return _WorkerPoolReservation(
            account_id,
            profile,
            registered_profile,
            claim,
            reservation,
            gemini_selection,
        )

    @staticmethod
    def _digest(kind: str, *fields: str) -> str:
        payload = json.dumps(
            ["hive-openai-worker", kind, *fields], separators=(",", ":")
        ).encode()
        return "sha256:" + sha256(payload).hexdigest()

    @contextmanager
    def lease_account_binding(
        self,
        allocator: RuntimeAccountAllocator,
        lease: CredentialLease,
        receipt: LeaseBindingReceiptV1,
    ) -> Iterator[tuple[_WorkerPoolReservation, LeaseBindingReferenceV1]]:
        with self._lock:
            binding = self._binding
            ticket = self._ticket
            if (
                self._released
                or binding is None
                or ticket is None
                or type(lease) is not CredentialLease
                or type(allocator) is not RuntimeAccountAllocator
                or allocator._provider_adapter is not self
                or (
                    lease.account_binding_digest,
                    lease.profile_binding_digest,
                    lease.provider_adapter_id,
                    lease.lease_revision,
                    lease.expires_at_utc,
                )
                != (
                    binding.reservation.account_binding_digest,
                    binding.reservation.profile_binding_digest,
                    binding.reservation.provider_adapter_id,
                    binding.reservation.lease_revision,
                    binding.reservation.expires_at_utc,
                )
                or lease.expires_at_utc <= datetime.now(UTC)
                or not self._sessions.holds_reservation(
                    binding.account_id, binding.claim
                )
            ):
                raise RootSystemBusError("root_worker_account_binding_unverified")
        verification = allocator.verify_lease_binding_receipt(
            receipt,
            expected_lease=lease,
            expected_ticket=ticket,
            expected_capacity_evidence=binding.reservation.capacity_evidence,
        )
        require_live = True
        try:
            yield binding, allocator.lease_binding_reference_for(verification)
        except _WorkerHomeNotPublished:
            require_live = False
            raise
        finally:
            allocator.close_lease_binding_verification(
                verification,
                require_live=require_live,
                allow_expired_evidence=not require_live,
            )

    def stage_worker_auth(
        self,
        allocator: RuntimeAccountAllocator,
        lease: CredentialLease,
        receipt: LeaseBindingReceiptV1,
        authority: CodexUsageCredentialAuthority,
        qualifications: tuple[_OpenAIProfileQualificationInput, ...],
        home_fd: int,
        home: DirectoryIdentity,
        *,
        mcs_pair: str,
    ) -> _StagedV1CanaryAuth:
        with self.lease_account_binding(allocator, lease, receipt) as (binding, _):
            if (
                type(authority) is not CodexUsageCredentialAuthority
                or type(binding.profile) is not ProfileBinding
                or binding.gemini_selection is not None
            ):
                raise RootSystemBusError("root_worker_account_binding_unverified")
            _validate_openai_profile_batch(qualifications)
            matches = [
                item
                for item in qualifications
                if (item.fleet_account_ref, item.profile_id)
                == (binding.account_id, binding.profile.profile_id)
            ]
            if len(matches) != 1:
                raise RootSystemBusError("root_worker_account_binding_unverified")
            return authority._materialize_worker_auth(
                matches[0],
                ProfileCredentialBinding(
                    binding.profile.profile_id, binding.profile.credential_binding_id
                ),
                home_fd,
                home,
                mcs_pair=mcs_pair,
            )

    def release_reservation(self, reservation: AccountReservation) -> bool:
        with self._lock:
            binding = self._binding
            if binding is None or binding.reservation is not reservation:
                return False
            if not self._released:
                self._released = self._process_ended or self._sessions.release(
                    binding.account_id, binding.claim
                )
            return self._released

    def start_worker(
        self,
        teamlead: VerifiedPrincipalV2 | None = None,
        *,
        request_socket: socket.socket | None = None,
        accepted_order: _AcceptedWorkerOrder | None = None,
        deadline_ns: int,
        dispatcher: HiveWorkDispatcher | None = None,
        authority: AuthorityEngine | None = None,
        resolve: Callable[[WorkPackage], tuple[WorkerResolutionEvidenceV2, bool]]
        | None = None,
        delegable_classes: frozenset[str] | None = None,
        issue_capacity: Callable[[ValidatedAllocationTicket], CapacityEvidence]
        | None = None,
        projection: _DynamicWorkerProjectionPortV1,
        home: _DynamicWorkerHomePortV1
        | Callable[[WorkerSpawnLedger], _DynamicWorkerHomePortV1],
        prepare: Callable[[PreStartReceiptV1], object],
        launch: Callable[
            [
                _PreparedRootWorkerSelection,
                _ManagedWorkerStartAuthorization,
                int,
                RootRuntimeActivityOwnership,
            ],
            _RootManagedAgentSession | None,
        ],
        bind_use: Callable[[Pid1PostStart, int, int], UseLease] | None = None,
        finish_use: Callable[[UseLease], WorkerUseCompletion] | None = None,
        runtime_teamlead_id: str | None = None,
    ) -> dict[str, str]:
        """Check the order's socket before claiming or reserving any Worker resources."""
        native_assignment = (
            teamlead is None and dispatcher is None and authority is None
        )
        if (
            not all(map(callable, (prepare, launch)))
            or (finish_use is not None and not callable(finish_use))
            or (bind_use is not None and not callable(bind_use))
            or (
                not callable(issue_capacity)
                and not (native_assignment and issue_capacity is None)
            )
            or (not callable(resolve) and not (native_assignment and resolve is None))
            or (
                type(delegable_classes) is not frozenset
                and not (
                    native_assignment and resolve is None and delegable_classes is None
                )
            )
            or (request_socket is None) == (accepted_order is None)
            or (
                teamlead is not None
                and (
                    type(teamlead) is not VerifiedPrincipalV2
                    or runtime_teamlead_id is not None
                )
            )
            or (
                teamlead is None
                and (
                    (
                        runtime_teamlead_id is not None
                        and not isinstance(runtime_teamlead_id, str)
                    )
                    or (
                        not native_assignment
                        and (
                            type(dispatcher) is not HiveWorkDispatcher
                            or type(authority) is not AuthorityEngine
                        )
                    )
                )
            )
        ):
            _fail("root_worker_project_start_unverified")
        expected_source = (
            teamlead.principal_id if teamlead is not None else runtime_teamlead_id
        )
        dispatched = teamlead is None
        with (
            (
                self._sessions.lease_worker_order(
                    request_socket, expected_source, deadline_ns=deadline_ns
                )
                if accepted_order is None
                else nullcontext(accepted_order)
            ) as request,
            ExitStack() as held,
        ):
            if (
                type(request) is not _AcceptedWorkerOrder
                or request.owner is not self._sessions
                or (
                    expected_source is not None
                    and request.runtime_teamlead_id != expected_source
                )
            ):
                _fail("root_worker_requester_unverified")
            source_id, order = request.runtime_teamlead_id, request.order
            origin, origin_pidfd = request.peer, request.pidfd
            if native_assignment:
                from the_hive.worker_model_resolution import WorkerPoolUnavailable

                configured_aliases = {
                    profile.profile_id: profile.metered_account_id
                    for _, profile in self._profiles
                    if profile.usage_account_id is not None
                }

                def read_approval() -> WorkerAssignmentAuthorization:
                    options = (
                        {"profile_ids": tuple(sorted(configured_aliases))}
                        if configured_aliases
                        else {}
                    )
                    return self._sessions.read_worker_assignment(
                        request, deadline_ns=deadline_ns, **options
                    )

                approval = read_approval()
                if (
                    approval.worker_id != self._principal_id
                    or dict(approval.profile_usage_accounts) != configured_aliases
                ):
                    _fail("root_worker_requester_unverified")
                teamlead = approval.teamlead
                if resolve is None:
                    from the_hive.worker_model_resolution import (
                        load_worker_selection_policy,
                        resolve_worker_assignment,
                    )

                    policy = approval.selection_policy
                    if policy is None:
                        _fail("root_worker_selection_policy_unavailable")
                    classes, models = load_worker_selection_policy(policy)
                    if delegable_classes is not None:
                        classes = tuple(
                            item
                            for item in classes
                            if item.class_id in delegable_classes
                        )
                    delegable_classes = frozenset(item.class_id for item in classes)

                    def resolve(
                        package: WorkPackage,
                    ) -> tuple[WorkerResolutionEvidenceV2, bool]:
                        with self._registry._lease_current_snapshot() as snapshot:
                            usage = self._read_usage()
                            now = datetime.now(UTC)
                            routes, enrolled = self._qualified_gemini_routes(
                                snapshot, now
                            )
                            self._offered_gemini_routes = tuple(
                                row
                                for row in routes
                                if self._sessions.worker_account_available(
                                    row.account_id
                                )
                            )
                            return resolve_worker_assignment(
                                package,
                                policy,
                                classes,
                                models,
                                snapshot,
                                usage,
                                self._sessions.free_worker_profiles(self._profiles),
                                principal_id=self._principal_id,
                                now=now,
                                gemini_routes=self._offered_gemini_routes,
                                gemini_enrollments=enrolled,
                            ), False
            elif dispatched:
                scope = self._sessions.require_teamlead_origin(
                    source_id, origin, origin_pidfd
                )
                workpackage = dispatcher.leadership_workpackage(
                    workpackage_id=order.work_package_id,
                    expected_version=order.expected_version,
                )
                teamlead = self._worker_dispatch_teamlead(
                    source_id, authority, order, workpackage, scope
                )

            def require_requester() -> None:
                current_scope = self._sessions.require_teamlead_origin(
                    source_id, origin, origin_pidfd
                )
                if not dispatched:
                    if current_scope is not None:
                        _fail("root_worker_requester_unverified")
                elif native_assignment:
                    self._require_worker_teamlead_enabled(source_id)
                elif (
                    self._worker_dispatch_teamlead(
                        source_id, authority, order, workpackage, current_scope
                    )
                    != teamlead
                ):
                    _fail("root_worker_requester_unverified")

            require_requester()
            if issue_capacity is None:
                host = self._sessions._host
                activity = host.begin_lease_or_reservation()
                held.callback(host.end_lease_or_reservation, activity)
                self._capacity_deadline_ns = deadline_ns
                issue_capacity = self._issue_worker_capacity
            coordinator = self.coordinator(
                teamlead,
                delegable_classes=delegable_classes,
                issue_capacity=issue_capacity,
                projection=projection,
                home=home,
            )

            def resolve_current(
                package: WorkPackage,
            ) -> tuple[WorkerResolutionEvidenceV2, bool]:
                result = resolve(package)
                require_requester()
                return result

            if native_assignment:
                try:
                    evidence, resume = resolve_current(approval.package)
                except WorkerPoolUnavailable as error:
                    require_requester()
                    if read_approval() != approval:
                        _fail("root_worker_requester_unverified")
                    # The same request might already have a durable start ticket.
                    if (
                        coordinator.ledger.read(
                            teamlead_assignment_request_id(order.request_id)
                        )
                        is not None
                    ):
                        raise
                    reason = str(error)
                    _report_control2_failure(RootSystemBusError(reason))
                    return {"status": "not_started", "reason": reason}
                if read_approval() != approval:
                    _fail("root_worker_requester_unverified")
                ticket, resolution = coordinator.ledger._insert_teamlead_assignment(
                    order.request_id,
                    order.work_package_id,
                    approval.topic_digest,
                    coordinator.teamlead,
                    evidence,
                    resume,
                )
            else:
                ticket, resolution = coordinator.ledger.claim_teamlead_order(
                    order,
                    dispatcher=dispatcher,
                    authority=authority,
                    teamlead=coordinator.teamlead,
                    resolve=resolve_current,
                )
            try:
                require_requester()
            except (RootSystemBusError, OSError, ValueError) as exc:
                try:
                    coordinator.ledger.append_phase(
                        ticket,
                        SpawnPhase.DENIED,
                        expected_revision=ticket.ledger_revision,
                        expected_fence_epoch=ticket.fence_epoch,
                        teamlead=coordinator.teamlead,
                    )
                except SpawnDenied:
                    exc.add_note("worker order denial could not be confirmed")
                raise
            try:
                reserved = coordinator.coordinate(ticket, resolution)
            except DynamicWorkerCoordinatorDenied as error:
                if (
                    not native_assignment
                    or type(error.__cause__) is not WorkerProjectDiskReserveUnavailable
                ):
                    raise
                observed = coordinator.ledger.read(ticket.request_id)
                if (
                    observed is None
                    or observed.ticket_id != ticket.ticket_id
                    or observed.fence_epoch != ticket.fence_epoch
                    or observed.phase is not SpawnPhase.ROLLED_BACK
                ):
                    raise
                require_requester()
                reason = WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE.decode("ascii")
                _report_control2_failure(RootSystemBusError(reason))
                return {"status": "not_started", "reason": reason}

            def require_current_order() -> None:
                require_requester()
                current = reserved._attempt.ticket
                running = current.phase is SpawnPhase.RUNNING
                if native_assignment:
                    coordinator.ledger._require_reserved_teamlead_assignment(
                        current,
                        coordinator.teamlead,
                        running=running,
                    )
                    if read_approval() != approval:
                        _fail("root_worker_requester_unverified")
                else:
                    coordinator.ledger.require_current_teamlead_assignment(
                        current,
                        dispatcher=dispatcher,
                        authority=authority,
                        repo_id=order.repo_id,
                        expected_version=order.expected_version,
                        teamlead=coordinator.teamlead,
                        running=running,
                    )

            return self._start_reserved_worker(
                coordinator,
                reserved,
                origin,
                origin_pidfd,
                require_requester=require_current_order,
                prepare=prepare,
                launch=launch,
                bind_use=bind_use,
                finish_use=finish_use,
            )

    def _require_worker_teamlead_enabled(self, runtime_teamlead_id: str) -> None:
        with self._registry._lease_current_snapshot(borrow_read=True) as snapshot:
            row = next(
                (
                    item
                    for item in snapshot.runtime_principals
                    if type(item) is FleetRuntimePrincipalV2
                    and item.principal_id == runtime_teamlead_id
                ),
                None,
            )
            if row is None or row.enabled is not True or row.class_id != "teamleiterin":
                _fail("root_worker_requester_unverified")

    def _worker_dispatch_teamlead(
        self,
        runtime_teamlead_id: str,
        authority: AuthorityEngine,
        order: TeamleadWorkerOrder,
        workpackage: WorkPackage,
        scope: tuple[str, str] | None,
    ) -> VerifiedPrincipalV2:
        self._require_worker_teamlead_enabled(runtime_teamlead_id)
        try:
            principal, authority_digest, _ = (
                authority.context.principals.require_native_worker_teamlead(
                    principal_id=workpackage.owner_teamlead_principal_id,
                    runtime_teamlead_id=runtime_teamlead_id,
                    repo_id=order.repo_id,
                    dispatch_id=workpackage.dispatch_id,
                    worker_id=self._principal_id,
                )
            )
        except ValueError as exc:
            raise RootSystemBusError("root_worker_requester_unverified") from exc
        if scope != (order.repo_id, principal.parent_principal_id):
            _fail("root_worker_requester_unverified")
        return VerifiedPrincipalV2(
            principal.principal_id, PrincipalRole.TEAMLEADER, authority_digest
        )

    def _start_reserved_worker(
        self,
        coordinator: DynamicWorkerPreStartPortV1,
        reserved: PreStartReceiptV1,
        origin: GatewaySocketPeer,
        origin_pidfd: int,
        *,
        require_requester: Callable[[], None],
        prepare: Callable[[PreStartReceiptV1], object],
        launch: Callable[
            [
                _PreparedRootWorkerSelection,
                _ManagedWorkerStartAuthorization,
                int,
                RootRuntimeActivityOwnership,
            ],
            _RootManagedAgentSession | None,
        ],
        bind_use: Callable[[Pid1PostStart, int, int], UseLease] | None,
        finish_use: Callable[[UseLease], WorkerUseCompletion] | None,
    ) -> dict[str, str]:
        recorded = Event()
        running = False
        submit_task: Callable[[], None] | None = None
        return_failed_worker: Callable[..., WorkerUseCompletion] | None = None
        failed_worker: FleetDynamicWorkerPrincipalV2 | None = None

        def prepare_current(bound: PreStartReceiptV1) -> object:
            require_requester()
            return prepare(bound)

        def finish_after_start(
            worker: FleetDynamicWorkerPrincipalV2,
            use: UseLease,
            finish: Callable[[], WorkerUseCompletion],
        ) -> WorkerUseCompletion:
            recorded.wait()
            if not running:
                _fail("root_agent_managed_cleanup_unconfirmed")
            completion = finish()
            if type(completion) is not WorkerUseCompletion or not completion.confirms(
                use
            ):
                _fail("root_agent_managed_cleanup_unconfirmed")
            _record_completed_worker(coordinator, reserved, completion)
            self._registry.retire_completed_worker(worker, completion)
            return completion

        def execute_project(
            grant: PreStartReceiptV1,
            worker: FleetDynamicWorkerPrincipalV2,
            permissions: WorkerPermissionReceipt,
        ) -> WorkerProjectStartConfirmation | None:
            nonlocal submit_task, return_failed_worker, failed_worker
            account = grant._attempt.lease_binding
            registry = grant._attempt.registry_reserved
            activity = self._sessions._host.begin_principal_or_agent()
            session = None
            allocation_denied = False
            try:
                with self.lease_worker_selection(
                    coordinator.allocator,
                    account.lease,
                    account.receipt,
                    worker,
                    registry.generation,
                    permissions,
                ) as (selection, _):
                    proof = _ManagedWorkerStartAuthorization.from_grant(
                        coordinator,
                        grant,
                        selection,
                        origin,
                        require_requester=require_requester,
                    )
                    session = launch(selection, proof, origin_pidfd, activity)
                if session is None:
                    return None
                if (
                    type(session) is not _RootManagedAgentSession
                    or session.worker_permissions != permissions
                    or not _pid1_fd_valid(session.worker_cgroup_fd)
                    or session.thread.selection
                    != (
                        selection.gemini_selection
                        or AgentStartCodexSelection(worker.model, worker.reasoning)
                    )
                ):
                    _fail("root_worker_project_start_unverified")
                use = session.worker_use
                if use is None and bind_use is not None:
                    use = bind_use(
                        session.process, session.pidfd, session.worker_cgroup_fd
                    )
                if (
                    type(use) is not UseLease
                    or use.assignment_id != grant._attempt.ticket.work_package_id
                ):
                    _fail("root_worker_project_start_unverified")
                finish = session.finish_worker_project
                if finish is None:
                    if finish_use is None:
                        _fail("root_worker_completion_receipt_unverified")
                    finish = partial(finish_use, use)
                collect = session.collect_worker
                if collect is not None:

                    def collect_after_recording(cancelled: Event) -> None:
                        recorded.wait()
                        if not running:
                            session.abort_worker()
                            _fail("root_agent_managed_cleanup_unconfirmed")
                        collect(cancelled)

                    session.collect_worker = collect_after_recording
                confirmation = self.adopt_worker_session(
                    coordinator.allocator,
                    account.lease,
                    account.receipt,
                    session,
                    activity,
                    use=use,
                    finish=partial(finish_after_start, worker, use, finish),
                )
                if confirmation is not None:
                    submit_task = session.submit_worker_task
                return confirmation
            except AllocationDenied:
                allocation_denied = True
                raise
            finally:
                if (
                    type(session) is not _RootManagedAgentSession
                    or not session._adopted
                ):
                    try:
                        if type(session) is _RootManagedAgentSession:
                            stopped = False
                            try:
                                session.abort_worker()
                                stopped = session.stop_failed_worker is not None
                            except Exception as error:
                                _report_control2_failure(error)
                            finally:
                                session.close()
                            if (
                                stopped
                                and allocation_denied
                                and session.worker_use is not None
                            ):
                                return_failed_worker = session.finish_worker_project
                                failed_worker = worker
                    finally:
                        self._sessions._host.end_principal_or_agent(activity)

        def submit_after_start() -> None:
            if submit_task is not None:
                submit_task()

        try:
            outcome = start_reserved_worker(
                coordinator,
                reserved,
                prepare=prepare_current,
                execute_project=execute_project,
                submit_project_task=submit_after_start,
                report_quarantine_failure=partial(
                    _report_control2_failure, include_location=True
                ),
            )
            running = outcome["status"] == "started"
            if (
                outcome["status"] == "quarantined"
                and return_failed_worker is not None
                and failed_worker is not None
            ):
                try:
                    completion = return_failed_worker(recover_quarantined=True)
                    self._registry.retire_completed_worker(
                        failed_worker, completion, recover_quarantined=True
                    )
                    lease = reserved._attempt.lease_binding.lease
                    coordinator.allocator.revoke(lease, "quarantined-worker-returned")
                    if not coordinator.allocator.revocation_confirmed(lease):
                        _fail("root_agent_managed_cleanup_unconfirmed")
                except Exception as error:
                    _report_control2_failure(error, include_location=True)
            return outcome
        finally:
            recorded.set()

    def adopt_worker_session(
        self,
        allocator: RuntimeAccountAllocator,
        lease: CredentialLease,
        receipt: LeaseBindingReceiptV1,
        session: _RootManagedAgentSession,
        activity: RootRuntimeActivityOwnership,
        *,
        use: UseLease,
        finish: Callable[[], WorkerUseCompletion],
    ) -> WorkerProjectStartConfirmation | None:
        """Move the account lease to the existing watcher until Worker cleanup succeeds."""
        if (
            type(session) is not _RootManagedAgentSession
            or session.confirm_worker_exit is not None
            or session.collect_review is not None
            or (
                type(session.thread) is not _RootManagedGeminiWorker
                and session.thread.review_workspace
            )
            or not _pid1_fd_valid(session.worker_cgroup_fd)
            or not callable(session.observe_worker_family_end)
            or not callable(finish)
            or type(use) is not UseLease
            or use.principal_id != self._principal_id
            or (use.binding.device, use.binding.inode)
            != session.worker_project_identity
            or type(session.worker_permissions) is not WorkerPermissionReceipt
        ):
            raise RootSystemBusError("root_worker_account_binding_unverified")
        scope, process, post = use.runtime_scope, use.runtime_process, session.process
        if (
            type(scope) is not WorkerServiceScopeIdentity
            or process is None
            or (scope.unit_name, scope.invocation_id, scope.device, scope.inode)
            != (
                post.unit_name,
                post.invocation_id,
                post.cgroup_dev,
                post.cgroup_ino,
            )
            or (process.pid, process.start_time_ticks)
            != (post.main_process.pid, post.main_process.start_time)
            or scope.boot_id != _control2_boot_id()
        ):
            raise RootSystemBusError("root_worker_account_binding_unverified")
        handed_off = Event()
        authorized = False

        def finish_worker() -> None:
            handed_off.wait()
            if not authorized:
                _fail("root_agent_managed_cleanup_unconfirmed")
            completion = finish()
            if type(completion) is not WorkerUseCompletion or not completion.confirms(
                use
            ):
                _fail("root_agent_managed_cleanup_unconfirmed")
            with self._lock:
                self._process_ended = True
            allocator.revoke(lease, "confirmed-worker-exit")
            if not allocator.revocation_confirmed(lease):
                raise RootSystemBusError("root_agent_managed_cleanup_unconfirmed")

        try:
            with self.lease_account_binding(allocator, lease, receipt) as (
                binding,
                reference,
            ):
                adopted = self._sessions.adopt(
                    binding.account_id,
                    binding.claim,
                    session,
                    activity,
                    worker_exit=finish_worker,
                )
            authorized = adopted
            return (
                WorkerProjectStartConfirmation._issue(
                    self._principal_id, reference, session.worker_permissions
                )
                if adopted
                else None
            )
        finally:
            handed_off.set()

    @contextmanager
    def lease_worker_selection(
        self,
        allocator: RuntimeAccountAllocator,
        lease: CredentialLease,
        receipt: LeaseBindingReceiptV1,
        worker: FleetDynamicWorkerPrincipalV2,
        registry_generation: int,
        permissions: WorkerPermissionReceipt,
    ) -> Iterator[tuple[_PreparedRootWorkerSelection, _WorkerPoolReservation]]:
        with self.lease_account_binding(allocator, lease, receipt) as (
            binding,
            reference,
        ):
            if (
                type(worker) is not FleetDynamicWorkerPrincipalV2
                or worker.principal_id != self._principal_id
                or worker.lease_binding_reference != reference
                or type(permissions) is not WorkerPermissionReceipt
            ):
                raise RootSystemBusError("root_worker_account_binding_unverified")
            with self._registry._lease_current_snapshot() as snapshot:
                gemini = binding.gemini_selection
                if gemini is None:
                    eligible = rank_worker_account_profiles(
                        snapshot,
                        self._read_usage(),
                        self._profiles,
                        worker.resolution_evidence.decision,
                        principal_id=self._principal_id,
                        now=datetime.now(UTC),
                    )
                    if (binding.account_id, binding.registered_profile) not in eligible:
                        _fail("root_worker_model_evidence_changed")
                else:
                    routes = self._current_gemini_candidates(
                        snapshot,
                        datetime.now(UTC),
                        model=worker.model,
                        reasoning=worker.reasoning,
                        registry_advanced=True,
                    )
                    if (
                        snapshot.generation != registry_generation
                        or (worker.model, worker.reasoning)
                        != (gemini.model, gemini.reasoning)
                        or not any(
                            row.account_id == gemini.account_id
                            and row.credential_binding_id
                            == gemini.credential_binding_id
                            and lease.expires_at_utc <= row.expires_at
                            for row in routes
                        )
                    ):
                        _fail("root_worker_model_evidence_changed")
            yield (
                _PreparedRootWorkerSelection(
                    worker,
                    registry_generation,
                    permissions,
                    binding.profile,
                    reference,
                    binding.gemini_selection,
                ),
                binding,
            )


@dataclass(frozen=True, slots=True, repr=False)
class _RootNativeCompletion:
    proof: _RootNativeCanaryProof
    receipt: _activation_journal._V1ActivationConsumption
    profile: ProfileBinding
    backend_account_sha256: str
    approved_model: str


def _publish_v1_native_completion(completion: _RootNativeCompletion) -> None:
    """Publish the completed turn and resume to the installed unit's journal."""
    proof, receipt, profile = completion.proof, completion.receipt, completion.profile
    approval = receipt.binding
    native = proof.native
    observed = native.catalog_observed_at
    now = datetime.now(UTC)
    if (
        profile.profile_id != "GPT1"
        or approval.preparation_sha256 is None
        or (native.model, native.reasoning) != (completion.approved_model, "low")
        or native.catalog_visible is not True
        or native.meter_visible is not True
        or type(observed) is not datetime
        or observed.tzinfo is not UTC
        or not now - timedelta(minutes=15) < observed <= now
        or proof.turn_invocation_id is None
        or proof.turn_invocation_id == proof.invocation_id
        or type(completion.backend_account_sha256) is not str
        or _UNIT_FILE_SHA256.fullmatch(completion.backend_account_sha256) is None
    ):
        _fail("control2_native_completion_invalid")
    record = {
        "schema_version": 1,
        "activation_id": approval.activation_id,
        "boot_id": approval.boot_id,
        "release_manifest_sha256": sha256(
            encode_control_release_v2(approval.release)
        ).hexdigest(),
        "preparation_sha256": approval.preparation_sha256,
        "approved_journal_sha256": receipt.approved_sha256,
        "consumed_journal_sha256": receipt.consumed_sha256,
        "account_id": profile.profile_id,
        "backend_account_sha256": completion.backend_account_sha256,
        "credential_binding_sha256": sha256(
            profile.credential_binding_id.encode("ascii")
        ).hexdigest(),
        "catalog_observed_at": observed.isoformat().replace("+00:00", "Z"),
        "turn_invocation_id": proof.turn_invocation_id,
        "resume_invocation_id": proof.invocation_id,
        "model": native.model,
        "reasoning": native.reasoning,
    }
    line = json.dumps(record, sort_keys=True, separators=(",", ":"))
    print(f"HIVE_V1_NATIVE_COMPLETION {line}", flush=True)


def _control2_failure_diagnostic(error: Exception) -> tuple[Exception, str]:
    if type(error) is DynamicWorkerCoordinatorDenied:
        cause = error.__cause__
        if type(cause) in (RootSystemBusError, _WorkerHomeNotPublished) or (
            type(cause) is WorkerProjectHandoffError
            and worker_project_diagnostic_code(cause) is not None
        ):
            error = cause
    code = type(error).__name__
    if type(error) is RootSystemBusError:
        code = error.code
    elif type(error) is NativeCodexReadbackError and error.stage is not None:
        code = error.stage
    elif type(error) is WorkerProjectHandoffError:
        code = worker_project_diagnostic_code(error) or code
    elif type(error) is _WorkerHomeNotPublished:
        code = _WORKER_HOME_REFUSAL_CODES.get(str(error), "worker_home_not_published")
    elif (
        type(error) is CanaryProxyError and str(error) in _CONTROL2_RELAY_REFUSAL_CODES
    ):
        code = str(error)
    return error, code


def _report_control2_failure(
    error: Exception, *, include_location: bool = False
) -> None:
    error, code = _control2_failure_diagnostic(error)
    if type(code) is str and re.fullmatch(r"[A-Za-z0-9_]{1,96}", code):
        location = None
        if include_location:
            frame = error.__traceback__
            while frame is not None:
                module = frame.tb_frame.f_globals.get("__name__")
                if type(module) is str and re.fullmatch(
                    r"the_hive(?:\.[a-z0-9_]{1,48}){1,6}", module
                ):
                    location = f"{module}:{frame.tb_lineno}"
                frame = frame.tb_next
        suffix = f" location={location}" if location else ""
        try:
            sys.stderr.write(f"HIVE_CONTROL2_FAILURE {code}{suffix}\n")
            sys.stderr.flush()
        except OSError:
            pass


class _RootAgentStartAttempt(_NonTransferable):
    """One private attempt for the Root service's authorized selection.

    The caller transfers the exclusive buses on a valid run and retains the
    prequalified activation listener lease and sole-acceptor responsibility
    until this attempt joins. It keeps the Root activity live and invokes
    close on shutdown or name loss. The I/O worker uses cooperative
    cancellation outside the dispatcher.
    """

    def __init__(
        self,
        source: _RootAgentStartSource,
        activity: RootRuntimeActivityOwnership | None,
        resources: _RootAgentStartResources,
        pin: _Pid1QualifiedUnitReleasePin,
        enforcement: _SeqpacketEnforcementOperations,
        linux_operations: LinuxOperations | None,
        home_operations: PendingStartOperations,
        *,
        deadline_ns: int,
        listener: socket.socket,
        stdio: _RootV1StdioHandoff | None = None,
        resume_proof: _RootNativeCanaryProof | None = None,
        managed: bool = False,
        managed_request: str | None = None,
        managed_resume_thread_id: str | None = None,
        managed_check: Callable[[], None] | None = None,
        stop_failed_worker: Callable[[Pid1PostStart], None] | None = None,
    ) -> None:
        if (
            (
                activity is not None
                and type(activity) is not RootRuntimeActivityOwnership
            )
            or type(resources) is not _RootAgentStartResources
            or type(pin) is not _Pid1QualifiedUnitReleasePin
            or type(managed) is not bool
            or (
                managed
                and (type(stdio) is not _RootV1StdioHandoff or resume_proof is not None)
            )
            or (
                managed_request is not None
                and (not managed or _CONTROL2_BUS_ID.fullmatch(managed_request) is None)
            )
            or (
                managed_check is not None
                and (not managed or not callable(managed_check))
            )
            or (managed_resume_thread_id is not None and not managed)
            or (
                linux_operations is None
                and (
                    type(resources.observer._process)
                    is not _NativePid1ProcessOperations
                    or enforcement is not resources.observer._process
                    or home_operations is not resources.observer._process
                    or type(stdio) is not _RootV1StdioHandoff
                )
            )
            or (
                resume_proof is not None
                and (
                    type(resume_proof) is not _RootNativeCanaryProof
                    or type(resume_proof.native) is not NativeCodexCanaryProof
                    or type(stdio) is not _RootV1StdioHandoff
                    or stdio.openai_relay is None
                )
            )
        ):
            _fail("root_agent_start_attempt_invalid")
        self._source = source
        self._activity = activity
        self._resources = resources
        self._observer = resources.observer
        self._pin = pin
        self._job_bus = resources.job_bus
        self._listener = listener
        self._enforcement = enforcement
        self._linux_operations = linux_operations
        self._home_operations = home_operations
        self._deadline_ns = deadline_ns
        self._lock = Lock()
        self._used = False
        self._closed = False
        self._stdio = stdio
        self._stdio_cancelled = Event()
        self._canary_proof: _RootNativeCanaryProof | None = None
        self._resume_proof = resume_proof
        self._active_resume: _RootAgentStartAttempt | None = None
        self._activation_binding = None
        self._job_adapter: _DBusSystemdJobConnection | None = None
        self._control2: _Control2Ingress | None = None
        self._managed = managed
        self._managed_request = managed_request
        self._stop_failed_worker = stop_failed_worker
        self._verified_worker_start: Pid1PostStart | None = None
        self._managed_resume_thread_id = managed_resume_thread_id
        self._managed_check = managed_check
        self._managed_ready = False
        self._managed_session: _RootManagedAgentSession | None = None

    def _bind_control2(
        self, ingress: _Control2Ingress, activity: RootRuntimeActivityOwnership
    ) -> None:
        with self._lock:
            if (
                self._closed
                or self._used
                or self._activity is not None
                or self._managed
            ):
                _fail("root_agent_start_attempt_invalid")
            self._control2 = ingress
            self._activity = activity
            self._deadline_ns = ingress.deadline_ns

    def _require_binding(
        self, binding: PendingStartBinding, release: ControlReleaseSpecV2
    ) -> None:
        if type(binding) is not PendingStartBinding or binding.release is not release:
            _fail("root_agent_start_binding_invalid")
        ingress = self._control2
        if ingress is not None and (
            binding.logical_principal_id != ingress.permit.canary_principal_id
            or type(binding.identity) is not BrokerIdentity
            or binding.identity.agent_id != ingress.permit.canary_principal_id
        ):
            _fail("root_agent_start_binding_invalid")

    def close(self) -> None:
        """Synchronously revoke an uncommitted claim without waiting for cleanup."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stdio_cancelled.set()
            if self._job_adapter is not None:
                self._job_adapter.close()
            resume = self._active_resume
            discard = getattr(self, "_managed_ready", False)
        if resume is not None:
            resume.close()
        if discard:
            self._discard_managed_session()

    def _discard_managed_session(self) -> None:
        with self._lock:
            session = getattr(self, "_managed_session", None)
            self._managed_session = None
            post = getattr(self, "_verified_worker_start", None)
            self._verified_worker_start = None
        try:
            if post is not None:
                if session is None:
                    self._stop_failed_worker(post)
                else:
                    session.abort_worker()
        except Exception as error:
            _report_control2_failure(error)
        finally:
            if session is not None:
                session.close()

    def take_managed_session(self) -> _RootManagedAgentSession:
        """Transfer ownership once after the whole attempt has committed."""
        with self._lock:
            session = self._managed_session
            if self._closed or not self._managed_ready or session is None:
                _fail("root_agent_managed_session_unavailable")
            self._managed_session = None
            self._verified_worker_start = None
            return session

    def _require_active(self) -> None:
        self._require_managed_authority()
        self._require_live_attempt()

    def _require_managed_authority(self) -> None:
        check = getattr(self, "_managed_check", None)
        if check is not None:
            check()

    def _require_live_attempt(self) -> None:
        with self._lock:
            if self._closed:
                _fail("root_agent_start_attempt_closed")
        with self._effect_guard():
            pass

    @contextmanager
    def _effect_guard(self) -> Iterator[None]:
        # Called under the PendingStart lock. Host state never calls back into
        # the pending record or takes the attempt lock.
        host = self._observer._host
        activity = self._activity
        if type(host) is not FleetRootRuntimeHost:
            _fail("root_agent_start_activity_invalid")
        with host._lock:
            record = host._activities.get(id(activity))
            if (
                not host._reconciled
                or record is None
                or record.ownership is not activity
                or record.category is not _ActivityKind.PRINCIPAL_OR_AGENT
                or record.host_generation != host._host_generation
                or activity.host_generation != record.host_generation
                or activity.begin_epoch != record.begin_epoch
            ):
                _fail("root_agent_start_activity_invalid")
            if self._control2 is not None:
                self._control2.require_live_locked(host)
            yield

    def _run_job(
        self, adapter: _DBusSystemdJobConnection, mcs_pair: str, unit: str
    ) -> None:
        try:
            self._require_live_attempt()
            timeout = (self._deadline_ns - _pid1_now(self._deadline_ns)) / 10**9
            job = _SystemdJobOperations(
                adapter, mcs_pair, self._observer._owner, timeout=timeout
            )
            job.start_unit(unit, "fail")
            if job.unit_is_active(unit) is not True:
                _fail("root_agent_start_unit_inactive")
        except BaseException:
            self._stdio_cancelled.set()
            adapter.close()
            raise

    def _require_listener(self) -> None:
        listener = self._listener
        if (
            type(listener) is not socket.socket
            or listener.family is not socket.AF_UNIX
            or listener.type is not socket.SOCK_SEQPACKET
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN)
            != socket.AF_UNIX
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            != socket.SOCK_SEQPACKET
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getblocking()
            or os.get_blocking(listener.fileno())
        ):
            _fail("root_agent_start_listener_invalid")

    def _require_submission(self, pending: PendingStart) -> int:
        pending.wait_for_submission(deadline_ns=self._deadline_ns)
        self._require_active()
        return self._deadline_ns - _pid1_now(self._deadline_ns)

    def _wait_for_input(self, connection: socket.socket, pending: PendingStart) -> None:
        poller = select.poll()
        poller.register(connection, select.POLLIN)
        while True:
            remaining = self._require_submission(pending)
            # Check cooperative revocation while borrowing the listener or
            # while the worker still owns the accepted socket.
            events = poller.poll(min((remaining + 999_999) // 1_000_000, 50))
            if not events:
                continue
            flags = events[0][1]
            if not flags & select.POLLIN or flags & (select.POLLERR | select.POLLNVAL):
                _fail("root_agent_start_socket_unavailable")
            return

    def _serve_claim(
        self,
        reference: _Pid1UnitReference,
        pending: PendingStart,
        stdio_leases: ExitStack | None,
    ) -> tuple[AgentStartEnvelope, Pid1PostStart, int | None]:
        self._wait_for_input(self._listener, pending)
        connection = None
        failure = None
        try:
            # Serialize the one nonblocking accept with close, pending
            # cancellation and Root authority loss in that lock order.
            with self._lock:
                if self._closed:
                    _fail("root_agent_start_attempt_closed")
                with pending._lease_submitted_accept(deadline_ns=self._deadline_ns):
                    _pid1_now(self._deadline_ns)
                    connection, _ = self._listener.accept()
            self._require_submission(pending)
            connection.setblocking(False)
            self._wait_for_input(connection, pending)
            self._require_submission(pending)
            if stdio_leases is None:
                post, pidfd = reference.read_post_start(), None
            else:
                post, pidfd = stdio_leases.enter_context(reference.lease_post_start())
            if getattr(self, "_stop_failed_worker", None) is not None:
                self._verified_worker_start = post
            current = self._source.read_current_binding(deadline_ns=self._deadline_ns)
            self._require_binding(current, reference.release)
            self._require_submission(pending)
            native_peer = self._native_peer_verifier(
                reference, post, pidfd, current.identity.mcs_pair
            )
            envelope = serve_connected_agent_start_once(
                connection,
                self._enforcement,
                self._linux_operations,
                pending,
                current,
                post,
                deadline_ns=self._deadline_ns,
                native_peer=native_peer,
            )
            return envelope, post, pidfd
        except BaseException as exc:
            failure = exc
            raise
        finally:
            # The one-shot exchange closes the socket on every outcome after
            # adoption. Before that, the accepting worker owns the live fd.
            if connection is not None and connection.fileno() >= 0:
                try:
                    connection.close()
                except BaseException:
                    if failure is None:
                        raise
                    BaseException.add_note(
                        failure, "root agent start socket cleanup failed"
                    )

    def _native_peer_verifier(
        self,
        reference: _Pid1UnitReference,
        post: Pid1PostStart,
        pidfd: int | None,
        mcs_pair: str,
    ) -> Callable[[socket.socket], AgentStartPeerObservation] | None:
        if self._linux_operations is not None:
            return None
        process = self._observer._process
        if type(process) is not _NativePid1ProcessOperations or not _pid1_fd_valid(
            pidfd
        ):
            _fail("root_agent_native_peer_invalid")
        expected = pidfs_identity(pidfd)

        def verify(connection: socket.socket) -> AgentStartPeerObservation:
            options = _ConnectedSeqpacketSocketOptions(connection, process)
            credentials = options.peer_credentials()
            if credentials != (post.main_process.pid, post.agent_uid, post.agent_gid):
                _fail("root_agent_native_peer_invalid")
            if options.selinux_enforcing() is not True:
                _fail("root_agent_native_peer_invalid")
            raw_label = options.peer_security_context()
            if not raw_label.endswith(b"\0"):
                raw_label += b"\0"
            label = _agent_start_security_context(raw_label, mcs_pair)
            with options.acquire_peer_pidfd() as peer_pidfd:
                if peer_pidfd == pidfd or pidfs_identity(peer_pidfd) != expected:
                    _fail("root_agent_native_peer_invalid")
                process.require_alive(peer_pidfd)
                with reference.lease_post_start() as (observed, observed_pidfd):
                    if observed != post or pidfs_identity(observed_pidfd) != expected:
                        _fail("root_agent_native_peer_invalid")
                process.require_alive(peer_pidfd)
                process.require_alive(pidfd)
                if pidfs_identity(pidfd) != expected:
                    _fail("root_agent_native_peer_invalid")
            return AgentStartPeerObservation(
                *credentials,
                post.main_process.start_time,
                post.cgroup_dev,
                post.cgroup_ino,
                post.unit_name,
                post.invocation_id,
                post.unit_generation,
                mcs_pair,
                label,
            )

        return verify

    def _lease_stdio(
        self, binding: PendingStartBinding
    ) -> AbstractContextManager[_V1StdioListener | None]:
        stdio = self._stdio
        if stdio is None:
            return nullcontext()
        if (
            type(stdio) is not _RootV1StdioHandoff
            or type(stdio.logical_principal_id) is not str
            or stdio.logical_principal_id != binding.logical_principal_id
            or stdio.logical_principal_id.startswith("dw-")
            != (stdio.worker_project is not None)
            or (stdio.worker_project is not None)
            != (stdio.worker_permissions is not None)
        ):
            _fail("root_agent_stdio_binding_invalid")
        if stdio.worker_project is not None:
            view, workspace = stdio.worker_project
            if (
                not getattr(self, "_managed", False)
                or stdio.openai_relay is None
                or stdio.review_assignment is not None
                or type(view) is not DirectoryIdentity
                or type(workspace) is not NativeWorkerWorkspace
                or type(stdio.worker_permissions) is not WorkerPermissionReceipt
                or workspace.path != WORKER_WORKSPACE_PATH
                or workspace.source_identity != (view.dev, view.ino)
            ):
                raise RootSystemBusError("root_agent_stdio_binding_invalid")
        relay = stdio.openai_relay
        if relay is not None:
            self._require_stdio_relay(binding, stdio, relay)
        elif getattr(binding, "gemini_selection", None) is not None:
            _fail("root_agent_gemini_scope_invalid")
        listener = lease_v1_stdio_listener(
            stdio.directory,
            stdio.group_id,
            binding,
            self._enforcement,
            deadline_ns=self._deadline_ns,
            cancelled=self._stdio_cancelled,
        )
        if relay is None:
            return listener
        return self._lease_launcher_stdio(binding, stdio, relay, listener)

    def _require_stdio_relay(
        self,
        binding: PendingStartBinding,
        stdio: _RootV1StdioHandoff,
        relay: OpenAICanaryRelayBinding,
    ) -> None:
        gemini = getattr(binding, "gemini_selection", None) is not None
        denied = (
            "root_agent_gemini_scope_invalid"
            if gemini
            else "root_agent_openai_scope_invalid"
        )
        relay_deadline = self._deadline_ns
        if stdio.worker_relay_deadline_ns is not None:
            relay_deadline = stdio.worker_relay_deadline_ns
            if (
                stdio.worker_project is None
                or type(relay_deadline) is not int
                or relay_deadline < self._deadline_ns
            ):
                _fail(denied)
        if (
            type(relay) is not OpenAICanaryRelayBinding
            or relay.upstream
            is not (RelayUpstream.GEMINI if gemini else RelayUpstream.OPENAI)
            or type(self._source) is not _RootRegistryAgentStartSource
            or relay.deadline_ns != relay_deadline
            or type(stdio.native_executable_mode) is not int
            or stdio.native_executable_mode not in (0o555, 0o755)
            or relay.release_manifest_sha256
            != sha256(encode_control_release_v2(binding.release)).hexdigest()
        ):
            _fail(denied)
        if gemini:
            if (
                not relay.managed
                or stdio.worker_project is None
                or type(stdio.worker_permissions) is not WorkerPermissionReceipt
                or stdio.staged_auth_sha256 is not None
                or stdio.review_assignment is not None
                or relay.worker_principal_id != binding.logical_principal_id
                or relay.worker_mcs_pair != binding.identity.mcs_pair
                or relay.teamlead_slot is not None
                or not self._source.allows_gemini_worker_relay(
                    binding, stdio.worker_permissions
                )
            ):
                _fail(denied)
        elif (
            not self._source.allows_openai_relay(
                binding.logical_principal_id, stdio.worker_permissions
            )
            or type(stdio.staged_auth_sha256) is not str
            or _UNIT_FILE_SHA256.fullmatch(stdio.staged_auth_sha256) is None
        ):
            _fail(denied)
        approval = self._activation_binding
        if relay.managed:
            if (
                not getattr(self, "_managed", False)
                or approval is not None
                or relay.activation_id != self._managed_request
                or relay.boot_id != _control2_boot_id()
                or self._managed_check is None
            ):
                _fail(denied)
            self._managed_check()
        elif (
            getattr(self, "_managed", False)
            or type(approval) is not _activation_journal._V1ActivationBinding
            or approval.release is not binding.release
            or approval.principal_id != binding.logical_principal_id
            or relay.activation_id != approval.activation_id
            or relay.boot_id != approval.boot_id
        ):
            _fail(denied)
        encode_openai_canary_relay_binding(relay)

    @contextmanager
    def _lease_worker_project(
        self, binding: PendingStartBinding
    ) -> Iterator[NativeWorkerWorkspace | None]:
        stdio = self._stdio
        if stdio is None or stdio.worker_project is None:
            yield None
            return
        view, workspace = stdio.worker_project
        with ExitStack() as held:
            try:
                self._require_worker_project_grant(binding, stdio)
                runtime = held.enter_context(
                    _NativePid1ProcessOperations()._lease(
                        os.open,
                        DIRECTORY_PATH,
                        _DIRECTORY_FLAGS | os.O_NOFOLLOW,
                    )
                )
                info = os.fstat(runtime)
                if DirectoryIdentity(
                    info.st_dev, info.st_ino, info.st_mode
                ) != stdio.directory or (info.st_uid, info.st_gid, info.st_mode) != (
                    0,
                    stdio.group_id,
                    stat.S_IFDIR | 0o750,
                ):
                    raise ValueError("root_worker_project_mount_unverified")
                descriptor = held.enter_context(
                    lease_worker_project_mount(
                        runtime, binding.identity.mcs_pair, view
                    ),
                )
                writable = held.enter_context(
                    lease_worker_project_mount(
                        runtime, binding.identity.mcs_pair, view, writable=True
                    ),
                )
                write_root_fds = held.enter_context(
                    workspace.lease_writable_roots(writable)
                )
            except (OSError, ValueError, NativeBindingError):
                raise RootSystemBusError(
                    "root_worker_project_mount_unverified"
                ) from None
            yield replace(
                workspace, source_fd=descriptor, write_root_fds=write_root_fds
            )

    def _require_worker_project_grant(
        self, binding: PendingStartBinding, stdio: _RootV1StdioHandoff
    ) -> None:
        source = self._source
        if (
            type(source) is not _RootRegistryAgentStartSource
            or type(source._selection) is not _PreparedRootWorkerSelection
            or source._selection.permissions != stdio.worker_permissions
        ):
            raise RootSystemBusError("root_worker_project_start_unverified")
        source.verify_current_selection(deadline_ns=self._deadline_ns)
        if type(source._registry_bytes) is not bytes:
            _fail("root_worker_project_start_unverified")
        try:
            snapshot = _decode_pool_snapshot(source._registry_bytes)
            selection = source.require_worker_selection(snapshot)
        except (OSError, ValueError, RecursionError):
            raise RootSystemBusError("root_worker_project_start_unverified") from None
        if (
            binding.snapshot_generation != snapshot.generation
            or binding.logical_principal_id != source._selection.principal.principal_id
            or (binding.gemini_selection or binding.codex_selection) != selection
        ):
            _fail("root_worker_project_start_unverified")

    @contextmanager
    def _lease_launcher_stdio(
        self,
        binding: PendingStartBinding,
        stdio: _RootV1StdioHandoff,
        relay: OpenAICanaryRelayBinding,
        listener: AbstractContextManager[_V1StdioListener],
    ) -> Iterator[_V1StdioListener]:
        unit = "the-hive-home-broker.service"
        deadline = self._deadline_ns
        observer = self._observer
        if stdio.worker_project is not None and (
            relay.worker_principal_id != stdio.logical_principal_id
            or relay.worker_mcs_pair != binding.identity.mcs_pair
        ):
            _fail("root_worker_project_start_unverified")
        if stdio.worker_project is None and relay.worker_mcs_pair is not None:
            _fail("root_agent_openai_scope_invalid")
        teamlead_slot = relay.teamlead_slot
        if (
            type(self._source) is _RootRegistryAgentStartSource
            and self._source._teamlead_slot != teamlead_slot
        ):
            _fail("root_agent_openai_scope_invalid")
        if teamlead_slot is not None:
            source = self._source
            if (
                type(source) is not _RootRegistryAgentStartSource
                or stdio.worker_project is not None
                or teamlead_slot.principal_id != stdio.logical_principal_id
                or teamlead_slot.mcs_pair != binding.identity.mcs_pair
                or teamlead_slot.profile_id != source._profile.profile_id
            ):
                _fail("root_agent_openai_scope_invalid")
        observer._check_owner(deadline)
        service = observer._service(unit, deadline)
        if (
            service.main_pid != os.getpid()
            or service.control_group != f"/system.slice/{unit}"
            or service.invocation_id != os.environ.get("INVOCATION_ID")
            or observer._process.read_enforcing() is not True
        ):
            _fail("root_agent_broker_invocation_invalid")

        def verify_label(proc_fd: int) -> None:
            if (
                observer._process.read_proc_label(proc_fd)
                != b"system_u:system_r:the_hive_home_broker_t:s0"
            ):
                _fail("root_agent_broker_invocation_invalid")

        borrow = partial(_borrow_pid1_fd, deadline, set())
        with borrow(observer._process.lease_pidfd(service.main_pid)) as pidfd:
            observer._checked_main_process(
                unit,
                service,
                pidfd,
                deadline,
                borrow,
                check_proc=verify_label,
                root_identity=True,
            )
            preparation = AgentLauncherPreparationV2(
                relay.activation_id,
                relay.boot_id,
                relay.release_manifest_sha256,
                binding.identity.mcs_pair,
                service.main_pid,
                *pidfs_identity(pidfd),
                binding.executable,
                stdio.native_executable_mode,
                deadline,
                stdio.staged_auth_sha256,
                review_view=stdio.review_assignment.view_directory
                if stdio.review_assignment
                else None,
                review_manifest_sha256=stdio.review_assignment.view_sha256
                if stdio.review_assignment
                else None,
                worker_view=stdio.worker_project[0]
                if stdio.worker_project is not None
                else None,
                worker_principal_id=stdio.logical_principal_id
                if stdio.worker_project is not None
                else None,
                worker_write_roots=stdio.worker_project[1].write_roots
                if stdio.worker_project is not None
                else (),
                teamlead_slot=teamlead_slot,
                gemini_selection=binding.gemini_selection,
            )
            with (
                lease_v1_agent_launcher_credential(
                    preparation, stdio.directory, stdio.group_id
                ),
                listener as handoff,
            ):
                yield handoff

    def _verify_stdio(
        self,
        reference: _Pid1UnitReference,
        leases: ExitStack,
        listener: _V1StdioListener,
        envelope: AgentStartEnvelope,
        post: Pid1PostStart,
        pidfd: int | None,
    ) -> socket.socket:
        stdio = self._stdio
        if type(stdio) is not _RootV1StdioHandoff or not _pid1_fd_valid(pidfd):
            _fail("root_agent_stdio_binding_invalid")
        self._require_active()
        accepted = leases.enter_context(listener.accept_once())
        native_peer = self._native_peer_verifier(
            reference, post, pidfd, envelope.principal.mcs_pair
        )
        stream = leases.enter_context(
            accepted.lease_authenticated(
                envelope, post, pidfd, self._linux_operations, native_peer=native_peer
            )
        )
        self._source.verify_current_selection(deadline_ns=self._deadline_ns)
        self._require_active()
        credentials = post.main_process.pid, post.agent_uid, post.agent_gid
        if stdio.openai_relay is not None:
            if envelope.gemini_selection is not None:
                # The launcher's ready marker can arrive immediately after the relay grant.
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            allow_prequalified_v1_proxy(
                stream,
                credentials,
                stdio.openai_relay.agent_namespace_cookie,
                deadline_ns=self._deadline_ns,
                cancelled=self._stdio_cancelled,
            )
        elif not self._managed:
            proof_readback(
                stream,
                credentials,
                envelope.codex_selection,
                envelope.principal.mcs_pair,
                deadline_ns=self._deadline_ns,
                cancelled=self._stdio_cancelled,
                principal_id=envelope.principal.agent_id,
            )
        self._require_active()
        return stream

    def _check_started_stdio(self, stream: socket.socket, pidfd: int | None) -> None:
        if not _pid1_fd_valid(pidfd):
            _fail("root_agent_stdio_binding_invalid")
        _require_open_peer(stream)
        self._observer._process.require_alive(pidfd)
        self._source.verify_current_selection(deadline_ns=self._deadline_ns)
        self._require_active()

    @contextmanager
    def _authorize_native_request(
        self, stream: socket.socket, pidfd: int | None
    ) -> Iterator[None]:
        if not _pid1_fd_valid(pidfd):
            _fail("root_agent_stdio_binding_invalid")
        _require_open_peer(stream)
        self._source.verify_current_selection(deadline_ns=self._deadline_ns)
        check = getattr(self, "_managed_check", None)
        if check is not None:
            check()
        with self._lock:
            if self._closed:
                _fail("root_agent_start_attempt_closed")
            with self._effect_guard():
                self._observer._process.require_alive(pidfd)
                yield

    def _start_managed_transport(
        self,
        stream: socket.socket,
        post: Pid1PostStart,
        pidfd: int,
        envelope: AgentStartEnvelope,
        mcs_pair: str,
        worker_workspace: NativeWorkerWorkspace | None,
        worker_cgroup_fd: int | None,
    ) -> NativeCodexManagedThread | _RootManagedGeminiWorker:
        stdio = self._stdio
        credentials = (post.main_process.pid, post.agent_uid, post.agent_gid)
        if envelope.gemini_selection is not None:
            if (
                worker_workspace is None
                or stdio.openai_relay is None
                or stdio.openai_relay.upstream is not RelayUpstream.GEMINI
                or self._managed_resume_thread_id is not None
                or not _pid1_fd_valid(worker_cgroup_fd)
            ):
                _fail("root_agent_gemini_scope_invalid")
            from the_hive.fleet_gemini_worker_stream import confirm_gemini_worker_ready

            confirm_gemini_worker_ready(
                stream,
                credentials,
                agent_pidfd=pidfd,
                deadline_ns=self._deadline_ns,
                cancelled=self._stdio_cancelled,
            )
            return _RootManagedGeminiWorker(envelope.gemini_selection)
        return start_managed_thread(
            stream,
            credentials,
            envelope.codex_selection,
            mcs_pair,
            agent_id=envelope.principal.agent_id,
            resume_thread_id=self._managed_resume_thread_id,
            deadline_ns=self._deadline_ns,
            cancelled=self._stdio_cancelled,
            authorize=partial(self._authorize_native_request, stream, pidfd),
            review_workspace=stdio.review_assignment is not None,
            worker_workspace=worker_workspace,
            defer_worker_executor=worker_workspace is not None,
            teamlead_worker_orders=stdio.review_assignment is None
            and worker_workspace is None,
        )

    def _run_prepared(
        self,
        reference: _Pid1UnitReference,
        pending: PendingStart,
        mcs_pair: str,
        listener: _V1StdioListener | None,
        *,
        worker_workspace: NativeWorkerWorkspace | None = None,
    ) -> _RootNativeCanaryProof | None:
        adapter = _DBusSystemdJobConnection(
            self._job_bus, self._observer._owner, mcs_pair, pending_start=pending
        )
        canary_proof = None
        with ExitStack() as handoff, ThreadPoolExecutor(max_workers=1) as jobs:
            managed = None
            worker_cgroup_fd = None
            try:
                with self._lock:
                    self._job_adapter = adapter
                    if self._closed:
                        _fail("root_agent_start_attempt_closed")
                # The selection owner holds the pinned Registry read through
                # StartUnit. The dispatcher checks the live attempt again and
                # PendingStart guards the actual submission under host authority.
                self._require_managed_authority()
                job = jobs.submit(self._run_job, adapter, mcs_pair, pending.unit_name)
                with ExitStack() as stdio_leases:
                    envelope, post, pidfd = self._serve_claim(
                        reference,
                        pending,
                        stdio_leases if listener is not None else None,
                    )
                    stream = (
                        self._verify_stdio(
                            reference, stdio_leases, listener, envelope, post, pidfd
                        )
                        if listener is not None
                        else None
                    )
                    job.result(
                        timeout=(self._deadline_ns - _pid1_now(self._deadline_ns))
                        / 10**9
                    )
                    if stream is not None:
                        self._check_started_stdio(stream, pidfd)
                        stdio = self._stdio
                        credentials = (
                            post.main_process.pid,
                            post.agent_uid,
                            post.agent_gid,
                        )
                        if self._managed:
                            if worker_workspace is not None:
                                operations = self._observer._process
                                with (
                                    operations.lease_cgroup_root() as root,
                                    operations.lease_cgroup(
                                        root, f"/system.slice/{post.unit_name}"
                                    ) as group,
                                ):
                                    if operations.cgroup_identity(group) != (
                                        post.cgroup_dev,
                                        post.cgroup_ino,
                                    ):
                                        _fail("root_agent_managed_cleanup_unconfirmed")
                                    worker_cgroup_fd = os.dup(group)
                                    handoff.callback(os.close, worker_cgroup_fd)
                            thread = self._start_managed_transport(
                                stream,
                                post,
                                pidfd,
                                envelope,
                                mcs_pair,
                                worker_workspace,
                                worker_cgroup_fd,
                            )
                            self._check_started_stdio(stream, pidfd)
                            owned_stream = handoff.enter_context(stream.dup())
                            owned_stream.setblocking(False)
                            owned_pidfd = os.dup(pidfd)
                            handoff.callback(os.close, owned_pidfd)
                            managed = (thread, post, owned_stream, owned_pidfd)
                        elif stdio is not None and stdio.openai_relay is not None:
                            resume = self._resume_proof
                            if resume is None:
                                native = proof_canary_model_turn(
                                    stream,
                                    credentials,
                                    envelope.codex_selection,
                                    envelope.principal.mcs_pair,
                                    deadline_ns=self._deadline_ns,
                                    cancelled=self._stdio_cancelled,
                                    authorize_turn=partial(
                                        self._authorize_native_request, stream, pidfd
                                    ),
                                )
                            else:
                                native = resume.native
                                if (native.model, native.reasoning) != (
                                    envelope.codex_selection.model,
                                    envelope.codex_selection.reasoning,
                                ):
                                    _fail("root_agent_openai_scope_invalid")
                                verify_canary_resume(
                                    stream,
                                    credentials,
                                    native,
                                    envelope.principal.mcs_pair,
                                    deadline_ns=self._deadline_ns,
                                    cancelled=self._stdio_cancelled,
                                )
                            self._check_started_stdio(stream, pidfd)
                            stream.shutdown(socket.SHUT_WR)
                            reference.wait_for_completed_invocation(
                                post, pidfd, self._stdio_cancelled
                            )
                            canary_proof = _RootNativeCanaryProof(
                                native, post.invocation_id
                            )
            finally:
                try:
                    closed = adapter.close_and_wait(self._deadline_ns / 10**9)
                except Exception:
                    closed = False
            if not closed:
                _fail("root_agent_start_job_cleanup_unconfirmed")
            if managed is not None:
                with self._lock:
                    if self._closed:
                        _fail("root_agent_start_attempt_closed")
                    self._managed_session = _RootManagedAgentSession(
                        *managed,
                        handoff.pop_all(),
                        worker_cgroup_fd=worker_cgroup_fd,
                        worker_project_identity=worker_workspace.source_identity
                        if worker_workspace is not None
                        else None,
                        worker_permissions=self._stdio.worker_permissions
                        if self._stdio is not None
                        else None,
                        stop_failed_worker=getattr(self, "_stop_failed_worker", None),
                    )
        return canary_proof

    def _run(self) -> _RootNativeCanaryProof | None:
        deadline_ns = self._deadline_ns
        self._require_active()
        _pid1_now(deadline_ns)
        self._require_listener()
        resume = self._resume_proof
        selection = (
            self._source.lease_current_selection(deadline_ns=deadline_ns)
            if resume is None
            else nullcontext()
        )
        with selection:
            binding = self._source.read_current_binding(deadline_ns=deadline_ns)
            self._require_binding(binding, self._pin.release)
            activation = self._activation_binding
            if activation is not None:
                registry_bytes = self._source._registry_bytes
                if (
                    type(registry_bytes) is not bytes
                    or activation.registry_generation != binding.snapshot_generation
                    or activation.registry_sha256 != sha256(registry_bytes).hexdigest()
                    or activation.principal_id != binding.logical_principal_id
                    or activation.release is not self._pin.release
                ):
                    _fail("control2_activation_selection_mismatch")
            mcs_pair = binding.identity.mcs_pair
            with self._observer.lease_start_unit(
                mcs_pair,
                self._pin,
                deadline_ns=deadline_ns,
                prior_invocation_id=resume.invocation_id
                if resume is not None
                else None,
                managed_start=self._managed,
            ) as reference:
                with (
                    self._source.lease_home_parent(deadline_ns=deadline_ns) as (
                        parent_fd,
                        parent_identity,
                    ),
                    PendingStart._from_prepared_state_directory(
                        binding,
                        reference.pre_start,
                        parent_fd,
                        parent_identity,
                        deadline_ns=deadline_ns,
                        operations=self._home_operations,
                        effect_guard=self._effect_guard,
                    ) as pending,
                    self._lease_stdio(binding) as stdio_listener,
                    self._lease_worker_project(binding) as worker_workspace,
                ):
                    self._require_active()
                    reference.require_pre_start_current()
                    self._source.verify_current_selection(deadline_ns=deadline_ns)
                    proof = self._run_prepared(
                        reference,
                        pending,
                        mcs_pair,
                        stdio_listener,
                        worker_workspace=worker_workspace,
                    )
                if proof is not None and resume is None:
                    # Preserve the PID1 reference and the worker's Registry
                    # qualification until the same worker finishes resume.
                    return self._resume_completed_canary(proof)
                return proof

    def run(self) -> tuple[int, str, str]:
        if current_thread() is main_thread() or GLib.MainContext.default().is_owner():
            return _unavailable_dynamic_teamlead_control2_result()
        with self._lock:
            if (
                self._used
                or self._closed
                or self._activity is None
                or not self._resources._take()
            ):
                return _unavailable_dynamic_teamlead_control2_result()
            self._used = True
        committed = False
        try:
            try:
                canary_proof = self._run()
            finally:
                try:
                    if not self._observer._reference_attempted:
                        self._observer._connection.close()
                finally:
                    if self._job_adapter is None:
                        self._job_bus.close()
            with self._lock:
                if self._closed:
                    return _unavailable_dynamic_teamlead_control2_result()
                with self._effect_guard():
                    _pid1_now(self._deadline_ns)
                    if self._managed and self._managed_session is None:
                        _fail("root_agent_managed_session_unavailable")
                    self._canary_proof = canary_proof
                    self._managed_ready = self._managed
                    committed = True
                    return _started_dynamic_teamlead_control2_result()
        except Exception as error:
            stdio = getattr(self, "_stdio", None)
            if self._activation_binding is not None or (
                self._managed and stdio is not None and stdio.worker_project is not None
            ):
                _report_control2_failure(
                    error,
                    include_location=stdio is not None
                    and stdio.worker_project is not None,
                )
            return _unavailable_dynamic_teamlead_control2_result()
        finally:
            if not committed:
                self._discard_managed_session()

    def _resume_completed_canary(
        self, proof: _RootNativeCanaryProof
    ) -> _RootNativeCanaryProof:
        """Use the same Control2 ownership to resume once on a fresh Agent unit."""
        self._require_active()
        source, observer = self._source, self._observer
        ingress = self._control2
        issued = observer._issued_unit_pin
        deadline_ns = self._deadline_ns
        if (
            type(source) is not _RootRegistryAgentStartSource
            or type(proof) is not _RootNativeCanaryProof
            or type(ingress) is not _Control2Ingress
            or ingress.attempt is not self
            or type(self._activation_binding)
            is not _activation_journal._V1ActivationBinding
            or self._resume_proof is not None
            or type(observer._process) is not _NativePid1ProcessOperations
            or issued is None
            or issued[0] is not self._pin
        ):
            _fail("root_agent_resume_invalid")
        files = issued[1]
        with (
            self._lease_native_system_bus() as observe_bus,
            self._lease_native_system_bus(mainloop=DBusGMainLoop()) as job_bus,
        ):
            next_observer = _Pid1StartObserver(
                observe_bus,
                observer._owner,
                observer._host,
                observer._runner_units,
                process=observer._process,
                pid1_unit_view=observer._pid1_unit_view,
            )
            pin = next_observer.qualify_unit_release_pin(
                None,
                self._pin.release,
                files.profile,
                source.read_current_binding(deadline_ns=deadline_ns).identity.mcs_pair,
                deadline_ns=deadline_ns,
            )
            with _RootAgentStartResources(next_observer, job_bus) as resources:
                resume = _RootAgentStartAttempt(
                    source,
                    None,
                    resources,
                    pin,
                    self._enforcement,
                    self._linux_operations,
                    self._home_operations,
                    deadline_ns=deadline_ns,
                    listener=self._listener,
                    stdio=self._stdio,
                    resume_proof=proof,
                )
                resume._activation_binding = self._activation_binding
                resume._bind_control2(ingress, self._activity)
                with self._lock:
                    if self._closed or self._active_resume is not None:
                        _fail("root_agent_resume_invalid")
                    self._active_resume = resume
                if resume.run() != _started_dynamic_teamlead_control2_result():
                    _fail("root_agent_resume_unconfirmed")
                confirmed = resume._canary_proof
                if (
                    type(confirmed) is not _RootNativeCanaryProof
                    or confirmed.native is not proof.native
                    or confirmed.invocation_id == proof.invocation_id
                ):
                    _fail("root_agent_resume_unconfirmed")
                return replace(confirmed, turn_invocation_id=proof.invocation_id)

    @staticmethod
    @contextmanager
    def _lease_native_system_bus(*, mainloop=None) -> Iterator[dbus.bus.BusConnection]:
        bus = None
        try:
            bus = dbus.SystemBus(private=True, mainloop=mainloop)
            bus.set_exit_on_disconnect(False)
            yield bus
        finally:
            if bus is not None and bus.get_is_connected():
                bus.close()


class TrustedPrincipalGrantConsumer:
    """Trusted follow-up consumer for one authenticated system-bus handoff."""

    __slots__ = (
        "_bound_service",
        "_closed",
        "_context",
        "_credential_bus",
        "_credential_reader",
        "_operations",
        "_principal_resolver",
        "_projection_provider",
        "_boundary",
        "_active_start",
        "_runner_lock",
        "_runner_records",
        "_system_bus",
    )

    def __init__(
        self,
        context: TrustedPrincipalGrantContext,
        principal_resolver: RuntimePrincipalResolver,
        projection_provider: CredentialProjectionProvider,
        boundary: BrokerSystemBoundary,
        *,
        private_bus_address: str | None = None,
        _operations: _PeerOperations | None = None,
        _credential_reader: Callable[[str], object] | None = None,
    ) -> None:
        if (
            type(context) is not TrustedPrincipalGrantContext
            or type(boundary) is not BrokerSystemBoundary
        ):
            _fail("trusted_consumer_configuration_invalid")
        credential_bus = None
        system_bus = None
        try:
            if _credential_reader is None:
                credential_bus = (
                    dbus.SystemBus(private=True)
                    if private_bus_address is None
                    else dbus.bus.BusConnection(private_bus_address)
                )
                daemon = dbus.Interface(
                    credential_bus.get_object(_DBUS_NAME, _DBUS_PATH),
                    _DBUS_INTERFACE,
                )
                credential_reader = daemon.GetConnectionCredentials
            else:
                credential_reader = _credential_reader
            if _operations is None:
                system_bus = dbus.SystemBus(private=True)
                operations = _LinuxPeerOperations(system_bus)
            else:
                operations = _operations
        except Exception:
            for bus in (system_bus, credential_bus):
                if bus is not None:
                    try:
                        bus.close()
                    except Exception:
                        pass
            _fail("trusted_consumer_configuration_invalid")
        self._context = context
        self._principal_resolver = principal_resolver
        self._projection_provider = projection_provider
        self._boundary = boundary
        self._active_start: _ActiveStart | None = None
        self._runner_lock = Lock()
        self._runner_records: dict[int, _DynamicTeamleadRunnerRecord] = {}
        self._credential_bus = credential_bus
        self._system_bus = system_bus
        self._credential_reader = credential_reader
        self._operations = operations
        self._bound_service: HomeBrokerControlService | None = None
        self._closed = False

    def _bind_service(self, service: HomeBrokerControlService) -> None:
        if (
            self._closed
            or self._bound_service is not None
            or type(service) is not HomeBrokerControlService
        ):
            _fail("trusted_consumer_configuration_invalid")
        self._bound_service = service

    def _ensure_start_available(self, service: HomeBrokerControlService) -> None:
        with self._runner_lock:
            if (
                self._closed
                or service is not self._bound_service
                or self._active_start is not None
            ):
                _fail("trusted_consumer_start_active")

    def _reattest(
        self,
        service: HomeBrokerControlService,
        attestation: RootSystemBusPeerAttestation,
    ) -> KernelPeerEvidence:
        if (
            self._closed
            or service is not self._bound_service
            or type(attestation) is not RootSystemBusPeerAttestation
            or attestation.service_generation != service._generation
        ):
            _fail("trusted_consumer_attestation_invalid")
        observed = _attest_peer(
            attestation.bus_unique_name,
            self._credential_reader,
            self._operations,
            service._release,
        )
        if (
            observed.pid != attestation.pid
            or observed.uid != attestation.uid
            or observed.effective_gid != attestation.effective_gid
            or observed.groups != attestation.groups
            or observed.start_time != attestation.start_time
            or observed.cgroup_device != attestation.cgroup_device
            or observed.cgroup_inode != attestation.cgroup_inode
            or observed.unit_name != attestation.unit_name
            or observed.invocation_id != attestation.invocation_id
            or observed.selinux_context != attestation.selinux_context
            or observed.mcs_pair != attestation.mcs_pair
        ):
            _fail("trusted_consumer_attestation_drifted")
        return KernelPeerEvidence(
            observed.pid,
            observed.uid,
            observed.effective_gid,
            observed.start_time,
            observed.cgroup_device,
            observed.cgroup_inode,
            service._generation,
            observed.invocation_id,
            observed.mcs_pair,
        )

    def _dynamic_teamlead_runner_binding(
        self,
        service: HomeBrokerControlService,
        active: _ActiveStart,
    ) -> _DynamicTeamleadRunnerBinding:
        try:
            context = self._context
            snapshot = context.snapshot
            selection = context.selection
            profile_binding = context.profile_binding
            expected = context.expected_principal
            identity = context.identity
            release = service._release
            receipt = active.receipt
            ownership = active.ownership
            state = service._host.snapshot()
            runtime_principals = snapshot.runtime_principals
            if (
                self._closed
                or service is not self._bound_service
                or type(active) is not _ActiveStart
                or active is not self._active_start
                or type(active.attestation) is not RootSystemBusPeerAttestation
                or active.attestation.service_generation != service._generation
                or type(context) is not TrustedPrincipalGrantContext
                or type(snapshot) is not FleetSnapshotV2
                or type(selection) is not DynamicTeamleadRequest
                or type(profile_binding) is not ProfileBinding
                or type(expected) is not PrincipalBinding
                or type(identity) is not BrokerIdentity
                or type(release) is not BrokerReleaseSpec
                or type(receipt) is not BrokerStartReceipt
                or type(ownership) is not RootRuntimeActivityOwnership
                or receipt.ownership is not ownership
                or receipt.release_id != release.release_id
                or receipt.socket_unit != release.socket_unit
                or type(runtime_principals) is not tuple
                or len(runtime_principals) != 1
                or type(runtime_principals[0]) is not FleetRuntimePrincipalV2
                or runtime_principals[0].principal_id != selection.agent_id
                or runtime_principals[0].account_id != selection.account_id
                or runtime_principals[0].profile_id != profile_binding.profile_id
                or runtime_principals[0].credential_binding_id
                != profile_binding.credential_binding_id
                or selection.registry_generation != snapshot.generation
                or selection.agent_id != expected.agent_id
                or runtime_principals[0].principal_id != expected.agent_id
                or identity.agent_id != expected.agent_id
                or identity.manifest_generation != expected.manifest_generation
                or identity.mcs_pair != expected.mcs_pair
                or identity.fencing_epoch != expected.fencing_epoch
                or expected.unit_generation != service._generation
                or state.reconciled is not True
                or state.participant_generation != service._generation
                or state.host_generation != ownership.host_generation
                or state.active_principals_or_agents < 1
            ):
                raise ValueError
            _validate_release_spec(release)
            with self._boundary._lock:
                receipt_record = self._boundary._receipts.get(id(receipt))
                if (
                    receipt_record is None
                    or receipt_record.receipt is not receipt
                    or receipt_record.terminal
                ):
                    raise ValueError
            runtime_principal = runtime_principals[0]
            expectation = (
                expected.agent_id,
                expected.manifest_generation,
                expected.unit_generation,
                identity.policy_generation,
                identity.projection_digest,
                expected.fencing_epoch,
            )
            return _DynamicTeamleadRunnerBinding(
                tuple(
                    getattr(runtime_principal, name)
                    for name in FleetRuntimePrincipalV2.__slots__
                ),
                tuple(getattr(expected, name) for name in PrincipalBinding.__slots__),
                expectation,
                tuple(getattr(identity, name) for name in BrokerIdentity.__slots__),
                tuple(
                    getattr(selection, name)
                    for name in DynamicTeamleadRequest.__slots__
                ),
                tuple(
                    getattr(profile_binding, name) for name in ProfileBinding.__slots__
                ),
                snapshot.generation,
                tuple(getattr(release, name) for name in BrokerReleaseSpec.__slots__),
                state.host_generation,
                (receipt.release_id, receipt.socket_unit),
                (ownership.host_generation, ownership.begin_epoch),
            )
        except RootSystemBusError:
            raise
        except Exception:
            _fail("dynamic_teamlead_runner_permit_invalid")

    def _dynamic_teamlead_runner_plan_matches(
        self,
        plan: object,
        binding: _DynamicTeamleadRunnerBinding,
    ) -> bool:
        try:
            if (
                type(plan) is not DynamicTeamleadRunnerPlan
                or type(binding) is not _DynamicTeamleadRunnerBinding
                or type(plan.runtime_principal) is not FleetRuntimePrincipalV2
                or type(plan.expected_principal) is not PrincipalBinding
                or type(plan.expectation) is not BindingExpectation
                or type(plan.identity) is not BrokerIdentity
                or type(plan.home) is not AttestedHome
                or type(plan.home.fd) is not int
                or plan.home.fd < 0
            ):
                return False
            committed = require_committed_home_attestation(
                plan.home.reply, plan.expectation
            )
            if (
                tuple(
                    getattr(plan.runtime_principal, name)
                    for name in FleetRuntimePrincipalV2.__slots__
                )
                != binding.runtime_principal
                or tuple(
                    getattr(plan.expected_principal, name)
                    for name in PrincipalBinding.__slots__
                )
                != binding.expected_principal
                or tuple(
                    getattr(plan.expectation, name)
                    for name in BindingExpectation.__slots__
                )
                != binding.expectation
                or tuple(
                    getattr(plan.identity, name) for name in BrokerIdentity.__slots__
                )
                != binding.identity
                or committed != plan.home.attestation
                or plan.home.reply.attestation != plan.home.attestation
                or tuple(
                    getattr(committed.binding.principal, name)
                    for name in PrincipalBinding.__slots__
                )
                != binding.expected_principal
                or (
                    committed.binding.policy.policy_generation,
                    committed.binding.policy.projection_digest,
                )
                != (binding.expectation[3], binding.expectation[4])
            ):
                return False
            return True
        except Exception:
            return False

    def _issue_dynamic_teamlead_runner_record(
        self,
        operations: DynamicTeamleadRunnerOperations,
        active: _ActiveStart,
        binding: _DynamicTeamleadRunnerBinding,
    ) -> _DynamicTeamleadRunnerRecord:
        reference = object()
        permit = object.__new__(RootDynamicTeamleadRunnerPermit)
        values = (
            ("opaque_reference", reference),
            ("principal_diagnostic", "<redacted>"),
            ("identity_diagnostic", "<redacted>"),
            ("snapshot_generation", binding.snapshot_generation),
            ("policy_generation", binding.expectation[3]),
            ("release_diagnostic", "<redacted>"),
            ("root_generation", binding.root_generation),
        )
        for name, value in values:
            object.__setattr__(permit, name, value)
        executor = object.__new__(_ConsumerDynamicTeamleadRunnerExecutor)
        object.__setattr__(executor, "_consumer", self)
        object.__setattr__(executor, "_permit", permit)
        object.__setattr__(executor, "_operations", operations)
        evidence = object.__new__(RootDynamicTeamleadRunnerBindingEvidence)
        evidence_values = (
            ("executor_identity", executor),
            ("context_identity", self._context),
            ("snapshot_identity", self._context.snapshot),
            ("release_identity", self._bound_service._release),
        )
        for name, value in evidence_values:
            object.__setattr__(evidence, name, value)
        object.__setattr__(executor, "_binding_evidence", evidence)
        record = _DynamicTeamleadRunnerRecord(
            permit,
            reference,
            executor,
            evidence,
            operations,
            active,
            binding,
        )
        self._runner_records[id(permit)] = record
        return record

    def issue_dynamic_teamlead_runner(
        self,
        operations: DynamicTeamleadRunnerOperations,
    ) -> tuple[
        RootDynamicTeamleadRunnerPermit,
        _ConsumerDynamicTeamleadRunnerExecutor,
    ]:
        try:
            execute = operations.execute
        except Exception:
            _fail("dynamic_teamlead_runner_operations_invalid")
        service = self._bound_service
        active = self._active_start
        if (
            self._closed
            or type(service) is not HomeBrokerControlService
            or type(active) is not _ActiveStart
            or not callable(execute)
        ):
            _fail("dynamic_teamlead_runner_operations_invalid")
        with self._runner_lock:
            if active is not self._active_start or any(
                record.active is active for record in self._runner_records.values()
            ):
                _fail("dynamic_teamlead_runner_permit_invalid")
        self._reattest(service, active.attestation)
        with self._runner_lock:
            if active is not self._active_start or any(
                record.active is active for record in self._runner_records.values()
            ):
                _fail("dynamic_teamlead_runner_permit_invalid")
            binding = self._dynamic_teamlead_runner_binding(service, active)
            record = self._issue_dynamic_teamlead_runner_record(
                operations, active, binding
            )
            return record.permit, record.executor

    def issue_root_owned_dynamic_teamlead_start_composition(
        self,
        context: DynamicTeamleadA3RuntimeContext,
        registry_operations: FleetV2RegistryOperations,
        broker_operations: SeqpacketBrokerClientOperations,
        operations: DynamicTeamleadRunnerOperations,
    ) -> RootDynamicTeamleadStartComposition:
        service = self._bound_service
        if self._closed or type(service) is not HomeBrokerControlService:
            _fail("dynamic_teamlead_runner_permit_invalid")
        try:
            execute = operations.execute
        except Exception:
            _fail("dynamic_teamlead_runner_operations_invalid")
        if not callable(execute):
            _fail("dynamic_teamlead_runner_operations_invalid")
        try:
            validated_context = validate_dynamic_teamlead_a3_runtime_context(context)
            registry_snapshot = registry_operations._snapshot
            broker_context_identity = broker_operations.a3_context_identity
            broker_release_identity = broker_operations.release_identity
        except RootSystemBusError:
            raise
        except Exception:
            _fail("dynamic_teamlead_runner_permit_invalid")
        if (
            validated_context is not context
            or type(registry_operations) is not FleetV2RegistryOperations
            or type(broker_operations) is not SeqpacketBrokerClientOperations
            or context.context is not self._context
            or context.release is not service._release
            or registry_snapshot is not context.context.snapshot
            or broker_context_identity is not context
            or broker_release_identity is not service._release
        ):
            _fail("dynamic_teamlead_runner_permit_invalid")
        active = self._active_start
        if type(active) is not _ActiveStart:
            _fail("dynamic_teamlead_runner_permit_invalid")
        with self._runner_lock:
            if active is not self._active_start or any(
                record.active is active for record in self._runner_records.values()
            ):
                _fail("dynamic_teamlead_runner_permit_invalid")
        self._reattest(service, active.attestation)
        with self._runner_lock:
            if active is not self._active_start or any(
                record.active is active for record in self._runner_records.values()
            ):
                _fail("dynamic_teamlead_runner_permit_invalid")
            binding = self._dynamic_teamlead_runner_binding(service, active)
            record = self._issue_dynamic_teamlead_runner_record(
                operations, active, binding
            )
            composition = object.__new__(RootDynamicTeamleadStartComposition)
            values = (
                ("request", context.request),
                ("registry_operations", registry_operations),
                ("broker_operations", broker_operations),
                ("executor", record.executor),
                ("evidence", record.evidence),
                ("context_identity", context),
                ("snapshot_identity", context.context.snapshot),
                ("release_identity", service._release),
            )
            for name, value in values:
                object.__setattr__(composition, name, value)
            record.composition = composition
            return composition

    def _execute_issued_dynamic_teamlead_runner(
        self,
        executor: _ConsumerDynamicTeamleadRunnerExecutor,
        plan: DynamicTeamleadRunnerPlan,
    ) -> None:
        try:
            permit = executor._permit
            operations = executor._operations
            reference = permit.opaque_reference
            evidence = executor.binding_evidence
        except Exception:
            _fail("dynamic_teamlead_runner_permit_invalid")
        with self._runner_lock:
            record = (
                self._runner_records.get(id(permit))
                if type(permit) is RootDynamicTeamleadRunnerPermit
                else None
            )
            if (
                type(executor) is not _ConsumerDynamicTeamleadRunnerExecutor
                or record is None
                or record.permit is not permit
                or record.reference is not reference
                or record.executor is not executor
                or type(evidence) is not RootDynamicTeamleadRunnerBindingEvidence
                or record.evidence is not evidence
                or evidence.executor_identity is not executor
                or evidence.context_identity is not self._context
                or evidence.snapshot_identity is not self._context.snapshot
                or type(self._bound_service) is not HomeBrokerControlService
                or evidence.release_identity is not self._bound_service._release
                or record.operations is not operations
                or record.terminal
            ):
                _fail("dynamic_teamlead_runner_permit_invalid")
            record.terminal = True
            if (
                self._closed
                or self._active_start is not record.active
                or self._dynamic_teamlead_runner_binding(
                    self._bound_service, record.active
                )
                != record.binding
                or not self._dynamic_teamlead_runner_plan_matches(plan, record.binding)
            ):
                _fail("dynamic_teamlead_runner_permit_invalid")
        operations.execute(plan, permit=permit)

    def _consume_from_service(
        self,
        service: HomeBrokerControlService,
        attestation: RootSystemBusPeerAttestation,
        ownership: RootRuntimeActivityOwnership,
    ) -> None:
        if type(ownership) is not RootRuntimeActivityOwnership:
            _fail("trusted_consumer_ownership_invalid")
        self._ensure_start_available(service)
        evidence = self._reattest(service, attestation)
        try:
            peer = BrokerPeer(evidence.pid)
        except Exception:
            _fail("trusted_consumer_attestation_invalid")
        grant = broker_runtime._issue_trusted_start_grant(
            peer,
            evidence,
            self._context,
            service._release,
            self._principal_resolver,
            self._projection_provider,
            lambda: self._reattest(service, attestation),
            self._operations,
        )
        try:
            plan = build_broker_system_plan(grant)
            snapshot = self._boundary.snapshot()
        except Exception:
            try:
                broker_runtime._close_projection(self._operations, grant.projection)
            except Exception:
                _fail("trusted_consumer_cleanup_failed")
            _fail("trusted_consumer_start_failed")
        try:
            receipt = self._boundary.compare_and_start(plan, snapshot.token, ownership)
        except BrokerSystemError:
            _fail("trusted_consumer_start_failed")
        except Exception:
            _fail("trusted_consumer_start_failed")
        if (
            type(receipt) is not BrokerStartReceipt
            or receipt.ownership is not ownership
            or receipt.projection is not grant.projection
        ):
            _fail("trusted_consumer_start_failed")
        with self._runner_lock:
            if self._closed or self._active_start is not None:
                _fail("trusted_consumer_start_failed")
            self._active_start = _ActiveStart(receipt, ownership, attestation)

    def _release_active(self, service: HomeBrokerControlService) -> None:
        if service is not self._bound_service:
            _fail("trusted_consumer_configuration_invalid")
        with self._runner_lock:
            active = self._active_start
            if active is None:
                return
            self._active_start = None
            for record in self._runner_records.values():
                if record.active is active:
                    record.terminal = True
        failed = False
        try:
            self._boundary.close_start_receipt(active.receipt)
        except Exception:
            failed = True
        try:
            service._host.end_principal_or_agent(active.ownership)
        except FleetRootRuntimeHostError:
            failed = True
        if failed:
            _fail("trusted_consumer_cleanup_failed")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        failed = False
        if self._bound_service is not None:
            try:
                self._release_active(self._bound_service)
            except RootSystemBusError:
                failed = True
        for bus in (self._system_bus, self._credential_bus):
            if bus is not None:
                try:
                    bus.close()
                except Exception:
                    failed = True
        self._system_bus = None
        self._credential_bus = None
        if failed:
            _fail("trusted_consumer_cleanup_failed")


def _issue_attestation(
    sender: str, evidence: _PeerObservation, generation: int
) -> RootSystemBusPeerAttestation:
    attestation = object.__new__(RootSystemBusPeerAttestation)
    values = (
        ("bus_unique_name", str(sender)),
        ("pid", evidence.pid),
        ("uid", evidence.uid),
        ("effective_gid", evidence.effective_gid),
        ("groups", evidence.groups),
        ("start_time", evidence.start_time),
        ("cgroup_device", evidence.cgroup_device),
        ("cgroup_inode", evidence.cgroup_inode),
        ("unit_name", evidence.unit_name),
        ("invocation_id", evidence.invocation_id),
        ("selinux_context", evidence.selinux_context),
        ("mcs_pair", evidence.mcs_pair),
        ("service_generation", generation),
    )
    for field, value in values:
        object.__setattr__(attestation, field, value)
    return attestation


@dataclass(slots=True)
class _Control2Ingress:
    """One prepared attempt, synchronized by the owning Root host lock."""

    permit: _Control2GatewayInvocationPermit
    attempt: _RootAgentStartAttempt
    deadline_ns: int
    mcp_poller: select.poll
    resources: ExitStack = dataclass_field(default_factory=ExitStack)
    pidfd_owner: ExitStack = dataclass_field(default_factory=ExitStack)
    done: Event = dataclass_field(default_factory=Event)
    activity: RootRuntimeActivityOwnership | None = None
    poller: select.poll | None = None
    reply_owner: Thread | None = None
    reply: MethodReturnMessage | None = None
    reply_proof: _RootNativeCanaryProof | None = None
    queued_proof: _RootNativeCanaryProof | None = None
    cleanup_confirmed: bool = False
    match: dbus.connection.SignalMatch | None = None
    message_filter: Callable | None = None
    timer: GLib.Source | None = None
    arming: bool = True
    claimed: bool = False
    revoked: bool = False
    finishing: bool = False

    def require_live_locked(
        self, host: FleetRootRuntimeHost, *, qualified: bool = True
    ) -> None:
        if (
            self.revoked
            or self.finishing
            or not host._reconciled
            or host._admission_stopped
            or host._host_generation != self.permit.host_generation
            or host._participant_generation != self.permit.admission.generation
            or self.mcp_poller.poll(0)
            or (qualified and (self.poller is None or self.poller.poll(0)))
        ):
            _fail("control2_requester_stale")
        _pid1_now(self.deadline_ns)


class HomeBrokerControlService(dbus.service.Object):
    """Canonical system-bus admission service."""

    __slots__ = (
        "_active",
        "_bus",
        "_closed",
        "_consumer",
        "_control2",
        "_control2_only",
        "_credential_reader",
        "_generation",
        "_host",
        "_issuance_lock",
        "_issued",
        "_loop",
        "_name",
        "_operations",
        "_regular_cancelled",
        "_release",
        "_signal",
        "_system_bus",
    )

    def __init__(
        self,
        host: FleetRootRuntimeHost,
        generation: int,
        release: BrokerReleaseSpec | ControlReleaseSpecV2,
        consumer: TrustedPrincipalGrantConsumer | None = None,
        *,
        private_bus_address: str | None = None,
        _operations: _PeerOperations | None = None,
        _credential_reader: Callable[[str], object] | None = None,
        _control2_only: bool = False,
    ) -> None:
        if (
            type(host) is not FleetRootRuntimeHost
            or type(generation) is not int
            or not 1 <= generation <= MAX_CHPB_GENERATION
            or type(_control2_only) is not bool
        ):
            _fail("service_configuration_invalid")
        try:
            if _control2_only:
                if (
                    consumer is not None
                    or _operations is not None
                    or _credential_reader is not None
                ):
                    _fail("service_configuration_invalid")
                _validate_agent_start_release(release)
            else:
                if type(consumer) is not TrustedPrincipalGrantConsumer:
                    _fail("service_configuration_invalid")
                _validate_release_spec(release)
                if (
                    release.system_bus_name != BUS_NAME
                    or release.system_bus_path != BUS_PATH
                    or release.system_bus_interface != BUS_INTERFACE
                ):
                    _fail("service_configuration_invalid")
        except Exception:
            _fail("service_configuration_invalid")
        mainloop = DBusGMainLoop()
        self._system_bus = None
        bus = name = None
        try:
            if private_bus_address is None:
                bus = dbus.SystemBus(private=True, mainloop=mainloop)
            else:
                bus = dbus.bus.BusConnection(private_bus_address, mainloop=mainloop)
            if _control2_only:
                # The dispatcher must unwind the Boot worker on disconnect.
                bus.set_exit_on_disconnect(False)
                reply = bus.request_name(BUS_NAME, dbus.bus.NAME_FLAG_DO_NOT_QUEUE)
                if reply != dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER:
                    _fail("name_unavailable")
            else:
                name = dbus.service.BusName(
                    BUS_NAME,
                    bus=bus,
                    allow_replacement=False,
                    replace_existing=False,
                    do_not_queue=True,
                )
        except (dbus.DBusException, RootSystemBusError):
            if bus is not None:
                try:
                    bus.close()
                except Exception:
                    pass
            _fail("name_unavailable")
        self._bus = bus
        self._name = name
        self._host = host
        self._generation = generation
        self._release = release
        self._consumer = consumer
        self._issuance_lock = Lock()
        self._issued: _IssuedAttestation | None = None
        self._loop = GLib.MainLoop()
        self._active = True
        self._closed = False
        self._control2: _Control2Ingress | None = None
        self._regular_cancelled: Event | None = None
        self._control2_only = _control2_only
        self._credential_reader = _credential_reader
        self._operations = _operations
        if not _control2_only:
            daemon = dbus.Interface(
                bus.get_object(_DBUS_NAME, _DBUS_PATH), _DBUS_INTERFACE
            )
            if self._credential_reader is None:
                self._credential_reader = daemon.GetConnectionCredentials
            if self._operations is None:
                self._system_bus = dbus.SystemBus(private=True)
                self._operations = _LinuxPeerOperations(self._system_bus)
        context = GLib.MainContext.default() if _control2_only else None
        if context is not None and not context.acquire():
            bus.close()
            if self._system_bus is not None:
                self._system_bus.close()
            _fail("control2_dispatch_context_unavailable")
        try:
            if _control2_only:
                # The low-level connection owns the name and receives Control2.
                super().__init__()
            else:
                super().__init__(bus_name=name, object_path=BUS_PATH)
            self._signal = bus.add_signal_receiver(
                self._name_owner_changed,
                signal_name="NameOwnerChanged",
                dbus_interface=_DBUS_INTERFACE,
                bus_name=_DBUS_NAME,
                path=_DBUS_PATH,
                arg0=BUS_NAME,
            )
            if _control2_only:
                bus.call_on_disconnection(self._control2_disconnected)
                if not bus.get_is_connected() or not self._active:
                    _fail("service_stale")
            if consumer is not None:
                consumer._bind_service(self)
        except BaseException:
            if _control2_only:
                try:
                    self._lose_participant()
                finally:
                    self._close_service(False)
            raise
        finally:
            if context is not None:
                context.release()

    def run(self) -> None:
        if not self._active:
            _fail("service_stale")
        self._loop.run()

    @contextmanager
    def lease_worker_order_ingress(
        self,
        runtime_fd: int,
        broker_group: int,
        sessions: _RootManagedPoolSessions,
        dispatch: Callable[[_AcceptedWorkerOrder, int, ExitStack], dict[str, str]],
        *,
        read_answer: Callable[[_AcceptedWorkerOrder, int], str | None],
    ) -> Iterator[None]:
        """Serve orders alongside the regular control loop using the existing broker process."""
        from the_hive.native_mcp_service import _root_service_listener

        parent = os.fstat(runtime_fd)
        if (
            not self._active
            or not self._control2_only
            or sessions._host is not self._host
            or (parent.st_uid, parent.st_gid, parent.st_mode)
            != (0, broker_group, stat.S_IFDIR | 0o750)
            or not os.path.samestat(parent, WORKER_ORDER_SOCKET.parent.lstat())
            or not callable(dispatch)
        ):
            _fail("root_worker_requester_unverified")
        cancelled = Event()
        pending: Future | None = None
        reply_reserve_ns = WORKER_ORDER_REPLY_RESERVE_SECONDS * 10**9

        def handle(connection: socket.socket, deadline: int) -> None:
            with connection:
                try:
                    accepted = sessions.lease_worker_order(
                        connection,
                        None,
                        deadline_ns=deadline,
                    )
                    with (
                        accepted as request,
                        ExitStack() as project_rollback,
                    ):
                        if cancelled.is_set():
                            return
                        reply_deadline = request.deadline_ns
                        if reply_deadline is None:
                            raise RootSystemBusError("root_worker_requester_unverified")
                        if request.read_answer:
                            answer = read_answer(request, reply_deadline)
                            sessions.require_teamlead_origin(
                                request.runtime_teamlead_id, request.peer, request.pidfd
                            )
                            send_worker_answer(
                                connection,
                                request.pidfd,
                                answer,
                                deadline_ns=reply_deadline,
                            )
                            return
                        start_deadline = reply_deadline - reply_reserve_ns
                        if start_deadline <= monotonic_ns():
                            send_worker_order_result(
                                connection,
                                request.pidfd,
                                "not_started",
                                deadline_ns=reply_deadline,
                            )
                            return
                        outcome = dispatch(request, start_deadline, project_rollback)
                        send_worker_order_result(
                            connection,
                            request.pidfd,
                            outcome["status"],
                            deadline_ns=reply_deadline,
                        )
                except Exception as error:
                    _report_control2_failure(error)

        def accept(listener: socket.socket, condition: GLib.IOCondition) -> bool:
            nonlocal pending
            if cancelled.is_set() or condition != GLib.IO_IN:
                return False
            try:
                connection, _ = listener.accept()
            except BlockingIOError:
                return True
            except OSError as error:
                _report_control2_failure(error)
                return False
            if pending is not None and not pending.done():
                connection.close()
                return True
            connection.setblocking(False)
            deadline = monotonic_ns() + WORKER_ORDER_BUDGET_NS
            pending = worker.submit(handle, connection, deadline)
            return True

        with (
            _root_service_listener(
                WORKER_ORDER_SOCKET,
                gid=broker_group,
                witness=True,
                socket_type=socket.SOCK_SEQPACKET,
            ) as listener,
            ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="hive-worker-order"
            ) as worker,
        ):
            if os.getxattr(
                WORKER_ORDER_SOCKET, "security.selinux", follow_symlinks=False
            ).rstrip(b"\0") != WORKER_ORDER_SOCKET_CONTEXT or not os.path.samestat(
                parent, WORKER_ORDER_SOCKET.parent.lstat()
            ):
                _fail("root_worker_requester_unverified")
            listener.setblocking(False)
            watch = GLib.io_add_watch(
                listener.fileno(),
                GLib.PRIORITY_DEFAULT,
                GLib.IO_IN | GLib.IO_ERR | GLib.IO_HUP,
                lambda _fd, condition: accept(listener, condition),
            )
            try:
                yield
            finally:
                cancelled.set()
                source = GLib.MainContext.default().find_source_by_id(watch)
                if source is not None:
                    source.destroy()

    def run_regular_v1_pool_starts(
        self,
        helper: _Pid1UnitFileSpec,
        registry: RootFleetV2RegistryStore,
        read_usage: Callable[[], UsageEvidenceV2],
        reserve: Callable[
            [DynamicTeamleadPlan, str, int],
            AbstractContextManager[_RootRegistryAgentStartSource | None],
        ],
        *,
        sessions: _RootManagedPoolSessions,
        listener: socket.socket,
        staged: _StagedV1CanaryAuth,
        relay_assets: tuple[_ControlReleaseHostAssetPin, ...],
        runtime_directory: DirectoryIdentity,
        broker_group: int,
        native_executable_mode: int,
        boot_id: str,
        worker_delivery_enabled: bool = False,
        usage_account_aliases: dict[str, str] | None = None,
    ) -> None:
        def start(
            source, proof, worker_fd, deadline, require_current, activity, **options
        ):
            return _start_managed_v1_pool_attempt(
                self,
                source,
                proof,
                worker_fd,
                deadline,
                require_current,
                activity,
                listener=listener,
                staged=staged
                if source._teamlead_auth is None
                else source._teamlead_auth,
                relay_assets=relay_assets,
                runtime_directory=runtime_directory,
                broker_group=broker_group,
                native_executable_mode=native_executable_mode,
                **options,
            )

        def verify_review_input(
            review: PreparedRootReviewAssignment, selection: AgentStartCodexSelection
        ) -> None:
            process = _NativePid1ProcessOperations()
            with (
                process.lease_system_root() as root_fd,
                _lease_installed_v1_runtime(root_fd, broker_group) as (
                    runtime_fd,
                    observed,
                ),
            ):
                if (
                    observed != runtime_directory
                    or _read_pid1_unit_boot_id(root_fd) != boot_id
                ):
                    _fail("root_review_project_view_unbound")
                _verify_root_review_view(runtime_fd, staged.mcs_pair, review)
                require_native_review_input_fits(
                    selection,
                    _read_root_review_input(runtime_fd, staged.mcs_pair, review),
                )

        self.run_regular_pool_starts(
            helper,
            registry,
            read_usage,
            reserve,
            start,
            sessions=sessions,
            model_account_sha256=staged.account_sha256,
            review_boot_id=boot_id,
            verify_review_input=verify_review_input,
            worker_delivery_enabled=worker_delivery_enabled,
            usage_account_aliases=usage_account_aliases,
        )

    def run_regular_pool_starts(
        self,
        helper: _Pid1UnitFileSpec,
        registry: RootFleetV2RegistryStore,
        read_usage: Callable[[], UsageEvidenceV2],
        reserve: Callable[
            [DynamicTeamleadPlan, str, int],
            AbstractContextManager[_RootRegistryAgentStartSource | None],
        ],
        start: Callable[
            [
                _RootRegistryAgentStartSource,
                QueenStartAuthorization,
                int,
                int,
                Callable[[], None],
                RootRuntimeActivityOwnership,
            ],
            _RootManagedAgentSession | None,
        ],
        *,
        sessions: _RootManagedPoolSessions,
        model_account_sha256: str,
        review_boot_id: str | None = None,
        verify_review_input: Callable[
            [PreparedRootReviewAssignment, AgentStartCodexSelection], None
        ]
        | None = None,
        worker_delivery_enabled: bool = False,
        usage_account_aliases: dict[str, str] | None = None,
    ) -> None:
        """Join regular Control2 to the Root Registry and prepared Home owner."""
        if (
            type(registry) is not RootFleetV2RegistryStore
            or type(sessions) is not _RootManagedPoolSessions
            or sessions._host is not self._host
        ):
            _fail("root_agent_start_selection_invalid")

        def rank(
            candidate: DynamicTeamleadPlan | None = None,
            *,
            prefer_latest_sol: bool,
            resume_model: tuple[str, str] | None,
        ) -> tuple[tuple[DynamicTeamleadPlan, ...], bool]:
            with registry._lease_current_snapshot() as snapshot:
                evidence, now = read_usage(), datetime.now(UTC)
                plans = rank_registered_teamleads(
                    snapshot,
                    evidence,
                    now=now,
                    allow_gpt1_sol_probe=resume_model is None,
                    prefer_latest_sol=prefer_latest_sol,
                    resume_model=resume_model,
                    usage_account_aliases=usage_account_aliases,
                )
                evidenced = (
                    resume_model is None
                    and candidate is not None
                    and candidate
                    in rank_registered_teamleads(
                        snapshot,
                        evidence,
                        now=now,
                        allow_gpt1_sol_probe=False,
                        prefer_latest_sol=prefer_latest_sol,
                        usage_account_aliases=usage_account_aliases,
                    )
                )
                return plans, evidenced

        def start_reserved(
            proof: QueenStartAuthorization,
            worker_fd: int,
            deadline: int,
            require_current: Callable[[], None],
            request_model: Callable[[RegularModelChallenge], bool],
        ) -> bool | _RegularPoolStarted:
            review = None
            review_cancelled = None
            if proof.review_assignment_id is not None:
                if review_boot_id is None:
                    _fail("root_review_assignment_unavailable")
                review = registry.require_prepared_review(
                    proof.review_assignment_id,
                    repository_id=proof.repository_id,
                    queen_id=proof.principal_id,
                    boot_id=review_boot_id,
                )
                if verify_review_input is None:
                    _fail("root_review_project_view_unbound")
                review_cancelled = self._regular_cancelled
                if review_cancelled is None:
                    _fail("control2_ingress_unavailable")
            resume = proof.resume_thread_id
            resume_model = (
                registry.managed_resume_model(
                    resume,
                    repository_id=proof.repository_id,
                    queen_id=proof.principal_id,
                )
                if resume is not None
                else None
            )
            rank_request = partial(
                rank,
                prefer_latest_sol=resume is None and review is None,
                resume_model=resume_model,
            )
            initial = iter(rank_request()[0])
            excluded_after_rejection: set[str] = set()
            while True:
                if not excluded_after_rejection:
                    plan = next(initial, None)
                else:
                    plan = next(
                        (
                            candidate
                            for candidate in rank_request()[0]
                            if candidate.request.account_id
                            not in excluded_after_rejection
                        ),
                        None,
                    )
                if plan is None:
                    break
                if review is not None and review.agent_id != plan.request.agent_id:
                    continue
                account_id = plan.request.account_id
                if excluded_after_rejection:
                    excluded_after_rejection.add(account_id)
                account_reservation = sessions.claim(account_id)
                if account_reservation is None:
                    continue
                activity = None
                account_releasable = True
                try:
                    require_current()
                    activity = self._host.begin_lease_or_reservation()
                    with reserve(plan, proof.repository_id, deadline) as source:
                        if source is None:
                            continue
                        if (
                            type(source) is not _RootRegistryAgentStartSource
                            or source._registry is not registry
                            or type(source._binding) is not PendingStartBinding
                            or source._binding.release is not self._release
                        ):
                            _fail("root_agent_start_selection_invalid")
                        source.require_plan_binding(plan)
                        source.require_prepared_home(deadline_ns=deadline)
                        if not source.idle_runner(self._host, deadline_ns=deadline):
                            continue
                        if resume is not None:
                            registry.require_managed_thread(
                                plan,
                                thread_id=resume,
                                repository_id=proof.repository_id,
                                queen_id=proof.principal_id,
                                home=source._binding.home,
                            )
                        plans, evidenced = rank_request(plan)
                        if plan not in plans:
                            if excluded_after_rejection:
                                continue
                            _fail("root_agent_start_selection_invalid")
                        require_current()
                        verify_revision = plan.request.model != plan.principal.model
                        can_challenge_gpt1 = (
                            source._teamlead_slot is None
                            and source._profile.profile_id == "GPT1"
                        )
                        if resume is not None:
                            if can_challenge_gpt1 and not request_model(
                                RegularModelChallenge(
                                    proof.request_id,
                                    plan.request.model,
                                    model_account_sha256,
                                    verify_only=True,
                                )
                            ):
                                _report_control2_failure(
                                    RootSystemBusError(
                                        "root_regular_resume_model_confirmation_unavailable"
                                    )
                                )
                                return False
                            require_current()
                        elif not evidenced or (verify_revision and can_challenge_gpt1):
                            if not can_challenge_gpt1 or excluded_after_rejection:
                                continue
                            if review is not None:
                                assert verify_review_input is not None
                                verify_review_input(
                                    review, source._binding.codex_selection
                                )
                                require_current()
                            if not request_model(
                                RegularModelChallenge(
                                    proof.request_id,
                                    plan.request.model,
                                    model_account_sha256,
                                    verify_only=verify_revision,
                                )
                            ):
                                if review is None:
                                    excluded_after_rejection.add(account_id)
                                    continue
                                _fail("root_agent_start_selection_invalid")
                            _, evidenced = rank_request(plan)
                            if not evidenced:
                                _fail("root_agent_start_selection_invalid")
                            require_current()
                        source.require_prepared_home(deadline_ns=deadline)
                        if not source.idle_runner(self._host, deadline_ns=deadline):
                            _fail("pid1_pre_state_invalid")
                        require_current()
                        principal = self._host.begin_principal_or_agent()
                        session = None
                        adopted = False
                        account_releasable = False
                        try:
                            session = start(
                                source,
                                proof,
                                worker_fd,
                                deadline,
                                require_current,
                                principal,
                                **(
                                    {"review_assignment": review}
                                    if review is not None
                                    else {}
                                ),
                            )
                            if session is None:
                                return False
                            if (
                                type(session) is not _RootManagedAgentSession
                                or session.process.unit_name
                                != agent_unit_name_for_mcs(
                                    source._binding.identity.mcs_pair
                                )
                                or session.thread.selection
                                != source._binding.codex_selection
                            ):
                                _fail("root_agent_managed_session_unavailable")

                            def verify_thread_owner() -> None:
                                require_current()
                                _require_control2_pidfd(
                                    session.pidfd,
                                    session.process.main_process.pid,
                                )
                                _require_open_peer(session.stream)
                                source.require_prepared_home(deadline_ns=deadline)

                            if review is not None:
                                verify_thread_owner()
                            elif resume is None:
                                registry.bind_managed_thread(
                                    plan,
                                    thread_id=session.thread.thread_id,
                                    repository_id=proof.repository_id,
                                    queen_id=proof.principal_id,
                                    home=source._binding.home,
                                    before_create=verify_thread_owner,
                                )
                            else:
                                if session.thread.thread_id != resume:
                                    _fail("root_agent_managed_session_unavailable")
                                verify_thread_owner()
                            if review is not None:
                                if (
                                    not callable(session.verify_review_view)
                                    or not callable(session.retire_review_view)
                                    or session.review_input is None
                                ):
                                    _fail("root_review_project_view_unbound")

                                def verify_review() -> None:
                                    verify_thread_owner()
                                    session.verify_review_view()

                                @contextmanager
                                def authorize_review_turn() -> Iterator[None]:
                                    registry.claim_review_submission(
                                        review,
                                        thread_id=session.thread.thread_id,
                                        before_create=verify_review,
                                    )
                                    session.review_claimed = True
                                    try:
                                        verify_review()
                                    except Exception:
                                        registry.release_unsent_review_submission(
                                            review,
                                            thread_id=session.thread.thread_id,
                                        )
                                        session.review_claimed = False
                                        raise
                                    try:
                                        yield
                                    except NativeCodexReadbackError as error:
                                        if (
                                            error.stage
                                            == "native_codex_authorized_send_not_attempted"
                                        ):
                                            registry.release_unsent_review_submission(
                                                review,
                                                thread_id=session.thread.thread_id,
                                            )
                                            session.review_claimed = False
                                        raise

                                credentials = (
                                    session.process.main_process.pid,
                                    session.process.agent_uid,
                                    session.process.agent_gid,
                                )
                                accepted = submit_managed_review_turn(
                                    session.stream,
                                    credentials,
                                    session.thread,
                                    session.review_input,
                                    deadline_ns=deadline,
                                    cancelled=review_cancelled,
                                    authorize=authorize_review_turn,
                                )
                                review_deadline = (
                                    monotonic_ns() + _NATIVE_REVIEW_RUNTIME_LIMIT_NS
                                )

                                def collect_review(cancelled: Event) -> None:
                                    text = read_managed_review_result(
                                        session.stream,
                                        credentials,
                                        session.thread.thread_id,
                                        accepted,
                                        deadline_ns=review_deadline,
                                        cancelled=cancelled,
                                    )
                                    registry.publish_review_result(
                                        review,
                                        thread_id=session.thread.thread_id,
                                        turn_id=accepted.turn_id,
                                        text=text,
                                    )

                                session.collect_review = collect_review
                            if review is None:
                                require_current()
                            adopted = sessions.adopt(
                                account_id, account_reservation, session, principal
                            )
                            account_releasable = True
                            # An accepted review must reach its result collector even if the
                            # requesting process exits before the regular ingress can reply.
                            return (
                                True
                                if review is not None
                                else _RegularPoolStarted(session.thread.thread_id)
                            )
                        finally:
                            if not adopted:
                                if type(session) is _RootManagedAgentSession:
                                    session.close()
                                self._host.end_principal_or_agent(principal)
                                try:
                                    account_releasable = source.idle_runner(
                                        self._host, deadline_ns=deadline
                                    )
                                except Exception as error:
                                    _report_control2_failure(error)
                finally:
                    if account_releasable:
                        if activity is not None:
                            self._host.end_lease_or_reservation(activity)
                        sessions.release(account_id, account_reservation)
            if excluded_after_rejection:
                _fail("root_agent_start_selection_invalid")
            if resume is not None:
                _report_control2_failure(
                    RootSystemBusError("root_regular_resume_candidate_unavailable")
                )
            return False

        def completed_answer_available(
            order: TeamleadWorkerOrder, teamlead_id: str
        ) -> bool:
            return (
                registry.read_completed_worker_answer(order, teamlead_id=teamlead_id)
                is not None
            )

        self.run_regular_starts(
            helper,
            start_reserved,
            model_challenges=True,
            deliver=partial(
                sessions.deliver_teamlead_order,
                completed_answer_available=completed_answer_available,
            )
            if worker_delivery_enabled
            else None,
        )

    def run_regular_starts(
        self,
        helper: _Pid1UnitFileSpec,
        start: Callable[..., bool | _RegularPoolStarted],
        *,
        model_challenges: bool = False,
        deliver: Callable[[QueenStartAuthorization, int, Callable[[], None]], bool]
        | None = None,
    ) -> None:
        """Serve the existing start call with the installed owner's Pool operation."""
        with self._host._lock:
            if (
                not self._control2_only
                or not self._active
                or self._closed
                or self._control2 is not None
                or self._regular_cancelled is not None
                or not self._host._reconciled
                or self._host._participant_generation != self._generation
                or self._host._admission_stopped
            ):
                _fail("control2_ingress_unavailable")
            host_generation = self._host._host_generation
            cancelled = self._regular_cancelled = Event()
        recent: dict[str, int] = {}
        pending: MethodCallMessage | None = None
        challenge: RegularModelChallenge | None = None
        answer_call: MethodCallMessage | None = None
        challenge_sender: str | None = None
        answer = False
        answered = Event()

        def finish(message: MethodCallMessage, result: tuple[int, str, str]) -> None:
            nonlocal pending, challenge, answer_call, challenge_sender
            if pending is not message:
                return
            target = message if challenge is None else answer_call
            pending = None
            challenge = answer_call = challenge_sender = None
            if target is not None and not cancelled.is_set():
                self._reply_control2(target, result)

        def send_challenge(
            message: MethodCallMessage, model: RegularModelChallenge
        ) -> None:
            nonlocal challenge, challenge_sender
            if pending is not message or cancelled.is_set() or challenge is not None:
                return
            challenge, challenge_sender = model, message.get_sender()
            self._reply_control2(
                message, (2, _MODEL_CHALLENGE, model.encode().decode("ascii"))
            )

        def receive(connection, message) -> int:
            nonlocal pending, answer_call, answer
            if (
                connection is not self._bus
                or type(message) is not MethodCallMessage
                or message.get_path() != BUS_PATH
                or message.get_interface() != self._release.system_bus_interface
                or message.get_member() != BUS_METHOD
            ):
                return HANDLER_RESULT_NOT_YET_HANDLED
            if message.get_no_reply():
                return HANDLER_RESULT_HANDLED
            if (
                pending is not None
                and challenge is not None
                and answer_call is None
                and message.get_sender() == challenge_sender
                and message.get_destination() == self._bus.get_unique_name()
                and not message.get_allow_interactive_authorization()
                and message.get_signature() == "ay"
            ):
                body = message.get_args_list(byte_arrays=True)
                if len(body) == 1 and type(body[0]) is dbus.ByteArray:
                    raw = bytes(body[0])
                    ready = raw == challenge.answer(True)
                    if ready or raw == challenge.answer(False):
                        answer, answer_call = ready, message
                        answered.set()
                        return HANDLER_RESULT_HANDLED
            if (
                cancelled.is_set()
                or pending is not None
                or message.get_signature() != "ay"
            ):
                self._reply_control2(
                    message, _unavailable_dynamic_teamlead_control2_result()
                )
                return HANDLER_RESULT_HANDLED
            pending = message
            answered.clear()
            try:
                worker.submit(
                    handle, message, monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS
                )
            except RuntimeError:
                finish(message, _unavailable_dynamic_teamlead_control2_result())
            return HANDLER_RESULT_HANDLED

        def handle(message: MethodCallMessage, deadline: int) -> None:
            result = _unavailable_dynamic_teamlead_control2_result()
            try:
                with _RootAgentStartAttempt._lease_native_system_bus() as reader:
                    manager = reader.call_blocking(
                        _DBUS_NAME,
                        _DBUS_PATH,
                        _DBUS_INTERFACE,
                        "GetNameOwner",
                        "s",
                        (_SYSTEMD_NAME,),
                        timeout=(deadline - _pid1_now(deadline)) / 1e9,
                    )
                    observer = _Pid1StartObserver(
                        reader,
                        str(manager),
                        self._host,
                        RootHostParticipantBinding(
                            RootHostParticipant.RUNNER_UNITS,
                            self._generation,
                        ),
                    )
                    with _lease_regular_control2_request(
                        self._bus,
                        message,
                        observer,
                        self._release,
                        helper,
                        message.get_sender(),
                        deadline_ns=deadline,
                    ) as (proof, worker_fd, revalidate):
                        now = _pid1_now(deadline)
                        for key, expiry in tuple(recent.items()):
                            if expiry <= now:
                                del recent[key]

                        def require_current() -> None:
                            state = self._host.snapshot()
                            if (
                                cancelled.is_set()
                                or not state.reconciled
                                or state.admission_stopped
                                or state.host_generation != host_generation
                                or state.participant_generation != self._generation
                            ):
                                _fail("control2_ingress_unavailable")
                            revalidate()

                        if (
                            not 0 <= now - proof.issued_ns < _QUEEN_SCOPE_LIFETIME_NS
                            or proof.request_id in recent
                            or len(recent) >= 1024
                        ):
                            _fail("control2_ingress_unavailable")
                        recent[proof.request_id] = (
                            proof.issued_ns + _QUEEN_SCOPE_LIFETIME_NS
                        )
                        require_current()
                        if proof.worker_delivery is not None:
                            if deliver is not None and deliver(
                                proof, deadline, require_current
                            ):
                                result = _started_dynamic_teamlead_control2_result()
                            return
                        requested = False

                        def request_model(model: RegularModelChallenge) -> bool:
                            nonlocal requested
                            require_current()
                            cutoff = deadline - _ROOT_START_RESERVE_NS
                            _pid1_now(cutoff)
                            if requested or model.request_id != proof.request_id:
                                _fail("control2_ingress_unavailable")
                            requested = True
                            model.encode()
                            GLib.idle_add(send_challenge, message, model)
                            while not answered.wait(0.25):
                                _pid1_now(cutoff)
                                require_current()
                            _pid1_now(cutoff)
                            require_current()
                            return answer

                        args = (proof, worker_fd, deadline, require_current)
                        started = (
                            start(*args, request_model)
                            if model_challenges
                            else start(*args)
                        )
                        if started is True:
                            require_current()
                        if started is True or type(started) is _RegularPoolStarted:
                            result = _started_dynamic_teamlead_control2_result()
                        if (
                            type(started) is _RegularPoolStarted
                            and proof.include_thread_id
                        ):
                            require_current()
                            if confirmed_thread_id(started.thread_id):
                                result = (3, "started", started.thread_id)
            except Exception as error:
                _report_control2_failure(error)
            finally:
                GLib.idle_add(finish, message, result)

        try:
            with ThreadPoolExecutor(max_workers=1) as worker:
                self._bus.add_message_filter(receive)
                try:
                    self.run()
                finally:
                    cancelled.set()
                    self._bus.remove_message_filter(receive)
        finally:
            with self._host._lock:
                self._regular_cancelled = None

    def _arm_control2(
        self,
        permit: _Control2GatewayInvocationPermit,
        activation_receipt: object,
        attempt: _RootAgentStartAttempt,
        *,
        mcp_pidfd: int,
    ) -> _Control2Ingress:
        """Arm one attempt and return its own completion and proof handle."""
        if (
            not self._control2_only
            or GLib.MainContext.default().is_owner()
            or type(attempt) is not _RootAgentStartAttempt
            or getattr(attempt, "_managed", False)
            or type(attempt._source) is not _RootRegistryAgentStartSource
            or not _pid1_fd_valid(mcp_pidfd)
            or os.get_inheritable(mcp_pidfd)
            or attempt._observer._host is not self._host
            or attempt._activity is not None
            or attempt._resume_proof is not None
            or type(permit) is not _Control2GatewayInvocationPermit
            or permit.release is not self._release
            or permit.admission
            != RootHostParticipantBinding(
                RootHostParticipant.SYSTEM_BUS_ADMISSION, self._generation
            )
        ):
            _fail("control2_ingress_invalid")
        # Check receipt fields before the atomic claim so malformed/unrelated
        # invocation arguments cannot spend a valid activation receipt.
        if type(activation_receipt) is not _activation_journal._V1ActivationConsumption:
            _fail("control2_ingress_invalid")
        activation = getattr(activation_receipt, "binding", None)
        if (
            type(activation) is not _activation_journal._V1ActivationBinding
            or activation.activation_id != permit.activation_id
            or activation.boot_id != permit.boot_id
            or activation.release is not permit.release
            or activation.host_generation != permit.host_generation
            or activation.principal_id != permit.canary_principal_id
        ):
            _fail("control2_ingress_invalid")
        deadline_ns = _control2_permit_deadline(
            permit, attempt._pin.release, attempt._deadline_ns
        )
        _require_control2_admission(self._host, permit)
        _require_control2_bus(self._bus, attempt._observer, permit, deadline_ns)
        with ExitStack() as descriptors, self._host._lock:
            if (
                not self._active
                or self._closed
                or self._control2 is not None
                or getattr(self, "_regular_cancelled", None) is not None
                or self._host._counts[_ActivityKind.PRINCIPAL_OR_AGENT.value]
                or not self._host._reconciled
                or self._host._admission_stopped
                or self._host._host_generation != permit.host_generation
                or self._host._participant_generation != permit.admission.generation
            ):
                _fail("control2_ingress_invalid")
            # The ingress can still be unwinding after the boot worker has
            # closed its copy, for example if client binding publication fails.
            ingress_pidfd = os.dup(mcp_pidfd)
            descriptors.callback(os.close, ingress_pidfd)
            mcp_poller = select.poll()
            mcp_poller.register(ingress_pidfd, select.POLLIN)
            ingress = _Control2Ingress(permit, attempt, deadline_ns, mcp_poller)
            ingress.require_live_locked(self._host, qualified=False)
            try:
                claimed_binding = _activation_journal._claim_activation_receipt(
                    activation_receipt
                )
            except _activation_journal._InstallActivationError:
                _fail("control2_ingress_invalid")
            if claimed_binding is not activation:
                _fail("control2_ingress_invalid")
            attempt._activation_binding = claimed_binding
            ingress.pidfd_owner = descriptors.pop_all()
            self._control2 = ingress
        try:
            ingress.resources.enter_context(attempt._resources)
            ingress.match = self._bus.add_signal_receiver(
                partial(self._control2_gateway_changed, ingress),
                signal_name="NameOwnerChanged",
                dbus_interface=_DBUS_INTERFACE,
                bus_name=_DBUS_NAME,
                path=_DBUS_PATH,
                arg0=permit.gateway_sender,
            )
            ingress.message_filter = self._control2_message
            self._bus.add_message_filter(ingress.message_filter)
            _require_control2_bus(self._bus, attempt._observer, permit, deadline_ns)
            remaining_ns = deadline_ns - _pid1_now(deadline_ns)
            ingress.timer = GLib.timeout_source_new(
                (remaining_ns + 999_999) // 1_000_000
            )
            ingress.timer.set_callback(lambda *_: self._expire_control2(ingress))
            ingress.timer.attach()
            with self._host._lock:
                if not self._active or self._closed:
                    _fail("control2_ingress_invalid")
                ingress.require_live_locked(self._host, qualified=False)
                ingress.arming = False
            return ingress
        except BaseException:
            with self._host._lock:
                ingress.arming = False
            self._revoke_control2(ingress)
            raise

    def _control2_gateway_changed(
        self, ingress: _Control2Ingress, name: str, old_owner: str, new_owner: str
    ) -> None:
        sender = ingress.permit.gateway_sender
        if name == sender and old_owner == sender and new_owner != sender:
            self._revoke_control2(ingress)

    def _control2_disconnected(self, connection: dbus.bus.BusConnection) -> None:
        if connection is self._bus:
            self.close()

    def _expire_control2(self, ingress: _Control2Ingress) -> bool:
        self._revoke_control2(ingress)
        return GLib.SOURCE_REMOVE

    def _dispatch_control2_cleanup(
        self,
        ingress: _Control2Ingress | None = None,
        *,
        participant_cleanup_failed: bool = False,
    ) -> None:
        if ingress is None:
            cleanup = partial(self._close_service, participant_cleanup_failed)
        else:
            cleanup = partial(self._finish_control2, ingress)
        context = GLib.MainContext.default()
        if not context.acquire():
            GLib.idle_add(cleanup)
            return
        try:
            cleanup()
        finally:
            context.release()

    def _revoke_control2(self, ingress: _Control2Ingress) -> None:
        with self._host._lock:
            if self._control2 is not ingress:
                return
            ingress.revoked = True
            close_now = not ingress.arming and not ingress.claimed
        try:
            ingress.attempt.close()
        finally:
            if close_now:
                self._dispatch_control2_cleanup(ingress)

    def _control2_message(
        self, connection: dbus.bus.BusConnection, message: Message
    ) -> int:
        ingress = self._control2
        if (
            ingress is None
            or connection is not self._bus
            or type(message) is not MethodCallMessage
            or message.get_path() != BUS_PATH
            or message.get_member() != BUS_METHOD
        ):
            return HANDLER_RESULT_NOT_YET_HANDLED
        if message.get_interface() != ingress.permit.release.system_bus_interface:
            return HANDLER_RESULT_NOT_YET_HANDLED
        # The public filter receives this call before dbus.service decodes its body.
        if message.get_no_reply():
            return HANDLER_RESULT_HANDLED
        if (
            message.get_destination() != ingress.permit.service_sender
            or connection.get_unique_name() != ingress.permit.service_sender
            or message.get_sender() != ingress.permit.gateway_sender
            or message.get_signature()
            or message.get_allow_interactive_authorization()
            or message.get_serial() <= 0
        ):
            self._reply_control2(
                message, _unavailable_dynamic_teamlead_control2_result()
            )
            return HANDLER_RESULT_HANDLED
        # Commit a single authenticated-sender request to qualification. A late
        # revocation cannot admit another claimant while this worker unwinds.
        try:
            with self._host._lock:
                if (
                    not self._active
                    or self._closed
                    or ingress.arming
                    or ingress.claimed
                ):
                    _fail("control2_ingress_unavailable")
                ingress.require_live_locked(self._host, qualified=False)
                ingress.claimed = True
        except RootSystemBusError:
            self._reply_control2(
                message, _unavailable_dynamic_teamlead_control2_result()
            )
        else:
            try:
                Thread(
                    target=self._run_control2,
                    args=(ingress, message),
                    name="hive-control2-start",
                ).start()
            except Exception:
                self._complete_control2(
                    ingress, message, _unavailable_dynamic_teamlead_control2_result()
                )
        return HANDLER_RESULT_HANDLED

    def _run_control2(
        self, ingress: _Control2Ingress, message: MethodCallMessage
    ) -> None:
        result = _unavailable_dynamic_teamlead_control2_result()
        try:
            with self._host._lock:
                ingress.require_live_locked(self._host, qualified=False)
            ingress.activity = self._host.begin_principal_or_agent()
            attempt = ingress.attempt
            evidence = _qualify_control2_requester(
                ingress.permit,
                self._bus,
                message,
                attempt._observer,
                attempt._pin.release,
                deadline_ns=ingress.deadline_ns,
                pidfd_owner=ingress.pidfd_owner,
            )
            if evidence.permit is not ingress.permit or evidence._pidfd is None:
                _fail("control2_ingress_invalid")
            poller = select.poll()
            poller.register(evidence._pidfd, select.POLLIN)
            with self._host._lock:
                ingress.poller = poller
                ingress.require_live_locked(self._host)
            attempt._bind_control2(ingress, ingress.activity)
            result = attempt.run()
        except Exception as error:
            _report_control2_failure(error)
        finally:
            GLib.idle_add(self._complete_control2, ingress, message, result)

    @staticmethod
    def _control2_reply_message(
        call: MethodCallMessage, result: tuple[int, str, str]
    ) -> MethodReturnMessage:
        reply = MethodReturnMessage(call)
        reply.append(*result, signature="uss")
        return reply

    def _reply_control2(
        self, message: MethodCallMessage, result: tuple[int, str, str]
    ) -> None:
        try:
            self._bus.send_message(self._control2_reply_message(message, result))
        except Exception:
            pass

    def _commit_control2_reply(
        self,
        ingress: _Control2Ingress,
        success: MethodReturnMessage | None,
        unavailable: MethodReturnMessage,
    ) -> bool:
        if not GLib.MainContext.default().is_owner():
            return False
        owner = current_thread()
        with self._host._lock:
            if (
                ingress is not self._control2
                or ingress.finishing
                or ingress.reply_owner is not None
            ):
                return False
            if self._active and not self._closed:
                ingress.reply = unavailable
                if success is not None:
                    try:
                        ingress.require_live_locked(self._host)
                    except RootSystemBusError:
                        pass
                    else:
                        ingress.reply = success
                        ingress.reply_proof = ingress.attempt._canary_proof
            # This one-shot handoff linearizes the selected reply against
            # revocation. Only this GLib owner may drain the committed packet.
            ingress.reply_owner = owner
            return True

    def _drain_control2_reply(self, ingress: _Control2Ingress) -> None:
        if not GLib.MainContext.default().is_owner():
            return
        with self._host._lock:
            if ingress.reply_owner is not current_thread():
                return
            reply, ingress.reply = ingress.reply, None
            proof, ingress.reply_proof = ingress.reply_proof, None
        if reply is not None:
            try:
                serial = self._bus.send_message(reply)
            except Exception:
                pass
            else:
                if proof is not None and type(serial) is int and serial > 0:
                    with self._host._lock:
                        ingress.queued_proof = proof

    def _complete_control2(
        self,
        ingress: _Control2Ingress,
        message: MethodCallMessage,
        result: tuple[int, str, str],
    ) -> bool:
        try:
            if ingress.activity is not None:
                activity, ingress.activity = ingress.activity, None
                self._host.end_principal_or_agent(activity)
        except Exception:
            result = _unavailable_dynamic_teamlead_control2_result()
        try:
            unavailable = self._control2_reply_message(
                message, _unavailable_dynamic_teamlead_control2_result()
            )
            success = (
                self._control2_reply_message(message, result)
                if result == _started_dynamic_teamlead_control2_result()
                else None
            )
            committed = self._commit_control2_reply(ingress, success, unavailable)
        except Exception:
            self._finish_control2(ingress)
            return GLib.SOURCE_REMOVE
        if committed:
            try:
                self._drain_control2_reply(ingress)
            finally:
                self._finish_control2(ingress)
        return GLib.SOURCE_REMOVE

    def _finish_control2(self, ingress: _Control2Ingress) -> None:
        with self._host._lock:
            if self._control2 is not ingress or ingress.finishing:
                return
            ingress.finishing = True
            timer, ingress.timer = ingress.timer, None
        cleanup_confirmed = False
        try:
            with ExitStack() as cleanup:
                cleanup.callback(ingress.resources.close)
                cleanup.callback(ingress.pidfd_owner.close)
                if ingress.activity is not None:
                    cleanup.callback(
                        self._host.end_principal_or_agent, ingress.activity
                    )
                if ingress.match is not None:
                    cleanup.callback(ingress.match.remove)
                if ingress.message_filter is not None:
                    cleanup.callback(
                        self._bus.remove_message_filter, ingress.message_filter
                    )
                if timer is not None:
                    cleanup.callback(timer.destroy)
            cleanup_confirmed = True
        except Exception:
            pass
        finally:
            with self._host._lock:
                if cleanup_confirmed:
                    ingress.cleanup_confirmed = True
                    self._control2 = None
                ingress.done.set()
            if self._closed and not self._bus.get_is_connected():
                self._loop.quit()

    def _name_owner_changed(self, _name, old_owner, new_owner) -> None:
        unique = self._bus.get_unique_name()
        if str(old_owner) != unique or str(new_owner) == unique:
            return
        if self._control2_only:
            self.close()
        elif not str(new_owner):
            self._lose_participant()

    def _lose_participant(self) -> None:
        with self._host._lock if self._control2_only else nullcontext():
            if not self._active:
                return
            self._active = False
            ingress = self._control2
        if ingress is not None:
            self._revoke_control2(ingress)
        self._clear_issuance()
        cleanup_failed = False
        try:
            if self._consumer is not None:
                self._consumer._release_active(self)
        except RootSystemBusError:
            cleanup_failed = True
        try:
            self._host.mark_participant_lost(
                RootHostParticipantBinding(
                    RootHostParticipant.SYSTEM_BUS_ADMISSION,
                    self._generation,
                )
            )
        except FleetRootRuntimeHostError:
            pass
        if cleanup_failed:
            _fail("trusted_consumer_cleanup_failed")

    def close(self) -> None:
        with self._host._lock if self._control2_only else nullcontext():
            if self._closed:
                return
            self._closed = True
            regular = getattr(self, "_regular_cancelled", None)
            if regular is not None:
                regular.set()
        participant_cleanup_failed = False
        if self._active:
            try:
                self._lose_participant()
            except RootSystemBusError:
                participant_cleanup_failed = True
        if self._control2_only:
            self._dispatch_control2_cleanup(
                participant_cleanup_failed=participant_cleanup_failed
            )
        else:
            self._close_service(participant_cleanup_failed)

    def _close_service(self, participant_cleanup_failed: bool) -> None:
        try:
            self._signal.remove()
        except Exception:
            pass
        if not self._control2_only:
            try:
                self.remove_from_connection()
            except Exception:
                pass
        try:
            self._bus.release_name(BUS_NAME)
        except Exception:
            pass
        self._name = None
        try:
            self._bus.close()
        except Exception:
            pass
        ingress = self._control2
        if ingress is None or ingress.done.is_set():
            self._loop.quit()
        consumer_cleanup_failed = False
        try:
            if self._consumer is not None:
                self._consumer.close()
        except RootSystemBusError:
            consumer_cleanup_failed = True
        if self._system_bus is not None:
            try:
                self._system_bus.close()
            except Exception:
                pass
            self._system_bus = None
        if participant_cleanup_failed or consumer_cleanup_failed:
            _fail("trusted_consumer_cleanup_failed")

    def _handoff(
        self,
        attestation: RootSystemBusPeerAttestation,
        ownership: RootRuntimeActivityOwnership,
        issued: object,
    ) -> None:
        with self._issuance_lock:
            pending = self._issued
            self._issued = None
            valid = (
                type(attestation) is RootSystemBusPeerAttestation
                and type(ownership) is RootRuntimeActivityOwnership
                and type(issued) is _IssuedAttestation
                and pending is issued
                and issued.issuer is self
                and issued.sender == attestation.bus_unique_name
                and issued.attestation is attestation
                and issued.ownership is ownership
            )
        if not valid or self._consumer is None:
            _fail("handoff_invalid")
        try:
            self._consumer._consume_from_service(
                self,
                attestation,
                ownership,
            )
        except RootSystemBusError:
            raise
        except Exception:
            _fail("consumer_failed")

    def _issue_handoff(
        self,
        sender: str,
        evidence: _PeerObservation,
        ownership: RootRuntimeActivityOwnership,
    ) -> tuple[RootSystemBusPeerAttestation, _IssuedAttestation]:
        attestation = _issue_attestation(sender, evidence, self._generation)
        issued = object.__new__(_IssuedAttestation)
        object.__setattr__(issued, "issuer", self)
        object.__setattr__(issued, "sender", sender)
        object.__setattr__(issued, "attestation", attestation)
        object.__setattr__(issued, "ownership", ownership)
        with self._issuance_lock:
            if not self._active or self._closed or self._issued is not None:
                _fail("handoff_invalid")
            self._issued = issued
        return attestation, issued

    def _clear_issuance(
        self, ownership: RootRuntimeActivityOwnership | None = None
    ) -> None:
        with self._issuance_lock:
            if (
                ownership is None
                or self._issued is not None
                and self._issued.ownership is ownership
            ):
                self._issued = None

    def _handle_start(self, sender: str) -> None:
        if not self._active or self._control2_only or self._consumer is None:
            _fail("service_stale")
        state = self._host.snapshot()
        if not state.reconciled or state.participant_generation != self._generation:
            _fail("host_unavailable")
        try:
            ownership = self._host.begin_principal_or_agent()
        except FleetRootRuntimeHostError as exc:
            if exc.code == "admission_stopped":
                _fail("admission_stopped")
            _fail("host_unavailable")
        transferred = False
        try:
            self._consumer._ensure_start_available(self)
            evidence = _attest_peer(
                sender,
                self._credential_reader,
                self._operations,
                self._release,
            )
            attestation, issued = self._issue_handoff(sender, evidence, ownership)
            self._handoff(attestation, ownership, issued)
            transferred = True
        finally:
            if not transferred:
                self._clear_issuance(ownership)
                try:
                    self._host.end_principal_or_agent(ownership)
                except FleetRootRuntimeHostError:
                    pass

    @dbus.service.method(
        BUS_INTERFACE,
        in_signature="",
        out_signature="",
        sender_keyword="sender",
        message_keyword="_message",
    )
    def StartDynamicTeamlead(
        self, sender: str | None = None, _message: object | None = None
    ) -> None:
        if (
            sender is None
            or _message is None
            or _message.get_signature()
            or _message.get_args_list()
        ):
            _fail("sender_invalid")
        self._handle_start(sender)


def _run_approved_v1_control2_gateway(
    service: HomeBrokerControlService,
    attempt: _RootAgentStartAttempt,
    receipt: _activation_journal._V1ActivationConsumption,
    mcp_peer: GatewaySocketPeer,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    gateway_helper: _Pid1UnitFileSpec,
    directory: DirectoryIdentity,
    group_id: int,
    *,
    mcp_pidfd: int,
    manager: _Pid1BootManager,
    backend_account_sha256: str,
) -> _RootNativeCanaryProof:
    """Keep the Root, Gateway and existing Queen scope for the single trigger."""
    if (
        type(service) is not HomeBrokerControlService
        or type(attempt) is not _RootAgentStartAttempt
        or type(attempt._source) is not _RootRegistryAgentStartSource
        or type(receipt) is not _activation_journal._V1ActivationConsumption
        or not service._control2_only
        or attempt._observer._host is not service._host
        or type(manager) is not _Pid1BootManager
        or manager._observer._host is not service._host
        or manager._observer._connection is attempt._observer._connection
        or receipt.binding.release is not service._release
        or GLib.MainContext.default().is_owner()
    ):
        _fail("control2_gateway_boot_invalid")
    source = attempt._source
    activation = receipt.binding
    deadline = attempt._deadline_ns
    plan = _read_approved_v1_pool_plan(
        source._registry, activation, source._profile, deadline_ns=deadline
    )
    if plan.request != source._selection:
        _fail("control2_activation_selection_mismatch")
    # The agent worker closes its observer as part of completion.
    # The Boot owner retains the Gateway reference and its connection until exit.
    observer = manager._observer
    bus_id = observer._read_daemon("GetId", "s", (), deadline)
    if type(bus_id) is not dbus.String:
        _fail("control2_gateway_boot_invalid")
    gateway_binding = GatewayBootBinding(
        activation.activation_id,
        activation.boot_id,
        sha256(encode_control_release_v2(activation.release)).hexdigest(),
        str(bus_id),
        service._bus.get_unique_name(),
        mcp_peer,
        deadline,
    )
    with lease_v1_gateway_boot_attempt(
        receipt, gateway_binding, units, directory, group_id, manager=manager
    ) as sender:
        permit = _qualify_control2_gateway_boot_permit(
            service._bus,
            observer,
            activation,
            sender,
            gateway_helper,
            deadline_ns=deadline,
        )
        with _lease_control2_requester_pidfd(permit.service.main_pid) as pidfd:
            peer = GatewaySocketPeer(
                permit.service.main_pid,
                permit.process.effective_uid,
                permit.process.effective_gid,
                *pidfs_identity(pidfd),
            )
            probe_request_id = (
                activation.activation_id
                if source._profile.profile_id == "GPT1"
                else None
            )
            binding = GatewayMCPBinding(
                activation.boot_id,
                peer,
                mcp_peer,
                deadline,
                probe_request_id,
                plan.request.model if probe_request_id is not None else None,
                backend_account_sha256 if probe_request_id is not None else None,
            )
            ingress = service._arm_control2(
                permit, receipt, attempt, mcp_pidfd=mcp_pidfd
            )
            with lease_v1_gateway_client_binding(
                binding, activation, directory, group_id
            ):
                if not ingress.done.wait((deadline - _pid1_now(deadline)) / 10**9):
                    _fail("control2_gateway_boot_unconfirmed")
                with service._host._lock:
                    if not ingress.cleanup_confirmed:
                        _fail("control2_gateway_boot_unconfirmed")
                    proof = ingress.queued_proof
                    if (
                        type(proof) is not _RootNativeCanaryProof
                        or proof.turn_invocation_id is None
                        or proof.turn_invocation_id == proof.invocation_id
                        or (proof.native.model, proof.native.reasoning)
                        != (plan.request.model, plan.request.reasoning)
                    ):
                        _fail("control2_gateway_boot_unconfirmed")
                observer._wait_for_invocation_completion(
                    _CONTROL2_GATEWAY_UNIT,
                    permit.service.object_path,
                    permit.service.invocation_id,
                    pidfd,
                    deadline,
                    Event(),
                )
                return proof


def _start_managed_v1_pool_attempt(
    service: HomeBrokerControlService,
    source: _RootRegistryAgentStartSource,
    proof: QueenStartAuthorization | _ManagedWorkerStartAuthorization,
    worker_fd: int,
    deadline_ns: int,
    require_current: Callable[[], None],
    activity: RootRuntimeActivityOwnership,
    *,
    listener: socket.socket,
    staged: _StagedV1CanaryAuth | None,
    relay_assets: tuple[_ControlReleaseHostAssetPin, ...],
    runtime_directory: DirectoryIdentity,
    broker_group: int,
    native_executable_mode: int,
    review_assignment: PreparedRootReviewAssignment | None = None,
    worker_project: tuple[DirectoryIdentity, NativeWorkerWorkspace] | None = None,
    worker_permissions: WorkerPermissionReceipt | None = None,
    prepared_worker_use: UseLease | None = None,
    worker_start_deadline_ns: int | None = None,
) -> _RootManagedAgentSession | None:
    """Start a bound managed agent and transfer its restricted network lease."""
    if (
        type(source) is not _RootRegistryAgentStartSource
        or type(activity) is not RootRuntimeActivityOwnership
    ):
        _fail("root_agent_openai_scope_invalid")
    prepared = source._binding
    if type(prepared) is not PendingStartBinding:
        _fail("root_agent_openai_scope_invalid")
    gemini = prepared.gemini_selection is not None
    mcs_pair = prepared.identity.mcs_pair
    view = source._runner_view
    teamlead_slot = source._teamlead_slot
    isolated_relay = worker_project is not None or teamlead_slot is not None
    if worker_project is not None:
        if (
            type(proof) is not _ManagedWorkerStartAuthorization
            or proof.selection is not source._selection
        ):
            _fail("root_worker_project_start_unverified")
        review_id = resume_thread_id = None
    else:
        if type(proof) is not QueenStartAuthorization:
            _fail("root_agent_openai_scope_invalid")
        review_id = proof.review_assignment_id
        resume_thread_id = proof.resume_thread_id
    if review_assignment is not None and (
        type(review_assignment) is not PreparedRootReviewAssignment
        or review_assignment.assignment_id != review_id
        or review_assignment.agent_id != prepared.logical_principal_id
    ):
        _fail("root_review_assignment_unavailable")
    if (review_id is None) != (review_assignment is None):
        _fail("root_review_assignment_unavailable")
    if (
        (worker_project is None) != (worker_permissions is None)
        or (worker_project is None) != (prepared_worker_use is None)
        or worker_project is not None
        and review_assignment is not None
        or worker_start_deadline_ns is not None
        and (worker_project is None or worker_start_deadline_ns > deadline_ns)
    ):
        _fail("root_worker_project_start_unverified")
    start_deadline_ns = (
        deadline_ns if worker_start_deadline_ns is None else worker_start_deadline_ns
    )
    if (
        prepared.logical_principal_id.startswith("dw-") != (worker_project is not None)
        or type(view) is not _Pid1UnitViewAttestation
        or prepared.release is not service._release
        or view.release is not prepared.release
        or type(native_executable_mode) is not int
        or native_executable_mode not in (0o555, 0o755)
    ):
        _fail(
            "root_agent_gemini_scope_invalid"
            if gemini
            else "root_agent_openai_scope_invalid"
        )
    if gemini:
        if (
            staged is not None
            or worker_project is None
            or type(worker_permissions) is not WorkerPermissionReceipt
            or not source.allows_gemini_worker_relay(prepared, worker_permissions)
        ):
            _fail("root_agent_gemini_scope_invalid")
    elif (
        type(staged) is not _StagedV1CanaryAuth
        or not source.allows_openai_relay(
            prepared.logical_principal_id, worker_permissions
        )
        or (
            staged.profile
            != ProfileCredentialBinding(
                source._profile.profile_id, source._profile.credential_binding_id
            )
            and (teamlead_slot is None or source._teamlead_auth is not staged)
        )
        or staged.home != prepared.home
        or staged.mcs_pair != mcs_pair
        or not _valid_v1_auth_digests(staged.auth_sha256, staged.account_sha256)
    ):
        _fail("root_agent_openai_scope_invalid")
    if isolated_relay:
        unit = agent_unit_name_for_mcs(mcs_pair)
        worker_overlay = _worker_openai_drop_in_path(unit)
        if view.profile.unit_name != unit or tuple(
            spec.path for spec in view.profile.drop_ins
        ) not in (
            (worker_overlay,),
            (_FEDORA_SERVICE_DROP_IN, worker_overlay),
        ):
            _fail("pid1_worker_openai_overlay_unverified")

    def require_current_start() -> None:
        if worker_start_deadline_ns is not None and monotonic_ns() >= start_deadline_ns:
            _fail("root_worker_start_deadline_expired")
        require_current()
        if type(proof) is _ManagedWorkerStartAuthorization:
            proof.require_current()

    require_current_start()
    _require_control2_pidfd(worker_fd, proof.worker.pid)
    if type(proof) is _ManagedWorkerStartAuthorization and pidfs_identity(
        worker_fd
    ) != (
        proof.worker.pidfs_device,
        proof.worker.pidfs_inode,
    ):
        _fail("root_worker_project_start_unverified")
    source.require_prepared_home(deadline_ns=start_deadline_ns)

    @contextmanager
    def authorize_submission() -> Iterator[None]:
        require_current_start()
        _verify_root_review_view(runtime_fd, mcs_pair, review_assignment)
        yield

    process = _NativePid1ProcessOperations()
    with (
        ExitStack() as lifetime,
        process.lease_system_root() as root_fd,
        _RootAgentStartAttempt._lease_native_system_bus() as observe_bus,
        _RootAgentStartAttempt._lease_native_system_bus(
            mainloop=DBusGMainLoop()
        ) as job_bus,
    ):
        if view.boot_id != _read_pid1_unit_boot_id(root_fd):
            _fail("pid1_unit_view_invalid")
        runtime_fd, observed_runtime = lifetime.enter_context(
            _lease_installed_v1_runtime(root_fd, broker_group)
        )
        if observed_runtime != runtime_directory:
            _fail("root_review_project_view_unbound")
        _verify_root_review_view(runtime_fd, mcs_pair, review_assignment)
        review_input = (
            _read_root_review_input(runtime_fd, mcs_pair, review_assignment)
            if review_assignment is not None
            else None
        )
        selected_relay_assets = tuple(
            asset
            for asset in relay_assets
            if asset.target == _FEDORA_SERVICE_DROP_IN
            or (asset.target in _WORKER_OPENAI_RELAY_PATHS) == isolated_relay
        )
        for asset in selected_relay_assets:
            spec = _Pid1UnitFileSpec(asset.target, asset.mode, asset.sha256, "host")
            if _read_pid1_unit_file(root_fd, spec)[:2] != asset.identity:
                _fail("pid1_unit_file_drift")
        relay_bus = lifetime.enter_context(
            _RootAgentStartAttempt._lease_native_system_bus()
        )
        manager_owner = str(
            relay_bus.call_blocking(
                _DBUS_NAME,
                _DBUS_PATH,
                _DBUS_INTERFACE,
                "GetNameOwner",
                "s",
                (_SYSTEMD_NAME,),
                timeout=(start_deadline_ns - _pid1_now(start_deadline_ns)) / 1e9,
            )
        )
        manager = _Pid1BootManager(
            _Pid1StartObserver(
                relay_bus, manager_owner, service._host, view.runner_units
            ),
            authorize_submission,
        )
        observer = _Pid1StartObserver(
            observe_bus,
            manager_owner,
            service._host,
            view.runner_units,
            pid1_unit_view=view,
        )
        observer._check_owner(start_deadline_ns)
        pin = observer.qualify_unit_release_pin(
            None,
            prepared.release,
            view.profile,
            mcs_pair,
            deadline_ns=start_deadline_ns,
        )
        stop_worker = None
        if isolated_relay:
            worker_unit = OpenAICanaryInstalledUnit(
                view.profile.unit_name,
                view.profile.fragment.path,
                tuple(item.path for item in view.profile.drop_ins),
            )
            manager.unit_state(worker_unit, start_deadline_ns)
            lifetime.enter_context(manager.lease_unit(worker_unit, start_deadline_ns))

            def stop_worker(post: Pid1PostStart) -> None:
                cleanup_deadline = monotonic_ns() + 10_000_000_000
                if post.unit_name != worker_unit.name:
                    _fail("pid1_unit_drift")
                manager._observer.wait_for_aborted_worker_exit(post, cleanup_deadline)

        relay_options = {
            "service_drop_in": next(
                (
                    asset
                    for asset in selected_relay_assets
                    if asset.target == _FEDORA_SERVICE_DROP_IN
                ),
                None,
            ),
            "deadline_ns": deadline_ns,
            "manager": manager,
        }
        release_digest = sha256(encode_control_release_v2(prepared.release)).hexdigest()
        if not isolated_relay:
            relay_units = qualify_openai_canary_boot_units(
                selected_relay_assets, **relay_options
            )
            relay_context = _lease_openai_v1_relay(
                proof.request_id,
                view.boot_id,
                release_digest,
                relay_units,
                runtime_directory,
                broker_group,
                deadline_ns=deadline_ns,
                manager=manager,
                managed=True,
            )
        else:
            relay_units = qualify_worker_openai_boot_units(
                mcs_pair,
                selected_relay_assets,
                **relay_options,
            )
            relay_context = _lease_openai_relay(
                proof.request_id,
                view.boot_id,
                release_digest,
                relay_units,
                runtime_directory,
                broker_group,
                deadline_ns=deadline_ns,
                manager=manager,
                managed=True,
                worker_principal_id=prepared.logical_principal_id
                if worker_project is not None
                else None,
                worker_mcs_pair=mcs_pair if worker_project is not None else None,
                teamlead_slot=teamlead_slot,
                upstream=RelayUpstream.GEMINI if gemini else RelayUpstream.OPENAI,
            )
        relay = lifetime.enter_context(relay_context)
        attempt = _RootAgentStartAttempt(
            source,
            activity,
            _RootAgentStartResources(observer, job_bus),
            pin,
            observer._process,
            None,
            observer._process,
            deadline_ns=start_deadline_ns,
            listener=listener,
            stdio=_RootV1StdioHandoff(
                runtime_directory,
                broker_group,
                prepared.logical_principal_id,
                relay,
                native_executable_mode,
                staged.auth_sha256 if staged is not None else None,
                review_assignment=review_assignment,
                worker_project=worker_project,
                worker_permissions=worker_permissions,
                worker_relay_deadline_ns=deadline_ns
                if worker_start_deadline_ns is not None
                else None,
            ),
            managed=True,
            managed_request=proof.request_id,
            managed_resume_thread_id=resume_thread_id,
            managed_check=require_current_start,
            stop_failed_worker=stop_worker,
        )
        with attempt._resources:
            try:
                if attempt.run() != _started_dynamic_teamlead_control2_result():
                    return None
                session = attempt.take_managed_session()
                try:
                    if worker_project is not None:
                        session.observe_worker_family_end = partial(
                            manager._observer.worker_family_ended, session.process
                        )
                        executor_listener = lifetime.enter_context(
                            lease_worker_executor_listener(
                                runtime_fd, mcs_pair, broker_group
                            ),
                        )
                        session.worker_use = proof.bind_project_runtime(
                            prepared_worker_use,
                            session,
                            binding=prepared,
                            executor_listener=executor_listener,
                            deadline_ns=start_deadline_ns,
                        )
                        session.finish_worker_project = partial(
                            proof.finish_project_runtime,
                            prepared_worker_use,
                            session.worker_use,
                            binding=prepared,
                        )
                    elif review_assignment is None:
                        session.teamlead_identity = prepared.identity
                        session.teamlead_scope = proof.repository_id, proof.principal_id
                    if review_assignment is not None:
                        session.verify_review_view = partial(
                            _verify_root_review_view,
                            runtime_fd,
                            mcs_pair,
                            review_assignment,
                        )
                        session.retire_review_view = partial(
                            _retire_root_review_view,
                            runtime_fd,
                            mcs_pair,
                            review_assignment,
                        )
                        session.review_input = review_input
                    session.retain_launch_resources(lifetime)
                except BaseException as error:
                    try:
                        session.abort_worker()
                    except Exception:
                        error.add_note(
                            "The failed Worker invocation's exit could not be confirmed"
                        )
                    session.close()
                    raise
                return session
            finally:
                attempt.close()


def _run_prepared_v1_boot_activation(
    service: HomeBrokerControlService,
    source: _RootRegistryAgentStartSource,
    receipt: _activation_journal._V1ActivationConsumption,
    listener: socket.socket,
    *,
    preparation_sha256: str,
    pid1_owner: str,
    agent_view: _Pid1UnitViewAttestation,
    relay_units: tuple[OpenAICanaryInstalledUnit, ...],
    gateway_units: tuple[OpenAICanaryInstalledUnit, ...],
    gateway_helper: _Pid1UnitFileSpec,
    mcp_peer: GatewaySocketPeer,
    mcp_pidfd: int,
    runtime_directory: DirectoryIdentity,
    broker_group: int,
    native_executable_mode: int,
    staged_auth_sha256: str,
    backend_account_sha256: str,
    deadline_ns: int,
    start_guard: Callable[[], AbstractContextManager[None]] = nullcontext,
) -> _RootNativeCanaryProof:
    """Keep the verified v1 relay, Root worker, and Queen gateway in one scope."""
    if (
        type(service) is not HomeBrokerControlService
        or type(source) is not _RootRegistryAgentStartSource
        or type(receipt) is not _activation_journal._V1ActivationConsumption
        or type(agent_view) is not _Pid1UnitViewAttestation
        or type(native_executable_mode) is not int
        or native_executable_mode not in (0o555, 0o755)
        or not service._control2_only
        or current_thread() is main_thread()
        or GLib.MainContext.default().is_owner()
    ):
        _fail("control2_boot_activation_invalid")
    approval = receipt.binding
    prepared = source._binding
    if (
        type(prepared) is not PendingStartBinding
        or prepared.release is not service._release
        or prepared.release is not approval.release
        or prepared.release is not agent_view.release
        or prepared.snapshot_generation != approval.registry_generation
        or prepared.logical_principal_id != approval.principal_id
        or agent_view.boot_id != approval.boot_id
        or type(mcp_peer) is not GatewaySocketPeer
        or type(preparation_sha256) is not str
        or _UNIT_FILE_SHA256.fullmatch(preparation_sha256) is None
        or preparation_sha256 != approval.preparation_sha256
    ):
        _fail("control2_boot_activation_invalid")
    plan = _read_approved_v1_pool_plan(
        source._registry, approval, source._profile, deadline_ns=deadline_ns
    )
    if plan.request != source._selection:
        _fail("control2_activation_selection_mismatch")
    with (
        _RootAgentStartAttempt._lease_native_system_bus() as boot_bus,
        _RootAgentStartAttempt._lease_native_system_bus() as observe_bus,
        _RootAgentStartAttempt._lease_native_system_bus(
            mainloop=DBusGMainLoop()
        ) as job_bus,
    ):
        manager = _Pid1BootManager(
            _Pid1StartObserver(
                boot_bus, pid1_owner, service._host, agent_view.runner_units
            ),
            start_guard,
        )
        observer = _Pid1StartObserver(
            observe_bus,
            pid1_owner,
            service._host,
            agent_view.runner_units,
            pid1_unit_view=agent_view,
        )
        observer._check_owner(deadline_ns)
        pin = observer.qualify_unit_release_pin(
            None,
            prepared.release,
            agent_view.profile,
            prepared.identity.mcs_pair,
            deadline_ns=deadline_ns,
        )
        with lease_openai_canary_boot_attempt(
            receipt,
            relay_units,
            runtime_directory,
            broker_group,
            deadline_ns=deadline_ns,
            manager=manager,
        ) as relay:
            attempt = _RootAgentStartAttempt(
                source,
                None,
                _RootAgentStartResources(observer, job_bus),
                pin,
                observer._process,
                None,
                observer._process,
                deadline_ns=deadline_ns,
                listener=listener,
                stdio=_RootV1StdioHandoff(
                    runtime_directory,
                    broker_group,
                    prepared.logical_principal_id,
                    relay,
                    native_executable_mode,
                    staged_auth_sha256,
                ),
            )
            return _run_approved_v1_control2_gateway(
                service,
                attempt,
                receipt,
                mcp_peer,
                gateway_units,
                gateway_helper,
                runtime_directory,
                broker_group,
                mcp_pidfd=mcp_pidfd,
                manager=manager,
                backend_account_sha256=backend_account_sha256,
            )


_V1_BOOT_STATE_ROOT = Path("/var/lib/codex-master-home-broker")
_POOL_USAGE_DIRECTORY = "run/the-hive-pool-usage"
_V1_BOOT_WITNESS = "v1-activation-spent"
_V1_BOOT_WITNESS_LABEL = b"system_u:object_r:the_hive_v1_activation_spent_t:s0"
_TMPFS_MAGIC = 0x01021994
_V1_BOOT_FIELDS = frozenset(
    (
        "schema_version",
        "participants",
        "deadline_ns",
        "state_root_identity",
        "state_lock_identity",
        "legacy_admission",
        "broker_group",
        "runtime_directory",
        "credential_binding_id",
        "staged_auth_sha256",
        "backend_account_sha256",
        "mcp_peer",
        "home_parent",
        "home",
        "identity",
        "preparation_ref",
        "executable_path",
        "executable_mode",
        "files",
    )
)
_V1_REGULAR_FIELDS = _V1_BOOT_FIELDS - {"deadline_ns", "mcp_peer"}


def _valid_v1_auth_digests(auth_sha256: object, account_sha256: object) -> bool:
    return all(
        type(digest) is str and _UNIT_FILE_SHA256.fullmatch(digest) is not None
        for digest in (auth_sha256, account_sha256)
    )


def _installed_boot_participants(
    inputs: dict,
) -> tuple[RootHostParticipantBinding, ...]:
    participants = _installed_preparation_participants(inputs)
    if inputs["deadline_ns"] - _pid1_now(inputs["deadline_ns"]) > 300_000_000_000:
        _fail("control2_boot_activation_invalid")
    return participants


def _installed_preparation_participants(
    inputs: dict,
    *,
    fields: frozenset[str] = _V1_BOOT_FIELDS,
) -> tuple[RootHostParticipantBinding, ...]:
    if (
        set(inputs) != fields
        or type(inputs["schema_version"]) is not int
        or inputs["schema_version"] != 1
        or type(inputs["participants"]) is not dict
    ):
        _fail("control2_boot_activation_invalid")
    bindings = inputs["participants"]
    if set(bindings) != {participant.value for participant in RootHostParticipant}:
        _fail("control2_boot_activation_invalid")
    participants = tuple(
        RootHostParticipantBinding(participant, bindings[participant.value])
        for participant in RootHostParticipant
    )
    generation = participants[0].generation
    if any(
        type(item.generation) is not int
        or not 1 <= item.generation <= MAX_CHPB_GENERATION
        or item.generation != generation
        for item in participants
    ):
        _fail("control2_boot_activation_invalid")
    return participants


def _installed_v1_file_pins(inputs: dict) -> dict[str, _ControlReleaseHostAssetPin]:
    records = inputs["files"]
    if type(records) is not list or not 0 < len(records) <= MAX_CHPB_OBJECT_FIELDS:
        _fail("control2_boot_activation_invalid")
    pins = {}
    for raw in records:
        pin = _ControlReleaseHostAssetPin(
            target=raw["target"],
            identity=tuple(raw["identity"]),
            mode=raw["mode"],
            sha256=raw["sha256"],
        )
        if (
            set(raw) != {"target", "identity", "mode", "sha256"}
            or not _valid_pid1_unit_view_file_identities((pin.identity,), 1)
            or pin.target in pins
        ):
            _fail("control2_boot_activation_invalid")
        _validate_pid1_unit_file_spec(
            _Pid1UnitFileSpec(pin.target, pin.mode, pin.sha256, "host")
        )
        pins[pin.target] = pin
    return pins


def _require_root_prepared_home(
    parent: int,
    home_parent: DirectoryIdentity,
    binding: PendingStartBinding,
) -> os.stat_result:
    child_name = agent_start_home_path_for_mcs(binding.identity.mcs_pair).rsplit(
        "/", 1
    )[-1]
    try:
        parent_info = os.fstat(parent)
        child_info = os.stat(child_name, dir_fd=parent, follow_symlinks=False)
    except OSError:
        _fail("root_agent_start_home_changed")
    for observed, pin, owner in (
        (parent_info, home_parent, (os.geteuid(), os.getegid())),
        (child_info, binding.home, (binding.backing_uid, binding.backing_gid)),
    ):
        if (
            observed.st_mode != (stat.S_IFDIR | 0o700)
            or DirectoryIdentity(observed.st_dev, observed.st_ino, observed.st_mode)
            != pin
            or (observed.st_uid, observed.st_gid) != owner
        ):
            _fail("root_agent_start_home_changed")
    return child_info


@contextmanager
def _lease_installed_v1_home_parent(
    root_fd: int, binding: PendingStartBinding, home_parent: DirectoryIdentity
) -> Iterator[int]:
    process = _NativePid1ProcessOperations()
    child_name = agent_start_home_path_for_mcs(binding.identity.mcs_pair).rsplit(
        "/", 1
    )[-1]
    with process._lease(
        _openat2, root_fd, "var/lib/private", _DIRECTORY_FLAGS
    ) as parent:
        with process._lease(_openat2, parent, child_name, _DIRECTORY_FLAGS) as child:
            try:
                verified = _require_root_prepared_home(parent, home_parent, binding)
                if not os.path.samestat(os.fstat(child), verified):
                    _fail("root_agent_start_home_changed")
            except RootSystemBusError:
                _fail("control2_boot_activation_invalid")
            yield parent


@contextmanager
def _lease_installed_v1_runtime(
    root_fd: int, broker_group: int
) -> Iterator[tuple[int, DirectoryIdentity]]:
    """Keep the one-use witness on the boot filesystem, outside install state."""
    process = _NativePid1ProcessOperations()
    runtime_name = DIRECTORY_PATH.rsplit("/", 1)[-1]
    with (
        process._lease(_openat2, root_fd, "run", _DIRECTORY_FLAGS) as run,
        process._lease(
            _openat2, run, runtime_name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        ) as runtime,
    ):
        run_info, info = os.fstat(run), os.fstat(runtime)
        path_info = os.stat(runtime_name, dir_fd=run, follow_symlinks=False)
        # f_type is the leading native long in Linux LP64 struct statfs.
        fs = (ctypes.c_long * 32)()
        libc = ctypes.CDLL(None, use_errno=True)
        if (
            ctypes.sizeof(ctypes.c_long) != 8
            or libc.fstatfs(runtime, ctypes.byref(fs)) != 0
            or fs[0] != _TMPFS_MAGIC
            or (run_info.st_uid, run_info.st_gid) != (0, 0)
            or run_info.st_mode & 0o022
            or run_info.st_dev != info.st_dev
            or (path_info.st_dev, path_info.st_ino) != (info.st_dev, info.st_ino)
            or (info.st_uid, info.st_gid) != (0, broker_group)
            or info.st_mode != (stat.S_IFDIR | 0o750)
        ):
            _fail("control2_boot_witness_unavailable")
        yield runtime, DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)


def _verify_root_review_view(
    runtime_fd: int,
    mcs_pair: str,
    assignment: PreparedRootReviewAssignment | None,
    *,
    retiring: bool = False,
) -> None:
    agent_unit_name_for_mcs(mcs_pair)
    name = f"review-view-{mcs_pair}"
    try:
        # fgetxattr requires a readable descriptor on Linux.
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=runtime_fd,
        )
    except FileNotFoundError:
        if assignment is not None:
            _fail("root_review_project_view_unbound")
        return
    except OSError:
        _fail("root_review_project_view_unbound")
    try:
        if assignment is None:
            _fail("root_review_project_view_unbound")
        info = os.fstat(descriptor)
        expected = assignment.view_directory
        if retiring and info.st_mode == (stat.S_IFDIR | 0o500):
            expected = replace(expected, mode=info.st_mode)
        expected_label = (
            f"system_u:object_r:the_hive_review_project_t:s0:{mcs_pair}".encode("ascii")
        )
        if (
            DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode) != expected
            or (info.st_uid, info.st_gid) != (0, 0)
            or os.getxattr(descriptor, "security.selinux").rstrip(b"\0")
            != expected_label
        ):
            _fail("root_review_project_view_unbound")
    except OSError:
        _fail("root_review_project_view_unbound")
    finally:
        os.close(descriptor)


@contextmanager
def _lease_root_review_evidence(
    runtime_fd: int, *, create: bool = False
) -> Iterator[int]:
    """Keep staged views behind a Root-only directory on the same tmpfs."""
    name = ".review-evidence"
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=runtime_fd)
        except FileExistsError:
            pass
    with _NativePid1ProcessOperations()._lease(
        _openat2,
        runtime_fd,
        name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
    ) as directory:
        info = os.fstat(directory)
        if (info.st_uid, info.st_gid, info.st_mode) != (
            0,
            0,
            stat.S_IFDIR | 0o700,
        ) or info.st_dev != os.fstat(runtime_fd).st_dev:
            _fail("root_review_project_view_unbound")
        yield directory


def _retire_root_review_view(
    runtime_fd: int,
    mcs_pair: str,
    assignment: PreparedRootReviewAssignment,
) -> None:
    """Revoke agent access and preserve the bound view under its evidence name."""
    _verify_root_review_view(runtime_fd, mcs_pair, assignment, retiring=True)
    source = f"review-view-{mcs_pair}"
    retired = f".retired-review-view-{assignment.assignment_id}"
    retired_identity = replace(assignment.view_directory, mode=stat.S_IFDIR | 0o500)
    try:
        try:
            os.stat(retired, dir_fd=runtime_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            _fail("root_review_project_retirement_unconfirmed")
        with _NativePid1ProcessOperations()._lease(
            _openat2,
            runtime_fd,
            source,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
        ) as directory:
            observed = os.fstat(directory)
            if DirectoryIdentity(
                observed.st_dev, observed.st_ino, observed.st_mode
            ) not in (
                assignment.view_directory,
                retired_identity,
            ):
                _fail("root_review_project_retirement_unconfirmed")
            os.fchmod(directory, 0o500)
            os.fsync(directory)
            LocalFleetHomeV2Filesystem().rename_noreplace_at(
                runtime_fd, source, retired
            )
            observed = os.stat(retired, dir_fd=runtime_fd, follow_symlinks=False)
            if (
                DirectoryIdentity(observed.st_dev, observed.st_ino, observed.st_mode)
                != retired_identity
            ):
                _fail("root_review_project_retirement_unconfirmed")
            os.fsync(runtime_fd)
    except (OSError, FleetHomeV2CutoverError):
        _fail("root_review_project_retirement_unconfirmed")


def _read_root_review_input(
    runtime_fd: int,
    mcs_pair: str,
    assignment: PreparedRootReviewAssignment,
) -> str:
    """Supply the owner's attested patch to the tool-free review thread."""
    process = _NativePid1ProcessOperations()
    label = f"system_u:object_r:the_hive_review_project_t:s0:{mcs_pair}".encode("ascii")
    try:
        with process._lease(
            _openat2, runtime_fd, f"review-view-{mcs_pair}", _DIRECTORY_FLAGS
        ) as view:
            info = os.fstat(view)
            if (
                DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
                != assignment.view_directory
            ):
                _fail("root_review_project_view_unbound")

            def read_file(name: str) -> bytes:
                with process._lease(
                    _openat2,
                    view,
                    name,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                ) as file:
                    before = os.fstat(file)
                    if (
                        before.st_mode != (stat.S_IFREG | 0o444)
                        or (before.st_uid, before.st_gid, before.st_nlink) != (0, 0, 1)
                        or not 1 <= before.st_size <= 48_000
                        or os.getxattr(file, "security.selinux").rstrip(b"\0") != label
                    ):
                        _fail("root_review_project_input_invalid")
                    raw = os.pread(file, before.st_size + 1, 0)
                    after = os.fstat(file)
                    if (
                        len(raw) != before.st_size
                        or after.st_mtime_ns != before.st_mtime_ns
                        or after.st_ctime_ns != before.st_ctime_ns
                    ):
                        _fail("root_review_project_input_invalid")
                    return raw

            manifest = read_file("manifest.json")
            if sha256(manifest).hexdigest() != assignment.view_sha256:
                _fail("root_review_project_input_invalid")
            fields = json.loads(manifest)
            patch = read_file("review.diff")
            if (
                type(fields) is not dict
                or fields.get("diff_sha256") != sha256(patch).hexdigest()
            ):
                _fail("root_review_project_input_invalid")
            return f"{assignment.task}\n\nReview input from the prepared project view:\n{patch.decode('utf-8')}"
    except (OSError, ValueError, RecursionError):
        _fail("root_review_project_input_invalid")


def _record_installed_v1_boot_witness(
    runtime: int, boot_id: str, approved_sha256: str
) -> None:
    """Spend the boot before changing the independently restorable journal."""
    record = f"{boot_id} {approved_sha256}\n".encode("ascii")
    try:
        descriptor = os.open(
            _V1_BOOT_WITNESS,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o400,
            dir_fd=runtime,
        )
    except FileExistsError:
        _fail("control2_boot_activation_already_witnessed")
    except OSError:
        _fail("control2_boot_witness_unavailable")
    try:
        before = os.fstat(descriptor)
        if (
            before.st_mode != (stat.S_IFREG | 0o400)
            or (before.st_uid, before.st_gid) != (os.geteuid(), os.getegid())
            or before.st_nlink != 1
            or os.getxattr(descriptor, "security.selinux").rstrip(b"\0")
            != _V1_BOOT_WITNESS_LABEL
            or os.write(descriptor, record) != len(record)
        ):
            _fail("control2_boot_witness_unavailable")
        os.fsync(descriptor)
        os.fsync(runtime)
        named = os.stat(_V1_BOOT_WITNESS, dir_fd=runtime, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino) or os.pread(
            descriptor, len(record) + 1, 0
        ) != record:
            _fail("control2_boot_witness_unavailable")
    except OSError:
        _fail("control2_boot_witness_unavailable")
    finally:
        os.close(descriptor)


def _installed_v1_preparation_is_spent(
    root_fd: int,
    approved_sha256: str,
    inputs: dict,
) -> bool:
    """Recognize the spent boot without deriving any fresh start authority."""
    group = inputs.get("broker_group")
    if type(group) is not int or not 0 < group < _UINT32_MAX:
        _fail("control2_boot_activation_invalid")
    with _lease_installed_v1_runtime(root_fd, group) as (runtime, identity):
        if DirectoryIdentity(**inputs["runtime_directory"]) != identity:
            _fail("control2_boot_witness_unavailable")
        try:
            descriptor = os.open(
                _V1_BOOT_WITNESS,
                os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=runtime,
            )
        except FileNotFoundError:
            return False
        except OSError:
            _fail("control2_boot_witness_unavailable")
        try:
            boot = _read_pid1_unit_boot_id(root_fd)
            expected = f"{boot} {approved_sha256}\n".encode("ascii")
            observed = os.fstat(descriptor)
            if (
                observed.st_mode != (stat.S_IFREG | 0o400)
                or (observed.st_uid, observed.st_gid) != (0, 0)
                or observed.st_nlink != 1
                or observed.st_size != len(expected)
                or os.getxattr(descriptor, "security.selinux").rstrip(b"\0")
                != _V1_BOOT_WITNESS_LABEL
                or os.pread(descriptor, len(expected) + 1, 0) != expected
            ):
                _fail("control2_boot_witness_unavailable")
            named = os.stat(_V1_BOOT_WITNESS, dir_fd=runtime, follow_symlinks=False)
            if not os.path.samestat(named, observed) or (
                named.st_ctime_ns != observed.st_ctime_ns
            ):
                _fail("control2_boot_witness_unavailable")
        except OSError:
            _fail("control2_boot_witness_unavailable")
        finally:
            os.close(descriptor)
        return True


@contextmanager
def _installed_v1_start_effect(
    service: HomeBrokerControlService, cancelled: Event, mcp_pidfd: int
) -> Iterator[None]:
    with service._host._lock:
        if (
            cancelled.is_set()
            or not service._active
            or service._closed
            or not service._host._reconciled
            or service._host._admission_stopped
            or service._host._participant_generation != service._generation
        ):
            raise _BootStartNotSubmitted("control2_boot_activation_invalid")
        try:
            _NativePid1ProcessOperations().require_alive(mcp_pidfd)
        except RootSystemBusError:
            raise _BootStartNotSubmitted("control2_requester_stale") from None
        yield


def _installed_v1_unit_views(
    root_fd: int,
    release: ControlReleaseSpecV2,
    runner: RootHostParticipantBinding,
    pins: dict[str, _ControlReleaseHostAssetPin],
    unit_name: str,
    boot_id: str,
    manager: _Pid1BootManager,
    deadline: int,
    *,
    gateway_regular: bool = False,
) -> tuple[
    _Pid1UnitViewAttestation,
    tuple[OpenAICanaryInstalledUnit, ...],
    tuple[OpenAICanaryInstalledUnit, ...],
    _Pid1UnitFileSpec,
]:
    vendor = pins.get(_FEDORA_SERVICE_DROP_IN)
    relay = qualify_openai_canary_boot_units(
        tuple(pins.values()),
        service_drop_in=vendor,
        deadline_ns=deadline,
        manager=manager,
    )
    gateway = qualify_v1_gateway_boot_units(
        tuple(pins.values()),
        service_drop_in=vendor,
        deadline_ns=deadline,
        manager=manager,
        regular=gateway_regular,
    )
    fragment = _PRODUCT_UNIT_DIRECTORY + release.agent_unit_template
    canary_drop_in = f"/etc/systemd/system/{unit_name}.d/50-the-hive-v1-openai.conf"
    drop_ins = ((_FEDORA_SERVICE_DROP_IN,) if vendor is not None else ()) + (
        canary_drop_in,
    )
    required_paths = {
        fragment,
        _CONTROL2_GATEWAY_HELPER,
        *drop_ins,
        *(unit.fragment for unit in (*relay, *gateway)),
    }
    additional_paths = pins.keys() - required_paths
    if not required_paths <= pins.keys() or (
        additional_paths
        and (not gateway_regular or additional_paths != _WORKER_OPENAI_RELAY_PATHS)
    ):
        _fail("control2_boot_activation_invalid")

    def verify_file(path: str, origin: Literal["release", "host"]) -> _Pid1UnitFileSpec:
        pin = pins[path]
        spec = _Pid1UnitFileSpec(path, pin.mode, pin.sha256, origin)
        if _read_pid1_unit_file(root_fd, spec)[:2] != pin.identity:
            _fail("control2_boot_activation_invalid")
        return spec

    agent_fragment = verify_file(fragment, "release")
    agent_drop_ins = tuple(verify_file(path, "host") for path in drop_ins)
    helper = verify_file(_CONTROL2_GATEWAY_HELPER, "release")
    for unit in (*relay, *gateway):
        verify_file(unit.fragment, "release")
    agent_profile = _Pid1UnitFileProfile(
        unit_name,
        next(role.sha256 for role in release.payloads if role.role == "systemd_units"),
        agent_fragment,
        agent_drop_ins,
    )
    _validate_pid1_unit_file_profile(release, unit_name, agent_profile)
    agent_view = _Pid1UnitViewAttestation(
        boot_id,
        release,
        runner,
        agent_profile,
        tuple(pins[path].identity for path in (fragment, *drop_ins)),
    )
    return agent_view, relay, gateway, helper


def _run_installed_v1_activation(
    service: HomeBrokerControlService,
    listener: socket.socket,
    approved_sha256: str,
    inputs_sha256: str,
    inputs: dict,
    participants: tuple[RootHostParticipantBinding, ...],
    cancelled: Event,
) -> _RootNativeCompletion:
    deadline = inputs["deadline_ns"]
    _pid1_now(deadline)
    release = service._release
    boot_id = _control2_boot_id()
    owner = _activation_journal._InstallJournalOwner(
        0, tuple(inputs["state_root_identity"]), tuple(inputs["state_lock_identity"])
    )
    journal = _activation_journal._V2InstallActivationJournal(
        _V1_BOOT_STATE_ROOT, owner=owner
    )
    approval = journal.read_approved_binding(
        release, boot_id=boot_id, expected_approved_sha256=approved_sha256
    )
    if (
        cancelled.is_set()
        or approval.preparation_sha256 != inputs_sha256
        or approval.host_generation != 1
    ):
        _fail("control2_boot_activation_invalid")

    registry = RootFleetV2RegistryStore(
        _V1_BOOT_STATE_ROOT, expected_lock_identity=owner.lock_identity
    )
    profile = ProfileBinding("GPT1", inputs["credential_binding_id"])
    staged_auth_sha256 = inputs["staged_auth_sha256"]
    backend_account_sha256 = inputs["backend_account_sha256"]
    if not _valid_v1_auth_digests(staged_auth_sha256, backend_account_sha256):
        _fail("control2_boot_activation_invalid")
    plan = _read_approved_v1_pool_plan(
        registry, approval, profile, deadline_ns=deadline
    )
    identity = BrokerIdentity(**inputs["identity"])
    unit_name = agent_unit_name_for_mcs(identity.mcs_pair)
    executable = _validate_executable_pin(
        AgentStartExecutablePin(
            inputs["executable_path"], identity.executable_fingerprint
        )
    )
    executable_mode = inputs["executable_mode"]
    broker_group = inputs["broker_group"]
    peer = GatewaySocketPeer(**inputs["mcp_peer"])
    require_gateway_socket_peer(peer)
    if (
        identity.agent_id != approval.principal_id
        or type(executable_mode) is not int
        or executable_mode not in (0o555, 0o755)
        or type(broker_group) is not int
        or not 0 < broker_group < 2**32 - 1
        or type(inputs["preparation_ref"]) is not str
        or _UNIT_FILE_SHA256.fullmatch(inputs["preparation_ref"]) is None
    ):
        _fail("control2_boot_activation_invalid")
    home = _validate_directory_identity(DirectoryIdentity(**inputs["home"]))
    home_parent = _validate_directory_identity(
        DirectoryIdentity(**inputs["home_parent"])
    )
    runtime_pin = DirectoryIdentity(**inputs["runtime_directory"])
    if (
        type(runtime_pin.mode) is not int
        or runtime_pin.mode != (stat.S_IFDIR | 0o750)
        or not _valid_pid1_unit_view_file_identities(
            ((runtime_pin.dev, runtime_pin.ino),), 1
        )
    ):
        _fail("control2_boot_activation_invalid")
    binding = PendingStartBinding(
        release,
        approval.registry_generation,
        approval.principal_id,
        identity,
        home,
        inputs["preparation_ref"],
        65534,
        65534,
        executable,
        AgentStartCodexSelection(plan.request.model, plan.request.reasoning),
    )
    pins = _installed_v1_file_pins(inputs)
    runner = next(
        item
        for item in participants
        if item.participant is RootHostParticipant.RUNNER_UNITS
    )
    with (
        _RootAgentStartAttempt._lease_native_system_bus() as bus,
        _lease_control2_requester_pidfd(peer.pid) as peer_fd,
        _NativePid1ProcessOperations().lease_system_root() as root_fd,
        _lease_installed_v1_home_parent(root_fd, binding, home_parent) as parent_fd,
        _lease_installed_v1_runtime(root_fd, broker_group) as (runtime_fd, runtime),
    ):
        if runtime != runtime_pin or pidfs_identity(peer_fd) != (
            peer.pidfs_device,
            peer.pidfs_inode,
        ):
            _fail("control2_boot_activation_invalid")
        manager_owner = str(bus.get_name_owner(_SYSTEMD_NAME))
        observer = _Pid1StartObserver(bus, manager_owner, service._host, runner)
        manager = _Pid1BootManager(observer)
        agent_view, relay, gateway, helper = _installed_v1_unit_views(
            root_fd,
            release,
            runner,
            pins,
            unit_name,
            boot_id,
            manager,
            deadline,
        )
        fragment = agent_view.profile.fragment.path
        drop_ins = tuple(item.path for item in agent_view.profile.drop_ins)
        agent_state = manager.unit_state(
            OpenAICanaryInstalledUnit(unit_name, fragment, drop_ins), deadline
        )
        if (agent_state.active, agent_state.substate) != (
            "inactive",
            "dead",
        ) or agent_state.job_present:
            _fail("control2_boot_activation_invalid")

        if cancelled.is_set():
            _fail("control2_boot_activation_invalid")
        source = _RootRegistryAgentStartSource(
            registry, plan.request, profile, binding, parent_fd, home_parent
        )
        service._host.reconcile(participants)
        _pid1_now(deadline)
        _require_control2_pidfd(peer_fd, peer.pid)
        if cancelled.is_set():
            _fail("control2_boot_activation_invalid")
        _record_installed_v1_boot_witness(runtime_fd, boot_id, approved_sha256)
        receipt = journal.consume(approval, expected_approved_sha256=approved_sha256)
        proof = _run_prepared_v1_boot_activation(
            service,
            source,
            receipt,
            listener,
            preparation_sha256=inputs_sha256,
            pid1_owner=manager_owner,
            agent_view=agent_view,
            relay_units=relay,
            gateway_units=gateway,
            gateway_helper=helper,
            mcp_peer=peer,
            mcp_pidfd=peer_fd,
            runtime_directory=runtime,
            broker_group=broker_group,
            native_executable_mode=executable_mode,
            staged_auth_sha256=staged_auth_sha256,
            backend_account_sha256=backend_account_sha256,
            deadline_ns=deadline,
            start_guard=partial(
                _installed_v1_start_effect, service, cancelled, peer_fd
            ),
        )
    return _RootNativeCompletion(
        proof, receipt, profile, backend_account_sha256, plan.request.model
    )


def _installed_pool_usage_available(root_fd: int) -> bool:
    try:
        info = os.stat(_POOL_USAGE_DIRECTORY, dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        _fail("control2_pool_usage_unavailable")
    return True


def _matches_prepared_v1_pool_scope(
    plan: DynamicTeamleadPlan,
    principal_id: str,
    profile: ProfileBinding,
) -> bool:
    """Limit the prepared Home to its GPT1 principal and the approved Sol/low route."""
    return (
        plan.request.agent_id == plan.principal.principal_id == principal_id
        and plan.profile_binding == profile
        and is_dynamic_teamlead_sol_model(plan.request.model)
        and plan.request.reasoning == "low"
    )


def _run_installed_regular_v1(
    service: HomeBrokerControlService,
    listener: socket.socket,
    approved_sha256: str,
    inputs_sha256: str,
    inputs: dict,
    participants: tuple[RootHostParticipantBinding, ...],
) -> None:
    """Continue an older install owner's already consumed Boot preparation."""
    release = service._release
    boot = _control2_boot_id()
    owner = _activation_journal._InstallJournalOwner(
        0,
        tuple(inputs["state_root_identity"]),
        tuple(inputs["state_lock_identity"]),
    )
    journal = _activation_journal._V2InstallActivationJournal(
        _V1_BOOT_STATE_ROOT, owner=owner
    )
    preparation = journal.read_consumed_preparation(
        release,
        boot_id=boot,
        expected_approved_sha256=approved_sha256,
    )
    if preparation.preparation_sha256 != inputs_sha256:
        _fail("control2_boot_activation_invalid")
    scope = RegularV1Preparation(
        preparation.activation_id,
        boot,
        sha256(encode_control_release_v2(release)).hexdigest(),
        preparation.principal_id,
        preparation.registry_sha256,
        inputs,
    )
    _serve_installed_regular_v1(service, listener, scope, participants)


@contextmanager
def _lease_regular_gateway_system_bus(
    deadline_ns: int,
) -> Iterator[tuple[dbus.bus.BusConnection, str]]:
    """Lease the bus and find PID1 before any Gateway start can be submitted."""
    with ExitStack() as held:
        try:
            _pid1_now(deadline_ns)
            bus = held.enter_context(_RootAgentStartAttempt._lease_native_system_bus())
            remaining = deadline_ns - _pid1_now(deadline_ns)
            owner = bus.call_blocking(
                _DBUS_NAME,
                _DBUS_PATH,
                _DBUS_INTERFACE,
                "GetNameOwner",
                "s",
                (_SYSTEMD_NAME,),
                timeout=min(remaining / 10**9, 2_147_483),
            )
        except dbus.DBusException as error:
            if error.get_dbus_name() not in {
                "org.freedesktop.DBus.Error.Disconnected",
                "org.freedesktop.DBus.Error.NoReply",
                "org.freedesktop.DBus.Error.NoServer",
                "org.freedesktop.DBus.Error.Timeout",
            }:
                raise
            raise _BootStartNotSubmitted("control2_boot_start_not_submitted") from error
        yield bus, str(owner)


@contextmanager
def _lease_regular_gateway_recovery(
    launch: Callable[[int], AbstractContextManager[int]],
    *,
    deadline_ns: int,
    on_failure: Callable[[Exception], None],
) -> Iterator[None]:
    """Keep the Root-owned client binding tied to one live Gateway at a time."""
    stopped = os.eventfd(0, os.EFD_CLOEXEC | os.EFD_NONBLOCK)
    ready: Future[None] = Future()

    def supervise() -> None:
        deadline = deadline_ns
        retries = 0
        stop = select.poll()
        stop.register(stopped, select.POLLIN)
        try:
            while not stop.poll(0):
                try:
                    with launch(deadline) as pidfd:
                        retries = 0
                        watching = select.poll()
                        watching.register(stopped, select.POLLIN)
                        watching.register(pidfd, select.POLLIN)
                        if not ready.done():
                            ready.set_result(None)
                        events = dict(watching.poll())
                        if events.get(stopped, 0) & select.POLLIN:
                            return
                        if not events.get(pidfd, 0) & select.POLLIN:
                            _fail("control2_gateway_recovery_unconfirmed")
                except _BootStartNotSubmitted:
                    if not ready.done() or retries >= 2:
                        raise
                    retries += 1
                # Space the attempts after a confirmed exit or a rejected submission.
                if stop.poll(250):
                    return
                deadline = monotonic_ns() + _REQUEST_BUDGET_NS
        except Exception as error:
            if not ready.done():
                ready.set_exception(error)
            elif not stop.poll(0):
                on_failure(error)
            else:
                _report_control2_failure(error)

    try:
        with ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="hive-gateway-owner"
        ) as worker:
            supervised = worker.submit(supervise)
            try:
                ready.result(timeout=(deadline_ns - _pid1_now(deadline_ns)) / 1e9)
                yield
            finally:
                os.eventfd_write(stopped, 1)
                supervised.result()
    finally:
        os.close(stopped)


@contextmanager
def _lease_prepared_teamlead_runner(
    root_fd: int,
    release: ControlReleaseSpecV2,
    preparation: RegularV1Preparation,
    registry: RootFleetV2RegistryStore,
    plan: DynamicTeamleadPlan,
    enrollment: ManagedTeamleadEnrollment,
    host: FleetRootRuntimeHost,
    runner: RootHostParticipantBinding,
    *,
    deadline_ns: int,
) -> Iterator[_RootRegistryAgentStartSource]:
    from the_hive.fleet_v1_boot_owner import (
        _TeamleadRunnerOrder,
        _encode_teamlead_runner_prepared,
        _teamlead_runner_binding,
    )

    slot = enrollment.slot
    order = _TeamleadRunnerOrder(release, plan.request)
    encoded = order.encode()
    with _lease_worker_project_receiver(deadline_ns=deadline_ns) as (
        connection,
        owner_pidfd,
    ):
        send_worker_owner_request(
            connection,
            owner_pidfd,
            TEAMLEAD_RUNNER_PREPARE_FRAME,
            encoded,
            deadline_ns=deadline_ns,
        )
        raw = receive_worker_project_prepared(
            connection, owner_pidfd, deadline_ns=deadline_ns
        )
    try:
        fields = json.loads(raw.decode("utf-8"))
        raw_auth = fields["auth"]
        auth = _StagedV1CanaryAuth(
            ProfileCredentialBinding(**raw_auth["profile"]),
            _validate_directory_identity(DirectoryIdentity(**raw_auth["home"])),
            raw_auth["mcs_pair"],
            raw_auth["auth_sha256"],
            raw_auth["account_sha256"],
        )
        _validate_credential_binding_id(auth.profile.binding_id)
        view = _decode_privileged_pid1_unit_view(fields["view"])
        if (
            _encode_teamlead_runner_prepared(encoded, slot, auth, view) != raw
            or (view.boot_id, view.release_sha256)
            != (preparation.boot_id, preparation.release_sha256)
            or auth.mcs_pair != slot.mcs_pair
            or auth.account_sha256 != enrollment.backend_account_sha256
            or not _valid_v1_auth_digests(auth.auth_sha256, auth.account_sha256)
            or not _valid_pid1_unit_view_file_identities(
                view.file_identities, 1 + len(view.profile.drop_ins)
            )
        ):
            raise ValueError
    except (AttributeError, KeyError, TypeError, RecursionError, ValueError):
        _fail("root_teamlead_runner_preparation_unverified")
    binding = _teamlead_runner_binding(order, slot, auth, preparation)
    attestation = _bind_isolated_runner_view(view, binding, host, runner)
    parent = _validate_directory_identity(
        DirectoryIdentity(**preparation.inputs["home_parent"])
    )
    with _lease_installed_v1_home_parent(root_fd, binding, parent) as home_fd:
        yield _RootRegistryAgentStartSource(
            registry,
            plan.request,
            plan.profile_binding,
            binding,
            home_fd,
            parent,
            runner_view=attestation,
            allow_sol_revision=True,
            teamlead_slot=slot,
            teamlead_auth=auth,
            teamlead_enrollment=enrollment,
        )


def _serve_installed_regular_v1(
    service: HomeBrokerControlService,
    listener: socket.socket,
    preparation: RegularV1Preparation,
    participants: tuple[RootHostParticipantBinding, ...],
) -> None:
    """Serve regular Hive starts using the root owner's qualified asset pins."""
    from the_hive.fleet_v1_boot_owner import (
        _CommittedWorkerHome,
        remote_worker_home_port,
    )

    deadline = monotonic_ns() + _REQUEST_BUDGET_NS
    release = service._release
    if not isinstance(release, ControlReleaseSpecV2):
        raise RootSystemBusError("control2_regular_preparation_invalid")
    boot = _control2_boot_id()
    manifest_sha256 = sha256(encode_control_release_v2(release)).hexdigest()
    if (preparation.boot_id, preparation.release_sha256) != (boot, manifest_sha256):
        _fail("control2_regular_preparation_invalid")
    inputs = preparation.inputs
    registry = RootFleetV2RegistryStore(
        _V1_BOOT_STATE_ROOT,
        expected_lock_identity=tuple(inputs["state_lock_identity"]),
    )
    if registry._state._root_identity != tuple(inputs["state_root_identity"]):
        _fail("control2_regular_preparation_invalid")
    profile = ProfileBinding("GPT1", inputs["credential_binding_id"])
    identity = BrokerIdentity(**inputs["identity"])
    home = _validate_directory_identity(DirectoryIdentity(**inputs["home"]))
    parent = _validate_directory_identity(DirectoryIdentity(**inputs["home_parent"]))
    staged = _StagedV1CanaryAuth(
        ProfileCredentialBinding(profile.profile_id, profile.credential_binding_id),
        home,
        identity.mcs_pair,
        inputs["staged_auth_sha256"],
        inputs["backend_account_sha256"],
    )
    executable = _validate_executable_pin(
        AgentStartExecutablePin(
            inputs["executable_path"],
            identity.executable_fingerprint,
        )
    )
    if identity.agent_id != preparation.principal_id:
        _fail("control2_activation_selection_mismatch")
    pins = _installed_v1_file_pins(inputs)
    runner = next(
        item
        for item in participants
        if item.participant is RootHostParticipant.RUNNER_UNITS
    )
    broker_group = inputs["broker_group"]
    publisher_uid = legacy_admission_identity(inputs)[2]
    process = _NativePid1ProcessOperations()
    with (
        process.lease_system_root() as root_fd,
        process._lease(
            _openat2, root_fd, _POOL_USAGE_DIRECTORY, _DIRECTORY_FLAGS
        ) as usage_fd,
        _lease_installed_v1_runtime(root_fd, broker_group) as (runtime_fd, runtime),
        _RootAgentStartAttempt._lease_native_system_bus() as bus,
    ):
        _check_pool_start_directory(usage_fd, publisher_uid, broker_group)
        if DirectoryIdentity(**inputs["runtime_directory"]) != runtime:
            _fail("control2_boot_witness_unavailable")
        manager_owner = str(bus.get_name_owner(_SYSTEMD_NAME))
        observer = _Pid1StartObserver(bus, manager_owner, service._host, runner)
        manager = _Pid1BootManager(observer)
        view, relay, gateway, helper = _installed_v1_unit_views(
            root_fd,
            release,
            runner,
            pins,
            agent_unit_name_for_mcs(identity.mcs_pair),
            boot,
            manager,
            deadline,
            gateway_regular=True,
        )
        relay_paths = {
            _FEDORA_SERVICE_DROP_IN,
            *(unit.fragment for unit in relay),
        } | _WORKER_OPENAI_RELAY_PATHS
        relay_assets = tuple(pins[path] for path in sorted(relay_paths & pins.keys()))

        def read_usage() -> UsageEvidenceV2:
            return read_pool_start_usage(
                usage_fd,
                publisher_uid=publisher_uid,
                broker_gid=broker_group,
                expected_release_id=ONE_HOUR_MODEL_EVIDENCE_PRODUCER,
            )

        @contextmanager
        def reserve(selected: DynamicTeamleadPlan, _repository: str, deadline_ns: int):
            _pid1_now(deadline_ns)
            if not _matches_prepared_v1_pool_scope(
                selected, preparation.principal_id, profile
            ):
                enrollment = next(
                    (
                        entry
                        for entry in preparation.teamlead_slots
                        if (
                            entry.account_id,
                            entry.slot.principal_id,
                            entry.slot.profile_id,
                            entry.usage_account_id,
                        )
                        == (
                            selected.request.account_id,
                            selected.request.agent_id,
                            selected.profile_binding.profile_id,
                            selected.profile_binding.metered_account_id,
                        )
                    ),
                    None,
                )
                if enrollment is None:
                    yield None
                else:
                    with _lease_prepared_teamlead_runner(
                        root_fd,
                        release,
                        preparation,
                        registry,
                        selected,
                        enrollment,
                        service._host,
                        runner,
                        deadline_ns=deadline_ns,
                    ) as source:
                        yield source
                return
            request = selected.request
            binding = PendingStartBinding(
                release,
                request.registry_generation,
                request.agent_id,
                identity,
                home,
                inputs["preparation_ref"],
                65534,
                65534,
                executable,
                AgentStartCodexSelection(request.model, request.reasoning),
            )
            with _lease_installed_v1_home_parent(root_fd, binding, parent) as home_fd:
                yield _RootRegistryAgentStartSource(
                    registry,
                    request,
                    profile,
                    binding,
                    home_fd,
                    parent,
                    runner_view=view,
                    allow_sol_revision=True,
                )

        host_generation = service._host.reconcile(participants)
        gateway_fragments = {unit.fragment for unit in gateway}
        gateway_files = {}
        for path in sorted(
            gateway_fragments | {path for unit in gateway for path in unit.drop_ins}
        ):
            asset = pins[path]
            origin = "release" if path in gateway_fragments else "host"
            gateway_files[_Pid1UnitFileSpec(path, asset.mode, asset.sha256, origin)] = (
                asset.identity
            )

        def require_gateway_owner() -> None:
            generation, _ = _pid1_runner_binding(service._host, runner)
            if (
                generation != host_generation
                or service._host.snapshot().admission_stopped
            ):
                _fail("control2_ingress_unavailable")

        @contextmanager
        def guard_gateway_start() -> Iterator[None]:
            with service._host._lock:
                if (
                    not service._host._reconciled
                    or service._host._admission_stopped
                    or service._host._host_generation != host_generation
                    or service._host._participant_generation != runner.generation
                ):
                    _fail("control2_ingress_unavailable")
                yield

        @contextmanager
        def launch_gateway(expires: int) -> Iterator[int]:
            require_gateway_owner()
            with _lease_regular_gateway_system_bus(expires) as (
                recovery_bus,
                pid1_owner,
            ):
                recovery_observer = _Pid1StartObserver(
                    recovery_bus,
                    pid1_owner,
                    service._host,
                    runner,
                )
                recovery_manager = _Pid1BootManager(
                    recovery_observer,
                    start_guard=guard_gateway_start,
                    gateway_recover_failed=True,
                )
                for unit_file, identity in gateway_files.items():
                    if _read_pid1_unit_file(root_fd, unit_file)[:2] != identity:
                        _fail("control2_boot_activation_invalid")
                with (
                    lease_regular_gateway(
                        GatewayRegularBinding(boot, manifest_sha256),
                        preparation.preparation_id,
                        gateway,
                        runtime,
                        broker_group,
                        deadline_ns=expires,
                        manager=recovery_manager,
                    ) as sender,
                    _lease_control2_gateway_process(
                        recovery_observer,
                        sender,
                        helper,
                        deadline_ns=expires,
                    ) as (_, gateway_process, _, credentials, pidfd),
                ):
                    require_gateway_owner()
                    peer = GatewaySocketPeer(
                        credentials.pid,
                        gateway_process.effective_uid,
                        gateway_process.effective_gid,
                        *pidfs_identity(pidfd),
                    )
                    with lease_regular_gateway_client_binding(
                        RegularGatewayMCPBinding(boot, peer, MAX_CHPB_GENERATION),
                        preparation.preparation_id,
                        runtime,
                        broker_group,
                    ):
                        yield pidfd

        def stop_gateway_admission(error: Exception) -> None:
            _report_control2_failure(error)
            try:
                service._host.stop_admission()
            except FleetRootRuntimeHostError:
                state = service._host.snapshot()
                if state.reconciled and not state.admission_stopped:
                    raise

        with (
            _lease_regular_gateway_recovery(
                launch_gateway,
                deadline_ns=deadline,
                on_failure=stop_gateway_admission,
            ),
            closing(_RootManagedPoolSessions(service._host)) as sessions,
            ExitStack() as ingress,
        ):

            def read_worker_answer(
                request: _AcceptedWorkerOrder, expires: int
            ) -> str | None:
                approval = sessions.read_worker_assignment(request, deadline_ns=expires)
                return registry.read_completed_worker_answer(
                    request.order,
                    teamlead_id=approval.teamlead.principal_id,
                )

            def dispatch_worker(
                request: _AcceptedWorkerOrder,
                expires: int,
                project_rollback: ExitStack,
            ) -> dict[str, str]:
                from the_hive.fleet_gemini_worker_evidence import (
                    read_root_gemini_routes,
                )

                with registry._lease_current_snapshot() as snapshot:
                    profiles = registered_worker_account_profiles(snapshot)
                approval = sessions.read_worker_assignment(
                    request,
                    deadline_ns=expires,
                    profile_ids=tuple(sorted({name for _, name, _ in profiles})),
                )
                aliases = dict(approval.profile_usage_accounts)
                provider = _RootWorkerUsageProvider(
                    registry,
                    sessions,
                    read_usage,
                    tuple(
                        (account, ProfileBinding(name, binding, aliases[name]))
                        for account, name, binding in profiles
                        if name in aliases
                    ),
                    approval.worker_id,
                    release=release,
                    read_gemini_routes=partial(read_root_gemini_routes, registry),
                )
                projected: tuple[UseLease, WorkerStartProjection, bytes] | None = None

                def project(
                    ticket: WorkerSpawnTicketV2,
                    _resolution: WorkerResolutionCarrierV2,
                    _lease_binding: LeaseBindingConsumerInputV1,
                ) -> WorkerStartProjection:
                    nonlocal projected
                    projected = sessions.plan_worker_project(
                        request,
                        approval,
                        ticket,
                        lambda pair: BrokerIdentity(
                            approval.worker_id,
                            identity.manifest_generation,
                            pair,
                            ticket.ticket_id,
                            ticket.policy_generation.value,
                            ticket.resolution_decision_digest.removeprefix("sha256:"),
                            identity.executable_fingerprint,
                            ticket.fence_epoch.value,
                        ),
                        release=release,
                        deadline_ns=expires,
                        rollback=project_rollback,
                    )
                    return projected[1]

                def require_slot(ticket: WorkerSpawnTicketV2, selected: object) -> None:
                    require_gateway_owner()
                    if (
                        projected is None
                        or selected != projected[1].home_projection
                        or ticket.ticket_id != projected[1].ticket.ticket_id
                        or ticket.fence_epoch != projected[1].ticket.fence_epoch
                    ):
                        _fail("root_worker_project_start_unverified")
                    _pid1_now(expires)

                def prepare(receipt: PreStartReceiptV1) -> bool:
                    attempt = receipt._attempt
                    require_slot(attempt.ticket, attempt.projection_receipt)
                    return (
                        type(attempt.home_receipt) is _CommittedWorkerHome
                        and attempt.home_receipt.ticket_id == attempt.ticket.ticket_id
                        and attempt.project_permissions
                        == projected[1].project_permissions
                    )

                def launch(
                    selection: _PreparedRootWorkerSelection,
                    proof: _ManagedWorkerStartAuthorization,
                    origin_pidfd: int,
                    activity: RootRuntimeActivityOwnership,
                ) -> _RootManagedAgentSession | None:
                    if projected is None:
                        _fail("root_worker_project_start_unverified")
                    lease, projection, permissions = projected
                    attempt = proof._start._attempt
                    require_slot(attempt.ticket, projection.home_projection)
                    start_deadline = _worker_account_start_deadline(
                        expires,
                        attempt.lease_binding.lease.expires_at_utc,
                    )
                    auth = attempt.home_receipt.auth
                    worker = selection.principal
                    binding = PendingStartBinding(
                        release,
                        selection.registry_generation,
                        worker.principal_id,
                        projection.home_projection,
                        auth.home,
                        sha256(attempt.home_receipt.encode()).hexdigest(),
                        65534,
                        65534,
                        executable,
                        codex_selection=(
                            AgentStartCodexSelection(worker.model, worker.reasoning)
                            if selection.gemini_selection is None
                            else None
                        ),
                        gemini_selection=selection.gemini_selection,
                    )
                    with (
                        _lease_installed_v1_home_parent(
                            root_fd, binding, parent
                        ) as home_fd,
                        process.lease_pidfd(os.getpid()) as broker_pidfd,
                    ):
                        worker_view, workspace = proof.handoff_project(
                            lease,
                            broker_pidfd,
                            permissions,
                            binding=binding,
                            host=service._host,
                            runner_units=runner,
                            runtime_fd=runtime_fd,
                            deadline_ns=start_deadline,
                        )
                        source = _RootRegistryAgentStartSource(
                            registry,
                            selection,
                            selection.profile,
                            binding,
                            home_fd,
                            parent,
                            runner_view=worker_view,
                        )
                        session = _start_managed_v1_pool_attempt(
                            service,
                            source,
                            proof,
                            origin_pidfd,
                            expires,
                            require_gateway_owner,
                            activity,
                            listener=listener,
                            staged=auth if selection.gemini_selection is None else None,
                            relay_assets=relay_assets,
                            runtime_directory=runtime,
                            broker_group=broker_group,
                            native_executable_mode=inputs["executable_mode"],
                            worker_project=workspace,
                            worker_permissions=selection.permissions,
                            prepared_worker_use=lease,
                            worker_start_deadline_ns=start_deadline,
                        )
                    if session is None:
                        return None

                    @contextmanager
                    def authorize_task() -> Iterator[None]:
                        require_gateway_owner()
                        proof.require_current(running=True)
                        _require_control2_pidfd(
                            session.pidfd, session.process.main_process.pid
                        )
                        yield

                    if isinstance(session.thread, _RootManagedGeminiWorker):
                        session.collect_worker = partial(
                            _collect_managed_gemini_worker,
                            session,
                            worker,
                            request.order,
                            approval.package.objective,
                            registry=registry,
                            release=release,
                            deadline_ns=expires,
                            authorize=authorize_task,
                        )
                        # The watcher checks the same Teamleiterin peer after the
                        # order socket has returned its start acknowledgement.
                        session.retain_launch_resources(worker_origin)
                        return session

                    credentials = (
                        session.process.main_process.pid,
                        session.process.agent_uid,
                        session.process.agent_gid,
                    )
                    accepted = None

                    def submit_task() -> None:
                        nonlocal accepted
                        accepted = submit_managed_worker_turn(
                            session.stream,
                            credentials,
                            session.thread,
                            approval.package.objective,
                            deadline_ns=expires,
                            cancelled=sessions._cancel_reviews,
                            authorize=authorize_task,
                        )

                    def collect_worker(cancelled: Event) -> None:
                        use = session.worker_use
                        if accepted is None or use is None:
                            _fail("root_worker_project_start_unverified")
                        turn_id = accepted.turn_id

                        def capture_answer(text: str) -> None:
                            answer = WorkerTerminalAnswer(
                                session.thread.thread_id, turn_id, text
                            )
                            try:
                                registry.retain_worker_answer(
                                    worker, use, answer, order=request.order
                                )
                            except RootFleetV2RegistryError as error:
                                _report_control2_failure(error)

                        wait_managed_worker_turn(
                            session.stream,
                            credentials,
                            session.thread.thread_id,
                            accepted,
                            cancelled=cancelled,
                            on_completed_answer=capture_answer,
                        )

                    session.submit_worker_task = submit_task
                    session.collect_worker = collect_worker
                    return session

                with ExitStack() as worker_origin:
                    outcome = provider.start_worker(
                        accepted_order=request.retain_origin(worker_origin),
                        deadline_ns=expires,
                        projection=_DynamicWorkerProjectionPortV1(project),
                        home=partial(
                            remote_worker_home_port,
                            provider=provider,
                            release=release,
                            require_current_slot=require_slot,
                            deadline_ns=expires,
                        ),
                        prepare=prepare,
                        launch=launch,
                    )
                # The project-plan cancellation is only authorized before A3.
                # Retain the projection when quarantine owns an uncertain start.
                if outcome["status"] == "started" or outcome["reason"] in {
                    "dynamic_worker_prepare_outcome_unknown",
                    "dynamic_worker_start_grant_outcome_unknown",
                    "dynamic_worker_a3_outcome_unknown",
                    "dynamic_worker_running_outcome_unknown",
                }:
                    project_rollback.pop_all()
                return outcome

            if _WORKER_OPENAI_RELAY_PATHS <= pins.keys():
                ingress.enter_context(
                    service.lease_worker_order_ingress(
                        runtime_fd,
                        broker_group,
                        sessions,
                        dispatch_worker,
                        read_answer=read_worker_answer,
                    )
                )
            service.run_regular_v1_pool_starts(
                helper,
                registry,
                read_usage,
                reserve,
                sessions=sessions,
                listener=listener,
                staged=staged,
                relay_assets=relay_assets,
                runtime_directory=runtime,
                broker_group=broker_group,
                native_executable_mode=inputs["executable_mode"],
                boot_id=boot,
                worker_delivery_enabled=_WORKER_OPENAI_RELAY_PATHS <= pins.keys(),
                usage_account_aliases={
                    entry.slot.profile_id: entry.usage_account_id
                    for entry in preparation.teamlead_slots
                    if entry.slot.profile_id != entry.usage_account_id
                },
            )


def run_installed_control2(
    manifest: bytes, payload_version: str
) -> _RootNativeCanaryProof | None:
    """Run the verified broker endpoint with admission initially closed."""
    process = _NativePid1ProcessOperations()
    if (
        os.geteuid() != 0
        or os.getegid() != 0
        or "DBUS_SYSTEM_BUS_ADDRESS" in os.environ
        or process.read_enforcing() is not True
    ):
        _fail("service_invocation_invalid")
    with (
        process.lease_proc_root() as proc_root,
        process.lease_proc_pid(proc_root, os.getpid()) as self_proc,
    ):
        if (
            process.read_proc_label(self_proc)
            != b"system_u:system_r:the_hive_home_broker_t:s0"
        ):
            _fail("service_invocation_invalid")
    release = decode_control_release_v2(manifest, payload_version)
    host = FleetRootRuntimeHost()
    regular_preparation = None
    with process.lease_system_root() as root_fd:
        installed_scope = read_regular_v1_preparation(
            root_fd,
            boot_id=_read_pid1_unit_boot_id(root_fd),
            release_sha256=sha256(manifest).hexdigest(),
        )
        preparation = None
        admission = None
        if installed_scope is not None:
            admission = legacy_admission_identity(installed_scope.inputs)
            if not _installed_pool_usage_available(root_fd):
                _fail("control2_pool_usage_unavailable")
        else:
            preparation = read_v1_boot_preparation(root_fd)
            if preparation is not None:
                approved, _, inputs = preparation
                admission = legacy_admission_identity(inputs)
                if _installed_v1_preparation_is_spent(root_fd, approved, inputs):
                    if _installed_pool_usage_available(root_fd):
                        regular_preparation = preparation
                    preparation = None
    participants = (
        _installed_preparation_participants(
            installed_scope.inputs, fields=_V1_REGULAR_FIELDS
        )
        if installed_scope is not None
        else _installed_boot_participants(preparation[2])
        if preparation is not None
        else _installed_preparation_participants(regular_preparation[2])
        if regular_preparation is not None
        else ()
    )
    generation = participants[0].generation if participants else 1
    with lease_agent_start_listener(admission) as listener, ExitStack() as cleanup:
        service = HomeBrokerControlService(
            host, generation, release, _control2_only=True
        )
        cleanup.callback(service.close)
        stopping = closed_after_activation = False
        cancelled = Event()

        def stop(*_args: object) -> bool:
            nonlocal stopping
            stopping = True
            with host._lock:
                cancelled.set()
            service.close()
            return GLib.SOURCE_REMOVE

        for signum in (signal.SIGTERM, signal.SIGINT):
            source = GLib.unix_signal_source_new(signum)
            cleanup.callback(source.destroy)
            source.set_callback(stop)
            source.attach()
        if preparation is None:
            if installed_scope is not None:
                _serve_installed_regular_v1(
                    service, listener, installed_scope, participants
                )
            elif regular_preparation is not None:
                _run_installed_regular_v1(
                    service, listener, *regular_preparation, participants
                )
            else:
                service.run()
            if not stopping:
                _fail("service_disconnected")
            return None

        def close_after_activation() -> bool:
            nonlocal closed_after_activation
            if not stopping:
                closed_after_activation = True
                stop()
            return GLib.SOURCE_REMOVE

        with ThreadPoolExecutor(max_workers=1) as workers:
            activation = workers.submit(
                _run_installed_v1_activation,
                service,
                listener,
                *preparation,
                participants,
                cancelled,
            )
            activation.add_done_callback(
                lambda _finished: GLib.idle_add(close_after_activation)
            )
            try:
                service.run()
                if not stopping:
                    _fail("service_disconnected")
            finally:
                with host._lock:
                    cancelled.set()
                service.close()
            try:
                completion = activation.result()
            except Exception as error:
                _report_control2_failure(error)
                raise
            if not closed_after_activation:
                _fail("control2_native_completion_interrupted")
    _publish_v1_native_completion(completion)
    return completion.proof


__all__ = (
    "BUS_INTERFACE",
    "BUS_METHOD",
    "BUS_NAME",
    "BUS_PATH",
    "HomeBrokerControlService",
    "RootSystemBusError",
    "RootSystemBusPeerAttestation",
    "TrustedPrincipalGrantConsumer",
)
