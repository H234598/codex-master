from __future__ import annotations

import ast
import copy
from contextlib import contextmanager
import dataclasses
from dataclasses import replace
import dis
import gc
import hashlib
import inspect
import os
from pathlib import Path
import pickle
import select
import socket
import stat
import subprocess
import sys
from threading import Event, Lock, Thread, current_thread
from types import SimpleNamespace
from typing import Callable
import xml.etree.ElementTree as ET

import dbus
from gi.repository import GLib
import pytest

import the_hive.fleet_root_system_bus as system_bus
import the_hive.fleet_home_broker_runtime as runtime
import the_hive.fleet_home_broker_system as broker_system
import the_hive.dynamic_teamlead_a3_runner as runner
from the_hive.dynamic_teamlead_a3_registry import FleetV2RegistryOperations
from the_hive.hive.state import HiveStateStore
from the_hive.dynamic_teamlead_a3_runtime_provider import (
    DynamicTeamleadA3RuntimeContext,
)
from the_hive.dynamic_teamlead_coordinator import DynamicTeamleadCoordinatorRequest
from the_hive.dynamic_teamlead import DynamicTeamleadRequest, ProfileBinding
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_client_seqpacket import (
    SeqpacketBrokerClientOperations,
)
from the_hive.fleet_home_broker_protocol import PrincipalBinding
from the_hive.fleet_home_broker_client import AttestedHome
from the_hive.fleet_home_broker_protocol import (
    B2aRecoveryPhase,
    AttestHomeRequest,
    BindingExpectation,
    BrokerCheckpoint,
    BrokerObservation,
    BrokerObjectState,
    BrokerRegistryState,
    BrokerReply,
    BrokerResultCode,
    CANONICAL_AGENT_HOME,
    ChpbMessageKind,
    ChpbTransactionOperation,
    DirectoryIdentity,
    HomeAttestation,
    PolicyBinding,
    ProvisionHomeRequest,
    TransactionBinding,
    TransactionStatus,
)
from the_hive.fleet_home_broker_runtime import (
    BrokerReleaseSpec,
    CredentialProjection,
    TrustedPrincipalGrantContext,
)
from the_hive.fleet_registry import (
    AuthKind,
    FleetAccountV2,
    FleetRuntimePrincipalV2,
    FleetSnapshotV2,
    LimitState,
    Provider,
    RunnerKind,
    SecretState,
)
from the_hive.fleet_runners import DynamicTeamleadRunnerPlan
from the_hive.fleet_root_runtime_host import (
    FleetRootRuntimeHost,
    FleetRootRuntimeHostError,
    RootHostParticipant,
    RootHostParticipantBinding,
    RootRuntimeActivityOwnership,
)
from the_hive.fleet_root_system_bus import (
    BUS_INTERFACE,
    BUS_METHOD,
    BUS_NAME,
    BUS_PATH,
    HomeBrokerControlService,
    RootSystemBusError,
    RootSystemBusPeerAttestation,
    TrustedPrincipalGrantConsumer,
    _RootDynamicTeamleadStartControl,
    _IssuedAttestation,
    _LinuxPeerOperations,
    _ProcObservation,
    _UnitObservation,
    _attest_peer,
    _openat2,
    _parse_cgroup,
    _selinux_context,
    _parse_stat,
)


GENERATION = 7
PEER_LABEL = b"system_u:system_r:the_hive_control_t:s0:c1,c2"
GATEWAY_LABEL = b"system_u:system_r:the_hive_control_t:s0"
INVOCATION = bytes.fromhex("11" * 16)
TL_AGENT_ID = "tl-" + "a" * 32
PROFILE_ID = "profile.one"
BINDING_ID = "hmac-sha256:" + "b" * 64
POLICY_GENERATION = 9
REGISTRY_GENERATION = 13


def release_spec() -> BrokerReleaseSpec:
    return BrokerReleaseSpec(
        1,
        "0.11.0",
        "1" * 64,
        "2" * 64,
        "CHPB/2",
        "policy-v1",
        "provider-v1",
        "3" * 64,
        "4" * 64,
        "the-hive-home-broker.socket",
        "the-hive-home-broker.service",
        "org.the_hive.HomeBrokerControl",
        "/org/the_hive/HomeBrokerControl",
        "org.the_hive.HomeBrokerControl1",
        "the_hive_home_broker_t",
        "the_hive_control_t",
        "the_hive_home_broker_runtime_t",
        "the_hive_agent_t",
        "TH-ROOT-OWNER-LAYOUT/1",
        "a" * 64,
    )


def reconciled_host(generation: int = GENERATION) -> FleetRootRuntimeHost:
    host = FleetRootRuntimeHost()
    host.reconcile(
        tuple(
            RootHostParticipantBinding(participant, generation)
            for participant in RootHostParticipant
        )
    )
    return host


def test_worker_project_diagnostics_only_report_allowlisted_codes(capsys):
    error = system_bus.WorkerProjectHandoffError
    system_bus._report_control2_failure(error("native_worker_project_lease_unverified"))
    system_bus._report_control2_failure(error("worker_project_handoff_invalid"))
    system_bus._report_control2_failure(error("worker_authorization_invalid"))
    system_bus._report_control2_failure(error("private_token"))
    system_bus._report_control2_failure(error(["not a diagnostic code"]))
    assert capsys.readouterr().err.splitlines() == [
        "HIVE_CONTROL2_FAILURE native_worker_project_lease_unverified",
        "HIVE_CONTROL2_FAILURE worker_project_handoff_invalid",
        "HIVE_CONTROL2_FAILURE worker_authorization_invalid",
        "HIVE_CONTROL2_FAILURE WorkerProjectHandoffError",
        "HIVE_CONTROL2_FAILURE WorkerProjectHandoffError",
    ]


def test_worker_start_diagnostic_reports_source_location_without_exception_text(capsys):
    namespace = {"__name__": "the_hive.fleet_v1_admission_mount"}
    with pytest.raises(ValueError) as raised:
        exec(
            compile('raise ValueError("private path")', "/private/source.py", "exec"),
            namespace,
        )
    system_bus._report_control2_failure(raised.value, include_location=True)
    assert capsys.readouterr().err.splitlines() == [
        "HIVE_CONTROL2_FAILURE ValueError location=the_hive.fleet_v1_admission_mount:1",
    ]


def test_control2_relay_diagnostic_only_reports_known_boot_refusals(capsys):
    from the_hive.fleet_openai_canary_proxy import CanaryProxyError

    error = CanaryProxyError
    system_bus._report_control2_failure(error("relay_boot_unit_occupied"))
    system_bus._report_control2_failure(error("relay_boot_credential_label_unverified"))
    system_bus._report_control2_failure(error("relay_boot_systemd_private_detail"))
    system_bus._report_control2_failure(error("private input"))
    assert capsys.readouterr().err.splitlines() == [
        "HIVE_CONTROL2_FAILURE relay_boot_unit_occupied",
        "HIVE_CONTROL2_FAILURE relay_boot_credential_label_unverified",
        "HIVE_CONTROL2_FAILURE CanaryProxyError",
        "HIVE_CONTROL2_FAILURE CanaryProxyError",
    ]


def test_worker_start_diagnostic_preserves_safe_prestart_cause(capsys):
    for cause in (
        system_bus.WorkerProjectHandoffError("worker_project_scope_changed"),
        system_bus.WorkerProjectHandoffError("private_token"),
        system_bus.RootSystemBusError("root_worker_project_plan_unverified"),
        system_bus._WorkerHomeNotPublished("Worker credential changed"),
        system_bus._WorkerHomeNotPublished(
            "Worker lease expired before Home publication"
        ),
        system_bus._WorkerHomeNotPublished("Worker backend binding unverified"),
        system_bus._WorkerHomeNotPublished("Worker signing keys unavailable"),
        system_bus._WorkerHomeNotPublished("private input"),
    ):
        with pytest.raises(system_bus.DynamicWorkerCoordinatorDenied) as raised:
            raise system_bus.DynamicWorkerCoordinatorDenied("private input") from cause
        system_bus._report_control2_failure(raised.value)
    assert capsys.readouterr().err.splitlines() == [
        "HIVE_CONTROL2_FAILURE worker_project_scope_changed",
        "HIVE_CONTROL2_FAILURE DynamicWorkerCoordinatorDenied",
        "HIVE_CONTROL2_FAILURE root_worker_project_plan_unverified",
        "HIVE_CONTROL2_FAILURE worker_home_credential_changed",
        "HIVE_CONTROL2_FAILURE worker_home_lease_expired",
        "HIVE_CONTROL2_FAILURE worker_home_backend_unverified",
        "HIVE_CONTROL2_FAILURE worker_home_signing_keys_unavailable",
        "HIVE_CONTROL2_FAILURE worker_home_not_published",
    ]


@pytest.mark.parametrize("worker_project", [None, object()], ids=["teamlead", "worker"])
def test_managed_worker_start_reports_primary_failure(capsys, worker_project):
    def fail_start():
        raise system_bus.RootSystemBusError("root_worker_project_start_unverified")

    attempt = SimpleNamespace(
        _lock=Lock(),
        _used=False,
        _closed=False,
        _activity=object(),
        _resources=SimpleNamespace(_take=lambda: True),
        _run=fail_start,
        _observer=SimpleNamespace(_reference_attempted=True),
        _job_adapter=object(),
        _activation_binding=None,
        _managed=True,
        _stdio=SimpleNamespace(worker_project=worker_project),
        _discard_managed_session=lambda: None,
    )
    results = []
    start = Thread(
        target=lambda: results.append(system_bus._RootAgentStartAttempt.run(attempt))
    )
    start.start()
    start.join(timeout=5)
    assert results == [system_bus._unavailable_dynamic_teamlead_control2_result()]
    reported = capsys.readouterr().err.splitlines()
    if worker_project is None:
        assert reported == []
    else:
        (failure,) = reported
        assert failure.startswith(
            "HIVE_CONTROL2_FAILURE root_worker_project_start_unverified location=the_hive.fleet_root_system_bus:"
        )


@pytest.mark.parametrize("authorized", (True, False))
def test_worker_checks_pinned_authority_on_selection_owner_before_pid1_job(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    authorized: bool,
) -> None:
    host = reconciled_host()
    owner = current_thread()
    deadline = system_bus.monotonic_ns() + 5_000_000_000
    active = Event()
    adapter_closed = Event()
    submissions = []
    unit = "the-hive-agent@c1\\x2cc2.service"
    state = HiveStateStore(tmp_path / "broker")
    with state.locked():
        lock_stat = state._lock_path.stat()
    lock_identity = (lock_stat.st_dev, lock_stat.st_ino)
    requester_state = HiveStateStore(state._root, create=False)

    def require_current() -> None:
        with requester_state.existing_pinned_locked(
            lock_identity,
            nonblocking=True,
            borrow_read=True,
        ):
            assert current_thread() is owner
        if not authorized:
            raise system_bus.RootSystemBusError("root_worker_requester_unverified")

    def start_unit(name: str, mode: str) -> None:
        assert current_thread() is not owner
        submissions.append((name, mode))
        active.set()

    def close_adapter() -> None:
        adapter_closed.set()
        active.set()

    def serve_claim(*_args):
        assert active.wait(2)
        assert not adapter_closed.is_set()
        return None, None, None

    adapter = SimpleNamespace(
        close=close_adapter, close_and_wait=lambda _deadline: True
    )
    job = SimpleNamespace(start_unit=start_unit, unit_is_active=lambda _unit: True)
    monkeypatch.setattr(
        system_bus, "_DBusSystemdJobConnection", lambda *_a, **_kw: adapter
    )
    monkeypatch.setattr(system_bus, "_SystemdJobOperations", lambda *_a, **_kw: job)
    attempt = object.__new__(system_bus._RootAgentStartAttempt)
    attempt._observer = SimpleNamespace(_host=host, _owner=":1.9")
    attempt._activity = host.begin_principal_or_agent()
    attempt._control2 = None
    attempt._closed = False
    attempt._lock = Lock()
    attempt._deadline_ns = deadline
    attempt._job_bus = object()
    attempt._stdio_cancelled = Event()
    attempt._managed_check = require_current
    monkeypatch.setattr(attempt, "_serve_claim", serve_claim)

    pending = SimpleNamespace(unit_name=unit)
    with state.existing_pinned_locked(lock_identity, nonblocking=True):
        if authorized:
            assert attempt._run_prepared(None, pending, "c1,c2", None) is None
            assert submissions == [(unit, "fail")]
        else:
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_worker_requester_unverified",
            ):
                attempt._run_prepared(None, pending, "c1,c2", None)
            assert not submissions


def test_runner_executor_requires_factory_and_linux_labels_use_bounded_fds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError, match="executor_factory_required"):
        system_bus._ConsumerDynamicTeamleadRunnerExecutor()

    operations = object.__new__(_LinuxPeerOperations)
    opened: list[tuple[object, ...]] = []
    closed: list[int] = []
    monkeypatch.setattr(system_bus.os, "open", lambda *args: opened.append(args) or 40)
    monkeypatch.setattr(system_bus, "_openat2", lambda *args: opened.append(args) or 41)
    monkeypatch.setattr(
        system_bus,
        "_read_at",
        lambda fd, name: b"1" if name == "enforce" else PEER_LABEL + b"\0\n",
    )
    monkeypatch.setattr(system_bus.os, "close", closed.append)
    monkeypatch.setattr(system_bus.os, "getpid", lambda: 1234)

    assert operations.read_enforcing() is True
    assert operations.read_self_label(30) == PEER_LABEL
    assert closed == [40, 41]
    assert opened[0][0] == "/sys/fs/selinux"
    assert opened[1][1] == "1234"


def expected_principal(**changes: object) -> PrincipalBinding:
    values = {
        "agent_id": TL_AGENT_ID,
        "manifest_generation": 3,
        "unit_generation": GENERATION,
        "cgroup_dev": 9,
        "cgroup_ino": 10,
        "invocation_id": "11" * 16,
        "mcs_pair": "c1,c2",
        "fencing_epoch": 4,
    }
    values.update(changes)
    return PrincipalBinding(**values)


def trusted_context(**changes: object) -> TrustedPrincipalGrantContext:
    principal = changes.pop("expected_principal", expected_principal())
    account = changes.pop(
        "account",
        FleetAccountV2(
            "account-one",
            "Account One",
            Provider.OPENAI_CHATGPT,
            AuthKind.CHATGPT_SESSION,
            SecretState.CONFIGURED,
            LimitState.READY,
            True,
            None,
            None,
            None,
            credential_binding_id=BINDING_ID,
        ),
    )
    runtime_principal = changes.pop(
        "runtime_principal",
        FleetRuntimePrincipalV2(
            TL_AGENT_ID,
            account.account_id,
            PROFILE_ID,
            BINDING_ID,
            "teamleiterin",
            "persistent",
            Provider.OPENAI_CHATGPT,
            RunnerKind.CODEX_CLI,
            "gpt-6-sol",
            "xhigh",
            True,
        ),
    )
    values = {
        "snapshot": FleetSnapshotV2(
            2,
            REGISTRY_GENERATION,
            (account,),
            (),
            (runtime_principal,),
        ),
        "selection": DynamicTeamleadRequest(
            TL_AGENT_ID,
            account.account_id,
            REGISTRY_GENERATION,
            "gpt-6-sol",
            "xhigh",
        ),
        "profile_binding": ProfileBinding(PROFILE_ID, BINDING_ID),
        "expected_principal": principal,
        "identity": BrokerIdentity(
            TL_AGENT_ID,
            principal.manifest_generation,
            principal.mcs_pair,
            "slot.snapshot.v1",
            POLICY_GENERATION,
            "c" * 64,
            "d" * 64,
            principal.fencing_epoch,
        ),
    }
    values.update(changes)
    return TrustedPrincipalGrantContext(**values)


class RecordingResolver:
    def __init__(self, value: object | None = None) -> None:
        self.value = expected_principal() if value is None else value
        self.calls: list[object] = []

    def resolve_principal(self, evidence: object) -> object:
        self.calls.append(evidence)
        return self.value


class RecordingProjectionProvider:
    def __init__(
        self, value: object | None = None, error: Exception | None = None
    ) -> None:
        self.value = (
            CredentialProjection(
                PROFILE_ID,
                BINDING_ID,
                POLICY_GENERATION,
                Provider.OPENAI_CHATGPT.value,
                (101, 102),
            )
            if value is None
            else value
        )
        self.calls: list[tuple[object, ...]] = []
        self.error = error

    def project(self, *values: object) -> object:
        self.calls.append(values)
        if self.error is not None:
            raise self.error
        return self.value


class ProjectionObject:
    def __init__(self, fds: object) -> None:
        self.fds = fds


def raw_credentials(
    *,
    pid: int = 1234,
    uid: int = 1000,
    groups: tuple[int, ...] = (1000, 1001),
    label: bytes = PEER_LABEL,
) -> dbus.Dictionary:
    return dbus.Dictionary(
        {
            "ProcessID": dbus.UInt32(pid),
            "UnixUserID": dbus.UInt32(uid),
            "UnixGroupIDs": dbus.Array(
                (dbus.UInt32(group) for group in groups), signature="u"
            ),
            "LinuxSecurityLabel": dbus.Array(
                (dbus.Byte(byte) for byte in label + b"\0"), signature="y"
            ),
        },
        signature="sv",
    )


class ScriptedOperations:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.open_fds: set[int] = set()
        self._next_fd = 10
        self.alive = [True] * 16
        self.proc = [
            _ProcObservation(444, 1000, "/user.slice/example.scope", PEER_LABEL),
            _ProcObservation(444, 1000, "/user.slice/example.scope", PEER_LABEL),
        ]
        self.stats = [(9, 10), (9, 10)]
        self.units = [
            _UnitObservation(
                "/org/freedesktop/systemd1/unit/example_2escope",
                "example.scope",
                INVOCATION,
                "/user.slice/example.scope",
            ),
            _UnitObservation(
                "/org/freedesktop/systemd1/unit/example_2escope",
                "example.scope",
                INVOCATION,
                "/user.slice/example.scope",
            ),
        ]
        self.enforcing = True
        self.self_label = GATEWAY_LABEL

    def _fd(self, call: str) -> int:
        self.calls.append(call)
        fd = self._next_fd
        self._next_fd += 1
        self.open_fds.add(fd)
        return fd

    def pidfd_open(self, pid: int) -> int:
        assert type(pid) is int
        return self._fd("pidfd_open")

    def require_alive(self, pidfd: int) -> None:
        assert pidfd in self.open_fds
        self.calls.append("require_alive")
        if not self.alive.pop(0):
            raise RootSystemBusError("peer_exited")

    def open_proc_root(self) -> int:
        return self._fd("open_proc_root")

    def open_cgroup_root(self) -> int:
        return self._fd("open_cgroup_root")

    def open_proc_pid(self, proc_root: int, pid: int) -> int:
        assert proc_root in self.open_fds and type(pid) is int
        return self._fd("open_proc_pid")

    def read_proc(self, proc_fd: int) -> _ProcObservation:
        assert proc_fd in self.open_fds
        self.calls.append("read_proc")
        return self.proc.pop(0)

    def open_cgroup(self, cgroup_root: int, path: str) -> int:
        assert cgroup_root in self.open_fds and type(path) is str
        return self._fd("open_cgroup")

    def cgroup_identity(self, cgroup_fd: int) -> tuple[int, int]:
        assert cgroup_fd in self.open_fds
        self.calls.append("cgroup_identity")
        return self.stats.pop(0)

    def read_unit(self, pidfd: int) -> _UnitObservation:
        assert pidfd in self.open_fds
        self.calls.append("read_unit")
        return self.units.pop(0)

    def read_enforcing(self) -> bool:
        self.calls.append("read_enforcing")
        return self.enforcing

    def read_self_label(self, proc_root: int) -> bytes:
        assert proc_root in self.open_fds
        self.calls.append("read_self_label")
        return self.self_label

    def close(self, fd: int) -> None:
        assert fd in self.open_fds
        self.calls.append("close")
        self.open_fds.remove(fd)


class GrantOperations(ScriptedOperations):
    def __init__(self) -> None:
        super().__init__()
        self.projection_fds: set[int] = {101, 102}
        self.closed_projection: list[int] = []
        self.fail_projection_close = False

    def close(self, fd: int) -> None:
        if fd in self.projection_fds:
            self.projection_fds.remove(fd)
            self.closed_projection.append(fd)
            if self.fail_projection_close:
                self.fail_projection_close = False
                raise OSError("private close detail")
            return
        super().close(fd)


def r2a_evidence(**changes: object) -> broker_system.BrokerSystemEvidence:
    values = {
        "directory": broker_system.BrokerDirectoryEvidence(
            "/run/the-hive-home-broker",
            broker_system.BrokerNodeType.DIRECTORY,
            "root",
            "the-hive-broker",
            0o750,
            17,
            29,
        ),
        "socket": broker_system.BrokerSocketEvidence(
            "/run/the-hive-home-broker/broker.sock",
            broker_system.BrokerNodeType.SOCKET,
            "root",
            "the-hive-broker",
            0o660,
            socket.AF_UNIX,
            socket.SOCK_SEQPACKET,
            17,
            31,
        ),
        "system_bus": broker_system.BrokerSystemBusEvidence(
            BUS_NAME, BUS_PATH, BUS_INTERFACE
        ),
        "selinux": broker_system.BrokerSelinuxEvidence(
            "the_hive_home_broker_t",
            "the_hive_control_t",
            "the_hive_home_broker_runtime_t",
        ),
        "enforcing": broker_system.BrokerFedoraEnforcingEvidence(True),
        "mcs": broker_system.BrokerMcsEvidence("c1,c2"),
        "unit": broker_system.BrokerUnitEvidence(
            "the-hive-home-broker.socket",
            "the-hive-home-broker.service",
            False,
            True,
        ),
        "joint_release": broker_system.BrokerJointReleaseEvidence(
            1,
            "0.11.0",
            "1" * 64,
            "2" * 64,
            "CHPB/2",
            "policy-v1",
            "provider-v1",
            "3" * 64,
            "4" * 64,
            "TH-ROOT-OWNER-LAYOUT/1",
            "a" * 64,
        ),
    }
    values.update(changes)
    return broker_system.BrokerSystemEvidence(**values)


class R2AOperations:
    def __init__(
        self,
        observations: tuple[broker_system.BrokerSystemEvidence, ...] = (),
        start_error: Exception | None = None,
        fail_close: bool = False,
    ) -> None:
        self.observations = observations or (r2a_evidence(),)
        self.start_error = start_error
        self.fail_close = fail_close
        self.calls: list[object] = []
        self.closed: list[int] = []

    def _observe_broker_system(self) -> broker_system.BrokerSystemEvidence:
        self.calls.append("observe")
        index = min(self.calls.count("observe") - 1, len(self.observations) - 1)
        return self.observations[index]

    def _start_bound_socket_unit(self, socket_unit: str) -> None:
        self.calls.append(("start", socket_unit))
        if self.start_error is not None:
            raise self.start_error

    def close(self, fd: int) -> None:
        self.closed.append(fd)
        if self.fail_close:
            raise OSError("private close detail")


class RecordingRunnerOperations:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[DynamicTeamleadRunnerPlan, object]] = []

    def execute(self, plan: DynamicTeamleadRunnerPlan, *, permit: object) -> None:
        self.calls.append((plan, permit))
        if self.error is not None:
            raise self.error


class BlockingRunnerOperations(RecordingRunnerOperations):
    def __init__(self) -> None:
        super().__init__()
        self.entered = Event()
        self.release = Event()

    def execute(self, plan: DynamicTeamleadRunnerPlan, *, permit: object) -> None:
        self.calls.append((plan, permit))
        self.entered.set()
        assert self.release.wait(5)


def reattest_operations() -> GrantOperations:
    operations = GrantOperations()
    operations.alive *= 2
    operations.proc *= 2
    operations.stats *= 2
    operations.units *= 2
    return operations


def runner_home(context: TrustedPrincipalGrantContext) -> AttestedHome:
    binding = TransactionBinding(
        ChpbTransactionOperation.PROVISION,
        "c" * 32,
        "b" * 32,
        context.expected_principal,
        PolicyBinding(
            context.identity.policy_generation,
            context.identity.projection_digest,
        ),
    )
    attestation = HomeAttestation(
        binding,
        CANONICAL_AGENT_HOME,
        DirectoryIdentity(17, 31, 0o40700),
        "7" * 64,
        binding.principal.mcs_pair,
    )
    status = TransactionStatus(
        binding,
        B2aRecoveryPhase.COMMITTED,
        BrokerCheckpoint.COMMITTED,
        BrokerObservation(
            BrokerObjectState.FINAL_COMPLETE,
            BrokerRegistryState.CURRENT,
            1,
        ),
        1,
        BrokerResultCode.COMMITTED,
    )
    reply = BrokerReply(
        "CHPB/2",
        ChpbMessageKind.REPLY,
        "d" * 32,
        BrokerResultCode.OK,
        status,
        attestation,
    )
    return AttestedHome(61, reply, attestation)


def runner_plan(context: TrustedPrincipalGrantContext) -> DynamicTeamleadRunnerPlan:
    return DynamicTeamleadRunnerPlan(
        context.snapshot.runtime_principals[0],
        context.expected_principal,
        BindingExpectation(
            context.expected_principal.agent_id,
            context.expected_principal.manifest_generation,
            context.expected_principal.unit_generation,
            context.identity.policy_generation,
            context.identity.projection_digest,
            context.expected_principal.fencing_epoch,
        ),
        context.identity,
        runner_home(context),
    )


def a3_runtime_context(
    context: TrustedPrincipalGrantContext, release: BrokerReleaseSpec
) -> DynamicTeamleadA3RuntimeContext:
    expected = BindingExpectation(
        context.expected_principal.agent_id,
        context.expected_principal.manifest_generation,
        context.expected_principal.unit_generation,
        context.identity.policy_generation,
        context.identity.projection_digest,
        context.expected_principal.fencing_epoch,
    )
    binding = TransactionBinding(
        ChpbTransactionOperation.PROVISION,
        "b" * 32,
        "b" * 32,
        context.expected_principal,
        PolicyBinding(
            context.identity.policy_generation,
            context.identity.projection_digest,
        ),
    )
    request = DynamicTeamleadCoordinatorRequest(
        context.snapshot,
        context.selection,
        context.profile_binding,
        context.snapshot.runtime_principals[0],
        context.expected_principal,
        context.identity,
        ProvisionHomeRequest(
            "CHPB/2",
            ChpbMessageKind.PROVISION_HOME,
            "c" * 32,
            "b" * 32,
            expected,
            binding,
        ),
        (),
        AttestHomeRequest(
            "CHPB/2",
            ChpbMessageKind.ATTEST_HOME,
            "d" * 32,
            "b" * 32,
            expected,
        ),
    )
    return DynamicTeamleadA3RuntimeContext(context, request, release)


class NoIoRegistryStore:
    def __init__(self) -> None:
        self.load_calls = 0
        self.commit_calls = 0

    def load(self) -> FleetSnapshotV2:
        self.load_calls += 1
        raise AssertionError("registry I/O is not part of composition issuance")

    def commit_snapshot(
        self, snapshot: FleetSnapshotV2, *, expected_generation: int
    ) -> FleetSnapshotV2:
        del snapshot, expected_generation
        self.commit_calls += 1
        raise AssertionError("registry I/O is not part of composition issuance")


class NoIoBrokerExchange:
    def __init__(self) -> None:
        self.exchange_calls = 0

    def exchange(self, request: object) -> object:
        del request
        self.exchange_calls += 1
        raise AssertionError("broker I/O is not part of composition issuance")

    def fstat(self, fd: int) -> object:
        del fd
        raise AssertionError("broker I/O is not part of composition issuance")

    def close(self, fd: int) -> None:
        del fd
        raise AssertionError("broker I/O is not part of composition issuance")


def composition_inputs(
    consumer: TrustedPrincipalGrantConsumer, service: HomeBrokerControlService
) -> tuple[
    DynamicTeamleadA3RuntimeContext,
    FleetV2RegistryOperations,
    SeqpacketBrokerClientOperations,
    NoIoRegistryStore,
    NoIoBrokerExchange,
]:
    context = a3_runtime_context(consumer._context, service._release)
    store = NoIoRegistryStore()
    registry = FleetV2RegistryOperations(store, context.context.snapshot)
    exchange = NoIoBrokerExchange()
    broker = SeqpacketBrokerClientOperations(
        exchange,
        a3_context_identity=context,
        release_identity=service._release,
    )
    return context, registry, broker, store, exchange


def offline_runner_authority(
    context: TrustedPrincipalGrantContext | None = None,
) -> tuple[
    FleetRootRuntimeHost,
    TrustedPrincipalGrantConsumer,
    HomeBrokerControlService,
    TrustedPrincipalGrantContext,
]:
    context = context or trusted_context()
    host = reconciled_host()
    operations = GrantOperations()
    operations.alive *= 3
    operations.proc *= 3
    operations.stats *= 3
    operations.units *= 3
    boundary = broker_system.BrokerSystemBoundary(R2AOperations())
    consumer = TrustedPrincipalGrantConsumer(
        context,
        RecordingResolver(context.expected_principal),
        RecordingProjectionProvider(),
        boundary,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    service = object.__new__(HomeBrokerControlService)
    object.__setattr__(service, "_host", host)
    object.__setattr__(service, "_generation", GENERATION)
    object.__setattr__(service, "_release", release_spec())
    consumer._bind_service(service)
    observation = _attest_peer(
        ":1.1",
        lambda _sender: raw_credentials(),
        ScriptedOperations(),
        service._release,
    )
    attestation = system_bus._issue_attestation(
        ":1.1", observation, service._generation
    )
    ownership = host.begin_principal_or_agent()
    consumer._consume_from_service(service, attestation, ownership)
    return host, consumer, service, context


@pytest.fixture
def runner_authority():
    authority = offline_runner_authority()
    try:
        yield authority
    finally:
        try:
            authority[1].close()
        except RootSystemBusError:
            pass


def _trusted_service(
    private_bus: PrivateBus,
    *,
    context: TrustedPrincipalGrantContext | None = None,
    resolver: RecordingResolver | None = None,
    provider: RecordingProjectionProvider | None = None,
    operations: GrantOperations | None = None,
    boundary: broker_system.BrokerSystemBoundary | None = None,
    r2a_operations: R2AOperations | None = None,
    credential_reader: Callable[[str], object] | None = None,
) -> tuple[
    FleetRootRuntimeHost,
    RecordingResolver,
    RecordingProjectionProvider,
    GrantOperations,
    broker_system.BrokerSystemBoundary,
    TrustedPrincipalGrantConsumer,
    HomeBrokerControlService,
]:
    host = reconciled_host()
    resolver = resolver or RecordingResolver()
    provider = provider or RecordingProjectionProvider()
    operations = operations or reattest_operations()
    r2a_operations = r2a_operations or R2AOperations()
    boundary = boundary or broker_system.BrokerSystemBoundary(r2a_operations)
    consumer = TrustedPrincipalGrantConsumer(
        context or trusted_context(),
        resolver,
        provider,
        boundary,
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=credential_reader or (lambda _sender: raw_credentials()),
    )
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        consumer,
        private_bus_address=private_bus.address,
        _operations=ScriptedOperations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    return host, resolver, provider, operations, boundary, consumer, service


def _consumer_for(private_bus: PrivateBus) -> TrustedPrincipalGrantConsumer:
    return TrustedPrincipalGrantConsumer(
        trusted_context(),
        RecordingResolver(),
        RecordingProjectionProvider(),
        broker_system.BrokerSystemBoundary(R2AOperations()),
        private_bus_address=private_bus.address,
        _operations=reattest_operations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )


def mutate_recheck(
    operations: GrantOperations,
    credentials: list[dbus.Dictionary],
    mutation: str,
    *,
    post_projection: bool = False,
) -> None:
    offset = 2 if post_projection else 0
    credential_offset = 3 if post_projection else 0
    if mutation == "exit":
        operations.alive[13 if post_projection else 0] = False
    elif mutation in {"pid", "uid", "groups"}:
        changes = {
            "pid": {"pid": 1235},
            "uid": {"uid": 1001},
            "groups": {"groups": (1000, 1002)},
        }[mutation]
        for index in range(credential_offset, credential_offset + 3):
            credentials[index] = raw_credentials(**changes)
    elif mutation == "effective_gid":
        for index in range(offset, offset + 2):
            operations.proc[index] = replace(operations.proc[index], effective_gid=1001)
    elif mutation == "start_time":
        for index in range(offset, offset + 2):
            operations.proc[index] = replace(operations.proc[index], start_time=445)
    elif mutation in {"cgroup_device", "cgroup_inode"}:
        replacement = (11, 10) if mutation == "cgroup_device" else (9, 11)
        for index in range(offset, offset + 2):
            operations.stats[index] = replacement
    elif mutation == "unit_name":
        for index in range(offset, offset + 2):
            operations.units[index] = replace(
                operations.units[index], name="other.scope"
            )
    elif mutation == "invocation_id":
        for index in range(offset, offset + 2):
            operations.units[index] = replace(
                operations.units[index], invocation_id=bytes.fromhex("22" * 16)
            )
    elif mutation in {"label", "mcs"}:
        label = (
            b"system_u:system_r:peer_t:s0:c1,c2"
            if mutation == "label"
            else b"system_u:system_r:peer_t:s0:c1,c3"
        )
        for index in range(credential_offset, credential_offset + 3):
            credentials[index] = raw_credentials(label=label)
        for index in range(offset, offset + 2):
            operations.proc[index] = replace(
                operations.proc[index], security_label=label
            )
    else:
        raise AssertionError("unknown test mutation")


class CleanupFailingOperations(ScriptedOperations):
    def __init__(self) -> None:
        super().__init__()
        self.close_attempts: list[int] = []
        self._failed_once = False

    def close(self, fd: int) -> None:
        assert fd in self.open_fds
        self.calls.append("close")
        self.close_attempts.append(fd)
        self.open_fds.remove(fd)
        if not self._failed_once:
            self._failed_once = True
            raise OSError("private close detail")


class ProvenanceLinuxOperations(_LinuxPeerOperations):
    def __init__(self, system_bus: dbus.bus.BusConnection) -> None:
        super().__init__(system_bus)
        self.pid_events: list[tuple[str, int]] = []

    def pidfd_open(self, pid: int) -> int:
        self.pid_events.append(("pidfd_open", pid))
        return super().pidfd_open(pid)

    def open_proc_pid(self, proc_root: int, pid: int) -> int:
        self.pid_events.append(("open_proc_pid", pid))
        return super().open_proc_pid(proc_root, pid)


class PrivateBus:
    def __init__(self) -> None:
        self.process = subprocess.Popen(
            [
                "dbus-daemon",
                "--session",
                "--nofork",
                "--print-address=1",
                "--print-pid=1",
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        assert self.process.stdout is not None
        self.address = self.process.stdout.readline().strip()
        assert self.address
        assert self.process.stdout.readline().strip().isdigit()

    def close(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=5)
        assert self.process.returncode is not None


@pytest.fixture
def private_bus() -> PrivateBus:
    bus = PrivateBus()
    try:
        yield bus
    finally:
        bus.close()


def assert_code(code: str, operation: Callable[[], object]) -> None:
    with pytest.raises(RootSystemBusError) as caught:
        operation()
    assert caught.value.code == code
    assert caught.value.args == (code,)
    assert code not in repr(caught.value)


def test_trusted_principal_grant_consumer_surface_is_narrow() -> None:
    assert tuple(inspect.signature(TrustedPrincipalGrantConsumer).parameters) == (
        "context",
        "principal_resolver",
        "projection_provider",
        "boundary",
        "private_bus_address",
        "_operations",
        "_credential_reader",
    )
    assert "__call__" not in TrustedPrincipalGrantConsumer.__dict__
    assert tuple(inspect.signature(HomeBrokerControlService).parameters) == (
        "host",
        "generation",
        "release",
        "consumer",
        "private_bus_address",
        "_operations",
        "_credential_reader",
        "_control2_only",
    )


def test_consumer_issues_one_bound_permit_executor_pair_and_executes_once(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    issue = getattr(consumer, "issue_dynamic_teamlead_runner")

    permit, executor = issue(operations)
    plan = runner_plan(context)

    assert tuple(inspect.signature(issue).parameters) == ("operations",)
    assert executor.execute_dynamic_teamlead_runner(plan) is None
    assert operations.calls == [(plan, permit)]
    reattestations = consumer._operations.calls.count("pidfd_open")
    with pytest.raises(RootSystemBusError):
        executor.execute_dynamic_teamlead_runner(plan)
    with pytest.raises(RootSystemBusError):
        issue(RecordingRunnerOperations())
    assert operations.calls == [(plan, permit)]
    assert consumer._operations.calls.count("pidfd_open") == reattestations


def test_executor_exposes_root_binding_evidence_with_exact_identity_references(
    runner_authority,
) -> None:
    _host, consumer, service, context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    record = consumer._runner_records[id(permit)]
    evidence = getattr(executor, "binding_evidence", None)

    assert evidence is not None
    assert type(evidence) is getattr(
        runner, "RootDynamicTeamleadRunnerBindingEvidence", None
    )
    assert record.evidence is evidence
    assert evidence.executor_identity is executor
    assert evidence.context_identity is context
    assert evidence.context_identity is consumer._context
    assert evidence.snapshot_identity is context.snapshot
    assert evidence.snapshot_identity is consumer._context.snapshot
    assert evidence.release_identity is service._release
    assert not {field.name for field in dataclasses.fields(evidence)} & {
        "permit",
        "receipt",
        "fd",
        "credential",
        "consumer",
        "ledger",
        "callback",
        "operations",
    }

    with pytest.raises(AttributeError):
        executor.binding_evidence = evidence


@pytest.mark.parametrize("identity", ("executor", "context", "snapshot", "release"))
def test_executor_rejects_forged_binding_evidence_before_operation(
    runner_authority,
    identity: str,
) -> None:
    _host, consumer, service, context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    original = getattr(executor, "binding_evidence", None)
    assert original is not None
    forged = object.__new__(type(original))
    values = {
        "executor_identity": original.executor_identity,
        "context_identity": original.context_identity,
        "snapshot_identity": original.snapshot_identity,
        "release_identity": original.release_identity,
    }
    values[identity + "_identity"] = object()
    for name, value in values.items():
        object.__setattr__(forged, name, value)
    object.__setattr__(executor, "_binding_evidence", forged)

    with pytest.raises(RootSystemBusError):
        executor.execute_dynamic_teamlead_runner(runner_plan(context))

    assert operations.calls == []
    assert not consumer._runner_records[id(permit)].terminal


@pytest.mark.parametrize("identity", ("executor", "context", "snapshot", "release"))
def test_executor_rejects_other_bound_identity_before_operation(
    runner_authority,
    identity: str,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    _other_host, other_consumer, _other_service, _other_context = (
        offline_runner_authority()
    )
    try:
        _other_permit, other_executor = other_consumer.issue_dynamic_teamlead_runner(
            RecordingRunnerOperations()
        )
        other_evidence = other_executor.binding_evidence
        forged = object.__new__(type(other_evidence))
        values = {
            "executor_identity": executor,
            "context_identity": consumer._context,
            "snapshot_identity": consumer._context.snapshot,
            "release_identity": consumer._bound_service._release,
        }
        values[identity + "_identity"] = getattr(other_evidence, identity + "_identity")
        for name, value in values.items():
            object.__setattr__(forged, name, value)
        object.__setattr__(executor, "_binding_evidence", forged)

        with pytest.raises(RootSystemBusError):
            executor.execute_dynamic_teamlead_runner(runner_plan(context))
    finally:
        other_consumer.close()

    assert operations.calls == []
    assert not consumer._runner_records[id(permit)].terminal


def test_executor_rejects_stolen_binding_evidence_before_operation(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    _permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    _other_host, other_consumer, _other_service, _other_context = (
        offline_runner_authority()
    )
    try:
        _other_permit, other_executor = other_consumer.issue_dynamic_teamlead_runner(
            RecordingRunnerOperations()
        )
        object.__setattr__(
            executor,
            "_binding_evidence",
            getattr(other_executor, "binding_evidence", None),
        )

        with pytest.raises(RootSystemBusError):
            executor.execute_dynamic_teamlead_runner(runner_plan(context))
    finally:
        other_consumer.close()

    assert operations.calls == []


@pytest.mark.parametrize("operations", (object(), SimpleNamespace(execute=None)))
def test_consumer_rejects_non_runner_operations_before_issuance(
    runner_authority,
    operations: object,
) -> None:
    _host, consumer, _service, _context = runner_authority
    reattestations = consumer._operations.calls.count("pidfd_open")

    with pytest.raises(RootSystemBusError):
        consumer.issue_dynamic_teamlead_runner(operations)

    assert consumer._operations.calls.count("pidfd_open") == reattestations


def test_reconstructed_and_transplanted_permit_never_reaches_operation(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    permit_type = type(permit)
    forged = object.__new__(permit_type)
    for slot in permit_type.__slots__:
        object.__setattr__(forged, slot, getattr(permit, slot))
    executor_type = type(executor)
    forged_executor = object.__new__(executor_type)
    for slot in executor_type.__slots__:
        value = forged if slot == "_permit" else getattr(executor, slot)
        object.__setattr__(forged_executor, slot, value)

    with pytest.raises(RootSystemBusError):
        forged_executor.execute_dynamic_teamlead_runner(runner_plan(context))

    assert operations.calls == []
    assert executor.execute_dynamic_teamlead_runner(runner_plan(context)) is None
    assert len(operations.calls) == 1


def test_permit_state_attachment_transplant_and_terminal_reset_fail_closed(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    original_reference = permit.opaque_reference

    for name in ("_token", "_binding", "_used", "_state", "_permit_state"):
        with pytest.raises(AttributeError):
            object.__setattr__(permit, name, object())

    object.__setattr__(permit, "principal_diagnostic", "forged-principal")
    object.__setattr__(permit, "identity_diagnostic", "forged-identity")
    object.__setattr__(permit, "release_diagnostic", "forged-release")
    for name in ("snapshot_generation", "policy_generation", "root_generation"):
        object.__setattr__(permit, name, 1)
    assert executor.execute_dynamic_teamlead_runner(runner_plan(context)) is None
    object.__setattr__(permit, "opaque_reference", object())
    object.__setattr__(permit, "opaque_reference", original_reference)

    with pytest.raises(RootSystemBusError):
        executor.execute_dynamic_teamlead_runner(runner_plan(context))
    assert len(operations.calls) == 1


def test_importable_fake_authorities_cannot_construct_executor(
    runner_authority,
) -> None:
    _host, consumer, _service, _context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    executor_type = type(executor)

    class FakeLedger:
        def consume(self, *_args: object) -> bool:
            return True

    class FakeIssuer:
        def issue(self, *_args: object) -> object:
            return permit

    class FakeGate:
        def claim(self, *_args: object) -> bool:
            return True

    for authority in (FakeLedger(), FakeIssuer(), FakeGate()):
        with pytest.raises(TypeError):
            executor_type(permit, operations, authority)
    assert operations.calls == []


def test_same_permit_transplanted_to_second_executor_is_rejected(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    other = object.__new__(type(executor))
    for slot in type(executor).__slots__:
        object.__setattr__(other, slot, getattr(executor, slot))

    with pytest.raises(RootSystemBusError):
        other.execute_dynamic_teamlead_runner(runner_plan(context))
    assert executor.execute_dynamic_teamlead_runner(runner_plan(context)) is None
    assert operations.calls == [(runner_plan(context), permit)]


def test_concurrent_calls_claim_once_before_operation(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = BlockingRunnerOperations()
    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    plan = runner_plan(context)
    results: list[object] = []

    def execute() -> None:
        try:
            results.append(executor.execute_dynamic_teamlead_runner(plan))
        except Exception as exc:
            results.append(exc)

    first = Thread(target=execute)
    second = Thread(target=execute)
    first.start()
    assert operations.entered.wait(5)
    second.start()
    second.join(timeout=5)
    operations.release.set()
    first.join(timeout=5)

    assert not first.is_alive() and not second.is_alive()
    assert len(operations.calls) == 1
    assert operations.calls[0] == (plan, permit)
    assert sum(result is None for result in results) == 1
    assert sum(type(result) is RootSystemBusError for result in results) == 1


@pytest.mark.parametrize(
    "mismatch",
    ("release", "identity", "principal", "snapshot", "policy", "root_generation"),
)
def test_executor_rejects_canonical_binding_mismatch_before_operation(
    runner_authority,
    mismatch: str,
) -> None:
    host, consumer, service, context = runner_authority
    operations = RecordingRunnerOperations()
    _permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    plan = runner_plan(context)

    if mismatch == "release":
        object.__setattr__(
            service, "_release", replace(service._release, release_id="0.11.1")
        )
    elif mismatch == "identity":
        object.__setattr__(context.identity, "executable_fingerprint", "e" * 64)
    elif mismatch == "principal":
        object.__setattr__(context.expected_principal, "cgroup_ino", 11)
    elif mismatch == "snapshot":
        object.__setattr__(context.snapshot, "generation", 14)
    elif mismatch == "policy":
        object.__setattr__(context.identity, "policy_generation", 10)
    else:
        object.__setattr__(host, "_host_generation", 2)

    with pytest.raises(RootSystemBusError):
        executor.execute_dynamic_teamlead_runner(plan)
    assert operations.calls == []


def test_operation_exception_is_terminal_and_never_retried(
    runner_authority,
) -> None:
    _host, consumer, _service, context = runner_authority
    failure = RuntimeError("private operation failure")
    operations = RecordingRunnerOperations(failure)
    _permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    plan = runner_plan(context)

    with pytest.raises(RuntimeError) as caught:
        executor.execute_dynamic_teamlead_runner(plan)
    assert caught.value is failure
    with pytest.raises(RootSystemBusError):
        executor.execute_dynamic_teamlead_runner(plan)
    assert len(operations.calls) == 1


def test_runner_issuance_does_not_reuse_copy_or_claim_start_grant(
    runner_authority,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _host, consumer, _service, context = runner_authority
    operations = RecordingRunnerOperations()
    start_claims = 0
    start_issues = 0

    def unexpected_claim(_state: object) -> bool:
        nonlocal start_claims
        start_claims += 1
        return True

    def unexpected_issue(_binding: object) -> object:
        nonlocal start_issues
        start_issues += 1
        return object()

    monkeypatch.setattr(runtime._StartGrantState, "claim", unexpected_claim)
    monkeypatch.setattr(runtime, "_issue_start_grant", unexpected_issue)

    permit, executor = consumer.issue_dynamic_teamlead_runner(operations)
    assert type(permit.opaque_reference) is object
    assert executor.execute_dynamic_teamlead_runner(runner_plan(context)) is None
    assert start_claims == 0
    assert start_issues == 0
    assert len(operations.calls) == 1


def test_trusted_consumer_composes_r2b_to_r2a_with_same_ownership_once(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = reconciled_host()
    resolver = RecordingResolver()
    provider = RecordingProjectionProvider()
    operations = reattest_operations()
    issuer_calls: list[tuple[object, ...]] = []
    claim_calls = 0
    real_issuer = runtime._issue_start_grant
    real_claim = runtime._StartGrantState.claim

    def observing_issuer(binding: tuple[object, ...]) -> object:
        issuer_calls.append(binding)
        return real_issuer(binding)

    def observing_claim(state: runtime._StartGrantState) -> bool:
        nonlocal claim_calls
        claim_calls += 1
        return real_claim(state)

    monkeypatch.setattr(runtime, "_issue_start_grant", observing_issuer)
    monkeypatch.setattr(runtime._StartGrantState, "claim", observing_claim)
    r2a_operations = R2AOperations()
    boundary = broker_system.BrokerSystemBoundary(r2a_operations)
    consumer = TrustedPrincipalGrantConsumer(
        trusted_context(),
        resolver,
        provider,
        boundary,
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        consumer,
        private_bus_address=private_bus.address,
        _operations=ScriptedOperations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        assert service._handle_start(":1.1") is None
        assert len(resolver.calls) == 1
        assert provider.calls == [
            (
                PROFILE_ID,
                BINDING_ID,
                POLICY_GENERATION,
                Provider.OPENAI_CHATGPT.value,
            )
        ]
        assert len(issuer_calls) == 1
        assert claim_calls == 1
        assert len(boundary._receipts) == 1
        active = consumer._active_start
        assert active is not None
        receipt = active.receipt
        ownership = active.ownership
        assert receipt.ownership is ownership
        assert receipt.projection is provider.value
        assert operations.calls.count("pidfd_open") == 2
        assert operations.open_fds == set()
        assert r2a_operations.calls == [
            "observe",
            "observe",
            ("start", "the-hive-home-broker.socket"),
        ]
        assert host.snapshot().active_principals_or_agents == 1
        service.close()
        assert r2a_operations.closed == [101, 102]
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        service.close()


@pytest.mark.parametrize("failure", ("drift", "start"))
def test_trusted_consumer_r2a_drift_or_start_failure_ends_same_ownership_and_closes_once(
    private_bus: PrivateBus,
    failure: str,
) -> None:
    initial = r2a_evidence()
    if failure == "drift":
        r2a_operations = R2AOperations(
            (
                initial,
                replace(
                    initial,
                    enforcing=broker_system.BrokerFedoraEnforcingEvidence(False),
                ),
            )
        )
    else:
        r2a_operations = R2AOperations(start_error=RuntimeError("start failed"))
    host, _resolver, _provider, operations, boundary, consumer, service = (
        _trusted_service(private_bus, r2a_operations=r2a_operations)
    )
    before = host.snapshot()
    try:
        with pytest.raises(RootSystemBusError):
            service._handle_start(":1.1")
        assert operations.open_fds == set()
        assert boundary._receipts == {}
        assert r2a_operations.closed == [101, 102]
        assert r2a_operations.calls.count(("start", "the-hive-home-broker.socket")) <= 1
        assert host.snapshot().active_principals_or_agents == 0
        assert host.snapshot().runtime_broker_epoch == before.runtime_broker_epoch + 2
    finally:
        service.close()


def test_trusted_consumer_r2a_preclaim_snapshot_mismatch_closes_projection_once_and_ends_ownership(
    private_bus: PrivateBus,
) -> None:
    r2a_operations = R2AOperations(
        (r2a_evidence(enforcing=broker_system.BrokerFedoraEnforcingEvidence(False)),)
    )
    host, _resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(private_bus, r2a_operations=r2a_operations)
    )
    before = host.snapshot()
    try:
        with pytest.raises(RootSystemBusError) as caught:
            service._handle_start(":1.1")
        assert caught.value.code == "trusted_consumer_start_failed"
        assert len(provider.calls) == 1
        assert r2a_operations.calls == ["observe"]
        assert r2a_operations.closed == [101, 102]
        assert operations.closed_projection == []
        assert operations.projection_fds == {101, 102}
        assert boundary._receipts == {}
        assert consumer._active_start is None
        assert host.snapshot().active_principals_or_agents == 0
        assert host.snapshot().runtime_broker_epoch == before.runtime_broker_epoch + 2
        service.close()
        assert r2a_operations.closed == [101, 102]
    finally:
        service.close()


def test_trusted_consumer_name_loss_releases_success_receipt_and_ownership_once(
    private_bus: PrivateBus,
) -> None:
    r2a_operations = R2AOperations()
    host, _resolver, _provider, _operations, boundary, consumer, service = (
        _trusted_service(private_bus, r2a_operations=r2a_operations)
    )

    try:
        service._handle_start(":1.1")
        owner = service._bus.get_unique_name()
        service._name_owner_changed(BUS_NAME, owner, "")

        assert r2a_operations.closed == [101, 102]
        assert host.snapshot().active_principals_or_agents == 0
        assert host.snapshot().reconciled is False
        assert len(boundary._receipts) == 1
        service.close()
        assert r2a_operations.closed == [101, 102]
        assert consumer._active_start is None
    finally:
        service.close()


def test_second_start_while_trusted_receipt_is_active_fails_before_projection(
    private_bus: PrivateBus,
) -> None:
    r2a_operations = R2AOperations()
    host, _resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(private_bus, r2a_operations=r2a_operations)
    )

    try:
        service._handle_start(":1.1")
        provider_calls = list(provider.calls)
        r2a_calls = list(r2a_operations.calls)

        with pytest.raises(RootSystemBusError) as caught:
            service._handle_start(":1.1")

        assert caught.value.code == "trusted_consumer_start_active"
        assert provider.calls == provider_calls
        assert r2a_operations.calls == r2a_calls
        assert len(boundary._receipts) == 1
        assert operations.calls.count("pidfd_open") == 2
        assert host.snapshot().active_principals_or_agents == 1
    finally:
        service.close()


def test_r2b_service_and_consumer_have_no_generic_sink_surface() -> None:
    source_path = Path(__file__).parents[1] / "src/the_hive/fleet_root_system_bus.py"
    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(source_path))

    assert "sink" not in inspect.signature(TrustedPrincipalGrantConsumer).parameters
    assert "Callable[[StartGrant" not in source
    assert not any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "TrustedPrincipalGrantConsumer"
        and any(isinstance(argument, ast.Lambda) for argument in node.args)
        for node in ast.walk(tree)
    )
    handoff = inspect.getsource(HomeBrokerControlService._handoff)
    assert "self._consumer(" not in handoff
    assert "else:" not in handoff


def test_trusted_handoff_forge_or_replay_never_reaches_r2a(
    private_bus: PrivateBus,
) -> None:
    def make_service() -> tuple[
        FleetRootRuntimeHost,
        R2AOperations,
        TrustedPrincipalGrantConsumer,
        HomeBrokerControlService,
    ]:
        r2a_operations = R2AOperations()
        host, _resolver, _provider, _operations, _boundary, consumer, service = (
            _trusted_service(private_bus, r2a_operations=r2a_operations)
        )
        return host, r2a_operations, consumer, service

    def issue(
        host: FleetRootRuntimeHost, service: HomeBrokerControlService
    ) -> tuple[RootSystemBusPeerAttestation, object, RootRuntimeActivityOwnership]:
        ownership = host.begin_principal_or_agent()
        evidence = system_bus._attest_peer(
            ":1.1",
            service._credential_reader,
            service._operations,
            service._release,
        )
        attestation, issued = service._issue_handoff(":1.1", evidence, ownership)
        return attestation, issued, ownership

    host, r2a_operations, consumer, service = make_service()
    attestation, issued, ownership = issue(host, service)
    forged_attestation = object.__new__(RootSystemBusPeerAttestation)
    for field in dataclasses.fields(attestation):
        object.__setattr__(
            forged_attestation, field.name, getattr(attestation, field.name)
        )
    with pytest.raises(RootSystemBusError) as caught:
        service._handoff(forged_attestation, ownership, issued)
    assert caught.value.code == "handoff_invalid"
    assert r2a_operations.calls == []
    host.end_principal_or_agent(ownership)
    service.close()
    consumer.close()

    host, r2a_operations, consumer, service = make_service()
    attestation, issued, ownership = issue(host, service)
    forged_issued = object.__new__(_IssuedAttestation)
    for field in dataclasses.fields(issued):
        object.__setattr__(forged_issued, field.name, getattr(issued, field.name))
    with pytest.raises(RootSystemBusError) as caught:
        service._handoff(attestation, ownership, forged_issued)
    assert caught.value.code == "handoff_invalid"
    assert r2a_operations.calls == []
    host.end_principal_or_agent(ownership)
    service.close()
    consumer.close()

    host, r2a_operations, consumer, service = make_service()
    attestation, issued, ownership = issue(host, service)
    other_ownership = host.begin_principal_or_agent()
    with pytest.raises(RootSystemBusError) as caught:
        service._handoff(attestation, other_ownership, issued)
    assert caught.value.code == "handoff_invalid"
    assert r2a_operations.calls == []
    host.end_principal_or_agent(ownership)
    host.end_principal_or_agent(other_ownership)
    service.close()
    consumer.close()

    host, r2a_operations, consumer, service = make_service()
    attestation, issued, ownership = issue(host, service)
    service._handoff(attestation, ownership, issued)
    calls_after_legal_handoff = list(r2a_operations.calls)
    with pytest.raises(RootSystemBusError) as caught:
        service._handoff(attestation, ownership, issued)
    assert caught.value.code == "handoff_invalid"
    assert r2a_operations.calls == calls_after_legal_handoff
    service.close()
    consumer.close()


@pytest.mark.parametrize(
    "mutation",
    (
        "exit",
        "pid",
        "uid",
        "effective_gid",
        "groups",
        "start_time",
        "cgroup_device",
        "cgroup_inode",
        "unit_name",
        "invocation_id",
        "label",
        "mcs",
    ),
)
def test_trusted_consumer_blocks_preprojection_reattestation_drift(
    private_bus: PrivateBus,
    mutation: str,
) -> None:
    operations = reattest_operations()
    credentials = [raw_credentials() for _ in range(6)]
    mutate_recheck(operations, credentials, mutation)
    reader_calls: list[str] = []

    def reader(sender: str) -> object:
        reader_calls.append(sender)
        return credentials.pop(0)

    host, resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(
            private_bus,
            operations=operations,
            credential_reader=reader,
        )
    )
    before = host.snapshot()
    try:
        with pytest.raises(RootSystemBusError):
            service._handle_start(":1.1")
        assert resolver.calls == []
        assert provider.calls == []
        assert boundary._operations.calls == []
        assert operations.closed_projection == []
        assert operations.open_fds == set()
        assert len(set(reader_calls)) == 1
        after = host.snapshot()
        assert after.active_principals_or_agents == 0
        assert after.runtime_broker_epoch == before.runtime_broker_epoch + 2
    finally:
        consumer.close()
        service.close()


def test_trusted_consumer_binds_original_method_sender_before_recheck(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host, resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(private_bus)
    )
    original = HomeBrokerControlService._issue_handoff

    def mutate_attestation_sender(
        bound_service: HomeBrokerControlService,
        sender: str,
        evidence: object,
        ownership: RootRuntimeActivityOwnership,
    ) -> tuple[RootSystemBusPeerAttestation, object]:
        attestation, issued = original(bound_service, sender, evidence, ownership)
        object.__setattr__(attestation, "bus_unique_name", ":1.999")
        return attestation, issued

    monkeypatch.setattr(
        HomeBrokerControlService,
        "_issue_handoff",
        mutate_attestation_sender,
    )
    try:
        with pytest.raises(RootSystemBusError) as caught:
            service._handle_start(":1.1")
        assert caught.value.code == "handoff_invalid"
        assert resolver.calls == []
        assert provider.calls == []
        assert boundary._operations.calls == []
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        consumer.close()
        service.close()


def test_trusted_consumer_binds_service_generation_before_projection(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host, resolver, provider, _operations, boundary, consumer, service = (
        _trusted_service(private_bus)
    )
    original = HomeBrokerControlService._issue_handoff

    def mutate_service_generation(
        bound_service: HomeBrokerControlService,
        sender: str,
        evidence: object,
        ownership: RootRuntimeActivityOwnership,
    ) -> tuple[RootSystemBusPeerAttestation, object]:
        attestation, issued = original(bound_service, sender, evidence, ownership)
        object.__setattr__(attestation, "service_generation", GENERATION + 1)
        return attestation, issued

    monkeypatch.setattr(
        HomeBrokerControlService,
        "_issue_handoff",
        mutate_service_generation,
    )
    try:
        with pytest.raises(RootSystemBusError):
            service._handle_start(":1.1")
        assert resolver.calls == []
        assert provider.calls == []
        assert boundary._operations.calls == []
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        consumer.close()
        service.close()


def test_postprojection_reattestation_drift_closes_projection_and_ownership(
    private_bus: PrivateBus,
) -> None:
    operations = reattest_operations()
    credentials = [raw_credentials() for _ in range(6)]
    mutate_recheck(
        operations,
        credentials,
        "start_time",
        post_projection=True,
    )
    host, resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(
            private_bus,
            operations=operations,
            credential_reader=lambda _sender: credentials.pop(0),
        )
    )
    before = host.snapshot()
    try:
        with pytest.raises(RootSystemBusError) as caught:
            service._handle_start(":1.1")
        assert caught.value.code == "consumer_failed"
        assert len(resolver.calls) == 1
        assert len(provider.calls) == 1
        assert boundary._operations.calls == []
        assert operations.closed_projection == [101, 102]
        assert operations.projection_fds == set()
        assert operations.open_fds == set()
        after = host.snapshot()
        assert after.active_principals_or_agents == 0
        assert after.runtime_broker_epoch == before.runtime_broker_epoch + 2
    finally:
        consumer.close()
        service.close()


@pytest.mark.parametrize(
    "case",
    (
        "unknown_resolver",
        "duplicate_principal",
        "extra_active_principal",
        "disabled_principal",
        "wrong_account",
        "duplicate_account",
        "wrong_profile",
        "wrong_principal_binding",
        "wrong_account_binding",
        "wrong_provider",
        "wrong_class",
        "wrong_lifecycle",
        "wrong_model",
        "wrong_reasoning",
        "snapshot_generation",
        "principal_cgroup",
        "principal_invocation",
        "principal_mcs",
        "principal_unit_generation",
        "identity_agent",
        "identity_manifest",
        "identity_mcs",
        "identity_fencing",
        "identity_policy_generation",
    ),
)
def test_trusted_principal_registry_and_identity_drift_block_before_projection(
    private_bus: PrivateBus,
    case: str,
) -> None:
    context = trusted_context()
    resolver = RecordingResolver()
    principal = context.snapshot.runtime_principals[0]
    account = context.snapshot.accounts[0]
    if case == "unknown_resolver":
        resolver = RecordingResolver(object())
    elif case == "duplicate_principal":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(principal, principal),
            ),
        )
    elif case == "extra_active_principal":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(
                    principal,
                    replace(principal, principal_id="tl-" + "f" * 32),
                ),
            ),
        )
    elif case == "disabled_principal":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(replace(principal, enabled=False),),
            ),
        )
    elif case == "wrong_account":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(replace(principal, account_id="missing"),),
            ),
        )
    elif case == "duplicate_account":
        context = replace(
            context,
            snapshot=replace(context.snapshot, accounts=(account, account)),
        )
    elif case == "wrong_profile":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(replace(principal, profile_id="profile.two"),),
            ),
        )
    elif case == "wrong_principal_binding":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(
                    replace(principal, credential_binding_id="hmac-sha256:" + "e" * 64),
                ),
            ),
        )
    elif case == "wrong_account_binding":
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                accounts=(
                    replace(account, credential_binding_id="hmac-sha256:" + "e" * 64),
                ),
            ),
        )
    elif case in {
        "wrong_provider",
        "wrong_class",
        "wrong_lifecycle",
        "wrong_model",
        "wrong_reasoning",
    }:
        changes = {
            "wrong_provider": {"provider": Provider.OPENAI_API},
            "wrong_class": {"class_id": "workerin"},
            "wrong_lifecycle": {"lifecycle": "ephemeral"},
            "wrong_model": {"model": "gpt-5.6"},
            "wrong_reasoning": {"reasoning": "high"},
        }[case]
        context = replace(
            context,
            snapshot=replace(
                context.snapshot,
                runtime_principals=(replace(principal, **changes),),
            ),
        )
    elif case == "snapshot_generation":
        context = replace(
            context,
            snapshot=replace(context.snapshot, generation=REGISTRY_GENERATION + 1),
        )
    elif case.startswith("principal_"):
        changes = {
            "principal_cgroup": {"cgroup_ino": 11},
            "principal_invocation": {"invocation_id": "22" * 16},
            "principal_mcs": {"mcs_pair": "c1,c3"},
            "principal_unit_generation": {"unit_generation": GENERATION + 1},
        }[case]
        context = replace(
            context,
            expected_principal=replace(context.expected_principal, **changes),
        )
        resolver = RecordingResolver(context.expected_principal)
    elif case.startswith("identity_"):
        changes = {
            "identity_agent": {"agent_id": "tl-" + "e" * 32},
            "identity_manifest": {"manifest_generation": 4},
            "identity_mcs": {"mcs_pair": "c1,c3"},
            "identity_fencing": {"fencing_epoch": 5},
        }.get(case)
        if changes is None:
            object.__setattr__(context.identity, "policy_generation", 0)
        else:
            context = replace(context, identity=replace(context.identity, **changes))
    else:
        raise AssertionError("unknown context case")

    host, _resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(
            private_bus,
            context=context,
            resolver=resolver,
        )
    )
    try:
        with pytest.raises(RootSystemBusError):
            service._handle_start(":1.1")
        assert provider.calls == []
        assert boundary._operations.calls == []
        assert operations.closed_projection == []
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        consumer.close()
        service.close()


@pytest.mark.parametrize(
    ("case", "expected_closed"),
    (
        ("provider_exception", ()),
        ("wrong_type", (101, 102)),
        ("empty", ()),
        ("duplicate", (101,)),
        ("negative", (101,)),
        ("profile", (101, 102)),
        ("binding", (101, 102)),
        ("generation", (101, 102)),
        ("provider", (101, 102)),
    ),
)
def test_projection_failures_close_only_returned_valid_fds_once(
    private_bus: PrivateBus,
    case: str,
    expected_closed: tuple[int, ...],
) -> None:
    values = {
        "profile_id": PROFILE_ID,
        "binding_id": BINDING_ID,
        "generation": POLICY_GENERATION,
        "provider": Provider.OPENAI_CHATGPT.value,
        "fds": (101, 102),
    }
    if case == "provider_exception":
        provider = RecordingProjectionProvider(error=RuntimeError("private detail"))
    elif case == "wrong_type":
        provider = RecordingProjectionProvider(ProjectionObject((101, 102)))
    else:
        changes = {
            "empty": {"fds": ()},
            "duplicate": {"fds": (101, 101)},
            "negative": {"fds": (101, -1)},
            "profile": {"profile_id": "profile.two"},
            "binding": {"binding_id": "hmac-sha256:" + "e" * 64},
            "generation": {"generation": POLICY_GENERATION + 1},
            "provider": {"provider": Provider.OPENAI_API.value},
        }[case]
        values.update(changes)
        provider = RecordingProjectionProvider(CredentialProjection(**values))
    operations = reattest_operations()
    operations.projection_fds = set(expected_closed)
    host, _resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(
            private_bus,
            provider=provider,
            operations=operations,
        )
    )
    try:
        with pytest.raises(RootSystemBusError):
            service._handle_start(":1.1")
        assert len(provider.calls) == 1
        assert boundary._operations.calls == []
        assert operations.closed_projection == list(expected_closed)
        assert operations.projection_fds == set()
        assert operations.open_fds == set()
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        consumer.close()
        service.close()


@pytest.mark.parametrize("issuer_result", ("exception", "wrong_type"))
def test_grant_issuer_failure_closes_projection_before_sink(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
    issuer_result: str,
) -> None:
    def broken_issuer(_binding: tuple[object, ...]) -> object:
        if issuer_result == "exception":
            raise RuntimeError("private issuer detail")
        return object()

    monkeypatch.setattr(runtime, "_issue_start_grant", broken_issuer)
    host, _resolver, provider, operations, boundary, consumer, service = (
        _trusted_service(private_bus)
    )
    try:
        with pytest.raises(RootSystemBusError):
            service._handle_start(":1.1")
        assert len(provider.calls) == 1
        assert boundary._operations.calls == []
        assert operations.closed_projection == [101, 102]
        assert operations.projection_fds == set()
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        consumer.close()
        service.close()


def test_projection_close_failure_is_sparse_terminal_and_not_retried(
    private_bus: PrivateBus,
) -> None:
    r2a_operations = R2AOperations(fail_close=True)
    host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus, r2a_operations=r2a_operations)
    )
    try:
        service._handle_start(":1.1")
        with pytest.raises(RootSystemBusError) as caught:
            service.close()
        assert caught.value.code == "trusted_consumer_cleanup_failed"
        assert caught.value.args == ("trusted_consumer_cleanup_failed",)
        assert r2a_operations.closed == [101, 102]
        assert host.snapshot().active_principals_or_agents == 0
        service.close()
        assert r2a_operations.closed == [101, 102]
    finally:
        service.close()


def test_service_close_closes_bound_trusted_consumer_idempotently(
    private_bus: PrivateBus,
) -> None:
    _host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus)
    )

    service.close()
    service.close()
    assert consumer._closed is True
    consumer.close()


def test_trusted_consumer_connection_close_failure_is_terminal_without_retry(
    private_bus: PrivateBus,
) -> None:
    class CloseFailingBus:
        def __init__(self) -> None:
            self.calls = 0

        def close(self) -> None:
            self.calls += 1
            raise OSError("private close detail")

    _host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus)
    )
    first = CloseFailingBus()
    second = CloseFailingBus()
    consumer._system_bus = first
    consumer._credential_bus = second
    try:
        with pytest.raises(RootSystemBusError) as caught:
            consumer.close()
        assert caught.value.code == "trusted_consumer_cleanup_failed"
        assert first.calls == second.calls == 1
        consumer.close()
        assert first.calls == second.calls == 1
    finally:
        service.close()


def test_service_close_continues_after_trusted_consumer_cleanup_failure(
    private_bus: PrivateBus,
) -> None:
    class CloseBus:
        def __init__(self, *, fail: bool) -> None:
            self.fail = fail
            self.calls = 0

        def close(self) -> None:
            self.calls += 1
            if self.fail:
                raise OSError("private close detail")

    _host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus)
    )
    consumer_bus = CloseBus(fail=True)
    service_bus = CloseBus(fail=False)
    consumer._system_bus = consumer_bus
    service._system_bus = service_bus

    with pytest.raises(RootSystemBusError) as caught:
        service.close()

    assert caught.value.code == "trusted_consumer_cleanup_failed"
    assert consumer_bus.calls == service_bus.calls == 1
    service.close()
    assert consumer_bus.calls == service_bus.calls == 1


def test_private_bus_surface_name_and_empty_signature(
    private_bus: PrivateBus,
) -> None:
    host = reconciled_host()
    operations = ScriptedOperations()
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    loop_thread = Thread(target=service.run)
    loop_thread.start()
    try:
        bus = dbus.bus.BusConnection(private_bus.address)
        xml = dbus.Interface(
            bus.get_object(BUS_NAME, BUS_PATH),
            "org.freedesktop.DBus.Introspectable",
        ).Introspect()
        root = ET.fromstring(str(xml))
        methods = root.findall(f".//interface[@name='{BUS_INTERFACE}']/method")
        assert [method.attrib["name"] for method in methods] == [BUS_METHOD]
        assert methods[0].findall("arg") == []

        assert_code(
            "name_unavailable",
            lambda: HomeBrokerControlService(
                reconciled_host(),
                GENERATION,
                release_spec(),
                _consumer_for(private_bus),
                private_bus_address=private_bus.address,
                _operations=ScriptedOperations(),
                _credential_reader=lambda _sender: raw_credentials(),
            ),
        )
        bus.close()
    finally:
        service.close()
        service.close()
        loop_thread.join(5)
        assert not loop_thread.is_alive()


def test_control2_rejects_legacy_release_before_claiming_the_bus(private_bus):
    assert_code(
        "service_configuration_invalid",
        lambda: HomeBrokerControlService(
            reconciled_host(),
            GENERATION,
            release_spec(),
            private_bus_address=private_bus.address,
            _control2_only=True,
        ),
    )


def test_unknown_bus_boundary_blocks_before_begin(
    private_bus: PrivateBus,
) -> None:
    host = reconciled_host()
    operations = ScriptedOperations()
    credential_calls: list[None] = []
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
    )
    real_reader = service._credential_reader

    def observing_reader(sender: str) -> object:
        credential_calls.append(None)
        return real_reader(sender)

    service._credential_reader = observing_reader
    loop_ready = Event()
    GLib.idle_add(lambda: loop_ready.set() and False)
    loop_thread = Thread(target=service.run)
    loop_thread.start()
    assert loop_ready.wait(5)
    client = dbus.bus.BusConnection(private_bus.address)
    try:
        messages = (
            dbus.lowlevel.MethodCallMessage(
                destination=BUS_NAME,
                path=BUS_PATH + "/Unknown",
                interface=BUS_INTERFACE,
                method=BUS_METHOD,
            ),
            dbus.lowlevel.MethodCallMessage(
                destination=BUS_NAME,
                path=BUS_PATH,
                interface=BUS_INTERFACE + ".Unknown",
                method=BUS_METHOD,
            ),
            dbus.lowlevel.MethodCallMessage(
                destination=BUS_NAME,
                path=BUS_PATH,
                interface=BUS_INTERFACE,
                method=BUS_METHOD + "Unknown",
            ),
            dbus.lowlevel.MethodCallMessage(
                destination=BUS_NAME,
                path=BUS_PATH,
                interface=BUS_INTERFACE,
                method=BUS_METHOD,
            ),
        )
        messages[-1].append("forbidden", signature="s")
        for message in messages:
            before = host.snapshot()
            with pytest.raises(dbus.DBusException):
                client.send_message_with_reply_and_block(message)
            assert host.snapshot() == before
            assert operations.calls == []
            assert credential_calls == []
    finally:
        client.close()
        service.close()
        loop_thread.join(5)
        assert not loop_thread.is_alive()


def test_real_private_sender_credentials_and_bad_payload_blocked(
    private_bus: PrivateBus,
) -> None:
    GLib.MainLoop()
    host = reconciled_host()
    host_before = host.snapshot()
    system_bus = dbus.SystemBus(private=True)
    operations = ProvenanceLinuxOperations(system_bus)
    consumer_system_bus = dbus.SystemBus(private=True)
    consumer_operations = ProvenanceLinuxOperations(consumer_system_bus)
    resolver = RecordingResolver()
    provider = RecordingProjectionProvider()
    boundary = broker_system.BrokerSystemBoundary(R2AOperations())
    consumer = TrustedPrincipalGrantConsumer(
        trusted_context(),
        resolver,
        provider,
        boundary,
        private_bus_address=private_bus.address,
        _operations=consumer_operations,
    )
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        consumer,
        private_bus_address=private_bus.address,
        _operations=operations,
    )
    real_reader = service._credential_reader
    reader_entered = Event()
    reader_release = Event()
    observed_credentials: list[tuple[str, object]] = []

    def observing_reader(sender: str) -> object:
        value = real_reader(sender)
        observed_credentials.append((str(sender), value))
        if len(observed_credentials) == 1:
            reader_entered.set()
            if not reader_release.wait(5):
                raise RuntimeError("credential observation timeout")
        return value

    service._credential_reader = observing_reader
    loop_ready = Event()
    GLib.idle_add(lambda: loop_ready.set() and False)
    loop_thread = Thread(target=service.run)
    loop_thread.start()
    assert loop_ready.wait(5)
    fd_ceiling = len(os.listdir("/proc/self/fd"))
    child: subprocess.Popen[bytes] | None = None
    identity_read, identity_write = os.pipe()

    def require(condition: bool, code: str) -> None:
        if not condition:
            pytest.fail(code, pytrace=False)

    try:
        script = """
import dbus, os, sys
bus = dbus.bus.BusConnection(sys.argv[1])
os.write(int(sys.argv[6]), (str(bus.get_unique_name()) + chr(10)).encode('ascii'))
os.close(int(sys.argv[6]))
sys.stdin.buffer.read(1)
obj = bus.get_object(sys.argv[2], sys.argv[3])
method = obj.get_dbus_method(sys.argv[4], sys.argv[5])
try:
    method()
except dbus.DBusException as exc:
    detail = str(exc)
    status = 0 if ('unit_binding_invalid' in detail or 'selinux_gateway_invalid' in detail) else 4
else:
    status = 3
bus.close()
raise SystemExit(status)
"""
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                script,
                private_bus.address,
                BUS_NAME,
                BUS_PATH,
                BUS_METHOD,
                BUS_INTERFACE,
                str(identity_write),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            pass_fds=(identity_write,),
        )
        os.close(identity_write)
        identity_write = -1
        ready, _, _ = select.select((identity_read,), (), (), 5)
        require(bool(ready), "private sender identity timeout")
        unique_name = os.read(identity_read, 256).strip().decode("ascii")
        os.close(identity_read)
        identity_read = -1
        require(unique_name.startswith(":"), "private sender identity invalid")
        require(child.stdin is not None, "private sender control unavailable")
        child.stdin.write(b"1")
        child.stdin.flush()
        require(reader_entered.wait(5), "credential reader timeout")
        require(child.poll() is None, "private sender disconnected during read")

        status_lines = Path(f"/proc/{child.pid}/status").read_bytes().splitlines()
        uid_line = next(line for line in status_lines if line.startswith(b"Uid:"))
        groups_line = next(line for line in status_lines if line.startswith(b"Groups:"))
        expected_uid = int(uid_line.split()[1])
        expected_groups = tuple(sorted(int(value) for value in groups_line.split()[1:]))
        expected_label = (
            Path(f"/proc/{child.pid}/attr/current").read_bytes().rstrip(b"\0\n")
        )
        observed_sender, raw = observed_credentials[0]
        require(type(raw) is dbus.Dictionary, "credential container invalid")
        require(observed_sender == unique_name, "method sender provenance mismatch")
        require(int(raw["ProcessID"]) == child.pid, "sender PID provenance mismatch")
        require(
            int(raw["UnixUserID"]) == expected_uid == os.getuid(),
            "sender UID provenance mismatch",
        )
        require(
            tuple(sorted(int(value) for value in raw["UnixGroupIDs"]))
            == expected_groups,
            "sender groups provenance mismatch",
        )
        require(
            bytes(raw["LinuxSecurityLabel"]).rstrip(b"\0") == expected_label,
            "sender label provenance mismatch",
        )
        reader_release.set()
        require(child.wait(timeout=10) == 0, "private sender negative gate mismatch")
        require(
            all(sender == unique_name for sender, _raw in observed_credentials),
            "credential sender drift",
        )
        require(
            bool(operations.pid_events)
            and operations.pid_events[0] == ("pidfd_open", child.pid),
            "pidfd provenance mismatch",
        )
        require(consumer._active_start is None, "negative sender reached consumer")
        require(not resolver.calls, "negative sender reached resolver")
        require(not provider.calls, "negative sender reached projection")
        after_negative = host.snapshot()
        require(
            after_negative.active_principals_or_agents == 0
            and after_negative.runtime_broker_epoch
            == host_before.runtime_broker_epoch + 2,
            "negative sender ownership mismatch",
        )

        client = dbus.bus.BusConnection(private_bus.address)
        before = host.snapshot()
        operations_before = len(operations.pid_events)
        credentials_before = len(observed_credentials)
        for payload in (
            "principal",
            "account",
            "profile",
            "binding",
            "agent",
            "generation",
            "path",
            "mcs",
            "release",
            "unit",
            "model",
            "operations",
        ):
            message = dbus.lowlevel.MethodCallMessage(
                destination=BUS_NAME,
                path=BUS_PATH,
                interface=BUS_INTERFACE,
                method=BUS_METHOD,
            )
            message.append(payload, signature="s")
            with pytest.raises(dbus.DBusException):
                client.send_message_with_reply_and_block(message)
        assert len(operations.pid_events) == operations_before
        assert len(observed_credentials) == credentials_before
        assert host.snapshot() == before
        client.close()
    finally:
        reader_release.set()
        if identity_read >= 0:
            os.close(identity_read)
        if identity_write >= 0:
            os.close(identity_write)
        if child is not None:
            if child.stdin is not None and not child.stdin.closed:
                try:
                    child.stdin.write(b"1")
                    child.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=5)
        service.close()
        consumer.close()
        loop_thread.join(5)
        assert not loop_thread.is_alive()
        system_bus.close()
        consumer_system_bus.close()
    assert len(os.listdir("/proc/self/fd")) <= fd_ceiling


def test_attestation_binds_credentials_kernel_pid1_and_closes_all_fds() -> None:
    operations = ScriptedOperations()
    reads = [raw_credentials(), raw_credentials(), raw_credentials()]
    evidence = _attest_peer(
        ":1.22",
        lambda _sender: reads.pop(0),
        operations,
        release_spec(),
    )
    assert evidence.pid == 1234
    assert evidence.uid == 1000
    assert evidence.effective_gid == 1000
    assert evidence.groups == (1000, 1001)
    assert evidence.start_time == 444
    assert evidence.cgroup_device == 9
    assert evidence.cgroup_inode == 10
    assert evidence.unit_name == "example.scope"
    assert evidence.invocation_id == "11" * 16
    assert evidence.selinux_context == PEER_LABEL
    assert evidence.mcs_pair == "c1,c2"
    assert operations.calls[0] == "pidfd_open"
    assert operations.calls.count("require_alive") == 13
    assert operations.open_fds == set()
    assert reads == []


@pytest.mark.parametrize(
    ("mutation", "code"),
    (
        ("exit", "peer_exited"),
        ("credential_pid", "credential_drift"),
        ("starttime", "pid_identity_drift"),
        ("proc_label", "security_label_drift"),
        ("cgroup_path", "cgroup_binding_drift"),
        ("cgroup_inode", "cgroup_binding_drift"),
        ("unit", "unit_binding_drift"),
        ("invocation", "unit_binding_drift"),
        ("control_group", "unit_binding_drift"),
        ("not_enforcing", "selinux_not_enforcing"),
        ("gateway", "selinux_gateway_invalid"),
        ("unconfined", "selinux_peer_invalid"),
        ("mcs", "selinux_peer_invalid"),
    ),
)
def test_attestation_drift_and_policy_fail_closed(mutation: str, code: str) -> None:
    operations = ScriptedOperations()
    reads = [raw_credentials(), raw_credentials(), raw_credentials()]
    if mutation == "exit":
        operations.alive[0] = False
    elif mutation == "credential_pid":
        reads[1] = raw_credentials(pid=1235)
    elif mutation == "starttime":
        operations.proc[1] = replace(operations.proc[1], start_time=445)
    elif mutation == "proc_label":
        operations.proc[1] = replace(
            operations.proc[1],
            security_label=b"system_u:system_r:other_t:s0:c1,c2",
        )
    elif mutation == "cgroup_path":
        operations.proc[1] = replace(
            operations.proc[1], cgroup_path="/user.slice/other.scope"
        )
    elif mutation == "cgroup_inode":
        operations.stats[1] = (9, 11)
    elif mutation == "unit":
        operations.units[1] = replace(operations.units[1], name="other.scope")
    elif mutation == "invocation":
        operations.units[1] = replace(
            operations.units[1], invocation_id=bytes.fromhex("22" * 16)
        )
    elif mutation == "control_group":
        operations.units[1] = replace(
            operations.units[1], control_group="/user.slice/other.scope"
        )
    elif mutation == "not_enforcing":
        operations.enforcing = False
    elif mutation == "gateway":
        operations.self_label = b"system_u:system_r:other_t:s0"
    elif mutation == "unconfined":
        label = b"unconfined_u:unconfined_r:unconfined_t:s0:c1,c2"
        reads = [raw_credentials(label=label)] * 3
        operations.proc = [
            replace(item, security_label=label) for item in operations.proc
        ]
    else:
        label = b"system_u:system_r:peer_t:s0:c2,c1"
        reads = [raw_credentials(label=label)] * 3
        operations.proc = [
            replace(item, security_label=label) for item in operations.proc
        ]

    assert_code(
        code,
        lambda: _attest_peer(
            ":1.22",
            lambda _sender: reads.pop(0),
            operations,
            release_spec(),
        ),
    )
    assert operations.open_fds == set()


@pytest.mark.parametrize("effective_gid", (1001, 2000))
def test_effective_gid_drift_is_bound_before_and_after(effective_gid: int) -> None:
    operations = ScriptedOperations()
    operations.proc[1] = replace(
        operations.proc[1],
        effective_gid=effective_gid,
    )
    reads = [raw_credentials(), raw_credentials(), raw_credentials()]

    assert_code(
        "credential_drift",
        lambda: _attest_peer(
            ":1.22",
            lambda _sender: reads.pop(0),
            operations,
            release_spec(),
        ),
    )
    assert operations.open_fds == set()


@pytest.mark.parametrize("prior_failure", (False, True))
def test_cleanup_failure_overrides_success_and_attestation_error(
    prior_failure: bool,
) -> None:
    operations = CleanupFailingOperations()
    operations.enforcing = not prior_failure
    reads = [raw_credentials(), raw_credentials(), raw_credentials()]

    assert_code(
        "peer_cleanup_failed",
        lambda: _attest_peer(
            ":1.22",
            lambda _sender: reads.pop(0),
            operations,
            release_spec(),
        ),
    )
    assert operations.close_attempts == [14, 13, 12, 11, 10]
    assert operations.open_fds == set()


@pytest.mark.parametrize("prior_failure", (False, True))
def test_service_cleanup_failure_ends_ownership_without_consumer(
    private_bus: PrivateBus,
    prior_failure: bool,
) -> None:
    host = reconciled_host()
    before = host.snapshot()
    operations = CleanupFailingOperations()
    operations.enforcing = not prior_failure
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        assert_code("peer_cleanup_failed", lambda: service._handle_start(":1.1"))
        after = host.snapshot()
        assert operations.close_attempts == [14, 13, 12, 11, 10]
        assert operations.open_fds == set()
        assert after.active_principals_or_agents == 0
        assert after.active_leases_or_reservations == 0
        assert after.pending_registry_or_broker_transactions == 0
        assert after.pending_recoveries == 0
        assert after.runtime_broker_epoch == before.runtime_broker_epoch + 2
    finally:
        service.close()


def test_gateway_s0_and_peer_mcs_are_validated_separately() -> None:
    assert _selinux_context(GATEWAY_LABEL, peer=False) == (
        "the_hive_control_t",
        "",
    )
    assert _selinux_context(PEER_LABEL, peer=True) == (
        "the_hive_control_t",
        "c1,c2",
    )
    operations = ScriptedOperations()
    reads = [raw_credentials(), raw_credentials(), raw_credentials()]

    evidence = _attest_peer(
        ":1.22",
        lambda _sender: reads.pop(0),
        operations,
        release_spec(),
    )

    assert evidence.mcs_pair == "c1,c2"
    assert operations.open_fds == set()


@pytest.mark.parametrize(
    "gateway_label",
    (
        b"system_u:system_r:other_t:s0",
        b"system_u:system_r:the_hive_control_t:s0:c1,c2",
        b"system_u:system_r:the_hive_control_t:s1",
        b"system_u:system_r:the_hive_control_t:",
        b"malformed",
    ),
)
def test_invalid_gateway_selinux_contexts_fail_closed(gateway_label: bytes) -> None:
    operations = ScriptedOperations()
    operations.self_label = gateway_label
    reads = [raw_credentials(), raw_credentials(), raw_credentials()]

    assert_code(
        "selinux_gateway_invalid",
        lambda: _attest_peer(
            ":1.22",
            lambda _sender: reads.pop(0),
            operations,
            release_spec(),
        ),
    )
    assert operations.open_fds == set()


@pytest.mark.parametrize(
    "peer_label",
    (
        b"system_u:system_r:peer_t:s0",
        b"system_u:system_r:peer_t:s0:c2,c1",
        b"system_u:system_r:peer_t:s0:c1,c1",
        b"system_u:system_r:peer_t:s0:c1,c1024",
        b"system_u:system_r:permissive_peer_t:s0:c1,c2",
        b"unconfined_u:unconfined_r:unconfined_t:s0:c1,c2",
    ),
)
def test_invalid_peer_selinux_contexts_fail_closed(peer_label: bytes) -> None:
    assert_code(
        "selinux_peer_invalid",
        lambda: _selinux_context(peer_label, peer=True),
    )


class UnitManagerDouble:
    def __init__(self, invocation: object) -> None:
        self.invocation = invocation
        self.received_unix_fd = False

    def GetUnitByPIDFD(self, pidfd: object) -> tuple[object, object, object]:
        self.received_unix_fd = type(pidfd) is dbus.types.UnixFd
        return (
            dbus.ObjectPath("/org/freedesktop/systemd1/unit/example_2escope"),
            dbus.String("example.scope"),
            self.invocation,
        )


class UnitPropertiesDouble:
    def Get(self, interface: str, name: str) -> dbus.String:
        assert interface == "org.freedesktop.systemd1.Unit"
        assert name == "ControlGroup"
        return dbus.String("/user.slice/example.scope")


class UnitBusDouble:
    def __init__(self, manager: UnitManagerDouble) -> None:
        self.manager = manager
        self.properties = UnitPropertiesDouble()

    def get_object(self, name: str, path: object) -> object:
        assert name == "org.freedesktop.systemd1"
        if str(path) == "/org/freedesktop/systemd1":
            return self.manager
        return self.properties


@pytest.mark.parametrize(
    "invocation",
    (
        dbus.ByteArray(INVOCATION),
        dbus.Array((dbus.Byte(value) for value in INVOCATION), signature="y"),
    ),
)
def test_invocation_id_accepts_only_dbus_byte_arrays(
    invocation: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = UnitManagerDouble(invocation)
    monkeypatch.setattr(system_bus.dbus, "Interface", lambda value, _name: value)
    operations = _LinuxPeerOperations(UnitBusDouble(manager))
    read_fd, write_fd = os.pipe()
    try:
        observation = operations.read_unit(read_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)

    assert manager.received_unix_fd
    assert len(observation.invocation_id) == 16


@pytest.mark.parametrize(
    "invocation",
    (
        dbus.Array((dbus.UInt32(value) for value in INVOCATION), signature="u"),
        dbus.Array((dbus.Byte(value) for value in INVOCATION[:-1]), signature="y"),
        INVOCATION,
        dbus.Array((dbus.Int16(value) for value in INVOCATION), signature="n"),
    ),
)
def test_invocation_id_rejects_wrong_dbus_type_or_signature(
    invocation: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = UnitManagerDouble(invocation)
    monkeypatch.setattr(system_bus.dbus, "Interface", lambda value, _name: value)
    operations = _LinuxPeerOperations(UnitBusDouble(manager))
    read_fd, write_fd = os.pipe()
    try:
        assert_code("unit_binding_invalid", lambda: operations.read_unit(read_fd))
    finally:
        os.close(read_fd)
        os.close(write_fd)

    assert manager.received_unix_fd


PID1_OWNER = ":1.2"
PID1_AGENT_MCS = "c1,c2"
PID1_AGENT_UNIT = r"the-hive-agent@c1\x2cc2.service"
PID1_AGENT_PATH = "/org/freedesktop/systemd1/unit/agent"
PID1_AGENT_GROUP = f"/system.slice/{PID1_AGENT_UNIT}"
PID1_AGENT_PID = 62000
PID1_OBSERVED_AT = 10_000_000
PID1_DEADLINE = 20_000_000


class Pid1MethodCall:
    def __init__(self, *, destination, path, interface, method):
        self.target = destination
        self.path = path
        self.interface = interface
        self.method = method

    def append(self, *args, signature):
        self.signature = signature
        self.args = args


class Pid1RawReply:
    def __init__(self, sender, signature, args, *, message_type=2):
        self.sender = sender
        self.signature = signature
        self.args = args
        self.message_type = message_type
        self.decoded = False

    def get_sender(self):
        return self.sender

    def get_signature(self):
        return self.signature

    def get_type(self):
        return self.message_type

    def get_args_list(self, *, byte_arrays):
        assert byte_arrays is True
        self.decoded = True
        return list(self.args)


@pytest.mark.parametrize(
    "change",
    [
        "none",
        "foreign",
        "wrong-bus",
        "wrong-server",
        "well-known-destination",
        "payload",
        "wrong-release",
        "wrong-boot",
        "wrong-purpose",
        "wrong-groups",
        "wrong-uid",
        "wrong-gid",
        "wrong-start",
        "wrong-invocation",
        "wrong-label",
        "proc-label",
        "permissive",
        "expired",
        "daemon-reply",
        "gateway-lost",
        "host-lost",
        "wrong-role",
        "pidfd-unavailable",
        "foreign-pidfd",
        "pidfd-inheritable",
        "nul-label",
        "wrong-wire-signature",
        "daemon-uid-drift",
        "proc-groups-drift",
        "gateway-drift",
        "host-drift",
        "proc-label-drift",
    ],
)
def test_control2_requester_qualifies_real_private_bus_sender(
    private_bus, monkeypatch, change
):
    from queue import Queue
    from time import monotonic_ns
    from dbus.mainloop.glib import DBusGMainLoop
    from test_fleet_control_release_v2 import SPEC

    server = dbus.bus.BusConnection(private_bus.address, mainloop=DBusGMainLoop())
    gateway = dbus.bus.BusConnection(private_bus.address)
    foreign = dbus.bus.BusConnection(private_bus.address)
    reader = dbus.bus.BusConnection(private_bus.address)
    wrong_bus = PrivateBus() if change in {"wrong-bus", "wrong-server"} else None
    other_server = None
    if change == "wrong-bus":
        reader.close()
        reader = dbus.bus.BusConnection(wrong_bus.address)
    elif change == "wrong-server":
        other_server = dbus.bus.BusConnection(wrong_bus.address)
        assert other_server.get_unique_name() == server.get_unique_name()
    messages = Queue()
    loop = GLib.MainLoop()
    host = reconciled_host()
    uid, gid, pid = os.geteuid(), os.getegid(), os.getpid()
    groups = tuple(sorted(set(os.getgroups()) | {gid}))
    label = b"system_u:system_r:the_hive_control_t:s0"
    instance = dbus.Interface(
        server.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus"),
        "org.freedesktop.DBus",
    ).GetId()
    unit = "the-hive-control-gateway.service"
    invocation = INVOCATION.hex()
    path = "/org/freedesktop/systemd1/unit/control"
    group = f"/system.slice/{unit}"
    start = monotonic_ns() // 1000
    ticks = system_bus._parse_stat(Path("/proc/self/stat").read_bytes())
    boot = "a22fb58f-71d3-4f2f-90aa-1b04985da898"
    monkeypatch.setattr(system_bus, "_control2_boot_id", lambda: boot)
    credentials = system_bus._Control2CallerIdentity(pid, uid, groups, label)
    service = system_bus._Pid1ServiceObservation(
        path, invocation, pid, group, start * 1000
    )
    proc = system_bus._Pid1StartProcObservation(ticks, uid, gid, group)
    admission = RootHostParticipantBinding(
        RootHostParticipant.SYSTEM_BUS_ADMISSION, GENERATION
    )
    deadline = monotonic_ns() + 8_000_000_000
    scalar_calls = []
    rejected_raw_replies = []
    observed_proc_groups = []
    checked_pidfds = []
    observed_proc_labels = []
    leased_pidfds = []
    closed_pidfds = []
    native_lease = system_bus._lease_control2_requester_pidfd

    @contextmanager
    def track_requester_pidfd(expected_pid):
        accepted = None
        try:
            with native_lease(expected_pid) as fd:
                accepted = fd
                assert not os.get_inheritable(fd)
                leased_pidfds.append(fd)
                yield fd
        finally:
            if accepted is not None:
                with pytest.raises(OSError):
                    os.fstat(accepted)
                closed_pidfds.append(accepted)

    monkeypatch.setattr(
        system_bus, "_lease_control2_requester_pidfd", track_requester_pidfd
    )
    with system_bus._NativePid1ProcessOperations().lease_pidfd(pid) as expected_pidfd:
        info = os.fstat(expected_pidfd)
        pidfd_key = (info.st_dev, info.st_ino)
    if change in {"foreign-pidfd", "pidfd-inheritable", "pidfd-unavailable"}:

        def altered_pidfd(_operations, observed_pid):
            assert observed_pid == pid
            if change == "pidfd-unavailable":
                raise OSError("pidfd unavailable")
            fd = os.pidfd_open(
                private_bus.process.pid if change == "foreign-pidfd" else pid
            )
            if change == "pidfd-inheritable":
                os.set_inheritable(fd, True)
            return fd

        monkeypatch.setattr(
            system_bus._NativePid1ProcessOperations, "pidfd_open", altered_pidfd
        )

    class Reader:
        def send_message_with_reply_and_block(self, request, timeout):
            method = request.get_member()
            assert method != "GetConnectionCredentials"
            (target, args) = (
                request.get_destination(),
                request.get_args_list(byte_arrays=True),
            )
            if args == ["org.freedesktop.systemd1"]:
                return Pid1RawReply(target, "s", (dbus.String(PID1_OWNER),))
            if args == [PID1_OWNER]:
                value = {
                    "GetConnectionUnixProcessID": 1,
                    "GetConnectionUnixUser": 0,
                }[method]
                return Pid1RawReply(target, "u", (dbus.UInt32(value),))
            if target == PID1_OWNER:
                if method == "GetUnit":
                    assert args == [unit]
                    return Pid1RawReply(target, "o", (dbus.ObjectPath(path),))
                if method == "GetUnitByPIDFD":
                    assert request.get_signature() == "h"
                    fd = args[0].take()
                    try:
                        identity = os.fstat(fd)
                        assert (identity.st_dev, identity.st_ino) == pidfd_key
                        checked_pidfds.append((identity.st_dev, identity.st_ino))
                    finally:
                        os.close(fd)
                    return Pid1RawReply(
                        target,
                        "osay",
                        (
                            dbus.ObjectPath(path),
                            dbus.String(unit),
                            dbus.ByteArray(INVOCATION),
                        ),
                    )
                assert method == "Get"
                value = {
                    "Id": dbus.String(unit, variant_level=1),
                    "InvocationID": dbus.ByteArray(INVOCATION, variant_level=1),
                    "MainPID": dbus.UInt32(pid, variant_level=1),
                    "ControlGroup": dbus.String(group, variant_level=1),
                    "ExecMainStartTimestampMonotonic": dbus.UInt64(
                        start, variant_level=1
                    ),
                }[args[1]]
                return Pid1RawReply(target, "v", (value,))

            if method == "GetConnectionSELinuxSecurityContext":
                # No synthetic Unix PID or UID. Only the Enforcing context
                # is substituted for this private non-product gateway.
                assert args == [gateway.get_unique_name()]
                scalar_calls.append(method)
                if scalar_calls.count(method) == 2:
                    if change == "gateway-drift":
                        gateway.close()
                    if change == "host-drift":
                        host.mark_participant_lost(admission)
                return Pid1RawReply(
                    target,
                    "ay",
                    (
                        dbus.ByteArray(
                            label + (b"\0" if change == "nul-label" else b"")
                        ),
                    ),
                )
            reply = reader.send_message_with_reply_and_block(request, timeout)
            if method in {"GetConnectionUnixProcessID", "GetConnectionUnixUser"}:
                assert args == [gateway.get_unique_name()]
                scalar_calls.append(method)
                (actual,) = reply.get_args_list(byte_arrays=True)
                assert actual == (
                    pid if method == "GetConnectionUnixProcessID" else uid
                )
                if change in {"daemon-reply", "wrong-wire-signature"}:
                    forged = Pid1RawReply(
                        ":4.99" if change == "daemon-reply" else reply.get_sender(),
                        "i" if change == "wrong-wire-signature" else "u",
                        (actual,),
                    )
                    rejected_raw_replies.append(forged)
                    return forged
                if (
                    change == "daemon-uid-drift"
                    and scalar_calls.count("GetConnectionUnixUser") == 2
                ):
                    return Pid1RawReply(
                        reply.get_sender(), "u", (dbus.UInt32(uid + 1),)
                    )
            return reply

    class Process(Pid1ProcessOperations):
        def __init__(self):
            super().__init__()
            self.process_fields = [(ticks, uid, gid, group)] * 2
            self.cgroup_identity_values = [(9, 10), (9, 10)]

        def _fd(self, call):
            # Real descriptor numbers cannot alias the gateway PIDFD.
            fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
            self.calls.append(call)
            self.open_fds.add(fd)
            return fd

        def close(self, fd):
            try:
                os.close(fd)
            finally:
                super().close(fd)

        def lease_pidfd(self, number):
            pytest.fail(f"unexpected numeric PIDFD reopen for {number}")

        def require_alive(self, fd):
            if fd >= 0:
                system_bus._LinuxProcessOperations.require_alive(self, fd)

        def cgroup_identity(self, fd):
            assert fd in self.open_fds
            return self.cgroup_identity_values.pop(0)

        def read_proc_label(self, fd):
            assert fd in self.open_fds
            observed_proc_labels.append(fd)
            if change == "proc-label" or (
                change == "proc-label-drift" and len(observed_proc_labels) == 2
            ):
                return label + b"-other"
            return label

        def read_proc_groups(self, fd):
            assert fd in self.open_fds
            observed_proc_groups.append(fd)
            if change == "proc-groups-drift" and len(observed_proc_groups) == 2:
                return (*groups, gid + 1_000_000)
            return system_bus._control2_proc_groups(
                Path("/proc/self/status").read_bytes()
            )

        def read_enforcing(self):
            return change != "permissive"

    def capture(_connection, message):
        if message.get_member() == system_bus.BUS_METHOD:
            messages.put(message)
            return dbus.lowlevel.HANDLER_RESULT_HANDLED
        return dbus.lowlevel.HANDLER_RESULT_NOT_YET_HANDLED

    try:
        assert (
            server.request_name(BUS_NAME) == dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER
        )
        server.add_message_filter(capture)
        observer = system_bus._Pid1StartObserver(
            Reader(),
            PID1_OWNER,
            host,
            RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, GENERATION),
            process=Process(),
        )
        permit = system_bus._Control2GatewayInvocationPermit(
            release=SPEC,
            boot_id=boot,
            admission=admission,
            host_generation=host.snapshot().host_generation,
            bus_id=str(instance),
            service_sender=server.get_unique_name(),
            gateway_sender=gateway.get_unique_name(),
            method=BUS_METHOD,
            activation_id="1" * 32,
            canary_principal_id="tl-" + "2" * 32,
            role="koenigin",
            helper_sha256="3" * 64,
            unit_name=unit,
            service=service,
            process=proc,
            cgroup_id=(9, 10),
            credentials=credentials,
            expires_at_ns=deadline,
        )
        alterations = {
            "wrong-boot": {"boot_id": "b" + boot[1:]},
            "wrong-purpose": {"method": "StopDynamicTeamlead"},
            "wrong-role": {"role": "teamleiterin"},
            "wrong-groups": {
                "credentials": replace(credentials, groups=groups + (gid + 1_000_000,))
            },
            "wrong-uid": {"process": replace(proc, effective_uid=uid + 1)},
            "wrong-gid": {"process": replace(proc, effective_gid=gid + 1)},
            "wrong-start": {"process": replace(proc, start_time=ticks + 1)},
            "wrong-invocation": {"service": replace(service, invocation_id="a" * 32)},
            "wrong-label": {
                "credentials": replace(credentials, security_label=label + b"-other")
            },
            "expired": {"expires_at_ns": 1},
        }
        permit = replace(permit, **alterations.get(change, {}))
        dispatcher = Thread(target=loop.run, daemon=True)
        dispatcher.start()
        try:
            caller = foreign if change == "foreign" else gateway
            request = dbus.lowlevel.MethodCallMessage(
                destination=(
                    BUS_NAME
                    if change == "well-known-destination"
                    else server.get_unique_name()
                ),
                path=BUS_PATH,
                interface=SPEC.system_bus_interface,
                method=BUS_METHOD,
            )
            if change == "payload":
                request.append("untrusted", signature="s")
            caller.send_message(request)
            message = messages.get(timeout=3)
            assert message.get_sender() == caller.get_unique_name()
            if change == "gateway-lost":
                gateway.close()
            if change == "host-lost":
                host.mark_participant_lost(admission)

            result = Queue()

            def qualify():
                try:
                    result.put(
                        system_bus._qualify_control2_requester(
                            permit,
                            server if other_server is None else other_server,
                            message,
                            observer,
                            replace(SPEC) if change == "wrong-release" else SPEC,
                            deadline_ns=deadline,
                        )
                    )
                except BaseException as exc:
                    result.put(exc)

            worker = Thread(target=qualify)
            worker.start()
            worker.join(6)
            assert not worker.is_alive()
            outcome = result.get_nowait()
            if change == "none":
                assert type(outcome) is system_bus._Control2RequesterEvidence, getattr(
                    outcome, "code", None
                )
                assert outcome.permit is permit and checked_pidfds == [
                    pidfd_key,
                    pidfd_key,
                ]
                assert (
                    scalar_calls
                    == [
                        "GetConnectionUnixProcessID",
                        "GetConnectionUnixUser",
                        "GetConnectionSELinuxSecurityContext",
                    ]
                    * 2
                )
                assert len(observed_proc_labels) == len(observed_proc_groups) == 2
                assert len(leased_pidfds) == 1
                with pytest.raises(TypeError):
                    copy.copy(outcome)
            else:
                assert isinstance(outcome, RootSystemBusError)
                if change in {"foreign-pidfd", "pidfd-inheritable"}:
                    assert outcome.code == "control2_requester_pidfd_invalid"
                if change == "well-known-destination":
                    assert outcome.code == "control2_requester_message_invalid"
                    assert not scalar_calls and not leased_pidfds
            if change in {"daemon-reply", "wrong-wire-signature"}:
                assert len(rejected_raw_replies) == 1
                assert not rejected_raw_replies[0].decoded
            assert sorted(leased_pidfds) == sorted(closed_pidfds)
            assert not observer._process.open_fds
        finally:
            loop.quit()
            dispatcher.join(2)
    finally:
        for connection in (reader, foreign, gateway, server, other_server):
            if connection is not None and connection.get_is_connected():
                connection.close()
        if wrong_bus is not None:
            wrong_bus.close()


class Pid1ReadConnection:
    def __init__(self) -> None:
        self.calls = []
        self.owner = dbus.String(PID1_OWNER)
        self.owner_pid = dbus.UInt32(1)
        self.owner_uid = dbus.UInt32(0)
        self.path = dbus.ObjectPath(PID1_AGENT_PATH)
        self.pidfd_unit = (
            self.path,
            dbus.String(PID1_AGENT_UNIT),
            dbus.ByteArray(INVOCATION),
        )
        self.fields = {
            ("org.freedesktop.systemd1.Unit", "Id"): dbus.String(PID1_AGENT_UNIT),
            ("org.freedesktop.systemd1.Unit", "LoadState"): dbus.String("loaded"),
            ("org.freedesktop.systemd1.Unit", "ActiveState"): dbus.String("inactive"),
            ("org.freedesktop.systemd1.Unit", "InvocationID"): dbus.ByteArray(
                INVOCATION
            ),
            ("org.freedesktop.systemd1.Service", "MainPID"): dbus.UInt32(
                PID1_AGENT_PID
            ),
            ("org.freedesktop.systemd1.Service", "ControlGroup"): dbus.String(
                PID1_AGENT_GROUP
            ),
            (
                "org.freedesktop.systemd1.Service",
                "ExecMainStartTimestampMonotonic",
            ): dbus.UInt64(9_000),
        }
        self.before_call = lambda _method, _args: None
        self.reply_overrides = {}
        self.replies = []
        self.reference = False
        self.close_calls = 0
        self.require_reference = False
        self.close_error = None

    def close(self):
        self.close_calls += 1
        self.reference = False
        if self.close_error is not None:
            raise self.close_error

    def send_message_with_reply_and_block(self, request, timeout):
        assert request.method != "GetConnectionCredentials"
        value = self._read_scripted(
            request.target,
            request.path,
            request.interface,
            request.method,
            request.signature,
            request.args,
            timeout=timeout,
            byte_arrays=True,
        )
        response_signature = {
            "GetNameOwner": "s",
            "GetConnectionUnixProcessID": "u",
            "GetConnectionUnixUser": "u",
            "GetUnit": "o",
            "Get": "v",
            "GetUnitByPIDFD": "osay",
            "RefUnit": "",
            "UnrefUnit": "",
        }[request.method]
        reply = Pid1RawReply(
            request.target,
            response_signature,
            value
            if request.method in {"GetUnitByPIDFD", "RefUnit", "UnrefUnit"}
            else (value,),
        )
        for field, altered in self.reply_overrides.get(request.method, {}).items():
            setattr(reply, field, altered)
        self.replies.append((request.method, reply))
        return reply

    def _read_scripted(
        self, target, path, interface, method, signature, args, *, timeout, byte_arrays
    ):
        assert 0 < timeout <= (PID1_DEADLINE - PID1_OBSERVED_AT) / 10**9
        assert byte_arrays is True
        self.calls.append((target, path, interface, method, signature, args))
        self.before_call(method, args)
        if method in {
            "GetNameOwner",
            "GetConnectionUnixProcessID",
            "GetConnectionUnixUser",
        }:
            assert (target, path, interface, signature) == (
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "s",
            )
            if method == "GetNameOwner":
                assert args == ("org.freedesktop.systemd1",)
                return self.owner
            assert args == (PID1_OWNER,)
            return (
                self.owner_pid
                if method == "GetConnectionUnixProcessID"
                else self.owner_uid
            )
        assert target == PID1_OWNER
        if method == "Get":
            assert (path, interface, signature) == (
                PID1_AGENT_PATH,
                "org.freedesktop.DBus.Properties",
                "ss",
            )
            return self.fields[args]
        assert (path, interface) == (
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        if method in {"RefUnit", "UnrefUnit", "GetUnit"}:
            assert signature == "s" and args == (PID1_AGENT_UNIT,)
            if method == "RefUnit":
                assert not self.reference
                self.reference = True
                return ()
            if method == "UnrefUnit":
                assert self.reference
                self.reference = False
                return ()
            assert not self.require_reference or self.reference
            return self.path
        assert method == "GetUnitByPIDFD" and signature == "h"
        assert args == (10,)
        return self.pidfd_unit


class Pid1ProcessOperations(ScriptedOperations):
    def __init__(self) -> None:
        super().__init__()
        self.pids = []
        self.closed = []
        self.process_read_error = None
        self.close_error = None
        self.process_fields = [(444, 62009, 62010, PID1_AGENT_GROUP)] * 2

    def pidfd_open(self, pid: int) -> int:
        self.pids.append(pid)
        return super().pidfd_open(pid)

    @contextmanager
    def _lease(self, acquire, *args):
        existing = self.open_fds.copy()
        fd = acquire(*args)
        failure = None
        try:
            yield fd
        except BaseException as exc:
            failure = exc
            raise
        finally:
            if fd in self.open_fds and fd not in existing:
                try:
                    self.close(fd)
                except BaseException:
                    if failure is None:
                        raise
                    BaseException.add_note(failure, "fixture fd cleanup failed")

    def lease_pidfd(self, pid):
        return self._lease(self.pidfd_open, pid)

    def lease_proc_root(self):
        return self._lease(self.open_proc_root)

    def lease_proc_pid(self, proc_root, pid):
        return self._lease(self.open_proc_pid, proc_root, pid)

    def lease_cgroup_root(self):
        return self._lease(self.open_cgroup_root)

    def lease_cgroup(self, cgroup_root, path):
        return self._lease(self.open_cgroup, cgroup_root, path)

    def read_pid1_start_proc(self, proc_fd: int):
        assert proc_fd in self.open_fds
        self.calls.append("read_pid1_start_proc")
        if self.process_read_error is not None:
            raise self.process_read_error
        return system_bus._Pid1StartProcObservation(*self.process_fields.pop(0))

    def close(self, fd: int) -> None:
        super().close(fd)
        self.closed.append(fd)
        if self.close_error is not None:
            raise self.close_error


@pytest.fixture
def pid1_start_observer_inputs(monkeypatch):
    monkeypatch.setattr(
        system_bus, "monotonic_ns", lambda: PID1_OBSERVED_AT, raising=False
    )
    monkeypatch.setattr(system_bus, "MethodCallMessage", Pid1MethodCall, raising=False)
    return (
        Pid1ReadConnection(),
        reconciled_host(),
        RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, GENERATION),
        Pid1ProcessOperations(),
    )


def _pid1_start_observer(inputs):
    connection, host, binding, process = inputs
    return system_bus._Pid1StartObserver(
        connection, PID1_OWNER, host, binding, process=process
    )


@pytest.mark.parametrize(
    ("method", "field", "bad_value"),
    [
        ("GetNameOwner", "sender", ":1.19"),
        ("GetConnectionUnixProcessID", "signature", "a{sv}"),
        ("GetConnectionUnixUser", "signature", "h"),
        ("GetUnit", "signature", "s"),
        ("Get", "message_type", 3),
        ("Get", "sender", ":1.19"),
        ("GetUnitByPIDFD", "signature", "osaq"),
    ],
)
def test_pid1_rejects_bad_raw_reply_metadata_before_decoding(
    pid1_start_observer_inputs,
    method,
    field,
    bad_value,
):
    connection, _, _, process = pid1_start_observer_inputs
    connection.reply_overrides[method] = {field: bad_value}

    with pytest.raises(RootSystemBusError):
        _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
            PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )

    assert connection.replies[-1][0] == method
    assert connection.replies[-1][1].decoded is False
    assert not process.open_fds


@pytest.mark.parametrize("response_signature", ["osay", "v"])
def test_pid1_uses_cloexec_dbus_copy_of_borrowed_pidfd_without_opening_a_bus(
    monkeypatch, response_signature
):
    monkeypatch.setattr(system_bus, "monotonic_ns", lambda: PID1_OBSERVED_AT)
    fd_dir = os.open("/proc/self/fd", os.O_DIRECTORY | os.O_CLOEXEC)
    pidfd = os.pidfd_open(os.getpid())
    try:

        def open_fds():
            live = set()
            for entry in os.listdir(fd_dir):
                try:
                    os.fstat(int(entry))
                except OSError:
                    continue
                live.add(int(entry))
            return live

        fd_baseline = open_fds()
        pidfd_stat = os.fstat(pidfd)
        result = (
            dbus.ObjectPath(PID1_AGENT_PATH),
            dbus.String(PID1_AGENT_UNIT),
            dbus.ByteArray(INVOCATION),
        )
        seen = []

        def verify_copy():
            copies = open_fds() - fd_baseline
            assert len(copies) == 1
            copy_fd = copies.pop()
            copied = os.fstat(copy_fd)
            assert (copied.st_dev, copied.st_ino) == (
                pidfd_stat.st_dev,
                pidfd_stat.st_ino,
            )
            seen.append(os.get_inheritable(copy_fd))

        class CaptureConnection:
            def send_message_with_reply_and_block(self, request, _timeout):
                assert request.get_destination() == PID1_OWNER
                assert request.get_member() == "GetUnitByPIDFD"
                assert request.get_signature() == "h"
                verify_copy()
                return Pid1RawReply(PID1_OWNER, response_signature, result)

        connection = CaptureConnection()
        binding = RootHostParticipantBinding(
            RootHostParticipant.RUNNER_UNITS, GENERATION
        )
        observer = system_bus._Pid1StartObserver(
            connection,
            PID1_OWNER,
            reconciled_host(),
            binding,
            process=Pid1ProcessOperations(),
        )
        service = system_bus._Pid1ServiceObservation(
            PID1_AGENT_PATH, INVOCATION.hex(), os.getpid(), PID1_AGENT_GROUP, 9_000_000
        )
        if response_signature == "osay":
            observer._check_pidfd_unit(pidfd, PID1_AGENT_UNIT, service, PID1_DEADLINE)
        else:
            with pytest.raises(RootSystemBusError) as failed_reply:
                observer._check_pidfd_unit(
                    pidfd, PID1_AGENT_UNIT, service, PID1_DEADLINE
                )
            assert failed_reply.value.code == "pid1_reply_invalid"

        assert open_fds() == fd_baseline
        assert os.fstat(pidfd) == pidfd_stat
        assert seen == [False]
    finally:
        os.close(pidfd)
        os.close(fd_dir)


def test_pid1_process_owner_closes_fd_if_observer_adoption_is_interrupted(
    pid1_start_observer_inputs,
):
    _, _, _, process = pid1_start_observer_inputs
    observer_code = inspect.unwrap(system_bus._borrow_pid1_fd).__code__
    fd_stores = {
        instruction.offset
        for instruction in dis.get_instructions(observer_code)
        if instruction.opname == "STORE_FAST" and instruction.argval == "fd"
    }
    assert fd_stores
    interruption = KeyboardInterrupt()

    def interrupt(frame, event, _arg):
        if frame.f_code is observer_code:
            if event in {"call", "line"}:
                frame.f_trace_opcodes = True
            elif event == "opcode" and frame.f_lasti in fd_stores and process.open_fds:
                raise interruption
        return interrupt

    previous_trace = sys.gettrace()
    calling_frame = sys._getframe()
    previous_opcode_tracing = calling_frame.f_trace_opcodes
    with pytest.raises(KeyboardInterrupt) as caught:
        calling_frame.f_trace_opcodes = True
        sys.settrace(interrupt)
        try:
            _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
                PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
            )
        finally:
            sys.settrace(previous_trace)
            calling_frame.f_trace_opcodes = previous_opcode_tracing

    assert caught.value is interruption
    assert process.calls == ["pidfd_open", "close"]
    assert process.closed == [10]
    assert not process.open_fds


def test_pid1_native_reader_requires_an_observation_worker(pid1_start_observer_inputs):
    connection, host, binding, _ = pid1_start_observer_inputs
    observer = system_bus._Pid1StartObserver(connection, PID1_OWNER, host, binding)
    with pytest.raises(RootSystemBusError) as denied:
        observer.read_pre_start(PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE)
    assert denied.value.code == "pid1_observation_thread_invalid"
    assert not connection.calls

    observations = []
    worker = Thread(
        target=lambda: observations.append(
            observer.read_pre_start(PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE)
        )
    )
    worker.start()
    worker.join(timeout=5)

    assert not worker.is_alive()
    assert [observation.unit_name for observation in observations] == [PID1_AGENT_UNIT]


def test_pid1_worker_releases_a_lease_when_its_deadline_expires_during_entry(
    pid1_start_observer_inputs,
    monkeypatch,
):
    _, _, _, process = pid1_start_observer_inputs
    acquire = process.lease_pidfd

    @contextmanager
    def expired_lease(pid):
        with acquire(pid) as fd:
            monkeypatch.setattr(system_bus, "monotonic_ns", lambda: PID1_DEADLINE)
            yield fd

    monkeypatch.setattr(process, "lease_pidfd", expired_lease)
    with pytest.raises(RootSystemBusError) as expired:
        _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
            PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )

    assert expired.value.code == "pid1_read_deadline"
    assert process.calls == ["pidfd_open", "close"]
    assert not process.open_fds


@pytest.mark.parametrize(
    "prior",
    [dbus.ByteArray(b""), dbus.Array([], signature="y"), dbus.ByteArray(INVOCATION)],
)
def test_pid1_prestart_reads_inactive_unit_and_normalizes_prior_invocation(
    pid1_start_observer_inputs,
    prior,
):
    connection, _, _, process = pid1_start_observer_inputs
    connection.fields[("org.freedesktop.systemd1.Unit", "InvocationID")] = prior

    observed = _pid1_start_observer(pid1_start_observer_inputs).read_pre_start(
        PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
    )

    assert observed.unit_name == PID1_AGENT_UNIT
    assert observed.active_state == "inactive"
    assert observed.prior_invocation_id == (bytes(prior).hex() or None)
    assert observed.observed_at_ns == PID1_OBSERVED_AT
    assert process.calls == []
    methods = [call[3] for call in connection.calls]
    assert methods.count("GetUnit") == 2
    assert methods.count("GetNameOwner") == 2
    assert methods.count("GetConnectionUnixProcessID") == 2
    assert methods.count("GetConnectionUnixUser") == 2


PID1_FRAGMENT = "/usr/lib/systemd/system/the-hive-agent@.service"
PID1_DROP_INS = (
    "/usr/lib/systemd/system/service.d/10-timeout-abort.conf",
    "/usr/lib/systemd/system/the-hive-agent@.service.d/20-agent.conf",
)


@pytest.fixture
def pid1_reference_inputs(pid1_start_observer_inputs):
    from test_fleet_control_release_v2 import SPEC

    connection, _, _, _ = pid1_start_observer_inputs
    connection.require_reference = True
    connection.fields.update(
        {
            ("org.freedesktop.systemd1.Unit", "InvocationID"): dbus.ByteArray(b""),
            ("org.freedesktop.systemd1.Unit", "FragmentPath"): dbus.String(
                PID1_FRAGMENT
            ),
            ("org.freedesktop.systemd1.Unit", "DropInPaths"): dbus.Array(
                list(map(dbus.String, PID1_DROP_INS)), signature="s"
            ),
            ("org.freedesktop.systemd1.Unit", "NeedDaemonReload"): dbus.Boolean(False),
        }
    )
    return _pid1_start_observer(pid1_start_observer_inputs), connection, SPEC


def _pid1_reference_pin(release):
    return system_bus._Pid1UnitReleasePin(
        release, PID1_AGENT_UNIT, PID1_FRAGMENT, PID1_DROP_INS
    )


def test_pid1_unit_reference_stays_open_across_pre_and_post_until_terminal(
    pid1_reference_inputs,
):
    observer, connection, release = pid1_reference_inputs
    with observer.lease_start_unit(
        PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
    ) as reference:
        assert connection.reference
        assert connection.close_calls == 0
        assert reference.pre_start.prior_invocation_id is None
        assert reference.release == release
        connection.fields["org.freedesktop.systemd1.Unit", "InvocationID"] = (
            dbus.ByteArray(INVOCATION)
        )
        post = reference.read_post_start()
        assert post.invocation_id == INVOCATION.hex()
        assert connection.reference
        assert not any(call[3] == "UnrefUnit" for call in connection.calls)

    assert not connection.reference
    assert connection.close_calls == 1
    assert [call[3] for call in connection.calls].count("RefUnit") == 1
    assert [call[3] for call in connection.calls].count("UnrefUnit") == 1
    with pytest.raises(RootSystemBusError):
        reference.read_post_start()
    with pytest.raises(RootSystemBusError):
        with observer.lease_start_unit(
            PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("reference must be single-use")
    assert connection.close_calls == 1


@pytest.mark.parametrize("drift", [None, "invocation", "job", "main_pid", "result"])
def test_pid1_resume_reference_requires_the_previous_successful_inactive_invocation(
    pid1_reference_inputs, drift
):
    observer, connection, release = pid1_reference_inputs
    unit, service = system_bus._UNIT_INTERFACE, system_bus._SERVICE_INTERFACE
    connection.fields.update(
        {
            (unit, "InvocationID"): dbus.ByteArray(INVOCATION),
            (unit, "SubState"): dbus.String("dead"),
            (unit, "Job"): dbus.Struct((dbus.UInt32(0), dbus.ObjectPath("/"))),
            (service, "MainPID"): dbus.UInt32(0),
            (service, "Result"): dbus.String("success"),
        }
    )
    reference = observer.lease_start_unit(
        PID1_AGENT_MCS,
        _pid1_reference_pin(release),
        deadline_ns=PID1_DEADLINE,
        prior_invocation_id=INVOCATION.hex(),
    )
    if drift is None:
        with reference as current:
            assert current.pre_start.prior_invocation_id == INVOCATION.hex()
            current.require_pre_start_current()
            connection.fields[unit, "InvocationID"] = dbus.ByteArray(b"\x02" * 16)
            with pytest.raises(RootSystemBusError, match="pid1_unit_drift"):
                current.require_pre_start_current()
    else:
        key, value = {
            "invocation": ((unit, "InvocationID"), dbus.ByteArray(b"\x02" * 16)),
            "job": (
                (unit, "Job"),
                dbus.Struct((dbus.UInt32(8), dbus.ObjectPath("/job/8"))),
            ),
            "main_pid": ((service, "MainPID"), dbus.UInt32(777)),
            "result": ((service, "Result"), dbus.String("exit-code")),
        }[drift]
        connection.fields[key] = value
        with pytest.raises(
            RootSystemBusError,
            match="pid1_pre_state_invalid|pid1_prior_invocation_incomplete",
        ):
            with reference:
                pytest.fail("a previous or occupied invocation must be refused")
    assert not connection.reference
    assert connection.close_calls == 1


@pytest.mark.parametrize(
    ("active", "substate"), [("inactive", "dead"), ("failed", "failed")]
)
def test_pid1_managed_start_pins_idle_prior_invocation_without_requiring_success(
    pid1_reference_inputs,
    active,
    substate,
):
    observer, connection, release = pid1_reference_inputs
    unit, service = system_bus._UNIT_INTERFACE, system_bus._SERVICE_INTERFACE
    connection.fields.update(
        {
            (unit, "InvocationID"): dbus.ByteArray(INVOCATION),
            (unit, "ActiveState"): dbus.String(active),
            (unit, "SubState"): dbus.String(substate),
            (unit, "Job"): dbus.Struct((dbus.UInt32(0), dbus.ObjectPath("/"))),
            (service, "MainPID"): dbus.UInt32(0),
            (service, "Result"): dbus.String("exit-code"),
        }
    )
    with observer.lease_start_unit(
        PID1_AGENT_MCS,
        _pid1_reference_pin(release),
        deadline_ns=PID1_DEADLINE,
        managed_start=True,
    ) as current:
        assert current.pre_start.prior_invocation_id == INVOCATION.hex()
        current.require_pre_start_current()
        connection.fields[unit, "Job"] = dbus.Struct(
            (dbus.UInt32(8), dbus.ObjectPath("/job/8"))
        )
        with pytest.raises(
            RootSystemBusError, match="pid1_prior_invocation_incomplete"
        ):
            current.require_pre_start_current()
    assert not connection.reference
    assert connection.close_calls == 1


@pytest.mark.parametrize(
    ("recover", "name", "allowed"),
    [
        (True, system_bus._CONTROL2_GATEWAY_UNIT, True),
        (False, system_bus._CONTROL2_GATEWAY_UNIT, False),
        (True, "the-hive-v1-openai-relay.service", False),
    ],
)
def test_pid1_only_retries_the_failed_regular_gateway(
    monkeypatch, recover, name, allowed
):
    manager = system_bus._Pid1BootManager(object(), gateway_recover_failed=recover)
    unit = system_bus.OpenAICanaryInstalledUnit(
        name, f"/usr/lib/systemd/system/{name}", ()
    )
    calls = []

    def submit(requested, _deadline):
        calls.append(requested)
        return dbus.ObjectPath("/org/freedesktop/systemd1/job/123")

    monkeypatch.setattr(
        manager,
        "unit_state",
        lambda *_: system_bus._BootUnitState(
            "failed",
            "failed",
            "a" * 32,
            False,
        ),
    )
    monkeypatch.setattr(manager, "_submit_start", submit)
    if allowed:
        manager.change_unit(unit, True, PID1_DEADLINE)
        assert calls == [name]
    else:
        with pytest.raises(
            system_bus._BootStartNotSubmitted, match="control2_boot_unit_occupied"
        ):
            manager.change_unit(unit, True, PID1_DEADLINE)
        assert calls == []


def test_pid1_completion_requires_the_same_invocation_after_pidfd_exit(
    pid1_reference_inputs,
):
    observer, connection, release = pid1_reference_inputs
    unit, service = system_bus._UNIT_INTERFACE, system_bus._SERVICE_INTERFACE
    with observer.lease_start_unit(
        PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
    ) as reference:
        connection.fields[unit, "InvocationID"] = dbus.ByteArray(INVOCATION)
        post = reference.read_post_start()
        connection.fields.update(
            {
                (unit, "SubState"): dbus.String("dead"),
                (unit, "Job"): dbus.Struct((dbus.UInt32(0), dbus.ObjectPath("/"))),
                (service, "MainPID"): dbus.UInt32(0),
                (service, "Result"): dbus.String("success"),
            }
        )
        cancelled = Event()
        readable, writable = os.pipe2(os.O_CLOEXEC)
        try:
            os.write(writable, b"exit")
            reference.wait_for_completed_invocation(post, readable, cancelled)
            connection.fields[unit, "InvocationID"] = dbus.ByteArray(b"\x02" * 16)
            with pytest.raises(RootSystemBusError, match="pid1_unit_drift"):
                reference.wait_for_completed_invocation(post, readable, cancelled)
        finally:
            os.close(writable)
            os.close(readable)
    assert connection.close_calls == 1


@pytest.mark.parametrize("failure", (None, "write", "label"))
def test_root_boot_witness_blocks_another_approval_after_any_creation(
    tmp_path, monkeypatch, failure
):
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    approved = "a" * 64
    witness = tmp_path / "v1-activation-spent"
    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)

    def interrupted_write(*_args):
        raise OSError("test interruption after exclusive create")

    def witness_label(descriptor, key):
        assert key == "security.selinux"
        assert os.path.samestat(os.fstat(descriptor), witness.stat())
        if failure == "label":
            return b"system_u:object_r:the_hive_home_broker_runtime_t:s0\0"
        return b"system_u:object_r:the_hive_v1_activation_spent_t:s0\0"

    monkeypatch.setattr(system_bus.os, "getxattr", witness_label)
    try:
        if failure is not None:
            with monkeypatch.context() as patch:
                if failure == "write":
                    patch.setattr(system_bus.os, "write", interrupted_write)
                with pytest.raises(RootSystemBusError) as failed:
                    system_bus._record_installed_v1_boot_witness(
                        directory, boot, approved
                    )
                assert failed.value.code == "control2_boot_witness_unavailable"
            assert witness.read_bytes() == b""
        else:
            system_bus._record_installed_v1_boot_witness(directory, boot, approved)
            assert witness.read_text() == f"{boot} {approved}\n"
        identity = witness.stat()
        assert stat.S_IMODE(identity.st_mode) == 0o400
        with pytest.raises(RootSystemBusError) as repeated:
            system_bus._record_installed_v1_boot_witness(directory, boot, "b" * 64)
        assert repeated.value.code == "control2_boot_activation_already_witnessed"
        assert witness.stat() == identity
    finally:
        os.close(directory)


def test_root_boot_manager_requires_the_pinned_unit_files_before_starting_one_job(
    monkeypatch,
):
    unit = system_bus.OpenAICanaryInstalledUnit(
        "the-hive-v1-openai-relay.service",
        "/usr/lib/systemd/system/the-hive-v1-openai-relay.service",
        (),
    )
    unit_path = dbus.ObjectPath("/org/freedesktop/systemd1/unit/fixture_2eservice")
    jobs = []
    fields = {
        "Id": dbus.String(unit.name),
        "LoadState": dbus.String("loaded"),
        "FragmentPath": dbus.String(unit.fragment),
        "DropInPaths": dbus.Array([], signature="s"),
        "NeedDaemonReload": dbus.Boolean(False),
        "ActiveState": dbus.String("inactive"),
        "SubState": dbus.String("dead"),
        "InvocationID": dbus.ByteArray(b""),
        "Job": dbus.Struct((dbus.UInt32(0), dbus.ObjectPath("/"))),
        "StatusText": dbus.String(""),
    }

    def request(owner, _path, _interface, member, _signature, _reply, args, _deadline):
        assert owner == ":1.9" and args[0] == unit.name
        assert member == "LoadUnit"
        return unit_path

    def submit(name, deadline):
        assert name == unit.name and deadline == PID1_DEADLINE
        jobs.append("StartUnit")
        fields.update(
            ActiveState=dbus.String("active"),
            SubState=dbus.String("running"),
            InvocationID=dbus.ByteArray(INVOCATION),
        )
        return dbus.ObjectPath("/org/freedesktop/systemd1/job/2")

    observer = SimpleNamespace(
        _owner=":1.9",
        _check_owner=lambda _: None,
        _read=request,
        _property=lambda path, interface, name, deadline: fields[name],
    )
    manager = system_bus._Pid1BootManager(observer)
    monkeypatch.setattr(manager, "_submit_start", submit)
    fields["NeedDaemonReload"] = dbus.Boolean(True)
    with pytest.raises(
        system_bus._BootStartNotSubmitted, match="control2_boot_unit_unverified"
    ):
        manager.change_unit(unit, True, PID1_DEADLINE)
    assert not jobs
    fields["NeedDaemonReload"] = dbus.Boolean(False)
    manager.change_unit(unit, True, PID1_DEADLINE)
    assert jobs == ["StartUnit"]
    assert manager.unit_state(unit, PID1_DEADLINE).invocation == INVOCATION.hex()


@pytest.mark.parametrize(
    ("property_name", "drift"),
    [
        (
            "DropInPaths",
            dbus.Array(list(map(dbus.String, reversed(PID1_DROP_INS))), signature="s"),
        ),
        ("NeedDaemonReload", dbus.Boolean(True)),
        ("FragmentPath", dbus.String(PID1_FRAGMENT + ".other")),
        ("InvocationID", dbus.ByteArray(INVOCATION)),
        ("ActiveState", dbus.String("active")),
    ],
)
def test_pid1_unit_reference_rejects_pre_drift_and_releases(
    pid1_reference_inputs, property_name, drift
):
    observer, connection, release = pid1_reference_inputs
    connection.fields["org.freedesktop.systemd1.Unit", property_name] = drift
    with pytest.raises(RootSystemBusError):
        with observer.lease_start_unit(
            PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("invalid unit was yielded")
    assert [call[3] for call in connection.calls].count("UnrefUnit") == 1
    assert connection.close_calls == 1
    assert not connection.reference


@pytest.mark.parametrize(
    ("method", "field", "bad_value"),
    [
        ("RefUnit", "sender", ":1.9"),
        ("RefUnit", "signature", "s"),
        ("RefUnit", "message_type", 3),
        ("UnrefUnit", "signature", "v"),
    ],
)
def test_pid1_unit_reference_rejects_raw_method_reply_drift_before_decode(
    pid1_reference_inputs, method, field, bad_value
):
    observer, connection, release = pid1_reference_inputs
    connection.reply_overrides[method] = {field: bad_value}

    def lease():
        return observer.lease_start_unit(
            PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
        )

    if method == "RefUnit":
        with pytest.raises(RootSystemBusError, match="pid1_reply_invalid"):
            with lease():
                pytest.fail("invalid RefUnit was treated as confirmed")
        assert not any(call[3] == "UnrefUnit" for call in connection.calls)
    else:
        with lease():
            assert connection.reference
    assert not next(
        reply for name, reply in connection.replies if name == method
    ).decoded
    assert connection.close_calls == 1
    assert not connection.reference


def test_pid1_unit_reference_denies_owner_change_after_ref_and_releases(
    pid1_reference_inputs,
):
    observer, connection, release = pid1_reference_inputs

    def change_owner(method, _args):
        if method == "RefUnit":
            connection.owner = dbus.String(":1.9")

    connection.before_call = change_owner
    with pytest.raises(RootSystemBusError, match="pid1_owner_invalid"):
        with observer.lease_start_unit(
            PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("changed owner was accepted")
    assert [call[3] for call in connection.calls].count("UnrefUnit") == 1
    assert connection.close_calls == 1


def test_pid1_unit_reference_rechecks_release_after_start_and_poison_on_drift(
    pid1_reference_inputs,
):
    observer, connection, release = pid1_reference_inputs
    invocation = ("org.freedesktop.systemd1.Unit", "InvocationID")
    reload_needed = ("org.freedesktop.systemd1.Unit", "NeedDaemonReload")

    def change_release_after_proc_check(method, _args):
        if method == "GetUnitByPIDFD":
            connection.fields[reload_needed] = dbus.Boolean(True)

    with observer.lease_start_unit(
        PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
    ) as reference:
        connection.fields[invocation] = dbus.ByteArray(INVOCATION)
        connection.before_call = change_release_after_proc_check
        with pytest.raises(RootSystemBusError, match="pid1_unit_release_drift"):
            reference.read_post_start()
        connection.fields[reload_needed] = dbus.Boolean(False)
        with pytest.raises(RootSystemBusError, match="pid1_reference_inactive"):
            reference.read_post_start()
    assert not observer._process.open_fds
    assert connection.close_calls == 1


@pytest.mark.parametrize("ended", ["expired", "interrupted"])
def test_pid1_unit_reference_cleanup_uses_owned_close_and_preserves_unwind(
    pid1_reference_inputs, monkeypatch, ended
):
    observer, connection, release = pid1_reference_inputs

    def lease():
        return observer.lease_start_unit(
            PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
        )

    if ended == "expired":
        with lease():
            monkeypatch.setattr(system_bus, "monotonic_ns", lambda: PID1_DEADLINE)
        assert not any(call[3] == "UnrefUnit" for call in connection.calls)
    else:
        connection.close_error = OSError("close outcome unknown")
        original = KeyboardInterrupt()
        with pytest.raises(KeyboardInterrupt) as caught:
            with lease():
                raise original
        assert caught.value is original
        assert caught.value.__notes__ == ["PID1 reference connection close failed"]
        assert [call[3] for call in connection.calls].count("UnrefUnit") == 1
    assert connection.close_calls == 1
    assert not connection.reference


@pytest.mark.parametrize(
    "change",
    [
        {"unit_name": r"the-hive-agent@c1,c3.service"},
        {"fragment_path": "/usr/lib/../other.service"},
        {"drop_in_paths": (PID1_DROP_INS[0],) * 2},
        {"release": object()},
    ],
)
def test_pid1_unit_reference_rejects_bad_release_pin_before_any_message(
    pid1_reference_inputs, change
):
    observer, connection, release = pid1_reference_inputs
    pin = replace(_pid1_reference_pin(release), **change)
    with pytest.raises(RootSystemBusError, match="pid1_unit_release_invalid"):
        with observer.lease_start_unit(PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE):
            pytest.fail("malformed release pin entered")
    assert not connection.calls
    assert connection.close_calls == 1


@pytest.fixture
def pid1_unit_pin_files(pid1_reference_inputs, tmp_path, monkeypatch):
    observer, connection, release = pid1_reference_inputs
    contents = (
        b"[Service]\nExecStart=/trusted/agent\n",
        b"# trusted host drop-in\n",
        b"# released drop-in\n",
    )
    paths = (PID1_FRAGMENT, *PID1_DROP_INS)
    for path, content in zip(paths, contents, strict=True):
        target = tmp_path / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        target.chmod(0o644)
    root = os.open(tmp_path, os.O_DIRECTORY | os.O_CLOEXEC)
    native_fstat = os.fstat
    native_openat2 = system_bus._openat2
    native_close = os.close
    acquired = []
    closed = []
    opened = set()
    authority_roots = {root}
    changed = {}

    def root_owned_fixture(fd):
        observed = native_fstat(fd)
        attrs = {
            name: getattr(observed, name)
            for name in (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_nlink",
                "st_uid",
                "st_gid",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
        }
        if fd in authority_roots or fd in opened:
            attrs.update(st_uid=0, st_gid=0)
            attrs.update(changed.get(observed.st_ino, {}))
        return SimpleNamespace(**attrs)

    def track_open(root_fd, path, flags):
        assert root_fd in authority_roots
        fd = native_openat2(root_fd, path, flags)
        acquired.append(fd)
        opened.add(fd)
        return fd

    def track_close(fd):
        assert fd != root, "producer tried to close the caller's root descriptor"
        if fd in opened:
            opened.remove(fd)
            closed.append(fd)
        native_close(fd)

    monkeypatch.setattr(system_bus, "_openat2", track_open)
    monkeypatch.setattr(system_bus.os, "fstat", root_owned_fixture)
    monkeypatch.setattr(system_bus.os, "close", track_close)
    try:
        yield SimpleNamespace(
            observer=observer,
            connection=connection,
            release=release,
            root=root,
            paths=tuple(tmp_path / path.lstrip("/") for path in paths),
            contents=contents,
            acquisitions=acquired,
            authority_roots=authority_roots,
            opened=opened,
            closed=closed,
            changed=changed,
        )
        assert not opened and sorted(acquired) == sorted(closed)
        os.fstat(root)
    finally:
        native_close(root)


def _pid1_unit_provider_profile(files):
    specs = tuple(
        system_bus._Pid1UnitFileSpec(
            path, 0o644, hashlib.sha256(content).hexdigest(), source
        )
        for path, content, source in zip(
            (PID1_FRAGMENT, *PID1_DROP_INS),
            files.contents,
            ("release", "host", "release"),
            strict=True,
        )
    )
    role = next(
        payload for payload in files.release.payloads if payload.role == "systemd_units"
    )
    return system_bus._Pid1UnitFileProfile(
        PID1_AGENT_UNIT, role.sha256, specs[0], specs[1:]
    )


def _qualify_pid1_unit_files(files, profile=None):
    if profile is None:
        profile = _pid1_unit_provider_profile(files)
    return files.observer.qualify_unit_release_pin(
        files.root, files.release, profile, PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
    )


def test_pid1_verified_unit_files_bind_archive_role_and_host_dropin_through_post(
    pid1_unit_pin_files,
):
    files = pid1_unit_pin_files
    pin = _qualify_pid1_unit_files(files)
    assert pin.release is files.release
    assert pin.fragment_path == PID1_FRAGMENT and pin.drop_in_paths == PID1_DROP_INS
    with files.observer.lease_start_unit(
        PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
    ) as reference:
        assert reference.pre_start.prior_invocation_id is None
        files.connection.fields["org.freedesktop.systemd1.Unit", "InvocationID"] = (
            dbus.ByteArray(INVOCATION)
        )
        assert reference.read_post_start().invocation_id == INVOCATION.hex()
    assert files.connection.close_calls == 1
    assert not files.opened


@pytest.mark.parametrize(
    "change", ["archive_sha", "wrong_unit", "mode", "path", "origin"]
)
def test_pid1_unit_pin_producer_rejects_bad_profile_before_open(
    pid1_unit_pin_files, change
):
    files = pid1_unit_pin_files
    profile = _pid1_unit_provider_profile(files)
    bad = {
        "archive_sha": replace(
            profile, systemd_units_archive_sha256=profile.fragment.sha256
        ),
        "wrong_unit": replace(profile, unit_name="not-the-agent.service"),
        "mode": replace(profile, fragment=replace(profile.fragment, mode=0o666)),
        "path": replace(
            profile, fragment=replace(profile.fragment, path="/bad/../unit.service")
        ),
        "origin": replace(profile, fragment=replace(profile.fragment, source="host")),
    }[change]
    with pytest.raises(RootSystemBusError):
        _qualify_pid1_unit_files(files, bad)
    assert not files.acquisitions and not files.connection.calls


@pytest.mark.parametrize(
    "defect",
    ["symlink", "parent_symlink", "hardlink", "mode", "digest", "owner", "fifo"],
)
def test_pid1_unit_pin_producer_rejects_unqualified_file_and_releases_fd(
    pid1_unit_pin_files, defect
):
    files = pid1_unit_pin_files
    path = files.paths[1]
    if defect == "symlink":
        path.unlink()
        path.symlink_to(files.paths[2])
    elif defect == "parent_symlink":
        directory = path.parent
        moved = directory.with_name("moved")
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
    elif defect == "hardlink":
        os.link(path, path.with_suffix(".extra"))
    elif defect == "mode":
        path.chmod(0o600)
    elif defect == "digest":
        path.write_bytes(b"changed")
    elif defect == "owner":
        files.changed[path.stat().st_ino] = {"st_gid": 1}
    else:
        path.unlink()
        os.mkfifo(path, 0o644)
    with pytest.raises(RootSystemBusError):
        _qualify_pid1_unit_files(files)
    assert not files.opened


def _replace_unit_fixture_with_same_bytes(path):
    replacement = path.with_suffix(".replacement")
    replacement.write_bytes(path.read_bytes())
    replacement.chmod(0o644)
    replacement.replace(path)


@pytest.mark.parametrize("stage", ["during_read", "before_ref", "during_post"])
def test_pid1_unit_file_pin_rejects_same_path_and_digest_after_inode_replacement(
    pid1_unit_pin_files,
    monkeypatch,
    stage,
):
    files = pid1_unit_pin_files
    if stage == "during_read":
        native_read = system_bus._read_bounded

        def replace_before_return(fd):
            payload = native_read(fd)
            _replace_unit_fixture_with_same_bytes(files.paths[0])
            return payload

        monkeypatch.setattr(system_bus, "_read_bounded", replace_before_return)
        with pytest.raises(RootSystemBusError):
            _qualify_pid1_unit_files(files)
        return

    pin = _qualify_pid1_unit_files(files)
    if stage == "before_ref":
        _replace_unit_fixture_with_same_bytes(files.paths[1])
    else:

        def change_path(method, _args):
            if method == "GetUnitByPIDFD":
                _replace_unit_fixture_with_same_bytes(files.paths[1])

        files.connection.before_call = change_path
    with pytest.raises(RootSystemBusError):
        with files.observer.lease_start_unit(
            PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
        ) as reference:
            assert stage == "during_post"
            files.connection.fields["org.freedesktop.systemd1.Unit", "InvocationID"] = (
                dbus.ByteArray(INVOCATION)
            )
            reference.read_post_start()
    ref_calls = [call[3] for call in files.connection.calls]
    assert ("RefUnit" in ref_calls) == (stage == "during_post")
    assert ("UnrefUnit" in ref_calls) == (stage == "during_post")
    assert files.connection.close_calls == 1


def test_pid1_unit_pin_rejects_replaced_root_fd_before_reopening_files(
    pid1_unit_pin_files,
    tmp_path,
):
    files = pid1_unit_pin_files
    pin = _qualify_pid1_unit_files(files)
    acquired = tuple(files.acquisitions)
    replacement_root = tmp_path / "replacement-root"
    replacement_root.mkdir(mode=0o700)
    alternate_fd = os.open(replacement_root, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.dup2(alternate_fd, files.root, inheritable=False)
    finally:
        os.close(alternate_fd)
    with pytest.raises(RootSystemBusError, match="pid1_unit_root_drift"):
        with files.observer.lease_start_unit(
            PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("replacement borrowed root descriptor was used")
    assert tuple(files.acquisitions) == acquired
    assert files.connection.close_calls == 1
    assert not any(call[3] == "RefUnit" for call in files.connection.calls)


def test_pid1_unit_pin_rechecks_path_identity_separately_from_read_fd(
    pid1_unit_pin_files,
    monkeypatch,
):
    files = pid1_unit_pin_files
    native_openat2 = system_bus._openat2
    alternate = files.paths[0].with_name("alternate.service")
    alternate.write_bytes(files.contents[0])
    alternate.chmod(0o644)

    def wrong_path_recheck(fd, path, flags):
        if flags & os.O_PATH:
            path = path.rsplit("/", 1)[0] + "/alternate.service"
        return native_openat2(fd, path, flags)

    monkeypatch.setattr(system_bus, "_openat2", wrong_path_recheck)
    with pytest.raises(RootSystemBusError, match="pid1_unit_file_drift"):
        _qualify_pid1_unit_files(files)
    assert len(files.acquisitions) == len(files.closed) == len(files.paths) + 1


def test_pid1_unit_pin_rechecks_earlier_path_after_reading_later_dropin(
    pid1_unit_pin_files,
    monkeypatch,
):
    files = pid1_unit_pin_files
    native_read = system_bus._read_bounded
    reads = []

    def replace_first_after_reading_second(fd):
        payload = native_read(fd)
        reads.append(fd)
        if len(reads) == 2:
            _replace_unit_fixture_with_same_bytes(files.paths[0])
        return payload

    monkeypatch.setattr(system_bus, "_read_bounded", replace_first_after_reading_second)
    with pytest.raises(RootSystemBusError, match="pid1_unit_file_drift"):
        _qualify_pid1_unit_files(files)
    assert len(reads) == len(files.paths)
    assert not files.opened


def test_pid1_unit_pin_rejects_runner_generation_drift(pid1_unit_pin_files):
    files = pid1_unit_pin_files
    pin = _qualify_pid1_unit_files(files)
    host = files.observer._host
    host.mark_participant_lost(
        RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, GENERATION)
    )
    with pytest.raises(RootSystemBusError, match="pid1_runner_binding_invalid"):
        with files.observer.lease_start_unit(
            PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("stale runner units were accepted")
    assert not files.connection.calls
    assert files.connection.close_calls == 1


def test_pid1_unit_pin_file_closes_owned_fd_on_read_interruption(
    pid1_unit_pin_files,
    monkeypatch,
):
    files = pid1_unit_pin_files
    original = KeyboardInterrupt()

    def interrupt(_fd):
        raise original

    monkeypatch.setattr(system_bus, "_read_bounded", interrupt)
    with pytest.raises(KeyboardInterrupt) as caught:
        _qualify_pid1_unit_files(files)
    assert caught.value is original
    assert len(files.acquisitions) == len(files.closed) == 1


def test_pid1_native_reference_refuses_metadata_only_fixture_pin(
    pid1_reference_inputs,
    monkeypatch,
):
    fake_observer, connection, release = pid1_reference_inputs
    observer = system_bus._Pid1StartObserver(
        connection, PID1_OWNER, fake_observer._host, fake_observer._runner_units
    )
    monkeypatch.setattr(observer, "_require_observation_thread", lambda: None)
    with pytest.raises(RootSystemBusError, match="pid1_unit_file_pin_invalid"):
        with observer.lease_start_unit(
            PID1_AGENT_MCS, _pid1_reference_pin(release), deadline_ns=PID1_DEADLINE
        ):
            pytest.fail(
                "native observer treated fixture metadata as a verified file pin"
            )
    assert not any(call[3] == "RefUnit" for call in connection.calls)
    assert connection.close_calls == 1


@pytest.mark.parametrize("kind", ["clone", "constructed", "tampered"])
def test_pid1_unit_pin_rejects_replaced_or_constructed_capability(
    pid1_unit_pin_files, kind
):
    files = pid1_unit_pin_files
    pin = _qualify_pid1_unit_files(files)
    if kind == "clone":
        probe = replace(pin)
    elif kind == "constructed":
        probe = system_bus._Pid1QualifiedUnitReleasePin(
            pin.release, pin.unit_name, pin.fragment_path, pin.drop_in_paths
        )
    else:
        probe = pin
        object.__setattr__(probe, "fragment_path", pin.fragment_path + ".other")
    with pytest.raises(RootSystemBusError, match="pid1_unit_file_pin_invalid"):
        with files.observer.lease_start_unit(
            PID1_AGENT_MCS, probe, deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("an unissued or altered pin authorized RefUnit")
    assert not files.connection.calls
    assert files.connection.close_calls == 1


_PID1_UNIT_TEST_BOOT = "32c0a266-12a6-42c6-a2de-6c8c373502d2"


def _pid1_unit_view_fixture(files, *, change=None):
    profile = _pid1_unit_provider_profile(files)
    values = {
        "boot_id": _PID1_UNIT_TEST_BOOT,
        "release": files.release,
        "runner_units": files.observer._runner_units,
        "profile": profile,
        "file_identities": tuple(
            (state.st_dev, state.st_ino)
            for state in (path.stat() for path in files.paths)
        ),
    }
    values.update(change or {})
    return system_bus._Pid1UnitViewAttestation(**values), profile


def _pid1_observer_for_view(files, *, view, native=False):
    return system_bus._Pid1StartObserver(
        files.connection,
        PID1_OWNER,
        files.observer._host,
        files.observer._runner_units,
        process=None if native else files.observer._process,
        pid1_unit_view=view,
    )


def test_pid1_native_unit_pin_denies_borrowed_staging_root_even_with_view(
    pid1_unit_pin_files,
    monkeypatch,
):
    files = pid1_unit_pin_files
    view, profile = _pid1_unit_view_fixture(files)
    observer = _pid1_observer_for_view(files, view=view, native=True)
    monkeypatch.setattr(observer, "_require_observation_thread", lambda: None)
    with pytest.raises(RootSystemBusError, match="pid1_unit_root_invalid"):
        observer.qualify_unit_release_pin(
            files.root,
            files.release,
            profile,
            PID1_AGENT_MCS,
            deadline_ns=PID1_DEADLINE,
        )
    assert not files.acquisitions


@pytest.mark.parametrize(
    "defect", ["missing", "inode", "boot", "profile", "generation", "release"]
)
def test_pid1_unit_pin_requires_independent_matching_view(
    pid1_unit_pin_files,
    monkeypatch,
    defect,
):
    files = pid1_unit_pin_files
    view, profile = _pid1_unit_view_fixture(files)
    native = defect == "missing"
    root = None if native else files.root
    if defect == "missing":
        view = None
    elif defect == "inode":
        dev, ino = view.file_identities[0]
        view = replace(
            view, file_identities=((dev, ino + 1), *view.file_identities[1:])
        )
    elif defect == "boot":
        view = replace(view, boot_id="12c0a266-12a6-42c6-a2de-6c8c373502d2")
    elif defect == "profile":
        view = replace(view, profile=replace(profile, drop_ins=profile.drop_ins[::-1]))
    elif defect == "generation":
        view = replace(
            view,
            runner_units=RootHostParticipantBinding(
                RootHostParticipant.RUNNER_UNITS, GENERATION + 1
            ),
        )
    else:
        view = replace(view, release=replace(files.release, payload_version="other"))
    observer = _pid1_observer_for_view(files, view=view, native=native)
    monkeypatch.setattr(observer, "_require_observation_thread", lambda: None)
    monkeypatch.setattr(
        system_bus,
        "_read_pid1_unit_boot_id",
        lambda _fd: _PID1_UNIT_TEST_BOOT,
        raising=False,
    )

    with pytest.raises(RootSystemBusError, match="pid1_unit_view"):
        observer.qualify_unit_release_pin(
            root, files.release, profile, PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )
    assert not files.opened


@pytest.mark.parametrize("stage", ["before_ref", "pre_dispatch", "post", "verified"])
def test_pid1_unit_pin_requalifies_boot_on_reference_and_post(
    pid1_unit_pin_files,
    monkeypatch,
    stage,
):
    files = pid1_unit_pin_files
    view, profile = _pid1_unit_view_fixture(files)
    observer = _pid1_observer_for_view(files, view=view)
    boot = [_PID1_UNIT_TEST_BOOT]
    monkeypatch.setattr(
        system_bus, "_read_pid1_unit_boot_id", lambda _fd: boot[0], raising=False
    )
    pin = observer.qualify_unit_release_pin(
        files.root, files.release, profile, PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
    )

    def changed_boot():
        boot[0] = "12c0a266-12a6-42c6-a2de-6c8c373502d2"

    if stage == "before_ref":
        changed_boot()
        with pytest.raises(RootSystemBusError, match="pid1_unit_view_boot"):
            with observer.lease_start_unit(
                PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
            ):
                pytest.fail("reference accepted an older boot")
        assert not any(call[3] == "RefUnit" for call in files.connection.calls)
    else:
        with observer.lease_start_unit(
            PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
        ) as reference:
            if stage == "pre_dispatch":
                changed_boot()
                with pytest.raises(RootSystemBusError, match="pid1_unit_view_boot"):
                    reference.require_pre_start_current()
                with pytest.raises(RootSystemBusError, match="pid1_reference_inactive"):
                    reference.read_post_start()
            else:
                reference.require_pre_start_current()
                files.connection.fields[
                    "org.freedesktop.systemd1.Unit", "InvocationID"
                ] = dbus.ByteArray(INVOCATION)
            if stage == "post":
                changed_boot()
                with pytest.raises(RootSystemBusError, match="pid1_unit_view_boot"):
                    reference.read_post_start()
            elif stage == "verified":
                assert reference.read_post_start().invocation_id == INVOCATION.hex()
        assert [call[3] for call in files.connection.calls].count("UnrefUnit") == 1
    assert files.connection.close_calls == 1


def test_pid1_native_unit_pin_opens_fixed_root_and_closes_its_own_fd(
    pid1_unit_pin_files,
    tmp_path,
    monkeypatch,
):
    files = pid1_unit_pin_files
    boot_path = tmp_path / "proc/sys/kernel/random/boot_id"
    boot_path.parent.mkdir(parents=True)
    boot_path.write_text(_PID1_UNIT_TEST_BOOT + "\n", encoding="ascii")
    view, profile = _pid1_unit_view_fixture(files)
    observer = _pid1_observer_for_view(files, view=view, native=True)
    monkeypatch.setattr(observer, "_require_observation_thread", lambda: None)
    native_open = os.open
    fixed_root_acquired = []

    def fixture_system_root(path, flags, *args, **kwargs):
        if path != "/":
            return native_open(path, flags, *args, **kwargs)
        assert flags == os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        fd = os.dup(files.root)
        files.authority_roots.add(fd)
        fixed_root_acquired.append(fd)
        return fd

    monkeypatch.setattr(system_bus.os, "open", fixture_system_root)
    assert (
        observer.qualify_unit_release_pin(
            None, files.release, profile, PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        ).release
        is files.release
    )
    (owned_root,) = fixed_root_acquired
    with pytest.raises(OSError):
        os.fstat(owned_root)
    os.fstat(files.root)


def test_pid1_unit_pin_cannot_cross_into_another_observers_fixture_path(
    pid1_unit_pin_files,
):
    files = pid1_unit_pin_files
    pin = _qualify_pid1_unit_files(files)
    other_observer = _pid1_observer_for_view(files, view=None)
    with pytest.raises(RootSystemBusError, match="pid1_unit_file_pin_invalid"):
        with other_observer.lease_start_unit(
            PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
        ):
            pytest.fail("another observer treated an issued pin as fixture metadata")
    assert not files.connection.calls


def test_pid1_poststart_binds_running_main_pid_to_unit_credentials_and_monotonic_start(
    pid1_start_observer_inputs,
):
    connection, _, _, process = pid1_start_observer_inputs

    observed = _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
        PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
    )

    assert observed.unit_name == PID1_AGENT_UNIT
    assert observed.invocation_id == INVOCATION.hex()
    assert observed.unit_generation == GENERATION
    assert observed.started_at_ns == 9_000_000
    assert (observed.main_process.pid, observed.main_process.start_time) == (
        PID1_AGENT_PID,
        444,
    )
    assert (observed.agent_uid, observed.agent_gid) == (62009, 62010)
    assert (observed.cgroup_dev, observed.cgroup_ino) == (9, 10)
    assert process.pids == [PID1_AGENT_PID]
    assert process.calls.count("read_pid1_start_proc") == 2
    assert [call[3] for call in connection.calls].count("GetUnitByPIDFD") == 2
    assert process.closed == [15, 14, 13, 12, 11, 10]
    assert not process.open_fds


@pytest.mark.parametrize(
    "mutation",
    [
        "unloaded",
        "invalid_load_state",
        "active",
        "other_unit",
        "other_path",
        "zero_invocation",
        "wrong_signature",
        "owner",
        "pid",
        "uid",
        "pid_type",
        "uid_type",
        "owner_changed",
        "snapshot_changed",
    ],
)
def test_pid1_prestart_rejects_unqualified_unit_or_owner(
    pid1_start_observer_inputs, mutation
):
    connection, _, _, process = pid1_start_observer_inputs
    fields = connection.fields
    unit_interface = "org.freedesktop.systemd1.Unit"
    if mutation == "active":
        fields[(unit_interface, "ActiveState")] = dbus.String("activating")
    elif mutation == "invalid_load_state":
        fields[(unit_interface, "LoadState")] = dbus.String("not-found")
    elif mutation == "other_unit":
        fields[(unit_interface, "Id")] = dbus.String("other.service")
    elif mutation == "other_path":
        connection.path = dbus.ObjectPath("/other/namespace/unit")
    elif mutation == "zero_invocation":
        fields[(unit_interface, "InvocationID")] = dbus.ByteArray(b"\0" * 16)
    elif mutation == "wrong_signature":
        fields[(unit_interface, "InvocationID")] = dbus.Array([], signature="u")
    elif mutation == "owner":
        connection.owner = dbus.String(":1.3")
    elif mutation == "pid":
        connection.owner_pid = dbus.UInt32(2)
    elif mutation == "uid":
        connection.owner_uid = dbus.UInt32(1000)
    elif mutation == "pid_type":
        connection.owner_pid = dbus.Int32(1)
    elif mutation == "uid_type":
        connection.owner_uid = dbus.Int32(0)
    else:

        def mutate(method, args):
            if mutation == "unloaded" and method == "GetUnit":
                raise dbus.DBusException("NoSuchUnit")
            if (
                mutation == "owner_changed"
                and method == "GetNameOwner"
                and len(connection.calls) > 1
            ):
                connection.owner = dbus.String(":1.3")
            if (
                mutation == "snapshot_changed"
                and args == (unit_interface, "InvocationID")
                and any(call[5] == args for call in connection.calls[:-1])
            ):
                fields[(unit_interface, "InvocationID")] = dbus.ByteArray(b"\x22" * 16)

        connection.before_call = mutate

    with pytest.raises(RootSystemBusError):
        _pid1_start_observer(pid1_start_observer_inputs).read_pre_start(
            PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )
    assert not process.calls
    assert {call[3] for call in connection.calls} <= {
        "GetNameOwner",
        "GetConnectionUnixProcessID",
        "GetConnectionUnixUser",
        "GetUnit",
        "Get",
    }


@pytest.mark.parametrize(
    "invalid",
    [
        "mcs",
        "deadline",
        "unreconciled",
        "other_participant",
        "stale_binding",
        "naked_generation",
    ],
)
def test_pid1_start_checks_scope_before_reading(pid1_start_observer_inputs, invalid):
    connection, host, binding, process = pid1_start_observer_inputs
    mcs = "c2,c1" if invalid == "mcs" else PID1_AGENT_MCS
    deadline = PID1_OBSERVED_AT if invalid == "deadline" else PID1_DEADLINE
    if invalid == "unreconciled":
        host = FleetRootRuntimeHost()
    elif invalid == "other_participant":
        binding = replace(binding, participant=RootHostParticipant.SYSTEM_BUS_ADMISSION)
    elif invalid == "stale_binding":
        binding = replace(binding, generation=GENERATION + 1)
    elif invalid == "naked_generation":
        binding = GENERATION

    with pytest.raises(RootSystemBusError):
        _pid1_start_observer((connection, host, binding, process)).read_post_start(
            mcs, deadline_ns=deadline
        )
    assert not connection.calls
    assert not process.calls


@pytest.mark.parametrize(
    ("name", "bad_value"),
    [
        ("MainPID", dbus.UInt32(0)),
        ("MainPID", dbus.UInt64(PID1_AGENT_PID)),
        ("ControlGroup", dbus.String("/")),
        ("ExecMainStartTimestampMonotonic", dbus.UInt32(9_000)),
        ("ExecMainStartTimestampMonotonic", dbus.UInt64(2**63 - 1)),
        ("ExecMainStartTimestampMonotonic", dbus.UInt64(0)),
    ],
)
def test_pid1_poststart_validates_exact_service_property_types(
    pid1_start_observer_inputs,
    name,
    bad_value,
):
    connection, _, _, process = pid1_start_observer_inputs
    connection.fields[("org.freedesktop.systemd1.Service", name)] = bad_value
    with pytest.raises(RootSystemBusError):
        _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
            PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )
    assert not process.calls


@pytest.mark.parametrize(
    "mutation",
    [
        "pidfd_path",
        "pidfd_name",
        "pidfd_invocation",
        "pid_exited",
        "main_pid",
        "started_at",
        "invocation",
        "proc_ticks",
        "uid",
        "gid",
        "proc_group",
        "cgroup",
        "host_lost",
        "future_start",
        "fd_alias",
    ],
)
def test_pid1_poststart_rejects_drift_and_closes_all_acquired_fds_once(
    pid1_start_observer_inputs,
    mutation,
    monkeypatch,
):
    connection, host, binding, process = pid1_start_observer_inputs
    service_interface = "org.freedesktop.systemd1.Service"
    unit_interface = "org.freedesktop.systemd1.Unit"
    if mutation == "pidfd_path":
        connection.pidfd_unit = (
            dbus.ObjectPath(PID1_AGENT_PATH + "_other"),
            *connection.pidfd_unit[1:],
        )
    elif mutation == "pidfd_name":
        connection.pidfd_unit = (
            connection.path,
            dbus.String("other.service"),
            connection.pidfd_unit[2],
        )
    elif mutation == "pidfd_invocation":
        connection.pidfd_unit = (
            *connection.pidfd_unit[:2],
            dbus.ByteArray(b"\x22" * 16),
        )
    elif mutation == "pid_exited":
        process.alive[2] = False
    elif mutation == "cgroup":
        process.stats[1] = (9, 11)
    elif mutation == "future_start":
        connection.fields[(service_interface, "ExecMainStartTimestampMonotonic")] = (
            dbus.UInt64(11_000)
        )
    elif mutation == "fd_alias":
        monkeypatch.setattr(process, "open_cgroup_root", lambda: 10)
    elif mutation in {"proc_ticks", "uid", "gid", "proc_group"}:
        process.process_fields[1] = {
            "proc_ticks": (445, 62009, 62010, PID1_AGENT_GROUP),
            "uid": (444, 62011, 62010, PID1_AGENT_GROUP),
            "gid": (444, 62009, 62011, PID1_AGENT_GROUP),
            "proc_group": (444, 62009, 62010, PID1_AGENT_GROUP + "-other"),
        }[mutation]
    else:

        def mutate(method, _args):
            if method == "GetUnitByPIDFD":
                if mutation == "host_lost":
                    if host.snapshot().reconciled:
                        host.mark_participant_lost(binding)
                else:
                    key, value = {
                        "main_pid": (
                            (service_interface, "MainPID"),
                            dbus.UInt32(PID1_AGENT_PID + 1),
                        ),
                        "started_at": (
                            (service_interface, "ExecMainStartTimestampMonotonic"),
                            dbus.UInt64(9_001),
                        ),
                        "invocation": (
                            (unit_interface, "InvocationID"),
                            dbus.ByteArray(b"\x22" * 16),
                        ),
                    }[mutation]
                    connection.fields[key] = value

        connection.before_call = mutate

    with pytest.raises(RootSystemBusError):
        _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
            PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )
    assert not process.open_fds
    assert sorted(process.closed) == list(range(10, process._next_fd))


def test_pid1_poststart_unwind_preserves_interruption_when_closes_fail(
    pid1_start_observer_inputs,
):
    _, _, _, process = pid1_start_observer_inputs
    interruption = KeyboardInterrupt()
    process.process_read_error = interruption
    process.close_error = OSError("close reporting failure")
    with pytest.raises(KeyboardInterrupt) as caught:
        _pid1_start_observer(pid1_start_observer_inputs).read_post_start(
            PID1_AGENT_MCS, deadline_ns=PID1_DEADLINE
        )
    assert caught.value is interruption
    assert process.closed == [13, 12, 11, 10]
    assert not process.open_fds


def test_pid1_start_proc_reads_effective_ids_and_start_ticks_from_pinned_directory(
    tmp_path,
):
    fields = [b"S"] + [b"1"] * 18 + [b"444"]
    (tmp_path / "stat").write_bytes(b"62000 (name with ) spaces) " + b" ".join(fields))
    (tmp_path / "status").write_bytes(
        b"Uid:\t62001\t62009\t62002\t62003\nGid:\t62004\t62010\t62005\t62006\n"
    )
    (tmp_path / "cgroup").write_bytes(f"0::{PID1_AGENT_GROUP}\n".encode())
    fd = os.open(tmp_path, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        observed = system_bus._LinuxProcessOperations().read_pid1_start_proc(fd)
    finally:
        os.close(fd)

    assert observed == system_bus._Pid1StartProcObservation(
        444, 62009, 62010, PID1_AGENT_GROUP
    )


@pytest.mark.parametrize(
    "credentials",
    (
        {},
        {"ProcessID": True},
        {"ProcessID": dbus.UInt32(0)},
        {
            "ProcessID": dbus.UInt32(1),
            "UnixUserID": dbus.UInt32(1),
            "UnixGroupIDs": dbus.Array([], signature="u"),
            "LinuxSecurityLabel": dbus.Array([], signature="y"),
        },
        raw_credentials(groups=(1000, 1000)),
    ),
)
def test_invalid_bus_credentials_block_before_pidfd(credentials: object) -> None:
    operations = ScriptedOperations()
    assert_code(
        "credentials_invalid",
        lambda: _attest_peer(
            ":1.22", lambda _sender: credentials, operations, release_spec()
        ),
    )
    assert operations.calls == []
    assert operations.open_fds == set()


def test_proc_stat_and_cgroup_parsers_are_unambiguous() -> None:
    fields = [b"S"] + [b"1"] * 18 + [b"444"]
    assert _parse_stat(b"123 (name with ) spaces) " + b" ".join(fields)) == 444
    assert _parse_cgroup(b"0::/user.slice/example.scope\n") == (
        "/user.slice/example.scope"
    )
    for malformed in (
        b"123 no-parentheses",
        b"123 (name) S 1",
    ):
        assert_code("proc_binding_invalid", lambda value=malformed: _parse_stat(value))
    for malformed in (
        b"",
        b"1:name:/legacy\n",
        b"0::/one\n0::/two\n",
        b"0::/../escape\n",
    ):
        assert_code(
            "cgroup_binding_invalid",
            lambda value=malformed: _parse_cgroup(value),
        )


def test_openat2_rejects_symlink_and_non_directory(tmp_path: Path) -> None:
    directory = tmp_path / "directory"
    directory.mkdir()
    (tmp_path / "link").symlink_to(directory, target_is_directory=True)
    (tmp_path / "file").write_bytes(b"x")
    root = os.open(tmp_path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        assert_code(
            "path_binding_invalid",
            lambda: _openat2(
                root,
                "link",
                os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC,
            ),
        )
        assert_code(
            "path_binding_invalid",
            lambda: _openat2(
                root,
                "file",
                os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC,
            ),
        )
    finally:
        os.close(root)


def test_openat2_opens_directory_with_native_syscall(tmp_path: Path) -> None:
    directory = tmp_path / "directory"
    directory.mkdir()
    root = os.open(tmp_path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        child = _openat2(root, "directory", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            assert os.fstat(child).st_ino == directory.stat().st_ino
        finally:
            os.close(child)
    finally:
        os.close(root)


def test_openat2_rejects_unsupported_syscall_architecture(monkeypatch) -> None:
    monkeypatch.setattr(system_bus, "_OPENAT2_SYSCALL", None)
    assert_code("path_binding_invalid", lambda: _openat2(0, "directory", os.O_PATH))


def test_host_coordination_failure_and_success_ownership(
    private_bus: PrivateBus,
) -> None:
    operations = ScriptedOperations()

    service = HomeBrokerControlService(
        FleetRootRuntimeHost(),
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        assert_code("host_unavailable", lambda: service._handle_start(":1.1"))
        assert operations.calls == []
    finally:
        service.close()

    host = reconciled_host()
    service = HomeBrokerControlService(
        host,
        GENERATION + 1,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        assert_code("host_unavailable", lambda: service._handle_start(":1.1"))
        assert operations.calls == []
    finally:
        service.close()

    host = reconciled_host()
    r2a_operations = R2AOperations()
    consumer = TrustedPrincipalGrantConsumer(
        trusted_context(),
        RecordingResolver(),
        RecordingProjectionProvider(),
        broker_system.BrokerSystemBoundary(r2a_operations),
        private_bus_address=private_bus.address,
        _operations=reattest_operations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        consumer,
        private_bus_address=private_bus.address,
        _operations=ScriptedOperations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        service._handle_start(":1.1")
        active = consumer._active_start
        assert active is not None
        assert host.snapshot().active_principals_or_agents == 1
        service.close()
        assert r2a_operations.closed == [101, 102]
        assert host.snapshot().active_principals_or_agents == 0
    finally:
        service.close()


def test_admission_stop_preserves_snapshot_and_window(
    private_bus: PrivateBus,
) -> None:
    helpers = __import__("test_fleet_root_runtime_host", fromlist=["source_snapshot"])
    host = reconciled_host()
    admission = host.stop_admission()
    window = host.open_quiescence_window(admission, helpers.source_snapshot())
    before = host.snapshot()
    operations = ScriptedOperations()
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        assert_code("admission_stopped", lambda: service._handle_start(":1.1"))
        assert host.snapshot() == before
        evidence = host.probe_quiescence(window)
        assert evidence.runtime_broker_epoch == before.runtime_broker_epoch
        assert operations.calls == []
    finally:
        service.close()


@pytest.mark.parametrize("failure", ("attestation",))
def test_local_failure_ends_ownership_once(
    private_bus: PrivateBus, failure: str
) -> None:
    host = reconciled_host()
    before = host.snapshot()
    operations = ScriptedOperations()
    if failure == "attestation":
        operations.enforcing = False

    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        assert_code("selinux_not_enforcing", lambda: service._handle_start(":1.1"))
        after = host.snapshot()
        assert after.active_principals_or_agents == 0
        assert after.active_leases_or_reservations == 0
        assert after.pending_registry_or_broker_transactions == 0
        assert after.pending_recoveries == 0
        assert after.runtime_broker_epoch == before.runtime_broker_epoch + 2
    finally:
        service.close()


def test_close_marks_system_bus_participant_lost_and_stale_calls_block(
    private_bus: PrivateBus,
) -> None:
    host = reconciled_host()
    operations = ScriptedOperations()
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=operations,
        _credential_reader=lambda _sender: raw_credentials(),
    )
    service.close()
    assert host.snapshot().reconciled is False
    assert_code("service_stale", lambda: service._handle_start(":1.1"))
    assert operations.calls == []


def test_external_name_loss_marks_participant_lost_and_close_cleans(
    private_bus: PrivateBus,
) -> None:
    host = reconciled_host()
    GLib.MainLoop()
    gc.collect()
    before = len(os.listdir("/proc/self/fd"))
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        _consumer_for(private_bus),
        private_bus_address=private_bus.address,
        _operations=ScriptedOperations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    service._name_owner_changed(BUS_NAME, service._bus.get_unique_name(), "")
    assert host.snapshot().reconciled is False
    assert_code("service_stale", lambda: service._handle_start(":1.1"))
    service.close()
    assert len(os.listdir("/proc/self/fd")) == before


def test_successful_nonprincipal_activity_invalidates_existing_window() -> None:
    helpers = __import__("test_fleet_root_runtime_host", fromlist=["source_snapshot"])
    host = reconciled_host()
    admission = host.stop_admission()
    window = host.open_quiescence_window(admission, helpers.source_snapshot())
    ownership = host.begin_recovery()
    with pytest.raises(FleetRootRuntimeHostError) as caught:
        host.probe_quiescence(window)
    assert caught.value.code == "quiescence_epoch_drift"
    host.end_recovery(ownership)


def test_handoff_is_nontransferable_and_forge_never_reaches_consumer(
    private_bus: PrivateBus, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = reconciled_host()
    r2a_operations = R2AOperations()
    consumer = TrustedPrincipalGrantConsumer(
        trusted_context(),
        RecordingResolver(),
        RecordingProjectionProvider(),
        broker_system.BrokerSystemBoundary(r2a_operations),
        private_bus_address=private_bus.address,
        _operations=reattest_operations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    original_handoff = HomeBrokerControlService._handoff

    def capture_handoff(
        service: HomeBrokerControlService,
        attestation: RootSystemBusPeerAttestation,
        ownership: RootRuntimeActivityOwnership,
        issued: object,
    ) -> None:
        original_handoff(service, attestation, ownership, issued)

    monkeypatch.setattr(HomeBrokerControlService, "_handoff", capture_handoff)
    service = HomeBrokerControlService(
        host,
        GENERATION,
        release_spec(),
        consumer,
        private_bus_address=private_bus.address,
        _operations=ScriptedOperations(),
        _credential_reader=lambda _sender: raw_credentials(),
    )
    try:
        ownership = host.begin_principal_or_agent()
        evidence = _attest_peer(
            ":1.1",
            service._credential_reader,
            service._operations,
            service._release,
        )
        attestation, issued = service._issue_handoff(":1.1", evidence, ownership)
        assert repr(attestation) == "<RootSystemBusPeerAttestation redacted>"
        assert str(attestation) == repr(attestation)
        for operation in (
            lambda: RootSystemBusPeerAttestation(),
            lambda: copy.copy(attestation),
            lambda: copy.deepcopy(attestation),
            lambda: pickle.dumps(attestation),
            lambda: dataclasses.replace(attestation),
        ):
            with pytest.raises(TypeError):
                operation()

        forged = object.__new__(RootSystemBusPeerAttestation)
        for field in dataclasses.fields(attestation):
            object.__setattr__(forged, field.name, getattr(attestation, field.name))

        forged_carrier = object.__new__(_IssuedAttestation)
        for field in dataclasses.fields(issued):
            object.__setattr__(forged_carrier, field.name, getattr(issued, field.name))
        with pytest.raises(RootSystemBusError) as caught:
            service._handoff(forged, ownership, forged_carrier)
        assert caught.value.code == "handoff_invalid"
        assert r2a_operations.calls == []

        with pytest.raises(TypeError):
            _IssuedAttestation(attestation)
        forged_record = object.__new__(_IssuedAttestation)
        for field in dataclasses.fields(issued):
            object.__setattr__(forged_record, field.name, getattr(issued, field.name))
        with service._issuance_lock:
            service._issued = issued
        with pytest.raises(RootSystemBusError) as caught:
            service._handoff(attestation, ownership, forged_record)
        assert caught.value.code == "handoff_invalid"
        assert r2a_operations.calls == []

        for operation in (
            lambda: copy.copy(issued),
            lambda: copy.deepcopy(issued),
            lambda: pickle.dumps(issued),
            lambda: dataclasses.replace(issued),
        ):
            with pytest.raises(TypeError):
                operation()

        with service._issuance_lock:
            service._issued = issued
        service._handoff(attestation, ownership, issued)
        calls_after_legal_handoff = list(r2a_operations.calls)
        with pytest.raises(RootSystemBusError) as caught:
            service._handoff(attestation, ownership, issued)
        assert caught.value.code == "handoff_invalid"
        assert r2a_operations.calls == calls_after_legal_handoff
        with service._issuance_lock:
            service._issued = issued
        with pytest.raises(RootSystemBusError) as caught:
            service._handoff(forged, ownership, issued)
        assert caught.value.code == "handoff_invalid"
        other_ownership = host.begin_principal_or_agent()
        try:
            with service._issuance_lock:
                service._issued = issued
            with pytest.raises(RootSystemBusError) as caught:
                service._handoff(attestation, other_ownership, issued)
            assert caught.value.code == "handoff_invalid"
        finally:
            host.end_principal_or_agent(other_ownership)
    finally:
        service.close()


def test_real_pidfd_proc_cgroup_systemd_selinux_negative_has_no_fd_leak() -> None:
    child = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)"],
        stdin=subprocess.PIPE,
    )
    try:
        groups = tuple(sorted(set(os.getgroups() + [os.getegid()])))
        label = Path(f"/proc/{child.pid}/attr/current").read_bytes().rstrip(b"\0\n")
        credentials = raw_credentials(
            pid=child.pid, uid=os.getuid(), groups=groups, label=label
        )
        system_bus = dbus.SystemBus(private=True)
        operations = _LinuxPeerOperations(system_bus)
        before = len(os.listdir("/proc/self/fd"))
        with pytest.raises(RootSystemBusError) as caught:
            _attest_peer(
                ":1.1",
                lambda _sender: credentials,
                operations,
                release_spec(),
            )
        assert caught.value.code in {
            "unit_binding_invalid",
            "selinux_gateway_invalid",
        }
        after = len(os.listdir("/proc/self/fd"))
        assert after == before
        system_bus.close()
    finally:
        assert child.stdin is not None
        child.stdin.write(b"x")
        child.stdin.close()
        child.wait(timeout=5)


def test_consumer_issues_ledger_owned_start_composition_without_runtime_effect(
    runner_authority,
) -> None:
    _host, consumer, service, trusted = runner_authority
    context, registry, broker, store, exchange = composition_inputs(consumer, service)
    operations = RecordingRunnerOperations()

    composition = consumer.issue_root_owned_dynamic_teamlead_start_composition(
        context,
        registry,
        broker,
        operations,
    )
    record = consumer._runner_records[id(composition.executor._permit)]

    assert composition.request is context.request
    assert composition.registry_operations is registry
    assert composition.broker_operations is broker
    assert composition.executor is record.executor
    assert composition.evidence is record.evidence
    assert composition.context_identity is context
    assert composition.snapshot_identity is trusted.snapshot
    assert composition.release_identity is service._release
    assert record.composition is composition
    assert composition.executor.binding_evidence is composition.evidence
    assert store.load_calls == 0
    assert store.commit_calls == 0
    assert exchange.exchange_calls == 0
    assert operations.calls == []


def test_root_control_composes_issued_start_and_calls_builder_then_start_once(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    consumer_operations = reattest_operations()
    consumer_operations.alive *= 2
    consumer_operations.proc *= 2
    consumer_operations.stats *= 2
    consumer_operations.units *= 2
    _host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus, operations=consumer_operations)
    )
    service._handle_start(":1.1")
    context, registry, broker, store, exchange = composition_inputs(consumer, service)
    runner_operations = RecordingRunnerOperations()
    issued: list[object] = []
    built: list[object] = []
    started: list[object] = []
    real_builder = system_bus.build_root_owned_dynamic_teamlead_start_port

    def record_builder(composition: object) -> object:
        issued.append(composition)
        port = real_builder(composition)
        built.append(port)
        return port

    def record_start(port: object) -> dict[str, int | str]:
        started.append(port)
        return {
            "schema_version": 1,
            "status": "started",
            "raw_output": "not_returned",
        }

    monkeypatch.setattr(
        system_bus,
        "build_root_owned_dynamic_teamlead_start_port",
        record_builder,
    )
    monkeypatch.setattr(system_bus, "dynamic_teamlead_start", record_start)
    control = _RootDynamicTeamleadStartControl(
        consumer,
        context,
        registry,
        broker,
        runner_operations,
    )

    try:
        assert control.start_dynamic_teamlead() == {
            "schema_version": 1,
            "status": "started",
            "raw_output": "not_returned",
        }
        assert len(issued) == len(built) == len(started) == 1
        assert started[0] is built[0]
        assert (
            issued[0]
            is consumer._runner_records[id(issued[0].executor._permit)].composition
        )
        assert store.load_calls == 0
        assert store.commit_calls == 0
        assert exchange.exchange_calls == 0
        assert runner_operations.calls == []
        assert all(
            getattr(control, field) is None
            for field in (
                "_consumer",
                "_context",
                "_registry_operations",
                "_broker_operations",
                "_operations",
            )
        )
    finally:
        service.close()


def test_root_control_rejects_transfer_before_and_after_original_burn(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    consumer_operations = reattest_operations()
    consumer_operations.alive *= 2
    consumer_operations.proc *= 2
    consumer_operations.stats *= 2
    consumer_operations.units *= 2
    _host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus, operations=consumer_operations)
    )
    service._handle_start(":1.1")
    context, registry, broker, _store, _exchange = composition_inputs(consumer, service)
    runner_operations = RecordingRunnerOperations()
    control = _RootDynamicTeamleadStartControl(
        consumer,
        context,
        registry,
        broker,
        runner_operations,
    )
    transfers = (
        copy.copy,
        copy.deepcopy,
        pickle.dumps,
        lambda value: value.__reduce_ex__(4),
    )
    expected_started = {
        "schema_version": 1,
        "status": "started",
        "raw_output": "not_returned",
    }
    expected_unavailable = {
        "schema_version": 1,
        "status": "unavailable",
        "reason": "dynamic_teamlead_runtime_unavailable",
        "raw_output": "not_returned",
    }
    monkeypatch.setattr(
        system_bus,
        "dynamic_teamlead_start",
        lambda _port: expected_started,
    )

    try:
        for transfer in transfers:
            with pytest.raises(TypeError):
                transfer(control)
        assert repr(control) == "<_RootDynamicTeamleadStartControl redacted>"
        assert str(control) == repr(control)
        assert control.start_dynamic_teamlead() == expected_started
        assert all(
            getattr(control, field) is None
            for field in (
                "_consumer",
                "_context",
                "_registry_operations",
                "_broker_operations",
                "_operations",
            )
        )
        for transfer in transfers:
            with pytest.raises(TypeError):
                transfer(control)
        assert control.start_dynamic_teamlead() == expected_unavailable
    finally:
        service.close()


def test_root_sparse_normalizer_returns_fresh_canonical_result() -> None:
    producer_result = {
        "schema_version": 1,
        "status": "started",
        "raw_output": "not_returned",
    }
    expected = {
        "schema_version": 1,
        "status": "started",
        "raw_output": "not_returned",
    }

    first = system_bus._normalize_dynamic_teamlead_result(producer_result)
    second = system_bus._normalize_dynamic_teamlead_result(producer_result)

    assert first == expected
    assert second == expected
    assert first is not second
    assert first is not producer_result
    assert second is not producer_result
    producer_result["raw_output"] = "private detail"
    assert first == expected
    assert second == expected


def test_private_control2_result_constructors_are_zero_argument_and_exact() -> None:
    started = getattr(system_bus, "_started_dynamic_teamlead_control2_result", None)
    unavailable = getattr(
        system_bus, "_unavailable_dynamic_teamlead_control2_result", None
    )
    assert callable(started)
    assert callable(unavailable)
    assert inspect.signature(started).parameters == {}
    assert inspect.signature(unavailable).parameters == {}
    assert started() == (2, "started", "none")
    result = unavailable()
    assert type(result) is tuple
    assert len(result) == 3
    assert result[0] == 2
    assert result[1] == "unavailable"
    assert result[2] == "dynamic_teamlead_runtime_unavailable"
    assert all(type(value) in (int, str) for value in result)


def test_control2_result_codec_has_no_runtime_or_dbus_side_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def tripwire(*_args: object, **_kwargs: object) -> None:
        calls.append("side_effect")
        raise AssertionError("Control2 result codec must be pure")

    for name in (
        "dynamic_teamlead_start",
        "build_root_owned_dynamic_teamlead_start_port",
    ):
        monkeypatch.setattr(system_bus, name, tripwire)
    monkeypatch.setattr(system_bus.dbus, "SystemBus", tripwire)
    monkeypatch.setattr(system_bus.dbus.service, "BusName", tripwire)
    monkeypatch.setattr(system_bus, "TrustedPrincipalGrantConsumer", tripwire)
    monkeypatch.setattr(system_bus, "FleetV2RegistryOperations", tripwire)
    monkeypatch.setattr(system_bus, "SeqpacketBrokerClientOperations", tripwire)

    assert system_bus._started_dynamic_teamlead_control2_result() == (
        2,
        "started",
        "none",
    )
    assert system_bus._unavailable_dynamic_teamlead_control2_result() == (
        2,
        "unavailable",
        "dynamic_teamlead_runtime_unavailable",
    )
    assert calls == []


def test_control1_method_and_single_bus_registration_remain_p1_identical() -> None:
    source_path = Path(system_bus.__file__)
    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    service = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "HomeBrokerControlService"
    )
    method = next(
        node
        for node in service.body
        if isinstance(node, ast.FunctionDef) and node.name == system_bus.BUS_METHOD
    )
    method_source = ast.get_source_segment(source, method)
    assert method_source is not None
    assert hashlib.sha256((method_source + "\n").encode("utf-8")).hexdigest() == (
        "ecfcfe28378287022c63b1ffd88f99b4e1214355dca143ae42f7828b59f6630a"
    )
    control1_lines = "".join(
        line
        for line in source.splitlines(keepends=True)
        if line.startswith(
            ("BUS_NAME =", "BUS_PATH =", "BUS_INTERFACE =", "BUS_METHOD =")
        )
    )
    assert hashlib.sha256(control1_lines.encode("utf-8")).hexdigest() == (
        "b7358a8a065184fb0803e1f96ba84822b54ef196c12736224e197a7a13b21b74"
    )

    method_decorators = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Attribute)
        and isinstance(node.func.value.value, ast.Name)
        and node.func.value.value.id == "dbus"
        and node.func.value.attr == "service"
        and node.func.attr == "method"
    ]
    bus_name_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Attribute)
        and isinstance(node.func.value.value, ast.Name)
        and node.func.value.value.id == "dbus"
        and node.func.value.attr == "service"
        and node.func.attr == "BusName"
    ]
    assert len(method_decorators) == 1
    assert len(bus_name_calls) == 1
    assert "serve_mcp" not in source


@pytest.mark.parametrize("failure", ("issuer", "builder", "start"))
def test_root_control_failure_is_sparse_terminal_and_drops_inputs(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    consumer_operations = reattest_operations()
    consumer_operations.alive *= 2
    consumer_operations.proc *= 2
    consumer_operations.stats *= 2
    consumer_operations.units *= 2
    _host, _resolver, _provider, _operations, _boundary, consumer, service = (
        _trusted_service(private_bus, operations=consumer_operations)
    )
    service._handle_start(":1.1")
    context, registry, broker, _store, _exchange = composition_inputs(consumer, service)
    runner_operations = RecordingRunnerOperations()
    if failure == "issuer":
        original_issue = TrustedPrincipalGrantConsumer.issue_root_owned_dynamic_teamlead_start_composition

        def issue(
            bound_consumer: TrustedPrincipalGrantConsumer,
            *_args: object,
            **_kwargs: object,
        ) -> object:
            if bound_consumer is consumer:
                raise RuntimeError("issuer detail")
            return original_issue(bound_consumer, *_args, **_kwargs)

        monkeypatch.setattr(
            TrustedPrincipalGrantConsumer,
            "issue_root_owned_dynamic_teamlead_start_composition",
            issue,
        )
    elif failure == "builder":

        def build(_composition: object) -> object:
            raise RuntimeError("builder detail")

        monkeypatch.setattr(
            system_bus,
            "build_root_owned_dynamic_teamlead_start_port",
            build,
        )
    else:

        def start(_port: object) -> object:
            raise RuntimeError("runner detail")

        monkeypatch.setattr(system_bus, "dynamic_teamlead_start", start)
    control = _RootDynamicTeamleadStartControl(
        consumer,
        context,
        registry,
        broker,
        runner_operations,
    )

    try:
        expected = {
            "schema_version": 1,
            "status": "unavailable",
            "reason": "dynamic_teamlead_runtime_unavailable",
            "raw_output": "not_returned",
        }
        assert control.start_dynamic_teamlead() == expected
        assert control.start_dynamic_teamlead() == expected
        assert all(
            getattr(control, field) is None
            for field in (
                "_consumer",
                "_context",
                "_registry_operations",
                "_broker_operations",
                "_operations",
            )
        )
    finally:
        service.close()


@pytest.mark.parametrize(
    "mutation",
    (
        "inactive",
        "closed",
        "missing_receipt",
        "terminal_receipt",
        "host_generation",
        "ownership",
        "cross_release",
        "broker_release",
        "occupied_runner",
        "terminal_runner",
    ),
)
def test_root_control_rejects_lifecycle_and_identity_gates_before_issuance(
    private_bus: PrivateBus,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    consumer_operations = reattest_operations()
    consumer_operations.alive *= 2
    consumer_operations.proc *= 2
    consumer_operations.stats *= 2
    consumer_operations.units *= 2
    _host, _resolver, _provider, _operations, boundary, consumer, service = (
        _trusted_service(private_bus, operations=consumer_operations)
    )
    service._handle_start(":1.1")
    context, registry, broker, _store, exchange = composition_inputs(consumer, service)
    runner_operations = RecordingRunnerOperations()
    issue_calls = 0
    original_issue = TrustedPrincipalGrantConsumer.issue_root_owned_dynamic_teamlead_start_composition

    def record_issue(
        bound_consumer: TrustedPrincipalGrantConsumer,
        *_args: object,
        **_kwargs: object,
    ) -> object:
        nonlocal issue_calls
        issue_calls += 1
        return original_issue(bound_consumer, *_args, **_kwargs)

    monkeypatch.setattr(
        TrustedPrincipalGrantConsumer,
        "issue_root_owned_dynamic_teamlead_start_composition",
        record_issue,
    )
    active = consumer._active_start
    assert active is not None
    receipt_record = boundary._receipts[id(active.receipt)]
    original_ownership = active.ownership
    runner_record = None
    if mutation == "inactive":
        service._active = False
    elif mutation == "closed":
        service._closed = True
    elif mutation == "missing_receipt":
        consumer._active_start = None
    elif mutation == "terminal_receipt":
        receipt_record.terminal = True
    elif mutation == "host_generation":
        service._host._host_generation += 1
    elif mutation == "ownership":
        ownership = object.__new__(RootRuntimeActivityOwnership)
        object.__setattr__(
            ownership, "host_generation", original_ownership.host_generation
        )
        object.__setattr__(ownership, "begin_epoch", original_ownership.begin_epoch)
        object.__setattr__(active, "ownership", ownership)
    elif mutation == "cross_release":
        context = replace(context, release=replace(service._release))
    elif mutation == "broker_release":
        broker = SeqpacketBrokerClientOperations(
            exchange,
            a3_context_identity=context,
            release_identity=replace(service._release),
        )
    else:
        _permit, _executor = consumer.issue_dynamic_teamlead_runner(
            RecordingRunnerOperations()
        )
        runner_record = consumer._runner_records[id(_permit)]
        if mutation == "terminal_runner":
            runner_record.terminal = True

    monkeypatch.setattr(
        system_bus,
        "dynamic_teamlead_start",
        lambda _port: {
            "schema_version": 1,
            "status": "started",
            "raw_output": "not_returned",
        },
    )
    control = _RootDynamicTeamleadStartControl(
        consumer,
        context,
        registry,
        broker,
        runner_operations,
    )

    try:
        assert control.start_dynamic_teamlead() == {
            "schema_version": 1,
            "status": "unavailable",
            "reason": "dynamic_teamlead_runtime_unavailable",
            "raw_output": "not_returned",
        }
        assert issue_calls == 0
        assert runner_operations.calls == []
    finally:
        service._closed = False
        service._active = True
        consumer._active_start = active
        object.__setattr__(active, "ownership", original_ownership)
        receipt_record.terminal = False
        if mutation == "host_generation":
            service._host._host_generation -= 1
        service.close()


def test_second_start_composition_issuance_fails_for_same_active_record(
    runner_authority,
) -> None:
    _host, consumer, service, _trusted = runner_authority
    context, registry, broker, _store, _exchange = composition_inputs(consumer, service)
    consumer.issue_root_owned_dynamic_teamlead_start_composition(
        context,
        registry,
        broker,
        RecordingRunnerOperations(),
    )

    with pytest.raises(RootSystemBusError):
        consumer.issue_root_owned_dynamic_teamlead_start_composition(
            context,
            registry,
            broker,
            RecordingRunnerOperations(),
        )


@pytest.mark.parametrize(
    "mismatch",
    ("context", "snapshot", "broker_context", "broker_release", "operations"),
)
def test_composition_issuance_rejects_identity_or_operations_mismatch(
    runner_authority,
    mismatch: str,
) -> None:
    _host, consumer, service, _trusted = runner_authority
    context, registry, broker, store, exchange = composition_inputs(consumer, service)
    if mismatch == "context":
        context = replace(context, context=replace(context.context))
    elif mismatch == "snapshot":
        foreign_snapshot = replace(context.context.snapshot)
        registry = FleetV2RegistryOperations(NoIoRegistryStore(), foreign_snapshot)
    elif mismatch == "broker_context":
        broker = SeqpacketBrokerClientOperations(
            exchange,
            a3_context_identity=object(),
            release_identity=service._release,
        )
    elif mismatch == "broker_release":
        broker = SeqpacketBrokerClientOperations(
            exchange,
            a3_context_identity=context,
            release_identity=replace(service._release),
        )
    else:
        operations = object()

    with pytest.raises(RootSystemBusError):
        consumer.issue_root_owned_dynamic_teamlead_start_composition(
            context,
            registry,
            broker,
            operations if mismatch == "operations" else RecordingRunnerOperations(),
        )

    assert store.load_calls == 0
    assert store.commit_calls == 0
    assert exchange.exchange_calls == 0


def _owner_view_manifest(release):
    from the_hive.fleet_control_release_v2 import encode_control_release_v2

    raw = encode_control_release_v2(release)
    return {
        "release": release,
        "release_manifest": raw,
        "expected_manifest_sha256": hashlib.sha256(raw).hexdigest(),
    }


@pytest.fixture
def owner_unit_view_inputs(pid1_unit_pin_files, tmp_path):
    from test_fleet_control_release_v2 import _systemd_fixture

    files = pid1_unit_pin_files
    boot_path = tmp_path / "proc/sys/kernel/random/boot_id"
    boot_path.parent.mkdir(parents=True)
    boot_path.write_text(_PID1_UNIT_TEST_BOOT + "\n", encoding="ascii")
    # Use the known canonical fixture archive, and install its exact fragment
    # bytes in this stand-in for the borrowed PID1 root.
    files.paths[0].write_bytes(b"[Service]\n")
    raw_archive = _systemd_fixture()
    archive_digest = hashlib.sha256(raw_archive).hexdigest()
    release = replace(
        files.release,
        payloads=(
            *files.release.payloads[:-1],
            replace(files.release.payloads[-1], sha256=archive_digest),
        ),
    )
    host_drop_ins = tuple(
        system_bus._Pid1UnitFileSpec(
            path, 0o644, hashlib.sha256(content).hexdigest(), "host"
        )
        for path, content in zip(PID1_DROP_INS, files.contents[1:], strict=True)
    )
    return (
        files,
        boot_path,
        release,
        {
            "pid1_root_fd": files.root,
            "host": files.observer._host,
            "runner_units": files.observer._runner_units,
            **_owner_view_manifest(release),
            "systemd_units_payload": raw_archive,
            "mcs_pair": PID1_AGENT_MCS,
            "approved_host_drop_ins": host_drop_ins,
            "observed_fragment_path": PID1_FRAGMENT,
            "observed_drop_in_paths": PID1_DROP_INS,
            "deadline_ns": PID1_DEADLINE,
        },
    )


def _issue_owner_unit_view(inputs, **changes):
    return system_bus._qualify_pid1_unit_view(**{**inputs, **changes})


def test_owner_unit_view_carries_verified_manifest_files_and_runner_binding(
    owner_unit_view_inputs,
):
    files, _, release, inputs = owner_unit_view_inputs
    view = _issue_owner_unit_view(inputs)
    assert type(view) is system_bus._Pid1UnitViewAttestation
    assert view.release is release
    assert view.runner_units is inputs["runner_units"]
    assert view.boot_id == _PID1_UNIT_TEST_BOOT
    assert view.file_identities == tuple(
        (state.st_dev, state.st_ino) for state in (path.stat() for path in files.paths)
    )
    assert view.profile.fragment == system_bus._Pid1UnitFileSpec(
        PID1_FRAGMENT, 0o644, hashlib.sha256(b"[Service]\n").hexdigest(), "release"
    )
    assert view.profile.drop_ins is inputs["approved_host_drop_ins"]
    assert view.profile.systemd_units_archive_sha256 == release.payloads[-1].sha256
    assert files.acquisitions and not files.opened and not files.connection.calls
    os.fstat(files.root)


@pytest.mark.parametrize("overlay", ("signed", "modified", "absent_from_release"))
def test_owner_unit_view_requires_signed_worker_overlay(
    owner_unit_view_inputs, tmp_path, monkeypatch, overlay
):
    from the_hive.fleet_control_release_v2 import (
        WORKER_OPENAI_AGENT_OVERLAY,
        _WORKER_SYSTEMD_MODES,
    )
    from test_fleet_control_release_v2 import UNIT_MEMBERS, _systemd_fixture

    _, _, release, inputs = owner_unit_view_inputs
    unit = system_bus.agent_unit_name_for_mcs(PID1_AGENT_MCS)
    path = system_bus._worker_openai_drop_in_path(unit)
    contents = b"[Service]\nPrivateNetwork=yes\n"
    if overlay != "absent_from_release":
        entries = dict(UNIT_MEMBERS)
        entries[WORKER_OPENAI_AGENT_OVERLAY] = contents
        raw = _systemd_fixture(
            entries=tuple(
                (name, entries.get(name, b"fixture"))
                for name in sorted(_WORKER_SYSTEMD_MODES)
            ),
        )
        release = replace(
            release,
            payloads=(
                *release.payloads[:-1],
                replace(release.payloads[-1], sha256=hashlib.sha256(raw).hexdigest()),
            ),
        )
        inputs = {
            **inputs,
            **_owner_view_manifest(release),
            "systemd_units_payload": raw,
        }
    if overlay == "modified":
        contents = b"[Service]\nPrivateNetwork=no\n"
    target = tmp_path / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(contents)
    target.chmod(0o644)
    spec = system_bus._Pid1UnitFileSpec(
        path, 0o644, hashlib.sha256(contents).hexdigest(), "host"
    )
    options = dict(approved_host_drop_ins=(spec,), observed_drop_in_paths=(path,))
    if overlay == "signed":
        from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
        from the_hive.fleet_worker_project_handoff import WorkerProjectHandoff
        from the_hive.worktree_lifecycle import (
            UseLease,
            WorktreeBinding,
            _current_process_identity,
        )

        view = _issue_owner_unit_view(inputs, **options)
        assert view.profile.drop_ins == (spec,)
        privileged_inputs = {
            k: v for k, v in inputs.items() if k not in {"host", "runner_units"}
        }
        receipt = system_bus._read_privileged_pid1_unit_view(
            **(privileged_inputs | options)
        )
        principal = "dw-" + "7" * 32
        identity = system_bus.BrokerIdentity(
            principal, 3, PID1_AGENT_MCS, "slot", 7, "a" * 64, "b" * 64, 4
        )
        project = system_bus.DirectoryIdentity(7, 9, stat.S_IFDIR | 0o750)
        lease = UseLease(
            "worker-use",
            WorktreeBinding("repo:1:2", tmp_path, tmp_path, 7, 9, 1),
            principal,
            "worker-session",
            "workpackage-one",
            1,
            2,
            _current_process_identity(),
            None,
            None,
            1,
        )
        binding = PendingStartBinding(
            release, 7, principal, identity, None, "prepared", 0, 0, None, None
        )
        request = WorkerProjectHandoff.from_lease(lease)
        packet = system_bus._encode_worker_project_prepared(request, receipt, project)
        monkeypatch.setattr(system_bus, "_control2_boot_id", lambda: view.boot_id)
        assert system_bus._bind_worker_project_prepared(
            packet,
            lease,
            binding,
            inputs["host"],
            inputs["runner_units"],
        ) == (view, project)
        changed_lease = replace(lease, assignment_id="another-workpackage")
        with pytest.raises(
            RootSystemBusError, match="root_worker_project_preparation_unverified"
        ):
            system_bus._bind_worker_project_prepared(
                packet,
                changed_lease,
                binding,
                inputs["host"],
                inputs["runner_units"],
            )
    else:
        with pytest.raises(
            RootSystemBusError, match="pid1_worker_openai_overlay_unverified"
        ):
            _issue_owner_unit_view(inputs, **options)


@pytest.mark.parametrize(
    ("project_overlay", "worker_project"),
    (
        (True, True),
        (True, False),
        (False, True),
        (False, False),
    ),
)
def test_owner_unit_view_binds_the_overlay_to_the_runner_role(
    owner_unit_view_inputs,
    tmp_path,
    project_overlay,
    worker_project,
):
    from the_hive.fleet_control_release_v2 import (
        WORKER_OPENAI_AGENT_OVERLAY,
        WORKER_PROJECT_AGENT_OVERLAY,
        _WORKER_PROJECT_SYSTEMD_MODES,
    )
    from test_fleet_control_release_v2 import UNIT_MEMBERS, _systemd_fixture

    _, _, release, inputs = owner_unit_view_inputs
    shared = b"[Service]\nBindReadOnlyPaths=/etc/shared:/etc/codex/requirements.toml\n"
    project = (
        b"[Service]\nBindReadOnlyPaths=/etc/project:/etc/codex/requirements.toml\n"
    )
    sources = dict(UNIT_MEMBERS) | {
        WORKER_OPENAI_AGENT_OVERLAY: shared,
        WORKER_PROJECT_AGENT_OVERLAY: project,
    }
    raw = _systemd_fixture(
        entries=tuple(
            (name, sources.get(name, b"fixture"))
            for name in sorted(_WORKER_PROJECT_SYSTEMD_MODES)
        ),
    )
    release = replace(
        release,
        payloads=(
            *release.payloads[:-1],
            replace(release.payloads[-1], sha256=hashlib.sha256(raw).hexdigest()),
        ),
    )
    unit = system_bus.agent_unit_name_for_mcs(PID1_AGENT_MCS)
    path = system_bus._worker_openai_drop_in_path(unit)
    target = tmp_path / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    contents = project if project_overlay else shared
    target.write_bytes(contents)
    target.chmod(0o644)
    spec = system_bus._Pid1UnitFileSpec(
        path, 0o644, hashlib.sha256(contents).hexdigest(), "host"
    )
    privileged = {
        key: value
        for key, value in inputs.items()
        if key not in {"host", "runner_units"}
    }
    privileged.update(
        _owner_view_manifest(release),
        systemd_units_payload=raw,
        worker_project=worker_project,
        approved_host_drop_ins=(spec,),
        observed_drop_in_paths=(path,),
    )
    if project_overlay == worker_project:
        assert system_bus._read_privileged_pid1_unit_view(
            **privileged
        ).profile.drop_ins == (spec,)
    else:
        with pytest.raises(
            RootSystemBusError, match="pid1_worker_openai_overlay_unverified"
        ):
            system_bus._read_privileged_pid1_unit_view(**privileged)


def test_worker_project_handoff_reauthorizes_outside_owner_connection(
    owner_unit_view_inputs, tmp_path, monkeypatch
):
    from the_hive import fleet_v1_boot_owner
    from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
    from the_hive.worktree_lifecycle import (
        UseLease,
        WorktreeBinding,
        _current_process_identity,
    )

    _, _, release, inputs = owner_unit_view_inputs
    principal = "dw-" + "7" * 32
    identity = BrokerIdentity(
        principal, 3, PID1_AGENT_MCS, "slot", 7, "a" * 64, "b" * 64, 4
    )
    binding = PendingStartBinding(
        release, 7, principal, identity, None, "prepared", 0, 0, None, None
    )
    lease = UseLease(
        "worker-use",
        WorktreeBinding("repo:1:2", tmp_path, tmp_path, 7, 9, 1),
        principal,
        "worker-session",
        "workpackage-one",
        1,
        2,
        _current_process_identity(),
        None,
        None,
        1,
    )
    plan = b"permission plan"
    permissions = system_bus.WorkerPermissionReceipt(
        hashlib.sha256(plan).hexdigest(), len(plan)
    )
    worker = SimpleNamespace(principal_id=principal)
    selection = SimpleNamespace(
        principal=worker, registry_generation=7, permissions=permissions
    )
    start = SimpleNamespace(
        _attempt=SimpleNamespace(
            project_permissions=permissions,
            ticket=SimpleNamespace(work_package_id=lease.assignment_id),
            home_receipt=None,
        )
    )
    coordinator = SimpleNamespace(granted_worker=lambda *_args, **_kwargs: worker)
    rechecks = []
    connection_open = False

    def require_requester():
        assert not connection_open, (
            "requester recheck needs the same serialized Native owner"
        )
        rechecks.append("requester")

    @contextmanager
    def receiver(**_):
        nonlocal connection_open
        assert rechecks
        connection_open = True
        rechecks.append("opened")
        try:
            yield "connection", 7
        finally:
            connection_open = False
            rechecks.append("closed")

    def use_reply(*_args):
        assert rechecks[-2:] == ["closed", "requester"]
        raise RootSystemBusError("fixture_reply_handled")

    monkeypatch.setattr(
        fleet_v1_boot_owner, "_encode_worker_project_home", lambda *_: b"home"
    )
    monkeypatch.setattr(system_bus, "_lease_worker_project_receiver", receiver)
    monkeypatch.setattr(
        system_bus, "send_worker_project_handoff", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        system_bus,
        "receive_worker_project_prepared",
        lambda *_args, **_kwargs: b"reply",
    )
    monkeypatch.setattr(system_bus, "_bind_worker_project_prepared", use_reply)
    authorization = system_bus._ManagedWorkerStartAuthorization(
        "request",
        None,
        selection,
        coordinator,
        start,
        require_requester,
    )

    with pytest.raises(RootSystemBusError, match="fixture_reply_handled"):
        authorization.handoff_project(
            lease,
            6,
            plan,
            binding=binding,
            host=inputs["host"],
            runner_units=inputs["runner_units"],
            runtime_fd=8,
            deadline_ns=100,
        )


@pytest.mark.parametrize(
    "defect",
    [
        "manifest_sha",
        "manifest_bound",
        "manifest_encoding",
        "payload_version",
        "release_object_drift",
        "wrong_role_digest",
        "archive_shape",
        "mcs",
        "runner_role",
        "runner_snapshot",
        "fragment_path",
        "drop_in_order",
        "drop_in_extra",
        "drop_in_absent",
        "drop_in_duplicate",
        "host_source",
    ],
)
def test_owner_unit_view_denies_unpinned_or_unapproved_inputs_before_open(
    owner_unit_view_inputs, defect
):
    files, _, release, inputs = owner_unit_view_inputs
    host_drop_ins = inputs["approved_host_drop_ins"]
    changes = {
        "manifest_sha": {"expected_manifest_sha256": "0" * 64},
        "payload_version": {
            "release": replace(release, payload_version="wrong-version")
        },
        "release_object_drift": {
            "release": replace(
                release,
                payloads=(
                    *release.payloads[:-1],
                    replace(release.payloads[-1], sha256="0" * 64),
                ),
            ),
        },
        "mcs": {"mcs_pair": "c01,c3"},
        "runner_role": {
            "runner_units": RootHostParticipantBinding(
                RootHostParticipant.BROKER_WAL, GENERATION
            ),
        },
        "runner_snapshot": {
            "runner_units": RootHostParticipantBinding(
                RootHostParticipant.RUNNER_UNITS, GENERATION + 1
            ),
        },
        "fragment_path": {"observed_fragment_path": PID1_FRAGMENT + ".other"},
        "drop_in_order": {"observed_drop_in_paths": PID1_DROP_INS[::-1]},
        "drop_in_extra": {
            "observed_drop_in_paths": (*PID1_DROP_INS, PID1_DROP_INS[0] + ".extra")
        },
        "drop_in_absent": {"observed_drop_in_paths": PID1_DROP_INS[:-1]},
        "drop_in_duplicate": {
            "approved_host_drop_ins": (host_drop_ins[0],) * 2,
            "observed_drop_in_paths": (PID1_DROP_INS[0],) * 2,
        },
        "host_source": {
            "approved_host_drop_ins": (
                host_drop_ins[0],
                replace(host_drop_ins[1], source="release"),
            ),
        },
    }
    if defect == "wrong_role_digest":
        other = release.payloads[-2]
        systemd = release.payloads[-1]
        changes[defect] = _owner_view_manifest(
            replace(
                release,
                payloads=(
                    *release.payloads[:-2],
                    replace(other, sha256=systemd.sha256),
                    replace(systemd, sha256=other.sha256),
                ),
            )
        )
    elif defect == "archive_shape":
        bad_archive = inputs["systemd_units_payload"] + b"trailing"
        changes[defect] = {
            "systemd_units_payload": bad_archive,
            **_owner_view_manifest(
                replace(
                    release,
                    payloads=(
                        *release.payloads[:-1],
                        replace(
                            release.payloads[-1],
                            sha256=hashlib.sha256(bad_archive).hexdigest(),
                        ),
                    ),
                )
            ),
        }
    elif defect in {"manifest_encoding", "manifest_bound"}:
        suffix = b"\n" if defect == "manifest_encoding" else b" " * 65536
        bad_manifest = inputs["release_manifest"] + suffix
        changes[defect] = {
            "release_manifest": bad_manifest,
            "expected_manifest_sha256": hashlib.sha256(bad_manifest).hexdigest(),
        }
    with pytest.raises(RootSystemBusError):
        _issue_owner_unit_view(inputs, **changes[defect])
    assert not files.acquisitions and not files.connection.calls
    os.fstat(files.root)


@pytest.mark.parametrize("drift", ["file", "host", "boot", "root"])
def test_owner_unit_view_rejects_replaced_evidence_and_preserves_borrowed_root(
    owner_unit_view_inputs, monkeypatch, tmp_path, drift
):
    files, boot_path, _, inputs = owner_unit_view_inputs
    native_read = system_bus._read_bounded
    alternate_fd = None
    if drift == "root":
        alternate = tmp_path / "alternate"
        alternate.mkdir()
        alternate_fd = os.open(alternate, os.O_DIRECTORY | os.O_CLOEXEC)
        files.authority_roots.add(alternate_fd)
    reads = 0

    def read_then_replace(fd):
        nonlocal reads
        data = native_read(fd)
        reads += 1
        if reads == 3:
            if drift == "file":
                _replace_unit_fixture_with_same_bytes(files.paths[0])
            elif drift == "host":
                inputs["host"].mark_participant_lost(inputs["runner_units"])
            elif drift == "boot":
                boot_path.write_text(
                    "12c0a266-12a6-42c6-a2de-6c8c373502d2\n",
                    encoding="ascii",
                )
        if reads == 5 and drift == "root":
            os.dup2(alternate_fd, files.root, inheritable=False)
        return data

    monkeypatch.setattr(system_bus, "_read_bounded", read_then_replace)
    try:
        with pytest.raises(
            RootSystemBusError,
            match={
                "file": "pid1_unit_file_drift",
                "host": "pid1_runner_binding_invalid",
                "boot": "pid1_unit_view_boot_drift",
                "root": "pid1_unit_root_drift",
            }[drift],
        ):
            _issue_owner_unit_view(inputs)
    finally:
        if alternate_fd is not None:
            os.close(alternate_fd)
    assert files.acquisitions and not files.opened and not files.connection.calls
    os.fstat(files.root)


@pytest.mark.parametrize("replacement", [False, True])
def test_broker_observer_requires_matching_files_to_use_owner_qualified_view(
    owner_unit_view_inputs, replacement
):
    files, _, _, inputs = owner_unit_view_inputs
    view = _issue_owner_unit_view(inputs)
    observer = _pid1_observer_for_view(files, view=view)
    if replacement:
        _replace_unit_fixture_with_same_bytes(files.paths[-1])
        with pytest.raises(RootSystemBusError, match="pid1_unit_view_file_drift"):
            observer.qualify_unit_release_pin(
                files.root,
                view.release,
                view.profile,
                PID1_AGENT_MCS,
                deadline_ns=PID1_DEADLINE,
            )
        assert not files.connection.calls
    else:
        pin = observer.qualify_unit_release_pin(
            files.root,
            view.release,
            view.profile,
            PID1_AGENT_MCS,
            deadline_ns=PID1_DEADLINE,
        )
        assert pin.release is view.release
        assert pin.drop_in_paths == PID1_DROP_INS
        with observer.lease_start_unit(
            PID1_AGENT_MCS, pin, deadline_ns=PID1_DEADLINE
        ) as reference:
            assert reference.release is view.release
            reference.require_pre_start_current()
            files.connection.fields["org.freedesktop.systemd1.Unit", "InvocationID"] = (
                dbus.ByteArray(INVOCATION)
            )
            assert reference.read_post_start().invocation_id == INVOCATION.hex()
        assert files.connection.close_calls == 1
    assert not files.opened


def test_owner_unit_view_rejects_installed_fragment_outside_archive(
    owner_unit_view_inputs,
):
    files, _, _, inputs = owner_unit_view_inputs
    files.paths[0].write_bytes(b"[Service]\n# changed after unpacking\n")
    with pytest.raises(RootSystemBusError, match="pid1_unit_file_drift"):
        _issue_owner_unit_view(inputs)
    assert not files.opened and not files.connection.calls


def test_owner_unit_view_rejects_unrepresentable_file_identity(
    owner_unit_view_inputs,
):
    files, _, _, inputs = owner_unit_view_inputs
    state = files.paths[0].stat()
    files.changed[state.st_ino] = {"st_ino": 0}
    with pytest.raises(RootSystemBusError, match="pid1_unit_view_invalid"):
        _issue_owner_unit_view(inputs)
    assert not files.opened
