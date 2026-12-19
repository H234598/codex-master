from array import array
import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from inspect import unwrap
import os
import socket
from pathlib import Path
from types import SimpleNamespace
from time import monotonic_ns

import struct
import subprocess
import sys
from typing import get_type_hints

import pytest

import the_hive.fleet_home_broker_seqpacket as seqpacket
import the_hive.fleet_home_broker_wal as wal
from the_hive.dynamic_teamlead_pending_start import (
    PendingStart,
    PendingStartBinding,
    Pid1PostStart,
    Pid1PreStart,
)
from the_hive.fleet_home_broker_client import AgentStartExpectation, receive_attested_agent_start
from the_hive.fleet_home_broker_dispatch import BrokerDispatchCommand
from the_hive.fleet_home_broker_linux import AgentStartPeerObservation, FdStat, PidfdIdentity
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    AgentStartCodexSelection,
    AgentStartEnvironmentProjection,
    AgentStartEnvelope,
    AgentStartExecutablePin,
    AgentStartHomePreparation,
    MAX_CHPB_MESSAGE_BYTES,
    CHPB_PROTOCOL,
    AttestHomeRequest,
    BindingExpectation,
    BrokerReply,
    BrokerCheckpoint,
    BrokerObjectState,
    BrokerObservation,
    BrokerRegistryState,
    BrokerResultCode,
    ChpbTransactionOperation,
    ChpbMessageKind,
    ChpbValidationCode,
    ChpbValidationError,
    DeprovisionHomeRequest,
    DirectoryIdentity,
    GetTerminalResultRequest,
    PolicyBinding,
    PrincipalBinding,
    ProvisionHomeRequest,
    QueryTransactionRequest,
    ReplaceHomeRequest,
    TransactionBinding,
    TransactionStatus,
    b2a_phase_for_checkpoint,
    encode_chpb_message,
)
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ReleasePayloadDigestV2,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_runtime import BrokerReleaseSpec, KernelPeerEvidence
from the_hive.fleet_home_broker_seqpacket import (
    SeqpacketPeerError,
    reattest_agent_start_peer,
    reattest_seqpacket_peer,
)
from the_hive.fleet_home_broker_wal import append_status, encode_status_payload

from test_fleet_home_broker_client_seqpacket import _agent_transport


PEER_PID = 1234
PID_FD = 73
PROC_FD = 83
CGROUP_FD = 97
START_TIME = 7
PRINCIPAL = PrincipalBinding("bee_1", 3, 9, 17, 29, "1" * 32, "c0,c1", 4)
EXPECTED_LABEL = b"system_u:system_r:the_hive_agent_t:s0:c0,c1\0"
SO_PEERSEC_NAME_MAX_BYTES = 255
WAL_MAGIC = b"CHPB/2-WAL-Magic"


def release_spec(**changes: object) -> BrokerReleaseSpec:
    values = {
        "joint_release_version": 1,
        "release_id": "0.11.0",
        "server_digest": "d" * 64,
        "broker_manifest_digest": "e" * 64,
        "chpb_abi": "CHPB/2",
        "policy_abi": "policy-v1",
        "provider_abi": "provider-v1",
        "unit_digest": "f" * 64,
        "selinux_digest": "0" * 64,
        "socket_unit": "the-hive-home-broker.socket",
        "service_unit": "the-hive-home-broker.service",
        "system_bus_name": "org.the_hive.HomeBrokerControl",
        "system_bus_path": "/org/the_hive/HomeBrokerControl",
        "system_bus_interface": "org.the_hive.HomeBrokerControl1",
        "broker_domain": "the_hive_home_broker_t",
        "gateway_domain": "the_hive_control_t",
        "socket_type": "the_hive_home_broker_runtime_t",
        "agent_domain": "the_hive_agent_t",
        "owner_layout_abi": "TH-ROOT-OWNER-LAYOUT/1",
        "owner_layout_digest": "a" * 64,
    }
    values.update(changes)
    return BrokerReleaseSpec(**values)


def agent_start_envelope() -> AgentStartEnvelope:
    release = ControlReleaseSpecV2(
        2,
        "0.10.5",
        (
            ReleasePayloadDigestV2("python_runtime", "1" * 64),
            ReleasePayloadDigestV2("root_helpers", "2" * 64),
            ReleasePayloadDigestV2("selinux_policy", "3" * 64),
            ReleasePayloadDigestV2("systemd_units", "4" * 64),
        ),
        CHPB_PROTOCOL,
        "org.the_hive.HomeBrokerControl2",
        "StartDynamicTeamlead",
        "the-hive-agent@.service",
        "/usr/libexec/the-hive-agent-launcher",
    )
    return AgentStartEnvelope(
        CHPB_PROTOCOL,
        ChpbMessageKind.AGENT_START_ENVELOPE,
        "5" * 32,
        release,
        "0.10.5",
        13,
        PRINCIPAL,
        BindingExpectation("bee_1", 3, 9, 7, "a" * 64, 4),
        "the-hive-agent@c0\\x2cc1.service",
        BrokerIdentity("bee_1", 3, "c0,c1", "slot-1", 7, "a" * 64, "b" * 64, 4),
        AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "b" * 64),
        AgentStartEnvironmentProjection(
            (
                ("CODEX_HOME", "/var/lib/private/the-hive-agent-c0,c1"),
                ("GEMINI_CLI_HOME", "/var/lib/private/the-hive-agent-c0,c1"),
                ("HOME", "/var/lib/private/the-hive-agent-c0,c1"),
            )
        ),
        AgentStartHomePreparation(DirectoryIdentity(0, 1, 0o40700), "d" * 64),
        AgentStartCodexSelection("gpt-6-sol", "low"),
    )


class RecordingOperations:
    def __init__(
        self,
        events: list[tuple[object, ...]],
        *,
        family: object = socket.AF_UNIX,
        kind: object = socket.SOCK_SEQPACKET,
        credentials: object = (PEER_PID, 1000, 1000),
        enforcing: object = True,
        context: object = EXPECTED_LABEL,
    ) -> None:
        self.events = events
        self.family = family
        self.kind = kind
        self.credentials = credentials
        self.enforcing = enforcing
        self.context = context

    def socket_family(self) -> socket.AddressFamily:
        self.events.append(("socket_family",))
        return self.family

    def socket_type(self) -> socket.SocketKind:
        self.events.append(("socket_type",))
        return self.kind

    def peer_credentials(self) -> tuple[int, int, int]:
        self.events.append(("peer_credentials",))
        return self.credentials

    def selinux_enforcing(self) -> bool:
        self.events.append(("selinux_enforcing",))
        return self.enforcing

    def peer_security_context(self) -> bytes:
        self.events.append(("peer_security_context",))
        return self.context


class RecordingConnectedSocket:
    def __init__(
        self,
        events: list[tuple[object, ...]],
        *,
        family: object = socket.AF_UNIX,
        kind: object = socket.SOCK_SEQPACKET,
        peername: object = ("ignored",),
        peercred: object = struct.Struct("3i").pack(PEER_PID, 1000, 1000),
        peersec: object = EXPECTED_LABEL,
        peername_error: BaseException | None = None,
        peercred_error: BaseException | None = None,
        peersec_error: BaseException | None = None,
        peerpidfd_option: int = 77,
        peerpidfd: object = PID_FD,
        peerpidfd_error: BaseException | None = None,
        recv_result: object = (b"raw-chpb2-candidate", [], 0, object()),
        recv_error: BaseException | None = None,
    ) -> None:
        self._events = events
        self._family = family
        self._kind = kind
        self._peername = peername
        self._peercred = peercred
        self._peersec = peersec
        self._peername_error = peername_error
        self._peercred_error = peercred_error
        self._peersec_error = peersec_error
        self._peerpidfd_option = peerpidfd_option
        self._peerpidfd = peerpidfd
        self._peerpidfd_error = peerpidfd_error
        self._recv_result = recv_result
        self._recv_error = recv_error

    @property
    def family(self) -> object:
        self._events.append(("family",))
        return self._family

    @property
    def type(self) -> object:
        self._events.append(("type",))
        return self._kind

    def getpeername(self) -> object:
        self._events.append(("getpeername",))
        if self._peername_error is not None:
            raise self._peername_error
        return self._peername

    def getsockopt(self, level: object, option: object, buflen: object = None) -> object:
        self._events.append(("getsockopt", level, option, buflen))
        if option is socket.SO_PEERCRED:
            if self._peercred_error is not None:
                raise self._peercred_error
            return self._peercred
        if option is socket.SO_PEERSEC:
            if self._peersec_error is not None:
                raise self._peersec_error
            return self._peersec
        if option == self._peerpidfd_option:
            if self._peerpidfd_error is not None:
                raise self._peerpidfd_error
            return self._peerpidfd
        raise AssertionError(option)

    def recvmsg(self, bufsize: object, ancbufsize: object) -> object:
        self._events.append(("recvmsg", bufsize, ancbufsize))
        if self._recv_error is not None:
            raise self._recv_error
        return self._recv_result


class RecordingEnforcementOperations:
    def __init__(
        self,
        events: list[tuple[object, ...]],
        *,
        value: object = True,
        error: BaseException | None = None,
    ) -> None:
        self._events = events
        self._value = value
        self._error = error

    def selinux_enforcing(self) -> bool:
        self._events.append(("enforcing",))
        if self._error is not None:
            raise self._error
        return self._value


class RecordingLinuxOperations:
    def __init__(self, events: list[tuple[object, ...]], **values: object) -> None:
        self.events = events
        self.reuse_checks = 0
        self.drift_at = values.pop("drift_at", None)
        self.fresh_identity_per_reuse = values.pop("fresh_identity_per_reuse", False)
        self.observed_identities: list[PidfdIdentity] = []
        self.values = {
            "pid_identity": PidfdIdentity(PEER_PID, START_TIME),
            "cgroup_stat": FdStat(17, 29, 0o40755, 1000, 1000),
            "proc_control_group": "/user.slice/user-1000.slice/session-7.scope",
            "pid1_unit_name": "session-7.scope",
            "pid1_control_group": "/user.slice/user-1000.slice/session-7.scope",
            "pid1_unit_generation": 9,
            "pid1_invocation_id": "1" * 32,
            "peer_mcs_pair": "c0,c1",
        }
        self.values.update(values)

    def pidfd_open(self, pid: int, flags: int) -> int:
        self.events.append(("pidfd_open", pid, flags))
        return PID_FD

    def pidfd_reuse_check(
        self,
        pidfd: int,
        pid: int,
        proc_fd: int | None,
        cgroup_fd: int | None,
        identity: PidfdIdentity | None,
    ) -> PidfdIdentity:
        self.events.append(("pidfd_reuse_check", pidfd, pid, proc_fd, cgroup_fd))
        self.reuse_checks += 1
        if self.drift_at is not None and self.reuse_checks >= self.drift_at:
            observed = PidfdIdentity(PEER_PID, START_TIME + 1)
        elif self.fresh_identity_per_reuse:
            observed = PidfdIdentity(PEER_PID, START_TIME)
        else:
            observed = self.values["pid_identity"]
        self.observed_identities.append(observed)
        return observed

    def open_pinned_proc_pid(
        self, pidfd: int, pid: int, identity: PidfdIdentity
    ) -> int:
        self.events.append(("open_pinned_proc_pid", pidfd, pid))
        return PROC_FD

    def open_proc_cgroup(
        self, pidfd: int, proc_fd: int, identity: PidfdIdentity
    ) -> int:
        self.events.append(("open_proc_cgroup", pidfd, proc_fd))
        return CGROUP_FD

    def fstat(self, fd: int) -> FdStat:
        self.events.append(("fstat", fd))
        return self.values["cgroup_stat"]

    def read_proc_control_group(
        self,
        pidfd: int,
        proc_fd: int,
        cgroup_fd: int,
        cgroup_dev: int,
        cgroup_ino: int,
    ) -> str:
        self.events.append(("read_proc_control_group",))
        return self.values["proc_control_group"]

    def read_pid1_unit_name(
        self, pidfd: int, cgroup_fd: int, cgroup_dev: int, cgroup_ino: int
    ) -> str:
        self.events.append(("read_pid1_unit_name",))
        return self.values["pid1_unit_name"]

    def read_pid1_unit_generation(
        self, pidfd: int, cgroup_fd: int, cgroup_dev: int, cgroup_ino: int
    ) -> int:
        self.events.append(("read_pid1_unit_generation",))
        return self.values["pid1_unit_generation"]

    def read_pid1_invocation_id(
        self, pidfd: int, cgroup_fd: int, cgroup_dev: int, cgroup_ino: int
    ) -> str:
        self.events.append(("read_pid1_invocation_id",))
        return self.values["pid1_invocation_id"]

    def read_pid1_control_group(
        self, pidfd: int, cgroup_fd: int, cgroup_dev: int, cgroup_ino: int
    ) -> str:
        self.events.append(("read_pid1_control_group",))
        return self.values["pid1_control_group"]

    def read_peer_mcs_pair(
        self,
        pidfd: int,
        proc_fd: int,
        cgroup_fd: int,
        cgroup_dev: int,
        cgroup_ino: int,
    ) -> str:
        self.events.append(("read_peer_mcs_pair",))
        return self.values["peer_mcs_pair"]

    def close(self, fd: int) -> None:
        self.events.append(("close", fd))


class RecordingWalOperations:
    def __init__(self, records: tuple[bytes, ...] = ()) -> None:
        self.records = list(records)
        self.events: list[str] = []

    def read_all(self) -> tuple[bytes, ...]:
        self.events.append("read")
        return tuple(self.records)

    def append(self, record: bytes) -> None:
        self.events.append("append")
        self.records.append(record)

    def fsync_wal(self) -> None:
        self.events.append("fsync_wal")

    def fsync_parent(self) -> None:
        self.events.append("fsync_parent")


def wal_status(
    principal: PrincipalBinding,
    checkpoint: BrokerCheckpoint = BrokerCheckpoint.CREATE_INTENT,
) -> TransactionStatus:
    terminal = (
        BrokerResultCode.BLOCKED_DRIFT
        if checkpoint is BrokerCheckpoint.BLOCKED_DRIFT
        else None
    )
    return TransactionStatus(
        TransactionBinding(
            ChpbTransactionOperation.PROVISION,
            "2" * 32,
            "3" * 32,
            principal,
            PolicyBinding(7, "a" * 64),
        ),
        b2a_phase_for_checkpoint(checkpoint),
        checkpoint,
        BrokerObservation(
            BrokerObjectState.ABSENT,
            BrokerRegistryState.NOT_APPLICABLE,
            0,
        ),
        1,
        terminal,
    )


def seeded_active_wal(principal: PrincipalBinding) -> RecordingWalOperations:
    operations = RecordingWalOperations()
    append_status(operations, wal_status(principal))
    operations.events.clear()
    return operations


def wal_wire(sequence: int, previous_digest: str, payload: bytes) -> bytes:
    preimage = (
        WAL_MAGIC
        + sequence.to_bytes(8, "big")
        + previous_digest.encode("ascii")
        + len(payload).to_bytes(4, "big")
        + payload
    )
    return preimage + sha256(preimage).hexdigest().encode("ascii")


def assert_denied(
    operations: RecordingOperations,
    linux_operations: RecordingLinuxOperations,
    *,
    expected: PrincipalBinding = PRINCIPAL,
    release: BrokerReleaseSpec | object = None,
) -> SeqpacketPeerError:
    if release is None:
        release = release_spec()
    with pytest.raises(SeqpacketPeerError) as caught:
        reattest_seqpacket_peer(operations, linux_operations, expected, release)
    assert str(caught.value) == "seqpacket peer attestation failed"
    assert (
        repr(caught.value) == "SeqpacketPeerError('seqpacket peer attestation failed')"
    )
    assert caught.value.__cause__ is None
    return caught.value


def assert_wal_composition_denied(
    operations: RecordingOperations,
    linux_operations: RecordingLinuxOperations,
    wal_operations: RecordingWalOperations,
) -> SeqpacketPeerError:
    with pytest.raises(SeqpacketPeerError) as caught:
        seqpacket._reattest_seqpacket_peer_from_active_wal_binding(
            operations,
            linux_operations,
            wal_operations,
            release_spec(),
        )
    assert str(caught.value) == "seqpacket peer attestation failed"
    assert (
        repr(caught.value) == "SeqpacketPeerError('seqpacket peer attestation failed')"
    )
    assert caught.value.__cause__ is None
    return caught.value


def test_connected_socket_adapter_init_is_inert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events)
    enforcement_operations = RecordingEnforcementOperations(events)

    adapter = adapter_type(connection, enforcement_operations)

    assert adapter._connection is connection
    assert adapter._enforcement_operations is enforcement_operations
    assert events == []

    linux_operations = RecordingLinuxOperations(events)
    wal_operations = seeded_active_wal(PRINCIPAL)
    with pytest.raises(SeqpacketPeerError) as caught:
        getattr(seqpacket, "admit_connected_seqpacket_peer")(
            connection,
            enforcement_operations,
            linux_operations,
            wal_operations,
            release_spec(agent_domain=None),
        )
    assert caught.value.__cause__ is None
    assert events == []
    assert wal_operations.events == []


def test_connected_socket_adapter_socket_family_requires_exact_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events)
    enforcement_operations = RecordingEnforcementOperations(events)

    assert (
        adapter_type(connection, enforcement_operations).socket_family()
        is socket.AF_UNIX
    )
    assert events == [("family",)]

    class SocketProxy:
        def __init__(self, target: object) -> None:
            self._target = target

        def __getattr__(self, name: str) -> object:
            return getattr(self._target, name)

    class SocketSubclass(RecordingConnectedSocket):
        pass

    for invalid in (SocketProxy(connection), SocketSubclass(events), object()):
        with pytest.raises(ValueError):
            adapter_type(invalid, enforcement_operations).socket_family()
    assert events == [("family",)]


def test_connected_socket_adapter_socket_type_returns_kernel_kind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events, kind=socket.SOCK_STREAM)
    enforcement_operations = RecordingEnforcementOperations(events)

    assert (
        adapter_type(connection, enforcement_operations).socket_type()
        is socket.SOCK_STREAM
    )
    assert events == [("type",)]

    events.clear()
    connection = RecordingConnectedSocket(events, kind=socket.SOCK_STREAM)
    linux_operations = RecordingLinuxOperations(events)
    wal_operations = seeded_active_wal(PRINCIPAL)
    with pytest.raises(SeqpacketPeerError):
        getattr(seqpacket, "admit_connected_seqpacket_peer")(
            connection,
            RecordingEnforcementOperations(events),
            linux_operations,
            wal_operations,
            release_spec(),
        )
    assert events == [("family",), ("type",)]
    assert wal_operations.events == []


def test_connected_socket_adapter_peer_credentials_requires_connected_exact_peercred(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    peercred_size = struct.Struct("3i").size
    assert peercred_size == 12

    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events)
    enforcement_operations = RecordingEnforcementOperations(events)
    assert adapter_type(connection, enforcement_operations).peer_credentials() == (
        PEER_PID,
        1000,
        1000,
    )
    assert events == [
        ("getpeername",),
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
    ]

    events.clear()
    disconnected = RecordingConnectedSocket(events, peername_error=OSError())
    with pytest.raises(OSError):
        adapter_type(disconnected, enforcement_operations).peer_credentials()
    assert events == [("getpeername",)]

    for invalid_peercred in (object(), b"\0" * 11, b"\0" * 13):
        events.clear()
        connection = RecordingConnectedSocket(events, peercred=invalid_peercred)
        linux_operations = RecordingLinuxOperations(events)
        wal_operations = seeded_active_wal(PRINCIPAL)
        with pytest.raises(SeqpacketPeerError) as caught:
            getattr(seqpacket, "admit_connected_seqpacket_peer")(
                connection,
                RecordingEnforcementOperations(events),
                linux_operations,
                wal_operations,
                release_spec(),
            )
        assert caught.value.__cause__ is None
        assert events == [
            ("family",),
            ("type",),
            ("getpeername",),
            ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        ]
        assert linux_operations.reuse_checks == 0
        assert wal_operations.events == []


def test_connected_socket_adapter_selinux_enforcing_delegates_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events)
    enforcement_operations = RecordingEnforcementOperations(events, value=True)

    assert adapter_type(connection, enforcement_operations).selinux_enforcing() is True
    assert events == [("enforcing",)]

    admit = getattr(seqpacket, "admit_connected_seqpacket_peer")
    events.clear()
    connection = RecordingConnectedSocket(events)
    linux_operations = RecordingLinuxOperations(events)
    wal_operations = seeded_active_wal(PRINCIPAL)
    admit(
        connection,
        RecordingEnforcementOperations(events, value=True),
        linux_operations,
        wal_operations,
        release_spec(),
    )
    assert ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255) in events

    for value, error in (
        (False, None),
        (0, None),
        (1, None),
        (True, RuntimeError("enforcement unavailable")),
    ):
        events.clear()
        connection = RecordingConnectedSocket(events)
        linux_operations = RecordingLinuxOperations(events)
        wal_operations = seeded_active_wal(PRINCIPAL)
        with pytest.raises(SeqpacketPeerError) as caught:
            admit(
                connection,
                RecordingEnforcementOperations(events, value=value, error=error),
                linux_operations,
                wal_operations,
                release_spec(),
            )
        assert caught.value.__cause__ is None
        assert ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255) not in events
        assert wal_operations.events == ["read"]


def test_connected_socket_adapter_peer_security_context_reads_exact_peersec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    raw_context = b"opaque\0bytes"
    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events, peersec=raw_context)
    enforcement_operations = RecordingEnforcementOperations(events)

    assert (
        adapter_type(connection, enforcement_operations).peer_security_context()
        is raw_context
    )
    assert events == [
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255),
    ]

    admit = getattr(seqpacket, "admit_connected_seqpacket_peer")
    for peersec, peersec_error in (
        ("not-bytes", None),
        (EXPECTED_LABEL, OSError("peer security unavailable")),
    ):
        events.clear()
        connection = RecordingConnectedSocket(
            events, peersec=peersec, peersec_error=peersec_error
        )
        wal_operations = seeded_active_wal(PRINCIPAL)
        with pytest.raises(SeqpacketPeerError) as caught:
            admit(
                connection,
                RecordingEnforcementOperations(events),
                RecordingLinuxOperations(events),
                wal_operations,
                release_spec(),
            )
        assert caught.value.__cause__ is None
        assert events[-1] == (
            "getsockopt",
            socket.SOL_SOCKET,
            socket.SO_PEERSEC,
            255,
        )


def test_admit_connected_seqpacket_peer_is_real_single_caller_and_returns_wal_bound_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter_type = getattr(seqpacket, "_ConnectedSeqpacketSocketOptions")
    admit = getattr(seqpacket, "admit_connected_seqpacket_peer")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    connection = RecordingConnectedSocket(events)
    enforcement_operations = RecordingEnforcementOperations(events)
    linux_operations = RecordingLinuxOperations(events, fresh_identity_per_reuse=True)
    wal_operations = seeded_active_wal(PRINCIPAL)
    calls: list[tuple[object, ...]] = []
    returned: list[tuple[KernelPeerEvidence, PrincipalBinding]] = []
    original = seqpacket._reattest_seqpacket_peer_from_active_wal_binding

    def capture(*args: object) -> tuple[KernelPeerEvidence, PrincipalBinding]:
        calls.append(args)
        result = original(*args)
        returned.append(result)
        return result

    monkeypatch.setattr(
        seqpacket, "_reattest_seqpacket_peer_from_active_wal_binding", capture
    )

    evidence_one, principal_one = admit(
        connection,
        enforcement_operations,
        linux_operations,
        wal_operations,
        release_spec(),
    )
    evidence_two, principal_two = admit(
        connection,
        enforcement_operations,
        linux_operations,
        wal_operations,
        release_spec(),
    )

    expected_evidence = KernelPeerEvidence(
        PEER_PID,
        1000,
        1000,
        START_TIME,
        PRINCIPAL.cgroup_dev,
        PRINCIPAL.cgroup_ino,
        PRINCIPAL.unit_generation,
        PRINCIPAL.invocation_id,
        PRINCIPAL.mcs_pair,
    )
    assert evidence_one == expected_evidence
    assert evidence_two == expected_evidence
    assert principal_one == PRINCIPAL
    assert principal_two == PRINCIPAL
    assert principal_one is returned[0][1]
    assert principal_two is returned[1][1]
    assert len(calls) == 2
    assert all(type(call[0]) is adapter_type for call in calls)
    assert all(call[0]._connection is connection for call in calls)
    assert linux_operations.reuse_checks == 32
    assert wal_operations.events == ["read", "read"]
    socket_events = [
        event
        for event in events
        if event[0] in {"family", "type", "getpeername", "getsockopt", "enforcing"}
    ]
    one_socket_observation = [
        ("family",),
        ("type",),
        ("getpeername",),
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        ("enforcing",),
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255),
    ]
    assert socket_events == one_socket_observation + one_socket_observation


def test_private_wal_composition_uses_one_root_owned_key_and_original_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    linux_operations = RecordingLinuxOperations(events, fresh_identity_per_reuse=True)
    wal_operations = seeded_active_wal(PRINCIPAL)
    observed_keys: list[tuple[object, int, int, str, int, str]] = []
    returned_principals: list[PrincipalBinding | None] = []
    validated_records = []
    original = seqpacket._lookup_active_principal_binding
    original_validated_chain = wal._validated_chain

    def capture_validated_chain(raw_records):
        records = original_validated_chain(raw_records)
        validated_records.append(records)
        return records

    def capture(*args: object) -> PrincipalBinding | None:
        observed_keys.append(args)
        principal = original(*args)
        returned_principals.append(principal)
        return principal

    monkeypatch.setattr(wal, "_validated_chain", capture_validated_chain)
    monkeypatch.setattr(seqpacket, "_lookup_active_principal_binding", capture)
    evidence, principal = seqpacket._reattest_seqpacket_peer_from_active_wal_binding(
        RecordingOperations(events), linux_operations, wal_operations, release_spec()
    )

    assert len(observed_keys) == 1
    assert observed_keys[0][1:] == (17, 29, "1" * 32, 9, "c0,c1")
    assert principal is returned_principals[0]
    assert returned_principals[0] is validated_records[0][-1].status.binding.principal
    assert wal_operations.events == ["read"]
    assert linux_operations.reuse_checks == 16
    assert evidence == KernelPeerEvidence(
        PEER_PID, 1000, 1000, START_TIME, 17, 29, 9, "1" * 32, "c0,c1"
    )


@pytest.mark.parametrize(
    "values",
    [
        {"cgroup_stat": FdStat(18, 29, 0o40755, 1000, 1000)},
        {"cgroup_stat": FdStat(17, 30, 0o40755, 1000, 1000)},
        {"pid1_invocation_id": "2" * 32},
        {"pid1_unit_generation": 10},
        {"peer_mcs_pair": "c0,c2"},
    ],
)
def test_wal_composition_denies_each_drifting_root_owned_key(
    values: dict[str, object],
) -> None:
    events: list[tuple[object, ...]] = []
    wal_operations = seeded_active_wal(PRINCIPAL)

    assert_wal_composition_denied(
        RecordingOperations(events),
        RecordingLinuxOperations(events, **values),
        wal_operations,
    )

    assert wal_operations.events == ["read"]
    assert ("selinux_enforcing",) not in events
    assert ("peer_security_context",) not in events


def invalid_wal(kind: str) -> RecordingWalOperations:
    if kind == "empty":
        return RecordingWalOperations()
    if kind == "terminal":
        operations = seeded_active_wal(PRINCIPAL)
        append_status(
            operations,
            wal_status(PRINCIPAL, BrokerCheckpoint.BLOCKED_DRIFT),
        )
        operations.events.clear()
        return operations
    if kind == "foreign":
        return RecordingWalOperations((b"foreign",))
    active = seeded_active_wal(PRINCIPAL)
    if kind == "truncated":
        return RecordingWalOperations((active.records[0][:-1],))
    if kind == "gap":
        return RecordingWalOperations(
            (
                wal_wire(
                    2,
                    "f" * 64,
                    encode_status_payload(wal_status(PRINCIPAL)),
                ),
            )
        )
    if kind == "fork":
        return RecordingWalOperations(
            (
                active.records[0],
                wal_wire(
                    2,
                    "f" * 64,
                    encode_status_payload(
                        wal_status(PRINCIPAL, BrokerCheckpoint.BLOCKED_DRIFT)
                    ),
                ),
            )
        )
    raise AssertionError(kind)


@pytest.mark.parametrize(
    "kind", ["empty", "terminal", "foreign", "truncated", "gap", "fork"]
)
def test_wal_composition_denies_inactive_or_invalid_wal(kind: str) -> None:
    events: list[tuple[object, ...]] = []
    linux_operations = RecordingLinuxOperations(events)
    wal_operations = invalid_wal(kind)

    assert_wal_composition_denied(
        RecordingOperations(events), linux_operations, wal_operations
    )

    assert linux_operations.reuse_checks == 16
    assert wal_operations.events == ["read"]
    assert ("selinux_enforcing",) not in events
    assert ("peer_security_context",) not in events


def test_wal_composition_does_not_use_peersec_mcs_as_root_owned_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    wal_operations = seeded_active_wal(PRINCIPAL)
    observed_keys: list[tuple[object, ...]] = []
    original = seqpacket._lookup_active_principal_binding

    def capture(*args: object) -> PrincipalBinding | None:
        observed_keys.append(args)
        return original(*args)

    monkeypatch.setattr(seqpacket, "_lookup_active_principal_binding", capture)
    assert_wal_composition_denied(
        RecordingOperations(
            events,
            context=b"system_u:system_r:the_hive_agent_t:s0:c0,c2\0",
        ),
        RecordingLinuxOperations(events),
        wal_operations,
    )

    assert observed_keys[0][5] == "c0,c1"
    assert wal_operations.events == ["read"]
    assert events[-2:] == [("selinux_enforcing",), ("peer_security_context",)]


@pytest.mark.parametrize(
    "operation_values",
    [
        {"family": socket.AF_INET},
        {"kind": socket.SOCK_STREAM},
        {"credentials": (0, 1000, 1000)},
    ],
)
def test_wal_composition_stops_before_root_owned_key_and_wal_on_socket_rejection(
    operation_values: dict[str, object],
) -> None:
    events: list[tuple[object, ...]] = []
    wal_operations = seeded_active_wal(PRINCIPAL)
    linux_operations = RecordingLinuxOperations(events)

    assert_wal_composition_denied(
        RecordingOperations(events, **operation_values),
        linux_operations,
        wal_operations,
    )

    assert linux_operations.reuse_checks == 0
    assert wal_operations.events == []


def test_wal_composition_final_root_owned_key_guard_precedes_wal_and_selinux() -> None:
    events: list[tuple[object, ...]] = []
    wal_operations = seeded_active_wal(PRINCIPAL)
    linux_operations = RecordingLinuxOperations(events, drift_at=16)

    assert_wal_composition_denied(
        RecordingOperations(events), linux_operations, wal_operations
    )

    assert linux_operations.reuse_checks == 16
    assert wal_operations.events == []
    assert ("selinux_enforcing",) not in events
    assert ("peer_security_context",) not in events


def test_wal_composition_source_keeps_private_api_and_single_authority() -> None:
    source = Path(seqpacket.__file__).read_text()
    tree = ast.parse(source)
    coordinators = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_reattest_seqpacket_peer_from_active_wal_binding"
    ]

    assert len(coordinators) == 1
    coordinator = coordinators[0]
    assert ast.unparse(coordinator.returns) == (
        "tuple[KernelPeerEvidence, PrincipalBinding]"
    )
    calls = [node for node in ast.walk(coordinator) if isinstance(node, ast.Call)]
    assert (
        sum(
            isinstance(node.func, ast.Name)
            and node.func.id == "_observe_peer_snapshot_with_identity"
            for node in calls
        )
        == 1
    )
    assert (
        sum(
            isinstance(node.func, ast.Name)
            and node.func.id == "_lookup_active_principal_binding"
            for node in calls
        )
        == 1
    )
    assert not any(
        isinstance(node.func, ast.Name) and node.func.id == "PrincipalBinding"
        for node in calls
    )
    assert not any(
        (node.func.attr if isinstance(node.func, ast.Attribute) else None)
        in {
            "socket",
            "socketpair",
            "bind",
            "listen",
            "accept",
            "connect",
            "recv",
            "recvmsg",
            "send",
            "sendmsg",
            "append",
            "append_status",
            "fsync_wal",
            "fsync_parent",
            "recover_status",
            "dispatch_request",
        }
        for node in calls
    )
    assert "_reattest_seqpacket_peer_from_active_wal_binding" not in seqpacket.__all__

    admissions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "admit_connected_seqpacket_peer"
    ]
    assert len(admissions) == 1
    admission = admissions[0]
    assert ast.unparse(admission.returns) == (
        "tuple[KernelPeerEvidence, PrincipalBinding]"
    )
    admission_calls = [
        node for node in ast.walk(admission) if isinstance(node, ast.Call)
    ]
    assert (
        sum(
            isinstance(node.func, ast.Name)
            and node.func.id == "_ConnectedSeqpacketSocketOptions"
            for node in admission_calls
        )
        == 1
    )
    assert (
        sum(
            isinstance(node.func, ast.Name)
            and node.func.id == "_reattest_seqpacket_peer_from_active_wal_binding"
            for node in admission_calls
        )
        == 1
    )

    production_calls = {"coordinator": 0, "lookup": 0, "admission": 0}
    coordinator_callers: list[str] = []
    admission_callers: list[str] = []
    for path in Path(seqpacket.__file__).parent.glob("*.py"):
        module_tree = ast.parse(path.read_text())
        functions = [
            node
            for node in ast.walk(module_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for node in ast.walk(module_tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id == "_reattest_seqpacket_peer_from_active_wal_binding":
                production_calls["coordinator"] += 1
                coordinator_callers.extend(
                    function.name
                    for function in functions
                    if node in ast.walk(function)
                )
            elif node.func.id == "admit_connected_seqpacket_peer":
                production_calls["admission"] += 1
                admission_callers.extend(
                    function.name
                    for function in functions
                    if node in ast.walk(function)
                )
            elif node.func.id == "_lookup_active_principal_binding":
                production_calls["lookup"] += 1
    assert production_calls == {"coordinator": 1, "lookup": 1, "admission": 1}
    assert coordinator_callers == ["admit_connected_seqpacket_peer"]
    assert admission_callers == ["receive_admitted_seqpacket_request"]

    entries = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "receive_admitted_seqpacket_request"
    ]
    assert len(entries) == 1
    entry_calls = [node for node in ast.walk(entries[0]) if isinstance(node, ast.Call)]
    assert (
        sum(
            isinstance(node.func, ast.Name)
            and node.func.id == "admit_connected_seqpacket_peer"
            for node in entry_calls
        )
        == 1
    )
    assert (
        sum(
            isinstance(node.func, ast.Name) and node.func.id == "decode_chpb_message"
            for node in entry_calls
        )
        == 1
    )
    assert "receive_admitted_seqpacket_packet" not in source


def test_legal_order_and_evidence_conversion() -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events)
    linux_operations = RecordingLinuxOperations(events)

    evidence = reattest_seqpacket_peer(
        operations, linux_operations, PRINCIPAL, release_spec()
    )

    assert evidence == KernelPeerEvidence(
        pid=PEER_PID,
        uid=1000,
        gid=1000,
        start_time=START_TIME,
        cgroup_dev=PRINCIPAL.cgroup_dev,
        cgroup_ino=PRINCIPAL.cgroup_ino,
        unit_generation=PRINCIPAL.unit_generation,
        invocation_id=PRINCIPAL.invocation_id,
        mcs_pair=PRINCIPAL.mcs_pair,
    )
    assert events[:3] == [
        ("socket_family",),
        ("socket_type",),
        ("peer_credentials",),
    ]
    assert events[3] == ("pidfd_open", PEER_PID, 0)
    assert events[-2:] == [("selinux_enforcing",), ("peer_security_context",)]


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_UNIX.value])
def test_wrong_socket_family_is_denied_before_credentials(family: object) -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, family=family)
    assert_denied(operations, RecordingLinuxOperations(events))
    assert events == [("socket_family",)]


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_SEQPACKET.value])
def test_wrong_socket_type_is_denied_before_credentials(kind: object) -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, kind=kind)
    assert_denied(operations, RecordingLinuxOperations(events))
    assert events == [("socket_family",), ("socket_type",)]


@pytest.mark.parametrize(
    "credentials",
    [
        (0, 1000, 1000),
        (PEER_PID, -1, 1000),
        (PEER_PID, 2**32, 1000),
        (PEER_PID, 1000, -1),
        (PEER_PID, 1000, 2**32),
        (True, 1000, 1000),
        (PEER_PID, True, 1000),
        (PEER_PID, 1000, True),
        [PEER_PID, 1000, 1000],
        (PEER_PID, 1000),
        (PEER_PID, 1000, 1000, 1),
    ],
)
def test_invalid_peer_credentials_are_denied_without_linux_access(
    credentials: object,
) -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, credentials=credentials)
    assert_denied(operations, RecordingLinuxOperations(events))
    assert events == [
        ("socket_family",),
        ("socket_type",),
        ("peer_credentials",),
    ]


@pytest.mark.parametrize(
    "values",
    [
        {"drift_at": 2},
        {"cgroup_stat": FdStat(18, 29, 0o40755, 1000, 1000)},
        {"pid1_unit_name": "session-8.scope"},
        {"pid1_unit_generation": 10},
        {"pid1_invocation_id": "2" * 32},
        {"peer_mcs_pair": "c0,c2"},
    ],
)
def test_linux_reattestation_drift_is_denied(values: dict[str, object]) -> None:
    events: list[tuple[object, ...]] = []
    assert_denied(
        RecordingOperations(events), RecordingLinuxOperations(events, **values)
    )
    assert ("selinux_enforcing",) not in events


def test_seqpacket_binds_one_final_pidfd_identity_without_capture_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[object, ...]] = []
    linux_operations = RecordingLinuxOperations(events, fresh_identity_per_reuse=True)
    captured: list[tuple[object, object]] = []
    original = seqpacket._attest_peer_principal_with_identity

    def counted(*args: object) -> tuple[object, object]:
        result = original(*args)
        captured.append(result)
        return result

    monkeypatch.setattr(seqpacket, "_attest_peer_principal_with_identity", counted)
    evidence = reattest_seqpacket_peer(
        RecordingOperations(events), linux_operations, PRINCIPAL, release_spec()
    )

    _, final_identity = captured[0]
    assert len(captured) == 1
    assert linux_operations.reuse_checks == 16
    assert final_identity is linux_operations.observed_identities[-1]
    assert evidence.start_time == final_identity.start_time


def test_last_pidfd_reuse_drift_returns_no_evidence_before_selinux() -> None:
    events: list[tuple[object, ...]] = []
    linux_operations = RecordingLinuxOperations(events, drift_at=16)

    assert_denied(RecordingOperations(events), linux_operations)
    assert linux_operations.reuse_checks == 16
    assert ("selinux_enforcing",) not in events
    assert ("peer_security_context",) not in events


@pytest.mark.parametrize("enforcing", [False, 0, 1, "true", None])
def test_non_enforcing_or_non_bool_selinux_state_is_denied(enforcing: object) -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, enforcing=enforcing)
    assert_denied(operations, RecordingLinuxOperations(events))
    assert events[-1] == ("selinux_enforcing",)


@pytest.mark.parametrize(
    "context",
    [
        None,
        "system_u:system_r:the_hive_agent_t:s0:c0,c1\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1\0\0",
        b"system_u:system_r:the_hive_agent_t\0:s0:c0,c1\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1\0extra",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1\0\xff",
        b"system_u::the_hive_agent_t:s0:c0,c1\0",
        b"system_u:system_r:wrong_agent_t:s0:c0,c1\0",
        b"system_u:system_r:the_hive_agent_t:s1:c0,c1\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c2\0",
        b"system_u:system_r:the_hive_agent_t:s0:\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1\xff",
    ],
)
def test_malformed_or_unbound_peer_security_context_is_denied(
    context: object,
) -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, context=context)
    assert_denied(operations, RecordingLinuxOperations(events))
    assert events[-2:] == [("selinux_enforcing",), ("peer_security_context",)]
    assert repr(context) not in repr(
        SeqpacketPeerError("seqpacket peer attestation failed")
    )


def test_peer_security_context_accepts_linux_name_max_bytes() -> None:
    events: list[tuple[object, ...]] = []
    fixed = b":system_r:the_hive_agent_t:s0:c1022,c1023\0"
    context = b"u" * (SO_PEERSEC_NAME_MAX_BYTES - len(fixed)) + fixed
    expected = replace(PRINCIPAL, mcs_pair="c1022,c1023")

    assert len(context) == SO_PEERSEC_NAME_MAX_BYTES
    evidence = reattest_seqpacket_peer(
        RecordingOperations(events, context=context),
        RecordingLinuxOperations(events, peer_mcs_pair=expected.mcs_pair),
        expected,
        release_spec(),
    )

    assert evidence.mcs_pair == "c1022,c1023"


def test_peer_security_context_rejects_linux_name_max_plus_one_before_decode() -> None:
    events: list[tuple[object, ...]] = []
    fixed = b":system_r:the_hive_agent_t:s0:c1022,c1023\0"
    context = b"u" + b"u" * (SO_PEERSEC_NAME_MAX_BYTES - len(fixed)) + fixed
    expected = replace(PRINCIPAL, mcs_pair="c1022,c1023")

    assert len(context) == SO_PEERSEC_NAME_MAX_BYTES + 1
    error = assert_denied(
        RecordingOperations(events, context=context),
        RecordingLinuxOperations(events, peer_mcs_pair=expected.mcs_pair),
        expected=expected,
    )

    assert events[-2:] == [("selinux_enforcing",), ("peer_security_context",)]
    marker = context[:-1].decode("ascii")
    assert marker not in str(error)
    assert marker not in repr(error)
    assert error.__cause__ is None


def test_peer_security_context_checks_size_before_decode() -> None:
    source = Path(seqpacket.__file__).read_text()
    tree = ast.parse(source)
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_peer_security_context"
    )
    function_source = ast.get_source_segment(source, function)
    assert function_source is not None
    decode_calls = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "decode"
    ]
    size_checks = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Compare)
        and any(
            isinstance(child, ast.Name) and child.id == "_MAX_SO_PEERSEC_BYTES"
            for child in ast.walk(node)
        )
    ]

    assert len(decode_calls) == 1
    assert len(size_checks) == 1
    assert size_checks[0].lineno < decode_calls[0].lineno
    assert function_source.index("_MAX_SO_PEERSEC_BYTES") < function_source.index(
        ".decode("
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("agent_domain", "the_hive_agent_exec_t"),
        ("agent_domain", "unconfined_t"),
        ("agent_domain", None),
        ("socket_type", "untrusted_runtime_t"),
    ],
)
def test_release_or_principal_validation_is_bounded_before_evidence(
    field: str, value: object
) -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events)
    release = replace(release_spec(), **{field: value})
    assert_denied(operations, RecordingLinuxOperations(events), release=release)
    assert events == []


def test_principal_binding_validation_is_bounded_before_evidence() -> None:
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events)
    invalid = replace(PRINCIPAL, mcs_pair="not-mcs")
    assert_denied(operations, RecordingLinuxOperations(events), expected=invalid)
    assert events == []


def test_public_surface_is_exact() -> None:
    assert seqpacket.__all__ == (
        "SeqpacketPacketCode",
        "SeqpacketPacketError",
        "SeqpacketRequestCode",
        "SeqpacketRequestError",
        "SeqpacketRouteCode",
        "SeqpacketRouteError",
        "SeqpacketPeerError",
        "SeqpacketAgentStartError",
        "SeqpacketPeerOperations",
        "PreEnvelopeSeqpacketPeerOperations",
        "admit_connected_seqpacket_peer",
        "receive_admitted_seqpacket_request",
        "reattest_agent_start_peer",
        "reattest_pre_envelope_agent_start_peer",
        "reattest_connected_pre_envelope_agent_start_peer",
        "reattest_seqpacket_peer",
        "lease_agent_start_listener",
        "serve_connected_agent_start_once",
    )


def test_seqpacket_source_limits_socket_io_to_the_approved_paths() -> None:
    source = Path(seqpacket.__file__).read_text()
    tree = ast.parse(source)

    forbidden_imports = (
        "fleet_home_broker_transport",
        "fleet_home_broker_client",
        "subprocess",
        "systemd",
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(
                not any(fragment in alias.name for fragment in forbidden_imports)
                for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            assert not any(
                fragment in (node.module or "") for fragment in forbidden_imports
            )

    wal_imports = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module == "the_hive.fleet_home_broker_wal"
    ]
    assert len(wal_imports) == 1
    assert [alias.name for alias in wal_imports[0].names] == [
        "WalOperations",
        "_lookup_active_principal_binding",
    ]

    dispatch_imports = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module == "the_hive.fleet_home_broker_dispatch"
    ]
    assert len(dispatch_imports) == 1
    assert [alias.name for alias in dispatch_imports[0].names] == [
        "BrokerDispatchCommand"
    ]

    socket_adapter = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef)
        and node.name == "_ConnectedSeqpacketSocketOptions"
    )
    acquire_pidfd = next(
        node
        for node in socket_adapter.body
        if isinstance(node, ast.FunctionDef) and node.name == "acquire_peer_pidfd"
    )
    pidfd_cleanup_calls = [
        node
        for node in ast.walk(acquire_pidfd)
        if isinstance(node, ast.Call) and ast.unparse(node) == "os.close(fd)"
    ]
    assert len(pidfd_cleanup_calls) == 1
    permitted_calls = set(pidfd_cleanup_calls)
    agent_start_io = {
        "_check_activation_pidfd_id": {"close"},
        "_lease_systemd_activated_socket": {"socket", "close"},
        "lease_agent_start_listener": {"setblocking"},
        "_wait_agent_start_io": {"poll"},
        "send_agent_start": {"sendmsg"},
        "serve_connected_agent_start_once": {"fileno", "close"},
    }
    for function in ast.walk(tree):
        if isinstance(function, ast.FunctionDef) and function.name in agent_start_io:
            permitted_calls.update(
                node
                for node in ast.walk(function)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in agent_start_io[function.name]
            )

    forbidden_call_names = {
        "socket",
        "socketpair",
        "bind",
        "listen",
        "accept",
        "connect",
        "recv",
        "recvfrom",
        "recv_into",
        "recvmsg_into",
        "peek",
        "read",
        "makefile",
        "send",
        "sendmsg",
        "settimeout",
        "gettimeout",
        "setblocking",
        "getblocking",
        "shutdown",
        "close",
        "detach",
        "dup",
        "fileno",
        "select",
        "poll",
        "thread",
        "lock",
        "serve_once",
        "dispatch_request",
        "resolve_principal",
        "execute",
        "handle",
        "send_frame",
        "receive_frame",
        "receive_attested_home",
        "append_status",
        "begin_offline_transaction",
        "openat2",
        "mkdirat",
        "recovery",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            called_name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else (node.func.id if isinstance(node.func, ast.Name) else None)
            )
            assert called_name not in forbidden_call_names or node in permitted_calls

    receive_functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "receive_admitted_seqpacket_request"
    ]
    assert len(receive_functions) == 1
    assert not any(
        isinstance(node, ast.FunctionDef)
        and node.name == "receive_admitted_seqpacket_packet"
        for node in tree.body
    )
    receive_function = receive_functions[0]
    receive_source = ast.get_source_segment(source, receive_function)
    assert receive_source is not None
    assert ast.unparse(receive_function.returns) == (
        "tuple[KernelPeerEvidence, BrokerDispatchCommand]"
    )

    admission_calls = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "admit_connected_seqpacket_peer"
    ]
    assert len(admission_calls) == 1
    assert len(admission_calls[0].args) == 5
    assert ast.unparse(admission_calls[0].args[0]) == "connection"

    recvmsg_calls = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "recvmsg"
    ]
    assert len(recvmsg_calls) == 1
    recvmsg_call = recvmsg_calls[0]
    assert isinstance(recvmsg_call.func.value, ast.Name)
    assert recvmsg_call.func.value.id == "connection"
    assert len(recvmsg_call.args) == 2
    assert not recvmsg_call.keywords
    assert ast.unparse(recvmsg_call) == (
        "connection.recvmsg(MAX_CHPB_MESSAGE_BYTES + 1, 0)"
    )
    assert admission_calls[0].lineno < recvmsg_call.lineno

    decode_calls = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "decode_chpb_message"
    ]
    assert len(decode_calls) == 1
    assert len(decode_calls[0].args) == 1
    assert not decode_calls[0].keywords
    assert ast.unparse(decode_calls[0].args[0]) == "payload"
    assert recvmsg_call.lineno < decode_calls[0].lineno

    packet_raises = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Raise)
        and node.exc is not None
        and "SeqpacketPacketError" in ast.unparse(node.exc)
    ]
    assert packet_raises
    assert recvmsg_call.lineno < min(node.lineno for node in packet_raises)
    assert max(node.lineno for node in packet_raises) < decode_calls[0].lineno

    role_gates = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.If)
        and ast.unparse(node.test) == "type(message) is BrokerReply"
    ]
    request_raises = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Raise)
        and node.exc is not None
        and ast.unparse(node.exc)
        == "SeqpacketRequestError(SeqpacketRequestCode.NOT_REQUEST)"
    ]
    command_calls = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "BrokerDispatchCommand"
    ]
    assert len(command_calls) == 1
    assert [ast.unparse(arg) for arg in command_calls[0].args] == [
        "principal",
        "message",
        "sha256(payload).hexdigest()",
        "None",
    ]
    assert command_calls[0].keywords == []
    returns = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Return)
        and node.value is not None
        and ast.unparse(node.value)
        == "(evidence, BrokerDispatchCommand(principal, message, sha256(payload).hexdigest(), None))"
    ]
    assert (
        len(role_gates)
        == len(request_raises)
        == len(command_calls)
        == len(returns)
        == 1
    )
    assert decode_calls[0].lineno < role_gates[0].lineno
    assert role_gates[0].lineno <= request_raises[0].lineno
    assert request_raises[0].lineno < command_calls[0].lineno
    assert command_calls[0].lineno == returns[0].lineno
    assert command_calls[0] in ast.walk(returns[0])

    route_gates = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.If)
        and ast.unparse(node.test)
        == "type(message) not in (AttestHomeRequest, QueryTransactionRequest, "
        "GetTerminalResultRequest)"
    ]
    route_raises = [
        node
        for node in ast.walk(receive_function)
        if isinstance(node, ast.Raise)
        and node.exc is not None
        and ast.unparse(node.exc)
        == "SeqpacketRouteError(SeqpacketRouteCode.FORBIDDEN_REQUEST_KIND)"
    ]
    assert len(route_gates) == len(route_raises) == 1
    assert request_raises[0].lineno < route_gates[0].lineno
    assert route_gates[0].lineno <= route_raises[0].lineno
    assert route_raises[0].lineno < returns[0].lineno

    receive_callers = [
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and recvmsg_call in ast.walk(node)
    ]
    assert receive_callers == ["receive_admitted_seqpacket_request"]

    assert not any(
        isinstance(
            node,
            (ast.For, ast.AsyncFor, ast.While, ast.Await, ast.Yield, ast.YieldFrom),
        )
        for node in ast.walk(receive_function)
    )
    forbidden_receive_call_names = {
        "recv",
        "recvfrom",
        "recv_into",
        "recvmsg_into",
        "peek",
        "read",
        "makefile",
        "send",
        "sendmsg",
        "settimeout",
        "gettimeout",
        "setblocking",
        "getblocking",
        "shutdown",
        "close",
        "detach",
        "dup",
        "fileno",
        "select",
        "poll",
        "thread",
        "lock",
        "decode",
        "loads",
        "dumps",
        "validate_chpb_message",
        "dispatch_request",
    }
    for node in ast.walk(receive_function):
        if not isinstance(node, ast.Call):
            continue
        called_name = (
            node.func.attr
            if isinstance(node.func, ast.Attribute)
            else (node.func.id if isinstance(node.func, ast.Name) else None)
        )
        assert called_name not in forbidden_receive_call_names
    for term in ("SCM_RIGHTS", "CMSG_", "schema", "request_type"):
        assert term not in receive_source

    getpeername_calls = [
        node
        for node in ast.walk(socket_adapter)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "getpeername"
    ]
    getsockopt_calls = [
        node
        for node in ast.walk(socket_adapter)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "getsockopt"
    ]
    assert len(getpeername_calls) == 1
    assert len(getsockopt_calls) == 3
    assert [ast.unparse(node) for node in getsockopt_calls] == [
        "self._connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size)",
        "self._connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERSEC, _MAX_SO_PEERSEC_BYTES)",
        "self._connection.getsockopt(socket.SOL_SOCKET, _peer_pidfd_socket_option())",
    ]

    source_terms = (
        "ScmFrame",
        "BrokerPeer",
        "BrokerTransportResponse",
        "ChpbMessage",
        "ResourceEvidenceV2",
        "StartGrant",
    )
    assert not any(term in source for term in source_terms)
    assert "receive_admitted_seqpacket_message" not in source
    for allowed_type in (
        "AttestHomeRequest",
        "QueryTransactionRequest",
        "GetTerminalResultRequest",
    ):
        assert source.count(allowed_type) == 2
    for forbidden_type in (
        "ProvisionHomeRequest",
        "ReplaceHomeRequest",
        "DeprovisionHomeRequest",
        "BrokerRequest",
    ):
        assert forbidden_type not in source
    assert "receive_admitted_seqpacket_packet" not in source
    assert "_PidfdIdentityCapture" not in source
    assert not any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name in {"__getattr__", "pidfd_reuse_check"}
        for node in ast.walk(tree)
    )
    private_attestation_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_attest_peer_principal_with_identity"
    ]
    assert len(private_attestation_calls) == 1


def test_seqpacket_packet_error_codes_are_stable() -> None:
    code_type = getattr(seqpacket, "SeqpacketPacketCode")
    error_type = getattr(seqpacket, "SeqpacketPacketError")
    expected = (
        ("RECEIVE_FAILED", "seqpacket_packet_receive_failed"),
        ("CONTROL_TRUNCATED", "seqpacket_packet_control_truncated"),
        ("ANCILLARY_PRESENT", "seqpacket_packet_ancillary_present"),
        ("PAYLOAD_TRUNCATED", "seqpacket_packet_payload_truncated"),
        ("ZERO_LENGTH_OR_EOF", "seqpacket_packet_zero_length_or_eof"),
        ("TOO_LARGE", "seqpacket_packet_too_large"),
    )

    assert [(code.name, code.value) for code in code_type] == list(expected)
    for name, value in expected:
        code = getattr(code_type, name)
        error = error_type(code)
        assert type(error) is error_type
        assert error.code is code
        assert str(error) == value
        assert error.args == (value,)
        assert error.__cause__ is None


def test_seqpacket_request_error_codes_are_stable() -> None:
    code_type = getattr(seqpacket, "SeqpacketRequestCode")
    error_type = getattr(seqpacket, "SeqpacketRequestError")
    expected = (("NOT_REQUEST", "seqpacket_request_not_request"),)

    assert [(code.name, code.value) for code in code_type] == list(expected)
    code = getattr(code_type, "NOT_REQUEST")
    error = error_type(code)
    assert type(error) is error_type
    assert error.code is code
    assert str(error) == code.value
    assert error.args == (code.value,)
    assert error.__cause__ is None


def test_seqpacket_route_error_codes_are_stable() -> None:
    code_type = getattr(seqpacket, "SeqpacketRouteCode")
    error_type = getattr(seqpacket, "SeqpacketRouteError")
    expected = (
        (
            "FORBIDDEN_REQUEST_KIND",
            "seqpacket_route_forbidden_request_kind",
        ),
    )

    assert [(code.name, code.value) for code in code_type] == list(expected)
    code = getattr(code_type, "FORBIDDEN_REQUEST_KIND")
    error = error_type(code)
    assert type(error) is error_type
    assert error.code is code
    assert str(error) == code.value
    assert error.args == (code.value,)
    assert error.__cause__ is None


def test_receive_admitted_seqpacket_request_accepts_exact_agent_route_set_after_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    assert (
        get_type_hints(receive)["return"]
        == tuple[
            KernelPeerEvidence,
            BrokerDispatchCommand,
        ]
    )
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    expected = BindingExpectation(
        PRINCIPAL.agent_id,
        PRINCIPAL.manifest_generation,
        PRINCIPAL.unit_generation,
        7,
        "a" * 64,
        PRINCIPAL.fencing_epoch,
    )
    requests = (
        AttestHomeRequest(
            CHPB_PROTOCOL,
            ChpbMessageKind.ATTEST_HOME,
            "2" * 32,
            "3" * 32,
            expected,
        ),
        QueryTransactionRequest(
            CHPB_PROTOCOL,
            ChpbMessageKind.QUERY_TRANSACTION,
            "2" * 32,
            "3" * 32,
            expected,
        ),
        GetTerminalResultRequest(
            CHPB_PROTOCOL,
            ChpbMessageKind.GET_TERMINAL_RESULT,
            "2" * 32,
            "3" * 32,
            expected,
        ),
    )
    canonical_decode = seqpacket.decode_chpb_message
    canonical_lookup = seqpacket._lookup_active_principal_binding
    lookup_principals: list[PrincipalBinding | None] = []

    def recording_lookup(*args: object) -> PrincipalBinding | None:
        principal = canonical_lookup(*args)
        lookup_principals.append(principal)
        return principal

    monkeypatch.setattr(
        seqpacket,
        "_lookup_active_principal_binding",
        recording_lookup,
    )
    expected_evidence = KernelPeerEvidence(
        PEER_PID,
        1000,
        1000,
        START_TIME,
        PRINCIPAL.cgroup_dev,
        PRINCIPAL.cgroup_ino,
        PRINCIPAL.unit_generation,
        PRINCIPAL.invocation_id,
        PRINCIPAL.mcs_pair,
    )

    for request in requests:
        events: list[tuple[object, ...]] = []
        decoded: list[object] = []
        payload = encode_chpb_message(request)

        def recording_decode(raw: bytes):
            events.append(("decode", raw))
            value = canonical_decode(raw)
            decoded.append(value)
            return value

        monkeypatch.setattr(seqpacket, "decode_chpb_message", recording_decode)
        connection = RecordingConnectedSocket(
            events, recv_result=(payload, [], 0, object())
        )
        wal_operations = seeded_active_wal(PRINCIPAL)

        evidence, command = receive(
            connection,
            RecordingEnforcementOperations(events),
            RecordingLinuxOperations(events),
            wal_operations,
            release_spec(),
        )

        recv_event = ("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0)
        decode_event = ("decode", payload)
        assert evidence == expected_evidence
        assert type(command) is BrokerDispatchCommand
        assert command.principal is lookup_principals[-1]
        assert command.request is decoded[0]
        assert type(command.request) is type(request)
        assert command.request == request
        assert command.request_digest == sha256(payload).hexdigest()
        assert command.plan is None
        assert [event for event in events if event[0] == "recvmsg"] == [recv_event]
        assert [event for event in events if event[0] == "decode"] == [decode_event]
        assert events.index(
            ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255)
        ) < events.index(recv_event)
        assert events.index(recv_event) < events.index(decode_event)
        assert events[-1] == decode_event
        assert wal_operations.events == ["read"]


@pytest.mark.parametrize(
    ("request_type", "kind", "operation"),
    (
        (
            ProvisionHomeRequest,
            ChpbMessageKind.PROVISION_HOME,
            ChpbTransactionOperation.PROVISION,
        ),
        (
            ReplaceHomeRequest,
            ChpbMessageKind.REPLACE_HOME,
            ChpbTransactionOperation.REPLACE,
        ),
        (
            DeprovisionHomeRequest,
            ChpbMessageKind.DEPROVISION_HOME,
            ChpbTransactionOperation.DEPROVISION,
        ),
    ),
)
def test_receive_admitted_seqpacket_request_rejects_non_agent_route_after_decode(
    monkeypatch: pytest.MonkeyPatch,
    request_type: type,
    kind: ChpbMessageKind,
    operation: ChpbTransactionOperation,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    code_type = getattr(seqpacket, "SeqpacketRouteCode")
    error_type = getattr(seqpacket, "SeqpacketRouteError")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    transaction_id = "3" * 32
    expected = BindingExpectation(
        PRINCIPAL.agent_id,
        PRINCIPAL.manifest_generation,
        PRINCIPAL.unit_generation,
        7,
        "a" * 64,
        PRINCIPAL.fencing_epoch,
    )
    binding = TransactionBinding(
        operation,
        transaction_id,
        "4" * 32,
        PRINCIPAL,
        PolicyBinding(7, "a" * 64),
    )
    request = request_type(
        CHPB_PROTOCOL,
        kind,
        "2" * 32,
        transaction_id,
        expected,
        binding,
    )
    payload = encode_chpb_message(request)
    canonical_decode = seqpacket.decode_chpb_message
    decoded: list[object] = []

    def recording_decode(raw: bytes):
        events.append(("decode", raw))
        value = canonical_decode(raw)
        decoded.append(value)
        return value

    monkeypatch.setattr(seqpacket, "decode_chpb_message", recording_decode)
    connection = RecordingConnectedSocket(
        events, recv_result=(payload, [], 0, object())
    )
    wal_operations = seeded_active_wal(PRINCIPAL)

    with pytest.raises(error_type) as caught:
        receive(
            connection,
            RecordingEnforcementOperations(events),
            RecordingLinuxOperations(events),
            wal_operations,
            release_spec(),
        )

    expected_code = getattr(code_type, "FORBIDDEN_REQUEST_KIND")
    recv_event = ("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0)
    decode_event = ("decode", payload)
    assert type(decoded[0]) is request_type
    assert caught.value.code is expected_code
    assert str(caught.value) == expected_code.value
    assert caught.value.args == (expected_code.value,)
    assert caught.value.__cause__ is None
    assert [event for event in events if event[0] == "recvmsg"] == [recv_event]
    assert [event for event in events if event[0] == "decode"] == [decode_event]
    assert events.index(
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255)
    ) < events.index(recv_event)
    assert events.index(recv_event) < events.index(decode_event)
    assert events[-1] == decode_event
    assert wal_operations.events == ["read"]


def test_receive_admitted_seqpacket_request_admits_reads_once_then_decodes_canonical_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    request = AttestHomeRequest(
        CHPB_PROTOCOL,
        ChpbMessageKind.ATTEST_HOME,
        "2" * 32,
        "3" * 32,
        BindingExpectation(
            PRINCIPAL.agent_id,
            PRINCIPAL.manifest_generation,
            PRINCIPAL.unit_generation,
            7,
            "a" * 64,
            PRINCIPAL.fencing_epoch,
        ),
    )
    payload = encode_chpb_message(request)
    canonical_decode = seqpacket.decode_chpb_message

    def recording_decode(raw: bytes):
        events.append(("decode", raw))
        return canonical_decode(raw)

    monkeypatch.setattr(seqpacket, "decode_chpb_message", recording_decode)
    connection = RecordingConnectedSocket(
        events, recv_result=(payload, [], 0, object())
    )
    enforcement_operations = RecordingEnforcementOperations(events)
    linux_operations = RecordingLinuxOperations(events)
    wal_operations = seeded_active_wal(PRINCIPAL)

    evidence, command = receive(
        connection,
        enforcement_operations,
        linux_operations,
        wal_operations,
        release_spec(),
    )

    assert evidence == KernelPeerEvidence(
        PEER_PID,
        1000,
        1000,
        START_TIME,
        PRINCIPAL.cgroup_dev,
        PRINCIPAL.cgroup_ino,
        PRINCIPAL.unit_generation,
        PRINCIPAL.invocation_id,
        PRINCIPAL.mcs_pair,
    )
    assert type(command) is BrokerDispatchCommand
    assert command.principal == PRINCIPAL
    assert type(command.request) is AttestHomeRequest
    assert command.request == request
    assert command.request_digest == sha256(payload).hexdigest()
    assert command.plan is None
    recv_events = [event for event in events if event[0] == "recvmsg"]
    assert recv_events == [("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0)]
    assert [event for event in events if event[0] == "decode"] == [("decode", payload)]
    assert events.index(
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255)
    ) < events.index(recv_events[0])
    assert events.index(recv_events[0]) < events.index(("decode", payload))
    assert events[-1] == ("decode", payload)


def test_receive_admitted_seqpacket_request_rejects_canonical_reply_after_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    code_type = getattr(seqpacket, "SeqpacketRequestCode")
    error_type = getattr(seqpacket, "SeqpacketRequestError")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    reply = BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        "2" * 32,
        BrokerResultCode.INVALID_MESSAGE,
        None,
        None,
    )
    payload = encode_chpb_message(reply)
    canonical_decode = seqpacket.decode_chpb_message

    def recording_decode(raw: bytes):
        events.append(("decode", raw))
        return canonical_decode(raw)

    monkeypatch.setattr(seqpacket, "decode_chpb_message", recording_decode)
    connection = RecordingConnectedSocket(
        events, recv_result=(payload, [], 0, object())
    )

    with pytest.raises(error_type) as caught:
        receive(
            connection,
            RecordingEnforcementOperations(events),
            RecordingLinuxOperations(events),
            seeded_active_wal(PRINCIPAL),
            release_spec(),
        )

    expected_code = getattr(code_type, "NOT_REQUEST")
    error = caught.value
    assert type(error) is error_type
    assert error.code is expected_code
    assert str(error) == expected_code.value
    assert error.args == (expected_code.value,)
    assert error.__cause__ is None
    recv_event = ("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0)
    decode_event = ("decode", payload)
    assert [event for event in events if event[0] == "recvmsg"] == [recv_event]
    assert [event for event in events if event[0] == "decode"] == [decode_event]
    assert events.index(
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255)
    ) < events.index(recv_event)
    assert events.index(recv_event) < events.index(decode_event)
    assert events[-1] == decode_event


def test_receive_admitted_seqpacket_request_stops_before_read_and_decode_when_admission_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)

    def unreachable_decode(raw: bytes):
        raise AssertionError(raw)

    monkeypatch.setattr(
        seqpacket, "decode_chpb_message", unreachable_decode, raising=False
    )
    cases = (
        {"release": release_spec(agent_domain=None)},
        {"connection": {"peername_error": OSError("disconnected")}},
        {"linux": {"drift_at": 2}},
        {"wal": RecordingWalOperations()},
        {"enforcement": {"value": False}},
        {"connection": {"peersec": b"bad\0"}},
    )

    for case in cases:
        events: list[tuple[object, ...]] = []
        connection = RecordingConnectedSocket(events, **case.get("connection", {}))
        enforcement_operations = RecordingEnforcementOperations(
            events, **case.get("enforcement", {})
        )
        linux_operations = RecordingLinuxOperations(events, **case.get("linux", {}))
        wal_operations = case.get("wal", seeded_active_wal(PRINCIPAL))
        release = case.get("release", release_spec())

        with pytest.raises(SeqpacketPeerError) as caught:
            receive(
                connection,
                enforcement_operations,
                linux_operations,
                wal_operations,
                release,
            )
        assert type(caught.value) is SeqpacketPeerError
        assert str(caught.value) == "seqpacket peer attestation failed"
        assert repr(caught.value) == (
            "SeqpacketPeerError('seqpacket peer attestation failed')"
        )
        assert caught.value.__cause__ is None
        assert not any(event[0] == "recvmsg" for event in events)


def test_receive_admitted_seqpacket_request_maps_recvmsg_failures_and_malformed_results_before_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    code_type = getattr(seqpacket, "SeqpacketPacketCode")
    error_type = getattr(seqpacket, "SeqpacketPacketError")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)

    def unreachable_decode(raw: bytes):
        raise AssertionError(raw)

    monkeypatch.setattr(
        seqpacket, "decode_chpb_message", unreachable_decode, raising=False
    )
    marker = "recvmsg-secret-marker"
    cases = (
        {"recv_error": OSError(marker)},
        {"recv_result": object()},
        {"recv_result": (b"payload", [], 0)},
        {"recv_result": (bytearray(b"payload"), [], 0, object())},
        {"recv_result": (b"payload", (), 0, object())},
        {"recv_result": (b"payload", [], True, object())},
        {"recv_result": (b"payload", [], object(), object())},
    )
    expected_code = getattr(code_type, "RECEIVE_FAILED")

    for case in cases:
        events: list[tuple[object, ...]] = []
        connection = RecordingConnectedSocket(events, **case)
        with pytest.raises(error_type) as caught:
            receive(
                connection,
                RecordingEnforcementOperations(events),
                RecordingLinuxOperations(events),
                seeded_active_wal(PRINCIPAL),
                release_spec(),
            )
        assert caught.value.code is expected_code
        assert str(caught.value) == expected_code.value
        assert repr(caught.value) == (
            "SeqpacketPacketError('seqpacket_packet_receive_failed')"
        )
        assert caught.value.__cause__ is None
        assert marker not in str(caught.value)
        assert marker not in repr(caught.value)
        assert [event for event in events if event[0] == "recvmsg"] == [
            ("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0)
        ]


def test_receive_admitted_seqpacket_request_rejects_ancillary_and_truncation_before_decode_in_stable_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    code_type = getattr(seqpacket, "SeqpacketPacketCode")
    error_type = getattr(seqpacket, "SeqpacketPacketError")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)

    def unreachable_decode(raw: bytes):
        raise AssertionError(raw)

    monkeypatch.setattr(
        seqpacket, "decode_chpb_message", unreachable_decode, raising=False
    )
    cases = (
        (
            (
                b"x",
                [("inert",)],
                int(socket.MSG_CTRUNC) | int(socket.MSG_TRUNC),
                object(),
            ),
            "CONTROL_TRUNCATED",
        ),
        (
            (b"x", [("inert",)], int(socket.MSG_TRUNC), object()),
            "ANCILLARY_PRESENT",
        ),
        ((b"x", [], int(socket.MSG_TRUNC), object()), "PAYLOAD_TRUNCATED"),
    )

    for recv_result, expected_name in cases:
        events: list[tuple[object, ...]] = []
        connection = RecordingConnectedSocket(events, recv_result=recv_result)
        with pytest.raises(error_type) as caught:
            receive(
                connection,
                RecordingEnforcementOperations(events),
                RecordingLinuxOperations(events),
                seeded_active_wal(PRINCIPAL),
                release_spec(),
            )
        expected_code = getattr(code_type, expected_name)
        assert caught.value.code is expected_code
        assert caught.value.__cause__ is None
        assert len([event for event in events if event[0] == "recvmsg"]) == 1


def test_receive_admitted_seqpacket_request_enforces_packet_size_boundaries_before_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    code_type = getattr(seqpacket, "SeqpacketPacketCode")
    error_type = getattr(seqpacket, "SeqpacketPacketError")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    request = AttestHomeRequest(
        CHPB_PROTOCOL,
        ChpbMessageKind.ATTEST_HOME,
        "2" * 32,
        "3" * 32,
        BindingExpectation(
            PRINCIPAL.agent_id,
            PRINCIPAL.manifest_generation,
            PRINCIPAL.unit_generation,
            7,
            "a" * 64,
            PRINCIPAL.fencing_epoch,
        ),
    )
    decode_calls: list[bytes] = []

    def recording_decode(raw: bytes):
        decode_calls.append(raw)
        return request

    monkeypatch.setattr(
        seqpacket, "decode_chpb_message", recording_decode, raising=False
    )
    expected_evidence = KernelPeerEvidence(
        PEER_PID,
        1000,
        1000,
        START_TIME,
        PRINCIPAL.cgroup_dev,
        PRINCIPAL.cgroup_ino,
        PRINCIPAL.unit_generation,
        PRINCIPAL.invocation_id,
        PRINCIPAL.mcs_pair,
    )

    for payload in (b"x", b"x" * MAX_CHPB_MESSAGE_BYTES):
        events: list[tuple[object, ...]] = []
        result = receive(
            RecordingConnectedSocket(events, recv_result=(payload, [], 0, object())),
            RecordingEnforcementOperations(events),
            RecordingLinuxOperations(events),
            seeded_active_wal(PRINCIPAL),
            release_spec(),
        )
        assert result[0] == expected_evidence
        assert type(result[1]) is BrokerDispatchCommand
        assert result[1].principal == PRINCIPAL
        assert result[1].request is request
        assert result[1].request_digest == sha256(payload).hexdigest()
        assert result[1].plan is None
        assert decode_calls == [payload]
        decode_calls.clear()

    cases = (
        (b"", 0, "ZERO_LENGTH_OR_EOF"),
        (b"x" * (MAX_CHPB_MESSAGE_BYTES + 1), 0, "TOO_LARGE"),
        (
            b"x" * (MAX_CHPB_MESSAGE_BYTES + 1),
            int(socket.MSG_TRUNC),
            "PAYLOAD_TRUNCATED",
        ),
    )
    for payload, flags, expected_name in cases:
        events: list[tuple[object, ...]] = []
        with pytest.raises(error_type) as caught:
            receive(
                RecordingConnectedSocket(
                    events, recv_result=(payload, [], flags, object())
                ),
                RecordingEnforcementOperations(events),
                RecordingLinuxOperations(events),
                seeded_active_wal(PRINCIPAL),
                release_spec(),
            )
        assert caught.value.code is getattr(code_type, expected_name)
        assert caught.value.__cause__ is None
        assert decode_calls == []


def test_receive_admitted_seqpacket_request_repeats_fresh_admission_read_and_decode_without_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    events: list[tuple[object, ...]] = []
    request_one = AttestHomeRequest(
        CHPB_PROTOCOL,
        ChpbMessageKind.ATTEST_HOME,
        "2" * 32,
        "3" * 32,
        BindingExpectation(
            PRINCIPAL.agent_id,
            PRINCIPAL.manifest_generation,
            PRINCIPAL.unit_generation,
            7,
            "a" * 64,
            PRINCIPAL.fencing_epoch,
        ),
    )
    request_two = AttestHomeRequest(
        CHPB_PROTOCOL,
        ChpbMessageKind.ATTEST_HOME,
        "4" * 32,
        "3" * 32,
        BindingExpectation(
            PRINCIPAL.agent_id,
            PRINCIPAL.manifest_generation,
            PRINCIPAL.unit_generation,
            7,
            "a" * 64,
            PRINCIPAL.fencing_epoch,
        ),
    )
    payload_one = encode_chpb_message(request_one)
    payload_two = encode_chpb_message(request_two)
    canonical_decode = seqpacket.decode_chpb_message

    def recording_decode(raw: bytes):
        events.append(("decode", raw))
        return canonical_decode(raw)

    monkeypatch.setattr(seqpacket, "decode_chpb_message", recording_decode)
    connection_one = RecordingConnectedSocket(
        events, recv_result=(payload_one, [], 0, object())
    )
    connection_two = RecordingConnectedSocket(
        events, recv_result=(payload_two, [], 0, object())
    )
    enforcement_operations = RecordingEnforcementOperations(events)
    linux_operations = RecordingLinuxOperations(events, fresh_identity_per_reuse=True)
    wal_operations = seeded_active_wal(PRINCIPAL)

    result_one = receive(
        connection_one,
        enforcement_operations,
        linux_operations,
        wal_operations,
        release_spec(),
    )
    result_two = receive(
        connection_two,
        enforcement_operations,
        linux_operations,
        wal_operations,
        release_spec(),
    )

    expected_evidence = KernelPeerEvidence(
        PEER_PID,
        1000,
        1000,
        START_TIME,
        PRINCIPAL.cgroup_dev,
        PRINCIPAL.cgroup_ino,
        PRINCIPAL.unit_generation,
        PRINCIPAL.invocation_id,
        PRINCIPAL.mcs_pair,
    )
    assert result_one[0] == expected_evidence
    assert result_two[0] == expected_evidence
    command_one = result_one[1]
    command_two = result_two[1]
    assert type(command_one) is BrokerDispatchCommand
    assert type(command_two) is BrokerDispatchCommand
    assert command_one.request == request_one
    assert command_two.request == request_two
    assert command_one.request_digest == sha256(payload_one).hexdigest()
    assert command_two.request_digest == sha256(payload_two).hexdigest()
    assert command_one.plan is command_two.plan is None
    assert linux_operations.reuse_checks == 32
    assert len(linux_operations.observed_identities) == 32
    assert wal_operations.events == ["read", "read"]
    socket_events = [
        event
        for event in events
        if event[0]
        in {"family", "type", "getpeername", "getsockopt", "enforcing", "recvmsg"}
    ]
    one_sequence = [
        ("family",),
        ("type",),
        ("getpeername",),
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        ("enforcing",),
        ("getsockopt", socket.SOL_SOCKET, socket.SO_PEERSEC, 255),
        ("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0),
    ]
    assert socket_events == one_sequence + one_sequence
    assert len([event for event in events if event[0] == "recvmsg"]) == 2
    decode_events = [event for event in events if event[0] == "decode"]
    assert decode_events == [("decode", payload_one), ("decode", payload_two)]
    recv_positions = [
        index for index, event in enumerate(events) if event[0] == "recvmsg"
    ]
    decode_positions = [
        index for index, event in enumerate(events) if event[0] == "decode"
    ]
    assert recv_positions[0] < decode_positions[0]
    assert decode_positions[0] < recv_positions[1]
    assert recv_positions[1] < decode_positions[1]
    assert events[-1] == decode_events[1]
    assert not any(
        event[0]
        in {
            "settimeout",
            "gettimeout",
            "setblocking",
            "getblocking",
            "shutdown",
            "detach",
            "dup",
            "fileno",
            "makefile",
            "recv",
            "recvfrom",
            "recv_into",
            "recvmsg_into",
            "send",
            "sendmsg",
        }
        for event in events
    )


def test_receive_admitted_seqpacket_request_propagates_canonical_decode_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    receive = getattr(seqpacket, "receive_admitted_seqpacket_request")
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    message = BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        "2" * 32,
        BrokerResultCode.INVALID_MESSAGE,
        None,
        None,
    )
    canonical_decode = seqpacket.decode_chpb_message
    cases = (
        (b"\xff", ChpbValidationCode.INVALID_UTF8),
        (encode_chpb_message(message)[:-1], ChpbValidationCode.NON_CANONICAL),
    )

    for payload, expected_code in cases:
        events: list[tuple[object, ...]] = []

        def recording_decode(raw: bytes):
            events.append(("decode", raw))
            return canonical_decode(raw)

        monkeypatch.setattr(seqpacket, "decode_chpb_message", recording_decode)
        connection = RecordingConnectedSocket(
            events, recv_result=(payload, [], 0, object())
        )
        with pytest.raises(ChpbValidationError) as caught:
            receive(
                connection,
                RecordingEnforcementOperations(events),
                RecordingLinuxOperations(events),
                seeded_active_wal(PRINCIPAL),
                release_spec(),
            )

        error = caught.value
        assert type(error) is ChpbValidationError
        assert error.code is expected_code
        assert str(error) == expected_code.value
        assert error.args == (expected_code.value,)
        assert error.__cause__ is None
        recv_events = [event for event in events if event[0] == "recvmsg"]
        assert recv_events == [("recvmsg", MAX_CHPB_MESSAGE_BYTES + 1, 0)]
        assert [event for event in events if event[0] == "decode"] == [
            ("decode", payload)
        ]
        assert events.index(recv_events[0]) < events.index(("decode", payload))
        assert events[-1] == ("decode", payload)


def test_agent_start_peer_reattestation_binds_so_peercred_and_peersec():
    unit_name = "the-hive-agent@c0\\x2cc1.service"
    control_group = f"/user.slice/user-1000.slice/{unit_name}"
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, credentials=(PEER_PID, 1000, 1001))
    linux_operations = RecordingLinuxOperations(
        events,
        proc_control_group=control_group,
        pid1_unit_name=unit_name,
        pid1_control_group=control_group,
    )

    result = reattest_agent_start_peer(
        operations, linux_operations, agent_start_envelope()
    )

    assert result.pid == PEER_PID
    assert result.uid == 1000
    assert result.gid == 1001
    assert result.start_time == START_TIME
    assert result.unit_name == unit_name
    assert result.service_generation == 9
    assert result.mcs_pair == "c0,c1"
    assert result.selinux_context == EXPECTED_LABEL[:-1].decode("utf-8")
    assert ("peer_credentials",) in events
    assert ("peer_security_context",) in events
    assert ("pidfd_open", PEER_PID, 0) in events


class RecordingPreEnvelopeOperations(RecordingOperations):
    @contextmanager
    def acquire_peer_pidfd(self):
        self.events.append(("acquire_peer_pidfd",))
        try:
            yield PID_FD
        finally:
            self.events.append(("release_peer_pidfd", PID_FD))


@pytest.mark.parametrize("peer_pid", [PEER_PID, PEER_PID + 1], ids=["main", "sibling"])
def test_pre_envelope_seqpacket_accepts_only_the_pinned_main_process(peer_pid):
    unit_name = r"the-hive-agent@c0\x2cc1.service"
    control_group = f"/system.slice/{unit_name}"
    events: list[tuple[object, ...]] = []
    operations = RecordingPreEnvelopeOperations(
        events, credentials=(peer_pid, 1000, 1001)
    )
    linux_operations = RecordingLinuxOperations(
        events,
        proc_control_group=control_group,
        pid1_unit_name=unit_name,
        pid1_control_group=control_group,
        pid_identity=PidfdIdentity(peer_pid, START_TIME),
    )
    expected_main = PidfdIdentity(PEER_PID, START_TIME)

    if peer_pid != PEER_PID:
        with pytest.raises(SeqpacketPeerError):
            seqpacket.reattest_pre_envelope_agent_start_peer(
                operations, linux_operations, "c0,c1", expected_main
            )
        assert not any(event[0] == "pidfd_open" for event in events)
        assert ("acquire_peer_pidfd",) not in events
        return

    observation = seqpacket.reattest_pre_envelope_agent_start_peer(
        operations, linux_operations, "c0,c1", expected_main
    )
    assert (observation.pid, observation.start_time) == (PEER_PID, START_TIME)
    assert (observation.uid, observation.gid) == (1000, 1001)
    assert observation.unit_name == unit_name
    assert events.count(("acquire_peer_pidfd",)) == 1
    assert events.count(("release_peer_pidfd", PID_FD)) == 1
    assert ("pidfd_open", PEER_PID, 0) not in events
    assert ("pidfd_reuse_check", PID_FD, PEER_PID, None, None) in events


@pytest.mark.parametrize(
    ("mcs", "expected_main"),
    [
        ("c01,c2", PidfdIdentity(PEER_PID, START_TIME)),
        ("c0,c1", None),
        ("c0,c1", PidfdIdentity(True, START_TIME)),
        ("c0,c1", PidfdIdentity(PEER_PID, 0)),
    ],
)
def test_pre_envelope_seqpacket_denies_invalid_expectations_before_effects(
    mcs, expected_main
):
    events: list[tuple[object, ...]] = []
    with pytest.raises(SeqpacketPeerError):
        seqpacket.reattest_pre_envelope_agent_start_peer(
            RecordingPreEnvelopeOperations(events),
            RecordingLinuxOperations(events),
            mcs,
            expected_main,
        )
    assert events == []


@pytest.mark.parametrize(
    "changes",
    [
        {"family": socket.AF_INET},
        {"kind": socket.SOCK_STREAM},
        {"credentials": (PEER_PID, True, 1001)},
        {"enforcing": False},
        {"context": b"other_u:system_r:the_hive_agent_t:s0:c0,c1\0"},
    ],
)
def test_pre_envelope_seqpacket_rejects_unqualified_socket_before_linux_access(changes):
    events: list[tuple[object, ...]] = []
    with pytest.raises(SeqpacketPeerError):
        seqpacket.reattest_pre_envelope_agent_start_peer(
            RecordingPreEnvelopeOperations(events, **changes),
            RecordingLinuxOperations(events),
            "c0,c1",
            PidfdIdentity(PEER_PID, START_TIME),
        )
    assert not any(event[0] == "pidfd_open" for event in events)
    assert ("acquire_peer_pidfd",) not in events


def _connected_pre_envelope_operations(events):
    unit_name = r"the-hive-agent@c0\x2cc1.service"
    control_group = f"/system.slice/{unit_name}"
    return RecordingLinuxOperations(
        events,
        proc_control_group=control_group,
        pid1_unit_name=unit_name,
        pid1_control_group=control_group,
    )


@pytest.mark.parametrize(
    ("operating_system", "machine", "exported_option", "expected_option"),
    [
        ("linux", "x86_64", None, 77),
        ("linux", "aarch64", 91, 91),
        ("linux", "aarch64", None, None),
        ("freebsd", "x86_64", 91, None),
        ("linux", "x86_64", True, None),
        ("linux", "x86_64", -1, None),
    ],
)
def test_connected_pre_envelope_reader_uses_only_supported_peer_pidfd_option(
    monkeypatch,
    operating_system,
    machine,
    exported_option,
    expected_option,
):
    events = []
    connection = RecordingConnectedSocket(events, peerpidfd_option=expected_option)
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    if exported_option is None:
        monkeypatch.delattr(seqpacket.socket, "SO_PEERPIDFD", raising=False)
    else:
        monkeypatch.setattr(
            seqpacket.socket, "SO_PEERPIDFD", exported_option, raising=False
        )
    monkeypatch.setattr(
        seqpacket, "sys", SimpleNamespace(platform=operating_system), raising=False
    )
    monkeypatch.setattr(
        seqpacket, "platform", SimpleNamespace(machine=lambda: machine), raising=False
    )
    monkeypatch.setattr(
        seqpacket,
        "os",
        SimpleNamespace(
            get_inheritable=lambda fd: events.append(("get_inheritable", fd)) or False,
            close=lambda fd: events.append(("adapter_close", fd)),
        ),
        raising=False,
    )
    arguments = (
        connection,
        RecordingEnforcementOperations(events),
        _connected_pre_envelope_operations(events),
        "c0,c1",
        PidfdIdentity(PEER_PID, START_TIME),
    )

    if expected_option is None:
        with pytest.raises(SeqpacketPeerError):
            seqpacket.reattest_connected_pre_envelope_agent_start_peer(*arguments)
        assert all(
            event[0]
            not in {"get_inheritable", "pidfd_open", "pidfd_reuse_check", "close"}
            for event in events
        )
        assert not any(
            event[0] == "getsockopt" and event[3] is None for event in events
        )
        return

    result = seqpacket.reattest_connected_pre_envelope_agent_start_peer(*arguments)
    assert result.pid == PEER_PID
    assert events.count(("getsockopt", socket.SOL_SOCKET, expected_option, None)) == 1
    assert events.count(("get_inheritable", PID_FD)) == 1
    assert ("pidfd_open", PEER_PID, 0) not in events
    assert [event for event in events if event[0] in {"adapter_close", "close"}] == [
        ("close", CGROUP_FD),
        ("close", PROC_FD),
        ("adapter_close", PID_FD),
    ]


@pytest.mark.parametrize(
    ("returned_fd", "option_error", "inheritable", "expected_adapter_close"),
    [
        (False, None, False, False),
        (-1, None, False, False),
        (b"\x00\x00\x00\x00", None, False, False),
        (PID_FD, OSError("option unsupported"), False, False),
        (PID_FD, None, True, True),
        (PID_FD, None, OSError("cloexec check failed"), True),
        (PID_FD, None, KeyboardInterrupt(), True),
    ],
)
def test_connected_pre_envelope_does_not_transfer_an_unqualified_pidfd(
    monkeypatch,
    returned_fd,
    option_error,
    inheritable,
    expected_adapter_close,
):
    events = []
    connection = RecordingConnectedSocket(
        events, peerpidfd=returned_fd, peerpidfd_error=option_error
    )
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    monkeypatch.setattr(seqpacket.socket, "SO_PEERPIDFD", 77, raising=False)
    monkeypatch.setattr(
        seqpacket, "sys", SimpleNamespace(platform="linux"), raising=False
    )

    def get_inheritable(fd):
        events.append(("get_inheritable", fd))
        if isinstance(inheritable, BaseException):
            raise inheritable
        return inheritable

    monkeypatch.setattr(
        seqpacket,
        "os",
        SimpleNamespace(
            get_inheritable=get_inheritable,
            close=lambda fd: events.append(("adapter_close", fd)),
        ),
        raising=False,
    )
    error_type = (
        KeyboardInterrupt
        if isinstance(inheritable, KeyboardInterrupt)
        else SeqpacketPeerError
    )
    with pytest.raises(error_type):
        seqpacket.reattest_connected_pre_envelope_agent_start_peer(
            connection,
            RecordingEnforcementOperations(events),
            _connected_pre_envelope_operations(events),
            "c0,c1",
            PidfdIdentity(PEER_PID, START_TIME),
        )

    assert events.count(("getsockopt", socket.SOL_SOCKET, 77, None)) == 1
    assert [event for event in events if event[0] == "adapter_close"] == (
        [("adapter_close", PID_FD)] if expected_adapter_close else []
    )
    assert all(
        event[0] not in {"pidfd_open", "pidfd_reuse_check", "close"} for event in events
    )


@pytest.mark.parametrize(
    ("stage", "close_fails"), [("fd_recorded", False), ("observer_entry", True)]
)
def test_connected_pre_envelope_closes_socket_pidfd_on_interruption(
    monkeypatch,
    stage,
    close_fails,
):
    events = []
    connection = RecordingConnectedSocket(events)
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    monkeypatch.setattr(seqpacket.socket, "SO_PEERPIDFD", 77, raising=False)
    monkeypatch.setattr(seqpacket, "sys", SimpleNamespace(platform="linux"))

    def close(fd):
        events.append(("adapter_close", fd))
        if close_fails:
            raise OSError("close reporting failure")

    monkeypatch.setattr(
        seqpacket,
        "os",
        SimpleNamespace(
            get_inheritable=lambda fd: events.append(("get_inheritable", fd)) or False,
            close=close,
        ),
    )
    acquire = unwrap(seqpacket._ConnectedSeqpacketSocketOptions.acquire_peer_pidfd)
    observe = seqpacket.observe_pre_envelope_agent_start_peer
    interruption = KeyboardInterrupt()

    def interrupt(frame, event, _arg):
        if stage == "fd_recorded":
            if (
                frame.f_code is acquire.__code__
                and event == "line"
                and frame.f_locals.get("fd") == PID_FD
            ):
                raise interruption
        elif frame.f_code is observe.__code__ and event == "call":
            assert frame.f_locals["peer_pidfd"] == PID_FD
            raise interruption
        return interrupt

    previous_trace = sys.gettrace()
    with pytest.raises(KeyboardInterrupt) as caught:
        sys.settrace(interrupt)
        try:
            seqpacket.reattest_connected_pre_envelope_agent_start_peer(
                connection,
                RecordingEnforcementOperations(events),
                _connected_pre_envelope_operations(events),
                "c0,c1",
                PidfdIdentity(PEER_PID, START_TIME),
            )
        finally:
            sys.settrace(previous_trace)

    assert caught.value is interruption
    assert (("get_inheritable", PID_FD) in events) == (stage == "observer_entry")
    assert [event for event in events if event[0] in {"adapter_close", "close"}] == [
        ("adapter_close", PID_FD)
    ]


@pytest.mark.parametrize(
    ("operation", "linux_closes"),
    [
        ("open_pinned_proc_pid", []),
        ("open_proc_cgroup", [("close", PROC_FD)]),
    ],
)
def test_connected_pre_envelope_keeps_socket_ownership_when_linux_returns_an_alias(
    monkeypatch,
    operation,
    linux_closes,
):
    events = []
    connection = RecordingConnectedSocket(events)
    operations = _connected_pre_envelope_operations(events)
    monkeypatch.setattr(operations, operation, lambda *_args: PID_FD)
    monkeypatch.setattr(seqpacket.socket, "socket", RecordingConnectedSocket)
    monkeypatch.setattr(seqpacket.socket, "SO_PEERPIDFD", 77, raising=False)
    monkeypatch.setattr(seqpacket, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(
        seqpacket,
        "os",
        SimpleNamespace(
            get_inheritable=lambda _fd: False,
            close=lambda fd: events.append(("adapter_close", fd)),
        ),
    )

    with pytest.raises(SeqpacketPeerError):
        seqpacket.reattest_connected_pre_envelope_agent_start_peer(
            connection,
            RecordingEnforcementOperations(events),
            operations,
            "c0,c1",
            PidfdIdentity(PEER_PID, START_TIME),
        )

    assert [event for event in events if event[0] in {"adapter_close", "close"}] == [
        *linux_closes,
        ("adapter_close", PID_FD),
    ]


@pytest.mark.parametrize(
    "operations",
    (
        RecordingOperations([], family=socket.AF_INET),
        RecordingOperations([], kind=socket.SOCK_STREAM),
        RecordingOperations([], credentials=(PEER_PID, True, 1001)),
        RecordingOperations([], credentials=(PEER_PID, 1000, True)),
    ),
)
def test_agent_start_peer_reattestation_rejects_socket_credential_and_label_drift(
    operations,
):
    events = operations.events
    unit_name = "the-hive-agent@c0\\x2cc1.service"
    control_group = f"/user.slice/user-1000.slice/{unit_name}"
    linux_operations = RecordingLinuxOperations(
        events,
        proc_control_group=control_group,
        pid1_unit_name=unit_name,
        pid1_control_group=control_group,
    )

    with pytest.raises(SeqpacketPeerError):
        reattest_agent_start_peer(operations, linux_operations, agent_start_envelope())


@pytest.mark.parametrize(
    "context",
    (
        b"other_u:system_r:the_hive_agent_t:s0:c0,c1\0",
        b"system_u:other_r:the_hive_agent_t:s0:c0,c1\0",
        b"system_u:system_r:wrong_t:s0:c0,c1\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c2\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1\0\0",
        b"system_u:system_r:the_hive_agent_t:s0:c0,c1\xff\0",
    ),
)
def test_agent_start_peer_reattestation_rejects_inexact_full_peersec(context):
    events: list[tuple[object, ...]] = []
    operations = RecordingOperations(events, context=context)
    unit_name = "the-hive-agent@c0\\x2cc1.service"
    control_group = f"/user.slice/user-1000.slice/{unit_name}"
    linux_operations = RecordingLinuxOperations(
        events,
        proc_control_group=control_group,
        pid1_unit_name=unit_name,
        pid1_control_group=control_group,
    )

    with pytest.raises(SeqpacketPeerError) as caught:
        reattest_agent_start_peer(operations, linux_operations, agent_start_envelope())

    assert str(caught.value) == "agent start peer attestation failed"
    assert caught.value.__cause__ is None
    assert repr(context) not in str(caught.value)


@pytest.mark.parametrize(
    "mode",
    [
        "valid",
        "valid_without_pidfdid",
        "wrong_pid",
        "wrong_pidfd_id",
        "wrong_pidfd_id_ignored",
        "wrong_count",
        "wrong_name",
        "wrong_address",
        "wrong_type",
        "not_listening",
    ],
)
def test_agent_start_listener_leases_only_authenticated_fd3_and_clears_env(
    tmp_path, mode
):
    program = r"""
import ctypes
import errno
import os
import socket
import sys
import the_hive.fleet_home_broker_seqpacket as seqpacket

mode = sys.argv[1]
path = "fixture"
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM if mode == "wrong_type" else socket.SOCK_SEQPACKET) as native:
    native.bind(path)
    if mode != "not_listening":
        native.listen(1)
    fd = native.detach()
if fd != 3:
    os.dup2(fd, 3, inheritable=True)
    os.close(fd)
else:
    os.set_inheritable(3, True)

seqpacket.SOCKET_PATH = "other" if mode == "wrong_address" else path
os.environ.update(
    LISTEN_PID=str(os.getpid() + int(mode == "wrong_pid")),
    LISTEN_FDS="01" if mode == "wrong_count" else "1",
    LISTEN_FDNAMES="unexpected" if mode == "wrong_name" else "the-hive-home-broker.socket",
)
if mode in {"valid", "wrong_pidfd_id", "wrong_pidfd_id_ignored"}:
    pidfd = os.pidfd_open(os.getpid())
    try:
        os.environ["LISTEN_PIDFDID"] = str(os.fstat(pidfd).st_ino + int(mode != "valid"))
    finally:
        os.close(pidfd)

if mode == "wrong_pidfd_id_ignored":
    def old_library():
        os.set_inheritable(3, False)
        return 1
    seqpacket._claim_systemd_listen_fds = old_library

try:
    with seqpacket.lease_agent_start_listener() as adopted:
        assert mode.startswith("valid")
        assert adopted.fileno() == 3 and adopted.getsockname() == path
        assert adopted.getblocking() is False and os.get_inheritable(3) is False
        assert os.stat(path).st_ino != os.fstat(3).st_ino
except ValueError:
    assert not mode.startswith("valid")
names = ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID")
assert all(name not in os.environ for name in names)
getenv = ctypes.CDLL(None).getenv
getenv.argtypes = (ctypes.c_char_p,)
getenv.restype = ctypes.c_char_p
assert all(getenv(name.encode()) is None for name in names)
if mode.startswith("valid") or mode in {"wrong_address", "wrong_type", "not_listening"}:
    try:
        os.fstat(3)
    except OSError as exc:
        assert exc.errno == errno.EBADF
    else:
        raise AssertionError("claimed descriptor was not closed")
else:
    assert os.get_inheritable(3)
    os.close(3)
"""
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("LISTEN_")
    }
    environment["PYTHONPATH"] = str(Path(seqpacket.__file__).resolve().parents[1])
    subprocess.run(
        [sys.executable, "-c", program, mode],
        cwd=tmp_path,
        env=environment,
        timeout=5,
        check=True,
    )


@pytest.mark.parametrize("mode", ["valid", "busy", "wrong-inode", "writeable", "nonempty"])
def test_agent_start_listener_owns_legacy_admission_with_the_socket(tmp_path, mode):
    program = r"""
import errno
import fcntl
import os
import socket
import sys
import the_hive.fleet_home_broker_seqpacket as seqpacket

mode = sys.argv[1]
legacy = "admission"
with open(legacy, "xb") as content:
    if mode == "nonempty":
        content.write(b"unexpected data")
os.chmod(legacy, 0o600)
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as native:
    native.bind("broker")
    native.listen()
    fd = native.detach()
if fd != 3:
    os.dup2(fd, 3)
    os.close(fd)
descriptor = os.open(legacy, os.O_RDWR if mode == "writeable" else os.O_RDONLY)
if descriptor != 4:
    os.dup2(descriptor, 4)
    os.close(descriptor)
    descriptor = 4
with open(legacy, "rb") as contender:
    if mode == "busy":
        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for fd in (3, 4):
        os.set_inheritable(fd, True)
    seqpacket.SOCKET_PATH = "broker"
    item = os.fstat(descriptor)
    pin = (item.st_dev, item.st_ino + int(mode == "wrong-inode"), item.st_uid, item.st_gid)
    os.environ.update(
        LISTEN_PID=str(os.getpid()),
        LISTEN_FDS="2",
        LISTEN_FDNAMES="the-hive-home-broker.socket:legacy-admission",
    )
    try:
        with seqpacket.lease_agent_start_listener(pin) as listener:
            assert mode == "valid" and listener.fileno() == 3
            assert not os.get_inheritable(4)
            with open(legacy, "rb") as project_reader:
                fcntl.flock(project_reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
            try:
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError("legacy lock was absent")
    except seqpacket.SeqpacketAgentStartError:
        assert mode != "valid"
    for fd in (3, 4):
        try:
            os.fstat(fd)
        except OSError as error:
            assert error.errno == errno.EBADF
        else:
            raise AssertionError("acquired activation descriptor leaked")
    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
"""
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("LISTEN_")
    }
    environment["PYTHONPATH"] = str(Path(seqpacket.__file__).resolve().parents[1])
    subprocess.run(
        [sys.executable, "-c", program, mode],
        cwd=tmp_path,
        env=environment,
        timeout=5,
        check=True,
    )


@pytest.mark.parametrize(
    "exchange",
    [
        "valid",
        "malformed",
        "wrong_kind",
        "unexpected_rights",
        "truncated",
        "wrong_peer",
        "queued_after_malformed",
        "queued_after_rights",
    ],
)
def test_agent_start_root_serves_one_typed_packet_on_the_reattested_socket(
    monkeypatch,
    tmp_path,
    exchange,
    request,
):
    if exchange == "valid":
        request.getfixturevalue("require_agent_start_packet_label")
    template = agent_start_envelope()
    claim = AgentStartClaim(CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, "d" * 32)
    home_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    os.fchmod(home_fd, 0o700)
    home_stat = os.fstat(home_fd)
    home = DirectoryIdentity(home_stat.st_dev, home_stat.st_ino, home_stat.st_mode)
    identity = replace(template.identity, agent_id="tl-" + "7" * 32)
    closed = []

    def close_home(fd):
        closed.append(fd)
        os.close(fd)

    def observe_home(fd):
        observed = os.fstat(fd)
        return FdStat(
            observed.st_dev,
            observed.st_ino,
            observed.st_mode,
            observed.st_uid,
            observed.st_gid,
        )

    operations = SimpleNamespace(
        monotonic_ns=monotonic_ns, fstat=observe_home, close=close_home
    )
    binding = PendingStartBinding(
        template.release,
        13,
        identity.agent_id,
        identity,
        home,
        "d" * 64,
        home_stat.st_uid,
        home_stat.st_gid,
        template.executable,
        template.codex_selection,
    )
    deadline = monotonic_ns() + 5_000_000_000
    pending = PendingStart(
        binding,
        Pid1PreStart(template.unit_name, "inactive", None, monotonic_ns()),
        home_fd,
        deadline_ns=deadline,
        operations=operations,
    )
    pending._dispatch_start(
        template.unit_name, ready=lambda: True, handoff=lambda: True
    )
    submitted = pending.wait_for_submission(deadline_ns=deadline)
    post = Pid1PostStart(
        template.unit_name,
        PRINCIPAL.invocation_id,
        17,
        29,
        9,
        submitted + 1,
        62009,
        62010,
        PidfdIdentity(PEER_PID, START_TIME),
    )
    observed_endpoints = []
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)

    def reattest(connection, enforcement, linux_operations, mcs_pair, expected_main):
        assert connection is right
        assert mcs_pair == identity.mcs_pair and expected_main == post.main_process
        observed_endpoints.append(connection)
        if exchange == "wrong_peer":
            raise SeqpacketPeerError("peer differs from independently observed MainPID")
        return AgentStartPeerObservation(
            PEER_PID,
            62009,
            62010,
            START_TIME,
            17,
            29,
            template.unit_name,
            PRINCIPAL.invocation_id,
            9,
            identity.mcs_pair,
            "system_u:system_r:the_hive_agent_t:s0:c0,c1",
        )

    monkeypatch.setattr(
        seqpacket, "reattest_connected_pre_envelope_agent_start_peer", reattest
    )

    def serve():
        return seqpacket.serve_connected_agent_start_once(
            right, object(), object(), pending, binding, post, deadline_ns=deadline
        )

    try:
        with left, right, ThreadPoolExecutor(max_workers=2) as pool:
            if exchange != "valid":
                packet = {
                    "malformed": b"not CHPB",
                    "wrong_kind": encode_chpb_message(template),
                    "unexpected_rights": encode_chpb_message(claim),
                    "truncated": b"x" * (MAX_CHPB_MESSAGE_BYTES + 2),
                    "wrong_peer": encode_chpb_message(claim),
                    "queued_after_malformed": b"not CHPB",
                    "queued_after_rights": encode_chpb_message(claim),
                }[exchange]
                rights = (
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [home_fd]))]
                    if exchange in {"unexpected_rights", "queued_after_rights"}
                    else []
                )
                assert left.sendmsg([packet], rights, socket.MSG_DONTWAIT) == len(
                    packet
                )
                if exchange.startswith("queued_"):
                    queued = encode_chpb_message(claim)
                    assert left.send(queued, socket.MSG_DONTWAIT) == len(queued)
                with pytest.raises(
                    (SeqpacketPeerError, seqpacket.SeqpacketAgentStartError)
                ):
                    pool.submit(serve).result(timeout=5)
                assert closed == []
                assert right.fileno() == -1
                if exchange.startswith("queued_"):
                    with pytest.raises((OSError, seqpacket.SeqpacketAgentStartError)):
                        pool.submit(serve).result(timeout=5)
                try:
                    assert left.recv(1, socket.MSG_DONTWAIT) == b""
                except ConnectionResetError:
                    pass
                return

            expected = AgentStartExpectation(
                template.release,
                template.unit_name,
                identity.mcs_pair,
                PRINCIPAL.invocation_id,
                17,
                29,
                template.executable,
                home,
            )
            agent = _agent_transport(left, deadline_ns=deadline)
            root_result = pool.submit(serve)

            def receive():
                with receive_attested_agent_start(claim, expected, agent) as result:
                    assert result.envelope == root_result.result(timeout=5)
                    copy_fd = result.fd
                    assert right.fileno() == -1
                    assert os.get_inheritable(copy_fd) is False
                    assert agent.fstat(copy_fd).ino == home.ino
                with pytest.raises(OSError):
                    os.fstat(copy_fd)

            pool.submit(receive).result(timeout=5)
            assert observed_endpoints == [right]
            assert closed == [home_fd]
            assert left.recv(1, socket.MSG_DONTWAIT) == b""
    finally:
        pending.abort()
        assert closed == [home_fd]


def test_agent_start_root_main_thread_rejection_still_closes_transferred_socket():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        with pytest.raises(seqpacket.SeqpacketAgentStartError, match="worker"):
            seqpacket.serve_connected_agent_start_once(
                right,
                None,
                None,
                None,
                None,
                None,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
        assert right.fileno() == -1
        assert left.recv(1, socket.MSG_DONTWAIT) == b""


@pytest.mark.parametrize("value", ["", "0", "01", "+1", "١", "1 ", "9" * 21])
def test_agent_start_rejects_noncanonical_pidfd_id_before_opening_a_probe(
    value, monkeypatch
):
    def forbidden(*_args):
        pytest.fail("invalid PIDFDID reached a descriptor operation")

    monkeypatch.setattr(
        seqpacket, "os", SimpleNamespace(fstat=forbidden, pidfd_open=forbidden)
    )
    with pytest.raises(seqpacket.SeqpacketAgentStartError, match="PIDFDID"):
        seqpacket._check_activation_pidfd_id(value)


@pytest.mark.parametrize(
    "outcome", [0, BlockingIOError(), InterruptedError(), TimeoutError()]
)
def test_agent_start_root_sender_never_retries_an_unconfirmed_packet(
    outcome, monkeypatch
):
    sent = []

    def sendmsg(buffers, ancillary, flags):
        sent.append((buffers, ancillary, flags))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    connection = SimpleNamespace(sendmsg=sendmsg)
    waits = []
    monkeypatch.setattr(
        seqpacket, "_wait_agent_start_io", lambda *args: waits.append(args)
    )
    sender = seqpacket._ConnectedAgentStartSender(connection, deadline_ns=100)
    if isinstance(outcome, Exception):
        with pytest.raises(type(outcome)) as caught:
            sender.send_agent_start(b"frame", 40, deadline_ns=90)
        assert caught.value is outcome
    else:
        assert sender.send_agent_start(b"frame", 40, deadline_ns=90) == outcome
    assert sent == [
        (
            [b"frame"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("@i", 40))],
            socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL,
        ),
    ]
    assert waits == [(connection, seqpacket.select.POLLOUT, 90)]


def test_agent_start_expired_response_deadline_does_not_send(tmp_path):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right:
            sender = seqpacket._ConnectedAgentStartSender(
                right, deadline_ns=monotonic_ns()
            )
            with pytest.raises(seqpacket.SeqpacketAgentStartError, match="deadline"):
                sender.send_agent_start(
                    b"late", source, deadline_ns=monotonic_ns() + 2_000_000_000
                )
            os.fstat(source)
            with pytest.raises(BlockingIOError):
                left.recv(1, socket.MSG_DONTWAIT)
    finally:
        os.close(source)
