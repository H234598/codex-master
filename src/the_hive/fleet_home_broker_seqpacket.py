"""Unix seqpacket peer observations and private AgentStart exchange."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager, contextmanager
import ctypes
from enum import Enum
import fcntl
from hashlib import sha256
import os
import platform
import select
import socket
import stat
import struct
import sys
from threading import current_thread, main_thread
from time import monotonic_ns
from typing import Iterator, Protocol

from the_hive.dynamic_teamlead_pending_start import (
    PendingStart,
    PendingStartBinding,
    Pid1PostStart,
)
from the_hive.fleet_home_broker_dispatch import BrokerDispatchCommand
from the_hive.fleet_home_broker_linux import (
    AgentStartPeerObservation,
    LinuxOperations,
    PeerSnapshot,
    PidfdIdentity,
    _attest_peer_principal_with_identity,
    _observe_peer_snapshot_with_identity,
    _validate_pidfd_identity,
    observe_agent_start_peer,
    observe_pre_envelope_agent_start_peer,
)
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    AgentStartEnvelope,
    AttestHomeRequest,
    BrokerReply,
    GetTerminalResultRequest,
    MAX_CHPB_GENERATION,
    MAX_CHPB_MESSAGE_BYTES,
    PrincipalBinding,
    QueryTransactionRequest,
    _mcs,
    decode_chpb_message,
    validate_principal_binding,
    validate_chpb_message,
)
from the_hive.fleet_home_broker_runtime import (
    BrokerReleaseSpec,
    KernelPeerEvidence,
    _validate_release_spec,
)
from the_hive.fleet_home_broker_system import SOCKET_PATH
from the_hive.fleet_home_broker_wal import (
    WalOperations,
    _lookup_active_principal_binding,
)


class SeqpacketPacketCode(str, Enum):
    RECEIVE_FAILED = "seqpacket_packet_receive_failed"
    CONTROL_TRUNCATED = "seqpacket_packet_control_truncated"
    ANCILLARY_PRESENT = "seqpacket_packet_ancillary_present"
    PAYLOAD_TRUNCATED = "seqpacket_packet_payload_truncated"
    ZERO_LENGTH_OR_EOF = "seqpacket_packet_zero_length_or_eof"
    TOO_LARGE = "seqpacket_packet_too_large"


class SeqpacketPacketError(ValueError):
    __slots__ = ("code",)

    def __init__(self, code: SeqpacketPacketCode) -> None:
        self.code = code
        super().__init__(code.value)


class SeqpacketRequestCode(str, Enum):
    NOT_REQUEST = "seqpacket_request_not_request"


class SeqpacketRequestError(ValueError):
    __slots__ = ("code",)

    def __init__(self, code: SeqpacketRequestCode) -> None:
        self.code = code
        super().__init__(code.value)


class SeqpacketRouteCode(str, Enum):
    FORBIDDEN_REQUEST_KIND = "seqpacket_route_forbidden_request_kind"


class SeqpacketRouteError(ValueError):
    __slots__ = ("code",)

    def __init__(self, code: SeqpacketRouteCode) -> None:
        self.code = code
        super().__init__(code.value)


class SeqpacketPeerError(ValueError):
    """Bounded failure for an unconnected seqpacket peer observation."""

    __slots__ = ()


class SeqpacketAgentStartError(ValueError):
    """The one-shot AgentStart exchange or activation could not be verified."""


class SeqpacketPeerOperations(Protocol):
    def socket_family(self) -> socket.AddressFamily: ...

    def socket_type(self) -> socket.SocketKind: ...

    def peer_credentials(self) -> tuple[int, int, int]: ...

    def selinux_enforcing(self) -> bool: ...

    def peer_security_context(self) -> bytes: ...


class PreEnvelopeSeqpacketPeerOperations(SeqpacketPeerOperations, Protocol):
    def acquire_peer_pidfd(self) -> AbstractContextManager[int]:
        """Lend a socket-bound, close-on-exec peer pidfd for the context lifetime."""
        ...


class _SeqpacketEnforcementOperations(Protocol):
    def selinux_enforcing(self) -> bool: ...


_MAX_UINT32 = 2**32 - 1
# Linux SO_PEERSEC recommends an initial buffer of NAME_MAX bytes.
_MAX_SO_PEERSEC_BYTES = 255
_PEER_CREDENTIALS = struct.Struct("3i")
# Linux x86_64 UAPI asm-generic/socket.h when CPython lacks the export.
_LINUX_X86_64_SO_PEERPIDFD = 77


def _peer_pidfd_socket_option() -> int:
    if sys.platform != "linux":
        raise ValueError
    try:
        option = socket.SO_PEERPIDFD
    except AttributeError:
        if platform.machine() != "x86_64":
            raise ValueError from None
        option = _LINUX_X86_64_SO_PEERPIDFD
    if type(option) is not int or not 1 <= option <= 2**31 - 1:
        raise ValueError
    return option


class _ConnectedSeqpacketSocketOptions:
    __slots__ = ("_connection", "_enforcement_operations")

    def __init__(
        self,
        connection: socket.socket,
        enforcement_operations: _SeqpacketEnforcementOperations,
    ) -> None:
        self._connection = connection
        self._enforcement_operations = enforcement_operations

    def socket_family(self) -> socket.AddressFamily:
        if type(self._connection) is not socket.socket:
            raise ValueError
        return self._connection.family

    def socket_type(self) -> socket.SocketKind:
        return self._connection.type

    def peer_credentials(self) -> tuple[int, int, int]:
        self._connection.getpeername()
        value = self._connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size
        )
        if type(value) is not bytes or len(value) != _PEER_CREDENTIALS.size:
            raise ValueError
        return _PEER_CREDENTIALS.unpack(value)

    def selinux_enforcing(self) -> bool:
        return self._enforcement_operations.selinux_enforcing()

    def peer_security_context(self) -> bytes:
        return self._connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERSEC, _MAX_SO_PEERSEC_BYTES
        )

    @contextmanager
    def acquire_peer_pidfd(self) -> Iterator[int]:
        fd = None
        failure = None
        try:
            fd = self._connection.getsockopt(
                socket.SOL_SOCKET, _peer_pidfd_socket_option()
            )
            if type(fd) is not int or not 0 <= fd <= 2**31 - 1:
                raise ValueError
            if os.get_inheritable(fd) is not False:
                raise ValueError
            yield fd
        except BaseException as exc:
            failure = exc
            raise
        finally:
            if type(fd) is int and 0 <= fd <= 2**31 - 1:
                try:
                    os.close(fd)
                except BaseException:
                    if failure is None:
                        raise
                    BaseException.add_note(
                        failure, "seqpacket peer pidfd cleanup failed"
                    )


def _credentials(value: object) -> tuple[int, int, int]:
    if type(value) is not tuple or len(value) != 3:
        raise ValueError
    pid, uid, gid = value
    if (
        type(pid) is not int
        or pid <= 0
        or type(uid) is not int
        or not 0 <= uid <= _MAX_UINT32
        or type(gid) is not int
        or not 0 <= gid <= _MAX_UINT32
    ):
        raise ValueError
    return pid, uid, gid


def _peer_security_context(
    value: object, agent_domain: str, expected_mcs_pair: str
) -> str:
    if type(value) is not bytes or not 1 <= len(value) <= _MAX_SO_PEERSEC_BYTES:
        raise ValueError
    if not value.endswith(b"\0"):
        raise ValueError
    context = value[:-1]
    if b"\0" in context:
        raise ValueError
    try:
        label = context.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise ValueError from None
    fields = label.split(":", 3)
    if (
        len(fields) != 4
        or any(not field for field in fields)
        or fields[2] != agent_domain
        or fields[3] != f"s0:{expected_mcs_pair}"
    ):
        raise ValueError
    return label


def _agent_start_security_context(value: object, expected_mcs_pair: str) -> str:
    label = _peer_security_context(value, "the_hive_agent_t", expected_mcs_pair)
    if label != f"system_u:system_r:the_hive_agent_t:s0:{expected_mcs_pair}":
        raise ValueError
    return label


def _snapshot_matches(
    value: object, pid: int, expected: PrincipalBinding
) -> PeerSnapshot:
    if type(value) is not PeerSnapshot:
        raise ValueError
    if (
        value.pid != pid
        or value.cgroup_dev != expected.cgroup_dev
        or value.cgroup_ino != expected.cgroup_ino
        or value.unit_generation != expected.unit_generation
        or value.invocation_id != expected.invocation_id
        or value.mcs_pair != expected.mcs_pair
    ):
        raise ValueError
    return value


def _reattest_seqpacket_peer_from_active_wal_binding(
    operations: SeqpacketPeerOperations,
    linux_operations: LinuxOperations,
    wal_operations: WalOperations,
    release: BrokerReleaseSpec,
) -> tuple[KernelPeerEvidence, PrincipalBinding]:
    """Private composition used by connected peer admission."""

    try:
        _validate_release_spec(release)
        family = operations.socket_family()
        if type(family) is not socket.AddressFamily or family is not socket.AF_UNIX:
            raise ValueError
        kind = operations.socket_type()
        if type(kind) is not socket.SocketKind or kind is not socket.SOCK_SEQPACKET:
            raise ValueError
        pid, uid, gid = _credentials(operations.peer_credentials())
        snapshot, identity = _observe_peer_snapshot_with_identity(linux_operations, pid)
        expected = _lookup_active_principal_binding(
            wal_operations,
            snapshot.cgroup_dev,
            snapshot.cgroup_ino,
            snapshot.invocation_id,
            snapshot.unit_generation,
            snapshot.mcs_pair,
        )
        if expected is None:
            raise ValueError
        validate_principal_binding(expected)
        snapshot = _snapshot_matches(snapshot, pid, expected)
        if operations.selinux_enforcing() is not True:
            raise ValueError
        _peer_security_context(
            operations.peer_security_context(), release.agent_domain, expected.mcs_pair
        )
        evidence = KernelPeerEvidence(
            pid,
            uid,
            gid,
            identity.start_time,
            snapshot.cgroup_dev,
            snapshot.cgroup_ino,
            snapshot.unit_generation,
            snapshot.invocation_id,
            snapshot.mcs_pair,
        )
        return evidence, expected
    except Exception:
        raise SeqpacketPeerError("seqpacket peer attestation failed") from None


def admit_connected_seqpacket_peer(
    connection: socket.socket,
    enforcement_operations: _SeqpacketEnforcementOperations,
    linux_operations: LinuxOperations,
    wal_operations: WalOperations,
    release: BrokerReleaseSpec,
) -> tuple[KernelPeerEvidence, PrincipalBinding]:
    return _reattest_seqpacket_peer_from_active_wal_binding(
        _ConnectedSeqpacketSocketOptions(connection, enforcement_operations),
        linux_operations,
        wal_operations,
        release,
    )


def receive_admitted_seqpacket_request(
    connection: socket.socket,
    enforcement_operations: _SeqpacketEnforcementOperations,
    linux_operations: LinuxOperations,
    wal_operations: WalOperations,
    release: BrokerReleaseSpec,
) -> tuple[KernelPeerEvidence, BrokerDispatchCommand]:
    evidence, principal = admit_connected_seqpacket_peer(
        connection,
        enforcement_operations,
        linux_operations,
        wal_operations,
        release,
    )
    try:
        received = connection.recvmsg(MAX_CHPB_MESSAGE_BYTES + 1, 0)
    except Exception:
        raise SeqpacketPacketError(SeqpacketPacketCode.RECEIVE_FAILED) from None
    if type(received) is not tuple or len(received) != 4:
        raise SeqpacketPacketError(SeqpacketPacketCode.RECEIVE_FAILED) from None
    payload, ancillary, flags, _address = received
    if (
        type(payload) is not bytes
        or type(ancillary) is not list
        or type(flags) is not int
    ):
        raise SeqpacketPacketError(SeqpacketPacketCode.RECEIVE_FAILED) from None
    if flags & socket.MSG_CTRUNC:
        raise SeqpacketPacketError(SeqpacketPacketCode.CONTROL_TRUNCATED) from None
    if ancillary:
        raise SeqpacketPacketError(SeqpacketPacketCode.ANCILLARY_PRESENT) from None
    if flags & socket.MSG_TRUNC:
        raise SeqpacketPacketError(SeqpacketPacketCode.PAYLOAD_TRUNCATED) from None
    if not payload:
        raise SeqpacketPacketError(SeqpacketPacketCode.ZERO_LENGTH_OR_EOF) from None
    if len(payload) > MAX_CHPB_MESSAGE_BYTES:
        raise SeqpacketPacketError(SeqpacketPacketCode.TOO_LARGE) from None
    message = decode_chpb_message(payload)
    if type(message) is BrokerReply:
        raise SeqpacketRequestError(SeqpacketRequestCode.NOT_REQUEST) from None
    if type(message) not in (
        AttestHomeRequest,
        QueryTransactionRequest,
        GetTerminalResultRequest,
    ):
        raise SeqpacketRouteError(SeqpacketRouteCode.FORBIDDEN_REQUEST_KIND) from None
    return evidence, BrokerDispatchCommand(
        principal,
        message,
        sha256(payload).hexdigest(),
        None,
    )


def reattest_seqpacket_peer(
    operations: SeqpacketPeerOperations,
    linux_operations: LinuxOperations,
    expected: PrincipalBinding,
    release: BrokerReleaseSpec,
) -> KernelPeerEvidence:
    try:
        _validate_release_spec(release)
        validate_principal_binding(expected)
        family = operations.socket_family()
        if type(family) is not socket.AddressFamily or family is not socket.AF_UNIX:
            raise ValueError
        kind = operations.socket_type()
        if type(kind) is not socket.SocketKind or kind is not socket.SOCK_SEQPACKET:
            raise ValueError
        pid, uid, gid = _credentials(operations.peer_credentials())
        snapshot, identity = _attest_peer_principal_with_identity(
            linux_operations, pid, expected
        )
        snapshot = _snapshot_matches(snapshot, pid, expected)
        if operations.selinux_enforcing() is not True:
            raise ValueError
        _peer_security_context(
            operations.peer_security_context(), release.agent_domain, expected.mcs_pair
        )
        return KernelPeerEvidence(
            pid,
            uid,
            gid,
            identity.start_time,
            snapshot.cgroup_dev,
            snapshot.cgroup_ino,
            snapshot.unit_generation,
            snapshot.invocation_id,
            snapshot.mcs_pair,
        )
    except Exception:
        raise SeqpacketPeerError("seqpacket peer attestation failed") from None


def _read_agent_start_socket_evidence(
    operations: SeqpacketPeerOperations, expected_mcs_pair: str
) -> tuple[int, int, int, str]:
    family = operations.socket_family()
    if type(family) is not socket.AddressFamily or family is not socket.AF_UNIX:
        raise ValueError
    kind = operations.socket_type()
    if type(kind) is not socket.SocketKind or kind is not socket.SOCK_SEQPACKET:
        raise ValueError
    pid, uid, gid = _credentials(operations.peer_credentials())
    if operations.selinux_enforcing() is not True:
        raise ValueError
    selinux_context = _agent_start_security_context(
        operations.peer_security_context(), expected_mcs_pair
    )
    return pid, uid, gid, selinux_context


def reattest_agent_start_peer(
    operations: SeqpacketPeerOperations,
    linux_operations: LinuxOperations,
    expected: AgentStartEnvelope,
) -> AgentStartPeerObservation:
    """Reattest one injected V2 peer without owning transport or state."""

    try:
        if type(expected) is not AgentStartEnvelope:
            raise ValueError
        validate_chpb_message(expected)
        pid, uid, gid, selinux_context = _read_agent_start_socket_evidence(
            operations, expected.principal.mcs_pair
        )
        return observe_agent_start_peer(
            linux_operations, pid, uid, gid, expected, selinux_context
        )
    except Exception:
        raise SeqpacketPeerError("agent start peer attestation failed") from None


def reattest_pre_envelope_agent_start_peer(
    operations: PreEnvelopeSeqpacketPeerOperations,
    linux_operations: LinuxOperations,
    expected_mcs_pair: str,
    expected_main: PidfdIdentity,
) -> AgentStartPeerObservation:
    """Read socket-bound peer evidence using the trusted MCS and main identity."""

    try:
        _mcs(expected_mcs_pair)
        _validate_pidfd_identity(expected_main)
        pid, uid, gid, selinux_context = _read_agent_start_socket_evidence(
            operations, expected_mcs_pair
        )
        _validate_pidfd_identity(expected_main, pid)
        with operations.acquire_peer_pidfd() as peer_pidfd:
            return observe_pre_envelope_agent_start_peer(
                linux_operations,
                pid,
                uid,
                gid,
                expected_mcs_pair,
                expected_main,
                selinux_context,
                peer_pidfd=peer_pidfd,
            )
    except Exception:
        raise SeqpacketPeerError("agent start peer attestation failed") from None


def reattest_connected_pre_envelope_agent_start_peer(
    connection: socket.socket,
    enforcement_operations: _SeqpacketEnforcementOperations,
    linux_operations: LinuxOperations,
    expected_mcs_pair: str,
    expected_main: PidfdIdentity,
) -> AgentStartPeerObservation:
    """Read peer evidence using the pidfd exported by the connected socket."""

    return reattest_pre_envelope_agent_start_peer(
        _ConnectedSeqpacketSocketOptions(connection, enforcement_operations),
        linux_operations,
        expected_mcs_pair,
        expected_main,
    )


_ACTIVATION_FD = 3
_ACTIVATION_NAME = "the-hive-home-broker.socket"
_LEGACY_ADMISSION_NAME = "legacy-admission"
_ACTIVATION_ENV = ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID")


def _claim_systemd_listen_fds() -> int:
    if sys.platform != "linux":
        raise SeqpacketAgentStartError("agent start activation requires Linux")
    library = ctypes.CDLL("libsystemd.so.0")
    claim = library.sd_listen_fds
    claim.argtypes = (ctypes.c_int,)
    claim.restype = ctypes.c_int
    return claim(1)


def _check_activation_pidfd_id(value: str | None) -> None:
    if value is None:
        return
    if (
        type(value) is not str
        or len(value) > 20
        or not value.isascii()
        or not value.isdecimal()
        or value.startswith("0")
    ):
        raise SeqpacketAgentStartError("agent start activation PIDFDID is invalid")

    probe_fd = None
    failure = None
    try:
        # An absent slot must not be allocated to the independent PIDFD probe.
        os.fstat(_ACTIVATION_FD)
        probe_fd = os.pidfd_open(os.getpid())
        if str(os.fstat(probe_fd).st_ino) != value:
            raise SeqpacketAgentStartError(
                "agent start activation PIDFDID does not match"
            )
    except BaseException as exc:
        failure = exc
        raise
    finally:
        if probe_fd is not None:
            try:
                os.close(probe_fd)
            except BaseException:
                if failure is None:
                    raise
                BaseException.add_note(
                    failure, "agent start activation PIDFD probe cleanup failed"
                )


def _lock_legacy_admission(fd: int, expected: tuple[int, int, int, int]) -> None:
    try:
        info = os.fstat(fd)
        if (
            (info.st_dev, info.st_ino, info.st_uid, info.st_gid) != expected
            or info.st_mode != (stat.S_IFREG | 0o600)
            or info.st_nlink != 1
            or info.st_size != 0
            or os.get_inheritable(fd)
            or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        ):
            raise SeqpacketAgentStartError("legacy admission descriptor is invalid")
        # Legacy starts take this lock exclusively. The Native project owner
        # can read the pinned legacy source while the broker holds admission.
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError:
        raise SeqpacketAgentStartError("legacy admission lock is unavailable") from None


@contextmanager
def _lease_systemd_activated_socket(
    descriptor_name: str,
    legacy_admission: tuple[int, int, int, int] | None = None,
) -> Iterator[socket.socket]:
    """Claim the manager's socket and the approved legacy lock when requested."""

    expected = (descriptor_name,)
    if legacy_admission is not None:
        expected += (_LEGACY_ADMISSION_NAME,)
    claimed = False
    listener_fd = _ACTIVATION_FD
    admission_fd = None
    listener = None
    failure = None
    try:
        try:
            names = tuple(os.environ.get("LISTEN_FDNAMES", "").split(":"))
            if (
                os.environ.get("LISTEN_FDS") != str(len(expected))
                or len(names) != len(expected)
                or set(names) != set(expected)
            ):
                raise SeqpacketAgentStartError(
                    "agent start activation metadata is invalid"
                )
            _check_activation_pidfd_id(os.environ.get("LISTEN_PIDFDID"))
            count = _claim_systemd_listen_fds()
        finally:
            # libsystemd clears the C environment, independently of Python's mirror.
            for name in _ACTIVATION_ENV:
                os.environ.pop(name, None)
                os.unsetenv(name)
        if type(count) is not int or count != len(expected):
            raise SeqpacketAgentStartError(
                "agent start activation did not claim the expected descriptors"
            )
        claimed = True
        listener_fd += names.index(descriptor_name)
        if legacy_admission is not None:
            admission_fd = _ACTIVATION_FD + names.index(_LEGACY_ADMISSION_NAME)
            _lock_legacy_admission(admission_fd, legacy_admission)
        if os.get_inheritable(listener_fd) is not False or not stat.S_ISSOCK(
            os.fstat(listener_fd).st_mode
        ):
            raise SeqpacketAgentStartError(
                "agent start activated descriptor is invalid"
            )
        listener = socket.socket(fileno=listener_fd)
        yield listener
    except BaseException as exc:
        failure = exc
        raise
    finally:
        if claimed:
            try:
                try:
                    if listener is None:
                        os.close(listener_fd)
                    else:
                        listener.close()
                finally:
                    if admission_fd is not None:
                        os.close(admission_fd)
            except BaseException:
                if failure is None:
                    raise
                BaseException.add_note(failure, "agent start listener cleanup failed")


@contextmanager
def lease_agent_start_listener(
    legacy_admission: tuple[int, int, int, int] | None = None,
) -> Iterator[socket.socket]:
    """Own the activation listener and optional legacy lock for the context lifetime."""
    with _lease_systemd_activated_socket(_ACTIVATION_NAME, legacy_admission) as listener:
        if (
            listener.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != socket.AF_UNIX
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            != socket.SOCK_SEQPACKET
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getsockname() != SOCKET_PATH
        ):
            raise SeqpacketAgentStartError("agent start activated listener is invalid")
        listener.setblocking(False)
        yield listener


def _require_connected_agent_start_socket(connection: socket.socket) -> None:
    if (
        type(connection) is not socket.socket
        or connection.family is not socket.AF_UNIX
        or connection.type is not socket.SOCK_SEQPACKET
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != socket.AF_UNIX
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
        != socket.SOCK_SEQPACKET
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 0
    ):
        raise SeqpacketAgentStartError(
            "agent start requires a connected Unix seqpacket socket"
        )
    try:
        connection.getpeername()
    except OSError as exc:
        raise SeqpacketAgentStartError("agent start peer is unavailable") from exc


def _require_agent_start_worker() -> None:
    if current_thread() is main_thread():
        raise SeqpacketAgentStartError(
            "agent start exchange requires a cooperative I/O worker"
        )


def _remaining_agent_start_ns(deadline_ns: int) -> int:
    now = monotonic_ns()
    if type(deadline_ns) is not int or not now < deadline_ns <= MAX_CHPB_GENERATION:
        raise SeqpacketAgentStartError("agent start exchange deadline expired")
    return deadline_ns - now


def _wait_agent_start_io(
    connection: socket.socket, event: int, deadline_ns: int
) -> None:
    poller = select.poll()
    poller.register(connection, event)
    remaining = _remaining_agent_start_ns(deadline_ns)
    timeout_ms = min((remaining + 999_999) // 1_000_000, 2**31 - 1)
    ready = poller.poll(timeout_ms)
    if not any(
        flags & event and not flags & (select.POLLERR | select.POLLNVAL)
        for _, flags in ready
    ):
        raise SeqpacketAgentStartError("agent start exchange is unavailable")
    _remaining_agent_start_ns(deadline_ns)


class _ConnectedAgentStartSender:
    def __init__(self, connection: socket.socket, deadline_ns: int) -> None:
        self._connection = connection
        self._deadline_ns = deadline_ns

    def send_agent_start(
        self, payload: bytes, home_fd: int, *, deadline_ns: int
    ) -> int:
        deadline = min(self._deadline_ns, deadline_ns)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("@i", home_fd))]
        _wait_agent_start_io(self._connection, select.POLLOUT, deadline)
        return self._connection.sendmsg(
            [payload], rights, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
        )


def serve_connected_agent_start_once(
    connection: socket.socket,
    enforcement_operations: _SeqpacketEnforcementOperations,
    linux_operations: LinuxOperations | None,
    pending: PendingStart,
    current: PendingStartBinding,
    post: Pid1PostStart,
    *,
    deadline_ns: int,
    native_peer: Callable[[socket.socket], AgentStartPeerObservation] | None = None,
) -> AgentStartEnvelope:
    """Consume one exclusive accepted socket and serve one AgentStart claim.

    The caller transfers the socket to the cooperative I/O worker. The exchange
    closes it on every outcome. The caller owns pending-start cancellation
    until peer proof succeeds and the validated claim reaches PendingStart.
    """

    if type(connection) is not socket.socket or connection.fileno() < 0:
        raise SeqpacketAgentStartError("agent start requires an open accepted socket")
    failure = None
    try:
        _require_agent_start_worker()
        if (
            type(pending) is not PendingStart
            or type(current) is not PendingStartBinding
            or type(post) is not Pid1PostStart
        ):
            raise SeqpacketAgentStartError(
                "agent start exchange has invalid trusted inputs"
            )
        _require_connected_agent_start_socket(connection)
        _wait_agent_start_io(connection, select.POLLIN, deadline_ns)
        if linux_operations is None and native_peer is not None:
            peer = native_peer(connection)
        elif linux_operations is not None and native_peer is None:
            peer = reattest_connected_pre_envelope_agent_start_peer(
                connection,
                enforcement_operations,
                linux_operations,
                current.identity.mcs_pair,
                post.main_process,
            )
        else:
            raise SeqpacketAgentStartError(
                "agent start peer verifier is ambiguous or unavailable"
            )
        _remaining_agent_start_ns(deadline_ns)
        try:
            payload, ancillary, flags, _ = connection.recvmsg(
                MAX_CHPB_MESSAGE_BYTES + 1,
                0,
                socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
            )
        except OSError as exc:
            raise SeqpacketAgentStartError("agent start claim receive failed") from exc
        if (
            type(payload) is not bytes
            or not 1 <= len(payload) <= MAX_CHPB_MESSAGE_BYTES
            or type(ancillary) is not list
            or ancillary
            or type(flags) is not int
            or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        ):
            raise SeqpacketAgentStartError("agent start claim frame is invalid")
        try:
            claim = decode_chpb_message(payload)
        except ValueError as exc:
            raise SeqpacketAgentStartError("agent start claim is invalid") from exc
        if type(claim) is not AgentStartClaim:
            raise SeqpacketAgentStartError("agent start frame has the wrong kind")
        _remaining_agent_start_ns(deadline_ns)
        return pending.claim(
            claim,
            current,
            post,
            peer,
            _ConnectedAgentStartSender(connection, deadline_ns),
        )
    except BaseException as exc:
        failure = exc
        raise
    finally:
        try:
            connection.close()
        except BaseException:
            if failure is None:
                raise
            BaseException.add_note(
                failure, "agent start accepted socket cleanup failed"
            )


__all__ = (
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
