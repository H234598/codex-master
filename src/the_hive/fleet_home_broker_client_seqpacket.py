"""CHPB/2 client exchange adapters."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
import platform
import select
import socket
import struct
import sys
from threading import Lock
from typing import Iterator, Protocol

from the_hive.fleet_home_broker_client import (
    AgentStartCmsg,
    AgentStartClientOperations,
    AgentStartFrame,
    BrokerClientError,
    BrokerClientOperations,
    ScmFrame,
)
from the_hive.fleet_home_broker_linux import FdStat
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    BrokerRequest,
    MAX_CHPB_MESSAGE_BYTES,
    decode_chpb_message,
    encode_chpb_message,
)
from the_hive.fleet_home_broker_seqpacket import (
    SeqpacketAgentStartError,
    _remaining_agent_start_ns,
    _require_agent_start_worker,
    _require_connected_agent_start_socket,
    _wait_agent_start_io,
)


class BrokerClientExchangeOperations(Protocol):
    def exchange(self, request: ScmFrame) -> ScmFrame: ...

    def fstat(self, fd: int) -> FdStat: ...

    def close(self, fd: int) -> None: ...


class SeqpacketBrokerClientOperations(BrokerClientOperations):
    __slots__ = ("_operations", "_a3_context_identity", "_release_identity")

    def __init__(
        self,
        operations: BrokerClientExchangeOperations,
        *,
        a3_context_identity: object,
        release_identity: object,
    ) -> None:
        if a3_context_identity is None or release_identity is None:
            raise BrokerClientError("identity bindings are required")
        for name in ("exchange", "fstat", "close"):
            try:
                operation = getattr(operations, name)
            except Exception as exc:
                raise BrokerClientError("exchange operations are incomplete") from exc
            if not callable(operation):
                raise BrokerClientError("exchange operations are incomplete")
        self._operations = operations
        self._a3_context_identity = a3_context_identity
        self._release_identity = release_identity

    @property
    def a3_context_identity(self) -> object:
        return self._a3_context_identity

    @property
    def release_identity(self) -> object:
        return self._release_identity

    def __copy__(self) -> "SeqpacketBrokerClientOperations":
        raise BrokerClientError("exchange adapter is non-transferable")

    def __deepcopy__(self, memo: object) -> "SeqpacketBrokerClientOperations":
        del memo
        raise BrokerClientError("exchange adapter is non-transferable")

    def __reduce_ex__(self, protocol: int) -> object:
        del protocol
        raise BrokerClientError("exchange adapter is non-transferable")

    def receive_frame(self, request: BrokerRequest) -> ScmFrame:
        try:
            outbound = ScmFrame(encode_chpb_message(request), ())
        except Exception as exc:
            raise BrokerClientError("request encoding failed") from exc
        try:
            response = self._operations.exchange(outbound)
        except Exception as exc:
            raise BrokerClientError("frame exchange failed") from exc
        if type(response) is not ScmFrame:
            raise BrokerClientError("received frame has wrong type")
        if type(response.payload) is not bytes or type(response.fds) is not tuple:
            raise BrokerClientError("received frame is invalid")
        if any(type(fd) is not int or fd < 0 for fd in response.fds):
            raise BrokerClientError("received response fd is invalid")
        if len(set(response.fds)) != len(response.fds):
            raise BrokerClientError("received response fd is duplicated")
        try:
            decode_chpb_message(response.payload)
        except Exception as exc:
            raise BrokerClientError("received response payload is invalid") from exc
        return response

    def fstat(self, fd: int) -> FdStat:
        return self._operations.fstat(fd)

    def close(self, fd: int) -> None:
        self._operations.close(fd)


_RIGHTS_INT = struct.Struct("@i")
_UCRED = struct.Struct("@iII")
_MAX_LABEL_BYTES = 4096
_MAX_FDINFO_BYTES = 4096


@dataclass(frozen=True, slots=True)
class AgentStartResponderIdentity:
    """Independently pinned broker credentials in the receiver's namespace."""

    pid: int
    uid: int
    gid: int
    security_label: bytes


class AgentStartResponderVerifier(Protocol):
    """Verify the prepared Root unit, invocation, release and proc label.

    Qualify the independently expected broker under its live borrowed pidfd
    before the Claim. Include the prepared process start identity. Borrow only
    for the call and leave ownership with the exchange.
    """

    def __call__(
        self,
        identity: AgentStartResponderIdentity,
        pidfd: int,
        *,
        deadline_ns: int,
    ) -> bool: ...


def _validate_responder(identity: AgentStartResponderIdentity) -> None:
    if (
        type(identity) is not AgentStartResponderIdentity
        or type(identity.pid) is not int
        or not 1 <= identity.pid <= 2**31 - 1
        or any(
            type(value) is not int or not 0 <= value <= 2**32 - 1
            for value in (identity.uid, identity.gid)
        )
        or type(identity.security_label) is not bytes
        or not 2 <= len(identity.security_label) <= _MAX_LABEL_BYTES
        or not identity.security_label.endswith(b"\0")
        or b"\0" in identity.security_label[:-1]
    ):
        raise BrokerClientError("agent start responder expectation is invalid")


def _linux_socket_number(name: str, x86_64_uapi: int) -> int:
    if sys.platform == "linux":
        try:
            value = getattr(socket, name)
        except AttributeError:
            if platform.machine() != "x86_64":
                raise BrokerClientError(
                    "agent start packet authentication is unsupported"
                ) from None
            value = x86_64_uapi
        if type(value) is int and 1 <= value <= 2**31 - 1:
            return value
    raise BrokerClientError("agent start packet authentication is unsupported")


def _enable_agent_start_authentication(connection: socket.socket) -> int:
    # Linux x86_64 UAPI socket constants for CPython builds without the exports.
    pass_pidfd = _linux_socket_number("SO_PASSPIDFD", 76)
    scm_security = _linux_socket_number("SCM_SECURITY", 3)
    if len({socket.SCM_RIGHTS, socket.SCM_CREDENTIALS, scm_security}) != 3:
        raise BrokerClientError("agent start packet authentication is unsupported")
    # Keep pidfd ownership local. Python's recvmsg error cleanup owns SCM_RIGHTS.
    for option, value in (
        (pass_pidfd, 0),
        (socket.SO_PASSCRED, 1),
        (socket.SO_PASSSEC, 1),
    ):
        connection.setsockopt(socket.SOL_SOCKET, option, value)
        if connection.getsockopt(socket.SOL_SOCKET, option) != value:
            raise BrokerClientError("agent start packet authentication is unavailable")
    return scm_security


def _raw_fds(data: bytes) -> tuple[int, ...]:
    complete_bytes = len(data) - len(data) % _RIGHTS_INT.size
    return tuple(fd for (fd,) in _RIGHTS_INT.iter_unpack(data[:complete_bytes]))


def _owned_agent_start_rights(received: object) -> tuple[int, ...]:
    if (
        type(received) is not tuple
        or len(received) < 2
        or type(received[1]) is not list
    ):
        return ()
    return tuple(
        dict.fromkeys(
            fd
            for item in received[1]
            if type(item) is tuple and len(item) == 3
            if type(item[0]) is int and type(item[1]) is int and type(item[2]) is bytes
            if item[0] == socket.SOL_SOCKET and item[1] == socket.SCM_RIGHTS
            for fd in _raw_fds(item[2])
            if fd >= 0
        )
    )


def _require_live_responder_pidfd(pidfd: int, expected_pid: int) -> None:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if poller.poll(0):
        raise BrokerClientError("agent start responder is not live")
    with open(f"/proc/self/fdinfo/{pidfd}", "rb") as info:
        raw = info.read(_MAX_FDINFO_BYTES + 1)
    if (
        len(raw) > _MAX_FDINFO_BYTES
        or [line for line in raw.splitlines() if line.startswith(b"Pid:")]
        != [f"Pid:\t{expected_pid}".encode("ascii")]
        or poller.poll(0)
    ):
        raise BrokerClientError("agent start responder pidfd does not match")


def _authenticate_agent_start_frame(
    received: object,
    expected: AgentStartResponderIdentity,
    pidfd: int,
    scm_security: int,
    deadline_ns: int,
) -> AgentStartFrame:
    if type(received) is not tuple or len(received) != 4:
        raise BrokerClientError("agent start response is invalid")
    payload, ancillary, flags, _ = received
    if (
        type(payload) is not bytes
        or not 1 <= len(payload) <= MAX_CHPB_MESSAGE_BYTES
        or type(ancillary) is not list
        or type(flags) is not int
        or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
    ):
        raise BrokerClientError("agent start response is invalid or truncated")
    required = {socket.SCM_CREDENTIALS, scm_security, socket.SCM_RIGHTS}
    data_by_type: dict[int, bytes] = {}
    for item in ancillary:
        if type(item) is not tuple or len(item) != 3:
            raise BrokerClientError("agent start response ancillary data is invalid")
        level, kind, data = item
        if (
            type(level) is not int
            or level != socket.SOL_SOCKET
            or type(kind) is not int
            or kind not in required
            or kind in data_by_type
            or type(data) is not bytes
        ):
            raise BrokerClientError("agent start response ancillary data is invalid")
        data_by_type[kind] = data
    if data_by_type.keys() != required:
        raise BrokerClientError("agent start response ancillary data is incomplete")

    creds = data_by_type[socket.SCM_CREDENTIALS]
    label = data_by_type[scm_security]
    if (
        len(creds) != _UCRED.size
        or _UCRED.unpack(creds) != (expected.pid, expected.uid, expected.gid)
        or label != expected.security_label
    ):
        raise BrokerClientError("agent start response responder identity drifted")
    home_data = data_by_type[socket.SCM_RIGHTS]
    if len(home_data) != _RIGHTS_INT.size:
        raise BrokerClientError("agent start response descriptor count is invalid")
    (home_fd,) = _RIGHTS_INT.unpack(home_data)
    if home_fd == pidfd or home_fd < 0 or os.get_inheritable(home_fd):
        raise BrokerClientError("agent start response descriptor is invalid")
    _require_live_responder_pidfd(pidfd, expected.pid)
    _remaining_agent_start_ns(deadline_ns)
    rights = AgentStartCmsg(socket.SOL_SOCKET, socket.SCM_RIGHTS, (home_fd,))
    return AgentStartFrame(payload, (rights,), False, False)


def _close_agent_start_fds(
    owned_fds: tuple[int, ...], failure: BaseException | None
) -> None:
    cleanup_error = None
    for fd in owned_fds:
        try:
            os.close(fd)
        except BaseException as exc:
            if cleanup_error is None:
                cleanup_error = exc
    if cleanup_error is not None:
        if failure is None:
            raise cleanup_error
        BaseException.add_note(
            failure, "agent start response descriptor cleanup failed"
        )


class SeqpacketAgentStartClientOperations(AgentStartClientOperations):
    """Use one independently confirmed socket and authenticate its reply sender.

    The caller confirms the exact connected endpoint before construction,
    keeps it exclusively through the exchange, and closes it afterwards. The
    caller establishes that the broker and agent lack CAP_SYS_ADMIN and any
    authority to forge PID credentials in the relevant namespaces. Enter on a
    cooperative non-main worker. The transport owns its pidfd and Home rights.
    """

    def __init__(
        self,
        connection: socket.socket,
        *,
        responder: AgentStartResponderIdentity,
        verify_responder: AgentStartResponderVerifier,
        deadline_ns: int,
    ) -> None:
        _validate_responder(responder)
        if not callable(verify_responder):
            raise BrokerClientError("agent start Root responder verifier is required")
        self._connection = connection
        self._responder = responder
        self._verify_responder = verify_responder
        self._deadline_ns = deadline_ns
        self._one_exchange = Lock()

    @contextmanager
    def lease_frame(self, claim: AgentStartClaim) -> Iterator[AgentStartFrame]:
        try:
            _require_agent_start_worker()
        except SeqpacketAgentStartError as exc:
            raise BrokerClientError(
                "agent start exchange requires a cooperative I/O worker"
            ) from exc
        if not self._one_exchange.acquire(blocking=False):
            raise BrokerClientError(
                "agent start connection has already exchanged a claim"
            )
        received = None
        owned_rights = None
        pidfd = None
        failure = None
        try:
            if type(claim) is not AgentStartClaim:
                raise BrokerClientError("agent start claim has the wrong type")
            payload = encode_chpb_message(claim)
            try:
                _remaining_agent_start_ns(self._deadline_ns)
                _require_connected_agent_start_socket(self._connection)
            except (ValueError, OSError) as exc:
                raise BrokerClientError("agent start connection is invalid") from exc
            try:
                scm_security = _enable_agent_start_authentication(self._connection)
            except OSError as exc:
                raise BrokerClientError(
                    "agent start packet authentication is unavailable"
                ) from exc
            try:
                pidfd = os.pidfd_open(self._responder.pid, 0)
                if os.get_inheritable(pidfd):
                    raise BrokerClientError(
                        "agent start responder pidfd is inheritable"
                    )
                _require_live_responder_pidfd(pidfd, self._responder.pid)
            except (AttributeError, OSError) as exc:
                raise BrokerClientError(
                    "agent start responder pidfd is unavailable"
                ) from exc
            _wait_agent_start_io(self._connection, select.POLLOUT, self._deadline_ns)
            _remaining_agent_start_ns(self._deadline_ns)
            if (
                self._verify_responder(
                    self._responder, pidfd, deadline_ns=self._deadline_ns
                )
                is not True
            ):
                raise BrokerClientError(
                    "agent start Root responder verification failed"
                )
            _require_live_responder_pidfd(pidfd, self._responder.pid)
            _remaining_agent_start_ns(self._deadline_ns)
            sent = self._connection.sendmsg(
                [payload], [], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
            )
            if type(sent) is not int or sent != len(payload):
                raise BrokerClientError("agent start claim send was not confirmed")
            _wait_agent_start_io(self._connection, select.POLLIN, self._deadline_ns)
            received = self._connection.recvmsg(
                MAX_CHPB_MESSAGE_BYTES + 1,
                socket.CMSG_SPACE(_UCRED.size)
                + socket.CMSG_SPACE(len(self._responder.security_label))
                + socket.CMSG_SPACE(_RIGHTS_INT.size),
                socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
            )
            owned_rights = _owned_agent_start_rights(received)
            _remaining_agent_start_ns(self._deadline_ns)
            _require_live_responder_pidfd(pidfd, self._responder.pid)
            yield _authenticate_agent_start_frame(
                received,
                self._responder,
                pidfd,
                scm_security,
                self._deadline_ns,
            )
        except BaseException as exc:
            failure = exc
            raise
        finally:
            if owned_rights is None:
                owned_rights = _owned_agent_start_rights(received)
            if pidfd is not None and pidfd not in owned_rights:
                owned_rights += (pidfd,)
            _close_agent_start_fds(owned_rights, failure)

    def fstat(self, fd: int) -> FdStat:
        observed = os.fstat(fd)
        return FdStat(
            observed.st_dev,
            observed.st_ino,
            observed.st_mode,
            observed.st_uid,
            observed.st_gid,
        )


__all__ = [
    "AgentStartResponderIdentity",
    "AgentStartResponderVerifier",
    "BrokerClientExchangeOperations",
    "SeqpacketAgentStartClientOperations",
    "SeqpacketBrokerClientOperations",
]
