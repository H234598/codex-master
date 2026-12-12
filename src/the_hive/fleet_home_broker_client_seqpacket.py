"""CHPB/2 client exchange adapters."""

from contextlib import contextmanager
import os
import select
import socket
import struct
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


def _raw_rights(data: bytes) -> tuple[int, ...]:
    complete_bytes = len(data) - len(data) % _RIGHTS_INT.size
    return tuple(fd for (fd,) in _RIGHTS_INT.iter_unpack(data[:complete_bytes]))


def _is_rights(level: int, kind: int) -> bool:
    return level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS


def _owned_agent_start_rights(received: object) -> tuple[int, ...]:
    if (
        type(received) is not tuple
        or len(received) != 4
        or type(received[1]) is not list
    ):
        return ()
    return tuple(
        dict.fromkeys(
            fd
            for item in received[1]
            if type(item) is tuple and len(item) == 3
            if type(item[0]) is int and type(item[1]) is int and type(item[2]) is bytes
            if _is_rights(item[0], item[1])
            for fd in _raw_rights(item[2])
            if fd >= 0
        )
    )


def _agent_start_frame(received: object) -> AgentStartFrame:
    if type(received) is not tuple or len(received) != 4:
        raise BrokerClientError("agent start response is invalid")
    payload, ancillary, flags, _ = received
    if (
        type(payload) is not bytes
        or type(ancillary) is not list
        or type(flags) is not int
    ):
        raise BrokerClientError("agent start response is invalid")
    cmsgs = []
    control_truncated = bool(flags & socket.MSG_CTRUNC)
    for item in ancillary:
        if type(item) is not tuple or len(item) != 3:
            raise BrokerClientError("agent start response ancillary data is invalid")
        level, kind, data = item
        if type(level) is not int or type(kind) is not int or type(data) is not bytes:
            raise BrokerClientError("agent start response ancillary data is invalid")
        fds = ()
        if _is_rights(level, kind):
            fds = _raw_rights(data)
            control_truncated |= len(data) % _RIGHTS_INT.size != 0
            if any(fd < 0 or os.get_inheritable(fd) is not False for fd in fds):
                raise BrokerClientError(
                    "agent start response has an invalid descriptor"
                )
        cmsgs.append(AgentStartCmsg(level, kind, fds))
    return AgentStartFrame(
        payload,
        tuple(cmsgs),
        bool(flags & socket.MSG_TRUNC),
        control_truncated,
    )


def _close_agent_start_rights(received: object, failure: BaseException | None) -> None:
    cleanup_error = None
    for fd in _owned_agent_start_rights(received):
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
    """Use one exclusive socket already authenticated as the accepting Root broker.

    The caller keeps the connection open through this exchange and closes it
    afterwards. Enter the lease on a dedicated non-main worker. Handle process
    signals on the main thread and cancel the exchange at its cooperative
    deadline checks. The transport owns the recorded rights through lease exit.
    """

    def __init__(self, connection: socket.socket, *, deadline_ns: int) -> None:
        self._connection = connection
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
            _wait_agent_start_io(self._connection, select.POLLOUT, self._deadline_ns)
            sent = self._connection.sendmsg(
                [payload], [], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
            )
            if type(sent) is not int or sent != len(payload):
                raise BrokerClientError("agent start claim send was not confirmed")
            _wait_agent_start_io(self._connection, select.POLLIN, self._deadline_ns)
            received = self._connection.recvmsg(
                MAX_CHPB_MESSAGE_BYTES + 1,
                socket.CMSG_SPACE(2 * _RIGHTS_INT.size),
                socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
            )
            _remaining_agent_start_ns(self._deadline_ns)
            yield _agent_start_frame(received)
        except BaseException as exc:
            failure = exc
            raise
        finally:
            _close_agent_start_rights(received, failure)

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
    "BrokerClientExchangeOperations",
    "SeqpacketAgentStartClientOperations",
    "SeqpacketBrokerClientOperations",
]
