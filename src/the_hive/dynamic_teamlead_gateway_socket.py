"""Pass one role-checked MCP action to the independently pinned V2 Gateway."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import os
import select
import socket
from struct import Struct, iter_unpack
from threading import current_thread
from time import monotonic_ns
from typing import NoReturn
from uuid import UUID

from the_hive.dynamic_teamlead_root_ipc import (
    RegularModelChallenge,
    SystemBusDynamicTeamleadStartControl,
    _MODEL_CHALLENGE_LIMIT,
)
from the_hive.fleet_agent_launch_service_v2 import pidfs_identity

_CREDENTIALS = Struct("=iII")
_REQUEST = b"\x02\x00"
_STARTED = b"\x02\x01"
_STARTED_WITH_THREAD = b"\x03\x01"
_STARTED_WITH_THREAD_BYTES = len(_STARTED_WITH_THREAD) + 16
_UNAVAILABLE = b"\x02\x02"
_ACKNOWLEDGED = b"\x02\x03"
_MODEL_REQUEST = b"\x02\x04"
_MODEL_READY = b"\x02\x05"
_MODEL_UNAVAILABLE = b"\x02\x06"
_REQUEST_BUDGET_NS = 120_000_000_000
# A cold start waits for the bounded probe, the owner's 270-second
# publication, the health check and the reserved PID 1 launch.
_REGULAR_REQUEST_BUDGET_NS = 540_000_000_000
_ROOT_START_RESERVE_NS = 60_000_000_000


class GatewaySocketError(ValueError):
    """A fixed Gateway exchange could not be authenticated."""


@dataclass(frozen=True, slots=True, repr=False)
class GatewaySocketPeer:
    """The Boot owner's kernel identity for one authorized endpoint."""

    pid: int
    uid: int
    gid: int
    pidfs_device: int
    pidfs_inode: int


def _fail() -> NoReturn:
    raise GatewaySocketError("gateway_socket_unavailable") from None


def _require_live(pidfd: int) -> None:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if poller.poll(0):
        _fail()


def require_gateway_socket_peer(peer: GatewaySocketPeer) -> None:
    if (
        type(peer) is not GatewaySocketPeer
        or type(peer.pid) is not int
        or not 1 <= peer.pid < 2**31
        or any(
            type(value) is not int or not 1 <= value < 2**32 - 1
            for value in (peer.uid, peer.gid)
        )
        or type(peer.pidfs_device) is not int
        or not 0 <= peer.pidfs_device < 2**64
        or type(peer.pidfs_inode) is not int
        or not 1 <= peer.pidfs_inode < 2**64
    ):
        _fail()


@contextmanager
def _peer_lease(peer: GatewaySocketPeer) -> Iterator[int]:
    require_gateway_socket_peer(peer)
    pidfd = os.pidfd_open(peer.pid)
    try:
        if pidfs_identity(pidfd) != (peer.pidfs_device, peer.pidfs_inode):
            _fail()
        _require_live(pidfd)
        yield pidfd
    finally:
        os.close(pidfd)


def _wait(channel: socket.socket, pidfd: int, interest: int, deadline_ns: int) -> None:
    poller = select.poll()
    poller.register(channel, interest)
    poller.register(pidfd, select.POLLIN)
    while True:
        remaining_ns = deadline_ns - monotonic_ns()
        if remaining_ns <= 0:
            _fail()
        ready = poller.poll(min(1000, (remaining_ns + 999_999) // 1_000_000))
        if ready:
            flags = dict(ready)
            if (
                pidfd in flags
                or not flags.get(channel.fileno(), 0) & interest
                or (
                    interest == select.POLLOUT
                    and flags[channel.fileno()] & (select.POLLERR | select.POLLHUP)
                )
                or monotonic_ns() >= deadline_ns
            ):
                _fail()
            return


@contextmanager
def _socket_lease(channel: socket.socket, deadline_ns: int) -> Iterator[None]:
    if (
        type(channel) is not socket.socket
        or channel.family != socket.AF_UNIX
        or channel.type != socket.SOCK_SEQPACKET
        or channel.get_inheritable()
        or channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
        or type(deadline_ns) is not int
        or not monotonic_ns() < deadline_ns < 2**63
    ):
        _fail()
    channel.getpeername()
    previous_timeout = channel.gettimeout()
    try:
        channel.setblocking(False)
        yield
    finally:
        channel.settimeout(previous_timeout)


def _receive(
    channel: socket.socket,
    peer: GatewaySocketPeer,
    pidfd: int,
    deadline_ns: int,
    *,
    limit: int = 2,
) -> bytes:
    return _receive_peer_packet(
        channel, (peer.pid, peer.uid, peer.gid), pidfd, deadline_ns, limit=limit,
    )


def _receive_peer_packet(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    pidfd: int,
    deadline_ns: int,
    *,
    limit: int,
) -> bytes:
    _wait(channel, pidfd, select.POLLIN, deadline_ns)
    data, messages, flags, _ = channel.recvmsg(
        limit,
        socket.CMSG_SPACE(_CREDENTIALS.size),
        socket.MSG_CMSG_CLOEXEC | socket.MSG_DONTWAIT,
    )
    for level, kind, value in messages:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            for (fd,) in iter_unpack("=i", value):
                os.close(fd)
    if (
        not 2 <= len(data) <= limit
        or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        or messages
        != [
            (
                socket.SOL_SOCKET,
                socket.SCM_CREDENTIALS,
                _CREDENTIALS.pack(*credentials),
            )
        ]
    ):
        _fail()
    _require_live(pidfd)
    return data


def _send(channel: socket.socket, pidfd: int, frame: bytes, deadline_ns: int) -> None:
    _wait(channel, pidfd, select.POLLOUT, deadline_ns)
    if channel.send(frame, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != len(frame):
        _fail()


class _GatewayExchange:
    def __init__(
        self,
        channel: socket.socket,
        peer: GatewaySocketPeer,
        pidfd: int,
        deadline_ns: int,
        prepare: Callable[[int], None] | None,
        send_authorization: Callable[[int], str | None] | None,
        prepare_regular: Callable[[RegularModelChallenge, int], None] | None,
        include_thread_id: bool,
    ) -> None:
        self._channel = channel
        self._peer = peer
        self._pidfd = pidfd
        self._deadline_ns = deadline_ns
        self._prepare = prepare
        self._send_authorization = send_authorization
        self._prepare_regular = prepare_regular
        self._include_thread_id = include_thread_id
        self._owner_thread = current_thread()
        self._used = False

    def call_start_dynamic_teamlead(self) -> tuple[object, ...]:
        if self._used or current_thread() is not self._owner_thread:
            _fail()
        self._used = True
        if self._prepare is not None:
            prepare_deadline_ns = self._deadline_ns - _ROOT_START_RESERVE_NS
            _wait(self._channel, self._pidfd, select.POLLOUT, prepare_deadline_ns)
            self._prepare(prepare_deadline_ns)
            if monotonic_ns() >= prepare_deadline_ns:
                _fail()
        request_id = None
        if self._send_authorization is None:
            _send(self._channel, self._pidfd, _REQUEST, self._deadline_ns)
        else:
            _wait(self._channel, self._pidfd, select.POLLOUT, self._deadline_ns)
            request_id = self._send_authorization(self._deadline_ns)
        result_limit = _STARTED_WITH_THREAD_BYTES if self._include_thread_id else 2
        limit = result_limit if self._prepare_regular is None else 2 + _MODEL_CHALLENGE_LIMIT
        reply = _receive(
            self._channel, self._peer, self._pidfd, self._deadline_ns, limit=limit
        )
        if self._prepare_regular is not None and reply.startswith(_MODEL_REQUEST):
            challenge = RegularModelChallenge.decode(reply[2:])
            if challenge.request_id != request_id:
                _fail()
            try:
                self._prepare_regular(
                    challenge, self._deadline_ns - _ROOT_START_RESERVE_NS
                )
            except (OSError, ValueError):
                response = _MODEL_UNAVAILABLE
            else:
                response = _MODEL_READY
            _send(self._channel, self._pidfd, response, self._deadline_ns)
            reply = _receive(
                self._channel, self._peer, self._pidfd, self._deadline_ns, limit=result_limit,
            )
        if self._include_thread_id and (
            len(reply) == _STARTED_WITH_THREAD_BYTES and reply.startswith(_STARTED_WITH_THREAD)
        ):
            result = 3, "started", str(UUID(bytes=reply[len(_STARTED_WITH_THREAD):]))
        elif reply == _STARTED:
            result = 2, "started", "none"
        elif reply == _UNAVAILABLE:
            result = 2, "unavailable", "dynamic_teamlead_runtime_unavailable"
        else:
            _fail()
        _send(self._channel, self._pidfd, _ACKNOWLEDGED, self._deadline_ns)
        return result


@contextmanager
def lease_gateway_socket_start_control(
    channel: socket.socket,
    peer: GatewaySocketPeer,
    *,
    deadline_ns: int,
    prepare: Callable[[int], None] | None = None,
    send_authorization: Callable[[int], str | None] | None = None,
    prepare_regular: Callable[[RegularModelChallenge, int], None] | None = None,
    include_thread_id: bool = False,
) -> Iterator[SystemBusDynamicTeamleadStartControl]:
    """Borrow the exclusive Gateway connection from the MCP session owner."""
    if (prepare is not None and send_authorization is not None) or (
        (prepare_regular is not None or include_thread_id) and send_authorization is None
    ) or type(include_thread_id) is not bool:
        _fail()
    with _socket_lease(channel, deadline_ns), _peer_lease(peer) as pidfd:
        exchange = _GatewayExchange(
            channel,
            peer,
            pidfd,
            deadline_ns,
            prepare,
            send_authorization,
            prepare_regular,
            include_thread_id,
        )
        try:
            yield SystemBusDynamicTeamleadStartControl(exchange, include_thread_id=include_thread_id)
        finally:
            exchange._used = True


def serve_gateway_socket_start_once(
    channel: socket.socket,
    peer: GatewaySocketPeer,
    root_control: SystemBusDynamicTeamleadStartControl,
    *,
    deadline_ns: int,
) -> None:
    """Forward one authenticated argument-free request through the existing Control2 client."""
    if type(root_control) is not SystemBusDynamicTeamleadStartControl:
        _fail()
    with _socket_lease(channel, deadline_ns), _peer_lease(peer) as pidfd:
        if _receive(channel, peer, pidfd, deadline_ns) != _REQUEST:
            _fail()
        result = root_control.start_dynamic_teamlead()
        response = (
            _STARTED
            if result
            == {"schema_version": 2, "status": "started", "reason_code": "none"}
            else _UNAVAILABLE
        )
        _send(channel, pidfd, response, deadline_ns)
        if _receive(channel, peer, pidfd, deadline_ns) != _ACKNOWLEDGED:
            _fail()
