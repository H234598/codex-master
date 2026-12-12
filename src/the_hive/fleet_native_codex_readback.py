"""Bounded native Codex readiness probe on the authorized v1 Stdio stream."""

from dataclasses import dataclass
import json
import os
from secrets import token_hex
import select
import socket
import struct
from threading import Event
from time import monotonic_ns
from typing import NoReturn

from the_hive.fleet_home_broker_protocol import (
    AgentStartCodexSelection,
    agent_start_home_path_for_mcs,
    validate_agent_start_codex_selection,
)

_CREDENTIALS = struct.Struct("=iII")
_MAX_FRAME_BYTES = 64 * 1024
_MAX_NOTIFICATIONS = 32


class NativeCodexReadbackError(ValueError):
    """The claimed agent did not complete its bounded native readiness probe."""


@dataclass(frozen=True, slots=True)
class NativeCodexReadback:
    model: str
    reasoning: str
    ephemeral: bool


def _readback_error() -> NoReturn:
    raise NativeCodexReadbackError("native_codex_readback_unconfirmed")


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _readback_error()
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    _readback_error()


class _NativeReadbackExchange:
    def __init__(
        self,
        channel: socket.socket,
        credentials: tuple[int, int, int],
        deadline_ns: int,
        cancelled: Event,
    ) -> None:
        self._channel = channel
        self._credentials = credentials
        self._deadline_ns = deadline_ns
        self._cancelled = cancelled
        self._buffer = bytearray()

    def _remaining(self) -> int:
        remaining_ns = self._deadline_ns - monotonic_ns()
        if self._cancelled.is_set() or remaining_ns <= 0:
            _readback_error()
        return min(50, (remaining_ns + 999_999) // 1_000_000)

    def _wait(self, event: int) -> None:
        poller = select.poll()
        poller.register(self._channel, event)
        while True:
            ready = poller.poll(self._remaining())
            self._remaining()
            if ready:
                flags = ready[0][1]
                if not flags & event or flags & (select.POLLERR | select.POLLNVAL):
                    _readback_error()
                return

    def send(self, message: dict[str, object]) -> None:
        self.send_bytes(json.dumps(message, separators=(",", ":")).encode() + b"\n")

    def send_bytes(self, data: bytes) -> None:
        pending = memoryview(data)
        while pending:
            self._wait(select.POLLOUT)
            try:
                count = self._channel.send(
                    pending, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
                )
            except BlockingIOError:
                continue
            if count <= 0:
                _readback_error()
            pending = pending[count:]

    def receive(self, limit: int) -> bytes:
        while True:
            self._wait(select.POLLIN)
            try:
                data, ancillary, flags, _ = self._channel.recvmsg(
                    limit,
                    socket.CMSG_SPACE(_CREDENTIALS.size),
                    socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
                )
            except BlockingIOError:
                continue
            # The ancillary buffer has exactly room for Linux's preceding
            # SCM_CREDENTIALS. Reject truncation and close any unexpected FD
            # delivered by the kernel on a different message layout.
            for level, kind, value in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    for fd in struct.iter_unpack("=i", value):
                        os.close(fd[0])
            if (
                not data
                or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or len(ancillary) != 1
                or ancillary[0]
                != (
                    socket.SOL_SOCKET,
                    socket.SCM_CREDENTIALS,
                    _CREDENTIALS.pack(*self._credentials),
                )
            ):
                _readback_error()
            return data

    def _line(self) -> bytes:
        while True:
            self._remaining()
            split = self._buffer.find(10)
            if split >= 0:
                line = bytes(self._buffer[:split])
                del self._buffer[: split + 1]
                return line
            if len(self._buffer) >= _MAX_FRAME_BYTES:
                _readback_error()
            self._buffer.extend(
                self.receive(min(16384, _MAX_FRAME_BYTES - len(self._buffer)))
            )

    def response(self, request_id: str) -> dict[str, object]:
        for _ in range(_MAX_NOTIFICATIONS + 1):
            message = json.loads(
                self._line(),
                object_pairs_hook=_object,
                parse_constant=_invalid_constant,
            )
            if type(message) is not dict or message.get("jsonrpc", "2.0") != "2.0":
                _readback_error()
            if "id" not in message and type(message.get("method")) is str:
                continue
            if (
                type(message.get("id")) is not str
                or message["id"] != request_id
                or "error" in message
                or "method" in message
                or type(message.get("result")) is not dict
            ):
                _readback_error()
            self._remaining()
            return message["result"]
        _readback_error()


def proof_readback(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> NativeCodexReadback:
    """Check one ephemeral thread without issuing a model turn.

    The Root owner retains its live AgentStart PIDFD and authenticated socket
    lease throughout the exchange. This function never owns the stream.
    """
    try:
        selection = validate_agent_start_codex_selection(selected)
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        if (
            type(channel) is not socket.socket
            or channel.family != socket.AF_UNIX
            or channel.type != socket.SOCK_STREAM
            or channel.get_inheritable()
            or type(credentials) is not tuple
            or len(credentials) != 3
            or type(credentials[0]) is not int
            or not 1 <= credentials[0] < 2**31
            or any(
                type(value) is not int or not 1 <= value < 2**32 - 1
                for value in credentials[1:]
            )
            or type(deadline_ns) is not int
            or type(cancelled) is not Event
            or channel.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size
            )
            != _CREDENTIALS.pack(*credentials)
        ):
            _readback_error()
        exchange = _NativeReadbackExchange(channel, credentials, deadline_ns, cancelled)
        previous = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
        try:
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            initialize_id = token_hex(16)
            exchange.send(
                {
                    "id": initialize_id,
                    "method": "initialize",
                    "params": {"clientInfo": {"name": "the-hive", "version": "2"}},
                }
            )
            exchange.response(initialize_id)
            exchange.send({"method": "initialized"})
            thread_id = token_hex(16)
            exchange.send(
                {
                    "id": thread_id,
                    "method": "thread/start",
                    "params": {"cwd": workspace, "ephemeral": True},
                }
            )
            response = exchange.response(thread_id)
            thread = response.get("thread")
            if (
                response.get("model") != selection.model
                or response.get("reasoningEffort") != selection.reasoning
                or type(thread) is not dict
                or thread.get("ephemeral") is not True
            ):
                _readback_error()
            return NativeCodexReadback(selection.model, selection.reasoning, True)
        finally:
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, previous)
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError("native_codex_readback_unconfirmed") from None
