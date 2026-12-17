"""Bounded native Codex initialization and readback on the attested stream."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
import json
from itertools import chain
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
    REVIEW_WORKSPACE_PATH,
    agent_start_home_path_for_mcs,
    validate_agent_start_codex_selection,
)

_CREDENTIALS = struct.Struct("=iII")
_MAX_FRAME_BYTES = 64 * 1024
_MAX_THREAD_ID_CHARS = 128
_MAX_NOTIFICATIONS = 32
_MAX_CANARY_EVENTS = 512


class NativeCodexReadbackError(ValueError):
    """The claimed agent did not complete its bounded native readiness probe."""

    def __init__(self, message: str, *, stage: str | None = None) -> None:
        super().__init__(message)
        self.stage = stage


@dataclass(frozen=True, slots=True)
class NativeCodexReadback:
    model: str
    reasoning: str
    ephemeral: bool


@dataclass(frozen=True, slots=True, repr=False)
class NativeCodexManagedThread:
    thread_id: str
    selection: AgentStartCodexSelection
    notifications: tuple[dict[str, object], ...]
    buffered: bytes
    review_workspace: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class NativeCodexReviewTurn:
    turn_id: str
    notifications: tuple[dict[str, object], ...]
    buffered: bytes


@dataclass(frozen=True, slots=True)
class NativeCodexCanaryProof:
    model: str
    reasoning: str
    catalog_visible: bool
    meter_visible: bool
    thread_id: str = field(repr=False)
    catalog_observed_at: datetime


def _readback_error() -> NoReturn:
    raise NativeCodexReadbackError("native_codex_readback_unconfirmed")


def _authorized_frame(message: dict[str, object]) -> bytes:
    data = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
    if len(data) > _MAX_FRAME_BYTES:
        _readback_error()
    return data


def _turn_request(
    request_id: str, thread_id: str, selection: AgentStartCodexSelection, text: str,
) -> dict[str, object]:
    if type(text) is not str or not text.strip():
        _readback_error()
    return {
        "id": request_id,
        "method": "turn/start",
        "params": {
            "threadId": thread_id,
            "model": selection.model,
            "effort": selection.reasoning,
            "input": [{"type": "text", "text": text, "text_elements": []}],
        },
    }


def require_native_review_input_fits(selection: AgentStartCodexSelection, text: str) -> None:
    """Reserve room for the longest JSON-encoded thread ID the runner accepts."""
    _authorized_frame(_turn_request("0" * 32, "\0" * _MAX_THREAD_ID_CHARS, selection, text))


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

    def send_authorized(
        self,
        message: dict[str, object],
        authorize: Callable[[], AbstractContextManager[None]],
    ) -> None:
        data = _authorized_frame(message)
        self._wait(select.POLLOUT)
        with authorize():
            try:
                self._remaining()
            except NativeCodexReadbackError:
                raise NativeCodexReadbackError(
                    "native_codex_readback_unconfirmed", stage="native_codex_authorized_send_not_attempted",
                ) from None
            sent = self._channel.send(data, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
            if sent != len(data):
                _readback_error()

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

    def message(self) -> dict[str, object]:
        message = json.loads(
            self._line(), object_pairs_hook=_object, parse_constant=_invalid_constant
        )
        if type(message) is not dict or message.get("jsonrpc", "2.0") != "2.0":
            _readback_error()
        return message

    def response(
        self, request_id: str, *, pending: list[dict[str, object]] | None = None
    ) -> dict[str, object]:
        for _ in range(_MAX_NOTIFICATIONS + 1):
            message = self.message()
            if "id" not in message and type(message.get("method")) is str:
                if pending is not None:
                    pending.append(message)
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

    def start_turn(
        self,
        thread_id: str,
        selection: AgentStartCodexSelection,
        text: str,
        authorize: Callable[[], AbstractContextManager[None]],
    ) -> str:
        request_id = token_hex(16)
        self.send_authorized(_turn_request(request_id, thread_id, selection, text), authorize)
        return request_id


@contextmanager
def _lease_exchange(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    deadline_ns: int,
    cancelled: Event,
) -> Iterator[_NativeReadbackExchange]:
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
        or channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
        != _CREDENTIALS.pack(*credentials)
    ):
        _readback_error()
    exchange = _NativeReadbackExchange(channel, credentials, deadline_ns, cancelled)
    previous = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
    previous_timeout = channel.gettimeout()
    try:
        # A positive Python socket timeout adds a userspace poll even when
        # send() has MSG_DONTWAIT. The exclusive lease owns polling here.
        channel.setblocking(False)
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        yield exchange
    finally:
        try:
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, previous)
        finally:
            channel.settimeout(previous_timeout)


def _initialize(
    exchange: _NativeReadbackExchange, *, experimental: bool = False
) -> None:
    request_id = token_hex(16)
    params = {"clientInfo": {"name": "the-hive", "version": "2"}}
    if experimental:
        params["capabilities"] = {"experimentalApi": True}
    exchange.send({"id": request_id, "method": "initialize", "params": params})
    exchange.response(request_id)
    exchange.send({"method": "initialized"})


def proof_readback(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
    principal_id: str | None = None,
) -> NativeCodexReadback:
    """Check one ephemeral thread without issuing a model turn.

    The Root owner retains its live AgentStart PIDFD and authenticated socket
    lease throughout the exchange. This function never owns the stream.
    """
    try:
        selection = validate_agent_start_codex_selection(selected, principal_id=principal_id)
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            _initialize(exchange)
            request_id = token_hex(16)
            exchange.send(
                {
                    "id": request_id,
                    "method": "thread/start",
                    "params": {"cwd": workspace, "ephemeral": True},
                }
            )
            response = exchange.response(request_id)
            thread = response.get("thread")
            if (
                response.get("model") != selection.model
                or response.get("reasoningEffort") != selection.reasoning
                or type(thread) is not dict
                or thread.get("ephemeral") is not True
            ):
                _readback_error()
            return NativeCodexReadback(selection.model, selection.reasoning, True)
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError("native_codex_readback_unconfirmed") from None


def _require_visible_model(exchange: _NativeReadbackExchange, model: str) -> None:
    params: dict[str, object] = {
        "limit": 20,
        "includeHidden": False,
        "modelProvider": "openai",
    }
    seen_cursors = set()
    for _page in range(3):
        request_id = token_hex(16)
        exchange.send({"id": request_id, "method": "model/list", "params": params})
        listed = exchange.response(request_id)
        data = listed.get("data")
        if type(data) is not list:
            _readback_error()
        if any(
            type(item) is dict
            and item.get("model") == model
            and item.get("hidden") is False
            for item in data
        ):
            return
        cursor = listed.get("nextCursor")
        if (
            type(cursor) is not str
            or not 1 <= len(cursor) <= 1024
            or cursor in seen_cursors
        ):
            break
        seen_cursors.add(cursor)
        params["cursor"] = cursor
    _readback_error()


def _canary_thread_parameters(
    selection: AgentStartCodexSelection, workspace: str
) -> dict[str, object]:
    return {
        "cwd": workspace,
        "model": selection.model,
        "modelProvider": "openai",
        "approvalPolicy": "never",
        "sandbox": "read-only",
        "config": {
            "features.apps": False,
            "features.hooks": False,
            "features.plugins": False,
            "features.shell_tool": False,
            "mcp_servers": {},
            "web_search": "disabled",
        },
    }


def _persistent_thread_id(
    response: dict[str, object], selection: AgentStartCodexSelection, workspace: str,
) -> str:
    thread = response.get("thread")
    thread_id = thread.get("id") if type(thread) is dict else None
    if (
        type(thread_id) is not str
        or not 1 <= len(thread_id) <= _MAX_THREAD_ID_CHARS
        or thread.get("ephemeral") is not False
        or response.get("model") != selection.model
        or response.get("modelProvider") != "openai"
        or response.get("reasoningEffort") != selection.reasoning
        or response.get("cwd") != workspace
    ):
        _readback_error()
    return thread_id


def start_managed_thread(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    agent_id: str,
    resume_thread_id: str | None = None,
    review_workspace: bool = False,
    deadline_ns: int,
    cancelled: Event,
    authorize: Callable[[], AbstractContextManager[None]],
) -> NativeCodexManagedThread:
    """Create the declared persistent thread and leave its transport live."""
    try:
        selection = validate_agent_start_codex_selection(
            selected, principal_id=None if review_workspace else agent_id,
        )
        if review_workspace and resume_thread_id is not None:
            _readback_error()
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        if review_workspace:
            workspace = REVIEW_WORKSPACE_PATH
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            _initialize(exchange, experimental=True)
            ticket = token_hex(16)
            parameters: dict[str, object] = {
                "cwd": workspace,
                "model": selection.model,
                "modelProvider": "openai",
            }
            if review_workspace:
                parameters.update(_canary_thread_parameters(selection, workspace))
            if resume_thread_id is None:
                method = "thread/start"
                parameters.update({"ephemeral": False, "allowProviderModelFallback": False})
            else:
                with authorize():
                    _require_visible_model(exchange, selection.model)
                method = "thread/resume"
                parameters.update({"threadId": resume_thread_id, "excludeTurns": True})
            exchange.send_authorized(
                {"id": ticket, "method": method, "params": parameters},
                authorize,
            )
            notifications: list[dict[str, object]] = []
            thread_id = _persistent_thread_id(
                exchange.response(ticket, pending=notifications), selection, workspace,
            )
            if resume_thread_id is None:
                # Naming materializes the deferred rollout without a model turn.
                name_ticket = token_hex(16)
                exchange.send_authorized(
                    {
                        "id": name_ticket,
                        "method": "thread/name/set",
                        "params": {"threadId": thread_id, "name": f"Hive {agent_id}"},
                    },
                    authorize,
                )
                exchange.response(name_ticket, pending=notifications)
            elif thread_id != resume_thread_id:
                _readback_error()
            return NativeCodexManagedThread(
                thread_id, selection, tuple(notifications), bytes(exchange._buffer), review_workspace,
            )
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError("native_codex_managed_thread_unconfirmed") from None


def submit_managed_review_turn(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    thread: NativeCodexManagedThread,
    task: str,
    *,
    deadline_ns: int,
    cancelled: Event,
    authorize: Callable[[], AbstractContextManager[None]],
) -> NativeCodexReviewTurn:
    """Submit one turn to the confirmed review thread on its retained channel."""
    try:
        if type(thread) is not NativeCodexManagedThread or thread.review_workspace is not True:
            _readback_error()
        # Preserve peer credentials on bytes arriving between the submit and collect leases.
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            exchange._buffer.extend(thread.buffered)
            ticket = exchange.start_turn(thread.thread_id, thread.selection, task, authorize)
            notifications: list[dict[str, object]] = []
            turn = exchange.response(ticket, pending=notifications).get("turn")
            turn_id = turn.get("id") if type(turn) is dict else None
            if (
                type(turn_id) is not str
                or not 1 <= len(turn_id) <= 128
                or turn.get("status") not in {"inProgress", "completed"}
            ):
                _readback_error()
            return NativeCodexReviewTurn(turn_id, tuple(notifications), bytes(exchange._buffer))
    except (OSError, ValueError, RecursionError, struct.error) as error:
        stage = error.stage if isinstance(error, NativeCodexReadbackError) else None
        raise NativeCodexReadbackError(
            "native_codex_review_submission_unconfirmed", stage=stage,
        ) from None


def read_managed_review_result(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    thread_id: str,
    accepted: NativeCodexReviewTurn,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> str:
    """Collect the correlated terminal text within the owner's runtime limit."""
    try:
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            exchange._buffer.extend(accepted.buffered)
            final = None
            last_unclassified = None
            pending = iter(accepted.notifications)
            while True:
                event = next(pending, None)
                if event is None:
                    event = exchange.message()
                kind, params = event.get("method"), event.get("params")
                if "id" in event or type(kind) is not str or type(params) is not dict:
                    _readback_error()
                if params.get("threadId") != thread_id:
                    continue
                if kind in {"error", "model/rerouted"}:
                    _readback_error()
                if kind == "turn/completed":
                    turn = params.get("turn")
                    text = final if final is not None else last_unclassified
                    if (
                        type(turn) is not dict
                        or turn.get("id") != accepted.turn_id
                        or turn.get("status") != "completed"
                        or text is None
                    ):
                        _readback_error()
                    return text
                if kind != "item/completed" or params.get("turnId") != accepted.turn_id:
                    continue
                item = params.get("item")
                if type(item) is not dict or item.get("type") not in {"userMessage", "agentMessage", "reasoning", "plan"}:
                    _readback_error()
                if item["type"] != "agentMessage":
                    continue
                phase, text = item.get("phase"), item.get("text")
                if type(text) is not str or not text.strip():
                    _readback_error()
                if phase == "final_answer":
                    if final is not None:
                        _readback_error()
                    final = text
                elif phase is None:
                    last_unclassified = text
    except (OSError, ValueError, RecursionError, struct.error):
        stage = (
            "native_codex_review_result_deadline_reached"
            if not cancelled.is_set() and monotonic_ns() >= deadline_ns
            else None
        )
        raise NativeCodexReadbackError(
            "native_codex_review_result_unconfirmed", stage=stage,
        ) from None


def _run_fixed_canary_turn(
    exchange: _NativeReadbackExchange,
    thread_id: str,
    selected: AgentStartCodexSelection,
    authorize_turn: Callable[[], AbstractContextManager[None]],
) -> None:
    challenge = "HIVE_READY_" + token_hex(8)
    try:
        request_id = exchange.start_turn(
            thread_id, selected, f"Reply with exactly {challenge}. Do not use any tools.",
            authorize_turn,
        )
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError(
            "native_codex_canary_turn_unconfirmed", stage="canary_turn_submit"
        ) from None
    try:
        pending: list[dict[str, object]] = []
        reply = exchange.response(request_id, pending=pending).get("turn")
        turn_id = reply.get("id") if type(reply) is dict else None
        if type(turn_id) is not str or not 1 <= len(turn_id) <= 128:
            _readback_error()
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError(
            "native_codex_canary_turn_unconfirmed", stage="canary_turn_reply"
        ) from None
    started = matched = meter_visible = False
    for event in chain(
        pending, (exchange.message() for _ in range(_MAX_CANARY_EVENTS))
    ):
        method, params = event.get("method"), event.get("params")
        if "id" in event or type(method) is not str or type(params) is not dict:
            _readback_error()
        if method == "account/rateLimits/updated" and started:
            limits = params.get("rateLimits")
            if type(limits) is dict and limits.get("limitId") == "codex":
                if limits.get("rateLimitReachedType") not in (None, False):
                    _readback_error()
                for name in ("primary", "secondary"):
                    window = limits.get(name)
                    percent = (
                        window.get("usedPercent") if type(window) is dict else None
                    )
                    if type(percent) in (float, int) and 0 <= percent <= 100:
                        if percent == 100:
                            _readback_error()
                        meter_visible = True
        if params.get("threadId") != thread_id:
            continue
        if method in {"turn/started", "turn/completed"}:
            turn = params.get("turn")
            if type(turn) is not dict or turn.get("id") != turn_id:
                _readback_error()
            if method == "turn/started":
                if started:
                    _readback_error()
                started = True
                continue
            if (
                started
                and matched
                and meter_visible
                and turn.get("status") == "completed"
            ):
                exchange._remaining()
                return
            _readback_error()
        if params.get("turnId") != turn_id:
            continue
        if method in {"model/rerouted", "error"}:
            _readback_error()
        if method in {"item/started", "item/completed"}:
            item = params.get("item")
            if type(item) is not dict or item.get("type") not in {
                "userMessage",
                "agentMessage",
                "reasoning",
                "plan",
            }:
                _readback_error()
            if method == "item/completed" and item["type"] == "agentMessage":
                if not started or matched or item.get("text") != challenge:
                    _readback_error()
                matched = True
    _readback_error()


def proof_canary_model_turn(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
    authorize_turn: Callable[[], AbstractContextManager[None]],
) -> NativeCodexCanaryProof:
    """Use once on the privately authorized v1 agent after systemd readiness."""
    stage = "canary_prepare"
    try:
        selection = validate_agent_start_codex_selection(selected)
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        if selection.reasoning != "low":
            _readback_error()
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            stage = "canary_initialize"
            _initialize(exchange, experimental=True)
            stage = "canary_model_list"
            catalog_observed_at = datetime.now(UTC)
            _require_visible_model(exchange, selection.model)
            stage = "canary_thread_start"
            ticket = token_hex(16)
            exchange.send(
                {
                    "id": ticket,
                    "method": "thread/start",
                    "params": {
                        **_canary_thread_parameters(selection, workspace),
                        "ephemeral": False,
                        "allowProviderModelFallback": False,
                    },
                }
            )
            thread_id = _persistent_thread_id(exchange.response(ticket), selection, workspace)
            stage = "canary_turn"
            _run_fixed_canary_turn(exchange, thread_id, selection, authorize_turn)
            return NativeCodexCanaryProof(
                selection.model,
                selection.reasoning,
                True,
                True,
                thread_id,
                catalog_observed_at,
            )
    except (OSError, ValueError, RecursionError, struct.error) as error:
        if type(error) is NativeCodexReadbackError and error.stage is not None:
            stage = error.stage
        raise NativeCodexReadbackError(
            "native_codex_canary_turn_unconfirmed", stage=stage
        ) from None


def verify_canary_resume(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    proof: NativeCodexCanaryProof,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> None:
    """Reopen only the measured thread on the new authenticated Agent stream."""
    try:
        if (
            type(proof) is not NativeCodexCanaryProof
            or proof.catalog_visible is not True
            or proof.meter_visible is not True
            or proof.reasoning != "low"
            or type(proof.thread_id) is not str
            or not 1 <= len(proof.thread_id) <= 128
        ):
            _readback_error()
        selection = validate_agent_start_codex_selection(
            AgentStartCodexSelection(proof.model, proof.reasoning)
        )
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            _initialize(exchange, experimental=True)
            ticket = token_hex(16)
            exchange.send(
                {
                    "id": ticket,
                    "method": "thread/resume",
                    "params": {
                        **_canary_thread_parameters(selection, workspace),
                        "threadId": proof.thread_id,
                        "excludeTurns": True,
                    },
                }
            )
            response = exchange.response(ticket)
            if _persistent_thread_id(response, selection, workspace) != proof.thread_id:
                _readback_error()
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError(
            "native_codex_canary_resume_unconfirmed"
        ) from None
