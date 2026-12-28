"""Provider and project operations on a verified native Worker stream."""

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, ExitStack
from functools import partial
from pathlib import PurePosixPath
from secrets import token_hex
import socket
from ssl import SSLContext
from threading import Event
from time import monotonic_ns

from .fleet_gemini_worker import open_gemini_worker_relay
from .fleet_home_broker_protocol import AgentStartGeminiSelection, WORKER_WORKSPACE_PATH
from .fleet_native_codex_readback import (
    NativeCodexReadbackError,
    _NativeReadbackExchange,
    _authorized_frame,
)
from .fleet_runners import (
    MAX_PROVIDER_RESPONSE_BYTES,
    FleetRunnerError,
    generate_gemini_worker_content,
)
from .fleet_worker_executor_files import lease_worker_executor_files

GEMINI_WORKER_MAX_FRAME_BYTES = 2 * MAX_PROVIDER_RESPONSE_BYTES
_MAX_PROVIDER_CALL_SECONDS = 120
_READY = b"THGEMINI\x01"
_PROVIDER_ERROR_CODES = frozenset(
    {
        "account_limited",
        "auth_invalid",
        "gemini_worker_request_invalid",
        "gemini_worker_request_too_large",
        "gemini_worker_transport_unavailable",
        "provider_response_invalid",
        "provider_response_too_large",
        "provider_unavailable",
        "secret_invalid",
    }
)


def signal_gemini_worker_ready(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    *,
    deadline_ns: int,
) -> None:
    """Signal readiness after the launcher has installed its network restriction."""
    _NativeReadbackExchange(channel, credentials, deadline_ns, Event()).send_bytes(
        _READY
    )


def confirm_gemini_worker_ready(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    *,
    agent_pidfd: int,
    deadline_ns: int,
    cancelled: Event,
) -> None:
    """Require the ready marker from the same process that claimed the Worker."""
    exchange = _NativeReadbackExchange(
        channel, credentials, deadline_ns, cancelled, agent_pidfd
    )
    observed = bytearray()
    while len(observed) < len(_READY):
        observed.extend(exchange.receive(len(_READY) - len(observed)))
    if observed != _READY:
        raise NativeCodexReadbackError("native_gemini_worker_not_ready")


class GeminiWorkerStreamClient:
    """Send only scoped requests over the already authenticated Root handoff."""

    def __init__(
        self,
        channel: socket.socket,
        credentials: tuple[int, int, int],
        selection: AgentStartGeminiSelection,
        *,
        agent_pidfd: int,
        deadline_ns: int,
        cancelled: Event,
        authorize: Callable[[], AbstractContextManager[None]],
    ) -> None:
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self._selection = selection
        self._deadline_ns = deadline_ns
        self._authorize = authorize
        self._exchange = _NativeReadbackExchange(
            channel,
            credentials,
            deadline_ns,
            cancelled,
            agent_pidfd,
            max_frame_bytes=GEMINI_WORKER_MAX_FRAME_BYTES,
        )

    @property
    def selection(self) -> AgentStartGeminiSelection:
        return self._selection

    def _send(self, method: str, params: dict[str, object]) -> str:
        request_id = token_hex(16)
        frame = _authorized_frame(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
            max_frame_bytes=GEMINI_WORKER_MAX_FRAME_BYTES,
        )
        self._exchange.send_bytes(frame, authorize=self._authorize)
        return request_id

    def _request(self, method: str, params: dict[str, object]) -> dict[str, object]:
        request_id = self._send(method, params)
        reply = self._exchange.message()
        result = reply.get("result")
        if (
            set(reply) != {"jsonrpc", "id", "result"}
            or reply["id"] != request_id
            or type(result) is not dict
        ):
            raise NativeCodexReadbackError("native_gemini_worker_response_invalid")
        return result

    def declarations(self) -> tuple[dict[str, object], ...]:
        result = self._request("worker/tools", {})
        declarations = result.get("declarations")
        if (
            set(result) != {"declarations"}
            or type(declarations) is not list
            or any(type(entry) is not dict for entry in declarations)
        ):
            raise NativeCodexReadbackError("native_gemini_worker_response_invalid")
        return tuple(declarations)

    def execute(self, name: str, arguments: Mapping[str, object]) -> dict[str, object]:
        return self._request(
            "worker/tool", {"name": name, "arguments": dict(arguments)}
        )

    def generate(
        self,
        payload: dict[str, object],
        *,
        secret: str,
        timeout_seconds: float,
    ) -> dict[str, object]:
        if type(timeout_seconds) not in {int, float} or not 0 < timeout_seconds:
            raise FleetRunnerError("gemini_worker_transport_unavailable")
        timeout = min(
            timeout_seconds,
            _MAX_PROVIDER_CALL_SECONDS,
            (self._deadline_ns - monotonic_ns()) / 1e9,
        )
        if timeout <= 0:
            raise NativeCodexReadbackError("native_gemini_worker_deadline")
        result = self._request(
            "worker/generate",
            {"payload": payload, "api_key": secret, "timeout_seconds": timeout},
        )
        response = result.get("response")
        if set(result) == {"response"} and type(response) is dict:
            return response
        error = result.get("provider_error")
        if (
            set(result) == {"provider_error"}
            and type(error) is str
            and error in _PROVIDER_ERROR_CODES
        ):
            raise FleetRunnerError(error)
        raise NativeCodexReadbackError("native_gemini_worker_response_invalid")

    def finish(self) -> None:
        """Request clean shutdown. The unit owner confirms the actual exit."""
        self._send("worker/finish", {})


def serve_gemini_worker_stream(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selection: AgentStartGeminiSelection,
    *,
    mcs_pair: str,
    tls_context: SSLContext,
    allow_writes: bool,
    instructions: str,
) -> None:
    """Run only the operations requested on the launcher's verified Root stream."""

    channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    conversation = _NativeReadbackExchange(
        channel,
        credentials,
        None,
        Event(),
        max_frame_bytes=GEMINI_WORKER_MAX_FRAME_BYTES,
    )
    opener = partial(open_gemini_worker_relay, tls_context=tls_context)
    with ExitStack() as resources:
        files = None
        while True:
            request = conversation.message()
            request_id = request.get("id")
            method = request.get("method")
            params = request.get("params")
            if (
                set(request) != {"jsonrpc", "id", "method", "params"}
                or type(request_id) is not str
                or not 1 <= len(request_id) <= 64
                or not isinstance(params, dict)
            ):
                raise NativeCodexReadbackError("native_gemini_worker_request_invalid")
            if method == "worker/finish" and not params:
                return
            if method == "worker/tools" and not params:
                # The project owner binds the executor after the native launch handoff.
                if files is None:
                    files = resources.enter_context(
                        lease_worker_executor_files(
                            mcs_pair,
                            PurePosixPath(WORKER_WORKSPACE_PATH),
                            allow_writes=allow_writes,
                            timeout_seconds=30,
                        )
                    )
                result = {"declarations": files.declarations()}
            elif (
                method == "worker/tool"
                and files is not None
                and set(params) == {"name", "arguments"}
                and type(params["name"]) is str
                and isinstance(params["arguments"], dict)
            ):
                result = files.execute(params["name"], params["arguments"])
            elif (
                method == "worker/generate"
                and files is not None
                and set(params) == {"payload", "api_key", "timeout_seconds"}
                and isinstance(params["payload"], dict)
                and type(params["api_key"]) is str
                and type(params["timeout_seconds"]) in {int, float}
                and 0 < params["timeout_seconds"] <= _MAX_PROVIDER_CALL_SECONDS
            ):
                try:
                    payload = params["payload"]
                    if set(payload) != {"contents", "tools"}:
                        raise FleetRunnerError("gemini_worker_request_invalid")
                    payload = {
                        **payload,
                        "systemInstruction": {"parts": [{"text": instructions}]},
                        "generationConfig": {
                            "thinkingConfig": {"thinkingLevel": selection.reasoning},
                        },
                    }
                    result = {
                        "response": generate_gemini_worker_content(
                            payload,
                            model=selection.model,
                            secret=params["api_key"],
                            opener=opener,
                            timeout_seconds=params["timeout_seconds"],
                        )
                    }
                except FleetRunnerError as error:
                    result = {"provider_error": error.code}
                finally:
                    del params["api_key"]
            else:
                raise NativeCodexReadbackError("native_gemini_worker_request_invalid")
            conversation.send_bytes(
                _authorized_frame(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": result,
                    },
                    max_frame_bytes=GEMINI_WORKER_MAX_FRAME_BYTES,
                )
            )
