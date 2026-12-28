"""Provider and project operations on a verified native Worker stream."""

from functools import partial
from pathlib import PurePosixPath
import socket
from ssl import SSLContext
from threading import Event

from .fleet_gemini_worker import open_gemini_worker_relay
from .fleet_home_broker_protocol import AgentStartGeminiSelection, WORKER_WORKSPACE_PATH
from .fleet_native_codex_readback import (
    NativeCodexReadbackError,
    _NativeReadbackExchange,
    _authorized_frame,
)
from .fleet_runners import (
    MAX_HEADLESS_TIMEOUT_SECONDS,
    MAX_PROVIDER_RESPONSE_BYTES,
    FleetRunnerError,
    generate_gemini_worker_content,
)
from .fleet_worker_executor_files import lease_worker_executor_files

GEMINI_WORKER_MAX_FRAME_BYTES = 2 * MAX_PROVIDER_RESPONSE_BYTES


def serve_gemini_worker_stream(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selection: AgentStartGeminiSelection,
    *,
    mcs_pair: str,
    tls_context: SSLContext,
    allow_writes: bool,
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
    with lease_worker_executor_files(
        mcs_pair,
        PurePosixPath(WORKER_WORKSPACE_PATH),
        allow_writes=allow_writes,
        timeout_seconds=30,
    ) as files:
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
                conversation.send({"jsonrpc": "2.0", "id": request_id, "result": {}})
                return
            if method == "worker/tools" and not params:
                result = {"declarations": files.declarations()}
            elif (
                method == "worker/tool"
                and set(params) == {"name", "arguments"}
                and type(params["name"]) is str
                and isinstance(params["arguments"], dict)
            ):
                result = files.execute(params["name"], params["arguments"])
            elif (
                method == "worker/generate"
                and set(params) == {"payload", "api_key", "timeout_seconds"}
                and isinstance(params["payload"], dict)
                and type(params["api_key"]) is str
                and type(params["timeout_seconds"]) in {int, float}
                and 0 < params["timeout_seconds"] <= MAX_HEADLESS_TIMEOUT_SECONDS
            ):
                try:
                    result = {
                        "response": generate_gemini_worker_content(
                            params["payload"],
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
