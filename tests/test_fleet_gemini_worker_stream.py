from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import PurePosixPath
import socket
import ssl
from threading import Event
from time import monotonic_ns

import pytest

from the_hive import fleet_gemini_worker_stream as stream
from the_hive.fleet_home_broker_protocol import (
    AgentStartGeminiSelection,
    WORKER_WORKSPACE_PATH,
)
from the_hive.fleet_native_codex_readback import (
    NativeCodexReadbackError,
    _NativeReadbackExchange,
)


@pytest.mark.parametrize("authorized", [True, False])
def test_gemini_stream_accepts_only_the_verified_peer(monkeypatch, authorized):
    calls = []

    class Files:
        def declarations(self):
            return [{"name": "read_file"}]

        def execute(self, name, arguments):
            calls.append((name, arguments))
            return {"content": "synthetic file"}

    @contextmanager
    def files(mcs_pair, workspace, *, allow_writes, timeout_seconds):
        assert workspace == PurePosixPath(WORKER_WORKSPACE_PATH)
        assert (mcs_pair, allow_writes, timeout_seconds) == ("c109,c497", False, 30)
        yield Files()

    def generate(payload, *, model, secret, opener, timeout_seconds):
        assert secret == "synthetic-test-key"
        assert model == "gemini-3.1-flash-lite"
        assert timeout_seconds == 5
        calls.append(payload)
        return {"candidates": [{"text": "a" * 70_000}]}

    monkeypatch.setattr(stream, "lease_worker_executor_files", files)
    monkeypatch.setattr(stream, "generate_gemini_worker_content", generate)
    agent, broker = socket.socketpair()
    local = (os.getpid(), os.getuid(), os.getgid())
    verified = local if authorized else (local[0] + 1, *local[1:])
    selection = AgentStartGeminiSelection(
        "test-account", "a" * 64, "gemini-3.1-flash-lite", "low"
    )
    with ThreadPoolExecutor(max_workers=1) as pool, agent, broker:
        for endpoint in (agent, broker):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        worker = pool.submit(
            stream.serve_gemini_worker_stream,
            agent,
            verified,
            selection,
            mcs_pair="c109,c497",
            tls_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            allow_writes=False,
        )
        exchange = _NativeReadbackExchange(
            broker,
            local,
            monotonic_ns() + 5_000_000_000,
            Event(),
            max_frame_bytes=stream.GEMINI_WORKER_MAX_FRAME_BYTES,
        )

        def request(method, params):
            exchange.send(
                {"jsonrpc": "2.0", "id": method, "method": method, "params": params}
            )

        request("worker/tools", {})
        if not authorized:
            with pytest.raises(NativeCodexReadbackError):
                worker.result(timeout=5)
            assert calls == []
            return
        assert exchange.response("worker/tools") == {
            "declarations": [{"name": "read_file"}]
        }
        request("worker/tool", {"name": "read_file", "arguments": {"path": "example"}})
        assert exchange.response("worker/tool") == {"content": "synthetic file"}
        request(
            "worker/generate",
            {
                "payload": {"contents": []},
                "api_key": "synthetic-test-key",
                "timeout_seconds": 5,
            },
        )
        assert exchange.response("worker/generate") == {
            "response": {"candidates": [{"text": "a" * 70_000}]}
        }
        assert calls == [("read_file", {"path": "example"}), {"contents": []}]
        request("worker/finish", {})
        assert exchange.response("worker/finish") == {}
        worker.result(timeout=5)
