from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import PurePosixPath
import socket
import ssl
import sys
from threading import Event
from time import monotonic_ns

import pytest

from the_hive import fleet_gemini_worker_stream as stream
from the_hive import fleet_worker_executor_files as executor_files
from the_hive.fleet_home_broker_protocol import (
    AgentStartGeminiSelection,
    WORKER_WORKSPACE_PATH,
)
from the_hive.fleet_native_codex_readback import NativeCodexReadbackError
from the_hive.fleet_runners import FleetRunnerError


def test_gemini_file_tools_use_an_executor_connector_child(monkeypatch, tmp_path):
    child_record = tmp_path / "connector-pid"
    script = """
import json
import os
from pathlib import Path
import sys

request = json.loads(sys.stdin.readline())
assert request["method"] == "initialize"
reply = {"id": request["id"], "result": {"environmentInfo": {"cwd": sys.argv[1]}}}
print(json.dumps(reply), flush=True)
assert json.loads(sys.stdin.readline())["method"] == "initialized"
assert sys.stdin.readline() == ""
Path(sys.argv[2]).write_text(str(os.getpid()))
"""
    workspace = PurePosixPath(WORKER_WORKSPACE_PATH)

    def command(mcs_pair):
        assert mcs_pair == "c109,c497"
        return sys.executable, "-I", "-B", "-c", script, workspace.as_uri(), str(child_record)

    monkeypatch.setattr(executor_files, "worker_executor_stdio_command", command)
    with executor_files.lease_worker_executor_files(
        "c109,c497", workspace, allow_writes=False, timeout_seconds=5,
    ) as files:
        assert files.declarations()[0]["name"] == "read_project_file"

    assert int(child_record.read_text()) != os.getpid()


@pytest.mark.parametrize("kind", ("valid", "wrong_peer", "wrong_marker"))
def test_gemini_ready_requires_marker_from_the_verified_process(kind):
    agent, broker = socket.socketpair()
    credentials = (os.getpid(), os.getuid(), os.getgid())
    deadline = monotonic_ns() + 5_000_000_000
    with agent, broker:
        broker.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        if kind == "wrong_marker":
            agent.sendall(b"invalid!!!")
        else:
            stream.signal_gemini_worker_ready(agent, credentials, deadline_ns=deadline)
        expected = (
            (credentials[0] + 1, *credentials[1:])
            if kind == "wrong_peer"
            else credentials
        )
        pidfd = os.pidfd_open(os.getpid())
        try:

            def confirm():
                stream.confirm_gemini_worker_ready(
                    broker,
                    expected,
                    agent_pidfd=pidfd,
                    deadline_ns=deadline,
                    cancelled=Event(),
                )

            if kind == "valid":
                confirm()
            else:
                with pytest.raises(NativeCodexReadbackError):
                    confirm()
        finally:
            os.close(pidfd)


@pytest.mark.parametrize("authorized", [True, False])
def test_gemini_stream_accepts_only_the_verified_peer(monkeypatch, authorized):
    calls = []
    executor_opened = Event()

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
        executor_opened.set()
        yield Files()

    def generate(payload, *, model, secret, opener, timeout_seconds):
        assert secret == "synthetic-test-key"
        assert model == "gemini-3.1-flash-lite"
        assert timeout_seconds == 5
        assert payload["systemInstruction"] == {"parts": [{"text": "Follow the Hive policy."}]}
        calls.append(payload)
        return {"candidates": [{"text": "a" * 70_000}]}

    monkeypatch.setattr(stream, "lease_worker_executor_files", files)
    monkeypatch.setattr(stream, "generate_gemini_worker_content", generate)
    agent, broker = socket.socketpair()
    local = (os.getpid(), os.getuid(), os.getgid())
    verified = local if authorized else (local[0] + 1, *local[1:])
    selection = AgentStartGeminiSelection(
        "test-account", "hmac-sha256:" + "a" * 64, "gemini-3.1-flash-lite", "low"
    )
    permitted = True
    authorizations = 0

    @contextmanager
    def authorize():
        nonlocal authorizations
        if not permitted:
            raise PermissionError("fixture revoked authorization")
        authorizations += 1
        yield

    def serve():
        with agent:
            stream.serve_gemini_worker_stream(
                agent,
                verified,
                selection,
                mcs_pair="c109,c497",
                tls_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
                allow_writes=False,
                instructions="Follow the Hive policy.",
            )

    with ThreadPoolExecutor(max_workers=1) as pool, broker:
        agent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        broker.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        worker = pool.submit(serve)
        with_pidfd = os.pidfd_open(os.getpid())
        try:
            client = stream.GeminiWorkerStreamClient(
                broker,
                local,
                selection,
                agent_pidfd=with_pidfd,
                deadline_ns=monotonic_ns() + 30_000_000_000,
                cancelled=Event(),
                authorize=authorize,
            )
            if not authorized:
                with pytest.raises(NativeCodexReadbackError):
                    client.declarations()
                with pytest.raises(NativeCodexReadbackError):
                    worker.result(timeout=5)
                assert calls == []
                assert not executor_opened.is_set()
                return
            assert client.declarations() == ({"name": "read_file"},)
            assert executor_opened.is_set()
            assert client.execute("read_file", {"path": "example"}) == {
                "content": "synthetic file",
            }
            payload = {"contents": [{"text": "a" * 70_000}], "tools": []}
            permitted = False
            with pytest.raises(PermissionError, match="revoked"):
                client.generate(payload, secret="synthetic-test-key", timeout_seconds=5)
            assert calls == [("read_file", {"path": "example"})]
            permitted = True
            with pytest.raises(FleetRunnerError, match="gemini_worker_request_invalid"):
                client.generate(
                    payload
                    | {
                        "generationConfig": {
                            "thinkingConfig": {"thinkingLevel": "high"}
                        }
                    },
                    secret="synthetic-test-key",
                    timeout_seconds=5,
                )
            assert calls == [("read_file", {"path": "example"})]
            previous = authorizations
            assert client.generate(
                payload, secret="synthetic-test-key", timeout_seconds=5
            ) == {
                "candidates": [{"text": "a" * 70_000}],
            }
            assert authorizations > previous + 1
            assert calls == [
                ("read_file", {"path": "example"}),
                payload
                | {
                    "generationConfig": {"thinkingConfig": {"thinkingLevel": "low"}},
                    "systemInstruction": {"parts": [{"text": "Follow the Hive policy."}]},
                },
            ]
            client.finish()
            worker.result(timeout=5)
        finally:
            os.close(with_pidfd)


@pytest.mark.parametrize("substitute", (False, True))
def test_gemini_reads_policy_only_from_its_attested_home(tmp_path, substitute):
    from the_hive.fleet_agent_launch_v2 import _read_staged_gemini_policy
    from the_hive.fleet_agent_launcher import _AgentStartLocalPins

    text = "Follow the Hive policy.\n"
    policy = tmp_path / "AGENTS.md"
    if substitute:
        original = tmp_path / "other"
        original.write_text(text, encoding="utf-8")
        original.chmod(0o600)
        policy.symlink_to(original)
    else:
        policy.write_text(text, encoding="utf-8")
        policy.chmod(0o600)
    home_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        pins = _AgentStartLocalPins(os.getuid(), os.getgid(), 0o755)
        if substitute:
            with pytest.raises(OSError):
                _read_staged_gemini_policy(home_fd, pins)
        else:
            assert _read_staged_gemini_policy(home_fd, pins) == text
    finally:
        os.close(home_fd)
