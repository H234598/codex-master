from concurrent.futures import ThreadPoolExecutor
import json
import os
import socket
from threading import Event
from time import monotonic_ns

import pytest

from the_hive.fleet_home_broker_protocol import AgentStartCodexSelection
from the_hive.fleet_native_codex_readback import (
    NativeCodexReadback,
    NativeCodexReadbackError,
    proof_readback,
)


_SELECTION = AgentStartCodexSelection("gpt-6-sol", "low")


@pytest.fixture
def kernel_credentials():
    credentials = os.getpid(), os.getuid(), os.getgid()
    if not all(credentials):
        pytest.skip(
            "the test process must use a non-root identity like the DynamicUser"
        )
    return credentials


def _record_prepare(peer, thread_response):
    observed = []
    with peer, peer.makefile("rb") as reader:
        peer.settimeout(3)
        first = json.loads(reader.readline())
        observed.append(first)
        peer.sendall(json.dumps({"id": first["id"], "result": {}}).encode() + b"\n")
        observed.extend(json.loads(reader.readline()) for _ in range(2))
        peer.sendall(b'{"jsonrpc":"2.0","method":"thread/started","params":{}}\n')
        response = thread_response(observed[-1]["id"])
        peer.sendall(response[:8])
        peer.sendall(response[8:])
    return observed


@pytest.mark.parametrize(
    ("model", "effort", "ephemeral", "matches"),
    (
        ("gpt-6-sol", "low", True, True),
        ("gpt-6-sol", "high", True, False),
        ("gpt-6.2-sol", "low", True, False),
        ("gpt-6-sol", "low", False, False),
    ),
)
def test_native_readback_requires_exact_selection_and_never_asks_for_a_turn(
    kernel_credentials, model, effort, ephemeral, matches
):
    def thread_response(request_id):
        return (
            json.dumps(
                {
                    "id": request_id,
                    "result": {
                        "model": model,
                        "reasoningEffort": effort,
                        "thread": {"ephemeral": ephemeral, "id": "test-internal"},
                    },
                }
            ).encode()
            + b"\n"
        )

    channel, peer = socket.socketpair()
    with channel, ThreadPoolExecutor(1) as pool:
        result = pool.submit(_record_prepare, peer, thread_response)
        kwargs = {"deadline_ns": monotonic_ns() + 2_000_000_000, "cancelled": Event()}
        if matches:
            assert proof_readback(
                channel, kernel_credentials, _SELECTION, "c1,c9", **kwargs
            ) == (NativeCodexReadback("gpt-6-sol", "low", True))
        else:
            with pytest.raises(
                NativeCodexReadbackError, match="native_codex_readback_unconfirmed"
            ):
                proof_readback(
                    channel, kernel_credentials, _SELECTION, "c1,c9", **kwargs
                )
        calls = result.result(3)
        assert [call["method"] for call in calls] == [
            "initialize",
            "initialized",
            "thread/start",
        ]
        assert calls[-1]["params"] == {
            "cwd": "/var/lib/private/the-hive-agent-c1,c9",
            "ephemeral": True,
        }
        assert len(calls[0]["id"]) == len(calls[-1]["id"]) == 32
        assert calls[0]["id"] != calls[-1]["id"]
        assert channel.fileno() >= 0
        assert channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 0


@pytest.mark.parametrize(
    "bad_frame",
    (
        b'{"id":2,"id":2,"result":{}}\n',
        b'{"id":true,"result":{}}\n',
        b'{"id":2,"result":{"payload":NaN}}\n',
        b"X" * (64 * 1024),
    ),
)
def test_native_readback_rejects_malformed_or_oversize_response(
    kernel_credentials, bad_frame
):
    channel, peer = socket.socketpair()
    with channel, ThreadPoolExecutor(1) as pool:
        future = pool.submit(_record_prepare, peer, lambda _: bad_frame)
        with pytest.raises(NativeCodexReadbackError):
            proof_readback(
                channel,
                kernel_credentials,
                _SELECTION,
                "c1,c9",
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
        future.result(3)


def test_native_readback_does_not_consume_a_presupplied_thread_reply(
    kernel_credentials,
):
    channel, peer = socket.socketpair()

    def presend_reply():
        with peer.makefile("rb") as reader:
            peer.settimeout(3)
            first = json.loads(reader.readline())
            reply = {
                "id": 2,
                "result": {
                    "model": "gpt-6-sol",
                    "reasoningEffort": "low",
                    "thread": {"ephemeral": True},
                },
            }
            peer.sendall(
                json.dumps({"id": first["id"], "result": {}}).encode()
                + b"\n"
                + json.dumps(reply).encode()
                + b"\n"
            )
            json.loads(reader.readline())
            return json.loads(reader.readline())["id"]

    with channel, peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(presend_reply)
        with pytest.raises(NativeCodexReadbackError):
            proof_readback(
                channel,
                kernel_credentials,
                _SELECTION,
                "c1,c9",
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
        assert len(future.result(3)) == 32


def test_native_readback_rejects_method_and_reply_fields_together(kernel_credentials):
    def ambiguous_reply(request_id):
        return (
            json.dumps(
                {
                    "id": request_id,
                    "method": "unknown",
                    "result": {
                        "model": "gpt-6-sol",
                        "reasoningEffort": "low",
                        "thread": {"ephemeral": True},
                    },
                }
            ).encode()
            + b"\n"
        )

    channel, peer = socket.socketpair()
    with channel, ThreadPoolExecutor(1) as pool:
        future = pool.submit(_record_prepare, peer, ambiguous_reply)
        with pytest.raises(NativeCodexReadbackError):
            proof_readback(
                channel,
                kernel_credentials,
                _SELECTION,
                "c1,c9",
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
        future.result(3)


def test_native_readback_rejects_messages_from_a_different_process(kernel_credentials):
    channel, peer = socket.socketpair()
    with channel, peer:
        child = os.fork()
        if child == 0:
            try:
                channel.close()
                peer.settimeout(2)
                with peer.makefile("rb") as reader:
                    first = json.loads(reader.readline())
                peer.sendall(
                    json.dumps({"id": first["id"], "result": {}}).encode() + b"\n"
                )
            finally:
                os._exit(0)
        try:
            with pytest.raises(NativeCodexReadbackError):
                proof_readback(
                    channel,
                    kernel_credentials,
                    _SELECTION,
                    "c1,c9",
                    deadline_ns=monotonic_ns() + 1_000_000_000,
                    cancelled=Event(),
                )
        finally:
            assert os.waitpid(child, 0) == (child, 0)
