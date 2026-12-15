from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import socket
from threading import Thread
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from the_hive import native_mcp_observation as observation
from the_hive.mcp_runtime_surface import read_mcp_message, write_mcp_message
from the_hive.native_owner_witness import NativeLaunchRegistrar, pin_native_mcp_requester


def _request(**params):
    return {
        "jsonrpc": "2.0", "id": 1, "method": observation.NATIVE_OBSERVATION_METHOD,
        "params": params,
    }


def test_local_observation_reuses_one_connection_and_preserves_three_states(monkeypatch):
    with ExitStack() as held:
        client, protected = socket.socketpair()
        held.enter_context(client)
        held.enter_context(protected)
        stream = held.enter_context(protected.makefile("rwb"))
        opens = []

        @contextmanager
        def connect(*, timeout):
            opens.append(timeout)
            with client:
                yield client

        monkeypatch.setattr(observation, "open_root_mcp_stream", connect)
        registrar = Mock()
        registrar.observe_codex_home.side_effect = (False, True, None)
        registrar.observe_codex_pane.return_value = True
        outcome = []

        def read():
            return read_mcp_message(stream)

        def respond():
            outcome.append(observation.serve_observation_stream(
                read(), registrar=registrar, revalidate=lambda: None,
                read=read, write=lambda reply: write_mcp_message(stream, reply),
            ))

        worker = Thread(target=respond)
        worker.start()
        try:
            with observation.local_native_observation():
                observer = observation.current_local_native_observer()
                assert observer.observe_codex_home(10, Path("/fixture/other")) is False
                assert observer.observe_codex_home(10, Path("/fixture/home")) is True
                assert observer.observe_codex_home(20, Path("/fixture/home")) is None
                assert observer.observe_codex_pane(10, 11, Path("/fixture/home")) is True
            assert observation.current_local_native_observer() is None
        finally:
            client.close()
            worker.join(timeout=3)
        assert outcome == [0]
        assert len(opens) == 1
        assert 0 < opens[0] <= 5


@pytest.mark.parametrize("pinned", (True, False))
@pytest.mark.skipif(os.getuid() == 0, reason="protected ingress accepts a nonroot peer")
def test_private_observation_uses_original_peer_and_cannot_switch_to_tools(pinned):
    from the_hive import server

    with ExitStack() as held:
        client, protected = socket.socketpair()
        held.enter_context(client)
        held.enter_context(protected)
        peer = held.enter_context(pin_native_mcp_requester(protected, uid=os.getuid()))
        registrar = NativeLaunchRegistrar(peer.process, Mock())
        replies = Mock()
        with (
            patch.object(server, "read_message", side_effect=[
                _request(pid=1, home="/fixture/home", pane_pid=2),
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "agent_assign_write"}},
            ]),
            patch.object(server, "write_message", replies),
            patch.object(server, "master_tool_access_status", side_effect=AssertionError),
            patch.object(server, "ensure_state", side_effect=AssertionError),
            patch.object(NativeLaunchRegistrar, "observe_codex_pane", return_value=True) as pane,
        ):
            assert server.serve_mcp(
                native_registrar=registrar,
                native_requester=(peer, protected) if pinned else None,
            ) == 1
        if pinned:
            pane.assert_called_once_with(1, 2, Path("/fixture/home"))
            replies.assert_called_once_with({"jsonrpc": "2.0", "id": 1, "result": True})
        else:
            pane.assert_not_called()
            replies.assert_not_called()


@pytest.mark.parametrize("parameters", (
    {"pid": True, "home": "/fixture/home"},
    {"pid": 1, "home": "/fixture/../home"},
    {"pid": 1, "home": "/fixture/home", "pane_pid": "2"},
    {"pid": 1, "home": "/fixture/home", "action": "stop"},
))
def test_invalid_observation_never_reaches_registrar(parameters):
    registrar, read, write = Mock(), Mock(), Mock()
    assert observation.serve_observation_stream(
        _request(**parameters), registrar=registrar, revalidate=lambda: None,
        read=read, write=write,
    ) == 1
    assert not registrar.mock_calls
    read.assert_not_called()
    write.assert_not_called()


def test_unavailable_root_endpoint_stays_unknown_within_one_sample(monkeypatch):
    connect = Mock(side_effect=OSError("endpoint missing"))
    monkeypatch.setattr(observation, "open_root_mcp_stream", connect)
    with observation.local_native_observation():
        observer = observation.current_local_native_observer()
        connect.assert_not_called()
        assert observer.observe_codex_home(10, Path("/fixture/home")) is None
        assert observer.observe_codex_pane(10, 11, Path("/fixture/home")) is False
    connect.assert_called_once()


def test_observation_budget_is_shared_by_the_entire_sample(monkeypatch):
    elapsed = [0.0]
    monkeypatch.setattr(observation, "time", SimpleNamespace(monotonic=lambda: elapsed[0]))
    connect = Mock(side_effect=AssertionError("deadline must prevent any connection"))
    monkeypatch.setattr(observation, "open_root_mcp_stream", connect)
    with observation.local_native_observation(8):
        observer = observation.current_local_native_observer()
        elapsed[0] = 8.0
        assert observer.observe_codex_home(10, Path("/fixture/home")) is None
        assert observer.observe_codex_pane(10, 11, Path("/fixture/home")) is False
    connect.assert_not_called()


def test_fragmented_reply_cannot_outlast_the_sample_deadline(monkeypatch):
    elapsed = [0.0]
    monkeypatch.setattr(observation, "time", SimpleNamespace(monotonic=lambda: elapsed[0]))
    connection = Mock()
    chunks = iter(((7.5, b'{"jsonrpc":"2.0","id":1,'), (8.1, b'"result":true}\n')))

    def recv(_maximum):
        timestamp, data = next(chunks)
        elapsed[0] = timestamp
        return data

    connection.recv.side_effect = recv

    @contextmanager
    def connect(**_kwargs):
        yield connection

    monkeypatch.setattr(observation, "open_root_mcp_stream", connect)
    with observation.local_native_observation(8):
        observer = observation.current_local_native_observer()
        assert observer.observe_codex_home(10, Path("/fixture/home")) is None
        assert observer.observe_codex_home(10, Path("/fixture/home")) is None
    connection.sendall.assert_called_once()
    assert connection.settimeout.call_args_list[-1].args == (0.5,)
