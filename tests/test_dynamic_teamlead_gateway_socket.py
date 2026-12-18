from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import os
import socket
from time import monotonic_ns
from types import SimpleNamespace
from uuid import uuid4

import pytest

from the_hive import dynamic_teamlead_gateway_mcp as mcp
from the_hive import dynamic_teamlead_gateway_service as gateway_service
from the_hive import dynamic_teamlead_gateway_socket as gateway_socket
from the_hive import queen_start_authorization as queen
from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketError,
    GatewaySocketPeer,
    lease_gateway_socket_start_control,
    serve_gateway_socket_start_once,
)
from the_hive.dynamic_teamlead_root_ipc import SystemBusDynamicTeamleadStartControl
from the_hive.fleet_agent_launch_service_v2 import pidfs_identity


@pytest.fixture
def kernel_peer():
    if not os.getuid() or not os.getgid():
        pytest.skip("Gateway fixture uses an unprivileged peer")
    pid = os.getpid()
    pidfd = os.pidfd_open(pid)
    try:
        return GatewaySocketPeer(pid, os.getuid(), os.getgid(), *pidfs_identity(pidfd))
    finally:
        os.close(pidfd)


@pytest.fixture
def gateway_pair():
    client, gateway = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with client, gateway:
        for endpoint in (client, gateway):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        yield client, gateway


def test_gateway_relays_one_fixed_start_through_existing_control(
    kernel_peer, gateway_pair
):
    client, gateway = gateway_pair
    deadline = monotonic_ns() + 2_000_000_000
    calls = []

    class RootExchange:
        def call_start_dynamic_teamlead(self):
            calls.append("one argument-free start")
            return 2, "started", "none"

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(
            serve_gateway_socket_start_once,
            gateway,
            kernel_peer,
            SystemBusDynamicTeamleadStartControl(RootExchange()),
            deadline_ns=deadline,
        )
        with lease_gateway_socket_start_control(
            client, kernel_peer, deadline_ns=deadline
        ) as control:
            assert control.start_dynamic_teamlead() == {
                "schema_version": 2,
                "status": "started",
                "reason_code": "none",
            }
            assert control.start_dynamic_teamlead()["status"] == "unavailable"
        future.result(2)
    assert calls == ["one argument-free start"]


def test_gateway_prepares_only_during_its_one_start(kernel_peer, gateway_pair):
    client, gateway = gateway_pair
    deadline = monotonic_ns() + 120_000_000_000
    calls = []

    class RootExchange:
        def call_start_dynamic_teamlead(self):
            calls.append("start")
            return 2, "started", "none"

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(
            serve_gateway_socket_start_once,
            gateway,
            kernel_peer,
            SystemBusDynamicTeamleadStartControl(RootExchange()),
            deadline_ns=deadline,
        )
        with lease_gateway_socket_start_control(
            client,
            kernel_peer,
            deadline_ns=deadline,
            prepare=lambda preparation_deadline: calls.append(preparation_deadline),
        ) as control:
            assert calls == []
            assert control.start_dynamic_teamlead()["status"] == "started"
            assert control.start_dynamic_teamlead()["status"] == "unavailable"
        future.result(2)
    assert calls == [deadline - 60_000_000_000, "start"]


def test_gateway_sends_nothing_when_preparation_fails(kernel_peer, gateway_pair):
    client, gateway = gateway_pair
    deadline = monotonic_ns() + 120_000_000_000
    attempts = []

    def prepare(_deadline_ns):
        attempts.append(True)
        raise GatewaySocketError("start_usage_unavailable")

    with lease_gateway_socket_start_control(
        client, kernel_peer, deadline_ns=deadline, prepare=prepare
    ) as control:
        assert control.start_dynamic_teamlead()["status"] == "unavailable"
        assert control.start_dynamic_teamlead()["status"] == "unavailable"
    assert attempts == [True]
    with pytest.raises(BlockingIOError):
        gateway.recv(2, socket.MSG_DONTWAIT)


@pytest.mark.parametrize("remaining_seconds", [30, 120])
def test_gateway_reserves_time_for_root_even_when_preparation_overruns(
    kernel_peer, gateway_pair, monkeypatch, remaining_seconds
):
    client, gateway = gateway_pair
    now = monotonic_ns()
    deadline = now + remaining_seconds * 10**9
    attempted = []
    monkeypatch.setattr(gateway_socket, "monotonic_ns", lambda: now)

    def prepare(prepare_deadline):
        nonlocal now
        attempted.append(prepare_deadline)
        now = prepare_deadline

    with lease_gateway_socket_start_control(
        client, kernel_peer, deadline_ns=deadline, prepare=prepare
    ) as control:
        assert control.start_dynamic_teamlead() == {
            "schema_version": 2,
            "status": "unavailable",
            "reason_code": "dynamic_teamlead_root_control_invalid",
        }
        assert control.start_dynamic_teamlead()["status"] == "unavailable"
    assert attempted == ([deadline - 60_000_000_000] if remaining_seconds == 120 else [])
    with pytest.raises(BlockingIOError):
        gateway.recv(2, socket.MSG_DONTWAIT)


@pytest.mark.parametrize("acknowledgement", (b"\x02\x03", b"\x02\x00", None))
def test_gateway_stays_available_until_the_bound_client_acknowledges(
    kernel_peer, gateway_pair, acknowledgement
):
    client, gateway = gateway_pair
    deadline = monotonic_ns() + 2_000_000_000
    calls = []

    class RootExchange:
        def call_start_dynamic_teamlead(self):
            calls.append(True)
            return 2, "started", "none"

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(
            serve_gateway_socket_start_once,
            gateway,
            kernel_peer,
            SystemBusDynamicTeamleadStartControl(RootExchange()),
            deadline_ns=deadline,
        )
        client.settimeout(1)
        client.sendall(b"\x02\x00")
        assert client.recv(2) == b"\x02\x01"
        assert not future.done()
        if acknowledgement is None:
            client.close()
        else:
            client.sendall(acknowledgement)
        if acknowledgement == b"\x02\x03":
            future.result(2)
        else:
            with pytest.raises(GatewaySocketError, match="gateway_socket_unavailable"):
                future.result(2)
    assert calls == [True]


@pytest.mark.parametrize("drift", ("uid", "pidfs", "frame"))
def test_gateway_refuses_unbound_peer_or_arbitrary_frame(
    kernel_peer, gateway_pair, drift
):
    client, gateway = gateway_pair
    deadline = monotonic_ns() + 2_000_000_000

    class NoRootExchange:
        def call_start_dynamic_teamlead(self):
            pytest.fail("unqualified Gateway frame reached Control2")

    peer = kernel_peer
    if drift == "uid":
        peer = replace(peer, uid=peer.uid + 1)
    elif drift == "pidfs":
        peer = replace(peer, pidfs_inode=peer.pidfs_inode + 1)
    client.sendall(b"\x02\x00request argument" if drift == "frame" else b"\x02\x00")
    with pytest.raises(GatewaySocketError, match="gateway_socket_unavailable"):
        serve_gateway_socket_start_once(
            gateway,
            peer,
            SystemBusDynamicTeamleadStartControl(NoRootExchange()),
            deadline_ns=deadline,
        )


def test_local_mcp_binding_checks_the_current_boot_and_pidfs(kernel_peer):
    boot = mcp._BOOT_ID_PATH.read_text(encoding="ascii").strip()
    binding = mcp.GatewayMCPBinding(
        boot, kernel_peer, kernel_peer, monotonic_ns() + 2_000_000_000
    )
    raw = mcp.encode_gateway_mcp_binding(binding)
    assert mcp._decode_gateway_mcp_binding(raw) == binding
    mcp._require_current_mcp(binding)
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp._require_current_mcp(
            replace(
                binding,
                mcp=replace(kernel_peer, pidfs_inode=kernel_peer.pidfs_inode + 1),
            )
        )
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp._decode_gateway_mcp_binding(raw + b"\n")


def test_local_mcp_binding_round_trips_the_root_owned_probe_request(kernel_peer):
    boot = mcp._BOOT_ID_PATH.read_text(encoding="ascii").strip()
    binding = mcp.GatewayMCPBinding(
        boot, kernel_peer, kernel_peer, monotonic_ns() + 2_000_000_000,
        probe_request_id="b" * 32,
    )
    raw = mcp.encode_gateway_mcp_binding(binding)
    assert mcp._decode_gateway_mcp_binding(raw) == binding
    assert b'"schema_version":2' in raw
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp._decode_gateway_mcp_binding(raw.replace(b'"schema_version":2', b'"schema_version":1'))
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp.encode_gateway_mcp_binding(replace(binding, probe_request_id="0" * 32))


def test_local_mcp_binding_round_trips_the_selected_sol_model(kernel_peer):
    binding = mcp.GatewayMCPBinding(
        mcp._BOOT_ID_PATH.read_text(encoding="ascii").strip(),
        kernel_peer,
        kernel_peer,
        monotonic_ns() + 2_000_000_000,
        probe_request_id="b" * 32,
        probe_model_id="gpt-6.2-sol",
        probe_backend_account_sha256="e" * 64,
    )
    raw = mcp.encode_gateway_mcp_binding(binding)
    assert b'"schema_version":3' in raw
    assert mcp._decode_gateway_mcp_binding(raw) == binding
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp.encode_gateway_mcp_binding(replace(binding, probe_request_id=None))
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp.encode_gateway_mcp_binding(replace(binding, probe_backend_account_sha256=None))
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp._decode_gateway_mcp_binding(raw.replace(b"gpt-6.2-sol", b"gpt-6-luna"))


def test_regular_mcp_binding_is_current_and_cannot_request_a_local_probe(kernel_peer):
    binding = mcp.RegularGatewayMCPBinding(
        mcp._BOOT_ID_PATH.read_text(encoding="ascii").strip(),
        kernel_peer, monotonic_ns() + 2_000_000_000,
    )
    raw = mcp.encode_gateway_mcp_binding(binding)
    mcp._require_current_mcp(mcp._decode_gateway_mcp_binding(raw))
    assert mcp._decode_gateway_mcp_binding(raw) == binding
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp._decode_gateway_mcp_binding(
            raw.replace(b'"schema_version":4', b'"probe_request_id":"abc","schema_version":4')
        )
    with pytest.raises(GatewaySocketError, match="gateway_client_binding_invalid"):
        mcp._require_current_mcp(replace(binding, deadline_ns=1))


@pytest.mark.parametrize("authorized, challenge_mode, include_thread_id", [
    (authorized, challenge_mode, include_thread_id)
    for authorized, challenge_mode in [(True, None), (False, None), (True, "ready"), (True, "failed"), (True, "verify")]
    for include_thread_id in (False, True)
] + [(True, "delivery", False)])
def test_installed_regular_mcp_sends_only_a_current_supervisor_witness(
    kernel_peer, monkeypatch, authorized, challenge_mode, include_thread_id,
):
    calls = []
    binding = mcp.RegularGatewayMCPBinding(
        mcp._BOOT_ID_PATH.read_text(encoding="ascii").strip(),
        kernel_peer, monotonic_ns() + 150_000_000_000,
    )
    authorization = queen.QueenStartAuthorization(
        "a" * 32, "queen", "repository", kernel_peer, monotonic_ns(),
    )
    delivery = queen.QueenWorkerDelivery("c" * 32, "tl-" + "d" * 32) if challenge_mode == "delivery" else None
    thread_id = "019de489-f2de-7e78-9aef-9753d389f710"

    @contextmanager
    def lease_witness():
        calls.append("observe Queen")
        if not authorized:
            yield None
            return
        fd = os.memfd_create("test-queen-start")
        try:
            os.write(fd, b"supervisor witness")
            yield authorization, fd
        finally:
            os.close(fd)

    def check_witness(fd, peer):
        assert peer == kernel_peer
        assert os.pread(fd, 100, 0) == b"supervisor witness"
        return authorization

    def request_root(bus, proof, *, deadline_ns, on_challenge):
        assert bus is bus_marker
        assert proof == replace(authorization, include_thread_id=include_thread_id, worker_delivery=delivery)
        assert deadline_ns == binding.deadline_ns
        calls.append("request Root")
        if delivery is not None:
            assert on_challenge is None
        elif challenge_mode is not None and not on_challenge(mcp.RegularModelChallenge(
            proof.request_id, "gpt-6.2-sol", "a" * 64, verify_only=challenge_mode == "verify",
        )):
            return {"schema_version": 2, "status": "unavailable"}
        if include_thread_id:
            return {
                "schema_version": 3, "status": "started", "reason_code": "none", "thread_id": thread_id,
            }
        return {"schema_version": 2, "status": "started", "reason_code": "none"}

    def prepare_model(request_id, deadline_ns, *, model_id, backend_account_sha256, verify_only):
        assert challenge_mode is not None
        assert (request_id, model_id, backend_account_sha256) == (authorization.request_id, "gpt-6.2-sol", "a" * 64)
        assert verify_only is (challenge_mode == "verify")
        assert monotonic_ns() < deadline_ns < binding.deadline_ns
        calls.append("prepare model evidence")
        if challenge_mode == "failed":
            raise GatewaySocketError("fixture denied")

    def connect(_runtime, endpoint, _deadline):
        endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        endpoint.connect(path)

    def serve():
        accepted, _ = listener.accept()
        with accepted:
            if authorized:
                gateway_service._serve_regular_start(
                    accepted, bus_marker, deadline_ns=binding.deadline_ns,
                )
            else:
                accepted.settimeout(2)
                assert accepted.recv(32) == b""

    bus_marker = object()
    monkeypatch.setattr(mcp, "_open_root_dir", lambda *_: 1)
    monkeypatch.setattr(mcp, "_read_client_binding", lambda _: binding)
    monkeypatch.setattr(mcp, "_connect_gateway", connect)
    monkeypatch.setattr(
        mcp, "current_native_owner",
        lambda: SimpleNamespace(
            registrar=SimpleNamespace(lease_queen_start_authorization=lease_witness),
        ),
    )
    monkeypatch.setattr(
        mcp, "prepare_start_model_evidence",
        prepare_model,
    )
    monkeypatch.setattr(queen, "read_queen_start_authorization", check_witness)
    monkeypatch.setattr(gateway_service, "request_regular_teamlead_start", request_root)

    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
        ThreadPoolExecutor(1) as pool,
    ):
        path = f"\0hive-gateway-{uuid4().hex}"
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.settimeout(2)
        listener.bind(path)
        listener.listen(1)
        future = pool.submit(serve)
        with mcp.lease_installed_gateway_start_control(include_thread_id=include_thread_id, worker_delivery=delivery) as control:
            assert calls == []
            result = control.start_dynamic_teamlead()
            assert result["status"] == (
                "started" if authorized and challenge_mode != "failed" else "unavailable"
            )
            assert result.get("thread_id") == (
                thread_id if include_thread_id and result["status"] == "started" else None
            )
            assert control.start_dynamic_teamlead()["status"] == "unavailable"
        future.result(5)

    expected = ["observe Queen", "request Root"] if authorized else ["observe Queen"]
    if challenge_mode is not None and delivery is None:
        expected.append("prepare model evidence")
    assert calls == expected
