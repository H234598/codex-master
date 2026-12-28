from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from the_hive import fleet_openai_canary_relay_service as relay


@pytest.fixture
def binding():
    return relay.OpenAICanaryRelayBinding(
        activation_id="a" * 32,
        boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().rstrip("\n"),
        release_manifest_sha256="b" * 64,
        agent_namespace_cookie=17,
        deadline_ns=monotonic_ns() + 10_000_000_000,
    )


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("agent", "v2"),
        ("profile", "GPT1_API"),
        ("schema_version", True),
        ("upstream", "api.openai.com"),
        ("agent_namespace_cookie", True),
        ("agent_namespace_cookie", 2**64),
        ("deadline_ns", 2**63),
        ("activation_id", "bad"),
    ),
)
def test_credential_contract_rejects_noncanonical_scope(binding, field, value):
    raw = relay.encode_openai_canary_relay_binding(binding)
    assert relay._decode_binding(raw, binding.release_manifest_sha256) == binding
    document = json.loads(raw)
    document[field] = value
    altered = (
        json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode()
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_invalid"):
        relay._decode_binding(altered, binding.release_manifest_sha256)


@pytest.mark.parametrize("field", ("boot_id", "release_manifest_sha256", "deadline_ns"))
def test_credential_must_match_live_boot_release_and_deadline(binding, field):
    value = {
        "boot_id": "00000000-0000-0000-0000-000000000000",
        "release_manifest_sha256": "c" * 64,
        "deadline_ns": 1,
    }[field]
    raw = relay.encode_openai_canary_relay_binding(replace(binding, **{field: value}))
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_out_of_scope"):
        relay._decode_binding(raw, binding.release_manifest_sha256)


@pytest.mark.parametrize("role", ("worker", "teamlead"))
def test_managed_credential_only_authorizes_the_bound_slot(binding, role):
    scope = (
        {"worker_principal_id": "dw-" + "7" * 32, "worker_mcs_pair": "c1,c9"}
        if role == "worker"
        else {"teamlead_slot": relay.ManagedTeamleadSlot("tl-" + "8" * 32, "BW_Work", "c1,c9")}
    )
    managed = replace(binding, managed=True, **scope)
    raw = relay.encode_openai_canary_relay_binding(managed)
    assert relay._decode_binding(
        raw, binding.release_manifest_sha256, worker_mcs_pair="c1,c9",
    ) == managed
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_out_of_scope"):
        relay._decode_binding(raw, binding.release_manifest_sha256, worker_mcs_pair="c1,c10")
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_out_of_scope"):
        relay._decode_binding(raw, binding.release_manifest_sha256)
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_out_of_scope"):
        relay._decode_binding(
            relay.encode_openai_canary_relay_binding(binding), binding.release_manifest_sha256,
            worker_mcs_pair="c1,c9",
        )


@pytest.mark.parametrize("managed", [False, True])
def test_readiness_passes_to_verified_socket_and_stop_cancels(binding, monkeypatch, managed):
    binding = replace(binding, managed=managed)
    events = []

    def serve(
        *, expected_agent_namespace_cookie, deadline_ns, cancelled, ready, stopping, upstream
    ):
        assert expected_agent_namespace_cookie == binding.agent_namespace_cookie
        assert deadline_ns == (None if managed else binding.deadline_ns)
        assert upstream is relay.RelayUpstream.OPENAI
        assert not cancelled.is_set()
        assert not stopping()
        assert events == ["restricted"]
        events.append("validated")
        ready()
        # A signal can interrupt the real owner under the Event's lock.
        with cancelled._cond:
            signal.raise_signal(signal.SIGTERM)
            assert not cancelled.is_set()
        assert stopping()
        cancelled.set()
        assert cancelled.is_set()

    monkeypatch.setattr(relay, "serve_activated_openai_canary_attempt", serve)
    monkeypatch.setattr(relay, "_notify_ready", lambda: events.append("ready"))
    monkeypatch.setattr(
        relay, "restrict_relay_to_tls_port", lambda: events.append("restricted")
    )
    monkeypatch.setattr(
        relay,
        "_read_systemd_binding",
        lambda: relay.encode_openai_canary_relay_binding(binding),
    )
    previous = signal.getsignal(signal.SIGTERM)
    assert relay.main(binding.release_manifest_sha256) == 0
    assert events == ["restricted", "validated", "ready"]
    assert signal.getsignal(signal.SIGTERM) is previous


def test_gemini_scope_requires_a_worker_and_preserves_its_deadline(
    binding, monkeypatch
):
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_invalid"):
        relay.encode_openai_canary_relay_binding(
            replace(binding, upstream=relay.RelayUpstream.GEMINI)
        )
    binding = replace(
        binding,
        managed=True,
        worker_principal_id="dw-" + "7" * 32,
        worker_mcs_pair="c1,c9",
        upstream=relay.RelayUpstream.GEMINI,
    )
    raw = relay.encode_openai_canary_relay_binding(binding)
    observed = {}
    monkeypatch.setattr(relay, "restrict_relay_to_tls_port", lambda: None)
    monkeypatch.setattr(relay, "_read_systemd_binding", lambda **_kwargs: raw)
    monkeypatch.setattr(
        relay,
        "serve_activated_openai_canary_attempt",
        lambda **kwargs: observed.update(kwargs),
    )

    assert relay.main(binding.release_manifest_sha256, worker_mcs_pair="c1,c9") == 0
    assert observed["upstream"] is relay.RelayUpstream.GEMINI
    assert observed["deadline_ns"] == binding.deadline_ns
    with pytest.raises(relay.CanaryProxyError, match="relay_binding_out_of_scope"):
        relay._decode_binding(
            raw, binding.release_manifest_sha256, worker_mcs_pair="c1,c10"
        )


def test_codex_start_rejects_gemini_relay_credential(binding):
    from the_hive.fleet_root_system_bus import (
        RootSystemBusError,
        _RootAgentStartAttempt,
    )

    start = object.__new__(_RootAgentStartAttempt)
    start._deadline_ns = binding.deadline_ns
    with pytest.raises(RootSystemBusError, match="root_agent_openai_scope_invalid"):
        start._require_stdio_openai_relay(
            None,
            SimpleNamespace(worker_relay_deadline_ns=None),
            replace(binding, upstream=relay.RelayUpstream.GEMINI),
        )


def test_unqualified_credential_never_claims_socket(monkeypatch, capsys):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", "/etc")

    def unexpected(**_kwargs):
        pytest.fail("relay attempted socket activation without the systemd credential")

    monkeypatch.setattr(relay, "serve_activated_openai_canary_attempt", unexpected)
    assert relay.main("b" * 64) == 78
    assert capsys.readouterr().err == "the-hive v1 OpenAI relay unavailable\n"


def test_missing_kernel_scope_never_claims_activated_socket(binding, monkeypatch):
    def unavailable():
        raise relay.CanaryProxyError("relay_kernel_port_scope_unavailable")

    def unexpected(**_kwargs):
        pytest.fail("relay attempted socket activation without kernel port scope")

    monkeypatch.setattr(relay, "restrict_relay_to_tls_port", unavailable)
    monkeypatch.setattr(relay, "serve_activated_openai_canary_attempt", unexpected)
    monkeypatch.setattr(
        relay,
        "_read_systemd_binding",
        lambda: relay.encode_openai_canary_relay_binding(binding),
    )
    assert relay.main(binding.release_manifest_sha256) == 78


@pytest.mark.parametrize("mode", ["relay", "agent"])
def test_real_kernel_scope_denies_other_tcp_and_udp_ports_in_child(mode):
    script = """
import errno, socket, sys, threading
sys.path.insert(0, sys.argv[1])
from the_hive.fleet_openai_canary_relay_service import (
    CanaryProxyError, _restrict_tcp_connect_only, restrict_relay_to_tls_port,
)
mode, other_port, allowed_port = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
try:
    if mode == "relay":
        restrict_relay_to_tls_port()
    else:
        _restrict_tcp_connect_only(allowed_port)
except CanaryProxyError:
    raise SystemExit(77)

def check():
    if mode == "agent":
        with socket.create_connection(('127.0.0.1', allowed_port), timeout=1):
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        assert tcp.connect_ex(('127.0.0.1', other_port)) == errno.EACCES
        try:
            tcp.bind(('127.0.0.1', 0))
        except PermissionError as exc:
            assert exc.errno == errno.EACCES
        else:
            raise AssertionError('TCP bind was allowed')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        assert udp.connect_ex(('127.0.0.1', other_port)) == errno.EACCES
    successful.set()

successful = threading.Event()
worker = threading.Thread(target=check)
worker.start()
worker.join()
assert successful.is_set()
"""
    with socket.socket() as listener, socket.socket() as allowed_listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        allowed_listener.bind(("127.0.0.1", 0))
        allowed_listener.listen()
        result = subprocess.run(
            [
                sys.executable,
                "-ISB",
                "-c",
                script,
                str(Path(relay.__file__).parents[1]),
                mode,
                str(listener.getsockname()[1]),
                str(allowed_listener.getsockname()[1]),
            ],
            check=False,
            capture_output=True,
            timeout=10,
        )
    if result.returncode == 77:
        pytest.skip("Landlock ABI 10 networking unavailable in this test kernel")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("fail_on", (1, 2, 3, 4))
def test_credential_reader_closes_prior_descriptors_on_allocation_failure(
    monkeypatch, tmp_path, fail_on
):
    real_open = os.open
    descriptors = []

    def open_next(_path, flags, *, dir_fd=None):
        if len(descriptors) == fail_on:
            raise MemoryError
        descriptor = real_open(tmp_path, flags)
        descriptors.append(descriptor)
        return descriptor

    monkeypatch.setenv("CREDENTIALS_DIRECTORY", relay._CREDENTIALS)
    monkeypatch.setattr(relay.os, "open", open_next)
    monkeypatch.setattr(relay, "_require_root_directory", lambda _fd: None)
    monkeypatch.setattr(
        relay.os, "fstatvfs", lambda _fd: SimpleNamespace(f_flag=os.ST_RDONLY)
    )
    with pytest.raises(MemoryError):
        relay._read_systemd_binding()
    for descriptor in descriptors:
        with pytest.raises(OSError):
            os.fstat(descriptor)


@pytest.mark.parametrize("cookie", (17, 0))
def test_namespace_witness_reports_the_kernel_cookie(monkeypatch, cookie):
    invocation_id = "a" * 32
    observed = []
    monkeypatch.setenv("INVOCATION_ID", invocation_id)
    monkeypatch.setattr(relay, "_notify_manager", observed.append)
    monkeypatch.setattr(
        relay, "_socket_network_namespace_cookie", lambda _socket: cookie
    )
    if cookie == 0:
        with pytest.raises(relay.CanaryProxyError, match="relay_namespace_unavailable"):
            relay.report_namespace_cookie()
        assert not observed
    else:
        assert relay.report_namespace_cookie() == 0
        assert observed == [
            f"STATUS=HIVE_V1_AGENT_NAMESPACE={invocation_id}:17".encode()
        ]
