from dataclasses import replace
import json
from pathlib import Path
import signal
from time import monotonic_ns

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


def test_readiness_passes_to_verified_socket_and_stop_cancels(binding, monkeypatch):
    events = []

    def serve(*, expected_agent_namespace_cookie, deadline_ns, cancelled, ready):
        assert expected_agent_namespace_cookie == binding.agent_namespace_cookie
        assert deadline_ns == binding.deadline_ns
        assert not cancelled.is_set()
        events.append("validated")
        ready()
        signal.raise_signal(signal.SIGTERM)
        assert cancelled.is_set()

    monkeypatch.setattr(relay, "serve_activated_openai_canary_attempt", serve)
    monkeypatch.setattr(relay, "_notify_ready", lambda: events.append("ready"))
    monkeypatch.setattr(
        relay,
        "_read_systemd_binding",
        lambda: relay.encode_openai_canary_relay_binding(binding),
    )
    previous = signal.getsignal(signal.SIGTERM)
    assert relay.main(binding.release_manifest_sha256) == 0
    assert events == ["validated", "ready"]
    assert signal.getsignal(signal.SIGTERM) is previous


def test_unqualified_credential_never_claims_socket(monkeypatch, capsys):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", "/etc")

    def unexpected(**_kwargs):
        pytest.fail("relay attempted socket activation without the systemd credential")

    monkeypatch.setattr(relay, "serve_activated_openai_canary_attempt", unexpected)
    assert relay.main("b" * 64) == 78
    assert capsys.readouterr().err == "the-hive v1 OpenAI relay unavailable\n"
