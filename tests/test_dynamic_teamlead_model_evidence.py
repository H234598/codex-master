from pathlib import Path
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from the_hive import dynamic_teamlead_model_evidence as model
from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketError


@pytest.mark.parametrize(
    ("before", "observations", "producer", "expected"),
    [
        ("ready", [True], "compatible", []),
        ("probe_model_evidence_required", [True, True], "compatible", ["health"]),
        (
            "probe_model_evidence_required",
            [False, True, True],
            "compatible",
            ["probe", "publish", "health"],
        ),
        (
            "probe_model_evidence_required",
            [False, False, True, True],
            "compatible",
            ["probe", "publish", "publish", "health"],
        ),
        (
            "probe_model_evidence_required",
            [False, False, False],
            "compatible",
            ["probe", "publish", "publish"],
        ),
        ("probe_model_evidence_required", [False], "old", []),
        ("probe_red", [], "compatible", []),
    ],
)
def test_prepare_uses_one_request_and_only_allows_a_published_proof(
    monkeypatch, before, observations, producer, expected
):
    operations = []
    request_id = "1" * 32
    release = (
        model.ONE_HOUR_MODEL_EVIDENCE_PRODUCER
        if producer == "compatible"
        else "previous"
    )
    evidence = SimpleNamespace(producer_release_id=release)
    snapshots = iter(observations)
    def snapshot(model_id):
        assert model_id == "gpt-6.2-sol"
        return evidence, next(snapshots)

    monkeypatch.setattr(model, "_snapshot", snapshot)
    gate = iter(
        [
            {"allowed": before == "ready", "reason_code": before},
            {"allowed": True, "reason_code": "ready"},
        ]
    )
    monkeypatch.setattr(model, "read_probe_gate", lambda: next(gate))
    monkeypatch.setattr(
        model, "_usage_python", lambda _home: Path("/private/cli/bin/python")
    )
    monkeypatch.setattr(model.shutil, "which", lambda *_args, **_kwargs: model._CODEX_CLI)

    def run(arguments, _home, _deadline, _maximum):
        if arguments[0] == "/private/cli/bin/python":
            assert arguments[-5:] == [
                "prepare-hive-start-evidence",
                "--request-id",
                request_id,
                "--model",
                "gpt-6.2-sol",
            ]
            operations.append("probe")
        elif arguments[-1] == "codex-usage.service":
            operations.append("publish")
        elif arguments[-1] == "the-hive-hive-hourly-probe.service":
            operations.append("health")
        else:
            pytest.fail(f"unexpected subprocess {arguments}")

    monkeypatch.setattr(model, "_run", run)
    deadline = monotonic_ns() + 240 * 10**9
    if before == "ready" or expected[-1:] == ["health"]:
        model.prepare_start_model_evidence(request_id, deadline, model_id="gpt-6.2-sol")
    else:
        with pytest.raises(GatewaySocketError):
            model.prepare_start_model_evidence(request_id, deadline, model_id="gpt-6.2-sol")
    assert operations == expected


def test_snapshot_rejects_an_explicit_negative_result_for_the_exact_runner(monkeypatch):
    authority = SimpleNamespace(
        account_id="GPT1",
        provider="openai",
        hive_available=True,
        allowed_model_families=("sol",),
    )
    evidence = SimpleNamespace(
        pool_authorities=(authority,),
        model_invocability=SimpleNamespace(status="complete"),
    )
    monkeypatch.setattr(model, "read_usage_evidence_v2", lambda *, clock: evidence)
    monkeypatch.setattr(
        model, "current_account_quota", lambda *_args, **_kwargs: object()
    )

    def lookup(source, *, account_id, model_id, runner_id, now):
        assert source is evidence
        assert (account_id, model_id, runner_id) == ("GPT1", "gpt-6-sol", "codex_cli")
        return SimpleNamespace(
            catalog_visible=True,
            meter_visible=True,
            runner_invocable=False,
            supported_in_api=True,
        )

    monkeypatch.setattr(model, "find_model_invocability", lookup)
    with pytest.raises(GatewaySocketError, match="start_model_unavailable"):
        model._snapshot("gpt-6-sol")


def test_insufficient_deadline_does_not_invoke_the_paid_cli(monkeypatch):
    evidence = SimpleNamespace(
        producer_release_id=model.ONE_HOUR_MODEL_EVIDENCE_PRODUCER
    )
    monkeypatch.setattr(model, "_snapshot", lambda _model_id: (evidence, False))
    monkeypatch.setattr(
        model,
        "read_probe_gate",
        lambda: {"allowed": False, "reason_code": "probe_model_evidence_required"},
    )
    monkeypatch.setattr(
        model, "_run", lambda *_args: pytest.fail("unexpected subprocess")
    )
    with pytest.raises(GatewaySocketError, match="start_evidence_deadline"):
        model.prepare_start_model_evidence("1" * 32, monotonic_ns() + 60 * 10**9)


def test_missing_expected_codex_cli_does_not_invoke_usage(monkeypatch):
    evidence = SimpleNamespace(
        producer_release_id=model.ONE_HOUR_MODEL_EVIDENCE_PRODUCER
    )
    monkeypatch.setattr(model, "_snapshot", lambda _model_id: (evidence, False))
    monkeypatch.setattr(
        model,
        "read_probe_gate",
        lambda: {"allowed": False, "reason_code": "probe_model_evidence_required"},
    )
    monkeypatch.setattr(model, "_usage_python", lambda _home: Path("/private/cli/bin/python"))
    monkeypatch.setattr(model.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/codex")
    monkeypatch.setattr(model, "_run", lambda *_args: pytest.fail("unexpected subprocess"))
    with pytest.raises(GatewaySocketError, match="start_codex_cli_unavailable"):
        model.prepare_start_model_evidence("1" * 32, monotonic_ns() + 240 * 10**9)


def test_ready_gateway_verifies_the_approved_account_without_probing(monkeypatch):
    import subprocess

    account = "c" * 64
    monkeypatch.setattr(model, "_snapshot", lambda _model_id: (None, True))
    monkeypatch.setattr(
        model, "read_probe_gate", lambda: {"allowed": True, "reason_code": "ready"}
    )
    monkeypatch.setattr(model, "_usage_python", lambda _home: Path("/private/cli/bin/python"))
    monkeypatch.setattr(model.shutil, "which", lambda *_args, **_kwargs: pytest.fail("paid probe"))

    def reject(arguments, _home, _deadline, _maximum):
        assert arguments[-3:] == ["--backend-account-sha256", account, "--verify-only"]
        raise subprocess.CalledProcessError(2, arguments)

    monkeypatch.setattr(model, "_run", reject)
    with pytest.raises(subprocess.CalledProcessError):
        model.prepare_start_model_evidence(
            "1" * 32, monotonic_ns() + 30 * 10**9,
            model_id="gpt-6.2-sol", backend_account_sha256=account,
        )
