from pathlib import Path
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from the_hive import dynamic_teamlead_model_evidence as model
from the_hive.dynamic_teamlead_gateway_mcp import _prepare_regular_model
from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketError,
    _REGULAR_REQUEST_BUDGET_NS,
    _ROOT_START_RESERVE_NS,
)
from the_hive.dynamic_teamlead_root_ipc import RegularModelChallenge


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
        ("probe_invalid", [], "compatible", []),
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
            {"allowed": before == "ready", "reason_code": before},
            {"allowed": True, "reason_code": "ready"},
        ]
    )
    monkeypatch.setattr(model, "read_probe_gate", lambda: next(gate))
    monkeypatch.setattr(
        model, "_usage_python", lambda _home: Path("/private/cli/bin/python")
    )
    monkeypatch.setattr(
        model.shutil, "which", lambda *_args, **_kwargs: model._CODEX_CLI
    )
    clock = monotonic_ns()
    monkeypatch.setattr(model, "monotonic_ns", lambda: clock)

    def run(arguments, _home, deadline, maximum):
        nonlocal clock
        if arguments[0] == "/private/cli/bin/python":
            assert arguments[-5:] == [
                "prepare-hive-start-evidence",
                "--request-id",
                request_id,
                "--model",
                "gpt-6.2-sol",
            ]
            operations.append("probe")
            duration_seconds = 20
        elif arguments[-1] == "codex-usage.service":
            assert maximum == 270
            operations.append("publish")
            duration_seconds = 129
        elif arguments[-1] == "the-hive-hive-hourly-probe.service":
            assert maximum == 152
            operations.append("health")
            duration_seconds = 46
        else:
            pytest.fail(f"unexpected subprocess {arguments}")
        assert duration_seconds < maximum
        clock += duration_seconds * 10**9
        assert clock < deadline

    monkeypatch.setattr(model, "_run", run)
    deadline = clock + _REGULAR_REQUEST_BUDGET_NS - _ROOT_START_RESERVE_NS
    if before == "ready" or expected[-1:] == ["health"]:
        model.prepare_start_model_evidence(request_id, deadline, model_id="gpt-6.2-sol")
    else:
        with pytest.raises(GatewaySocketError):
            model.prepare_start_model_evidence(
                request_id, deadline, model_id="gpt-6.2-sol"
            )
    assert operations == expected


def test_snapshot_rejects_an_explicit_negative_result_for_the_exact_runner(monkeypatch):
    authority = SimpleNamespace(
        account_id="GPT1",
        provider="openai",
        hive_available=True,
        allowed_model_families=("sol",),
    )
    evidence = SimpleNamespace(
        status="partial",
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


@pytest.mark.parametrize("final_gate_allowed", (True, False))
def test_requested_start_rechecks_gate_after_publisher_releases_lock(
    monkeypatch, final_gate_allowed
):
    busy = model.UsageEvidenceV2((), "busy", None, None)
    authority = SimpleNamespace(
        account_id="GPT1", provider="openai", hive_available=True, allowed_model_families=("sol",),
    )
    ready = SimpleNamespace(
        status="partial", pool_authorities=(authority,),
        model_invocability=SimpleNamespace(status="complete"),
    )
    snapshots = iter((busy, ready))
    waits = []
    monkeypatch.setattr(model, "read_usage_evidence_v2", lambda *, clock: next(snapshots))

    def gate():
        if waits and not final_gate_allowed:
            return {"allowed": False, "reason_code": "probe_red"}
        return {"allowed": True, "reason_code": "ready"}

    monkeypatch.setattr(model, "read_probe_gate", gate)
    monkeypatch.setattr(model, "current_account_quota", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(
        model, "find_model_invocability",
        lambda *_args, **_kwargs: SimpleNamespace(
            catalog_visible=True, meter_visible=True, runner_invocable=True, supported_in_api=True,
        ),
    )
    monkeypatch.setattr(model, "sleep", waits.append)
    monkeypatch.setattr(model, "_run", lambda *_args: pytest.fail("the read retry ran a command"))

    request_id = "1" * 32
    deadline = monotonic_ns() + 60 * 10**9
    if final_gate_allowed:
        model.prepare_start_model_evidence(request_id, deadline, model_id="gpt-6.2-sol")
    else:
        with pytest.raises(GatewaySocketError, match="start_probe_unavailable"):
            model.prepare_start_model_evidence(request_id, deadline, model_id="gpt-6.2-sol")

    assert waits == [0.1]


@pytest.mark.parametrize("final_status", ("busy", "invalid"))
def test_snapshot_retry_obeys_deadline_and_does_not_retry_invalid_publication(monkeypatch, final_status):
    now = 10**9
    reads = []
    waits = []

    def read(*, clock):
        status = "busy" if not reads else final_status
        reads.append(status)
        return model.UsageEvidenceV2((), status, None, None)

    def sleep(seconds):
        nonlocal now
        waits.append(seconds)
        now += round(seconds * 10**9)

    monkeypatch.setattr(model, "read_usage_evidence_v2", read)
    monkeypatch.setattr(model, "monotonic_ns", lambda: now)
    monkeypatch.setattr(model, "sleep", sleep)

    reason = "start_usage_busy" if final_status == "busy" else "start_usage_unavailable"
    with pytest.raises(GatewaySocketError, match=reason):
        model._snapshot_for_start("gpt-6.2-sol", now + 150_000_000)

    assert reads == ["busy", final_status]
    assert waits == ([0.1, 0.05] if final_status == "busy" else [0.1])


@pytest.mark.parametrize("previous", ("probe_stale", "probe_red"))
@pytest.mark.parametrize("refreshed", ("probe_ready", "probe_red", "probe_stale"))
def test_requested_start_rechecks_health_before_using_model_evidence(
    monkeypatch,
    previous,
    refreshed,
):
    results = iter((previous, refreshed, refreshed))
    operations = []

    def gate():
        reason = next(results)
        operations.append(("gate", reason))
        return {"allowed": reason == "probe_ready", "reason_code": reason}

    def snapshot(model_id):
        operations.append(("snapshot", model_id))
        return None, True

    monkeypatch.setattr(model, "read_probe_gate", gate)
    monkeypatch.setattr(model, "_snapshot", snapshot)
    monkeypatch.setattr(
        model,
        "_run",
        lambda args, *_: operations.append(("unit", args[-1])),
    )
    deadline = monotonic_ns() + 240 * 10**9
    expected = [
        ("gate", previous),
        ("unit", "the-hive-hive-hourly-probe.service"),
        ("gate", refreshed),
    ]
    if refreshed == "probe_ready":
        model.prepare_start_model_evidence(
            "1" * 32,
            deadline,
            model_id="gpt-6.2-sol",
        )
        expected.append(("snapshot", "gpt-6.2-sol"))
        expected.append(("gate", refreshed))
    else:
        with pytest.raises(GatewaySocketError, match="start_probe_unavailable"):
            model.prepare_start_model_evidence(
                "1" * 32,
                deadline,
                model_id="gpt-6.2-sol",
            )
    assert operations == expected


@pytest.mark.parametrize("previous", ("probe_stale", "probe_red"))
@pytest.mark.parametrize("final_gate_allowed", (True, False))
def test_health_refresh_can_publish_a_model_only_block_before_one_probe(
    monkeypatch,
    previous,
    final_gate_allowed,
):
    results = iter((
        previous,
        "probe_model_evidence_required",
        "probe_model_evidence_required",
    ))
    observations = iter((False, True))
    operations = []
    evidence = SimpleNamespace(
        producer_release_id=model.ONE_HOUR_MODEL_EVIDENCE_PRODUCER,
    )

    def gate():
        reason = next(results, None)
        if reason is None:
            reason = "probe_ready" if final_gate_allowed or len(operations) < 4 else "probe_red"
        return {"allowed": reason == "probe_ready", "reason_code": reason}

    def snapshot(_model_id):
        ready = next(observations)
        if ready:
            operations.append("published")
        return evidence, ready

    def refresh(unit, _home, _deadline):
        assert unit == "the-hive-hive-hourly-probe.service"
        operations.append("health")
        if operations == ["health"]:
            raise model.subprocess.CalledProcessError(1, ["systemctl", "start", unit])

    def probe(_home, _deadline, request, model_id, _backend):
        operations.append((request, model_id))

    monkeypatch.setattr(model, "read_probe_gate", gate)
    monkeypatch.setattr(model, "_snapshot", snapshot)
    monkeypatch.setattr(model, "_start_user_unit", refresh)
    monkeypatch.setattr(model, "_probe_and_publish", probe)
    request = "1" * 32
    deadline = monotonic_ns() + 240 * 10**9
    if final_gate_allowed:
        model.prepare_start_model_evidence(request, deadline, model_id="gpt-6.2-sol")
    else:
        with pytest.raises(GatewaySocketError, match="start_probe_unavailable"):
            model.prepare_start_model_evidence(request, deadline, model_id="gpt-6.2-sol")
    assert operations == ["health", (request, "gpt-6.2-sol"), "health", "published"]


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
    monkeypatch.setattr(
        model, "_usage_python", lambda _home: Path("/private/cli/bin/python")
    )
    monkeypatch.setattr(
        model.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/codex"
    )
    monkeypatch.setattr(
        model, "_run", lambda *_args: pytest.fail("unexpected subprocess")
    )
    with pytest.raises(GatewaySocketError, match="start_codex_cli_unavailable"):
        model.prepare_start_model_evidence("1" * 32, monotonic_ns() + 240 * 10**9)


@pytest.mark.parametrize("model_id", ["gpt-6.2-sol", "gpt-6.12-sol"])
@pytest.mark.parametrize("verify_only", [False, True])
def test_ready_gateway_verifies_the_approved_account_without_probing(
    monkeypatch, model_id, verify_only
):
    import subprocess

    account = "c" * 64

    def snapshot(_model_id):
        assert not verify_only, (
            "verification must never enter the probe preparation path"
        )
        return None, True

    monkeypatch.setattr(model, "_snapshot", snapshot)
    monkeypatch.setattr(
        model, "read_probe_gate", lambda: {"allowed": True, "reason_code": "ready"}
    )
    monkeypatch.setattr(
        model, "_usage_python", lambda _home: Path("/private/cli/bin/python")
    )
    monkeypatch.setattr(
        model.shutil, "which", lambda *_args, **_kwargs: pytest.fail("paid probe")
    )

    def reject(arguments, _home, _deadline, _maximum):
        assert arguments[-5:-3] == ["--model", model_id]
        assert arguments[-3:] == ["--backend-account-sha256", account, "--verify-only"]
        raise subprocess.CalledProcessError(2, arguments)

    monkeypatch.setattr(model, "_run", reject)
    with pytest.raises(subprocess.CalledProcessError):
        model.prepare_start_model_evidence(
            "1" * 32,
            monotonic_ns() + 30 * 10**9,
            model_id=model_id,
            backend_account_sha256=account,
            verify_only=verify_only,
        )


@pytest.mark.parametrize(
    ("exit_code", "reply", "accepted"),
    [
        (0, '{"status": "reused"}', True),
        (2, '{"status": "proof_unavailable"}', True),
        (2, '{"status": "account_mismatch"}', False),
        (2, '{"status": "quota_unavailable"}', False),
        (1, '{"status": "proof_unavailable"}', False),
        (0, '{"status": "observed"}', False),
    ],
)
def test_resume_verification_accepts_only_a_confirmed_account(
    monkeypatch,
    tmp_path,
    exit_code,
    reply,
    accepted,
):
    import subprocess
    import sys

    def run_usage(arguments, home, deadline, maximum, *, check_resume_account):
        assert check_resume_account and arguments[-1] == "--verify-only"
        assert arguments[-3:-1] == ["--backend-account-sha256", "a" * 64]
        command = [
            sys.executable,
            "-c",
            f"print({reply!r}); raise SystemExit({exit_code})",
        ]
        return real_run(command, home, deadline, maximum, check_resume_account=True)

    real_run = model._run
    monkeypatch.setattr(model, "_usage_python", lambda _home: Path(sys.executable))
    monkeypatch.setattr(model, "_run", run_usage)
    monkeypatch.setattr(
        model, "_snapshot", lambda *_args: pytest.fail("start probe path")
    )
    monkeypatch.setattr(
        model.shutil, "which", lambda *_args, **_kwargs: pytest.fail("paid probe")
    )
    monkeypatch.setattr(
        model.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=str(tmp_path))
    )

    def verify():
        return model.prepare_start_model_evidence(
            "1" * 32,
            monotonic_ns() + 10 * 10**9,
            model_id="gpt-6.2-sol",
            backend_account_sha256="a" * 64,
            verify_only=True,
            check_resume_account=True,
        )

    if accepted:
        verify()
    else:
        with pytest.raises(subprocess.CalledProcessError):
            verify()


def test_resume_gateway_denies_a_model_probe_challenge(monkeypatch):
    from the_hive import dynamic_teamlead_gateway_mcp as gateway

    monkeypatch.setattr(
        gateway,
        "prepare_start_model_evidence",
        lambda *_args, **_kwargs: pytest.fail("paid probe"),
    )
    challenge = RegularModelChallenge("1" * 32, "gpt-6.2-sol", "a" * 64)
    with pytest.raises(GatewaySocketError, match="start_model_evidence_unavailable"):
        _prepare_regular_model(challenge, monotonic_ns() + 10 * 10**9, resuming=True)
