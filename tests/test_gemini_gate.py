from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import json
import os
import socket
import ssl
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path, PurePosixPath
from threading import Event
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from the_hive.fleet_gemini_worker import run_gemini_worker_turn
from the_hive import fleet_gemini_worker_stream as gemini_stream
from the_hive.fleet_home_broker_protocol import AgentStartGeminiSelection
from the_hive.fleet_registry import (
    AuthKind,
    FleetAccount,
    FleetAccountV2,
    FleetSeries,
    FleetSnapshot,
    FleetSnapshotV2,
    LimitState,
    Provider,
    RunnerKind,
    SecretState,
)
from the_hive.fleet_runners import (
    FleetRunnerError,
    ProbeResult,
    ProviderErrorQuotaObservation,
)
from the_hive.fleet_service import FleetRateLimitError, FleetSecretError
from the_hive.fleet_worker_executor_files import WorkerExecutorFiles


NOW = datetime(2026, 8, 3, 12, tzinfo=timezone.utc)


def _account(account_id: str) -> FleetAccount:
    return FleetAccount(
        account_id,
        account_id,
        Provider.GEMINI_API,
        AuthKind.API_KEY,
        SecretState.CONFIGURED,
        LimitState.READY,
        True,
        None,
        NOW.isoformat().replace("+00:00", "Z"),
        None,
    )


def _series(prefix: str, account_id: str, model: str) -> FleetSeries:
    return FleetSeries(
        prefix,
        prefix,
        1,
        RunnerKind.GEMINI_CLI,
        Provider.GEMINI_API,
        model,
        account_id,
        True,
    )


def _service(
    tmp_path: Path, accounts: tuple[FleetAccount, ...], series: tuple[FleetSeries, ...]
):
    from the_hive.fleet_service import FleetPaths, FleetService
    from the_hive.server import build_fleet_private_io

    paths = FleetPaths.from_state_root(tmp_path)
    service = FleetService(
        paths,
        replace(build_fleet_private_io(paths), utc_now=lambda: NOW),
        pool_root=tmp_path / "pool",
    )
    service.commit_snapshot(
        FleetSnapshot(1, 2, accounts, series), expected_generation=1
    )
    return service, paths


def test_series_free_gemini_quota_checks_the_exact_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, _ = _service(tmp_path, (), ())
    binding = "hmac-sha256:" + "a" * 64
    unbound = FleetAccountV2(
        "the-hive-4",
        "Gemini test account",
        Provider.GEMINI_API,
        AuthKind.API_KEY,
        SecretState.CONFIGURED,
        LimitState.READY,
        True,
        None,
        NOW.isoformat().replace("+00:00", "Z"),
        None,
    )
    service.commit_snapshot(
        FleetSnapshotV2(2, 3, (unbound,), (), ()), expected_generation=2
    )
    gate = service.gemini_pool_quota_gate
    model = "gemini-3-flash"
    assert gate(
        "the-hive-4", model=model, credential_binding_id=binding
    ).diagnostic_code == ("gemini_credential_unverified")
    account = replace(unbound, credential_binding_id=binding)
    service.commit_snapshot(
        FleetSnapshotV2(2, 4, (account,), (), ()), expected_generation=3
    )
    mismatch = gate(
        "the-hive-4", model=model, credential_binding_id="hmac-sha256:" + "b" * 64
    )
    assert mismatch.action == "reject"
    assert mismatch.diagnostic_code == "gemini_credential_unverified"
    unknown = gate(
        "the-hive-4", model="gemini-unclassified", credential_binding_id=binding
    )
    assert unknown.action == "reject"
    assert unknown.diagnostic_code == "gemini_limits_unknown"
    assert (
        gate("the-hive-4", model=model, credential_binding_id=binding).action == "allow"
    )

    for _ in range(5):
        service.record_gemini_usage("the-hive-4", model=model)
    exhausted = gate("the-hive-4", model=model, credential_binding_id=binding)
    assert exhausted.action == "defer_until"
    assert exhausted.diagnostic_code == "gemini_rpm_exhausted"
    assert exhausted.target_agent_id is None
    with pytest.raises(FleetRateLimitError, match="gemini_rpm_exhausted"):
        service.reserve_gemini_request(
            "the-hive-4", model=model, pool_credential_binding_id=binding
        )

    rotated = "hmac-sha256:" + "c" * 64
    service.commit_snapshot(
        FleetSnapshotV2(
            2, 5, (replace(account, credential_binding_id=rotated),), (), ()
        ),
        expected_generation=4,
    )
    clock = replace(service._io, utc_now=lambda: NOW + timedelta(seconds=61))
    monkeypatch.setattr(service, "_io", clock)
    with pytest.raises(FleetRateLimitError, match="gemini_credential_unverified"):
        service.reserve_gemini_request(
            "the-hive-4", model=model, pool_credential_binding_id=binding
        )
    ticket = service.reserve_gemini_request(
        "the-hive-4", model=model, pool_credential_binding_id=rotated
    )
    assert ticket.model == model
    service.release_gemini_request(ticket, outcome="completed")


def _ready_pool_account(tmp_path: Path):
    service, paths = _service(tmp_path, (), ())
    account_id = "the-hive-4"
    account = FleetAccountV2(
        account_id,
        "Gemini test account",
        Provider.GEMINI_API,
        AuthKind.API_KEY,
        SecretState.MISSING,
        LimitState.UNKNOWN,
        True,
        None,
        None,
        None,
    )
    service.commit_snapshot(
        FleetSnapshotV2(2, 3, (account,), (), ()), expected_generation=2
    )
    service.set_secret(account_id, "fixture-api-key", expected_generation=3)
    configured = service.registry_snapshot().accounts[0]
    binding = configured.credential_binding_id
    assert binding
    ready = replace(
        configured,
        limit_state=LimitState.READY,
        last_probe_at_utc=NOW.isoformat().replace("+00:00", "Z"),
    )
    service.commit_snapshot(
        FleetSnapshotV2(2, 5, (ready,), (), ()), expected_generation=4
    )
    return service, paths, account_id, binding


def test_pool_secret_requires_matching_live_reservation(tmp_path: Path) -> None:
    service, paths, account_id, binding = _ready_pool_account(tmp_path)
    reservation = service.reserve_gemini_request(
        account_id, model="gemini-3-flash", pool_credential_binding_id=binding
    )
    assert binding not in repr(reservation)
    assert service.read_gemini_pool_secret(reservation) == "fixture-api-key"
    with pytest.raises(FleetSecretError, match="gemini_reservation_unavailable"):
        service.read_gemini_pool_secret(replace(reservation, model="gemini-3-pro"))

    (paths.secrets / f"{account_id}.secret").write_bytes(b"different-fixture-key")
    with pytest.raises(FleetSecretError, match="gemini_credential_unverified"):
        service.read_gemini_pool_secret(reservation)
    service.release_gemini_request(reservation, outcome="provider_error")
    with pytest.raises(FleetSecretError, match="gemini_reservation_unavailable"):
        service.read_gemini_pool_secret(reservation)


def _reply(parts):
    return {
        "candidates": [
            {"finishReason": "STOP", "content": {"role": "model", "parts": parts}}
        ],
        "usageMetadata": {
            "promptTokenCount": 5, "candidatesTokenCount": 2,
            "toolUsePromptTokenCount": 1, "thoughtsTokenCount": 3,
        },
    }


@pytest.mark.parametrize("use_worker_stream", (False, True))
def test_http_worker_preserves_tool_reply_history_and_counts_each_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_worker_stream: bool,
) -> None:
    service, _, account_id, binding = _ready_pool_account(tmp_path)
    workspace = PurePosixPath("/workspace")
    title = (workspace / "README.md").as_uri()
    executor_replies = BytesIO(
        b"".join(
            json.dumps({"id": index, "result": result}).encode() + b"\n"
            for index, result in enumerate(
                (
                    {"environmentInfo": {"cwd": workspace.as_uri()}},
                    {"path": title},
                    {"isFile": True, "size": 1},
                    {"dataBase64": "QQ=="},
                ),
                1,
            )
        )
    )
    executor_requests = []
    files = WorkerExecutorFiles(
        SimpleNamespace(sendall=executor_requests.append),
        executor_replies,
        workspace,
        allow_writes=False,
    )
    clock = [NOW]
    monkeypatch.setattr(service, "_io", replace(service._io, utc_now=lambda: clock[0]))
    calls = []
    model_part = {
        "functionCall": {
            "name": "read_project_file",
            "id": "tool-1",
            "args": {"path": "README.md"},
        },
        "thoughtSignature": "fixture-signature",
    }
    replies = iter(
        (
            _reply([model_part]),
            _reply(
                [
                    {"thought": True, "text": "internal fixture"},
                    {"text": "Example heading"},
                ]
            ),
        )
    )
    tls_context = ssl.create_default_context()

    def open_relay(request, *, timeout, tls_context):
        assert request.full_url == (
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-3-flash:generateContent"
        )
        assert request.get_header("X-goog-api-key") == "fixture-api-key"
        assert timeout == 20
        assert tls_context.check_hostname
        calls.append(json.loads(request.data))
        response = BytesIO(json.dumps(next(replies)).encode())
        response.status = 200
        response.geturl = lambda: request.full_url
        return response

    monkeypatch.setattr("the_hive.fleet_service.open_gemini_worker_relay", open_relay)

    def wait_for_capacity(seconds):
        assert seconds == 60
        clock[0] += timedelta(seconds=seconds)

    arguments = {
        "account_id": account_id, "model": "gemini-3-flash",
        "credential_binding_id": binding, "wait_for_capacity": wait_for_capacity,
        "timeout_seconds": 20,
    }
    if use_worker_stream:
        @contextmanager
        def lease_files(*_args, **_kwargs):
            yield files

        monkeypatch.setattr(gemini_stream, "open_gemini_worker_relay", open_relay)
        monkeypatch.setattr(gemini_stream, "lease_worker_executor_files", lease_files)
        selection = AgentStartGeminiSelection(account_id, binding, "gemini-3-flash", "low")
        agent, broker = socket.socketpair()
        credentials = (os.getpid(), os.getuid(), os.getgid())
        with ThreadPoolExecutor(max_workers=1) as pool, agent, broker:
            agent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            worker = pool.submit(
                gemini_stream.serve_gemini_worker_stream, agent, credentials, selection,
                mcs_pair="c109,c497", tls_context=tls_context, allow_writes=False,
                instructions="Follow the Hive policy.",
            )
            pidfd = os.pidfd_open(os.getpid())
            try:
                client = gemini_stream.GeminiWorkerStreamClient(
                    broker, credentials, selection, agent_pidfd=pidfd,
                    deadline_ns=monotonic_ns() + 30_000_000_000,
                    cancelled=Event(), authorize=nullcontext,
                )
                with pytest.raises(FleetSecretError, match="gemini_credential_unverified"):
                    service.run_gemini_pool_turn(
                        "Read the title.", files=client,
                        **(arguments | {"credential_binding_id": "unbound-key"}),
                    )
                assert calls == []
                answer = service.run_gemini_pool_turn("Read the title.", files=client, **arguments)
                client.finish()
                worker.result(timeout=5)
            finally:
                os.close(pidfd)
    else:
        answer = service.run_gemini_pool_turn(
            "Read the title.", files=files, tls_context=tls_context, **arguments,
        )
    assert answer == "Example heading"
    assert len(calls) == 2
    if use_worker_stream:
        assert all(
            call["systemInstruction"] == {"parts": [{"text": "Follow the Hive policy."}]}
            for call in calls
        )
    assert calls[1]["contents"][1:] == [
        {"role": "model", "parts": [model_part]},
        {
            "role": "user",
            "parts": [
                {
                    "functionResponse": {
                        "name": "read_project_file",
                        "id": "tool-1",
                        "response": {"text": "A"},
                    }
                }
            ],
        },
    ]
    assert calls[1]["tools"] == calls[0]["tools"]
    if use_worker_stream:
        assert [call["generationConfig"] for call in calls] == [
            {"thinkingConfig": {"thinkingLevel": "low"}},
        ] * 2
    assert [json.loads(frame)["method"] for frame in executor_requests] == [
        "initialize", "initialized", "fs/canonicalize", "fs/getMetadata", "fs/readFile",
    ]
    usage = service.gemini_usage_status(account_id, model="gemini-3-flash")
    assert (usage["rpd_observed"], usage["input_tokens_24h"], usage["output_tokens_24h"]) == (
        2, 12, 10,
    )
    rates = service._load_rate_limits()[account_id]
    assert rates["in_flight"] is None
    assert rates["models"]["gemini-3-flash"]["in_flight"] is None


def test_http_worker_checks_the_whole_model_tool_batch_before_execution() -> None:
    def no_execution(*_args):
        pytest.fail("the invalid batch must be refused before any tool runs")

    with pytest.raises(FleetRunnerError, match="gemini_worker_tool_call_denied"):
        run_gemini_worker_turn(
            "Read the title.",
            declarations=({"name": "read_title"},),
            generate=lambda _payload: _reply(
                [
                    {"functionCall": {"name": "read_title", "args": {}}},
                    {"functionCall": {"name": "unknown_tool", "args": {}}},
                ]
            ),
            execute=no_execution,
        )


def test_known_model_rpm_gate_rotates_to_ready_gemini_account_before_openai(
    tmp_path: Path,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"), _account("the-hive-6")),
        (
            _series("d", "the-hive-4", "gemini-3-flash"),
            _series("e", "the-hive-6", "gemini-3-flash"),
        ),
    )
    for _ in range(5):
        service.record_gemini_usage("the-hive-4", model="gemini-3-flash")

    decision = service.gemini_headless_gate("d1")

    assert decision.action == "rotate_account"
    assert decision.diagnostic_code == "gemini_rpm_exhausted"
    assert decision.target_agent_id == "e1"
    assert decision.openai_fallback_reason is None


def test_known_local_reset_defers_headless_start_until_reset(tmp_path: Path) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )
    reservation = service.reserve_gemini_request("the-hive-4")
    service.release_gemini_request(
        reservation,
        outcome="rate_limited",
        reset_at_utc="2026-08-03T12:10:00Z",
    )

    decision = service.gemini_headless_gate("d1")

    assert decision.action == "defer_until"
    assert decision.defer_until == "2026-08-03T12:10:00Z"
    assert decision.diagnostic_code == "gemini_local_rate_limited"


def test_probe_reservation_blocks_following_work_request_in_same_local_minute(
    tmp_path: Path,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )

    service.probe_account(
        "the-hive-4",
        lambda _account: ProbeResult(
            Provider.GEMINI_API, True, "gemini-3-flash", True, None
        ),
        expected_generation=2,
    )

    assert service.gemini_headless_gate("d1").action == "defer_until"


def test_known_model_rpm_gate_rotates_to_equal_gemini_model_on_same_key(
    tmp_path: Path,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"), _account("the-hive-6")),
        (
            _series("d", "the-hive-4", "gemini-3-flash"),
            _series("e", "the-hive-4", "gemini-3.1-flash-lite"),
            _series("f", "the-hive-6", "gemini-3-flash"),
        ),
    )
    for _ in range(5):
        service.record_gemini_usage("the-hive-4", model="gemini-3-flash")

    decision = service.gemini_headless_gate("d1")

    assert (decision.action, decision.target_agent_id) == ("rotate_model", "e1")


def test_model_scope_limited_rotation_keeps_account_ready_and_rotates_model(
    tmp_path: Path,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("shared"), _account("the-hive-6")),
        (
            _series("d", "shared", "gemini-3-flash"),
            _series("e", "shared", "gemini-3.1-flash-lite"),
            _series("f", "the-hive-6", "gemini-3-flash"),
        ),
    )
    service.record_gemini_usage(
        "shared",
        model="gemini-3-flash",
        status="failed",
        gate_action="defer_until",
        gate_code="gemini_model_limited",
        next_reset_at_utc="2026-08-03T12:02:00Z",
        quota_observation=ProviderErrorQuotaObservation(
            scope="model", retry_after_seconds=120
        ),
    )

    decision = service.gemini_headless_gate("d1")

    assert decision.action == "rotate_model"
    assert decision.target_agent_id == "e1"
    assert decision.diagnostic_code == "gemini_model_limited"
    assert service.account_gate("d1").reason == "ready"


def test_unknown_dashboard_limits_remain_explicitly_observed_only(
    tmp_path: Path,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("untracked"),),
        (_series("d", "untracked", "gemini-3-flash"),),
    )

    decision = service.gemini_headless_gate("d1")

    assert (decision.action, decision.diagnostic_code) == (
        "allow",
        "gemini_limits_unknown",
    )
    assert decision.defer_until is None
    assert decision.public()["next_reset_at_utc"] is None


@pytest.mark.parametrize(
    ("event_time", "count", "input_tokens", "code", "reset_at"),
    [
        (
            NOW - timedelta(seconds=30),
            5,
            0,
            "gemini_rpm_exhausted",
            "2026-08-03T12:00:30Z",
        ),
        (
            NOW - timedelta(seconds=20),
            1,
            250_000,
            "gemini_tpm_exhausted",
            "2026-08-03T12:00:40Z",
        ),
        (
            NOW - timedelta(hours=1),
            20,
            0,
            "gemini_rpd_exhausted",
            "2026-08-04T11:00:00Z",
        ),
    ],
)
def test_known_quota_windows_provide_metric_reset_to_gate(
    tmp_path: Path,
    event_time: datetime,
    count: int,
    input_tokens: int,
    code: str,
    reset_at: str,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )
    service._io = replace(service._io, utc_now=lambda: event_time)
    for _ in range(count):
        service.record_gemini_usage(
            "the-hive-4",
            model="gemini-3-flash",
            input_tokens=input_tokens,
        )
    service._io = replace(service._io, utc_now=lambda: NOW)

    decision = service.gemini_headless_gate("d1")

    assert decision.action == "defer_until"
    assert decision.diagnostic_code == code
    assert decision.defer_until == reset_at
    assert decision.public()["next_reset_at_utc"] == reset_at


def test_quota_reset_waits_until_observed_count_falls_below_limit(
    tmp_path: Path,
) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )
    for seconds_ago in (50, 40, 30, 20, 10, 0):
        event_time = NOW - timedelta(seconds=seconds_ago)
        service._io = replace(
            service._io, utc_now=lambda event_time=event_time: event_time
        )
        service.record_gemini_usage("the-hive-4", model="gemini-3-flash")
    service._io = replace(service._io, utc_now=lambda: NOW)

    decision = service.gemini_headless_gate("d1")

    assert decision.diagnostic_code == "gemini_rpm_exhausted"
    assert decision.defer_until == "2026-08-03T12:00:20Z"


def test_known_reset_releases_gate_when_time_has_passed(tmp_path: Path) -> None:
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )
    reservation = service.reserve_gemini_request("the-hive-4")
    service.release_gemini_request(
        reservation,
        outcome="rate_limited",
        reset_at_utc="2026-08-03T12:10:00Z",
    )
    service._io = replace(
        service._io, utc_now=lambda: datetime(2026, 8, 3, 12, 10, tzinfo=timezone.utc)
    )

    assert service.gemini_headless_gate("d1").action == "allow"


def test_openai_fallback_reason_is_exposed_only_after_gemini_rotation_is_exhausted(
    tmp_path: Path,
) -> None:
    openai = FleetAccount(
        "openai",
        "openai",
        Provider.OPENAI_API,
        AuthKind.API_KEY,
        SecretState.CONFIGURED,
        LimitState.READY,
        True,
        None,
        NOW.isoformat().replace("+00:00", "Z"),
        None,
    )
    service, _ = _service(
        tmp_path,
        (_account("the-hive-4"), openai),
        (
            _series("d", "the-hive-4", "gemini-3-flash"),
            FleetSeries(
                "o",
                "o",
                1,
                RunnerKind.CODEX_CLI,
                Provider.OPENAI_API,
                "gpt",
                "openai",
                True,
            ),
        ),
    )
    for _ in range(5):
        service.record_gemini_usage("the-hive-4", model="gemini-3-flash")

    decision = service.gemini_headless_gate("d1")

    assert decision.action == "defer_until"
    assert decision.defer_until == "2026-08-03T12:01:00Z"
    assert (
        decision.openai_fallback_reason
        == "Gemini rotation exhausted; eligible OpenAI fallback may be selected."
    )


def test_usage_ledger_keeps_gate_usage_and_reset_but_never_prompt_or_secret(
    tmp_path: Path,
) -> None:
    service, paths = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )

    service.record_gemini_usage(
        "the-hive-4",
        model="gemini-3-flash",
        input_tokens=105_547,
        output_tokens=17,
        tool_call_count=13,
        status="failed",
        gate_action="allow",
        gate_code="gemini_ready",
        next_reset_at_utc="2026-08-03T12:10:00Z",
    )

    status = service.gemini_usage_status("the-hive-4")
    ledger = paths.usage.read_text(encoding="utf-8")
    assert status["tool_call_count_24h"] == 13
    assert status["last_gate"] == {"action": "allow", "code": "gemini_ready"}
    assert "prompt" not in ledger.lower()
    assert "secret" not in ledger.lower()
    assert "105547" in ledger


def test_event_ledger_replaces_unstructured_failure_reason_with_redacted_code(
    tmp_path: Path,
) -> None:
    service, paths = _service(
        tmp_path,
        (_account("the-hive-4"),),
        (_series("d", "the-hive-4", "gemini-3-flash"),),
    )

    service.record_gemini_event(
        event_type="headless_exception",
        agent_id="d1",
        account_id="the-hive-4",
        assignment_id="assignment-1",
        status="failed",
        reason="private provider detail must not be persisted",
        model="gemini-3-flash",
    )

    ledger = paths.events.read_text(encoding="utf-8")
    assert "private provider detail" not in ledger
    assert '"reason": "runner_failed"' in ledger


@pytest.mark.parametrize(
    ("legacy_code", "expected_code"),
    [
        ("ready", "gemini_ready"),
        ("limit_active", "gemini_account_limited"),
        ("probe_stale", "gemini_probe_stale"),
        ("gemini_local_rate_limit", "gemini_local_rate_limited"),
        ("account_disabled", "gemini_account_disabled"),
        ("secret_missing", "gemini_secret_missing"),
        ("auth_invalid", "gemini_auth_invalid"),
        ("provider_unavailable", "gemini_provider_unavailable"),
        ("model_unavailable", "gemini_model_unavailable"),
        ("limit_unknown", "gemini_account_limit_unknown"),
    ],
)
def test_every_gate_diagnostic_is_redacted_and_legacy_codes_map_exactly(
    legacy_code: str,
    expected_code: str,
) -> None:
    from the_hive.fleet_service import GEMINI_GATE_DIAGNOSTICS, map_gemini_gate_code

    mapped = map_gemini_gate_code(legacy_code)
    assert mapped == expected_code
    diagnostic = GEMINI_GATE_DIAGNOSTICS[mapped]

    assert diagnostic["severity"] in {"info", "warning", "error"}
    assert isinstance(diagnostic["retryable"], bool)
    assert diagnostic["action"] in {
        "allow",
        "defer_until",
        "rotate_account",
        "rotate_model",
        "reject",
    }
    assert "secret" not in diagnostic["reason"].lower()
    assert "prompt" not in diagnostic["reason"].lower()


def test_all_gate_diagnostics_have_safe_complete_metadata() -> None:
    from the_hive.fleet_service import GEMINI_GATE_DIAGNOSTICS

    for code, diagnostic in GEMINI_GATE_DIAGNOSTICS.items():
        assert code.startswith("gemini_")
        assert diagnostic["severity"] in {"info", "warning", "error"}
        assert isinstance(diagnostic["retryable"], bool)
        assert diagnostic["action"] in {
            "allow",
            "defer_until",
            "rotate_account",
            "rotate_model",
            "reject",
        }
        assert "secret" not in diagnostic["reason"].lower()
        assert "prompt" not in diagnostic["reason"].lower()
