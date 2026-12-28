from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path

import pytest

from test_hive_work_dispatcher import _workpackage
from the_hive.agent_resolver import validate_resolution_decision_offer
from the_hive.dynamic_teamlead import ProfileBinding
from the_hive.fleet_registry import AuthKind, FleetAccountV2, FleetSnapshotV2, LimitState, Provider, SecretState
from the_hive.fleet_worker_assignment_handoff import WorkerSelectionPolicy
from the_hive.usage_snapshot import (
    AccountUsageEvidenceV2, CurrentQuotaV2, ModelInvocabilityProjectionV1, ModelInvocabilityV1,
    PoolAuthorityV2, UsageEvidenceV2,
)
from the_hive.worker_model_resolution import (
    QualifiedGeminiWorkerRoute, WorkerPoolUnavailable, load_worker_selection_policy, resolve_worker_assignment,
)


@pytest.mark.parametrize(("models", "complexity", "latest_min", "expected"), (
    (("gpt-6-sol", "gpt-6.2-sol"), "simple", "low", ("arbeitsbiene", "gpt-6.2-sol", "low")),
    (("gpt-6-sol", "gpt-6.2-sol"), "simple", "high", ("arbeitsbiene", "gpt-6-sol", "low")),
    (("gpt-6-luna", "gpt-6.2-sol"), "simple", "low", ("arbeitsbiene", "gpt-6-luna", "low")),
    (("gpt-6-luna", "gpt-6.2-sol", "gpt-6-astra"), "complex", "low", ("spezialistin", "gpt-6-luna", "high")),
    (("gpt-6-astra",), "complex", "high", None),
))
def test_worker_resolution_uses_the_central_policy_and_qualified_pool_tuples(models, complexity, latest_min, expected):
    root = Path(__file__).resolve().parents[1]
    selection_policy = WorkerSelectionPolicy(
        (root / "codex-agent-classes.json").read_text(),
        (root / "codex-model-policy.json").read_text(),
    )
    classes, model_catalog = load_worker_selection_policy(selection_policy)
    accounts = tuple(FleetAccountV2(
        name, name, Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION, SecretState.CONFIGURED, LimitState.READY,
        True, None, None, None, credential_binding_id="hmac-sha256:" + digit * 64,
    ) for name, digit in (("GPT1", "a"), ("GPT2", "b")))
    snapshot = FleetSnapshotV2(2, 7, accounts, (), ())
    profiles = (
        ("GPT1", ProfileBinding("GPT1", accounts[0].credential_binding_id)),
        ("GPT2", ProfileBinding("Birthe_Privat", accounts[1].credential_binding_id, "GPT2")),
    )
    now = datetime.now(UTC)
    usage = UsageEvidenceV2(
        tuple(AccountUsageEvidenceV2(
            name, (), (), (), CurrentQuotaV2(now - timedelta(minutes=1), now + timedelta(minutes=2), 80.0),
        ) for name in ("GPT1", "GPT2")),
        "complete", now, now,
        tuple(PoolAuthorityV2(
            name, name, "openai", ("ephemeral", "binding"), ("luna", "sol", "astra"),
            True, False, False, minimum, "xhigh",
        ) for name, minimum in (("GPT1", "low"), ("GPT2", latest_min))),
        ModelInvocabilityProjectionV1("complete", "fixture", tuple(
            ModelInvocabilityV1(
                "GPT2" if model == "gpt-6.2-sol" else "GPT1", model, "codex_cli", True, True, True, True,
            ) for model in models
        )), generation_id="current-usage",
    )
    package = replace(_workpackage(), resource_profile={"complexity": complexity})
    args = (package, selection_policy, classes, model_catalog, snapshot, usage, profiles)
    kwargs = {"principal_id": "dw-" + "7" * 32, "now": now}
    if expected is None:
        with pytest.raises(WorkerPoolUnavailable, match="worker_pool_selection_unavailable"):
            resolve_worker_assignment(*args, **kwargs)
        return
    result = resolve_worker_assignment(*args, **kwargs)
    assert (result.decision.class_id, result.decision.model, result.decision.reasoning) == expected
    assert "gpt-6-astra" not in result.offer.models
    assert result.policy_digest == selection_policy.digest()
    validate_resolution_decision_offer(result.decision, result.offer)
    stale = replace(
        usage, model_invocability=replace(usage.model_invocability, status="stale")
    )
    with pytest.raises(
        WorkerPoolUnavailable, match="worker_pool_selection_unavailable"
    ):
        resolve_worker_assignment(*args[:-2], stale, profiles, **kwargs)


@pytest.mark.parametrize("root_enrolled", (False, True))
def test_qualified_gemini_route_is_independent_of_the_openai_publisher(root_enrolled):
    root = Path(__file__).resolve().parents[1]
    classes_json = json.loads((root / "codex-agent-classes.json").read_text())
    worker = next(
        row for row in classes_json["classes"] if row["class_id"] == "arbeitsbiene"
    )
    worker["allowed_model_families"].append("gemini")
    models_json = json.loads((root / "codex-model-policy.json").read_text())
    model_id = "gemini-3-flash"
    models_json["models"].append(
        {
            **models_json["models"][0],
            "model_id": model_id,
            "aliases": [],
            "provider": "gemini",
            "budget_key": "gemini",
            "family": "gemini",
            "rank": 30,
            "reasoning_levels": ["low"],
            "default_reasoning": "low",
        }
    )
    policy = WorkerSelectionPolicy(json.dumps(classes_json), json.dumps(models_json))
    classes, model_catalog = load_worker_selection_policy(policy)
    binding = "hmac-sha256:" + "a" * 64
    account = FleetAccountV2(
        "gemini-project",
        "Gemini test",
        Provider.GEMINI_API,
        AuthKind.API_KEY,
        SecretState.CONFIGURED,
        LimitState.READY,
        True,
        None,
        None,
        None,
        credential_binding_id=None if root_enrolled else binding,
    )
    snapshot = FleetSnapshotV2(2, 7, (account,), (), ())
    usage = UsageEvidenceV2((), "unavailable", None, None)
    package = replace(_workpackage(), resource_profile={"complexity": "simple"})
    now = datetime.now(UTC)
    route = QualifiedGeminiWorkerRoute(
        account.account_id,
        binding,
        model_id,
        "low",
        snapshot.generation,
        now - timedelta(minutes=1),
        now + timedelta(minutes=1),
    )
    args = (package, policy, classes, model_catalog, snapshot, usage, ())
    route_owner = {"gemini_enrollments": {route.account_id: binding}} if root_enrolled else {}
    result = resolve_worker_assignment(
        *args, principal_id="dw-" + "7" * 32, now=now, gemini_routes=(route,), **route_owner,
    )
    assert (
        result.decision.model,
        result.decision.reasoning,
        result.decision.lifecycle,
    ) == (
        model_id,
        "low",
        "ephemeral",
    )
    validate_resolution_decision_offer(result.decision, result.offer)
    other_worker = resolve_worker_assignment(
        *args, principal_id="dw-" + "8" * 32, now=now, gemini_routes=(route,), **route_owner,
    )
    assert other_worker.capability_binding_digest != result.capability_binding_digest

    for rejected in (
        replace(route, credential_binding_id="hmac-sha256:" + "b" * 64),
        replace(route, registry_generation=6),
        replace(route, expires_at=now),
        replace(route, reasoning="ultra"),
    ):
        with pytest.raises(
            WorkerPoolUnavailable, match="worker_pool_generation_unavailable"
        ):
            resolve_worker_assignment(
                *args, principal_id="dw-" + "7" * 32, now=now, gemini_routes=(rejected,), **route_owner,
            )
