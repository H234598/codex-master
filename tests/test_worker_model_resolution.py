from dataclasses import replace
from datetime import UTC, datetime, timedelta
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
    WorkerPoolUnavailable, load_worker_selection_policy, resolve_worker_assignment,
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
    stale = replace(usage, model_invocability=replace(usage.model_invocability, status="stale"))
    with pytest.raises(WorkerPoolUnavailable, match="worker_pool_selection_unavailable"):
        resolve_worker_assignment(*args[:-2], stale, profiles, **kwargs)
