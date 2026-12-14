"""Bounded regression for the checked-in GPT-6 model and class catalogs."""

from pathlib import Path

import pytest

from the_hive.agent_resolver import (
    ResolutionRequest,
    policies_from_catalogs,
    resolve_agent_selection,
)
from the_hive.hive.config import load_agent_class_catalog
from the_hive.selection.model_policy import load_model_policy
from the_hive.server import (
    DEFAULT_AGENT_MODEL,
    limit_model_pool,
    model_from_status_text,
)


ROOT = Path(__file__).resolve().parents[1]


def _catalogs():
    return policies_from_catalogs(
        load_agent_class_catalog(ROOT / "codex-agent-classes.json"),
        load_model_policy(ROOT / "codex-model-policy.json"),
    )


def test_checked_in_catalog_has_no_spark_offer_or_gpt5_fallback():
    classes, models = _catalogs()
    ids = {model.model_id for model in models}
    assert {"gpt-6-luna", "gpt-6-sol", "gpt-6.1-sol", "gpt-6-astra"} <= ids
    assert all(not model_id.startswith("gpt-5") for model_id in ids)
    assert all(model.family != "spark" for model in models)
    assert all("spark" not in policy.allowed_families for policy in classes)
    assert {policy.class_id for policy in classes} >= {"teamleiterin", "arbeitsbiene"}


@pytest.mark.parametrize(
    ("complexity", "requested_reasoning", "expected_reasoning"),
    [
        ("simple", None, "low"),
        ("medium", None, "medium"),
        ("complex", None, "high"),
        ("complex", "xhigh", "xhigh"),
    ],
)
def test_teamlead_resolves_qualified_sol_with_task_based_effort(
    complexity, requested_reasoning, expected_reasoning
):
    classes, models = _catalogs()
    request = ResolutionRequest(
        "write",
        complexity,
        requested_class="teamleiterin",
        requested_reasoning=requested_reasoning,
        required_capabilities=("leadership", "write"),
    )
    decision = resolve_agent_selection(
        request,
        classes=classes,
        models=models,
        available_models={model.model_id for model in models},
    )
    assert (decision.model, decision.reasoning) == ("gpt-6.2-sol", expected_reasoning)


def test_teamlead_refuses_other_available_models_when_qualified_sol_is_missing():
    classes, models = _catalogs()
    request = ResolutionRequest("write", "simple", requested_class="teamleiterin")

    with pytest.raises(
        ValueError,
        match=r"^required_model_unavailable:gpt-6-sol,gpt-6\.1-sol,gpt-6\.2-sol$",
    ):
        resolve_agent_selection(
            request,
            classes=classes,
            models=models,
            available_models={model.model_id for model in models if model.family != "sol"},
        )


def test_teamlead_refuses_explicit_sol_effort_above_its_class():
    classes, models = _catalogs()
    request = ResolutionRequest(
        "write",
        "complex",
        requested_class="teamleiterin",
        requested_model="gpt-6-sol",
        requested_reasoning="max",
    )

    with pytest.raises(ValueError, match="^leadership_explicit_tuple_required$"):
        resolve_agent_selection(
            request,
            classes=classes,
            models=models,
            available_models={model.model_id for model in models},
        )


def test_gpt6_limit_status_preserves_model_and_uses_main_pool():
    for model_id in ("gpt-6-luna", "gpt-6-sol", "gpt-6.1-sol", "gpt-6.2-sol", "gpt-6-astra"):
        assert limit_model_pool(model_id) == "default_agent_model"
        assert (
            model_from_status_text(f"Session model: {model_id}. Weekly limit reached")
            == model_id
        )
    assert limit_model_pool("gpt-5.3-codex-spark") == "spark_write_model"
    assert model_from_status_text("Session model: gpt-5.4-mini") == DEFAULT_AGENT_MODEL
    assert model_from_status_text("No known model") is None
