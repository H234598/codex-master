"""Use the central Hive resolver with the exact tuples the Worker pool can run."""

from datetime import datetime
from hashlib import sha256
import json

from the_hive.agent_resolver import (
    AgentClassPolicy, ModelPolicy, ResolutionDecision, ResolutionRequest, SelectionOption,
    build_selection_offer, delegable_nonleadership_classes, policies_from_catalogs, resolve_agent_selection,
)
from the_hive.dynamic_teamlead import ProfileBinding, rank_worker_account_profiles
from the_hive.fleet_registry import FleetSnapshotV2
from the_hive.fleet_worker_assignment_handoff import WorkerSelectionPolicy
from the_hive.hive.config import load_agent_class_catalog_snapshot_bytes
from the_hive.hive.dispatch import WorkPackage
from the_hive.selection.model_policy import load_model_policy_bytes
from the_hive.usage_snapshot import UsageEvidenceV2
from the_hive.worker_resolution_carrier import WorkerResolutionEvidenceV2
from the_hive.worker_spawn_ledger import FenceEpoch, Generation


class WorkerPoolUnavailable(ValueError):
    """The current Worker pool cannot offer an assignment."""


def load_worker_selection_policy(
    policy: WorkerSelectionPolicy,
) -> tuple[tuple[AgentClassPolicy, ...], tuple[ModelPolicy, ...]]:
    catalog = load_agent_class_catalog_snapshot_bytes(policy.classes_json.encode("utf-8")).classes
    classes, models = policies_from_catalogs(catalog, load_model_policy_bytes(policy.models_json.encode("utf-8")))
    allowed = delegable_nonleadership_classes("teamleiterin", catalog)
    return tuple(item for item in classes if item.class_id in allowed), models


def resolve_worker_assignment(
    package: WorkPackage, policy: WorkerSelectionPolicy,
    classes: tuple[AgentClassPolicy, ...], models: tuple[ModelPolicy, ...],
    snapshot: FleetSnapshotV2, usage: UsageEvidenceV2,
    profiles: tuple[tuple[str, ProfileBinding], ...], *, principal_id: str, now: datetime,
) -> WorkerResolutionEvidenceV2:
    if not usage.generation_id:
        raise WorkerPoolUnavailable("worker_pool_generation_unavailable")
    available = frozenset(item.model_id for item in models if item.family in {"luna", "sol"})
    classes = tuple(
        item for item in classes if not item.allowed_model_ids or available.intersection(item.allowed_model_ids)
    )
    policy_offer = build_selection_offer(classes=classes, models=models, available_models=available)
    defaults = {item.class_id: item.default_lifecycle for item in classes}
    eligible: dict[SelectionOption, tuple[tuple[str, ProfileBinding], ...]] = {}
    for option in policy_offer.options:
        if option.lifecycle != defaults[option.class_id]:
            continue
        candidate = ResolutionDecision(
            option.class_id, option.lifecycle, option.model, option.reasoning, (), False, None, None, None, None,
        )
        accounts = rank_worker_account_profiles(snapshot, usage, profiles, candidate, principal_id=principal_id, now=now)
        if accounts:
            eligible[option] = accounts
    if not eligible:
        raise WorkerPoolUnavailable("worker_pool_selection_unavailable")

    scope = "write" if package.write_paths else "read"
    complexity = package.resource_profile.get("complexity", "unknown")
    if type(complexity) is not str:
        raise ValueError("invalid_complexity")
    request = ResolutionRequest(scope, complexity, required_capabilities=("tools", scope))
    admitted = frozenset(eligible)
    decision = resolve_agent_selection(
        request, classes=classes, models=models, available_models=available, admitted_options=admitted,
    )
    offer = build_selection_offer(classes=classes, models=models, available_models=available, admitted_options=admitted)
    accounts = eligible[SelectionOption(decision.class_id, decision.lifecycle, decision.model, decision.reasoning)]
    policy_digest = policy.digest()
    binding = json.dumps([
        snapshot.generation, usage.generation_id, policy_digest, offer.generation,
        package.workpackage_id, package.version, decision.class_id, decision.lifecycle, decision.model, decision.reasoning,
        [(account, profile.profile_id, profile.credential_binding_id, profile.metered_account_id) for account, profile in accounts],
    ], separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    generation = Generation(snapshot.generation)
    return WorkerResolutionEvidenceV2(
        decision, offer, offer.generation, "sha256:" + sha256(binding).hexdigest(),
        generation, policy_digest, generation, FenceEpoch(snapshot.generation),
    )
