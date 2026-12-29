"""Use the central Hive resolver with the exact tuples the Worker pool can run."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import json

from the_hive.agent_resolver import (
    AgentClassPolicy,
    ModelPolicy,
    ResolutionDecision,
    ResolutionRequest,
    SelectionOption,
    build_selection_offer,
    delegable_nonleadership_classes,
    policies_from_catalogs,
    resolve_agent_selection,
)
from the_hive.dynamic_teamlead import ProfileBinding, rank_worker_account_profiles
from the_hive.fleet_home_broker_protocol import _DYNAMIC_WORKER_PRINCIPAL_ID_RE
from the_hive.fleet_registry import (
    AuthKind,
    FleetAccountV2,
    FleetSnapshotV2,
    LimitState,
    Provider,
    SecretState,
)
from the_hive.fleet_runners import FleetRunnerError, validate_gemini_probe_model
from the_hive.fleet_worker_assignment_handoff import WorkerSelectionPolicy
from the_hive.hive.config import load_agent_class_catalog_snapshot_bytes
from the_hive.hive.dispatch import WorkPackage
from the_hive.selection.model_policy import load_model_policy_bytes
from the_hive.usage_snapshot import UsageEvidenceV2
from the_hive.worker_resolution_carrier import WorkerResolutionEvidenceV2
from the_hive.worker_spawn_ledger import FenceEpoch, Generation


class WorkerPoolUnavailable(ValueError):
    """The current Worker pool cannot offer an assignment."""


@dataclass(frozen=True, slots=True, repr=False)
class QualifiedGeminiWorkerRoute:
    """A model and credential qualified by the Gemini Fleet owner."""

    account_id: str
    credential_binding_id: str
    model: str
    reasoning: str
    registry_generation: int
    observed_at: datetime
    expires_at: datetime


def expired_gemini_account_limit(account: FleetAccountV2, at: datetime) -> bool:
    reset = account.reset_at_utc
    return (
        account.provider is Provider.GEMINI_API
        and account.limit_state is LimitState.LIMITED
        and reset is not None
        and datetime.fromisoformat(reset.replace("Z", "+00:00")) <= at
    )


def qualified_gemini_worker_routes(
    snapshot: FleetSnapshotV2,
    routes: tuple[QualifiedGeminiWorkerRoute, ...],
    now: datetime,
    *,
    enrolled_bindings: Mapping[str, str] | None = None,
) -> tuple[QualifiedGeminiWorkerRoute, ...]:
    accounts = {
        row.account_id: row
        for row in snapshot.accounts
        if row.enabled
        and row.provider is Provider.GEMINI_API
        and row.auth_kind is AuthKind.API_KEY
        and row.secret_state is SecretState.CONFIGURED
    }
    qualified = []
    seen: set[tuple[str, str, str]] = set()
    for route in routes:
        if (
            type(route) is not QualifiedGeminiWorkerRoute
            or type(route.registry_generation) is not int
            or route.registry_generation != snapshot.generation
            or not route.credential_binding_id
            or type(route.observed_at) is not datetime
            or type(route.expires_at) is not datetime
            or route.observed_at.utcoffset() != timedelta()
            or route.expires_at.utcoffset() != timedelta()
            or not route.observed_at <= now < route.expires_at
            or route.expires_at - route.observed_at > timedelta(hours=1)
            or route.reasoning not in ("low", "medium", "high")
        ):
            continue
        account = accounts.get(route.account_id)
        if account is None:
            continue
        binding = account.credential_binding_id if enrolled_bindings is None else enrolled_bindings.get(route.account_id)
        started_unlimited = account.limit_state is LimitState.READY or (
            enrolled_bindings is not None
            and (account.limit_state is LimitState.UNKNOWN or expired_gemini_account_limit(account, route.observed_at))
        )
        if binding != route.credential_binding_id or not started_unlimited:
            continue
        try:
            if route.model != validate_gemini_probe_model(route.model):
                continue
        except FleetRunnerError:
            continue
        unique = (route.account_id, route.model, route.reasoning)
        if unique in seen:
            raise WorkerPoolUnavailable("worker_pool_gemini_binding_ambiguous")
        seen.add(unique)
        qualified.append(route)
    return tuple(qualified)


def load_worker_selection_policy(
    policy: WorkerSelectionPolicy,
) -> tuple[tuple[AgentClassPolicy, ...], tuple[ModelPolicy, ...]]:
    catalog = load_agent_class_catalog_snapshot_bytes(
        policy.classes_json.encode("utf-8")
    ).classes
    classes, models = policies_from_catalogs(
        catalog, load_model_policy_bytes(policy.models_json.encode("utf-8"))
    )
    allowed = delegable_nonleadership_classes("teamleiterin", catalog)
    return tuple(item for item in classes if item.class_id in allowed), models


def resolve_worker_assignment(
    package: WorkPackage,
    policy: WorkerSelectionPolicy,
    classes: tuple[AgentClassPolicy, ...],
    models: tuple[ModelPolicy, ...],
    snapshot: FleetSnapshotV2,
    usage: UsageEvidenceV2,
    profiles: tuple[tuple[str, ProfileBinding], ...],
    *,
    principal_id: str,
    now: datetime,
    gemini_routes: tuple[QualifiedGeminiWorkerRoute, ...] = (),
    gemini_enrollments: Mapping[str, str] | None = None,
) -> WorkerResolutionEvidenceV2:
    if (
        type(principal_id) is not str
        or _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(principal_id) is None
    ):
        raise WorkerPoolUnavailable("worker_pool_selection_unavailable")
    gemini: dict[tuple[str, str], list[tuple[str, ...]]] = {}
    for route in qualified_gemini_worker_routes(
        snapshot, gemini_routes, now, enrolled_bindings=gemini_enrollments,
    ):
        gemini.setdefault((route.model, route.reasoning), []).append((
            Provider.GEMINI_API.value, route.account_id, route.credential_binding_id,
            route.observed_at.isoformat(), route.expires_at.isoformat(),
        ))
    if not usage.generation_id and not gemini:
        raise WorkerPoolUnavailable("worker_pool_generation_unavailable")
    gpt = frozenset(
        item.model_id
        for item in models
        if usage.generation_id and item.family in {"luna", "sol"}
    )
    gemini_models = {model for model, _ in gemini}
    available = gpt | {
        item.model_id
        for item in models
        if item.family == "gemini" and item.model_id in gemini_models
    }
    classes = tuple(
        item
        for item in classes
        if not item.allowed_model_ids or available.intersection(item.allowed_model_ids)
    )
    policy_offer = build_selection_offer(
        classes=classes, models=models, available_models=available
    )
    scope = "write" if package.write_paths else "read"
    complexity = package.resource_profile.get("complexity", "unknown")
    if type(complexity) is not str:
        raise ValueError("invalid_complexity")
    required = ("tools", scope)
    if complexity == "complex":
        required += ("complex_task_eligible",)
    task_models = {
        model.model_id for model in models if set(required).issubset(model.capabilities)
    }
    defaults = {item.class_id: item.default_lifecycle for item in classes}
    eligible: dict[SelectionOption, list[tuple[str, ...]]] = {}
    for option in policy_offer.options:
        if option.lifecycle != defaults[option.class_id] or option.model not in task_models:
            continue
        if option.model not in gpt:
            bindings = gemini.get((option.model, option.reasoning))
            if option.lifecycle == "ephemeral" and bindings:
                eligible[option] = [
                    (*binding, principal_id) for binding in sorted(bindings)
                ]
            continue
        candidate = ResolutionDecision(
            option.class_id,
            option.lifecycle,
            option.model,
            option.reasoning,
            (),
            False,
            None,
            None,
            None,
            None,
        )
        accounts = rank_worker_account_profiles(
            snapshot, usage, profiles, candidate, principal_id=principal_id, now=now
        )
        if accounts:
            eligible[option] = [
                (
                    account,
                    profile.profile_id,
                    profile.credential_binding_id,
                    profile.metered_account_id,
                )
                for account, profile in accounts
            ]
    if not eligible:
        raise WorkerPoolUnavailable("worker_pool_selection_unavailable")

    request = ResolutionRequest(scope, complexity, required_capabilities=required)
    admitted = frozenset(eligible)
    decision = resolve_agent_selection(
        request,
        classes=classes,
        models=models,
        available_models=available,
        admitted_options=admitted,
    )
    offer = build_selection_offer(
        classes=classes,
        models=models,
        available_models=available,
        admitted_options=admitted,
    )
    accounts = eligible[
        SelectionOption(
            decision.class_id, decision.lifecycle, decision.model, decision.reasoning
        )
    ]
    policy_digest = policy.digest()
    binding = json.dumps(
        [
            snapshot.generation,
            usage.generation_id,
            policy_digest,
            offer.generation,
            package.workpackage_id,
            package.version,
            decision.class_id,
            decision.lifecycle,
            decision.model,
            decision.reasoning,
            accounts,
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    generation = Generation(snapshot.generation)
    return WorkerResolutionEvidenceV2(
        decision,
        offer,
        offer.generation,
        "sha256:" + sha256(binding).hexdigest(),
        generation,
        policy_digest,
        generation,
        FenceEpoch(snapshot.generation),
    )
