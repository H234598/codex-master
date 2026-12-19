"""Selection and binding checks for a pool-only Teamleiterin runtime."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import re

from .agent_resolver import REASONING_RANK, ResolutionDecision, canonical_worker_lifecycle
from .fleet_home_broker_protocol import (
    AgentStartCodexSelection,
    BindingExpectation,
    BrokerCheckpoint,
    BrokerReply,
    BrokerResultCode,
    HomeAttestation,
    _DYNAMIC_WORKER_PRINCIPAL_ID_RE,
    validate_agent_start_codex_selection,
    validate_chpb_message,
)
from .fleet_registry import (
    AuthKind,
    DYNAMIC_TEAMLEAD_REASONING_LEVELS,
    FleetAccountV2,
    FleetRuntimePrincipalV2,
    FleetSnapshotV2,
    LimitState,
    Provider,
    RunnerKind,
    SecretState,
    is_dynamic_teamlead_sol_model,
)
from .selection.model_policy import gpt_model_version
from .usage_snapshot import (
    ModelInvocabilityV1,
    UsageEvidenceV2,
    current_account_quota,
    find_model_invocability,
)


_AGENT_ID = re.compile(r"tl-[0-9a-f]{32}\Z", re.ASCII)
_PROFILE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z", re.ASCII)
_BINDING = re.compile(r"hmac-sha256:[0-9a-f]{64}\Z", re.ASCII)


class DynamicTeamleadCode(str, Enum):
    REGISTRY_V2_REQUIRED = "registry_v2_required"
    STALE_REGISTRY = "stale_registry"
    LEGACY_TARGET_FORBIDDEN = "legacy_target_forbidden"
    ACCOUNT_NOT_FOUND = "account_not_found"
    ACCOUNT_INELIGIBLE = "account_ineligible"
    PROFILE_BINDING_INVALID = "profile_binding_invalid"
    RUNTIME_PRINCIPAL_INVALID = "runtime_principal_invalid"
    PROFILE_IDENTITY_MISMATCH = "profile_identity_mismatch"
    INVALID_CLASS_SELECTION = "invalid_class_selection"
    HOME_BROKER_UNAVAILABLE = "home_broker_unavailable"
    HOME_BROKER_REJECTED = "home_broker_rejected"
    HOME_ATTESTATION_INVALID = "home_attestation_invalid"


class DynamicTeamleadError(ValueError):
    __slots__ = ("code",)

    def __init__(self, code: DynamicTeamleadCode):
        self.code = code
        super().__init__(code.value)


@dataclass(frozen=True, slots=True)
class DynamicTeamleadRequest:
    agent_id: str
    account_id: str
    registry_generation: int
    model: str
    reasoning: str


@dataclass(frozen=True, slots=True)
class ProfileBinding:
    """Bind the profile directory and its quota account to a registered credential."""

    profile_id: str
    credential_binding_id: str
    usage_account_id: str | None = None

    @property
    def metered_account_id(self) -> str:
        return self.usage_account_id if self.usage_account_id is not None else self.profile_id


@dataclass(frozen=True, slots=True)
class DynamicTeamleadPlan:
    request: DynamicTeamleadRequest
    profile_binding: ProfileBinding
    principal: FleetRuntimePrincipalV2
    class_id: str = "teamleiterin"
    lifecycle: str = "persistent"


def _fail(code: DynamicTeamleadCode) -> None:
    raise DynamicTeamleadError(code)


def _valid_binding(value: object) -> str:
    if type(value) is not str or _BINDING.fullmatch(value) is None:
        _fail(DynamicTeamleadCode.PROFILE_BINDING_INVALID)
    return value


def _valid_profile_id(value: object) -> str:
    if type(value) is not str or _PROFILE_ID.fullmatch(value) is None:
        _fail(DynamicTeamleadCode.PROFILE_BINDING_INVALID)
    return value


def _valid_request(value: object) -> DynamicTeamleadRequest:
    if type(value) is not DynamicTeamleadRequest:
        _fail(DynamicTeamleadCode.INVALID_CLASS_SELECTION)
    if type(value.agent_id) is not str or _AGENT_ID.fullmatch(value.agent_id) is None:
        _fail(DynamicTeamleadCode.LEGACY_TARGET_FORBIDDEN)
    if type(value.account_id) is not str or not value.account_id:
        _fail(DynamicTeamleadCode.ACCOUNT_NOT_FOUND)
    if type(value.registry_generation) is not int or value.registry_generation < 1:
        _fail(DynamicTeamleadCode.STALE_REGISTRY)
    return value


def _valid_profile_binding(value: object) -> ProfileBinding:
    if type(value) is not ProfileBinding:
        _fail(DynamicTeamleadCode.PROFILE_BINDING_INVALID)
    _valid_profile_id(value.profile_id)
    _valid_profile_id(value.metered_account_id)
    _valid_binding(value.credential_binding_id)
    return value


def _account(snapshot: FleetSnapshotV2, account_id: str) -> FleetAccountV2:
    account = next(
        (item for item in snapshot.accounts if item.account_id == account_id), None
    )
    if type(account) is not FleetAccountV2:
        _fail(DynamicTeamleadCode.ACCOUNT_NOT_FOUND)
    return account


def _eligible_account(account: FleetAccountV2) -> FleetAccountV2:
    if (
        account.provider is not Provider.OPENAI_CHATGPT
        or account.auth_kind is not AuthKind.CHATGPT_SESSION
        or account.secret_state is not SecretState.CONFIGURED
        or account.limit_state is not LimitState.READY
        or account.enabled is not True
    ):
        _fail(DynamicTeamleadCode.ACCOUNT_INELIGIBLE)
    return account


def _runtime_principal(
    snapshot: FleetSnapshotV2, agent_id: str
) -> FleetRuntimePrincipalV2:
    principals = snapshot.runtime_principals
    matches = tuple(
        item
        for item in principals
        if getattr(item, "principal_id", object()) == agent_id
    )
    if len(matches) != 1 or type(matches[0]) is not FleetRuntimePrincipalV2:
        _fail(DynamicTeamleadCode.RUNTIME_PRINCIPAL_INVALID)
    return matches[0]


def prepare_dynamic_teamlead(
    snapshot: object,
    request: object,
    profile_binding: object,
    *,
    allow_sol_revision: bool = False,
) -> DynamicTeamleadPlan:
    """Validate already-resolved dynamic Teamleiterin inputs without I/O.

    Account choice belongs to existing resolver/routing. This function only
    verifies its result. Only the regular owner may supply a revision resolved
    from current capability evidence or an existing managed thread receipt.
    """

    if type(snapshot) is not FleetSnapshotV2 or snapshot.schema_version != 2:
        _fail(DynamicTeamleadCode.REGISTRY_V2_REQUIRED)
    selected = _valid_request(request)
    binding = _valid_profile_binding(profile_binding)
    if snapshot.generation != selected.registry_generation:
        _fail(DynamicTeamleadCode.STALE_REGISTRY)
    principal = _runtime_principal(snapshot, selected.agent_id)
    account = _account(snapshot, selected.account_id)
    _valid_binding(account.credential_binding_id)
    if (
        principal.principal_id != selected.agent_id
        or principal.account_id != selected.account_id
        or principal.account_id != account.account_id
        or account.account_id != selected.account_id
        or principal.profile_id != binding.profile_id
        or principal.credential_binding_id != binding.credential_binding_id
        or principal.credential_binding_id != account.credential_binding_id
        or account.credential_binding_id != binding.credential_binding_id
    ):
        _fail(DynamicTeamleadCode.PROFILE_IDENTITY_MISMATCH)
    if (
        not is_dynamic_teamlead_sol_model(selected.model)
        or type(selected.reasoning) is not str
        or selected.reasoning not in DYNAMIC_TEAMLEAD_REASONING_LEVELS
        or principal.class_id != "teamleiterin"
        or principal.lifecycle != "persistent"
        or principal.provider is not Provider.OPENAI_CHATGPT
        or principal.runner is not RunnerKind.CODEX_CLI
        or not is_dynamic_teamlead_sol_model(principal.model)
        or (principal.model != selected.model and allow_sol_revision is not True)
        or type(principal.reasoning) is not str
        or principal.reasoning != selected.reasoning
    ):
        _fail(DynamicTeamleadCode.INVALID_CLASS_SELECTION)
    if principal.enabled is not True:
        _fail(DynamicTeamleadCode.RUNTIME_PRINCIPAL_INVALID)
    _eligible_account(account)
    return DynamicTeamleadPlan(selected, binding, principal)


def _usable_model_capability(capability: ModelInvocabilityV1) -> bool:
    return (
        capability.catalog_visible and capability.meter_visible
        and capability.runner_invocable and capability.supported_in_api
    )


def _latest_attested_sol(
    principal: FleetRuntimePrincipalV2, evidence: UsageEvidenceV2, now: datetime, metered_account_id: str,
) -> str:
    model = principal.model
    for row in evidence.model_invocability.capabilities:
        if (
            row.account_id != metered_account_id or row.runner_id != "codex_cli"
            or not is_dynamic_teamlead_sol_model(row.model_id)
            or gpt_model_version(row.model_id) <= gpt_model_version(model)
        ):
            continue
        capability = find_model_invocability(
            evidence, account_id=metered_account_id, model_id=row.model_id,
            runner_id="codex_cli", now=now,
        )
        if capability is not None and _usable_model_capability(capability):
            model = row.model_id
    return model


def rank_registered_teamleads(
    snapshot: FleetSnapshotV2,
    evidence: UsageEvidenceV2,
    *,
    now: datetime,
    allow_gpt1_sol_probe: bool,
    prefer_latest_sol: bool = False,
    resume_model: tuple[str, str] | None = None,
    usage_account_aliases: dict[str, str] | None = None,
) -> tuple[DynamicTeamleadPlan, ...]:
    """Rank existing Sol principals by comparable, fresh weekly account quota."""
    ranked: list[tuple[float, DynamicTeamleadPlan]] = []
    aliases = {} if usage_account_aliases is None else usage_account_aliases
    for principal in snapshot.runtime_principals:
        if type(principal) is not FleetRuntimePrincipalV2 or not principal.enabled:
            continue
        profile = ProfileBinding(principal.profile_id, principal.credential_binding_id, aliases.get(principal.profile_id))
        account_id = profile.metered_account_id
        if resume_model is not None:
            principal_id, model = resume_model
            if principal.principal_id != principal_id:
                continue
        elif prefer_latest_sol and principal.reasoning == "low":
            model = _latest_attested_sol(principal, evidence, now, account_id)
        else:
            model = principal.model
        try:
            plan = prepare_dynamic_teamlead(
                snapshot,
                DynamicTeamleadRequest(
                    principal.principal_id, principal.account_id, snapshot.generation,
                    model, principal.reasoning,
                ),
                profile,
                allow_sol_revision=prefer_latest_sol or resume_model is not None,
            )
        except DynamicTeamleadError:
            continue
        quota = current_account_quota(evidence, account_id=account_id, now=now)
        authorities = tuple(
            item for item in evidence.pool_authorities if item.account_id == account_id
        )
        if quota is None or len(authorities) != 1:
            continue
        authority = authorities[0]
        effort = REASONING_RANK[plan.request.reasoning]
        if (
            authority.provider != "openai"
            or authority.hive_available is not True
            or authority.persistent_leadership_eligible is not True
            or authority.long_running_leadership_eligible is not True
            or "persistent" not in authority.allowed_lifecycles
            or "sol" not in authority.allowed_model_families
            or not (
                REASONING_RANK.get(authority.reasoning_minimum, float("inf"))
                <= effort <= REASONING_RANK.get(authority.reasoning_maximum, -1)
            )
        ):
            continue
        capability = find_model_invocability(
            evidence, account_id=account_id, model_id=plan.request.model,
            runner_id="codex_cli", now=now,
        )
        if capability is None:
            if evidence.model_invocability.status not in {"unattested", "stale", "complete"}:
                continue
            if profile.profile_id != "GPT1" or account_id != "GPT1" or (resume_model is None and not allow_gpt1_sol_probe):
                continue
        elif not _usable_model_capability(capability):
            continue
        ranked.append((quota.weekly_remaining, plan))
    ranked.sort(key=lambda entry: (-entry[0], entry[1].principal.principal_id))
    return tuple(plan for _, plan in ranked)


def registered_worker_account_profiles(snapshot: FleetSnapshotV2) -> tuple[tuple[str, str, str], ...]:
    """Read the registered profile of each enabled OpenAI account in the Worker pool."""
    accounts = {
        row.account_id: row.credential_binding_id
        for row in snapshot.accounts
        if row.enabled and row.provider is Provider.OPENAI_CHATGPT and row.credential_binding_id is not None
    }
    return tuple(sorted({
        (row.account_id, row.profile_id, row.credential_binding_id)
        for row in snapshot.runtime_principals
        if type(row) is FleetRuntimePrincipalV2 and row.provider is Provider.OPENAI_CHATGPT
        and accounts.get(row.account_id) == row.credential_binding_id
    }))


def rank_worker_account_profiles(
    snapshot: FleetSnapshotV2,
    evidence: UsageEvidenceV2,
    profiles: tuple[tuple[str, ProfileBinding], ...],
    decision: ResolutionDecision,
    *,
    principal_id: str,
    now: datetime,
) -> tuple[tuple[str, ProfileBinding], ...]:
    """Rank the qualified accounts able to run this exact Worker selection."""
    if (
        type(principal_id) is not str
        or _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(principal_id) is None
        or type(decision) is not ResolutionDecision
    ):
        return ()
    try:
        selected = validate_agent_start_codex_selection(
            AgentStartCodexSelection(decision.model, decision.reasoning), principal_id=principal_id,
        )
        lifecycle = canonical_worker_lifecycle(decision.lifecycle)
    except ValueError:
        return ()
    family = selected.model.rsplit("-", 1)[-1]
    effort = REASONING_RANK[selected.reasoning]
    if (
        len({account for account, _ in profiles}) != len(profiles)
        or len({binding.profile_id for _, binding in profiles}) != len(profiles)
        or len({binding.metered_account_id for _, binding in profiles}) != len(profiles)
        or len({binding.credential_binding_id for _, binding in profiles}) != len(profiles)
    ):
        return ()
    ranked = []
    for account_id, profile in profiles:
        try:
            profile = _valid_profile_binding(profile)
            account = _eligible_account(_account(snapshot, account_id))
        except DynamicTeamleadError:
            continue
        if account.credential_binding_id != profile.credential_binding_id:
            continue
        quota = current_account_quota(evidence, account_id=profile.metered_account_id, now=now)
        authorities = tuple(item for item in evidence.pool_authorities if item.account_id == profile.metered_account_id)
        if quota is None or len(authorities) != 1:
            continue
        authority = authorities[0]
        if (
            authority.provider != "openai"
            or authority.hive_available is not True
            or lifecycle not in authority.allowed_lifecycles
            or family not in authority.allowed_model_families
            or not (
                REASONING_RANK.get(authority.reasoning_minimum, float("inf"))
                <= effort <= REASONING_RANK.get(authority.reasoning_maximum, -1)
            )
        ):
            continue
        capability = find_model_invocability(
            evidence, account_id=profile.metered_account_id, model_id=selected.model, runner_id="codex_cli", now=now,
        )
        if capability is not None and _usable_model_capability(capability):
            ranked.append((quota.weekly_remaining, account_id, profile))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return tuple((account, profile) for _, account, profile in ranked)


def require_committed_home_attestation(
    reply: object,
    expected: object,
) -> HomeAttestation:
    """Accept only a CHPB/2 committed, exactly bound home attestation."""

    if reply is None:
        _fail(DynamicTeamleadCode.HOME_BROKER_UNAVAILABLE)
    if type(reply) is not BrokerReply or type(expected) is not BindingExpectation:
        _fail(DynamicTeamleadCode.HOME_ATTESTATION_INVALID)
    try:
        validate_chpb_message(reply)
    except ValueError:
        _fail(DynamicTeamleadCode.HOME_ATTESTATION_INVALID)
    if reply.result is BrokerResultCode.UNSUPPORTED_PLATFORM:
        _fail(DynamicTeamleadCode.HOME_BROKER_UNAVAILABLE)
    if reply.result is not BrokerResultCode.OK:
        _fail(DynamicTeamleadCode.HOME_BROKER_REJECTED)
    transaction = reply.transaction
    attestation = reply.attestation
    if (
        transaction is None
        or attestation is None
        or transaction.checkpoint is not BrokerCheckpoint.COMMITTED
        or transaction.binding.principal.agent_id != expected.agent_id
        or transaction.binding.principal.manifest_generation
        != expected.manifest_generation
        or transaction.binding.principal.unit_generation != expected.unit_generation
        or transaction.binding.principal.fencing_epoch != expected.fencing_epoch
        or transaction.binding.policy.policy_generation != expected.policy_generation
        or transaction.binding.policy.projection_digest != expected.projection_digest
        or attestation.binding != transaction.binding
    ):
        _fail(DynamicTeamleadCode.HOME_ATTESTATION_INVALID)
    return attestation
