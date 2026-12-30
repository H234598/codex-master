"""Authoritative local Hive runtime assembly.

The configuration loaders and individual authority/repository stores are
useful in isolation, but a productive admission path must use one coherent
set of those stores. This module assembles that set, verifies configuration
parity, and keeps principal materialization explicit. It does not select a
provider, start a process, or mutate a repository.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import json
import pwd
import subprocess
import sys
from the_hive.hive.principals import ExecutionBinding
from the_hive.hive.repositories import (
    RepositoryError,
    StorageAccess,
    StorageLocation,
    _OpenedDirectory,
    _check_storage_chain,
    _metadata_digest,
    _open_data_child,
    _open_data_directory,
    _normalize_remote,
    _validate_storage_root,
)
from the_hive.storage_policy import StorageClass
from the_hive.hive.types import validate_identifier

from collections.abc import Callable, Mapping
import contextlib
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
import hmac
import os
from pathlib import Path
import re
import stat
from time import monotonic, sleep
from typing import Literal
from types import MappingProxyType

from the_hive.hive.authority import AuthorityContext, AuthorityEngine
from the_hive.hive.config import (
    AgentClassCatalogSnapshot,
    AgentClassProfile,
    HiveConfig,
    HiveConfigError,
    _is_catalog_digest,
    _validate_protection_current,
    load_agent_class_catalog_snapshot,
    load_agent_class_catalog_snapshot_bytes,
    load_hive_config,
    load_hive_config_bytes,
    load_maintenance_declarations,
    select_protected_runtime_config,
)
from the_hive.hive.events import HiveEventError, HiveEventStore
from the_hive.hive.principals import Principal, PrincipalRegistry
from the_hive.hive.repositories import (
    CommonGitIdentity,
    RepositoryBinding,
    RepositoryRegistry,
    _check_vault_protection_metadata,
    _hold_mount_observation,
)
from the_hive.hive_policy import CommonPolicyError, _host_instructions_binding
from the_hive.hive.source_input import HiveRuntimeError, _SourceInput
from the_hive.hive.state import HiveStateError, HiveStateStore, VaultProtectionError
from the_hive.runtime_layout import (
    MAINTENANCE_CONFIG_NAME,
    LayoutError,
    RuntimeLayout,
    validate_runtime_metadata,
)
from the_hive.agent_resolver import (
    AgentClassPolicy,
    LEADERSHIP_CLASS_IDS,
    ModelPolicy,
    REASONING_RANK,
    policies_from_catalogs,
    validate_canonical_agent_tuple,
)
from the_hive.selection.model_policy import (
    ModelPolicyRegistry,
    load_model_policy,
    load_model_policy_bytes,
)
from the_hive.usage_snapshot import (
    AccountUsageEvidenceV2,
    ModelInvocabilityV1,
    ModelInvocabilityProjectionV1,
    PoolAuthorityV2,
    UsageEvidenceV2,
    current_account_quota,
    read_usage_evidence_v2,
)


_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_RUNTIME_STATES = frozenset({"ready", "not_configured", "invalid", "unavailable"})
_PILOT_REPOSITORY = "codex-master"
_PILOT_QUEEN = "queen-codex-master"
_PILOT_REMOTE = "https://github.com/H234598/codex-master.git"
_PILOT_CONFIRMED_REMOTES = (
    _PILOT_REMOTE,
    "git@github.com:H234598/codex-master.git",
    "ssh://git@github.com/H234598/codex-master.git",
)
_PILOT_FEATURE_FLAGS = frozenset(
    {"sp0_passive", "sp1_deadline", "sp2_secondary_model", "sp3_fairness"}
)
_GLOBAL_PILOT_REASON_CODES = frozenset(
    {
        "candidate_missing",
        "candidate_mapping_conflict",
        "model_capability_conflicting",
        "model_capability_invalid",
        "model_capability_missing",
        "model_capability_stale",
        "model_policy_invalid",
        "model_policy_mismatch",
        "model_uninvocable",
        "pilot_class_ambiguous",
        "pilot_class_invalid",
        "pool_authority_ambiguous",
        "pool_authority_missing",
        "pool_authority_unready",
        "usage_generation_missing",
        "usage_invalid",
        "usage_missing",
        "usage_partial",
        "usage_stale",
        "usage_unattested",
        "vault_protection_owner_busy",
    }
)
_GLOBAL_PILOT_FRESHNESS = frozenset({"fresh", "stale", "unknown"})
_GLOBAL_PILOT_GENERATION_RE = re.compile(r"^[0-9a-f]{32}$")
_HOURLY_OWNER_WAIT_SECONDS = 20.0
_HOURLY_OWNER_POLL_SECONDS = 0.25


@dataclass(frozen=True, slots=True)
class GlobalPilotReadinessV1:
    """A bounded, diagnostic-only projection of one verified V2 generation."""

    pilot: Literal["ready", "blocked"]
    generation_id: str | None
    freshness: Literal["fresh", "stale", "unknown"]
    candidate_count: int
    reason_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            self.pilot not in {"ready", "blocked"}
            or self.generation_id is not None
            and (
                not isinstance(self.generation_id, str)
                or _GLOBAL_PILOT_GENERATION_RE.fullmatch(self.generation_id) is None
            )
            or self.freshness not in _GLOBAL_PILOT_FRESHNESS
            or type(self.candidate_count) is not int
            or not 0 <= self.candidate_count <= 256
            or type(self.reason_codes) is not tuple
            or len(self.reason_codes) > 8
            or any(
                not isinstance(code, str) or code not in _GLOBAL_PILOT_REASON_CODES
                for code in self.reason_codes
            )
            or len(set(self.reason_codes)) != len(self.reason_codes)
        ):
            raise HiveRuntimeError("invalid_global_pilot_readiness")

    def public(self) -> dict[str, object]:
        """Return only generation/freshness/count/reason diagnostic fields."""

        return {
            "schema_version": 1,
            "pilot": self.pilot,
            "generation_id": self.generation_id,
            "freshness": self.freshness,
            "candidate_count": self.candidate_count,
            "reason_codes": list(self.reason_codes),
            "raw_output": "not_returned",
        }


@dataclass(frozen=True, slots=True)
class HiveRuntimeEvidence:
    """Bounded, read-only projection shared by Hive diagnostics."""

    schema_version: int
    mode: str
    config_digest: str | None
    catalog_digest: str | None
    repository: str
    principal: str
    authority: str
    state: str
    pilot: str
    reason_codes: tuple[str, ...]
    mutation_performed: bool = False
    repository_count: int = 0
    principal_count: int = 0
    global_pilot_readiness: GlobalPilotReadinessV1 | None = None

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if self.mode not in {"disabled", "shadow", "enforced"}:
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        for digest in (self.config_digest, self.catalog_digest):
            if digest is not None and not _DIGEST_RE.fullmatch(digest):
                raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if (
            self.repository not in _RUNTIME_STATES
            or self.principal not in _RUNTIME_STATES
        ):
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if self.state not in _RUNTIME_STATES or self.authority not in {
            "ready",
            "fail_closed",
        }:
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if self.pilot not in {"ready", "blocked"}:
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if (
            type(self.reason_codes) is not tuple
            or any(
                not isinstance(code, str)
                or not 1 <= len(code) <= 96
                or re.fullmatch(r"[a-z][a-z0-9_-]*", code) is None
                for code in self.reason_codes
            )
            or len(set(self.reason_codes)) != len(self.reason_codes)
        ):
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if type(self.mutation_performed) is not bool:
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if (
            type(self.repository_count) is not int
            or self.repository_count < 0
            or type(self.principal_count) is not int
            or self.principal_count < 0
        ):
            raise HiveRuntimeError("invalid_hive_runtime_evidence")
        if self.global_pilot_readiness is not None and not isinstance(
            self.global_pilot_readiness, GlobalPilotReadinessV1
        ):
            raise HiveRuntimeError("invalid_hive_runtime_evidence")

    @property
    def checks(self) -> dict[str, str]:
        return {
            "authority": self.authority,
            "repository": self.repository,
            "state": self.state,
        }

    def public(self) -> dict[str, object]:
        """Return only bounded status values; no roots, secrets, or raw output."""

        return {
            "schema_version": self.schema_version,
            "mode": self.mode,
            "config_digest": self.config_digest,
            "catalog_digest": self.catalog_digest,
            "repository": self.repository,
            "principal": self.principal,
            "authority": self.authority,
            "state": self.state,
            "pilot": self.pilot,
            "reason_codes": list(self.reason_codes),
            "mutation_performed": self.mutation_performed,
            "raw_output": "not_returned",
        }


def _default_repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _default_hive_state_root() -> Path:
    root = os.environ.get("CODEX_MASTER_MCP_STATE") or os.environ.get(
        "CODEX_AGENT_MCP_STATE"
    )
    return (
        Path(root).expanduser()
        if root
        else Path("~/.local/state/codex-master-mcp").expanduser()
    ) / "hive"


def _bounded_reason(code: str) -> str:
    return (
        code
        if re.fullmatch(r"[a-z][a-z0-9_-]{0,95}", code)
        else "hive_runtime_unavailable"
    )


def _pool_evidence_now(clock: Callable[[], datetime] | None) -> datetime | None:
    try:
        value = (clock or (lambda: datetime.now(UTC)))()
    except Exception:
        return None
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() != timedelta()
    ):
        return None
    return value.astimezone(UTC)


def _global_pilot_readiness(
    *,
    pilot: Literal["ready", "blocked"],
    generation_id: str | None,
    freshness: Literal["fresh", "stale", "unknown"],
    candidate_count: int = 0,
    reason_codes: tuple[str, ...] = (),
) -> GlobalPilotReadinessV1:
    return GlobalPilotReadinessV1(
        pilot,
        generation_id,
        freshness,
        candidate_count,
        tuple(dict.fromkeys(reason_codes)),
    )


def _unknown_global_pilot_readiness(
    reason: str = "usage_missing",
) -> GlobalPilotReadinessV1:
    if reason not in _GLOBAL_PILOT_REASON_CODES:
        reason = "usage_invalid"
    return _global_pilot_readiness(
        pilot="blocked", generation_id=None, freshness="unknown", reason_codes=(reason,)
    )


def _pilot_class_id(
    config: HiveConfig, classes: Mapping[str, AgentClassProfile]
) -> str | None:
    configured = tuple(
        raw.get("class_id")
        for raw in config.principals
        if isinstance(raw, Mapping)
        and raw.get("repo_id") is not None
        and isinstance(raw.get("class_id"), str)
    )
    if len(configured) != 1:
        return None
    class_id = configured[0]
    if class_id not in classes or class_id not in LEADERSHIP_CLASS_IDS:
        return None
    return class_id


def _pilot_model_route(
    class_policy: AgentClassPolicy, model: ModelPolicy, registry: ModelPolicyRegistry,
) -> tuple[str, str] | None:
    definition = registry.get_exact(model.model_id)
    if definition is None:
        return None
    try:
        validate_canonical_agent_tuple(
            class_policy, model, "persistent", class_policy.max_reasoning,
        )
    except ValueError:
        return None
    return definition.provider, model.family


def _global_pilot_readiness_for_reader_fields(
    *,
    evidence: UsageEvidenceV2,
    pool_authorities: object,
    model_invocability: object,
    generation_id: object,
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    model_registry: ModelPolicyRegistry,
    now: Callable[[], datetime] | None,
) -> GlobalPilotReadinessV1:
    """Project fields extracted only after the controlled V2 reader return."""
    status = evidence.status
    captured_at = evidence.captured_at
    generated_at = evidence.generated_at

    if (
        not isinstance(generation_id, str)
        or _GLOBAL_PILOT_GENERATION_RE.fullmatch(generation_id) is None
    ):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=None,
            freshness="unknown",
            reason_codes=("usage_generation_missing",),
        )
    if type(status) is not str:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="unknown",
            reason_codes=("usage_invalid",),
        )
    if status not in {"complete", "partial"}:
        reason = {
            "stale": "usage_stale",
            "unavailable": "usage_missing",
            "busy": "usage_missing",
            "invalid": "usage_invalid",
        }.get(status, "usage_invalid")
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="stale" if status == "stale" else "unknown",
            reason_codes=(reason,),
        )
    if generated_at is None:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="unknown",
            reason_codes=("usage_missing",),
        )
    observed_now = _pool_evidence_now(now)
    if observed_now is None or generated_at > observed_now:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="unknown",
            reason_codes=("usage_invalid",),
        )

    current_accounts: frozenset[str] | None = None
    if status == "partial" or captured_at is None:
        current_accounts = frozenset(
            item.account_id
            for item in (evidence.accounts if type(evidence.accounts) is tuple else ())
            if type(item) is AccountUsageEvidenceV2
            and type(item.account_id) is str
            and current_account_quota(
                evidence, account_id=item.account_id, now=observed_now
            )
        )
        if not current_accounts:
            return _global_pilot_readiness(
                pilot="blocked",
                generation_id=generation_id,
                freshness="unknown",
                reason_codes=(
                    "usage_partial" if status == "partial" else "usage_missing",
                ),
            )

    if not isinstance(config, HiveConfig) or config.mode != "enforced":
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("pilot_class_invalid",),
        )
    if (
        not isinstance(classes, Mapping)
        or any(type(value) is not AgentClassProfile for value in classes.values())
        or type(model_registry) is not ModelPolicyRegistry
    ):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_policy_invalid",),
        )
    class_id = _pilot_class_id(config, classes)
    if class_id is None:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("pilot_class_ambiguous",),
        )
    try:
        class_policies, model_policies = policies_from_catalogs(classes, model_registry)
    except Exception:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_policy_invalid",),
        )
    class_policy = next(
        (item for item in class_policies if item.class_id == class_id), None
    )
    if (
        class_policy is None
        or class_policy.default_lifecycle != "persistent"
        or class_policy.allowed_lifecycles != ("persistent",)
    ):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("pilot_class_invalid",),
        )

    authorities = pool_authorities
    if type(authorities) is not tuple or any(
        type(authority) is not PoolAuthorityV2 for authority in authorities
    ):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("pool_authority_missing",),
        )
    authority_keys = tuple(
        (item.account_id, item.pool_id, item.provider) for item in authorities
    )
    if len(set(authority_keys)) != len(authority_keys):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("pool_authority_ambiguous",),
        )
    if not authorities:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("pool_authority_missing",),
        )

    projection = model_invocability
    if not isinstance(projection, ModelInvocabilityProjectionV1):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_missing",),
        )
    if projection.status == "unattested":
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_missing",),
        )
    if projection.status == "stale":
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="stale",
            reason_codes=("model_capability_stale",),
        )
    if projection.status != "complete" or type(projection.capabilities) is not tuple:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_invalid",),
        )
    if any(type(item) is not ModelInvocabilityV1 for item in projection.capabilities):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_invalid",),
        )
    capability_keys = tuple(
        (item.account_id, item.model_id, item.runner_id)
        for item in projection.capabilities
    )
    if len(capability_keys) != len(set(capability_keys)):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_conflicting",),
        )
    if not projection.capabilities:
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_missing",),
        )

    model_routes = {
        model.model_id: route
        for model in model_policies
        if (route := _pilot_model_route(class_policy, model, model_registry)) is not None
    }
    leadership_routes = set(model_routes.values())
    missing_model_evidence = False
    matched_mapping = False
    unready_pool = False
    uninvocable = False
    invalid_model_capability = False
    policy_mismatch = False
    candidates = 0
    for authority in authorities:
        if authority.hive_available is not True or (
            current_accounts is not None
            and authority.account_id not in current_accounts
        ):
            unready_pool = True
            continue
        if (
            authority.persistent_leadership_eligible is not True
            or authority.long_running_leadership_eligible is not True
            or "persistent" not in authority.allowed_lifecycles
        ):
            unready_pool = True
            continue
        if (
            authority.reasoning_minimum not in REASONING_RANK
            or authority.reasoning_maximum not in REASONING_RANK
            or REASONING_RANK[authority.reasoning_minimum]
            > REASONING_RANK[authority.reasoning_maximum]
            or REASONING_RANK[authority.reasoning_minimum]
            > REASONING_RANK[class_policy.min_reasoning]
            or REASONING_RANK[authority.reasoning_maximum]
            < REASONING_RANK[class_policy.max_reasoning]
        ):
            policy_mismatch = True
            continue
        account_capabilities = tuple(
            capability for capability in projection.capabilities
            if capability.account_id == authority.account_id
        )
        unproven_routes = leadership_routes.intersection(
            (authority.provider, family) for family in authority.allowed_model_families
        )
        for capability in account_capabilities:
            matched_mapping = True
            route = model_routes.get(capability.model_id)
            if (
                route is None
                or route[0] != authority.provider
                or route[1] not in authority.allowed_model_families
            ):
                policy_mismatch = True
                definition = model_registry.get_exact(capability.model_id)
                if (
                    definition is None
                    or (definition.provider, definition.family) in leadership_routes
                ):
                    invalid_model_capability = True
                continue
            unproven_routes.discard(route)
            if (
                capability.meter_visible is not True
                or capability.catalog_visible is not True
                or capability.supported_in_api is not True
            ):
                policy_mismatch = True
                invalid_model_capability = True
                continue
            if capability.runner_invocable is not True:
                uninvocable = True
                continue
            candidates += 1
        missing_model_evidence |= bool(unproven_routes)

    if candidates:
        return _global_pilot_readiness(
            pilot="ready",
            generation_id=generation_id,
            freshness="fresh",
            candidate_count=candidates,
        )
    if missing_model_evidence and not (uninvocable or invalid_model_capability):
        return _global_pilot_readiness(
            pilot="blocked",
            generation_id=generation_id,
            freshness="fresh",
            reason_codes=("model_capability_missing",),
        )
    reasons: list[str] = []
    if not matched_mapping:
        reasons.append("candidate_mapping_conflict")
    if unready_pool:
        reasons.append("pool_authority_unready")
    if uninvocable:
        reasons.append("model_uninvocable")
    if policy_mismatch:
        reasons.append("model_policy_mismatch")
    if not reasons:
        reasons.append("candidate_missing")
    return _global_pilot_readiness(
        pilot="blocked",
        generation_id=generation_id,
        freshness="fresh",
        reason_codes=tuple(reasons),
    )


def global_pilot_readiness_from_evidence(
    evidence: object,
    *,
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    model_registry: ModelPolicyRegistry,
    now: Callable[[], datetime] | None = None,
) -> GlobalPilotReadinessV1:
    """Reject caller-supplied evidence; only the controlled reader path projects readiness."""

    del evidence, config, classes, model_registry, now
    return _unknown_global_pilot_readiness("usage_unattested")


def _wait_for_hourly_owner(deadline: float | None) -> bool:
    if deadline is None:
        return False
    remaining = deadline - monotonic()
    if remaining <= 0:
        return False
    sleep(min(remaining, _HOURLY_OWNER_POLL_SECONDS))
    return monotonic() < deadline


def _read_global_pilot_readiness_for_config(
    *,
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    model_registry: ModelPolicyRegistry,
    now: Callable[[], datetime] | None,
    wait_for_usage_publisher: bool = False,
    deadline: float | None = None,
) -> GlobalPilotReadinessV1:
    if wait_for_usage_publisher and deadline is None:
        deadline = monotonic() + _HOURLY_OWNER_WAIT_SECONDS
    observed_now = _pool_evidence_now(now)
    if observed_now is None:
        return _unknown_global_pilot_readiness("usage_invalid")
    reader_result = read_usage_evidence_v2(clock=lambda: observed_now)
    while (
        type(reader_result) is UsageEvidenceV2
        and reader_result.status == "busy"
        and deadline is not None
        and _wait_for_hourly_owner(deadline)
    ):
        retry_now = _pool_evidence_now(now)
        if retry_now is None:
            return _unknown_global_pilot_readiness("usage_invalid")
        retried = read_usage_evidence_v2(clock=lambda: retry_now)
        if monotonic() >= deadline:
            break
        observed_now, reader_result = retry_now, retried
    if type(reader_result) is not UsageEvidenceV2:
        return _unknown_global_pilot_readiness("usage_unattested")
    return _global_pilot_readiness_for_reader_fields(
        evidence=reader_result,
        pool_authorities=reader_result.pool_authorities,
        model_invocability=reader_result.model_invocability,
        generation_id=reader_result.generation_id,
        config=config,
        classes=classes,
        model_registry=model_registry,
        now=lambda: observed_now,
    )


def read_global_pilot_readiness(
    *, now: Callable[[], datetime] | None = None
) -> GlobalPilotReadinessV1:
    """Read the canonical runtime configuration and the real V2 reader once."""

    try:
        layout = RuntimeLayout.from_module_path(Path(__file__))
        classes_snapshot = load_agent_class_catalog_snapshot_bytes(
            layout.read_attested_file("codex-agent-classes.json")
        )
        config = load_hive_config_bytes(
            layout.read_attested_file("codex-hive.json"), classes_snapshot.classes
        )
        model_registry = load_model_policy_bytes(
            layout.read_attested_file("codex-model-policy.json")
        )
    except (HiveConfigError, LayoutError, OSError, TypeError, ValueError):
        return _unknown_global_pilot_readiness("model_policy_invalid")
    return _read_global_pilot_readiness_for_config(
        config=config,
        classes=classes_snapshot.classes,
        model_registry=model_registry,
        now=now,
    )


def enforced_pilot_gate(
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    supplied_pool_attestation: object | None = None,
    *,
    now: Callable[[], datetime] | None = None,
) -> dict[str, object]:
    """Block static Pilot/Hive authority until an immutable request binding exists."""

    if not isinstance(config, HiveConfig) or not isinstance(classes, Mapping):
        return {
            "allowed": False,
            "reason_code": "pilot_config_invalid",
            "raw_output": "not_returned",
        }
    repositories = tuple(config.repositories)
    principals = tuple(config.principals)
    repository_ok = (
        config.mode == "enforced"
        and len(repositories) == 1
        and repositories[0].get("repo_id") == _PILOT_REPOSITORY
        and repositories[0].get("remote_identity") in _PILOT_CONFIRMED_REMOTES
        and repositories[0].get("default_branch") == "main"
        and isinstance(repositories[0].get("config_digest"), str)
        and _DIGEST_RE.fullmatch(repositories[0]["config_digest"]) is not None
    )
    principal_rows = {
        row.get("principal_id"): row for row in principals if isinstance(row, Mapping)
    }
    principals_ok = (
        set(principal_rows) == {"godbee-main", _PILOT_QUEEN}
        and principal_rows.get("godbee-main", {}).get("class_id") == "gottbiene"
        and principal_rows.get("godbee-main", {}).get("parent_principal_id") is None
        and principal_rows.get("godbee-main", {}).get("repo_id") is None
        and principal_rows.get(_PILOT_QUEEN, {}).get("class_id") == "koenigin"
        and principal_rows.get(_PILOT_QUEEN, {}).get("parent_principal_id")
        == "godbee-main"
        and principal_rows.get(_PILOT_QUEEN, {}).get("repo_id") == _PILOT_REPOSITORY
    )
    flags_ok = set(config.feature_flags) == _PILOT_FEATURE_FLAGS and all(
        value is False for value in config.feature_flags.values()
    )
    queen = classes.get("koenigin")
    queen_ok = (
        isinstance(queen, AgentClassProfile)
        and queen.allowed_model_families == ("sol",)
        and queen.min_reasoning == queen.max_reasoning == "max"
        and queen.public_lifecycle == "persistent"
        and queen.allowed_lifecycles == ("persistent",)
    )
    structural_ok = repository_ok and principals_ok and flags_ok and queen_ok
    if not structural_ok:
        return {
            "allowed": False,
            "reason_code": "pilot_config_invalid",
            "raw_output": "not_returned",
        }
    if supplied_pool_attestation is not None:
        return {
            "allowed": False,
            "reason_code": "pilot_account_attestation_invalid",
            "raw_output": "not_returned",
        }
    observed_now = _pool_evidence_now(now)
    if observed_now is None:
        return {
            "allowed": False,
            "reason_code": "pilot_account_attestation_missing",
            "raw_output": "not_returned",
        }
    return {
        "allowed": False,
        "reason_code": "pilot_account_attestation_invalid",
        "raw_output": "not_returned",
    }


def _existing_state_kind(path: Path) -> str:
    try:
        current = path.lstat()
    except FileNotFoundError:
        return "not_configured"
    except OSError:
        return "unavailable"
    if stat.S_ISLNK(current.st_mode) or not stat.S_ISDIR(current.st_mode):
        return "invalid"
    if current.st_uid != os.geteuid() or stat.S_IMODE(current.st_mode) != 0o700:
        return "invalid"
    try:
        lock = (path / ".hive-state.lock").lstat()
    except FileNotFoundError:
        return "unavailable"
    except OSError:
        return "unavailable"
    if (
        stat.S_ISLNK(lock.st_mode)
        or not stat.S_ISREG(lock.st_mode)
        or lock.st_nlink != 1
        or lock.st_uid != os.geteuid()
        or stat.S_IMODE(lock.st_mode) != 0o600
    ):
        return "invalid"
    return "ready"


def _validate_runtime_image_repository_evidence(
    layout: RuntimeLayout, config: HiveConfig
) -> None:
    """Prove that configured logical repositories belong to one image generation.

    The image generation attests the baseline. Host storage bindings from
    the accepted checkpoint are independently checked against live protection.
    """

    if not isinstance(layout, RuntimeLayout) or not isinstance(config, HiveConfig):
        raise HiveRuntimeError("invalid_runtime_image_evidence")
    for repository in config.repositories:
        if not isinstance(repository, Mapping) or not isinstance(
            repository.get("repo_id"), str
        ):
            raise HiveRuntimeError("invalid_runtime_image_evidence")
    validate_runtime_metadata(layout)


def _verify_runtime_image_principal_evidence(
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    state_root: Path,
) -> None:
    """Read state/principal parity without constructing runtime authority."""

    state = HiveStateStore(state_root, read_only=True)
    principals = PrincipalRegistry(state)
    _verify_principal_parity(principals, _expected_principals(config, classes))
    capabilities: dict[str, frozenset[str]] = {}
    for profile in classes.values():
        current = frozenset(profile.capabilities)
        previous = capabilities.get(profile.authority_profile)
        if previous is not None and previous != current:
            raise HiveRuntimeError("authority_profile_capability_conflict")
        capabilities[profile.authority_profile] = current


def read_hive_runtime_evidence(
    *,
    catalog_path: Path | None = None,
    config_path: Path | None = None,
    state_root: Path | None = None,
    repository_roots: Mapping[str, Path] | None = None,
    dynamic_account_evidence: object | None = None,
    now: Callable[[], datetime] | None = None,
    wait_for_usage_publisher: bool = False,
    wait_for_vault_owner: bool = False,
) -> HiveRuntimeEvidence:
    """Read a canonical Hive projection without creating or repairing state."""

    use_runtime_image = (
        catalog_path is None and config_path is None and repository_roots is None
    )
    deadline = (
        monotonic() + _HOURLY_OWNER_WAIT_SECONDS if wait_for_vault_owner else None
    )
    state_root = state_root or _default_hive_state_root()
    if not use_runtime_image:
        repository_root = _default_repository_root()
        catalog_path = catalog_path or repository_root / "codex-agent-classes.json"
        config_path = config_path or repository_root / "codex-hive.json"
    empty = {
        "schema_version": 1,
        "mode": "disabled",
        "config_digest": None,
        "catalog_digest": None,
        "repository": "unavailable",
        "principal": "unavailable",
        "authority": "fail_closed",
        "state": "unavailable",
        "pilot": "blocked",
        "reason_codes": (),
        "repository_count": 0,
        "principal_count": 0,
    }
    if (
        not isinstance(state_root, Path)
        or not state_root.is_absolute()
        or (
            not use_runtime_image
            and (
                not isinstance(catalog_path, Path)
                or not catalog_path.is_absolute()
                or not isinstance(config_path, Path)
                or not config_path.is_absolute()
            )
        )
    ):
        return HiveRuntimeEvidence(
            **{**empty, "reason_codes": ("hive_runtime_unavailable",)}
        )
    try:
        model_registry: ModelPolicyRegistry
        if use_runtime_image:
            layout = RuntimeLayout.from_module_path(Path(__file__))
            inputs = layout.read_attested_files(
                (
                    "codex-agent-classes.json",
                    "codex-hive.json",
                    "codex-model-policy.json",
                ),
                optional=(MAINTENANCE_CONFIG_NAME,),
            )
            snapshot = load_agent_class_catalog_snapshot_bytes(
                inputs["codex-agent-classes.json"]
            )
            baseline = load_hive_config_bytes(
                inputs["codex-hive.json"], snapshot.classes
            )
            maintenance = (
                load_maintenance_declarations(
                    layout.root / MAINTENANCE_CONFIG_NAME,
                    snapshot.classes,
                    read=lambda path: inputs[path.name],
                )
                if MAINTENANCE_CONFIG_NAME in inputs
                else None
            )
            busy_error = None
            while True:
                try:
                    config, registration = select_protected_runtime_config(
                        baseline, snapshot.classes, maintenance=maintenance
                    )
                    if registration is not None:
                        with _open_runtime_protection(config, allow_unavailable_projects=True):
                            pass
                except VaultProtectionError as error:
                    if str(
                        error
                    ) != "vault_protection_owner_busy" or not _wait_for_hourly_owner(
                        deadline
                    ):
                        raise
                    busy_error = error
                else:
                    if (
                        busy_error is not None
                        and deadline is not None
                        and monotonic() >= deadline
                    ):
                        raise busy_error
                    break
            _validate_runtime_image_repository_evidence(layout, config)
            model_registry = load_model_policy_bytes(inputs["codex-model-policy.json"])
        else:
            assert isinstance(catalog_path, Path) and isinstance(config_path, Path)
            snapshot = load_agent_class_catalog_snapshot(catalog_path)
            config = load_hive_config(config_path, snapshot.classes)
            model_registry = load_model_policy(
                _default_repository_root() / "codex-model-policy.json"
            )
    except (HiveConfigError, LayoutError, OSError, TypeError, ValueError) as error:
        if (
            isinstance(error, VaultProtectionError)
            and str(error) == "vault_protection_owner_busy"
        ):
            return HiveRuntimeEvidence(
                **{**empty, "reason_codes": ("vault_protection_owner_busy",)},
                global_pilot_readiness=_unknown_global_pilot_readiness(
                    "vault_protection_owner_busy"
                ),
            )
        return HiveRuntimeEvidence(
            **{**empty, "reason_codes": ("hive_config_unavailable",)}
        )

    if dynamic_account_evidence is not None:
        global_pilot_readiness = _unknown_global_pilot_readiness("usage_unattested")
    else:
        global_pilot_readiness = _read_global_pilot_readiness_for_config(
            config=config,
            classes=snapshot.classes,
            model_registry=model_registry,
            now=now,
            wait_for_usage_publisher=wait_for_usage_publisher,
            deadline=deadline if wait_for_usage_publisher else None,
        )

    state_kind = _existing_state_kind(state_root)
    repository_kind = "not_configured" if not config.repositories else "unavailable"
    principal_kind = (
        "not_configured"
        if not config.principals
        else ("not_configured" if state_kind == "not_configured" else state_kind)
    )
    reasons: list[str] = []
    if not config.repositories:
        reasons.append("repository_not_configured")
    elif not use_runtime_image and repository_roots is None:
        reasons.append("repository_root_unavailable")
    if not config.principals:
        reasons.append("principal_not_configured")
    if state_kind == "not_configured":
        reasons.append("state_not_configured")
    elif state_kind != "ready":
        reasons.append(
            "state_unavailable" if state_kind == "unavailable" else "state_invalid"
        )

    if config.repositories and use_runtime_image:
        repository_kind = "ready"
    elif config.repositories and repository_roots is not None:
        try:
            repositories = _build_repositories(
                config, dict(repository_roots), allow_unavailable_projects=True,
            )
            with repositories:
                available = [
                    binding["repo_id"] for binding in config.repositories
                    if binding["repo_id"] not in repositories._unavailable_bindings
                ]
                if not available or not all(repositories.validate(repo_id).allowed for repo_id in available):
                    raise HiveRuntimeError("hive_repository_invalid")
            repository_kind = "ready"
        except (HiveRuntimeError, OSError, TypeError, ValueError):
            repository_kind = "invalid"
            reasons.append("repository_invalid")

    diagnostics_ready = False
    if state_kind == "ready" and repository_kind == "ready" and config.principals:
        try:
            if use_runtime_image:
                _verify_runtime_image_principal_evidence(
                    config, snapshot.classes, state_root
                )
            else:
                with build_hive_runtime(
                    config,
                    snapshot.classes,
                    repository_roots=dict(repository_roots or {}),
                    state_root=state_root,
                    materialize_principals=False,
                    now=now,
                    read_only=True,
                ):
                    pass
            diagnostics_ready = True
        except (
            HiveRuntimeError,
            HiveStateError,
            HiveEventError,
            OSError,
            TypeError,
            ValueError,
        ):
            reasons.append("hive_runtime_invalid")
            principal_kind = "invalid"

    if diagnostics_ready:
        repository_kind = "ready"
        principal_kind = "ready"
        state_kind = "ready"
        repository_count = len(config.repositories)
        principal_count = len(config.principals)
    else:
        repository_count = len(config.repositories)
        principal_count = (
            len(config.principals) if state_kind == "ready" and config.principals else 0
        )
    reasons = list(dict.fromkeys(reasons))
    if dynamic_account_evidence is not None:
        enforced_pilot_gate(
            config,
            snapshot.classes,
            dynamic_account_evidence,
            now=now,
        )
    # GlobalPilotReadinessV1 is diagnostic evidence only.  It is never passed
    # to the concrete gate and cannot turn runtime authority green.
    authority = "fail_closed"
    return HiveRuntimeEvidence(
        schema_version=1,
        mode=config.mode,
        config_digest=config.digest,
        catalog_digest=snapshot.digest,
        repository=repository_kind,
        principal=principal_kind,
        authority=authority,
        state=state_kind,
        pilot=global_pilot_readiness.pilot,
        reason_codes=tuple(_bounded_reason(code) for code in reasons),
        mutation_performed=False,
        repository_count=repository_count,
        principal_count=principal_count,
        global_pilot_readiness=global_pilot_readiness,
    )


@dataclass(frozen=True, slots=True)
class HiveRuntime:
    """One coherent, private authority/repository/principal runtime bundle."""

    config: HiveConfig
    classes: Mapping[str, AgentClassProfile]
    state: HiveStateStore
    principals: PrincipalRegistry
    repositories: RepositoryRegistry
    authority: AuthorityEngine
    events: HiveEventStore
    catalog_digest: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.config, HiveConfig) or not isinstance(
            self.classes, Mapping
        ):
            raise HiveRuntimeError("invalid_hive_runtime")
        if not isinstance(self.state, HiveStateStore) or not isinstance(
            self.principals, PrincipalRegistry
        ):
            raise HiveRuntimeError("invalid_hive_runtime")
        if not isinstance(self.repositories, RepositoryRegistry) or not isinstance(
            self.authority, AuthorityEngine
        ):
            raise HiveRuntimeError("invalid_hive_runtime")
        if not isinstance(self.events, HiveEventStore):
            raise HiveRuntimeError("invalid_hive_runtime")
        if self.catalog_digest is not None and not _is_catalog_digest(
            self.catalog_digest
        ):
            raise HiveRuntimeError("invalid_hive_runtime")

    def public_status(self) -> dict[str, object]:
        """Return bounded status without roots, remotes, grants, or secrets."""

        return {
            "schema_version": 1,
            "mode": self.config.mode,
            "principal_count": len(self.principals.list(limit=256)),
            "repository_count": len(self.config.repositories),
            "feature_flags": dict(self.config.feature_flags),
            "raw_output": "not_returned",
        }

    @contextlib.contextmanager
    def hold_lifecycle_project_accesses(self, *, allow_unavailable: bool = False):
        """Hold the configured project's existing StorageAccess owners together.

        This is not a freshness lease or lifecycle admission capability.
        """
        registry = self.repositories
        self.config.revalidate_digest()
        expected = tuple(sorted(row["repo_id"] for row in self.config.repositories))
        if (
            not expected
            or len(expected) != len(set(expected))
            or set(expected) != set(registry._bindings)
            or registry._config_generation != self.config.digest
        ):
            raise HiveRuntimeError("lifecycle_project_set_unavailable")
        generation = registry.storage_generation
        live = tuple(
            repo_id for repo_id in expected
            if not allow_unavailable or repo_id not in registry._unavailable_bindings
        )
        with contextlib.ExitStack() as stack:
            accesses = {}
            locations = {}
            bindings = {}
            # Finish this mount observation before the caller can change state.
            with _hold_mount_observation():
                for repo_id in live:
                    binding = registry.get(repo_id)
                    if binding.common_git_identity is None:
                        raise HiveRuntimeError("lifecycle_project_binding_unavailable")
                    access = stack.enter_context(
                        registry.storage_access(
                            repo_id,
                            common_git_identity=binding.common_git_identity.key,
                            expected_generation=generation,
                        )
                    )
                    location = access.location("repo")
                    if location.relative_parts:
                        raise HiveRuntimeError("lifecycle_project_binding_unavailable")
                    location.dir_fd
                    accesses[repo_id] = access
                    locations[repo_id] = location
                    bindings[repo_id] = binding
            self.config.revalidate_digest()
            if registry.storage_generation != generation:
                raise HiveRuntimeError("lifecycle_project_generation_changed")

            yield MappingProxyType(accesses)
            if set(expected) != set(registry._bindings) or any(
                registry._bindings[repo_id] != bindings[repo_id] for repo_id in live
            ):
                raise HiveRuntimeError("lifecycle_project_set_changed")
            with _hold_mount_observation():
                for repo_id in live:
                    locations[repo_id].revalidate()
            self.config.revalidate_digest()
            if registry.storage_generation != generation:
                raise HiveRuntimeError("lifecycle_project_generation_changed")

    def bind_lifecycle_source(self, source):
        """Bind an explicit held owner adapter; no product adapter is supplied."""
        from the_hive.hive.lifecycle_owner import (
            HostLifecycleSource,
            LifecycleCoordinator,
            LifecycleSourceLifetime,
        )

        if getattr(self.state, "_lifecycle_coordinator", None) is not None:
            raise HiveRuntimeError("lifecycle_source_already_bound")
        if (
            not isinstance(source, LifecycleSourceLifetime)
            or self.repositories._lifecycle_source_lifetime is not source
        ):
            raise HiveRuntimeError("lifecycle_source_requires_initialization")
        if type(source.source) is HostLifecycleSource and (
            source.source.config.digest != self.config.digest
            or source.source.state_root != self.state._root
            or source.source.local_state.physical_identity
            != self.state.physical_identity
        ):
            raise HiveRuntimeError("lifecycle_source_binding_changed")
        source.revalidate()
        coordinator = LifecycleCoordinator(self, source)
        coordinator.bind_unavailable_projects()
        self.state._lifecycle_coordinator = coordinator
        return coordinator

    def close(self) -> None:
        """Release this bundle's Registry and fixed protection leases."""
        self.repositories.close()

    def __enter__(self) -> HiveRuntime:
        self.repositories._borrow_owner_context()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        try:
            if self.repositories._release_owner_context(close=False):
                self.close()
        except BaseException:
            if exc_type is None:
                raise


def _open_runtime_lifecycle_source(source, *, read_only: bool):
    from the_hive.hive.lifecycle_owner import (
        HostLifecycleSource,
        LifecycleSourceLifetime,
    )

    observation = type(source) is HostLifecycleSource and source.observation
    if observation and not read_only:
        raise HiveRuntimeError("lifecycle_read_only")
    if read_only and not observation:
        return None
    return LifecycleSourceLifetime(source).open()


def build_hive_runtime(
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    *,
    repository_roots: Mapping[str, Path],
    state_root: Path,
    materialize_principals: bool = False,
    read_only: bool = False,
    now: Callable[[], datetime] | None = None,
    lifecycle_source=None,
) -> HiveRuntime:
    """Build source-first when explicitly given a qualified owner adapter."""
    from the_hive.hive.state import lifecycle_source_scope

    if type(read_only) is not bool:
        raise HiveRuntimeError("invalid_hive_runtime_mode")
    if read_only and materialize_principals:
        raise HiveRuntimeError("read_only_runtime_materialization_forbidden")
    lifetime = None
    runtime = None
    if lifecycle_source is not None:
        lifetime = _open_runtime_lifecycle_source(lifecycle_source, read_only=read_only)
    try:
        # A regular read-only runtime never borrows a Source writer.
        with lifecycle_source_scope(lifetime):
            runtime = _build_hive_runtime_unbound(
                config,
                classes,
                repository_roots=repository_roots,
                state_root=state_root,
                materialize_principals=materialize_principals,
                read_only=read_only,
                now=now,
            )
        if lifetime is not None:
            runtime.repositories._lifecycle_source_lifetime = lifetime
            runtime.repositories._owns_lifecycle_source = True
            runtime.bind_lifecycle_source(lifetime)
        elif (
            not read_only
            and runtime.repositories._lifecycle_source_lifetime is not None
        ):
            runtime.bind_lifecycle_source(
                runtime.repositories._lifecycle_source_lifetime
            )
        return runtime
    except BaseException:
        if runtime is not None:
            try:
                runtime.close()
            except BaseException:
                pass
        if lifetime is not None:
            try:
                lifetime.close()
            except BaseException:
                pass
        raise


def _build_hive_runtime_unbound(
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    *,
    repository_roots: Mapping[str, Path],
    state_root: Path,
    materialize_principals: bool = False,
    read_only: bool = False,
    now: Callable[[], datetime] | None = None,
) -> HiveRuntime:
    """Assemble and verify one authoritative local runtime.

    ``materialize_principals`` is deliberately opt-in. With the default
    ``False`` the configured principal set must already exist with the exact
    configuration digest; missing or extra records deny the build. When it is
    enabled, only the configured principal records are created, in parent
    order, and the same parity check is applied afterwards.
    """

    if not isinstance(config, HiveConfig):
        raise HiveRuntimeError("invalid_hive_config")
    if not isinstance(classes, Mapping) or any(
        not isinstance(value, AgentClassProfile) for value in classes.values()
    ):
        raise HiveRuntimeError("invalid_hive_classes")
    if any(raw.get("class_id") not in classes for raw in config.principals):
        raise HiveRuntimeError("unknown_hive_principal_class")
    if not isinstance(repository_roots, Mapping):
        raise HiveRuntimeError("invalid_repository_roots")
    if not isinstance(state_root, Path) or not state_root.is_absolute():
        raise HiveRuntimeError("invalid_hive_state_root")
    if type(read_only) is not bool:
        raise HiveRuntimeError("invalid_hive_runtime_mode")
    if read_only and materialize_principals:
        raise HiveRuntimeError("read_only_runtime_materialization_forbidden")
    repositories = _build_repositories(
        config, repository_roots, allow_unavailable_projects=not materialize_principals
    )
    try:
        try:
            state = HiveStateStore(state_root, read_only=read_only)
        except HiveStateError as exc:
            raise HiveRuntimeError(str(exc)) from exc
        principals = PrincipalRegistry(state)
        expected = _expected_principals(config, classes)
        if materialize_principals:
            _materialize_principals(principals, expected)
        _verify_principal_parity(principals, expected)

        capabilities: dict[str, frozenset[str]] = {}
        for profile in classes.values():
            current = frozenset(profile.capabilities)
            previous = capabilities.get(profile.authority_profile)
            if previous is not None and previous != current:
                raise HiveRuntimeError("authority_profile_capability_conflict")
            capabilities[profile.authority_profile] = current
        authority = AuthorityEngine(
            AuthorityContext(principals, repositories, capabilities),
            state=state,
            now=now,
        )
        return HiveRuntime(
            config,
            dict(classes),
            state,
            principals,
            repositories,
            authority,
            HiveEventStore(state),
        )
    except BaseException:
        try:
            repositories.close()
        except BaseException:
            pass
        raise


def _compose_hive_runtime_from_catalog_snapshot(
    config: HiveConfig,
    snapshot: AgentClassCatalogSnapshot,
    *,
    repository_roots: Mapping[str, Path],
    state_root: Path,
    expected_catalog_digest: str | None = None,
    materialize_principals: bool = False,
    now: Callable[[], datetime] | None = None,
) -> HiveRuntime:
    if not isinstance(snapshot, AgentClassCatalogSnapshot):
        raise HiveRuntimeError("invalid_catalog_snapshot")
    if expected_catalog_digest is not None and not _is_catalog_digest(
        expected_catalog_digest
    ):
        raise HiveRuntimeError("catalog_digest_mismatch")
    if expected_catalog_digest is not None and not hmac.compare_digest(
        snapshot.digest, expected_catalog_digest
    ):
        raise HiveRuntimeError("catalog_digest_mismatch")
    runtime = build_hive_runtime(
        config,
        snapshot.classes,
        repository_roots=repository_roots,
        state_root=state_root,
        materialize_principals=materialize_principals,
        now=now,
    )
    return replace(runtime, classes=snapshot.classes, catalog_digest=snapshot.digest)


def _open_runtime_protection(config: HiveConfig, *, allow_unavailable_projects: bool = False):
    """Mandatory fixed-owner entry, before productive state or usable handles."""
    if config.schema_version != 3:
        # Legacy payloads remain readable for explicit migration. No bound
        # owner contract authorizes turning them into a protected runtime.
        raise HiveRuntimeError("runtime_protection_migration_required")
    lease = HiveStateStore.open_vault_protection_checkpoint()
    try:
        config.revalidate_digest()
        _check_vault_protection_metadata(config.vault_metadata, lease)
        _validate_protection_current(config, allow_unavailable_projects=allow_unavailable_projects)
        lease.revalidate()
        return lease
    except BaseException:
        try:
            lease.close()
        except BaseException:
            pass
        raise


def _build_repositories(
    config: HiveConfig, roots: Mapping[str, Path], *, allow_unavailable_projects: bool = False
) -> RepositoryRegistry:
    # Validate explicit host policy before any state can be materialized. The
    # provider builder rechecks this same configured digest at use/publication.
    with _open_runtime_protection(config, allow_unavailable_projects=allow_unavailable_projects):
        config.revalidate_digest()
        if config.host_instructions is not None:
            try:
                path, digest = _host_instructions_binding(config.host_instructions)
            except CommonPolicyError as exc:
                raise HiveRuntimeError("runtime_host_instructions_unavailable") from exc
            if path != str(config.host_instructions) or not hmac.compare_digest(
                digest, config.host_instructions_digest or ""
            ):
                raise HiveRuntimeError("runtime_host_instructions_changed")
        expected_ids = {str(raw.get("repo_id")) for raw in config.repositories}
        if set(roots) != expected_ids:
            raise HiveRuntimeError("repository_root_set_mismatch")
        bindings: list[RepositoryBinding] = []
        for raw in config.repositories:
            try:
                repo_id = raw["repo_id"]
                root = roots[repo_id]
                common_value = raw.get("common_git_identity")
                common_identity = (
                    common_value if type(common_value) is CommonGitIdentity else None
                )
                bindings.append(
                    RepositoryBinding(
                        repo_id,
                        raw["remote_identity"],
                        root,
                        raw["default_branch"],
                        raw["config_digest"],
                        project_container=(
                            Path(str(raw["project_container"]))
                            if "project_container" in raw
                            else None
                        ),
                        documentation_root=(
                            Path(str(raw["documentation_root"]))
                            if "documentation_root" in raw
                            else None
                        ),
                        common_git_identity=common_identity,
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise HiveRuntimeError("invalid_repository_binding") from exc
        registry = None
        try:
            config.revalidate_digest()
            registry = RepositoryRegistry(
                bindings,
                vault_roots=config.vault_roots,
                vault_metadata=config.vault_metadata,
                config_generation=config.digest,
                allow_unavailable_projects=allow_unavailable_projects,
            )
            with _hold_mount_observation():
                for binding in bindings:
                    if binding.project_container is not None and binding.repo_id not in registry._unavailable_bindings:
                        # Check each mapping before Hive state is materialized.
                        registry.resolve_storage_path(binding.repo_id, "repo")
            return registry
        except (OSError, TypeError, ValueError) as exc:
            if registry is not None:
                try:
                    registry.close()
                except BaseException:
                    pass
            raise HiveRuntimeError("invalid_repository_registry") from exc


def _expected_principals(
    config: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
) -> dict[str, Principal]:
    expected: dict[str, Principal] = {}
    for raw in config.principals:
        try:
            principal_id = raw["principal_id"]
            class_id = raw["class_id"]
            profile = classes[class_id]
            item = Principal(
                principal_id,
                class_id,
                raw["parent_principal_id"],
                profile.authority_profile,
                profile.scope_kind,
                raw["repo_id"],
                "active",
                config.digest,
                1,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise HiveRuntimeError("invalid_hive_principal") from exc
        if principal_id in expected:
            raise HiveRuntimeError("duplicate_hive_principal")
        expected[principal_id] = item
    return expected


def _materialize_principals(
    registry: PrincipalRegistry, expected: Mapping[str, Principal]
) -> None:
    remaining = dict(expected)
    while remaining:
        progress = False
        for principal_id, item in tuple(remaining.items()):
            if (
                item.parent_principal_id is not None
                and item.parent_principal_id in remaining
            ):
                continue
            try:
                current = registry.get(principal_id)
            except ValueError:
                registry.create(item)
            else:
                if current != replace(item, version=current.version):
                    raise HiveRuntimeError("hive_principal_state_mismatch")
            del remaining[principal_id]
            progress = True
        if not progress:
            raise HiveRuntimeError("hive_principal_parent_cycle")


def _verify_principal_parity(
    registry: PrincipalRegistry, expected: Mapping[str, Principal]
) -> dict[str, Principal]:
    actual = {item.principal_id: item for item in registry.list(limit=256)}
    if set(actual) != set(expected):
        raise HiveRuntimeError("hive_principal_set_mismatch")
    if any(
        actual[principal_id] != replace(item, version=actual[principal_id].version)
        for principal_id, item in expected.items()
    ):
        raise HiveRuntimeError("hive_principal_state_mismatch")
    return actual


_CONFIRMED_USAGE_MAIN = Path("/home/teladi/Projekte/codex-usage/repo")

_CONFIRMED_USAGE_CONTAINER = Path("/home/teladi/Projekte/codex-usage")


def _source_git_path(source: Path, *arguments: str) -> Path:
    value = RepositoryRegistry._git(source, *arguments)
    if value is None:
        raise HiveRuntimeError("source_git_binding_unavailable")
    path = Path(value)
    _validate_storage_root(path)
    if str(path) != value:
        raise HiveRuntimeError("source_git_path_noncanonical")
    return path


def _source_worktrees(common: Path) -> tuple[Path, ...]:
    # Git supplies the main worktree first. Never derive it from common.parent,
    # the current directory, a remote, or a configured project container.
    value = RepositoryRegistry._git(common, "worktree", "list", "--porcelain", "-z")
    if not value:
        raise HiveRuntimeError("source_worktree_binding_unavailable")
    roots = []
    for record in value.split("\0\0"):
        if not record:
            continue
        fields = record.split("\0")
        if not fields[0].startswith("worktree ") or "bare" in fields:
            raise HiveRuntimeError("source_worktree_binding_invalid")
        text = fields[0][9:]
        path = Path(text)
        _validate_storage_root(path)
        if str(path) != text or path in roots:
            raise HiveRuntimeError("source_worktree_binding_invalid")
        roots.append(path)
    if not roots:
        raise HiveRuntimeError("source_worktree_binding_unavailable")
    return tuple(roots)


class _SourceQualityExitStack(ExitStack):
    """Close every owned context without replacing the operation's failure."""

    def __exit__(self, exc_type, exc, traceback):
        try:
            result = super().__exit__(exc_type, exc, traceback)
        except BaseException:
            if exc is not None:
                raise exc.with_traceback(traceback)
            raise
        return False if exc is not None else result


class _SourceGuard:
    def __init__(
        self,
        helper: _SourceInput,
        source: _OpenedDirectory,
        common: CommonGitIdentity,
        owner: str,
        guard_id: str,
    ) -> None:
        if (
            type(owner) is not str
            or not owner
            or type(guard_id) is not str
            or re.fullmatch(r"[0-9a-f]{32}", guard_id) is None
        ):
            raise HiveRuntimeError("source_guard_invalid")
        self.helper, self.source, self.common = helper, source, common
        self.owner, self.guard_id = owner, guard_id
        self.observed = self._read()

    def _read(self) -> dict[str, object]:
        self.helper.revalidate()
        self.source.revalidate()
        # Use the existing central owner and its OS-user default state. There is
        # no state-root override, caller JSON, callback or alternate guard store.
        command = [
            sys.executable,
            str(self.helper.parent.path / self.helper.name),
            "status",
            "--repo",
            str(self.source.path),
        ]
        result = subprocess.run(
            command,
            cwd=self.source.path,
            env=dict(os.environ, HOME=pwd.getpwuid(os.getuid()).pw_dir),
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.helper.revalidate()
        self.source.revalidate()
        if result.returncode or len(result.stdout) > 2 * 1024 * 1024:
            raise HiveRuntimeError("source_guard_unavailable")
        try:
            document = json.loads(result.stdout)
            guards = document["guards"]
            if (
                document["schema_version"] != 1
                or document.get("format_guard") is not None
                or not isinstance(guards, list)
                or any(
                    not isinstance(row, dict)
                    or row.get("phase") not in {"work", "test", "freeze", "precommit"}
                    for row in guards
                )
            ):
                raise ValueError
            matches = [
                row
                for row in guards
                if row.get("guard_id") == self.guard_id
                and row.get("owner") == self.owner
            ]
            if (
                len(matches) != 1
                or matches[0].get("phase") not in {"test", "precommit"}
                or any(row.get("phase") == "work" for row in guards)
            ):
                raise ValueError
            expected = {
                "repository": str(self.source.path),
                "identity": self.common.key,
                "device": self.source.identity.device,
                "inode": self.source.identity.inode,
            }
            if matches[0].get("binding") != expected or (
                matches[0]["phase"] == "precommit" and len(guards) != 1
            ):
                raise ValueError
            return matches[0]
        except (ValueError, KeyError, TypeError):
            raise HiveRuntimeError("source_guard_scope_invalid") from None

    def revalidate(self) -> None:
        if self._read() != self.observed:
            raise HiveRuntimeError("source_guard_changed")


def _validate_quality_project_mount(container: _OpenedDirectory, path: Path) -> None:
    """Reopen every existing target component on the original project mount."""
    try:
        parts = path.relative_to(container.path).parts
    except ValueError:
        raise HiveRuntimeError("source_storage_scope_denied") from None
    opened = []
    try:
        container.revalidate()
        current = _open_data_directory(container.path)
        opened.append(current)
        if current.identity != container.identity or current.mount != container.mount:
            raise HiveRuntimeError("source_quality_container_changed")
        expected_mount = container.mount
        for part in parts:
            try:
                child = _open_data_child(current, part)
            except RepositoryError as error:
                if str(error) == "storage_root_unavailable":
                    break
                raise
            opened.append(child)
            if child.mount != expected_mount:
                raise HiveRuntimeError("source_quality_mount_mismatch")
            current = child
    finally:
        for directory in reversed(opened):
            directory.close()


@dataclass(frozen=True, slots=True)
class SourceQualityLocation:
    """Borrowed location; source, guard and storage fences are checked together."""

    _context: SourceQualityContext
    _location: StorageLocation

    @property
    def canonical_path(self) -> Path:
        self.revalidate()
        return self._location.canonical_path

    @property
    def relative_parts(self) -> tuple[str, ...]:
        self.revalidate()
        return self._location.relative_parts

    @property
    def generation(self) -> str:
        self.revalidate()
        return self._context.generation

    def revalidate(self) -> None:
        self._context.revalidate()
        self._location.revalidate()
        _validate_quality_project_mount(
            self._context._container, self._location.canonical_path
        )

    @property
    def dir_fd(self) -> int:
        self.revalidate()
        return self._location.dir_fd


@dataclass(frozen=True, slots=True)
class ConfirmedUsageQualityLocation:
    """A borrowed no-follow project directory and fixed remaining components."""

    _context: ConfirmedUsageQualityContext
    _directory: _OpenedDirectory
    _path: Path
    _remaining: tuple[str, ...]

    def revalidate(self) -> None:
        self._context.revalidate()
        self._directory.revalidate()
        _check_storage_chain(self._path, must_exist=False)
        _validate_quality_project_mount(self._context._container, self._path)

    @property
    def canonical_path(self) -> Path:
        self.revalidate()
        return self._path

    @property
    def relative_parts(self) -> tuple[str, ...]:
        self.revalidate()
        return self._remaining

    @property
    def generation(self) -> str:
        self.revalidate()
        return self._context.generation

    @property
    def dir_fd(self) -> int:
        self.revalidate()
        if self._directory.fd is None:
            raise HiveRuntimeError("source_context_closed")
        return self._directory.fd


class ConfirmedUsageQualityContext:
    """Quality-only capability for the explicitly confirmed codex-usage root.

    No Hive project ID, principal, admission, vault registration or second
    registry is inferred. A separate lifecycle owner controls mkdir and exec.
    """

    def __init__(
        self,
        source: _OpenedDirectory,
        container: _OpenedDirectory,
        common: CommonGitIdentity,
        git_directory: Path,
        guard: _SourceGuard,
        pins: list[_OpenedDirectory],
        inputs: list[_SourceInput],
        stack: ExitStack,
        run_id: str,
    ) -> None:
        self._source, self._container, self._common = source, container, common
        self._git_directory, self._guard = git_directory, guard
        self._pins, self._inputs, self._stack = pins, inputs, stack
        self._run_id = run_id
        self._generation = _metadata_digest(
            (common, tuple((p.path, p.identity, p.mount) for p in pins), run_id)
        )
        self._closed = False

    @property
    def source(self) -> Path:
        return self._source.path

    @property
    def main_source(self) -> Path:
        return _CONFIRMED_USAGE_MAIN

    @property
    def project_container(self) -> Path:
        return self._container.path

    @property
    def common_git_identity(self) -> CommonGitIdentity:
        return self._common

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def generation(self) -> str:
        return self._generation

    def revalidate(self) -> None:
        if self._closed:
            raise HiveRuntimeError("source_context_closed")
        for pin in self._pins:
            pin.revalidate()
        for item in self._inputs:
            item.revalidate()
        self._guard.revalidate()
        roots = _source_worktrees(self._common.path)
        if roots[0] != self.main_source or self.source not in roots:
            raise HiveRuntimeError("source_root_binding_changed")
        if (
            _source_git_path(self.source, "rev-parse", "--show-toplevel") != self.source
            or _source_git_path(
                self.source, "rev-parse", "--path-format=absolute", "--git-common-dir"
            )
            != self._common.path
            or _source_git_path(self.source, "rev-parse", "--absolute-git-dir")
            != self._git_directory
        ):
            raise HiveRuntimeError("source_git_binding_changed")

    @property
    def source_dir_fd(self) -> int:
        self.revalidate()
        if self._source.fd is None:
            raise HiveRuntimeError("source_context_closed")
        return self._source.fd

    def location(
        self, storage_class: StorageClass | str
    ) -> ConfirmedUsageQualityLocation:
        allowed = {
            StorageClass.ARTIFACTS: (".hive", "artifacts", self.run_id),
            StorageClass.TMP_DISK: (".hive", "tmp", self.run_id, "disk"),
            StorageClass.CACHE: (".hive", "cache"),
        }
        try:
            parts = allowed[StorageClass(storage_class)]
        except (KeyError, TypeError, ValueError):
            raise HiveRuntimeError("source_storage_scope_denied") from None
        self.revalidate()
        path = self.project_container.joinpath(*parts)
        _check_storage_chain(path, must_exist=False)
        current = self._container
        remaining: tuple[str, ...] = ()
        for index, part in enumerate(parts):
            try:
                child = _open_data_child(current, part)
            except RepositoryError as error:
                if str(error) != "storage_root_unavailable":
                    raise
                remaining = parts[index:]
                break
            self._stack.callback(child.close)
            self._pins.append(child)
            if child.mount != self._container.mount:
                raise HiveRuntimeError("source_quality_mount_mismatch")
            current = child
        self.revalidate()
        return ConfirmedUsageQualityLocation(self, current, path, remaining)

    def prepare_quality_run(
        self, *, lifecycle: object, scope_owner: object, runtime_layout: RuntimeLayout
    ) -> object:
        from the_hive.resource_cgroup import SystemdDirectChildScopeOwner
        from the_hive.runtime_process import ProjectProducer
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        if (
            type(lifecycle) is not WorktreeLifecycleStore
            or type(scope_owner) is not SystemdDirectChildScopeOwner
            or type(runtime_layout) is not RuntimeLayout
        ):
            raise HiveRuntimeError("source_quality_owner_invalid")
        self.revalidate()
        prepare = getattr(ProjectProducer, "prepare_source_quality", None)
        if not callable(prepare):
            raise HiveRuntimeError("source_quality_runner_interface_unavailable")
        return prepare(
            context=self,
            store=lifecycle,
            scope_owner=scope_owner,
            runtime_layout=runtime_layout,
        )


@contextmanager
def confirmed_usage_source_quality_context(
    source: Path, *, run_id: str, guard_owner: str, guard_id: str
) -> Iterator[ConfirmedUsageQualityContext]:
    """Open the explicitly confirmed second project's guarded source binding."""
    validate_identifier(run_id, field="quality_run")
    _validate_storage_root(source)
    with _SourceQualityExitStack() as stack:
        pins: list[_OpenedDirectory] = []
        inputs: list[_SourceInput] = []

        def pin(path: Path) -> _OpenedDirectory:
            value = _open_data_directory(path)
            pins.append(value)
            stack.callback(value.close)
            return value

        container = pin(_CONFIRMED_USAGE_CONTAINER)
        main = pin(_CONFIRMED_USAGE_MAIN)
        source_pin = pin(source)
        if main.mount != container.mount or source_pin.mount != container.mount:
            raise HiveRuntimeError("source_quality_mount_mismatch")
        if _source_git_path(source, "rev-parse", "--show-toplevel") != source:
            raise HiveRuntimeError("source_root_mismatch")
        common_path = _source_git_path(
            source, "rev-parse", "--path-format=absolute", "--git-common-dir"
        )
        if common_path != _CONFIRMED_USAGE_MAIN / ".git":
            raise HiveRuntimeError("source_repository_unregistered")
        common_pin = pin(common_path)
        common = CommonGitIdentity(
            common_path, common_pin.identity.device, common_pin.identity.inode
        )
        if (
            _source_worktrees(common_path)[0] != main.path
            or _source_git_path(main.path, "rev-parse", "--absolute-git-dir")
            != common_path
        ):
            raise HiveRuntimeError("source_main_binding_invalid")
        if source != main.path:
            collection = container.path / ".hive/worktrees"
            if source == collection or not source.is_relative_to(collection):
                raise HiveRuntimeError("source_worktree_outside_collection")
            marker = _SourceInput(source_pin, ".git")
            inputs.append(marker)
            stack.callback(marker.close)
        git_directory = _source_git_path(source, "rev-parse", "--absolute-git-dir")
        pin(git_directory)
        helper = _SourceInput(
            pin(_default_repository_root() / "scripts"), "the-hive-qlty-maintenance"
        )
        inputs.append(helper)
        stack.callback(helper.close)
        guard = _SourceGuard(helper, source_pin, common, guard_owner, guard_id)
        context = ConfirmedUsageQualityContext(
            source_pin,
            container,
            common,
            git_directory,
            guard,
            pins,
            inputs,
            stack,
            run_id,
        )
        try:
            context.revalidate()
            yield context
        finally:
            context._closed = True


class SourceQualityContext:
    """Source-quality scope only; no runtime, principals, producer or admission.

    Created by source_quality_context, which owns all handles. The qualified
    registry and StorageAccess remain private so this export exposes only this
    run's artifacts and disk locations. The lifecycle owner must independently
    register the producer before mkdir/exec and attest its actual end.
    """

    def __init__(
        self,
        config: HiveConfig,
        registry: RepositoryRegistry,
        binding: RepositoryBinding,
        source: _OpenedDirectory,
        common: CommonGitIdentity,
        git_directory: Path,
        guard: _SourceGuard,
        pins: list[_OpenedDirectory],
        inputs: list[_SourceInput],
        access: StorageAccess,
        run_id: str,
    ) -> None:
        self._common, self._run_id = common, run_id
        self._config, self._registry, self._binding = config, registry, binding
        self._container = registry._root_pins[binding.repo_id][0]
        self._source, self._git_directory, self._guard = source, git_directory, guard
        self._pins, self._inputs, self._access = pins, inputs, access
        self._closed = False

    @property
    def config_generation(self) -> str:
        return self._config.digest

    @property
    def repo_id(self) -> str:
        return self._binding.repo_id

    @property
    def main_source(self) -> Path:
        return self._binding.local_root

    @property
    def project_container(self) -> Path:
        if self._binding.project_container is None:
            raise HiveRuntimeError("source_storage_binding_missing")
        return self._binding.project_container

    @property
    def source(self) -> Path:
        return self._source.path

    @property
    def common_git_identity(self) -> CommonGitIdentity:
        return self._common

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def generation(self) -> str:
        return self._access.generation

    def revalidate(self) -> None:
        if self._closed:
            raise HiveRuntimeError("source_context_closed")
        self._config.revalidate_digest()
        if self._config.host_instructions is not None:
            path, digest = _host_instructions_binding(self._config.host_instructions)
            if path != str(self._config.host_instructions) or not hmac.compare_digest(
                digest, self._config.host_instructions_digest or ""
            ):
                raise HiveRuntimeError("runtime_host_instructions_changed")
        for pin in self._pins:
            pin.revalidate()
        for source in self._inputs:
            source.revalidate()
        self._guard.revalidate()
        roots = _source_worktrees(self.common_git_identity.path)
        if roots[0] != self.main_source or self.source not in roots:
            raise HiveRuntimeError("source_root_binding_changed")
        if (
            _source_git_path(self.source, "rev-parse", "--show-toplevel") != self.source
            or _source_git_path(
                self.source, "rev-parse", "--path-format=absolute", "--git-common-dir"
            )
            != self.common_git_identity.path
            or _source_git_path(self.source, "rev-parse", "--absolute-git-dir")
            != self._git_directory
        ):
            raise HiveRuntimeError("source_git_binding_changed")
        for root in {self.source, self.main_source}:
            remote = RepositoryRegistry._git(
                root, "config", "--get", "remote.origin.url"
            )
            if remote is None or _normalize_remote(remote) != _normalize_remote(
                self._binding.remote_identity
            ):
                raise HiveRuntimeError("source_remote_mismatch")
        self._access.revalidate()

    @property
    def source_dir_fd(self) -> int:
        self.revalidate()
        if self._source.fd is None:
            raise HiveRuntimeError("source_context_closed")
        return self._source.fd

    def location(self, storage_class: StorageClass | str) -> SourceQualityLocation:
        if not isinstance(storage_class, str) or storage_class not in {
            StorageClass.ARTIFACTS,
            StorageClass.TMP_DISK,
            StorageClass.CACHE,
        }:
            raise HiveRuntimeError("source_storage_scope_denied")
        self.revalidate()
        object_id = None if storage_class == StorageClass.CACHE else self.run_id
        location = SourceQualityLocation(
            self, self._access.location(storage_class, object_id=object_id)
        )
        location.revalidate()
        return location

    def prepare_quality_run(
        self, *, lifecycle: object, scope_owner: object, runtime_layout: RuntimeLayout
    ) -> object:
        """Hand the original quality binding to the existing hardened owner.

        The producer must retain and revalidate this very context, including
        its real guard, until the process family has ended and evidence is
        durable. No productive principal or repository admission is implied.
        """
        from the_hive.resource_cgroup import SystemdDirectChildScopeOwner
        from the_hive.runtime_process import ProjectProducer
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        if (
            type(lifecycle) is not WorktreeLifecycleStore
            or type(scope_owner) is not SystemdDirectChildScopeOwner
            or type(runtime_layout) is not RuntimeLayout
        ):
            raise HiveRuntimeError("source_quality_owner_invalid")
        self.revalidate()
        prepare = getattr(ProjectProducer, "prepare_source_quality", None)
        if not callable(prepare):
            raise HiveRuntimeError("source_quality_runner_interface_unavailable")
        return prepare(
            context=self,
            registry=self._registry,
            access=self._access,
            store=lifecycle,
            scope_owner=scope_owner,
            runtime_layout=runtime_layout,
        )

    def bind_persistent_authority(
        self, runtime: HiveRuntime, *, principal_id: str, binding_id: str
    ) -> QualityProducerAuthority:
        """Bind a live persisted principal execution without creating one.

        This does not start a producer or attest an assignment/session. The
        lifecycle owner must establish those separately and retain this object.
        """
        self.revalidate()
        if (
            type(runtime) is not HiveRuntime
            or runtime.repositories is not self._registry
        ):
            raise HiveRuntimeError("quality_runtime_registry_mismatch")
        if (
            runtime.config != self._config
            or runtime.principals._state is not runtime.state
        ):
            raise HiveRuntimeError("quality_runtime_authority_mismatch")
        principal = runtime.principals.get(principal_id)
        binding = runtime.principals.get_active_execution_binding(
            binding_id, principal_id, self.repo_id, now=datetime.now(UTC)
        )
        if principal.state != "active" or principal.repo_id != self.repo_id:
            raise HiveRuntimeError("quality_principal_mismatch")
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        lifecycle = WorktreeLifecycleStore(runtime.state)
        authority = QualityProducerAuthority(
            self, runtime, lifecycle, principal, binding
        )
        authority.revalidate()
        return authority


class QualityProducerAuthority:
    """Opaque, live source/guard and persisted-principal owner handoff.

    It does not expose the underlying registry/access to callers. Producer
    execution requires a lifecycle-owned integration that revalidates this
    same object throughout process execution and checks assignment/session.
    """

    def __init__(
        self,
        context: SourceQualityContext,
        runtime: HiveRuntime,
        lifecycle: object,
        principal: Principal,
        binding: ExecutionBinding,
    ) -> None:
        self._context = context
        self._runtime = runtime
        self._lifecycle = lifecycle
        self._principal = principal
        self._binding = binding
        self._state_identity = runtime.state.physical_identity

    def revalidate(self) -> None:
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        self._context.revalidate()
        runtime = self._runtime
        if (
            type(self._lifecycle) is not WorktreeLifecycleStore
            or self._lifecycle._state is not runtime.state
            or runtime.repositories is not self._context._registry
            or runtime.principals._state is not runtime.state
            or runtime.state.physical_identity != self._state_identity
            or runtime.config != self._context._config
        ):
            raise HiveRuntimeError("quality_runtime_authority_changed")
        principal = runtime.principals.get(self.principal_id)
        binding = runtime.principals.get_active_execution_binding(
            self.binding_id,
            self.principal_id,
            self._context.repo_id,
            now=datetime.now(UTC),
        )
        if principal != self._principal or binding != self._binding:
            raise HiveRuntimeError("quality_persistent_authority_changed")

    @property
    def principal_id(self) -> str:
        return self._principal.principal_id

    @property
    def binding_id(self) -> str:
        return self._binding.binding_id

    @property
    def dispatch_id(self) -> str | None:
        return self._binding.dispatch_id

    @property
    def source_context(self) -> SourceQualityContext:
        self.revalidate()
        return self._context


@contextmanager
def _standalone_quality_registry(config: HiveConfig, roots: Mapping[str, Path]):
    registry = _build_repositories(config, roots, allow_unavailable_projects=True)
    try:
        if not registry._unavailable_bindings:
            yield registry
            return
    finally:
        registry.close()

    # A standalone registry lacks the witnessed root bindings needed to
    # compute the same generation as the lifecycle writer during an outage.
    from the_hive.server import build_current_hive_runtime

    with build_current_hive_runtime(repository_roots=roots) as runtime:
        if runtime.config.digest != config.digest:
            raise HiveRuntimeError("quality_runtime_config_mismatch")
        yield runtime.repositories


@contextmanager
def source_quality_context(
    source: Path,
    *,
    run_id: str,
    guard_owner: str,
    guard_id: str,
    runtime: HiveRuntime | None = None,
    project_config: HiveConfig | None = None,
    project_registry: RepositoryRegistry | None = None,
) -> Iterator[SourceQualityContext]:
    """Open the existing source config/registry under a real quality guard.

    The module's existing root owner locates configuration; Git independently
    locates its physical main source and the target's main/worktree identity.
    An external project supplies its existing typed owner config and registry
    as a pair; a path, JSON, repo ID or guessed root map is not sufficient.
    No alternate state or admission bypass is accepted. The integration branch
    is permitted only in this quality scope.
    """
    validate_identifier(run_id, field="quality_run")
    _validate_storage_root(source)
    context = None
    with _SourceQualityExitStack() as stack:
        protection = stack.enter_context(
            HiveStateStore.open_vault_protection_checkpoint()
        )
        protection.require_accepted()
        pins: list[_OpenedDirectory] = []
        inputs: list[_SourceInput] = []

        def pin(path: Path) -> _OpenedDirectory:
            value = _open_data_directory(path)
            stack.callback(value.close)
            pins.append(value)
            return value

        def read(parent: _OpenedDirectory, name: str) -> _SourceInput:
            value = _SourceInput(parent, name)
            stack.callback(value.close)
            inputs.append(value)
            return value

        source_pin = pin(source)
        if _source_git_path(source, "rev-parse", "--show-toplevel") != source:
            raise HiveRuntimeError("source_root_mismatch")
        common_path = _source_git_path(
            source, "rev-parse", "--path-format=absolute", "--git-common-dir"
        )
        common_pin = pin(common_path)
        common = CommonGitIdentity(
            common_path, common_pin.identity.device, common_pin.identity.inode
        )
        owner_root = _default_repository_root()
        owner_common = _source_git_path(
            owner_root, "rev-parse", "--path-format=absolute", "--git-common-dir"
        )
        owner_main = pin(_source_worktrees(owner_common)[0])
        helper = read(pin(owner_root / "scripts"), "the-hive-qlty-maintenance")
        guard = _SourceGuard(helper, source_pin, common, guard_owner, guard_id)
        config_file = read(owner_main, "codex-hive.json")
        classes_file = read(owner_main, "codex-agent-classes.json")
        classes = load_agent_class_catalog_snapshot_bytes(classes_file.content)
        canonical_config = load_hive_config_bytes(config_file.content, classes.classes)
        _check_vault_protection_metadata(canonical_config.vault_metadata, protection)
        if canonical_config.digest != protection.record["config_generation"]:
            raise HiveRuntimeError("vault_protection_generation_mismatch")
        _validate_protection_current(canonical_config, allow_unavailable_projects=True)
        if (
            canonical_config.schema_version != 3
            or canonical_config.vault_metadata is None
        ):
            raise HiveRuntimeError("source_storage_binding_missing")
        if runtime is not None and type(runtime) is not HiveRuntime:
            raise HiveRuntimeError("quality_runtime_config_mismatch")
        if (project_config is None) != (project_registry is None) or (
            runtime is not None and project_config is not None
        ):
            raise HiveRuntimeError("quality_project_owner_mismatch")
        if project_config is not None and (
            type(project_config) is not HiveConfig
            or type(project_registry) is not RepositoryRegistry
        ):
            raise HiveRuntimeError("quality_project_owner_mismatch")
        config = (
            project_config
            if project_config is not None
            else canonical_config
            if runtime is None
            else runtime.config
        )
        if (
            type(config) is not HiveConfig
            or config.schema_version != 3
            or config.vault_metadata is None
        ):
            raise HiveRuntimeError("source_storage_binding_missing")
        config.revalidate_digest()
        _check_vault_protection_metadata(config.vault_metadata, protection)
        # Another project may use its existing owner-issued runtime/registry;
        # never infer its project ID or container from the source path. Its
        # protected vault projection must still match the canonical owner.
        if (
            config.vault_metadata.registry_source
            != canonical_config.vault_metadata.registry_source
            or config.vault_metadata.registry_identity
            != canonical_config.vault_metadata.registry_identity
            or config.vault_metadata.projection_digest
            != canonical_config.vault_metadata.projection_digest
            or config.vault_metadata.vaults != canonical_config.vault_metadata.vaults
        ):
            raise HiveRuntimeError("source_registered_vaults_mismatch")
        matches = [
            row
            for row in config.repositories
            if row.get("common_git_identity") == common
        ]
        if len(matches) != 1:
            raise HiveRuntimeError(
                "source_repository_ambiguous"
                if matches
                else "source_repository_unregistered"
            )
        roots = {
            str(row["repo_id"]): Path(str(row["project_container"])) / "repo"
            for row in config.repositories
        }
        target_repo_id = str(matches[0]["repo_id"])
        main = _source_worktrees(common.path)[0]
        main_pin = pin(main)
        if (
            main != roots[target_repo_id]
            or _source_git_path(main, "rev-parse", "--show-toplevel") != main
            or _source_git_path(main, "rev-parse", "--absolute-git-dir") != common.path
            or main / ".git" != common.path
        ):
            raise HiveRuntimeError("source_main_binding_invalid")
        main_pin.revalidate()
        if runtime is None and project_registry is None:
            registry = stack.enter_context(_standalone_quality_registry(config, roots))
        else:
            if project_registry is not None:
                registry = project_registry
            elif runtime is not None:
                registry = runtime.repositories
            else:
                raise HiveRuntimeError("quality_project_owner_mismatch")
            if (
                registry._closed
                or registry._config_generation != config.digest
                or registry._vault_metadata != config.vault_metadata
                or set(registry._bindings) != set(roots)
            ):
                raise HiveRuntimeError("quality_runtime_registry_mismatch")
            for row in config.repositories:
                registered = registry.get(str(row["repo_id"]))
                if (
                    registered.local_root != roots[registered.repo_id]
                    or registered.remote_identity != row["remote_identity"]
                    or registered.default_branch != row["default_branch"]
                    or registered.config_digest != row["config_digest"]
                    or registered.common_git_identity != row["common_git_identity"]
                    or registered.project_container
                    != Path(str(row["project_container"]))
                    or registered.documentation_root
                    != Path(str(row["documentation_root"]))
                ):
                    raise HiveRuntimeError("quality_runtime_registry_mismatch")
        binding = registry.get(target_repo_id)
        git_directory = _source_git_path(source, "rev-parse", "--absolute-git-dir")
        pin(git_directory)
        if source != binding.local_root:
            read(source_pin, ".git")
        access = stack.enter_context(
            registry.storage_access(binding.repo_id, common_git_identity=common.key)
        )
        if source != binding.local_root:
            collection = access.collection("worktrees")
            collection.revalidate()
            if source == collection.canonical_path or not source.is_relative_to(
                collection.canonical_path
            ):
                raise HiveRuntimeError("source_worktree_outside_collection")
        context = SourceQualityContext(
            config,
            registry,
            binding,
            source_pin,
            common,
            git_directory,
            guard,
            pins,
            inputs,
            access,
            run_id,
        )
        try:
            context.revalidate()
            yield context
        finally:
            context._closed = True


__all__ = [
    "GlobalPilotReadinessV1",
    "HiveRuntime",
    "HiveRuntimeError",
    "HiveRuntimeEvidence",
    "build_hive_runtime",
    "enforced_pilot_gate",
    "global_pilot_readiness_from_evidence",
    "read_global_pilot_readiness",
    "read_hive_runtime_evidence",
]

__all__ += [
    "SourceQualityContext",
    "ConfirmedUsageQualityContext",
    "source_quality_context",
    "confirmed_usage_source_quality_context",
]
