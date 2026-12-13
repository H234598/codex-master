"""Data-sparse Hive status aggregation helpers."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from the_hive.hive.messages import HiveMessage, HiveMessageError, record_child_report
from the_hive.hive.principals import PrincipalRegistry
from the_hive.hive.runtime import (
    GlobalPilotReadinessV1,
    HiveRuntimeEvidence,
    read_hive_runtime_evidence,
)

if TYPE_CHECKING:
    from the_hive.selection.reset_anchor import ProactiveAnchorSafetyStatus


_STATUS_RANK = {
    "unknown": 0,
    "planned": 1,
    "queued": 2,
    "completed": 10,
    "integrating": 20,
    "executing": 20,
    "paused": 30,
    "decision_required": 40,
    "blocked": 50,
    "failed": 60,
}
MAX_AGGREGATE_REPORTS = 256


def _runtime_evidence(
    runtime_evidence: HiveRuntimeEvidence | None,
) -> HiveRuntimeEvidence:
    if runtime_evidence is None:
        return read_hive_runtime_evidence()
    if not isinstance(runtime_evidence, HiveRuntimeEvidence):
        raise ValueError("invalid_hive_runtime_evidence")
    return runtime_evidence


def _global_pilot_readiness(
    evidence: HiveRuntimeEvidence,
    *,
    trusted_reader_projection: bool,
) -> GlobalPilotReadinessV1:
    if trusted_reader_projection and isinstance(
        evidence.global_pilot_readiness, GlobalPilotReadinessV1
    ):
        return evidence.global_pilot_readiness
    return GlobalPilotReadinessV1(
        pilot="blocked",
        generation_id=None,
        freshness="unknown",
        candidate_count=0,
        reason_codes=("usage_missing",),
    )


def hive_status(
    *,
    mode: str | None = None,
    counts: Mapping[str, int] | None = None,
    runtime_evidence: HiveRuntimeEvidence | None = None,
    global_pilot_readiness: GlobalPilotReadinessV1 | None = None,
) -> Mapping[str, object]:
    if mode is not None and mode not in {"disabled", "shadow", "enforced"}:
        raise ValueError("invalid_hive_mode")
    evidence = _runtime_evidence(runtime_evidence)
    # The argument is retained for compatibility but cannot override runtime evidence.
    readiness = _global_pilot_readiness(
        evidence, trusted_reader_projection=runtime_evidence is None
    )
    return _hive_status_payload(evidence, readiness, counts=counts)


def _hive_status_payload(
    evidence: HiveRuntimeEvidence,
    readiness: GlobalPilotReadinessV1,
    *,
    counts: Mapping[str, int] | None = None,
) -> Mapping[str, object]:
    values = (
        {
            "principals": evidence.principal_count,
            "repositories": evidence.repository_count,
        }
        if counts is None
        else dict(counts)
    )
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 0
        for value in values.values()
    ):
        raise ValueError("invalid_hive_counts")
    return {
        "schema_version": evidence.schema_version,
        "mode": evidence.mode,
        "counts": {
            key: values[key]
            for key in sorted(values)
            if isinstance(key, str) and len(key) <= 64
        },
        "authority": evidence.authority,
        "checks": evidence.checks,
        "repository": evidence.repository,
        "principal": evidence.principal,
        "state": evidence.state,
        "pilot": evidence.pilot,
        "reason_codes": list(evidence.reason_codes),
        "config_digest": evidence.config_digest,
        "catalog_digest": evidence.catalog_digest,
        "mutation_performed": evidence.mutation_performed,
        "raw_output": "not_returned",
        "global_pilot_readiness": readiness.public(),
    }


def godbee_status() -> Mapping[str, object]:
    return {
        "principal_class": "gottbiene",
        "direct_repository_writes": False,
        "open_requests": 0,
        "raw_output": "not_returned",
    }


def queen_list(
    *, offset: int, limit: int, registry: PrincipalRegistry | None = None
) -> Mapping[str, object]:
    if (
        isinstance(offset, bool)
        or not isinstance(offset, int)
        or offset < 0
        or isinstance(limit, bool)
        or not 1 <= limit <= 256
    ):
        raise ValueError("invalid_status_pagination")
    values = registry.list(offset=offset, limit=limit) if registry is not None else ()
    return {
        "items": [
            item.public() for item in values if item.class_id in {"koenigin", "queen"}
        ],
        "offset": offset,
        "limit": limit,
        "raw_output": "not_returned",
    }


def queen_status(
    queen_id: str, *, registry: PrincipalRegistry | None = None
) -> Mapping[str, object]:
    if registry is None:
        return {"queen_id": queen_id, "state": "unknown", "raw_output": "not_returned"}
    principal = registry.get(queen_id)
    if principal.class_id not in {"koenigin", "queen"}:
        raise ValueError("not_a_queen")
    return {
        "principal_id": principal.principal_id,
        "class_id": principal.class_id,
        "repo_id": principal.repo_id,
        "state": principal.state,
        "raw_output": "not_returned",
    }


def queue_status(
    *, offset: int, limit: int, items: Sequence[Mapping[str, object]] = ()
) -> Mapping[str, object]:
    if (
        isinstance(offset, bool)
        or not isinstance(offset, int)
        or offset < 0
        or isinstance(limit, bool)
        or not 1 <= limit <= 256
    ):
        raise ValueError("invalid_status_pagination")
    safe = tuple(item for item in items if isinstance(item, Mapping))
    return {
        "items": [dict(item) for item in safe[offset : offset + limit]],
        "offset": offset,
        "limit": limit,
        "raw_output": "not_returned",
    }


def admission_status(
    admission_id: str, *, state: str = "unknown"
) -> Mapping[str, object]:
    if not isinstance(admission_id, str) or not admission_id:
        raise ValueError("invalid_admission_id")
    return {
        "admission_id": admission_id,
        "state": state,
        "account_key": "not_returned",
        "scope": "not_returned",
        "raw_output": "not_returned",
    }


def hive_doctor(
    *,
    runtime_evidence: HiveRuntimeEvidence | None = None,
    global_pilot_readiness: GlobalPilotReadinessV1 | None = None,
) -> Mapping[str, object]:
    evidence = _runtime_evidence(runtime_evidence)
    # The argument is retained for compatibility but cannot override runtime evidence.
    readiness = _global_pilot_readiness(
        evidence, trusted_reader_projection=runtime_evidence is None
    )
    return _hive_doctor_payload(evidence, readiness)


def _hive_doctor_payload(
    evidence: HiveRuntimeEvidence, readiness: GlobalPilotReadinessV1
) -> Mapping[str, object]:
    return {
        "healthy": (
            evidence.authority == "ready"
            and evidence.pilot == "ready"
            and evidence.state == "ready"
            and evidence.repository == "ready"
            and evidence.principal == "ready"
        ),
        "mode": evidence.mode,
        "checks": evidence.checks,
        "repository": evidence.repository,
        "principal": evidence.principal,
        "state": evidence.state,
        "pilot": evidence.pilot,
        "reason_codes": list(evidence.reason_codes),
        "config_digest": evidence.config_digest,
        "catalog_digest": evidence.catalog_digest,
        "mutation_performed": evidence.mutation_performed,
        "raw_output": "not_returned",
        "global_pilot_readiness": readiness.public(),
    }


def hive_hourly_status_pair() -> Mapping[str, object]:
    """Render both diagnostics from the same verified owner observations."""

    evidence = read_hive_runtime_evidence(
        wait_for_usage_publisher=True, wait_for_vault_owner=True
    )
    readiness = _global_pilot_readiness(evidence, trusted_reader_projection=True)
    return {
        "status": _hive_status_payload(evidence, readiness),
        "doctor": _hive_doctor_payload(evidence, readiness),
    }


def selection_status() -> Mapping[str, object]:
    return {
        "mode": "preview_only",
        "eligible_candidates": 0,
        "raw_output": "not_returned",
    }


def proactive_anchor_status(
    *, safety: ProactiveAnchorSafetyStatus | None = None
) -> Mapping[str, object]:
    from the_hive.selection.reset_anchor import ProactiveAnchorSafetyStatus

    if safety is None:
        safety = ProactiveAnchorSafetyStatus(
            False,
            False,
            False,
            True,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
            False,
        )
    if not isinstance(safety, ProactiveAnchorSafetyStatus):
        raise ValueError("invalid_proactive_safety_status")
    return {
        "mode": "dry_run_only",
        "execute_reason_code": "selection_proactive_anchor_safety_gate",
        "safety": safety.public(),
        "raw_output": "not_returned",
    }


def _aggregate_reports(
    scope: str,
    scope_id: str,
    reports: Sequence[HiveMessage],
    *,
    field: str,
) -> Mapping[str, object]:
    if (
        not isinstance(scope_id, str)
        or not 1 <= len(scope_id) <= 128
        or any(ord(char) < 32 for char in scope_id)
    ):
        raise ValueError("invalid_aggregate_scope")
    if not isinstance(reports, (tuple, list)) or len(reports) > MAX_AGGREGATE_REPORTS:
        raise ValueError("invalid_aggregate_reports")
    reduced: list[Mapping[str, object]] = []
    for message in reports:
        if not isinstance(message, HiveMessage):
            raise HiveMessageError("invalid_child_report")
        if getattr(message, field) != scope_id:
            continue
        reduced.append(record_child_report(message))
    statuses = Counter(
        item["status"] for item in reduced if isinstance(item.get("status"), str)
    )
    status = max(
        statuses,
        key=lambda value: (_STATUS_RANK.get(value, 0), value),
        default="unknown",
    )
    correlations = sorted(
        {
            value
            for value in (item.get("correlation_id") for item in reduced)
            if isinstance(value, str)
        }
    )
    digests = sorted(
        {
            value
            for value in (item.get("payload_digest") for item in reduced)
            if isinstance(value, str)
        }
    )
    return {
        "scope": scope,
        f"{scope}_id": scope_id,
        "status": status,
        "report_count": len(reduced),
        "status_counts": {key: statuses[key] for key in sorted(statuses)},
        "blocked_count": sum(1 for item in reduced if item.get("blocked") is True),
        "escalation_count": sum(
            1 for item in reduced if item.get("message_type") == "escalation"
        ),
        "correlation_ids": correlations[:MAX_AGGREGATE_REPORTS],
        "payload_digest_count": len(digests),
        "raw_output": "not_returned",
    }


def aggregate_teamlead_status(
    workpackage_id: str, reports: Sequence[HiveMessage] = ()
) -> Mapping[str, object]:
    return _aggregate_reports(
        "workpackage", workpackage_id, reports, field="workpackage_id"
    )


def aggregate_queen_status(
    dispatch_id: str, reports: Sequence[HiveMessage] = ()
) -> Mapping[str, object]:
    return _aggregate_reports("dispatch", dispatch_id, reports, field="dispatch_id")


def aggregate_godbee_status(
    request_id: str, reports: Sequence[HiveMessage] = ()
) -> Mapping[str, object]:
    return _aggregate_reports("request", request_id, reports, field="correlation_id")


__all__ = [
    "admission_status",
    "aggregate_godbee_status",
    "aggregate_queen_status",
    "aggregate_teamlead_status",
    "godbee_status",
    "hive_doctor",
    "hive_status",
    "queen_list",
    "queen_status",
    "queue_status",
    "proactive_anchor_status",
    "selection_status",
]
