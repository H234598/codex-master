"""Root-owned, credential-bound Gemini admission evidence for the shared pool."""

from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path, PurePosixPath

from .dynamic_teamlead_a3_registry import RootFleetV2RegistryStore
from .fleet_home_broker_protocol import (
    AgentStartGeminiSelection,
    validate_gemini_worker_parameters,
)
from .fleet_registry import FleetSnapshotV2, Provider, fleet_document
from .fleet_service import (
    MAX_LIMIT_BYTES,
    MAX_RATE_LIMIT_BYTES,
    MAX_USAGE_BYTES,
    FleetPaths,
    FleetPrivateIO,
    FleetService,
)
from .fleet_worker_credential_enrollment import _read_gemini_enrollments_locked
from .hive.state import HiveStateError
from .worker_model_resolution import QualifiedGeminiWorkerRoute

_PROOFS = PurePosixPath("worker-gemini-model-proofs.json")
_RATE = PurePosixPath("worker-gemini-rate-limits.json")
_USAGE = PurePosixPath("worker-gemini-usage.json")
_LIMITS = PurePosixPath("worker-gemini-limits.json")
_MAX_PROOF_BYTES = 64 * 1024
_PROOF_SECONDS = 900


@dataclass(frozen=True, slots=True, repr=False)
class GeminiWorkerModelProof:
    selection: AgentStartGeminiSelection
    observed_at: datetime

    def __post_init__(self) -> None:
        validate_gemini_worker_parameters(self.selection)
        if type(self.observed_at) is not datetime or self.observed_at.tzinfo is not UTC:
            raise ValueError("worker_gemini_model_proof_invalid")

    @property
    def key(self) -> tuple[str, str, str]:
        return self.selection.account_id, self.selection.model, self.selection.reasoning


def _read_optional(
    registry: RootFleetV2RegistryStore,
    path: PurePosixPath,
    limit: int,
) -> bytes | None:
    try:
        return registry._state._read_private_bytes_locked(path, max_bytes=limit)
    except HiveStateError as error:
        if str(error) == "state_not_found":
            return None
        raise


def _encode_proofs(proofs: tuple[GeminiWorkerModelProof, ...]) -> bytes:
    if len({proof.key for proof in proofs}) != len(proofs):
        raise ValueError("worker_gemini_model_proof_invalid")
    raw = (
        json.dumps(
            {
                "schema_version": 1,
                "proofs": [
                    {
                        "selection": asdict(proof.selection),
                        "observed_at": proof.observed_at.isoformat(),
                    }
                    for proof in sorted(proofs, key=lambda row: row.key)
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")
    if len(raw) > _MAX_PROOF_BYTES:
        raise ValueError("worker_gemini_model_proof_invalid")
    return raw


def _read_proofs_locked(
    registry: RootFleetV2RegistryStore,
) -> tuple[GeminiWorkerModelProof, ...]:
    raw = _read_optional(registry, _PROOFS, _MAX_PROOF_BYTES)
    if raw is None:
        return ()
    try:
        payload = json.loads(raw)
        proofs = tuple(
            GeminiWorkerModelProof(
                AgentStartGeminiSelection(**row["selection"]),
                datetime.fromisoformat(row["observed_at"]),
            )
            for row in payload["proofs"]
        )
        if _encode_proofs(proofs) != raw:
            raise ValueError
        return proofs
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("worker_gemini_model_proof_invalid") from None


def publish_gemini_worker_model_proof_locked(
    registry: RootFleetV2RegistryStore,
    proof: GeminiWorkerModelProof,
    *,
    now: datetime,
    prepare_staged: Callable[[int], None],
) -> None:
    """Persist the exact selection observed by the provider probe owner."""
    if (
        type(proof) is not GeminiWorkerModelProof
        or type(now) is not datetime
        or now.tzinfo is not UTC
        or not proof.observed_at
        <= now
        < proof.observed_at + timedelta(seconds=_PROOF_SECONDS)
    ):
        raise ValueError("worker_gemini_model_proof_invalid")
    _, enrolled = _read_gemini_enrollments_locked(registry)
    if (
        enrolled.get(proof.selection.account_id)
        != proof.selection.credential_binding_id
    ):
        raise ValueError("worker_gemini_model_proof_invalid")
    existing = _read_proofs_locked(registry)
    if any(
        row.key == proof.key and row.observed_at > proof.observed_at for row in existing
    ):
        raise ValueError("worker_gemini_model_proof_invalid")
    updated = tuple(
        row
        for row in existing
        if row.key != proof.key
        and enrolled.get(row.selection.account_id)
        == row.selection.credential_binding_id
        and now < row.observed_at + timedelta(seconds=_PROOF_SECONDS)
    ) + (proof,)
    registry._state._replace_private_bytes_locked(
        _PROOFS,
        _encode_proofs(updated),
        prepare_staged=prepare_staged,
    )


def _readonly_quota_view(
    registry: RootFleetV2RegistryStore,
    snapshot: FleetSnapshotV2,
    now: datetime,
) -> FleetService | None:
    rate = _read_optional(registry, _RATE, MAX_RATE_LIMIT_BYTES)
    usage = _read_optional(registry, _USAGE, MAX_USAGE_BYTES)
    if rate is None or usage is None:
        return None
    limits = _read_optional(registry, _LIMITS, MAX_LIMIT_BYTES)
    paths = FleetPaths.from_state_root(registry._state._root)
    documents = {
        paths.rate_limits: rate.decode("utf-8"),
        paths.usage: usage.decode("utf-8"),
        paths.limits: limits.decode("utf-8") if limits is not None else None,
        paths.registry: json.dumps(fleet_document(snapshot)),
    }

    def denied(*_args: object) -> None:
        raise ValueError("worker_gemini_quota_read_only")

    def read_text(path: Path, maximum: int, _error: str) -> str | None:
        value = documents[path]
        if value is not None and len(value.encode("utf-8")) > maximum:
            raise ValueError("worker_gemini_quota_unverified")
        return value

    return FleetService(
        paths,
        FleetPrivateIO(
            lambda _path: None,
            read_text,
            denied,
            denied,
            denied,
            nullcontext,
            lambda: now,
        ),
        pool_root=paths.root,
        read_only=True,
        probe_max_age_seconds=_PROOF_SECONDS,
    )


def read_root_gemini_routes(
    registry: RootFleetV2RegistryStore,
    snapshot: FleetSnapshotV2,
) -> tuple[QualifiedGeminiWorkerRoute, ...]:
    """Read the Native owner's fresh proofs and quota ledger under the Registry lease."""
    now = datetime.now(UTC)
    try:
        _, enrolled = _read_gemini_enrollments_locked(registry)
        proofs = tuple(
            row
            for row in _read_proofs_locked(registry)
            if enrolled.get(row.selection.account_id)
            == row.selection.credential_binding_id
            and row.observed_at
            <= now
            < row.observed_at + timedelta(seconds=_PROOF_SECONDS)
        )
        if not proofs:
            return ()
        last_probe = {
            row.selection.account_id: row.observed_at.isoformat()
            for row in sorted(proofs, key=lambda row: row.observed_at)
        }
        projection = replace(
            snapshot,
            accounts=tuple(
                replace(
                    row,
                    credential_binding_id=enrolled[row.account_id],
                    last_probe_at_utc=last_probe[row.account_id],
                )
                if row.provider is Provider.GEMINI_API and row.account_id in last_probe
                else row
                for row in snapshot.accounts
            ),
        )
        quota = _readonly_quota_view(registry, projection, now)
        if quota is None:
            return ()
        return tuple(
            QualifiedGeminiWorkerRoute(
                row.selection.account_id,
                row.selection.credential_binding_id,
                row.selection.model,
                row.selection.reasoning,
                snapshot.generation,
                row.observed_at,
                row.observed_at + timedelta(seconds=_PROOF_SECONDS),
            )
            for row in proofs
            if quota.gemini_pool_quota_gate(
                row.selection.account_id,
                model=row.selection.model,
                credential_binding_id=row.selection.credential_binding_id,
            ).action
            == "allow"
        )
    except (HiveStateError, KeyError, OSError, ValueError, RecursionError):
        return ()
