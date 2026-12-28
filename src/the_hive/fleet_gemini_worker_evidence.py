"""Root-owned, credential-bound Gemini admission evidence for the shared pool."""

from collections.abc import Callable
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path, PurePosixPath
import re

from .dynamic_teamlead_a3_registry import (
    RootFleetV2RegistryStore,
    _decode_pool_snapshot,
)
from .fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    decode_control_release_v2,
    encode_control_release_v2,
)
from .fleet_home_broker_protocol import (
    AgentStartGeminiSelection,
    validate_agent_start_gemini_selection,
    validate_gemini_worker_parameters,
)
from .fleet_registry import (
    FleetAccountV2, FleetDynamicWorkerPrincipalV2, FleetSnapshotV2, LimitState, Provider,
    fleet_document, plan_account_upsert, worker_registry_intent_matches,
)
from .fleet_service import (
    MAX_LIMIT_BYTES,
    MAX_RATE_LIMIT_BYTES,
    MAX_USAGE_BYTES,
    FleetPaths,
    FleetPrivateIO,
    FleetSecretError,
    FleetService,
    GeminiRequestReservation,
)
from .fleet_gemini_worker import _model_response
from .fleet_runners import FleetRunnerError
from .fleet_worker_credential_enrollment import (
    _read_gemini_enrollments_locked,
    gemini_worker_account_digest,
    require_gemini_worker_enrollment_locked,
)
from .hive.state import HiveStateError
from .worker_model_resolution import QualifiedGeminiWorkerRoute
from .worker_spawn_ledger import SpawnPhase

_PROOFS = PurePosixPath("worker-gemini-model-proofs.json")
_RATE = PurePosixPath("worker-gemini-rate-limits.json")
_USAGE = PurePosixPath("worker-gemini-usage.json")
_LIMITS = PurePosixPath("worker-gemini-limits.json")
_QUOTA_DOCUMENTS = (
    ("limits.json", _LIMITS, MAX_LIMIT_BYTES, 1),
    ("rate-limits.json", _RATE, MAX_RATE_LIMIT_BYTES, 2),
    ("usage.json", _USAGE, MAX_USAGE_BYTES, 1),
)
_MAX_PROOF_BYTES = 64 * 1024
_PROOF_SECONDS = 900


@dataclass(frozen=True, slots=True, repr=False)
class GeminiWorkerCredentialOrder:
    release: ControlReleaseSpecV2
    principal_id: str
    ticket_id: str
    selection: AgentStartGeminiSelection
    reservation_id: str
    expires_at_utc: str

    @property
    def reservation(self) -> GeminiRequestReservation:
        return GeminiRequestReservation(
            self.selection.account_id,
            self.selection.model,
            self.reservation_id,
            self.expires_at_utc,
            self.selection.credential_binding_id,
        )

    def encode(self) -> bytes:
        return (
            json.dumps(
                {
                    "release": encode_control_release_v2(self.release).decode("utf-8"),
                    "principal_id": self.principal_id,
                    "ticket_id": self.ticket_id,
                    "selection": asdict(self.selection),
                    "reservation_id": self.reservation_id,
                    "expires_at_utc": self.expires_at_utc,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "GeminiWorkerCredentialOrder":
        try:
            data = json.loads(raw)
            manifest = data.pop("release").encode("utf-8")
            data["selection"] = AgentStartGeminiSelection(**data["selection"])
            order = cls(
                decode_control_release_v2(
                    manifest, json.loads(manifest)["payload_version"]
                ),
                **data,
            )
            validate_agent_start_gemini_selection(
                order.selection, principal_id=order.principal_id
            )
            expires = datetime.fromisoformat(
                order.expires_at_utc.replace("Z", "+00:00")
            )
            if (
                type(order.ticket_id) is not str
                or not 1 <= len(order.ticket_id) <= 512
                or type(order.reservation_id) is not str
                or re.fullmatch(r"[a-f0-9]{32}", order.reservation_id) is None
                or expires.tzinfo is not UTC
                or order.encode() != raw
            ):
                raise ValueError
            return order
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            raise ValueError("worker_gemini_credential_order_invalid") from None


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


def _quota_read_view(
    paths: FleetPaths,
    snapshot: FleetSnapshotV2,
    now: datetime,
    counters: dict[str, bytes],
) -> FleetService:
    documents = {
        paths.rate_limits: counters["rate-limits.json"].decode("utf-8"),
        paths.usage: counters["usage.json"].decode("utf-8"),
        paths.limits: counters["limits.json"].decode("utf-8"),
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


def _quota_documents_locked(registry: RootFleetV2RegistryStore) -> dict[str, bytes]:
    return {
        name: raw
        for name, path, limit, _version in _QUOTA_DOCUMENTS
        if (raw := _read_optional(registry, path, limit)) is not None
    }


def _quota_document(accounts: dict, version: int) -> bytes:
    return (
        json.dumps(
            {"schema_version": version, "accounts": accounts},
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def initialize_root_gemini_quota_locked(
    registry: RootFleetV2RegistryStore,
    snapshot: FleetSnapshotV2,
    *,
    read_legacy: Callable[[], dict[str, bytes | None]],
    prepare_staged: Callable[[int], None],
) -> None:
    """Carry the existing Gemini counters into the native pool once."""
    existing = _quota_documents_locked(registry)
    if len(existing) == len(_QUOTA_DOCUMENTS):
        return
    source = read_legacy()
    if set(source) != {name for name, _path, _limit, _version in _QUOTA_DOCUMENTS}:
        raise ValueError("worker_gemini_quota_unverified")
    docs = {
        name: source[name] if source[name] is not None else _quota_document({}, version)
        for name, _path, _limit, version in _QUOTA_DOCUMENTS
    }
    service = _quota_read_view(
        FleetPaths.from_state_root(registry._state._root),
        snapshot,
        datetime.now(UTC),
        docs,
    )
    gemini_ids = {
        row.account_id
        for row in snapshot.accounts
        if row.provider is Provider.GEMINI_API
    }
    loaded = {
        "limits.json": service._load_limits(),
        "rate-limits.json": service._load_rate_limits(),
        "usage.json": service._load_usage(),
    }
    baseline = {
        name: _quota_document(
            {
                account_id: value
                for account_id, value in loaded[name].items()
                if account_id in gemini_ids
            },
            version,
        )
        for name, _path, _limit, version in _QUOTA_DOCUMENTS
    }
    if any(existing[name] != baseline[name] for name in existing) or any(
        len(baseline[name]) > limit for name, _path, limit, _version in _QUOTA_DOCUMENTS
    ):
        raise ValueError("worker_gemini_quota_unverified")
    for name, path, _limit, _version in _QUOTA_DOCUMENTS:
        if name not in existing:
            registry._state._replace_private_bytes_locked(
                path,
                baseline[name],
                create_only=True,
                prepare_staged=prepare_staged,
            )


def _fresh_gemini_proofs_locked(
    registry: RootFleetV2RegistryStore,
    now: datetime,
) -> tuple[GeminiWorkerModelProof, ...]:
    _, enrolled = _read_gemini_enrollments_locked(registry)
    return tuple(
        row
        for row in _read_proofs_locked(registry)
        if enrolled.get(row.selection.account_id) == row.selection.credential_binding_id
        and row.observed_at <= now < row.observed_at + timedelta(seconds=_PROOF_SECONDS)
    )


def _project_proven_accounts(
    snapshot: FleetSnapshotV2,
    proofs: tuple[GeminiWorkerModelProof, ...],
) -> FleetSnapshotV2:
    latest = {
        row.selection.account_id: row
        for row in sorted(proofs, key=lambda row: row.observed_at)
    }

    def project(row):
        proof = latest.get(row.account_id)
        if row.provider is not Provider.GEMINI_API or proof is None:
            return row
        return replace(
            row,
            credential_binding_id=proof.selection.credential_binding_id,
            last_probe_at_utc=proof.observed_at.isoformat(),
            limit_state=LimitState.READY
            if row.limit_state is LimitState.UNKNOWN
            else row.limit_state,
        )

    return replace(snapshot, accounts=tuple(project(row) for row in snapshot.accounts))


def _expired_gemini_limit(account: FleetAccountV2, at: datetime) -> bool:
    reset = account.reset_at_utc
    return (
        account.provider is Provider.GEMINI_API
        and account.limit_state is LimitState.LIMITED
        and reset is not None
        and datetime.fromisoformat(reset.replace("Z", "+00:00")) <= at
    )


def _clear_proven_gemini_registry_limit(
    registry: RootFleetV2RegistryStore,
    selection: AgentStartGeminiSelection,
    *,
    probe_started_at: datetime,
) -> None:
    snapshot = _decode_pool_snapshot(registry._read_bytes())
    account = next((row for row in snapshot.accounts if row.account_id == selection.account_id), None)
    if account is None or account.provider is not Provider.GEMINI_API or not account.enabled:
        raise FleetSecretError("gemini_credential_unverified")
    if _expired_gemini_limit(account, probe_started_at):
        updated = plan_account_upsert(
            snapshot,
            replace(account, limit_state=LimitState.READY, reset_at_utc=None, limit_reason=None),
            expected_generation=snapshot.generation,
        )
        registry._publish_pool_update_locked(registry._encode_pool_update(updated, snapshot.generation))


def _require_running_gemini_worker(
    registry: RootFleetV2RegistryStore,
    snapshot: FleetSnapshotV2,
    selection: AgentStartGeminiSelection,
    principal_id: str,
    ticket_id: str,
) -> None:
    validate_agent_start_gemini_selection(selection, principal_id=principal_id)
    worker = next((
        row for row in snapshot.runtime_principals
        if type(row) is FleetDynamicWorkerPrincipalV2 and row.principal_id == principal_id
    ), None)
    bound = registry._worker_answer_ticket_locked(ticket_id)
    if (
        worker is None or worker.enabled is not True or worker.ticket_id != ticket_id
        or (worker.model, worker.reasoning) != (selection.model, selection.reasoning)
        or bound is None
    ):
        raise FleetSecretError("gemini_credential_unverified")
    ticket, intent = bound
    if (
        ticket.phase is not SpawnPhase.RUNNING
        or ticket.account_binding_digest != gemini_worker_account_digest(selection)
        or not worker_registry_intent_matches(worker, ticket, intent)
    ):
        raise FleetSecretError("gemini_credential_unverified")


def root_gemini_quota_service(
    registry: RootFleetV2RegistryStore,
    selection: AgentStartGeminiSelection,
    *,
    read_legacy_key: Callable[[str], bytes],
    prepare_staged: Callable[[int], None] | None = None,
    qualification: bool = False,
    running_worker: tuple[str, str] | None = None,
    require_credential_scope: Callable[[], None] | None = None,
) -> FleetService:
    """Reserve and charge the existing limiter under the native Registry lock."""
    validate_gemini_worker_parameters(selection)
    qualification_started_at = datetime.now(UTC) if qualification else None
    state = registry._state
    paths = FleetPaths.from_state_root(state._root)
    store = {
        paths.root / name: (path, limit)
        for name, path, limit, _version in _QUOTA_DOCUMENTS
    }
    recovery = {
        paths.recovery.with_name(name): PurePosixPath(f"worker-gemini-{name}")
        for name in (
            "rate-limits.recovery.json",
            "usage.recovery.json",
            "limits.recovery.json",
        )
    }

    def denied(*_args: object) -> None:
        raise ValueError("worker_gemini_quota_unverified")

    @contextmanager
    def lock():
        with state.existing_pinned_locked(registry._lock_identity, exclusive=True):
            if any(
                _read_optional(registry, path, limit) is None
                for path, limit in store.values()
            ):
                denied()
            if any(
                _read_optional(registry, path, 8192) is not None
                for path in recovery.values()
            ):
                denied()
            yield

    def read_text(path: Path, maximum: int, _error: str) -> str:
        with state._borrow_existing_exclusive(registry._lock_identity):
            if path == paths.registry:
                snapshot = _decode_pool_snapshot(registry._read_bytes())
                if running_worker is not None:
                    _require_running_gemini_worker(registry, snapshot, selection, *running_worker)
                proofs = () if running_worker is not None else tuple(
                    row
                    for row in _fresh_gemini_proofs_locked(registry, datetime.now(UTC))
                    if row.selection == selection
                )
                continuing = running_worker is not None
                if not proofs and not (qualification or continuing):
                    raise FleetSecretError("gemini_credential_unverified")
                if qualification or continuing:
                    _, enrolled = _read_gemini_enrollments_locked(registry)
                    if (
                        enrolled.get(selection.account_id)
                        != selection.credential_binding_id
                    ):
                        raise FleetSecretError("gemini_credential_unverified")
                    snapshot = replace(
                        snapshot,
                        accounts=tuple(
                            replace(
                                row,
                                credential_binding_id=selection.credential_binding_id,
                                limit_state=(
                                    LimitState.UNKNOWN
                                    if qualification_started_at is not None and _expired_gemini_limit(
                                        row, qualification_started_at,
                                    )
                                    else row.limit_state
                                ),
                            )
                            if row.account_id == selection.account_id
                            and row.provider is Provider.GEMINI_API
                            else row
                            for row in snapshot.accounts
                        ),
                    )
                return json.dumps(
                    fleet_document(_project_proven_accounts(snapshot, proofs))
                )
            relative, limit = store[path]
            return state._read_private_bytes_locked(
                relative, max_bytes=min(limit, maximum)
            ).decode("utf-8")

    def replace_text(path: Path, value: str) -> None:
        relative, limit = store[path] if path in store else (recovery[path], 8192)
        raw = value.encode("utf-8")
        if len(raw) > limit:
            denied()
        with state._borrow_existing_exclusive(registry._lock_identity):
            state._replace_private_bytes_locked(
                relative, raw, prepare_staged=prepare_staged
            )

    def read_credential(reservation: GeminiRequestReservation) -> str:
        if (
            reservation.account_id,
            reservation.model,
            reservation.pool_credential_binding_id,
        ) != (
            selection.account_id,
            selection.model,
            selection.credential_binding_id,
        ):
            raise FleetSecretError("gemini_credential_unverified")
        if require_credential_scope is not None:
            require_credential_scope()
        try:
            key = read_legacy_key(selection.account_id)
            observed = require_gemini_worker_enrollment_locked(
                registry, selection.account_id, key
            )
        except (HiveStateError, OSError, ValueError):
            raise FleetSecretError("gemini_credential_unverified") from None
        if observed != selection.credential_binding_id:
            raise FleetSecretError("gemini_credential_unverified")
        return key.decode("ascii")

    return FleetService(
        paths,
        FleetPrivateIO(
            lambda _path: None,
            read_text,
            replace_text,
            denied,
            denied,
            lock,
            lambda: datetime.now(UTC),
        ),
        pool_root=paths.root,
        probe_max_age_seconds=_PROOF_SECONDS,
        gemini_pool_credential_reader=read_credential,
        gemini_pool_selection=selection,
        gemini_pool_qualification=qualification or running_worker is not None,
    )


def qualify_root_gemini_model(
    registry: RootFleetV2RegistryStore,
    selection: AgentStartGeminiSelection,
    *,
    read_legacy_key: Callable[[str], bytes],
    prepare_staged: Callable[[int], None],
    generate: Callable[[str], dict[str, object]],
    require_current: Callable[[], None],
) -> GeminiWorkerModelProof:
    """Run at most one explicitly requested and metered model qualification."""
    with registry._lease_current_snapshot():
        existing = next(
            (
                row
                for row in _fresh_gemini_proofs_locked(registry, datetime.now(UTC))
                if row.selection == selection
            ),
            None,
        )
    require_current()
    if existing is not None:
        return existing
    probe_started_at = datetime.now(UTC)
    quota = root_gemini_quota_service(
        registry,
        selection,
        read_legacy_key=read_legacy_key,
        prepare_staged=prepare_staged,
        qualification=True,
    )
    reservation = quota.reserve_gemini_request(
        selection.account_id,
        model=selection.model,
        pool_credential_binding_id=selection.credential_binding_id,
    )
    outcome = "provider_error"
    settled = True
    try:
        key = quota.read_gemini_pool_secret(reservation)
        require_current()
        settled = False
        try:
            response = generate(key)
        except FleetRunnerError as error:
            if error.code == "account_limited":
                outcome = "rate_limited"
            quota.record_gemini_usage(
                selection.account_id,
                model=selection.model,
                status="failed",
                include_status=False,
            )
            settled = True
            raise
        quota.record_gemini_provider_response(
            selection.account_id,
            selection.model,
            response,
            status="probe",
        )
        settled = True
        outcome = "completed"
        _, parts = _model_response(response)
        if any("functionCall" in part for part in parts) or not any(
            part.get("thought") is not True
            and isinstance(part.get("text"), str)
            and part["text"].strip()
            for part in parts
        ):
            raise FleetRunnerError("gemini_worker_completion_unverified")
        observed = datetime.now(UTC)
        require_current()
        proof = GeminiWorkerModelProof(selection, observed)
        with registry._state.existing_pinned_locked(
            registry._lock_identity, exclusive=True
        ):
            require_current()
            _, enrolled = _read_gemini_enrollments_locked(registry)
            if enrolled.get(selection.account_id) != selection.credential_binding_id:
                raise FleetSecretError("gemini_credential_unverified")
            _clear_proven_gemini_registry_limit(registry, selection, probe_started_at=probe_started_at)
            limits = quota._load_limits()
            reset_at = limits.get(selection.account_id, {}).get("reset_at_utc")
            if reset_at is not None and datetime.fromisoformat(reset_at.replace("Z", "+00:00")) <= probe_started_at:
                del limits[selection.account_id]
                quota._write_limits(limits)
            publish_gemini_worker_model_proof_locked(
                registry,
                proof,
                now=datetime.now(UTC),
                prepare_staged=prepare_staged,
            )
        return proof
    finally:
        if settled:
            quota.release_gemini_request(reservation, outcome=outcome)


def read_root_gemini_routes(
    registry: RootFleetV2RegistryStore,
    snapshot: FleetSnapshotV2,
) -> tuple[QualifiedGeminiWorkerRoute, ...]:
    """Read the Native owner's fresh proofs and quota ledger under the Registry lease."""
    now = datetime.now(UTC)
    try:
        proofs = _fresh_gemini_proofs_locked(registry, now)
        if not proofs:
            return ()
        projection = _project_proven_accounts(snapshot, proofs)
        if any(
            _read_optional(
                registry, PurePosixPath(f"worker-gemini-{name}.recovery.json"), 8192
            )
            is not None
            for name in ("rate-limits", "usage", "limits")
        ):
            return ()
        counters = _quota_documents_locked(registry)
        if len(counters) != len(_QUOTA_DOCUMENTS):
            return ()
        quota = _quota_read_view(
            FleetPaths.from_state_root(registry._state._root), projection, now, counters
        )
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
