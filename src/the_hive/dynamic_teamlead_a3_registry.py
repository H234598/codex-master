from __future__ import annotations

import json
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from functools import partial
from hashlib import sha256
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import Protocol, TypeGuard
from uuid import UUID

from the_hive.dynamic_teamlead import DynamicTeamleadPlan, prepare_dynamic_teamlead
from the_hive.dynamic_teamlead_coordinator import DynamicTeamleadRegistryOperations
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from the_hive.fleet_registry import (
    MAX_DOCUMENT_BYTES,
    MAX_GENERATION,
    FleetDynamicWorkerPrincipalV2,
    FleetSnapshotV2,
    fleet_document,
    is_dynamic_teamlead_sol_model,
    normalize_fleet_document,
    worker_registry_intent_matches,
)
from the_hive.fleet_registry_v2_migration import (
    RegistryV2MigrationError,
    _validated_prepared,
)
from the_hive.fleet_root_runtime_host import (
    FleetRootRuntimeHost,
    FleetRootRuntimeHostError,
    RootQuiescenceWindow,
)
from the_hive.hive.state import MAX_HIVE_STATE_BYTES, HiveStateError, HiveStateStore, _ExistingReadContext
from the_hive.hive.types import validate_identifier
from the_hive.worker_spawn_ledger import (
    WORKER_ANSWER_MAX_BYTES, CompensationStatusV1, SpawnPhase, TeamleadWorkerOrder,
    WorkerRegistryIntentV1, WorkerSpawnTicketV2,
    teamlead_assignment_request_id, worker_quarantine_has_a3_journal,
)
from the_hive.worker_spawn_ledger_store import _LEDGER_PATH, _decode_state
from the_hive.worktree_lifecycle import UseLease, WorkerUseCompletion


_REGISTRY_PATH = PurePosixPath("registry.json")
_MAX_REVIEW_RECORD_BYTES = 32_768
_MAX_REVIEW_TASK_CHARS = 4_000


@dataclass(frozen=True, slots=True, repr=False)
class WorkerTerminalAnswer:
    thread_id: str
    turn_id: str
    text: str


def _worker_answer_path(request_id: str) -> PurePosixPath:
    # Keep request identifiers out of the filename, including legacy identifiers.
    key = sha256(request_id.encode("utf-8")).hexdigest()
    return PurePosixPath(f"completed-worker-{key}.json")


@dataclass(frozen=True, slots=True, repr=False)
class PreparedRootReviewAssignment:
    assignment_id: str
    repository_id: str
    queen_id: str
    agent_id: str
    boot_id: str
    view_sha256: str
    task: str
    view_directory: DirectoryIdentity

    def __post_init__(self) -> None:
        self.validate_scope(
            assignment_id=self.assignment_id, repository_id=self.repository_id,
            queen_id=self.queen_id, agent_id=self.agent_id, boot_id=self.boot_id, task=self.task,
        )
        if (
            type(self.view_sha256) is not str
            or re.fullmatch(r"[a-f0-9]{64}", self.view_sha256) is None
            or type(self.view_directory) is not DirectoryIdentity
            or type(self.view_directory.dev) is not int
            or not 0 <= self.view_directory.dev < 2**64
            or type(self.view_directory.ino) is not int
            or not 1 <= self.view_directory.ino < 2**64
            or self.view_directory.mode != (stat.S_IFDIR | 0o555)
        ):
            raise ValueError("review_assignment_content_invalid")

    @staticmethod
    def validate_scope(
        *, assignment_id: str, repository_id: str, queen_id: str, agent_id: str, boot_id: str, task: str,
    ) -> None:
        for value in (assignment_id, boot_id):
            if type(value) is not str or str(UUID(value)) != value:
                raise ValueError("review_assignment_id_invalid")
        for value in (repository_id, queen_id, agent_id):
            validate_identifier(value)
        if type(task) is not str or not task.strip() or "\0" in task or len(task) > _MAX_REVIEW_TASK_CHARS:
            raise ValueError("review_assignment_content_invalid")


def _review_assignment_record(assignment_id: str) -> PurePosixPath:
    if type(assignment_id) is not str or str(UUID(assignment_id)) != assignment_id:
        raise ValueError("review_assignment_id_invalid")
    return PurePosixPath(f"prepared-review-{assignment_id}.json")


def _review_submission_record(assignment_id: str) -> PurePosixPath:
    _review_assignment_record(assignment_id)
    return PurePosixPath(f"submitted-review-{assignment_id}.json")


def _encode_prepared_review(assignment: PreparedRootReviewAssignment) -> bytes:
    return json.dumps(
        asdict(assignment), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode()


class FleetV2RegistryStore(Protocol):
    def load(self) -> FleetSnapshotV2: ...

    def commit_snapshot(
        self,
        snapshot: FleetSnapshotV2,
        *,
        expected_generation: int,
    ) -> FleetSnapshotV2: ...


class RootFleetV2RegistryError(ValueError):
    """Sparse failure of the existing Root Pool-V2 registry."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _unique_registry_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RootFleetV2RegistryError("fleet_v2_registry_unavailable")
        result[key] = value
    return result


def _is_pool_snapshot(snapshot: object) -> TypeGuard[FleetSnapshotV2]:
    return (
        type(snapshot) is FleetSnapshotV2
        and type(snapshot.schema_version) is int
        and snapshot.schema_version == 2
        and type(snapshot.generation) is int
        and 1 <= snapshot.generation <= MAX_GENERATION
        and type(snapshot.series) is tuple
        and not snapshot.series
    )


def _decode_pool_snapshot(raw: bytes) -> FleetSnapshotV2:
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise RootFleetV2RegistryError("fleet_v2_registry_unavailable")
    document = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique_registry_object
    )
    if (
        type(document) is not dict
        or type(document.get("schema_version")) is not int
        or document["schema_version"] != 2
        or document.get("series") != []
    ):
        raise RootFleetV2RegistryError("fleet_v2_registry_unavailable")
    snapshot = normalize_fleet_document(document)
    if not _is_pool_snapshot(snapshot):
        raise RootFleetV2RegistryError("fleet_v2_registry_unavailable")
    return snapshot


def _managed_thread_path(thread_id: str) -> PurePosixPath:
    if type(thread_id) is not str or str(UUID(thread_id)) != thread_id:
        raise ValueError
    return PurePosixPath(f"managed-thread-{thread_id}.json")


def _managed_thread_key(
    plan: DynamicTeamleadPlan, thread_id: str, repository_id: str, queen_id: str,
    home: DirectoryIdentity,
) -> tuple[PurePosixPath, dict[str, object]]:
    return _managed_thread_path(thread_id), {
        "schema_version": 1,
        "thread_id": thread_id,
        "repository_id": repository_id,
        "queen_id": queen_id,
        "principal_id": plan.request.agent_id,
        "account_id": plan.request.account_id,
        "profile_id": plan.profile_binding.profile_id,
        "credential_binding_id": plan.profile_binding.credential_binding_id,
        "home": {"dev": home.dev, "ino": home.ino, "mode": home.mode},
        "model": plan.request.model,
        "reasoning": plan.request.reasoning,
    }


class RootFleetV2RegistryStore:
    """Open one existing Pool-V2 state root supplied by its trusted owner."""

    def __init__(self, root: Path, *, expected_lock_identity: tuple[int, int]) -> None:
        try:
            self._state = HiveStateStore(root, create=False)
        except (OSError, ValueError):
            raise RootFleetV2RegistryError("fleet_v2_registry_unavailable") from None
        self._lock_identity = expected_lock_identity

    def _read_bytes(self) -> bytes:
        return self._state._read_private_bytes_locked(
            _REGISTRY_PATH, max_bytes=MAX_DOCUMENT_BYTES
        )

    def prepare_review_assignment(
        self, assignment: PreparedRootReviewAssignment, *, before_create: Callable[[], None],
        publish_view: Callable[[], None] | None = None,
    ) -> None:
        """Publish the immutable preparation before making its view startable."""
        try:
            if type(assignment) is not PreparedRootReviewAssignment:
                raise ValueError
            relative = _review_assignment_record(assignment.assignment_id)
            raw = _encode_prepared_review(assignment)
            with self._state.existing_pinned_locked(
                self._lock_identity, exclusive=True, nonblocking=True,
            ):
                try:
                    self._state._replace_private_bytes_locked(
                        relative, raw, create_only=True, before_create=before_create,
                    )
                except HiveStateError as error:
                    if publish_view is None or str(error) != "state_file_exists":
                        raise
                    # Resume publication only for the same unconsumed preparation.
                    try:
                        self._state._read_private_bytes_locked(
                            _review_submission_record(assignment.assignment_id), max_bytes=1024,
                        )
                    except HiveStateError as missing:
                        if str(missing) != "state_not_found":
                            raise
                    else:
                        raise ValueError
                    if self._state._read_private_bytes_locked(
                        relative, max_bytes=_MAX_REVIEW_RECORD_BYTES, sync=True,
                    ) != raw:
                        raise ValueError
                    before_create()
                if publish_view is not None:
                    publish_view()
        except (OSError, ValueError):
            raise RootFleetV2RegistryError("fleet_v2_review_assignment_unavailable") from None

    def require_prepared_review(
        self, assignment_id: str, *, repository_id: str, queen_id: str, boot_id: str,
    ) -> PreparedRootReviewAssignment:
        """Resolve only a preparation belonging to the authenticated request scope."""
        try:
            relative = _review_assignment_record(assignment_id)
            with self._state.existing_pinned_locked(self._lock_identity, nonblocking=True):
                consumed = _review_submission_record(assignment_id)
                try:
                    self._state._read_private_bytes_locked(consumed, max_bytes=1024)
                except HiveStateError as error:
                    if str(error) != "state_not_found":
                        raise
                else:
                    raise ValueError
                raw = self._state._read_private_bytes_locked(relative, max_bytes=_MAX_REVIEW_RECORD_BYTES)
                fields = json.loads(raw, object_pairs_hook=_unique_registry_object)
                if type(fields) is not dict:
                    raise ValueError
                fields["view_directory"] = DirectoryIdentity(**fields["view_directory"])
                assignment = PreparedRootReviewAssignment(**fields)
                if (
                    assignment.assignment_id != assignment_id
                    or assignment.repository_id != repository_id
                    or assignment.queen_id != queen_id
                    or assignment.boot_id != boot_id
                ):
                    raise ValueError
                return assignment
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise RootFleetV2RegistryError("fleet_v2_review_assignment_unavailable") from None

    def claim_review_submission(
        self, assignment: PreparedRootReviewAssignment, *, thread_id: str,
        before_create: Callable[[], None],
    ) -> None:
        """Durably consume the exact preparation before the first turn write."""
        try:
            if type(thread_id) is not str or str(UUID(thread_id)) != thread_id:
                raise ValueError
            relative = _review_assignment_record(assignment.assignment_id)
            consumed = _review_submission_record(assignment.assignment_id)
            with self._state.existing_pinned_locked(
                self._lock_identity, exclusive=True, nonblocking=True,
            ):
                if self._state._read_private_bytes_locked(
                    relative, max_bytes=_MAX_REVIEW_RECORD_BYTES,
                ) != _encode_prepared_review(assignment):
                    raise ValueError
                self._state._replace_private_bytes_locked(
                    consumed, (thread_id + "\n").encode("ascii"),
                    create_only=True, before_create=before_create,
                )
        except (OSError, ValueError, AttributeError):
            raise RootFleetV2RegistryError("fleet_v2_review_assignment_unavailable") from None

    def release_unsent_review_submission(
        self, assignment: PreparedRootReviewAssignment, *, thread_id: str,
    ) -> None:
        """Release only a claim the transport owner proved it never sent."""
        try:
            if type(thread_id) is not str or str(UUID(thread_id)) != thread_id:
                raise ValueError
            relative = _review_assignment_record(assignment.assignment_id)
            consumed = _review_submission_record(assignment.assignment_id)
            with self._state.existing_pinned_locked(self._lock_identity, exclusive=True):
                if (
                    self._state._read_private_bytes_locked(
                        relative, max_bytes=_MAX_REVIEW_RECORD_BYTES,
                    ) != _encode_prepared_review(assignment)
                    or self._state._read_private_bytes_locked(consumed, max_bytes=1024)
                    != (thread_id + "\n").encode("ascii")
                ):
                    raise ValueError
                self._state._verify_held_existing_locks()
                self._state._remove_private_bytes_locked(consumed)
        except (OSError, ValueError, AttributeError):
            raise RootFleetV2RegistryError("fleet_v2_review_claim_release_unconfirmed") from None

    def publish_review_result(
        self, assignment: PreparedRootReviewAssignment, *, thread_id: str, turn_id: str, text: str,
    ) -> None:
        """Store a terminal review under its exact consumed preparation."""
        try:
            if (
                type(thread_id) is not str or str(UUID(thread_id)) != thread_id
                or type(turn_id) is not str or not 1 <= len(turn_id) <= 128
                or type(text) is not str or not text.strip() or len(text.encode()) > 65_536
            ):
                raise ValueError
            relative = _review_assignment_record(assignment.assignment_id)
            consumed = _review_submission_record(assignment.assignment_id)
            result = PurePosixPath(f"completed-review-{assignment.assignment_id}.json")
            raw = json.dumps({
                "schema_version": 1, "assignment_id": assignment.assignment_id,
                "repository_id": assignment.repository_id, "queen_id": assignment.queen_id,
                "thread_id": thread_id, "turn_id": turn_id, "text": text,
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            # Keep completed text through concurrent registry operations.
            with self._state.existing_pinned_locked(self._lock_identity, exclusive=True):
                if (
                    self._state._read_private_bytes_locked(
                        relative, max_bytes=_MAX_REVIEW_RECORD_BYTES,
                    ) != _encode_prepared_review(assignment)
                    or self._state._read_private_bytes_locked(consumed, max_bytes=1024)
                    != (thread_id + "\n").encode("ascii")
                ):
                    raise ValueError
                self._state._replace_private_bytes_locked(result, raw, create_only=True)
        except (OSError, ValueError, AttributeError):
            raise RootFleetV2RegistryError("fleet_v2_review_result_unavailable") from None

    def bind_managed_thread(
        self,
        plan: DynamicTeamleadPlan,
        *,
        thread_id: str,
        repository_id: str,
        queen_id: str,
        home: DirectoryIdentity,
        before_create: Callable[[], None],
    ) -> None:
        """Register a native thread under the confirmed Pool owner and Home."""
        try:
            relative, scope = _managed_thread_key(plan, thread_id, repository_id, queen_id, home)
            with self._state.existing_pinned_locked(
                self._lock_identity, exclusive=True, nonblocking=True,
            ):
                snapshot = _decode_pool_snapshot(self._read_bytes())
                if prepare_dynamic_teamlead(
                    snapshot, plan.request, plan.profile_binding, allow_sol_revision=True,
                ) != plan:
                    raise ValueError
                payload = json.dumps(
                    {**scope, "registry_generation": snapshot.generation},
                    sort_keys=True, separators=(",", ":"), allow_nan=False,
                ).encode("ascii") + b"\n"
                try:
                    previous = self._state._read_private_bytes_locked(
                        relative, max_bytes=4096, sync=True,
                    )
                except HiveStateError as error:
                    if str(error) != "state_not_found":
                        raise
                    self._state._replace_private_bytes_locked(
                        relative, payload, create_only=True, before_create=before_create,
                    )
                else:
                    if previous != payload:
                        raise ValueError
                    before_create()
        except (OSError, ValueError):
            raise RootFleetV2RegistryError("fleet_v2_managed_thread_binding_invalid") from None

    def managed_resume_model(
        self, thread_id: str, *, repository_id: str, queen_id: str,
    ) -> tuple[str, str]:
        """Find the model to rank, before the full account and Home receipt check."""
        try:
            relative = _managed_thread_path(thread_id)
            with self._state.existing_pinned_locked(self._lock_identity, nonblocking=True):
                raw = self._state._read_private_bytes_locked(relative, max_bytes=4096)
            record = json.loads(raw, object_pairs_hook=_unique_registry_object)
            if (
                type(record) is not dict
                or type(record.get("schema_version")) is not int or record["schema_version"] != 1
                or record.get("thread_id") != thread_id
                or record.get("repository_id") != repository_id or record.get("queen_id") != queen_id
                or type(record.get("principal_id")) is not str
                or not is_dynamic_teamlead_sol_model(record.get("model"))
            ):
                raise ValueError
            return record["principal_id"], record["model"]
        except (OSError, ValueError):
            raise RootFleetV2RegistryError("fleet_v2_managed_thread_binding_invalid") from None

    def require_managed_thread(
        self, plan: DynamicTeamleadPlan, *, thread_id: str, repository_id: str,
        queen_id: str, home: DirectoryIdentity,
    ) -> None:
        """Verify resume authority against the immutable Root start receipt."""
        try:
            relative, scope = _managed_thread_key(plan, thread_id, repository_id, queen_id, home)
            with self._lease_current_snapshot() as snapshot:
                if prepare_dynamic_teamlead(
                    snapshot, plan.request, plan.profile_binding, allow_sol_revision=True,
                ) != plan:
                    raise ValueError
                raw = self._state._read_private_bytes_locked(relative, max_bytes=4096)
                record = json.loads(raw, object_pairs_hook=_unique_registry_object)
                if type(record) is not dict:
                    raise ValueError
                generation = record.get("registry_generation")
                if (
                    type(generation) is not int
                    or not 1 <= generation <= snapshot.generation
                    or record != {**scope, "registry_generation": generation}
                ):
                    raise ValueError
        except (OSError, ValueError):
            raise RootFleetV2RegistryError("fleet_v2_managed_thread_binding_invalid") from None

    def initialize_migrated_snapshot(
        self,
        prepared: object,
        *,
        host: FleetRootRuntimeHost,
        window: RootQuiescenceWindow,
    ) -> FleetSnapshotV2:
        """Publish the inactive prepared pool under the existing Root state lock."""
        try:
            migration, encoded = _validated_prepared(prepared)
        except RegistryV2MigrationError:
            raise RootFleetV2RegistryError(
                "fleet_v2_registry_candidate_invalid"
            ) from None
        if len(encoded) > MAX_DOCUMENT_BYTES:
            raise RootFleetV2RegistryError("fleet_v2_registry_candidate_invalid")
        if migration.deferred_profile_accounts:
            raise RootFleetV2RegistryError(
                "fleet_v2_registry_deferred_accounts_require_installer"
            )
        if type(host) is not FleetRootRuntimeHost:
            raise RootFleetV2RegistryError("fleet_v2_registry_migration_quiescence")

        publication_attempted = False
        try:
            # The installed start path also acquires the Registry before the host.
            with (
                self._state.existing_pinned_locked(
                    self._lock_identity, exclusive=True, nonblocking=True
                ),
                host._lock,
            ):
                if host._probe_quiescence_locked(window) != migration.quiescence_after:
                    raise RootFleetV2RegistryError(
                        "fleet_v2_registry_migration_quiescence"
                    )
                try:
                    existing = self._state._read_private_bytes_locked(
                        _REGISTRY_PATH, max_bytes=MAX_DOCUMENT_BYTES, sync=True
                    )
                except HiveStateError as error:
                    if str(error) != "state_not_found":
                        raise
                    existing = None
                if existing is not None and existing != encoded:
                    raise RootFleetV2RegistryError("fleet_v2_registry_exists")
                if existing is None:
                    publication_attempted = True
                    try:
                        self._state._replace_private_bytes_locked(
                            _REGISTRY_PATH, encoded, create_only=True
                        )
                    except HiveStateError as error:
                        if str(error) == "state_file_exists":
                            raise RootFleetV2RegistryError(
                                "fleet_v2_registry_exists"
                            ) from None
                        raise
                    existing = self._state._read_private_bytes_locked(
                        _REGISTRY_PATH, max_bytes=MAX_DOCUMENT_BYTES, sync=True
                    )
                    if existing != encoded:
                        raise RootFleetV2RegistryError(
                            "fleet_v2_registry_write_unconfirmed"
                        )
                return migration.candidate
        except FleetRootRuntimeHostError:
            raise RootFleetV2RegistryError(
                "fleet_v2_registry_migration_quiescence"
            ) from None
        except RootFleetV2RegistryError:
            raise
        except (HiveStateError, OSError):
            reason = (
                "fleet_v2_registry_write_unconfirmed"
                if publication_attempted
                else "fleet_v2_registry_unavailable"
            )
            raise RootFleetV2RegistryError(reason) from None

    def load(self, *, borrow_read: bool = False) -> FleetSnapshotV2:
        with self._lease_current_snapshot(nonblocking=False, borrow_read=borrow_read) as snapshot:
            return snapshot

    def _lease_current_snapshot(
        self, *, nonblocking: bool = True, borrow_read: bool = False,
    ) -> _ExistingReadContext:
        """Keep the confirmed Registry generation under its shared owner lock."""
        return _ExistingReadContext(
            self._current_snapshot_locked(nonblocking=nonblocking, borrow_read=borrow_read)
        )

    @contextmanager
    def _current_snapshot_locked(
        self, *, nonblocking: bool, borrow_read: bool,
    ) -> Iterator[FleetSnapshotV2]:
        caller_failed = False
        try:
            with self._state.existing_pinned_locked(
                self._lock_identity, nonblocking=nonblocking, borrow_read=borrow_read,
            ):
                snapshot = _decode_pool_snapshot(self._read_bytes())
                try:
                    yield snapshot
                except BaseException:
                    caller_failed = True
                    raise
        except Exception:
            if caller_failed:
                raise
            raise RootFleetV2RegistryError("fleet_v2_registry_unavailable") from None

    def commit_snapshot(
        self, snapshot: FleetSnapshotV2, *, expected_generation: int
    ) -> FleetSnapshotV2:
        return self._commit_snapshot(snapshot, expected_generation=expected_generation)

    def worker_port(self, principal_id: str):
        """Bind the existing coordinator CAS port to one mutable Worker row."""
        from the_hive.dynamic_worker_coordinator import _DynamicWorkerRegistryPortV1

        validate_identifier(principal_id)
        if not principal_id.startswith("dw-"):
            raise RootFleetV2RegistryError("fleet_v2_worker_registry_scope_denied")
        return _DynamicWorkerRegistryPortV1(
            partial(self.load, borrow_read=True),
            partial(self._commit_snapshot, worker_principal_id=principal_id),
        )

    def _require_worker_registry_transition(
        self, current: FleetSnapshotV2, candidate: FleetSnapshotV2, principal_id: str,
    ) -> None:
        before = next((row for row in current.runtime_principals if row.principal_id == principal_id), None)
        after = next((row for row in candidate.runtime_principals if row.principal_id == principal_id), None)
        worker = after if before is None else before
        if (
            (before is None) == (after is None)
            or type(worker) is not FleetDynamicWorkerPrincipalV2
            or replace(
                current, generation=candidate.generation,
                runtime_principals=tuple(row for row in current.runtime_principals if row != worker),
            ) != replace(candidate, runtime_principals=tuple(row for row in candidate.runtime_principals if row != worker))
        ):
            raise RootFleetV2RegistryError("fleet_v2_worker_registry_scope_denied")

        ledger = _decode_state(self._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES))
        ticket = next((item for item in ledger.tickets if item.ticket_id == worker.ticket_id), None)
        intent = next((item for item in ledger.registry_intents if item.ticket_id == worker.ticket_id), None)
        failure = next((item for item in ledger.failure_journals if item.ticket_id == worker.ticket_id), None)
        if (
            ticket is None
            or intent is None
            or not worker_registry_intent_matches(worker, ticket, intent)
            or (
                before is None
                and (ticket.phase is not SpawnPhase.HOME_COMMITTED or failure is not None)
            )
            or (
                before is not None
                and (
                    ticket.phase not in (SpawnPhase.HOME_COMMITTED, SpawnPhase.REGISTRY_RESERVED)
                    or failure is None
                    or failure.compensation_status is not CompensationStatusV1.REGISTRY_RELEASE_PENDING
                )
            )
        ):
            raise RootFleetV2RegistryError("fleet_v2_worker_registry_scope_denied")

    def _commit_snapshot(
        self, snapshot: FleetSnapshotV2, *, expected_generation: int,
        worker_principal_id: str | None = None,
    ) -> FleetSnapshotV2:
        encoded = self._encode_pool_update(snapshot, expected_generation)
        try:
            with self._state.existing_pinned_locked(self._lock_identity, exclusive=True):
                current = _decode_pool_snapshot(self._read_bytes())
                if current.generation != expected_generation:
                    raise RootFleetV2RegistryError("fleet_v2_registry_generation_conflict")
                if worker_principal_id is not None:
                    self._require_worker_registry_transition(current, snapshot, worker_principal_id)
                return self._publish_pool_update_locked(encoded)
        except RootFleetV2RegistryError:
            raise
        except Exception:
            raise RootFleetV2RegistryError("fleet_v2_registry_unavailable") from None

    def retire_completed_worker(
        self, worker: FleetDynamicWorkerPrincipalV2, completion: WorkerUseCompletion, *,
        recover_quarantined: bool = False,
    ) -> None:
        """Release one stopped Worker after the lifecycle owner returned its project."""
        if (
            type(worker) is not FleetDynamicWorkerPrincipalV2
            or type(recover_quarantined) is not bool
            or type(completion) is not WorkerUseCompletion
            or not completion.confirms(completion.lease)
            or completion.lease.principal_id != worker.principal_id
        ):
            raise RootFleetV2RegistryError("fleet_v2_worker_registry_scope_denied")
        try:
            with self._state.existing_pinned_locked(self._lock_identity, exclusive=True):
                current = _decode_pool_snapshot(self._read_bytes())
                ledger = _decode_state(
                    self._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
                )
                ticket = next((item for item in ledger.tickets if item.ticket_id == worker.ticket_id), None)
                intent = next((item for item in ledger.registry_intents if item.ticket_id == worker.ticket_id), None)
                can_retire = ticket is not None and (
                    worker_quarantine_has_a3_journal(ticket, ledger.failure_journals)
                    if recover_quarantined else
                    ticket.phase is SpawnPhase.STOPPED
                    and not any(item.ticket_id == worker.ticket_id for item in ledger.failure_journals)
                )
                if (
                    ticket is None
                    or not can_retire
                    or completion.lease.assignment_id != ticket.work_package_id
                    or intent is None
                    or not worker_registry_intent_matches(worker, ticket, intent)
                ):
                    raise RootFleetV2RegistryError("fleet_v2_worker_registry_scope_denied")
                row = next(
                    (item for item in current.runtime_principals if item.principal_id == worker.principal_id), None,
                )
                if row is None:
                    return
                if row != worker:
                    raise RootFleetV2RegistryError("fleet_v2_worker_registry_scope_denied")
                candidate = replace(
                    current, generation=current.generation + 1,
                    runtime_principals=tuple(item for item in current.runtime_principals if item != row),
                )
                self._publish_pool_update_locked(self._encode_pool_update(candidate, current.generation))
        except RootFleetV2RegistryError:
            raise
        except Exception:
            raise RootFleetV2RegistryError("fleet_v2_registry_unavailable") from None

    def _worker_answer_ticket_locked(
        self, ticket_id: str,
    ) -> tuple[WorkerSpawnTicketV2, WorkerRegistryIntentV1] | None:
        ledger = _decode_state(
            self._state._read_private_bytes_locked(_LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
        )
        ticket = next((item for item in ledger.tickets if item.ticket_id == ticket_id), None)
        intent = next((item for item in ledger.registry_intents if item.ticket_id == ticket_id), None)
        if ticket is None or intent is None or any(item.ticket_id == ticket_id for item in ledger.failure_journals):
            return None
        return ticket, intent

    def _save_worker_answer_locked(self, path: PurePosixPath, raw: bytes) -> None:
        try:
            prior = self._state._read_private_bytes_locked(path, max_bytes=MAX_HIVE_STATE_BYTES, sync=True)
        except HiveStateError as error:
            if str(error) != "state_not_found":
                raise
            self._state._replace_private_bytes_locked(path, raw, create_only=True)
        else:
            if prior != raw:
                raise ValueError

    def retain_worker_answer(
        self, worker: FleetDynamicWorkerPrincipalV2, lease: UseLease,
        answer: WorkerTerminalAnswer, *, order: TeamleadWorkerOrder,
    ) -> None:
        """Retain the answer from the live turn before the Worker is drained."""
        try:
            if (
                type(worker) is not FleetDynamicWorkerPrincipalV2
                or type(lease) is not UseLease
                or lease.principal_id != worker.principal_id
                or type(order) is not TeamleadWorkerOrder
                or (order.request_id, order.work_package_id) != (lease.session_id, lease.assignment_id)
                or type(answer) is not WorkerTerminalAnswer
                or str(UUID(answer.thread_id)) != answer.thread_id
                or type(answer.turn_id) is not str or not 1 <= len(answer.turn_id) <= 128
                or type(answer.text) is not str or not answer.text.strip()
                or len(answer.text.encode("utf-8")) > WORKER_ANSWER_MAX_BYTES
            ):
                raise ValueError
            with self._state.existing_pinned_locked(self._lock_identity, exclusive=True):
                binding = self._worker_answer_ticket_locked(worker.ticket_id)
                if binding is None:
                    raise ValueError
                ticket, intent = binding
                if (
                    ticket.phase is not SpawnPhase.RUNNING
                    or lease.assignment_id != ticket.work_package_id
                    or teamlead_assignment_request_id(lease.session_id) != ticket.request_id
                    or not worker_registry_intent_matches(worker, ticket, intent)
                ):
                    raise ValueError
                request_id = lease.session_id
                path = _worker_answer_path(request_id)
                raw = json.dumps({
                    "schema_version": 1,
                    "request_id": request_id,
                    "work_package_id": ticket.work_package_id,
                    "repository_id": order.repo_id,
                    "teamlead_id": ticket.authorized_teamlead_id,
                    "requester_principal_id": ticket.requester_principal_id,
                    "thread_id": answer.thread_id,
                    "turn_id": answer.turn_id,
                    "text": answer.text,
                }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                try:
                    self._save_worker_answer_locked(path, raw)
                except HiveStateError as error:
                    if str(error) not in {"state_unavailable", "state_write_failed", "state_file_exists"}:
                        raise
                    # Check for a lost write acknowledgement before creating anything again.
                    self._save_worker_answer_locked(path, raw)
        except (OSError, ValueError, AttributeError):
            raise RootFleetV2RegistryError("fleet_v2_worker_answer_unavailable") from None

    def read_completed_worker_answer(self, order: TeamleadWorkerOrder, *, teamlead_id: str) -> str | None:
        """Return the answer only for the already authorized WorkPackage owner."""
        try:
            path = _worker_answer_path(order.request_id)
            with self._state.existing_pinned_locked(self._lock_identity, exclusive=False):
                ticket_id = f"ticket:{teamlead_assignment_request_id(order.request_id)}"
                binding = self._worker_answer_ticket_locked(ticket_id)
                if binding is None:
                    return None
                ticket, _ = binding
                if (
                    ticket.phase is not SpawnPhase.STOPPED
                    or ticket.authorized_teamlead_id != teamlead_id
                    or ticket.work_package_id != order.work_package_id
                ):
                    return None
                snapshot = _decode_pool_snapshot(self._read_bytes())
                if any(type(row) is FleetDynamicWorkerPrincipalV2 and row.ticket_id == ticket_id
                       for row in snapshot.runtime_principals):
                    return None
                try:
                    raw = self._state._read_private_bytes_locked(path, max_bytes=MAX_HIVE_STATE_BYTES)
                except HiveStateError as error:
                    if str(error) == "state_not_found":
                        return None
                    raise
            data = json.loads(raw)
            if (
                type(data) is not dict or data.get("schema_version") != 1
                or data.get("request_id") != order.request_id
                or data.get("repository_id") != order.repo_id
                or data.get("work_package_id") != order.work_package_id
                or data.get("teamlead_id") != teamlead_id
            ):
                return None
            answer = data.get("text")
            if type(answer) is not str or not answer.strip() or len(answer.encode("utf-8")) > WORKER_ANSWER_MAX_BYTES:
                raise ValueError
            return answer
        except (OSError, ValueError, AttributeError):
            raise RootFleetV2RegistryError("fleet_v2_worker_answer_unavailable") from None

    @staticmethod
    def _encode_pool_update(snapshot: FleetSnapshotV2, expected_generation: int) -> bytes:
        try:
            if (
                type(expected_generation) is not int
                or not 1 <= expected_generation < MAX_GENERATION
                or not _is_pool_snapshot(snapshot)
                or snapshot.generation != expected_generation + 1
            ):
                raise ValueError
            encoded = (
                json.dumps(
                    fleet_document(snapshot),
                    ensure_ascii=False,
                    allow_nan=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")
            if _decode_pool_snapshot(encoded) != snapshot:
                raise ValueError
            return encoded
        except Exception:
            raise RootFleetV2RegistryError(
                "fleet_v2_registry_candidate_invalid"
            ) from None

    def _publish_pool_update_locked(self, encoded: bytes) -> FleetSnapshotV2:
        self._state._verify_held_existing_locks()
        try:
            self._state.replace_private_bytes(_REGISTRY_PATH, encoded)
            stored = self._read_bytes()
            if stored != encoded:
                raise ValueError
            return _decode_pool_snapshot(stored)
        except Exception:
            raise RootFleetV2RegistryError("fleet_v2_registry_write_unconfirmed") from None


class FleetV2RegistryOperations(DynamicTeamleadRegistryOperations):
    __slots__ = ("_store", "_snapshot", "_used", "_lock")

    def __init__(self, store: FleetV2RegistryStore, snapshot: FleetSnapshotV2):
        if (
            type(snapshot) is not FleetSnapshotV2
            or type(snapshot.schema_version) is not int
            or snapshot.schema_version != 2
            or type(snapshot.generation) is not int
            or snapshot.generation < 1
        ):
            raise ValueError("invalid fleet V2 registry snapshot")
        self._store = store
        self._snapshot = snapshot
        self._used = False
        self._lock = Lock()

    def commit_snapshot(
        self,
        snapshot: FleetSnapshotV2,
        *,
        expected_generation: int,
    ) -> FleetSnapshotV2:
        with self._lock:
            if self._used:
                raise ValueError("fleet V2 registry operations already used")
            self._used = True
        current = self._store.load()
        if (
            type(current) is not FleetSnapshotV2
            or type(current.schema_version) is not int
            or current.schema_version != 2
            or current != self._snapshot
            or type(expected_generation) is not int
            or expected_generation != self._snapshot.generation
            or type(snapshot) is not FleetSnapshotV2
            or type(snapshot.schema_version) is not int
            or snapshot.schema_version != 2
            or type(snapshot.generation) is not int
            or snapshot.generation != expected_generation + 1
        ):
            raise ValueError("invalid fleet V2 registry CAS")
        stored = self._store.commit_snapshot(
            snapshot,
            expected_generation=expected_generation,
        )
        if (
            type(stored) is not FleetSnapshotV2
            or type(stored.schema_version) is not int
            or stored.schema_version != 2
            or type(stored.generation) is not int
            or stored.generation != snapshot.generation
            or stored != snapshot
        ):
            raise ValueError("invalid fleet V2 registry CAS result")
        return stored


__all__ = (
    "FleetV2RegistryOperations",
    "FleetV2RegistryStore",
    "RootFleetV2RegistryError",
    "RootFleetV2RegistryStore",
)
