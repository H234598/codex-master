"""Nominal worker-spawn state machine over an injected atomic CAS port."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import Enum
from typing import TYPE_CHECKING, Final

from the_hive.agent_resolver import (
    canonical_resolution_decision_digest,
    canonical_worker_lifecycle,
)
from the_hive.runtime_account_allocator import (
    AllocationDenied,
    CapacityEvidence,
    CredentialLease,
    LeaseBindingReceiptV1,
    LeaseBindingReferenceV1,
    RuntimeAccountAllocator,
    ValidatedAllocationTicket,
)
from the_hive.worker_resume import (
    CapsuleGeneration,
    ResumeDenied,
    ResumeRequestPhase,
    ResumeTransactionPort,
    WorkerLifecycle,
    WorkerResumeCapsuleV2,
    WorkerResumeRequestV2,
    require_terminal_capsule,
)

if TYPE_CHECKING:
    from the_hive.hive.authority import AuthorityEngine
    from the_hive.hive.dispatch import WorkPackage
    from the_hive.hive.work_dispatcher import HiveWorkDispatcher
    from the_hive.worker_resolution_carrier import (
        WorkerResolutionCarrierV2,
        WorkerResolutionEvidenceV2,
    )

_DIGEST_RE: Final = re.compile(r"^sha256:[0-9a-f]{64}$")
_TEAMLEAD_ASSIGNMENT_PREFIX: Final = "teamlead-assignment:"
TEAMLEAD_WORKER_ORDER_MAX_BYTES: Final = 4096
WORKER_ANSWER_MAX_BYTES: Final = 65_536


class SpawnDenied(ValueError):
    """Raised when a spawn-ledger operation fails closed."""


def teamlead_assignment_request_id(order_id: str) -> str:
    return _TEAMLEAD_ASSIGNMENT_PREFIX + order_id


@dataclass(frozen=True, slots=True)
class TeamleadWorkerOrder:
    request_id: str
    repo_id: str
    work_package_id: str
    expected_version: int

    def encode(self) -> bytes:
        payload = json.dumps({
            "request_id": self.request_id,
            "repo_id": self.repo_id,
            "work_package_id": self.work_package_id,
            "expected_version": self.expected_version,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.decode(payload)
        return payload

    @classmethod
    def decode(cls, raw: bytes) -> TeamleadWorkerOrder:
        from the_hive.hive.dispatch import _version
        from the_hive.hive.messages import _id

        def exact_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
            fields = dict(pairs)
            if len(pairs) != 4 or fields.keys() != {
                "request_id", "repo_id", "work_package_id", "expected_version",
            }:
                raise SpawnDenied("invalid worker order fields")
            return fields

        if type(raw) is not bytes or not 1 <= len(raw) <= TEAMLEAD_WORKER_ORDER_MAX_BYTES:
            raise SpawnDenied("invalid worker order size")
        try:
            fields = json.loads(raw.decode("utf-8"), object_pairs_hook=exact_fields)
            if type(fields) is not dict:
                raise SpawnDenied("invalid worker order fields")
            request_id = fields["request_id"]
            if type(request_id) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id) is None:
                raise SpawnDenied("invalid assignment request_id")
            _version(fields["expected_version"])
            return cls(
                request_id, _id(fields["repo_id"], "repo"),
                _id(fields["work_package_id"], "workpackage"), fields["expected_version"],
            )
        except (ValueError, RecursionError) as exc:
            raise SpawnDenied("invalid worker order") from exc


class _RedactedNonSerializable:
    __slots__ = ()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} redacted>"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol: int) -> object:
        raise TypeError("worker spawn ledger internals are not serializable")


def _require_text(value: object, field: str) -> str:
    if type(value) is not str or not value:
        raise SpawnDenied(f"invalid {field}")
    return value


def _require_digest(value: object, field: str) -> str:
    value = _require_text(value, field)
    if _DIGEST_RE.fullmatch(value) is None:
        raise SpawnDenied(f"invalid {field}")
    return value


def _require_counter(value: object, field: str) -> int:
    if type(value) is not int or value < 0:
        raise SpawnDenied(f"invalid {field}")
    return value


class PrincipalRole(str, Enum):
    NON_LEADERSHIP = "non_leadership"
    TEAMLEADER = "teamleader"
    QUEEN = "queen"


class WorkerFailureCodeV1(str, Enum):
    PRE_A3_FAILURE = "PRE_A3_FAILURE"
    A3_EXECUTION_FAILED_OR_UNKNOWN = "A3_EXECUTION_FAILED_OR_UNKNOWN"
    START_STATE_UNKNOWN = "START_STATE_UNKNOWN"


class WorkerFailureOriginV1(str, Enum):
    PRE_A3 = "PRE_A3"
    A3_ENTERED = "A3_ENTERED"
    RECOVERY_UNKNOWN = "RECOVERY_UNKNOWN"


class CompensationStatusV1(str, Enum):
    NONE = "NONE"
    REGISTRY_RELEASE_PENDING = "REGISTRY_RELEASE_PENDING"
    REGISTRY_RELEASED = "REGISTRY_RELEASED"
    HOME_RELEASE_FAILED = "HOME_RELEASE_FAILED"
    LEASE_RELEASE_FAILED = "LEASE_RELEASE_FAILED"
    COMPENSATED = "COMPENSATED"
    QUARANTINED = "QUARANTINED"


class SpawnPhase(str, Enum):
    REQUESTED = "REQUESTED"
    CLAIMED = "CLAIMED"
    OFFER_VALIDATED = "OFFER_VALIDATED"
    LEASE_RESERVED = "LEASE_RESERVED"
    PROJECTED = "PROJECTED"
    HOME_COMMITTED = "HOME_COMMITTED"
    REGISTRY_RESERVED = "REGISTRY_RESERVED"
    START_GRANTED = "START_GRANTED"
    RUNNING = "RUNNING"
    DRAINING = "DRAINING"
    CHECKPOINTED = "CHECKPOINTED"
    STOPPED = "STOPPED"
    DENIED = "DENIED"
    ROLLED_BACK = "ROLLED_BACK"
    QUARANTINED = "QUARANTINED"


_NEXT_PHASES: Final = {
    SpawnPhase.REQUESTED: frozenset({SpawnPhase.DENIED}),
    SpawnPhase.CLAIMED: frozenset({SpawnPhase.OFFER_VALIDATED, SpawnPhase.DENIED}),
    SpawnPhase.OFFER_VALIDATED: frozenset(
        {SpawnPhase.LEASE_RESERVED, SpawnPhase.DENIED}
    ),
    SpawnPhase.LEASE_RESERVED: frozenset(
        {
            SpawnPhase.PROJECTED,
            SpawnPhase.ROLLED_BACK,
            SpawnPhase.QUARANTINED,
        }
    ),
    SpawnPhase.PROJECTED: frozenset(
        {
            SpawnPhase.HOME_COMMITTED,
            SpawnPhase.ROLLED_BACK,
            SpawnPhase.QUARANTINED,
        }
    ),
    SpawnPhase.HOME_COMMITTED: frozenset(
        {
            SpawnPhase.REGISTRY_RESERVED,
            SpawnPhase.ROLLED_BACK,
            SpawnPhase.QUARANTINED,
        }
    ),
    SpawnPhase.REGISTRY_RESERVED: frozenset(
        {
            SpawnPhase.START_GRANTED,
            SpawnPhase.ROLLED_BACK,
            SpawnPhase.QUARANTINED,
        }
    ),
    SpawnPhase.START_GRANTED: frozenset(
        {
            SpawnPhase.RUNNING,
            SpawnPhase.ROLLED_BACK,
            SpawnPhase.QUARANTINED,
        }
    ),
    SpawnPhase.RUNNING: frozenset({SpawnPhase.DRAINING, SpawnPhase.QUARANTINED}),
    SpawnPhase.DRAINING: frozenset({SpawnPhase.CHECKPOINTED, SpawnPhase.QUARANTINED}),
    SpawnPhase.CHECKPOINTED: frozenset({SpawnPhase.STOPPED, SpawnPhase.QUARANTINED}),
}


_NEXT_COMPENSATION: Final = {
    CompensationStatusV1.REGISTRY_RELEASE_PENDING: frozenset(
        {
            CompensationStatusV1.REGISTRY_RELEASED,
            CompensationStatusV1.QUARANTINED,
        }
    ),
    CompensationStatusV1.REGISTRY_RELEASED: frozenset(
        {
            CompensationStatusV1.COMPENSATED,
            CompensationStatusV1.HOME_RELEASE_FAILED,
            CompensationStatusV1.LEASE_RELEASE_FAILED,
            CompensationStatusV1.QUARANTINED,
        }
    ),
    CompensationStatusV1.HOME_RELEASE_FAILED: frozenset(
        {CompensationStatusV1.QUARANTINED}
    ),
    CompensationStatusV1.LEASE_RELEASE_FAILED: frozenset(
        {CompensationStatusV1.QUARANTINED}
    ),
}

_FAILURE_ORIGINS: Final = {
    WorkerFailureCodeV1.PRE_A3_FAILURE: WorkerFailureOriginV1.PRE_A3,
    WorkerFailureCodeV1.A3_EXECUTION_FAILED_OR_UNKNOWN: (
        WorkerFailureOriginV1.A3_ENTERED
    ),
    WorkerFailureCodeV1.START_STATE_UNKNOWN: (WorkerFailureOriginV1.RECOVERY_UNKNOWN),
}

_RESUME_BIND_PHASES: Final = frozenset(
    {
        SpawnPhase.LEASE_RESERVED,
        SpawnPhase.PROJECTED,
        SpawnPhase.HOME_COMMITTED,
        SpawnPhase.REGISTRY_RESERVED,
        SpawnPhase.START_GRANTED,
        SpawnPhase.RUNNING,
        SpawnPhase.DRAINING,
    }
)


def _initial_compensation_status(
    failure_code: WorkerFailureCodeV1,
    origin: WorkerFailureOriginV1,
) -> CompensationStatusV1:
    if origin is not _FAILURE_ORIGINS[failure_code]:
        raise SpawnDenied("primary failure binding denied")
    if origin is WorkerFailureOriginV1.PRE_A3:
        return CompensationStatusV1.REGISTRY_RELEASE_PENDING
    return CompensationStatusV1.QUARANTINED


def _require_failure_journal_for_phase(
    current: WorkerSpawnTicketV2,
    phase: SpawnPhase,
    failure_journal: WorkerFailureJournalV1 | None,
) -> None:
    if (
        phase is SpawnPhase.ROLLED_BACK
        and failure_journal is not None
        and (
            failure_journal.ledger_revision != current.ledger_revision
            or failure_journal.fence_epoch != current.fence_epoch
            or failure_journal.primary_failure_origin
            is not WorkerFailureOriginV1.PRE_A3
            or failure_journal.compensation_status
            is not CompensationStatusV1.COMPENSATED
        )
    ):
        raise SpawnDenied("rollback failure journal denied")
    if (
        phase is SpawnPhase.QUARANTINED
        and failure_journal is not None
        and (
            failure_journal.ledger_revision != current.ledger_revision
            or failure_journal.fence_epoch != current.fence_epoch
            or failure_journal.compensation_status
            is not CompensationStatusV1.QUARANTINED
        )
    ):
        raise SpawnDenied("quarantine failure journal denied")


@dataclass(frozen=True, slots=True, repr=False)
class LedgerRevision(_RedactedNonSerializable):
    value: int

    def __post_init__(self) -> None:
        _require_counter(self.value, "ledger revision")


@dataclass(frozen=True, slots=True, repr=False)
class FenceEpoch(_RedactedNonSerializable):
    value: int

    def __post_init__(self) -> None:
        _require_counter(self.value, "fence epoch")


@dataclass(frozen=True, slots=True, repr=False)
class WorkerPermissionReceipt(_RedactedNonSerializable):
    sha256: str
    size: int

    def __post_init__(self) -> None:
        if type(self.sha256) is not str or re.fullmatch(r"[0-9a-f]{64}", self.sha256) is None:
            raise SpawnDenied("invalid project permissions digest")
        _require_counter(self.size, "project permissions size")
        if not 1 <= self.size < 2**63:
            raise SpawnDenied("invalid project permissions size")


@dataclass(frozen=True, slots=True, init=False, repr=False)
class WorkerProjectStartConfirmation(_RedactedNonSerializable):
    """Local Root receipt for a verified native Worker adopted by its watcher."""

    principal_id: str
    lease_reference: LeaseBindingReferenceV1
    permissions: WorkerPermissionReceipt

    @classmethod
    def _issue(
        cls, principal_id: str, lease_reference: LeaseBindingReferenceV1,
        permissions: WorkerPermissionReceipt,
    ) -> WorkerProjectStartConfirmation:
        confirmation = object.__new__(cls)
        object.__setattr__(confirmation, "principal_id", principal_id)
        object.__setattr__(confirmation, "lease_reference", lease_reference)
        object.__setattr__(confirmation, "permissions", permissions)
        return confirmation


@dataclass(frozen=True, slots=True, repr=False)
class WorkerRegistryIntentV1(_RedactedNonSerializable):
    ticket_id: str
    ledger_revision: LedgerRevision
    fence_epoch: FenceEpoch
    principal_digest: str | None = None
    project_permissions: WorkerPermissionReceipt | None = None

    def __post_init__(self) -> None:
        _require_text(self.ticket_id, "ticket_id")
        if type(self.ledger_revision) is not LedgerRevision:
            raise SpawnDenied("invalid ledger revision")
        if type(self.fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid fence epoch")
        if self.principal_digest is not None:
            _require_digest(self.principal_digest, "registry principal digest")
        if self.project_permissions is not None and (
            type(self.project_permissions) is not WorkerPermissionReceipt or self.principal_digest is None
        ):
            raise SpawnDenied("project permissions require a registry principal intent")


@dataclass(frozen=True, slots=True, repr=False)
class WorkerFailureJournalV1(_RedactedNonSerializable):
    primary_failure_code: WorkerFailureCodeV1
    primary_failure_origin: WorkerFailureOriginV1
    compensation_status: CompensationStatusV1
    ticket_id: str
    ledger_revision: LedgerRevision
    fence_epoch: FenceEpoch

    def __post_init__(self) -> None:
        if type(self.primary_failure_code) is not WorkerFailureCodeV1:
            raise SpawnDenied("invalid primary failure code")
        if type(self.primary_failure_origin) is not WorkerFailureOriginV1:
            raise SpawnDenied("invalid primary failure origin")
        if type(self.compensation_status) is not CompensationStatusV1:
            raise SpawnDenied("invalid compensation status")
        _require_text(self.ticket_id, "ticket_id")
        if type(self.ledger_revision) is not LedgerRevision:
            raise SpawnDenied("invalid ledger revision")
        if type(self.fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid fence epoch")


def worker_quarantine_has_a3_journal(
    ticket: WorkerSpawnTicketV2, journals: tuple[WorkerFailureJournalV1, ...],
) -> bool:
    """Recognize the exact terminal journal for an attempted Worker start."""
    if ticket.phase is not SpawnPhase.QUARANTINED:
        return False
    matching = [journal for journal in journals if journal.ticket_id == ticket.ticket_id]
    if len(matching) != 1:
        return False
    journal = matching[0]
    return (
        journal.fence_epoch == ticket.fence_epoch
        and journal.ledger_revision.value + 1 == ticket.ledger_revision.value
        and journal.primary_failure_code is WorkerFailureCodeV1.A3_EXECUTION_FAILED_OR_UNKNOWN
        and journal.primary_failure_origin is WorkerFailureOriginV1.A3_ENTERED
        and journal.compensation_status is CompensationStatusV1.QUARANTINED
    )


@dataclass(frozen=True, slots=True, repr=False)
class Generation(_RedactedNonSerializable):
    value: int

    def __post_init__(self) -> None:
        _require_counter(self.value, "generation")


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedPrincipalV2(_RedactedNonSerializable):
    principal_id: str
    role: PrincipalRole
    authority_digest: str

    def __post_init__(self) -> None:
        _require_text(self.principal_id, "principal_id")
        if type(self.role) is not PrincipalRole:
            raise SpawnDenied("invalid principal role")
        _require_digest(self.authority_digest, "authority_digest")


@dataclass(frozen=True, slots=True, repr=False)
class LeaseBindingConsumerInputV1(_RedactedNonSerializable):
    """Exact P0 objects transported to one bound lease consumer."""

    receipt: LeaseBindingReceiptV1
    lease: CredentialLease
    allocation_ticket: ValidatedAllocationTicket
    capacity_evidence: CapacityEvidence

    def __post_init__(self) -> None:
        if type(self.receipt) is not LeaseBindingReceiptV1:
            raise SpawnDenied("lease binding verification denied")
        if type(self.lease) is not CredentialLease:
            raise SpawnDenied("lease binding verification denied")
        if type(self.allocation_ticket) is not ValidatedAllocationTicket:
            raise SpawnDenied("lease binding verification denied")
        if type(self.capacity_evidence) is not CapacityEvidence:
            raise SpawnDenied("lease binding verification denied")

    def __copy__(self) -> object:
        raise TypeError("worker spawn ledger internals are not serializable")

    def __deepcopy__(self, _memo: object) -> object:
        raise TypeError("worker spawn ledger internals are not serializable")


@dataclass(frozen=True, slots=True, repr=False)
class WorkerSpawnTicketV2(_RedactedNonSerializable):
    ticket_id: str
    request_id: str
    requester_principal_id: str
    requester_authority_digest: str
    work_package_id: str
    topic_digest: str
    target_class_id: str
    authorized_teamlead_id: str
    authorized_teamlead_authority_digest: str
    resolution_decision_digest: str
    resolution_generation: Generation
    policy_digest: str
    policy_generation: Generation
    lifecycle: WorkerLifecycle
    resume_requirement: bool
    fence_epoch: FenceEpoch
    ledger_revision: LedgerRevision
    phase: SpawnPhase
    claimed_by_principal_id: str | None = None
    lease_binding_reference: LeaseBindingReferenceV1 | None = None
    account_binding_digest: str | None = None
    source_resume_capsule_digest: str | None = None
    source_resume_capsule_generation: CapsuleGeneration | None = None
    topic_resume_binding: str | None = None
    source_resume_policy_digest: str | None = None
    source_resume_account_binding_digest: str | None = None
    resume_capsule_digest: str | None = None
    resume_capsule_generation: CapsuleGeneration | None = None

    def __post_init__(self) -> None:
        _require_text(self.ticket_id, "ticket_id")
        _require_text(self.request_id, "request_id")
        _require_text(self.requester_principal_id, "requester_principal_id")
        _require_digest(self.requester_authority_digest, "requester_authority_digest")
        _require_text(self.work_package_id, "work_package_id")
        _require_digest(self.topic_digest, "topic_digest")
        _require_text(self.target_class_id, "target_class_id")
        _require_text(self.authorized_teamlead_id, "authorized_teamlead_id")
        _require_digest(
            self.authorized_teamlead_authority_digest,
            "authorized_teamlead_authority_digest",
        )
        _require_digest(self.resolution_decision_digest, "resolution_decision_digest")
        if type(self.resolution_generation) is not Generation:
            raise SpawnDenied("invalid resolution generation")
        _require_digest(self.policy_digest, "policy_digest")
        if type(self.policy_generation) is not Generation:
            raise SpawnDenied("invalid policy generation")
        if type(self.lifecycle) is not WorkerLifecycle:
            raise SpawnDenied("invalid lifecycle")
        if type(self.resume_requirement) is not bool:
            raise SpawnDenied("invalid resume requirement")
        if type(self.fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid fence epoch")
        if (
            type(self.ledger_revision) is not LedgerRevision
            or self.ledger_revision.value < 1
        ):
            raise SpawnDenied("invalid ledger revision")
        if type(self.phase) is not SpawnPhase:
            raise SpawnDenied("invalid spawn phase")
        if self.claimed_by_principal_id is not None:
            _require_text(self.claimed_by_principal_id, "claimed_by_principal_id")
        self._validate_optional_binding_pair(
            self.lease_binding_reference,
            self.account_binding_digest,
            "lease",
        )
        self._validate_optional_binding_pair(
            self.source_resume_capsule_digest,
            self.source_resume_capsule_generation,
            "source resume capsule",
        )
        if self.source_resume_capsule_digest is None:
            if any(
                binding is not None
                for binding in (
                    self.topic_resume_binding,
                    self.source_resume_policy_digest,
                    self.source_resume_account_binding_digest,
                )
            ):
                raise SpawnDenied("orphan source resume binding")
        else:
            _require_digest(self.topic_resume_binding, "topic_resume_binding")
            _require_digest(
                self.source_resume_policy_digest,
                "source_resume_policy_digest",
            )
            _require_digest(
                self.source_resume_account_binding_digest,
                "source_resume_account_binding_digest",
            )
        self._validate_optional_binding_pair(
            self.resume_capsule_digest,
            self.resume_capsule_generation,
            "resume capsule",
        )

    @staticmethod
    def _validate_optional_binding_pair(
        reference: object | None, account_binding: object | None, field: str
    ) -> None:
        if (reference is None) != (account_binding is None):
            raise SpawnDenied(f"incomplete {field} binding")
        if reference is None:
            return
        if field == "lease":
            if type(reference) is not LeaseBindingReferenceV1:
                raise SpawnDenied("invalid lease binding reference")
            _require_digest(account_binding, "account_binding_digest")
        elif type(account_binding) is not CapsuleGeneration:
            raise SpawnDenied("invalid capsule generation")


@dataclass(frozen=True, slots=True, repr=False)
class SpawnLedgerStateV2(_RedactedNonSerializable):
    state_revision: LedgerRevision
    tickets: tuple[WorkerSpawnTicketV2, ...]
    consumed_capsule_digests: tuple[str, ...]
    used_lease_binding_references: tuple[LeaseBindingReferenceV1, ...]
    registry_intents: tuple[WorkerRegistryIntentV1, ...] = ()
    failure_journals: tuple[WorkerFailureJournalV1, ...] = ()

    def __post_init__(self) -> None:
        if type(self.state_revision) is not LedgerRevision:
            raise SpawnDenied("invalid state revision")
        if type(self.tickets) is not tuple or any(
            type(ticket) is not WorkerSpawnTicketV2 for ticket in self.tickets
        ):
            raise SpawnDenied("invalid ledger tickets")
        if len({ticket.request_id for ticket in self.tickets}) != len(self.tickets):
            raise SpawnDenied("duplicate request in ledger state")
        self._validate_digest_tuple(
            self.consumed_capsule_digests, "consumed capsule digests"
        )
        self._validate_reference_tuple(
            self.used_lease_binding_references, "used lease binding references"
        )
        self._validate_record_tuple(
            self.registry_intents,
            WorkerRegistryIntentV1,
            "registry intents",
        )
        self._validate_record_tuple(
            self.failure_journals,
            WorkerFailureJournalV1,
            "failure journals",
        )

    @staticmethod
    def _validate_digest_tuple(values: object, field: str) -> None:
        if type(values) is not tuple:
            raise SpawnDenied(f"invalid {field}")
        for value in values:
            _require_digest(value, field)
        if len(set(values)) != len(values):
            raise SpawnDenied(f"duplicate {field}")

    @staticmethod
    def _validate_reference_tuple(values: object, field: str) -> None:
        if type(values) is not tuple:
            raise SpawnDenied(f"invalid {field}")
        for value in values:
            if type(value) is not LeaseBindingReferenceV1:
                raise SpawnDenied(f"invalid {field}")
        if len(set(values)) != len(values):
            raise SpawnDenied(f"duplicate {field}")

    @staticmethod
    def _validate_record_tuple(
        values: object, record_type: type[object], field: str
    ) -> None:
        if type(values) is not tuple or any(
            type(value) is not record_type for value in values
        ):
            raise SpawnDenied(f"invalid {field}")
        ticket_ids = tuple(value.ticket_id for value in values)
        if len(set(ticket_ids)) != len(ticket_ids):
            raise SpawnDenied(f"duplicate {field}")

    @classmethod
    def empty(cls) -> SpawnLedgerStateV2:
        return cls(
            state_revision=LedgerRevision(0),
            tickets=(),
            consumed_capsule_digests=(),
            used_lease_binding_references=(),
            registry_intents=(),
            failure_journals=(),
        )


class SpawnLedgerStatePort(ABC):
    """Injected aggregate read/CAS boundary; backend owns cross-instance atomicity."""

    @abstractmethod
    def read(self) -> SpawnLedgerStateV2:
        raise NotImplementedError

    @abstractmethod
    def compare_and_swap(
        self,
        expected_revision: LedgerRevision,
        replacement: SpawnLedgerStateV2,
    ) -> bool:
        raise NotImplementedError


class WorkerSpawnLedger(ResumeTransactionPort):
    """Fail-closed spawn state machine with no storage or runtime I/O."""

    __slots__ = ("_allocator", "_delegable_class_ids", "_state_port")

    def __init__(
        self,
        *,
        state_port: SpawnLedgerStatePort,
        delegable_nonleadership_class_ids: frozenset[str],
        allocator: RuntimeAccountAllocator,
    ) -> None:
        if not isinstance(state_port, SpawnLedgerStatePort):
            raise SpawnDenied("nominal spawn ledger state port required")
        if type(delegable_nonleadership_class_ids) is not frozenset or not (
            delegable_nonleadership_class_ids
        ):
            raise SpawnDenied("invalid delegable class set")
        if any(
            type(class_id) is not str or not class_id
            for class_id in delegable_nonleadership_class_ids
        ):
            raise SpawnDenied("invalid delegable class set")
        if type(allocator) is not RuntimeAccountAllocator:
            raise SpawnDenied("runtime account allocator required")
        self._allocator = allocator
        self._state_port = state_port
        self._delegable_class_ids = delegable_nonleadership_class_ids

    def __len__(self) -> int:
        return len(self._read_state().tickets)

    def read(self, request_id: object) -> WorkerSpawnTicketV2 | None:
        request_id = _require_text(request_id, "request_id")
        return self._find_ticket(self._read_state(), request_id)

    def publish_requested(
        self,
        *,
        request_id: object,
        requester: object,
        work_package_id: object,
        topic_digest: object,
        target_class_id: object,
        authorized_teamlead: object,
        resolution_decision_digest: object,
        resolution_generation: object,
        policy_digest: object,
        policy_generation: object,
        lifecycle: object,
        resume_requirement: object,
        fence_epoch: object,
    ) -> WorkerSpawnTicketV2:
        request_id = _require_text(request_id, "request_id")
        if request_id.startswith(_TEAMLEAD_ASSIGNMENT_PREFIX):
            raise SpawnDenied("reserved request namespace")
        requester = self._require_principal(
            requester, PrincipalRole.NON_LEADERSHIP, "requester"
        )
        authorized_teamlead = self._require_principal(
            authorized_teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        target_class_id = _require_text(target_class_id, "target_class_id")
        if type(resolution_generation) is not Generation:
            raise SpawnDenied("invalid resolution generation")
        if type(policy_generation) is not Generation:
            raise SpawnDenied("invalid policy generation")
        if type(lifecycle) is not WorkerLifecycle:
            raise SpawnDenied("invalid lifecycle")
        if type(resume_requirement) is not bool:
            raise SpawnDenied("invalid resume requirement")
        if type(fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid fence epoch")

        ticket = WorkerSpawnTicketV2(
            ticket_id=f"ticket:{request_id}",
            request_id=request_id,
            requester_principal_id=requester.principal_id,
            requester_authority_digest=requester.authority_digest,
            work_package_id=_require_text(work_package_id, "work_package_id"),
            topic_digest=_require_digest(topic_digest, "topic_digest"),
            target_class_id=target_class_id,
            authorized_teamlead_id=authorized_teamlead.principal_id,
            authorized_teamlead_authority_digest=(authorized_teamlead.authority_digest),
            resolution_decision_digest=_require_digest(
                resolution_decision_digest, "resolution_decision_digest"
            ),
            resolution_generation=resolution_generation,
            policy_digest=_require_digest(policy_digest, "policy_digest"),
            policy_generation=policy_generation,
            lifecycle=lifecycle,
            resume_requirement=resume_requirement,
            fence_epoch=fence_epoch,
            ledger_revision=LedgerRevision(1),
            phase=SpawnPhase.REQUESTED,
        )
        self._insert_initial(ticket)
        return ticket

    def claim_teamlead_order(
        self, order: TeamleadWorkerOrder, *,
        dispatcher: HiveWorkDispatcher,
        authority: AuthorityEngine,
        teamlead: VerifiedPrincipalV2,
        resolve: Callable[[WorkPackage], tuple[WorkerResolutionEvidenceV2, bool]],
    ) -> tuple[WorkerSpawnTicketV2, WorkerResolutionCarrierV2]:
        """Resolve only a current, authorized WorkPackage, then claim it in the ledger."""
        from the_hive.hive.authority import AuthorityEngine
        from the_hive.hive.work_dispatcher import HiveWorkDispatcher

        if (
            type(order) is not TeamleadWorkerOrder
            or type(dispatcher) is not HiveWorkDispatcher
            or type(authority) is not AuthorityEngine
            or not callable(resolve)
        ):
            raise SpawnDenied("invalid teamlead assignment authority")
        teamlead = self._require_principal(teamlead, PrincipalRole.TEAMLEADER, "teamlead")
        if self.read(teamlead_assignment_request_id(order.request_id)) is not None:
            raise SpawnDenied("request replay")
        package, topic_digest = dispatcher.authorize_worker_workpackage(
            authority=authority, teamlead_id=teamlead.principal_id, repo_id=order.repo_id,
            workpackage_id=order.work_package_id, expected_version=order.expected_version,
        )
        evidence, resume_requirement = resolve(package)
        return self.claim_teamlead_assignment(
            dispatcher=dispatcher, authority=authority, request_id=order.request_id,
            repo_id=order.repo_id, work_package_id=order.work_package_id,
            expected_version=order.expected_version, teamlead=teamlead, evidence=evidence,
            resume_requirement=resume_requirement, resolved_topic_digest=topic_digest,
        )

    def claim_teamlead_assignment(
        self,
        *,
        dispatcher: HiveWorkDispatcher,
        authority: AuthorityEngine,
        request_id: str,
        repo_id: str,
        work_package_id: str,
        expected_version: int,
        teamlead: VerifiedPrincipalV2,
        evidence: WorkerResolutionEvidenceV2,
        resume_requirement: bool,
        resolved_topic_digest: str | None = None,
    ) -> tuple[WorkerSpawnTicketV2, WorkerResolutionCarrierV2]:
        """Claim a direct order after binding its WorkPackage and resolver evidence."""
        from the_hive.hive.authority import AuthorityEngine
        from the_hive.hive.work_dispatcher import HiveWorkDispatcher
        from the_hive.worker_resolution_carrier import WorkerResolutionEvidenceV2

        if (
            type(dispatcher) is not HiveWorkDispatcher
            or type(authority) is not AuthorityEngine
            or type(evidence) is not WorkerResolutionEvidenceV2
        ):
            raise SpawnDenied("invalid teamlead assignment authority")
        teamlead = self._require_principal(teamlead, PrincipalRole.TEAMLEADER, "teamlead")
        request_id = _require_text(request_id, "request_id")
        if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id) is None:
            raise SpawnDenied("invalid assignment request_id")
        package, topic_digest = dispatcher.authorize_worker_workpackage(
            authority=authority,
            teamlead_id=teamlead.principal_id,
            repo_id=repo_id,
            workpackage_id=work_package_id,
            expected_version=expected_version,
        )
        if resolved_topic_digest is not None and topic_digest != resolved_topic_digest:
            raise SpawnDenied("teamlead assignment scope changed during resolution")
        return self._insert_teamlead_assignment(
            request_id, package.workpackage_id, topic_digest, teamlead, evidence, resume_requirement,
        )

    def _insert_teamlead_assignment(
        self, request_id: str, work_package_id: str, topic_digest: str, teamlead: VerifiedPrincipalV2,
        evidence: WorkerResolutionEvidenceV2, resume_requirement: bool,
    ) -> tuple[WorkerSpawnTicketV2, WorkerResolutionCarrierV2]:
        from the_hive.worker_resolution_carrier import WorkerResolutionEvidenceV2, build_worker_resolution_carrier

        if type(evidence) is not WorkerResolutionEvidenceV2:
            raise SpawnDenied("invalid teamlead assignment authority")
        teamlead = self._require_principal(teamlead, PrincipalRole.TEAMLEADER, "teamlead")
        if type(request_id) is not str or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id) is None:
            raise SpawnDenied("invalid assignment request_id")
        request_id = teamlead_assignment_request_id(request_id)
        decision = evidence.decision
        decision_digest = canonical_resolution_decision_digest(decision)
        ticket = WorkerSpawnTicketV2(
            ticket_id=f"ticket:{request_id}",
            request_id=request_id,
            requester_principal_id=teamlead.principal_id,
            requester_authority_digest=teamlead.authority_digest,
            work_package_id=work_package_id,
            topic_digest=topic_digest,
            target_class_id=decision.class_id,
            authorized_teamlead_id=teamlead.principal_id,
            authorized_teamlead_authority_digest=teamlead.authority_digest,
            resolution_decision_digest=decision_digest,
            resolution_generation=evidence.resolution_generation,
            policy_digest=evidence.policy_digest,
            policy_generation=evidence.policy_generation,
            lifecycle=WorkerLifecycle(canonical_worker_lifecycle(decision.lifecycle)),
            resume_requirement=resume_requirement,
            fence_epoch=evidence.ticket_fence_epoch,
            ledger_revision=LedgerRevision(1),
            phase=SpawnPhase.CLAIMED,
            claimed_by_principal_id=teamlead.principal_id,
        )
        carrier = build_worker_resolution_carrier(ticket, evidence)
        self._insert_initial(ticket)
        return ticket, carrier

    def require_current_teamlead_assignment(
        self,
        ticket: WorkerSpawnTicketV2,
        *,
        dispatcher: HiveWorkDispatcher,
        authority: AuthorityEngine,
        repo_id: str,
        expected_version: int,
        teamlead: VerifiedPrincipalV2,
        running: bool = False,
    ) -> None:
        """Recheck the direct order at launch or before sending the running Worker its task."""
        from the_hive.hive.authority import AuthorityEngine
        from the_hive.hive.work_dispatcher import HiveWorkDispatcher

        if type(dispatcher) is not HiveWorkDispatcher or type(authority) is not AuthorityEngine:
            raise SpawnDenied("invalid teamlead assignment authority")
        self._require_reserved_teamlead_assignment(ticket, teamlead, running=running)
        _, topic_digest = dispatcher.authorize_worker_workpackage(
            authority=authority,
            teamlead_id=teamlead.principal_id,
            repo_id=repo_id,
            workpackage_id=ticket.work_package_id,
            expected_version=expected_version,
        )
        if topic_digest != ticket.topic_digest:
            raise SpawnDenied("teamlead assignment scope changed")

    def _require_reserved_teamlead_assignment(
        self, ticket: WorkerSpawnTicketV2, teamlead: VerifiedPrincipalV2, *, running: bool = False,
    ) -> None:
        ticket = self._require_ticket_value(ticket)
        teamlead = self._require_principal(teamlead, PrincipalRole.TEAMLEADER, "teamlead")
        self._require_teamlead(ticket, teamlead)
        if (
            not ticket.request_id.startswith(_TEAMLEAD_ASSIGNMENT_PREFIX)
            or ticket.requester_principal_id != ticket.authorized_teamlead_id
            or ticket.requester_authority_digest != ticket.authorized_teamlead_authority_digest
            or ticket.claimed_by_principal_id != ticket.authorized_teamlead_id
            or ticket.source_resume_capsule_digest is not None
            or ticket.phase not in (
                {SpawnPhase.RUNNING} if running else {SpawnPhase.REGISTRY_RESERVED, SpawnPhase.START_GRANTED}
            )
            or self.read(ticket.request_id) is not ticket
        ):
            raise SpawnDenied("teamlead assignment not reserved")

    def _insert_initial(self, ticket: WorkerSpawnTicketV2) -> None:
        if ticket.target_class_id not in self._delegable_class_ids:
            raise SpawnDenied("leadership target forbidden")
        state = self._read_state()
        if self._find_ticket(state, ticket.request_id) is not None:
            raise SpawnDenied("request replay")
        self._commit(state, tickets=state.tickets + (ticket,))

    def claim(
        self,
        request_id: object,
        *,
        teamlead: object,
        expected_revision: object,
    ) -> WorkerSpawnTicketV2:
        request_id = _require_text(request_id, "request_id")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        state = self._read_state()
        ticket = self._require_ticket(state, request_id)
        self._require_revision(ticket, expected_revision)
        self._require_teamlead(ticket, teamlead)
        if ticket.phase is not SpawnPhase.REQUESTED:
            raise SpawnDenied("request already claimed or terminal")

        claimed = self._advance_ticket(
            ticket,
            phase=SpawnPhase.CLAIMED,
            claimed_by_principal_id=teamlead.principal_id,
        )
        self._commit(state, tickets=self._replace_ticket(state, claimed))
        return claimed

    def record_registry_intent(
        self,
        ticket: object,
        *,
        expected_revision: object,
        expected_fence_epoch: object,
        teamlead: object,
        principal_digest: str | None = None,
        project_permissions: WorkerPermissionReceipt | None = None,
    ) -> WorkerSpawnTicketV2:
        ticket = self._require_ticket_value(ticket)
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        if type(expected_fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid expected fence")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        state = self._read_state()
        current = self._require_current_ticket(state, ticket)
        self._require_revision(current, expected_revision)
        self._require_fence(current, expected_fence_epoch)
        self._require_teamlead(current, teamlead)
        if principal_digest is not None and (
            current.phase is not SpawnPhase.HOME_COMMITTED or current.lease_binding_reference is None
        ):
            raise SpawnDenied("registry principal intent requires a committed Home")
        if self._find_registry_intent(state, current.ticket_id) is not None:
            raise SpawnDenied("intent replay")

        advanced = self._advance_ticket(current)
        intent = WorkerRegistryIntentV1(
            ticket_id=advanced.ticket_id,
            ledger_revision=advanced.ledger_revision,
            fence_epoch=advanced.fence_epoch,
            principal_digest=principal_digest,
            project_permissions=project_permissions,
        )
        self._commit(
            state,
            tickets=self._replace_ticket(state, advanced),
            registry_intents=state.registry_intents + (intent,),
        )
        return advanced

    def record_failure(
        self,
        ticket: object,
        *,
        primary_failure_code: object,
        primary_failure_origin: object,
        compensation_status: object,
        expected_revision: object,
        expected_fence_epoch: object,
        teamlead: object,
    ) -> WorkerSpawnTicketV2:
        ticket = self._require_ticket_value(ticket)
        if type(primary_failure_code) is not WorkerFailureCodeV1:
            raise SpawnDenied("invalid primary failure code")
        if type(primary_failure_origin) is not WorkerFailureOriginV1:
            raise SpawnDenied("invalid primary failure origin")
        if type(compensation_status) is not CompensationStatusV1:
            raise SpawnDenied("invalid compensation status")
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        if type(expected_fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid expected fence")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        state = self._read_state()
        current = self._require_current_ticket(state, ticket)
        self._require_revision(current, expected_revision)
        self._require_fence(current, expected_fence_epoch)
        self._require_teamlead(current, teamlead)
        if self._find_failure_journal(state, current.ticket_id) is not None:
            raise SpawnDenied("failure journal replay")

        if compensation_status is not _initial_compensation_status(
            primary_failure_code, primary_failure_origin
        ):
            raise SpawnDenied("invalid initial compensation status")

        advanced = self._advance_ticket(current)
        journal = WorkerFailureJournalV1(
            primary_failure_code=primary_failure_code,
            primary_failure_origin=primary_failure_origin,
            compensation_status=compensation_status,
            ticket_id=advanced.ticket_id,
            ledger_revision=advanced.ledger_revision,
            fence_epoch=advanced.fence_epoch,
        )
        self._commit(
            state,
            tickets=self._replace_ticket(state, advanced),
            failure_journals=state.failure_journals + (journal,),
        )
        return advanced

    def advance_compensation_status(
        self,
        ticket: object,
        *,
        compensation_status: object,
        expected_revision: object,
        expected_fence_epoch: object,
        teamlead: object,
    ) -> WorkerSpawnTicketV2:
        ticket = self._require_ticket_value(ticket)
        if type(compensation_status) is not CompensationStatusV1:
            raise SpawnDenied("invalid compensation status")
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        if type(expected_fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid expected fence")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        state = self._read_state()
        current = self._require_current_ticket(state, ticket)
        self._require_revision(current, expected_revision)
        self._require_fence(current, expected_fence_epoch)
        self._require_teamlead(current, teamlead)
        journal = self._find_failure_journal(state, current.ticket_id)
        if journal is None:
            raise SpawnDenied("failure journal required")
        if (
            journal.fence_epoch != current.fence_epoch
            or journal.ledger_revision.value > current.ledger_revision.value
        ):
            raise SpawnDenied("failure journal drift")

        allowed_statuses = _NEXT_COMPENSATION.get(
            journal.compensation_status, frozenset()
        )
        if compensation_status not in allowed_statuses:
            raise SpawnDenied("illegal compensation transition")

        advanced = self._advance_ticket(current)
        replacement = replace(
            journal,
            compensation_status=compensation_status,
            ledger_revision=advanced.ledger_revision,
            fence_epoch=advanced.fence_epoch,
        )
        self._commit(
            state,
            tickets=self._replace_ticket(state, advanced),
            failure_journals=self._replace_failure_journal(state, replacement),
        )
        return advanced

    def append_phase(
        self,
        ticket: object,
        phase: object,
        *,
        expected_revision: object,
        expected_fence_epoch: object,
        teamlead: object,
        lease_binding: object | None = None,
    ) -> WorkerSpawnTicketV2:
        ticket = self._require_ticket_value(ticket)
        if type(phase) is not SpawnPhase:
            raise SpawnDenied("unknown phase")
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        if type(expected_fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid expected fence")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        state = self._read_state()
        current = self._require_current_ticket(state, ticket)
        self._require_revision(current, expected_revision)
        self._require_fence(current, expected_fence_epoch)
        self._require_teamlead(current, teamlead)
        if phase not in _NEXT_PHASES.get(current.phase, frozenset()):
            raise SpawnDenied("illegal phase transition")
        failure_journal = self._find_failure_journal(state, current.ticket_id)
        _require_failure_journal_for_phase(current, phase, failure_journal)

        used_references = state.used_lease_binding_references
        changes: dict[str, object] = {"phase": phase}
        verification = None
        primary: BaseException | None = None
        try:
            if phase in (SpawnPhase.LEASE_RESERVED, SpawnPhase.START_GRANTED):
                if type(lease_binding) is not LeaseBindingConsumerInputV1:
                    raise SpawnDenied("lease binding verification denied")
                if phase is SpawnPhase.LEASE_RESERVED:
                    self._require_allocation_ticket(
                        current, lease_binding.allocation_ticket, lease_binding.capacity_evidence,
                    )
                try:
                    verification = self._allocator.verify_lease_binding_receipt(
                        lease_binding.receipt,
                        expected_lease=lease_binding.lease,
                        expected_ticket=lease_binding.allocation_ticket,
                        expected_capacity_evidence=lease_binding.capacity_evidence,
                    )
                    reference = self._allocator.lease_binding_reference_for(
                        verification
                    )
                except AllocationDenied as exc:
                    raise SpawnDenied("lease binding verification denied") from exc
                if type(reference) is not LeaseBindingReferenceV1:
                    raise SpawnDenied("lease binding verification denied")
                if phase is SpawnPhase.LEASE_RESERVED:
                    if reference in used_references:
                        raise SpawnDenied("lease binding replay")
                    changes.update(
                        lease_binding_reference=reference,
                        account_binding_digest=str(lease_binding.lease.account_binding_digest),
                    )
                    used_references += (reference,)
                elif (
                    reference != current.lease_binding_reference
                    or datetime.now(UTC) >= lease_binding.lease.expires_at_utc
                ):
                    raise SpawnDenied("start grant lease binding denied")
            elif lease_binding is not None:
                raise SpawnDenied("unexpected lease binding")

            if phase in {
                SpawnPhase.ROLLED_BACK,
                SpawnPhase.CHECKPOINTED,
                SpawnPhase.STOPPED,
            }:
                self._require_terminal_binding(current)

            advanced = self._advance_ticket(current, **changes)
            self._commit(
                state,
                tickets=self._replace_ticket(state, advanced),
                used_lease_binding_references=used_references,
            )
            return advanced
        except BaseException as exc:
            primary = exc
            raise
        finally:
            if verification is not None:
                try:
                    self._allocator.close_lease_binding_verification(
                        verification,
                        require_live=phase is SpawnPhase.START_GRANTED and primary is None,
                    )
                except AllocationDenied as close_error:
                    if primary is None:
                        raise SpawnDenied(
                            "lease binding verification denied"
                        ) from close_error
                    primary.add_note(
                        "lease binding guard close denied; quarantine required"
                    )

    def bind_resume_capsule(
        self,
        ticket: object,
        capsule: object,
        *,
        expected_revision: object,
        expected_fence_epoch: object,
        teamlead: object,
    ) -> WorkerSpawnTicketV2:
        ticket = self._require_ticket_value(ticket)
        if type(capsule) is not WorkerResumeCapsuleV2:
            raise SpawnDenied("worker resume capsule v2 required")
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        if type(expected_fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid expected fence")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )
        state = self._read_state()
        current = self._require_current_ticket(state, ticket)
        self._require_revision(current, expected_revision)
        self._require_fence(current, expected_fence_epoch)
        self._require_teamlead(current, teamlead)
        if current.phase not in _RESUME_BIND_PHASES:
            raise SpawnDenied("capsule cannot bind in current phase")
        if current.account_binding_digest is None:
            raise SpawnDenied("account binding required before capsule")
        try:
            require_terminal_capsule(
                lifecycle=current.lifecycle,
                resumable=current.resume_requirement,
                capsule=capsule,
                topic_digest=current.topic_digest,
                policy_digest=current.policy_digest,
                account_binding_digest=current.account_binding_digest,
            )
        except ResumeDenied as exc:
            raise SpawnDenied("resume capsule binding denied") from exc
        if current.resume_capsule_digest is not None:
            raise SpawnDenied("ticket already has resume capsule")
        if capsule.capsule_digest in state.consumed_capsule_digests or any(
            other.resume_capsule_digest == capsule.capsule_digest
            for other in state.tickets
        ):
            raise SpawnDenied("resume capsule replay")

        bound = self._advance_ticket(
            current,
            resume_capsule_digest=capsule.capsule_digest,
            resume_capsule_generation=capsule.capsule_generation,
        )
        self._commit(state, tickets=self._replace_ticket(state, bound))
        return bound

    def claim_resume_capsule(
        self,
        source_ticket: object,
        capsule: WorkerResumeCapsuleV2,
        *,
        new_request_id: object,
        new_fence_epoch: object,
        expected_revision: object,
        expected_capsule_generation: object,
        teamlead: object,
    ) -> WorkerResumeRequestV2:
        source_ticket = self._require_ticket_value(source_ticket)
        if type(capsule) is not WorkerResumeCapsuleV2:
            raise SpawnDenied("worker resume capsule v2 required")
        new_request_id = _require_text(new_request_id, "new_request_id")
        if new_request_id.startswith(_TEAMLEAD_ASSIGNMENT_PREFIX):
            raise SpawnDenied("reserved request namespace")
        if type(new_fence_epoch) is not FenceEpoch:
            raise SpawnDenied("invalid new fence")
        if type(expected_revision) is not LedgerRevision:
            raise SpawnDenied("invalid expected revision")
        if type(expected_capsule_generation) is not CapsuleGeneration:
            raise SpawnDenied("invalid expected capsule generation")
        teamlead = self._require_principal(
            teamlead, PrincipalRole.TEAMLEADER, "teamlead"
        )

        state = self._read_state()
        current = self._require_current_ticket(state, source_ticket)
        self._require_revision(current, expected_revision)
        self._require_teamlead(current, teamlead)
        if current.phase is not SpawnPhase.CHECKPOINTED:
            raise SpawnDenied("resume requires checkpointed source")
        if new_fence_epoch.value <= current.fence_epoch.value:
            raise SpawnDenied("resume fence must advance")
        if self._find_ticket(state, new_request_id) is not None:
            raise SpawnDenied("new request replay")
        if (
            current.resume_capsule_digest != capsule.capsule_digest
            or current.resume_capsule_generation != capsule.capsule_generation
            or expected_capsule_generation != capsule.capsule_generation
            or current.topic_digest != capsule.topic_digest
            or current.policy_digest != capsule.policy_digest
            or current.account_binding_digest != capsule.account_binding_digest
        ):
            raise SpawnDenied("resume capsule binding drift")
        if capsule.capsule_digest in state.consumed_capsule_digests:
            raise SpawnDenied("resume capsule already consumed")

        requested = WorkerSpawnTicketV2(
            ticket_id=f"ticket:{new_request_id}",
            request_id=new_request_id,
            requester_principal_id=current.requester_principal_id,
            requester_authority_digest=current.requester_authority_digest,
            work_package_id=current.work_package_id,
            topic_digest=current.topic_digest,
            target_class_id=current.target_class_id,
            authorized_teamlead_id=current.authorized_teamlead_id,
            authorized_teamlead_authority_digest=(
                current.authorized_teamlead_authority_digest
            ),
            resolution_decision_digest=current.resolution_decision_digest,
            resolution_generation=current.resolution_generation,
            policy_digest=current.policy_digest,
            policy_generation=current.policy_generation,
            lifecycle=current.lifecycle,
            resume_requirement=current.resume_requirement,
            fence_epoch=new_fence_epoch,
            ledger_revision=LedgerRevision(1),
            phase=SpawnPhase.REQUESTED,
            source_resume_capsule_digest=capsule.capsule_digest,
            source_resume_capsule_generation=capsule.capsule_generation,
            topic_resume_binding=capsule.topic_digest,
            source_resume_policy_digest=capsule.policy_digest,
            source_resume_account_binding_digest=capsule.account_binding_digest,
        )
        self._commit(
            state,
            tickets=state.tickets + (requested,),
            consumed_capsule_digests=(
                state.consumed_capsule_digests + (capsule.capsule_digest,)
            ),
        )
        return WorkerResumeRequestV2(
            request_id=requested.request_id,
            capsule_digest=capsule.capsule_digest,
            capsule_generation=capsule.capsule_generation,
            bee_digest=capsule.bee_digest,
            session_digest=capsule.session_digest,
            topic_digest=capsule.topic_digest,
            policy_digest=capsule.policy_digest,
            account_binding_digest=capsule.account_binding_digest,
            phase=ResumeRequestPhase.REQUESTED,
            requested_revision=1,
            requires_new_lease=True,
            allows_in_place_credential_rotation=False,
        )

    def _read_state(self) -> SpawnLedgerStateV2:
        try:
            state = self._state_port.read()
        except Exception as exc:
            raise SpawnDenied("ledger read failed") from exc
        if type(state) is not SpawnLedgerStateV2:
            raise SpawnDenied("invalid ledger state")
        return state

    def _commit(
        self,
        state: SpawnLedgerStateV2,
        *,
        tickets: tuple[WorkerSpawnTicketV2, ...] | None = None,
        consumed_capsule_digests: tuple[str, ...] | None = None,
        used_lease_binding_references: tuple[LeaseBindingReferenceV1, ...]
        | None = None,
        registry_intents: tuple[WorkerRegistryIntentV1, ...] | None = None,
        failure_journals: tuple[WorkerFailureJournalV1, ...] | None = None,
    ) -> None:
        replacement = SpawnLedgerStateV2(
            state_revision=LedgerRevision(state.state_revision.value + 1),
            tickets=state.tickets if tickets is None else tickets,
            consumed_capsule_digests=(
                state.consumed_capsule_digests
                if consumed_capsule_digests is None
                else consumed_capsule_digests
            ),
            used_lease_binding_references=(
                state.used_lease_binding_references
                if used_lease_binding_references is None
                else used_lease_binding_references
            ),
            registry_intents=(
                state.registry_intents if registry_intents is None else registry_intents
            ),
            failure_journals=(
                state.failure_journals if failure_journals is None else failure_journals
            ),
        )
        try:
            committed = self._state_port.compare_and_swap(
                state.state_revision, replacement
            )
        except Exception as exc:
            raise SpawnDenied("ledger CAS failed") from exc
        if type(committed) is not bool or not committed:
            raise SpawnDenied("ledger CAS conflict")

    @staticmethod
    def _find_ticket(
        state: SpawnLedgerStateV2, request_id: str
    ) -> WorkerSpawnTicketV2 | None:
        return next(
            (ticket for ticket in state.tickets if ticket.request_id == request_id),
            None,
        )

    @staticmethod
    def _find_registry_intent(
        state: SpawnLedgerStateV2, ticket_id: str
    ) -> WorkerRegistryIntentV1 | None:
        return next(
            (
                intent
                for intent in state.registry_intents
                if intent.ticket_id == ticket_id
            ),
            None,
        )

    @staticmethod
    def _find_failure_journal(
        state: SpawnLedgerStateV2, ticket_id: str
    ) -> WorkerFailureJournalV1 | None:
        return next(
            (
                journal
                for journal in state.failure_journals
                if journal.ticket_id == ticket_id
            ),
            None,
        )

    @classmethod
    def _require_ticket(
        cls, state: SpawnLedgerStateV2, request_id: str
    ) -> WorkerSpawnTicketV2:
        ticket = cls._find_ticket(state, request_id)
        if ticket is None:
            raise SpawnDenied("unknown request")
        return ticket

    @staticmethod
    def _require_ticket_value(ticket: object) -> WorkerSpawnTicketV2:
        if type(ticket) is not WorkerSpawnTicketV2:
            raise SpawnDenied("invalid ticket")
        return ticket

    @classmethod
    def _require_current_ticket(
        cls, state: SpawnLedgerStateV2, ticket: WorkerSpawnTicketV2
    ) -> WorkerSpawnTicketV2:
        current = cls._require_ticket(state, ticket.request_id)
        if current != ticket:
            raise SpawnDenied("ticket revision or phase drift")
        return current

    @staticmethod
    def _require_principal(
        principal: object, role: PrincipalRole, field: str
    ) -> VerifiedPrincipalV2:
        if type(principal) is not VerifiedPrincipalV2 or principal.role is not role:
            raise SpawnDenied(f"invalid {field} authority")
        return principal

    @staticmethod
    def _require_teamlead(
        ticket: WorkerSpawnTicketV2, teamlead: VerifiedPrincipalV2
    ) -> None:
        if (
            teamlead.principal_id != ticket.authorized_teamlead_id
            or teamlead.authority_digest != ticket.authorized_teamlead_authority_digest
        ):
            raise SpawnDenied("teamlead authority denied")
        if (
            ticket.claimed_by_principal_id is not None
            and ticket.claimed_by_principal_id != teamlead.principal_id
        ):
            raise SpawnDenied("ticket owner drift")

    @staticmethod
    def _require_revision(
        ticket: WorkerSpawnTicketV2, revision: LedgerRevision
    ) -> None:
        if ticket.ledger_revision != revision:
            raise SpawnDenied("ledger revision drift")

    @staticmethod
    def _require_fence(ticket: WorkerSpawnTicketV2, fence: FenceEpoch) -> None:
        if ticket.fence_epoch != fence:
            raise SpawnDenied("fence drift")

    @staticmethod
    def _replace_ticket(
        state: SpawnLedgerStateV2, replacement: WorkerSpawnTicketV2
    ) -> tuple[WorkerSpawnTicketV2, ...]:
        return tuple(
            replacement if ticket.request_id == replacement.request_id else ticket
            for ticket in state.tickets
        )

    @staticmethod
    def _replace_failure_journal(
        state: SpawnLedgerStateV2, replacement: WorkerFailureJournalV1
    ) -> tuple[WorkerFailureJournalV1, ...]:
        return tuple(
            replacement if journal.ticket_id == replacement.ticket_id else journal
            for journal in state.failure_journals
        )

    @staticmethod
    def _advance_ticket(
        ticket: WorkerSpawnTicketV2, **changes: object
    ) -> WorkerSpawnTicketV2:
        return replace(
            ticket,
            ledger_revision=LedgerRevision(ticket.ledger_revision.value + 1),
            **changes,
        )

    @staticmethod
    def _require_terminal_binding(ticket: WorkerSpawnTicketV2) -> None:
        capsule_required = ticket.resume_requirement or ticket.lifecycle in {
            WorkerLifecycle.BINDING,
            WorkerLifecycle.PERSISTENT,
        }
        if capsule_required and (
            ticket.resume_capsule_digest is None
            or ticket.resume_capsule_generation is None
        ):
            raise SpawnDenied("terminal capsule binding required")

    @staticmethod
    def _require_allocation_ticket(
        current: WorkerSpawnTicketV2,
        allocation_ticket: ValidatedAllocationTicket,
        capacity_evidence: CapacityEvidence,
    ) -> None:
        try:
            decision_digest = canonical_resolution_decision_digest(
                allocation_ticket.resolution_decision
            )
        except ValueError as exc:
            raise SpawnDenied("lease binding verification denied") from exc
        if (
            current.phase is not SpawnPhase.OFFER_VALIDATED
            or allocation_ticket.phase != "OFFER_VALIDATED"
            or allocation_ticket.ticket_id != current.ticket_id
            or allocation_ticket.ledger_revision != current.ledger_revision.value
            or allocation_ticket.fence_epoch != current.fence_epoch.value
            or decision_digest != current.resolution_decision_digest
            or allocation_ticket.resolver_offer_generation
            != allocation_ticket.selection_offer.generation
            or allocation_ticket.resolution_decision.class_id != current.target_class_id
            or allocation_ticket.policy_generation != current.policy_generation.value
            or allocation_ticket.policy_digest != current.policy_digest
            or capacity_evidence.ticket_id != allocation_ticket.ticket_id
            or capacity_evidence.ledger_revision
            != allocation_ticket.ledger_revision
            or capacity_evidence.fence_epoch != allocation_ticket.fence_epoch
        ):
            raise SpawnDenied("lease binding verification denied")


__all__ = [
    "FenceEpoch",
    "Generation",
    "LeaseBindingConsumerInputV1",
    "LedgerRevision",
    "PrincipalRole",
    "SpawnDenied",
    "SpawnLedgerStatePort",
    "SpawnLedgerStateV2",
    "SpawnPhase",
    "VerifiedPrincipalV2",
    "WorkerLifecycle",
    "WorkerSpawnLedger",
    "WorkerSpawnTicketV2",
]
