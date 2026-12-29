"""Private durable CAS for the ordinary-worker spawn aggregate."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from threading import Lock

from the_hive.hive.state import MAX_HIVE_STATE_BYTES, HiveStateStore
from the_hive.runtime_account_allocator import (
    _lease_binding_reference_from_document,
    _lease_binding_reference_to_document,
)
from the_hive.worker_resume import CapsuleGeneration, WorkerLifecycle
from the_hive.worker_spawn_ledger import (
    CompensationStatusV1,
    FenceEpoch,
    Generation,
    LedgerRevision,
    SpawnDenied,
    SpawnLedgerStatePort,
    SpawnLedgerStateV2,
    SpawnPhase,
    WorkerFailureCodeV1,
    WorkerFailureJournalV1,
    WorkerFailureOriginV1,
    WorkerPermissionReceipt,
    WorkerRegistryIntentV1,
    WorkerSpawnLedger,
    WorkerSpawnTicketV2,
    _NEXT_COMPENSATION,
    _NEXT_PHASES,
    _RESUME_BIND_PHASES,
    _TEAMLEAD_ASSIGNMENT_PREFIX,
    _initial_compensation_status,
    _require_failure_journal_for_phase,
    teamlead_assignment_request_id,
)
from the_hive.worktree_lifecycle import WorkerUseCompletion

_LEDGER_PATH = PurePosixPath("worker-spawn-ledger.json")
_MAX_COUNTER = (1 << 63) - 1
_ID = re.compile(r"[A-Za-z0-9._:-]{1,256}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TICKET_IDS = (
    "ticket_id",
    "request_id",
    "requester_principal_id",
    "work_package_id",
    "target_class_id",
    "authorized_teamlead_id",
)
_TICKET_DIGESTS = (
    "requester_authority_digest",
    "topic_digest",
    "authorized_teamlead_authority_digest",
    "resolution_decision_digest",
    "policy_digest",
)
_OPTIONAL_DIGESTS = (
    "account_binding_digest",
    "source_resume_capsule_digest",
    "topic_resume_binding",
    "source_resume_policy_digest",
    "source_resume_account_binding_digest",
    "resume_capsule_digest",
)
_CAPSULE_GENERATIONS = (
    "source_resume_capsule_generation",
    "resume_capsule_generation",
)
_TICKET_FIELDS = (
    *_TICKET_IDS,
    *_TICKET_DIGESTS,
    *_OPTIONAL_DIGESTS,
    *_CAPSULE_GENERATIONS,
    "resolution_generation",
    "policy_generation",
    "lifecycle",
    "resume_requirement",
    "fence_epoch",
    "ledger_revision",
    "phase",
    "claimed_by_principal_id",
    "lease_binding_reference",
)
_RECORD_FIELDS = ("ticket_id", "ledger_revision", "fence_epoch")
_FAILURE_FIELDS = (
    *_RECORD_FIELDS,
    "primary_failure_code",
    "primary_failure_origin",
    "compensation_status",
)
_STATE_FIELDS = (
    "schema_version",
    "state_revision",
    "tickets",
    "consumed_capsule_digests",
    "used_lease_binding_references",
    "registry_intents",
    "failure_journals",
)


class WorkerSpawnLedgerStoreError(SpawnDenied):
    """The owner-pinned state or the outcome of publishing it was unconfirmed."""


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate ledger field")
        result[key] = value
    return result


def _reject_json_number(_value: str) -> object:
    raise ValueError("ledger numbers must be integer counters")


def _parse_counter(value: str) -> int:
    if len(value) > 19 or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid ledger counter")
    return _counter(int(value))


def _counter(value: object) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_COUNTER:
        raise ValueError("invalid ledger counter")
    return value


def _fields(value: object, names: tuple[str, ...]) -> dict[str, object]:
    if type(value) is not dict or value.keys() != set(names):
        raise ValueError("invalid ledger record fields")
    return value


def _array(value: object) -> list:
    if type(value) is not list:
        raise ValueError("invalid ledger array")
    return value


def _identifier(value: object) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise ValueError("invalid ledger identifier")
    return value


def _digest(value: object) -> str:
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise ValueError("invalid ledger digest")
    return value


def _ticket_to_document(ticket: WorkerSpawnTicketV2) -> dict[str, object]:
    reference = ticket.lease_binding_reference
    return {
        **{name: _identifier(getattr(ticket, name)) for name in _TICKET_IDS},
        **{name: _digest(getattr(ticket, name)) for name in _TICKET_DIGESTS},
        **{
            name: None if (value := getattr(ticket, name)) is None else _digest(value)
            for name in _OPTIONAL_DIGESTS
        },
        **{
            name: generation.value
            if (generation := getattr(ticket, name)) is not None
            else None
            for name in _CAPSULE_GENERATIONS
        },
        "resolution_generation": ticket.resolution_generation.value,
        "policy_generation": ticket.policy_generation.value,
        "lifecycle": ticket.lifecycle.value,
        "resume_requirement": ticket.resume_requirement,
        "fence_epoch": ticket.fence_epoch.value,
        "ledger_revision": ticket.ledger_revision.value,
        "phase": ticket.phase.value,
        "claimed_by_principal_id": (
            None
            if ticket.claimed_by_principal_id is None
            else _identifier(ticket.claimed_by_principal_id)
        ),
        "lease_binding_reference": (
            None
            if reference is None
            else _lease_binding_reference_to_document(reference)
        ),
    }


def _ticket_from_document(value: object) -> WorkerSpawnTicketV2:
    fields = _fields(value, _TICKET_FIELDS)
    reference = fields["lease_binding_reference"]
    claimant = fields["claimed_by_principal_id"]
    ticket = WorkerSpawnTicketV2(
        **{name: _identifier(fields[name]) for name in _TICKET_IDS},
        **{name: _digest(fields[name]) for name in _TICKET_DIGESTS},
        **{
            name: None if fields[name] is None else _digest(fields[name])
            for name in _OPTIONAL_DIGESTS
        },
        **{
            name: None
            if fields[name] is None
            else CapsuleGeneration(_counter(fields[name]))
            for name in _CAPSULE_GENERATIONS
        },
        resolution_generation=Generation(_counter(fields["resolution_generation"])),
        policy_generation=Generation(_counter(fields["policy_generation"])),
        lifecycle=WorkerLifecycle(fields["lifecycle"]),
        resume_requirement=fields["resume_requirement"],
        fence_epoch=FenceEpoch(_counter(fields["fence_epoch"])),
        ledger_revision=LedgerRevision(_counter(fields["ledger_revision"])),
        phase=SpawnPhase(fields["phase"]),
        claimed_by_principal_id=None if claimant is None else _identifier(claimant),
        lease_binding_reference=(
            None
            if reference is None
            else _lease_binding_reference_from_document(reference)
        ),
    )
    if ticket.ticket_id != f"ticket:{ticket.request_id}" or (
        claimant is not None and claimant != ticket.authorized_teamlead_id
    ):
        raise ValueError("invalid ledger ticket binding")
    return ticket


def _record_to_document(
    record: WorkerRegistryIntentV1 | WorkerFailureJournalV1,
) -> dict[str, object]:
    return {
        "ticket_id": _identifier(record.ticket_id),
        "ledger_revision": record.ledger_revision.value,
        "fence_epoch": record.fence_epoch.value,
    }


def _record_binding(fields: dict[str, object]) -> dict[str, object]:
    return {
        "ticket_id": _identifier(fields["ticket_id"]),
        "ledger_revision": LedgerRevision(_counter(fields["ledger_revision"])),
        "fence_epoch": FenceEpoch(_counter(fields["fence_epoch"])),
    }


def _intent_from_document(value: object) -> WorkerRegistryIntentV1:
    if type(value) is dict and "project_permissions" in value:
        fields = _fields(value, (*_RECORD_FIELDS, "principal_digest", "project_permissions"))
        receipt = _fields(fields["project_permissions"], ("sha256", "size"))
        return WorkerRegistryIntentV1(
            **_record_binding(fields), principal_digest=_digest(fields["principal_digest"]),
            project_permissions=WorkerPermissionReceipt(receipt["sha256"], _counter(receipt["size"])),
        )
    if type(value) is dict and "principal_digest" in value:
        fields = _fields(value, (*_RECORD_FIELDS, "principal_digest"))
        return WorkerRegistryIntentV1(
            **_record_binding(fields), principal_digest=_digest(fields["principal_digest"]),
        )
    return WorkerRegistryIntentV1(**_record_binding(_fields(value, _RECORD_FIELDS)))


def _intent_to_document(record: WorkerRegistryIntentV1) -> dict[str, object]:
    result = _record_to_document(record)
    if record.principal_digest is not None:
        result["principal_digest"] = record.principal_digest
    if record.project_permissions is not None:
        receipt = record.project_permissions
        result["project_permissions"] = {"sha256": receipt.sha256, "size": receipt.size}
    return result


def _failure_from_document(value: object) -> WorkerFailureJournalV1:
    fields = _fields(value, _FAILURE_FIELDS)
    return WorkerFailureJournalV1(
        **_record_binding(fields),
        primary_failure_code=WorkerFailureCodeV1(fields["primary_failure_code"]),
        primary_failure_origin=WorkerFailureOriginV1(fields["primary_failure_origin"]),
        compensation_status=CompensationStatusV1(fields["compensation_status"]),
    )


def _encode_state(state: SpawnLedgerStateV2) -> bytes:
    if type(state) is not SpawnLedgerStateV2:
        raise ValueError("invalid spawn ledger aggregate")
    # Bound the work of building the document before encoding it.
    if (
        sum(
            len(items)
            for items in (
                state.tickets,
                state.consumed_capsule_digests,
                state.used_lease_binding_references,
                state.registry_intents,
                state.failure_journals,
            )
        )
        > MAX_HIVE_STATE_BYTES // 64
    ):
        raise ValueError("spawn ledger oversize")
    document = {
        "schema_version": 2,
        "state_revision": state.state_revision.value,
        "tickets": [_ticket_to_document(ticket) for ticket in state.tickets],
        "consumed_capsule_digests": state.consumed_capsule_digests,
        "used_lease_binding_references": [
            _lease_binding_reference_to_document(reference)
            for reference in state.used_lease_binding_references
        ],
        "registry_intents": [_intent_to_document(record) for record in state.registry_intents],
        "failure_journals": [
            {
                **_record_to_document(record),
                "primary_failure_code": record.primary_failure_code.value,
                "primary_failure_origin": record.primary_failure_origin.value,
                "compensation_status": record.compensation_status.value,
            }
            for record in state.failure_journals
        ],
    }
    encoded = (
        json.dumps(document, allow_nan=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("ascii")
    if _decode_state(encoded) != state:
        raise ValueError("invalid spawn ledger aggregate")
    return encoded


def _decode_state(raw: bytes) -> SpawnLedgerStateV2:
    if len(raw) > MAX_HIVE_STATE_BYTES:
        raise ValueError("spawn ledger oversize")
    fields = _fields(
        json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
            parse_int=_parse_counter,
            parse_float=_reject_json_number,
            parse_constant=_reject_json_number,
        ),
        _STATE_FIELDS,
    )
    if type(fields["schema_version"]) is not int or fields["schema_version"] != 2:
        raise ValueError("invalid spawn ledger schema")
    state = SpawnLedgerStateV2(
        state_revision=LedgerRevision(_counter(fields["state_revision"])),
        tickets=tuple(
            _ticket_from_document(item) for item in _array(fields["tickets"])
        ),
        consumed_capsule_digests=tuple(
            _digest(item) for item in _array(fields["consumed_capsule_digests"])
        ),
        used_lease_binding_references=tuple(
            _lease_binding_reference_from_document(item)
            for item in _array(fields["used_lease_binding_references"])
        ),
        registry_intents=tuple(
            _intent_from_document(item)
            for item in _array(fields["registry_intents"])
        ),
        failure_journals=tuple(
            _failure_from_document(item) for item in _array(fields["failure_journals"])
        ),
    )
    _require_state_bindings(state)
    return state


def _require_state_bindings(state: SpawnLedgerStateV2) -> None:
    tickets = {ticket.ticket_id: ticket for ticket in state.tickets}
    if len(tickets) != len(state.tickets) or any(
        ticket.ticket_id != f"ticket:{ticket.request_id}"
        or ticket.ledger_revision.value < 1
        for ticket in state.tickets
    ):
        raise ValueError("invalid spawn ledger ticket identity")
    if (
        sum(ticket.ledger_revision.value for ticket in state.tickets)
        > state.state_revision.value
    ):
        raise ValueError("invalid aggregate revision")
    issued_capsules = [
        ticket.resume_capsule_digest
        for ticket in state.tickets
        if ticket.resume_capsule_digest is not None
    ]
    if len(issued_capsules) != len(set(issued_capsules)):
        raise ValueError("duplicate spawn ledger resume capsule")
    source_capsules = [
        ticket.source_resume_capsule_digest
        for ticket in state.tickets
        if ticket.source_resume_capsule_digest is not None
    ]
    lease_references = [
        ticket.lease_binding_reference
        for ticket in state.tickets
        if ticket.lease_binding_reference is not None
    ]
    if (
        len(source_capsules) != len(state.consumed_capsule_digests)
        or set(source_capsules) != set(state.consumed_capsule_digests)
        or len(lease_references) != len(state.used_lease_binding_references)
        or set(lease_references) != set(state.used_lease_binding_references)
    ):
        raise ValueError("invalid spawn ledger tombstones")
    for record in (*state.registry_intents, *state.failure_journals):
        ticket = tickets.get(record.ticket_id)
        if (
            ticket is None
            or record.fence_epoch != ticket.fence_epoch
            or not 1 <= record.ledger_revision.value <= ticket.ledger_revision.value
        ):
            raise ValueError("invalid spawn ledger record binding")
    if any(
        intent.principal_digest is not None and tickets[intent.ticket_id].lease_binding_reference is None
        for intent in state.registry_intents
    ):
        raise ValueError("registry principal intent has no lease")


# Every phase or compensation edge is acyclic. Intent, journal creation, and
# capsule binding can each happen once. A large aggregate jump can involve many
# tickets, but can never require an unbounded replay for one ticket.
_MAX_TICKET_STEPS = len(SpawnPhase) + len(CompensationStatusV1) + 3
_TERMINAL_CAPSULE_PHASES = frozenset(
    {SpawnPhase.ROLLED_BACK, SpawnPhase.CHECKPOINTED, SpawnPhase.STOPPED}
)
_RESUME_INHERITED_FIELDS = (
    "requester_principal_id",
    "requester_authority_digest",
    "work_package_id",
    "topic_digest",
    "target_class_id",
    "authorized_teamlead_id",
    "authorized_teamlead_authority_digest",
    "resolution_decision_digest",
    "resolution_generation",
    "policy_digest",
    "policy_generation",
    "lifecycle",
    "resume_requirement",
)


@dataclass(frozen=True, slots=True)
class _TicketProgress:
    ticket: WorkerSpawnTicketV2
    has_intent: bool
    journal: WorkerFailureJournalV1 | None
    saw_checkpoint: bool


def _next_ticket_progress(
    current: _TicketProgress,
    target: WorkerSpawnTicketV2,
    intent: WorkerRegistryIntentV1 | None,
    final_journal: WorkerFailureJournalV1 | None,
) -> Iterator[_TicketProgress]:
    ticket = current.ticket
    revision = LedgerRevision(ticket.ledger_revision.value + 1)
    if intent is not None and not current.has_intent:
        if revision == intent.ledger_revision:
            yield replace(
                current,
                ticket=replace(ticket, ledger_revision=revision),
                has_intent=True,
            )
            return
        if revision.value > intent.ledger_revision.value:
            return

    phases = _NEXT_PHASES.get(ticket.phase, frozenset())
    if ticket.phase is SpawnPhase.REQUESTED:
        phases = phases | {SpawnPhase.CLAIMED}
    for phase in phases:
        changes: dict[str, object] = {"phase": phase}
        if phase is SpawnPhase.CLAIMED:
            if target.claimed_by_principal_id != ticket.authorized_teamlead_id:
                continue
            changes["claimed_by_principal_id"] = ticket.authorized_teamlead_id
        if phase is SpawnPhase.LEASE_RESERVED:
            if target.lease_binding_reference is None:
                continue
            changes.update(
                lease_binding_reference=target.lease_binding_reference,
                account_binding_digest=target.account_binding_digest,
            )
        try:
            _require_failure_journal_for_phase(ticket, phase, current.journal)
            if phase in _TERMINAL_CAPSULE_PHASES:
                WorkerSpawnLedger._require_terminal_binding(ticket)
        except SpawnDenied:
            continue
        yield replace(
            current,
            ticket=replace(ticket, ledger_revision=revision, **changes),
            saw_checkpoint=current.saw_checkpoint or phase is SpawnPhase.CHECKPOINTED,
        )

    if (
        ticket.phase in _RESUME_BIND_PHASES
        and ticket.account_binding_digest is not None
        and ticket.resume_capsule_digest is None
        and target.resume_capsule_digest is not None
    ):
        yield replace(
            current,
            ticket=replace(
                ticket,
                ledger_revision=revision,
                resume_capsule_digest=target.resume_capsule_digest,
                resume_capsule_generation=target.resume_capsule_generation,
            ),
        )

    if final_journal is None or revision.value > final_journal.ledger_revision.value:
        return
    if current.journal is None:
        statuses = (
            _initial_compensation_status(
                final_journal.primary_failure_code, final_journal.primary_failure_origin
            ),
        )
    else:
        statuses = _NEXT_COMPENSATION.get(
            current.journal.compensation_status, frozenset()
        )
    for status in statuses:
        yield replace(
            current,
            ticket=replace(ticket, ledger_revision=revision),
            journal=replace(
                final_journal, ledger_revision=revision, compensation_status=status
            ),
        )


def _require_ticket_progress(
    previous: WorkerSpawnTicketV2 | None,
    target: WorkerSpawnTicketV2,
    intent: WorkerRegistryIntentV1 | None,
    final_journal: WorkerFailureJournalV1 | None,
    *,
    had_intent: bool,
    previous_journal: WorkerFailureJournalV1 | None,
    checkpoint_required: bool,
) -> None:
    if previous_journal is not None and (
        final_journal is None
        or final_journal.primary_failure_code
        is not previous_journal.primary_failure_code
        or final_journal.primary_failure_origin
        is not previous_journal.primary_failure_origin
    ):
        raise ValueError("spawn ledger failure history drift")
    initial = previous
    if initial is None:
        direct_assignment = target.request_id.startswith(_TEAMLEAD_ASSIGNMENT_PREFIX)
        initial = replace(
            target,
            ledger_revision=LedgerRevision(1),
            phase=SpawnPhase.CLAIMED if direct_assignment else SpawnPhase.REQUESTED,
            claimed_by_principal_id=target.authorized_teamlead_id if direct_assignment else None,
            lease_binding_reference=None,
            account_binding_digest=None,
            resume_capsule_digest=None,
            resume_capsule_generation=None,
        )
    steps = target.ledger_revision.value - initial.ledger_revision.value
    if not 0 <= steps <= _MAX_TICKET_STEPS:
        raise ValueError("spawn ledger ticket revision drift")
    if target != replace(
        initial,
        ledger_revision=target.ledger_revision,
        phase=target.phase,
        claimed_by_principal_id=target.claimed_by_principal_id,
        lease_binding_reference=target.lease_binding_reference,
        account_binding_digest=target.account_binding_digest,
        resume_capsule_digest=target.resume_capsule_digest,
        resume_capsule_generation=target.resume_capsule_generation,
    ):
        raise ValueError("spawn ledger ticket authorization drift")

    frontier = {
        _TicketProgress(
            initial,
            had_intent,
            previous_journal,
            initial.phase is SpawnPhase.CHECKPOINTED,
        ),
    }
    for _ in range(steps):
        frontier = {
            after
            for before in frontier
            for after in _next_ticket_progress(before, target, intent, final_journal)
            if final_journal is None
            or after.ticket.ledger_revision.value < final_journal.ledger_revision.value
            or after.journal == final_journal
        }
        if not frontier:
            break

    if not any(
        item.ticket == target
        and item.has_intent == (intent is not None)
        and item.journal == final_journal
        and (not checkpoint_required or item.saw_checkpoint)
        for item in frontier
    ):
        raise ValueError("spawn ledger ticket history drift")


def _require_new_resume_sources(
    tickets: tuple[WorkerSpawnTicketV2, ...],
    previous_count: int,
    consumed: tuple[str, ...],
) -> set[str]:
    issuers = {
        ticket.resume_capsule_digest: (position, ticket)
        for position, ticket in enumerate(tickets)
        if ticket.resume_capsule_digest is not None
    }
    new_sources = []
    checkpoint_required = set()
    for position in range(previous_count, len(tickets)):
        ticket = tickets[position]
        digest = ticket.source_resume_capsule_digest
        if digest is None:
            continue
        bound = issuers.get(digest)
        if bound is None:
            raise ValueError("spawn ledger resume source unavailable")
        source_position, source = bound
        if (
            source_position >= position
            or source.fence_epoch.value >= ticket.fence_epoch.value
            or source.resume_capsule_generation
            != ticket.source_resume_capsule_generation
            or source.topic_digest != ticket.topic_resume_binding
            or source.policy_digest != ticket.source_resume_policy_digest
            or source.account_binding_digest
            != ticket.source_resume_account_binding_digest
            or any(
                getattr(source, field) != getattr(ticket, field)
                for field in _RESUME_INHERITED_FIELDS
            )
        ):
            raise ValueError("spawn ledger resume source binding drift")
        checkpoint_required.add(source.ticket_id)
        new_sources.append(digest)
    if tuple(new_sources) != consumed:
        raise ValueError("spawn ledger consumed capsule order drift")
    return checkpoint_required


def _require_forward(old: SpawnLedgerStateV2, new: SpawnLedgerStateV2) -> None:
    steps = new.state_revision.value - old.state_revision.value
    if steps == 0 and old == new:
        return
    ticket_steps = sum(ticket.ledger_revision.value for ticket in new.tickets) - sum(
        ticket.ledger_revision.value for ticket in old.tickets
    )
    if ticket_steps != steps:
        raise ValueError("spawn ledger aggregate revision drift")
    if steps <= 0 or not (
        new.consumed_capsule_digests[: len(old.consumed_capsule_digests)]
        == old.consumed_capsule_digests
        and new.used_lease_binding_references[: len(old.used_lease_binding_references)]
        == old.used_lease_binding_references
        and new.registry_intents[: len(old.registry_intents)] == old.registry_intents
        and tuple(
            item.ticket_id for item in new.failure_journals[: len(old.failure_journals)]
        )
        == tuple(item.ticket_id for item in old.failure_journals)
        and tuple(item.ticket_id for item in new.tickets[: len(old.tickets)])
        == tuple(item.ticket_id for item in old.tickets)
    ):
        raise ValueError("spawn ledger history drift")
    old_intents = {record.ticket_id for record in old.registry_intents}
    intents = {record.ticket_id: record for record in new.registry_intents}
    old_journals = {record.ticket_id: record for record in old.failure_journals}
    journals = {record.ticket_id: record for record in new.failure_journals}
    checkpoint_required = _require_new_resume_sources(
        new.tickets,
        len(old.tickets),
        new.consumed_capsule_digests[len(old.consumed_capsule_digests) :],
    )
    for position, ticket in enumerate(new.tickets):
        previous = old.tickets[position] if position < len(old.tickets) else None
        ticket_id = ticket.ticket_id
        _require_ticket_progress(
            previous,
            ticket,
            intents.get(ticket_id),
            journals.get(ticket_id),
            had_intent=ticket_id in old_intents,
            previous_journal=old_journals.get(ticket_id),
            checkpoint_required=ticket_id in checkpoint_required,
        )


class WorkerSpawnLedgerStore(SpawnLedgerStatePort):
    """Use one already provisioned ledger under its owner's pinned state lock.

    Share an instance with the coordinator in one process. A read always
    revalidates the durable aggregate. A confirmed local CAS preserves the
    identity of exact new or advanced tickets and keeps unchanged tickets
    canonical even across writes by other processes.
    """

    def __init__(self, root: Path, *, expected_lock_identity: tuple[int, int]) -> None:
        try:
            self._state = HiveStateStore(root, create=False)
        except (OSError, ValueError):
            raise WorkerSpawnLedgerStoreError("spawn_ledger_unavailable") from None
        self._lock_identity = expected_lock_identity
        self._process = os.getpid()
        self._local_lock = Lock()
        self._observed: SpawnLedgerStateV2 | None = None
        self._can_reuse_tickets = False

    def _require_owner_process(self) -> None:
        if self._process != os.getpid():
            raise WorkerSpawnLedgerStoreError("spawn_ledger_unavailable")

    def complete_returned_worker(
        self, ticket: WorkerSpawnTicketV2, intent: WorkerRegistryIntentV1,
        completion: WorkerUseCompletion, *, principal_id: str, require_owner: Callable[[], None],
    ) -> None:
        """Close the regular terminal phases after the operator returned the bound lease."""
        phases = (SpawnPhase.RUNNING, SpawnPhase.DRAINING, SpawnPhase.CHECKPOINTED, SpawnPhase.STOPPED)
        if (
            type(completion) is not WorkerUseCompletion
            or not completion.confirms(completion.lease)
            or completion.lease.runtime_scope is None
            or completion.lease.assignment_id != ticket.work_package_id
            or completion.lease.principal_id != principal_id
            or ticket.request_id != teamlead_assignment_request_id(completion.lease.session_id)
            or ticket.ticket_id != intent.ticket_id
            or ticket.fence_epoch != intent.fence_epoch
            or intent.project_permissions is None
            or ticket.phase not in phases
        ):
            raise WorkerSpawnLedgerStoreError("spawn_ledger_candidate_invalid")
        WorkerSpawnLedger._require_terminal_binding(ticket)
        successors = tuple(
            replace(ticket, phase=phase, ledger_revision=LedgerRevision(ticket.ledger_revision.value + offset))
            for offset, phase in enumerate(phases[phases.index(ticket.phase):])
        )
        for expected, successor in zip(successors, successors[1:]):
            require_owner()
            state = self.read()
            current = next((row for row in state.tickets if row.ticket_id == ticket.ticket_id), None)
            if (
                current not in successors
                or intent not in state.registry_intents
                or any(row.ticket_id == ticket.ticket_id for row in state.failure_journals)
            ):
                raise WorkerSpawnLedgerStoreError("spawn_ledger_candidate_invalid")
            if current == expected:
                updated = replace(
                    state, state_revision=LedgerRevision(state.state_revision.value + 1),
                    tickets=tuple(successor if row == current else row for row in state.tickets),
                )
                require_owner()
                if not self.compare_and_swap(state.state_revision, updated):
                    raise WorkerSpawnLedgerStoreError("spawn_ledger_write_unconfirmed")

    def _read_bytes(self) -> bytes:
        return self._state.read_private_bytes(
            _LEDGER_PATH, max_bytes=MAX_HIVE_STATE_BYTES
        )

    def _read_current(self) -> SpawnLedgerStateV2:
        state = _decode_state(self._read_bytes())
        observed = self._observed
        if observed is not None:
            _require_forward(observed, state)
            if self._can_reuse_tickets:
                return self._reuse_unchanged_tickets(observed, state)
        return state

    @staticmethod
    def _reuse_unchanged_tickets(
        old: SpawnLedgerStateV2, new: SpawnLedgerStateV2
    ) -> SpawnLedgerStateV2:
        previous = {ticket.request_id: ticket for ticket in old.tickets}
        return replace(
            new,
            tickets=tuple(
                previous[ticket.request_id]
                if previous.get(ticket.request_id) == ticket
                else ticket
                for ticket in new.tickets
            ),
        )

    def read(self) -> SpawnLedgerStateV2:
        self._require_owner_process()
        # A Worker start requalifies its ticket while holding the Registry read.
        # A concurrent CAS may hold the local lock while waiting for the state lock.
        borrowing = self._state._holds_pinned_read(self._lock_identity)
        if not self._local_lock.acquire(blocking=not borrowing):
            raise WorkerSpawnLedgerStoreError("spawn_ledger_unavailable")
        try:
            try:
                with self._state.existing_pinned_locked(
                    self._lock_identity, borrow_read=borrowing,
                ):
                    current = self._read_current()
            except BaseException as exc:
                self._can_reuse_tickets = False
                if isinstance(exc, Exception):
                    raise WorkerSpawnLedgerStoreError(
                        "spawn_ledger_unavailable"
                    ) from None
                raise
            self._observed = current
            self._can_reuse_tickets = True
            return current
        finally:
            self._local_lock.release()

    def compare_and_swap(
        self, expected_revision: LedgerRevision, replacement: SpawnLedgerStateV2
    ) -> bool:
        self._require_owner_process()
        try:
            if (
                type(expected_revision) is not LedgerRevision
                or type(replacement) is not SpawnLedgerStateV2
                or _counter(expected_revision.value) + 1
                != replacement.state_revision.value
            ):
                raise ValueError
            encoded = _encode_state(replacement)
        except Exception:
            raise WorkerSpawnLedgerStoreError(
                "spawn_ledger_candidate_invalid"
            ) from None

        with self._local_lock:
            publication_attempted = False
            invalid_candidate = False
            try:
                with self._state.existing_pinned_locked(
                    self._lock_identity, exclusive=True
                ):
                    current = self._read_current()
                    confirmed = current
                    committed = current.state_revision == expected_revision
                    if committed:
                        try:
                            _require_forward(current, replacement)
                        except ValueError:
                            invalid_candidate = True
                        else:
                            confirmed = self._reuse_unchanged_tickets(
                                current, replacement
                            )
                            publication_attempted = True
                            self._state.replace_private_bytes(_LEDGER_PATH, encoded)
                            if self._read_bytes() != encoded:
                                raise ValueError("spawn ledger readback drift")
            except BaseException as exc:
                self._can_reuse_tickets = False
                if isinstance(exc, Exception):
                    code = (
                        "spawn_ledger_write_unconfirmed"
                        if publication_attempted
                        else "spawn_ledger_unavailable"
                    )
                    raise WorkerSpawnLedgerStoreError(code) from None
                raise
            self._observed = confirmed
            self._can_reuse_tickets = True
            if invalid_candidate:
                raise WorkerSpawnLedgerStoreError("spawn_ledger_candidate_invalid")
            return committed
