"""Private durable CAS for the ordinary-worker spawn aggregate."""

from __future__ import annotations

import json
import os
import re
from dataclasses import replace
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
    WorkerRegistryIntentV1,
    WorkerSpawnTicketV2,
)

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
        "registry_intents": [
            _record_to_document(record) for record in state.registry_intents
        ],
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
            WorkerRegistryIntentV1(**_record_binding(_fields(item, _RECORD_FIELDS)))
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
    if (
        sum(ticket.ledger_revision.value for ticket in state.tickets)
        > state.state_revision.value
    ):
        raise ValueError("invalid aggregate revision")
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


def _require_forward(old: SpawnLedgerStateV2, new: SpawnLedgerStateV2) -> None:
    steps = new.state_revision.value - old.state_revision.value
    if steps == 0 and old == new:
        return
    if steps <= 0 or not (
        set(old.consumed_capsule_digests).issubset(new.consumed_capsule_digests)
        and set(old.used_lease_binding_references).issubset(
            new.used_lease_binding_references
        )
        and set(old.registry_intents).issubset(new.registry_intents)
        and {journal.ticket_id for journal in old.failure_journals}.issubset(
            journal.ticket_id for journal in new.failure_journals
        )
    ):
        raise ValueError("spawn ledger history drift")
    tickets = {ticket.request_id: ticket for ticket in new.tickets}
    for previous in old.tickets:
        current = tickets.pop(previous.request_id, None)
        if current == previous:
            continue
        if (
            current is None
            or current.fence_epoch != previous.fence_epoch
            or not 1
            <= current.ledger_revision.value - previous.ledger_revision.value
            <= steps
        ):
            raise ValueError("spawn ledger ticket history drift")
    if any(ticket.ledger_revision.value > steps for ticket in tickets.values()):
        raise ValueError("invalid new ticket revision")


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
        with self._local_lock:
            try:
                with self._state.existing_pinned_locked(self._lock_identity):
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
