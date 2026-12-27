"""B5 dynamic-worker coordination up to, but excluding, A3 start."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from threading import Lock

from the_hive.fleet_registry import (
    DynamicWorkerRegistryPlannerV2,
    FleetDynamicWorkerPrincipalV2,
    FleetSnapshotV2,
    worker_registry_reservation_digest,
    worker_registry_row_digest,
)
from the_hive.runtime_account_allocator import (
    CapacityEvidence,
    NoAccountReservation,
    RuntimeAccountAllocator,
    ValidatedAllocationTicket,
)
from the_hive.worker_resolution_carrier import (
    WorkerRegistryReservationIssuerV2,
    WorkerRegistryReservationV2,
    WorkerResolutionCarrierV2,
)
from the_hive.worker_spawn_ledger import (
    CompensationStatusV1,
    LeaseBindingConsumerInputV1,
    LedgerRevision,
    PrincipalRole,
    SpawnDenied,
    SpawnLedgerStatePort,
    SpawnPhase,
    VerifiedPrincipalV2,
    WorkerFailureCodeV1,
    WorkerFailureOriginV1,
    WorkerPermissionReceipt,
    WorkerProjectStartConfirmation,
    WorkerSpawnLedger,
    WorkerSpawnTicketV2,
    _RedactedNonSerializable,
)


class DynamicWorkerCoordinatorDenied(ValueError):
    """Raised when B5 coordination cannot prove its exact bindings."""


class _WorkerHomeNotPublished(ValueError):
    """The Home owner confirmed rejection before publishing the reserved Home."""


_WORKER_HOME_REFUSAL_CODES = {
    "Worker backend binding unverified": "worker_home_backend_unverified",
    "Worker credential changed": "worker_home_credential_changed",
    "Worker lease expired before Home publication": "worker_home_lease_expired",
    "Worker signing keys unavailable": "worker_home_signing_keys_unavailable",
}


class _WorkerHomeLeaseEnded(ValueError):
    """The Home owner confirmed publication before the broker could close the lease check."""

    def __init__(self, home_receipt: object) -> None:
        super().__init__("Worker Home publication confirmed after lease denial")
        self.home_receipt = home_receipt


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerAllocationPortV1(_RedactedNonSerializable):
    issue: Callable[
        [WorkerSpawnTicketV2, WorkerResolutionCarrierV2],
        tuple[ValidatedAllocationTicket, CapacityEvidence],
    ]


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerProjectionPortV1(_RedactedNonSerializable):
    project: Callable[
        [WorkerSpawnTicketV2, WorkerResolutionCarrierV2, LeaseBindingConsumerInputV1],
        object,
    ]


@dataclass(frozen=True, slots=True, repr=False)
class WorkerStartProjection(_RedactedNonSerializable):
    ticket: WorkerSpawnTicketV2
    home_projection: object
    project_permissions: WorkerPermissionReceipt


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerHomePortV1(_RedactedNonSerializable):
    commit: Callable[[WorkerSpawnTicketV2, object, WorkerRegistryReservationV2], object]
    cleanup: Callable[[WorkerSpawnTicketV2, object], None]


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerRegistryPortV1(_RedactedNonSerializable):
    read_snapshot: Callable[[], FleetSnapshotV2]
    compare_and_swap: Callable[..., FleetSnapshotV2]


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _PreStartAttemptV1(_RedactedNonSerializable):
    ticket: WorkerSpawnTicketV2
    lease_binding: LeaseBindingConsumerInputV1
    reservation: WorkerRegistryReservationV2 | None = None
    projection_receipt: object | None = None
    project_permissions: WorkerPermissionReceipt | None = None
    home_receipt: object | None = None
    home_rejected_before_publication: bool = False
    registry_before: FleetSnapshotV2 | None = None
    registry_reserved: FleetSnapshotV2 | None = None


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class PreStartReceiptV1(_RedactedNonSerializable):
    """Opaque, coordinator-bound proof that B5 completed before A3."""

    _port_token: object
    _attempt: _PreStartAttemptV1


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class DynamicWorkerPreStartPortV1(_RedactedNonSerializable):
    """Injected B5 coordinator capability with no A3 execution surface."""

    ledger: WorkerSpawnLedger
    state_port: SpawnLedgerStatePort
    allocator: RuntimeAccountAllocator
    allocation_port: _DynamicWorkerAllocationPortV1
    projection_port: _DynamicWorkerProjectionPortV1
    home_port: _DynamicWorkerHomePortV1
    registry_port: _DynamicWorkerRegistryPortV1
    teamlead: VerifiedPrincipalV2
    principal_id: str
    _token: object = field(default_factory=object, init=False, repr=False)
    _receipt_states: dict[int, str] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _start_claim_lock: Lock = field(default_factory=Lock, init=False, repr=False)

    def coordinate(
        self,
        ticket: object,
        resolution: object,
    ) -> PreStartReceiptV1:
        return coordinate_dynamic_worker_pre_start(self, ticket, resolution)

    def claim_start(self, receipt: PreStartReceiptV1) -> str | None:
        """Claim this receipt once, returning a denial reason if it cannot be claimed."""
        with self._start_claim_lock:
            if (
                type(receipt) is not PreStartReceiptV1
                or receipt._port_token is not self._token
                or self._receipt_states.get(id(receipt)) != "active"
            ):
                return "replay_denied"
            attempt = receipt._attempt
            ticket = attempt.ticket
            reserved = attempt.registry_reserved
            if (
                ticket.phase is not SpawnPhase.REGISTRY_RESERVED
                or reserved is None
                or self.ledger.read(ticket.request_id) is not ticket
            ):
                return "replay_denied"
            if not _worker_start_registry_matches(
                reserved, self.registry_port.read_snapshot(), self.principal_id,
            ):
                return "registry_changed"
            intent = next(
                (record for record in self.state_port.read().registry_intents if record.ticket_id == ticket.ticket_id),
                None,
            )
            worker = next(
                principal for principal in reserved.runtime_principals
                if type(principal) is FleetDynamicWorkerPrincipalV2 and principal.principal_id == self.principal_id
            )
            if (
                intent is None
                or intent.principal_digest != worker_registry_row_digest(worker)
                or intent.project_permissions != attempt.project_permissions
            ):
                return "registry_changed"
            self._receipt_states[id(receipt)] = "starting"
            return None

    def advance_start(
        self, receipt: object, phase: SpawnPhase, *,
        confirmation: WorkerProjectStartConfirmation | None = None,
    ) -> bool:
        """Persist one start transition and keep the receipt bound to its ticket."""
        if (
            type(receipt) is not PreStartReceiptV1
            or receipt._port_token is not self._token
            or self._receipt_states.get(id(receipt)) != "starting"
            or type(phase) is not SpawnPhase
            or phase not in (SpawnPhase.START_GRANTED, SpawnPhase.RUNNING)
        ):
            raise DynamicWorkerCoordinatorDenied("worker start receipt denied")
        attempt = receipt._attempt
        if phase is SpawnPhase.RUNNING and attempt.project_permissions is not None:
            if (
                type(confirmation) is not WorkerProjectStartConfirmation
                or attempt.reservation is None
                or confirmation.principal_id != self.principal_id
                or confirmation.lease_reference != attempt.reservation._binding_reference()
                or confirmation.permissions != attempt.project_permissions
            ):
                raise DynamicWorkerCoordinatorDenied("worker project runtime confirmation denied")
        elif confirmation is not None:
            raise DynamicWorkerCoordinatorDenied("worker project runtime confirmation denied")
        ticket = attempt.ticket
        expected_phase = (
            SpawnPhase.REGISTRY_RESERVED if phase is SpawnPhase.START_GRANTED else SpawnPhase.START_GRANTED
        )
        if ticket.phase is not expected_phase or self.ledger.read(ticket.request_id) is not ticket:
            raise DynamicWorkerCoordinatorDenied("worker start receipt denied")
        live = self.registry_port.read_snapshot()
        reserved = attempt.registry_reserved
        if not _worker_start_registry_matches(reserved, live, self.principal_id):
            raise DynamicWorkerCoordinatorDenied("worker start registry changed")
        intent = next(
            (record for record in self.state_port.read().registry_intents if record.ticket_id == ticket.ticket_id),
            None,
        )
        if intent is None or intent.project_permissions != attempt.project_permissions:
            raise DynamicWorkerCoordinatorDenied("worker start project permissions changed")

        try:
            advanced = self.ledger.append_phase(
                ticket, phase, expected_revision=ticket.ledger_revision,
                expected_fence_epoch=ticket.fence_epoch, teamlead=self.teamlead,
                lease_binding=attempt.lease_binding if phase is SpawnPhase.START_GRANTED else None,
            )
        except SpawnDenied:
            # Retain exact readback solely so the caller can quarantine the uncertain start.
            candidate = replace(
                ticket, phase=phase, ledger_revision=LedgerRevision(ticket.ledger_revision.value + 1),
            )
            try:
                observed = self.ledger.read(ticket.request_id)
            except SpawnDenied:
                pass
            else:
                if observed == ticket or observed == candidate:
                    object.__setattr__(attempt, "ticket", observed)
            raise
        object.__setattr__(attempt, "ticket", advanced)
        if not _worker_start_registry_matches(reserved, self.registry_port.read_snapshot(), self.principal_id):
            raise DynamicWorkerCoordinatorDenied("worker start registry changed")
        return True

    def granted_worker(
        self, receipt: PreStartReceiptV1, *, running: bool = False,
    ) -> FleetDynamicWorkerPrincipalV2:
        """Return the exact Worker row authorized for launch or first task delivery."""
        if (
            type(receipt) is not PreStartReceiptV1
            or receipt._port_token is not self._token
            or self._receipt_states.get(id(receipt)) != "starting"
        ):
            raise DynamicWorkerCoordinatorDenied("worker start receipt denied")
        attempt = receipt._attempt
        phase = SpawnPhase.RUNNING if running else SpawnPhase.START_GRANTED
        if (
            attempt.ticket.phase is not phase
            or self.ledger.read(attempt.ticket.request_id) is not attempt.ticket
        ):
            raise DynamicWorkerCoordinatorDenied("worker start receipt denied")
        live = self.registry_port.read_snapshot()
        if not _worker_start_registry_matches(attempt.registry_reserved, live, self.principal_id):
            raise DynamicWorkerCoordinatorDenied("worker start registry changed")
        worker = next(
            principal for principal in live.runtime_principals
            if type(principal) is FleetDynamicWorkerPrincipalV2 and principal.principal_id == self.principal_id
        )
        intent = next(
            (record for record in self.state_port.read().registry_intents if record.ticket_id == attempt.ticket.ticket_id),
            None,
        )
        if (
            intent is None
            or intent.principal_digest != worker_registry_row_digest(worker)
            or intent.project_permissions != attempt.project_permissions
        ):
            raise DynamicWorkerCoordinatorDenied("worker start registry changed")
        return worker

    def granted_project_permissions(self, receipt: PreStartReceiptV1) -> WorkerPermissionReceipt | None:
        """Return the persisted permissions reference only for the current start grant."""
        self.granted_worker(receipt)
        return receipt._attempt.project_permissions

    def compensate_not_started(self, receipt: object) -> dict[str, str]:
        return compensate_dynamic_worker_not_started(self, receipt)

    def quarantine_unknown_or_started(self, receipt: object) -> dict[str, str]:
        return quarantine_dynamic_worker_unknown_or_started(self, receipt)


def _worker_start_registry_matches(
    reserved: FleetSnapshotV2 | None, live: FleetSnapshotV2, principal_id: str,
    *, worker_present: bool = True,
) -> bool:
    if (
        type(reserved) is not FleetSnapshotV2 or type(live) is not FleetSnapshotV2
        or live.schema_version != reserved.schema_version
        or live.generation < reserved.generation
        or (live.generation == reserved.generation and live != reserved)
        or live.accounts != reserved.accounts
        or live.series != reserved.series
    ):
        return False
    # Other Worker reservations can change while this one is preparing to start.
    # Keep the selected Worker and all non-Worker authorities bound.
    pinned = tuple(
        p for p in reserved.runtime_principals
        if type(p) is not FleetDynamicWorkerPrincipalV2 or p.principal_id == principal_id
    )
    observed = tuple(
        p for p in live.runtime_principals
        if type(p) is not FleetDynamicWorkerPrincipalV2 or p.principal_id == principal_id
    )
    has_worker = any(type(p) is FleetDynamicWorkerPrincipalV2 for p in pinned)
    return has_worker is worker_present and observed == pinned


def _confirm_worker_registry_change(
    port: DynamicWorkerPreStartPortV1, candidate: FleetSnapshotV2 | None, *,
    released_reservation: WorkerRegistryReservationV2 | None = None,
) -> bool:
    """Classify a lost registry acknowledgement with one fresh read."""
    try:
        live = port.registry_port.read_snapshot()
    except Exception:
        return False
    if not _worker_start_registry_matches(
        candidate, live, port.principal_id, worker_present=released_reservation is None,
    ):
        return False
    if released_reservation is None:
        return True
    return not any(
        type(principal) is FleetDynamicWorkerPrincipalV2
        and (
            principal.ticket_id == released_reservation.resolution.ticket_id
            or principal.lease_binding_reference == released_reservation._binding_reference()
        )
        for principal in live.runtime_principals
    )


def coordinate_dynamic_worker_pre_start(
    port: object,
    ticket: object,
    resolution: object,
) -> PreStartReceiptV1:
    """Reserve all B5 resources once and return only after ledger acknowledgement."""

    if (
        type(port) is not DynamicWorkerPreStartPortV1
        or type(port.ledger) is not WorkerSpawnLedger
        or not isinstance(port.state_port, SpawnLedgerStatePort)
        or type(port.allocator) is not RuntimeAccountAllocator
        or type(port.allocation_port) is not _DynamicWorkerAllocationPortV1
        or type(port.projection_port) is not _DynamicWorkerProjectionPortV1
        or type(port.home_port) is not _DynamicWorkerHomePortV1
        or type(port.registry_port) is not _DynamicWorkerRegistryPortV1
        or type(port.teamlead) is not VerifiedPrincipalV2
        or port.teamlead.role is not PrincipalRole.TEAMLEADER
        or type(port.principal_id) is not str
        or not callable(port.allocation_port.issue)
        or not callable(port.projection_port.project)
        or not callable(port.home_port.commit)
        or not callable(port.home_port.cleanup)
        or not callable(port.registry_port.read_snapshot)
        or not callable(port.registry_port.compare_and_swap)
        or object.__getattribute__(port.ledger, "_state_port") is not port.state_port
        or object.__getattribute__(port.ledger, "_allocator") is not port.allocator
        or type(ticket) is not WorkerSpawnTicketV2
        or type(resolution) is not WorkerResolutionCarrierV2
    ):
        raise DynamicWorkerCoordinatorDenied("dynamic worker coordination denied")
    current = port.ledger.read(ticket.request_id)
    if (
        current is not ticket
        or ticket.phase is not SpawnPhase.CLAIMED
        or ticket.claimed_by_principal_id != port.teamlead.principal_id
        or ticket.authorized_teamlead_id != port.teamlead.principal_id
        or ticket.authorized_teamlead_authority_digest != port.teamlead.authority_digest
        or resolution.ticket_id != ticket.ticket_id
        or resolution.ticket_fence_epoch != ticket.fence_epoch
        or resolution.ticket_resolution_generation != ticket.resolution_generation
        or resolution.ticket_policy_digest != ticket.policy_digest
        or resolution.ticket_policy_generation != ticket.policy_generation
        or resolution.resolution_decision_digest != ticket.resolution_decision_digest
        or resolution.decision.class_id != ticket.target_class_id
    ):
        raise DynamicWorkerCoordinatorDenied("dynamic worker coordination denied")

    lease = None
    allocation_started = False
    try:
        current = port.ledger.append_phase(
            current,
            SpawnPhase.OFFER_VALIDATED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
        allocation_ticket, capacity_evidence = port.allocation_port.issue(
            current, resolution
        )
        if (
            type(allocation_ticket) is not ValidatedAllocationTicket
            or type(capacity_evidence) is not CapacityEvidence
            or allocation_ticket.selection_offer != resolution.offer
            or allocation_ticket.capability_binding_digest != resolution.capability_binding_digest
        ):
            raise DynamicWorkerCoordinatorDenied("allocation evidence denied")
        # A valid provider ticket may still belong to a different Worker.
        port.ledger._require_allocation_ticket(current, allocation_ticket, capacity_evidence)
        allocation_started = True
        lease = port.allocator.allocate(allocation_ticket, capacity_evidence)
        lease_receipt = port.allocator.issue_lease_binding_receipt(
            lease, allocation_ticket, capacity_evidence
        )
        lease_binding = LeaseBindingConsumerInputV1(
            receipt=lease_receipt,
            lease=lease,
            allocation_ticket=allocation_ticket,
            capacity_evidence=capacity_evidence,
        )
        current = port.ledger.append_phase(
            current,
            SpawnPhase.LEASE_RESERVED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
            lease_binding=lease_binding,
        )
    except Exception as exc:
        if current.phase is SpawnPhase.OFFER_VALIDATED and (
            not allocation_started or type(exc) is NoAccountReservation
        ):
            try:
                # Only close an offer when no provider reservation was made.
                port.ledger.append_phase(
                    current, SpawnPhase.DENIED,
                    expected_revision=current.ledger_revision,
                    expected_fence_epoch=current.fence_epoch,
                    teamlead=port.teamlead,
                )
            except Exception:
                exc.add_note("worker offer denial could not be confirmed")
        elif lease is not None:
            try:
                # The CAS may have persisted even when its caller did not
                # receive confirmation. Release only after exact readback.
                observed = port.ledger.read(current.request_id)
                if observed == current and observed.phase is SpawnPhase.OFFER_VALIDATED:
                    port.allocator.revoke(lease, "unpublished-worker-lease")
                    if port.allocator.revocation_confirmed(lease):
                        port.ledger.append_phase(
                            observed, SpawnPhase.DENIED,
                            expected_revision=observed.ledger_revision,
                            expected_fence_epoch=observed.fence_epoch,
                            teamlead=port.teamlead,
                        )
            except Exception:
                exc.add_note("worker lease rollback could not be confirmed")
        if isinstance(exc, DynamicWorkerCoordinatorDenied):
            raise
        raise DynamicWorkerCoordinatorDenied(
            "dynamic worker coordination denied"
        ) from exc

    attempt = _PreStartAttemptV1(current, lease_binding)
    receipt = PreStartReceiptV1(port._token, attempt)
    port._receipt_states[id(receipt)] = "active"
    try:
        reservation = WorkerRegistryReservationIssuerV2(port.allocator).issue(
            resolution=resolution,
            current_ticket=current,
            principal_id=port.principal_id,
            lease_binding=lease_binding,
        )
        object.__setattr__(attempt, "reservation", reservation)
        projection = port.projection_port.project(current, resolution, lease_binding)
        if type(projection) is WorkerStartProjection:
            if projection.ticket is not current or type(projection.project_permissions) is not WorkerPermissionReceipt:
                raise DynamicWorkerCoordinatorDenied("worker project permissions receipt denied")
            object.__setattr__(attempt, "project_permissions", projection.project_permissions)
            projection = projection.home_projection
        object.__setattr__(attempt, "projection_receipt", projection)
        current = port.ledger.append_phase(
            current,
            SpawnPhase.PROJECTED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
        object.__setattr__(attempt, "ticket", current)
        try:
            home_receipt = port.home_port.commit(
                current, attempt.projection_receipt, reservation
            )
        except _WorkerHomeNotPublished:
            object.__setattr__(attempt, "home_rejected_before_publication", True)
            raise
        except _WorkerHomeLeaseEnded as error:
            object.__setattr__(attempt, "home_receipt", error.home_receipt)
            raise
        except Exception as exc:
            quarantine_dynamic_worker_unknown_or_started(
                port, receipt, recovery_unknown=True
            )
            raise DynamicWorkerCoordinatorDenied("home commit outcome unknown") from exc
        if home_receipt is None:
            quarantine_dynamic_worker_unknown_or_started(
                port, receipt, recovery_unknown=True
            )
            raise DynamicWorkerCoordinatorDenied("home commit receipt denied")
        object.__setattr__(attempt, "home_receipt", home_receipt)
        current = port.ledger.append_phase(
            current,
            SpawnPhase.HOME_COMMITTED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
        object.__setattr__(attempt, "ticket", current)
        current = port.ledger.record_registry_intent(
            current,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
            principal_digest=worker_registry_reservation_digest(reservation),
            project_permissions=attempt.project_permissions,
        )
        object.__setattr__(attempt, "ticket", current)
        try:
            before = port.registry_port.read_snapshot()
        except Exception as exc:
            quarantine_dynamic_worker_unknown_or_started(
                port, receipt, recovery_unknown=True
            )
            raise DynamicWorkerCoordinatorDenied(
                "registry snapshot unavailable"
            ) from exc
        if type(before) is not FleetSnapshotV2:
            quarantine_dynamic_worker_unknown_or_started(
                port, receipt, recovery_unknown=True
            )
            raise DynamicWorkerCoordinatorDenied("registry snapshot denied")
        object.__setattr__(attempt, "registry_before", before)
        operation = DynamicWorkerRegistryPlannerV2(
            port.allocator
        ).plan_dynamic_worker_principal_reserve(
            before,
            reservation,
            expected_generation=before.generation,
        )
        candidate = None
        committed = None
        try:
            with operation as candidate:
                object.__setattr__(attempt, "registry_reserved", candidate)
                committed = port.registry_port.compare_and_swap(
                    candidate, expected_generation=before.generation
                )
        except Exception:
            committed = None
        if (
            (type(committed) is not FleetSnapshotV2 or committed != candidate)
            and not _confirm_worker_registry_change(port, candidate)
        ):
            quarantine_dynamic_worker_unknown_or_started(port, receipt, recovery_unknown=True)
            raise DynamicWorkerCoordinatorDenied("registry reservation outcome unknown")
        current = port.ledger.append_phase(
            current,
            SpawnPhase.REGISTRY_RESERVED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
        object.__setattr__(attempt, "ticket", current)
        return receipt
    except DynamicWorkerCoordinatorDenied:
        raise
    except Exception as exc:
        try:
            compensate_dynamic_worker_not_started(port, receipt)
        except Exception:
            pass
        raise DynamicWorkerCoordinatorDenied(
            "dynamic worker coordination denied"
        ) from exc


def compensate_dynamic_worker_not_started(
    port: object,
    receipt: object,
    *,
    claimed_start: bool = False,
) -> dict[str, str]:
    """Compensate one exact pre-A3 reservation without CAS retry."""

    if (
        type(port) is not DynamicWorkerPreStartPortV1
        or type(receipt) is not PreStartReceiptV1
    ):
        raise DynamicWorkerCoordinatorDenied("pre-start receipt denied")
    try:
        token = object.__getattribute__(receipt, "_port_token")
        attempt = object.__getattribute__(receipt, "_attempt")
    except (AttributeError, TypeError) as exc:
        raise DynamicWorkerCoordinatorDenied("pre-start receipt denied") from exc
    if (
        token is not port._token
        or type(attempt) is not _PreStartAttemptV1
        or type(attempt.ticket) is not WorkerSpawnTicketV2
        or type(attempt.lease_binding) is not LeaseBindingConsumerInputV1
        or (
            (attempt.reservation is not None or attempt.registry_reserved is not None)
            and type(attempt.reservation) is not WorkerRegistryReservationV2
        )
    ):
        raise DynamicWorkerCoordinatorDenied("pre-start receipt denied")
    with port._start_claim_lock:
        expected_state = "starting" if claimed_start else "active"
        if port._receipt_states.get(id(receipt)) != expected_state:
            raise DynamicWorkerCoordinatorDenied("pre-start receipt denied")
        current = port.ledger.read(attempt.ticket.request_id)
        if current is not attempt.ticket or current.phase in (SpawnPhase.START_GRANTED, SpawnPhase.RUNNING):
            raise DynamicWorkerCoordinatorDenied("pre-start receipt denied")
        port._receipt_states[id(receipt)] = "used"

    state = port.state_port.read()
    journals = tuple(
        item for item in state.failure_journals if item.ticket_id == current.ticket_id
    )
    if len(journals) > 1:
        raise DynamicWorkerCoordinatorDenied("failure journal denied")
    if not journals:
        current = port.ledger.record_failure(
            current,
            primary_failure_code=WorkerFailureCodeV1.PRE_A3_FAILURE,
            primary_failure_origin=WorkerFailureOriginV1.PRE_A3,
            compensation_status=CompensationStatusV1.REGISTRY_RELEASE_PENDING,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
        object.__setattr__(attempt, "ticket", current)
    elif (
        journals[0].primary_failure_code is not WorkerFailureCodeV1.PRE_A3_FAILURE
        or journals[0].primary_failure_origin is not WorkerFailureOriginV1.PRE_A3
        or journals[0].compensation_status
        is not CompensationStatusV1.REGISTRY_RELEASE_PENDING
    ):
        raise DynamicWorkerCoordinatorDenied("failure journal denied")

    # Keep the reservation intact if the ledger cannot confirm the rollback.
    try:
        port.ledger._require_terminal_binding(current)
    except SpawnDenied:
        result = quarantine_dynamic_worker_unknown_or_started(
            port, current, recovery_unknown=True
        )
        if (
            attempt.home_rejected_before_publication
            and current.phase is SpawnPhase.PROJECTED
            and current.source_resume_capsule_digest is None
            and not _revoke_pre_start_lease(port, attempt)
        ):
            return {**result, "reason": "ROLLBACK_LEASE_RELEASE_UNCONFIRMED"}
        return {**result, "reason": "ROLLBACK_CAPSULE_UNAVAILABLE"}

    if attempt.registry_reserved is not None:
        try:
            snapshot = port.registry_port.read_snapshot()
        except Exception:
            return quarantine_dynamic_worker_unknown_or_started(
                port, current, recovery_unknown=True
            )
        if type(snapshot) is not FleetSnapshotV2:
            return quarantine_dynamic_worker_unknown_or_started(
                port, current, recovery_unknown=True
            )
        if _worker_start_registry_matches(attempt.registry_reserved, snapshot, port.principal_id):
            operation = DynamicWorkerRegistryPlannerV2(
                port.allocator
            ).plan_dynamic_worker_principal_release(
                snapshot,
                attempt.reservation,
                expected_generation=snapshot.generation,
            )
            candidate = None
            released = None
            try:
                with operation as candidate:
                    released = port.registry_port.compare_and_swap(
                        candidate, expected_generation=snapshot.generation
                    )
            except Exception:
                released = None
            if (
                (type(released) is not FleetSnapshotV2 or released != candidate)
                and not _confirm_worker_registry_change(
                    port, candidate, released_reservation=attempt.reservation,
                )
            ):
                return quarantine_dynamic_worker_unknown_or_started(
                    port, current, recovery_unknown=True
                )
        elif attempt.registry_before is None or snapshot != attempt.registry_before:
            return quarantine_dynamic_worker_unknown_or_started(
                port, current, recovery_unknown=True
            )

    current = port.ledger.advance_compensation_status(
        current,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASED,
        expected_revision=current.ledger_revision,
        expected_fence_epoch=current.fence_epoch,
        teamlead=port.teamlead,
    )
    object.__setattr__(attempt, "ticket", current)
    if attempt.home_receipt is not None:
        try:
            port.home_port.cleanup(current, attempt.home_receipt)
        except Exception:
            current = port.ledger.advance_compensation_status(
                current,
                compensation_status=CompensationStatusV1.HOME_RELEASE_FAILED,
                expected_revision=current.ledger_revision,
                expected_fence_epoch=current.fence_epoch,
                teamlead=port.teamlead,
            )
            object.__setattr__(attempt, "ticket", current)
            return quarantine_dynamic_worker_unknown_or_started(
                port, current, recovery_unknown=True
            )
    if not _revoke_pre_start_lease(port, attempt):
        current = port.ledger.advance_compensation_status(
            current,
            compensation_status=CompensationStatusV1.LEASE_RELEASE_FAILED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
        object.__setattr__(attempt, "ticket", current)
        return quarantine_dynamic_worker_unknown_or_started(
            port, current, recovery_unknown=True
        )
    current = port.ledger.advance_compensation_status(
        current,
        compensation_status=CompensationStatusV1.COMPENSATED,
        expected_revision=current.ledger_revision,
        expected_fence_epoch=current.fence_epoch,
        teamlead=port.teamlead,
    )
    current = port.ledger.append_phase(
        current,
        SpawnPhase.ROLLED_BACK,
        expected_revision=current.ledger_revision,
        expected_fence_epoch=current.fence_epoch,
        teamlead=port.teamlead,
    )
    object.__setattr__(attempt, "ticket", current)
    return {"status": "ROLLED_BACK", "reason": "PRE_A3_COMPENSATED"}


def _revoke_pre_start_lease(port: DynamicWorkerPreStartPortV1, attempt: _PreStartAttemptV1) -> bool:
    lease = attempt.lease_binding.lease
    try:
        port.allocator.revoke(lease, "pre-a3-compensation")
        return port.allocator.revocation_confirmed(lease)
    except Exception:
        return False


def quarantine_dynamic_worker_unknown_or_started(
    port: object,
    receipt: object,
    *,
    recovery_unknown: bool = False,
) -> dict[str, str]:
    """Quarantine unknown or post-A3 state without destructive operations."""

    if (
        type(port) is not DynamicWorkerPreStartPortV1
        or type(recovery_unknown) is not bool
        or type(port.ledger) is not WorkerSpawnLedger
        or not isinstance(port.state_port, SpawnLedgerStatePort)
        or type(port.allocator) is not RuntimeAccountAllocator
        or type(port.allocation_port) is not _DynamicWorkerAllocationPortV1
        or type(port.projection_port) is not _DynamicWorkerProjectionPortV1
        or type(port.home_port) is not _DynamicWorkerHomePortV1
        or type(port.registry_port) is not _DynamicWorkerRegistryPortV1
        or type(port.teamlead) is not VerifiedPrincipalV2
        or port.teamlead.role is not PrincipalRole.TEAMLEADER
        or object.__getattribute__(port.ledger, "_state_port") is not port.state_port
        or object.__getattribute__(port.ledger, "_allocator") is not port.allocator
    ):
        raise DynamicWorkerCoordinatorDenied("quarantine input denied")
    if type(receipt) is PreStartReceiptV1:
        try:
            token = object.__getattribute__(receipt, "_port_token")
            attempt = object.__getattribute__(receipt, "_attempt")
        except (AttributeError, TypeError) as exc:
            raise DynamicWorkerCoordinatorDenied("pre-start receipt denied") from exc
        if (
            token is not port._token
            or type(attempt) is not _PreStartAttemptV1
            or port._receipt_states.get(id(receipt)) not in {"active", "starting"}
        ):
            raise DynamicWorkerCoordinatorDenied("pre-start receipt denied")
        current = port.ledger.read(attempt.ticket.request_id)
        if current is not attempt.ticket:
            raise DynamicWorkerCoordinatorDenied("pre-start receipt denied")
        port._receipt_states[id(receipt)] = "used"
    elif type(receipt) is WorkerSpawnTicketV2:
        current = port.ledger.read(receipt.request_id)
        if current is not receipt:
            raise DynamicWorkerCoordinatorDenied("quarantine ticket denied")
    else:
        raise DynamicWorkerCoordinatorDenied("quarantine input denied")

    state = port.state_port.read()
    journals = tuple(
        item for item in state.failure_journals if item.ticket_id == current.ticket_id
    )
    if len(journals) > 1:
        raise DynamicWorkerCoordinatorDenied("failure journal denied")
    if not journals:
        current = port.ledger.record_failure(
            current,
            primary_failure_code=(
                WorkerFailureCodeV1.START_STATE_UNKNOWN
                if recovery_unknown
                else WorkerFailureCodeV1.A3_EXECUTION_FAILED_OR_UNKNOWN
            ),
            primary_failure_origin=(
                WorkerFailureOriginV1.RECOVERY_UNKNOWN
                if recovery_unknown
                else WorkerFailureOriginV1.A3_ENTERED
            ),
            compensation_status=CompensationStatusV1.QUARANTINED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
    elif journals[0].compensation_status is not CompensationStatusV1.QUARANTINED:
        current = port.ledger.advance_compensation_status(
            current,
            compensation_status=CompensationStatusV1.QUARANTINED,
            expected_revision=current.ledger_revision,
            expected_fence_epoch=current.fence_epoch,
            teamlead=port.teamlead,
        )
    current = port.ledger.append_phase(
        current,
        SpawnPhase.QUARANTINED,
        expected_revision=current.ledger_revision,
        expected_fence_epoch=current.fence_epoch,
        teamlead=port.teamlead,
    )
    if type(receipt) is PreStartReceiptV1:
        object.__setattr__(attempt, "ticket", current)
    return {"status": "QUARANTINED", "reason": "STATE_UNKNOWN_OR_STARTED"}


__all__ = ["DynamicWorkerPreStartPortV1", "PreStartReceiptV1"]
