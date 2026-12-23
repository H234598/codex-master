from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from threading import Lock

from the_hive.dynamic_worker_coordinator import (
    DynamicWorkerPreStartPortV1,
    FleetDynamicWorkerPrincipalV2,
    PreStartReceiptV1,
    SpawnPhase,
    WorkerPermissionReceipt,
    WorkerProjectStartConfirmation,
    compensate_dynamic_worker_not_started,
)


class _RedactedNonSerializable:
    __slots__ = ()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} redacted>"

    __str__ = __repr__

    def __reduce_ex__(self, _protocol: int) -> object:
        raise TypeError("dynamic worker start internals are not serializable")


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerStartB5Port(_RedactedNonSerializable):
    """Confirm quarantine only after the current ticket is persisted."""

    _seal: _RedactedNonSerializable = field(
        default_factory=_RedactedNonSerializable,
        init=False,
        repr=False,
        compare=False,
    )
    pre_start_port: DynamicWorkerPreStartPortV1
    receipt: PreStartReceiptV1
    prepare: Callable[[PreStartReceiptV1], object]
    record_start_granted: Callable[[PreStartReceiptV1], object]
    record_running: Callable[[PreStartReceiptV1], object]
    compensate_not_started: Callable[[PreStartReceiptV1, Exception], object]
    quarantine_unknown_or_started: Callable[[PreStartReceiptV1, Exception], bool]
    _state: set[str] = field(
        default_factory=set,
        init=False,
        repr=False,
        compare=False,
    )
    _claim_lock: Lock = field(
        default_factory=Lock,
        init=False,
        repr=False,
        compare=False,
    )


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerStartA3Port(_RedactedNonSerializable):
    receipt: PreStartReceiptV1
    execute: Callable[[PreStartReceiptV1], bool]
    _seal: _RedactedNonSerializable = field(
        default_factory=_RedactedNonSerializable,
        init=False,
        repr=False,
        compare=False,
    )


@dataclass(frozen=True, slots=True, repr=False)
class _DynamicWorkerStartResult(_RedactedNonSerializable):
    status: str
    reason: str

    def to_public(self) -> dict[str, str]:
        return {"status": self.status, "reason": self.reason}


def _record_quarantine(
    port: _DynamicWorkerStartB5Port, primary: Exception, reason: str
) -> dict[str, str]:
    port._state.add("quarantine_attempted")
    try:
        confirmed = port.quarantine_unknown_or_started(port.receipt, primary) is True
    except Exception:
        confirmed = False
    if not confirmed:
        port._state.add("quarantine_failed")
        return _DynamicWorkerStartResult("quarantine_unconfirmed", reason).to_public()
    port._state.add("quarantined")
    return _DynamicWorkerStartResult("quarantined", reason).to_public()


def dynamic_worker_start(
    b5_port: object,
    a3_port: object,
) -> dict[str, str]:
    if not (
        type(b5_port) is _DynamicWorkerStartB5Port
        and type(a3_port) is _DynamicWorkerStartA3Port
        and type(b5_port.pre_start_port) is DynamicWorkerPreStartPortV1
        and type(b5_port.receipt) is PreStartReceiptV1
        and a3_port.receipt is b5_port.receipt
        and callable(b5_port.prepare)
        and callable(b5_port.record_start_granted)
        and callable(b5_port.record_running)
        and callable(b5_port.compensate_not_started)
        and callable(b5_port.quarantine_unknown_or_started)
        and callable(a3_port.execute)
        and type(b5_port._state) is set
    ):
        return _DynamicWorkerStartResult(
            status="denied",
            reason="dynamic_worker_start_port_denied",
        ).to_public()

    if not b5_port._claim_lock.acquire(blocking=False):
        return _DynamicWorkerStartResult(
            status="denied",
            reason="dynamic_worker_start_replay_denied",
        ).to_public()
    try:
        if b5_port._state:
            return _DynamicWorkerStartResult(
                status="denied",
                reason="dynamic_worker_start_replay_denied",
            ).to_public()
        b5_port._state.add("entered")
    finally:
        b5_port._claim_lock.release()

    receipt = b5_port.receipt
    b5_port._state.add("prepare_attempted")
    try:
        prepared = b5_port.prepare(receipt)
    except Exception as primary:
        b5_port._state.add("compensation_attempted")
        try:
            b5_port.compensate_not_started(receipt, primary)
        except Exception:
            b5_port._state.add("compensation_failed")
        b5_port._state.add("finished")
        return _DynamicWorkerStartResult(
            status="not_started",
            reason="dynamic_worker_prepare_failed",
        ).to_public()

    if prepared is False:
        primary = RuntimeError("dynamic worker prepare denied")
        b5_port._state.add("compensation_attempted")
        try:
            b5_port.compensate_not_started(receipt, primary)
        except Exception:
            b5_port._state.add("compensation_failed")
        b5_port._state.add("finished")
        return _DynamicWorkerStartResult(
            status="not_started",
            reason="dynamic_worker_prepare_denied",
        ).to_public()
    if prepared is not True:
        primary = RuntimeError("dynamic worker prepare outcome unknown")
        return _record_quarantine(
            b5_port, primary, "dynamic_worker_prepare_outcome_unknown"
        )

    b5_port._state.add("prepared")
    b5_port._state.add("start_granted_attempted")
    try:
        start_granted = b5_port.record_start_granted(receipt)
    except Exception as primary:
        return _record_quarantine(
            b5_port, primary, "dynamic_worker_start_grant_outcome_unknown"
        )

    if start_granted is False:
        primary = RuntimeError("dynamic worker start grant denied")
        b5_port._state.add("compensation_attempted")
        try:
            b5_port.compensate_not_started(receipt, primary)
        except Exception:
            b5_port._state.add("compensation_failed")
        b5_port._state.add("finished")
        return _DynamicWorkerStartResult(
            status="not_started",
            reason="dynamic_worker_start_grant_denied",
        ).to_public()
    if start_granted is not True:
        primary = RuntimeError("dynamic worker start grant outcome unknown")
        return _record_quarantine(
            b5_port, primary, "dynamic_worker_start_grant_outcome_unknown"
        )

    b5_port._state.add("start_granted")
    b5_port._state.add("a3_entered")
    try:
        launch_confirmed = a3_port.execute(receipt)
    except Exception as primary:
        return _record_quarantine(b5_port, primary, "dynamic_worker_a3_outcome_unknown")
    if launch_confirmed is not True:
        primary = RuntimeError("dynamic worker launch was not confirmed")
        return _record_quarantine(b5_port, primary, "dynamic_worker_a3_outcome_unknown")

    b5_port._state.add("a3_returned")
    b5_port._state.add("running_attempted")
    try:
        running = b5_port.record_running(receipt)
    except Exception as primary:
        return _record_quarantine(
            b5_port, primary, "dynamic_worker_running_outcome_unknown"
        )
    if running is not True:
        primary = RuntimeError("dynamic worker running outcome unknown")
        return _record_quarantine(
            b5_port, primary, "dynamic_worker_running_outcome_unknown"
        )

    b5_port._state.add("running")
    return _DynamicWorkerStartResult(
        status="started",
        reason="dynamic_worker_started",
    ).to_public()


def start_reserved_worker(
    pre_start: DynamicWorkerPreStartPortV1,
    receipt: PreStartReceiptV1,
    *,
    prepare: Callable[[PreStartReceiptV1], object],
    execute: Callable[[PreStartReceiptV1, FleetDynamicWorkerPrincipalV2], bool] | None = None,
    execute_project: Callable[
        [PreStartReceiptV1, FleetDynamicWorkerPrincipalV2, WorkerPermissionReceipt],
        WorkerProjectStartConfirmation | None,
    ] | None = None,
    submit_project_task: Callable[[], None] | None = None,
    report_quarantine_failure: Callable[[Exception], None] | None = None,
) -> dict[str, str]:
    """Run the launcher and require confirmation before recording a running Worker.

    The launcher receives the exact Worker row checked against the start grant.
    A project start supplies the receipt issued by the Root watcher after adoption.
    An unconfirmed result leaves ownership with the reservation for reconciliation.
    """
    if (
        type(pre_start) is not DynamicWorkerPreStartPortV1
        or not callable(prepare)
        or (execute is not None and not callable(execute))
        or (submit_project_task is not None and not callable(submit_project_task))
        or (
            report_quarantine_failure is not None
            and not callable(report_quarantine_failure)
        )
    ):
        return _DynamicWorkerStartResult("denied", "dynamic_worker_start_port_denied").to_public()
    denial = pre_start.claim_start(receipt)
    if denial is not None:
        if denial == "registry_changed" and receipt._attempt.project_permissions is not None:
            compensate_dynamic_worker_not_started(pre_start, receipt)
        return _DynamicWorkerStartResult("denied", f"dynamic_worker_start_{denial}").to_public()

    project = receipt._attempt.project_permissions
    has_launcher = callable(execute if project is None else execute_project)
    confirmation: WorkerProjectStartConfirmation | None = None

    def launch(bound: PreStartReceiptV1) -> bool:
        nonlocal confirmation
        worker = pre_start.granted_worker(bound)
        if project is None:
            return execute is not None and execute(bound, worker)
        if not callable(execute_project) or bound._attempt.project_permissions != project:
            return False
        confirmation = execute_project(bound, worker, project)
        return type(confirmation) is WorkerProjectStartConfirmation

    def record_running(bound: PreStartReceiptV1) -> bool:
        if not pre_start.advance_start(bound, SpawnPhase.RUNNING, confirmation=confirmation):
            return False
        if project is not None and submit_project_task is not None:
            submit_project_task()
        return True

    def quarantine(bound: PreStartReceiptV1, primary: Exception) -> bool:
        if report_quarantine_failure is not None:
            # A diagnostic failure must leave the durable quarantine path available.
            with suppress(Exception):
                report_quarantine_failure(primary)
        return pre_start.quarantine_unknown_or_started(bound)["status"] == "QUARANTINED"

    return dynamic_worker_start(
        _DynamicWorkerStartB5Port(
            pre_start_port=pre_start,
            receipt=receipt,
            prepare=prepare if has_launcher else (lambda _bound: False),
            record_start_granted=lambda bound: pre_start.advance_start(bound, SpawnPhase.START_GRANTED),
            record_running=record_running,
            compensate_not_started=lambda bound, _error: compensate_dynamic_worker_not_started(
                pre_start, bound, claimed_start=True,
            ),
            quarantine_unknown_or_started=quarantine,
        ),
        _DynamicWorkerStartA3Port(
            receipt=receipt, execute=launch,
        ),
    )


__all__ = ["dynamic_worker_start", "start_reserved_worker"]
