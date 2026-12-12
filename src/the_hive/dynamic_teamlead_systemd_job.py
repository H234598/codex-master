"""Private, one-shot systemd job evidence for the Dynamic-Teamlead runner."""

from __future__ import annotations

import re
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import Enum, auto
from math import isfinite
from threading import TIMEOUT_MAX, Condition, Lock
from time import monotonic
from typing import Literal, Never, Protocol, TypeAlias

from the_hive.dynamic_teamlead_systemd_runner import _unit_for_mcs


_MANAGER_PATH = "/org/freedesktop/systemd1"
_MANAGER_INTERFACE = "org.freedesktop.systemd1.Manager"
_JOB_PATH = re.compile(r"/org/freedesktop/systemd1/job/([1-9][0-9]{0,9})", re.ASCII)
_MAX_JOB_ID = 2**32 - 1
_MAX_EARLY_OBSERVATIONS = 16
_UNIQUE_BUS_NAME = re.compile(r":[0-9]+\.[0-9]+", re.ASCII)


@dataclass(frozen=True, slots=True, repr=False)
class _JobRemoved:
    sender: str
    interface: str
    path: str
    job_id: int
    job_path: str
    unit: str
    result: str


class _StartStatus(Enum):
    FAILED = auto()


_Reply: TypeAlias = Callable[[object], None]
_StartReply: TypeAlias = Callable[[object], _StartStatus | None]
_JobObserver: TypeAlias = Callable[[_JobRemoved], _StartStatus | None]
_Failure: TypeAlias = Callable[[], None]


class _SystemdJobConnection(Protocol):
    """Same-connection boundary for a later asynchronous system-bus adapter.

    Composition authenticates the PID 1 owner and supplies its unique bus
    name. Every call is addressed to that owner. Only a JobRemoved member
    with wire signature uoss reaches on_job. Its sender, interface and path
    come from the bus envelope. The transport validates wire types before
    normalizing wrappers to exact Python builtins. Reply handlers receive
    None for Subscribe, an object-path string for StartUnit, and the
    org.freedesktop.systemd1.Unit ActiveState string for the exact fixed unit.
    The transport rejects malformed wire signatures and foreign replies and
    reports failure without forwarding exceptions or error bodies. A start
    callback can report a rejected start once existing JobRemoved evidence
    has been correlated against the exact StartUnit reply.

    Method calls only enqueue work. A separate dispatcher delivers callbacks
    and honors the shared absolute monotonic deadline before sending queued
    work. Receiver setup is deadline-bound and installs the JobRemoved and
    owner/disconnect watches before entering. Exit removes those watches
    promptly even after expiry or partial setup. After receiver removal no
    queued start may be sent. The connection owner manages the lifetime of
    the manager subscription. The independent ActiveState lookup uses the
    same connection and fails on owner loss or disconnect, including loss
    between the completed job and that lookup.
    """

    def job_receiver(
        self,
        owner: str,
        deadline: float,
        on_job: _JobObserver,
        on_failure: _Failure,
    ) -> AbstractContextManager[None]: ...

    def subscribe(
        self, owner: str, deadline: float, on_reply: _Reply, on_failure: _Failure
    ) -> None: ...

    def start_unit(
        self,
        owner: str,
        unit: str,
        mode: Literal["fail"],
        deadline: float,
        on_reply: _StartReply,
        on_failure: _Failure,
    ) -> None: ...

    def read_active_state(
        self,
        owner: str,
        unit: str,
        deadline: float,
        on_reply: _Reply,
        on_failure: _Failure,
    ) -> None: ...


def _invalid() -> Never:
    raise ValueError("dynamic_teamlead_systemd_job_invalid") from None


def _job_id(path: object) -> int | None:
    match = _JOB_PATH.fullmatch(path) if type(path) is str else None
    if match is None:
        return None
    job_id = int(match[1])
    return job_id if job_id <= _MAX_JOB_ID else None


class _Observation:
    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self.condition = Condition()
        self.closed = False
        self.failed = False

    def fail(self) -> None:
        with self.condition:
            if not self.closed:
                self.failed = True
                self.condition.notify_all()

    def pending(self) -> bool:
        with self.condition:
            return not self.closed and not self.failed and monotonic() < self.deadline

    def wait(self, ready: Callable[[], bool]) -> bool:
        with self.condition:
            while not self.closed and not self.failed:
                remaining = self.deadline - monotonic()
                if remaining <= 0:
                    self.failed = True
                    break
                if ready():
                    return True
                self.condition.wait(min(remaining, TIMEOUT_MAX))
            return False

    def close(self) -> bool:
        with self.condition:
            self.closed = True
            return not self.failed and monotonic() < self.deadline


class _StartObservation(_Observation):
    def __init__(self, owner: str, unit: str, deadline: float) -> None:
        super().__init__(deadline)
        self._owner = owner
        self._unit = unit
        self._subscribed = False
        self._request_sent = False
        self._job_id: int | None = None
        self._done = False
        self._early: list[tuple[int, bool]] = []

    def subscribed(self, reply: object) -> None:
        with self.condition:
            if self.closed or self.failed:
                return
            self.failed = reply is not None or self._subscribed
            self._subscribed = not self.failed
            self.condition.notify_all()

    def begin_start(self) -> bool:
        if not self.wait(lambda: self._subscribed):
            return False
        with self.condition:
            if not self.pending():
                return False
            self._request_sent = True
            return True

    def started(self, reply: object) -> _StartStatus | None:
        with self.condition:
            if self.closed or self.failed:
                return None
            job_id = _job_id(reply)
            if job_id is None or self._job_id is not None:
                self.failed = True
            else:
                self._job_id = job_id
                for early_id, done in self._early:
                    if early_id == job_id:
                        self._done = done
                        if not done:
                            self.failed = True
                            break
                self._early.clear()
            self.condition.notify_all()
            return _StartStatus.FAILED if self.failed else None

    def removed(self, signal: _JobRemoved) -> _StartStatus | None:
        with self.condition:
            if (
                self.closed
                or self.failed
                or not self._request_sent
                or type(signal) is not _JobRemoved
                or signal.sender != self._owner
                or signal.interface != _MANAGER_INTERFACE
                or signal.path != _MANAGER_PATH
                or signal.unit != self._unit
                or type(signal.job_id) is not int
                or signal.job_id != _job_id(signal.job_path)
            ):
                return None

            done = type(signal.result) is str and signal.result == "done"
            if self._job_id is None:
                if len(self._early) == _MAX_EARLY_OBSERVATIONS:
                    self.failed = True
                else:
                    self._early.append((signal.job_id, done))
            elif signal.job_id == self._job_id:
                self._done = done
                self.failed = not done
            self.condition.notify_all()
            return _StartStatus.FAILED if self.failed else None

    def wait_for_job(self) -> bool:
        return self.wait(lambda: self._done)

    def close(self) -> bool:
        with self.condition:
            self._early.clear()
            self._job_id = None
            return super().close()


class _SystemdJobOperations:
    """SystemdManagerOperations for one job and one independent state read.

    The caller runs these blocking entry points on a worker other than the
    transport dispatcher and supplies the overall timeout from job policy.
    """

    def __init__(
        self,
        connection: _SystemdJobConnection,
        mcs_pair: str,
        owner: str,
        *,
        timeout: float,
    ) -> None:
        try:
            unit = _unit_for_mcs(mcs_pair)
        except ValueError:
            unit = None
        try:
            valid_timeout = (
                type(timeout) in (float, int) and isfinite(timeout) and timeout > 0
            )
        except OverflowError:
            valid_timeout = False
        if (
            not valid_timeout
            or unit is None
            or type(owner) is not str
            or len(owner) > 255
            or _UNIQUE_BUS_NAME.fullmatch(owner) is None
        ):
            _invalid()

        self._connection = connection
        self._unit = unit
        self._owner = owner
        self._timeout = timeout
        self._lock = Lock()
        self._attempted = False
        self._active_deadline: float | None = None

    def __repr__(self) -> str:
        return "<_SystemdJobOperations redacted>"

    def start_unit(self, unit: str, mode: Literal["fail"]) -> None:
        with self._lock:
            if self._attempted:
                _invalid()
            self._attempted = True
        if (
            type(unit) is not str
            or unit != self._unit
            or type(mode) is not str
            or mode != "fail"
        ):
            _invalid()

        deadline = monotonic() + self._timeout
        evidence = _StartObservation(self._owner, self._unit, deadline)
        confirmed = False
        try:
            with self._connection.job_receiver(
                self._owner, deadline, evidence.removed, evidence.fail
            ):
                if evidence.pending():
                    self._connection.subscribe(
                        self._owner, deadline, evidence.subscribed, evidence.fail
                    )
                if evidence.begin_start():
                    self._connection.start_unit(
                        self._owner,
                        self._unit,
                        "fail",
                        deadline,
                        evidence.started,
                        evidence.fail,
                    )
                    confirmed = evidence.wait_for_job()
        except Exception:
            evidence.fail()
        finally:
            closed_in_time = evidence.close()
        if not closed_in_time or not confirmed:
            _invalid()

        with self._lock:
            self._active_deadline = deadline

    def unit_is_active(self, unit: str) -> bool:
        with self._lock:
            deadline = self._active_deadline
            self._active_deadline = None
        if deadline is None or type(unit) is not str or unit != self._unit:
            _invalid()

        evidence = _Observation(deadline)
        active: bool | None = None

        def receive_state(reply: object) -> None:
            nonlocal active
            with evidence.condition:
                if evidence.closed or evidence.failed:
                    return
                if type(reply) is not str or not reply or active is not None:
                    evidence.fail()
                else:
                    active = reply == "active"
                    evidence.condition.notify_all()

        confirmed = False
        try:
            if evidence.pending():
                self._connection.read_active_state(
                    self._owner, self._unit, deadline, receive_state, evidence.fail
                )
                confirmed = evidence.wait(lambda: active is not None)
        except Exception:
            evidence.fail()
        finally:
            closed_in_time = evidence.close()
        if not closed_in_time or not confirmed:
            _invalid()
        return active is True
