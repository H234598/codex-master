from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from threading import Event

import pytest

from the_hive import dynamic_teamlead_systemd_job
from the_hive.dynamic_teamlead_systemd_job import (
    _JobRemoved,
    _StartStatus,
    _SystemdJobOperations,
)


OWNER = ":1.37"
MCS = "c1,c1023"
UNIT = r"the-hive-agent@c1\x2cc1023.service"
MANAGER_INTERFACE = "org.freedesktop.systemd1.Manager"
MANAGER_PATH = "/org/freedesktop/systemd1"
JOB_PATH = "/org/freedesktop/systemd1/job/23"
JOB = _JobRemoved(OWNER, MANAGER_INTERFACE, MANAGER_PATH, 23, JOB_PATH, UNIT, "done")


class Connection:
    def __init__(self):
        self.calls = []
        self.receiving = False
        self.subscribe_behavior = lambda reply, failure: reply(None)
        self.start_behavior = self._start
        self.active_behavior = lambda reply, failure: reply("active")
        self.cleanup_error = None

    @contextmanager
    def job_receiver(self, owner, deadline, on_job, on_failure):
        self.deadline = deadline
        self.calls.append(("receiver", owner))
        self.on_job = on_job
        self.receiver_failed = on_failure
        self.receiving = True
        try:
            yield
        finally:
            self.receiving = False
            self.calls.append(("remove",))
            if self.cleanup_error:
                raise self.cleanup_error

    def subscribe(self, owner, deadline, reply, failure):
        assert deadline == self.deadline
        assert self.receiving
        self.calls.append(("subscribe", owner))
        self.subscribe_behavior(reply, failure)

    def start_unit(self, owner, unit, mode, deadline, reply, failure):
        assert deadline == self.deadline
        assert self.receiving
        self.calls.append(("start", owner, unit, mode))
        self.start_behavior(reply, failure)

    def read_active_state(self, owner, unit, deadline, reply, failure):
        assert deadline == self.deadline
        assert not self.receiving
        self.calls.append(("active", owner, unit))
        self.active_behavior(reply, failure)

    def _start(self, reply, failure):
        reply(JOB_PATH)
        self.on_job(JOB)


def operations(connection, timeout=2.0):
    return _SystemdJobOperations(connection, MCS, OWNER, timeout=timeout)


def assert_rejected(call):
    with pytest.raises(
        ValueError, match="^dynamic_teamlead_systemd_job_invalid$"
    ) as exc:
        call()
    assert exc.value.__context__ is None


@pytest.mark.parametrize("signal_first", [False, True])
def test_waits_for_matching_job_then_reads_exact_active_state(signal_first):
    bus = Connection()

    def start(reply, failure):
        if signal_first:
            bus.on_job(JOB)
        reply(JOB_PATH)
        if not signal_first:
            bus.on_job(JOB)

    bus.start_behavior = start
    adapter = operations(bus)
    assert adapter.start_unit(UNIT, "fail") is None
    assert adapter.unit_is_active(UNIT) is True
    assert bus.calls == [
        ("receiver", OWNER),
        ("subscribe", OWNER),
        ("start", OWNER, UNIT, "fail"),
        ("remove",),
        ("active", OWNER, UNIT),
    ]


def test_replies_and_signals_can_be_delivered_from_an_independent_thread():
    bus = Connection()
    subscribed = Event()
    started = Event()
    active_requested = Event()

    def subscribe(reply, failure):
        bus.confirm_subscription = reply
        subscribed.set()

    def start(reply, failure):
        bus.confirm_start = reply
        started.set()

    def active(reply, failure):
        bus.confirm_active = reply
        active_requested.set()

    bus.subscribe_behavior = subscribe
    bus.start_behavior = start
    bus.active_behavior = active
    adapter = operations(bus)
    with ThreadPoolExecutor(max_workers=1) as executor:
        start_result = executor.submit(adapter.start_unit, UNIT, "fail")
        assert subscribed.wait(1)
        assert not started.is_set()
        bus.confirm_subscription(None)
        assert started.wait(1)
        bus.confirm_start(JOB_PATH)
        assert not start_result.done()
        bus.on_job(JOB)
        assert start_result.result(timeout=1) is None
        active_result = executor.submit(adapter.unit_is_active, UNIT)
        assert active_requested.wait(1)
        assert not active_result.done()
        bus.confirm_active("active")
        assert active_result.result(timeout=1) is True


@pytest.mark.parametrize(
    "observation",
    [
        replace(JOB, sender=":1.98"),
        replace(JOB, interface="org.freedesktop.DBus.Properties"),
        replace(JOB, path="/org/freedesktop/systemd1/unit/example"),
        replace(JOB, job_id=24, job_path="/org/freedesktop/systemd1/job/24"),
        replace(JOB, job_id=24),
        replace(JOB, job_path="/org/freedesktop/systemd1/job/023"),
        replace(JOB, job_id=True),
        replace(JOB, unit=r"the-hive-agent@c1\x2cc2.service"),
    ],
)
def test_foreign_or_mismatched_event_cannot_satisfy_wait(observation):
    bus = Connection()

    def start(reply, failure):
        bus.on_job(observation)
        reply(JOB_PATH)
        bus.on_job(observation)

    bus.start_behavior = start
    adapter = operations(bus, timeout=0.03)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert bus.calls[-1] == ("remove",)


def test_same_unit_unrelated_failure_does_not_override_correlated_success():
    bus = Connection()

    def start(reply, failure):
        bus.on_job(
            replace(JOB, job_id=71, job_path=JOB_PATH[:-2] + "71", result="failed")
        )
        reply(JOB_PATH)
        bus.on_job(JOB)

    bus.start_behavior = start
    assert operations(bus).start_unit(UNIT, "fail") is None


@pytest.mark.parametrize(
    "malformed_reply",
    [
        None,
        23,
        "/org/freedesktop/systemd1/job/023",
        "/org/freedesktop/systemd1/job/0",
        "/org/freedesktop/systemd1/job/4294967296",
        "/org/freedesktop/systemd1/unit/23",
        "/org/freedesktop/systemd1/job/23/other",
    ],
)
def test_rejects_malformed_start_reply_even_with_completed_signal(malformed_reply):
    bus = Connection()

    def start(reply, failure):
        bus.on_job(JOB)
        reply(malformed_reply)

    bus.start_behavior = start
    assert_rejected(lambda: operations(bus).start_unit(UNIT, "fail"))
    assert bus.calls[-1] == ("remove",)


@pytest.mark.parametrize("signal_first", [False, True])
@pytest.mark.parametrize("result", ["failed", "timeout", "canceled", False])
def test_rejects_matching_job_result_other_than_exact_done(signal_first, result):
    bus = Connection()
    outcomes = []

    def start(reply, failure):
        failed = replace(JOB, result=result)
        unrelated = replace(failed, job_id=71, job_path=JOB_PATH[:-2] + "71")
        outcomes.append(bus.on_job(unrelated))
        if signal_first:
            outcomes.append(bus.on_job(failed))
            outcomes.append(reply(JOB_PATH))
        else:
            outcomes.append(reply(JOB_PATH))
            outcomes.append(bus.on_job(unrelated))
            outcomes.append(bus.on_job(failed))

    bus.start_behavior = start
    adapter = operations(bus)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert bus.calls[-1] == ("remove",)
    assert outcomes == [None] * (2 if signal_first else 3) + [_StartStatus.FAILED]


def test_fails_closed_when_relevant_early_observations_exceed_buffer():
    bus = Connection()

    def start(reply, failure):
        for job_id in range(1, 21):
            bus.on_job(
                replace(
                    JOB,
                    job_id=job_id,
                    job_path=f"/org/freedesktop/systemd1/job/{job_id}",
                )
            )
        reply(JOB_PATH)
        bus.on_job(JOB)

    bus.start_behavior = start
    assert_rejected(lambda: operations(bus).start_unit(UNIT, "fail"))
    assert bus.calls[-1] == ("remove",)


@pytest.mark.parametrize("phase", ["subscribe", "start"])
def test_missing_reply_times_out_and_removes_receiver(phase):
    bus = Connection()
    setattr(bus, f"{phase}_behavior", lambda reply, failure: None)
    adapter = operations(bus, timeout=0.03)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert (("start", OWNER, UNIT, "fail") in bus.calls) == (phase == "start")
    assert bus.calls[-1] == ("remove",)


def test_malformed_subscription_ack_never_issues_start():
    bus = Connection()
    bus.subscribe_behavior = lambda reply, failure: reply(False)
    assert_rejected(lambda: operations(bus).start_unit(UNIT, "fail"))
    assert bus.calls == [("receiver", OWNER), ("subscribe", OWNER), ("remove",)]


@pytest.mark.parametrize(
    "kind", ["owner-loss", "disconnect", "remote-error", "local-error"]
)
def test_transport_failure_is_terminal_and_redacted(kind):
    bus = Connection()

    def fail(reply, failure):
        if kind in {"owner-loss", "disconnect"}:
            bus.receiver_failed()
        elif kind == "remote-error":
            failure()
        else:
            raise RuntimeError("sensitive transport details")
        reply(JOB_PATH)
        bus.on_job(JOB)

    bus.start_behavior = fail
    adapter = operations(bus)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert bus.calls.count(("start", OWNER, UNIT, "fail")) == 1
    assert bus.calls[-1] == ("remove",)


def test_signal_before_start_dispatch_does_not_supply_job_evidence():
    bus = Connection()

    def subscribe(reply, failure):
        bus.on_job(JOB)
        reply(None)

    bus.subscribe_behavior = subscribe
    bus.start_behavior = lambda reply, failure: reply(JOB_PATH)
    assert_rejected(lambda: operations(bus, timeout=0.03).start_unit(UNIT, "fail"))
    assert bus.calls[-1] == ("remove",)


def test_receiver_cleanup_failure_is_terminal_even_after_matching_done():
    bus = Connection()
    bus.cleanup_error = RuntimeError("sensitive cleanup details")
    adapter = operations(bus)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert not bus.receiving


def test_reentrant_and_repeated_operations_cannot_issue_second_request():
    bus = Connection()
    adapter = operations(bus)

    def start(reply, failure):
        assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
        assert_rejected(lambda: adapter.unit_is_active(UNIT))
        bus._start(reply, failure)

    bus.start_behavior = start
    assert adapter.start_unit(UNIT, "fail") is None
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert adapter.unit_is_active(UNIT) is True
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert bus.calls.count(("start", OWNER, UNIT, "fail")) == 1
    assert bus.calls.count(("active", OWNER, UNIT)) == 1


@pytest.mark.parametrize(
    "state", ["inactive", "activating", "reloading", "deactivating"]
)
def test_completed_job_does_not_imply_target_is_active(state):
    bus = Connection()
    bus.active_behavior = lambda reply, failure: reply(state)
    adapter = operations(bus)
    adapter.start_unit(UNIT, "fail")
    assert adapter.unit_is_active(UNIT) is False


@pytest.mark.parametrize("kind", ["timeout", "malformed", "transport"])
def test_active_state_failure_is_terminal(kind):
    bus = Connection()

    def fail(reply, failure):
        if kind == "malformed":
            reply(True)
        elif kind == "transport":
            failure()
            reply("active")

    bus.active_behavior = fail
    adapter = operations(bus, timeout=0.03)
    adapter.start_unit(UNIT, "fail")
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert_rejected(lambda: adapter.unit_is_active(UNIT))


@pytest.mark.parametrize(
    ("mcs_pair", "owner", "timeout"),
    [
        ("c01,c1023", OWNER, 1),
        ("c1023,c1", OWNER, 1),
        ("c1,c1024", OWNER, 1),
        ("other.service", OWNER, 1),
        (UNIT, OWNER, 1),
        (MCS, "org.freedesktop.systemd1", 1),
        (MCS, OWNER, 0),
        (MCS, OWNER, float("inf")),
        (MCS, OWNER, float("nan")),
        (MCS, OWNER, True),
    ],
)
def test_rejects_unbound_constructor_inputs(mcs_pair, owner, timeout):
    bus = Connection()
    assert_rejected(
        lambda: _SystemdJobOperations(bus, mcs_pair, owner, timeout=timeout)
    )
    assert not bus.calls


@pytest.mark.parametrize(
    ("unit", "mode"), [("other.service", "fail"), (UNIT, "replace")]
)
def test_wrong_start_request_is_consumed_without_transport_call(unit, mode):
    bus = Connection()
    adapter = operations(bus)
    assert_rejected(lambda: adapter.start_unit(unit, mode))
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert not bus.calls


def test_active_state_cannot_read_caller_selected_unit():
    bus = Connection()
    adapter = operations(bus)
    adapter.start_unit(UNIT, "fail")
    assert_rejected(lambda: adapter.unit_is_active("other.service"))
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert bus.calls[-1] == ("remove",)


def test_active_read_cannot_use_more_than_original_job_budget(monkeypatch):
    now = 100.0
    monkeypatch.setattr(dynamic_teamlead_systemd_job, "monotonic", lambda: now)
    bus = Connection()
    adapter = operations(bus, timeout=2.0)
    adapter.start_unit(UNIT, "fail")
    now = 102.0
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert bus.calls[-1] == ("remove",)


def test_expired_reply_and_signal_cannot_complete_job(monkeypatch):
    now = 100.0
    monkeypatch.setattr(dynamic_teamlead_systemd_job, "monotonic", lambda: now)
    bus = Connection()

    def start(reply, failure):
        nonlocal now
        now = 102.0
        reply(JOB_PATH)
        bus.on_job(JOB)

    bus.start_behavior = start
    adapter = operations(bus, timeout=2.0)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert bus.calls[-1] == ("remove",)


def test_callbacks_after_timeout_and_receiver_removal_cannot_reopen_operations():
    bus = Connection()

    def start(reply, failure):
        bus.confirm_start = reply

    bus.start_behavior = start
    adapter = operations(bus, timeout=0.03)
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert not bus.receiving
    bus.confirm_start(JOB_PATH)
    bus.on_job(JOB)
    bus.receiver_failed()
    assert_rejected(lambda: adapter.start_unit(UNIT, "fail"))
    assert_rejected(lambda: adapter.unit_is_active(UNIT))
    assert bus.calls.count(("start", OWNER, UNIT, "fail")) == 1
    assert bus.calls[-1] == ("remove",)
