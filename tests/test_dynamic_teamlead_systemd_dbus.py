from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from queue import Empty, Queue
from secrets import token_hex
import subprocess
from threading import Event, Thread
from time import monotonic, monotonic_ns

import dbus
from dbus.lowlevel import (
    HANDLER_RESULT_HANDLED,
    HANDLER_RESULT_NOT_YET_HANDLED,
    MESSAGE_TYPE_METHOD_CALL,
    MethodCallMessage,
    MethodReturnMessage,
    SignalMessage,
)
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
import pytest

from the_hive.dynamic_teamlead_pending_start import PendingStartError
from the_hive.dynamic_teamlead_systemd_job import _SystemdJobOperations

from test_dynamic_teamlead_pending_start import (
    CLAIM,
    assert_closed_once,
    claim,
    prepare,
)
from test_dynamic_teamlead_pending_start import case as case, io as io


MANAGER = "org.freedesktop.systemd1.Manager"
SYSTEMD = "org.freedesktop.systemd1"
PROPERTIES = "org.freedesktop.DBus.Properties"
MANAGER_PATH = "/org/freedesktop/systemd1"
JOB_PATH = "/org/freedesktop/systemd1/job/23"
UNIT_PATH = "/org/freedesktop/systemd1/unit/fixed"
MCS = "c1,c1023"
UNIT = r"the-hive-agent@c1\x2cc1023.service"


class PrivateManager:
    def __init__(self, path):
        mainloop = DBusGMainLoop()
        self.manager = dbus.bus.BusConnection(path, mainloop=mainloop)
        self.client = dbus.bus.BusConnection(path, mainloop=mainloop)
        self.foreign = dbus.bus.BusConnection(path, mainloop=mainloop)
        self.owner = str(self.manager.get_unique_name())
        assert (
            self.manager.request_name(SYSTEMD)
            == dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER
        )
        self.calls = Queue()
        self.manager.add_message_filter(self._record)

    def _record(self, _connection, message):
        if message.get_type() == MESSAGE_TYPE_METHOD_CALL:
            self.calls.put(message)
            return HANDLER_RESULT_HANDLED
        return HANDLER_RESULT_NOT_YET_HANDLED

    def expect(self, path, interface, member, signature, *arguments):
        message = self.calls.get(timeout=2)
        assert message.get_sender() == self.client.get_unique_name()
        assert message.get_destination() == self.owner
        assert (message.get_path(), message.get_interface(), message.get_member()) == (
            path,
            interface,
            member,
        )
        assert message.get_signature() == signature
        assert message.get_args_list() == list(arguments)
        return message

    def reply(self, request, signature="", *arguments):
        message = MethodReturnMessage(request)
        message.append(*arguments, signature=signature)
        self.manager.send_message(message)

    def removed(self, *, foreign=False, signature="uoss", job_id=23, result="done"):
        signal = SignalMessage(MANAGER_PATH, MANAGER, "JobRemoved")
        if foreign:
            # Directed signals reach the client even without a match.
            signal.set_destination(self.client.get_unique_name())
        job_path = f"{MANAGER_PATH}/job/{job_id}"
        signal.append(job_id, job_path, UNIT, result, signature=signature)
        (self.foreign if foreign else self.manager).send_message(signal)

    def close(self):
        for bus in (self.client, self.manager, self.foreign):
            bus.close()


@pytest.fixture
def private_manager():
    with subprocess.Popen(
        [
            "dbus-daemon",
            "--session",
            f"--address=unix:abstract=hive-job-test-{token_hex(16)}",
            "--nofork",
            "--print-address=1",
        ],
        stdout=subprocess.PIPE,
        text=True,
    ) as daemon:
        try:
            assert daemon.stdout is not None
            address = daemon.stdout.readline().strip()
            assert address.startswith("unix:")
            manager = PrivateManager(address)
            manager.daemon = daemon
            loop = GLib.MainLoop()
            ready = Event()
            GLib.idle_add(ready.set)
            dispatcher = Thread(target=loop.run, daemon=True)
            dispatcher.start()
            try:
                assert ready.wait(2)
                yield manager
            finally:
                manager.close()
                loop.quit()
                dispatcher.join(2)
                assert not dispatcher.is_alive()
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)


def connection(manager, **kwargs):
    from the_hive.dynamic_teamlead_systemd_dbus import _DBusSystemdJobConnection

    return _DBusSystemdJobConnection(manager.client, manager.owner, MCS, **kwargs)


def start_request(manager, worker, operations):
    start = worker.submit(operations.start_unit, UNIT, "fail")
    subscribed = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
    with pytest.raises(Empty):
        manager.calls.get(timeout=0.05)
    manager.reply(subscribed)
    request = manager.expect(MANAGER_PATH, MANAGER, "StartUnit", "ss", UNIT, "fail")
    return start, request


def finish_job(manager, worker, operations):
    start, request = start_request(manager, worker, operations)
    manager.removed()
    manager.reply(request, "o", JOB_PATH)
    assert start.result(timeout=2) is None


def test_private_manager_waits_for_subscription_and_accepts_job_before_reply(
    private_manager,
):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    with ThreadPoolExecutor() as worker:
        finish_job(manager, worker, operations)
        active = worker.submit(operations.unit_is_active, UNIT)
        request = manager.expect(MANAGER_PATH, MANAGER, "GetUnit", "s", UNIT)
        manager.reply(request, "o", UNIT_PATH)
        request = manager.expect(
            UNIT_PATH, PROPERTIES, "Get", "ss", SYSTEMD + ".Unit", "Id"
        )
        manager.reply(request, "v", dbus.String(UNIT, variant_level=1))
        request = manager.expect(
            UNIT_PATH, PROPERTIES, "Get", "ss", SYSTEMD + ".Unit", "ActiveState"
        )
        manager.reply(request, "v", dbus.String("active", variant_level=1))
        assert active.result(timeout=2) is True
    assert not manager.client.get_is_connected()


@pytest.mark.parametrize("foreign,signature", [(True, "uoss"), (False, "xoss")])
def test_private_manager_rejects_non_authoritative_completion(
    private_manager, foreign, signature
):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=0.5)
    with ThreadPoolExecutor() as worker:
        start, request = start_request(manager, worker, operations)
        manager.removed(foreign=foreign, signature=signature)
        manager.reply(request, "o", JOB_PATH)
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            start.result(timeout=2)


@pytest.mark.parametrize(
    "signature,value",
    [
        ("s", "active"),
        ("v", dbus.ObjectPath("/active", variant_level=1)),
    ],
)
def test_private_manager_rejects_wrong_active_state_wire_type(
    private_manager, signature, value
):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    with ThreadPoolExecutor() as worker:
        finish_job(manager, worker, operations)
        active = worker.submit(operations.unit_is_active, UNIT)
        request = manager.expect(MANAGER_PATH, MANAGER, "GetUnit", "s", UNIT)
        manager.reply(request, "o", UNIT_PATH)
        request = manager.expect(
            UNIT_PATH, PROPERTIES, "Get", "ss", SYSTEMD + ".Unit", "Id"
        )
        manager.reply(request, "v", dbus.String(UNIT, variant_level=1))
        request = manager.expect(
            UNIT_PATH, PROPERTIES, "Get", "ss", SYSTEMD + ".Unit", "ActiveState"
        )
        manager.reply(request, signature, value)
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            active.result(timeout=2)
    assert not manager.client.get_is_connected()


def test_owner_loss_after_job_cleanup_prevents_active_state_lookup(private_manager):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    with ThreadPoolExecutor() as worker:
        finish_job(manager, worker, operations)
        assert (
            manager.manager.release_name(SYSTEMD)
            == dbus.bus.RELEASE_NAME_REPLY_RELEASED
        )
        lost = Event()

        def wait_until_disconnected():
            if manager.client.get_is_connected():
                return GLib.SOURCE_CONTINUE
            lost.set()
            return GLib.SOURCE_REMOVE

        source = GLib.timeout_add(10, wait_until_disconnected)
        if not lost.wait(2):
            GLib.source_remove(source)
            pytest.fail("the adapter did not latch well-known owner loss")
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            operations.unit_is_active(UNIT)
    assert manager.calls.empty()


@pytest.mark.parametrize("reason", ["deadline", "receiver_removed"])
def test_discarded_queued_start_never_reaches_manager(private_manager, reason):
    manager = private_manager
    adapter = connection(manager)
    deadline = monotonic() + (0.5 if reason == "deadline" else 3)
    subscribed = Event()
    failed = Event()
    held_dispatcher = Event()
    release = Event()

    def hold_dispatcher():
        held_dispatcher.set()
        release.wait(2)

    with ThreadPoolExecutor() as worker:

        def queue_start():
            with adapter.job_receiver(
                manager.owner, deadline, lambda _job: None, failed.set
            ):
                adapter.subscribe(
                    manager.owner, deadline, lambda _reply: subscribed.set(), failed.set
                )
                assert subscribed.wait(2)
                GLib.idle_add(hold_dispatcher)
                assert held_dispatcher.wait(2)
                adapter.start_unit(
                    manager.owner,
                    UNIT,
                    "fail",
                    deadline,
                    lambda _reply: None,
                    failed.set,
                )
                if reason == "deadline":
                    Event().wait(max(0, deadline - monotonic()))
            # Scope exit has invalidated the call while the dispatcher is still held.

        result = worker.submit(queue_start)
        try:
            request = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
            manager.reply(request)
            result.result(timeout=2)
        finally:
            release.set()
        assert failed.wait(2)
        with pytest.raises(Empty):
            manager.calls.get(timeout=0.05)
    adapter.close()


def test_malformed_subscribe_reply_prevents_start_and_closes_connection(
    private_manager,
):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    with ThreadPoolExecutor() as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        request = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        manager.reply(request, "s", "ignored")
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            start.result(timeout=2)
    assert not manager.client.get_is_connected()
    assert manager.calls.empty()


def test_disconnect_rejects_pending_subscribe_before_deadline(private_manager):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    with ThreadPoolExecutor() as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        manager.daemon.terminate()
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            start.result(timeout=2)
    assert not manager.client.get_is_connected()
    assert manager.calls.empty()


def test_job_receiver_never_waits_on_glib_dispatcher(private_manager):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    rejected = Queue()

    def attempt_start():
        try:
            operations.start_unit(UNIT, "fail")
        except Exception as error:
            rejected.put(error)

    GLib.idle_add(attempt_start)
    assert isinstance(rejected.get(timeout=2), ValueError)
    assert manager.calls.empty()
    adapter.close()


def test_authenticated_manager_cannot_substitute_another_active_unit(private_manager):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    other_path = "/org/freedesktop/systemd1/unit/other_2eservice"
    with ThreadPoolExecutor() as worker:
        finish_job(manager, worker, operations)
        active = worker.submit(operations.unit_is_active, UNIT)
        request = manager.expect(MANAGER_PATH, MANAGER, "GetUnit", "s", UNIT)
        manager.reply(request, "o", other_path)
        # This other Unit exists and is active, but its canonical Id differs.
        request = manager.calls.get(timeout=2)
        assert request.get_path() == other_path
        assert request.get_interface() == PROPERTIES
        assert request.get_member() == "Get"
        assert request.get_signature() == "ss"
        interface, property_name = request.get_args_list()
        assert interface == SYSTEMD + ".Unit"
        properties = {"Id": "other.service", "ActiveState": "active"}
        manager.reply(
            request, "v", dbus.String(properties[property_name], variant_level=1)
        )
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            active.result(timeout=2)
    assert property_name == "Id"
    assert manager.calls.empty()


def test_close_barrier_has_deadline_and_tears_down_pending_reply(private_manager):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    held = Event()
    release = Event()

    def hold_dispatcher():
        held.set()
        release.wait(2)

    with ThreadPoolExecutor() as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        request = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        GLib.idle_add(hold_dispatcher)
        try:
            assert held.wait(2)
            assert adapter.close_and_wait(monotonic() + 0.05) is False
            assert manager.client.get_is_connected()
            manager.reply(request)
        finally:
            release.set()
        assert adapter.close_and_wait(monotonic() + 2) is True
        assert not manager.client.get_is_connected()
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            start.result(timeout=2)
    assert manager.calls.empty()


def test_cleanup_failure_still_detaches_filter_and_closes_bus(
    private_manager, monkeypatch
):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    remove_source = GLib.source_remove
    remove_filter = manager.client.remove_message_filter
    detached = Event()

    def remove_source_then_report_error(source):
        assert remove_source(source)
        raise RuntimeError("timer cleanup error")

    def record_filter_removal(handler):
        remove_filter(handler)
        detached.set()

    monkeypatch.setattr(GLib, "source_remove", remove_source_then_report_error)
    monkeypatch.setattr(manager.client, "remove_message_filter", record_filter_removal)
    with ThreadPoolExecutor() as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        assert adapter.close_and_wait(monotonic() + 2) is False
        assert detached.is_set()
        assert not manager.client.get_is_connected()
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            start.result(timeout=2)
    assert manager.calls.empty()


def test_close_barrier_respects_deadline_during_cleanup(private_manager, monkeypatch):
    manager = private_manager
    adapter = connection(manager)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    remove_filter = manager.client.remove_message_filter
    cleaning = Event()
    release = Event()

    def hold_cleanup(handler):
        cleaning.set()
        release.wait(2)
        remove_filter(handler)

    monkeypatch.setattr(manager.client, "remove_message_filter", hold_cleanup)
    with ThreadPoolExecutor(max_workers=2) as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        adapter.close()
        try:
            assert cleaning.wait(2)
            deadline = monotonic() + 0.05
            waiting = worker.submit(adapter.close_and_wait, deadline)
            assert waiting.result(timeout=0.5) is False
        finally:
            release.set()
        assert adapter.close_and_wait(monotonic() + 2) is True
        with pytest.raises(ValueError, match="dynamic_teamlead_systemd_job_invalid"):
            start.result(timeout=2)


@pytest.fixture
def bound_pending(case, io):
    io[0].monotonic_ns = monotonic_ns
    binding, pre, *_ = case
    binding = replace(binding, identity=replace(binding.identity, mcs_pair=MCS))
    pre = replace(pre, unit_name=UNIT, observed_at_ns=monotonic_ns())
    record = prepare(
        case, io, binding=binding, pre=pre, deadline=monotonic_ns() + 5_000_000_000
    )
    try:
        yield record, binding
    finally:
        record.abort()


def test_listener_gets_handoff_timestamp_before_start_reply_or_job(
    private_manager, bound_pending, case, monkeypatch
):
    manager = private_manager
    record, binding = bound_pending
    adapter = connection(manager, pending_start=record)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    native_send = manager.client.send_message_with_reply
    clock_after = []
    serials = []
    native_called = Event()
    release_handoff = Event()

    def send(message, *args, **kwargs):
        if message.get_member() != "StartUnit":
            return native_send(message, *args, **kwargs)
        clock_after.append(monotonic_ns())
        result = native_send(message, *args, **kwargs)
        serials.append(message.get_serial())
        native_called.set()
        assert release_handoff.wait(2)
        return result

    monkeypatch.setattr(manager.client, "send_message_with_reply", send)
    with ThreadPoolExecutor() as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        subscribe = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        before = monotonic_ns()
        manager.reply(subscribe)
        try:
            assert native_called.wait(2)
            with pytest.raises(PendingStartError, match="submission_timeout"):
                worker.submit(
                    record.wait_for_submission, deadline_ns=monotonic_ns() + 20_000_000
                ).result(timeout=1)
            waiter = worker.submit(
                record.wait_for_submission,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
        finally:
            release_handoff.set()
        request = manager.expect(MANAGER_PATH, MANAGER, "StartUnit", "ss", UNIT, "fail")
        submitted_at = waiter.result(timeout=2)
        assert before <= submitted_at <= clock_after[0]
        assert serials == [request.get_serial()]
        assert serials[0] > 0
        assert not start.done()
        post = replace(case[2], unit_name=UNIT, started_at_ns=monotonic_ns())
        peer = replace(
            case[3],
            unit_name=UNIT,
            mcs_pair=MCS,
            selinux_context=f"system_u:system_r:the_hive_agent_t:s0:{MCS}",
        )
        envelope = worker.submit(
            claim, record, case, binding=binding, post=post, peer=peer
        ).result(timeout=2)
        assert envelope.request_id == CLAIM.request_id
        assert not start.done()
        manager.reply(request, "o", JOB_PATH)
        manager.removed()
        assert start.result(timeout=2) is None


def test_pending_cancellation_before_handoff_prevents_start(
    private_manager, bound_pending
):
    manager = private_manager
    record, _ = bound_pending
    adapter = connection(manager, pending_start=record)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=2)
    with ThreadPoolExecutor() as worker:
        start = worker.submit(operations.start_unit, UNIT, "fail")
        subscribe = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
        record.abort()
        manager.reply(subscribe)
        with pytest.raises(ValueError):
            start.result(timeout=2)
        with pytest.raises(Empty):
            manager.calls.get(timeout=0.05)


def test_wrong_mcs_pending_is_rejected_before_connection_side_effects(
    private_manager, case, io
):
    record = prepare(case, io)
    try:
        with pytest.raises(ValueError):
            connection(private_manager, pending_start=record)
        assert private_manager.client.get_is_connected()
    finally:
        record.abort()


@pytest.mark.parametrize(
    "outcome", ["wrong_pending_call", "wrong_serial", "job_timeout"]
)
def test_private_start_latch_does_not_make_an_uncertain_attempt_retryable(
    private_manager, bound_pending, io, monkeypatch, outcome
):
    from the_hive import dynamic_teamlead_systemd_dbus as transport

    manager = private_manager
    record, _ = bound_pending
    adapter = connection(manager, pending_start=record)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=1)
    native_send = manager.client.send_message_with_reply
    attempts = []

    class WrongSerial(transport.MethodCallMessage):
        def get_serial(self):
            return 0

    def send(message, *args, **kwargs):
        pending = native_send(message, *args, **kwargs)
        if message.get_member() != "StartUnit":
            return pending
        attempts.append(MethodCallMessage.get_serial(message))
        if outcome == "wrong_pending_call":
            return None
        return pending

    monkeypatch.setattr(manager.client, "send_message_with_reply", send)
    if outcome == "wrong_serial":
        monkeypatch.setattr(transport, "MethodCallMessage", WrongSerial)
    with ThreadPoolExecutor() as worker:
        start, _ = start_request(manager, worker, operations)
        if outcome == "job_timeout":
            assert (
                record.wait_for_submission(deadline_ns=monotonic_ns() + 500_000_000) > 0
            )
        with pytest.raises(ValueError):
            start.result(timeout=2)
        assert adapter.close_and_wait(monotonic() + 2)
        with pytest.raises(PendingStartError, match="submission_unavailable"):
            record.wait_for_submission(deadline_ns=monotonic_ns() + 500_000_000)
        with pytest.raises(ValueError):
            operations.start_unit(UNIT, "fail")
        with pytest.raises(Empty):
            manager.calls.get(timeout=0.05)
    assert len(attempts) == 1
    assert_closed_once(io)


def reply_active_state(manager, value):
    get_unit = manager.expect(MANAGER_PATH, MANAGER, "GetUnit", "s", UNIT)
    manager.reply(get_unit, "o", UNIT_PATH)
    get_id = manager.expect(UNIT_PATH, PROPERTIES, "Get", "ss", SYSTEMD + ".Unit", "Id")
    manager.reply(get_id, "v", dbus.String(UNIT, variant_level=1))
    get_state = manager.expect(
        UNIT_PATH, PROPERTIES, "Get", "ss", SYSTEMD + ".Unit", "ActiveState"
    )
    manager.reply(get_state, "v", dbus.String(value, variant_level=1))


@pytest.mark.parametrize(
    "failure", ["close", "inactive", "failed_job", "early_failed_job"]
)
def test_pending_claim_is_denied_before_delayed_transport_cleanup(
    private_manager, bound_pending, case, monkeypatch, failure
):
    manager = private_manager
    record, binding = bound_pending
    adapter = connection(manager, pending_start=record)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    native_remove = manager.client.remove_message_filter
    cleaning = Event()
    release_cleanup = Event()

    def hold_cleanup(message_filter):
        cleaning.set()
        try:
            assert release_cleanup.wait(2)
        finally:
            native_remove(message_filter)

    monkeypatch.setattr(manager.client, "remove_message_filter", hold_cleanup)
    with ThreadPoolExecutor() as worker:
        start, request = start_request(manager, worker, operations)
        assert record.wait_for_submission(deadline_ns=monotonic_ns() + 500_000_000)
        try:
            if failure == "early_failed_job":
                manager.removed(result="failed")
                manager.reply(request, "o", JOB_PATH)
            elif failure == "failed_job":
                manager.reply(request, "o", JOB_PATH)
                manager.removed(result="failed")
            elif failure == "close":
                adapter.close()
            else:
                manager.reply(request, "o", JOB_PATH)
                manager.removed()
                assert start.result(timeout=2) is None
                active = worker.submit(operations.unit_is_active, UNIT)
                reply_active_state(manager, "inactive")

            assert cleaning.wait(1), "known failure did not start teardown"
            post = replace(case[2], unit_name=UNIT, started_at_ns=monotonic_ns())
            peer = replace(
                case[3],
                unit_name=UNIT,
                mcs_pair=MCS,
                selinux_context=f"system_u:system_r:the_hive_agent_t:s0:{MCS}",
            )
            with pytest.raises(PendingStartError, match="claim_phase"):
                claim(record, case, binding=binding, post=post, peer=peer)
        finally:
            release_cleanup.set()
        if failure == "inactive":
            assert active.result(timeout=2) is False
        else:
            with pytest.raises(ValueError):
                start.result(timeout=2)


def test_exact_active_completion_retains_submission_after_unrelated_job_failure(
    private_manager, bound_pending
):
    manager = private_manager
    record, _ = bound_pending
    adapter = connection(manager, pending_start=record)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    with ThreadPoolExecutor() as worker:
        start, request = start_request(manager, worker, operations)
        manager.removed(job_id=71, result="failed")
        manager.reply(request, "o", JOB_PATH)
        manager.removed(job_id=72, result="failed")
        manager.removed()
        assert start.result(timeout=2) is None
        active = worker.submit(operations.unit_is_active, UNIT)
        reply_active_state(manager, "active")
        assert active.result(timeout=2) is True
        assert record.wait_for_submission(deadline_ns=monotonic_ns() + 500_000_000)


class HomeCloseInterrupted(BaseException):
    pass


@pytest.mark.parametrize("close_error", [None, OSError, HomeCloseInterrupted])
def test_close_after_active_reply_waits_for_its_home_release(
    private_manager, bound_pending, io, monkeypatch, close_error
):
    manager = private_manager
    record, _ = bound_pending
    adapter = connection(manager, pending_start=record)
    operations = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=4)
    home_ops, _ = io
    native_remove = manager.client.remove_message_filter
    native_close = home_ops.close
    bus_cleaning, release_bus = Event(), Event()
    home_cleaning, release_home = Event(), Event()

    def hold_bus_cleanup(message_filter):
        bus_cleaning.set()
        try:
            assert release_bus.wait(2)
        finally:
            native_remove(message_filter)

    def hold_home_cleanup(fd):
        home_cleaning.set()
        try:
            assert release_home.wait(2)
        finally:
            native_close(fd)
        if close_error is not None:
            raise close_error("Home close failed")

    monkeypatch.setattr(manager.client, "remove_message_filter", hold_bus_cleanup)
    monkeypatch.setattr(home_ops, "close", hold_home_cleanup)
    with ThreadPoolExecutor() as worker:
        start, request = start_request(manager, worker, operations)
        manager.reply(request, "o", JOB_PATH)
        manager.removed()
        assert start.result(timeout=2) is None
        active = worker.submit(operations.unit_is_active, UNIT)
        reply_active_state(manager, "active")
        try:
            assert bus_cleaning.wait(2)
            adapter.close()
            release_bus.set()
            assert home_cleaning.wait(2)
            assert adapter.close_and_wait(monotonic() + 0.05) is False
        finally:
            release_bus.set()
            release_home.set()

        assert adapter.close_and_wait(monotonic() + 2) is (close_error is None)
        assert adapter.close_and_wait(monotonic() + 2) is (close_error is None)
        with pytest.raises(ValueError):
            active.result(timeout=2)
    assert_closed_once(io)
