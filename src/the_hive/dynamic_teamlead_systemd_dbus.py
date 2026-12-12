"""Private GLib transport for one Dynamic-Teamlead systemd job and state read."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from math import ceil, isfinite
from threading import TIMEOUT_MAX, Event, Lock, RLock
from time import monotonic
from typing import Literal

import dbus
from dbus.bus import BusConnection
from dbus.lowlevel import (
    HANDLER_RESULT_NOT_YET_HANDLED,
    MESSAGE_TYPE_METHOD_RETURN,
    MESSAGE_TYPE_SIGNAL,
    Message,
    MethodCallMessage,
    PendingCall,
)
from gi.repository import GLib

from the_hive.dynamic_teamlead_pending_start import PendingStart
from the_hive.dynamic_teamlead_systemd_job import (
    _Failure,
    _JobObserver,
    _JobRemoved,
    _MANAGER_INTERFACE,
    _MANAGER_PATH,
    _Reply,
    _StartReply,
    _StartStatus,
    _UNIQUE_BUS_NAME,
)
from the_hive.dynamic_teamlead_systemd_runner import _unit_for_mcs


_DAEMON = "org.freedesktop.DBus"
_DAEMON_PATH = "/org/freedesktop/DBus"
_SYSTEMD = "org.freedesktop.systemd1"
_PROPERTIES = "org.freedesktop.DBus.Properties"
_OWNER_MATCH = (
    "type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',"
    "interface='org.freedesktop.DBus',member='NameOwnerChanged',"
    "arg0='org.freedesktop.systemd1'"
)
_INVALID = "dynamic_teamlead_systemd_dbus_invalid"


class _DBusSystemdJobConnection:
    """Owns an exclusive, already-open DBusGMainLoop BusConnection.

    Composition authenticates the unique Manager owner and keeps one
    dispatcher running the default GLib context. The orchestrator uses a
    separate thread. Composition can await close_and_wait off the dispatcher
    before shutting down the loop.
    """

    def __init__(
        self,
        bus: BusConnection,
        owner: str,
        mcs_pair: str,
        *,
        pending_start: PendingStart | None = None,
    ) -> None:
        if (
            type(owner) is not str
            or len(owner) > 255
            or not _UNIQUE_BUS_NAME.fullmatch(owner)
        ):
            raise ValueError(_INVALID)
        self._unit = _unit_for_mcs(mcs_pair)
        if pending_start is not None and (
            type(pending_start) is not PendingStart
            or pending_start.unit_name != self._unit
        ):
            raise ValueError(_INVALID)
        self._pending_start = pending_start
        self._owner = owner
        self._job_match = (
            f"type='signal',sender='{owner}',path='{_MANAGER_PATH}',"
            f"interface='{_MANAGER_INTERFACE}',member='JobRemoved'"
        )
        self._bus = bus
        self._bus.set_exit_on_disconnect(False)
        self._lock = RLock()
        self._phase = "new"
        self._deadline = 0.0
        self._ready = Event()
        self._close_requested = Event()
        self._cleanup_done = Event()
        self._cleanup_ok = False
        self._pending_cleanup_lock = Lock()
        self._pending_cleanup_done = Event()
        self._pending_cleanup_done.set()
        self._pending_cleanup_ok = True
        self._failure: _Failure | None = None
        self._on_job: _JobObserver | None = None
        self._filter_installed = False
        self._filter = self._signal
        self._job_match_installed = False
        self._timer: int | None = None
        self._pending: tuple[object, PendingCall] | None = None

    def _enqueue(self, action: Callable[[], None]) -> None:
        def dispatch() -> bool:
            with self._lock:
                try:
                    action()
                except Exception:
                    self._finish()
            return GLib.SOURCE_REMOVE

        GLib.idle_add(dispatch)

    @contextmanager
    def job_receiver(
        self,
        owner: str,
        deadline: float,
        on_job: _JobObserver,
        on_failure: _Failure,
    ) -> Iterator[None]:
        if GLib.MainContext.default().is_owner():
            raise ValueError(_INVALID)
        with self._lock:
            if (
                self._phase != "new"
                or owner != self._owner
                or not isfinite(deadline)
                or monotonic() >= deadline
            ):
                raise ValueError(_INVALID)
            self._phase = "setup"
            self._deadline = deadline
            self._on_job = on_job
            self._failure = on_failure
        self._enqueue(self._setup)
        try:
            self._ready.wait(min(max(0, deadline - monotonic()), TIMEOUT_MAX))
            with self._lock:
                if not self._usable("receiver"):
                    raise ValueError(_INVALID)
            yield
        finally:
            with self._lock:
                self._on_job = None
                if self._phase == "replied" and monotonic() < deadline:
                    self._phase = "between"
                    self._failure = None
                    self._enqueue(self._remove_job_match)
                else:
                    self.close()

    def subscribe(
        self, owner: str, deadline: float, on_reply: _Reply, on_failure: _Failure
    ) -> None:
        def subscribed(_reply: Message) -> None:
            self._phase = "subscribed"
            on_reply(None)

        self._submit(
            owner,
            deadline,
            "receiver",
            on_failure,
            lambda: self._manager_call("Subscribe", "", (), "", subscribed),
        )

    def start_unit(
        self,
        owner: str,
        unit: str,
        mode: Literal["fail"],
        deadline: float,
        on_reply: _StartReply,
        on_failure: _Failure,
    ) -> None:
        def started(reply: Message) -> None:
            (path,) = reply.get_args_list()
            self._phase = "replied"
            outcome = on_reply(str(path))
            if outcome is _StartStatus.FAILED and self._pending_start is not None:
                self._finish()

        def start() -> None:
            if unit != self._unit or mode != "fail":
                self._finish()
                return
            self._phase = "started"
            self._manager_call("StartUnit", "ss", (self._unit, "fail"), "o", started)

        self._submit(owner, deadline, "subscribed", on_failure, start)

    def read_active_state(
        self,
        owner: str,
        unit: str,
        deadline: float,
        on_reply: _Reply,
        on_failure: _Failure,
    ) -> None:
        def state(value: str) -> None:
            self._finish(lambda: on_reply(value), keep_pending=value == "active")

        def get_properties(reply: Message) -> None:
            (object_path,) = reply.get_args_list()
            path = str(object_path)
            if not path.startswith("/org/freedesktop/systemd1/unit/"):
                self._finish()
                return

            def identified(identity: str) -> None:
                if identity != self._unit:
                    self._finish()
                    return
                self._unit_property(path, "ActiveState", state)

            self._unit_property(path, "Id", identified)

        def read() -> None:
            if unit != self._unit:
                self._finish()
                return
            self._remove_job_match()
            self._phase = "active"
            self._manager_call("GetUnit", "s", (self._unit,), "o", get_properties)

        self._submit(owner, deadline, "between", on_failure, read)

    def _unit_property(
        self, path: str, name: str, on_value: Callable[[str], None]
    ) -> None:
        def decode(reply: Message) -> None:
            (value,) = reply.get_args_list()
            if type(value) is not dbus.String or value.variant_level != 1:
                self._finish()
                return
            on_value(str(value))

        self._send_message(
            self._owner,
            path,
            _PROPERTIES,
            "Get",
            "ss",
            (_SYSTEMD + ".Unit", name),
            "v",
            decode,
        )

    def close(self) -> None:
        """Invalidate dispatch immediately and arrange cleanup on the dispatcher."""
        self._close_requested.set()
        self._invalidate_pending_start()
        if self._lock.acquire(blocking=False):
            try:
                self._finish()
            finally:
                self._lock.release()
        else:
            self._enqueue(self._finish)

    def close_and_wait(self, deadline: float) -> bool:
        """Invalidate the adapter and report cleanup by an absolute deadline.

        A false result means cleanup failed or its completion is unconfirmed.
        Closing releases reply delivery, never a request already sent.
        """
        if GLib.MainContext.default().is_owner() or not isfinite(deadline):
            raise ValueError(_INVALID)
        self.close()
        for done in (self._cleanup_done, self._pending_cleanup_done):
            if not done.wait(min(max(0, deadline - monotonic()), TIMEOUT_MAX)):
                return False
        return self._cleanup_ok and self._pending_cleanup_ok

    def _usable(self, phase: str) -> bool:
        return (
            self._phase == phase
            and not self._close_requested.is_set()
            and monotonic() < self._deadline
        )

    def _submit(
        self,
        owner: str,
        deadline: float,
        phase: str,
        failure: _Failure,
        action: Callable[[], None],
    ) -> None:
        def run() -> None:
            if (
                owner != self._owner
                or deadline != self._deadline
                or not self._usable(phase)
            ):
                self._invalidate_pending_start()
                failure()
                return
            self._failure = failure
            action()

        self._enqueue(run)

    def _setup(self) -> None:
        if not self._usable("setup"):
            self._finish()
            return
        self._bus.add_message_filter(self._filter)
        self._filter_installed = True
        self._arm_timer()
        self._daemon_call("AddMatch", _OWNER_MATCH, "", self._check_owner)

    def _check_owner(self, _reply: Message) -> None:
        self._daemon_call("GetNameOwner", _SYSTEMD, "s", self._watch_job)

    def _watch_job(self, reply: Message) -> None:
        if reply.get_args_list() != [self._owner]:
            self._finish()
            return

        def installed(_reply: Message) -> None:
            self._job_match_installed = True
            self._phase = "receiver"
            self._ready.set()

        self._daemon_call("AddMatch", self._job_match, "", installed)

    def _remove_job_match(self) -> None:
        if self._job_match_installed and self._usable("between"):
            # This acknowledgement must not occupy the one application call
            # slot. Closing the exclusive connection also removes all rules.
            message = MethodCallMessage(_DAEMON, _DAEMON_PATH, _DAEMON, "RemoveMatch")
            message.set_no_reply(True)
            message.append(self._job_match, signature="s")
            self._bus.send_message(message)
            self._job_match_installed = False

    def _arm_timer(self) -> None:
        remaining = self._deadline - monotonic()
        milliseconds = max(1, ceil(min(remaining, 2_147_483) * 1000))
        self._timer = GLib.timeout_add(milliseconds, self._expire)

    def _expire(self) -> bool:
        with self._lock:
            self._timer = None
            if monotonic() >= self._deadline:
                self._finish()
            elif self._phase != "closed":
                self._arm_timer()
        return GLib.SOURCE_REMOVE

    def _manager_call(
        self,
        member: str,
        signature: str,
        args: tuple[str, ...],
        reply_signature: str,
        reply: Callable[[Message], None],
    ) -> None:
        self._send_message(
            self._owner,
            _MANAGER_PATH,
            _MANAGER_INTERFACE,
            member,
            signature,
            args,
            reply_signature,
            reply,
        )

    def _daemon_call(
        self,
        member: str,
        arg: str,
        reply_signature: str,
        reply: Callable[[Message], None],
    ) -> None:
        self._send_message(
            _DAEMON,
            _DAEMON_PATH,
            _DAEMON,
            member,
            "s",
            (arg,),
            reply_signature,
            reply,
        )

    def _send_message(
        self,
        destination: str,
        path: str,
        interface: str,
        member: str,
        signature: str,
        args: tuple[str, ...],
        reply_signature: str,
        reply: Callable[[Message], None],
    ) -> None:
        if self._pending is not None:
            self._finish()
            return
        message = MethodCallMessage(destination, path, interface, member)
        message.append(*args, signature=signature)
        token = object()

        def delivered(response: Message) -> None:
            with self._lock:
                if self._pending is None or self._pending[0] is not token:
                    return
                self._pending = None
                if (
                    self._phase == "closed"
                    or self._close_requested.is_set()
                    or monotonic() >= self._deadline
                    or response.get_type() != MESSAGE_TYPE_METHOD_RETURN
                    or response.get_sender() != destination
                    or response.get_signature() != reply_signature
                ):
                    self._finish()
                    return
                try:
                    reply(response)
                except Exception:
                    self._finish()

        # Keep the guard and send in the same critical section. A PendingCall
        # can cancel reply delivery only. The bus may already have the request.
        remaining = self._deadline - monotonic()
        if (
            self._phase == "closed"
            or self._close_requested.is_set()
            or remaining <= 0
            or not self._bus.get_is_connected()
        ):
            self._finish()
            return

        def send() -> PendingCall:
            return self._bus.send_message_with_reply(
                message,
                delivered,
                timeout_s=min(remaining, 2_147_483),
                require_main_loop=True,
            )

        pending_start = self._pending_start if member == "StartUnit" else None
        if pending_start is None:
            self._pending = (token, send())
            return

        def handoff() -> bool:
            pending = send()
            if type(pending) is not PendingCall:
                return False
            self._pending = (token, pending)
            serial = message.get_serial()
            return type(serial) is int and serial > 0 and self._usable("started")

        def ready() -> bool:
            return self._usable("started") and self._bus.get_is_connected()

        try:
            pending_start._dispatch_start(self._unit, ready=ready, handoff=handoff)
        except BaseException:
            self._finish()
            raise

    def _signal(self, _bus: BusConnection, message: Message) -> int:
        if message.get_type() != MESSAGE_TYPE_SIGNAL:
            return HANDLER_RESULT_NOT_YET_HANDLED
        with self._lock:
            try:
                self._receive_signal(message)
            except Exception:
                self._finish()
        return HANDLER_RESULT_NOT_YET_HANDLED

    def _receive_signal(self, message: Message) -> None:
        if self._phase == "closed" or self._close_requested.is_set():
            return
        sender = message.get_sender()
        interface = message.get_interface()
        path = message.get_path()
        member = message.get_member()
        signature = message.get_signature()
        if (sender, interface, path, member, signature) == (
            _DAEMON,
            _DAEMON,
            _DAEMON_PATH,
            "NameOwnerChanged",
            "sss",
        ):
            name, old, new = message.get_args_list()
            if name == _SYSTEMD and old == self._owner and new != self._owner:
                self._finish()
            return
        if (sender, interface, path, member, signature) == (
            None,
            _DAEMON + ".Local",
            _DAEMON_PATH + "/Local",
            "Disconnected",
            "",
        ):
            self._finish()
            return
        if (
            self._phase in {"started", "replied"}
            and self._on_job is not None
            and monotonic() < self._deadline
            and (sender, interface, path, member, signature)
            == (self._owner, _MANAGER_INTERFACE, _MANAGER_PATH, "JobRemoved", "uoss")
        ):
            job_id, job_path, unit, result = message.get_args_list()
            outcome = self._on_job(
                _JobRemoved(
                    str(sender),
                    str(interface),
                    str(path),
                    int(job_id),
                    str(job_path),
                    str(unit),
                    str(result),
                )
            )
            if outcome is _StartStatus.FAILED and self._pending_start is not None:
                self._finish()

    def _invalidate_pending_start(self) -> None:
        pending = self._pending_start
        if pending is None:
            return
        with self._pending_cleanup_lock:
            attempt = pending._invalidate_transport()
            if attempt is None:
                return
            # Register this cleanup before another closer can observe revocation.
            self._pending_cleanup_done.clear()

        def close_home() -> bool:
            cleaned = False
            try:
                pending._finish_attempt(attempt)
                cleaned = True
            except Exception:
                pass
            finally:
                self._pending_cleanup_ok = cleaned
                self._pending_cleanup_done.set()
            return GLib.SOURCE_REMOVE

        # Authorization has already been revoked under the record lock.
        GLib.idle_add(close_home)

    def _finish(
        self,
        completed: Callable[[], None] | None = None,
        *,
        keep_pending: bool = False,
    ) -> None:
        if self._phase == "closed":
            return
        if not keep_pending:
            self._invalidate_pending_start()
        self._phase = "closed"
        self._ready.set()
        failure = self._failure
        self._failure = None
        self._on_job = None

        def cleanup() -> bool:
            self._cleanup_ok = self._release_resources()
            successful = (
                self._cleanup_ok
                and self._pending_cleanup_done.is_set()
                and self._pending_cleanup_ok
                and completed is not None
                and not self._close_requested.is_set()
                and monotonic() < self._deadline
            )
            if not successful:
                self._invalidate_pending_start()
            self._cleanup_done.set()
            try:
                if successful and completed is not None:
                    completed()
                elif failure is not None:
                    failure()
            except Exception:
                pass
            return GLib.SOURCE_REMOVE

        # libdbus can still be dispatching. Teardown runs in the next idle
        # callback and never holds the lock used to authorize sends.
        GLib.idle_add(cleanup)

    def _release_resources(self) -> bool:
        cleaned = True

        def release(action: Callable[[], object]) -> None:
            nonlocal cleaned
            try:
                action()
            except Exception:
                cleaned = False

        if self._pending is not None:
            _, pending = self._pending
            self._pending = None
            release(pending.cancel)
        if self._timer is not None:
            timer = self._timer
            self._timer = None
            release(lambda: GLib.source_remove(timer))
        if self._filter_installed:
            self._filter_installed = False
            release(lambda: self._bus.remove_message_filter(self._filter))
        # The connection owns both match rules and the subscription.
        release(self._bus.close)
        return cleaned
