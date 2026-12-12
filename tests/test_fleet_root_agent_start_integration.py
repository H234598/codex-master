"""Private wire integration. No real PID1 authority, SELinux policy or unit starts."""

from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
from queue import Empty, Queue
import select
import socket
from threading import Event, Thread
from time import monotonic, monotonic_ns
from types import SimpleNamespace

import dbus
from dbus.lowlevel import HANDLER_RESULT_HANDLED, MESSAGE_TYPE_METHOD_CALL
from dbus.mainloop import NULL_MAIN_LOOP
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
import pytest

from the_hive import fleet_home_broker_seqpacket as seqpacket
from the_hive import fleet_root_system_bus as system_bus
from the_hive.dynamic_teamlead_pending_start import (
    PendingStart,
    PendingStartBinding,
    PendingStartError,
)
from the_hive.dynamic_teamlead_systemd_dbus import _DBusSystemdJobConnection
from the_hive.dynamic_teamlead_systemd_job import _SystemdJobOperations
from the_hive.fleet_home_broker_client import (
    AgentStartExpectation,
    receive_attested_agent_start,
)
from the_hive.fleet_home_broker_client_seqpacket import (
    SeqpacketAgentStartClientOperations,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_linux import FdStat, PidfdIdentity
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    AgentStartExecutablePin,
    ChpbMessageKind,
    DirectoryIdentity,
    encode_chpb_message,
)
from the_hive.fleet_root_runtime_host import (
    RootHostParticipant,
    RootHostParticipantBinding,
)

from test_dynamic_teamlead_coordinator import snapshot as registry_snapshot
from test_dynamic_teamlead_systemd_dbus import (
    JOB_PATH,
    MANAGER,
    MANAGER_PATH,
    MCS,
    PROPERTIES,
    SYSTEMD,
    UNIT,
    UNIT_PATH,
    PrivateManager,
    reply_active_state,
)
from test_fleet_control_release_v2 import SPEC
from test_fleet_home_broker_linux import FakeOperations
from test_fleet_root_system_bus import (
    GENERATION,
    INVOCATION,
    PID1_DROP_INS,
    PID1_FRAGMENT,
    Pid1ProcessOperations,
    Pid1RawReply,
    reconciled_host,
)
from test_fleet_root_system_bus import private_bus as private_bus


_UNIT_INTERFACE = SYSTEMD + ".Unit"
_SERVICE_INTERFACE = SYSTEMD + ".Service"
_GROUP = f"/system.slice/{UNIT}"
_CGROUP = (9, 10)
_PID = os.getpid()
_UID = os.getuid()
_GID = os.getgid()
_START_TICKS = system_bus._parse_stat(Path("/proc/self/stat").read_bytes())
_CLAIM = AgentStartClaim("CHPB/2", ChpbMessageKind.AGENT_START_CLAIM, "d" * 32)
_EXECUTABLE = AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "b" * 64)


def _pidfd_key(fd):
    observed = os.fstat(fd)
    return observed.st_dev, observed.st_ino


class _PrivateStartManager(PrivateManager):
    def __init__(self, path, pidfd_key):
        mainloop = DBusGMainLoop()
        self.manager = dbus.bus.BusConnection(path, mainloop=mainloop)
        self.client = dbus.bus.BusConnection(path, mainloop=mainloop)
        self.observer = dbus.bus.BusConnection(path, mainloop=NULL_MAIN_LOOP)
        self.owner = str(self.manager.get_unique_name())
        self.job_sender = str(self.client.get_unique_name())
        self.observer_sender = str(self.observer.get_unique_name())
        assert len({self.owner, self.job_sender, self.observer_sender}) == 3
        assert (
            self.manager.request_name(SYSTEMD)
            == dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER
        )
        self.calls = Queue()
        self.observe_errors = []
        self.observe_methods = []
        self.reference_held = False
        self.started_us = None
        self.pidfd_key = pidfd_key
        self.manager.add_message_filter(self._record)

    def _record(self, connection, message):
        if (
            message.get_type() != MESSAGE_TYPE_METHOD_CALL
            or message.get_sender() != self.observer_sender
        ):
            return super()._record(connection, message)
        try:
            self._answer_observer(message)
        except Exception as exc:
            self.observe_errors.append(exc)
        return HANDLER_RESULT_HANDLED

    def _answer_observer(self, request):
        assert request.get_destination() == self.owner
        method = request.get_member()
        arguments = request.get_args_list(byte_arrays=True)
        signature = request.get_signature()
        self.observe_methods.append(method)
        if method == "Get":
            assert self.reference_held
            assert (request.get_path(), request.get_interface(), signature) == (
                UNIT_PATH,
                PROPERTIES,
                "ss",
            )
            started = self.started_us is not None
            value = {
                (_UNIT_INTERFACE, "Id"): dbus.String(UNIT, variant_level=1),
                (_UNIT_INTERFACE, "LoadState"): dbus.String("loaded", variant_level=1),
                (_UNIT_INTERFACE, "ActiveState"): dbus.String(
                    "active" if started else "inactive", variant_level=1
                ),
                (_UNIT_INTERFACE, "InvocationID"): dbus.ByteArray(
                    INVOCATION if started else b"", variant_level=1
                ),
                (_UNIT_INTERFACE, "FragmentPath"): dbus.String(
                    PID1_FRAGMENT, variant_level=1
                ),
                (_UNIT_INTERFACE, "DropInPaths"): dbus.Array(
                    PID1_DROP_INS, signature="s", variant_level=1
                ),
                (_UNIT_INTERFACE, "NeedDaemonReload"): dbus.Boolean(
                    False, variant_level=1
                ),
                (_SERVICE_INTERFACE, "MainPID"): dbus.UInt32(_PID, variant_level=1),
                (_SERVICE_INTERFACE, "ControlGroup"): dbus.String(
                    _GROUP, variant_level=1
                ),
                (_SERVICE_INTERFACE, "ExecMainStartTimestampMonotonic"): dbus.UInt64(
                    self.started_us or 0, variant_level=1
                ),
            }[tuple(arguments)]
            self.reply(request, "v", value)
            return
        assert (request.get_path(), request.get_interface()) == (MANAGER_PATH, MANAGER)
        if method == "GetUnitByPIDFD":
            assert self.reference_held and self.started_us is not None
            assert signature == "h"
            (received,) = arguments
            fd = received.take()
            try:
                assert _pidfd_key(fd) == self.pidfd_key
            finally:
                os.close(fd)
            self.reply(request, "osay", UNIT_PATH, UNIT, dbus.ByteArray(INVOCATION))
            return
        assert signature == "s" and arguments == [UNIT]
        if method == "RefUnit":
            assert not self.reference_held
            self.reference_held = True
            self.reply(request)
        elif method == "UnrefUnit":
            assert self.reference_held
            self.reference_held = False
            self.reply(request)
        else:
            assert method == "GetUnit" and self.reference_held
            self.reply(request, "o", UNIT_PATH)

    def close(self):
        for bus in (self.observer, self.client, self.manager):
            if bus.get_is_connected():
                bus.close()


class _ObserverConnection:
    """Only the fake PID1 credentials are supplied out of band in this fixture."""

    def __init__(self, manager):
        self.bus = manager.observer
        self.owner = manager.owner
        self.names = []
        self.credentials_checks = 0
        self.closes = 0

    def send_message_with_reply_and_block(self, request, timeout):
        if request.get_member() == "GetConnectionCredentials":
            assert request.get_destination() == "org.freedesktop.DBus"
            assert request.get_signature() == "s"
            assert request.get_args_list() == [self.owner]
            self.credentials_checks += 1
            fake_credentials = dbus.Dictionary(
                {"ProcessID": dbus.UInt32(1), "UnixUserID": dbus.UInt32(0)},
                signature="sv",
            )
            return Pid1RawReply("org.freedesktop.DBus", "a{sv}", (fake_credentials,))
        reply = self.bus.send_message_with_reply_and_block(request, timeout)
        if request.get_member() == "GetNameOwner":
            assert request.get_args_list() == [SYSTEMD]
            self.names.append(tuple(map(str, reply.get_args_list())))
        return reply

    def close(self):
        self.closes += 1
        self.bus.close()


class _ObserverProcess(Pid1ProcessOperations):
    def __init__(self):
        super().__init__()
        self._next_fd = 10_000
        self.process_fields = [(_START_TICKS, _UID, _GID, _GROUP)] * 2
        self.stats = [_CGROUP, _CGROUP]

    @contextmanager
    def lease_pidfd(self, pid):
        assert pid == _PID
        self.pids.append(pid)
        fd = os.pidfd_open(pid)
        self.open_fds.add(fd)
        try:
            yield fd
        finally:
            os.close(fd)
            self.open_fds.remove(fd)


class _SocketProcess(FakeOperations):
    def __init__(self, pidfd_key):
        super().__init__(
            cgroup_stat=FdStat(*_CGROUP, 0o40755, _UID, _GID),
            proc_control_group=_GROUP,
            pid1_unit_name=UNIT,
            pid1_control_group=_GROUP,
            pid1_unit_generation=GENERATION,
            pid1_invocation_id=INVOCATION.hex(),
            peer_mcs_pair=MCS,
            pid_identity=PidfdIdentity(_PID, _START_TICKS),
            proc_fd_value=20_000,
            cgroup_fd_value=20_001,
        )
        self.pidfd_key = pidfd_key
        self.socket_pidfds = set()

    def pidfd_reuse_check(self, pidfd, pid, proc_fd, cgroup_fd, identity):
        assert pid == _PID and _pidfd_key(pidfd) == self.pidfd_key
        assert not os.get_inheritable(pidfd)
        self.socket_pidfds.add(pidfd)
        return super().pidfd_reuse_check(pidfd, pid, proc_fd, cgroup_fd, identity)


@pytest.fixture
def attempt_authority(private_bus):
    if not _UID or not _GID:
        pytest.skip(
            "native SO_PEERCRED integration requires an unprivileged user/group"
        )
    pidfd = os.pidfd_open(_PID)
    try:
        private_manager = _PrivateStartManager(private_bus.address, _pidfd_key(pidfd))
        loop = GLib.MainLoop()
        ready = Event()
        GLib.idle_add(ready.set)
        dispatcher = Thread(target=loop.run, daemon=True)
        dispatcher.start()
        try:
            assert ready.wait(2)
            yield private_manager
        finally:
            private_manager.close()
            loop.quit()
            dispatcher.join(2)
            assert not dispatcher.is_alive()
            assert not private_manager.observe_errors
    finally:
        os.close(pidfd)


def _fd_stat(fd):
    return _observed_stat(os.fstat(fd))


def _observed_stat(observed):
    return FdStat(
        observed.st_dev,
        observed.st_ino,
        observed.st_mode,
        observed.st_uid,
        observed.st_gid,
    )


@pytest.mark.parametrize(
    "cancel", [False, True], ids=["early-claim", "cancel-before-start"]
)
def test_private_ref_dispatch_and_agent_start_share_one_prepared_attempt(
    attempt_authority, tmp_path, monkeypatch, cancel
):
    manager = attempt_authority
    observer_connection = _ObserverConnection(manager)
    observer_process = _ObserverProcess()
    socket_process = _SocketProcess(manager.pidfd_key)
    runner_units = RootHostParticipantBinding(
        RootHostParticipant.RUNNER_UNITS, GENERATION
    )
    observer = system_bus._Pid1StartObserver(
        observer_connection,
        manager.owner,
        reconciled_host(),
        runner_units,
        process=observer_process,
    )
    pin = system_bus._Pid1UnitReleasePin(SPEC, UNIT, PID1_FRAGMENT, PID1_DROP_INS)
    agent_end, broker_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)

    def fixture_label(socket_options):
        assert socket_options._connection is broker_end
        return f"system_u:system_r:the_hive_agent_t:s0:{MCS}".encode() + b"\0"

    monkeypatch.setattr(
        seqpacket._ConnectedSeqpacketSocketOptions,
        "peer_security_context",
        fixture_label,
    )
    tmp_path.chmod(0o700)
    original_home = _observed_stat(tmp_path.stat())
    home = DirectoryIdentity(original_home.dev, original_home.ino, original_home.mode)
    snapshot = registry_snapshot()
    (principal,) = snapshot.runtime_principals
    identity = BrokerIdentity(
        principal.principal_id, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4
    )
    binding = PendingStartBinding(
        SPEC,
        snapshot.generation,
        principal.principal_id,
        identity,
        home,
        "e" * 64,
        _UID,
        _GID,
        _EXECUTABLE,
    )
    deadline_ns = monotonic_ns() + 8_000_000_000
    opened_home = []
    closed_home = []

    def close_home(fd):
        closed_home.append(fd)
        os.close(fd)

    pending_operations = SimpleNamespace(
        monotonic_ns=monotonic_ns, fstat=_fd_stat, close=close_home
    )
    prepared = Future()
    exchanged = Future()
    simulated_start_ready = Event()
    release_reference = Event()
    listener_waiting = Event()
    job_handoffs = []
    job_closes = []
    native_send = manager.client.send_message_with_reply
    native_close = manager.client.close

    def audit_job_send(message, *args, **kwargs):
        result = native_send(message, *args, **kwargs)
        if message.get_member() == "StartUnit":
            job_handoffs.append(message.get_serial())
        return result

    def audit_job_close():
        job_closes.append(manager.job_sender)
        native_close()

    monkeypatch.setattr(manager.client, "send_message_with_reply", audit_job_send)
    monkeypatch.setattr(manager.client, "close", audit_job_close)

    def root_listener():
        try:
            with observer.lease_start_unit(
                MCS, pin, deadline_ns=deadline_ns
            ) as reference:
                assert reference.pre_start.prior_invocation_id is None
                assert reference.release is SPEC
                home_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                opened_home.append(home_fd)
                pending = PendingStart(
                    binding,
                    reference.pre_start,
                    home_fd,
                    deadline_ns=deadline_ns,
                    operations=pending_operations,
                )
                prepared.set_result(pending)
                try:
                    listener_waiting.set()
                    pending.wait_for_submission(deadline_ns=deadline_ns)
                    assert simulated_start_ready.wait(3)
                    post = reference.read_post_start()
                    assert post.main_process == PidfdIdentity(_PID, _START_TICKS)
                    envelope = seqpacket.serve_connected_agent_start_once(
                        broker_end,
                        SimpleNamespace(selinux_enforcing=lambda: True),
                        socket_process,
                        pending,
                        binding,
                        post,
                        deadline_ns=deadline_ns,
                    )
                    exchanged.set_result(envelope)
                    assert release_reference.wait(3)
                finally:
                    pending.abort()
        except BaseException as exc:
            if not prepared.done():
                prepared.set_exception(exc)
            if not exchanged.done():
                exchanged.set_exception(exc)
            raise
        finally:
            if broker_end.fileno() >= 0:
                broker_end.close()

    def agent_client():
        expected = AgentStartExpectation(
            SPEC, UNIT, MCS, INVOCATION.hex(), *_CGROUP, _EXECUTABLE, home
        )
        # The anonymous pair is exclusive to this fixture, including its broker end.
        operations = SeqpacketAgentStartClientOperations(
            agent_end, deadline_ns=deadline_ns
        )
        with receive_attested_agent_start(_CLAIM, expected, operations) as received:
            copy_fd = received.fd
            assert not os.get_inheritable(copy_fd)
            assert _fd_stat(copy_fd) == original_home
            assert received.envelope == exchanged.result(timeout=3)
        with pytest.raises(OSError):
            os.fstat(copy_fd)

    with agent_end, broker_end, ThreadPoolExecutor(max_workers=3) as pool:
        listener = pool.submit(root_listener)
        pending = None
        adapter = None
        try:
            pending = prepared.result(timeout=3)
            assert manager.reference_held and listener_waiting.wait(3)
            adapter = _DBusSystemdJobConnection(
                manager.client, manager.owner, MCS, pending_start=pending
            )
            job = _SystemdJobOperations(adapter, MCS, manager.owner, timeout=5)
            start = pool.submit(job.start_unit, UNIT, "fail")
            subscribe = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
            if cancel:
                claim_wire = encode_chpb_message(_CLAIM)
                assert agent_end.send(claim_wire) == len(claim_wire)
                pending.abort()
                manager.reply(subscribe)
                with pytest.raises(PendingStartError, match="submission_unavailable"):
                    listener.result(timeout=3)
                with pytest.raises(ValueError):
                    start.result(timeout=3)
                assert adapter.close_and_wait(monotonic() + 3)
                with pytest.raises(Empty):
                    manager.calls.get_nowait()
                assert not job_handoffs
                assert not observer_process.pids and not socket_process.socket_pidfds
                assert broker_end.fileno() == -1
                try:
                    data, ancillary, *_ = agent_end.recvmsg(
                        1,
                        socket.CMSG_SPACE(4),
                        socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
                    )
                except ConnectionResetError:
                    pass
                else:
                    assert data == b"" and ancillary == []
            else:
                agent = pool.submit(agent_client)
                readable = select.poll()
                readable.register(broker_end, select.POLLIN)
                assert readable.poll(3_000) == [(broker_end.fileno(), select.POLLIN)]
                assert not exchanged.done() and not job_handoffs
                manager.reply(subscribe)
                request = manager.expect(
                    MANAGER_PATH, MANAGER, "StartUnit", "ss", UNIT, "fail"
                )
                assert request.get_serial() > 0
                submitted = pending.wait_for_submission(deadline_ns=deadline_ns)
                assert job_handoffs == [request.get_serial()]
                manager.started_us = max(monotonic_ns() // 1000, submitted // 1000 + 1)
                simulated_start_ready.set()
                try:
                    agent.result(timeout=3)
                except Exception:
                    exchanged.result(timeout=3)
                    raise
                assert not start.done()
                assert manager.reference_held
                assert manager.observe_methods.count("GetUnitByPIDFD") == 2
                assert len(socket_process.socket_pidfds) == 1
                assert ("pidfd_open", _PID, 0) not in socket_process.calls
                assert broker_end.fileno() == -1
                assert agent_end.recv(1, socket.MSG_DONTWAIT) == b""
                manager.reply(request, "o", JOB_PATH)
                manager.removed(job_id=71, result="failed")
                manager.removed()
                assert start.result(timeout=3) is None
                active = pool.submit(job.unit_is_active, UNIT)
                reply_active_state(manager, "active")
                assert active.result(timeout=3) is True
                release_reference.set()
                listener.result(timeout=3)
        finally:
            simulated_start_ready.set()
            release_reference.set()
            if pending is not None:
                pending.abort()
            if adapter is not None and manager.client.get_is_connected():
                adapter.close()

    assert len(opened_home) == 1 and closed_home == opened_home
    assert observer_process.open_fds == set()
    assert (
        manager.observe_methods.count("RefUnit")
        == manager.observe_methods.count("UnrefUnit")
        == 1
    )
    assert not manager.reference_held
    assert observer_connection.closes == 1 and not manager.observer.get_is_connected()
    assert job_closes == [manager.job_sender] and not manager.client.get_is_connected()
    assert observer_connection.names == [(manager.owner,)] * (2 if cancel else 4)
    assert observer_connection.credentials_checks == len(observer_connection.names)
