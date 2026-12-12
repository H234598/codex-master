"""Private wire integration. No real PID1 authority, SELinux policy or unit starts."""

from array import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
from queue import Empty, Queue
import select
import socket
from threading import Event, Thread
from time import monotonic_ns
from types import SimpleNamespace

import dbus
from dbus.lowlevel import HANDLER_RESULT_HANDLED, MESSAGE_TYPE_METHOD_CALL
from dbus.mainloop import NULL_MAIN_LOOP
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
import pytest

from the_hive import fleet_home_broker_seqpacket as seqpacket
from the_hive import fleet_root_system_bus as system_bus
from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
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
            if (
                message.get_type() == MESSAGE_TYPE_METHOD_CALL
                and message.get_sender() == self.job_sender
                and message.get_member() == "StartUnit"
            ):
                self.started_us = monotonic_ns() // 1000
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
        self.fail_close = False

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
        if self.fail_close:
            raise OSError("observer teardown could not be confirmed")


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


class _PreparedStartSource:
    def __init__(self, selection, parent):
        self.selection = selection
        self.parent = parent
        self.binding_reads = 0
        self.parent_closes = []
        self.after_preparation = lambda selection: selection

    def read_current_binding(self, *, deadline_ns):
        assert monotonic_ns() < deadline_ns
        self.binding_reads += 1
        if self.binding_reads > 1:
            return self.after_preparation(self.selection)
        return self.selection

    @contextmanager
    def lease_home_parent(self, *, deadline_ns):
        assert monotonic_ns() < deadline_ns
        fd = os.open(self.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        observed = _fd_stat(fd)
        try:
            yield fd, DirectoryIdentity(observed.dev, observed.ino, observed.mode)
        finally:
            os.close(fd)
            self.parent_closes.append(fd)


def _assert_no_agent_start_reply(client):
    readable = select.poll()
    readable.register(client, select.POLLIN)
    assert readable.poll(3_000)
    try:
        data, ancillary, *_ = client.recvmsg(
            4096, socket.CMSG_SPACE(4), socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC
        )
    except ConnectionResetError:
        return
    for level, kind, payload in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            rights = array("i")
            rights.frombytes(payload)
            for fd in rights:
                os.close(fd)
    assert data == b"" and ancillary == [], "a revoked claim received a packet or FD"


@pytest.mark.parametrize(
    "outcome",
    [
        "early-claim",
        "close-fresh",
        "registry-loss-subscribe",
        "registry-loss-peer",
        "registry-loss-after-send-commit",
        "cancel-before-start",
        "close-before-packet",
        "name-loss",
        "binding-drift",
        "failed-job",
        "teardown",
    ],
)
def test_private_root_owner_runs_one_prepared_attempt(
    attempt_authority, tmp_path, monkeypatch, outcome
):
    manager = attempt_authority
    observer_connection = _ObserverConnection(manager)
    observer_connection.fail_close = outcome == "teardown"
    observer_process = _ObserverProcess()
    socket_process = _SocketProcess(manager.pidfd_key)
    host = reconciled_host()
    runner_units = RootHostParticipantBinding(
        RootHostParticipant.RUNNER_UNITS, GENERATION
    )
    observer = system_bus._Pid1StartObserver(
        observer_connection, manager.owner, host, runner_units, process=observer_process
    )
    agent_end, broker_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    root = tmp_path / "authority"
    root.mkdir(mode=0o700)
    parent = tmp_path / "prepared"
    parent.mkdir(mode=0o700)
    home_path = parent / f"the-hive-agent-{MCS}"
    home_path.mkdir(mode=0o700)
    original_home = _observed_stat(home_path.stat())
    home = DirectoryIdentity(original_home.dev, original_home.ino, original_home.mode)
    expected_root_files = {root.stat().st_ino}
    file_specs = []
    for path in (PID1_FRAGMENT, *PID1_DROP_INS):
        target = root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = b"# fixture installer source\n"
        target.write_bytes(payload)
        target.chmod(0o644)
        expected_root_files.add(target.stat().st_ino)
        file_specs.append(
            system_bus._Pid1UnitFileSpec(
                path,
                0o644,
                sha256(payload).hexdigest(),
                "host" if path == PID1_DROP_INS[0] else "release",
            )
        )
    role = next(entry for entry in SPEC.payloads if entry.role == "systemd_units")
    profile = system_bus._Pid1UnitFileProfile(
        UNIT, role.sha256, file_specs[0], tuple(file_specs[1:])
    )
    native_fstat = os.fstat

    def unit_fixture_ownership(fd):
        observed = native_fstat(fd)
        if observed.st_ino not in expected_root_files:
            return observed
        return SimpleNamespace(
            **{
                name: getattr(observed, name)
                for name in (
                    "st_dev",
                    "st_ino",
                    "st_mode",
                    "st_nlink",
                    "st_size",
                    "st_mtime_ns",
                    "st_ctime_ns",
                )
            },
            st_uid=0,
            st_gid=0,
        )

    monkeypatch.setattr(system_bus.os, "fstat", unit_fixture_ownership)

    def lose_registry():
        host.mark_participant_lost(
            RootHostParticipantBinding(RootHostParticipant.FLEET_REGISTRY, GENERATION)
        )

    def observe_peer_label(_options):
        if outcome == "registry-loss-peer":
            lose_registry()
        return f"system_u:system_r:the_hive_agent_t:s0:{MCS}".encode() + b"\0"

    monkeypatch.setattr(
        seqpacket._ConnectedSeqpacketSocketOptions,
        "peer_security_context",
        observe_peer_label,
    )
    entered_send = Event()
    release_send = Event()
    if outcome == "registry-loss-after-send-commit":
        native_scm = seqpacket._ConnectedAgentStartSender.send_agent_start

        def hold_committed_sender(sender, payload, home_fd, *, deadline_ns):
            entered_send.set()
            assert release_send.wait(3)
            return native_scm(sender, payload, home_fd, deadline_ns=deadline_ns)

        monkeypatch.setattr(
            seqpacket._ConnectedAgentStartSender,
            "send_agent_start",
            hold_committed_sender,
        )
    snapshot = registry_snapshot()
    (principal,) = snapshot.runtime_principals
    identity = BrokerIdentity(
        principal.principal_id, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4
    )
    selection = PendingStartBinding(
        SPEC,
        snapshot.generation,
        principal.principal_id,
        identity,
        home,
        "e" * 64,
        65534,
        65534,
        _EXECUTABLE,
    )
    source = _PreparedStartSource(selection, parent)
    binding_read = Event()
    release_binding = Event()
    if outcome == "name-loss":

        def hold_binding(current_binding):
            binding_read.set()
            assert release_binding.wait(3)
            return current_binding

        source.after_preparation = hold_binding
    elif outcome == "binding-drift":
        source.after_preparation = lambda current: replace(
            current, preparation_ref="f" * 64
        )
    opened_home = set()
    closed_home = []

    def project_home_stat(fd):
        actual = _observed_stat(native_fstat(fd))
        if (actual.dev, actual.ino) == (home.dev, home.ino):
            opened_home.add(fd)
            return FdStat(actual.dev, actual.ino, actual.mode, 65534, 65534)
        return FdStat(actual.dev, actual.ino, actual.mode, 0, 0)

    def close_home(fd):
        closed_home.append(fd)
        os.close(fd)

    pending_operations = SimpleNamespace(
        monotonic_ns=monotonic_ns, fstat=project_home_stat, close=close_home
    )
    deadline_ns = monotonic_ns() + 8_000_000_000
    activity = host.begin_principal_or_agent()
    job_handoffs = []
    job_closes = []
    native_close = manager.client.close
    native_send = manager.client.send_message_with_reply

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

    def agent_client():
        expected = AgentStartExpectation(
            SPEC, UNIT, MCS, INVOCATION.hex(), *_CGROUP, _EXECUTABLE, home
        )
        operations = SeqpacketAgentStartClientOperations(
            agent_end, deadline_ns=deadline_ns
        )
        with receive_attested_agent_start(_CLAIM, expected, operations) as received:
            copy_fd = received.fd
            assert not os.get_inheritable(copy_fd)
            assert _observed_stat(native_fstat(copy_fd)) == original_home
            assert received.envelope.request_id == _CLAIM.request_id
        with pytest.raises(OSError):
            native_fstat(copy_fd)

    with agent_end, ThreadPoolExecutor(max_workers=3) as pool:
        root_fd = os.open(root, os.O_DIRECTORY | os.O_CLOEXEC)
        attempt = None
        root_result = None
        try:
            with system_bus._RootAgentStartResources(
                observer, manager.client, broker_end
            ) as resources:
                pin = pool.submit(
                    observer.qualify_unit_release_pin,
                    root_fd,
                    SPEC,
                    profile,
                    MCS,
                    deadline_ns=deadline_ns,
                ).result(timeout=3)
                attempt = system_bus._RootAgentStartAttempt(
                    source,
                    activity,
                    resources,
                    pin,
                    SimpleNamespace(selinux_enforcing=lambda: True),
                    socket_process,
                    pending_operations,
                    deadline_ns=deadline_ns,
                )
                if outcome == "close-fresh":
                    begin_worker = Event()

                    def delayed_run():
                        assert begin_worker.wait(3)
                        return attempt.run()

                    worker = pool.submit(delayed_run)
                    assert attempt.run()[1] == "unavailable"
                    attempt.close()
                    begin_worker.set()
                    assert worker.result(timeout=3)[1] == "unavailable"
                    assert manager.observer.get_is_connected()
                    assert manager.client.get_is_connected()
                    assert broker_end.fileno() >= 0
                    assert observer_connection.closes == 0 and not job_closes
                else:
                    root_result = pool.submit(attempt.run)
                    subscribe = manager.expect(MANAGER_PATH, MANAGER, "Subscribe", "")
                    assert manager.reference_held

                    if outcome in {
                        "cancel-before-start",
                        "name-loss",
                        "binding-drift",
                        "close-before-packet",
                        "registry-loss-subscribe",
                        "registry-loss-peer",
                    }:
                        if outcome != "close-before-packet":
                            packet = encode_chpb_message(_CLAIM)
                            assert agent_end.send(packet) == len(packet)
                        if outcome == "cancel-before-start":
                            attempt.close()
                        if outcome == "registry-loss-subscribe":
                            lose_registry()
                        manager.reply(subscribe)
                        if outcome not in {
                            "cancel-before-start",
                            "registry-loss-subscribe",
                        }:
                            request = manager.expect(
                                MANAGER_PATH, MANAGER, "StartUnit", "ss", UNIT, "fail"
                            )
                            assert request.get_serial() > 0
                        if outcome == "close-before-packet":
                            attempt.close()
                        if outcome == "name-loss":
                            assert binding_read.wait(3)
                            host.mark_participant_lost(
                                RootHostParticipantBinding(
                                    RootHostParticipant.SYSTEM_BUS_ADMISSION, GENERATION
                                )
                            )
                            attempt.close()
                            release_binding.set()
                        if outcome == "registry-loss-peer":
                            _assert_no_agent_start_reply(agent_end)
                        assert root_result.result(timeout=3) == (
                            2,
                            "unavailable",
                            "dynamic_teamlead_runtime_unavailable",
                        )
                        assert len(job_handoffs) == (
                            0
                            if outcome
                            in {"cancel-before-start", "registry-loss-subscribe"}
                            else 1
                        )
                        if outcome not in {"binding-drift", "registry-loss-peer"}:
                            assert not socket_process.socket_pidfds
                        with pytest.raises(Empty):
                            manager.calls.get_nowait()
                        if outcome != "registry-loss-peer":
                            _assert_no_agent_start_reply(agent_end)
                    else:
                        agent = pool.submit(agent_client)
                        readable = select.poll()
                        readable.register(broker_end, select.POLLIN)
                        assert readable.poll(3_000) == [
                            (broker_end.fileno(), select.POLLIN)
                        ]
                        assert not job_handoffs
                        manager.reply(subscribe)
                        request = manager.expect(
                            MANAGER_PATH, MANAGER, "StartUnit", "ss", UNIT, "fail"
                        )
                        committed_loss = outcome == "registry-loss-after-send-commit"
                        if committed_loss:
                            assert entered_send.wait(3)
                            pool.submit(lose_registry).result(timeout=2)
                            attempt.close()
                            release_send.set()
                        agent.result(timeout=3)
                        assert job_handoffs == [request.get_serial()]
                        assert manager.observe_methods.count("GetUnitByPIDFD") == 2
                        assert len(socket_process.socket_pidfds) == 1
                        assert not any(
                            call[0] == "pidfd_open" for call in socket_process.calls
                        )
                        assert broker_end.fileno() == -1
                        assert agent_end.recv(1, socket.MSG_DONTWAIT) == b""
                        if not committed_loss:
                            assert not root_result.done() and manager.reference_held
                            manager.reply(request, "o", JOB_PATH)
                            manager.removed(job_id=71, result="failed")
                            manager.removed(
                                result="failed" if outcome == "failed-job" else "done"
                            )
                            if outcome != "failed-job":
                                reply_active_state(manager, "active")
                        expected = (
                            (2, "started", "none")
                            if outcome == "early-claim"
                            else (
                                2,
                                "unavailable",
                                "dynamic_teamlead_runtime_unavailable",
                            )
                        )
                        assert root_result.result(timeout=3) == expected
                        with pytest.raises(Empty):
                            manager.calls.get_nowait()

                    assert pool.submit(attempt.run).result(timeout=3) == (
                        2,
                        "unavailable",
                        "dynamic_teamlead_runtime_unavailable",
                    )
            if outcome == "close-fresh":
                assert observer_connection.closes == 1
                assert not manager.observer.get_is_connected()
                assert job_closes == [manager.job_sender]
                assert not manager.client.get_is_connected()
                assert broker_end.fileno() == -1
                assert not source.binding_reads and not opened_home and not job_handoffs
                return
        finally:
            try:
                if attempt is not None:
                    attempt.close()
                release_binding.set()
                release_send.set()
                if root_result is not None:
                    root_result.result(timeout=8)
            finally:
                os.close(root_fd)
                host.end_principal_or_agent(activity)

    assert len(source.parent_closes) == 1
    assert len(closed_home) == 1 and set(closed_home) == opened_home
    early_cancel = outcome in {
        "cancel-before-start",
        "close-before-packet",
        "registry-loss-subscribe",
    }
    assert source.binding_reads == (1 if early_cancel else 2)
    assert observer_process.open_fds == set()
    assert (
        manager.observe_methods.count("RefUnit")
        == manager.observe_methods.count("UnrefUnit")
        == 1
    )
    assert observer_connection.closes == 1 and not manager.observer.get_is_connected()
    assert not manager.client.get_is_connected()
    assert job_closes == [manager.job_sender]
