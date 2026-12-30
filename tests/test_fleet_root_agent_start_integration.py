"""Private wire integration. No real PID1 authority, SELinux policy or unit starts."""

from array import array
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
import errno
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
from queue import Empty, Queue
import select
import socket
import stat
import subprocess
import sys
from threading import Event, Lock, Thread
from time import monotonic_ns
from types import SimpleNamespace

import dbus
from dbus.lowlevel import (
    HANDLER_RESULT_HANDLED,
    MESSAGE_TYPE_METHOD_CALL,
    MethodCallMessage,
)
from dbus.mainloop import NULL_MAIN_LOOP
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
import pytest

from the_hive import fleet_agent_stdio_v2 as root_stdio
from the_hive import fleet_home_broker_install_journal_v2 as activation_journal
from the_hive import fleet_home_broker_seqpacket as seqpacket
from the_hive import fleet_openai_canary_boot as boot_scope
from the_hive import fleet_root_system_bus as system_bus
from the_hive import fleet_v1_boot_owner as boot_owner
from the_hive import fleet_v1_boot_preparation as boot_preparation
from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
from the_hive.queen_start_authorization import (
    QueenStartAuthorization,
    encode_queen_start_authorization,
)
from the_hive.fleet_home_broker_client import (
    AgentStartExpectation,
    receive_attested_agent_start,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_linux import FdStat, PidfdIdentity
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    AgentStartCodexSelection,
    AgentStartExecutablePin,
    AgentStartGeminiSelection,
    ChpbMessageKind,
    DirectoryIdentity,
    encode_chpb_message,
)
from the_hive.fleet_root_runtime_host import (
    RootHostParticipant,
    RootHostParticipantBinding,
)
from the_hive.usage_snapshot import (
    AccountUsageEvidenceV2,
    CurrentQuotaV2,
    ModelInvocabilityProjectionV1,
    ModelInvocabilityV1,
    PoolAuthorityV2,
    UsageEvidenceV2,
)

from test_dynamic_teamlead_a3_registry import (
    _fleet_bytes,
    _root_store,
    _write_private_fixture,
)
from test_dynamic_teamlead_coordinator import (
    profile_binding,
    snapshot as registry_snapshot,
    teamlead_request,
)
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
from test_fleet_home_broker_client_seqpacket import _agent_transport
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
_GATEWAY_UNIT = "hive-private-gateway.service"
_GATEWAY_PATH = MANAGER_PATH + "/unit/hive_2dprivate_2dgateway_2eservice"
_GATEWAY_GROUP = f"/system.slice/{_GATEWAY_UNIT}"
_GATEWAY_LABEL = b"system_u:system_r:the_hive_control_t:s0"
_GATEWAY_GROUPS = tuple(sorted(set(os.getgroups()) | {_GID}))
_ACTIVATION_ID = "1" * 32
_CLAIM = AgentStartClaim("CHPB/2", ChpbMessageKind.AGENT_START_CLAIM, "d" * 32)
_EXECUTABLE = AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "b" * 64)
_FOREIGN_CLIENT = """
from array import array
import os
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
    peer.settimeout(3)
    peer.connect(chr(0) + sys.argv[1])
    peer.sendall(bytes.fromhex(sys.argv[2]))
    try:
        data, control, flags, _ = peer.recvmsg(4096, socket.CMSG_SPACE(16), socket.MSG_CMSG_CLOEXEC)
    except ConnectionResetError:
        data, control, flags = b"", [], 0
    for level, kind, payload in control:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            rights = array("i")
            rights.frombytes(payload)
            for fd in rights:
                os.close(fd)
    assert not data and not control and not flags & socket.MSG_CTRUNC
    print("no reply")
"""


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
        self.previous_invocation = b""
        self.pidfd_key = pidfd_key
        self.gateway_started_us = None
        self.gateway_methods = []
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
        if self.gateway_started_us is not None and (
            request.get_path() == _GATEWAY_PATH
            or (method == "GetUnit" and arguments == [_GATEWAY_UNIT])
            or (method == "GetUnitByPIDFD" and not self.reference_held)
        ):
            self._answer_gateway(request, method, signature, arguments)
            return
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
                (_UNIT_INTERFACE, "SubState"): dbus.String(
                    "running" if started else "dead", variant_level=1
                ),
                (_UNIT_INTERFACE, "Job"): dbus.Struct(
                    (dbus.UInt32(0), dbus.ObjectPath("/")), variant_level=1
                ),
                (_UNIT_INTERFACE, "InvocationID"): dbus.ByteArray(
                    INVOCATION if started else self.previous_invocation, variant_level=1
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
                (_SERVICE_INTERFACE, "MainPID"): dbus.UInt32(
                    _PID if started else 0, variant_level=1
                ),
                (_SERVICE_INTERFACE, "Result"): dbus.String(
                    "exit-code"
                    if self.previous_invocation and not started
                    else "success",
                    variant_level=1,
                ),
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

    def _answer_gateway(self, request, method, signature, arguments):
        self.gateway_methods.append(method)
        if method == "Get":
            assert request.get_interface() == PROPERTIES and signature == "ss"
            value = {
                (_UNIT_INTERFACE, "Id"): dbus.String(_GATEWAY_UNIT, variant_level=1),
                (_UNIT_INTERFACE, "InvocationID"): dbus.ByteArray(
                    INVOCATION, variant_level=1
                ),
                (_SERVICE_INTERFACE, "MainPID"): dbus.UInt32(_PID, variant_level=1),
                (_SERVICE_INTERFACE, "ControlGroup"): dbus.String(
                    _GATEWAY_GROUP, variant_level=1
                ),
                (_SERVICE_INTERFACE, "ExecMainStartTimestampMonotonic"): dbus.UInt64(
                    self.gateway_started_us, variant_level=1
                ),
            }[tuple(arguments)]
            self.reply(request, "v", value)
            return
        assert request.get_path() == MANAGER_PATH and request.get_interface() == MANAGER
        if method == "GetUnit":
            assert signature == "s" and arguments == [_GATEWAY_UNIT]
            self.reply(request, "o", _GATEWAY_PATH)
            return
        assert method == "GetUnitByPIDFD" and signature == "h"
        (received,) = arguments
        fd = received.take()
        try:
            assert _pidfd_key(fd) == self.pidfd_key
        finally:
            os.close(fd)
        self.reply(
            request, "osay", _GATEWAY_PATH, _GATEWAY_UNIT, dbus.ByteArray(INVOCATION)
        )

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
        self.closes = 0
        self.fail_close = False

    def send_message_with_reply_and_block(self, request, timeout):
        method = request.get_member()
        assert method != "GetConnectionCredentials"
        if request.get_destination() == "org.freedesktop.DBus":
            if method in {"GetConnectionUnixProcessID", "GetConnectionUnixUser"}:
                assert request.get_signature() == "s"
                if request.get_args_list() == [self.owner]:
                    value = dbus.UInt32(
                        1 if method == "GetConnectionUnixProcessID" else 0
                    )
                    return Pid1RawReply("org.freedesktop.DBus", "u", (value,))
            if method == "GetConnectionSELinuxSecurityContext":
                return Pid1RawReply(
                    "org.freedesktop.DBus", "ay", (dbus.ByteArray(_GATEWAY_LABEL),)
                )
        reply = self.bus.send_message_with_reply_and_block(request, timeout)
        if method == "GetNameOwner":
            if request.get_args_list() == [SYSTEMD]:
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

    def observe_gateway(self):
        self.process_fields[:0] = [(_START_TICKS, _UID, _GID, _GATEWAY_GROUP)] * 2
        self.stats[:0] = [_CGROUP, _CGROUP]
        self.alive[:0] = [True, True]

    def read_proc_label(self, fd):
        assert fd in self.open_fds
        return _GATEWAY_LABEL

    def read_proc_groups(self, fd):
        assert fd in self.open_fds
        return _GATEWAY_GROUPS

    def require_alive(self, pidfd):
        # The gateway reader uses a native pidfd leased by the qualifier.
        if pidfd in self.open_fds:
            return super().require_alive(pidfd)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        assert not poller.poll(0)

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

    @contextmanager
    def lease_current_selection(self, *, deadline_ns):
        assert monotonic_ns() < deadline_ns
        yield

    def verify_current_selection(self, *, deadline_ns):
        assert monotonic_ns() < deadline_ns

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


def _on_dispatch(callback, *args, **kwargs):
    future = Future()

    def run():
        try:
            assert GLib.MainContext.default().is_owner()
            future.set_result(callback(*args, **kwargs))
        except BaseException as exc:
            future.set_exception(exc)
        return GLib.SOURCE_REMOVE

    GLib.idle_add(run)
    return future.result(timeout=3)


def test_installed_boot_preparation_is_bound_to_the_independent_journal(monkeypatch):
    inputs = {field: None for field in system_bus._V1_BOOT_FIELDS}
    inputs.update(
        schema_version=1,
        participants={participant.value: 7 for participant in RootHostParticipant},
        deadline_ns=monotonic_ns() + 2_000_000_000,
        state_root_identity=[1, 21],
        state_lock_identity=[1, 22],
    )
    approved_sha = "b" * 64
    raw = boot_preparation.encode_v1_boot_preparation(approved_sha, inputs)
    expected_approved_sha, preparation_sha, read_inputs = boot_preparation._decode(raw)
    assert expected_approved_sha == approved_sha and read_inputs == inputs
    with pytest.raises(boot_preparation.V1BootPreparationError):
        boot_preparation._decode(raw + b"\n")
    assert preparation_sha != boot_preparation.v1_boot_inputs_sha256(
        {**inputs, "broker_group": 22}
    )
    participants = system_bus._installed_boot_participants(read_inputs)
    assert tuple(item.participant for item in participants) == tuple(
        RootHostParticipant
    )
    with pytest.raises(system_bus.RootSystemBusError):
        system_bus._installed_boot_participants(
            {**inputs, "participants": {"runner_units": 7}}
        )

    boot_id = "00000000-0000-0000-0000-000000000001"
    binding = activation_journal._V1ActivationBinding(
        "b" * 32,
        boot_id,
        SPEC,
        1,
        7,
        "c" * 64,
        teamlead_request(reasoning="low").agent_id,
        preparation_sha256="d" * 64,
    )

    class Journal:
        def __init__(self, path, *, owner):
            assert path == system_bus._V1_BOOT_STATE_ROOT
            assert owner.root_identity == (1, 21) and owner.lock_identity == (1, 22)

        def read_approved_binding(self, release, *, boot_id, expected_approved_sha256):
            assert (
                release is SPEC
                and boot_id == binding.boot_id
                and expected_approved_sha256 == approved_sha
            )
            return binding

    def reject_registry(*_args, **_kw):
        pytest.fail("the unmatched preparation reached the Registry")

    monkeypatch.setattr(activation_journal, "_V2InstallActivationJournal", Journal)
    monkeypatch.setattr(system_bus, "_control2_boot_id", lambda: boot_id)
    monkeypatch.setattr(system_bus, "RootFleetV2RegistryStore", reject_registry)
    service = SimpleNamespace(_release=SPEC, _host=system_bus.FleetRootRuntimeHost())
    with pytest.raises(
        system_bus.RootSystemBusError, match="control2_boot_activation_invalid"
    ):
        system_bus._run_installed_v1_activation(
            service,
            object(),
            approved_sha,
            preparation_sha,
            read_inputs,
            participants,
            Event(),
        )
    assert not service._host.snapshot().reconciled


def test_install_owner_does_not_prepare_boot_without_fresh_gpt1_quota(monkeypatch):
    from the_hive.usage_snapshot import UsageEvidenceV2

    monkeypatch.setattr(boot_owner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot_owner.os, "getegid", lambda: 0)

    def reject_state(*_args, **_kwargs):
        pytest.fail("the owner opened Root state without fresh GPT1 quota")

    monkeypatch.setattr(activation_journal, "_V2InstallActivationJournal", reject_state)
    pending = object.__new__(PendingStartBinding)
    with pytest.raises(
        system_bus.RootSystemBusError, match="control2_boot_activation_invalid"
    ):
        boot_owner.prepare_installed_v1_boot(
            host=reconciled_host(),
            owner=object(),
            expected_manifest_sha256="a" * 64,
            activation_id="b" * 32,
            pending=pending,
            home_parent=object(),
            profile=profile_binding(profile_id="GPT1"),
            usage=UsageEvidenceV2((), "unavailable", None, None),
            staged_auth=object(),
            queen_mcp_peer=object(),
            broker_group=17,
            vendor_drop_in=None,
            deadline_ns=monotonic_ns() + 2_000_000_000,
        )


def test_install_owner_prepares_regular_scope_without_a_queen_session(monkeypatch):
    owner = activation_journal._InstallJournalOwner(0, (1, 2), (1, 3))
    binding = activation_journal._V1ActivationBinding(
        "b" * 32,
        "01234567-89ab-cdef-0123-456789abcdef",
        SPEC,
        1,
        7,
        "c" * 64,
        "tl-" + "a" * 32,
    )
    inputs = {field: None for field in system_bus._V1_REGULAR_FIELDS}
    inputs.update(
        schema_version=1,
        participants={participant.value: 7 for participant in RootHostParticipant},
    )

    def qualify(**options):
        assert options["queen_mcp_peer"] is None
        assert (
            options["owner"] is owner
            and options["activation_id"] == binding.activation_id
        )
        return binding, inputs, ()

    monkeypatch.setattr(boot_owner, "_qualify_installed_v1", qualify)
    approved = boot_owner.prepare_installed_v1_regular(
        host=reconciled_host(),
        owner=owner,
        expected_manifest_sha256="a" * 64,
        preparation_id=binding.activation_id,
        pending=object(),
        home_parent=object(),
        profile=profile_binding(profile_id="GPT1"),
        staged_auth=object(),
        broker_group=17,
        vendor_drop_in=None,
        deadline_ns=monotonic_ns() + 10**9,
    )
    scope = boot_preparation.RegularV1Preparation.decode(approved)
    assert (
        scope.boot_id == binding.boot_id
        and scope.registry_sha256 == binding.registry_sha256
    )
    assert scope.inputs == inputs and set(scope.inputs).isdisjoint(
        {"mcp_peer", "deadline_ns"}
    )


@pytest.mark.parametrize(
    "drift",
    [
        None,
        "approval",
        "boot",
        "registry",
        "admission",
        "previous",
        "replace",
        "replay",
    ],
)
@pytest.mark.parametrize("model_id", ("gpt-6.2-sol", "gpt-6.12-sol"))
def test_install_owner_publishes_regular_scope_only_with_live_selection(
    monkeypatch, drift, model_id
):
    owner = activation_journal._InstallJournalOwner(0, (1, 2), (1, 3))
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    snapshot = registry_snapshot()
    selected_principal = replace(
        snapshot.runtime_principals[0],
        profile_id="GPT1",
        model=model_id,
        reasoning="low",
    )
    raw_registry = _fleet_bytes(
        replace(snapshot, runtime_principals=(selected_principal,))
    )
    principal = selected_principal.principal_id
    identity = BrokerIdentity(principal, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4)
    runtime = DirectoryIdentity(12, 14, 0o40750)
    admission = (1, 23, 1000, 1000)
    inputs = {field: None for field in system_bus._V1_REGULAR_FIELDS}
    inputs.update(
        schema_version=1,
        participants={item.value: 7 for item in RootHostParticipant},
        state_root_identity=list(owner.root_identity),
        state_lock_identity=list(owner.lock_identity),
        identity=asdict(identity),
        credential_binding_id=selected_principal.credential_binding_id,
        home=asdict(DirectoryIdentity(12, 15, 0o40700)),
        staged_auth_sha256="d" * 64,
        backend_account_sha256="e" * 64,
        broker_group=17,
        runtime_directory=asdict(runtime),
        legacy_admission=list(admission),
    )
    scope = boot_preparation.RegularV1Preparation(
        "b" * 32,
        boot,
        "a" * 64,
        principal,
        sha256(raw_registry).hexdigest(),
        inputs,
    )
    raw = scope.encode()
    previous_scope = replace(scope, preparation_id="f" * 32)
    observed = []

    @contextmanager
    def selected(root_fd, release, actual_boot, registry_sha, stage, *, publish):
        assert (root_fd, release, actual_boot, registry_sha, publish) == (
            3,
            scope.release_sha256,
            boot,
            scope.registry_sha256,
            True,
        )
        assert stage["mcs_pair"] == identity.mcs_pair and stage["home"][1] == 15
        legacy = SimpleNamespace(
            admission_lock_identity=(1, 24) if drift == "admission" else admission[:2],
            owner=admission[2:],
            selected_registry_generation=None,
            teamlead_slots=(),
        )
        yield lambda: observed.append("legacy verified"), legacy, 5, registry_sha

    def mount(runtime_fd, source, expected):
        assert (runtime_fd, source, expected) == (4, 5, admission)
        observed.append("mounted")

    def require_state(pid1_state, actual_owner):
        assert pid1_state == 3 and actual_owner is owner

    def require_usage(fd, uid, gid):
        assert (fd, uid, gid) == (3, 1000, 17)

    def install(root_fd, assets, owner_ids, *, before_publication):
        assert root_fd == 3 and owner_ids == (0, 0)
        (asset,) = assets
        assert asset.member.data == raw and asset.member.mode == 0o400
        assert (
            asset.target
            == f"/run/{boot_preparation.regular_v1_preparation_name(scope.release_sha256)}"
        )
        if drift != "replay":
            before_publication(asset, 4, "staged", (1, 2))
        observed.append("published")
        return (asset,)

    monkeypatch.setattr(boot_owner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot_owner.os, "getegid", lambda: 0)
    monkeypatch.setattr(
        system_bus,
        "_NativePid1ProcessOperations",
        lambda: SimpleNamespace(_lease=lambda *_: nullcontext(3)),
    )
    monkeypatch.setattr(
        system_bus, "_lease_installed_v1_runtime", lambda *_: nullcontext((4, runtime))
    )
    monkeypatch.setattr(
        system_bus,
        "_read_pid1_unit_boot_id",
        lambda _: "wrong" if drift == "boot" else boot,
    )
    monkeypatch.setattr(boot_owner, "_require_installed_v1_selection", selected)
    monkeypatch.setattr(boot_owner, "_require_pid1_state_owner", require_state)
    monkeypatch.setattr(boot_owner, "_check_pool_start_directory", require_usage)
    monkeypatch.setattr(
        boot_owner,
        "read_regular_v1_preparation",
        lambda *_a, **_kw: scope
        if drift == "replay"
        else previous_scope
        if drift in {"previous", "replace"}
        else None,
    )
    monkeypatch.setattr(boot_owner, "publish_admission_mount", mount)
    monkeypatch.setattr(boot_owner, "_install_host_asset_projection", install)
    state = SimpleNamespace(
        _root_identity=owner.root_identity,
        existing_pinned_locked=lambda *_a, **_kw: nullcontext(),
        _verify_held_existing_locks=lambda: None,
    )
    registry = SimpleNamespace(
        _state=state,
        _read_bytes=lambda: b"drift" if drift == "registry" else raw_registry,
    )
    monkeypatch.setattr(
        system_bus, "RootFleetV2RegistryStore", lambda *_a, **_kw: registry
    )
    monkeypatch.setattr(
        activation_journal,
        "_V2InstallActivationJournal",
        lambda *_a, **_kw: pytest.fail("regular publication used the Boot journal"),
    )

    def publish_replacement(
        root_fd, mcs_pair, asset, previous, next_digest, verify_publication
    ):
        assert drift == "replace" and (root_fd, mcs_pair, previous) == (
            3,
            MCS,
            previous_scope.encode(),
        )
        assert next_digest == sha256(raw).hexdigest() and asset.member.data == raw
        verify_publication()
        observed.append("published")
        return asset

    monkeypatch.setattr(boot_owner, "_replace_regular_preparation", publish_replacement)
    digest = "f" * 64 if drift == "approval" else sha256(raw).hexdigest()
    denied = drift not in {None, "replace", "replay"}
    expected_previous = (
        sha256(previous_scope.encode()).hexdigest()
        if drift in {"replace", "replay"}
        else None
    )
    with pytest.raises(system_bus.RootSystemBusError) if denied else nullcontext():
        boot_owner.publish_installed_v1_regular(
            owner=owner,
            preparation=raw,
            expected_preparation_sha256=digest,
            expected_previous_sha256=expected_previous,
        )
    expected = ["legacy verified", "mounted", "published"]
    if drift != "replay":
        expected.insert(2, "legacy verified")
    assert observed == ([] if denied else expected)


@pytest.mark.parametrize("drift", [None, "unmasked", "previous-changed"])
def test_regular_preparation_replacement_is_atomic_and_requires_closed_units(
    tmp_path, monkeypatch, drift
):
    final = tmp_path / "scope.json"
    final.write_bytes(b"old")
    asset = boot_owner._ControlReleaseHostAsset(
        "/run/scope.json",
        boot_owner.ReleasePayloadSourceV2(final.name, 0o400, b"new"),
        boot_preparation._SELINUX_CONTEXT,
    )
    held = False
    checks = []

    @contextmanager
    def masks(*_args):
        nonlocal held
        if drift == "unmasked":
            raise boot_owner._InstallStageError("host_asset_runtime_masks_unverified")
        held = True
        try:
            yield lambda: checks.append("units masked")
        finally:
            held = False

    def read_pin(_fd, projected, _owner):
        assert held
        path = tmp_path / Path(projected.target).name
        data = path.read_bytes()
        if data != projected.member.data:
            raise boot_owner._InstallStageError("release_host_assets_unverified")
        stat = path.stat()
        return boot_owner._ControlReleaseHostAssetPin(
            projected.target,
            (stat.st_dev, stat.st_ino),
            projected.member.mode,
            sha256(data).hexdigest(),
        )

    def install(_fd, all_assets, _owner):
        (staged,) = all_assets
        path = tmp_path / Path(staged.target).name
        with path.open("xb") as stream:
            stream.write(staged.member.data)
        return (read_pin(_fd, staged, _owner),)

    def verify_publication():
        assert held and final.read_bytes() == b"old"
        checks.append("registry verified")
        if drift == "previous-changed":
            final.write_bytes(b"different")

    monkeypatch.setattr(boot_owner, "_lease_masked_units", masks)
    monkeypatch.setattr(boot_owner, "_read_host_asset_pin", read_pin)
    monkeypatch.setattr(boot_owner, "_install_host_asset_projection", install)
    fd = os.open(tmp_path, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        monkeypatch.setattr(
            boot_owner, "_lease_parent", lambda *_: nullcontext((fd, final.name))
        )
        with pytest.raises(boot_owner._InstallStageError) if drift else nullcontext():
            boot_owner._replace_regular_preparation(
                fd, MCS, asset, b"old", sha256(b"new").hexdigest(), verify_publication
            )
    finally:
        os.close(fd)
    expected = {None: b"new", "unmasked": b"old", "previous-changed": b"different"}
    assert final.read_bytes() == expected[drift]
    assert checks == (
        [] if drift == "unmasked" else ["registry verified", "units masked"]
    )


@pytest.mark.parametrize(
    "legacy_drift", [None, "occupied-admission", "changed-registry"]
)
def test_install_owner_holds_the_real_package_and_legacy_locks(
    tmp_path, monkeypatch, legacy_drift
):
    from the_hive import fleet_home_broker_selection_v2 as selection
    from test_fleet_home_broker_selection_v2 import _legacy_source, _source_pin

    legacy, _, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    journal_path = tmp_path / ".install-v2"
    journal_path.mkdir()
    install = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    competing = os.open(journal_path, os.O_RDONLY | os.O_DIRECTORY)
    admission = tmp_path / "locks" / "spawn-admission.lock"
    monkeypatch.setattr(
        boot_owner,
        "_lease_parent",
        lambda *_: nullcontext((install, journal_path.name)),
    )
    monkeypatch.setattr(
        boot_owner, "_require_selected_v1_stage", lambda *_: (pin, "registry")
    )
    monkeypatch.setattr(boot_owner, "_require_protected_v1_stage", lambda *_: None)
    if legacy_drift == "changed-registry":
        (legacy / "registry.json").write_bytes(raw + b" ")

    try:
        if legacy_drift:
            with admission.open("rb") as contender:
                if legacy_drift == "occupied-admission":
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with (
                    pytest.raises(
                        system_bus.RootSystemBusError,
                        match="control2_boot_activation_selection_mismatch",
                    ),
                    boot_owner._require_installed_v1_selection(
                        install, "release", "boot", "registry", {}
                    ),
                ):
                    pytest.fail("the install owner accepted a stale Legacy observation")
        else:
            with boot_owner._require_installed_v1_selection(
                install, "release", "boot", "registry", {}
            ):
                with pytest.raises(BlockingIOError):
                    fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
                for lock_path in (
                    admission,
                    legacy / "mutation.lock",
                    legacy / "registry.lock",
                ):
                    with (
                        lock_path.open("rb") as contender,
                        pytest.raises(BlockingIOError),
                    ):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for lock_path in (
            admission,
            legacy / "mutation.lock",
            legacy / "registry.lock",
        ):
            with lock_path.open("rb") as contender:
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(competing)
        os.close(install)


@pytest.mark.parametrize(
    "state,events",
    [
        ("fresh", ["approve", "read-approved", "publish-config"]),
        ("journal-only", ["approve", "read-approved", "publish-config"]),
        ("configured", ["read-approved", "publish-config"]),
        ("consumed", ["approve", "read-approved"]),
        ("different-config", []),
        ("spent-in-this-boot", []),
        ("wrong-selected-stage", []),
        ("wrong-legacy-admission", []),
        ("registry-changed-after-preview", []),
        ("legacy-drift-before-approval", []),
        ("legacy-drift-before-config", ["approve", "read-approved"]),
    ],
)
def test_install_owner_publishes_only_the_bound_boot_preparation(
    monkeypatch, tmp_path, state, events
):
    boot_id = "00000000-0000-0000-0000-000000000001"
    lock = tmp_path / ".hive-state.lock"
    lock.touch()
    journal_path = tmp_path / activation_journal._JOURNAL
    journal_path.touch()
    state_stat, lock_stat, journal_stat = (
        path.stat() for path in (tmp_path, lock, journal_path)
    )
    owner = activation_journal._InstallJournalOwner(
        0, (state_stat.st_dev, state_stat.st_ino), (lock_stat.st_dev, lock_stat.st_ino)
    )
    runtime = DirectoryIdentity(1, 23, 0o40750)
    inputs = dict.fromkeys(system_bus._V1_BOOT_FIELDS)
    inputs.update(
        schema_version=1,
        participants={participant.value: 7 for participant in RootHostParticipant},
        deadline_ns=monotonic_ns() + 2_000_000_000,
        state_root_identity=list(owner.root_identity),
        state_lock_identity=list(owner.lock_identity),
        legacy_admission=[1, 23, 1000, 1000],
        runtime_directory={"dev": 1, "ino": 23, "mode": 0o40750},
        broker_group=17,
        credential_binding_id="hmac-sha256:" + "d" * 64,
        identity={"mcs_pair": "c17,c83"},
        home={"dev": 1, "ino": 92, "mode": 0o40700},
        staged_auth_sha256="e" * 64,
        backend_account_sha256="f" * 64,
        mcp_peer={
            "pid": 17,
            "uid": 1000,
            "gid": 1000,
            "pidfs_device": 1,
            "pidfs_inode": 24,
        },
    )
    registry_bytes = _fleet_bytes(registry_snapshot())
    binding = activation_journal._V1ActivationBinding(
        "b" * 32,
        boot_id,
        SPEC,
        1,
        7,
        sha256(registry_bytes).hexdigest(),
        teamlead_request(reasoning="low").agent_id,
        preparation_sha256=boot_preparation.v1_boot_inputs_sha256(inputs),
    )
    monkeypatch.setattr(boot_owner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot_owner.os, "getegid", lambda: 0)
    approved_sha = sha256(
        activation_journal._activation_journal_bytes(owner, binding, consumed=False)
    ).hexdigest()
    preparation = boot_preparation.encode_v1_boot_preparation(approved_sha, inputs)
    calls = []
    locked = False

    class Store:
        @property
        def _state(self):
            return self

        @contextmanager
        def existing_pinned_locked(self, identity, *, exclusive, nonblocking):
            nonlocal locked
            assert identity == owner.lock_identity and exclusive and nonblocking
            assert not locked
            locked = True
            try:
                yield
            finally:
                locked = False

        def _read_private_bytes_locked(self, relative, *, max_bytes):
            assert locked and str(relative) == "registry.json"
            if state == "registry-changed-after-preview":
                return _fleet_bytes(registry_snapshot(generation=8))
            return registry_bytes

        def publish_initial_approval(
            self,
            actual,
            *,
            expected_approved_sha256,
            _lock_held=False,
            _before_publication=None,
        ):
            if state != "registry-changed-after-preview":
                assert locked and _lock_held
            assert actual == binding and expected_approved_sha256 == approved_sha
            if state in {"journal-only", "consumed"}:
                calls.append("approve")
                raise activation_journal._InstallActivationError(
                    "install_activation_journal_exists"
                )
            assert _before_publication is not None
            _before_publication()
            calls.append("approve")

        def confirm_durable_approval(
            self, actual, *, expected_approved_sha256, _lock_held=False
        ):
            if state != "registry-changed-after-preview":
                assert locked and _lock_held
            assert actual == binding
            assert expected_approved_sha256 == approved_sha
            calls.append("read-approved")
            if state == "consumed":
                raise activation_journal._InstallActivationError(
                    "install_activation_approval_mismatch"
                )
            return journal_stat.st_dev, journal_stat.st_ino

    def install(root_fd, assets, owner_ids, *, before_publication):
        assert root_fd == runtime_fd and owner_ids == (0, 0)
        if state != "registry-changed-after-preview":
            assert locked
        (asset,) = assets
        assert asset.member.data == preparation and asset.member.mode == 0o400
        assert asset.target == "/etc/the-hive/home-broker/v1-boot.json"
        assert (
            asset.selinux_context
            == b"system_u:object_r:the_hive_home_broker_config_t:s0"
        )
        before_publication(asset, runtime_fd, "staged", (1, 2))
        calls.append("publish-config")
        return (asset_pin,)

    monkeypatch.setattr(
        activation_journal, "_V2InstallActivationJournal", lambda *_a, **_kw: Store()
    )
    monkeypatch.setattr(system_bus, "_read_pid1_unit_boot_id", lambda _: boot_id)
    monkeypatch.setattr(system_bus, "pidfs_identity", lambda _: (1, 24))
    monkeypatch.setattr(system_bus, "_require_control2_pidfd", lambda *_: None)
    asset_pin = object()
    monkeypatch.setattr(boot_owner, "_install_host_asset_projection", install)
    if state == "configured":
        present = boot_preparation._decode(preparation)
    elif state == "different-config":
        present = boot_preparation._decode(
            boot_preparation.encode_v1_boot_preparation("e" * 64, inputs)
        )
    else:
        present = None
    monkeypatch.setattr(boot_owner, "read_v1_boot_preparation", lambda _: present)

    @contextmanager
    def verify_selection(*_args, publish=False):
        assert publish
        if state == "wrong-selected-stage":
            raise system_bus.RootSystemBusError(
                "control2_boot_activation_selection_mismatch"
            )

        def verify_legacy_source():
            if state == "legacy-drift-before-approval" or (
                state == "legacy-drift-before-config" and "read-approved" in calls
            ):
                raise system_bus.RootSystemBusError(
                    "control2_boot_activation_selection_mismatch"
                )

        legacy = SimpleNamespace(
            admission_lock_identity=(
                1,
                24 if state == "wrong-legacy-admission" else 23,
            ),
            owner=(1000, 1000),
            selected_registry_generation=None,
            teamlead_slots=(),
        )
        yield verify_legacy_source, legacy, 19, binding.registry_sha256

    def publish_mount(destination_fd, source_fd, identity):
        assert destination_fd == runtime_fd and source_fd == 19 and locked
        assert identity == (1, 23, 1000, 1000)

    def obsolete_alias(*_args):
        pytest.fail(
            "the install owner followed the legacy path instead of using its lease"
        )

    monkeypatch.setattr(
        boot_owner, "publish_admission_mount", publish_mount, raising=False
    )
    monkeypatch.setattr(
        boot_owner, "_publish_legacy_admission_alias", obsolete_alias, raising=False
    )
    monkeypatch.setattr(boot_owner, "_require_installed_v1_selection", verify_selection)
    if state == "spent-in-this-boot":
        (tmp_path / system_bus._V1_BOOT_WITNESS).touch()
    runtime_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:

        def lease(operation, *args):
            if operation is os.open:
                assert args[0] == "/proc/1/root"
            else:
                assert operation is system_bus._openat2
                assert args[:2] == (runtime_fd, "var/lib/codex-master-home-broker")
            return nullcontext(runtime_fd)

        process = SimpleNamespace(
            _lease=lease,
            lease_pidfd=lambda _: nullcontext(17),
        )
        monkeypatch.setattr(system_bus, "_NativePid1ProcessOperations", lambda: process)
        monkeypatch.setattr(
            system_bus,
            "_lease_installed_v1_runtime",
            lambda *_: nullcontext((runtime_fd, runtime)),
        )
        errors = {
            "consumed": activation_journal._InstallActivationError,
            "different-config": system_bus.RootSystemBusError,
            "spent-in-this-boot": system_bus.RootSystemBusError,
            "wrong-selected-stage": system_bus.RootSystemBusError,
            "wrong-legacy-admission": system_bus.RootSystemBusError,
            "registry-changed-after-preview": system_bus.RootSystemBusError,
            "legacy-drift-before-approval": system_bus.RootSystemBusError,
            "legacy-drift-before-config": system_bus.RootSystemBusError,
        }
        error = errors.get(state)
        with pytest.raises(error) if error else nullcontext():
            assert (
                boot_owner.publish_installed_v1_boot(
                    owner=owner,
                    binding=binding,
                    preparation=preparation,
                    expected_approved_sha256=approved_sha,
                )
                is asset_pin
            )
    finally:
        os.close(runtime_fd)
    assert calls == events


@pytest.mark.parametrize(
    "case", ["absent", "matching", "foreign", "mode", "label", "symlink"]
)
def test_installed_broker_recognizes_only_the_bound_spent_witness(
    tmp_path, monkeypatch, case
):
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    approved = "a" * 64
    witness = tmp_path / system_bus._V1_BOOT_WITNESS
    if case == "symlink":
        witness.symlink_to(tmp_path / "missing")
    elif case != "absent":
        witness.write_text(f"{boot} {('b' * 64) if case == 'foreign' else approved}\n")
        witness.chmod(0o600 if case == "mode" else 0o400)
    info = tmp_path.stat()
    runtime = system_bus.DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)

    def root_owned_fstat(fd):
        observed = os.fstat(fd)
        return SimpleNamespace(
            st_dev=observed.st_dev,
            st_ino=observed.st_ino,
            st_mode=observed.st_mode,
            st_nlink=observed.st_nlink,
            st_uid=0,
            st_gid=0,
            st_size=observed.st_size,
            st_ctime_ns=observed.st_ctime_ns,
        )

    monkeypatch.setattr(
        system_bus,
        "os",
        SimpleNamespace(
            **{
                **vars(os),
                "fstat": root_owned_fstat,
                "getxattr": lambda *_: (
                    b"foreign" if case == "label" else system_bus._V1_BOOT_WITNESS_LABEL
                ),
            }
        ),
    )
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(
            system_bus,
            "_lease_installed_v1_runtime",
            lambda *_: nullcontext((descriptor, runtime)),
        )
        monkeypatch.setattr(system_bus, "_read_pid1_unit_boot_id", lambda _: boot)
        inputs = {
            "broker_group": 1000,
            "runtime_directory": {
                "dev": info.st_dev,
                "ino": info.st_ino,
                "mode": info.st_mode,
            },
        }
        check = system_bus._installed_v1_preparation_is_spent
        if case in {"absent", "matching"}:
            assert check(3, approved, inputs) is (case == "matching")
        else:
            with pytest.raises(
                system_bus.RootSystemBusError, match="control2_boot_witness_unavailable"
            ):
                check(3, approved, inputs)
    finally:
        os.close(descriptor)


@pytest.mark.parametrize(
    "case",
    ["activate", "disconnect", "spent", "regular", "direct", "direct-no-publisher"],
)
def test_installed_broker_runs_the_approval_in_one_worker(monkeypatch, case):
    inputs = {field: None for field in system_bus._V1_BOOT_FIELDS}
    inputs.update(
        schema_version=1,
        participants={participant.value: 7 for participant in RootHostParticipant},
        deadline_ns=0
        if case in {"spent", "regular"}
        else monotonic_ns() + 2_000_000_000,
        legacy_admission=[1, 23, 1000, 1000],
    )
    marker = object()
    completion = SimpleNamespace(proof=marker)
    listener_closed = Event()
    activation_started = Event()
    published = []
    regular_started = []
    signal_callbacks = []
    direct = case in {"direct", "direct-no-publisher"}
    manifest = system_bus.encode_control_release_v2(SPEC)
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    scope = boot_preparation.RegularV1Preparation(
        "b" * 32,
        boot,
        sha256(manifest).hexdigest(),
        "tl-" + "a" * 32,
        "c" * 64,
        {name: inputs[name] for name in system_bus._V1_REGULAR_FIELDS},
    )

    @contextmanager
    def listener_scope(admission):
        assert admission == (1, 23, 1000, 1000)
        try:
            yield marker
        finally:
            listener_closed.set()

    def publish(result):
        assert listener_closed.is_set()
        published.append(result)

    class Process:
        def read_enforcing(self):
            return True

        def lease_proc_root(self):
            return nullcontext(1)

        def lease_proc_pid(self, *_args):
            return nullcontext(2)

        def lease_system_root(self):
            return nullcontext(3)

        def read_proc_label(self, *_args):
            return b"system_u:system_r:the_hive_home_broker_t:s0"

    class Broker:
        def __init__(self, host, generation, release, *, _control2_only):
            assert generation == (1 if case in {"spent", "direct-no-publisher"} else 7)
            assert release == SPEC and _control2_only
            assert not host.snapshot().reconciled
            self.loop = GLib.MainLoop()

        def run(self):
            if case in {"spent", "direct-no-publisher"}:
                signal_callbacks[0]()
            elif case == "disconnect":
                assert activation_started.wait(1)
            else:
                self.loop.run()

        def close(self):
            self.loop.quit()

    def activate(
        service, listener, approved_sha, inputs_sha, data, participants, cancelled
    ):
        assert not direct and case not in {"spent", "regular"}
        assert isinstance(service, Broker) and listener is marker
        assert (approved_sha, inputs_sha, data) == ("a" * 64, "b" * 64, inputs)
        assert len(participants) == len(RootHostParticipant)
        assert system_bus.current_thread() is not system_bus.main_thread()
        assert not GLib.MainContext.default().is_owner() and not cancelled.is_set()
        activation_started.set()
        return completion

    def run_regular(service, listener, approved_sha, inputs_sha, data, participants):
        assert case == "regular" and isinstance(service, Broker) and listener is marker
        assert (approved_sha, inputs_sha, data) == ("a" * 64, "b" * 64, inputs)
        assert len(participants) == len(RootHostParticipant)
        regular_started.append(True)
        signal_callbacks[0]()

    def run_direct(service, listener, preparation, participants):
        assert case == "direct" and isinstance(service, Broker) and listener is marker
        assert preparation is scope and len(participants) == len(RootHostParticipant)
        regular_started.append(True)
        signal_callbacks[0]()

    def read_boot(_):
        assert not direct, "regular startup must not read the one-use Boot preparation"
        return "a" * 64, "b" * 64, inputs

    def read_direct(_, *, boot_id, release_sha256):
        assert boot_id == boot and release_sha256 == scope.release_sha256
        return scope if direct else None

    monkeypatch.setattr(system_bus.os, "geteuid", lambda: 0)
    monkeypatch.setattr(system_bus.os, "getegid", lambda: 0)
    monkeypatch.delenv("DBUS_SYSTEM_BUS_ADDRESS", raising=False)
    monkeypatch.setattr(system_bus, "_NativePid1ProcessOperations", Process)
    monkeypatch.setattr(system_bus, "HomeBrokerControlService", Broker)
    monkeypatch.setattr(system_bus, "lease_agent_start_listener", listener_scope)
    monkeypatch.setattr(system_bus, "_publish_v1_native_completion", publish)
    if direct or case in {"spent", "regular"}:
        monkeypatch.setattr(
            GLib,
            "unix_signal_source_new",
            lambda _: SimpleNamespace(
                set_callback=signal_callbacks.append,
                attach=lambda: None,
                destroy=lambda: None,
            ),
            raising=False,
        )
    if case == "disconnect":
        monkeypatch.setattr(GLib, "idle_add", lambda *_args: None)
    monkeypatch.setattr(system_bus, "_read_pid1_unit_boot_id", lambda _: boot)
    monkeypatch.setattr(system_bus, "read_regular_v1_preparation", read_direct)
    monkeypatch.setattr(system_bus, "read_v1_boot_preparation", read_boot)
    monkeypatch.setattr(system_bus, "_run_installed_v1_activation", activate)
    monkeypatch.setattr(system_bus, "_run_installed_regular_v1", run_regular)
    monkeypatch.setattr(system_bus, "_serve_installed_regular_v1", run_direct)
    monkeypatch.setattr(
        system_bus,
        "_installed_v1_preparation_is_spent",
        lambda *_: case in {"spent", "regular"},
    )
    monkeypatch.setattr(
        system_bus,
        "_installed_pool_usage_available",
        lambda _: case in {"regular", "direct"},
    )
    if case == "direct-no-publisher":
        with pytest.raises(
            system_bus.RootSystemBusError, match="control2_pool_usage_unavailable"
        ):
            system_bus.run_installed_control2(manifest, SPEC.payload_version)
        assert not published and not regular_started and not listener_closed.is_set()
    elif direct or case in {"spent", "regular"}:
        assert system_bus.run_installed_control2(manifest, SPEC.payload_version) is None
        assert listener_closed.is_set() and not published
        assert regular_started == ([True] if case in {"regular", "direct"} else [])
    elif case == "disconnect":
        with pytest.raises(system_bus.RootSystemBusError, match="service_disconnected"):
            system_bus.run_installed_control2(manifest, SPEC.payload_version)
        assert listener_closed.is_set() and not published
    else:
        assert (
            system_bus.run_installed_control2(manifest, SPEC.payload_version) is marker
        )
        assert published == [completion]


def test_native_boot_bus_leaves_disconnect_cleanup_with_its_owner(monkeypatch):
    calls = []
    bus = SimpleNamespace(
        set_exit_on_disconnect=lambda value: calls.append(
            ("exit_on_disconnect", value)
        ),
        get_is_connected=lambda: True,
        close=lambda: calls.append("closed"),
    )
    monkeypatch.setattr(system_bus.dbus, "SystemBus", lambda **_kwargs: bus)
    with system_bus._RootAgentStartAttempt._lease_native_system_bus() as borrowed:
        assert borrowed is bus
        assert calls == [("exit_on_disconnect", False)]
    assert calls == [("exit_on_disconnect", False), "closed"]


@pytest.mark.parametrize("owns_context", (True, False))
@pytest.mark.parametrize("finish_ingress", (True, False))
def test_control2_dispatch_runs_only_the_selected_cleanup(
    monkeypatch, owns_context, finish_ingress
):
    calls = []
    queued = []
    context = SimpleNamespace(
        acquire=lambda: owns_context,
        release=lambda: calls.append("released"),
    )
    monkeypatch.setattr(
        system_bus.GLib, "MainContext", SimpleNamespace(default=lambda: context)
    )
    monkeypatch.setattr(system_bus.GLib, "idle_add", queued.append)
    service = SimpleNamespace(
        _finish_control2=lambda ingress: calls.append(("finish", ingress)),
        _close_service=lambda failed: calls.append(("close", failed)),
    )
    dispatch = system_bus.HomeBrokerControlService._dispatch_control2_cleanup
    if finish_ingress:
        ingress = object()
        dispatch(service, ingress)
        expected = ("finish", ingress)
    else:
        dispatch(service, participant_cleanup_failed=True)
        expected = ("close", True)

    if owns_context:
        assert not queued
        assert calls == [expected, "released"]
    else:
        assert calls == []
        (cleanup,) = queued
        cleanup()
        assert calls == [expected]


@pytest.fixture
def live_mcp_pidfd():
    fd = os.pidfd_open(os.getpid())
    try:
        yield fd
    finally:
        os.close(fd)


@pytest.mark.parametrize("revocation", ("signal", "closed", "deadline", "mcp-exited"))
def test_installed_boot_revocation_prevents_new_unit_submission(
    monkeypatch, revocation, live_mcp_pidfd
):
    host = reconciled_host()
    cancelled = Event()
    service = SimpleNamespace(
        _host=host,
        _active=True,
        _closed=revocation == "closed",
        _generation=GENERATION,
    )
    if revocation == "signal":
        cancelled.set()
    if revocation == "mcp-exited":

        def exited(_self, fd):
            assert fd == live_mcp_pidfd
            system_bus._fail("peer_exited")

        monkeypatch.setattr(
            system_bus._NativePid1ProcessOperations, "require_alive", exited
        )
    submitted = []

    def submit(*args):
        submitted.append(args[3])
        return dbus.ObjectPath("/org/freedesktop/systemd1/job/1")

    manager = system_bus._Pid1BootManager(
        SimpleNamespace(_owner=":1.1", _read=submit),
        lambda: system_bus._installed_v1_start_effect(
            service, cancelled, live_mcp_pidfd
        ),
    )
    monkeypatch.setattr(
        manager,
        "unit_state",
        lambda *_: system_bus._BootUnitState("inactive", "dead", "", False),
    )
    monkeypatch.setattr(manager, "lease_unit", lambda *_: nullcontext())
    unit = system_bus.OpenAICanaryInstalledUnit(
        "the-hive-v1-openai-relay.socket", "/unit", ()
    )
    deadline = monotonic_ns() + 2_000_000_000
    if revocation == "deadline":

        def fail_deadline(_):
            system_bus._fail("pid1_read_deadline")

        monkeypatch.setattr(system_bus, "_pid1_now", fail_deadline)
    with pytest.raises(boot_scope._BootStartNotSubmitted):
        with boot_scope._lease_invocation(unit, "listening", deadline, manager=manager):
            pytest.fail("a revoked scope reached the listening unit")
    assert not submitted
    manager.change_unit(unit, False, deadline)
    assert submitted == ["StopUnit"]


def test_installed_boot_releases_host_lock_before_waiting_for_pid1_reply(
    monkeypatch, live_mcp_pidfd
):
    host = reconciled_host()
    cancelled = Event()
    service = SimpleNamespace(
        _host=host, _active=True, _closed=False, _generation=GENERATION
    )
    calls = []

    def request_factory(destination, path, interface, member):
        assert destination == ":1.1" and member == "StartUnit"
        assert (
            path == "/org/freedesktop/systemd1"
            and interface == "org.freedesktop.systemd1.Manager"
        )

        def append(*args, signature):
            assert (
                args == ("the-hive-v1-openai-relay.socket", "fail")
                and signature == "ss"
            )

        return SimpleNamespace(append=append, get_serial=lambda: 18)

    def enqueue(request, handle, *, timeout_s):
        assert host._lock.locked() and timeout_s > 0
        assert request.get_serial() == 18
        calls.append("queued")

        def wait_for_reply():
            assert host._lock.acquire(blocking=False)
            try:
                cancelled.set()
            finally:
                host._lock.release()
            reply = SimpleNamespace(
                get_sender=lambda: ":1.1",
                get_type=lambda: system_bus.MESSAGE_TYPE_METHOD_RETURN,
                get_signature=lambda: "o",
                get_reply_serial=lambda: 18,
                get_args_list=lambda **_: [
                    dbus.ObjectPath("/org/freedesktop/systemd1/job/1")
                ],
            )
            handle(reply)
            calls.append("reply")

        return SimpleNamespace(block=wait_for_reply)

    observer = SimpleNamespace(
        _owner=":1.1", _connection=SimpleNamespace(send_message_with_reply=enqueue)
    )
    manager = system_bus._Pid1BootManager(
        observer,
        lambda: system_bus._installed_v1_start_effect(
            service, cancelled, live_mcp_pidfd
        ),
    )
    monkeypatch.setattr(system_bus, "MethodCallMessage", request_factory)
    monkeypatch.setattr(
        manager,
        "unit_state",
        lambda *_: system_bus._BootUnitState("inactive", "dead", "", False),
    )
    unit = system_bus.OpenAICanaryInstalledUnit(
        "the-hive-v1-openai-relay.socket", "/unit", ()
    )
    deadline = monotonic_ns() + 2_000_000_000
    manager.change_unit(unit, True, deadline)
    assert calls == ["queued", "reply"]
    with pytest.raises(boot_scope._BootStartNotSubmitted):
        manager.change_unit(unit, True, deadline)
    assert calls == ["queued", "reply"]


@pytest.mark.parametrize(
    "case", ["current", "wrong-boot", "wrong-release", "foreign-label"]
)
def test_regular_preparation_reader_binds_the_exact_boot_and_release(
    tmp_path, monkeypatch, case
):
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    prepared = boot_preparation.RegularV1Preparation(
        "b" * 32,
        boot,
        "a" * 64,
        "tl-" + "a" * 32,
        "c" * 64,
        {},
    )
    runtime = tmp_path / "run"
    runtime.mkdir()
    member = runtime / boot_preparation.regular_v1_preparation_name(
        prepared.release_sha256
    )
    if case == "wrong-release":
        member = runtime / boot_preparation.regular_v1_preparation_name("d" * 64)
    member.write_bytes(prepared.encode())
    member.chmod(0o400)

    def as_root(info):
        return SimpleNamespace(
            st_uid=0,
            st_gid=0,
            **{
                name: getattr(info, name)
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
        )

    monkeypatch.setattr(
        boot_preparation,
        "os",
        SimpleNamespace(
            getxattr=lambda *_: b"foreign"
            if case == "foreign-label"
            else boot_preparation._SELINUX_CONTEXT,
            fstat=lambda fd: as_root(os.fstat(fd)),
            stat=lambda *a, **k: as_root(os.stat(*a, **k)),
            pread=os.pread,
        ),
    )
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        read_boot = (
            "11234567-89ab-cdef-0123-456789abcdef" if case == "wrong-boot" else boot
        )
        release = "d" * 64 if case == "wrong-release" else prepared.release_sha256
        if case == "current":
            assert (
                boot_preparation.read_regular_v1_preparation(
                    fd, boot_id=read_boot, release_sha256=release
                )
                == prepared
            )
        else:
            with pytest.raises(boot_preparation.V1BootPreparationError):
                boot_preparation.read_regular_v1_preparation(
                    fd, boot_id=read_boot, release_sha256=release
                )
    finally:
        os.close(fd)


def test_installed_boot_reader_closes_parent_leases_on_interrupted_leaf_open(
    tmp_path, monkeypatch
):
    (tmp_path / "etc/the-hive/home-broker").mkdir(parents=True)
    opened = []
    real_open = os.open

    def open_until_leaf(name, *args, **kwargs):
        if name == "v1-boot.json":
            raise MemoryError("simulated leaf-open allocation failure")
        fd = real_open(name, *args, **kwargs)
        opened.append(fd)
        return fd

    fd = real_open(tmp_path, os.O_PATH | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(os, "open", open_until_leaf)
        with pytest.raises(MemoryError):
            boot_preparation.read_v1_boot_preparation(fd)
        assert len(opened) == 3
        for parent in opened:
            with pytest.raises(OSError):
                os.fstat(parent)
        os.fstat(fd)
    finally:
        os.close(fd)


@pytest.mark.parametrize("loss", ("successor", "disconnect"))
def test_control2_revokes_admission_before_first_attempt(
    private_bus, monkeypatch, loss
):
    host = reconciled_host()
    broker = system_bus.HomeBrokerControlService(
        host,
        GENERATION,
        SPEC,
        private_bus_address=private_bus.address,
        _control2_only=True,
    )
    observed = Event()
    original = system_bus.HomeBrokerControlService._lose_participant

    def observe_lost(service):
        original(service)
        if service is broker:
            observed.set()

    monkeypatch.setattr(
        system_bus.HomeBrokerControlService, "_lose_participant", observe_lost
    )
    ready = Event()
    worker = Thread(target=broker.run)
    worker.start()
    successor = None
    try:
        GLib.idle_add(ready.set)
        assert ready.wait(3) and broker._loop.is_running()
        assert broker._control2 is None and host.snapshot().reconciled
        if loss == "successor":
            successor = dbus.bus.BusConnection(private_bus.address)
            assert (
                successor.request_name(system_bus.BUS_NAME)
                == dbus.bus.REQUEST_NAME_REPLY_IN_QUEUE
            )
            broker._bus.release_name(system_bus.BUS_NAME)
        else:
            private_bus.process.terminate()
            private_bus.process.wait(timeout=5)
        assert observed.wait(3)
        assert not broker._active and not host.snapshot().reconciled
        worker.join(timeout=3)
        assert not worker.is_alive()
        assert not broker._bus.get_is_connected()
    finally:
        if successor is not None:
            successor.close()
        broker.close()
        worker.join(timeout=3)
        assert not worker.is_alive()


@pytest.mark.parametrize(
    "drift", (None, "approval", "profile", "activation", "boot", "release", "deadline")
)
def test_root_stdio_requires_same_one_time_openai_scope(monkeypatch, drift):
    deadline = monotonic_ns() + 10_000_000_000
    principal = "tl-" + "1" * 32
    approval = activation_journal._V1ActivationBinding(
        "a" * 32,
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        1,
        GENERATION,
        "b" * 64,
        principal,
    )
    relay = system_bus.OpenAICanaryRelayBinding(
        approval.activation_id,
        approval.boot_id,
        sha256(system_bus.encode_control_release_v2(SPEC)).hexdigest(),
        17,
        deadline,
    )
    changes = {
        "activation": {"activation_id": "c" * 32},
        "boot": {"boot_id": "00000000-0000-0000-0000-000000000002"},
        "release": {"release_manifest_sha256": "d" * 64},
        "deadline": {"deadline_ns": deadline - 1},
    }
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    source._profile = profile_binding(
        profile_id="GPT1_API" if drift == "profile" else "GPT1"
    )
    source._teamlead_slot = None
    attempt = object.__new__(system_bus._RootAgentStartAttempt)
    attempt._source = source
    attempt._activation_binding = None if drift == "approval" else approval
    attempt._deadline_ns = deadline
    attempt._enforcement = object()
    attempt._stdio_cancelled = Event()
    attempt._stdio = system_bus._RootV1StdioHandoff(
        DirectoryIdentity(1, 2, 0o40750),
        17,
        principal,
        replace(relay, **changes.get(drift, {})),
        0o755,
        "f" * 64,
    )
    opened = []
    sentinel = object()

    def open_stdio(*args, **kwargs):
        opened.append((args, kwargs))
        return sentinel

    monkeypatch.setattr(system_bus, "lease_v1_stdio_listener", open_stdio)
    monkeypatch.setattr(
        system_bus._RootAgentStartAttempt,
        "_lease_launcher_stdio",
        lambda _self, _pending, _stdio, _relay, listener: listener,
    )
    pending = SimpleNamespace(logical_principal_id=principal, release=SPEC)
    if drift is None:
        assert attempt._lease_stdio(pending) is sentinel
        assert len(opened) == 1
    else:
        with pytest.raises(system_bus.RootSystemBusError) as caught:
            attempt._lease_stdio(pending)
        assert caught.value.code == "root_agent_openai_scope_invalid"
        assert not opened


@pytest.mark.parametrize(
    "drift",
    [
        None,
        "boot",
        "request",
        "profile",
        "boot_approval",
        "worker",
        "worker_profile_drift",
        "worker_receipt_drift",
        "worker_without_view",
        "worker_without_relay",
        "teamlead_with_worker_view",
        "worker_shorter_start",
        "worker_wrong_relay_deadline",
        "worker_shorter_relay_deadline",
        "teamlead_with_worker_deadline",
        "worker_gemini",
        "worker_gemini_openai_relay",
        "worker_gemini_staged_auth",
        "worker_gemini_wrong_mcs",
        "worker_gemini_wrong_credential",
    ],
)
def test_managed_stdio_requires_the_profile_bound_to_the_start(
    monkeypatch, drift, tmp_path, request
):
    deadline = monotonic_ns() + 10_000_000_000
    separate_deadlines = drift in {
        "worker_shorter_start",
        "worker_wrong_relay_deadline",
        "worker_shorter_relay_deadline",
        "teamlead_with_worker_deadline",
    }
    start_deadline = deadline - 1_000_000_000 if separate_deadlines else deadline
    relay_deadline = (
        start_deadline if drift == "worker_wrong_relay_deadline" else deadline
    )
    expected_relay_deadline = (
        start_deadline - 1 if drift == "worker_shorter_relay_deadline" else deadline
    )
    boot = "00000000-0000-0000-0000-000000000001"
    worker = drift is not None and drift.startswith("worker")
    gemini = drift is not None and drift.startswith("worker_gemini")
    principal = ("dw-" if worker else "tl-") + "1" * 32
    gemini_selection = (
        AgentStartGeminiSelection(
            "gemini-project",
            "hmac-sha256:" + "a" * 64,
            "gemini-3.1-flash-lite",
            "low",
        )
        if gemini
        else None
    )
    worker_project = None
    if (
        worker and drift != "worker_without_view"
    ) or drift == "teamlead_with_worker_view":
        descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        request.addfinalizer(lambda: os.close(descriptor))
        observed = os.fstat(descriptor)
        worker_project = (
            DirectoryIdentity(observed.st_dev, observed.st_ino, observed.st_mode),
            system_bus.NativeWorkerWorkspace(
                system_bus.WORKER_WORKSPACE_PATH,
                (
                    (
                        f"{system_bus.WORKER_WORKSPACE_PATH}/src",
                        observed.st_dev,
                        4,
                        "directory",
                    ),
                ),
                tmp_path,
                (observed.st_dev, observed.st_ino),
                source_fd=descriptor,
            ),
        )
    release_sha = sha256(system_bus.encode_control_release_v2(SPEC)).hexdigest()
    relay = system_bus.OpenAICanaryRelayBinding(
        "a" * 32,
        boot,
        release_sha,
        17,
        relay_deadline,
        managed=True,
    )
    if gemini:
        relay = replace(
            relay,
            worker_principal_id=principal,
            worker_mcs_pair="c1,c9" if drift == "worker_gemini_wrong_mcs" else MCS,
            upstream=(
                system_bus.RelayUpstream.OPENAI
                if drift == "worker_gemini_openai_relay"
                else system_bus.RelayUpstream.GEMINI
            ),
        )
    attempt = object.__new__(system_bus._RootAgentStartAttempt)
    attempt._managed = True
    attempt._managed_request = ("b" if drift == "request" else "a") * 32
    checked = []
    attempt._managed_check = lambda: checked.append(True)
    attempt._source = object.__new__(system_bus._RootRegistryAgentStartSource)
    attempt._source._profile = (
        None
        if gemini
        else profile_binding(
            profile_id="GPT1_API"
            if drift == "profile"
            else "GPT2"
            if worker
            else "GPT1",
        )
    )
    attempt._source._teamlead_slot = None
    permissions = (
        system_bus.WorkerPermissionReceipt("a" * 64, 413)
        if worker_project is not None
        else None
    )
    if worker and permissions is not None:
        from test_dynamic_worker_coordinator import _build_harness

        harness = _build_harness(principal_id=principal)
        harness.port.coordinate(harness.ticket, harness.carrier)
        (row,) = harness.registry.snapshot.runtime_principals
        attempt._source._selection = system_bus._PreparedRootWorkerSelection(
            row,
            GENERATION,
            system_bus.WorkerPermissionReceipt("b" * 64, 413)
            if drift == "worker_receipt_drift"
            else permissions,
            profile_binding(profile_id="GPT3")
            if drift == "worker_profile_drift"
            else attempt._source._profile,
            row.lease_binding_reference,
            gemini_selection,
        )
    attempt._activation_binding = object() if drift == "boot_approval" else None
    attempt._deadline_ns = start_deadline
    attempt._enforcement = object()
    attempt._stdio_cancelled = Event()
    attempt._stdio = system_bus._RootV1StdioHandoff(
        DirectoryIdentity(1, 2, 0o40750),
        17,
        principal,
        None if drift == "worker_without_relay" else relay,
        0o755,
        None if gemini and drift != "worker_gemini_staged_auth" else "e" * 64,
        worker_project=worker_project,
        worker_permissions=permissions,
        worker_relay_deadline_ns=expected_relay_deadline
        if separate_deadlines
        else None,
    )
    if drift == "worker_gemini_wrong_credential":
        gemini_selection = replace(
            gemini_selection, credential_binding_id="hmac-sha256:" + "b" * 64
        )
    pending = SimpleNamespace(
        logical_principal_id=principal,
        release=SPEC,
        identity=SimpleNamespace(mcs_pair=MCS),
        gemini_selection=gemini_selection,
        codex_selection=None,
    )
    sentinel = object()
    monkeypatch.setattr(
        system_bus, "_control2_boot_id", lambda: "" if drift == "boot" else boot
    )

    def open_stdio(*_args, deadline_ns, **_kwargs):
        assert deadline_ns == start_deadline
        return sentinel

    monkeypatch.setattr(system_bus, "lease_v1_stdio_listener", open_stdio)
    monkeypatch.setattr(
        system_bus._RootAgentStartAttempt,
        "_lease_launcher_stdio",
        lambda _self, _binding, _stdio, _relay, listener: listener,
    )
    if drift in {None, "worker", "worker_shorter_start", "worker_gemini"}:
        assert attempt._lease_stdio(pending) is sentinel
        assert checked == [True]
    else:
        expected = (
            "root_agent_stdio_binding_invalid"
            if drift
            in {
                "worker_without_view",
                "worker_without_relay",
                "teamlead_with_worker_view",
            }
            else "root_agent_gemini_scope_invalid"
            if gemini
            else "root_agent_openai_scope_invalid"
        )
        with pytest.raises(system_bus.RootSystemBusError, match=expected):
            attempt._lease_stdio(pending)
        assert not checked


def test_gemini_collector_receives_cancellation_and_retains_result(
    monkeypatch, tmp_path
):
    from functools import partial
    from the_hive import fleet_gemini_worker_evidence, fleet_gemini_worker_stream
    from the_hive.worktree_lifecycle import (
        UseLease,
        WorktreeBinding,
        _current_process_identity,
    )

    principal_id = "dw-" + "7" * 32
    worker = SimpleNamespace(principal_id=principal_id, ticket_id="ticket-gemini")
    selection = system_bus.AgentStartGeminiSelection(
        "gemini-project",
        "hmac-sha256:" + "a" * 64,
        "gemini-3.1-flash-lite",
        "low",
    )
    use = UseLease(
        "worker-use",
        WorktreeBinding("repo:1:2", tmp_path, tmp_path, 9, 10, 1),
        principal_id,
        "worker-request",
        "workpackage-one",
        1,
        2,
        _current_process_identity(),
        None,
        None,
        1,
    )
    session = SimpleNamespace(
        thread=system_bus._RootManagedGeminiWorker(selection),
        worker_use=use,
        stream=object(),
        pidfd=9,
        process=SimpleNamespace(
            main_process=SimpleNamespace(pid=17),
            agent_uid=1000,
            agent_gid=1000,
            invocation_id="a" * 32,
        ),
    )
    order = object()
    cancelled = Event()
    retained = []

    def client(channel, credentials, actual, **kwargs):
        assert (channel, credentials, actual) == (
            session.stream,
            (17, 1000, 1000),
            selection,
        )
        assert kwargs["cancelled"] is cancelled
        return SimpleNamespace(finish=lambda: retained.append("finished"))

    def run_turn(objective, **kwargs):
        assert objective == "Read the title"
        assert kwargs["model"] == selection.model
        return "Title"

    def quota(_registry, actual, *, read_legacy_key, running_worker):
        assert actual == selection and running_worker == (
            principal_id,
            worker.ticket_id,
        )
        return SimpleNamespace(run_gemini_pool_turn=run_turn)

    def retain(actual, lease, answer, **kwargs):
        assert (actual, lease, kwargs["order"]) == (worker, use, order)
        retained.append(answer.text)

    monkeypatch.setattr(fleet_gemini_worker_stream, "GeminiWorkerStreamClient", client)
    monkeypatch.setattr(
        fleet_gemini_worker_evidence, "root_gemini_quota_service", quota
    )
    collect = partial(
        system_bus._collect_managed_gemini_worker,
        session,
        worker,
        order,
        "Read the title",
        registry=SimpleNamespace(retain_worker_answer=retain),
        release=SPEC,
        deadline_ns=monotonic_ns() + 5_000_000_000,
        authorize=nullcontext,
    )
    collect(cancelled)
    assert retained == ["Title", "finished"]


@pytest.mark.parametrize(
    "drift", (None, "credential", "account", "model", "profile", "generation")
)
def test_root_gemini_selection_uses_the_current_worker_grant_and_enrollment(
    monkeypatch, drift
):
    from the_hive import fleet_worker_credential_enrollment as enrollment
    from the_hive.fleet_registry import (
        AuthKind,
        FleetAccountV2,
        LimitState,
        Provider,
        SecretState,
    )
    from test_dynamic_worker_coordinator import _build_harness

    principal = "dw-" + "7" * 32
    selected = AgentStartGeminiSelection(
        "gemini-project",
        "hmac-sha256:" + "a" * 64,
        "gemini-3.1-flash-lite",
        "low",
    )
    harness = _build_harness(principal_id=principal)
    harness.port.coordinate(harness.ticket, harness.carrier)
    original = harness.registry.snapshot
    (row,) = original.runtime_principals
    worker = replace(
        row,
        model="gemini-3.5-flash-lite" if drift == "model" else selected.model,
        reasoning=selected.reasoning,
    )
    account = FleetAccountV2(
        selected.account_id,
        "Fixture",
        Provider.GEMINI_API,
        AuthKind.API_KEY,
        SecretState.CONFIGURED,
        LimitState.READY,
        drift != "account",
        None,
        None,
        None,
    )
    snapshot = replace(original, accounts=(account,), runtime_principals=(worker,))
    permission = system_bus.WorkerPermissionReceipt("d" * 64, 413)
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    source._registry = SimpleNamespace(
        _state=SimpleNamespace(_read_private_bytes_locked=lambda *_a, **_kw: b"ledger")
    )
    source._profile = profile_binding() if drift == "profile" else None
    source._binding = PendingStartBinding(
        SPEC,
        snapshot.generation,
        principal,
        BrokerIdentity(principal, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4),
        DirectoryIdentity(1, 2, 0o40700),
        "e" * 64,
        65534,
        65534,
        _EXECUTABLE,
        None,
        gemini_selection=selected,
    )
    source._selection = system_bus._PreparedRootWorkerSelection(
        worker,
        snapshot.generation + (drift == "generation"),
        permission,
        source._profile,
        worker.lease_binding_reference,
        selected,
    )

    def grant(current, ledger, principal_id, receipt):
        assert (current, ledger, principal_id, receipt) == (
            snapshot,
            b"ledger",
            principal,
            permission,
        )
        return worker

    monkeypatch.setattr(system_bus, "require_worker_project_start", grant)
    monkeypatch.setattr(
        enrollment,
        "_read_gemini_enrollments_locked",
        lambda registry: (
            b"fixture",
            {account.account_id: selected.credential_binding_id}
            if drift != "credential"
            else {},
        ),
    )
    if drift is None:
        assert source.require_worker_selection(snapshot) == selected
    else:
        with pytest.raises(
            system_bus.RootSystemBusError, match="root_worker_project_start_unverified"
        ):
            source.require_worker_selection(snapshot)


@pytest.mark.parametrize(
    "drift",
    [None, "symlink", "not_mounted", "wrong_parent", "writable", "inode", "label"],
)
def test_root_leases_only_the_prepared_worker_source_mount(
    monkeypatch, tmp_path, drift
):
    from the_hive import fleet_v1_admission_mount as mounts

    view = tmp_path / "worker-source-c1,c9"
    if drift == "symlink":
        view.symlink_to(tmp_path, target_is_directory=True)
    else:
        view.mkdir()
    observed = view.stat()
    identity = DirectoryIdentity(
        observed.st_dev, observed.st_ino + (drift == "inode"), observed.st_mode
    )
    runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(mounts, "DIRECTORY_PATH", str(tmp_path))
        monkeypatch.setattr(
            mounts.LocalFleetHomeV2Filesystem,
            "mount_id",
            lambda fd: 41 if fd == runtime or drift == "not_mounted" else 42,
        )
        options = ("rw" if drift == "writable" else "ro", "nosuid", "nodev", "noexec")
        monkeypatch.setattr(
            mounts,
            "_mount_table",
            lambda: {
                42: (
                    "42",
                    "43" if drift == "wrong_parent" else "41",
                    "",
                    "/",
                    str(view),
                    options,
                )
            },
        )
        categories = "c1,c5" if drift == "label" else "c1,c9"
        monkeypatch.setattr(
            mounts.os,
            "getxattr",
            lambda *_: f"system_u:object_r:the_hive_review_project_t:s0:{categories}".encode(),
        )
        lease = mounts.lease_worker_project_mount(runtime, "c1,c9", identity)
        if drift:
            with (
                pytest.raises(ValueError, match="root_worker_project_mount_unverified"),
                lease,
            ):
                pytest.fail("unverified mount reached the Worker start")
        else:
            with lease as descriptor:
                assert os.fstat(descriptor).st_ino == identity.ino
            with pytest.raises(OSError):
                os.fstat(descriptor)
    finally:
        os.close(runtime)


@pytest.mark.parametrize("writable", [True, False])
def test_worker_mount_publish_rolls_back_its_exact_mount_when_fsync_fails(
    monkeypatch, tmp_path, writable
):
    from the_hive import fleet_v1_admission_mount as mounts

    source = tmp_path / "source"
    source.mkdir()
    runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
    info = source.stat()
    identity = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
    verified_fd = 97
    rolled_back = []

    def attach(opened_source, _target, *, writable):
        assert opened_source == source_fd
        assert writable is expected_writable
        return 42

    @contextmanager
    def observe(opened_runtime, pair, expected, *, writable):
        assert (opened_runtime, pair, expected, writable) == (
            runtime,
            "c1,c9",
            identity,
            expected_writable,
        )
        yield verified_fd

    def rollback(opened_runtime, pair, expected, *, writable, expected_mount_id):
        assert (opened_runtime, pair, expected, writable) == (
            runtime,
            "c1,c9",
            identity,
            expected_writable,
        )
        rolled_back.append(expected_mount_id)

    def fail_fsync(descriptor):
        assert descriptor == runtime
        raise OSError("fsync failed")

    expected_writable = writable
    try:
        monkeypatch.setattr(mounts, "_require_worker_runtime", lambda fd: None)
        monkeypatch.setattr(
            mounts,
            "_worker_placeholder",
            lambda info: stat.S_IMODE(info.st_mode) == 0o500,
        )
        monkeypatch.setattr(
            mounts.LocalFleetHomeV2Filesystem,
            "mount_id",
            lambda fd: 42 if fd == verified_fd else 41,
        )
        monkeypatch.setattr(
            mounts.os,
            "getxattr",
            lambda *_args: b"system_u:object_r:the_hive_review_project_t:s0:c1,c9",
        )
        monkeypatch.setattr(mounts, "_bind_project_view", attach)
        monkeypatch.setattr(mounts, "lease_worker_project_mount", observe)
        monkeypatch.setattr(mounts, "_remove_worker_project_mount", rollback)
        monkeypatch.setattr(mounts.os, "fsync", fail_fsync)
        with pytest.raises(ValueError, match="root_worker_project_mount_unverified"):
            mounts.publish_worker_project_mount(
                runtime, "c1,c9", source_fd, identity, writable=writable
            )
        assert rolled_back == [42]
    finally:
        os.close(source_fd)
        os.close(runtime)


@pytest.mark.parametrize("writable", [True, False])
@pytest.mark.parametrize("expected_mount_id", [42, None])
def test_worker_mount_unmount_closes_its_view_descriptors(
    monkeypatch, tmp_path, writable, expected_mount_id
):
    from the_hive import fleet_v1_admission_mount as mounts

    view = tmp_path / ("worker-view-c1,c9" if writable else "worker-source-c1,c9")
    view.mkdir(mode=0o500)
    info = view.stat()
    identity = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
    runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    opened_views = []
    unmounted = []
    original_open = os.open

    def open_path(path, flags, *args, **kwargs):
        fd = original_open(path, flags, *args, **kwargs)
        if path == view.name:
            opened_views.append(fd)
        return fd

    def unmount(path):
        assert path == f"/proc/self/fd/{runtime}/{view.name}"
        assert len(opened_views) == (1 if expected_mount_id else 2)
        for descriptor in opened_views:
            with pytest.raises(OSError):
                os.fstat(descriptor)
        unmounted.append(path)

    try:
        monkeypatch.setattr(mounts, "_require_worker_runtime", lambda fd: None)
        monkeypatch.setattr(mounts, "DIRECTORY_PATH", str(tmp_path))
        monkeypatch.setattr(
            mounts,
            "_worker_placeholder",
            lambda info: stat.S_IMODE(info.st_mode) == 0o500,
        )
        monkeypatch.setattr(mounts.os, "open", open_path)
        monkeypatch.setattr(
            mounts.LocalFleetHomeV2Filesystem,
            "mount_id",
            lambda fd: 41 if fd == runtime else 42,
        )
        options = ("rw" if writable else "ro", "nosuid", "nodev", "noexec")
        monkeypatch.setattr(
            mounts,
            "_mount_table",
            lambda: {42: ("42", "41", "", "/", str(view), options)},
        )
        monkeypatch.setattr(
            mounts.os,
            "getxattr",
            lambda *_: b"system_u:object_r:the_hive_review_project_t:s0:c1,c9",
        )
        monkeypatch.setattr(mounts, "_unmount_worker_view", unmount)
        mounts.remove_worker_project_mount(
            runtime,
            "c1,c9",
            identity,
            writable=writable,
            expected_mount_id=expected_mount_id,
        )
        assert len(unmounted) == 1
        assert not view.exists()
    finally:
        os.close(runtime)


def test_worker_mount_rollback_refuses_a_replacement_with_the_same_worktree(
    monkeypatch, tmp_path
):
    from the_hive import fleet_v1_admission_mount as mounts

    view = tmp_path / "worker-source-c1,c9"
    view.mkdir()
    info = view.stat()
    identity = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
    runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(mounts, "_require_worker_runtime", lambda fd: None)
        monkeypatch.setattr(
            mounts.LocalFleetHomeV2Filesystem,
            "mount_id",
            lambda fd: 41 if fd == runtime else 43,
        )
        monkeypatch.setattr(
            mounts,
            "lease_worker_project_mount",
            lambda *_args, **_kwargs: nullcontext(97),
        )
        monkeypatch.setattr(
            mounts.ctypes,
            "CDLL",
            lambda *_args, **_kwargs: pytest.fail("replacement reached unmount"),
        )
        with pytest.raises(ValueError, match="root_worker_project_mount_unverified"):
            mounts.remove_worker_project_mount(
                runtime, "c1,c9", identity, expected_mount_id=42
            )
        assert view.is_dir()
    finally:
        os.close(runtime)


@pytest.mark.parametrize(
    "outcome", ("already_host", "joined", "denied", "wrong_namespace")
)
def test_worker_mount_changes_only_the_dedicated_threads_namespace(
    monkeypatch, outcome
):
    from the_hive import fleet_v1_admission_mount as mounts
    from threading import get_ident

    original_stat = os.stat
    original_open = os.open
    pid1 = original_stat("/proc/thread-self/ns/mnt")
    private = SimpleNamespace(st_dev=pid1.st_dev, st_ino=pid1.st_ino + 1)
    caller = get_ident()
    joined = set()
    events = []

    def stat_namespace(path, *args, **kwargs):
        if path == "/proc/thread-self/ns/mnt":
            return (
                pid1 if outcome == "already_host" or get_ident() in joined else private
            )
        return original_stat(path, *args, **kwargs)

    def unshare(flag):
        assert get_ident() != caller and flag == 0x00000200
        events.append("unshare_fs")
        return 0

    def setns(fd, flag):
        assert get_ident() != caller and flag == 0x00020000
        assert os.path.samestat(os.fstat(fd), pid1)
        events.append("setns")
        if outcome == "denied":
            mounts.ctypes.set_errno(errno.EPERM)
            return -1
        if outcome == "joined":
            joined.add(get_ident())
        return 0

    def publish():
        assert stat_namespace("/proc/thread-self/ns/mnt") == pid1
        assert (get_ident() == caller) == (outcome == "already_host")
        events.append("mount")
        return 42

    monkeypatch.setattr(mounts.os, "stat", stat_namespace)
    monkeypatch.setattr(
        mounts.os,
        "open",
        lambda path, *args, **kwargs: original_open(
            "/proc/thread-self/ns/mnt" if path == "/proc/1/ns/mnt" else path,
            *args,
            **kwargs,
        ),
    )
    monkeypatch.setattr(
        mounts.ctypes,
        "CDLL",
        lambda *_args, **_kw: SimpleNamespace(unshare=unshare, setns=setns),
    )
    if outcome in ("denied", "wrong_namespace"):
        with pytest.raises(
            OSError if outcome == "denied" else mounts.LegacyAdmissionMountError
        ):
            mounts.run_worker_host_mount_operation(publish)
        assert events == ["unshare_fs", "setns"]
    else:
        assert mounts.run_worker_host_mount_operation(publish) == 42
        assert events == (
            ["mount"] if outcome == "already_host" else ["unshare_fs", "setns", "mount"]
        )
    assert get_ident() == caller and caller not in joined


@pytest.mark.parametrize(
    "outcome", ("success", "child_failure", "replaced_mount", "wrong_manifest")
)
def test_native_worker_image_keeps_its_mount_only_for_the_operator_child(
    tmp_path, monkeypatch, outcome
):
    from the_hive import native_worker_project_owner as native
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoffError

    image = tmp_path / "source" / "generation"
    image.mkdir(parents=True)
    raw = b"current manifest"
    (image / ".the-hive-runtime-manifest.json").write_bytes(raw)
    parent = tmp_path / "runtime"
    parent.mkdir()
    uid, gid = os.getuid() or 1000, os.getgid() or 1000
    original_open, original_stat, original_fstat = os.open, Path.lstat, os.fstat
    owner = image.stat()
    mount = {}
    events = []

    def lstat(path):
        found = original_stat(path)
        if path == parent:
            fields = list(found)
            fields[4:6] = [0, 0]
            return os.stat_result(fields)
        return found

    def fstat(fd):
        found = original_fstat(fd)
        if "target" in mount and os.path.samestat(
            found, original_stat(mount["target"].parent)
        ):
            fields = list(found)
            fields[4:6] = [0, gid]
            return os.stat_result(fields)
        if os.getuid() == 0 and found.st_uid == 0:
            fields = list(found)
            fields[4] = uid
            return os.stat_result(fields)
        return found

    def open_path(path, *args, **kwargs):
        return original_open(
            image if path == mount.get("target") else path, *args, **kwargs
        )

    def clone(fd):
        assert os.path.samestat(original_fstat(fd), owner)
        events.append("clone")
        return os.dup(fd)

    def attach(detached, target):
        assert os.path.samestat(original_fstat(detached), owner)
        mount["target"] = Path(os.readlink(f"/proc/self/fd/{target}"))
        mount["id"] = 43
        events.append("attach")
        return mount["id"]

    def unmount(path):
        assert Path(path) == mount["target"] and mount["id"] == 43
        assert stat.S_IMODE(Path(path).parent.stat().st_mode) == 0o700
        del mount["target"]
        events.append("unmount")

    monkeypatch.setattr(native, "_OPERATOR_IMAGE_ROOT", parent)
    monkeypatch.setattr(
        native, "run_worker_host_mount_operation", lambda operation: operation()
    )
    monkeypatch.setattr(native, "_clone_worker_view", clone)
    monkeypatch.setattr(native, "_attach_worker_view", attach)
    monkeypatch.setattr(native, "_unmount_worker_view", unmount)
    monkeypatch.setattr(
        native.LocalFleetHomeV2Filesystem, "mount_id", lambda fd: mount["id"]
    )
    monkeypatch.setattr(native.os, "geteuid", lambda: 0)
    monkeypatch.setattr(native.os, "getegid", lambda: 0)
    monkeypatch.setattr(native.os, "chown", lambda *a, **k: None)
    monkeypatch.setattr(native.os, "open", open_path)
    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(native.os, "fstat", fstat)
    monkeypatch.setattr(
        native.os, "fstatvfs", lambda fd: SimpleNamespace(f_flag=os.ST_RDONLY)
    )

    digest = "sha256:" + (
        sha256(raw).hexdigest() if outcome != "wrong_manifest" else "0" * 64
    )
    image_view = native.lease_worker_operator_image(
        image, uid=uid, gid=gid, manifest_digest=digest
    )

    def child():
        with image_view as view:
            events.append("child")
            assert view == mount["target"] and view.name == image.name
            assert stat.S_IMODE(view.parent.stat().st_mode) == 0o710
            if outcome == "replaced_mount":
                mount["id"] = 44
            if outcome == "child_failure":
                raise RuntimeError("child failed")

    if outcome == "success":
        child()
    else:
        expected = (
            RuntimeError if outcome == "child_failure" else WorkerProjectHandoffError
        )
        with pytest.raises(expected):
            child()
    if outcome == "wrong_manifest":
        assert events == []
    elif outcome == "replaced_mount":
        assert events == ["clone", "attach", "child"]
        assert mount["target"].is_dir()
        assert stat.S_IMODE(mount["target"].parent.stat().st_mode) == 0o700
    else:
        assert events == ["clone", "attach", "child", "unmount"]
        assert list(parent.iterdir()) == []


@pytest.mark.parametrize("writable_view", ["current", "missing", "replaced_file"])
def test_root_worker_start_requires_both_views_before_launch(
    monkeypatch, tmp_path, writable_view
):
    observed_mounts = []
    grants = []
    project = tmp_path / "project"
    project.mkdir()
    target = project / "task.txt"
    target.touch()
    with ExitStack() as held:
        runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        held.callback(os.close, runtime)
        info = os.fstat(runtime)
        directory = DirectoryIdentity(info.st_dev, info.st_ino, stat.S_IFDIR | 0o750)
        project_info = project.stat()
        view = DirectoryIdentity(
            project_info.st_dev, project_info.st_ino, project_info.st_mode
        )
        task = target.stat()
        workspace = system_bus.NativeWorkerWorkspace(
            "/run/the-hive-worker-project",
            (
                (
                    "/run/the-hive-worker-project/task.txt",
                    task.st_dev,
                    task.st_ino,
                    "file",
                ),
            ),
            project,
            (view.dev, view.ino),
        )
        if writable_view == "replaced_file":
            target.rename(project / "retired.txt")
            target.touch()
        stdio = SimpleNamespace(
            worker_project=(view, workspace), directory=directory, group_id=123
        )
        binding = SimpleNamespace(identity=SimpleNamespace(mcs_pair="c1,c9"))
        attempt = SimpleNamespace(
            _stdio=stdio,
            _require_worker_project_grant=lambda *args: grants.append(args),
        )
        monkeypatch.setattr(
            system_bus._NativePid1ProcessOperations,
            "_lease",
            lambda *_args: nullcontext(runtime),
        )
        real_fstat = os.fstat
        monkeypatch.setattr(
            system_bus.os,
            "fstat",
            lambda fd: SimpleNamespace(
                st_dev=info.st_dev,
                st_ino=info.st_ino,
                st_mode=directory.mode,
                st_uid=0,
                st_gid=123,
            )
            if fd == runtime
            else real_fstat(fd),
        )

        @contextmanager
        def mount(fd, mcs_pair, expected, *, writable=False):
            assert (fd, mcs_pair, expected) == (runtime, "c1,c9", view)
            observed_mounts.append(("open", writable))
            if writable and writable_view == "missing":
                raise ValueError("unverified Worker view")
            descriptor = os.open(project, os.O_RDONLY | os.O_DIRECTORY)
            try:
                yield descriptor
            finally:
                os.close(descriptor)
                observed_mounts.append(("close", writable))

        monkeypatch.setattr(system_bus, "lease_worker_project_mount", mount)
        lease = system_bus._RootAgentStartAttempt._lease_worker_project(
            attempt, binding
        )
        if writable_view == "current":
            with lease as workspace:
                assert os.path.samestat(os.fstat(workspace.source_fd), project_info)
                (root_fd,) = workspace.write_root_fds
                assert os.path.samestat(os.fstat(root_fd), task)
                assert observed_mounts == [("open", False), ("open", True)]
            assert observed_mounts[-2:] == [("close", True), ("close", False)]
            with pytest.raises(OSError):
                os.fstat(root_fd)
        else:
            with (
                pytest.raises(
                    system_bus.RootSystemBusError,
                    match="root_worker_project_mount_unverified",
                ),
                lease,
            ):
                pytest.fail(
                    "the launch consumed a Worker with an unverified writable view"
                )
            expected_mounts = [("open", False), ("open", True)]
            if writable_view == "replaced_file":
                expected_mounts.append(("close", True))
            assert observed_mounts == [*expected_mounts, ("close", False)]
        assert grants == [(binding, stdio)]


def test_worker_pool_uses_enabled_accounts_with_dormant_teamleaders():
    snapshot = registry_snapshot()
    account = snapshot.accounts[0]
    principal = snapshot.runtime_principals[0]
    worker_account = replace(
        account,
        account_id="second-account",
        credential_binding_id="hmac-sha256:" + "b" * 64,
    )
    dormant = replace(
        principal,
        principal_id="tl-" + "7" * 32,
        account_id=worker_account.account_id,
        profile_id="GPT2",
        credential_binding_id=worker_account.credential_binding_id,
        enabled=False,
    )
    snapshot = replace(
        snapshot,
        accounts=(account, worker_account),
        runtime_principals=(principal, dormant),
    )
    expected = (
        account.account_id,
        principal.profile_id,
        principal.credential_binding_id,
    )
    other = (
        worker_account.account_id,
        dormant.profile_id,
        dormant.credential_binding_id,
    )

    assert set(system_bus.registered_worker_account_profiles(snapshot)) == {
        expected,
        other,
    }
    for ineligible in (
        replace(worker_account, enabled=False),
        replace(worker_account, credential_binding_id="hmac-sha256:" + "e" * 64),
    ):
        changed = replace(snapshot, accounts=(account, ineligible))
        assert system_bus.registered_worker_account_profiles(changed) == (expected,)


@pytest.mark.parametrize(
    "drift",
    (None, "occupied", "rotated_key", "stale_proof", "new_registry", "not_offered"),
)
def test_root_gemini_pool_reserves_only_an_account_from_the_current_offer(
    monkeypatch, drift
):
    from the_hive.agent_resolver import (
        AgentClassPolicy,
        ModelPolicy,
        ResolutionRequest,
        build_selection_offer,
        resolve_agent_selection,
    )
    from the_hive.fleet_registry import (
        AuthKind,
        FleetAccountV2,
        LimitState,
        Provider,
        SecretState,
    )
    from the_hive import fleet_worker_credential_enrollment as enrollment
    from the_hive import runtime_account_allocator as allocation
    from the_hive.worker_model_resolution import QualifiedGeminiWorkerRoute
    from test_dynamic_worker_coordinator import _build_harness
    from test_runtime_account_allocator import _central_ticket

    principal = "dw-" + "7" * 32
    model = "gemini-3.1-flash-lite"
    classes = (
        AgentClassPolicy(
            "worker.research",
            "ephemeral",
            ("ephemeral",),
            ("gemini",),
            "low",
            "high",
            ("read",),
        ),
    )
    models = (ModelPolicy(model, "gemini", 20, ("low", "high"), ("read",)),)
    options = dict(classes=classes, models=models, available_models={model})
    decision = resolve_agent_selection(ResolutionRequest("read", "simple"), **options)
    offer = build_selection_offer(**options)
    ticket = _central_ticket(
        allocation,
        resolution_decision=decision,
        selection_offer=offer,
        resolver_offer_generation=offer.generation,
    )
    accounts = tuple(
        FleetAccountV2(
            name,
            "Fixture",
            Provider.GEMINI_API,
            AuthKind.API_KEY,
            SecretState.CONFIGURED,
            LimitState.READY,
            True,
            None,
            None,
            None,
        )
        for name in ("gemini-a", "gemini-b")
    )
    snapshot = replace(registry_snapshot(), accounts=accounts, runtime_principals=())
    registry = SimpleNamespace(_lease_current_snapshot=lambda: nullcontext(snapshot))
    now = datetime.now(UTC)
    enrolled = {
        row.account_id: "hmac-sha256:" + digit * 64
        for row, digit in zip(accounts, ("a", "b"), strict=True)
    }
    routes = tuple(
        QualifiedGeminiWorkerRoute(
            row.account_id,
            enrolled[row.account_id],
            model,
            "low",
            snapshot.generation,
            now - timedelta(minutes=1),
            now + timedelta(minutes=2),
        )
        for row in accounts
    )
    current_routes = routes
    monkeypatch.setattr(
        enrollment, "_read_gemini_enrollments_locked", lambda _: (b"fixture", enrolled)
    )

    with closing(system_bus._RootManagedPoolSessions(reconciled_host())) as sessions:
        provider = system_bus._RootWorkerUsageProvider(
            registry,
            sessions,
            lambda: pytest.fail("Gemini must not require Codex Usage"),
            (),
            principal,
            read_gemini_routes=lambda value: tuple(
                replace(row, registry_generation=value.generation)
                for row in current_routes
            ),
        )
        provider._offered_gemini_routes = (
            routes[:1] if drift == "not_offered" else routes
        )
        provider._capacity_deadline_ns = monotonic_ns() + 30_000_000_000
        capacity = provider._issue_worker_capacity(ticket)
        assert capacity.provider_adapter_id == "hive-gemini-worker"

        @contextmanager
        def guard(deadline, *, qualify_profiles):
            assert deadline == provider._capacity_deadline_ns
            assert not qualify_profiles
            yield None

        monkeypatch.setattr(provider, "_lease_worker_capacity", guard)
        if drift == "rotated_key":
            enrolled.clear()
        if drift == "stale_proof":
            current_routes = tuple(replace(row, expires_at=now) for row in routes)
        if drift == "new_registry":
            snapshot = replace(snapshot, generation=snapshot.generation + 1)
        if drift == "not_offered":
            current_routes = routes[1:]
        occupied = (
            sessions.claim(accounts[0].account_id) if drift == "occupied" else None
        )
        provider.bind_allocation_ticket(ticket)
        allocator = allocation.RuntimeAccountAllocator(provider)
        if drift not in (None, "occupied"):
            with pytest.raises(allocation.AllocationDenied):
                allocator.allocate(ticket, capacity)
            assert not sessions._reservations
            return
        lease = allocator.allocate(ticket, capacity)
        receipt = allocator.issue_lease_binding_receipt(lease, ticket, capacity)
        with provider.lease_account_binding(allocator, lease, receipt) as (
            binding,
            reference,
        ):
            selected = binding.gemini_selection
            assert selected.account_id == accounts[1 if occupied else 0].account_id
            assert binding.profile is binding.registered_profile is None
            assert (
                lease.account_binding_digest
                == enrollment.gemini_worker_account_digest(selected)
            )
        harness = _build_harness(principal_id=principal)
        harness.port.coordinate(harness.ticket, harness.carrier)
        (row,) = harness.registry.snapshot.runtime_principals
        worker = replace(
            row,
            model=selected.model,
            reasoning=selected.reasoning,
            lease_binding_reference=reference,
            reservation_lease_binding_reference=reference,
        )
        snapshot = replace(
            snapshot, generation=snapshot.generation + 1, runtime_principals=(worker,)
        )
        pin = system_bus.WorkerPermissionReceipt("d" * 64, 413)
        with provider.lease_worker_selection(
            allocator, lease, receipt, worker, snapshot.generation, pin
        ) as (prepared, bound):
            assert prepared.gemini_selection == selected and prepared.permissions == pin
            assert bound is binding
        enrolled.pop(selected.account_id)
        with pytest.raises(
            system_bus.RootSystemBusError, match="root_worker_model_evidence_changed"
        ):
            with provider.lease_worker_selection(
                allocator, lease, receipt, worker, snapshot.generation, pin
            ):
                pytest.fail("an enrollment was removed before launch")
        allocator.revoke(lease, "confirmed-pre-start-rejection")
        assert allocator.revocation_confirmed(lease)
        if occupied:
            assert sessions.release(accounts[0].account_id, occupied)
        assert not sessions._reservations


@pytest.mark.parametrize(
    "scenario",
    [
        "highest",
        "occupied",
        "uncertified",
        "no_capability",
        "worker_exit",
        "worker_cleanup_failed",
        "worker_cleanup_unconfirmed",
        "broker_shutdown",
        "guarded",
        "guard_release_failed",
        "gpt1_renewed",
        "gpt1_unavailable",
        "credential_rejected_at_expiry",
        "worker_profile_renewed",
        "credential_fallback",
    ],
)
def test_worker_usage_lease_reserves_an_evidenced_account_in_the_shared_pool(
    scenario, tmp_path, monkeypatch
):
    from test_runtime_account_allocator import (
        _central_ticket,
        _unselected_capacity_evidence,
    )
    from the_hive import runtime_account_allocator as allocation

    snapshot = registry_snapshot()
    old = snapshot.accounts[0]
    second = replace(
        old,
        account_id="second-account",
        credential_binding_id="hmac-sha256:" + "b" * 64,
    )
    third = replace(
        old, account_id="third-account", credential_binding_id="hmac-sha256:" + "c" * 64
    )
    snapshot = replace(snapshot, accounts=(old, second, third))
    profiles = tuple(
        (
            account.account_id,
            system_bus.ProfileBinding(profile, account.credential_binding_id),
        )
        for account, profile in zip(
            snapshot.accounts, ("GPT1", "GPT2", "GPT3"), strict=True
        )
    )
    registry = SimpleNamespace(_lease_current_snapshot=lambda: nullcontext(snapshot))
    now = datetime.now(UTC)
    ticket = _central_ticket(allocation)
    capacity = _unselected_capacity_evidence(
        allocation, provider_adapter_id="codex-usage-openai"
    )
    approved = {
        "highest": ("GPT1", "GPT2", "GPT3"),
        "occupied": ("GPT1", "GPT2", "GPT3"),
        "uncertified": ("GPT1", "GPT3"),
        "no_capability": (),
        "worker_profile_renewed": ("GPT1", "GPT2"),
        "credential_fallback": ("GPT1", "GPT2"),
    }.get(scenario, ("GPT1",))
    evidence = UsageEvidenceV2(
        tuple(
            AccountUsageEvidenceV2(
                name,
                (),
                (),
                (),
                CurrentQuotaV2(
                    now - timedelta(minutes=3), now + timedelta(minutes=minutes), quota
                ),
            )
            for name, quota, minutes in (
                ("GPT1", 40.0, 3),
                ("GPT2", 80.0, 3),
                ("GPT3", 99.0, -1),
            )
        ),
        "partial",
        now,
        now,
        tuple(
            PoolAuthorityV2(
                name,
                name,
                "openai",
                ("ephemeral",),
                ("luna",),
                True,
                False,
                False,
                "low",
                "xhigh",
            )
            for name in ("GPT1", "GPT2", "GPT3")
        ),
        ModelInvocabilityProjectionV1(
            "complete",
            "fixture",
            tuple(
                ModelInvocabilityV1(
                    name,
                    ticket.resolution_decision.model,
                    "codex_cli",
                    True,
                    True,
                    True,
                    True,
                )
                for name in approved
            ),
        ),
    )
    host = reconciled_host()
    with closing(system_bus._RootManagedPoolSessions(host)) as sessions:
        held = sessions.claim(second.account_id) if scenario == "occupied" else None
        provider = system_bus._RootWorkerUsageProvider(
            registry,
            sessions,
            lambda: evidence,
            profiles,
            "dw-" + "7" * 32,
        )
        guarded = scenario in {
            "guarded",
            "guard_release_failed",
            "gpt1_renewed",
            "gpt1_unavailable",
            "worker_profile_renewed",
            "credential_fallback",
        }
        renewed = "hmac-sha256:" + "e" * 64
        if guarded:
            provider._capacity_deadline_ns = monotonic_ns() + 30_000_000_000
            capacity = provider._issue_worker_capacity(ticket)
            assert capacity.expires_at_utc <= now + timedelta(minutes=3)

            @contextmanager
            def guard(deadline):
                assert deadline == provider._capacity_deadline_ns
                assert not sessions._reservations
                yield {
                    "gpt1_renewed": {"GPT1": renewed},
                    "gpt1_unavailable": {},
                    "worker_profile_renewed": {
                        "GPT1": old.credential_binding_id,
                        "GPT2": renewed,
                    },
                    "credential_fallback": {"GPT1": old.credential_binding_id},
                }.get(scenario)
                if scenario == "gpt1_unavailable":
                    assert not sessions._reservations
                    return
                assert (
                    second if scenario == "worker_profile_renewed" else old
                ).account_id in sessions._reservations
                if scenario == "guard_release_failed":
                    raise system_bus.RootSystemBusError(
                        "root_worker_capacity_release_unconfirmed"
                    )

            monkeypatch.setattr(provider, "_lease_worker_capacity", guard)
        allocator = allocation.RuntimeAccountAllocator(provider)
        if scenario == "highest":
            assert (
                provider.reserve_capability_atomically(
                    ticket.capability_binding_digest, capacity
                )
                is None
            )
            assert sessions._reservations == {}
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_worker_account_binding_unverified",
            ):
                provider.bind_allocation_ticket(replace(ticket, phase="CLAIMED"))
        provider.bind_allocation_ticket(ticket)
        if scenario == "guard_release_failed":
            with pytest.raises(allocation.AllocationDenied):
                allocator.allocate(ticket, capacity)
            assert not sessions._reservations
            assert provider._binding is None
            return
        if scenario == "highest":
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_worker_account_binding_unverified",
            ):
                provider.bind_allocation_ticket(ticket)
        if scenario in {"no_capability", "gpt1_unavailable"}:
            with pytest.raises(allocation.AllocationDenied):
                allocator.allocate(ticket, capacity)
            assert sessions._reservations == {}
            return
        lease = allocator.allocate(ticket, capacity)
        receipt = allocator.issue_lease_binding_receipt(lease, ticket, capacity)
        expected = second if scenario in {"highest", "worker_profile_renewed"} else old
        expected_profile = "GPT2" if expected is second else "GPT1"
        with provider.lease_account_binding(allocator, lease, receipt) as (
            binding,
            reference,
        ):
            assert binding.account_id == expected.account_id
            assert binding.profile.profile_id == expected_profile
            assert sessions.claim(expected.account_id) is None
            if scenario in {"gpt1_renewed", "worker_profile_renewed"}:
                assert (
                    binding.registered_profile.credential_binding_id
                    == expected.credential_binding_id
                )
                assert binding.profile.credential_binding_id == renewed
                assert lease.profile_binding_digest == provider._digest(
                    "profile", expected_profile, renewed
                )
        if scenario == "credential_rejected_at_expiry":
            expired_time = lease.expires_at_utc + timedelta(seconds=1)
            verification = allocator.verify_lease_binding_receipt(
                receipt,
                expected_lease=lease,
                expected_ticket=ticket,
                expected_capacity_evidence=capacity,
            )
            with monkeypatch.context() as expired:
                expired.setattr(allocation, "_utc_now", lambda: expired_time)
                with pytest.raises(allocation.AllocationDenied):
                    allocator.close_lease_binding_verification(verification)
            with monkeypatch.context() as expired:
                with pytest.raises(allocation.AllocationDenied):
                    with provider.lease_account_binding(allocator, lease, receipt):
                        expired.setattr(allocation, "_utc_now", lambda: expired_time)
            with monkeypatch.context() as expired:
                with pytest.raises(system_bus._WorkerHomeNotPublished):
                    with provider.lease_account_binding(allocator, lease, receipt):
                        expired.setattr(allocation, "_utc_now", lambda: expired_time)
                        raise system_bus._WorkerHomeNotPublished(
                            "Worker credential changed"
                        )
            assert not allocator._active_lease_binding_verifications
            allocator.revoke(lease, "confirmed-pre-start-rejection")
            assert allocator.revocation_confirmed(lease)
            assert not sessions._reservations
            return
        if scenario == "highest":
            from test_dynamic_worker_coordinator import _build_harness

            authority = object.__new__(system_bus.CodexUsageCredentialAuthority)
            qualification = system_bus._OpenAIProfileQualificationInput(
                expected.account_id, "GPT2", "backend-fixture", False
            )
            home = DirectoryIdentity(2, 3, 0o40700)
            calls = []
            staged = object()

            def materialize(owner, entry, profile, home_fd, identity, *, mcs_pair):
                assert owner is authority and entry == qualification
                assert profile == system_bus.ProfileCredentialBinding(
                    "GPT2", binding.profile.credential_binding_id
                )
                assert (home_fd, identity, mcs_pair) == (7, home, MCS)
                calls.append(True)
                return staged

            monkeypatch.setattr(
                system_bus.CodexUsageCredentialAuthority,
                "_materialize_worker_auth",
                materialize,
            )
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_worker_account_binding_unverified",
            ):
                provider.stage_worker_auth(
                    allocator,
                    lease,
                    receipt,
                    authority,
                    (replace(qualification, fleet_account_ref=old.account_id),),
                    7,
                    home,
                    mcs_pair=MCS,
                )
            assert not calls
            assert (
                provider.stage_worker_auth(
                    allocator,
                    lease,
                    receipt,
                    authority,
                    (
                        replace(
                            qualification,
                            fleet_account_ref=old.account_id,
                            profile_id="GPT1",
                            expected_backend_account_id="backend-alt",
                        ),
                        qualification,
                    ),
                    7,
                    home,
                    mcs_pair=MCS,
                )
                is staged
            )
            assert calls == [True]

            harness = _build_harness()
            harness.port.coordinate(harness.ticket, harness.carrier)
            (older_binding,) = harness.registry.snapshot.runtime_principals
            worker = replace(
                older_binding,
                lease_binding_reference=reference,
                reservation_lease_binding_reference=reference,
            )
            pin = system_bus.WorkerPermissionReceipt("d" * 64, 413)
            with provider.lease_worker_selection(
                allocator, lease, receipt, worker, snapshot.generation, pin
            ) as selected:
                root_selection, owner = selected
                assert root_selection.permissions == pin
                assert root_selection.profile == owner.profile
                assert root_selection.profile.profile_id == "GPT2"
            with monkeypatch.context() as scoped:
                scoped.setattr(
                    provider,
                    "_read_usage",
                    lambda: replace(
                        evidence,
                        model_invocability=replace(
                            evidence.model_invocability, status="stale"
                        ),
                    ),
                )
                with (
                    pytest.raises(
                        system_bus.RootSystemBusError,
                        match="root_worker_model_evidence_changed",
                    ),
                    provider.lease_worker_selection(
                        allocator, lease, receipt, worker, snapshot.generation, pin
                    ),
                ):
                    pytest.fail("stale model evidence reached Root launch")
            with (
                pytest.raises(
                    system_bus.RootSystemBusError,
                    match="root_worker_account_binding_unverified",
                ),
                provider.lease_worker_selection(
                    allocator, lease, receipt, older_binding, snapshot.generation, pin
                ),
            ):
                pytest.fail("unrelated credential lease reached Root")
        forged = replace(lease, lease_id="unissued")
        with (
            pytest.raises(allocation.AllocationDenied),
            provider.lease_account_binding(allocator, forged, receipt),
        ):
            pytest.fail("unissued Worker lease reached the account")
        if scenario in {
            "worker_exit",
            "worker_cleanup_failed",
            "worker_cleanup_unconfirmed",
            "broker_shutdown",
        }:
            from the_hive import worktree_lifecycle as lifecycle

            activity = host.begin_principal_or_agent()
            finished = []
            with subprocess.Popen(
                [sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
            ) as process:
                stream, peer = socket.socketpair()
                with peer, ExitStack() as channel:
                    channel.enter_context(stream)
                    pidfd = os.pidfd_open(process.pid)
                    channel.callback(os.close, pidfd)
                    (tmp_path / "cgroup.events").write_bytes(b"populated 0\n")
                    group = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
                    channel.callback(os.close, group)
                    identity = os.fstat(group)
                    post = system_bus.Pid1PostStart(
                        UNIT,
                        INVOCATION.hex(),
                        identity.st_dev,
                        identity.st_ino,
                        GENERATION,
                        monotonic_ns(),
                        _UID,
                        _GID,
                        PidfdIdentity(process.pid, _START_TICKS),
                    )
                    thread = system_bus.NativeCodexManagedThread(
                        "worker-fixture",
                        AgentStartCodexSelection("gpt-5.6-luna", "low"),
                        (),
                        b"",
                    )
                    session = system_bus._RootManagedAgentSession(
                        thread,
                        post,
                        stream,
                        pidfd,
                        channel.pop_all(),
                        worker_cgroup_fd=group,
                        observe_worker_family_end=lambda _deadline: process.poll() == 0,
                        worker_project_identity=(identity.st_dev, identity.st_ino),
                        worker_permissions=system_bus.WorkerPermissionReceipt(
                            "a" * 64, 413
                        ),
                    )
                    boot_id = system_bus._control2_boot_id()
                    use = lifecycle.UseLease(
                        "worker-use",
                        lifecycle.WorktreeBinding(
                            "repo:1:2",
                            tmp_path,
                            tmp_path,
                            identity.st_dev,
                            identity.st_ino,
                            1,
                        ),
                        "dw-" + "7" * 32,
                        "worker-session",
                        "worker-assignment",
                        2,
                        2,
                        lifecycle.ProcessIdentity(os.getpid(), 1, boot_id),
                        lifecycle.RuntimeProcessIdentity(
                            process.pid, _START_TICKS, boot_id, process.pid, "a" * 64
                        ),
                        system_bus.WorkerServiceScopeIdentity(
                            UNIT,
                            f"/system.slice/{UNIT}",
                            post.invocation_id,
                            identity.st_dev,
                            identity.st_ino,
                            boot_id,
                        ),
                        1,
                    )

                    def finish():
                        assert (
                            process.poll() == 0
                            and not allocator.revocation_confirmed(lease)
                        )
                        assert sessions.claim(expected.account_id) is None
                        finished.append(True)
                        if scenario == "worker_cleanup_failed":
                            raise RuntimeError("fixture cleanup failed")
                        if scenario == "worker_cleanup_unconfirmed":
                            return None
                        completion = object.__new__(lifecycle.WorkerUseCompletion)
                        object.__setattr__(completion, "lease", use)
                        object.__setattr__(
                            completion, "_seal", lifecycle._WORKER_USE_COMPLETION_SEAL
                        )
                        return completion

                    try:
                        wrong_use = replace(
                            use,
                            runtime_process=replace(
                                use.runtime_process, pid=process.pid + 1
                            ),
                        )
                        with pytest.raises(
                            system_bus.RootSystemBusError,
                            match="root_worker_account_binding_unverified",
                        ):
                            provider.adopt_worker_session(
                                allocator,
                                lease,
                                receipt,
                                session,
                                activity,
                                use=wrong_use,
                                finish=finish,
                            )
                        confirmation = provider.adopt_worker_session(
                            allocator,
                            lease,
                            receipt,
                            session,
                            activity,
                            use=use,
                            finish=finish,
                        )
                        assert (
                            type(confirmation)
                            is system_bus.WorkerProjectStartConfirmation
                        )
                        assert confirmation.principal_id == use.principal_id
                        assert confirmation.permissions == session.worker_permissions
                        assert confirmation.lease_reference == reference
                        assert sessions.claim(expected.account_id) is None
                        if scenario == "broker_shutdown":
                            with pytest.raises(
                                system_bus.RootSystemBusError,
                                match="root_agent_managed_cleanup_unconfirmed",
                            ):
                                sessions.close()
                            assert process.poll() is None and not finished
                        else:
                            watcher, _ = sessions._watchers[expected.account_id]
                            process.stdin.close()
                            assert process.wait(timeout=3) == 0
                            watcher.join(timeout=3)
                            assert not watcher.is_alive() and finished == [True]
                        assert allocator.revocation_confirmed(lease) is (
                            scenario == "worker_exit"
                        )
                        if scenario == "worker_exit":
                            available = sessions.claim(expected.account_id)
                            assert available is not None
                            assert sessions.release(expected.account_id, available)
                        elif scenario in {
                            "worker_cleanup_failed",
                            "worker_cleanup_unconfirmed",
                        }:
                            assert sessions.claim(expected.account_id) is None
                            with pytest.raises(
                                system_bus.RootSystemBusError,
                                match="root_agent_managed_cleanup_unconfirmed",
                            ):
                                sessions.close()
                    finally:
                        session.close()
                        process.stdin.close()
            return
        allocator.revoke(lease, "fixture complete")
        assert allocator.revocation_confirmed(lease)
        reservation = sessions.claim(expected.account_id)
        assert reservation is not None
        assert sessions.release(expected.account_id, reservation)
        if held is not None:
            assert sessions.release(second.account_id, held)


@pytest.mark.parametrize(
    "outcome",
    (
        "adopted",
        "binding_failed",
        "allocation_expired",
        "return_denied",
        "running_unconfirmed",
        "foreign_origin",
        "exited_after_claim",
        "exited_after_reserve",
        "scope_changed",
    ),
)
def test_root_worker_start_hands_the_exact_grant_to_launch_and_lifecycle(
    tmp_path, monkeypatch, outcome
):
    from test_dynamic_worker_coordinator import _build_harness
    from the_hive import worktree_lifecycle as lifecycle

    root = system_bus
    harness = _build_harness()
    permission_bytes = b"granted worker permissions"
    permissions = root.WorkerPermissionReceipt(
        sha256(permission_bytes).hexdigest(), len(permission_bytes)
    )
    original = harness.projection_port.project
    object.__setattr__(
        harness.projection_port,
        "project",
        lambda ticket, resolution, credentials: (
            harness.module.WorkerStartProjection(
                ticket, original(ticket, resolution, credentials), permissions
            )
        ),
    )
    coordinate = type(harness.port).coordinate
    reserved = None
    provider = object.__new__(root._RootWorkerUsageProvider)
    host = reconciled_host()
    provider._principal_id = harness.port.principal_id
    provider.adapter_id = harness.adapter.adapter_id
    monkeypatch.setattr(harness.allocator, "_provider_adapter", provider)
    origin = root.GatewaySocketPeer(18, 65534, 65534, 1, 3)
    calls = []
    handoff = {}
    request_socket = object()
    dispatcher, authority, package = object(), object(), object()
    claimed = False
    order = root.TeamleadWorkerOrder(
        "b5-3-request", "codex-master", harness.ticket.work_package_id, 7
    )

    def claim_order(ledger, seen_order, *, dispatcher, authority, teamlead, resolve):
        nonlocal claimed
        assert (
            ledger is harness.ledger
            and seen_order == order
            and teamlead == harness.teamlead
        )
        assert (dispatcher, authority) == (options["dispatcher"], options["authority"])
        assert resolve(package) == (harness.carrier, False)
        assert (
            ledger.read(harness.ticket.request_id).phase
            is harness.module.SpawnPhase.CLAIMED
        )
        claimed = True
        return harness.ticket, harness.carrier

    def require_scope(ledger, ticket, **binding):
        assert ledger is harness.ledger and ticket is reserved._attempt.ticket
        assert binding == dict(
            dispatcher=dispatcher,
            authority=authority,
            repo_id=order.repo_id,
            expected_version=order.expected_version,
            teamlead=harness.teamlead,
            running=ticket.phase is harness.module.SpawnPhase.RUNNING,
        )
        if outcome == "scope_changed":
            raise root.SpawnDenied("teamlead assignment scope changed")

    monkeypatch.setattr(type(harness.ledger), "claim_teamlead_order", claim_order)
    monkeypatch.setattr(
        type(harness.ledger), "require_current_teamlead_assignment", require_scope
    )

    def reserve(port, ticket, resolution):
        nonlocal reserved
        assert port is harness.port
        with monkeypatch.context() as scoped:
            scoped.setattr(harness.allocator, "_provider_adapter", harness.adapter)
            reserved = coordinate(port, ticket, resolution)
        return reserved

    monkeypatch.setattr(type(harness.port), "coordinate", reserve)

    def require_origin(teamlead_id, seen_origin, origin_fd):
        assert (teamlead_id, seen_origin, origin_fd) == (
            harness.teamlead.principal_id,
            origin,
            12,
        )
        if (
            outcome == "foreign_origin"
            or (outcome == "exited_after_claim" and claimed)
            or (outcome == "exited_after_reserve" and reserved is not None)
        ):
            raise root.RootSystemBusError("root_worker_requester_unverified")

    @contextmanager
    def lease_order(channel, teamlead_id, *, deadline_ns):
        assert channel is request_socket and deadline_ns == 500
        require_origin(teamlead_id, origin, 12)
        yield root._AcceptedWorkerOrder(
            order, teamlead_id, origin, 12, provider._sessions
        )

    provider._sessions = SimpleNamespace(
        _host=host,
        require_teamlead_origin=require_origin,
        lease_worker_order=lease_order,
    )
    bound_use = lifecycle.UseLease(
        "worker-use",
        lifecycle.WorktreeBinding("repo:1:2", tmp_path, tmp_path, 7, 8, 1),
        provider._principal_id,
        "worker-session",
        harness.ticket.work_package_id,
        2,
        2,
        lifecycle._current_process_identity(),
        None,
        None,
        1,
    )

    @contextmanager
    def selection(self, allocator, lease, receipt, worker, generation, pin):
        assert (
            self is provider and allocator is harness.allocator and pin == permissions
        )
        account = reserved._attempt.lease_binding
        assert (lease, receipt) == (account.lease, account.receipt)
        assert generation == harness.registry.snapshot.generation
        profile = root.ProfileBinding("GPT1", "hmac-sha256:" + "a" * 64)
        yield (
            root._PreparedRootWorkerSelection(
                worker,
                generation,
                pin,
                profile,
                worker.lease_binding_reference,
            ),
            None,
        )
        if outcome in {"allocation_expired", "return_denied"}:
            raise root.AllocationDenied("runtime account allocation denied")

    def launch(selected, proof, origin_pidfd, activity):
        proof.require_current()
        assert proof.selection is selected and proof.worker == origin
        assert origin_pidfd == 12
        assert harness.port.granted_worker(reserved) == selected.principal
        receiver = object()
        forwarded = []
        binding = PendingStartBinding(
            None,
            selected.registry_generation,
            bound_use.principal_id,
            SimpleNamespace(mcs_pair="c1,c9"),
            None,
            "prepared",
            0,
            0,
            None,
            None,
        )
        runner_units = object()
        prepared, project, workspace, plan_entries = (
            object(),
            object(),
            object(),
            object(),
        )

        def send(channel, lease, owner_fd, receiver_fd, home_pin, plan, *, deadline_ns):
            assert (
                channel,
                lease,
                owner_fd,
                receiver_fd,
                home_pin,
                plan,
                deadline_ns,
            ) == (
                receiver,
                bound_use,
                41,
                42,
                b"owner home pin",
                permission_bytes,
                500,
            )
            forwarded.append(lease)

        def receive(channel, receiver_fd, *, deadline_ns):
            assert (channel, receiver_fd, deadline_ns) == (receiver, 42, 500)
            return b"prepared for this lease"

        def bind_prepared(raw, lease, pending, selected_host, selected_runner):
            assert (raw, lease, pending, selected_host, selected_runner) == (
                b"prepared for this lease",
                bound_use,
                binding,
                host,
                runner_units,
            )
            return prepared, project

        with monkeypatch.context() as scoped:
            from the_hive import fleet_worker_project_permissions

            @contextmanager
            def project_receiver(*, deadline_ns):
                assert deadline_ns == 500
                yield receiver, 42

            scoped.setattr(root, "_lease_worker_project_receiver", project_receiver)
            scoped.setattr(
                boot_owner,
                "_encode_worker_project_home",
                lambda _binding, _home: b"owner home pin",
            )
            scoped.setattr(root, "send_worker_project_handoff", send)
            scoped.setattr(root, "receive_worker_project_prepared", receive)
            scoped.setattr(root, "_bind_worker_project_prepared", bind_prepared)
            scoped.setattr(
                fleet_worker_project_permissions,
                "_decode_worker_permission_plan",
                lambda raw, lease, pair: plan_entries,
            )

            def mount_view(fd, pair, expected):
                assert (fd, pair, expected) == (43, "c1,c9", project)
                return nullcontext(44)

            def workspace_for_view(lease, plan, pair, fd):
                assert (lease, plan, pair, fd) == (bound_use, plan_entries, "c1,c9", 44)
                return workspace

            scoped.setattr(root, "lease_worker_project_mount", mount_view)
            scoped.setattr(
                root.NativeWorkerWorkspace, "from_project_view", workspace_for_view
            )
            options = dict(
                binding=binding,
                host=host,
                runner_units=runner_units,
                runtime_fd=43,
                deadline_ns=500,
            )
            with pytest.raises(
                root.RootSystemBusError, match="root_worker_project_start_unverified"
            ):
                proof.handoff_project(
                    replace(bound_use, assignment_id="other"),
                    41,
                    permission_bytes,
                    **options,
                )
            with pytest.raises(
                root.RootSystemBusError, match="root_worker_project_start_unverified"
            ):
                proof.handoff_project(bound_use, 41, b"wrong plan", **options)
            assert not forwarded
            assert proof.handoff_project(
                bound_use, 41, permission_bytes, **options
            ) == (prepared, (project, workspace))
            assert forwarded == [bound_use]
        calls.append("launch")
        handoff["activity"] = activity
        worker = selected.principal
        thread = root.NativeCodexManagedThread(
            "worker-fixture",
            AgentStartCodexSelection(worker.model, worker.reasoning),
            (),
            b"",
        )
        resources = ExitStack()
        resources.callback(calls.append, "closed")

        def submit_task():
            assert (
                harness.ledger.read(harness.ticket.request_id).phase
                is harness.module.SpawnPhase.RUNNING
            )
            proof.require_current(running=True)
            calls.append("submit")

        session = root._RootManagedAgentSession(
            thread,
            object(),
            object(),
            10,
            resources,
            worker_cgroup_fd=11,
            worker_permissions=permissions,
            submit_worker_task=submit_task,
        )
        if outcome in {"allocation_expired", "return_denied"}:

            def return_project(*, recover_quarantined):
                assert recover_quarantined is True
                assert (
                    harness.ledger.read(harness.ticket.request_id).phase
                    is root.SpawnPhase.QUARANTINED
                )
                calls.append("returned")
                if outcome == "return_denied":
                    raise root.RootSystemBusError(
                        "root_worker_project_return_unverified"
                    )
                return lifecycle.WorkerUseCompletion._issue(bound_use)

            session.stream = SimpleNamespace(shutdown=lambda _: None)
            session.stop_failed_worker = lambda _: calls.append("stopped")
            session.worker_use = bound_use
            session.finish_worker_project = return_project
        return session

    def bind(_post, pidfd, group_fd):
        assert (pidfd, group_fd) == (10, 11)
        calls.append("bind")
        if outcome == "binding_failed":
            raise RuntimeError("worktree owner declined the binding")
        return bound_use

    def adopt(self, allocator, lease, receipt, session, activity, *, use, finish):
        assert self is provider and allocator is harness.allocator
        assert use is bound_use and activity is handoff["activity"]
        calls.append("adopt")
        session._adopted = True
        handoff["finish"] = finish
        worker = harness.port.granted_worker(reserved)
        return root.WorkerProjectStartConfirmation._issue(
            worker.principal_id,
            worker.lease_binding_reference,
            permissions,
        )

    monkeypatch.setattr(
        root._RootWorkerUsageProvider, "lease_worker_selection", selection
    )
    monkeypatch.setattr(root._RootWorkerUsageProvider, "adopt_worker_session", adopt)
    if outcome == "running_unconfirmed":
        advance = harness.module.DynamicWorkerPreStartPortV1.advance_start

        def decline_running(self, receipt, phase, **options):
            return (
                False
                if phase is harness.module.SpawnPhase.RUNNING
                else advance(self, receipt, phase, **options)
            )

        monkeypatch.setattr(
            harness.module.DynamicWorkerPreStartPortV1, "advance_start", decline_running
        )

    def finish(use):
        assert use is bound_use
        assert (
            harness.ledger.read(harness.ticket.request_id).phase
            is harness.module.SpawnPhase.RUNNING
        )
        calls.append("finish")
        proof = object.__new__(lifecycle.WorkerUseCompletion)
        object.__setattr__(proof, "_seal", lifecycle._WORKER_USE_COMPLETION_SEAL)
        object.__setattr__(proof, "lease", bound_use)
        return proof

    def retire(worker, proof, *, recover_quarantined=False):
        assert worker.principal_id == provider._principal_id and proof.confirms(
            bound_use
        )
        phase = (
            root.SpawnPhase.QUARANTINED
            if recover_quarantined
            else root.SpawnPhase.STOPPED
        )
        assert harness.ledger.read(harness.ticket.request_id).phase is phase
        calls.append("retired")

    provider._registry = SimpleNamespace(retire_completed_worker=retire)
    if outcome in {"allocation_expired", "return_denied"}:

        def revoke(allocator, lease, reason):
            assert allocator is harness.allocator
            assert lease is reserved._attempt.lease_binding.lease
            assert reason == "quarantined-worker-returned"
            calls.append("revoked")

        monkeypatch.setattr(type(harness.allocator), "revoke", revoke)
        monkeypatch.setattr(
            type(harness.allocator),
            "revocation_confirmed",
            lambda *_: calls[-1] == "revoked",
        )

    def prepare(_receipt):
        assert outcome not in {"exited_after_reserve", "scope_changed"}
        return True

    def resolve(seen_package):
        assert seen_package is package
        return harness.carrier, False

    def coordinator(teamlead, **_ports):
        assert teamlead == harness.teamlead
        return harness.port

    monkeypatch.setattr(provider, "coordinator", coordinator)
    options = dict(
        request_socket=request_socket,
        deadline_ns=500,
        dispatcher=dispatcher,
        authority=authority,
        resolve=resolve,
        delegable_classes=frozenset({"worker.research"}),
        issue_capacity=lambda _offer: None,
        projection=harness.projection_port,
        home=harness.home_port,
        prepare=prepare,
        launch=launch,
        bind_use=bind,
        finish_use=finish,
    )
    if outcome in {"foreign_origin", "exited_after_claim"}:
        with pytest.raises(
            root.RootSystemBusError, match="root_worker_requester_unverified"
        ):
            provider.start_worker(harness.teamlead, **options)
        expected = (
            harness.module.SpawnPhase.DENIED
            if claimed
            else harness.module.SpawnPhase.CLAIMED
        )
        assert harness.ledger.read(harness.ticket.request_id).phase is expected
        assert reserved is None
        assert not calls
        return
    result = provider.start_worker(harness.teamlead, **options)
    if outcome in {"exited_after_reserve", "scope_changed"}:
        assert result == {
            "status": "not_started",
            "reason": "dynamic_worker_prepare_failed",
        }
        assert not calls
        return
    if outcome == "binding_failed":
        assert result["status"] == "quarantined"
        assert calls == ["launch", "bind", "closed"]
    elif outcome == "allocation_expired":
        assert result["status"] == "quarantined"
        assert calls == [
            "launch",
            "stopped",
            "closed",
            "returned",
            "retired",
            "revoked",
        ]
    elif outcome == "return_denied":
        assert result["status"] == "quarantined"
        assert calls == ["launch", "stopped", "closed", "returned"]
    else:
        try:
            if outcome == "adopted":
                assert result["status"] == "started"
                handoff["finish"]()
                assert calls == [
                    "launch",
                    "bind",
                    "adopt",
                    "submit",
                    "finish",
                    "retired",
                ]
            else:
                assert result["status"] == "quarantined"
                with pytest.raises(
                    root.RootSystemBusError,
                    match="root_agent_managed_cleanup_unconfirmed",
                ):
                    handoff["finish"]()
                assert calls == ["launch", "bind", "adopt"]
        finally:
            host.end_principal_or_agent(handoff["activity"])


@pytest.mark.parametrize(
    "mode",
    ("verified", "foreign_peer", "wrong_unit", "restarted", "restarted_after_reply"),
)
def test_worker_project_receiver_matches_the_current_pid1_service(
    tmp_path, monkeypatch, mode
):
    root = system_bus
    pid = os.getpid()
    initial = root._Pid1ServiceObservation(
        "/org/freedesktop/systemd1/unit/native",
        "a" * 32,
        pid,
        f"/system.slice/{root._NATIVE_MCP_UNIT}",
        100,
    )
    observations = []
    checked = []
    receipts = []
    process = root._NativePid1ProcessOperations()

    def observe(unit, _deadline):
        assert unit == root._NATIVE_MCP_UNIT
        observations.append(unit)
        if mode == "wrong_unit":
            return replace(initial, control_group="/system.slice/foreign.service")
        if (mode == "restarted" and len(observations) > 1) or (
            mode == "restarted_after_reply" and len(observations) > 2
        ):
            return replace(initial, invocation_id="b" * 32)
        return initial

    def check_unit(fd, unit, expected, _deadline):
        assert unit == root._NATIVE_MCP_UNIT and expected == initial
        assert root.pidfs_identity(fd) == root.pidfs_identity(known_pidfd)
        checked.append(fd)

    bus = SimpleNamespace(call_blocking=lambda *_args, **_kw: ":1.3")
    observer = SimpleNamespace(
        _process=process,
        _check_owner=lambda _: None,
        _service=observe,
        _check_pidfd_unit=check_unit,
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(root, "ROOT_WORKER_PROJECT_SOCKET", "project.sock")
    monkeypatch.setattr(
        root._RootAgentStartAttempt,
        "_lease_native_system_bus",
        lambda: nullcontext(bus),
    )
    monkeypatch.setattr(root, "_Pid1StartObserver", lambda *_args: observer)
    monkeypatch.setattr(
        root._ConnectedSeqpacketSocketOptions,
        "selinux_enforcing",
        lambda _options: True,
    )
    monkeypatch.setattr(
        root._ConnectedSeqpacketSocketOptions,
        "peer_credentials",
        lambda _options: (pid + (mode == "foreign_peer"), 0, 0),
    )
    monkeypatch.setattr(root, "_require_project_owner_peer", lambda _connection: None)
    known_pidfd = os.pidfd_open(pid)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind("project.sock")
            listener.listen(1)

            def invoke():
                with root._lease_worker_project_receiver(
                    deadline_ns=monotonic_ns() + 2_000_000_000
                ) as (channel, fd):
                    assert channel.getpeername() == "project.sock"
                    assert root.pidfs_identity(fd) == root.pidfs_identity(known_pidfd)
                    receipts.append((channel, fd))

            if mode == "verified":
                invoke()
                assert len(checked) == 2
            else:
                with pytest.raises(
                    root.RootSystemBusError,
                    match="root_worker_project_receiver_unverified",
                ):
                    invoke()
                assert len(checked) == (1 if mode == "restarted_after_reply" else 0)
            for channel, fd in receipts:
                assert channel.fileno() == -1
                with pytest.raises(OSError, match="Bad file descriptor"):
                    os.fstat(fd)
    finally:
        os.close(known_pidfd)


@pytest.mark.parametrize(
    "process_end,family_end", [(True, True), (False, False), (True, False)]
)
def test_worker_watch_requires_runtime_end_after_readback_disconnect(
    monkeypatch, process_end, family_end
):
    root = system_bus
    activity = object()
    events = []
    errors = []

    def collect(_cancelled):
        raise root.NativeCodexReadbackError("native_codex_readback_unconfirmed")

    def shutdown(how):
        assert how == socket.SHUT_WR
        raise BrokenPipeError()

    def require_family(_session, _stop):
        events.append("family")
        if not family_end:
            raise root.RootSystemBusError("root_agent_managed_cleanup_unconfirmed")

    host = SimpleNamespace(end_principal_or_agent=lambda ended: events.append(ended))
    sessions = root._RootManagedPoolSessions(host)
    session = SimpleNamespace(
        confirm_worker_exit=lambda: events.append("return"),
        collect_review=None,
        collect_worker=collect,
        stream=SimpleNamespace(shutdown=shutdown),
        pending_delivery=None,
        close=lambda: events.append("close"),
    )
    monkeypatch.setattr(root, "_report_control2_failure", errors.append)
    monkeypatch.setattr(root, "_require_worker_family_exit", require_family)
    monkeypatch.setattr(sessions, "_wait_managed_exit", lambda _session: process_end)
    sessions._watchers["account"] = None, session
    try:
        sessions._watch("account", session, activity)
        expected = ["family"] if process_end else []
        expected.append("close")
        if family_end:
            expected.extend(("return", activity))
        assert events == expected
        assert ("account" in sessions._watchers) is not family_end
        assert [type(error) for error in errors[:2]] == [
            root.NativeCodexReadbackError,
            BrokenPipeError,
        ]
        assert len(errors) == (2 if family_end else 3)
    finally:
        sessions._watchers.clear()
        sessions.close()


@pytest.mark.parametrize(
    "mode",
    (
        "authorized",
        "deadline",
        "future_deadline",
        "expired",
        "request_id",
        "foreign_sender",
        "oversize",
        "permissive",
        "no_passcred",
    ),
)
def test_worker_order_uses_original_socket_pidfd_and_packet_credentials(
    monkeypatch, mode
):
    from the_hive import fleet_worker_order_ingress as ingress

    root = system_bus
    sessions = root._RootManagedPoolSessions(reconciled_host())
    checked = []
    principal = "tl-" + "7" * 32
    real_process = root._NativePid1ProcessOperations()

    def require(teamlead, peer, fd):
        assert teamlead == principal
        assert (peer.pid, peer.uid, peer.gid) == (os.getpid(), os.getuid(), os.getgid())
        assert (peer.pidfs_device, peer.pidfs_inode) == root.pidfs_identity(fd)
        real_process.require_alive(fd)
        checked.append(fd)

    monkeypatch.setattr(sessions, "require_teamlead_origin", require)
    monkeypatch.setattr(
        root._NativePid1ProcessOperations,
        "selinux_enforcing",
        lambda self: mode != "permissive",
    )
    tx, rx = socket.socketpair(type=socket.SOCK_SEQPACKET)
    order = root.TeamleadWorkerOrder(
        "worker-request" if mode == "request_id" else "1" * 32,
        "codex-master",
        "workpackage-one",
        7,
    )
    now = monotonic_ns()
    maximum_deadline = now + 5_000_000_000
    requested_deadline = {
        "deadline": now + 2_500_000_000,
        "future_deadline": now + 10_000_000_000,
        "expired": now - 1,
    }.get(mode)
    try:
        with tx, rx:
            if mode != "no_passcred":
                rx.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            if mode == "foreign_sender":
                subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        "import os,sys; os.write(int(sys.argv[1]), b'foreign order')",
                        str(tx.fileno()),
                    ],
                    pass_fds=(tx.fileno(),),
                    check=True,
                )
            else:
                packet = order.encode()
                if requested_deadline is not None:
                    packet = (
                        ingress._DEADLINE_HEADER.pack(
                            ingress._DEADLINE_MARKER, requested_deadline
                        )
                        + packet
                    )
                if mode == "oversize":
                    packet = b"x" * (ingress.WORKER_ORDER_PACKET_MAX_BYTES + 1)
                tx.send(packet)
            lease = sessions.lease_worker_order(
                rx, principal, deadline_ns=maximum_deadline
            )
            if mode in {"authorized", "deadline", "future_deadline"}:
                with lease as request:
                    assert request.order == order and request.peer.pid == os.getpid()
                    assert checked == [request.pidfd, request.pidfd]
                    assert not os.get_inheritable(request.pidfd)
                    assert request.deadline_ns == min(
                        requested_deadline or maximum_deadline, maximum_deadline
                    )
            else:
                with pytest.raises(
                    root.RootSystemBusError, match="root_worker_requester_unverified"
                ):
                    with lease:
                        pytest.fail("unverified Worker order admitted")
                assert len(checked) == (
                    0
                    if mode in {"permissive", "no_passcred"}
                    else 2
                    if mode in {"request_id", "expired"}
                    else 1
                )
            for fd in set(checked):
                with pytest.raises(OSError, match="Bad file descriptor"):
                    os.fstat(fd)
    finally:
        sessions.close()


@pytest.mark.parametrize(
    "drift", (None, "principal", "pidfd", "cgroup", "inode", "label", "peer_exited")
)
def test_worker_origin_must_belong_to_the_live_adopted_teamlead_unit(
    monkeypatch, drift
):
    root = system_bus
    sessions = root._RootManagedPoolSessions(reconciled_host())
    principal = "tl-" + "7" * 32
    identity = BrokerIdentity(principal, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4)
    peer = root.GatewaySocketPeer(18, 65534, 65534, 1, 3)
    post = root.Pid1PostStart(
        UNIT,
        INVOCATION.hex(),
        5,
        6,
        GENERATION,
        monotonic_ns(),
        peer.uid,
        peer.gid,
        PidfdIdentity(17, _START_TICKS),
    )
    session = root._RootManagedAgentSession(
        object(),
        post,
        object(),
        12,
        ExitStack(),
        teamlead_identity=identity,
        teamlead_scope=("codex-master", "queen-codex-master"),
    )
    sessions._watchers["account"] = (object(), session)
    group = f"/system.slice/{UNIT}"
    observed = root._Pid1StartProcObservation(
        19,
        peer.uid,
        peer.gid,
        "/system.slice/foreign.service" if drift == "cgroup" else group,
    )
    pidfd_reads = []

    def require_pidfd(fd, pid):
        pidfd_reads.append((fd, pid))
        if drift == "peer_exited" and pidfd_reads.count((11, peer.pid)) == 2:
            raise root.RootSystemBusError("peer_exited")

    process = SimpleNamespace(
        lease_proc_root=lambda: nullcontext(30),
        lease_proc_pid=lambda fd, pid: nullcontext(31),
        lease_cgroup_root=lambda: nullcontext(32),
        lease_cgroup=lambda fd, path: nullcontext(33),
        read_pid1_start_proc=lambda fd: observed,
        cgroup_identity=lambda fd: (5, 7 if drift == "inode" else 6),
        read_proc_label=lambda fd: (
            b"system_u:system_r:the_hive_agent_t:s0:c0,c1023"
            if drift == "label"
            else f"system_u:system_r:the_hive_agent_t:s0:{MCS}".encode()
        ),
    )
    monkeypatch.setattr(root, "_require_control2_pidfd", require_pidfd)
    monkeypatch.setattr(
        root, "pidfs_identity", lambda fd: (1, 4 if drift == "pidfd" else 3)
    )
    monkeypatch.setattr(root, "_NativePid1ProcessOperations", lambda: process)
    try:
        requester = "tl-" + "8" * 32 if drift == "principal" else principal
        if drift:
            with pytest.raises(root.RootSystemBusError):
                sessions.require_teamlead_origin(requester, peer, 11)
        else:
            assert (
                sessions.require_teamlead_origin(requester, peer, 11)
                == session.teamlead_scope
            )
            assert pidfd_reads == [(11, peer.pid), (12, post.main_process.pid)] * 2
            assert sessions._identify_worker_order_teamlead(peer, 11) == requester
    finally:
        sessions._watchers.clear()
        sessions.close()


@pytest.mark.parametrize("existing_ticket", (False, True))
def test_native_worker_order_requires_a_fresh_claim_to_report_not_started(
    monkeypatch, capsys, existing_ticket
):
    from the_hive.worker_model_resolution import WorkerPoolUnavailable

    root = system_bus
    provider = object.__new__(root._RootWorkerUsageProvider)
    provider._principal_id = "dw-" + "7" * 32
    provider._profiles = ()
    order = root.TeamleadWorkerOrder("1" * 32, "codex-master", "workpackage-one", 7)
    principal = "tl-" + "7" * 32
    origin = root.GatewaySocketPeer(18, 65534, 65534, 1, 3)
    package = object()
    approval = SimpleNamespace(
        worker_id=provider._principal_id,
        profile_usage_accounts=(),
        teamlead=object(),
        package=package,
    )
    requester_checks = []

    def require_origin(source, peer, pidfd):
        assert (source, peer, pidfd) == (principal, origin, 12)
        requester_checks.append(source)

    def read_assignment(request, *, deadline_ns):
        assert request is accepted and deadline_ns == 500
        return approval

    provider._sessions = SimpleNamespace(
        require_teamlead_origin=require_origin,
        read_worker_assignment=read_assignment,
    )
    accepted = root._AcceptedWorkerOrder(
        order, principal, origin, 12, provider._sessions
    )

    def read_ticket(request_id):
        assert request_id == root.teamlead_assignment_request_id(order.request_id)
        return object() if existing_ticket else None

    def unexpected(*_args, **_kwargs):
        pytest.fail(
            "No assignment, capacity request or launch is allowed without a pool offer"
        )

    ledger = SimpleNamespace(read=read_ticket, _insert_teamlead_assignment=unexpected)
    monkeypatch.setattr(
        provider,
        "coordinator",
        lambda *_args, **_kwargs: SimpleNamespace(ledger=ledger),
    )
    monkeypatch.setattr(
        provider, "_require_worker_teamlead_enabled", lambda source: None
    )

    def resolve(seen_package):
        assert seen_package is package
        raise WorkerPoolUnavailable("worker_pool_selection_unavailable")

    args = dict(
        accepted_order=accepted,
        deadline_ns=500,
        resolve=resolve,
        delegable_classes=frozenset({"arbeitsbiene"}),
        issue_capacity=unexpected,
        projection=object(),
        home=object(),
        prepare=unexpected,
        launch=unexpected,
    )
    if existing_ticket:
        with pytest.raises(
            WorkerPoolUnavailable, match="worker_pool_selection_unavailable"
        ):
            provider.start_worker(**args)
        assert capsys.readouterr().err == ""
    else:
        assert provider.start_worker(**args) == {
            "status": "not_started",
            "reason": "worker_pool_selection_unavailable",
        }
        assert (
            capsys.readouterr().err
            == "HIVE_CONTROL2_FAILURE worker_pool_selection_unavailable\n"
        )
    assert requester_checks == [principal, principal]


@pytest.mark.parametrize("rolled_back", (False, True))
def test_native_worker_disk_denial_requires_confirmed_rollback(
    monkeypatch, rolled_back
):
    root = system_bus
    provider = object.__new__(root._RootWorkerUsageProvider)
    provider._principal_id = "dw-" + "7" * 32
    provider._profiles = ()
    order = root.TeamleadWorkerOrder("1" * 32, "codex-master", "workpackage-one", 7)
    principal = "tl-" + "7" * 32
    origin = root.GatewaySocketPeer(18, 65534, 65534, 1, 3)
    teamlead, package, resolution = object(), object(), object()
    approval = SimpleNamespace(
        worker_id=provider._principal_id,
        profile_usage_accounts=(),
        teamlead=teamlead,
        package=package,
        topic_digest="sha256:" + "2" * 64,
    )
    requester_checks = []
    provider._sessions = SimpleNamespace(
        require_teamlead_origin=lambda *_: requester_checks.append(True),
        read_worker_assignment=lambda *_, **_options: approval,
    )
    accepted = root._AcceptedWorkerOrder(
        order, principal, origin, 12, provider._sessions
    )
    request_id = root.teamlead_assignment_request_id(order.request_id)
    ticket = SimpleNamespace(request_id=request_id, ticket_id="ticket", fence_epoch=1)

    def coordinate(seen_ticket, seen_resolution):
        assert seen_ticket is ticket and seen_resolution is resolution
        try:
            raise root.WorkerProjectDiskReserveUnavailable()
        except root.WorkerProjectDiskReserveUnavailable as error:
            raise root.DynamicWorkerCoordinatorDenied("not coordinated") from error

    def unexpected(*_args, **_kwargs):
        pytest.fail(
            "A Worker must not start after the project owner refuses its worktree"
        )

    def read_ticket(seen_request_id):
        assert seen_request_id == request_id
        return SimpleNamespace(
            ticket_id=ticket.ticket_id,
            fence_epoch=ticket.fence_epoch,
            phase=root.SpawnPhase.ROLLED_BACK
            if rolled_back
            else root.SpawnPhase.QUARANTINED,
        )

    ledger = SimpleNamespace(
        read=read_ticket,
        _insert_teamlead_assignment=lambda *_: (ticket, resolution),
    )
    coordinator = SimpleNamespace(
        teamlead=teamlead, ledger=ledger, coordinate=coordinate
    )
    monkeypatch.setattr(provider, "coordinator", lambda *_, **_options: coordinator)
    monkeypatch.setattr(provider, "_require_worker_teamlead_enabled", lambda _: None)
    args = dict(
        accepted_order=accepted,
        deadline_ns=500,
        resolve=lambda _: (resolution, False),
        delegable_classes=frozenset({"arbeitsbiene"}),
        issue_capacity=unexpected,
        projection=object(),
        home=object(),
        prepare=unexpected,
        launch=unexpected,
    )
    if rolled_back:
        assert provider.start_worker(**args) == {
            "status": "not_started",
            "reason": "worktree_disk_reserve_unavailable",
        }
        assert len(requester_checks) == 4
    else:
        with pytest.raises(root.DynamicWorkerCoordinatorDenied):
            provider.start_worker(**args)
        assert len(requester_checks) == 3


def test_worker_origin_pidfd_survives_order_acknowledgement():
    root = system_bus
    with ExitStack() as session_lifetime:
        with ExitStack() as ingress_lifetime, ExitStack() as dispatch_lifetime:
            ingress_pidfd = os.pidfd_open(os.getpid())
            ingress_lifetime.callback(os.close, ingress_pidfd)
            peer = root.GatewaySocketPeer(
                os.getpid(),
                os.getuid(),
                os.getgid(),
                *root.pidfs_identity(ingress_pidfd),
            )
            order = root.TeamleadWorkerOrder(
                "1" * 32, "codex-master", "workpackage-one", 7
            )
            request = root._AcceptedWorkerOrder(
                order, "tl-" + "7" * 32, peer, ingress_pidfd, None
            )
            retained = request.retain_origin(dispatch_lifetime)
            session_lifetime.callback(dispatch_lifetime.pop_all().close)

        assert retained.peer is peer
        assert retained.order is order
        assert retained.pidfd != request.pidfd
        assert root.pidfs_identity(retained.pidfd) == (
            peer.pidfs_device,
            peer.pidfs_inode,
        )
        root._require_control2_pidfd(retained.pidfd, peer.pid)
        with pytest.raises(OSError) as closed:
            os.fstat(request.pidfd)
        assert closed.value.errno == errno.EBADF

    with pytest.raises(OSError) as closed:
        os.fstat(retained.pidfd)
    assert closed.value.errno == errno.EBADF


@pytest.mark.parametrize("answer_query", [False, True])
def test_regular_worker_order_ingress_delivers_the_authenticated_connection(
    tmp_path, monkeypatch, answer_query
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from the_hive import fleet_worker_order_ingress as ingress
    from the_hive import native_mcp_service

    root = system_bus
    host = reconciled_host()
    sessions = root._RootManagedPoolSessions(host)
    broker = SimpleNamespace(_active=True, _control2_only=True, _host=host)
    monkeypatch.chdir(tmp_path)
    path = Path("worker-order.sock")
    group = os.getegid()
    tmp_path.chmod(0o750)
    real_fstat = os.fstat
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    info = real_fstat(parent)
    pinned = os.stat_result((*info[:4], 0, group, *info[6:]))
    order = root.TeamleadWorkerOrder("1" * 32, "codex-master", "workpackage-one", 7)
    principal = "tl-" + "7" * 32
    dispatched = []
    done = Event()
    reply_sent = Event()
    rollback_done = Event()
    permit_rollback_finish = Event()
    client_started_at = monotonic_ns()
    client_deadline = client_started_at + 900 * 10**9
    accepted_at = client_started_at + 25 * 10**9
    send_result = root.send_worker_order_result

    @contextmanager
    def endpoint(seen_path, *, gid, witness, socket_type):
        assert (seen_path, gid, witness, socket_type) == (
            path,
            group,
            True,
            socket.SOCK_SEQPACKET,
        )
        with socket.socket(socket.AF_UNIX, socket_type) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            listener.bind(str(path))
            listener.listen(1)
            yield listener

    def verify_origin(seen_principal, peer, pidfd):
        assert seen_principal == principal and peer.pid == os.getpid()
        assert (peer.pidfs_device, peer.pidfs_inode) == root.pidfs_identity(pidfd)
        return "codex-master", "queen-codex-master"

    def finish_rollback():
        assert reply_sent.is_set()
        assert permit_rollback_finish.wait(2)
        rollback_done.set()

    def dispatch(request, deadline, rollback):
        assert not answer_query and not request.read_answer
        assert request.owner is sessions and request.order == order
        assert request.runtime_teamlead_id == principal
        assert deadline == client_deadline - 10 * 10**9
        verify_origin(principal, request.peer, request.pidfd)
        dispatched.append(request.pidfd)
        rollback.callback(finish_rollback)
        return {"status": "not_started", "reason": "dynamic_worker_not_started"}

    def read_answer(request, deadline):
        assert answer_query and request.read_answer
        assert request.owner is sessions and request.order == order
        assert accepted_at < deadline <= accepted_at + 120 * 10**9
        verify_origin(principal, request.peer, request.pidfd)
        dispatched.append(request.pidfd)
        return "Worker answer"

    def reply(connection, pidfd, status, *, deadline_ns):
        assert deadline_ns == client_deadline
        send_result(connection, pidfd, status, deadline_ns=deadline_ns)
        reply_sent.set()

    monkeypatch.setattr(root, "WORKER_ORDER_SOCKET", path)
    monkeypatch.setattr(ingress, "WORKER_ORDER_SOCKET", path)
    monkeypatch.setattr(native_mcp_service, "_root_service_listener", endpoint)
    monkeypatch.setattr(
        os, "getxattr", lambda *_args, **_kw: ingress.WORKER_ORDER_SOCKET_CONTEXT
    )
    monkeypatch.setattr(
        os, "fstat", lambda fd: pinned if fd == parent else real_fstat(fd)
    )
    monkeypatch.setattr(ingress, "_require_worker_order_broker", lambda _: None)
    monkeypatch.setattr(
        root._NativePid1ProcessOperations, "selinux_enforcing", lambda _: True
    )
    monkeypatch.setattr(root, "monotonic_ns", lambda: accepted_at)
    monkeypatch.setattr(root, "send_worker_order_result", reply)
    monkeypatch.setattr(
        sessions, "_identify_worker_order_teamlead", lambda *_args: principal
    )
    monkeypatch.setattr(sessions, "require_teamlead_origin", verify_origin)
    context = root.GLib.MainContext.default()
    try:
        with root.HomeBrokerControlService.lease_worker_order_ingress(
            broker,
            parent,
            group,
            sessions,
            dispatch,
            read_answer=read_answer,
        ):
            with ThreadPoolExecutor(max_workers=1) as client:
                if answer_query:
                    pending = client.submit(
                        ingress._call_worker_order,
                        {
                            "name": ingress.WORKER_ANSWER_MCP_TOOL,
                            "arguments": json.loads(order.encode()),
                        },
                    )
                else:
                    pending = client.submit(
                        ingress.submit_worker_order, order, deadline_ns=client_deadline
                    )
                pending.add_done_callback(lambda _: done.set())
                wait_deadline = monotonic_ns() + 2_000_000_000
                try:
                    while not done.is_set() and monotonic_ns() < wait_deadline:
                        context.iteration(False)
                        done.wait(0.005)
                    assert done.is_set()
                    response = pending.result(timeout=1)
                    if answer_query:
                        assert response["structuredContent"] == {
                            "status": "completed",
                            "answer": "Worker answer",
                        }
                        assert response["isError"] is False
                    else:
                        assert response == "not_started"
                    assert not rollback_done.is_set()
                finally:
                    permit_rollback_finish.set()
        assert rollback_done.is_set() is not answer_query
        assert len(dispatched) == 1
        with pytest.raises(OSError, match="Bad file descriptor"):
            real_fstat(dispatched[0])
    finally:
        sessions.close()
        os.close(parent)


@pytest.mark.parametrize("outcome", ("confirmed", "shutdown", "wrong_cgroup"))
def test_worker_family_requires_pid1_confirmation_and_the_bound_cgroup(
    tmp_path, outcome
):
    with ExitStack() as resources:
        group = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        resources.callback(os.close, group)
        stop = os.eventfd(1 if outcome == "shutdown" else 0, os.EFD_CLOEXEC)
        resources.callback(os.close, stop)
        identity = os.fstat(group)
        observed = []

        def verify_family(_deadline):
            observed.append(True)
            return True

        session = SimpleNamespace(
            worker_cgroup_fd=group,
            observe_worker_family_end=verify_family,
            process=SimpleNamespace(
                unit_name="the-hive-agent@c1000\\x2cc1001.service",
                cgroup_dev=identity.st_dev,
                cgroup_ino=identity.st_ino + int(outcome == "wrong_cgroup"),
            ),
        )
        if outcome == "confirmed":
            system_bus._require_worker_family_exit(session, stop)
            assert observed == [True]
        else:
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_agent_managed_cleanup_unconfirmed",
            ):
                system_bus._require_worker_family_exit(session, stop)
            assert not observed


@pytest.mark.parametrize(
    "outcome",
    (
        "empty",
        "remaining_child",
        "active",
        "new_invocation",
        "cleared_invocation",
        "new_job",
    ),
)
def test_pid1_worker_family_end_requires_a_stable_inactive_unit_without_processes(
    monkeypatch, outcome
):
    observer = object.__new__(system_bus._Pid1StartObserver)
    observer._owner = ":1.19"
    monkeypatch.setattr(observer, "_require_observation_thread", lambda: None)
    monkeypatch.setattr(observer, "_runner_binding", lambda: (1, GENERATION))
    monkeypatch.setattr(observer, "_check_owner", lambda _deadline: None)
    monkeypatch.setattr(
        observer, "_get_unit", lambda unit, _deadline: MANAGER_PATH + "/unit/fixture"
    )
    last_invocation = {
        "new_invocation": b"b" * 16,
        "cleared_invocation": b"",
    }.get(outcome, INVOCATION)
    values = {
        "InvocationID": dbus.ByteArray(last_invocation),
        "ActiveState": dbus.String("active" if outcome == "active" else "inactive"),
        "SubState": dbus.String("dead"),
        "MainPID": dbus.UInt32(0),
        "Job": dbus.Struct(
            (
                dbus.UInt32(int(outcome == "new_job")),
                dbus.ObjectPath("/job/1" if outcome == "new_job" else "/"),
            )
        ),
        "Result": dbus.String("exit-code"),
    }
    monkeypatch.setattr(
        observer, "_property", lambda _path, _interface, name, _deadline: values[name]
    )
    rows = []
    if outcome == "remaining_child":
        rows.append(
            dbus.Struct(
                (
                    dbus.String(f"/system.slice/{UNIT}"),
                    dbus.UInt32(99),
                    dbus.String("fixture"),
                )
            )
        )
    enumerations = []

    def enumerate_processes(
        _owner, _path, _interface, method, signature, reply, args, _deadline
    ):
        assert (method, signature, reply, args) == (
            "GetUnitProcesses",
            "s",
            "a(sus)",
            (UNIT,),
        )
        enumerations.append(True)
        return dbus.Array(rows, signature="(sus)")

    monkeypatch.setattr(observer, "_read", enumerate_processes)
    post = system_bus.Pid1PostStart(
        UNIT,
        INVOCATION.hex(),
        *_CGROUP,
        GENERATION,
        monotonic_ns(),
        _UID,
        _GID,
        PidfdIdentity(_PID, _START_TICKS),
    )
    deadline = monotonic_ns() + 2_000_000_000
    if outcome in {"new_invocation", "new_job"}:
        with pytest.raises(system_bus.RootSystemBusError):
            observer.worker_family_ended(post, deadline)
    else:
        assert observer.worker_family_ended(post, deadline) is (
            outcome in {"empty", "cleared_invocation"}
        )
    assert enumerations == (
        [True] if outcome in {"empty", "remaining_child", "cleared_invocation"} else []
    )


def test_worker_start_deadline_uses_the_earlier_account_lease(monkeypatch):
    observed = datetime(2026, 12, 28, tzinfo=UTC)
    monkeypatch.setattr(
        system_bus, "datetime", SimpleNamespace(now=lambda _zone: observed)
    )
    monkeypatch.setattr(system_bus, "monotonic_ns", lambda: 10_000_000_000)
    order_deadline = 40_000_000_000
    assert (
        system_bus._worker_account_start_deadline(
            order_deadline,
            observed + timedelta(seconds=5),
        )
        == 15_000_000_000
    )
    assert (
        system_bus._worker_account_start_deadline(
            order_deadline,
            observed + timedelta(seconds=60),
        )
        == order_deadline
    )
    with pytest.raises(
        system_bus.RootSystemBusError, match="root_worker_account_lease_expired"
    ):
        system_bus._worker_account_start_deadline(order_deadline, observed)


@pytest.mark.parametrize(
    "role",
    (
        "teamlead",
        "scoped_teamlead",
        "scoped_teamlead_without_overlay",
        "worker",
        "worker_stale_auth",
        "worker_queen_proof",
        "worker_wrong_peer",
        "worker_without_overlay",
        "worker_grant_changed",
        "worker_lease_expired",
        "worker_lease_elapsed_during_relay",
        "worker_gemini",
        "worker_gemini_codex_home",
    ),
)
def test_managed_v1_start_transfers_the_relay_and_its_manager_connection(
    monkeypatch, tmp_path, role
):
    from the_hive.worktree_lifecycle import (
        UseLease,
        WorktreeBinding,
        _current_process_identity,
    )

    host = reconciled_host()
    boot = "00000000-0000-0000-0000-000000000001"
    broker = SimpleNamespace(_host=host, _release=SPEC)
    runner = RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, 7)
    overlay = system_bus._worker_openai_drop_in_path(UNIT)
    scoped_teamlead = role.startswith("scoped_teamlead")
    is_worker = role.startswith("worker")
    gemini = role.startswith("worker_gemini")
    drop_ins = (
        ()
        if role
        in {"teamlead", "worker_without_overlay", "scoped_teamlead_without_overlay"}
        else (SimpleNamespace(path=overlay),)
    )
    profile_view = SimpleNamespace(
        unit_name=UNIT,
        fragment=SimpleNamespace(path="/fixture/worker.service"),
        drop_ins=drop_ins,
    )
    view = system_bus._Pid1UnitViewAttestation(
        boot,
        SPEC,
        runner,
        profile_view,
        (),
    )
    home = DirectoryIdentity(1, 2, 0o40700)
    profile_id = "GPT1" if role == "teamlead" else "GPT2"
    staging = system_bus._StagedV1CanaryAuth(
        system_bus.ProfileCredentialBinding(
            "GPT3" if role == "worker_stale_auth" else profile_id,
            "hmac-sha256:" + "a" * 64,
        ),
        home,
        MCS,
        "b" * 64,
        "c" * 64,
    )
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    principal = ("dw-" if is_worker else "tl-") + "1" * 32
    gemini_selection = (
        AgentStartGeminiSelection(
            "gemini-project",
            "hmac-sha256:" + "a" * 64,
            "gemini-3.1-flash-lite",
            "low",
        )
        if gemini
        else None
    )
    identity = BrokerIdentity(principal, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4)
    source._binding = PendingStartBinding(
        SPEC,
        GENERATION,
        principal,
        identity,
        home,
        "e" * 64,
        65534,
        65534,
        _EXECUTABLE,
        None if gemini else AgentStartCodexSelection("gpt-6.2-sol", "low"),
        gemini_selection=gemini_selection,
    )
    source._runner_view = view
    source._profile = (
        None
        if gemini
        else system_bus.ProfileBinding(profile_id, staging.profile.binding_id)
    )
    source._teamlead_slot = None
    if scoped_teamlead:
        source = system_bus._RootRegistryAgentStartSource(
            object.__new__(system_bus.RootFleetV2RegistryStore),
            system_bus.DynamicTeamleadRequest(
                principal, "native-b", GENERATION, "gpt-6.2-sol", "low"
            ),
            source._profile,
            source._binding,
            7,
            home,
            runner_view=view,
            teamlead_slot=system_bus.ManagedTeamleadSlot(principal, profile_id, MCS),
        )
    descriptor = system_bus.GatewaySocketPeer(17, 1000, 1000, 1, 2)
    proof = QueenStartAuthorization(
        "d" * 32, "queen", "repository", descriptor, monotonic_ns()
    )
    worker_permissions = None
    worker_project = None
    if is_worker:
        from test_dynamic_worker_coordinator import _build_harness

        harness = _build_harness(principal_id=principal)
        worker_permissions = system_bus.WorkerPermissionReceipt("d" * 64, 413)
        project = harness.projection_port.project

        def project_worker(ticket, resolution, credentials):
            return harness.module.WorkerStartProjection(
                ticket,
                project(ticket, resolution, credentials),
                worker_permissions,
            )

        object.__setattr__(harness.projection_port, "project", project_worker)
        start = harness.port.coordinate(harness.ticket, harness.carrier)
        (row,) = harness.registry.snapshot.runtime_principals
        source._selection = system_bus._PreparedRootWorkerSelection(
            row,
            GENERATION,
            worker_permissions,
            source._profile,
            row.lease_binding_reference,
            gemini_selection,
        )
        if role != "worker_queen_proof":
            authorize = system_bus._ManagedWorkerStartAuthorization.from_grant
            with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
                authorize(
                    harness.port,
                    start,
                    source._selection,
                    descriptor,
                    require_requester=lambda: None,
                )
            assert harness.port.claim_start(start) is None
            assert harness.port.advance_start(
                start, harness.module.SpawnPhase.START_GRANTED
            )
            proof = authorize(
                harness.port,
                start,
                source._selection,
                descriptor,
                require_requester=lambda: None,
            )
        worker_project = (
            DirectoryIdentity(9, 10, 0o40750),
            system_bus.NativeWorkerWorkspace(
                system_bus.WORKER_WORKSPACE_PATH,
                ((f"{system_bus.WORKER_WORKSPACE_PATH}/src", 9, 11, "directory"),),
                tmp_path,
                (9, 10),
            ),
        )
    deadline = monotonic_ns() + 2_000_000_000
    worker_start_deadline = deadline - 500_000_000 if is_worker else None
    if role == "worker_lease_expired":
        worker_start_deadline = monotonic_ns() - 1
    events = []
    relay_binding = system_bus.OpenAICanaryRelayBinding(
        proof.request_id,
        boot,
        sha256(system_bus.encode_control_release_v2(SPEC)).hexdigest(),
        19,
        deadline,
        managed=True,
        worker_principal_id=principal if worker_project is not None else None,
        worker_mcs_pair=MCS if worker_project is not None else None,
        teamlead_slot=source._teamlead_slot,
        upstream=system_bus.RelayUpstream.GEMINI
        if gemini
        else system_bus.RelayUpstream.OPENAI,
    )
    legacy_asset = "/usr/lib/systemd/system/the-hive-v1-openai-relay.service"
    worker_assets = system_bus._WORKER_OPENAI_RELAY_PATHS
    assets = tuple(
        system_bus._ControlReleaseHostAssetPin(path, (7, index), 0o644, "e" * 64)
        for index, path in enumerate(sorted(worker_assets | {legacy_asset}), 1)
    )
    expected_assets = worker_assets if is_worker or scoped_teamlead else {legacy_asset}
    verified_assets = set()

    def verify_unit(root_fd, spec):
        assert root_fd == 7
        assert spec.path in expected_assets
        verified_assets.add(spec.path)
        return next(asset.identity for asset in assets if asset.target == spec.path)

    monkeypatch.setattr(system_bus, "_read_pid1_unit_file", verify_unit)
    directory = DirectoryIdentity(7, 8, 0o40750)
    runtime_fds = []

    @contextmanager
    def lease_runtime(root_fd, broker_group):
        assert (root_fd, broker_group) == (7, 36)
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        runtime_fds.append(fd)
        try:
            yield fd, directory
        finally:
            os.close(fd)

    monkeypatch.setattr(system_bus, "_lease_installed_v1_runtime", lease_runtime)
    session = system_bus._RootManagedAgentSession(
        object(),
        object(),
        object(),
        31,
        ExitStack(),
    )
    expected_executor_listener = object()

    @contextmanager
    def lease_executor_listener(runtime_fd, mcs_pair, group):
        assert (runtime_fd, mcs_pair, group) == (runtime_fds[0], MCS, 36)
        events.append("executor socket open")
        try:
            yield expected_executor_listener
        finally:
            events.append("executor socket closed")

    monkeypatch.setattr(
        system_bus, "lease_worker_executor_listener", lease_executor_listener
    )
    buses = iter(("observe", "jobs", "relay"))

    @contextmanager
    def lease_bus(*, mainloop=None):
        name = next(buses)
        events.append(f"{name} opened")
        try:
            yield SimpleNamespace(call_blocking=lambda *args, **kwargs: ":1.19")
        finally:
            events.append(f"{name} closed")

    class Attempt:
        _lease_native_system_bus = staticmethod(lease_bus)

        def __init__(self, _source, _activity, resources, *_args, **kwargs):
            self._resources = resources
            self._require_current = kwargs["managed_check"]
            assert _source is source
            assert kwargs["managed"] and kwargs["managed_request"] == proof.request_id
            assert kwargs["deadline_ns"] == (worker_start_deadline or deadline)
            assert kwargs["stdio"].openai_relay == relay_binding
            assert kwargs["stdio"].staged_auth_sha256 == (
                None if gemini else staging.auth_sha256
            )
            assert kwargs["stdio"].worker_project == worker_project
            assert kwargs["stdio"].worker_relay_deadline_ns == (
                deadline if is_worker else None
            )

        def run(self):
            assert events[-1] == "relay open"
            self._require_current()
            events.append("runner started")
            return (2, "started", "none")

        def take_managed_session(self):
            return session

        def close(self):
            events.append("attempt released")

    @contextmanager
    def lease_relay(request_id, boot_id, manifest, units, runtime, gid, **options):
        assert (request_id, boot_id, manifest, units, runtime, gid) == (
            proof.request_id,
            boot,
            relay_binding.release_manifest_sha256,
            (),
            directory,
            36,
        )
        assert options["managed"] and options["deadline_ns"] == deadline
        assert options.get("worker_mcs_pair") == relay_binding.worker_mcs_pair
        assert options.get("worker_principal_id") == relay_binding.worker_principal_id
        assert options.get("teamlead_slot") == relay_binding.teamlead_slot
        assert (
            options.get("upstream", system_bus.RelayUpstream.OPENAI)
            is relay_binding.upstream
        )
        events.append("relay open")
        if role == "worker_grant_changed":
            # Simulate the reserved Worker row disappearing after the first
            # check, while the actual start is still pending.
            harness.registry.snapshot = replace(
                harness.registry.snapshot, runtime_principals=()
            )
        if role == "worker_lease_elapsed_during_relay":
            monkeypatch.setattr(
                system_bus, "monotonic_ns", lambda: worker_start_deadline
            )
        try:
            yield relay_binding
        finally:
            events.append("relay stopped")

    monkeypatch.setattr(system_bus, "_RootAgentStartAttempt", Attempt)
    monkeypatch.setattr(
        system_bus, "_RootAgentStartResources", lambda *_: nullcontext()
    )
    monkeypatch.setattr(
        system_bus,
        "_NativePid1ProcessOperations",
        lambda: SimpleNamespace(lease_system_root=lambda: nullcontext(7)),
    )
    monkeypatch.setattr(
        system_bus,
        "_Pid1StartObserver",
        lambda *_a, **_kw: SimpleNamespace(
            _check_owner=lambda _: None,
            _process=object(),
            qualify_unit_release_pin=lambda *_a, **_kw: object(),
            worker_family_ended=lambda _post, _deadline: True,
        ),
    )
    monkeypatch.setattr(system_bus, "_read_pid1_unit_boot_id", lambda _: boot)
    monkeypatch.setattr(system_bus, "_require_control2_pidfd", lambda *_: None)
    monkeypatch.setattr(
        system_bus,
        "pidfs_identity",
        lambda _fd: (1, 3 if role == "worker_wrong_peer" else 2),
    )
    monkeypatch.setattr(
        system_bus._RootRegistryAgentStartSource,
        "require_prepared_home",
        lambda *_a, **_kw: None,
    )
    monkeypatch.setattr(
        system_bus, "qualify_openai_canary_boot_units", lambda *_a, **_kw: ()
    )
    monkeypatch.setattr(system_bus, "_lease_openai_v1_relay", lease_relay)
    monkeypatch.setattr(
        system_bus, "qualify_worker_openai_boot_units", lambda *_a, **_kw: ()
    )
    monkeypatch.setattr(system_bus, "_lease_openai_relay", lease_relay)
    monkeypatch.setattr(system_bus._Pid1BootManager, "unit_state", lambda *_a: None)
    monkeypatch.setattr(
        system_bus._Pid1BootManager, "lease_unit", lambda *_a: nullcontext()
    )
    activity = host.begin_principal_or_agent()

    def run_start():
        return system_bus._start_managed_v1_pool_attempt(
            broker,
            source,
            proof,
            9,
            deadline,
            lambda: None,
            activity,
            listener=object(),
            staged=None if role == "worker_gemini" else staging,
            relay_assets=assets,
            runtime_directory=directory,
            broker_group=36,
            native_executable_mode=0o755,
            worker_project=worker_project,
            worker_permissions=worker_permissions,
            prepared_worker_use=prepared_use,
            worker_start_deadline_ns=worker_start_deadline,
        )

    prepared_use = (
        UseLease(
            "worker-use",
            WorktreeBinding("repo:1:2", tmp_path, tmp_path, 9, 10, 1),
            principal,
            "worker-request",
            "workpackage-one",
            1,
            2,
            _current_process_identity(),
            None,
            None,
            1,
        )
        if worker_project is not None
        else None
    )
    bound_use = object()

    def bind_worker(self, use, running, *, binding, executor_listener, deadline_ns):
        assert self is proof and use is prepared_use and running is session
        assert binding is source._binding and deadline_ns == worker_start_deadline
        assert executor_listener is expected_executor_listener
        events.append("worktree bound")
        return bound_use

    monkeypatch.setattr(
        system_bus._ManagedWorkerStartAuthorization, "bind_project_runtime", bind_worker
    )
    denial_reasons = {
        "worker_stale_auth": "root_agent_openai_scope_invalid",
        "worker_gemini_codex_home": "root_agent_gemini_scope_invalid",
        "worker_queen_proof": "root_worker_project_start_unverified",
        "worker_wrong_peer": "root_worker_project_start_unverified",
        "worker_without_overlay": "pid1_worker_openai_overlay_unverified",
        "worker_lease_expired": "root_worker_start_deadline_expired",
        "scoped_teamlead_without_overlay": "pid1_worker_openai_overlay_unverified",
    }
    if role in denial_reasons:
        with pytest.raises(system_bus.RootSystemBusError, match=denial_reasons[role]):
            run_start()
        assert not events
        return
    interrupted_start = {
        "worker_grant_changed": "root_worker_project_start_unverified",
        "worker_lease_elapsed_during_relay": "root_worker_start_deadline_expired",
    }
    if role in interrupted_start:
        with pytest.raises(
            system_bus.RootSystemBusError, match=interrupted_start[role]
        ):
            run_start()
        assert "runner started" not in events
        assert events[-4:] == [
            "jobs closed",
            "observe closed",
            "relay stopped",
            "relay closed",
        ]
        return
    result = run_start()
    assert result is session
    assert verified_assets == expected_assets
    if is_worker:
        assert session.observe_worker_family_end(deadline) is True
        assert session.worker_use is bound_use
    else:
        assert session.observe_worker_family_end is None
    assert events == [
        "observe opened",
        "jobs opened",
        "relay opened",
        "relay open",
        "runner started",
        *(["executor socket open", "worktree bound"] if is_worker else []),
        "attempt released",
        "jobs closed",
        "observe closed",
    ]
    assert len(runtime_fds) == 1
    assert os.path.samestat(os.fstat(runtime_fds[0]), tmp_path.stat())
    session.close()
    with pytest.raises(OSError):
        os.fstat(runtime_fds[0])
    ended = ["relay stopped", "relay closed"]
    if is_worker:
        ended.insert(0, "executor socket closed")
    assert events[-len(ended) :] == ended


@pytest.mark.parametrize(
    ("regular", "worker_assets", "accepted"),
    [
        (True, "absent", True),
        (True, "complete", True),
        (True, "partial", False),
        (False, "complete", False),
    ],
)
def test_installed_regular_view_accepts_only_the_complete_worker_relay_template_set(
    monkeypatch,
    regular,
    worker_assets,
    accepted,
):
    root = system_bus
    relay_path = "/usr/lib/systemd/system/the-hive-v1-openai-relay.service"
    gateway_path = "/usr/lib/systemd/system/the-hive-control-gateway.service"
    agent_path = root._PRODUCT_UNIT_DIRECTORY + SPEC.agent_unit_template
    drop_in = f"/etc/systemd/system/{UNIT}.d/50-the-hive-v1-openai.conf"
    legacy_paths = {
        relay_path,
        gateway_path,
        agent_path,
        drop_in,
        root._CONTROL2_GATEWAY_HELPER,
    }
    extra_paths = sorted(root._WORKER_OPENAI_RELAY_PATHS)
    paths = legacy_paths | set(
        {"absent": (), "complete": extra_paths, "partial": extra_paths[:-1]}[
            worker_assets
        ]
    )
    pins = {
        path: root._ControlReleaseHostAssetPin(path, (3, index), 0o644, "e" * 64)
        for index, path in enumerate(sorted(paths), 1)
    }

    def confirm_file(root_fd, spec):
        assert root_fd == 7 and spec.path in legacy_paths
        return pins[spec.path].identity

    monkeypatch.setattr(root, "_read_pid1_unit_file", confirm_file)
    monkeypatch.setattr(
        root,
        "qualify_openai_canary_boot_units",
        lambda *_a, **_kw: (root.OpenAICanaryInstalledUnit("relay", relay_path, ()),),
    )
    monkeypatch.setattr(
        root,
        "qualify_v1_gateway_boot_units",
        lambda *_a, **_kw: (
            root.OpenAICanaryInstalledUnit("gateway", gateway_path, ()),
        ),
    )
    runner = RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, 7)
    args = (
        7,
        SPEC,
        runner,
        pins,
        UNIT,
        "01234567-89ab-cdef-0123-456789abcdef",
        object(),
        monotonic_ns() + 10**9,
    )
    if not accepted:
        with pytest.raises(
            root.RootSystemBusError, match="control2_boot_activation_invalid"
        ):
            root._installed_v1_unit_views(*args, gateway_regular=regular)
    else:
        view, _, _, _ = root._installed_v1_unit_views(*args, gateway_regular=regular)
        assert view.file_identities == (
            pins[agent_path].identity,
            pins[drop_in].identity,
        )


@pytest.mark.parametrize("model_id", ("gpt-6-sol", "gpt-6.2-sol", "gpt-6.12-sol"))
@pytest.mark.parametrize("drift", (None, "bytes", "generation", "principal", "profile"))
def test_root_reads_v1_only_from_the_approved_pool_and_gpt1_profile(
    tmp_path, drift, model_id
):
    snapshot = registry_snapshot()
    (principal,) = snapshot.runtime_principals
    principal = replace(principal, profile_id="GPT1", model=model_id, reasoning="low")
    snapshot = replace(snapshot, runtime_principals=(principal,))
    raw = _fleet_bytes(snapshot)
    root = tmp_path / "pool-state"
    root.mkdir(mode=0o700)
    _write_private_fixture(root / ".hive-state.lock")
    _write_private_fixture(root / "registry.json", raw)
    store = _root_store(root)
    activation = activation_journal._V1ActivationBinding(
        "a" * 32,
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        1,
        snapshot.generation + (drift == "generation"),
        "b" * 64 if drift == "bytes" else sha256(raw).hexdigest(),
        "tl-" + "7" * 32 if drift == "principal" else principal.principal_id,
    )
    profile = profile_binding(profile_id="GPT1_API" if drift == "profile" else "GPT1")
    deadline = monotonic_ns() + 10**9
    if drift is None and model_id != "gpt-6.12-sol":
        plan = system_bus._read_approved_v1_pool_plan(
            store, activation, profile, deadline_ns=deadline
        )
        assert plan.principal == principal
        assert plan.profile_binding is profile
        assert (plan.request.model, plan.request.reasoning) == (model_id, "low")
    else:
        with pytest.raises(system_bus.RootSystemBusError) as caught:
            system_bus._read_approved_v1_pool_plan(
                store, activation, profile, deadline_ns=deadline
            )
        assert caught.value.code == "control2_activation_selection_mismatch"


@pytest.mark.parametrize(
    "drift", (None, "command", "label", "helper", "pid", "uid", "gid")
)
def test_root_gateway_permit_binds_the_installed_helper_and_manager_invocation(
    monkeypatch, drift
):
    host = reconciled_host()
    gateway = ":1.31"
    service_name = system_bus._CONTROL2_GATEWAY_UNIT
    label = system_bus._CONTROL2_GATEWAY_LABEL
    helper = system_bus._Pid1UnitFileSpec(
        system_bus._CONTROL2_GATEWAY_HELPER, 0o755, "a" * 64, "release"
    )
    manager = system_bus._Pid1ServiceObservation(
        "/org/freedesktop/systemd1/unit/gateway",
        "b" * 32,
        106,
        f"/system.slice/{service_name}",
        monotonic_ns() - 10_000_000,
    )
    activation = activation_journal._V1ActivationBinding(
        "c" * 32,
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        host.snapshot().host_generation,
        7,
        "d" * 64,
        "tl-" + "e" * 32,
    )

    def command(*_args):
        argv = [dbus.String(helper.path)]
        if drift == "command":
            argv.append(dbus.String("foreign"))
        row = dbus.Struct(
            (
                dbus.String(helper.path),
                dbus.Array(argv),
                dbus.Boolean(False),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        )
        return dbus.Array([row])

    @contextmanager
    def descriptor(fd):
        yield fd

    def daemon(method, *_args):
        if method == "GetId":
            return dbus.String("f" * 32)
        return dbus.ByteArray(b"foreign" if drift == "label" else label)

    def main_process(unit, service, pidfd, _deadline, _borrow, *, check_proc):
        assert (unit, service, pidfd) == (service_name, manager, 41)
        check_proc(43)
        return system_bus._Pid1StartProcObservation(
            73,
            1001 if drift == "uid" else 1000,
            1001 if drift == "gid" else 1000,
            manager.control_group,
        ), (1, 8)

    observer = SimpleNamespace(
        _host=host,
        _require_observation_thread=lambda: None,
        _check_owner=lambda _: None,
        _process=SimpleNamespace(
            read_enforcing=lambda: True,
            lease_system_root=lambda: descriptor(40),
            read_proc_label=lambda _: label,
            read_proc_groups=lambda _: (1000, 1400),
        ),
        _service=lambda *_args: manager,
        _property=command,
        _read_unix_identity=lambda *_args, **_kwargs: (
            107 if drift == "pid" else 106,
            1000,
        ),
        _read_daemon=daemon,
        _checked_main_process=main_process,
    )
    pins = iter(((1, 5), (1, 6 if drift == "helper" else 5)))
    monkeypatch.setattr(system_bus, "_read_pid1_unit_file", lambda *_args: next(pins))
    monkeypatch.setattr(system_bus, "_control2_boot_id", lambda: activation.boot_id)
    monkeypatch.setattr(
        system_bus, "_lease_control2_requester_pidfd", lambda _: descriptor(41)
    )
    monkeypatch.setattr(system_bus, "_require_control2_pidfd", lambda *_args: None)
    bus_checks = []
    monkeypatch.setattr(
        system_bus, "_require_control2_bus", lambda *args: bus_checks.append(args[2])
    )
    server = SimpleNamespace(get_unique_name=lambda: ":1.30")
    args = (server, observer, activation, gateway, helper)
    deadline = monotonic_ns() + 10**9
    if drift is None:
        permit = system_bus._qualify_control2_gateway_boot_permit(
            *args, deadline_ns=deadline
        )
        assert bus_checks == [permit]
        assert permit.activation_id == activation.activation_id
        assert permit.helper_sha256 == helper.sha256 and permit.service is manager
        assert permit.credentials.groups == (1000, 1400)
    else:
        with pytest.raises(system_bus.RootSystemBusError) as caught:
            system_bus._qualify_control2_gateway_boot_permit(
                *args, deadline_ns=deadline
            )
        assert caught.value.code == "control2_gateway_boot_invalid"
        assert not bus_checks


@pytest.mark.parametrize(
    "completion",
    ("clean", "no-proof", "cleanup-failed", "same-invocation", "gateway-failed"),
)
def test_root_opens_client_route_only_after_arming_and_keeps_gateway_through_reply(
    monkeypatch,
    completion,
    live_mcp_pidfd,
):
    host = reconciled_host()
    broker = object.__new__(system_bus.HomeBrokerControlService)
    broker._host = host
    broker._control2_only = True
    broker._release = SPEC
    broker._bus = SimpleNamespace(get_unique_name=lambda: ":1.30")
    attempt = object.__new__(system_bus._RootAgentStartAttempt)
    worker_connection = SimpleNamespace(closed=False)
    boot_connection = SimpleNamespace(closed=False)

    def reject_closed_worker_completion(*_args):
        assert worker_connection.closed
        raise system_bus.RootSystemBusError("pid1_read_failed")

    attempt._observer = SimpleNamespace(
        _host=host,
        _connection=worker_connection,
        _read_daemon=lambda *_args: dbus.String("a" * 32),
        _wait_for_invocation_completion=reject_closed_worker_completion,
    )
    boot_observer = SimpleNamespace(
        _host=host,
        _connection=boot_connection,
        _read_daemon=lambda *_args: dbus.String("a" * 32),
    )
    boot_manager = system_bus._Pid1BootManager(boot_observer)
    attempt._deadline_ns = monotonic_ns() + 2_000_000_000
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    source._selection = teamlead_request(reasoning="low")
    source._registry = object()
    source._profile = profile_binding(profile_id="GPT1")
    attempt._source = source
    receipt = object.__new__(activation_journal._V1ActivationConsumption)
    activation = activation_journal._V1ActivationBinding(
        "b" * 32,
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        host.snapshot().host_generation,
        7,
        "c" * 64,
        source._selection.agent_id,
    )
    object.__setattr__(receipt, "binding", activation)
    permit = SimpleNamespace(
        service=SimpleNamespace(
            main_pid=38, object_path="/gateway", invocation_id="6" * 32
        ),
        process=SimpleNamespace(effective_uid=1000, effective_gid=1000),
    )
    queen = system_bus.GatewaySocketPeer(17, 1000, 1000, 1, 21)
    calls = []
    proof = system_bus._RootNativeCanaryProof(
        system_bus.NativeCodexCanaryProof(
            "gpt-6-sol", "low", True, True, "thread", datetime.now(UTC)
        ),
        "4" * 32,
        ("4" if completion == "same-invocation" else "5") * 32,
    )

    @contextmanager
    def gateway(_receipt, binding, *_args, manager=None):
        assert _receipt is receipt and binding.mcp_peer is queen
        assert manager is boot_manager
        calls.append("gateway ready")
        try:
            yield ":1.31"
        finally:
            calls.append("gateway lease returned")

    def arm(_service, _permit, _receipt, _attempt, *, mcp_pidfd):
        assert mcp_pidfd == live_mcp_pidfd
        assert (_service, _permit, _receipt, _attempt) == (
            broker,
            permit,
            receipt,
            attempt,
        )
        calls.append("root armed")
        done = Event()
        ingress = system_bus._Control2Ingress(
            permit,
            attempt,
            attempt._deadline_ns,
            mcp_poller=SimpleNamespace(poll=lambda _: []),
            done=done,
            cleanup_confirmed=completion != "cleanup-failed",
            queued_proof=None if completion == "no-proof" else proof,
        )
        worker_connection.closed = True
        done.set()
        broker._control2 = ingress if completion == "cleanup-failed" else None
        return ingress

    readable, writable = os.pipe2(os.O_CLOEXEC)
    try:

        def verify_gateway_completion(unit, path, invocation, fd, deadline, cancelled):
            assert (unit, path, invocation) == (
                "the-hive-control-gateway.service",
                permit.service.object_path,
                permit.service.invocation_id,
            )
            assert fd == readable
            assert deadline == attempt._deadline_ns
            assert not cancelled.is_set()
            assert worker_connection.closed and not boot_connection.closed
            calls.append("gateway completion checked")
            if completion == "gateway-failed":
                raise system_bus.RootSystemBusError(
                    "pid1_invocation_completion_invalid"
                )

        boot_observer._wait_for_invocation_completion = verify_gateway_completion

        @contextmanager
        def pidfd(pid):
            assert pid == permit.service.main_pid
            yield readable

        @contextmanager
        def client(binding, approved, *_args):
            assert approved is activation and binding.mcp is queen
            assert binding.gateway.pid == permit.service.main_pid
            assert binding.probe_request_id == activation.activation_id
            assert binding.probe_model_id == source._selection.model
            assert binding.probe_backend_account_sha256 == "a" * 64
            with pytest.raises(
                boot_scope.CanaryProxyError, match="gateway_boot_client_binding_invalid"
            ):
                boot_scope.lease_v1_gateway_client_binding(
                    replace(binding, probe_request_id="c" * 32), approved, *_args
                )
            assert calls == ["gateway ready", "root armed"]
            calls.append("client connected")
            os.write(writable, b"finished")
            try:
                yield
            finally:
                calls.append("client lease returned")

        monkeypatch.setattr(
            system_bus,
            "_read_approved_v1_pool_plan",
            lambda *_args, **_kw: SimpleNamespace(request=source._selection),
        )
        monkeypatch.setattr(system_bus, "lease_v1_gateway_boot_attempt", gateway)
        monkeypatch.setattr(system_bus, "lease_v1_gateway_client_binding", client)
        monkeypatch.setattr(
            system_bus,
            "_qualify_control2_gateway_boot_permit",
            lambda *_args, **_kw: permit,
        )
        monkeypatch.setattr(system_bus, "_lease_control2_requester_pidfd", pidfd)
        monkeypatch.setattr(system_bus, "pidfs_identity", lambda _: (1, 42))
        monkeypatch.setattr(system_bus.HomeBrokerControlService, "_arm_control2", arm)
        args = (
            broker,
            attempt,
            receipt,
            queen,
            (),
            object(),
            DirectoryIdentity(1, 2, 0o40750),
            17,
        )
        if completion == "clean":
            assert (
                system_bus._run_approved_v1_control2_gateway(
                    *args,
                    mcp_pidfd=live_mcp_pidfd,
                    manager=boot_manager,
                    backend_account_sha256="a" * 64,
                )
                is proof
            )
        else:
            with pytest.raises(
                system_bus.RootSystemBusError,
                match=(
                    "pid1_invocation_completion_invalid"
                    if completion == "gateway-failed"
                    else "control2_gateway_boot_unconfirmed"
                ),
            ):
                system_bus._run_approved_v1_control2_gateway(
                    *args,
                    mcp_pidfd=live_mcp_pidfd,
                    manager=boot_manager,
                    backend_account_sha256="a" * 64,
                )
    finally:
        os.close(writable)
        os.close(readable)
    assert calls == [
        "gateway ready",
        "root armed",
        "client connected",
        *(
            ["gateway completion checked"]
            if completion in ("clean", "gateway-failed")
            else []
        ),
        "client lease returned",
        "gateway lease returned",
    ]


@pytest.mark.parametrize(
    "drift", [None, "stale-catalog", "same-invocation", "no-resume", "meter", "model"]
)
def test_root_completion_journal_contains_only_current_turn_and_resume_evidence(
    capsys, drift
):
    activation = activation_journal._V1ActivationBinding(
        _ACTIVATION_ID,
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        1,
        4,
        "a" * 64,
        "tl-" + "7" * 32,
        "b" * 64,
    )
    receipt = object.__new__(activation_journal._V1ActivationConsumption)
    object.__setattr__(receipt, "binding", activation)
    object.__setattr__(receipt, "approved_sha256", "d" * 64)
    object.__setattr__(receipt, "consumed_sha256", "e" * 64)
    binding = "hmac-sha256:" + "c" * 64
    profile = system_bus.ProfileBinding("GPT1", binding)
    observed = datetime.now(UTC) - timedelta(
        minutes=16 if drift == "stale-catalog" else 0
    )
    native = system_bus.NativeCodexCanaryProof(
        "gpt-6-sol" if drift == "model" else "gpt-6.2-sol",
        "low",
        True,
        drift != "meter",
        "private-thread",
        observed,
    )
    proof = system_bus._RootNativeCanaryProof(
        native,
        "4" * 32,
        None
        if drift == "no-resume"
        else ("4" if drift == "same-invocation" else "5") * 32,
    )
    completion = system_bus._RootNativeCompletion(
        proof, receipt, profile, "f" * 64, "gpt-6.2-sol"
    )
    if drift is not None:
        with pytest.raises(
            system_bus.RootSystemBusError, match="control2_native_completion_invalid"
        ):
            system_bus._publish_v1_native_completion(completion)
        assert capsys.readouterr().out == ""
        return

    system_bus._publish_v1_native_completion(completion)
    line = capsys.readouterr().out
    prefix, _, encoded = line.partition(" ")
    assert prefix == "HIVE_V1_NATIVE_COMPLETION"
    assert json.loads(encoded) == {
        "schema_version": 1,
        "activation_id": activation.activation_id,
        "boot_id": activation.boot_id,
        "release_manifest_sha256": sha256(
            system_bus.encode_control_release_v2(SPEC)
        ).hexdigest(),
        "preparation_sha256": activation.preparation_sha256,
        "approved_journal_sha256": receipt.approved_sha256,
        "consumed_journal_sha256": receipt.consumed_sha256,
        "account_id": "GPT1",
        "backend_account_sha256": "f" * 64,
        "credential_binding_sha256": sha256(binding.encode("ascii")).hexdigest(),
        "catalog_observed_at": observed.isoformat().replace("+00:00", "Z"),
        "turn_invocation_id": "5" * 32,
        "resume_invocation_id": "4" * 32,
        "model": "gpt-6.2-sol",
        "reasoning": "low",
    }


@pytest.mark.parametrize(
    "failure", (None, "revoked", "mcp-exited", "reply", "serial", "cleanup")
)
def test_root_records_completion_only_for_the_queued_successful_reply(failure):
    host = reconciled_host()
    broker = object.__new__(system_bus.HomeBrokerControlService)
    broker._host, broker._active, broker._closed = host, True, False
    native = system_bus.NativeCodexCanaryProof(
        "gpt-6-sol", "low", True, True, "thread", datetime.now(UTC)
    )
    proof = system_bus._RootNativeCanaryProof(native, "4" * 32, "5" * 32)
    replies = []

    def send(reply):
        if failure == "reply":
            raise RuntimeError("could not queue reply")
        replies.append(reply)
        return 0 if failure == "serial" else 12

    broker._bus = SimpleNamespace(send_message=send)
    state = host.snapshot()
    permit = SimpleNamespace(
        host_generation=state.host_generation,
        admission=SimpleNamespace(generation=state.participant_generation),
    )
    ingress = system_bus._Control2Ingress(
        permit,
        SimpleNamespace(_canary_proof=proof),
        monotonic_ns() + 2_000_000_000,
        mcp_poller=SimpleNamespace(
            poll=lambda _: [(42, select.POLLIN)] if failure == "mcp-exited" else []
        ),
        poller=SimpleNamespace(poll=lambda _: []),
        revoked=failure == "revoked",
    )

    def cleanup_resources():
        assert broker._control2 is ingress and not ingress.done.is_set()
        if failure == "cleanup":
            raise RuntimeError("cleanup failed")

    ingress.resources.callback(cleanup_resources)
    broker._control2 = ingress
    context = GLib.MainContext.default()
    assert context.acquire()
    try:
        assert broker._commit_control2_reply(ingress, "started", "unavailable")
        broker._drain_control2_reply(ingress)
        broker._finish_control2(ingress)
    finally:
        context.release()
    assert ingress.done.is_set()
    assert ingress.cleanup_confirmed == (failure != "cleanup")
    assert broker._control2 is (ingress if failure == "cleanup" else None)
    requester_stale = failure in {"revoked", "mcp-exited"}
    expected_reply = "unavailable" if requester_stale else "started"
    assert replies == ([] if failure == "reply" else [expected_reply])
    assert ingress.queued_proof is (
        None if requester_stale or failure in {"reply", "serial"} else proof
    )
    if ingress.cleanup_confirmed:
        successor = system_bus._Control2Ingress(
            permit,
            ingress.attempt,
            ingress.deadline_ns,
            ingress.mcp_poller,
        )
        broker._control2 = successor
        broker._revoke_control2(ingress)
        broker._finish_control2(ingress)
        assert broker._control2 is successor and not successor.revoked


def test_control2_close_revokes_a_snapshot_if_completion_reaps_the_ingress(monkeypatch):
    host = reconciled_host()
    broker = object.__new__(system_bus.HomeBrokerControlService)
    broker._host, broker._active, broker._closed = host, True, False
    broker._control2_only = True
    broker._consumer = broker._system_bus = broker._issued = None
    broker._issuance_lock = Lock()
    broker._generation = host.snapshot().participant_generation
    calls = []
    broker._signal = SimpleNamespace(remove=lambda: calls.append("signal"))
    broker._bus = SimpleNamespace(
        release_name=lambda _: calls.append("name"),
        close=lambda: calls.append("bus"),
        get_is_connected=lambda: "bus" not in calls,
    )
    broker._loop = SimpleNamespace(quit=lambda: calls.append("loop"))
    ingress = system_bus._Control2Ingress(
        None,
        None,
        monotonic_ns() + 2_000_000_000,
        SimpleNamespace(),
    )
    broker._control2 = ingress
    revoke = system_bus.HomeBrokerControlService._revoke_control2

    def finish_before_revoke(service, observed):
        assert observed is ingress and not host._lock.locked()
        service._dispatch_control2_cleanup(observed)
        revoke(service, observed)

    monkeypatch.setattr(
        system_bus.HomeBrokerControlService,
        "_revoke_control2",
        finish_before_revoke,
    )
    broker.close()
    assert broker._control2 is None and ingress.cleanup_confirmed
    assert not ingress.revoked and not host.snapshot().reconciled
    assert calls == ["signal", "name", "bus", "loop"]


@pytest.mark.parametrize("prep_matches", [True, False])
def test_root_holds_the_relay_and_buses_for_one_approved_gateway_invocation(
    monkeypatch, private_bus, prep_matches, live_mcp_pidfd
):
    host = reconciled_host()
    broker = object.__new__(system_bus.HomeBrokerControlService)
    broker._host = host
    broker._control2_only = True
    broker._release = SPEC
    deadline = monotonic_ns() + 2_000_000_000
    snapshot = registry_snapshot()
    (principal,) = snapshot.runtime_principals
    identity = BrokerIdentity(
        principal.principal_id, 3, MCS, "slot", 7, "a" * 64, "b" * 64, 4
    )
    directory = DirectoryIdentity(1, 2, 0o40750)
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    source._registry = object()
    source._profile = profile_binding(profile_id="GPT1")
    source._selection = teamlead_request(reasoning="low")
    source._binding = PendingStartBinding(
        SPEC,
        snapshot.generation,
        principal.principal_id,
        identity,
        DirectoryIdentity(1, 3, 0o40700),
        "e" * 64,
        65534,
        65534,
        _EXECUTABLE,
        AgentStartCodexSelection("gpt-6-sol", "low"),
    )
    activation = activation_journal._V1ActivationBinding(
        "b" * 32,
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        host.snapshot().host_generation,
        snapshot.generation,
        "c" * 64,
        principal.principal_id,
        preparation_sha256="d" * 64,
    )
    receipt = object.__new__(activation_journal._V1ActivationConsumption)
    object.__setattr__(receipt, "binding", activation)
    view = system_bus._Pid1UnitViewAttestation(
        activation.boot_id,
        SPEC,
        RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, GENERATION),
        object(),
        ((1, 4),),
    )
    pin = system_bus._Pid1QualifiedUnitReleasePin(
        SPEC, system_bus.agent_unit_name_for_mcs(MCS), PID1_FRAGMENT, PID1_DROP_INS
    )
    calls = []
    proof = object()

    @contextmanager
    def bus(*, mainloop=None):
        connection = dbus.bus.BusConnection(private_bus.address, mainloop=mainloop)
        calls.append("bus acquired")
        try:
            yield connection
        finally:
            connection.close()
            calls.append("bus released")

    @contextmanager
    def relay(actual_receipt, units, actual_directory, group, *, deadline_ns, manager):
        assert (
            actual_receipt is receipt and units == () and actual_directory == directory
        )
        assert group == 17 and deadline_ns == deadline
        assert type(manager) is system_bus._Pid1BootManager
        calls.append("relay acquired")
        try:
            yield "relay binding"
        finally:
            calls.append("relay released")

    def gateway(
        service,
        attempt,
        actual_receipt,
        *args,
        manager,
        mcp_pidfd,
        backend_account_sha256,
    ):
        assert service is broker and actual_receipt is receipt
        assert mcp_pidfd == live_mcp_pidfd
        assert backend_account_sha256 == "a" * 64
        assert type(manager) is system_bus._Pid1BootManager
        assert calls == [
            "bus acquired",
            "bus acquired",
            "bus acquired",
            "relay acquired",
        ]
        assert attempt._source is source and attempt._linux_operations is None
        assert attempt._stdio.openai_relay == "relay binding"
        calls.append("gateway processed")
        return proof

    monkeypatch.setattr(
        system_bus._RootAgentStartAttempt, "_lease_native_system_bus", staticmethod(bus)
    )
    monkeypatch.setattr(system_bus._Pid1StartObserver, "_check_owner", lambda *_: None)
    monkeypatch.setattr(
        system_bus._Pid1StartObserver,
        "qualify_unit_release_pin",
        lambda *_args, **_kw: pin,
    )
    monkeypatch.setattr(system_bus, "lease_openai_canary_boot_attempt", relay)
    monkeypatch.setattr(system_bus, "_run_approved_v1_control2_gateway", gateway)
    monkeypatch.setattr(
        system_bus,
        "_read_approved_v1_pool_plan",
        lambda *_args, **_kw: SimpleNamespace(request=source._selection),
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        work = pool.submit(
            system_bus._run_prepared_v1_boot_activation,
            broker,
            source,
            receipt,
            object(),
            preparation_sha256=("d" if prep_matches else "e") * 64,
            pid1_owner=":1.17",
            agent_view=view,
            relay_units=(),
            gateway_units=(),
            gateway_helper=object(),
            mcp_peer=system_bus.GatewaySocketPeer(17, 1000, 1000, 1, 21),
            mcp_pidfd=live_mcp_pidfd,
            runtime_directory=directory,
            broker_group=17,
            native_executable_mode=0o755,
            staged_auth_sha256="f" * 64,
            backend_account_sha256="a" * 64,
            deadline_ns=deadline,
        )
        if not prep_matches:
            with pytest.raises(
                system_bus.RootSystemBusError, match="control2_boot_activation_invalid"
            ):
                work.result(timeout=3)
            assert not calls
            return
        assert work.result(timeout=3) is proof
    assert calls == [
        "bus acquired",
        "bus acquired",
        "bus acquired",
        "relay acquired",
        "gateway processed",
        "relay released",
        "bus released",
        "bus released",
        "bus released",
    ]


@pytest.mark.parametrize(
    "role", ("v1", "scoped_teamlead", "wrong_profile", "gemini_worker")
)
def test_root_writes_launcher_pin_from_its_own_manager_invocation(monkeypatch, role):
    unit = "the-hive-home-broker.service"
    invocation = "a" * 32
    attempt = object.__new__(system_bus._RootAgentStartAttempt)
    gemini = role == "gemini_worker"
    slot = (
        None
        if role == "v1" or gemini
        else system_bus.ManagedTeamleadSlot("tl-" + "7" * 32, "BW_Work", "c1,c9")
    )
    principal = (
        "dw-" + "7" * 32 if gemini else "v1" if slot is None else slot.principal_id
    )
    gemini_selection = (
        AgentStartGeminiSelection(
            "gemini-project",
            "hmac-sha256:" + "a" * 64,
            "gemini-3.1-flash-lite",
            "low",
        )
        if gemini
        else None
    )
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    source._teamlead_slot = slot
    source._profile = profile_binding(
        profile_id="GPT1"
        if role == "wrong_profile" or slot is None
        else slot.profile_id
    )
    attempt._source = source
    relay = system_bus.OpenAICanaryRelayBinding(
        "b" * 32,
        "00000000-0000-0000-0000-000000000001",
        "c" * 64,
        17,
        monotonic_ns() + 10**9,
        managed=slot is not None or gemini,
        teamlead_slot=slot,
        worker_principal_id=principal if gemini else None,
        worker_mcs_pair="c1,c9" if gemini else None,
        upstream=system_bus.RelayUpstream.GEMINI
        if gemini
        else system_bus.RelayUpstream.OPENAI,
    )
    attempt._deadline_ns = relay.deadline_ns
    own = SimpleNamespace(
        main_pid=os.getpid(),
        control_group=f"/system.slice/{unit}",
        invocation_id=invocation,
    )
    observed = []

    @contextmanager
    def fake_pidfd(pid):
        assert pid == os.getpid()
        yield 99

    def checked(
        name, checked_service, pidfd, deadline, _borrow, *, check_proc, root_identity
    ):
        assert (name, checked_service, pidfd, deadline, root_identity) == (
            unit,
            own,
            99,
            relay.deadline_ns,
            True,
        )
        check_proc(42)
        return SimpleNamespace(start_time=27), (7, 9)

    attempt._observer = SimpleNamespace(
        _check_owner=lambda _: None,
        _service=lambda *_: own,
        _process=SimpleNamespace(
            lease_pidfd=fake_pidfd,
            read_enforcing=lambda: True,
            read_proc_label=lambda _: b"system_u:system_r:the_hive_home_broker_t:s0",
        ),
        _checked_main_process=checked,
    )

    @contextmanager
    def credential(prepared, directory, group):
        assert (directory, group) == (stdio.directory, stdio.group_id)
        assert prepared.broker_pid == os.getpid()
        assert (prepared.broker_pidfd_device, prepared.broker_pidfd_inode) == (11, 19)
        assert prepared.activation_id == relay.activation_id
        assert prepared.executable is executable
        assert prepared.teamlead_slot == slot
        assert prepared.gemini_selection == gemini_selection
        assert prepared.worker_principal_id == (principal if gemini else None)
        observed.append("credential")
        yield
        observed.append("removed")

    @contextmanager
    def listener():
        assert observed == ["credential"]
        yield "listener"

    executable = AgentStartExecutablePin("/usr/local/bin/codex-native", "f" * 64)
    binding = SimpleNamespace(
        identity=SimpleNamespace(mcs_pair="c1,c9"),
        executable=executable,
        gemini_selection=gemini_selection,
    )
    stdio = system_bus._RootV1StdioHandoff(
        DirectoryIdentity(1, 2, 0o40750),
        17,
        principal,
        relay,
        0o755,
        worker_project=(
            DirectoryIdentity(8, 41, 0o40750),
            SimpleNamespace(write_roots=()),
        )
        if gemini
        else None,
    )
    monkeypatch.setenv("INVOCATION_ID", invocation)
    monkeypatch.setattr(system_bus, "pidfs_identity", lambda fd: (11, 19))
    monkeypatch.setattr(system_bus, "lease_v1_agent_launcher_credential", credential)
    if role == "wrong_profile":
        with pytest.raises(
            system_bus.RootSystemBusError, match="root_agent_openai_scope_invalid"
        ):
            with attempt._lease_launcher_stdio(binding, stdio, relay, listener()):
                pytest.fail("the mismatched profile must not publish credentials")
        assert observed == []
        return
    with attempt._lease_launcher_stdio(binding, stdio, relay, listener()) as channel:
        assert channel == "listener"
    assert observed == ["credential", "removed"]


@pytest.mark.parametrize("failure", ("claim", "final_check"))
def test_worker_attempt_stops_the_verified_invocation_on_abort(monkeypatch, failure):
    attempt_type = system_bus._RootAgentStartAttempt
    attempt = object.__new__(attempt_type)
    observed = object()
    events = []
    attempt._lock = Lock()
    attempt._used = attempt._closed = attempt._managed_ready = False
    attempt._managed = True
    attempt._activity = object()
    attempt._activation_binding = None
    attempt._resources = SimpleNamespace(_take=lambda: True)
    attempt._observer = SimpleNamespace(_reference_attempted=True)
    attempt._job_adapter = object()
    attempt._deadline_ns = monotonic_ns() + 10**9
    attempt._stop_failed_worker = lambda post: events.append(("stop", post))
    attempt._managed_session = None
    attempt._verified_worker_start = None

    def reject(*args, **kwargs):
        raise system_bus.RootSystemBusError("worker_start_rejected")

    if failure == "claim":
        connection = SimpleNamespace(
            setblocking=lambda _: None,
            fileno=lambda: 10,
            close=lambda: events.append(("close claim", None)),
        )
        attempt._listener = SimpleNamespace(accept=lambda: (connection, None))
        attempt._source = SimpleNamespace(read_current_binding=reject)
        pending = SimpleNamespace(_lease_submitted_accept=lambda **_: nullcontext())
        reference = SimpleNamespace(read_post_start=lambda: observed)
        monkeypatch.setattr(attempt_type, "_wait_for_input", lambda *_: None)
        monkeypatch.setattr(attempt_type, "_require_submission", lambda *_: None)
        monkeypatch.setattr(
            attempt_type,
            "_run",
            lambda self: self._serve_claim(reference, pending, None),
        )
        expected = [("close claim", None), ("stop", observed)]
    else:

        def finish_native(self):
            self._verified_worker_start = observed
            resources = ExitStack()
            resources.callback(events.append, ("close session", None))
            stream = SimpleNamespace(
                shutdown=lambda how: events.append(("shutdown stream", how))
            )
            self._managed_session = system_bus._RootManagedAgentSession(
                object(),
                observed,
                stream,
                10,
                resources,
                stop_failed_worker=self._stop_failed_worker,
            )

        monkeypatch.setattr(attempt_type, "_run", finish_native)
        monkeypatch.setattr(attempt_type, "_effect_guard", reject)
        expected = [
            ("shutdown stream", socket.SHUT_RDWR),
            ("stop", observed),
            ("close session", None),
        ]

    with ThreadPoolExecutor(max_workers=1) as executor:
        assert (
            executor.submit(attempt.run).result(timeout=3)
            == system_bus._unavailable_dynamic_teamlead_control2_result()
        )
    attempt._discard_managed_session()
    assert events == expected


@pytest.mark.parametrize("replacement", (False, True))
def test_aborted_worker_exit_wait_never_acts_on_a_replacement(monkeypatch, replacement):
    observed = object()
    deadline = monotonic_ns() + 10**9
    reads = []
    monkeypatch.setattr(system_bus, "sleep", lambda _: None)

    def read(post, expires):
        assert (post, expires) == (observed, deadline)
        reads.append(post)
        if replacement and len(reads) == 2:
            raise system_bus.RootSystemBusError("pid1_unit_drift")
        return len(reads) == 2

    observer = SimpleNamespace(worker_family_ended=read)
    if replacement:
        with pytest.raises(system_bus.RootSystemBusError, match="pid1_unit_drift"):
            system_bus._Pid1StartObserver.wait_for_aborted_worker_exit(
                observer, observed, deadline
            )
    else:
        system_bus._Pid1StartObserver.wait_for_aborted_worker_exit(
            observer, observed, deadline
        )
    assert reads == [observed, observed]


@pytest.mark.parametrize("failure", (None, "job", "agent"))
@pytest.mark.parametrize("phase", ("turn", "resume"))
def test_root_sends_only_one_model_turn_after_job_and_agent_validation(
    monkeypatch, failure, phase
):
    attempt_type = system_bus._RootAgentStartAttempt
    attempt = object.__new__(attempt_type)
    attempt._managed = False
    attempt._stdio = SimpleNamespace(openai_relay=object())
    attempt._stdio_cancelled = Event()
    attempt._job_bus = object()
    attempt._observer = SimpleNamespace(_owner=object())
    attempt._lock = Lock()
    attempt._closed = False
    attempt._deadline_ns = monotonic_ns() + 2_000_000_000
    job_confirmed = Event()
    calls = []
    stream = SimpleNamespace(shutdown=lambda how: calls.append(("shutdown", how)))
    selection = AgentStartCodexSelection("gpt-6-sol", "low")
    native_proof = system_bus.NativeCodexCanaryProof(
        "gpt-6-sol", "low", True, True, "thread-owned-by-first-start", datetime.now(UTC)
    )
    attempt._resume_proof = (
        system_bus._RootNativeCanaryProof(native_proof, "1" * 32)
        if phase == "resume"
        else None
    )
    envelope = SimpleNamespace(
        codex_selection=selection, principal=SimpleNamespace(mcs_pair="c1,c9")
    )
    post = SimpleNamespace(
        main_process=SimpleNamespace(pid=12),
        agent_uid=345,
        agent_gid=345,
        invocation_id="2" * 32,
    )

    def run_job(*_args):
        if failure == "job":
            raise RuntimeError("unit job failed")
        job_confirmed.set()

    def validate(_attempt, checked_stream, checked_pidfd):
        assert job_confirmed.is_set()
        assert (checked_stream, checked_pidfd) == (stream, 25)
        if failure == "agent":
            raise RuntimeError("agent no longer live")
        calls.append("agent validated")

    def prove(channel, credentials, checked_selection, mcs_pair, **options):
        assert phase == "turn"
        assert channel is stream
        assert credentials == (12, 345, 345)
        assert checked_selection is selection and mcs_pair == "c1,c9"
        authorize_turn = options.pop("authorize_turn")
        assert options == {
            "deadline_ns": attempt._deadline_ns,
            "cancelled": attempt._stdio_cancelled,
        }
        assert calls == ["agent validated"]
        with authorize_turn():
            calls.append("one model turn")
        return native_proof

    def resume(channel, credentials, proof, mcs_pair, **options):
        assert phase == "resume" and proof is native_proof
        assert channel is stream and credentials == (12, 345, 345)
        assert proof.thread_id == "thread-owned-by-first-start" and mcs_pair == "c1,c9"
        assert options["deadline_ns"] == attempt._deadline_ns
        assert calls == ["agent validated"]
        calls.append("one resume without a turn")

    @contextmanager
    def authorize(_attempt, checked_stream, checked_pidfd):
        assert (checked_stream, checked_pidfd) == (stream, 25)
        assert job_confirmed.is_set()
        calls.append("turn authorized")
        yield

    monkeypatch.setattr(attempt_type, "_run_job", run_job)
    monkeypatch.setattr(
        attempt_type, "_serve_claim", lambda *_args: (envelope, post, 25)
    )
    monkeypatch.setattr(attempt_type, "_verify_stdio", lambda *_args: stream)
    monkeypatch.setattr(attempt_type, "_check_started_stdio", validate)
    monkeypatch.setattr(attempt_type, "_authorize_native_request", authorize)
    monkeypatch.setattr(system_bus, "proof_canary_model_turn", prove)
    monkeypatch.setattr(system_bus, "verify_canary_resume", resume)
    monkeypatch.setattr(
        system_bus,
        "_DBusSystemdJobConnection",
        lambda *_args, **_kwargs: SimpleNamespace(close_and_wait=lambda _: True),
    )
    pending = SimpleNamespace(unit_name="the-hive-agent@c1,c9.service")

    def wait_for_completed_invocation(observed, pidfd, cancelled):
        assert (
            observed is post and pidfd == 25 and cancelled is attempt._stdio_cancelled
        )
        calls.append("manager confirms exit")

    reference = SimpleNamespace(
        wait_for_completed_invocation=wait_for_completed_invocation
    )
    if failure is None:
        proof = attempt._run_prepared(reference, pending, "c1,c9", object())
        assert proof.native is native_proof
        assert proof.invocation_id == post.invocation_id
        effect = (
            ["turn authorized", "one model turn"]
            if phase == "turn"
            else ["one resume without a turn"]
        )
        assert calls == [
            "agent validated",
            *effect,
            "agent validated",
            ("shutdown", socket.SHUT_WR),
            "manager confirms exit",
        ]
    else:
        with pytest.raises(RuntimeError):
            attempt._run_prepared(reference, pending, "c1,c9", object())
        assert not calls


@pytest.mark.parametrize("resume_fails", [False, True])
def test_root_holds_the_pid1_reference_across_the_resume_attempt(
    monkeypatch, resume_fails
):
    attempt_type = system_bus._RootAgentStartAttempt
    attempt = object.__new__(attempt_type)
    calls = []
    binding = SimpleNamespace(identity=SimpleNamespace(mcs_pair="c1,c9"))
    proof = object()

    @contextmanager
    def selection(**_options):
        calls.append("registry acquired")
        try:
            yield
        finally:
            calls.append("registry released")

    @contextmanager
    def unit(*_args, **options):
        assert options["prior_invocation_id"] is None
        calls.append("manager holds unit")
        try:
            yield SimpleNamespace(
                pre_start=object(), require_pre_start_current=lambda: None
            )
        finally:
            calls.append("manager releases unit")

    @contextmanager
    def handoff(*_args, **_options):
        yield None
        calls.append("start resources released")

    attempt._deadline_ns = monotonic_ns() + 2_000_000_000
    attempt._resume_proof = None
    attempt._activation_binding = None
    attempt._managed = False
    attempt._stdio = None
    attempt._home_operations = object()
    attempt._pin = SimpleNamespace(release=object())
    attempt._source = SimpleNamespace(
        lease_current_selection=selection,
        read_current_binding=lambda **_options: binding,
        lease_home_parent=lambda **_options: nullcontext((object(), object())),
        verify_current_selection=lambda **_options: None,
    )
    attempt._observer = SimpleNamespace(lease_start_unit=unit)
    monkeypatch.setattr(attempt_type, "_require_active", lambda _attempt: None)
    monkeypatch.setattr(attempt_type, "_require_listener", lambda _attempt: None)
    monkeypatch.setattr(attempt_type, "_require_binding", lambda *_args: None)
    monkeypatch.setattr(attempt_type, "_lease_stdio", handoff)
    monkeypatch.setattr(attempt_type, "_run_prepared", lambda *_args, **_kwargs: proof)
    monkeypatch.setattr(
        system_bus.PendingStart,
        "_from_prepared_state_directory",
        staticmethod(lambda *_args, **_options: nullcontext(object())),
    )

    def resume(_attempt, first):
        assert first is proof
        assert calls == [
            "registry acquired",
            "manager holds unit",
            "start resources released",
        ]
        calls.append("resume attempted")
        if resume_fails:
            raise MemoryError
        return proof

    monkeypatch.setattr(attempt_type, "_resume_completed_canary", resume)
    if resume_fails:
        with pytest.raises(MemoryError):
            attempt._run()
    else:
        assert attempt._run() is proof
    assert calls[-3:] == [
        "resume attempted",
        "manager releases unit",
        "registry released",
    ]


@pytest.mark.parametrize("drift", [None, "socket_pidfd", "manager_invocation"])
def test_native_claim_matches_the_pid1_pidfd_before_accepting_the_peer(
    monkeypatch, drift
):
    attempt = object.__new__(system_bus._RootAgentStartAttempt)
    process = system_bus._NativePid1ProcessOperations()
    attempt._observer = SimpleNamespace(_process=process)
    attempt._linux_operations = None
    post = system_bus.Pid1PostStart(
        "the-hive-agent@c1\\x2cc9.service",
        "a" * 32,
        7,
        18,
        5,
        20,
        61500,
        61500,
        system_bus.PidfdIdentity(12, 19),
    )
    seen = []
    fresh = (
        replace(post, invocation_id="d" * 32) if drift == "manager_invocation" else post
    )
    reference = SimpleNamespace(lease_post_start=lambda: nullcontext((fresh, 25)))
    socket_pidfd = 24 if drift == "socket_pidfd" else 23
    options = SimpleNamespace(
        acquire_peer_pidfd=lambda: nullcontext(socket_pidfd),
        peer_credentials=lambda: (12, 61500, 61500),
        selinux_enforcing=lambda: True,
        peer_security_context=lambda: b"system_u:system_r:the_hive_agent_t:s0:c1,c9",
    )
    monkeypatch.setattr(
        system_bus, "_ConnectedSeqpacketSocketOptions", lambda *_: options
    )
    monkeypatch.setattr(
        system_bus, "pidfs_identity", lambda fd: (34, 24 if fd == 24 else 19)
    )
    monkeypatch.setattr(type(process), "require_alive", lambda _, fd: seen.append(fd))
    verify = attempt._native_peer_verifier(reference, post, 22, "c1,c9")
    if drift is None:
        peer = verify(object())
        assert (
            peer.invocation_id == post.invocation_id
            and peer.pid == post.main_process.pid
        )
        assert seen == [23, 23, 22]
    else:
        with pytest.raises(
            system_bus.RootSystemBusError, match="root_agent_native_peer_invalid"
        ):
            verify(object())
        assert seen == ([] if drift == "socket_pidfd" else [23])


def _gateway_permit(host, manager, broker, gateway, principal, deadline_ns):
    return system_bus._Control2GatewayInvocationPermit(
        release=SPEC,
        boot_id=system_bus._control2_boot_id(),
        admission=RootHostParticipantBinding(
            RootHostParticipant.SYSTEM_BUS_ADMISSION, GENERATION
        ),
        host_generation=host.snapshot().host_generation,
        bus_id=str(
            broker._bus.call_blocking(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetId",
                "",
                (),
            )
        ),
        service_sender=broker._bus.get_unique_name(),
        gateway_sender=gateway.get_unique_name(),
        method=system_bus.BUS_METHOD,
        activation_id=_ACTIVATION_ID,
        canary_principal_id=principal,
        role="koenigin",
        helper_sha256="3" * 64,
        unit_name=_GATEWAY_UNIT,
        service=system_bus._Pid1ServiceObservation(
            _GATEWAY_PATH,
            INVOCATION.hex(),
            _PID,
            _GATEWAY_GROUP,
            manager.gateway_started_us * 1000,
        ),
        process=system_bus._Pid1StartProcObservation(
            _START_TICKS, _UID, _GID, _GATEWAY_GROUP
        ),
        cgroup_id=_CGROUP,
        credentials=system_bus._Control2CallerIdentity(
            _PID, _UID, _GATEWAY_GROUPS, _GATEWAY_LABEL
        ),
        expires_at_ns=deadline_ns,
    )


def _control2_request(root_owner, interface=SPEC.system_bus_interface):
    return MethodCallMessage(
        root_owner, system_bus.BUS_PATH, interface, system_bus.BUS_METHOD
    )


def _call_control2(gateway, root_owner):
    reply = gateway.send_message_with_reply_and_block(_control2_request(root_owner), 5)
    assert reply.get_signature() == "uss"
    return tuple(reply.get_args_list())


@pytest.mark.parametrize("include_thread_id", [False, True])
@pytest.mark.parametrize("challenge_mode", [None, "ready", "denied"])
def test_regular_control2_routes_one_live_queen_proof_to_the_pool_owner(
    private_bus,
    monkeypatch,
    live_mcp_pidfd,
    challenge_mode,
    include_thread_id,
):
    from the_hive.dynamic_teamlead_root_ipc import request_regular_teamlead_start
    from the_hive.queen_start_authorization import QueenWorkerDelivery

    if not os.getuid() or not os.getgid():
        pytest.skip("Gateway fixture uses an unprivileged peer")
    host = reconciled_host()
    broker = system_bus.HomeBrokerControlService(
        host,
        7,
        SPEC,
        private_bus_address=private_bus.address,
        _control2_only=True,
    )
    helper = system_bus._Pid1UnitFileSpec(
        system_bus._CONTROL2_GATEWAY_HELPER,
        0o755,
        "a" * 64,
        "release",
    )
    pid = os.getpid()
    worker = system_bus.GatewaySocketPeer(
        pid,
        os.getuid(),
        os.getgid(),
        *system_bus.pidfs_identity(live_mcp_pidfd),
    )
    gateway_pid = pid + 1
    gateway_fd = 321
    original_pidfd_check = system_bus._require_control2_pidfd
    received = []
    deliveries = []
    gateway_live = Event()
    ready = Event()
    thread_id = "019de489-f2de-7e78-9aef-9753d389f710"

    @contextmanager
    def private_reader():
        bus = dbus.bus.BusConnection(private_bus.address)
        try:
            yield bus
        finally:
            bus.close()

    @contextmanager
    def lease_gateway(_observer, sender, pinned_helper, *, deadline_ns):
        assert pinned_helper is helper and deadline_ns > monotonic_ns()
        if sender != gw.get_unique_name():
            raise system_bus.RootSystemBusError("control2_gateway_boot_invalid")
        observed = system_bus._Control2CallerIdentity(
            gateway_pid,
            worker.uid,
            (worker.gid,),
            system_bus._CONTROL2_GATEWAY_LABEL,
        )
        gateway_live.set()
        try:
            yield None, None, None, observed, gateway_fd
        finally:
            gateway_live.clear()

    def check_pidfd(fd, expected_pid):
        if fd == gateway_fd:
            assert expected_pid == gateway_pid and gateway_live.is_set()
        else:
            original_pidfd_check(fd, expected_pid)

    def consume(proof, worker_fd, deadline, require_current, request_model=None):
        require_current()
        assert gateway_live.is_set()
        assert deadline > monotonic_ns()
        assert system_bus.pidfs_identity(worker_fd) == system_bus.pidfs_identity(
            live_mcp_pidfd
        )
        received.append(proof)
        if proof.repository_id == "revoked":
            host.mark_participant_lost(
                RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, 7)
            )
            return True
        elif challenge_mode is not None:
            assert request_model is not None
            ready = request_model(
                system_bus.RegularModelChallenge(
                    proof.request_id,
                    "gpt-6.2-sol",
                    "a" * 64,
                )
            )
            assert ready is (challenge_mode == "ready")
            if not ready:
                return False
        return system_bus._RegularPoolStarted(thread_id)

    def deliver(proof, deadline, require_current):
        require_current()
        assert gateway_live.is_set() and deadline > monotonic_ns()
        assert proof.worker_delivery is not None
        deliveries.append(proof)
        return True

    def request(sender, raw, *, destination=None):
        call = _control2_request(destination or broker._bus.get_unique_name())
        call.append(dbus.ByteArray(raw), signature="ay")
        reply = sender.send_message_with_reply_and_block(call, 5)
        assert reply.get_signature() == "uss"
        return tuple(reply.get_args_list())

    monkeypatch.setattr(
        system_bus._RootAgentStartAttempt,
        "_lease_native_system_bus",
        staticmethod(private_reader),
    )
    monkeypatch.setattr(system_bus, "_lease_control2_gateway_process", lease_gateway)
    monkeypatch.setattr(system_bus, "_require_control2_pidfd", check_pidfd)
    with (
        private_reader() as gw,
        private_reader() as other,
        ThreadPoolExecutor(1) as pool,
    ):
        other.request_name(system_bus._SYSTEMD_NAME, dbus.bus.NAME_FLAG_DO_NOT_QUEUE)
        GLib.idle_add(ready.set)
        future = pool.submit(
            broker.run_regular_starts,
            helper,
            consume,
            model_challenges=challenge_mode is not None,
            deliver=deliver,
        )
        try:
            assert ready.wait(2)
            proof = QueenStartAuthorization(
                "b" * 32,
                "queen",
                "repository",
                worker,
                monotonic_ns(),
                include_thread_id=include_thread_id,
            )
            encode = encode_queen_start_authorization
            unavailable = (2, "unavailable", "dynamic_teamlead_runtime_unavailable")
            assert (
                request(gw, encode(proof), destination=system_bus.BUS_NAME)
                == unavailable
            )
            assert request(other, encode(proof)) == unavailable
            assert request(gw, encode(proof) + b"\n") == unavailable
            expired = replace(proof, issued_ns=monotonic_ns() - 11 * 10**9)
            assert request(gw, encode(expired)) == unavailable
            replaced_worker = replace(worker, pidfs_inode=worker.pidfs_inode + 1)
            assert (
                request(gw, encode(replace(proof, worker=replaced_worker)))
                == unavailable
            )
            assert received == []
            visited = []

            def prepare_model(challenge):
                assert challenge.request_id == proof.request_id
                assert challenge.model_id == "gpt-6.2-sol"
                visited.append(challenge)
                assert request(other, challenge.answer(True)) == unavailable
                foreign = replace(challenge, request_id="d" * 32)
                assert request(gw, foreign.answer(True)) == unavailable
                return challenge_mode == "ready"

            result = request_regular_teamlead_start(
                gw,
                proof,
                deadline_ns=monotonic_ns() + 5_000_000_000,
                on_challenge=prepare_model,
            )
            assert result["status"] == (
                "unavailable" if challenge_mode == "denied" else "started"
            )
            assert result.get("thread_id") == (
                thread_id if include_thread_id and challenge_mode != "denied" else None
            )
            assert len(visited) == (0 if challenge_mode is None else 1)
            assert request(gw, encode(proof)) == unavailable
            assert received == [proof]
            delivery = replace(
                proof,
                request_id="e" * 32,
                include_thread_id=False,
                worker_delivery=QueenWorkerDelivery("a" * 32, "tl-" + "f" * 32),
            )
            assert request(other, encode(delivery)) == unavailable
            assert request(gw, encode(delivery)) == (2, "started", "none")
            assert request(gw, encode(delivery)) == unavailable
            assert deliveries == [delivery]
            assert received == [proof]
            revoked = replace(proof, repository_id="revoked", request_id="c" * 32)
            assert request(gw, encode(revoked)) == unavailable
            assert received == [proof, revoked]
        finally:
            GLib.idle_add(broker.close)
            future.result(5)


@pytest.mark.parametrize(
    "drift", [None, "principal", "account", "credential", "reasoning", "model"]
)
def test_prepared_v1_pool_scope_survives_registry_update_without_expansion(drift):
    snapshot = registry_snapshot()
    principal = replace(
        snapshot.runtime_principals[0],
        profile_id="GPT1",
        model="gpt-6.2-sol",
        reasoning="low",
    )
    profile = system_bus.ProfileBinding(
        principal.profile_id, principal.credential_binding_id
    )
    request = system_bus.DynamicTeamleadRequest(
        principal.principal_id,
        principal.account_id,
        snapshot.generation + 1,
        "gpt-6.2-sol",
        "low",
    )
    plan = system_bus.DynamicTeamleadPlan(request, profile, principal)
    if drift == "principal":
        plan = replace(plan, request=replace(request, agent_id="tl-" + "a" * 32))
    elif drift == "account":
        plan = replace(plan, profile_binding=replace(profile, profile_id="GPT2"))
    elif drift == "credential":
        plan = replace(
            plan,
            profile_binding=replace(
                profile, credential_binding_id="hmac-sha256:" + "b" * 64
            ),
        )
    elif drift == "reasoning":
        plan = replace(plan, request=replace(request, reasoning="high"))
    elif drift == "model":
        plan = replace(plan, request=replace(request, model="gpt-6-astra"))
    eligible = system_bus._matches_prepared_v1_pool_scope(
        plan, principal.principal_id, profile
    )
    assert eligible is (drift is None)


@pytest.mark.parametrize("profile_id", ("BW_Work", "work-cli"))
def test_enrolled_teamlead_uses_the_latest_sol_and_requires_fresh_resume_evidence(
    profile_id,
):
    snapshot = registry_snapshot()
    principal = replace(
        snapshot.runtime_principals[0],
        profile_id=profile_id,
        model="gpt-6.2-sol",
        reasoning="low",
    )
    meter = "BW_Work"
    aliases = {} if profile_id == meter else {profile_id: meter}
    snapshot = replace(snapshot, runtime_principals=(principal,))
    now = datetime.now(UTC)
    evidence = UsageEvidenceV2(
        (
            AccountUsageEvidenceV2(
                meter,
                (),
                (),
                (),
                CurrentQuotaV2(
                    now - timedelta(minutes=1), now + timedelta(minutes=5), 80.0
                ),
            ),
        ),
        "partial",
        now,
        now,
        (
            PoolAuthorityV2(
                meter,
                meter,
                "openai",
                ("persistent",),
                ("sol",),
                True,
                True,
                True,
                "low",
                "xhigh",
            ),
        ),
        ModelInvocabilityProjectionV1(
            "complete",
            "fixture",
            (
                ModelInvocabilityV1(
                    meter, "gpt-6.3-sol", "codex_cli", True, True, True, True
                ),
                ModelInvocabilityV1(
                    "GPT1", "gpt-6.4-sol", "codex_cli", True, True, True, True
                ),
            ),
        ),
    )
    rank = system_bus.rank_registered_teamleads
    options = dict(now=now, allow_gpt1_sol_probe=False, usage_account_aliases=aliases)
    (plan,) = rank(snapshot, evidence, prefer_latest_sol=True, **options)
    assert plan.request.model == "gpt-6.3-sol"
    assert plan.request.reasoning == "low"
    assert plan.profile_binding.metered_account_id == meter
    assert rank(
        snapshot,
        evidence,
        resume_model=(principal.principal_id, "gpt-6.3-sol"),
        **options,
    ) == (plan,)
    assert (
        rank(
            snapshot,
            evidence,
            resume_model=(principal.principal_id, "gpt-6.4-sol"),
            **options,
        )
        == ()
    )


@pytest.mark.parametrize("model_id", ["gpt-6-sol", "gpt-6.12-sol"])
@pytest.mark.parametrize(
    "failure",
    [
        None,
        "already_attested",
        "attested_newer_sol",
        "newer_sol_account_mismatch",
        "drift",
        "model_denied",
        "quota_expired",
        "probe_rejected_with_alternative",
        "alternative_expires_during_probe",
        "alternative_overtakes_during_probe",
        "alternative_qualifies_during_probe",
        "alternative_frees_during_probe",
        "probe_unpublished",
        "start_failed",
        "start_outcome_unknown",
        "start_none_runner_busy",
        "home_replaced",
        "home_replaced_during_probe",
        "runner_busy",
        "runner_busy_during_probe",
        "record_conflict",
        "record_conflict_runner_busy",
        "revoked_before_adoption",
        "resume",
        "resume_upgraded",
        "resume_other_project",
        "resume_missing_binding",
        "resume_missing_evidence",
        "resume_model_denied",
        "resume_account_mismatch",
        "unknown_review_assignment",
        "review_view_not_bound",
        "review_wrong_repository",
        "review_wrong_boot",
        "review_submitted",
        "review_accepted_request_lost",
        "review_submission_uncertain",
        "review_submission_unsent",
        "review_result_timeout",
        "review_demand_proof",
        "review_invalid_input",
    ],
)
def test_regular_pool_reserves_the_best_free_bound_principal(
    tmp_path,
    monkeypatch,
    capsys,
    failure,
    model_id,
):
    alternative_expires = failure == "alternative_expires_during_probe"
    alternative_overtakes = failure == "alternative_overtakes_during_probe"
    alternative_qualifies = failure == "alternative_qualifies_during_probe"
    alternative_frees = failure == "alternative_frees_during_probe"
    third_wins = alternative_expires or alternative_overtakes or alternative_qualifies
    probe_rejected = (
        failure == "probe_rejected_with_alternative" or third_wins or alternative_frees
    )
    record_conflict = failure in {"record_conflict", "record_conflict_runner_busy"}
    retains_reservation = failure in {
        "start_outcome_unknown",
        "start_none_runner_busy",
        "record_conflict_runner_busy",
    }
    host = reconciled_host()
    broker = object.__new__(system_bus.HomeBrokerControlService)
    broker._host = host
    broker._release = SPEC
    snapshot = registry_snapshot()
    first = replace(
        snapshot.runtime_principals[0],
        profile_id="GPT1",
        reasoning="low",
        model=model_id,
    )
    better = replace(
        first,
        account_id="second-account",
        principal_id="tl-" + "a" * 32,
        profile_id="GPT2",
        credential_binding_id="hmac-sha256:" + "b" * 64,
    )
    third = replace(
        first,
        account_id="unknown-account",
        principal_id="tl-" + "c" * 32,
        profile_id="GPT3",
        credential_binding_id="hmac-sha256:" + "c" * 64,
    )
    fallback_principal = third if third_wins else better
    expected_principal = fallback_principal if probe_rejected else first
    snapshot = replace(
        snapshot,
        accounts=(
            snapshot.accounts[0],
            replace(
                snapshot.accounts[0],
                account_id=better.account_id,
                credential_binding_id=better.credential_binding_id,
            ),
            replace(
                snapshot.accounts[0],
                account_id=third.account_id,
                credential_binding_id=third.credential_binding_id,
            ),
        ),
        runtime_principals=(first, better, third),
    )
    root = tmp_path / "pool-state"
    root.mkdir(mode=0o700)
    _write_private_fixture(root / ".hive-state.lock")
    registry_path = root / "registry.json"
    _write_private_fixture(registry_path, _fleet_bytes(snapshot))
    thread_id = "019de489-f2de-7e78-9aef-9753d389f710"
    thread_binding = root / f"managed-thread-{thread_id}.json"
    if record_conflict:
        _write_private_fixture(thread_binding, b'{"repository_id":"other-project"}\n')
    registry = _root_store(root)
    home_parent = tmp_path / "prepared"
    home_parent.mkdir(mode=0o700)
    home_name = system_bus.agent_start_home_path_for_mcs(MCS).rsplit("/", 1)[-1]
    home_path = home_parent / home_name
    home_path.mkdir(mode=0o700)
    home_info, parent_info = home_path.stat(), home_parent.stat()
    home_pin = DirectoryIdentity(home_info.st_dev, home_info.st_ino, home_info.st_mode)
    parent_pin = DirectoryIdentity(
        parent_info.st_dev, parent_info.st_ino, parent_info.st_mode
    )
    now = datetime.now(UTC)
    usage = UsageEvidenceV2(
        tuple(
            AccountUsageEvidenceV2(
                name,
                (),
                (),
                (),
                CurrentQuotaV2(
                    now - timedelta(minutes=3),
                    now + timedelta(minutes=-1 if expired else 2),
                    weekly,
                ),
            )
            for name, weekly, expired in (
                ("GPT1", 90.0 if probe_rejected else 40.0, False),
                ("GPT2", 95.0 if alternative_frees else 80.0, False),
                ("GPT3", 70.0, not (alternative_expires or alternative_overtakes)),
            )
        ),
        "partial",
        now,
        now,
        tuple(
            PoolAuthorityV2(
                name,
                name,
                "openai",
                ("persistent",),
                ("sol",),
                True,
                True,
                True,
                "low",
                "xhigh",
            )
            for name in ("GPT1", "GPT2", "GPT3")
        ),
        ModelInvocabilityProjectionV1(
            "complete",
            "fixture",
            (
                ModelInvocabilityV1(
                    "GPT2", better.model, "codex_cli", True, True, True, True
                ),
                ModelInvocabilityV1(
                    "GPT3",
                    third.model,
                    "codex_cli",
                    True,
                    True,
                    True,
                    True,
                ),
            ),
        ),
    )
    attempts = []
    probes = []
    started = []
    ended = []
    runner_checks = []
    review_submissions = []
    retired_views = []
    review_input_checks = []
    deliver_review = failure in {
        "review_submitted",
        "review_accepted_request_lost",
        "review_submission_uncertain",
        "review_submission_unsent",
        "review_result_timeout",
        "review_demand_proof",
        "review_invalid_input",
    }
    review_boot_id = "019de489-f2de-7e78-9aef-9753d389f711"
    review = deliver_review or failure in {
        "unknown_review_assignment",
        "review_view_not_bound",
        "review_wrong_repository",
        "review_wrong_boot",
    }
    resuming = failure in {
        "resume",
        "resume_upgraded",
        "resume_other_project",
        "resume_missing_binding",
        "resume_missing_evidence",
        "resume_model_denied",
        "resume_account_mismatch",
    }
    upgraded = failure in {
        "attested_newer_sol",
        "newer_sol_account_mismatch",
        "resume_upgraded",
    }
    selected_model = "gpt-6.20-sol" if upgraded else first.model
    proof = QueenStartAuthorization(
        "a" * 32,
        "queen",
        "repository",
        object(),
        monotonic_ns(),
        resume_thread_id=thread_id if resuming else None,
        review_assignment_id=thread_id if review else None,
    )
    if review and failure != "unknown_review_assignment":
        from the_hive.dynamic_teamlead_a3_registry import (
            PreparedRootReviewAssignment,
            RootFleetV2RegistryError,
        )

        prepared_review = PreparedRootReviewAssignment(
            thread_id,
            "other-project"
            if failure == "review_wrong_repository"
            else proof.repository_id,
            proof.principal_id,
            first.principal_id,
            thread_id if failure == "review_wrong_boot" else review_boot_id,
            "d" * 64,
            "Review the prepared source.",
            DirectoryIdentity(9, 11, 0o40555),
        )
        registry.prepare_review_assignment(prepared_review, before_create=lambda: None)
        with pytest.raises(
            RootFleetV2RegistryError, match="fleet_v2_review_assignment_unavailable"
        ):
            registry.prepare_review_assignment(
                replace(prepared_review, task="Replacement task"),
                before_create=lambda: pytest.fail(
                    "replacement reached the publication boundary"
                ),
            )
        assert (
            registry.require_prepared_review(
                thread_id,
                repository_id=prepared_review.repository_id,
                queen_id=prepared_review.queen_id,
                boot_id=prepared_review.boot_id,
            )
            == prepared_review
        )
    existing_binding = None
    if resuming and failure != "resume_missing_binding":
        from the_hive.dynamic_teamlead import (
            DynamicTeamleadRequest,
            prepare_dynamic_teamlead,
        )

        plan = prepare_dynamic_teamlead(
            snapshot,
            DynamicTeamleadRequest(
                first.principal_id,
                first.account_id,
                snapshot.generation,
                selected_model,
                first.reasoning,
            ),
            system_bus.ProfileBinding(first.profile_id, first.credential_binding_id),
            allow_sol_revision=True,
        )
        repository_id = (
            "other-project"
            if failure == "resume_other_project"
            else proof.repository_id
        )
        registry.bind_managed_thread(
            plan,
            thread_id=thread_id,
            repository_id=repository_id,
            queen_id=proof.principal_id,
            home=home_pin,
            before_create=lambda: None,
        )
        existing_binding = thread_binding.read_bytes()

    def publish_model():
        nonlocal usage
        usage = replace(
            usage,
            model_invocability=replace(
                usage.model_invocability,
                capabilities=(
                    *usage.model_invocability.capabilities,
                    ModelInvocabilityV1(
                        "GPT1", selected_model, "codex_cli", True, True, True, True
                    ),
                ),
            ),
        )

    if failure == "resume_model_denied":
        usage = replace(
            usage,
            model_invocability=replace(
                usage.model_invocability,
                capabilities=(
                    *usage.model_invocability.capabilities,
                    ModelInvocabilityV1(
                        "GPT1", selected_model, "codex_cli", True, True, True, False
                    ),
                ),
            ),
        )
    if (
        (
            deliver_review
            and failure not in {"review_demand_proof", "review_invalid_input"}
        )
        or upgraded
        or failure
        in {
            "already_attested",
            "resume",
            "resume_other_project",
            "resume_missing_binding",
        }
    ):
        publish_model()
    if upgraded or failure in {"resume", "review_submitted"}:
        challenger = "gpt-6.30-sol" if resuming else "gpt-6.3-sol"
        usage = replace(
            usage,
            model_invocability=replace(
                usage.model_invocability,
                capabilities=(
                    *usage.model_invocability.capabilities,
                    ModelInvocabilityV1(
                        "GPT1", challenger, "codex_cli", True, True, True, True
                    ),
                    ModelInvocabilityV1(
                        "GPT1", "gpt-9-sol", "codex_cli", True, True, True, False
                    ),
                    ModelInvocabilityV1(
                        "GPT1", "gpt-9-terra", "codex_cli", True, True, True, True
                    ),
                    ModelInvocabilityV1(
                        "GPT1", "gpt-8-sol", "different_runner", True, True, True, True
                    ),
                ),
            ),
        )

    @contextmanager
    def reserve(plan, repository, _deadline):
        nonlocal usage
        assert repository == proof.repository_id
        assert sessions.claim(plan.request.account_id) is None
        retained = int(retains_reservation and bool(started))
        assert host.snapshot().active_leases_or_reservations == 1 + retained
        attempts.append(plan.principal.profile_id)
        if plan.principal.profile_id == "GPT2" and (
            not probe_rejected or (alternative_frees and not probes)
        ):
            yield None
            return
        identity = BrokerIdentity(
            plan.principal.principal_id,
            3,
            MCS,
            "slot",
            7,
            "a" * 64,
            "b" * 64,
            4,
        )
        pending = PendingStartBinding(
            SPEC,
            snapshot.generation,
            plan.principal.principal_id,
            identity,
            home_pin,
            "e" * 64,
            home_info.st_uid,
            home_info.st_gid,
            _EXECUTABLE,
            AgentStartCodexSelection(plan.request.model, plan.request.reasoning),
        )
        if failure == "drift":
            _write_private_fixture(
                registry_path, _fleet_bytes(replace(snapshot, generation=8))
            )
        if failure == "model_denied":
            usage = replace(
                usage,
                model_invocability=replace(
                    usage.model_invocability,
                    capabilities=(
                        *usage.model_invocability.capabilities,
                        ModelInvocabilityV1(
                            "GPT1", first.model, "codex_cli", True, True, True, False
                        ),
                    ),
                ),
            )
        if failure == "quota_expired":
            expired = replace(
                usage.accounts[0].current_quota, expires_at=now - timedelta(minutes=1)
            )
            usage = replace(
                usage,
                accounts=(
                    replace(usage.accounts[0], current_quota=expired),
                    *usage.accounts[1:],
                ),
            )
        if failure == "home_replaced":
            replace_home()
        parent_fd = os.open(home_parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield system_bus._RootRegistryAgentStartSource(
                registry,
                plan.request,
                plan.profile_binding,
                pending,
                parent_fd,
                parent_pin,
                allow_sol_revision=True,
            )
        finally:
            os.close(parent_fd)
            ended.append(plan.principal.profile_id)

    def replace_home():
        home_path.rename(home_parent / "former")
        home_path.mkdir(mode=0o700)

    def start(
        source,
        accepted,
        _worker,
        _deadline,
        require_current,
        activity,
        *,
        review_assignment=None,
    ):
        require_current()
        assert accepted is proof and host.snapshot().active_leases_or_reservations == 1
        assert activity.host_generation == host.snapshot().host_generation
        assert host.snapshot().active_principals_or_agents == 1
        assert source._selection.agent_id == expected_principal.principal_id
        assert source._selection.model == selected_model
        if upgraded:

            def read_bound_selection():
                with source.lease_current_selection(deadline_ns=_deadline):
                    return source.read_current_binding(
                        deadline_ns=_deadline
                    ).codex_selection

            with ThreadPoolExecutor(max_workers=1) as pool:
                assert pool.submit(read_bound_selection).result(
                    2
                ) == AgentStartCodexSelection(
                    selected_model,
                    first.reasoning,
                )
        started.append(source._profile.profile_id)
        if failure in {"start_failed", "start_none_runner_busy"}:
            return None
        if failure == "start_outcome_unknown":
            raise RuntimeError("native start outcome unknown")
        stream, peer = socket.socketpair()
        resources = ExitStack()
        resources.enter_context(stream)
        resources.enter_context(peer)
        process = system_bus.Pid1PostStart(
            UNIT,
            INVOCATION.hex(),
            *_CGROUP,
            GENERATION,
            monotonic_ns(),
            _UID,
            _GID,
            PidfdIdentity(_PID, _START_TICKS),
        )
        pidfd = os.pidfd_open(_PID)
        resources.callback(os.close, pidfd)
        thread = system_bus.NativeCodexManagedThread(
            thread_id,
            source._binding.codex_selection,
            (),
            b"",
            review_workspace=deliver_review,
        )
        assert (review_assignment is not None) is deliver_review
        session = system_bus._RootManagedAgentSession(
            thread, process, stream, pidfd, resources
        )
        if deliver_review:
            assert review_assignment == prepared_review
            session.review_input = "attested fixture and review task"
            session.verify_review_view = lambda: None
            session.retire_review_view = lambda: retired_views.append(
                (review_assignment.assignment_id, stream.fileno()),
            )
        return session

    def submit_review(
        _stream, _credentials, thread, task, *, deadline_ns, cancelled, authorize
    ):
        assert (
            deliver_review and deadline_ns > monotonic_ns() and not cancelled.is_set()
        )
        assert (
            thread.thread_id == thread_id and task == "attested fixture and review task"
        )
        consumed = root / f"submitted-review-{thread_id}.json"
        assert not consumed.exists()
        with authorize():
            assert consumed.read_text() == thread_id + "\n"
            review_submissions.append(thread.thread_id)
            if failure == "review_submission_uncertain":
                raise system_bus.NativeCodexReadbackError(
                    "native_codex_review_submission_unconfirmed"
                )
            if failure == "review_submission_unsent":
                raise system_bus.NativeCodexReadbackError(
                    "native_codex_review_submission_unconfirmed",
                    stage="native_codex_authorized_send_not_attempted",
                )
        return SimpleNamespace(turn_id="review-turn")

    def collect_review(
        _stream, _credentials, checked_thread_id, accepted, *, deadline_ns, cancelled
    ):
        assert deliver_review and failure in {
            "review_submitted",
            "review_accepted_request_lost",
            "review_result_timeout",
            "review_demand_proof",
        }
        assert checked_thread_id == thread_id and accepted.turn_id == "review-turn"
        assert deadline_ns > monotonic_ns()
        if failure == "review_result_timeout":
            raise system_bus.NativeCodexReadbackError(
                "native_codex_review_result_unconfirmed",
                stage="native_codex_review_result_deadline_reached",
            )
        return "Fixture review result"

    def verify_review_input(review, selection):
        assert deliver_review and review == prepared_review
        assert selection == AgentStartCodexSelection(first.model, first.reasoning)
        assert not probes and not started
        review_input_checks.append(review.assignment_id)
        if failure == "review_invalid_input":
            system_bus._fail("root_review_project_input_invalid")

    def request_model(challenge):
        nonlocal usage
        assert challenge == system_bus.RegularModelChallenge(
            proof.request_id,
            selected_model,
            "a" * 64,
            verify_only=upgraded or resuming,
        )
        assert host.snapshot().active_leases_or_reservations == 1
        assert not ended
        if deliver_review:
            assert failure == "review_demand_proof" and review_input_checks == [
                thread_id
            ]
        probes.append(challenge.request_id)
        if third_wins:
            gpt1, gpt2, gpt3 = usage.accounts
            if alternative_expires or alternative_qualifies:
                expired = replace(
                    gpt2.current_quota,
                    expires_at=now - timedelta(minutes=1),
                )
                gpt2 = replace(gpt2, current_quota=expired)
            if alternative_overtakes or alternative_qualifies:
                improved = replace(
                    gpt3.current_quota,
                    expires_at=now + timedelta(minutes=2),
                    weekly_remaining=85.0,
                )
                gpt3 = replace(gpt3, current_quota=improved)
            usage = replace(usage, accounts=(gpt1, gpt2, gpt3))
        if probe_rejected:
            return False
        if challenge.verify_only:
            return failure not in {
                "newer_sol_account_mismatch",
                "resume_account_mismatch",
            }
        if failure == "home_replaced_during_probe":
            replace_home()
        if failure != "probe_unpublished":
            publish_model()
        return True

    def idle_runner(source, checked_host, *, deadline_ns):
        assert checked_host is host
        assert source._selection.agent_id in {
            first.principal_id,
            expected_principal.principal_id,
        }
        assert deadline_ns > monotonic_ns()
        runner_checks.append(bool(probes))
        if retains_reservation and started:
            return False
        return failure != "runner_busy" and not (
            failure == "runner_busy_during_probe" and probes
        )

    def dispatch(self, _helper, operation, *, model_challenges, deliver):
        assert deliver is None
        assert self is broker and model_challenges is True

        def require_current():
            if failure == "revoked_before_adoption" and thread_binding.exists():
                system_bus._fail("control2_ingress_unavailable")
            if failure == "review_accepted_request_lost" and review_submissions:
                system_bus._fail("control2_ingress_unavailable")

        def call():
            result = operation(
                proof, -1, monotonic_ns() + 10**9, require_current, request_model
            )
            if result is True:
                require_current()
            if type(result) is system_bus._RegularPoolStarted:
                assert result.thread_id == thread_id
                return True
            return result

        if deliver_review:
            if failure == "review_invalid_input":
                with pytest.raises(
                    system_bus.RootSystemBusError,
                    match="root_review_project_input_invalid",
                ):
                    call()
                return
            if failure == "review_submission_unsent":
                with pytest.raises(
                    system_bus.NativeCodexReadbackError, match="submission_unconfirmed"
                ):
                    call()
                assert (
                    registry.require_prepared_review(
                        thread_id,
                        repository_id=proof.repository_id,
                        queen_id=proof.principal_id,
                        boot_id=review_boot_id,
                    )
                    == prepared_review
                )
                return
            if failure == "review_submission_uncertain":
                with pytest.raises(
                    system_bus.NativeCodexReadbackError, match="submission_unconfirmed"
                ):
                    call()
            elif failure == "review_accepted_request_lost":
                with pytest.raises(
                    system_bus.RootSystemBusError, match="control2_ingress_unavailable"
                ):
                    call()
                return
            else:
                assert call() is True
            with pytest.raises(
                ValueError, match="fleet_v2_review_assignment_unavailable"
            ):
                call()
        elif failure in {
            "drift",
            "model_denied",
            "quota_expired",
            "probe_unpublished",
            "newer_sol_account_mismatch",
        }:
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_agent_start_selection_invalid",
            ):
                call()
        elif failure in {"home_replaced", "home_replaced_during_probe"}:
            with pytest.raises(
                system_bus.RootSystemBusError, match="root_agent_start_home_changed"
            ):
                call()
        elif failure == "runner_busy_during_probe":
            with pytest.raises(
                system_bus.RootSystemBusError, match="pid1_pre_state_invalid"
            ):
                call()
        elif failure == "start_outcome_unknown":
            with pytest.raises(RuntimeError, match="native start outcome unknown"):
                call()
            assert call() is False
        elif failure == "revoked_before_adoption":
            with pytest.raises(
                system_bus.RootSystemBusError, match="control2_ingress_unavailable"
            ):
                call()
            assert host.snapshot().active_principals_or_agents == 0
        elif record_conflict or failure in {
            "resume_other_project",
            "resume_missing_binding",
        }:
            with pytest.raises(
                ValueError, match="fleet_v2_managed_thread_binding_invalid"
            ):
                call()
            if retains_reservation:
                assert call() is False
        elif failure == "review_view_not_bound":
            with pytest.raises(
                system_bus.RootSystemBusError, match="root_review_project_view_unbound"
            ):
                call()
        elif review:
            with pytest.raises(
                ValueError, match="fleet_v2_review_assignment_unavailable"
            ):
                call()
        else:
            assert call() is (
                probe_rejected
                or failure
                in {
                    None,
                    "already_attested",
                    "attested_newer_sol",
                    "resume",
                    "resume_upgraded",
                    "resume_missing_evidence",
                }
            )
            if failure in {"already_attested", "start_none_runner_busy"}:
                assert host.snapshot().active_principals_or_agents == int(
                    failure == "already_attested"
                )
                assert call() is False

    monkeypatch.setattr(
        system_bus.HomeBrokerControlService, "run_regular_starts", dispatch
    )
    monkeypatch.setattr(
        system_bus._RootRegistryAgentStartSource, "idle_runner", idle_runner
    )
    monkeypatch.setattr(system_bus, "submit_managed_review_turn", submit_review)
    monkeypatch.setattr(system_bus, "read_managed_review_result", collect_review)
    broker._regular_cancelled = Event()
    with closing(system_bus._RootManagedPoolSessions(host)) as sessions:
        broker.run_regular_pool_starts(
            object(),
            registry,
            lambda: usage,
            reserve,
            start,
            sessions=sessions,
            model_account_sha256="a" * 64,
            review_boot_id=review_boot_id,
            verify_review_input=verify_review_input if deliver_review else None,
        )
    resume_diagnostics = {
        "resume_account_mismatch": "root_regular_resume_model_confirmation_unavailable",
        "resume_model_denied": "root_regular_resume_candidate_unavailable",
    }
    if failure in resume_diagnostics:
        assert capsys.readouterr().err.splitlines() == [
            f"HIVE_CONTROL2_FAILURE {resume_diagnostics[failure]}",
        ]
    if probe_rejected:
        assert ended == ["GPT1", fallback_principal.profile_id]
        assert attempts == (["GPT2", *ended] if alternative_frees else ended)
        assert probes == [proof.request_id]
        assert started == [fallback_principal.profile_id]
        bound = json.loads(thread_binding.read_bytes())
        assert bound["principal_id"] == fallback_principal.principal_id
        assert host.snapshot().active_leases_or_reservations == 0
        assert host.snapshot().active_principals_or_agents == 0
        return
    if failure == "review_invalid_input":
        assert attempts == ["GPT1"] and review_input_checks == [thread_id]
        assert (
            ended == ["GPT1"] and not probes and not started and not review_submissions
        )
        assert not retired_views and not thread_binding.exists()
        assert host.snapshot().active_leases_or_reservations == 0
        assert host.snapshot().active_principals_or_agents == 0
        return
    if deliver_review:
        assert attempts == started == ended == ["GPT1"]
        assert probes == (
            [proof.request_id] if failure == "review_demand_proof" else []
        )
        assert review_submissions == [thread_id] and not thread_binding.exists()
        assert retired_views == (
            [] if failure == "review_submission_unsent" else [(thread_id, -1)]
        )
        completed = root / f"completed-review-{thread_id}.json"
        if failure in {
            "review_submitted",
            "review_accepted_request_lost",
            "review_demand_proof",
        }:
            assert json.loads(completed.read_bytes())["text"] == "Fixture review result"
        else:
            assert not completed.exists()
        assert host.snapshot().active_leases_or_reservations == 0
        assert host.snapshot().active_principals_or_agents == 0
        return
    if review:
        assert (
            not attempts
            and not probes
            and not started
            and not ended
            and not runner_checks
        )
        assert not thread_binding.exists()
        assert host.snapshot().active_leases_or_reservations == 0
        assert host.snapshot().active_principals_or_agents == 0
        return
    if failure in {
        "resume_other_project",
        "resume_missing_binding",
        "resume_model_denied",
    }:
        assert not attempts and not ended and not runner_checks
    elif resuming:
        assert attempts == ended == ["GPT1"]
    else:
        repeat = (
            failure in {"already_attested", "newer_sol_account_mismatch"}
            or retains_reservation
        )
        assert attempts == (["GPT2", "GPT1", "GPT2"] if repeat else ["GPT2", "GPT1"])
        assert ended == ["GPT1"]
    assert probes == (
        [proof.request_id]
        if upgraded
        or record_conflict
        or failure
        in {
            None,
            "probe_unpublished",
            "start_failed",
            "start_outcome_unknown",
            "home_replaced_during_probe",
            "runner_busy_during_probe",
            "start_none_runner_busy",
            "revoked_before_adoption",
            "resume",
            "resume_missing_evidence",
            "resume_account_mismatch",
        }
        else []
    )
    assert started == (
        ["GPT1"]
        if record_conflict
        or failure
        in {
            None,
            "already_attested",
            "attested_newer_sol",
            "start_failed",
            "start_outcome_unknown",
            "start_none_runner_busy",
            "resume",
            "resume_upgraded",
            "resume_missing_evidence",
            "revoked_before_adoption",
        }
        else []
    )
    assert host.snapshot().active_leases_or_reservations == int(retains_reservation)
    assert host.snapshot().active_principals_or_agents == 0
    assert runner_checks == (
        []
        if failure
        in {
            "home_replaced",
            "resume_other_project",
            "resume_missing_binding",
            "resume_model_denied",
        }
        else [False, True, True]
        if retains_reservation
        or record_conflict
        or failure in {"start_failed", "revoked_before_adoption"}
        else [False, bool(probes)]
        if failure
        in {
            None,
            "already_attested",
            "attested_newer_sol",
            "runner_busy_during_probe",
            "resume",
            "resume_upgraded",
            "resume_missing_evidence",
        }
        else [False]
    )
    if failure in {
        None,
        "already_attested",
        "attested_newer_sol",
        "revoked_before_adoption",
    }:
        assert thread_binding.stat().st_mode & 0o777 == 0o600
        assert json.loads(thread_binding.read_bytes()) == {
            "schema_version": 1,
            "thread_id": thread_id,
            "repository_id": proof.repository_id,
            "queen_id": proof.principal_id,
            "registry_generation": snapshot.generation,
            "principal_id": first.principal_id,
            "account_id": first.account_id,
            "profile_id": first.profile_id,
            "credential_binding_id": first.credential_binding_id,
            "home": {"dev": home_pin.dev, "ino": home_pin.ino, "mode": home_pin.mode},
            "model": selected_model,
            "reasoning": first.reasoning,
        }
    elif record_conflict:
        assert thread_binding.read_bytes() == b'{"repository_id":"other-project"}\n'
    elif existing_binding is not None:
        assert thread_binding.read_bytes() == existing_binding
    else:
        assert not thread_binding.exists()


def test_root_review_view_refuses_an_unbound_mount_in_an_ordinary_start(tmp_path):
    with ExitStack() as held:
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        held.callback(os.close, fd)
        system_bus._verify_root_review_view(fd, MCS, None)
        (tmp_path / f"review-view-{MCS}").mkdir()
        with pytest.raises(
            system_bus.RootSystemBusError, match="root_review_project_view_unbound"
        ):
            system_bus._verify_root_review_view(fd, MCS, None)


def test_root_review_view_publication_resumes_after_interrupted_rename(
    tmp_path, monkeypatch, restore_fixture_directory_mode
):
    registry_path = tmp_path / "registry"
    registry_path.mkdir(mode=0o700)
    lock = registry_path / ".hive-state.lock"
    lock.touch(mode=0o600)
    info = lock.stat()
    registry = system_bus.RootFleetV2RegistryStore(
        registry_path,
        expected_lock_identity=(info.st_dev, info.st_ino),
    )
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    review_id = "019de489-f2de-7e78-9aef-9753d389f710"
    boot_id = "019de489-f2de-7e78-9aef-9753d389f711"
    patch = b"+prepared fixture\n"
    fields = {
        "assignment_id": review_id,
        "boot_id": boot_id,
        "repository_id": "repo",
        "queen_id": "queen",
        "agent_id": "agent",
        "task": "Review fixture",
        "diff_sha256": sha256(patch).hexdigest(),
    }
    manifest = json.dumps(fields).encode()
    target = runtime / f"review-view-{MCS}"
    evidence = runtime / ".review-evidence"
    staged = evidence / f".review-view-{review_id}"
    label = f"system_u:object_r:the_hive_review_project_t:s0:{MCS}".encode()
    setxattr, getxattr = os.setxattr, os.getxattr
    fstat = os.fstat

    def private_root_owner(fd):
        state = fstat(fd)
        if os.readlink(f"/proc/self/fd/{fd}") == str(evidence):
            return SimpleNamespace(
                st_uid=0, st_gid=0, st_mode=state.st_mode, st_dev=state.st_dev
            )
        return state

    def install(_fd, assets, owner):
        assert owner == (0, 0)
        if staged.stat().st_mode & 0o200:
            restore_fixture_directory_mode(staged)
            for asset in assets:
                member = asset.member
                path = staged / member.relative_path
                path.write_bytes(member.data)
                path.chmod(member.mode)
        attest(_fd, assets)

    def attest(fd, assets):
        assert {asset.member.relative_path for asset in assets} == {
            "manifest.json",
            "review.diff",
        }
        for asset in assets:
            with os.fdopen(
                os.open(asset.member.relative_path, os.O_RDONLY, dir_fd=fd), "rb"
            ) as file:
                assert file.read() == asset.member.data
                assert os.fstat(file.fileno()).st_mode & 0o777 == 0o444
            assert asset.selinux_context == label

    def check_view(fd, mcs_pair, assignment):
        info = os.stat(f"review-view-{mcs_pair}", dir_fd=fd, follow_symlinks=False)
        assert assignment.view_directory == DirectoryIdentity(
            info.st_dev, info.st_ino, info.st_mode
        )

    def get_test_label(fd, _name):
        try:
            return getxattr(fd, "user.hive_review_test")
        except OSError as error:
            if error.errno != errno.ENODATA:
                raise
            return b"fixture default context"

    filesystem = boot_owner.LocalFleetHomeV2Filesystem
    rename = filesystem.rename_noreplace_between_at
    record = registry_path / f"prepared-review-{review_id}.json"
    calls = []

    def interrupt(self, source_fd, source, target_fd, destination):
        assert record.exists() and not target.exists()
        calls.append(destination)
        if len(calls) == 1:
            raise OSError("lost publication before rename")
        # Cross-parent directory renames may require DAC override for mode 0555.
        staged.chmod(0o755)
        rename(self, source_fd, source, target_fd, destination)
        target.chmod(0o555)

    monkeypatch.setattr(boot_owner, "_install_host_asset_projection", install)
    monkeypatch.setattr(boot_owner, "_attest_host_asset_projection", attest)
    monkeypatch.setattr(system_bus, "_verify_root_review_view", check_view)
    monkeypatch.setattr(filesystem, "rename_noreplace_between_at", interrupt)
    monkeypatch.setattr(os, "fstat", private_root_owner)
    monkeypatch.setattr(
        os,
        "setxattr",
        lambda fd, _, value: setxattr(fd, "user.hive_review_test", value),
    )
    monkeypatch.setattr(os, "getxattr", get_test_label)
    with ExitStack() as held:
        fd = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY)
        held.callback(os.close, fd)

        for field in (
            "assignment_id",
            "repository_id",
            "queen_id",
            "agent_id",
            "boot_id",
            "task",
        ):
            incomplete = {key: value for key, value in fields.items() if key != field}
            with pytest.raises(
                system_bus.RootSystemBusError, match="review_assignment_unavailable"
            ):
                boot_owner._publish_review_projection(
                    fd,
                    registry,
                    MCS,
                    incomplete,
                    json.dumps(incomplete).encode(),
                    patch,
                    lambda: None,
                )
            assert list(runtime.iterdir()) == [] and list(registry_path.iterdir()) == [
                lock
            ]

        def publish():
            return boot_owner._publish_review_projection(
                fd,
                registry,
                MCS,
                fields,
                manifest,
                patch,
                lambda: None,
            )

        with pytest.raises(ValueError, match="review_assignment_unavailable"):
            publish()
        assert record.exists() and staged.exists() and not target.exists()
        evidence.chmod(0o755)
        with pytest.raises(
            system_bus.RootSystemBusError, match="review_project_view_unbound"
        ):
            publish()
        evidence.chmod(0o700)
        assignment = publish()
        assert publish() == assignment
        assert not staged.exists() and (target / "review.diff").read_bytes() == patch
        registry.claim_review_submission(
            assignment,
            thread_id="019de489-f2de-7e78-9aef-9753d389f712",
            before_create=lambda: None,
        )
        with pytest.raises(ValueError, match="review_assignment_unavailable"):
            publish()
    assert calls == [target.name, target.name]


@pytest.mark.parametrize("drift", [None, "manifest", "patch"])
def test_root_review_input_uses_only_the_pinned_diff(
    tmp_path, monkeypatch, drift, restore_fixture_directory_mode,
):
    from the_hive.dynamic_teamlead_a3_registry import PreparedRootReviewAssignment

    view = tmp_path / f"review-view-{MCS}"
    view.mkdir()
    restore_fixture_directory_mode(view)
    label = f"system_u:object_r:the_hive_review_project_t:s0:{MCS}".encode()
    label_name = "user.hive_review_test_label"
    os.setxattr(view, label_name, label)
    patch = b"+prepared fixture\n"
    manifest = json.dumps({"diff_sha256": sha256(patch).hexdigest()}).encode()
    for path, data in (
        (view / "manifest.json", manifest + (b"\n" if drift == "manifest" else b"")),
        (view / "review.diff", patch + (b"+unapproved\n" if drift == "patch" else b"")),
    ):
        path.write_bytes(data)
        os.setxattr(path, label_name, label)
        path.chmod(0o444)
    view.chmod(0o555)
    info = view.stat()
    review = PreparedRootReviewAssignment(
        "019de489-f2de-7e78-9aef-9753d389f710",
        "repo",
        "queen",
        "agent",
        "019de489-f2de-7e78-9aef-9753d389f711",
        sha256(manifest).hexdigest(),
        "Review fixture",
        DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode),
    )
    fstat = os.fstat

    def root_file(fd):
        state = fstat(fd)
        return SimpleNamespace(
            st_dev=state.st_dev,
            st_ino=state.st_ino,
            st_mode=state.st_mode,
            st_uid=0,
            st_gid=0,
            st_nlink=state.st_nlink,
            st_size=state.st_size,
            st_mtime_ns=state.st_mtime_ns,
            st_ctime_ns=state.st_ctime_ns,
        )

    monkeypatch.setattr(system_bus.os, "fstat", root_file)
    getxattr = os.getxattr

    def get_test_label(fd, name):
        assert name == "security.selinux"
        return getxattr(fd, label_name)

    monkeypatch.setattr(system_bus.os, "getxattr", get_test_label)
    with ExitStack() as held:
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        held.callback(os.close, fd)
        system_bus._verify_root_review_view(fd, MCS, review)
        if drift is None:
            assert system_bus._read_root_review_input(fd, MCS, review).endswith(
                patch.decode()
            )
            retired = tmp_path / f".retired-review-view-{review.assignment_id}"
            retired.mkdir()
            with pytest.raises(
                system_bus.RootSystemBusError, match="project_retirement_unconfirmed"
            ):
                system_bus._retire_root_review_view(fd, MCS, review)
            assert view.stat().st_ino == info.st_ino
            retired.rmdir()
            system_bus._retire_root_review_view(fd, MCS, review)
            system_bus._verify_root_review_view(fd, MCS, None)
            assert retired.stat().st_ino == info.st_ino
            assert retired.stat().st_mode & 0o777 == 0o500
            assert (retired / "review.diff").read_bytes() == patch
        else:
            with pytest.raises(
                system_bus.RootSystemBusError, match="root_review_project_input_invalid"
            ):
                system_bus._read_root_review_input(fd, MCS, review)


@pytest.mark.parametrize(
    ("active", "substate", "job_present", "idle"),
    [
        ("inactive", "dead", False, True),
        ("inactive", "dead", True, False),
        ("failed", "failed", False, True),
        ("failed", "failed", True, False),
        ("active", "running", False, False),
    ],
)
def test_regular_pool_runner_requires_verified_unit_without_pending_job(
    monkeypatch,
    active,
    substate,
    job_present,
    idle,
):
    host = reconciled_host()
    runner = RootHostParticipantBinding(RootHostParticipant.RUNNER_UNITS, 7)
    unit = system_bus.agent_unit_name_for_mcs(MCS)
    unit_file = system_bus._Pid1UnitFileSpec(PID1_FRAGMENT, 0o644, "a" * 64, "release")
    drop_in = system_bus._Pid1UnitFileSpec(PID1_DROP_INS[0], 0o644, "b" * 64, "host")
    profile = system_bus._Pid1UnitFileProfile(unit, "c" * 64, unit_file, (drop_in,))
    view = system_bus._Pid1UnitViewAttestation(
        "00000000-0000-0000-0000-000000000001",
        SPEC,
        runner,
        profile,
        ((1, 2), (1, 3)),
    )
    source = object.__new__(system_bus._RootRegistryAgentStartSource)
    source._binding = SimpleNamespace(
        release=SPEC, identity=SimpleNamespace(mcs_pair=MCS)
    )
    source._runner_view = view
    deadline = monotonic_ns() + 2_000_000_000
    calls = []

    def manager_owner(*args, timeout):
        assert args[3:] == ("GetNameOwner", "s", (system_bus._SYSTEMD_NAME,))
        assert timeout > 0
        return ":1.3"

    reader = SimpleNamespace(call_blocking=manager_owner)

    def check_owner(value):
        assert value == deadline
        calls.append("check manager")

    def qualify(root, release, target_profile, mcs_pair, *, deadline_ns):
        assert (root, release, target_profile, mcs_pair, deadline_ns) == (
            None,
            SPEC,
            profile,
            MCS,
            deadline,
        )
        calls.append("qualify files")

    def observer(connection, owner, checked_host, checked_runner, *, pid1_unit_view):
        assert (connection, owner, checked_host, checked_runner, pid1_unit_view) == (
            reader,
            ":1.3",
            host,
            runner,
            view,
        )
        return SimpleNamespace(
            _check_owner=check_owner, qualify_unit_release_pin=qualify
        )

    def unit_state(target, observed_deadline):
        assert (target.name, target.fragment, target.drop_ins, observed_deadline) == (
            unit,
            PID1_FRAGMENT,
            (PID1_DROP_INS[0],),
            deadline,
        )
        calls.append("check unit state and jobs")
        return SimpleNamespace(
            active=active, substate=substate, job_present=job_present
        )

    monkeypatch.setattr(
        system_bus._RootAgentStartAttempt,
        "_lease_native_system_bus",
        staticmethod(lambda: nullcontext(reader)),
    )
    monkeypatch.setattr(system_bus, "_Pid1StartObserver", observer)
    monkeypatch.setattr(
        system_bus, "_Pid1BootManager", lambda _: SimpleNamespace(unit_state=unit_state)
    )
    assert source.idle_runner(host, deadline_ns=deadline) is idle
    assert calls == ["check manager", "qualify files", "check unit state and jobs"]


@pytest.mark.parametrize(
    ("rejected_starts", "unconfirmed"),
    [
        (0, False),
        (1, False),
        (2, False),
        (3, False),
        (0, True),
    ],
)
def test_regular_gateway_republishes_after_exit_without_releasing_an_active_runner(
    rejected_starts,
    unconfirmed,
):
    host = reconciled_host()
    runner = host.begin_principal_or_agent()
    root_generation = host.snapshot().host_generation
    events = Queue()
    current_peer = set()
    attempts = 0

    @contextmanager
    def launch(deadline):
        nonlocal attempts
        attempts += 1
        if attempts == 2 and unconfirmed:
            raise OSError("injected unknown outcome after submission")
        if 2 <= attempts <= rejected_starts + 1:
            raise system_bus._BootStartNotSubmitted(
                "injected manager failure before submission"
            )
        assert deadline > monotonic_ns()
        assert host.snapshot().active_principals_or_agents == 1
        assert not current_peer
        with subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process:
            pidfd = os.pidfd_open(process.pid)
            current_peer.add(process.pid)
            events.put(("published", process))
            try:
                yield pidfd
            finally:
                current_peer.remove(process.pid)
                events.put(("retired", process))
                process.stdin.close()
                os.close(pidfd)

    def on_failure(error):
        host.stop_admission()
        events.put(("unavailable", error))

    unavailable = rejected_starts == 3 or unconfirmed
    try:
        with system_bus._lease_regular_gateway_recovery(
            launch,
            deadline_ns=monotonic_ns() + 3_000_000_000,
            on_failure=on_failure,
        ):
            event, first = events.get(timeout=3)
            assert event == "published" and current_peer == {first.pid}
            first.stdin.close()
            assert events.get(timeout=3) == ("retired", first)
            event, second = events.get(timeout=3)
            if unavailable:
                assert event == "unavailable"
                assert isinstance(
                    second,
                    OSError if unconfirmed else system_bus._BootStartNotSubmitted,
                )
                assert not current_peer and attempts == (2 if unconfirmed else 4)
            else:
                assert event == "published" and second.pid != first.pid
                assert current_peer == {second.pid}
                assert attempts == rejected_starts + 2
            assert host.snapshot().host_generation == root_generation
            assert host.snapshot().admission_stopped is unavailable
            assert host.snapshot().active_principals_or_agents == 1
        if not unavailable:
            assert events.get(timeout=3) == ("retired", second)
        assert not current_peer and events.empty()
    finally:
        host.end_principal_or_agent(runner)


def test_regular_gateway_reports_initial_authority_failure():
    @contextmanager
    def launch(_deadline):
        system_bus._fail("control2_gateway_boot_invalid")
        yield 0

    with pytest.raises(
        system_bus.RootSystemBusError, match="control2_gateway_boot_invalid"
    ):
        with system_bus._lease_regular_gateway_recovery(
            launch,
            deadline_ns=monotonic_ns() + 1_000_000_000,
            on_failure=lambda _: pytest.fail(
                "initial failures must propagate to the caller"
            ),
        ):
            pytest.fail(
                "the server must not publish readiness without the initial Gateway"
            )


@pytest.mark.parametrize(
    ("phase", "error_name", "retryable"),
    [
        ("connect", "Disconnected", True),
        ("lookup", "NoReply", True),
        ("lookup", "AccessDenied", False),
        ("start", "Disconnected", False),
    ],
)
def test_regular_gateway_retries_only_transport_failures_before_submission(
    monkeypatch,
    phase,
    error_name,
    retryable,
):
    error = system_bus.dbus.DBusException(
        "fixture", name=f"org.freedesktop.DBus.Error.{error_name}"
    )
    closed = []

    class Bus:
        def call_blocking(self, *_args, timeout):
            assert 0 < timeout <= 2
            if phase == "lookup":
                raise error
            return system_bus.dbus.String(":1.20")

    bus = Bus()

    @contextmanager
    def connect():
        if phase == "connect":
            raise error
        try:
            yield bus
        finally:
            closed.append(True)

    monkeypatch.setattr(
        system_bus._RootAgentStartAttempt, "_lease_native_system_bus", connect
    )
    expected_error = system_bus._BootStartNotSubmitted if retryable else type(error)
    with pytest.raises(expected_error) as caught:
        with system_bus._lease_regular_gateway_system_bus(
            monotonic_ns() + 2_000_000_000
        ) as binding:
            assert phase == "start" and binding == (bus, ":1.20")
            raise error
    assert (caught.value.__cause__ if retryable else caught.value) is error
    assert closed == ([] if phase == "connect" else [True])


@pytest.mark.parametrize(
    ("exit_first", "network_failure"),
    [
        (True, False),
        (False, False),
        (True, True),
    ],
)
def test_managed_pool_releases_channel_and_network_when_its_owner_ends(
    exit_first,
    network_failure,
):
    host = reconciled_host()
    activity = host.begin_principal_or_agent()
    sessions = system_bus._RootManagedPoolSessions(host)
    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = tuple(pool.map(sessions.claim, ("account", "account")))
    (reservation,) = (claim for claim in claims if claim is not None)
    sessions.release("account", object())
    assert sessions.claim("account") is None
    closed = []
    with (
        subprocess.Popen(
            [sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
        ) as process,
        ExitStack() as lease,
    ):
        stream, peer = socket.socketpair()
        peer.settimeout(2)
        lease.enter_context(peer)
        with ExitStack() as channel:
            channel.enter_context(stream)
            pidfd = os.pidfd_open(process.pid)
            channel.callback(os.close, pidfd)
            post = system_bus.Pid1PostStart(
                UNIT,
                INVOCATION.hex(),
                *_CGROUP,
                GENERATION,
                monotonic_ns(),
                _UID,
                _GID,
                PidfdIdentity(process.pid, _START_TICKS),
            )
            identified = system_bus.NativeCodexManagedThread(
                "fixture",
                AgentStartCodexSelection("gpt-6-sol", "low"),
                (),
                b"",
            )
            session = system_bus._RootManagedAgentSession(
                identified,
                post,
                stream,
                pidfd,
                channel.pop_all(),
            )

        def close_network():
            closed.append(stream.fileno())
            if network_failure:
                raise RuntimeError("network cleanup unconfirmed")

        with ExitStack() as network:
            network.callback(close_network)
            session.retain_launch_resources(network)
        try:
            with pytest.raises(
                system_bus.RootSystemBusError,
                match="root_agent_managed_session_unavailable",
            ):
                sessions.adopt("account", object(), session, activity)
            sessions.adopt("account", reservation, session, activity)
            assert sessions.claim("account") is None and not closed
            assert host.snapshot().active_principals_or_agents == 1
            if exit_first:
                watcher, _ = sessions._watchers["account"]
                process.stdin.close()
                assert process.wait(timeout=3) == 0
                watcher.join(timeout=3)
                assert not watcher.is_alive()
            else:
                sessions.close()
            assert ("account" in sessions._watchers) is network_failure
            assert host.snapshot().active_principals_or_agents == int(network_failure)
            assert closed == [-1] and peer.recv(1) == b""
            if network_failure:
                with pytest.raises(
                    system_bus.RootSystemBusError,
                    match="root_agent_managed_cleanup_unconfirmed",
                ):
                    sessions.close()
        finally:
            sessions.close()
            session.close()
            process.stdin.close()


@pytest.mark.parametrize("outcome", ["ready", "unassigned", "unsent", "readback_error"])
def test_managed_teamlead_delivery_uses_existing_session_and_deduplicates(
    monkeypatch, outcome
):
    from the_hive.queen_start_authorization import QueenWorkerDelivery

    host = reconciled_host()
    activity = host.begin_principal_or_agent()
    request_id = "a" * 32
    teamlead = "tl-" + "b" * 32
    calls = []
    completed = Event()

    with (
        subprocess.Popen(
            [sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
        ) as process,
        closing(system_bus._RootManagedPoolSessions(host)) as sessions,
        ExitStack() as lease,
    ):
        lease.callback(process.stdin.close)
        pidfd = os.pidfd_open(process.pid)
        stream, peer = socket.socketpair()
        lease.enter_context(peer)
        with ExitStack() as resources:
            resources.callback(os.close, pidfd)
            resources.enter_context(stream)
            post = system_bus.Pid1PostStart(
                UNIT,
                INVOCATION.hex(),
                *_CGROUP,
                GENERATION,
                monotonic_ns(),
                _UID,
                _GID,
                PidfdIdentity(process.pid, _START_TICKS),
            )
            identified = system_bus.NativeCodexManagedThread(
                "existing-thread",
                AgentStartCodexSelection("gpt-6-sol", "low"),
                (),
                b"",
                teamlead_worker_orders=True,
            )
            session = system_bus._RootManagedAgentSession(
                identified, post, stream, pidfd, resources.pop_all()
            )
        session.teamlead_scope = "repository", "queen"
        session.teamlead_identity = SimpleNamespace(agent_id=teamlead)
        sessions.adopt("account", sessions.claim("account"), session, activity)
        proof = QueenStartAuthorization(
            "c" * 32,
            "queen",
            "repository",
            system_bus.GatewaySocketPeer(_PID, _UID, _GID, 5, 6),
            monotonic_ns(),
            worker_delivery=QueenWorkerDelivery(request_id, teamlead),
        )

        def verify_assignment(scope, *, deadline_ns):
            scope()
            calls.append("assignment checked")
            if outcome == "unassigned":
                raise system_bus.RootSystemBusError(
                    "fixture order belongs to another teamlead"
                )
            return SimpleNamespace(teamlead=SimpleNamespace(principal_id="principal"))

        def verify_live_binding(source_id, order, peer, requester_pidfd):
            assert order == system_bus.TeamleadWorkerOrder(
                request_id, "repository", f"work-{request_id}", 1
            )
            assert (
                source_id == teamlead
                and peer.pid == process.pid
                and requester_pidfd == pidfd
            )
            calls.append("live binding checked")

        def submit(
            channel,
            credentials,
            thread,
            order,
            *,
            deadline_ns,
            cancelled,
            authorize,
            agent_pidfd,
            answer_only,
        ):
            assert channel is stream and thread.thread_id == "existing-thread"
            assert credentials == (process.pid, _UID, _GID)
            assert agent_pidfd == pidfd
            with authorize():
                if outcome == "unsent" and "unsent" not in calls:
                    calls.append("unsent")
                    raise system_bus.NativeCodexReadbackError(
                        "fixture deadline",
                        stage="native_codex_authorized_send_not_attempted",
                    )
                calls.append("answer requested" if answer_only else "submitted")
            return object()

        def wait(*args, **kwargs):
            if outcome == "readback_error":
                raise system_bus.NativeCodexReadbackError("fixture readback error")
            return (), b""

        run = sessions._run_teamlead_delivery

        def run_delivery(session):
            try:
                run(session)
            finally:
                completed.set()

        monkeypatch.setattr(sessions, "_read_worker_assignment", verify_assignment)
        monkeypatch.setattr(
            sessions, "_verified_worker_assignment_scope", verify_live_binding
        )
        monkeypatch.setattr(sessions, "_run_teamlead_delivery", run_delivery)
        monkeypatch.setattr(system_bus, "submit_managed_teamlead_order", submit)
        monkeypatch.setattr(system_bus, "wait_managed_worker_turn", wait)
        deadline = monotonic_ns() + 2_000_000_000
        with pytest.raises(
            system_bus.RootSystemBusError, match="native_teamlead_delivery_unavailable"
        ):
            sessions.deliver_teamlead_order(
                replace(proof, repository_id="other"), deadline, lambda: None
            )
        assert sessions.deliver_teamlead_order(proof, deadline, lambda: None) is (
            outcome in {"ready", "readback_error"}
        )
        assert completed.wait(1)
        if outcome != "unassigned":
            assert session.delivery_available is (outcome != "readback_error")
            assert sessions.deliver_teamlead_order(proof, deadline, lambda: None)
            checked = [
                "live binding checked",
                "assignment checked",
                "live binding checked",
            ]
            assert calls == (
                checked + ["unsent"] if outcome == "unsent" else []
            ) + checked + ["submitted"]
        else:
            assert calls == ["live binding checked", "assignment checked"]
        if outcome == "ready":
            answer_proof = replace(
                proof, worker_delivery=replace(proof.worker_delivery, answer_only=True)
            )
            calls.clear()
            completed.clear()
            assert not sessions.deliver_teamlead_order(
                answer_proof,
                deadline,
                lambda: None,
                completed_answer_available=lambda order, teamlead: False,
            )
            assert completed.wait(1)
            assert calls == ["live binding checked", "assignment checked"]

            def answer_available(order, teamlead_id):
                assert order.request_id == request_id and teamlead_id == "principal"
                return True

            calls.clear()
            completed.clear()
            assert sessions.deliver_teamlead_order(
                answer_proof,
                deadline,
                lambda: None,
                completed_answer_available=answer_available,
            )
            assert completed.wait(1)
            assert calls == checked + ["answer requested"]
        assert sessions.claim("account") is None


def _start_control2(gateway, root_owner):
    future = Future()

    def received(reply):
        try:
            assert reply.get_signature() == "uss"
            future.set_result(tuple(reply.get_args_list()))
        except Exception as exc:
            future.set_exception(exc)

    gateway.send_message_with_reply(
        _control2_request(root_owner), received, timeout_s=5, require_main_loop=True
    )
    return future


def _assert_no_legacy_wire(gateway):
    with open("/dev/null", "rb") as harmless:
        for interface in (None, system_bus.BUS_INTERFACE):
            for signature in ("", "h"):
                message = _control2_request(system_bus.BUS_NAME, interface)
                if signature:
                    message.append(harmless.fileno(), signature=signature)
                with pytest.raises(dbus.DBusException) as absent:
                    gateway.send_message_with_reply_and_block(message, 2)
                assert (
                    absent.value.get_dbus_name()
                    == "org.freedesktop.DBus.Error.UnknownMethod"
                )


def _assert_unclaimed_rejections(private_bus, broker, gateway):
    refused = (2, "unavailable", "dynamic_teamlead_runtime_unavailable")
    root_owner = broker._bus.get_unique_name()
    assert _call_control2(gateway, system_bus.BUS_NAME) == refused
    foreign = dbus.bus.BusConnection(private_bus.address)
    try:
        assert _call_control2(foreign, root_owner) == refused
    finally:
        foreign.close()
    with open("/dev/null", "rb") as harmless:
        wrong = _control2_request(root_owner)
        wrong.append(harmless.fileno(), signature="h")
        assert (
            tuple(gateway.send_message_with_reply_and_block(wrong, 2).get_args_list())
            == refused
        )
    no_reply = _control2_request(root_owner)
    no_reply.set_no_reply(True)
    gateway.send_message(no_reply)
    _assert_no_legacy_wire(gateway)
    assert broker._control2.claimed is False


def _private_activation_receipt(tmp_path, permit, snapshot, registry_raw):
    root = tmp_path / "private-install-journal"
    root.mkdir(mode=0o700)
    lock = root / ".hive-state.lock"
    lock.write_bytes(b"")
    lock.chmod(0o600)
    owner = activation_journal._InstallJournalOwner(
        os.geteuid(),
        (root.stat().st_dev, root.stat().st_ino),
        (lock.stat().st_dev, lock.stat().st_ino),
    )
    binding = activation_journal._V1ActivationBinding(
        activation_id=permit.activation_id,
        boot_id=permit.boot_id,
        release=permit.release,
        host_generation=permit.host_generation,
        registry_generation=snapshot.generation,
        registry_sha256=sha256(registry_raw).hexdigest(),
        principal_id=permit.canary_principal_id,
    )
    approved = activation_journal._activation_journal_bytes(
        owner, binding, consumed=False
    )
    journal_path = root / activation_journal._JOURNAL
    journal_path.write_bytes(approved)
    journal_path.chmod(0o600)
    store = activation_journal._V2InstallActivationJournal(root, owner=owner)
    return store.consume(binding, expected_approved_sha256=sha256(approved).hexdigest())


@pytest.mark.parametrize(
    "outcome",
    [
        "early-claim",
        "pool-selection",
        "pool-stdio-ready",
        "pool-stdio-managed",
        "pool-stdio-negative",
        "pool-stdio-cancel",
        "pool-stdio-unavailable",
        "pool-stdio-failed-job",
        "pool-stdio-peer-closed",
        "pool-control2",
        "pool-control2-canary",
        "pool-control2-gateway-loss",
        "pool-control2-service-loss",
        "pool-control2-expire-fresh",
        "pool-control2-close-fresh",
        "pool-control2-late-host-loss",
        "pool-control2-host-loss-after-reply-commit",
        "pool-control2-pidfd-before-start",
        "pool-control2-pidfd-before-scm",
        "pool-control2-pidfd-before-reply",
        "pool-stale",
        "pool-binding-generation",
        "pool-disabled",
        "pool-principal-disabled",
        "pool-foreign",
        "pool-account",
        "pool-profile",
        "pool-credential",
        "pool-model",
        "pool-terra",
        "pool-effort",
        "pool-prepared-effort",
        "pool-busy",
        "pool-bytes-drift",
        "pool-lock-drift",
        "pool-host-loss",
        "close-fresh",
        "blocking-listener",
        "kernel-blocking-listener",
        "not-listening",
        "registry-loss-job-watch",
        "registry-loss-peer",
        "registry-loss-after-send-commit",
        "cancel-before-start",
        "close-before-packet",
        "cancel-while-polling",
        "close-before-accept",
        "registry-loss-before-accept",
        "pending-abort-before-accept",
        "close-after-accept-commit",
        "accept-unavailable",
        "foreign-peer",
        "empty-claim",
        "malformed-claim",
        "name-loss",
        "binding-drift",
        "failed-job",
        "teardown",
    ],
)
def test_private_root_owner_runs_one_prepared_attempt(
    attempt_authority,
    private_bus,
    tmp_path,
    tmp_path_factory,
    monkeypatch,
    outcome,
    live_mcp_pidfd,
    request,
):
    if outcome in {
        "early-claim",
        "failed-job",
        "pool-control2",
        "pool-control2-host-loss-after-reply-commit",
        "pool-control2-late-host-loss",
        "pool-control2-pidfd-before-reply",
        "pool-selection",
        "pool-stdio-cancel",
        "pool-stdio-failed-job",
        "pool-stdio-managed",
        "pool-stdio-negative",
        "pool-stdio-peer-closed",
        "pool-stdio-ready",
        "registry-loss-after-send-commit",
        "teardown",
    }:
        request.getfixturevalue("require_agent_start_packet_label")
    manager = attempt_authority
    if outcome == "pool-stdio-managed":
        manager.previous_invocation = b"\x02" * 16
    control2 = outcome.startswith("pool-control2")
    stdio = outcome.startswith("pool-stdio-")
    observer_connection = _ObserverConnection(manager)
    observer_connection.fail_close = outcome == "teardown"
    observer_process = _ObserverProcess()
    if control2:
        manager.gateway_started_us = monotonic_ns() // 1000
        observer_process.observe_gateway()
    socket_process = _SocketProcess(manager.pidfd_key)
    host = reconciled_host()
    runner_units = RootHostParticipantBinding(
        RootHostParticipant.RUNNER_UNITS, GENERATION
    )
    observer = system_bus._Pid1StartObserver(
        observer_connection, manager.owner, host, runner_units, process=observer_process
    )
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    address = f"\0hive-private-agent-start-{os.urandom(12).hex()}"
    listener.bind(address)
    invalid_listener = outcome in {
        "blocking-listener",
        "kernel-blocking-listener",
        "not-listening",
    }
    if outcome != "not-listening":
        listener.listen(4)
    if outcome != "blocking-listener":
        listener.setblocking(False)
    if outcome == "kernel-blocking-listener":
        os.set_blocking(listener.fileno(), True)
        assert not listener.getblocking()
    agent_end = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    accepted = []
    accepted_connection = Event()
    accept_entered = Event()
    release_accept = Event()
    before_gate = Event()
    release_gate = Event()
    release_post_accept = Event()
    pending_records = []
    accept_attempts = []
    native_accept = socket.socket.accept

    def audit_accept(sock):
        if sock is not listener:
            return native_accept(sock)
        accept_attempts.append(sock.fileno())
        assert manager.started_us is not None
        if outcome == "accept-unavailable":
            raise BlockingIOError("readiness vanished before accept")
        if outcome == "close-after-accept-commit":
            accept_entered.set()
            assert release_accept.wait(3)
        connection, peer = native_accept(sock)
        assert not os.get_inheritable(connection.fileno())
        accepted.append(connection)
        accepted_connection.set()
        return connection, peer

    monkeypatch.setattr(socket.socket, "accept", audit_accept)
    revoked_before_gate = {
        "close-before-accept",
        "registry-loss-before-accept",
        "pending-abort-before-accept",
    }
    if outcome in revoked_before_gate | {"close-after-accept-commit"}:
        wait_for_input = system_bus._RootAgentStartAttempt._wait_for_input

        def pause_before_accept_gate(attempt, connection, pending):
            wait_for_input(attempt, connection, pending)
            if connection is listener:
                pending_records.append(pending)
                if outcome in revoked_before_gate:
                    before_gate.set()
                    assert release_gate.wait(3)

        monkeypatch.setattr(
            system_bus._RootAgentStartAttempt,
            "_wait_for_input",
            pause_before_accept_gate,
        )

    if outcome == "close-after-accept-commit":
        require_submission = system_bus._RootAgentStartAttempt._require_submission

        def pause_after_accept(attempt, pending):
            if accepted_connection.is_set():
                assert release_post_accept.wait(3)
            return require_submission(attempt, pending)

        monkeypatch.setattr(
            system_bus._RootAgentStartAttempt, "_require_submission", pause_after_accept
        )

    listener_polled = Event()
    if outcome == "cancel-while-polling":
        native_poll = select.poll

        class AuditPoll:
            def __init__(self):
                self.poller = native_poll()
                self.listener_registered = False

            def register(self, fd, events):
                self.listener_registered |= fd is listener
                self.poller.register(fd, events)

            def poll(self, timeout):
                result = self.poller.poll(timeout)
                if self.listener_registered:
                    listener_polled.set()
                return result

        monkeypatch.setattr(select, "poll", AuditPoll)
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
        if outcome == "pool-control2-pidfd-before-scm":
            gateway_exited.set()
        if outcome in {"registry-loss-peer", "pool-host-loss"}:
            lose_registry()
        return f"system_u:system_r:the_hive_agent_t:s0:{MCS}".encode() + b"\0"

    monkeypatch.setattr(
        seqpacket._ConnectedSeqpacketSocketOptions,
        "peer_security_context",
        observe_peer_label,
    )
    peer_credentials = []
    foreign_observed = Event()
    release_foreign = Event()
    if outcome == "foreign-peer":
        native_credentials = seqpacket._ConnectedSeqpacketSocketOptions.peer_credentials

        def audit_credentials(options):
            credentials = native_credentials(options)
            peer_credentials.append(credentials)
            foreign_observed.set()
            assert release_foreign.wait(3)
            return credentials

        monkeypatch.setattr(
            seqpacket._ConnectedSeqpacketSocketOptions,
            "peer_credentials",
            audit_credentials,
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
        AgentStartCodexSelection("gpt-6-sol", "xhigh"),
    )
    source = _PreparedStartSource(selection, parent)
    pool_selection = outcome.startswith("pool-")
    pool_denied_before_effect = (
        pool_selection
        and not stdio
        and outcome
        not in {
            "pool-selection",
            "pool-control2",
            "pool-control2-canary",
            "pool-control2-gateway-loss",
            "pool-control2-service-loss",
            "pool-control2-expire-fresh",
            "pool-control2-close-fresh",
            "pool-control2-late-host-loss",
            "pool-control2-host-loss-after-reply-commit",
            "pool-control2-pidfd-before-start",
            "pool-control2-pidfd-before-scm",
            "pool-control2-pidfd-before-reply",
            "pool-bytes-drift",
            "pool-lock-drift",
            "pool-host-loss",
        }
    )
    pool_store = None
    if pool_selection:
        request = teamlead_request(reasoning="low")
        selection = replace(
            selection, codex_selection=AgentStartCodexSelection("gpt-6-sol", "low")
        )
        credential = profile_binding(profile_id="synthetic-profile")
        (account,) = snapshot.accounts
        selected = replace(principal, profile_id="synthetic-profile", reasoning="low")
        snapshot = replace(snapshot, runtime_principals=(selected,))
        if outcome == "pool-stale":
            snapshot = replace(snapshot, generation=snapshot.generation + 1)
        elif outcome == "pool-binding-generation":
            selection = replace(selection, snapshot_generation=snapshot.generation + 1)
        elif outcome == "pool-disabled":
            snapshot = replace(snapshot, accounts=(replace(account, enabled=False),))
        elif outcome == "pool-principal-disabled":
            snapshot = replace(
                snapshot, runtime_principals=(replace(selected, enabled=False),)
            )
        elif outcome == "pool-foreign":
            selection = replace(
                selection,
                logical_principal_id="tl-" + "7" * 32,
                identity=replace(identity, agent_id="tl-" + "7" * 32),
            )
        elif outcome == "pool-account":
            request = replace(request, account_id="another-account")
            other = replace(
                account,
                account_id="another-account",
                credential_binding_id="hmac-sha256:" + "3" * 64,
            )
            snapshot = replace(snapshot, accounts=(account, other))
        elif outcome == "pool-profile":
            credential = replace(credential, profile_id="different-profile")
        elif outcome == "pool-credential":
            credential = replace(
                credential, credential_binding_id="hmac-sha256:" + "8" * 64
            )
        elif outcome == "pool-model":
            request = replace(request, model="gpt-6-astra")
        elif outcome == "pool-terra":
            request = replace(request, model="gpt-6.1-terra")
        elif outcome == "pool-effort":
            request = replace(request, reasoning="medium")
        elif outcome == "pool-prepared-effort":
            selection = replace(
                selection, codex_selection=AgentStartCodexSelection("gpt-6-sol", "high")
            )
        pool_root = tmp_path / "pool-state"
        pool_root.mkdir(mode=0o700)
        pool_lock = pool_root / ".hive-state.lock"
        pool_document = pool_root / "registry.json"
        _write_private_fixture(pool_lock)
        _write_private_fixture(pool_document, _fleet_bytes(snapshot))
        pool_store = _root_store(pool_root)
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
        try:
            if outcome == "pool-selection":
                assert os.fstat(parent_fd).st_ino == parent_identity.ino
                with pytest.raises(BlockingIOError):
                    fcntl.flock(pool_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            closed_home.append(fd)
            os.close(fd)

    pending_operations = SimpleNamespace(
        monotonic_ns=monotonic_ns, fstat=project_home_stat, close=close_home
    )
    deadline_ns = monotonic_ns() + 8_000_000_000
    activity = None if control2 else host.begin_principal_or_agent()
    job_handoffs = []
    job_closes = []
    gateway_exited = Event()
    gateway_fds = []
    gateway_closed = []
    guarded_checks = []
    if control2:
        lease_pidfd = system_bus._lease_control2_requester_pidfd
        native_poll = select.poll

        @contextmanager
        def audit_gateway_pidfd(pid):
            with lease_pidfd(pid) as fd:
                assert (
                    not os.get_inheritable(fd) and _pidfd_key(fd) == manager.pidfd_key
                )
                gateway_fds.append(fd)
                yield fd
            gateway_closed.append(fd)

        class AuditGatewayPoll:
            def __init__(self):
                self.poller = native_poll()
                self.gateway = None

            def register(self, fd, events):
                if fd in gateway_fds and fd not in gateway_closed:
                    self.gateway = fd
                self.poller.register(fd, events)

            def poll(self, timeout):
                result = self.poller.poll(timeout)
                if self.gateway is not None and host._lock.locked():
                    assert timeout == 0
                    assert not result and not gateway_closed
                    guarded_checks.append(self.gateway)
                    if gateway_exited.is_set():
                        return [(self.gateway, select.POLLIN)]
                return result

        monkeypatch.setattr(
            system_bus, "_lease_control2_requester_pidfd", audit_gateway_pidfd
        )
        monkeypatch.setattr(select, "poll", AuditGatewayPoll)
    native_close = manager.client.close
    native_send = manager.client.send_message_with_reply

    def audit_job_send(message, *args, **kwargs):
        if message.get_member() == "StartUnit" and control2:
            assert host._lock.locked() and guarded_checks and not gateway_closed
            assert _pidfd_key(gateway_fds[0]) == manager.pidfd_key
        result = native_send(message, *args, **kwargs)
        if message.get_member() == "StartUnit":
            job_handoffs.append(message.get_serial())
        return result

    def audit_job_close():
        job_closes.append(manager.job_sender)
        native_close()

    monkeypatch.setattr(manager.client, "send_message_with_reply", audit_job_send)
    monkeypatch.setattr(manager.client, "close", audit_job_close)

    stdio_connections = []
    observed_stdio = []
    stdio_port = None
    stdio_path = None
    if stdio:
        runtime = tmp_path_factory.mktemp("u")
        runtime.chmod(0o750)
        stdio_path = runtime / "v1-stdio.sock"
        assert len(os.fsencode(stdio_path)) < 108, "Use a shorter pytest --basetemp"
        metadata = runtime.stat()
        pin = DirectoryIdentity(metadata.st_dev, metadata.st_ino, metadata.st_mode)

        def prepare_stdio(pin, gid, binding, enforcement, **options):
            return root_stdio._lease_v1_stdio_listener(
                str(stdio_path), pin, _UID, gid, binding, enforcement, **options
            )

        monkeypatch.setattr(system_bus, "lease_v1_stdio_listener", prepare_stdio)

        expected_agent_id = selection.logical_principal_id

        def verify_v1_stdio(
            stream,
            credentials,
            selection,
            mcs_pair,
            *,
            deadline_ns,
            cancelled,
            principal_id,
        ):
            from the_hive.fleet_native_codex_readback import (
                NativeCodexReadback,
                NativeCodexReadbackError,
            )

            assert not host._lock.locked()
            assert not cancelled.is_set()
            assert deadline_ns > monotonic_ns()
            assert credentials == (_PID, _UID, _GID) and mcs_pair == MCS
            assert principal_id == expected_agent_id
            assert selection == AgentStartCodexSelection("gpt-6-sol", "low")
            (leased,) = observer_process.open_fds
            assert _pidfd_key(leased) == manager.pidfd_key
            assert not stdio_path.exists() and manager.reference_held
            stdio_connections.append(stream)
            stream.sendall(b"proof")
            if outcome == "pool-stdio-failed-job":
                assert cancelled.wait(3)
                raise NativeCodexReadbackError("native_codex_readback_unconfirmed")
            assert stream.recv(8) == b"ok"
            observed_stdio.append(selection)
            if outcome not in {"pool-stdio-ready", "pool-stdio-peer-closed"}:
                raise NativeCodexReadbackError("native_codex_readback_unconfirmed")
            return NativeCodexReadback(selection.model, selection.reasoning, True)

        monkeypatch.setattr(system_bus, "proof_readback", verify_v1_stdio)

        def verify_managed_thread(
            stream,
            credentials,
            selection,
            mcs_pair,
            *,
            agent_id,
            resume_thread_id,
            deadline_ns,
            cancelled,
            authorize,
            review_workspace,
            worker_workspace,
            teamlead_worker_orders,
            defer_worker_executor,
        ):
            from the_hive.fleet_native_codex_readback import NativeCodexManagedThread

            assert outcome == "pool-stdio-managed"
            assert credentials == (_PID, _UID, _GID) and mcs_pair == MCS
            assert agent_id == principal.principal_id
            assert resume_thread_id is None
            assert not review_workspace and worker_workspace is None
            assert not defer_worker_executor
            assert teamlead_worker_orders is True
            assert deadline_ns > monotonic_ns() and not cancelled.is_set()
            assert manager.reference_held and not stdio_path.exists()
            with authorize():
                assert host._lock.locked()
            stdio_connections.append(stream)
            observed_stdio.append(selection)
            return NativeCodexManagedThread("managed-fixture", selection, (), b"")

        monkeypatch.setattr(system_bus, "start_managed_thread", verify_managed_thread)

        group = _GID + 1 if outcome == "pool-stdio-unavailable" else _GID
        stdio_port = system_bus._RootV1StdioHandoff(
            pin, group, selection.logical_principal_id
        )

    def agent_client():
        expected = AgentStartExpectation(
            SPEC, UNIT, MCS, INVOCATION.hex(), *_CGROUP, _EXECUTABLE, home
        )
        agent_end.connect(address)
        operations = _agent_transport(agent_end, deadline_ns=deadline_ns)
        with receive_attested_agent_start(_CLAIM, expected, operations) as received:
            copy_fd = received.fd
            assert not os.get_inheritable(copy_fd)
            assert _observed_stat(native_fstat(copy_fd)) == original_home
            assert received.envelope.request_id == _CLAIM.request_id
            assert received.envelope.codex_selection == AgentStartCodexSelection(
                "gpt-6-sol", "low" if pool_selection else "xhigh"
            )
        try:
            reused = native_fstat(copy_fd)
        except OSError:
            pass
        else:
            assert (reused.st_dev, reused.st_ino) != (home.dev, home.ino)

    name_losses = {"pool-control2-gateway-loss", "pool-control2-service-loss"}
    fresh_control2 = {"pool-control2-expire-fresh", "pool-control2-close-fresh"}
    before_dispatch = name_losses | {
        "cancel-before-start",
        "registry-loss-job-watch",
        "pool-control2-pidfd-before-start",
    }
    job_watch_ready = Queue()
    daemon_call = system_bus._DBusSystemdJobConnection._daemon_call

    def hold_job_watch(connection, member, arg, reply_signature, reply):
        if member == "AddMatch" and "member='JobRemoved'" in arg:
            assert arg.endswith(f",arg2='{UNIT}'")

            def installed(message):
                def release():
                    def finish_setup():
                        if connection._usable("setup"):
                            reply(message)

                    connection._enqueue(finish_setup)

                job_watch_ready.put(release)

            return daemon_call(connection, member, arg, reply_signature, installed)
        return daemon_call(connection, member, arg, reply_signature, reply)

    monkeypatch.setattr(
        system_bus._DBusSystemdJobConnection, "_daemon_call", hold_job_watch
    )
    before_accept = before_dispatch | {"cancel-while-polling"} | revoked_before_gate
    before_post = before_accept | {
        "close-before-packet",
        "close-after-accept-commit",
        "accept-unavailable",
    }
    denies_claim = before_post | {
        "foreign-peer",
        "empty-claim",
        "malformed-claim",
        "name-loss",
        "binding-drift",
        "registry-loss-peer",
        "pool-bytes-drift",
        "pool-lock-drift",
        "pool-host-loss",
        "pool-control2-pidfd-before-scm",
    }
    unavailable = (2, "unavailable", "dynamic_teamlead_runtime_unavailable")
    with listener, agent_end, ThreadPoolExecutor(max_workers=3) as pool:
        root_fd = os.open(root, os.O_DIRECTORY | os.O_CLOEXEC)
        parent_fd = None
        pool_lock_fd = None
        attempt = None
        root_result = None
        foreign = None
        gateway = None
        broker = None
        completion = None
        replacement_owner = None
        try:
            with ExitStack() as cleanup:
                resources = system_bus._RootAgentStartResources(
                    observer, manager.client
                )
                if not control2:
                    cleanup.enter_context(resources)
                pin = pool.submit(
                    observer.qualify_unit_release_pin,
                    root_fd,
                    SPEC,
                    profile,
                    MCS,
                    deadline_ns=deadline_ns,
                ).result(timeout=3)
                if pool_selection:
                    parent_fd = os.open(parent, os.O_DIRECTORY | os.O_CLOEXEC)
                    parent_stat = _fd_stat(parent_fd)
                    parent_identity = DirectoryIdentity(
                        parent_stat.dev, parent_stat.ino, parent_stat.mode
                    )
                    source = system_bus._RootRegistryAgentStartSource(
                        pool_store,
                        request,
                        credential,
                        selection,
                        parent_fd,
                        parent_identity,
                    )
                attempt = system_bus._RootAgentStartAttempt(
                    source,
                    activity,
                    resources,
                    pin,
                    SimpleNamespace(selinux_enforcing=lambda: True),
                    socket_process,
                    pending_operations,
                    deadline_ns=deadline_ns,
                    listener=listener,
                    managed=outcome == "pool-stdio-managed",
                    **({"stdio": stdio_port} if stdio else {}),
                )
                if control2:
                    gateway = _on_dispatch(
                        dbus.bus.BusConnection,
                        private_bus.address,
                        mainloop=DBusGMainLoop(),
                    )
                    broker = _on_dispatch(
                        system_bus.HomeBrokerControlService,
                        host,
                        GENERATION,
                        SPEC,
                        private_bus_address=private_bus.address,
                        _control2_only=True,
                    )
                    permit = _gateway_permit(
                        host,
                        manager,
                        broker,
                        gateway,
                        principal.principal_id,
                        deadline_ns,
                    )
                    if outcome == "pool-control2-canary":
                        permit = replace(permit, canary_principal_id="tl-" + "7" * 32)
                    elif outcome == "pool-control2-expire-fresh":
                        permit = replace(
                            permit, expires_at_ns=monotonic_ns() + 500_000_000
                        )
                    activation_receipt = _private_activation_receipt(
                        tmp_path, permit, snapshot, _fleet_bytes(snapshot)
                    )
                    if outcome == "pool-control2-late-host-loss":
                        commit_reply = (
                            system_bus.HomeBrokerControlService._commit_control2_reply
                        )

                        def revoke_before_commit(
                            service, ingress, success, unavailable
                        ):
                            assert success.get_args_list() == [2, "started", "none"]
                            assert ingress.reply_owner is None
                            lose_registry()
                            return commit_reply(service, ingress, success, unavailable)

                        monkeypatch.setattr(
                            system_bus.HomeBrokerControlService,
                            "_commit_control2_reply",
                            revoke_before_commit,
                        )
                    if outcome == "pool-control2-host-loss-after-reply-commit":
                        drain_reply = (
                            system_bus.HomeBrokerControlService._drain_control2_reply
                        )
                        send_message = broker._bus.send_message
                        committed_replies = []

                        def record_reply(reply):
                            if reply.get_signature() == "uss":
                                committed_replies.append(reply)
                            return send_message(reply)

                        def revoke_after_commit(service, ingress):
                            assert ingress.reply_owner is system_bus.current_thread()
                            reply = ingress.reply
                            assert reply.get_args_list() == [2, "started", "none"]
                            lose_registry()
                            drain_reply(service, ingress)
                            drain_reply(service, ingress)
                            assert committed_replies == [reply]

                        monkeypatch.setattr(broker._bus, "send_message", record_reply)
                        monkeypatch.setattr(
                            system_bus.HomeBrokerControlService,
                            "_drain_control2_reply",
                            revoke_after_commit,
                        )
                    if outcome == "pool-control2-pidfd-before-reply":
                        complete_control2 = (
                            system_bus.HomeBrokerControlService._complete_control2
                        )

                        def die_before_reply(service, ingress, message, result):
                            assert result == (2, "started", "none")
                            gateway_exited.set()
                            return complete_control2(service, ingress, message, result)

                        monkeypatch.setattr(
                            system_bus.HomeBrokerControlService,
                            "_complete_control2",
                            die_before_reply,
                        )
                    if outcome == "pool-control2":
                        object_lookup = dbus.service._method_lookup
                        legacy_dispatches = []

                        def record_object_lookup(owner, member, interface):
                            if owner is broker:
                                legacy_dispatches.append((member, interface))
                            return object_lookup(owner, member, interface)

                        monkeypatch.setattr(
                            dbus.service, "_method_lookup", record_object_lookup
                        )
                        _assert_no_legacy_wire(gateway)
                        with pytest.raises(system_bus.RootSystemBusError):
                            broker._arm_control2(
                                permit, "2" * 32, attempt, mcp_pidfd=live_mcp_pidfd
                            )
                        with pytest.raises(system_bus.RootSystemBusError):
                            broker._arm_control2(
                                permit,
                                object.__new__(
                                    activation_journal._V1ActivationConsumption
                                ),
                                attempt,
                                mcp_pidfd=live_mcp_pidfd,
                            )
                        with pytest.raises(system_bus.RootSystemBusError):
                            broker._arm_control2(
                                replace(permit, release=replace(SPEC)),
                                activation_receipt,
                                attempt,
                                mcp_pidfd=live_mcp_pidfd,
                            )
                        with broker._host._lock:
                            broker._control2 = object()
                        with pytest.raises(system_bus.RootSystemBusError):
                            broker._arm_control2(
                                permit,
                                activation_receipt,
                                attempt,
                                mcp_pidfd=live_mcp_pidfd,
                            )
                        with broker._host._lock:
                            broker._control2 = None
                        with pytest.raises(dbus.DBusException) as absent:
                            _call_control2(gateway, permit.service_sender)
                        assert (
                            absent.value.get_dbus_name()
                            == "org.freedesktop.DBus.Error.UnknownMethod"
                        )
                        send_start = (
                            seqpacket._ConnectedAgentStartSender.send_agent_start
                        )
                        drain_reply = (
                            system_bus.HomeBrokerControlService._drain_control2_reply
                        )

                        def audit_start_send(sender, payload, home_fd, *, deadline_ns):
                            assert not gateway_closed and guarded_checks
                            assert _pidfd_key(gateway_fds[0]) == manager.pidfd_key
                            return send_start(
                                sender, payload, home_fd, deadline_ns=deadline_ns
                            )

                        def audit_reply(service, ingress):
                            assert ingress.reply.get_args_list() == [
                                2,
                                "started",
                                "none",
                            ]
                            assert GLib.MainContext.default().is_owner()
                            assert not gateway_closed and guarded_checks
                            assert _pidfd_key(gateway_fds[0]) == manager.pidfd_key
                            assert not manager.reference_held
                            return drain_reply(service, ingress)

                        monkeypatch.setattr(
                            seqpacket._ConnectedAgentStartSender,
                            "send_agent_start",
                            audit_start_send,
                        )
                        monkeypatch.setattr(
                            system_bus.HomeBrokerControlService,
                            "_drain_control2_reply",
                            audit_reply,
                        )
                        require_bus = system_bus._require_control2_bus
                        arming = Event()
                        finish_arming = Event()

                        def pause_after_filter(*args):
                            if broker._control2 is not None and broker._control2.arming:
                                assert broker._control2.match is not None
                                assert broker._control2.message_filter is not None
                                arming.set()
                                assert finish_arming.wait(3)
                            return require_bus(*args)

                        monkeypatch.setattr(
                            system_bus, "_require_control2_bus", pause_after_filter
                        )
                        arm = pool.submit(
                            broker._arm_control2,
                            permit,
                            activation_receipt,
                            attempt,
                            mcp_pidfd=live_mcp_pidfd,
                        )
                        try:
                            assert arming.wait(3)
                            _assert_no_legacy_wire(gateway)
                            assert (
                                _call_control2(gateway, permit.service_sender)
                                == unavailable
                            )
                            assert not broker._control2.claimed
                        finally:
                            finish_arming.set()
                        completion = arm.result(timeout=3).done
                        _assert_unclaimed_rejections(private_bus, broker, gateway)
                    else:
                        completion = broker._arm_control2(
                            permit,
                            activation_receipt,
                            attempt,
                            mcp_pidfd=live_mcp_pidfd,
                        ).done
                    if outcome in fresh_control2:
                        if outcome == "pool-control2-close-fresh":
                            broker.close()
                        assert completion.wait(3)
                        assert observer_connection.closes == 1
                        assert job_closes == [manager.job_sender]
                        assert (
                            not job_handoffs and not accept_attempts and not opened_home
                        )
                        assert (
                            not manager.observe_methods and not manager.gateway_methods
                        )
                        assert not gateway_fds and listener.fileno() >= 0
                        return
                    if outcome == "pool-control2-canary":
                        assert (
                            _call_control2(gateway, permit.service_sender)
                            == unavailable
                        )
                        assert completion.wait(3)
                        assert (
                            not job_handoffs and not accept_attempts and not opened_home
                        )
                        assert not manager.observe_methods
                        assert manager.gateway_methods.count("GetUnitByPIDFD") == 2
                        return
                if outcome == "close-fresh":
                    begin_worker = Event()

                    def delayed_run():
                        assert begin_worker.wait(3)
                        return attempt.run()

                    worker = pool.submit(delayed_run)
                    assert attempt.run() == unavailable
                    attempt.close()
                    begin_worker.set()
                    assert worker.result(timeout=3) == unavailable
                    assert manager.observer.get_is_connected()
                    assert manager.client.get_is_connected()
                    assert observer_connection.closes == 0 and not job_closes
                elif invalid_listener:
                    assert pool.submit(attempt.run).result(timeout=3) == unavailable
                elif outcome == "pool-stdio-unavailable":
                    assert pool.submit(attempt.run).result(timeout=3) == unavailable
                    assert (
                        not job_handoffs
                        and not accept_attempts
                        and not stdio_path.exists()
                    )
                    assert not observed_stdio and not stdio_connections
                    assert len(closed_home) == 1 and set(closed_home) == opened_home
                    assert not observer_process.open_fds and not manager.reference_held
                    assert manager.observe_methods.count("UnrefUnit") == 1
                    return
                elif pool_denied_before_effect:
                    if outcome == "pool-busy":
                        pool_lock_fd = os.open(pool_lock, os.O_RDONLY | os.O_CLOEXEC)
                        fcntl.flock(pool_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    assert pool.submit(attempt.run).result(timeout=3) == unavailable
                    assert not opened_home and not job_handoffs and not accept_attempts
                    assert not manager.observe_methods
                    assert os.fstat(parent_fd).st_ino == parent_identity.ino
                    return
                else:
                    if control2:
                        if outcome in name_losses:
                            gateway.send_message(
                                _control2_request(permit.service_sender)
                            )
                        elif outcome == "pool-control2-host-loss-after-reply-commit":

                            def run_outgoing_control2():
                                from the_hive.dynamic_teamlead_root_ipc import (
                                    lease_system_bus_start_control,
                                )

                                with lease_system_bus_start_control(
                                    gateway,
                                    bus_id=permit.bus_id,
                                    gateway_owner=permit.gateway_sender,
                                    root_owner=permit.service_sender,
                                    deadline_ns=permit.expires_at_ns,
                                ) as control:
                                    result = control.start_dynamic_teamlead()
                                return (
                                    result["schema_version"],
                                    result["status"],
                                    result["reason_code"],
                                )

                            root_result = pool.submit(run_outgoing_control2)
                        else:
                            root_result = _start_control2(
                                gateway, permit.service_sender
                            )
                    else:
                        root_result = pool.submit(attempt.run)
                    release_job_watch = job_watch_ready.get(timeout=3)
                    assert manager.reference_held
                    if outcome == "pool-control2":
                        assert (
                            _call_control2(gateway, permit.service_sender)
                            == unavailable
                        )
                        assert not root_result.done()

                    packet = encode_chpb_message(_CLAIM)
                    if outcome in before_dispatch:
                        # Deliberately queue a peer before any positive StartUnit handoff.
                        agent_end.connect(address)
                        assert agent_end.send(packet) == len(packet)
                        readable = select.poll()
                        readable.register(listener, select.POLLIN)
                        assert readable.poll(3_000) == [
                            (listener.fileno(), select.POLLIN)
                        ]
                        assert not job_handoffs and not accept_attempts
                        if outcome == "cancel-before-start":
                            attempt.close()
                        elif outcome in name_losses:
                            revoked = Event()
                            close_attempt = attempt.close

                            def signal_revocation():
                                try:
                                    close_attempt()
                                finally:
                                    revoked.set()

                            monkeypatch.setattr(attempt, "close", signal_revocation)
                            if outcome == "pool-control2-gateway-loss":
                                _on_dispatch(gateway.close)
                            else:
                                replacement_owner = dbus.bus.BusConnection(
                                    private_bus.address
                                )
                                assert (
                                    replacement_owner.request_name(system_bus.BUS_NAME)
                                    == dbus.bus.REQUEST_NAME_REPLY_IN_QUEUE
                                )
                                broker._bus.release_name(system_bus.BUS_NAME)
                            assert revoked.wait(3)
                        elif outcome == "pool-control2-pidfd-before-start":
                            gateway_exited.set()
                        else:
                            lose_registry()
                        release_job_watch()
                    else:
                        release_job_watch()
                        request = manager.expect(
                            MANAGER_PATH, MANAGER, "StartUnit", "ss", UNIT, "fail"
                        )
                        assert request.get_serial() > 0
                        assert job_handoffs == [request.get_serial()]
                        if stdio:
                            assert stdio_path.is_socket()
                            if outcome != "pool-stdio-cancel":
                                stdio_agent = cleanup.enter_context(
                                    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                                )
                                stdio_agent.settimeout(3)
                                stdio_agent.connect(str(stdio_path))
                                app_data = select.poll()
                                app_data.register(stdio_agent, select.POLLIN)
                                assert not app_data.poll(0)
                        if pool_selection:
                            pool_lock_fd = os.open(
                                pool_lock, os.O_RDONLY | os.O_CLOEXEC
                            )
                            with pytest.raises(BlockingIOError):
                                fcntl.flock(pool_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            with pytest.raises(system_bus.RootSystemBusError):
                                source.read_current_binding(deadline_ns=deadline_ns)
                            if outcome == "pool-bytes-drift":
                                changed = replace(
                                    snapshot, generation=snapshot.generation + 1
                                )
                                _write_private_fixture(
                                    pool_document, _fleet_bytes(changed)
                                )
                            elif outcome == "pool-lock-drift":
                                pool_lock.rename(pool_root / "old-lock")
                                _write_private_fixture(pool_lock)

                        if outcome == "cancel-while-polling":
                            assert listener_polled.wait(3)
                            attempt.close()
                        elif outcome == "foreign-peer":
                            foreign = subprocess.Popen(
                                [
                                    sys.executable,
                                    "-c",
                                    _FOREIGN_CLIENT,
                                    address[1:],
                                    packet.hex(),
                                ],
                                stdout=subprocess.PIPE,
                                text=True,
                                close_fds=True,
                            )
                            assert foreign.pid != _PID
                            assert foreign_observed.wait(3)
                            assert peer_credentials == [(foreign.pid, _UID, _GID)]
                            # Queue a valid claimant before the foreign peer is rejected.
                            agent_end.connect(address)
                            assert agent_end.send(packet) == len(packet)
                            release_foreign.set()
                            assert (
                                foreign.communicate(timeout=3)[0].strip() == "no reply"
                            )
                            assert foreign.returncode == 0
                        elif outcome in denies_claim:
                            agent_end.connect(address)
                            if outcome in revoked_before_gate:
                                assert agent_end.send(packet) == len(packet)
                                assert before_gate.wait(3)
                                if outcome == "close-before-accept":
                                    attempt.close()
                                elif outcome == "registry-loss-before-accept":
                                    lose_registry()
                                else:
                                    pending_records[0].abort()
                                assert not accept_attempts
                                release_gate.set()
                            elif outcome == "close-after-accept-commit":
                                assert agent_end.send(packet) == len(packet)
                                assert accept_entered.wait(3)
                                try:
                                    assert attempt._lock.locked()
                                    assert pending_records[0]._lock.locked()
                                    assert host._lock.locked()
                                    closing = Event()

                                    def close_during_accept():
                                        closing.set()
                                        attempt.close()

                                    close_result = pool.submit(close_during_accept)
                                    assert closing.wait(3)
                                    assert not close_result.done()
                                finally:
                                    release_accept.set()
                                close_result.result(timeout=3)
                                assert accepted_connection.is_set()
                                release_post_accept.set()
                            elif outcome == "close-before-packet":
                                assert accepted_connection.wait(3)
                                attempt.close()
                            elif outcome == "empty-claim":
                                agent_end.shutdown(socket.SHUT_WR)
                            elif outcome == "malformed-claim":
                                assert agent_end.send(b"invalid") == len(b"invalid")
                            else:
                                assert agent_end.send(packet) == len(packet)
                            if outcome == "name-loss":
                                assert binding_read.wait(3)
                                host.mark_participant_lost(
                                    RootHostParticipantBinding(
                                        RootHostParticipant.SYSTEM_BUS_ADMISSION,
                                        GENERATION,
                                    )
                                )
                                attempt.close()
                                release_binding.set()
                            if outcome not in revoked_before_gate | {
                                "accept-unavailable"
                            }:
                                _assert_no_agent_start_reply(agent_end)

                    if outcome in denies_claim:
                        if outcome in name_losses:
                            assert completion.wait(3)
                        else:
                            assert root_result.result(timeout=3) == unavailable
                        assert len(job_handoffs) == (
                            0 if outcome in before_dispatch else 1
                        )
                        if outcome in before_post | {"foreign-peer", "name-loss"}:
                            assert not socket_process.socket_pidfds
                    else:
                        agent = pool.submit(agent_client)
                        committed_loss = outcome == "registry-loss-after-send-commit"
                        if committed_loss:
                            assert entered_send.wait(3)
                            pool.submit(lose_registry).result(timeout=2)
                            attempt.close()
                            release_send.set()
                        agent.result(timeout=3)
                        assert manager.observe_methods.count("GetUnitByPIDFD") == 2
                        if not stdio:
                            assert len(socket_process.socket_pidfds) == 1
                        assert not any(
                            call[0] == "pidfd_open" for call in socket_process.calls
                        )
                        readable = select.poll()
                        readable.register(agent_end, select.POLLIN)
                        assert readable.poll(3_000)
                        assert agent_end.recv(1, socket.MSG_DONTWAIT) == b""
                        if stdio and outcome != "pool-stdio-managed":
                            if outcome == "pool-stdio-cancel":
                                attempt.close()
                            else:
                                assert stdio_agent.recv(8) == b"proof"
                                if outcome == "pool-stdio-failed-job":
                                    manager.reply(request, "o", JOB_PATH)
                                    manager.removed(result="failed")
                                else:
                                    stdio_agent.sendall(b"ok")
                                    if outcome == "pool-stdio-peer-closed":
                                        stdio_agent.shutdown(socket.SHUT_RDWR)
                            if outcome in {
                                "pool-stdio-negative",
                                "pool-stdio-cancel",
                                "pool-stdio-failed-job",
                            }:
                                assert root_result.result(timeout=3) == unavailable
                                assert not stdio_path.exists()
                                if outcome == "pool-stdio-cancel":
                                    assert not stdio_connections and not observed_stdio
                                else:
                                    assert stdio_agent.recv(1) == b""
                                    assert len(observed_stdio) == (
                                        0 if outcome == "pool-stdio-failed-job" else 1
                                    )
                                committed_loss = True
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
                            if outcome
                            in {
                                "early-claim",
                                "pool-selection",
                                "pool-stdio-ready",
                                "pool-stdio-managed",
                                "pool-control2",
                                "pool-control2-host-loss-after-reply-commit",
                            }
                            else unavailable
                        )
                        assert root_result.result(timeout=3) == expected
                        if stdio:
                            assert not stdio_path.exists()
                            assert observer_process.pids == [_PID]
                            assert manager.observe_methods.count("GetUnitByPIDFD") == 2
                            # Socket-origin pidfds may use the same integer after close.
                            assert sum(
                                call[0] == "open_pinned_proc_pid"
                                for call in socket_process.calls
                            ) == (1 if outcome == "pool-stdio-cancel" else 2)
                            assert all(
                                sock.fileno() == -1 for sock in stdio_connections
                            )
                            if outcome == "pool-stdio-ready":
                                assert len(observed_stdio) == 1
                                assert stdio_agent.recv(1) == b""
                            if outcome == "pool-stdio-managed":
                                assert len(observed_stdio) == 1
                                session = attempt.take_managed_session()
                                try:
                                    assert not manager.reference_held
                                    assert session.thread.thread_id == "managed-fixture"
                                    assert session.thread.selection == observed_stdio[0]
                                    assert system_bus.pidfs_identity(
                                        session.pidfd
                                    ) == system_bus.pidfs_identity(live_mcp_pidfd)
                                    assert not os.get_inheritable(session.pidfd)
                                    assert not session.stream.get_inheritable()
                                    with pytest.raises(system_bus.RootSystemBusError):
                                        attempt.take_managed_session()
                                    attempt.close()
                                    stdio_agent.sendall(b"after-start")
                                    assert session.stream.recv(32) == b"after-start"
                                finally:
                                    session.close()
                                assert stdio_agent.recv(1) == b""
                        if control2:
                            assert completion.wait(3)
                            assert broker._control2 is None
                            assert manager.gateway_methods.count("GetUnitByPIDFD") == 2
                            with pytest.raises(dbus.DBusException) as replay:
                                _call_control2(gateway, permit.service_sender)
                            assert (
                                replay.value.get_dbus_name()
                                == "org.freedesktop.DBus.Error.UnknownMethod"
                            )
                            if outcome == "pool-control2":
                                _assert_no_legacy_wire(gateway)
                                assert not legacy_dispatches

                    with pytest.raises(Empty):
                        manager.calls.get_nowait()
                    assert pool.submit(attempt.run).result(timeout=3) == unavailable
            if pool_selection:
                assert os.fstat(parent_fd).st_ino == parent_identity.ino
                if outcome == "pool-selection":
                    read_after_exit = pool.submit(
                        source.read_current_binding, deadline_ns=deadline_ns
                    )
                    with pytest.raises(system_bus.RootSystemBusError):
                        read_after_exit.result(timeout=3)
                    fcntl.flock(pool_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(pool_lock_fd, fcntl.LOCK_UN)
                    replacement = replace(snapshot, generation=snapshot.generation + 1)
                    assert (
                        pool_store.commit_snapshot(
                            replacement, expected_generation=snapshot.generation
                        )
                        == replacement
                    )
            assert listener.fileno() >= 0 and listener.getsockname() == os.fsencode(
                address
            )
            assert listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == (
                0 if outcome == "not-listening" else 1
            )
            if outcome in before_dispatch | revoked_before_gate | {
                "foreign-peer",
                "accept-unavailable",
            }:
                queued = select.poll()
                queued.register(listener, select.POLLIN)
                assert queued.poll(0) == [(listener.fileno(), select.POLLIN)]
            if outcome == "close-fresh" or invalid_listener:
                assert observer_connection.closes == 1
                assert not manager.observer.get_is_connected()
                assert job_closes == [manager.job_sender]
                assert not manager.client.get_is_connected()
                assert not source.binding_reads and not opened_home and not job_handoffs
                assert not accept_attempts and not manager.observe_methods
                with pytest.raises(Empty):
                    manager.calls.get_nowait()
                return
        finally:
            try:
                release_binding.set()
                release_send.set()
                release_accept.set()
                release_gate.set()
                release_post_accept.set()
                release_foreign.set()
                if attempt is not None:
                    attempt.close()
                if foreign is not None and foreign.poll() is None:
                    foreign.kill()
                    foreign.communicate(timeout=3)
                if broker is not None:
                    broker.close()
                if root_result is not None:
                    root_result.result(timeout=8)
                if completion is not None:
                    assert completion.wait(8)
                    assert host.snapshot().active_principals_or_agents == 0
                    assert len(gateway_fds) == (0 if outcome in fresh_control2 else 1)
                    assert gateway_closed == gateway_fds
                if replacement_owner is not None:
                    replacement_owner.close()
                if gateway is not None and gateway.get_is_connected():
                    _on_dispatch(gateway.close)
                if broker is not None:
                    _on_dispatch(lambda: None)
                    assert not broker._bus.get_is_connected()
            finally:
                if pool_lock_fd is not None:
                    os.close(pool_lock_fd)
                if parent_fd is not None:
                    os.close(parent_fd)
                os.close(root_fd)
                if activity is not None:
                    host.end_principal_or_agent(activity)

    expected_accepts = 0 if outcome in before_accept else 1
    assert len(accept_attempts) == expected_accepts
    assert len(accepted) == (0 if outcome == "accept-unavailable" else expected_accepts)
    assert all(connection.fileno() == -1 for connection in accepted)
    if not pool_selection:
        assert len(source.parent_closes) == 1
    assert len(closed_home) == 1 and set(closed_home) == opened_home
    if not pool_selection:
        assert source.binding_reads == (1 if outcome in before_post else 2)
    assert manager.observe_methods.count("GetUnitByPIDFD") == (
        0 if outcome in before_post else 2
    )
    assert observer_process.open_fds == set()
    assert (
        manager.observe_methods.count("RefUnit")
        == manager.observe_methods.count("UnrefUnit")
        == 1
    )
    assert observer_connection.closes == 1 and not manager.observer.get_is_connected()
    assert not manager.client.get_is_connected()
    assert job_closes == [manager.job_sender]
