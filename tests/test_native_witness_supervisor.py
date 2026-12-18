import array
from contextlib import ExitStack, contextmanager
import os
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from the_hive import native_witness_supervisor as supervised
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import (
    DelegatedNativeG5Slice, HeldNativeG5Scope, NativeWitnessProcess,
    _HOME_OBSERVATION, _read_control, _request_registration_channel, _write_control,
    open_registration_control_pair, send_worker_publication_request,
)


@pytest.mark.parametrize("revoked", (False, True))
def test_worker_order_publisher_rechecks_the_live_queen_before_commit(monkeypatch, revoked):
    from the_hive import queen_role

    with ExitStack() as held:
        witness = held.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        projects = held.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
        projects.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        for listener in (witness, projects):
            listener.bind(b"")
            listener.listen(1)
        supervisor = held.enter_context(supervised.NativeWitnessSupervisor(witness))
        original, original_peer = socket.socketpair()
        held.enter_context(original)
        held.enter_context(original_peer)
        root, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        held.enter_context(root)
        held.enter_context(client)
        root.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        client.settimeout(4)
        pidfd = os.pidfd_open(os.getpid())
        held.callback(os.close, pidfd)
        process = NativeWitnessProcess(os.getpid(), os.getuid(), os.getgid(), pidfd)
        owner = SimpleNamespace(process=process, requester=(object(), original))
        binding = SimpleNamespace(principal_id="queen-codex-master", repository_id="codex-master")
        observed = [("Queen1", binding)]
        published = []

        @contextmanager
        def pin(connection, *, uid):
            assert uid == process.uid
            yield object()

        def publish(payload, queen, repo, require_current, deadline_ns):
            assert (queen, repo) == ("queen-codex-master", "codex-master")
            if revoked:
                observed[0] = None
            require_current()
            published.append(payload)
            return b'{"status":"ready"}'

        monkeypatch.setattr(supervised, "pin_native_mcp_requester", pin)
        monkeypatch.setattr(queen_role, "observe_supervised_queen", lambda *_: observed[0])
        supervisor.add_worker_project_listener(
            projects, authorize=lambda _: None, serve=lambda _: None, publish=publish,
        )
        assert supervisor._accept_worker_order_publication(owner, root)
        send_worker_publication_request(
            client, pidfd, b'{"repo_id":"codex-master"}', time.monotonic_ns() + 2_000_000_000,
        )
        reply = client.recv(256)
        assert published == ([] if revoked else [b'{"repo_id":"codex-master"}'])
        assert reply == (
            b'{"error": "native_worker_order_publication_unavailable"}' if revoked
            else b'{"status":"ready"}'
        )


def test_worker_project_preparation_does_not_block_the_native_witness():
    with ExitStack() as held:
        witness = held.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        projects = held.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
        projects.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        for listener in (witness, projects):
            listener.bind(b"")
            listener.listen(2)
        supervisor = held.enter_context(supervised.NativeWitnessSupervisor(witness))
        started = threading.Event()
        finish = threading.Event()
        held.callback(finish.set)
        authorization = []

        def authorize(connection):
            authorization.append(connection)
            if len(authorization) > 2:
                raise ValueError("unapproved broker")

        def prepare(connection):
            started.set()
            if finish.wait(5):
                connection.sendall(b"prepared")

        def connect(listener):
            channel = held.enter_context(socket.socket(socket.AF_UNIX, listener.type))
            channel.settimeout(2)
            channel.connect(listener.getsockname())
            return channel

        supervisor.add_worker_project_listener(projects, authorize=authorize, serve=prepare)
        project = connect(projects)
        supervisor.step(2)
        assert started.wait(2)
        busy = connect(projects)
        witness_client = connect(witness)
        supervisor.step(2)
        assert witness_client.recv(1) == b""
        assert len(authorization) == 1
        finish.set()
        assert project.recv(64) == b"prepared"
        supervisor._worker_projects.active.result(timeout=2)
        supervisor.step(2)
        supervisor.step(2)
        assert busy.recv(64) == b"prepared"
        supervisor._worker_projects.active.result(timeout=2)
        denied = connect(projects)
        supervisor.step(2)
        supervisor.step(2)
        assert denied.recv(1) == b""
        assert len(authorization) == 3


@pytest.mark.parametrize("watch_failure", [False, True])
def test_supervisor_installs_both_watches_before_ack(tmp_path, monkeypatch, watch_failure):
    monkeypatch.chdir(tmp_path)
    with ExitStack() as cleanup:
        listener = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        # Bind relative to avoid the Unix socket path limit under .hive scratch.
        path = tmp_path / "witness"
        listener.bind("witness")
        listener.listen()
        parent, child = open_registration_control_pair()
        cleanup.enter_context(parent)
        cleanup.enter_context(child)
        owner_fd = os.pidfd_open(os.getpid())
        cleanup.callback(os.close, owner_fd)
        owner = NativeWitnessProcess(os.getpid(), os.getuid(), os.getgid(), owner_fd)
        requester = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
        cleanup.callback(requester.wait)
        cleanup.callback(requester.terminate)
        requester_fd = os.pidfd_open(requester.pid)
        cleanup.callback(os.close, requester_fd)
        pinned = NativeWitnessProcess(requester.pid, os.getuid(), os.getgid(), requester_fd)
        held = HeldNativeG5Scope(pinned, "/fixture-only", -1)
        retired = []
        acknowledged = []

        @contextmanager
        def register(connection, *, registry, owner, authority, prepare, query):
            with connection:
                assert query.payload == b"R" * authority.registration_frame_size
                assert len(query.received) == 3
                with registry.supervise(owner=owner, requester=pinned):
                    with ExitStack() as watchers:
                        watchers.callback(prepare(held))
                        assert supervisor._selector.get_key(pinned.pidfd).data[0] == "end"
                        assert supervisor._selector.get_key(connection).data[0] == "verify"
                        connection.sendall(b"A")
                        yield held
            retired.append(pinned.pid)

        monkeypatch.setattr(supervised, "register_transferred_g5_launch", register)
        supervisor = cleanup.enter_context(supervised.NativeWitnessSupervisor(listener))
        scope_fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, scope_fd)
        authority = DelegatedNativeG5Slice(owner.uid, "/fixture-only", scope_fd)
        supervisor.add_owner(parent, owner=owner, authority=authority)
        original_register = supervisor._selector.register

        reject_offer = False

        def register_watch(fileobj, events, data=None):
            if watch_failure and data[0] == "verify":
                raise OSError("injected verify watch failure")
            if reject_offer and data[0] == "register":
                raise OSError("injected registration channel watch failure")
            return original_register(fileobj, events, data)

        monkeypatch.setattr(supervisor._selector, "register", register_watch)

        finish_frame = threading.Event()
        frame = b"R" * authority.registration_frame_size

        def request_channel(*, fragmented=False):
            try:
                channel = cleanup.enter_context(_request_registration_channel(child, owner))
                chunk = frame[:1] if fragmented else frame
                assert channel.sendmsg([chunk], [
                    (socket.SOL_SOCKET, socket.SCM_RIGHTS,
                     array.array("i", [requester_fd, scope_fd, scope_fd])),
                ]) == len(chunk)
                if fragmented:
                    assert finish_frame.wait(3)
                    channel.sendall(frame[1:])
                acknowledged.append(channel.recv(1))
            except NativeBindingError:
                acknowledged.append(None)

        work = threading.Thread(target=request_channel, kwargs={"fragmented": True})
        work.start()
        supervisor.step(3)
        supervisor.step(3)
        assert supervisor._owners[owner.pid].query.payload == b"R"
        assert supervisor.registration_count == 0
        deadline = time.monotonic() + 2
        probe_home = _HOME_OBSERVATION.pack(pinned.pid, b"fixture-home")
        _write_control(child, b"obs2", probe_home, deadline=deadline)
        supervisor.step(2)
        assert _read_control(child, owner, deadline=deadline, fd_count=0, received=[]) == (b"none", probe_home)
        assert supervisor._owners[owner.pid].query.payload == b"R"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stranger:
            stranger.settimeout(.2)
            stranger.connect("witness")
            supervisor.step(2)
            assert stranger.recv(1) == b""
        finish_frame.set()
        supervisor.step(3)
        work.join(timeout=3)
        assert not work.is_alive()
        if watch_failure:
            assert acknowledged == [b""]
            assert supervisor.registration_count == 0
            with pytest.raises(KeyError):
                supervisor._selector.get_key(pinned.pidfd)
            watch_failure = False
            work = threading.Thread(target=request_channel)
            work.start()
            supervisor.step(3)
            supervisor.step(3)
            work.join(timeout=3)
            assert not work.is_alive()
        assert acknowledged[-1:] == [b"A"]
        assert supervisor.registration_count == 1
        reject_offer = True
        work = threading.Thread(target=request_channel)
        work.start()
        supervisor.step(3)
        work.join(timeout=3)
        assert not work.is_alive()
        assert acknowledged[-1:] == [None]
        assert supervisor.registration_count == 1
        requester.terminate()
        requester.wait(timeout=3)
        supervisor.step(3)
        assert supervisor.registration_count == 0
        assert retired == [pinned.pid]
        assert path.is_socket()


def test_unregistered_connect_does_not_consume_a_witness_slot(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind("witness")
        listener.listen()
        with supervised.NativeWitnessSupervisor(listener) as supervisor:
            stranger = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with stranger:
                stranger.settimeout(.2)
                stranger.connect("witness")
                supervisor.step(2)
                assert stranger.recv(1) == b""


def test_one_requester_cannot_occupy_multiple_witness_slots(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with ExitStack() as cleanup:
        listener = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        listener.bind("witness")
        listener.listen()
        supervisor = cleanup.enter_context(supervised.NativeWitnessSupervisor(listener))
        first = NativeWitnessProcess(101, os.getuid(), os.getgid(), -1)
        other = NativeWitnessProcess(102, os.getuid(), os.getgid(), -1)
        peers = iter((first, first, other))
        monkeypatch.setattr(supervisor._registry, "request_peer", lambda _: next(peers))

        def connect():
            peer = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            peer.settimeout(.2)
            peer.connect("witness")
            supervisor.step(2)
            return peer

        connect()
        assert connect().recv(1) == b""
        connect()
        assert [item.requester for item in supervisor._witnesses.values()] == [first, other]


def test_queen_observation_is_limited_to_the_attached_requester(monkeypatch):
    from dataclasses import replace
    from pathlib import Path
    from types import SimpleNamespace
    from the_hive import queen_role

    home = Path("/home/approved/codex-home")
    role = queen_role.QueenProcessBinding("queen", "repo", "GPT1", "lease", "session")
    token = queen_role.queen_binding_token(home, role)
    requester = SimpleNamespace(process=SimpleNamespace(pid=123))
    connection = object()
    owner = SimpleNamespace(requester=(requester, connection))
    observed = []

    def observe(peer, accepted):
        observed.append((peer, accepted))
        return home, role

    monkeypatch.setattr(queen_role, "observe_supervised_queen", observe)
    check = supervised.NativeWitnessSupervisor._observe_queen
    assert not check(owner, 456, token)
    assert observed == []
    assert not check(owner, 123, queen_role.queen_binding_token(home.parent / "foreign", role))
    assert not check(owner, 123, queen_role.queen_binding_token(home, replace(role, repository_id="other")))
    assert check(owner, 123, token)
    assert observed == [(requester, connection)] * 3
    owner.requester = None
    assert not check(owner, 123, token)


def test_start_authorization_uses_the_attached_queen_and_actual_worker(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace
    from the_hive import queen_role, queen_start_authorization
    from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer

    home = Path("/home/approved/codex-home")
    role = queen_role.QueenProcessBinding("queen", "repo", "GPT1", "lease", "session")
    worker = SimpleNamespace(pid=123, uid=1000, gid=1000, pidfd=5)
    requester = object(), object()
    owner = SimpleNamespace(requester=requester, process=worker)
    samples = iter(((home, role), None, (home, role)))

    def observe(*attached):
        assert attached == requester
        return next(samples)

    def identity(pidfd, pid):
        assert (pidfd, pid) == (5, 123)
        return 2, 4

    def seal(principal, repository, peer):
        assert (principal, repository, peer) == (
            "queen", "repo", GatewaySocketPeer(123, 1000, 1000, 2, 4),
        )
        return 6

    monkeypatch.setattr(queen_role, "observe_supervised_queen", observe)
    monkeypatch.setattr(
        queen_start_authorization, "seal_queen_start_authorization", seal,
    )
    monkeypatch.setattr(supervised, "_live_identity", identity)
    issue = supervised.NativeWitnessSupervisor._authorize_queen_start
    assert issue(owner) == 6 and issue(owner) is None

    def deny_label(*_args):
        raise PermissionError("could not label authorization")

    monkeypatch.setattr(
        queen_start_authorization, "seal_queen_start_authorization", deny_label,
    )
    assert issue(owner) is None
    owner.requester = None
    assert issue(owner) is None


@pytest.mark.parametrize("error", [ValueError("pidfd unavailable"), KeyError("broker group missing")])
def test_ingress_rejects_a_worker_qualification_failure_without_stopping_supervisor(monkeypatch, error):
    from types import SimpleNamespace
    from unittest.mock import Mock

    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        supervisor = stack.enter_context(supervised.NativeWitnessSupervisor(listener))
        accepted, client = socket.socketpair()
        stack.enter_context(accepted)
        stack.enter_context(client)
        monkeypatch.setattr(supervisor, "_accept", lambda _: accepted)

        @contextmanager
        def pin(connection, *, uid):
            assert uid == 1000 and connection.fileno() >= 0
            yield object()

        launch = Mock(side_effect=error)

        monkeypatch.setattr(supervised, "pin_native_mcp_requester", pin)
        owner = Mock()
        monkeypatch.setattr(supervisor, "add_owner", owner)
        ingress = SimpleNamespace(listener=listener, authority=SimpleNamespace(uid=1000), launch=launch)
        supervisor._accept_mcp(ingress)
        owner.assert_not_called()
        assert accepted.fileno() == -1
        assert supervisor._selector.get_key(listener).data == ("listen", None)
