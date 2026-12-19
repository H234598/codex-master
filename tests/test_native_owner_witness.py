import array
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest

from the_hive.native_owner_witness import NativeWitnessProcess, reply_to_pin_request
from the_hive.native_original import NativeBindingError

_RECORD = struct.Struct("=iII")


def _pin(stack, pid):
    fd = os.pidfd_open(pid)
    stack.callback(os.close, fd)
    return NativeWitnessProcess(pid, os.getuid(), os.getgid(), fd)


def _identity(fd):
    st = os.fstat(fd)
    return st.st_dev, st.st_ino


@pytest.mark.parametrize("case", ["exact", "fragmented", "different_handle", "wrong_requester",
                                 "not_pidfd", "extra_handles", "wrong_target",
                                 "no_credentials", "foreign_sender"])
def test_witness_only_replies_for_prebound_live_processes(case):
    with ExitStack() as cleanup:
        client, server = socket.socketpair()
        cleanup.enter_context(client)
        cleanup.enter_context(server)
        client.settimeout(4)
        if case != "no_credentials":
            server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        requester = _pin(cleanup, os.getpid())
        owner = requester
        if case in {"different_handle", "wrong_requester"}:
            worker = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
            cleanup.callback(worker.wait)
            cleanup.callback(worker.terminate)
            owner = _pin(cleanup, worker.pid)
        expected_requester = owner if case == "wrong_requester" else requester
        raw = _RECORD.pack(owner.pid, owner.uid, owner.gid)
        rights = [owner.pidfd]
        if case == "different_handle":
            rights = [requester.pidfd]
        elif case == "not_pidfd":
            rights = [cleanup.enter_context(open(os.devnull, "rb")).fileno()]
        elif case == "extra_handles":
            rights = [owner.pidfd, owner.pidfd]
        elif case == "wrong_target":
            raw = _RECORD.pack(owner.pid + 1, owner.uid, owner.gid)
        result = []
        def respond():
            try:
                reply_to_pin_request(server, requester=expected_requester, owner=owner)
                result.append(True)
            except NativeBindingError:
                result.append(False)
        runner = threading.Thread(target=respond)
        if case == "foreign_sender":
            # The separate same-UID process can hold our endpoint, but its
            # per-message kernel credentials must not match the paired PID.
            subprocess.run(
                [sys.executable, "-c",
                 "import array,socket,sys; s=socket.socket(fileno=int(sys.argv[1])); "
                 "s.sendmsg([bytes.fromhex(sys.argv[2])],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,"
                 "array.array('i',[int(sys.argv[3])]))])",
                 str(client.fileno()), raw.hex(), str(owner.pidfd)],
                pass_fds=(client.fileno(), owner.pidfd), check=True, timeout=4,
            )
        else:
            client.sendmsg(
                [raw[:5] if case == "fragmented" else raw],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", rights))],
            )
            if case == "fragmented":
                client.sendall(raw[5:])
        runner.start()
        runner.join(4)
        assert not runner.is_alive()
        if case not in {"exact", "fragmented"}:
            assert result == [False]
            try:
                assert client.recv(1) == b""
            except ConnectionResetError:
                pass  # Closing a rejected connection may discard unread input.
            return
        assert result == [True]
        received, ancillary, flags, _ = client.recvmsg(
            _RECORD.size, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
        assert (received, flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)) == (raw, 0)
        [(level, kind, value)] = ancillary
        assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
        [fd] = array.array("i", value)
        cleanup.callback(os.close, fd)
        assert _identity(fd) == _identity(owner.pidfd)
        assert not os.get_inheritable(fd)
        assert client.recv(1) == b""


def test_supervisor_selects_only_a_live_registered_requester_and_retires_the_pair():
    from the_hive.native_owner_witness import NativeWitnessRegistry

    with ExitStack() as cleanup:
        requester = _pin(cleanup, os.getpid())
        registry = NativeWitnessRegistry()
        def verify_request(allowed):
            client, server = socket.socketpair()
            with client, server:
                client.settimeout(4)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                client.sendmsg(
                    [requester.record],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                      array.array("i", [requester.pidfd]))],
                )
                if not allowed:
                    with pytest.raises(NativeBindingError, match="native_witness_unregistered"):
                        registry.answer(server)
                    try:
                        assert client.recv(1) == b""
                    except ConnectionResetError:
                        pass
                    return
                registry.answer(server)
                reply, ancillary, _, _ = client.recvmsg(_RECORD.size, socket.CMSG_SPACE(4))
                assert reply == requester.record
                [(level, kind, value)] = ancillary
                assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
                [fd] = array.array("i", value)
                try:
                    assert _identity(fd) == _identity(requester.pidfd)
                finally:
                    os.close(fd)
        verify_request(False)
        with registry.supervise(requester=requester, owner=requester):
            with pytest.raises(NativeBindingError, match="native_witness_already_registered"):
                with registry.supervise(requester=requester, owner=requester):
                    pytest.fail("live pairing was replaced")
            verify_request(True)
        verify_request(False)


@pytest.mark.parametrize("authorized", [True, False])
def test_root_registration_checks_held_candidate_and_registers_before_ack(authorized):
    from the_hive.native_owner_witness import NativeWitnessRegistry, _register_witnessed_launch

    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        registry = NativeWitnessRegistry()
        client, server = socket.socketpair()
        cleanup.enter_context(client)
        cleanup.enter_context(server)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        client.settimeout(4)
        control, peer = socket.socketpair()
        cleanup.enter_context(control)
        cleanup.enter_context(peer)
        peer.settimeout(4)
        control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        for connection in (client, peer):
            connection.sendmsg(
                [owner.record],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [owner.pidfd]))],
            )
        def scope_check(candidate):
            assert candidate.record == owner.record
            assert _identity(candidate.pidfd) == _identity(owner.pidfd)
            return authorized
        launch = _register_witnessed_launch(
            server, registry=registry, owner=owner, verify_held_requester=scope_check)
        if not authorized:
            with pytest.raises(NativeBindingError, match="native_witness_registration_scope"):
                with launch:
                    pytest.fail("unattested launch produced a registration")
            assert client.recv(1) == b""
            with pytest.raises(NativeBindingError, match="native_witness_unregistered"):
                registry.answer(control)
            return
        with launch:
            for connection in (client, peer):
                if connection is peer:
                    registry.answer(control)
                raw, cmsgs, _, _ = connection.recvmsg(_RECORD.size, socket.CMSG_SPACE(4))
                assert raw == owner.record
                [(level, kind, value)] = cmsgs
                assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
                [fd] = array.array("i", value)
                cleanup.callback(os.close, fd)
                assert _identity(fd) == _identity(owner.pidfd)


@pytest.mark.parametrize("case", ["exact", "wrong_executable", "different_directory", "different_process",
                                 "not_member", "noncanonical_path"])
def test_witness_checks_original_pidfd_and_current_kernel_g5_membership(case):
    from pathlib import Path
    from the_hive.native_owner_witness import HeldNativeG5Scope

    raw = Path("/proc/self/cgroup").read_bytes()
    if not raw.startswith(b"0::/") or raw.count(b"\n") != 1 or raw == b"0::/\n":
        pytest.skip("needs a non-root cgroup v2 scope")
    control_group = raw[3:-1].decode("ascii")
    scope_path = Path("/sys/fs/cgroup" + control_group)
    if not scope_path.is_dir():
        pytest.skip("process scope does not resolve in this mount namespace")
    with ExitStack() as cleanup:
        requester = _pin(cleanup, os.getpid())
        candidate = requester
        if case == "different_process":
            worker = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
            cleanup.callback(worker.wait)
            cleanup.callback(worker.terminate)
            candidate = _pin(cleanup, worker.pid)
        if case in {"different_directory", "not_member"}:
            scope_path = scope_path.parent
        if case == "not_member":
            control_group = control_group.rsplit("/", 1)[0]
        if case == "noncanonical_path":
            control_group += "/../" + scope_path.name
        directory = os.open(scope_path, os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, directory)
        held = HeldNativeG5Scope(requester, control_group, directory)
        if case == "exact":
            assert held.verify(candidate) is True
            executable = os.open("/proc/self/exe", os.O_RDONLY)
            cleanup.callback(os.close, executable)
            held.verify_executable(executable)
        elif case == "wrong_executable":
            executable = os.open("/bin/sh", os.O_RDONLY)
            cleanup.callback(os.close, executable)
            with pytest.raises(NativeBindingError, match="native_witness_original_executable"):
                held.verify_executable(executable)
        else:
            with pytest.raises(NativeBindingError, match="native_witness_g5_"):
                held.verify(candidate)


def test_public_registration_refuses_a_callback_in_place_of_held_kernel_scope():
    from the_hive.native_owner_witness import NativeWitnessRegistry, register_witnessed_launch

    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        client, server = socket.socketpair()
        cleanup.enter_context(client)
        cleanup.enter_context(server)
        registry = NativeWitnessRegistry()
        with pytest.raises(NativeBindingError, match="native_witness_g5_scope_unavailable"):
            register_witnessed_launch(
                server, registry=registry, owner=owner, held_scope=lambda _candidate: True)
        assert client.recv(1) == b""


def test_private_witness_verifies_repeated_fresh_challenges_and_denies_an_alternate_executable():
    from dataclasses import replace
    from pathlib import Path
    from the_hive.native_owner_witness import (
        HeldNativeG5Scope, NativeExecutableVerifier, verify_registered_executable,
    )

    raw = Path("/proc/self/cgroup").read_bytes()
    if not raw.startswith(b"0::/") or raw.count(b"\n") != 1 or raw == b"0::/\n":
        pytest.skip("needs a non-root cgroup v2 scope")
    group = raw[3:-1].decode("ascii")
    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        try:
            scope_fd = os.open("/sys/fs/cgroup" + group, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError:
            pytest.skip("process scope does not resolve in this mount namespace")
        actual = os.open("/proc/self/exe", os.O_RDONLY)
        different = os.open("/bin/sh", os.O_RDONLY)
        for descriptor in (scope_fd, actual, different):
            cleanup.callback(os.close, descriptor)
        client, server = socket.socketpair()
        cleanup.enter_context(client)
        cleanup.enter_context(server)
        for endpoint in (client, server):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        scope = HeldNativeG5Scope(owner, group, scope_fd, actual)
        denied = []

        def replies():
            with server:
                verify_registered_executable(server, owner=owner, scope=scope)
                verify_registered_executable(server, owner=owner, scope=scope)
                try:
                    verify_registered_executable(server, owner=owner,
                                                 scope=replace(scope, executable=different))
                except NativeBindingError as exc:
                    denied.append(str(exc))

        worker = threading.Thread(target=replies)
        worker.start()
        verify = NativeExecutableVerifier(client, owner)
        verify()
        verify()
        with pytest.raises(NativeBindingError):
            verify()
        worker.join(timeout=5)
        assert not worker.is_alive()
        assert denied == ["native_witness_original_executable"]
        assert client.fileno() == -1


@pytest.mark.parametrize("operation", ["two_channels", "extra_descriptor", "wrong_requester"])
def test_supervisor_control_issues_fresh_one_shot_registration_channels(operation):
    from the_hive.native_owner_witness import (
        _request_registration_channel, open_registration_control_pair,
        offer_registration_channel,
    )

    with ExitStack() as cleanup:
        supervisor = _pin(cleanup, os.getpid())
        child_side, root_side = open_registration_control_pair()
        cleanup.enter_context(child_side)
        cleanup.enter_context(root_side)
        if operation != "two_channels":
            expected = supervisor
            if operation == "wrong_requester":
                worker = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
                cleanup.callback(worker.wait)
                cleanup.callback(worker.terminate)
                expected = _pin(cleanup, worker.pid)
            rights = ([(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [supervisor.pidfd]))]
                      if operation == "extra_descriptor" else [])
            child_side.sendmsg([b"reg2" + b"x" * 16], rights)
            with pytest.raises(NativeBindingError, match="native_witness_control_binding"):
                offer_registration_channel(root_side, owner=expected)
            assert root_side.fileno() == -1
            return
        roots = []
        failures = []
        def offer():
            try:
                for _ in range(2):
                    roots.append(offer_registration_channel(root_side, owner=supervisor))
            except BaseException as exc:
                failures.append(exc)
        responder = threading.Thread(target=offer)
        responder.start()
        first = cleanup.enter_context(_request_registration_channel(child_side, supervisor))
        second = cleanup.enter_context(_request_registration_channel(child_side, supervisor))
        responder.join(4)
        assert not responder.is_alive() and not failures and len(roots) == 2
        for upstream, downstream, marker in zip(roots, (first, second), (b"one", b"two"), strict=True):
            cleanup.enter_context(upstream)
            assert not os.get_inheritable(downstream.fileno())
            assert upstream.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
            upstream.settimeout(4)
            downstream.sendall(marker)
            assert upstream.recv(len(marker)) == marker


def test_failed_control_ack_removes_watch_before_closing_stream(monkeypatch):
    from the_hive import native_owner_witness as witness

    watched = []
    unwatched = []

    def prepare(connection):
        watched.append(connection)
        return lambda: unwatched.append(os.fstat(connection.fileno()).st_ino)

    def fail_ack(*_args, **_kwargs):
        raise BlockingIOError

    monkeypatch.setattr(witness, "_write_control", fail_ack)
    with ExitStack() as cleanup:
        supervisor = _pin(cleanup, os.getpid())
        child, root = witness.open_registration_control_pair()
        cleanup.enter_context(child)
        cleanup.enter_context(root)
        child.sendall(b"reg2" + b"x" * 16)
        with pytest.raises(NativeBindingError, match="native_witness_control_io"):
            witness.offer_registration_channel(root, owner=supervisor, prepare=prepare, wait=False)
        assert len(unwatched) == 1
        assert watched[0].fileno() == root.fileno() == -1


@pytest.mark.parametrize(("observed", "expected"), [(True, b"home"), (False, b"othr"), (None, b"none")])
def test_private_control_can_query_only_the_requested_native_home(observed, expected):
    from the_hive.native_owner_witness import (
        _HOME_OBSERVATION, _read_control, _write_control,
        open_registration_control_pair, offer_registration_channel,
    )

    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        child_side, root_side = open_registration_control_pair()
        cleanup.enter_context(child_side)
        cleanup.enter_context(root_side)
        deadline = time.monotonic() + 4
        sampled = []
        observation = _HOME_OBSERVATION.pack(owner.pid, b"x" * 12)
        _write_control(child_side, b"obs2", observation, deadline=deadline)

        def lookup(pid, home):
            sampled.append((pid, home))
            return observed

        assert offer_registration_channel(root_side, owner=owner, observe_home=lookup) is None
        received = []
        assert _read_control(child_side, owner, deadline=deadline, fd_count=0, received=received) == (
            expected, observation,
        )
        assert sampled == [(owner.pid, b"x" * 12)] and received == []
        assert root_side.fileno() >= 0  # Queries do not spend a registration channel.


def test_private_control_can_verify_the_bound_presentation_process():
    from the_hive.native_owner_witness import (
        _PANE_OBSERVATION, _pane_observation_token, _read_control, _write_control,
        open_registration_control_pair, offer_registration_channel,
    )

    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        child_side, root_side = open_registration_control_pair()
        cleanup.enter_context(child_side)
        cleanup.enter_context(root_side)
        deadline = time.monotonic() + 4
        home = Path("/home/approved")
        token = _pane_observation_token(456, home)
        for pane, path, expected in (
            (456, home, b"pane"), (999, home, b"none"), (456, Path("/home/other"), b"none"),
        ):
            observation = _PANE_OBSERVATION.pack(123, _pane_observation_token(pane, path))
            _write_control(child_side, b"pan3", observation, deadline=deadline)
            assert offer_registration_channel(
                root_side, owner=owner, observe_pane=lambda original, candidate: (original, candidate) == (123, token),
            ) is None
            assert _read_control(child_side, owner, deadline=deadline, fd_count=0, received=[]) == (
                expected, observation,
            )


def test_private_control_returns_a_descriptor_only_for_an_authorized_queen_start():
    from the_hive.native_owner_witness import (
        _read_control, _write_control, open_registration_control_pair,
        offer_registration_channel,
    )

    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        child, root = open_registration_control_pair()
        cleanup.enter_context(child)
        cleanup.enter_context(root)
        original = os.memfd_create("start-scope-fixture", os.MFD_CLOEXEC)
        cleanup.callback(os.close, original)
        deadline = time.monotonic() + 4
        nonce = b"x" * 16
        for enabled, response in ((False, b"none"), (True, b"qstr"), (False, b"none")):
            authorize = (lambda: os.dup(original)) if enabled else None
            _write_control(child, b"qst1", nonce, deadline=deadline)
            assert offer_registration_channel(
                root, owner=owner, authorize_queen_start=authorize,
            ) is None
            received = []
            try:
                assert _read_control(
                    child, owner, deadline=deadline, fd_count=(0, 1), received=received,
                ) == (response, nonce)
                assert [_identity(fd) for fd in received] == (
                    [_identity(original)] if enabled else []
                )
            finally:
                for descriptor in received:
                    os.close(descriptor)


def test_queen_start_client_holds_the_supervisor_descriptor(monkeypatch):
    from the_hive import native_owner_witness as witness
    from the_hive import queen_start_authorization as grant

    with ExitStack() as cleanup:
        supervisor = _pin(cleanup, os.getpid())
        child, root = witness.open_registration_control_pair()
        cleanup.enter_context(child)
        cleanup.enter_context(root)
        factory = object.__new__(witness.NativeRegistrationChannelFactory)
        factory._control, factory._supervisor = child, supervisor
        factory._lock = threading.Lock()
        registrar = witness.NativeLaunchRegistrar(supervisor, factory)
        original = os.memfd_create("start-scope-fixture", os.MFD_CLOEXEC)
        cleanup.callback(os.close, original)
        scope, sampled = object(), []

        def verify(descriptor, peer):
            sampled.append(peer)
            assert _identity(descriptor) == _identity(original)
            return scope

        def respond():
            return witness.offer_registration_channel(
                root, owner=supervisor, authorize_queen_start=lambda: os.dup(original),
            )

        monkeypatch.setattr(grant, "read_queen_start_authorization", verify)
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            answer = pool.submit(respond)
            with registrar.lease_queen_start_authorization() as accepted:
                assert accepted is not None
                witness_scope, descriptor = accepted
                assert witness_scope is scope and os.fstat(descriptor).st_size == 0
                assert not os.get_inheritable(descriptor)
            assert answer.result(timeout=2) is None
        assert len(sampled) == 1 and sampled[0].pid == os.getpid()
        with pytest.raises(OSError):
            os.fstat(descriptor)


@pytest.mark.parametrize("authorized", (False, True))
def test_worker_order_publication_uses_supervisor_owned_channel(authorized, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from the_hive import native_owner_witness as witness
    from the_hive.dynamic_teamlead_gateway_socket import _REGULAR_REQUEST_BUDGET_NS

    send_publication = witness.send_worker_publication_request
    observed_budgets = []

    def observe_budget(channel, pidfd, payload, deadline_ns):
        observed_budgets.append(deadline_ns - time.monotonic_ns())
        send_publication(channel, pidfd, payload, deadline_ns)

    monkeypatch.setattr(witness, "send_worker_publication_request", observe_budget)

    with ExitStack() as cleanup:
        supervisor = _pin(cleanup, os.getpid())
        child, root = witness.open_registration_control_pair()
        cleanup.enter_context(child)
        cleanup.enter_context(root)
        factory = object.__new__(witness.NativeRegistrationChannelFactory)
        factory._control, factory._supervisor = child, supervisor
        factory._lock = threading.Lock()
        channels = []
        payload = b'{"task":"' + b"x" * 75_000 + b'"}'

        def prepare(channel):
            channels.append(channel)
            return authorized

        def respond():
            assert witness.offer_registration_channel(
                root, owner=supervisor, prepare_worker_order=prepare,
            ) is None
            if authorized:
                with channels[0] as channel:
                    channel.settimeout(2)
                    assert witness.receive_worker_publication_request(
                        channel, (supervisor.pid, supervisor.uid, supervisor.gid),
                        supervisor.pidfd, time.monotonic_ns() + 2_000_000_000,
                    ) == payload
                    channel.sendall(b'{"status":"ready"}')

        with ThreadPoolExecutor(max_workers=1) as pool:
            answer = pool.submit(respond)
            if authorized:
                assert factory.publish_worker_order(payload) == b'{"status":"ready"}'
            else:
                with pytest.raises(witness.NativeBindingError, match="native_worker_order_publication_unavailable"):
                    factory.publish_worker_order(payload)
            answer.result(timeout=3)
        assert channels[0].fileno() == -1
        if authorized:
            budget, = observed_budgets
            assert _REGULAR_REQUEST_BUDGET_NS - 5_000_000_000 <= budget <= _REGULAR_REQUEST_BUDGET_NS
        else:
            assert observed_budgets == []


def test_presentation_rechecks_the_home_on_the_held_original(monkeypatch):
    from the_hive import native_owner_witness as witness

    with ExitStack() as cleanup:
        original = _pin(cleanup, os.getpid())
        scope = witness.HeldNativeG5Scope(original, "/test.scope", -1, presentation_pidfd=42)
        home = Path("/home/approved")
        observed = iter((home, home, home, Path("/home/changed")))
        monkeypatch.setattr(witness, "_pidfd_process", lambda pidfd: 456 if pidfd == 42 else 0)
        monkeypatch.setattr(witness.HeldNativeG5Scope, "verify_presentation_scope", lambda self, pid: None)
        monkeypatch.setattr(witness.HeldNativeG5Scope, "_observed_codex_home", lambda self: next(observed))

        token = witness._pane_observation_token(456, home)
        assert scope.observes_presentation(token)
        assert not scope.observes_presentation(token)


def test_supervised_owner_rejects_a_stale_control_reply():
    from the_hive.native_owner_witness import (
        _request_registration_channel, open_registration_control_pair,
    )

    with ExitStack() as cleanup:
        supervisor = _pin(cleanup, os.getpid())
        child_side, root_side = open_registration_control_pair()
        cleanup.enter_context(child_side)
        cleanup.enter_context(root_side)
        left, right = socket.socketpair()
        cleanup.enter_context(left)
        cleanup.enter_context(right)
        root_side.settimeout(4)
        def replay():
            current = root_side.recv(20)
            assert current[:4] == b"reg2" and len(current) == 20
            stale_token = bytes([current[4] ^ 1]) + current[5:]
            root_side.sendmsg(
                [b"ack2" + stale_token],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [right.fileno()]))],
            )
        sender = threading.Thread(target=replay)
        sender.start()
        with pytest.raises(NativeBindingError, match="native_witness_control_binding"):
            _request_registration_channel(child_side, supervisor)
        sender.join(4)
        assert not sender.is_alive() and child_side.fileno() == -1


@pytest.mark.parametrize("case", ["missing_scope_fd", "foreign_slice", "not_scope_directory"])
def test_transferred_held_scope_must_fit_the_root_approved_slice(case):
    from the_hive.native_owner_witness import (
        DelegatedNativeG5Slice, NativeWitnessRegistry, register_transferred_g5_launch,
    )

    with ExitStack() as cleanup:
        owner = _pin(cleanup, os.getpid())
        left, right = socket.socketpair()
        cleanup.enter_context(left)
        cleanup.enter_context(right)
        right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        directory = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, directory)
        authority = DelegatedNativeG5Slice(owner.uid, "/approved.slice", directory)
        path = ("/outside_.slice" if case == "foreign_slice" else authority.control_group)
        path = path + "/the-hive-resource-" + "0" * 32 + ".scope"
        # Keep the unexpected slice path the same length so rejection is
        # specifically from the root policy, not from frame sizing.
        assert len("/outside_.slice") == len("/approved.slice")
        scope_fd = cleanup.enter_context(open(os.devnull, "rb")).fileno()
        executable = os.open("/proc/self/exe", os.O_RDONLY)
        cleanup.callback(os.close, executable)
        rights = ([owner.pidfd, executable] if case == "missing_scope_fd"
                  else [owner.pidfd, scope_fd, executable])
        left.sendmsg([owner.record + path.encode("ascii")], [
            (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", rights)),
        ])
        with pytest.raises(NativeBindingError, match="native_witness_(request_binding|g5_scope_)"):
            with register_transferred_g5_launch(
                right, registry=NativeWitnessRegistry(), owner=owner, authority=authority,
                prepare=lambda _scope: pytest.fail("unattested scope reached watcher setup"),
            ):
                pytest.fail("unattested scope was registered")
        try:
            assert left.recv(1) == b""
        except ConnectionResetError:
            pass
