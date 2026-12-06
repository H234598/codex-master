import array
from contextlib import ExitStack
import os
import socket
import struct
import subprocess
import sys
import threading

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


@pytest.mark.parametrize("case", ["exact", "different_directory", "different_process",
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
