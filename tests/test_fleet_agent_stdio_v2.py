from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import os
from pathlib import Path
import socket
import stat
from threading import Event
from time import monotonic_ns

import pytest

from the_hive import fleet_agent_stdio_v2 as stdio
from the_hive.fleet_home_broker_linux import PidfdIdentity
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from test_dynamic_teamlead_pending_start import (
    case as case,
    claim,
    io as io,
    prepare,
    submit,
)


class Enforcing:
    def selinux_enforcing(self):
        return True


@contextmanager
def _self_pidfd():
    fd = os.pidfd_open(os.getpid())
    try:
        yield fd
    finally:
        os.close(fd)


@pytest.fixture
def prepared(case, io, monkeypatch):
    process = PidfdIdentity(
        os.getpid(),
        int(Path("/proc/self/stat").read_bytes().rsplit(b")", 1)[1].split()[19]),
    )
    post = replace(
        case[2],
        main_process=process,
        agent_uid=os.geteuid(),
        agent_gid=os.getegid(),
    )
    peer = replace(
        case[3],
        pid=process.pid,
        start_time=process.start_time,
        uid=post.agent_uid,
        gid=post.agent_gid,
    )
    record = prepare(case, io)
    submit(record, io)
    envelope = claim(record, case, post=post, peer=peer)
    monkeypatch.setattr(
        stdio._UnixPeerSocketOptions,
        "peer_security_context",
        lambda _self: peer.selinux_context.encode("ascii"),
    )
    return case[0], post, envelope, peer


@pytest.fixture
def endpoint(tmp_path_factory):
    parent = tmp_path_factory.mktemp("u")
    parent.chmod(0o750)
    path = parent / "v1-stdio.sock"
    if len(os.fsencode(path)) >= 108:
        pytest.fail(
            "Use a shorter pytest --basetemp in the project scratch for Unix sockets"
        )
    info = parent.stat()
    return path, DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)


def _listener(endpoint, prepared, *, cancelled=None, seconds=2, enforcement=None):
    path, pin = endpoint
    binding, *_ = prepared
    return stdio._lease_v1_stdio_listener(
        str(path),
        pin,
        os.geteuid(),
        os.getegid(),
        binding,
        Enforcing() if enforcement is None else enforcement,
        deadline_ns=monotonic_ns() + int(seconds * 1e9),
        cancelled=Event() if cancelled is None else cancelled,
    )


def _connect(path):
    candidate = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    candidate.settimeout(1)
    try:
        candidate.connect(str(path))
        return candidate
    except BaseException:
        candidate.close()
        raise


def test_native_stdio_waits_for_exact_post_and_transfers_one_stream(
    endpoint, prepared, monkeypatch
):
    path, _ = endpoint
    _, post, envelope, peer = prepared
    validated = []

    def observe(_operations, pid, uid, gid, mcs_pair, expected, label, *, peer_pidfd):
        assert (pid, uid, gid) == (peer.pid, peer.uid, peer.gid)
        assert not os.get_inheritable(peer_pidfd)
        assert (mcs_pair, expected, label) == (
            peer.mcs_pair,
            post.main_process,
            peer.selinux_context,
        )
        validated.append(peer_pidfd)
        return peer

    monkeypatch.setattr(stdio, "observe_pre_envelope_agent_start_peer", observe)
    with ThreadPoolExecutor(1) as worker:

        def owner():
            with _listener(endpoint, prepared) as listener:
                assert stat.S_IMODE(path.stat().st_mode) == 0o660
                assert (path.stat().st_uid, path.stat().st_gid) == (
                    os.geteuid(),
                    os.getegid(),
                )
                with _connect(path) as agent, _self_pidfd() as pidfd:
                    assert agent.getpeername() == str(path)
                    with listener.accept_once() as pending:
                        assert not path.exists()
                        with pytest.raises(OSError):
                            _connect(path)
                        agent.settimeout(0.01)
                        with pytest.raises(TimeoutError):
                            agent.recv(1)
                        agent.settimeout(1)
                        with pending.lease_authenticated(
                            envelope, post, pidfd, object()
                        ) as stream:
                            assert stream.family == socket.AF_UNIX
                            assert stream.type == socket.SOCK_STREAM
                            assert not os.get_inheritable(stream.fileno())
                            stream.sendall(b"root")
                            assert agent.recv(4) == b"root"
                            agent.sendall(b"agent")
                            assert stream.recv(5) == b"agent"
                        assert agent.recv(1) == b""
                        os.fstat(pidfd)
                        with pytest.raises(stdio.StdioBoundaryError):
                            with pending.lease_authenticated(
                                envelope, post, pidfd, object()
                            ):
                                pytest.fail("the accepted stream was leased twice")
                with pytest.raises(stdio.StdioBoundaryError):
                    with listener.accept_once():
                        pytest.fail("the listener accepted twice")

        worker.submit(owner).result(3)
    assert len(validated) == 1
    assert not path.exists()


@pytest.mark.parametrize(
    "change",
    [
        "pid",
        "uid",
        "gid",
        "label",
        "cgroup",
        "pidfd",
        "foreign_pidfd",
        "cancelled",
        "eof",
        "selection",
    ],
)
def test_failed_authentication_closes_candidate_without_application_data(
    endpoint, prepared, monkeypatch, change
):
    path, _ = endpoint
    _, post, envelope, peer = prepared
    cancelled = Event()
    if change == "pid":
        post = replace(
            post, main_process=replace(post.main_process, pid=post.main_process.pid + 1)
        )
    elif change == "uid":
        post = replace(post, agent_uid=post.agent_uid + 1)
    elif change == "gid":
        post = replace(post, agent_gid=post.agent_gid + 1)
    elif change == "selection":
        envelope = replace(
            envelope,
            codex_selection=replace(envelope.codex_selection, reasoning="medium"),
        )
    elif change == "label":
        monkeypatch.setattr(
            stdio._UnixPeerSocketOptions,
            "peer_security_context",
            lambda _self: b"wrong",
        )

    def observe(*_args, **_kwargs):
        if change != "cgroup":
            pytest.fail(
                "authentication reached process observation after a failed boundary check"
            )
        return replace(peer, cgroup_ino=peer.cgroup_ino + 1)

    monkeypatch.setattr(stdio, "observe_pre_envelope_agent_start_peer", observe)
    with ThreadPoolExecutor(1) as worker:

        def owner():
            with _listener(endpoint, prepared, cancelled=cancelled) as listener:
                with _connect(path) as agent, _self_pidfd() as pidfd:
                    with listener.accept_once() as pending:
                        if change == "cancelled":
                            cancelled.set()
                        elif change == "eof":
                            agent.shutdown(socket.SHUT_WR)
                        candidate_fd = pidfd
                        if change == "pidfd":
                            candidate_fd = os.open(
                                os.devnull, os.O_RDONLY | os.O_CLOEXEC
                            )
                        elif change == "foreign_pidfd":
                            candidate_fd = os.pidfd_open(os.getppid())
                        try:
                            with pytest.raises(stdio.StdioBoundaryError):
                                with pending.lease_authenticated(
                                    envelope, post, candidate_fd, object()
                                ):
                                    pytest.fail("peer reached application")
                            os.fstat(candidate_fd)
                        finally:
                            if candidate_fd != pidfd:
                                os.close(candidate_fd)
                    assert agent.recv(1) == b""

        worker.submit(owner).result(3)
    assert not path.exists()


@pytest.mark.parametrize("replacement_kind", ["symlink", "socket"])
def test_listener_refuses_existing_or_replacement_node(
    endpoint, prepared, replacement_kind
):
    path, _ = endpoint
    path.write_bytes(b"existing")
    with ThreadPoolExecutor(1) as worker:

        def owner():
            with pytest.raises(stdio.StdioBoundaryError):
                with _listener(endpoint, prepared):
                    pytest.fail("reused existing endpoint")
            assert path.read_bytes() == b"existing"
            path.unlink()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
                with pytest.raises(stdio.StdioBoundaryError):
                    with _listener(endpoint, prepared):
                        path.unlink()
                        if replacement_kind == "symlink":
                            path.symlink_to("/dev/null")
                        else:
                            replacement.bind(str(path))
                            replacement.listen(1)
                        inode = path.lstat().st_ino
                assert path.lstat().st_ino == inode
                if replacement_kind == "symlink":
                    assert path.readlink() == Path("/dev/null")
                else:
                    with _connect(path):
                        pass

        worker.submit(owner).result(3)


def test_wrong_directory_metadata_and_accept_deadline_fail_closed(endpoint, prepared):
    path, pin = endpoint
    with ThreadPoolExecutor(1) as worker:

        def owner():
            for wrong in (
                (path, replace(pin, ino=pin.ino + 1)),
                (path, replace(pin, mode=stat.S_IFDIR | 0o770)),
            ):
                with pytest.raises(stdio.StdioBoundaryError):
                    with _listener(wrong, prepared):
                        pytest.fail("wrong directory established a listener")
                assert not path.exists()
            with _listener(endpoint, prepared, seconds=0.1) as listener:
                with pytest.raises(stdio.StdioBoundaryError):
                    with listener.accept_once():
                        pytest.fail("claim unexpectedly accepted")
            assert not path.exists()

        worker.submit(owner).result(3)


@pytest.mark.parametrize("metadata", ["_check_directory", "_node_info"])
def test_post_bind_metadata_failure_cleans_own_endpoint_for_retry(
    endpoint, prepared, monkeypatch, metadata
):
    path, _ = endpoint
    observe = getattr(stdio._V1StdioListener, metadata)
    failed = False

    def fail_after_bind(owner):
        nonlocal failed
        if not failed and path.is_socket():
            failed = True
            raise OSError("injected post-bind metadata failure")
        return observe(owner)

    monkeypatch.setattr(stdio._V1StdioListener, metadata, fail_after_bind)
    with ThreadPoolExecutor(1) as worker:

        def owner():
            with pytest.raises(
                stdio.StdioBoundaryError, match="stdio_listener_unavailable"
            ):
                with _listener(endpoint, prepared):
                    pytest.fail("post-bind metadata failure did not stop setup")
            assert failed
            assert not path.exists()
            with _listener(endpoint, prepared):
                assert path.is_socket()
            assert not path.exists()

        worker.submit(owner).result(3)


def test_post_bind_directory_replacement_preserves_foreign_endpoint(
    endpoint, prepared, monkeypatch
):
    path, _ = endpoint
    initial = path.parent
    moved = initial.with_name(initial.name + "-old")
    check_directory = stdio._V1StdioListener._check_directory
    swapped = False

    def replace_after_bind(owner):
        nonlocal swapped
        if not swapped and path.is_socket():
            swapped = True
            initial.rename(moved)
            initial.mkdir(mode=0o750)
            path.write_bytes(b"untouched replacement")
        return check_directory(owner)

    monkeypatch.setattr(stdio._V1StdioListener, "_check_directory", replace_after_bind)
    with ThreadPoolExecutor(1) as worker:

        def owner():
            with pytest.raises(
                stdio.StdioBoundaryError, match="stdio_node_cleanup_unconfirmed"
            ):
                with _listener(endpoint, prepared):
                    pytest.fail("a replaced directory reached listen")

        worker.submit(owner).result(3)
    assert swapped
    assert path.read_bytes() == b"untouched replacement"
    assert (moved / path.name).is_socket()


def test_interruption_after_kernel_bind_still_owns_endpoint_cleanup(
    endpoint, prepared, monkeypatch
):
    path, _ = endpoint
    kernel_bind = socket.socket.bind

    def interrupt_after_bind(listener, address):
        kernel_bind(listener, address)
        if address == str(path):
            raise KeyboardInterrupt

    monkeypatch.setattr(socket.socket, "bind", interrupt_after_bind)
    with ThreadPoolExecutor(1) as worker:

        def owner():
            with pytest.raises(KeyboardInterrupt):
                with _listener(endpoint, prepared):
                    pytest.fail("interrupted listener was published")
            assert not path.exists()

        worker.submit(owner).result(3)
