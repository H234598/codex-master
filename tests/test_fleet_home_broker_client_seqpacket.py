from array import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import copy
from functools import wraps
import os
from pathlib import Path
import pickle
import socket
import subprocess
import sys
from types import SimpleNamespace
from time import monotonic_ns

import pytest

from the_hive.fleet_home_broker_client import (
    BrokerClientError,
    ScmFrame,
    receive_attested_agent_start,
)
from the_hive.fleet_home_broker_linux import FdStat
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    BindingExpectation,
    CHPB_PROTOCOL,
    ChpbMessageKind,
    DirectoryIdentity,
    MAX_CHPB_MESSAGE_BYTES,
    QueryTransactionRequest,
    encode_chpb_message,
)
import the_hive.fleet_home_broker_client_seqpacket as client_seqpacket
from the_hive.fleet_home_broker_client_seqpacket import (
    SeqpacketBrokerClientOperations,
)

from test_fleet_home_broker_client import agent_start_envelope, agent_start_expectation


REQUEST = QueryTransactionRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.QUERY_TRANSACTION,
    "a" * 32,
    "b" * 32,
    BindingExpectation("agent_one", 7, 9, 13, "c" * 64, 11),
)
STAT = FdStat(17, 31, 0o40700, 0, 0)
CONTEXT_IDENTITY = object()
RELEASE_IDENTITY = object()
AGENT_CLAIM = AgentStartClaim(
    CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, "d" * 32
)


def _on_agent_start_worker(test):
    @wraps(test)
    def run(*args, **kwargs):
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(test, *args, **kwargs).result(timeout=5)

    return run


def _local_agent_start_responder():
    label = Path("/proc/self/attr/current").read_bytes().rstrip(b"\n")
    return client_seqpacket.AgentStartResponderIdentity(
        os.getpid(), os.getuid(), os.getgid(), label.rstrip(b"\0") + b"\0"
    )


def _verify_local_agent_start_responder(responder, pidfd, *, deadline_ns):
    """The synthetic broker is this unprivileged process, not a Root service."""
    assert responder == _local_agent_start_responder()
    assert not os.get_inheritable(pidfd) and monotonic_ns() < deadline_ns
    return True


def _agent_transport(connection, *, deadline_ns, **kwargs):
    kwargs.setdefault("responder", _local_agent_start_responder())
    kwargs.setdefault("verify_responder", _verify_local_agent_start_responder)
    return client_seqpacket.SeqpacketAgentStartClientOperations(
        connection, deadline_ns=deadline_ns, **kwargs
    )


@contextmanager
def _reply_to_claim(right, payload, descriptors=()):
    def respond():
        assert right.recv(4096) == encode_chpb_message(AGENT_CLAIM)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", descriptors))]
        assert right.sendmsg([payload], rights if descriptors else []) == len(payload)

    with ThreadPoolExecutor(max_workers=1) as pool:
        right.settimeout(3)
        response = pool.submit(respond)
        yield
        response.result(timeout=3)


@_on_agent_start_worker
def test_agent_start_concrete_client_rejects_an_unauthenticated_reply():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        right.send(b"queued untrusted reply")
        transport = _agent_transport(left, deadline_ns=monotonic_ns() + 2_000_000_000)
        with pytest.raises(BrokerClientError), transport.lease_frame(AGENT_CLAIM):
            pytest.fail("an unauthenticated reply reached the frame lease")


@_on_agent_start_worker
def test_agent_start_refuses_a_kernel_reply_without_packet_security(
    tmp_path, agent_start_packet_label_supported
):
    if agent_start_packet_label_supported:
        pytest.skip("this kernel supplies Unix seqpacket peer security labels")

    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right, _reply_to_claim(right, b"reply", [source]):
            baseline = len(os.listdir("/proc/self/fd"))
            transport = _agent_transport(
                left, deadline_ns=monotonic_ns() + 2_000_000_000
            )
            with (
                pytest.raises(BrokerClientError, match="ancillary data is incomplete"),
                transport.lease_frame(AGENT_CLAIM),
            ):
                pytest.fail("the unlabelled broker response exposed a Home descriptor")
            assert len(os.listdir("/proc/self/fd")) == baseline
            assert os.fstat(source).st_ino == tmp_path.stat().st_ino
    finally:
        os.close(source)


def test_agent_start_main_thread_rejects_exchange_before_sending_claim():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        right.send(b"queued reply")
        transport = _agent_transport(
            left,
            deadline_ns=monotonic_ns() + 2_000_000_000,
        )
        with (
            pytest.raises(BrokerClientError, match="worker"),
            transport.lease_frame(AGENT_CLAIM),
        ):
            pytest.fail("the main thread entered the receive path")
        with pytest.raises(BlockingIOError):
            right.recv(1, socket.MSG_DONTWAIT)


@pytest.mark.usefixtures("require_agent_start_packet_label")
@_on_agent_start_worker
def test_agent_start_concrete_client_owns_both_cloexec_fds_until_lease_exit(tmp_path):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    witnessed = []

    def verify(responder, pidfd, *, deadline_ns):
        assert _verify_local_agent_start_responder(
            responder, pidfd, deadline_ns=deadline_ns
        )
        witnessed.append(pidfd)
        return True

    try:
        with left, right, _reply_to_claim(right, b"reply", [source]):
            peer_stat = os.fstat(source)
            transport = _agent_transport(
                left,
                verify_responder=verify,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            with transport.lease_frame(AGENT_CLAIM) as frame:
                assert frame.payload == b"reply"
                assert not frame.message_truncated and not frame.control_truncated
                assert len(frame.cmsgs) == 1
                cmsg = frame.cmsgs[0]
                assert (cmsg.level, cmsg.cmsg_type) == (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                )
                (received,) = cmsg.fds
                (pidfd,) = witnessed
                assert pidfd != received
                assert not os.get_inheritable(received)
                assert os.fstat(pidfd)
                assert transport.fstat(received).ino == peer_stat.st_ino
            for fd in (received, pidfd):
                with pytest.raises(OSError):
                    os.fstat(fd)
            assert os.fstat(source) == peer_stat
            with pytest.raises(BrokerClientError, match="already exchanged"):
                with transport.lease_frame(AGENT_CLAIM):
                    pytest.fail("the one-shot transport opened a second exchange")
    finally:
        os.close(source)


@pytest.mark.parametrize(
    ("payload", "count", "reason"),
    [
        (b"reply", 0, "incomplete"),
        (b"reply", 2, "descriptor count"),
        (b"reply", 32, "truncated"),
        (b"x" * (MAX_CHPB_MESSAGE_BYTES + 2), 1, "truncated"),
    ],
)
@_on_agent_start_worker
def test_agent_start_concrete_client_denies_bad_rights_or_truncation(
    tmp_path,
    payload,
    count,
    reason,
    request,
):
    if reason == "descriptor count":
        request.getfixturevalue("require_agent_start_packet_label")
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right, _reply_to_claim(right, payload, [source] * count):
            baseline = len(os.listdir("/proc/self/fd"))
            transport = _agent_transport(
                left,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            with (
                pytest.raises(BrokerClientError, match=reason),
                transport.lease_frame(AGENT_CLAIM),
            ):
                pytest.fail("an unauthenticated response entered the lease")
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@pytest.mark.parametrize("field", ["uid", "gid", "security_label"])
@pytest.mark.usefixtures("require_agent_start_packet_label")
@_on_agent_start_worker
def test_agent_start_concrete_client_rejects_foreign_numeric_or_full_label(
    tmp_path, field
):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)

    def verify(_responder, _pidfd, *, deadline_ns):
        assert monotonic_ns() < deadline_ns
        return True

    responder = _local_agent_start_responder()
    value = getattr(responder, field)
    changed = bytes([value[0] ^ 1]) + value[1:] if type(value) is bytes else value + 1
    try:
        with left, right, _reply_to_claim(right, b"reply", [source]):
            baseline = len(os.listdir("/proc/self/fd"))
            transport = _agent_transport(
                left,
                responder=replace(responder, **{field: changed}),
                verify_responder=verify,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            with (
                pytest.raises(BrokerClientError, match="identity drifted"),
                transport.lease_frame(AGENT_CLAIM),
            ):
                pytest.fail("a foreign packet entered the lease")
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@pytest.mark.parametrize("decision", [False, 1, KeyboardInterrupt()])
@_on_agent_start_worker
def test_agent_start_rejects_negative_verifier_before_claim_and_closes_pidfd(
    tmp_path,
    decision,
):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    seen = []

    def verify(responder, pidfd, *, deadline_ns):
        assert _verify_local_agent_start_responder(
            responder, pidfd, deadline_ns=deadline_ns
        )
        seen.append(pidfd)
        if isinstance(decision, BaseException):
            raise decision
        return decision

    try:
        with left, right:
            for option in (socket.SO_PASSCRED, socket.SO_PASSSEC, 76):
                left.setsockopt(socket.SOL_SOCKET, option, 1)
            right.sendmsg(
                [b"queued response"],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [source]))],
            )
            baseline = len(os.listdir("/proc/self/fd"))
            transport = _agent_transport(
                left,
                verify_responder=verify,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            error = (
                type(decision)
                if isinstance(decision, BaseException)
                else BrokerClientError
            )
            with pytest.raises(error), transport.lease_frame(AGENT_CLAIM):
                pytest.fail("a negative verifier decision entered the lease")
            with pytest.raises(BlockingIOError):
                right.recv(4096, socket.MSG_DONTWAIT)
            (pidfd,) = seen
            with pytest.raises(OSError):
                os.fstat(pidfd)
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@pytest.mark.usefixtures("require_agent_start_packet_label")
@_on_agent_start_worker
def test_agent_start_concrete_client_rejects_an_authenticated_replay(tmp_path):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    stat = os.fstat(source)
    directory = DirectoryIdentity(stat.st_dev, stat.st_ino, stat.st_mode)
    template = agent_start_envelope()
    replay = replace(
        template,
        request_id="f" * 32,
        home_preparation=replace(template.home_preparation, directory=directory),
    )
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right, _reply_to_claim(right, encode_chpb_message(replay), [source]):
            baseline = len(os.listdir("/proc/self/fd"))
            transport = _agent_transport(
                left, deadline_ns=monotonic_ns() + 2_000_000_000
            )
            expected = replace(agent_start_expectation(), home_directory=directory)
            with (
                pytest.raises(BrokerClientError, match="binding drifted"),
                receive_attested_agent_start(AGENT_CLAIM, expected, transport),
            ):
                pytest.fail("an authenticated reply for another claim was exposed")
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


_NATIVE_RESPONSE_SENDER = """
import socket, sys
from array import array
with socket.socket(fileno=int(sys.argv[1])) as conn:
    mode = sys.argv[3]
    if mode.startswith("reply"):
        assert conn.recv(4096)
        conn.sendmsg([b"reply"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [int(sys.argv[2])]))])
    if mode in {"hold", "reply-hold"}:
        sys.stdin.buffer.read(1)
"""


@contextmanager
def _native_responder(connection, source_fd, mode):
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            _NATIVE_RESPONSE_SENDER,
            str(connection.fileno()),
            str(source_fd),
            mode,
        ],
        pass_fds=(connection.fileno(), source_fd),
        stdin=subprocess.PIPE,
    )
    try:
        yield child
    finally:
        child.stdin.close()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


@pytest.mark.parametrize(
    "outcome",
    [
        "expected-child",
        "foreign-child",
        "expired-before",
        "exit-during-verifier",
        "exit-after-packet",
    ],
)
@_on_agent_start_worker
def test_agent_start_preclaim_pidfd_pins_exact_native_responder(
    tmp_path,
    monkeypatch,
    outcome,
    request,
):
    if outcome in {"expected-child", "foreign-child"}:
        request.getfixturevalue("require_agent_start_packet_label")
    mode = {
        "expected-child": "reply-hold",
        "foreign-child": "hold",
        "expired-before": "exit",
        "exit-during-verifier": "hold",
        "exit-after-packet": "reply-exit",
    }[outcome]
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right, ExitStack() as children:
            # Prove a pre-enabled option on the borrowed socket is actively disabled.
            left.setsockopt(socket.SOL_SOCKET, 76, 1)
            child = children.enter_context(_native_responder(right, source, mode))
            if outcome == "foreign-child":
                foreign = children.enter_context(
                    _native_responder(right, source, "reply-hold")
                )
                assert foreign.pid != child.pid
            if outcome == "expired-before":
                assert child.wait(timeout=2) == 0
            elif outcome != "exit-during-verifier":
                right.close()

            baseline = len(os.listdir("/proc/self/fd"))
            seen = []
            wait_io = client_seqpacket._wait_agent_start_io

            def wait_for_exit(connection, event, deadline):
                if (
                    outcome == "exit-after-packet"
                    and event == client_seqpacket.select.POLLIN
                ):
                    assert child.wait(timeout=2) == 0
                return wait_io(connection, event, deadline)

            def verify(responder, pidfd, *, deadline_ns):
                assert outcome != "expired-before"
                assert responder.pid == child.pid and monotonic_ns() < deadline_ns
                assert not os.get_inheritable(pidfd)
                assert left.getsockopt(socket.SOL_SOCKET, 76) == 0
                expected_line = f"Pid:\t{child.pid}".encode()
                assert (
                    expected_line
                    in Path(f"/proc/self/fdinfo/{pidfd}").read_bytes().splitlines()
                )
                seen.append(pidfd)
                if outcome == "exit-during-verifier":
                    child.terminate()
                    assert child.wait(timeout=2) < 0
                return True

            monkeypatch.setattr(client_seqpacket, "_wait_agent_start_io", wait_for_exit)
            transport = _agent_transport(
                left,
                responder=replace(_local_agent_start_responder(), pid=child.pid),
                verify_responder=verify,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            if outcome == "expected-child":
                with transport.lease_frame(AGENT_CLAIM) as frame:
                    (home_fd,) = frame.cmsgs[0].fds
                    assert frame.payload == b"reply"
                    assert os.fstat(home_fd).st_ino == os.fstat(source).st_ino
                    assert os.fstat(seen[0])
                with pytest.raises(OSError):
                    os.fstat(home_fd)
            else:
                reason = {
                    "foreign-child": "identity drifted",
                    "expired-before": "pidfd is unavailable",
                    "exit-during-verifier": "responder is not live",
                    "exit-after-packet": "responder is not live",
                }[outcome]
                with (
                    pytest.raises(BrokerClientError, match=reason),
                    transport.lease_frame(AGENT_CLAIM),
                ):
                    pytest.fail("an unauthenticated sender entered the lease")
            if outcome in {"expired-before", "exit-during-verifier"}:
                with pytest.raises(BlockingIOError):
                    right.recv(1, socket.MSG_DONTWAIT)
            if outcome == "expired-before":
                assert not seen
            else:
                (pidfd,) = seen
                with pytest.raises(OSError):
                    os.fstat(pidfd)
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("duplicate", "ancillary data is invalid"),
        ("wrong-level", "ancillary data is invalid"),
        ("alias", "descriptor is invalid"),
        ("missing-label", "ancillary data is incomplete"),
        ("empty-label", "responder identity drifted"),
    ],
)
@_on_agent_start_worker
def test_agent_start_concrete_client_rejects_malformed_kernel_evidence(
    tmp_path,
    monkeypatch,
    case,
    reason,
):
    responder = _local_agent_start_responder()
    pidfd = os.pidfd_open(responder.pid)
    home_fd = (
        pidfd
        if case == "alias"
        else os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    )
    control = [
        (
            socket.SOL_SOCKET,
            socket.SCM_CREDENTIALS,
            client_seqpacket._UCRED.pack(responder.pid, responder.uid, responder.gid),
        ),
        (socket.SOL_SOCKET, 3, responder.security_label),
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [home_fd]).tobytes()),
    ]
    if case == "duplicate":
        control.append(control[2])
    if case == "wrong-level":
        control.append((1234, 3, b"unrecognized"))
    if case == "missing-label":
        del control[1]
    if case == "empty-label":
        control[1] = (socket.SOL_SOCKET, 3, b"")
    connection = SimpleNamespace(
        sendmsg=lambda buffers, _control, _flags: len(buffers[0]),
        recvmsg=lambda *_args: (b"payload", control, 0, None),
    )
    monkeypatch.setattr(
        client_seqpacket,
        "_require_connected_agent_start_socket",
        lambda _connection: None,
    )
    monkeypatch.setattr(
        client_seqpacket, "_enable_agent_start_authentication", lambda _connection: 3
    )
    monkeypatch.setattr(client_seqpacket, "_wait_agent_start_io", lambda *_args: None)
    monkeypatch.setattr(client_seqpacket.os, "pidfd_open", lambda *_args: pidfd)
    transport = _agent_transport(
        connection,
        responder=responder,
        deadline_ns=monotonic_ns() + 2_000_000_000,
    )
    with (
        pytest.raises(BrokerClientError, match=reason),
        transport.lease_frame(AGENT_CLAIM),
    ):
        pytest.fail("invalid kernel evidence entered the frame lease")
    for fd in {pidfd, home_fd}:
        with pytest.raises(OSError):
            os.fstat(fd)


@_on_agent_start_worker
def test_agent_start_without_verifier_or_kernel_options_never_sends_claim(monkeypatch):
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        deadline = monotonic_ns() + 2_000_000_000
        with pytest.raises(BrokerClientError, match="verifier"):
            _agent_transport(left, deadline_ns=deadline, verify_responder=None)
        with pytest.raises(BrokerClientError, match="expectation"):
            _agent_transport(
                left,
                deadline_ns=deadline,
                responder=replace(
                    _local_agent_start_responder(), security_label=b"no-terminator"
                ),
            )
        monkeypatch.delattr(socket, "SO_PASSPIDFD", raising=False)
        monkeypatch.setattr(client_seqpacket.platform, "machine", lambda: "unsupported")
        transport = _agent_transport(left, deadline_ns=deadline)
        with (
            pytest.raises(BrokerClientError, match="unsupported"),
            transport.lease_frame(AGENT_CLAIM),
        ):
            pytest.fail("an unsupported socket sent a claim")
        with pytest.raises(BlockingIOError):
            right.recv(1, socket.MSG_DONTWAIT)


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
@_on_agent_start_worker
def test_agent_start_concrete_client_requires_connected_seqpacket(kind):
    left, right = socket.socketpair(socket.AF_UNIX, kind)
    with left, right:
        transport = _agent_transport(
            left,
            deadline_ns=monotonic_ns() + 2_000_000_000,
        )
        with pytest.raises(BrokerClientError), transport.lease_frame(AGENT_CLAIM):
            pytest.fail("the lease accepted a different socket type")


@_on_agent_start_worker
def test_agent_start_concrete_client_rejects_stream_fd_with_seqpacket_constructor_metadata():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with (
        right,
        socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET, fileno=left.detach()
        ) as disguised,
    ):
        assert disguised.type is socket.SOCK_SEQPACKET
        transport = _agent_transport(
            disguised,
            deadline_ns=monotonic_ns() + 2_000_000_000,
        )
        with pytest.raises(BrokerClientError), transport.lease_frame(AGENT_CLAIM):
            pytest.fail("the lease trusted synthetic constructor metadata")


@_on_agent_start_worker
def test_agent_start_concrete_client_closes_known_rights_if_response_expires(
    tmp_path, monkeypatch
):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right, _reply_to_claim(right, b"reply", [source]):
            baseline = len(os.listdir("/proc/self/fd"))
            transport = _agent_transport(
                left,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            check_deadline = client_seqpacket._remaining_agent_start_ns
            capture_rights = client_seqpacket._owned_agent_start_rights
            seen_response = False

            def capture(received):
                nonlocal seen_response
                seen_response = True
                return capture_rights(received)

            def expired(deadline):
                if seen_response:
                    raise TimeoutError("expired after recvmsg")
                return check_deadline(deadline)

            monkeypatch.setattr(client_seqpacket, "_owned_agent_start_rights", capture)
            monkeypatch.setattr(client_seqpacket, "_remaining_agent_start_ns", expired)
            with pytest.raises(TimeoutError), transport.lease_frame(AGENT_CLAIM):
                pytest.fail("the expired lease was exposed")
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@_on_agent_start_worker
def test_agent_start_duplicate_and_partial_fds_close_after_response_interruption(
    monkeypatch,
):
    rights = array("i", [40, 40, 41]).tobytes() + b"x"
    events = []
    connection = SimpleNamespace(
        sendmsg=lambda buffers, _control, _flags: len(buffers[0]),
        recvmsg=lambda *_args: (
            b"payload",
            [
                (socket.SOL_SOCKET, socket.SCM_RIGHTS, rights),
            ],
            socket.MSG_CTRUNC,
            None,
        ),
    )
    interruption = KeyboardInterrupt()

    def close(fd):
        events.append(fd)
        if fd == 40:
            raise OSError("close reporting failure")

    def interrupted(*args):
        raise interruption

    monkeypatch.setattr(
        client_seqpacket,
        "_require_connected_agent_start_socket",
        lambda _connection: None,
    )
    monkeypatch.setattr(
        client_seqpacket,
        "_enable_agent_start_authentication",
        lambda _connection: 3,
    )
    monkeypatch.setattr(client_seqpacket, "_wait_agent_start_io", lambda *_args: None)
    monkeypatch.setattr(
        client_seqpacket, "_authenticate_agent_start_frame", interrupted
    )
    monkeypatch.setattr(
        client_seqpacket, "_require_live_responder_pidfd", lambda *_args: None
    )
    monkeypatch.setattr(
        client_seqpacket,
        "os",
        SimpleNamespace(
            close=close, pidfd_open=lambda *_args: 42, get_inheritable=lambda _fd: False
        ),
    )
    transport = _agent_transport(
        connection,
        verify_responder=lambda *_args, **_kwargs: True,
        deadline_ns=monotonic_ns() + 2_000_000_000,
    )
    with pytest.raises(KeyboardInterrupt) as caught, transport.lease_frame(AGENT_CLAIM):
        pytest.fail("the interrupted response entered the lease")
    assert caught.value is interruption
    assert events == [40, 41, 42]


@pytest.mark.parametrize(
    "outcome", [0, BlockingIOError(), InterruptedError(), TimeoutError()]
)
@_on_agent_start_worker
def test_agent_start_concrete_client_never_retries_unconfirmed_claim_send(
    outcome, monkeypatch
):
    sends = []

    def sendmsg(buffers, ancillary, flags):
        sends.append((buffers, ancillary, flags))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def unexpected_receive(*_args):
        pytest.fail("unconfirmed send reached recvmsg")

    connection = SimpleNamespace(sendmsg=sendmsg, recvmsg=unexpected_receive)
    monkeypatch.setattr(
        client_seqpacket, "_require_connected_agent_start_socket", lambda _socket: None
    )
    monkeypatch.setattr(client_seqpacket, "_wait_agent_start_io", lambda *_args: None)
    monkeypatch.setattr(
        client_seqpacket,
        "_enable_agent_start_authentication",
        lambda _connection: 3,
    )
    transport = _agent_transport(
        connection,
        deadline_ns=monotonic_ns() + 2_000_000_000,
    )
    expected_error = (
        type(outcome) if isinstance(outcome, Exception) else BrokerClientError
    )
    with pytest.raises(expected_error), transport.lease_frame(AGENT_CLAIM):
        pytest.fail("an unconfirmed send entered the lease")
    assert sends == [
        (
            [encode_chpb_message(AGENT_CLAIM)],
            [],
            socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL,
        )
    ]


class EqualIdentityMarker:
    def __eq__(self, other: object) -> bool:
        return isinstance(other, EqualIdentityMarker)

    __hash__ = None


class FakeExchangeOperations:
    def __init__(
        self,
        response: object,
        *,
        exchange_error: Exception | None = None,
        fstat_error: Exception | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.response = response
        self.exchange_error = exchange_error
        self.fstat_error = fstat_error
        self.close_error = close_error
        self.exchanges = []
        self.fstat_calls = []
        self.closed = []

    def exchange(self, request: ScmFrame) -> ScmFrame:
        self.exchanges.append(request)
        if self.exchange_error is not None:
            raise self.exchange_error
        return self.response

    def fstat(self, fd: int) -> FdStat:
        self.fstat_calls.append(fd)
        if self.fstat_error is not None:
            raise self.fstat_error
        return STAT

    def close(self, fd: int) -> None:
        self.closed.append(fd)
        if self.close_error is not None:
            raise self.close_error


def response_frame(*, payload: bytes | None = None, fds: object = ()) -> ScmFrame:
    return ScmFrame(encode_chpb_message(REQUEST) if payload is None else payload, fds)


def adapter(operations: FakeExchangeOperations) -> SeqpacketBrokerClientOperations:
    return SeqpacketBrokerClientOperations(
        operations,
        a3_context_identity=CONTEXT_IDENTITY,
        release_identity=RELEASE_IDENTITY,
    )


def test_receive_frame_exchanges_one_canonical_request_and_preserves_response_fd_ownership():
    response = response_frame(fds=(37,))
    operations = FakeExchangeOperations(response)
    client = adapter(operations)

    received = client.receive_frame(REQUEST)

    assert received is response
    assert operations.exchanges == [ScmFrame(encode_chpb_message(REQUEST), ())]
    assert operations.fstat_calls == []
    assert operations.closed == []


def test_constructor_rejects_incomplete_exchange_capability():
    class IncompleteOperations:
        def exchange(self, request: ScmFrame) -> ScmFrame:
            raise AssertionError("must not exchange")

        def close(self, fd: int) -> None:
            raise AssertionError("must not close")

    with pytest.raises(BrokerClientError, match="incomplete"):
        SeqpacketBrokerClientOperations(
            IncompleteOperations(),
            a3_context_identity=CONTEXT_IDENTITY,
            release_identity=RELEASE_IDENTITY,
        )


def test_constructor_rejects_missing_identity_arguments():
    with pytest.raises(TypeError):
        SeqpacketBrokerClientOperations(FakeExchangeOperations(response_frame()))


@pytest.mark.parametrize(
    "kwargs",
    (
        {"a3_context_identity": None, "release_identity": RELEASE_IDENTITY},
        {"a3_context_identity": CONTEXT_IDENTITY, "release_identity": None},
    ),
)
def test_constructor_rejects_none_identity_arguments(kwargs):
    with pytest.raises(BrokerClientError, match="identity"):
        SeqpacketBrokerClientOperations(
            FakeExchangeOperations(response_frame()), **kwargs
        )


def test_identity_properties_preserve_equal_but_distinct_references():
    operations = FakeExchangeOperations(response_frame())
    context_identity = EqualIdentityMarker()
    release_identity = EqualIdentityMarker()
    client = SeqpacketBrokerClientOperations(
        operations,
        a3_context_identity=context_identity,
        release_identity=release_identity,
    )

    assert context_identity == release_identity
    assert context_identity is not release_identity
    assert client.a3_context_identity is context_identity
    assert client.release_identity is release_identity
    with pytest.raises(AttributeError):
        client.a3_context_identity = object()


@pytest.mark.parametrize("transfer", (copy.copy, copy.deepcopy, pickle.dumps))
def test_adapter_rejects_copy_and_pickle(transfer):
    with pytest.raises(BrokerClientError, match="non-transferable"):
        transfer(adapter(FakeExchangeOperations(response_frame())))


def test_receive_frame_rejects_unencodable_request_before_exchange():
    operations = FakeExchangeOperations(response_frame())
    client = adapter(operations)

    with pytest.raises(BrokerClientError, match="request encoding"):
        client.receive_frame(object())

    assert operations.exchanges == []
    assert operations.closed == []


def test_receive_frame_wraps_exchange_failure_without_fd_cleanup():
    failure = RuntimeError("exchange failed")
    operations = FakeExchangeOperations(response_frame(), exchange_error=failure)
    client = adapter(operations)

    with pytest.raises(BrokerClientError, match="frame exchange") as caught:
        client.receive_frame(REQUEST)

    assert caught.value.__cause__ is failure
    assert operations.exchanges == [ScmFrame(encode_chpb_message(REQUEST), ())]
    assert operations.closed == []


def test_receive_frame_rejects_non_frame_response_without_closing_response_fds():
    operations = FakeExchangeOperations(object())
    client = adapter(operations)

    with pytest.raises(BrokerClientError, match="wrong type"):
        client.receive_frame(REQUEST)

    assert operations.closed == []


@pytest.mark.parametrize(
    "response",
    (
        response_frame(payload=b"not CHPB/2", fds=(41,)),
        response_frame(fds=[41]),
    ),
)
def test_receive_frame_rejects_malformed_response_frame_without_closing_fds(response):
    operations = FakeExchangeOperations(response)
    client = adapter(operations)

    with pytest.raises(BrokerClientError):
        client.receive_frame(REQUEST)

    assert operations.closed == []


@pytest.mark.parametrize("fds", ((41, 41), (-1,), (True,)))
def test_receive_frame_rejects_duplicate_or_noncanonical_response_fds(fds):
    operations = FakeExchangeOperations(response_frame(fds=fds))
    client = adapter(operations)

    with pytest.raises(BrokerClientError, match="response fd"):
        client.receive_frame(REQUEST)

    assert operations.closed == []


def test_fstat_delegates_result():
    operations = FakeExchangeOperations(response_frame())
    client = adapter(operations)

    assert client.fstat(43) is STAT
    assert operations.fstat_calls == [43]


def test_fstat_delegation_error_is_not_swallowed():
    failure = RuntimeError("fstat failed")
    operations = FakeExchangeOperations(response_frame(), fstat_error=failure)
    client = adapter(operations)

    with pytest.raises(RuntimeError) as caught:
        client.fstat(43)

    assert caught.value is failure
    assert operations.fstat_calls == [43]


def test_close_delegates_and_preserves_error():
    failure = RuntimeError("close failed")
    operations = FakeExchangeOperations(response_frame(), close_error=failure)
    client = adapter(operations)

    with pytest.raises(RuntimeError) as caught:
        client.close(47)

    assert caught.value is failure
    assert operations.closed == [47]
