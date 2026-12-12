from array import array
from concurrent.futures import ThreadPoolExecutor
import copy
from functools import wraps
import os
import pickle
import socket
from types import SimpleNamespace
from time import monotonic_ns

import pytest

from the_hive.fleet_home_broker_client import BrokerClientError, ScmFrame
from the_hive.fleet_home_broker_linux import FdStat
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    BindingExpectation,
    CHPB_PROTOCOL,
    ChpbMessageKind,
    QueryTransactionRequest,
    encode_chpb_message,
)
import the_hive.fleet_home_broker_client_seqpacket as client_seqpacket
from the_hive.fleet_home_broker_client_seqpacket import (
    SeqpacketBrokerClientOperations,
)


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


def test_agent_start_main_thread_rejects_exchange_before_sending_claim():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        right.send(b"queued reply")
        transport = client_seqpacket.SeqpacketAgentStartClientOperations(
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

        def receive_on_worker():
            with transport.lease_frame(AGENT_CLAIM) as frame:
                assert frame.payload == b"queued reply"

        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(receive_on_worker).result(timeout=5)
        assert right.recv(4096, socket.MSG_DONTWAIT) == encode_chpb_message(AGENT_CLAIM)


@_on_agent_start_worker
def test_agent_start_concrete_client_owns_cloexec_right_until_lease_exit(tmp_path):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right:
            peer_stat = os.fstat(source)
            right.sendmsg(
                [b"reply"],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [source]))],
            )
            transport = client_seqpacket.SeqpacketAgentStartClientOperations(
                left,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            with transport.lease_frame(AGENT_CLAIM) as frame:
                assert frame.payload == b"reply"
                assert (frame.message_truncated, frame.control_truncated) == (
                    False,
                    False,
                )
                assert len(frame.cmsgs) == 1
                assert (frame.cmsgs[0].level, frame.cmsgs[0].cmsg_type) == (
                    socket.SOL_SOCKET,
                    socket.SCM_RIGHTS,
                )
                (received,) = frame.cmsgs[0].fds
                assert os.get_inheritable(received) is False
                assert transport.fstat(received).ino == peer_stat.st_ino
                assert right.recvmsg(4096, 0, socket.MSG_DONTWAIT)[
                    0
                ] == encode_chpb_message(AGENT_CLAIM)
            with pytest.raises(OSError):
                os.fstat(received)
            assert os.fstat(source) == peer_stat
            with pytest.raises(BrokerClientError):
                with transport.lease_frame(AGENT_CLAIM):
                    pytest.fail("the one-shot transport opened a second exchange")
    finally:
        os.close(source)


@pytest.mark.parametrize("count", [2, 8])
@_on_agent_start_worker
def test_agent_start_concrete_client_exposes_and_releases_extra_or_truncated_rights(
    tmp_path, count
):
    source = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with left, right:
            baseline = len(os.listdir("/proc/self/fd"))
            right.sendmsg(
                [b"reply"],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [source] * count))],
            )
            transport = client_seqpacket.SeqpacketAgentStartClientOperations(
                left,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            with transport.lease_frame(AGENT_CLAIM) as frame:
                delivered = frame.cmsgs[0].fds
                assert len(delivered) == 2
                assert len(set(delivered)) == len(delivered)
                assert frame.control_truncated is (count > len(delivered))
                assert all(not os.get_inheritable(fd) for fd in delivered)
            for fd in delivered:
                with pytest.raises(OSError):
                    os.fstat(fd)
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@pytest.mark.parametrize("kind", [socket.SOCK_STREAM, socket.SOCK_DGRAM])
@_on_agent_start_worker
def test_agent_start_concrete_client_requires_connected_seqpacket(kind):
    left, right = socket.socketpair(socket.AF_UNIX, kind)
    with left, right:
        transport = client_seqpacket.SeqpacketAgentStartClientOperations(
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
        transport = client_seqpacket.SeqpacketAgentStartClientOperations(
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
        with left, right:
            baseline = len(os.listdir("/proc/self/fd"))
            transport = client_seqpacket.SeqpacketAgentStartClientOperations(
                left,
                deadline_ns=monotonic_ns() + 2_000_000_000,
            )
            right.sendmsg(
                [b"reply"],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [source]))],
            )

            check_deadline = client_seqpacket._remaining_agent_start_ns
            checks = 0

            def expired(deadline):
                nonlocal checks
                checks += 1
                if checks == 2:
                    raise TimeoutError("expired after recvmsg")
                return check_deadline(deadline)

            monkeypatch.setattr(client_seqpacket, "_remaining_agent_start_ns", expired)
            with pytest.raises(TimeoutError), transport.lease_frame(AGENT_CLAIM):
                pytest.fail("the expired lease was exposed")
            assert len(os.listdir("/proc/self/fd")) == baseline
    finally:
        os.close(source)


@_on_agent_start_worker
def test_agent_start_duplicate_and_partial_rights_cleanup_preserves_primary_error(
    monkeypatch,
):
    rights = array("i", [40, 40, 41]).tobytes() + b"x"
    events = []
    connection = SimpleNamespace(
        sendmsg=lambda buffers, _control, _flags: len(buffers[0]),
        recvmsg=lambda *_args: (
            b"payload",
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)],
            0,
            None,
        ),
    )
    interruption = KeyboardInterrupt()

    def close(fd):
        events.append(fd)
        if fd == 40:
            raise OSError("close reporting failure")

    monkeypatch.setattr(
        client_seqpacket,
        "_require_connected_agent_start_socket",
        lambda _connection: None,
    )
    monkeypatch.setattr(client_seqpacket, "_wait_agent_start_io", lambda *_args: None)
    monkeypatch.setattr(
        client_seqpacket,
        "os",
        SimpleNamespace(close=close, get_inheritable=lambda _fd: False),
    )
    transport = client_seqpacket.SeqpacketAgentStartClientOperations(
        connection,
        deadline_ns=monotonic_ns() + 2_000_000_000,
    )
    with pytest.raises(KeyboardInterrupt) as caught:
        with transport.lease_frame(AGENT_CLAIM) as frame:
            assert frame.control_truncated is True
            assert frame.cmsgs[0].fds == (40, 40, 41)
            raise interruption
    assert caught.value is interruption
    assert events == [40, 41]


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
    transport = client_seqpacket.SeqpacketAgentStartClientOperations(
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
