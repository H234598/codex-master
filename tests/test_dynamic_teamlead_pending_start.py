from array import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import copy
from dataclasses import replace
import dis
import fcntl
import os
import socket
import sys
from threading import Event

import pytest

from the_hive.dynamic_teamlead_pending_start import (
    PendingStart,
    PendingStartBinding,
    PendingStartError,
    Pid1PostStart,
    Pid1PreStart,
)
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ReleasePayloadDigestV2,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_client import (
    AgentStartCmsg,
    AgentStartExpectation,
    AgentStartFrame,
    receive_attested_agent_start,
)
from the_hive.fleet_home_broker_linux import (
    AgentStartPeerObservation,
    FdStat,
    PidfdIdentity,
)
from the_hive.fleet_home_broker_protocol import (
    MAX_CHPB_MESSAGE_BYTES,
    AgentStartClaim,
    AgentStartCodexSelection,
    AgentStartGeminiSelection,
    AgentStartExecutablePin,
    AgentStartHomePreparation,
    BindingExpectation,
    ChpbMessageKind,
    DirectoryIdentity,
    PrincipalBinding,
    decode_chpb_message,
    encode_chpb_message,
)


UNIT = r"the-hive-agent@c1\x2cc9.service"
PRIOR = "a" * 32
INVOCATION = "b" * 32
HOME = DirectoryIdentity(10, 20, 0o40700)
PRINCIPAL_ID = "tl-" + "a" * 32
CLAIM = AgentStartClaim("CHPB/2", ChpbMessageKind.AGENT_START_CLAIM, "e" * 32)


class Operations:
    def __init__(self):
        self.now = 20
        self.stat = FdStat(10, 20, 0o40700, 0, 0)
        self.closed = []
        self.close_succeeded = False
        self.before_stat = None
        self.close_fails = False

    def monotonic_ns(self):
        return self.now

    def fstat(self, fd):
        os.fstat(fd)
        if self.before_stat is not None:
            self.before_stat()
        return self.stat

    def close(self, fd):
        self.closed.append(fd)
        os.close(fd)
        self.close_succeeded = True
        if self.close_fails:
            raise OSError("close reporting failure")


class Sender:
    def __init__(self, send=None):
        self.calls = []
        self.send = send

    def send_agent_start(self, payload, home_fd, *, deadline_ns):
        os.fstat(home_fd)
        self.calls.append((payload, home_fd, deadline_ns))
        if self.send is not None:
            return self.send(payload, home_fd, deadline_ns)
        return len(payload)


@pytest.fixture
def case():
    release = ControlReleaseSpecV2(
        2,
        "0.10.5",
        tuple(
            ReleasePayloadDigestV2(role, "a" * 64)
            for role in (
                "python_runtime",
                "root_helpers",
                "selinux_policy",
                "systemd_units",
            )
        ),
        "CHPB/2",
        "org.the_hive.HomeBrokerControl2",
        "StartDynamicTeamlead",
        "the-hive-agent@.service",
        "/usr/libexec/the-hive-agent-launcher",
    )
    broker = BrokerIdentity(PRINCIPAL_ID, 5, "c1,c9", "slot", 6, "b" * 64, "c" * 64, 7)
    binding = PendingStartBinding(
        release,
        8,
        PRINCIPAL_ID,
        broker,
        HOME,
        "d" * 64,
        0,
        0,
        AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "c" * 64),
        AgentStartCodexSelection("gpt-6-sol", "low"),
    )
    return (
        binding,
        Pid1PreStart(UNIT, "inactive", PRIOR, 10),
        Pid1PostStart(
            UNIT, INVOCATION, 30, 40, 50, 31, 61184, 61185, PidfdIdentity(101, 200)
        ),
        AgentStartPeerObservation(
            101,
            61184,
            61185,
            200,
            30,
            40,
            UNIT,
            INVOCATION,
            50,
            "c1,c9",
            "system_u:system_r:the_hive_agent_t:s0:c1,c9",
        ),
    )


@pytest.fixture
def io(tmp_path):
    operations = Operations()
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield operations, fd
    finally:
        if not operations.closed:
            os.close(fd)


def prepare(case, io, *, binding=None, pre=None, deadline=100):
    operations, fd = io
    return PendingStart(
        case[0] if binding is None else binding,
        case[1] if pre is None else pre,
        fd,
        deadline_ns=deadline,
        operations=operations,
    )


def submit(record, io, *, unit=UNIT, sent_at=30):
    operations, _ = io
    operations.now = sent_at
    record._dispatch_start(unit, ready=lambda: True, handoff=lambda: True)
    operations.now = 32


def claim(
    record, case, *, binding=None, post=None, peer=None, request=CLAIM, sender=None
):
    return record.claim(
        request,
        case[0] if binding is None else binding,
        case[2] if post is None else post,
        case[3] if peer is None else peer,
        Sender() if sender is None else sender,
    )


def assert_closed_once(io):
    operations, fd = io
    assert operations.closed == [fd]
    # Other threads may reuse the descriptor number after close returns.
    assert operations.close_succeeded


@pytest.fixture
def prepared_state_directory(case, tmp_path):
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    home = parent / "the-hive-agent-c1,c9"
    home.mkdir(mode=0o700)
    parent_fd = os.open(parent, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    directory = os.stat(parent)
    original = os.stat(home)
    owner_parent = DirectoryIdentity(
        directory.st_dev, directory.st_ino, directory.st_mode
    )
    binding = replace(
        case[0],
        home=DirectoryIdentity(original.st_dev, original.st_ino, original.st_mode),
        backing_uid=65534,
        backing_gid=65534,
    )
    operations = Operations()

    def attest(fd):
        value = os.fstat(fd)
        # Unit-state identities come from the kernel. Ownership is synthetic.
        owner = 0 if fd == parent_fd else 65534
        return FdStat(value.st_dev, value.st_ino, value.st_mode, owner, owner)

    operations.fstat = attest
    try:
        yield parent_fd, owner_parent, home, binding, operations
    finally:
        os.close(parent_fd)


def test_state_directory_home_fd_is_owned_once_by_the_pending_start(
    case, prepared_state_directory
):
    parent_fd, owner_parent, home, binding, operations = prepared_state_directory

    def inspect():
        with PendingStart._from_prepared_state_directory(
            binding,
            case[1],
            parent_fd,
            owner_parent,
            deadline_ns=100,
            operations=operations,
        ) as record:
            home_fd = record._home_fd
            assert home_fd != parent_fd
            assert not os.get_inheritable(home_fd)
            assert fcntl.fcntl(home_fd, fcntl.F_GETFL) & os.O_PATH
            observed = os.fstat(home_fd)
            expected = home.stat()
            assert (observed.st_dev, observed.st_ino) == (
                expected.st_dev,
                expected.st_ino,
            )
        record.abort()
        return home_fd

    with ThreadPoolExecutor(max_workers=1) as worker:
        home_fd = worker.submit(inspect).result(timeout=2)
    assert_closed_once((operations, home_fd))
    assert os.fstat(parent_fd).st_ino == owner_parent.ino


@pytest.mark.parametrize(
    ("change", "reason", "opened"),
    [
        ("parent", "state_directory_parent_changed", False),
        ("owner", "state_directory_binding_invalid", False),
        ("symlink", "state_directory_open_failed", False),
        ("replaced", "home_changed", True),
        ("expired", "prepare_timing_invalid", True),
    ],
)
def test_state_directory_rejects_unqualified_preparation(
    case, prepared_state_directory, change, reason, opened
):
    parent_fd, owner_parent, home, binding, operations = prepared_state_directory
    deadline = 100
    if change == "parent":
        owner_parent = replace(owner_parent, ino=owner_parent.ino + 1)
    elif change == "owner":
        binding = replace(binding, backing_uid=0)
    elif change in {"symlink", "replaced"}:
        original = home.with_name("retained")
        home.rename(original)
        if change == "symlink":
            home.symlink_to(original, target_is_directory=True)
        else:
            home.mkdir(mode=0o700)
    else:
        deadline = operations.now

    def prepare_home():
        with PendingStart._from_prepared_state_directory(
            binding,
            case[1],
            parent_fd,
            owner_parent,
            deadline_ns=deadline,
            operations=operations,
        ):
            pytest.fail("accepted an unqualified StateDirectory")

    with ThreadPoolExecutor(max_workers=1) as worker:
        with pytest.raises(PendingStartError, match=reason):
            worker.submit(prepare_home).result(timeout=2)
    if opened:
        assert len(operations.closed) == 1
        assert_closed_once((operations, operations.closed[0]))
    else:
        assert not operations.closed
    assert os.fstat(parent_fd).st_ino == home.parent.stat().st_ino


def test_state_directory_owns_the_home_before_record_initialization(
    case, prepared_state_directory, monkeypatch
):
    parent_fd, owner_parent, home, binding, operations = prepared_state_directory
    acquired = []

    def interrupt(_record, _binding, _pre, home_fd, _deadline, _operations):
        assert os.fstat(home_fd).st_ino == home.stat().st_ino
        acquired.append(home_fd)
        raise KeyboardInterrupt

    monkeypatch.setattr(PendingStart, "_initialize", interrupt)

    def prepare_home():
        with PendingStart._from_prepared_state_directory(
            binding,
            case[1],
            parent_fd,
            owner_parent,
            deadline_ns=100,
            operations=operations,
        ):
            pytest.fail("yielded an interrupted preparation")

    with pytest.raises(PendingStartError, match="state_directory_worker_required"):
        prepare_home()
    with ThreadPoolExecutor(max_workers=1) as worker:
        with pytest.raises(KeyboardInterrupt):
            worker.submit(prepare_home).result(timeout=2)
    (home_fd,) = acquired
    assert_closed_once((operations, home_fd))
    assert os.fstat(parent_fd).st_ino == owner_parent.ino


def test_interrupted_claim_fd_observation_leaves_no_gap_in_record_ownership(case, io):
    record = prepare(case, io)
    submit(record, io)
    target = record.claim.__code__
    fd_stores = {
        instruction.offset
        for instruction in dis.get_instructions(target)
        if instruction.opname == "STORE_FAST" and instruction.argval == "fd"
    }
    assert fd_stores
    interruption = KeyboardInterrupt()

    def interrupt(frame, event, _arg):
        if frame.f_code is target:
            if event in {"call", "line"}:
                frame.f_trace_opcodes = True
            elif event == "opcode" and frame.f_lasti in fd_stores:
                raise interruption
        return interrupt

    previous_trace = sys.gettrace()
    calling_frame = sys._getframe()
    previous_opcode_tracing = calling_frame.f_trace_opcodes
    with pytest.raises(KeyboardInterrupt) as caught:
        calling_frame.f_trace_opcodes = True
        sys.settrace(interrupt)
        try:
            claim(record, case)
        finally:
            sys.settrace(previous_trace)
            calling_frame.f_trace_opcodes = previous_opcode_tracing

    assert caught.value is interruption
    assert_closed_once(io)


def test_record_closes_home_before_marking_claim_terminal(case, io):
    record = prepare(case, io)
    submit(record, io)
    sender = Sender()
    target = record._finish_attempt.__code__
    terminal_before_close = []

    def observe(frame, event, _arg):
        if (
            frame.f_code is target
            and event == "line"
            and record._state[0].name == "TERMINAL"
            and not io[0].closed
        ):
            terminal_before_close.append(frame.f_lineno)
        return observe

    previous_trace = sys.gettrace()
    sys.settrace(observe)
    try:
        claim(record, case, sender=sender)
    finally:
        sys.settrace(previous_trace)

    assert terminal_before_close == []
    assert len(sender.calls) == 1
    assert_closed_once(io)


@pytest.mark.parametrize("prior", [PRIOR, None])
def test_claim_sends_correlated_bound_envelope_while_record_owns_home_fd(
    prior, case, io
):
    record = prepare(case, io, pre=replace(case[1], prior_invocation_id=prior))
    assert record.unit_name == UNIT
    submit(record, io)
    sender = Sender()
    result = claim(record, case, sender=sender)
    operations, fd = io
    assert sender.calls == [(encode_chpb_message(result), fd, 100)]
    assert result.request_id == CLAIM.request_id
    assert result.kind is ChpbMessageKind.AGENT_START_ENVELOPE
    assert result.release == case[0].release
    assert result.release_payload_version == case[0].release.payload_version
    assert result.snapshot_generation == case[0].snapshot_generation
    assert result.executable == case[0].executable
    assert result.identity == case[0].identity
    assert result.home_preparation == AgentStartHomePreparation(HOME, "d" * 64)
    assert result.codex_selection == AgentStartCodexSelection("gpt-6-sol", "low")
    assert result.unit_name == UNIT
    assert result.principal == PrincipalBinding(
        PRINCIPAL_ID, 5, 50, 30, 40, INVOCATION, "c1,c9", 7
    )
    assert result.expected == BindingExpectation(PRINCIPAL_ID, 5, 50, 6, "b" * 64, 7)
    assert result.environment.values == tuple(
        (name, "/var/lib/private/the-hive-agent-c1,c9")
        for name in ("CODEX_HOME", "GEMINI_CLI_HOME", "HOME")
    )
    record.abort()
    record.disconnect()
    with pytest.raises(PendingStartError):
        claim(record, case)
    assert operations.closed == [fd]
    assert_closed_once(io)


def test_claim_without_submitted_start_consumes_record(case, io):
    record = prepare(case, io)
    with pytest.raises(PendingStartError):
        claim(record, case)
    assert_closed_once(io)
    with pytest.raises(PendingStartError):
        submit(record, io)
    assert_closed_once(io)


@pytest.mark.parametrize(
    "delta",
    [
        "release",
        "release_payload",
        "snapshot",
        "logical",
        "fence",
        "policy",
        "mcs",
        "preparation",
        "reasoning",
        "home",
        "backing_owner",
        "executable",
    ],
)
def test_claim_binding_drift_is_terminal(delta, case, io):
    binding = case[0]
    drift = {
        "release": replace(
            binding, release=replace(binding.release, payload_version="other")
        ),
        "release_payload": replace(
            binding,
            release=replace(
                binding.release,
                payloads=(
                    replace(binding.release.payloads[0], sha256="d" * 64),
                    *binding.release.payloads[1:],
                ),
            ),
        ),
        "snapshot": replace(binding, snapshot_generation=9),
        "logical": replace(
            binding,
            logical_principal_id="tl-" + "b" * 32,
            identity=replace(binding.identity, agent_id="tl-" + "b" * 32),
        ),
        "fence": replace(binding, identity=replace(binding.identity, fencing_epoch=8)),
        "policy": replace(
            binding, identity=replace(binding.identity, policy_generation=8)
        ),
        "mcs": replace(binding, identity=replace(binding.identity, mcs_pair="c2,c9")),
        "preparation": replace(binding, preparation_ref="e" * 64),
        "reasoning": replace(
            binding, codex_selection=AgentStartCodexSelection("gpt-6-sol", "medium")
        ),
        "home": replace(binding, home=replace(binding.home, ino=21)),
        "backing_owner": replace(binding, backing_uid=65534),
        "executable": replace(
            binding,
            executable=replace(
                binding.executable, path="/usr/libexec/the-hive/other-entry"
            ),
        ),
    }[delta]
    record = prepare(case, io)
    submit(record, io)
    with pytest.raises(PendingStartError):
        claim(record, case, binding=drift)
    with pytest.raises(PendingStartError):
        claim(record, case)
    assert_closed_once(io)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("unit_name", "wrong.service"),
        ("uid", 0),
        ("gid", True),
        ("start_time", 0),
        ("pid", 102),
        ("start_time", 201),
        ("invocation_id", PRIOR),
        ("cgroup_dev", 99),
        ("cgroup_ino", 99),
        ("service_generation", 51),
        ("mcs_pair", "c2,c9"),
        ("selinux_context", "system_u:system_r:the_hive_agent_t:s0:c2,c9"),
    ],
)
def test_peer_must_match_independent_pid1_observation(field, value, case, io):
    record = prepare(case, io)
    submit(record, io)
    if field in {"pid", "start_time"}:
        io[0].before_stat = lambda: pytest.fail("claim reached Home FD verification")
    with pytest.raises(PendingStartError):
        claim(record, case, peer=replace(case[3], **{field: value}))
    assert_closed_once(io)


@pytest.mark.parametrize(
    "main_process",
    [None, (101, 200), PidfdIdentity(True, 200), PidfdIdentity(101, 2**64)],
)
def test_post_start_requires_valid_typed_main_process(main_process, case, io):
    record = prepare(case, io)
    submit(record, io)
    post = replace(case[2], main_process=main_process)

    with pytest.raises(
        PendingStartError, match="pending_start_pid1_observation_invalid"
    ):
        claim(record, case, post=post)

    assert_closed_once(io)


@pytest.mark.parametrize(
    ("invocation", "started_at"),
    [(PRIOR, 31), ("0" * 32, 31), (INVOCATION, 29), (INVOCATION, 33)],
)
def test_post_start_invocation_has_to_be_fresh(invocation, started_at, case, io):
    record = prepare(case, io)
    submit(record, io)
    post = replace(case[2], invocation_id=invocation, started_at_ns=started_at)
    peer = replace(case[3], invocation_id=invocation)
    with pytest.raises(PendingStartError):
        claim(record, case, post=post, peer=peer)
    assert_closed_once(io)


@pytest.mark.parametrize("stage", ["prepare", "claim"])
@pytest.mark.parametrize("problem", ["inode", "owner", "error"])
def test_home_fd_must_keep_valid_identity(stage, problem, case, io):
    operations, _ = io
    record = prepare(case, io) if stage == "claim" else None
    if problem == "inode":
        operations.stat = replace(operations.stat, ino=21)
    elif problem == "owner":
        operations.stat = replace(operations.stat, uid=111)
    else:

        def fail_fstat():
            raise OSError("fstat")

        operations.before_stat = fail_fstat
    with pytest.raises(PendingStartError):
        if record is None:
            prepare(case, io)
        else:
            submit(record, io)
            claim(record, case)
    assert_closed_once(io)


@pytest.mark.parametrize(
    "pre_field,bad_value",
    [
        ("active_state", "active"),
        ("unit_name", "wrong.service"),
        ("observed_at_ns", 21),
    ],
)
def test_prepare_rejects_unqualified_pre_state_and_closes(
    pre_field, bad_value, case, io
):
    with pytest.raises(PendingStartError):
        prepare(case, io, pre=replace(case[1], **{pre_field: bad_value}))
    assert_closed_once(io)


@pytest.mark.parametrize("bad_binding", ["logical", "release", "numeric"])
def test_prepare_closes_fd_if_pinned_binding_is_malformed(bad_binding, case, io):
    binding = case[0]
    bad = {
        "logical": replace(binding, logical_principal_id="other"),
        "release": replace(binding, release=binding.release.payload_version),
        "numeric": replace(binding, snapshot_generation=True),
    }[bad_binding]
    with pytest.raises(PendingStartError):
        prepare(case, io, binding=bad)
    assert_closed_once(io)


@pytest.mark.parametrize(
    "event",
    [
        "abort",
        "disconnect",
        "expire",
        "duplicate_submit",
        "wrong_unit",
        "before_pre_state",
    ],
)
def test_pending_is_terminal_on_cancel_expiry_or_invalid_submission(event, case, io):
    record = prepare(case, io)
    if event == "expire":
        io[0].now = 100
        assert record.expire()
    elif event in {"abort", "disconnect"}:
        getattr(record, event)()
    else:
        if event == "duplicate_submit":
            submit(record, io)
        with pytest.raises(PendingStartError):
            submit(
                record,
                io,
                unit="wrong.service" if event == "wrong_unit" else UNIT,
                sent_at=9 if event == "before_pre_state" else 30,
            )
    with pytest.raises(PendingStartError):
        claim(record, case)
    assert_closed_once(io)


@pytest.mark.parametrize("stage", ["prepare", "submit", "claim"])
def test_deadline_is_enforced_at_each_transition(stage, case, io):
    if stage == "prepare":
        with pytest.raises(PendingStartError):
            prepare(case, io, deadline=20)
    else:
        record = prepare(case, io, deadline=32)
        with pytest.raises(PendingStartError):
            if stage == "submit":
                submit(record, io, sent_at=32)
            else:
                io[0].now = 30
                record._dispatch_start(UNIT, ready=lambda: True, handoff=lambda: True)
                io[0].now = 32
                claim(record, case)
    assert_closed_once(io)


def test_close_failure_consumes_record_without_retrying_fd_number(case, io):
    record = prepare(case, io)
    io[0].close_fails = True
    with pytest.raises(PendingStartError):
        record.abort()
    record.disconnect()
    with pytest.raises(PendingStartError):
        claim(record, case)
    assert_closed_once(io)


@pytest.mark.parametrize(
    "other",
    [
        "duplicate",
        "duplicate_submit",
        "abort",
        "disconnect",
        "expiry",
        "clock_passed",
        "transport",
    ],
)
def test_during_blocked_fstat_other_thread_progresses_without_losing_fd(
    other, case, io
):
    record = prepare(case, io)
    submit(record, io)
    operations, fd = io
    reading = Event()
    release = Event()

    def hold_fstat():
        reading.set()
        if not release.wait(5):
            pytest.fail("fstat never released by the test")

    def intervene():
        if other == "duplicate":
            with pytest.raises(PendingStartError):
                claim(record, case)
        elif other == "duplicate_submit":
            with pytest.raises(PendingStartError):
                submit(record, io)
        elif other == "abort":
            record.abort()
        elif other == "disconnect":
            record.disconnect()
        elif other == "transport":
            assert record._invalidate_transport() is None
        else:
            operations.now = 100
            if other == "expiry":
                assert record.expire()

    operations.before_stat = hold_fstat
    sender = Sender()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(claim, record, case, sender=sender)
        try:
            assert reading.wait(5)
            pool.submit(intervene).result(timeout=2)
            assert operations.closed == []
            os.fstat(fd)
        finally:
            release.set()
        with pytest.raises(PendingStartError):
            first.result(timeout=2)
    assert sender.calls == []
    assert_closed_once(io)


@pytest.mark.parametrize(
    "other",
    ["duplicate", "duplicate_submit", "abort", "disconnect", "expiry", "transport"],
)
def test_committed_send_keeps_home_fd_live_until_sender_returns(other, case, io):
    record = prepare(case, io)
    submit(record, io)
    operations, fd = io
    sending, resume = Event(), Event()

    def hold_send(payload, home_fd, deadline_ns):
        assert home_fd == fd
        assert deadline_ns == 100
        sending.set()
        if not resume.wait(5):
            pytest.fail("the test did not release its bounded send")
        os.fstat(home_fd)
        return len(payload)

    def intervene():
        if other == "duplicate":
            with pytest.raises(PendingStartError, match="pending_start_send_committed"):
                claim(record, case, sender=second_sender)
        elif other == "duplicate_submit":
            with pytest.raises(PendingStartError):
                submit(record, io)
        elif other == "expiry":
            operations.now = 100
            assert record.expire() is False
        elif other == "transport":
            assert record._invalidate_transport() is None
        else:
            assert getattr(record, other)() is None

    sender, second_sender = Sender(hold_send), Sender()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(claim, record, case, sender=sender)
        try:
            assert sending.wait(5)
            pool.submit(intervene).result(timeout=2)
            assert operations.closed == []
            os.fstat(fd)
        finally:
            resume.set()
        result = first.result(timeout=2)
    assert result.request_id == CLAIM.request_id
    assert len(sender.calls) == 1
    assert second_sender.calls == []
    assert_closed_once(io)


@pytest.mark.parametrize(
    "incoming_claim",
    [
        None,
        {"request_id": CLAIM.request_id},
        replace(CLAIM, request_id="E" * 32),
        replace(CLAIM, protocol="CHPB/1"),
        replace(CLAIM, kind=ChpbMessageKind.ATTEST_HOME),
    ],
)
def test_local_claim_validation_rejects_noncanonical_or_wrong_typed_request(
    incoming_claim, case, io
):
    record = prepare(case, io)
    submit(record, io)
    sender = Sender()

    with pytest.raises(PendingStartError, match="pending_start_claim_invalid"):
        claim(record, case, request=incoming_claim, sender=sender)

    assert sender.calls == []
    assert_closed_once(io)


@pytest.mark.parametrize("change", ["bootstrap", "fingerprint", "not_a_pin"])
def test_prepare_requires_a_valid_local_package_pin_matching_identity(change, case, io):
    binding = case[0]
    pin = {
        "bootstrap": replace(binding.executable, path=binding.release.launcher_path),
        "fingerprint": replace(binding.executable, fingerprint="f" * 64),
        "not_a_pin": (binding.executable.path, binding.executable.fingerprint),
    }[change]

    with pytest.raises(PendingStartError):
        prepare(case, io, binding=replace(binding, executable=pin))

    assert_closed_once(io)


@pytest.mark.parametrize("reported", [None, False, -1, 0, "bytes", "short", "overlong"])
def test_sender_requires_exact_full_packet_count_without_retry(reported, case, io):
    record = prepare(case, io)
    submit(record, io)

    def report(payload, _fd, _deadline):
        if reported == "short":
            return len(payload) - 1
        if reported == "overlong":
            return len(payload) + 1
        return reported

    sender = Sender(report)
    with pytest.raises(PendingStartError, match="pending_start_send_outcome_unknown"):
        claim(record, case, sender=sender)
    with pytest.raises(PendingStartError):
        claim(record, case, sender=sender)
    assert len(sender.calls) == 1
    assert_closed_once(io)


@pytest.mark.parametrize("failure", [OSError("send failed"), KeyboardInterrupt()])
def test_sender_failure_is_terminal_and_cleanup_preserves_primary_error(
    failure, case, io
):
    record = prepare(case, io)
    submit(record, io)
    io[0].close_fails = True

    def fail(_payload, _fd, _deadline):
        raise failure

    sender = Sender(fail)
    if isinstance(failure, Exception):
        with pytest.raises(
            PendingStartError, match="pending_start_send_outcome_unknown"
        ) as caught:
            claim(record, case, sender=sender)
        assert caught.value.__cause__ is failure
    else:
        with pytest.raises(KeyboardInterrupt) as caught:
            claim(record, case, sender=sender)
        assert caught.value is failure
    record.abort()
    with pytest.raises(PendingStartError):
        claim(record, case, sender=sender)
    assert len(sender.calls) == 1
    assert_closed_once(io)


def test_pre_send_failure_remains_primary_if_home_close_fails(case, io):
    record = prepare(case, io)
    submit(record, io)
    io[0].close_fails = True
    sender = Sender()
    with pytest.raises(PendingStartError, match="pending_start_peer_mismatch"):
        claim(record, case, peer=replace(case[3], uid=case[3].uid + 1), sender=sender)
    assert sender.calls == []
    assert_closed_once(io)


def test_synthetic_seqpacket_claim_sends_one_home_right_and_client_borrows_a_cloexec_copy(
    case,
    io,
):
    operations, fd = io
    os.fchmod(fd, 0o700)

    def actual_stat(home_fd):
        current = os.fstat(home_fd)
        return FdStat(
            current.st_dev,
            current.st_ino,
            current.st_mode,
            current.st_uid,
            current.st_gid,
        )

    operations.stat = status = actual_stat(fd)
    home = DirectoryIdentity(status.dev, status.ino, status.mode)
    binding = replace(
        case[0], home=home, backing_uid=status.uid, backing_gid=status.gid
    )
    record = prepare(case, io, binding=binding)
    submit(record, io)
    expected = AgentStartExpectation(
        binding.release,
        UNIT,
        "c1,c9",
        INVOCATION,
        30,
        40,
        binding.executable,
        home,
    )
    outgoing, incoming = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    cmsg_size = array("i").itemsize
    clients_closed = []

    with outgoing, incoming:

        def send_packet(payload, home_fd, deadline_ns):
            assert operations.now < deadline_ns
            return incoming.sendmsg(
                [payload],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [home_fd]))],
                socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL,
            )

        sender = Sender(send_packet)

        class ClientTransport:
            fstat = staticmethod(actual_stat)

            @contextmanager
            def lease_frame(self, request):
                encoded = encode_chpb_message(request)
                assert outgoing.send(
                    encoded, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
                ) == len(encoded)
                claim_bytes, ancillary, flags, _ = incoming.recvmsg(
                    MAX_CHPB_MESSAGE_BYTES + 1, 0, socket.MSG_DONTWAIT
                )
                assert not ancillary and not flags & (
                    socket.MSG_TRUNC | socket.MSG_CTRUNC
                )
                assert claim_bytes == encoded
                claim(
                    record,
                    case,
                    binding=binding,
                    request=decode_chpb_message(claim_bytes),
                    sender=sender,
                )
                assert_closed_once(io)

                received_fds = []
                try:
                    payload, control, flags, _ = outgoing.recvmsg(
                        MAX_CHPB_MESSAGE_BYTES + 1,
                        socket.CMSG_SPACE(cmsg_size),
                        socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
                    )
                    cmsgs = []
                    for level, kind, data in control:
                        numbers = array("i")
                        numbers.frombytes(data)
                        received_fds.extend(numbers)
                        cmsgs.append(AgentStartCmsg(level, kind, tuple(numbers)))
                    assert len(cmsgs) == 1 and len(received_fds) == 1
                    assert not os.get_inheritable(received_fds[0])
                    yield AgentStartFrame(
                        payload,
                        tuple(cmsgs),
                        bool(flags & socket.MSG_TRUNC),
                        bool(flags & socket.MSG_CTRUNC),
                    )
                finally:
                    for received_fd in received_fds:
                        clients_closed.append(received_fd)
                        os.close(received_fd)

        with receive_attested_agent_start(
            CLAIM, expected, ClientTransport()
        ) as response:
            received_fd = response.fd
            assert response.envelope.request_id == CLAIM.request_id
            assert response.envelope.home_preparation.directory == home
            assert actual_stat(received_fd) == status
            assert clients_closed == []
        assert clients_closed == [received_fd]
        with pytest.raises(OSError):
            os.fstat(received_fd)
        with pytest.raises(BlockingIOError):
            outgoing.recv(1, socket.MSG_DONTWAIT)

    assert len(sender.calls) == 1
    assert_closed_once(io)


def test_record_cannot_be_copied_into_a_second_fd_owner(case, io):
    record = prepare(case, io)
    with pytest.raises(TypeError):
        copy.copy(record)
    with pytest.raises(TypeError):
        copy.deepcopy(record)
    record.abort()
    assert_closed_once(io)


def test_claim_rejects_mismatched_independent_pid1_unit(case, io):
    record = prepare(case, io)
    submit(record, io)
    with pytest.raises(PendingStartError):
        claim(record, case, post=replace(case[2], unit_name="wrong.service"))
    assert_closed_once(io)


def test_record_rejects_submission_that_predates_home_validation(case, io):
    record = prepare(case, io)
    with pytest.raises(PendingStartError):
        submit(record, io, sent_at=19)
    assert_closed_once(io)


def test_expiry_check_before_deadline_keeps_record_available(case, io):
    record = prepare(case, io)
    assert not record.expire()
    submit(record, io)
    assert claim(record, case).home_preparation.directory == HOME
    assert_closed_once(io)


def test_prepare_can_expire_during_fstat(case, io):
    operations, _ = io

    def advance_clock():
        operations.now = 100

    operations.before_stat = advance_clock
    with pytest.raises(PendingStartError):
        prepare(case, io)
    assert_closed_once(io)


@pytest.mark.parametrize("runtime_id", [61201, 62101])
def test_same_preparation_accepts_independently_observed_dynamic_identity(
    runtime_id, case, io
):
    record = prepare(case, io)
    submit(record, io)
    post = replace(case[2], agent_uid=runtime_id, agent_gid=runtime_id)
    peer = replace(case[3], uid=runtime_id, gid=runtime_id)
    assert claim(record, case, post=post, peer=peer).home_preparation.directory == HOME
    assert_closed_once(io)


@pytest.mark.parametrize("field", ["agent_uid", "agent_gid"])
@pytest.mark.parametrize("bad_id", [0, -1, True, 2**32 - 1])
def test_independent_post_start_posix_id_has_strict_bounds(field, bad_id, case, io):
    record = prepare(case, io)
    submit(record, io)
    post = replace(case[2], **{field: bad_id})
    peer_field = "uid" if field == "agent_uid" else "gid"
    peer = replace(case[3], **{peer_field: int(bad_id)})
    with pytest.raises(PendingStartError):
        claim(record, case, post=post, peer=peer)
    assert_closed_once(io)


def test_peer_cannot_choose_its_own_dynamic_uid(case, io):
    record = prepare(case, io)
    submit(record, io)
    post = replace(case[2], agent_uid=61201, agent_gid=61201)
    peer = replace(case[3], uid=62101, gid=61201)
    with pytest.raises(PendingStartError):
        claim(record, case, post=post, peer=peer)
    assert_closed_once(io)


def test_nobody_owned_home_is_pinned_independently_of_the_runtime_ids(case, io):
    binding = replace(case[0], backing_uid=65534, backing_gid=65534)
    io[0].stat = replace(io[0].stat, uid=65534, gid=65534)
    record = prepare(case, io, binding=binding)
    submit(record, io)
    result = claim(record, case, binding=binding)
    assert result.home_preparation.directory == binding.home
    assert_closed_once(io)


@pytest.mark.parametrize("field", ["uid", "gid"])
def test_nobody_owned_home_rejects_even_root_owner_drift(field, case, io):
    binding = replace(case[0], backing_uid=65534, backing_gid=65534)
    io[0].stat = replace(io[0].stat, uid=65534, gid=65534)
    record = prepare(case, io, binding=binding)
    submit(record, io)
    io[0].stat = replace(io[0].stat, **{field: 0})
    with pytest.raises(PendingStartError):
        claim(record, case, binding=binding)
    assert_closed_once(io)


def test_pending_start_binds_canonical_worker_luna_selection(case, io):
    worker = "dw-" + "a" * 32
    selected = AgentStartCodexSelection("gpt-6-luna", "low")
    binding = replace(
        case[0],
        logical_principal_id=worker,
        identity=replace(case[0].identity, agent_id=worker),
        codex_selection=selected,
    )
    record = prepare(case, io, binding=binding)
    submit(record, io)
    result = claim(record, case, binding=binding)
    assert result.principal.agent_id == result.expected.agent_id == result.identity.agent_id == worker
    assert result.codex_selection == selected
    assert_closed_once(io)


@pytest.mark.parametrize("changed", [False, True])
def test_pending_start_binds_the_gemini_worker_credential(case, io, changed):
    worker = "dw-" + "7" * 32
    selected = AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3-flash", "low",
    )
    binding = replace(
        case[0], logical_principal_id=worker, codex_selection=None,
        identity=replace(case[0].identity, agent_id=worker), gemini_selection=selected,
    )
    record = prepare(case, io, binding=binding)
    submit(record, io)
    if changed:
        sender = Sender()
        current = replace(
            binding, gemini_selection=replace(selected, credential_binding_id="hmac-sha256:" + "b" * 64)
        )
        with pytest.raises(PendingStartError):
            claim(record, case, binding=current, sender=sender)
        assert sender.calls == []
    else:
        result = claim(record, case, binding=binding)
        assert result.gemini_selection == selected
        assert result.codex_selection is None
    assert_closed_once(io)


@pytest.mark.parametrize("legacy_id", ["tl-a", "g01", "dw-a", "tl-" + "0" * 31 + "g"])
def test_prepare_rejects_legacy_or_noncanonical_logical_id(legacy_id, case, io):
    binding = replace(
        case[0],
        logical_principal_id=legacy_id,
        identity=replace(case[0].identity, agent_id=legacy_id),
    )
    with pytest.raises(PendingStartError):
        prepare(case, io, binding=binding)
    assert_closed_once(io)


def test_wait_for_submission_times_out_without_consuming_prepared_record(case, io):
    record = prepare(case, io)
    with pytest.raises(PendingStartError, match="submission_timeout"):
        record.wait_for_submission(deadline_ns=20)
    assert not io[0].closed
    io[0].now = 30
    record._dispatch_start(UNIT, ready=lambda: True, handoff=lambda: True)
    io[0].now = 32
    assert record.wait_for_submission(deadline_ns=40) == 30
    assert claim(record, case).request_id == CLAIM.request_id
    assert_closed_once(io)


@pytest.mark.parametrize(
    "outcome", ["unconfirmed", "exception", "interrupt", "expired"]
)
def test_failed_dispatch_is_terminal_without_publishing_or_retrying(outcome, case, io):
    record = prepare(case, io)
    io[0].now = 30
    calls = []

    def handoff():
        calls.append("handoff")
        if outcome == "exception":
            raise OSError("unknown transport outcome")
        if outcome == "interrupt":
            raise KeyboardInterrupt
        if outcome == "expired":
            io[0].now = 100
            return True
        return False

    error = {"exception": OSError, "interrupt": KeyboardInterrupt}.get(
        outcome, PendingStartError
    )
    with pytest.raises(error):
        record._dispatch_start(UNIT, ready=lambda: True, handoff=handoff)
    with pytest.raises(PendingStartError):
        record.wait_for_submission(deadline_ns=100)
    with pytest.raises(PendingStartError):
        record._dispatch_start(UNIT, ready=lambda: True, handoff=handoff)
    assert calls == ["handoff"]
    assert_closed_once(io)


@pytest.mark.parametrize("submitted", [False, True])
def test_transport_invalidation_revokes_before_the_record_owner_closes(
    case, io, submitted
):
    record = prepare(case, io)
    if submitted:
        submit(record, io)
    cleanup_owner = record._invalidate_transport()
    assert cleanup_owner is not None
    assert record._invalidate_transport() is None
    assert io[0].closed == []
    os.fstat(io[1])
    with pytest.raises(PendingStartError, match="submission_unavailable"):
        record.wait_for_submission(deadline_ns=50)
    with pytest.raises(PendingStartError, match="claim_phase"):
        claim(record, case)
    assert io[0].closed == []
    record.abort()
    assert io[0].closed == []
    record._finish_attempt(cleanup_owner)
    record.abort()
    assert_closed_once(io)
