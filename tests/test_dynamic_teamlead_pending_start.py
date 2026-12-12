from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import replace
import os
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
from the_hive.fleet_home_broker_linux import (
    AgentStartPeerObservation,
    FdStat,
    PidfdIdentity,
)
from the_hive.fleet_home_broker_protocol import DirectoryIdentity, PrincipalBinding


UNIT = r"the-hive-agent@c1\x2cc9.service"
PRIOR = "a" * 32
INVOCATION = "b" * 32
HOME = DirectoryIdentity(10, 20, 0o40700)
PRINCIPAL_ID = "tl-" + "a" * 32


class Operations:
    def __init__(self):
        self.now = 20
        self.stat = FdStat(10, 20, 0o40700, 0, 0)
        self.closed = []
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
        if self.close_fails:
            raise OSError("close reporting failure")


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
        release, 8, PRINCIPAL_ID, broker, HOME, "d" * 64, 0, 0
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
    operations.now = 32
    record.mark_submitted(unit, submitted_at_ns=sent_at)


def claim(record, case, *, binding=None, post=None, peer=None):
    return record.claim(
        case[0] if binding is None else binding,
        case[2] if post is None else post,
        case[3] if peer is None else peer,
    )


def assert_closed_once(io):
    operations, fd = io
    assert operations.closed == [fd]
    with pytest.raises(OSError):
        os.fstat(fd)


@pytest.mark.parametrize("prior", [PRIOR, None])
def test_claim_moves_live_fd_to_sender_during_start(prior, case, io):
    record = prepare(case, io, pre=replace(case[1], prior_invocation_id=prior))
    assert record.unit_name == UNIT
    submit(record, io)
    result = claim(record, case)
    operations, fd = io
    assert result.home_fd == fd
    assert result.binding == case[0]
    assert result.unit_name == UNIT
    assert result.principal == PrincipalBinding(
        PRINCIPAL_ID, 5, 50, 30, 40, INVOCATION, "c1,c9", 7
    )
    record.abort()
    record.disconnect()
    with pytest.raises(PendingStartError):
        claim(record, case)
    assert operations.closed == []
    os.fstat(result.home_fd)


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
        "home",
        "backing_owner",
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
        "home": replace(binding, home=replace(binding.home, ino=21)),
        "backing_owner": replace(binding, backing_uid=65534),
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

    with pytest.raises(PendingStartError, match="pending_start_pid1_observation_invalid"):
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
                submit(record, io)
            else:
                io[0].now = 30
                record.mark_submitted(UNIT, submitted_at_ns=30)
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
    ["duplicate", "duplicate_submit", "abort", "disconnect", "expiry", "clock_passed"],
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
        else:
            operations.now = 100
            if other == "expiry":
                assert record.expire()

    operations.before_stat = hold_fstat
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(claim, record, case)
        try:
            assert reading.wait(5)
            pool.submit(intervene).result(timeout=2)
            assert operations.closed == []
            os.fstat(fd)
        finally:
            release.set()
        with pytest.raises(PendingStartError):
            first.result(timeout=2)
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
    assert claim(record, case).home_fd == io[1]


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
    assert claim(record, case, post=post, peer=peer).home_fd == io[1]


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
    assert result.home_fd == io[1]
    assert result.binding == binding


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


@pytest.mark.parametrize("legacy_id", ["tl-a", "g01", "tl-" + "0" * 31 + "g"])
def test_prepare_rejects_legacy_or_noncanonical_logical_id(legacy_id, case, io):
    binding = replace(
        case[0],
        logical_principal_id=legacy_id,
        identity=replace(case[0].identity, agent_id=legacy_id),
    )
    with pytest.raises(PendingStartError):
        prepare(case, io, binding=binding)
    assert_closed_once(io)
