import ast
from contextlib import contextmanager
from dataclasses import fields, replace
import dis
import importlib
import inspect
import json
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
from typing import get_type_hints

import pytest

from the_hive.fleet_home_broker_linux import FdStat
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    AgentStartCodexSelection,
    AgentStartEnvironmentProjection,
    AgentStartEnvelope,
    AgentStartExecutablePin,
    AgentStartGeminiSelection,
    AgentStartHomePreparation,
    AttestHomeRequest,
    B2aRecoveryPhase,
    BindingExpectation,
    BrokerCheckpoint,
    BrokerObjectState,
    BrokerObservation,
    BrokerRegistryState,
    BrokerReply,
    BrokerResultCode,
    BrokerRequest,
    CANONICAL_AGENT_HOME,
    CHPB_PROTOCOL,
    ChpbMessageKind,
    ChpbTransactionOperation,
    DeprovisionHomeRequest,
    DirectoryIdentity,
    GetTerminalResultRequest,
    HomeAttestation,
    PolicyBinding,
    PrincipalBinding,
    ProvisionHomeRequest,
    QueryTransactionRequest,
    ReplaceHomeRequest,
    TransactionBinding,
    TransactionStatus,
    encode_chpb_message,
)
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ReleasePayloadDigestV2,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity


client = importlib.import_module("the_hive.fleet_home_broker_client")

REQUEST_ID = "a" * 32
TRANSACTION_ID = "b" * 32
OTHER_ID = "c" * 32
PRINCIPAL = PrincipalBinding("agent_one", 7, 9, 17, 29, "d" * 32, "c1,c2", 11)
EXPECTED = BindingExpectation("agent_one", 7, 9, 13, "e" * 64, 11)
POLICY = PolicyBinding(13, "e" * 64)
BINDING = TransactionBinding(
    ChpbTransactionOperation.PROVISION,
    TRANSACTION_ID,
    "f" * 32,
    PRINCIPAL,
    POLICY,
)
OBSERVATION = BrokerObservation(
    object_state=BrokerObjectState.FINAL_COMPLETE,
    registry_state=BrokerRegistryState.CURRENT,
    population_index=0,
)
TRANSACTION = TransactionStatus(
    BINDING,
    B2aRecoveryPhase.COMMITTED,
    BrokerCheckpoint.COMMITTED,
    OBSERVATION,
    1,
    BrokerResultCode.COMMITTED,
)
DIRECTORY = DirectoryIdentity(17, 31, 0o40700)
ATTESTATION = HomeAttestation(
    BINDING, CANONICAL_AGENT_HOME, DIRECTORY, "1" * 64, "c1,c2"
)
REPLY = BrokerReply(
    CHPB_PROTOCOL,
    ChpbMessageKind.REPLY,
    REQUEST_ID,
    BrokerResultCode.OK,
    TRANSACTION,
    ATTESTATION,
)
REQUEST = AttestHomeRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.ATTEST_HOME,
    REQUEST_ID,
    TRANSACTION_ID,
    EXPECTED,
)
EXPECTED_STAT = FdStat(DIRECTORY.dev, DIRECTORY.ino, DIRECTORY.mode, 0, 0)

REPLACE_BINDING = replace(BINDING, operation=ChpbTransactionOperation.REPLACE)
DEPROVISION_BINDING = replace(BINDING, operation=ChpbTransactionOperation.DEPROVISION)
REPLACE_TRANSACTION = replace(TRANSACTION, binding=REPLACE_BINDING)
DEPROVISION_TRANSACTION = replace(
    TRANSACTION,
    binding=DEPROVISION_BINDING,
    b2a_phase=B2aRecoveryPhase.DEPROVISIONED,
    checkpoint=BrokerCheckpoint.DEPROVISIONED,
)
QUERY_REQUEST = QueryTransactionRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.QUERY_TRANSACTION,
    REQUEST_ID,
    TRANSACTION_ID,
    EXPECTED,
)
TERMINAL_REQUEST = GetTerminalResultRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.GET_TERMINAL_RESULT,
    REQUEST_ID,
    TRANSACTION_ID,
    EXPECTED,
)
PROVISION_REQUEST = ProvisionHomeRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.PROVISION_HOME,
    REQUEST_ID,
    TRANSACTION_ID,
    EXPECTED,
    BINDING,
)
REPLACE_REQUEST = ReplaceHomeRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.REPLACE_HOME,
    REQUEST_ID,
    TRANSACTION_ID,
    EXPECTED,
    REPLACE_BINDING,
)
DEPROVISION_REQUEST = DeprovisionHomeRequest(
    CHPB_PROTOCOL,
    ChpbMessageKind.DEPROVISION_HOME,
    REQUEST_ID,
    TRANSACTION_ID,
    EXPECTED,
    DEPROVISION_BINDING,
)


class FakeOperations:
    def __init__(
        self,
        frame,
        *,
        stat=EXPECTED_STAT,
        receive_error=None,
        fstat_error=None,
        close_error=None,
    ):
        self.frame = frame
        self.stat = stat
        self.receive_error = receive_error
        self.fstat_error = fstat_error
        self.close_error = close_error
        self.received = []
        self.fstat_calls = []
        self.closed = []

    def receive_frame(self, request):
        self.received.append(request)
        if self.receive_error is not None:
            raise self.receive_error
        return self.frame

    def fstat(self, fd):
        self.fstat_calls.append(fd)
        if self.fstat_error is not None:
            raise self.fstat_error
        return self.stat

    def close(self, fd):
        self.closed.append(fd)
        if self.close_error is not None:
            raise self.close_error


class FakeAgentStartOperations:
    def __init__(
        self,
        frame,
        *,
        stat=EXPECTED_STAT,
        fstat_error=None,
        close_error=None,
        enter_error=None,
        owned_fds=None,
    ):
        self.frame = frame
        self.stat = stat
        self.fstat_error = fstat_error
        self.close_error = close_error
        self.enter_error = enter_error
        self.owned_fds = (
            tuple(
                dict.fromkeys(
                    fd
                    for cmsg in frame.cmsgs
                    for fd in cmsg.fds
                    if type(fd) is int and 0 <= fd <= 2**31 - 1
                )
            )
            if owned_fds is None
            else owned_fds
        )
        self.received = []
        self.fstat_calls = []
        self.closed = []
        self.leased = False

    @contextmanager
    def lease_frame(self, claim):
        assert not self.received
        self.received.append(claim)
        self.leased = True
        failure = None
        try:
            if self.enter_error is not None:
                raise self.enter_error
            yield self.frame
        except BaseException as exc:
            failure = exc
            raise
        finally:
            first_close_error = None
            for fd in self.owned_fds:
                self.closed.append(fd)
                if self.close_error is not None:
                    if failure is not None:
                        BaseException.add_note(failure, "transport close failed")
                    elif first_close_error is None:
                        first_close_error = self.close_error
            self.leased = False
            if first_close_error is not None:
                raise first_close_error

    def fstat(self, fd):
        assert self.leased and fd in self.owned_fds
        self.fstat_calls.append(fd)
        if self.fstat_error is not None:
            raise self.fstat_error
        return self.stat

def frame(reply=REPLY, fds=(0,)):
    return client.ScmFrame(encode_chpb_message(reply), tuple(fds))


def run(frame_, *, request=REQUEST, expected_principal=PRINCIPAL, stat=EXPECTED_STAT):
    operations = FakeOperations(frame_, stat=stat)
    result = client.receive_attested_home(request, expected_principal, operations)
    return result, operations


def assert_rejected(frame_, *, request=REQUEST, expected_principal=PRINCIPAL):
    operations = FakeOperations(frame_)
    with pytest.raises(client.BrokerClientError):
        client.receive_attested_home(request, expected_principal, operations)
    return operations


def payload_document(reply=REPLY):
    return json.loads(encode_chpb_message(reply))


def payload_from_document(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()


def reply_for(*, binding=BINDING, attestation=ATTESTATION, result=BrokerResultCode.OK):
    transaction = replace(TRANSACTION, binding=binding)
    if attestation is ATTESTATION:
        attestation = replace(ATTESTATION, binding=binding)
    return BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        REQUEST_ID,
        result,
        transaction,
        attestation,
    )


def transaction_reply(request, transaction=TRANSACTION, result=None):
    return BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        request.request_id,
        transaction.terminal_result if result is None else result,
        transaction,
        None,
    )


def agent_start_claim():
    return AgentStartClaim(CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, REQUEST_ID)


def agent_start_release():
    return ControlReleaseSpecV2(
        2,
        "0.10.5",
        (
            ReleasePayloadDigestV2("python_runtime", "a" * 64),
            ReleasePayloadDigestV2("root_helpers", "b" * 64),
            ReleasePayloadDigestV2("selinux_policy", "c" * 64),
            ReleasePayloadDigestV2("systemd_units", "d" * 64),
        ),
        CHPB_PROTOCOL,
        "org.the_hive.HomeBrokerControl2",
        "StartDynamicTeamlead",
        "the-hive-agent@.service",
        "/usr/libexec/the-hive-agent-launcher",
    )


def agent_start_envelope():
    identity = BrokerIdentity(
        PRINCIPAL.agent_id,
        PRINCIPAL.manifest_generation,
        PRINCIPAL.mcs_pair,
        "slot-1",
        EXPECTED.policy_generation,
        EXPECTED.projection_digest,
        "f" * 64,
        PRINCIPAL.fencing_epoch,
    )
    return AgentStartEnvelope(
        CHPB_PROTOCOL,
        ChpbMessageKind.AGENT_START_ENVELOPE,
        REQUEST_ID,
        agent_start_release(),
        "0.10.5",
        13,
        PRINCIPAL,
        EXPECTED,
        "the-hive-agent@c1\\x2cc2.service",
        identity,
        AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "f" * 64),
        AgentStartEnvironmentProjection(
            (
                ("CODEX_HOME", "/var/lib/private/the-hive-agent-c1,c2"),
                ("GEMINI_CLI_HOME", "/var/lib/private/the-hive-agent-c1,c2"),
                ("HOME", "/var/lib/private/the-hive-agent-c1,c2"),
            )
        ),
        AgentStartHomePreparation(DIRECTORY, "a" * 64),
        AgentStartCodexSelection("gpt-6-sol", "low"),
    )


def agent_start_expectation():
    return client.AgentStartExpectation(
        agent_start_release(),
        r"the-hive-agent@c1\x2cc2.service",
        "c1,c2",
        "d" * 32,
        17,
        29,
        AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "f" * 64),
        DIRECTORY,
    )


def agent_start_cmsg(
    fds=(61,), *, level=socket.SOL_SOCKET, cmsg_type=socket.SCM_RIGHTS
):
    return client.AgentStartCmsg(level, cmsg_type, fds)


def agent_start_frame(
    envelope=None,
    cmsgs=None,
    *,
    message_truncated=False,
    control_truncated=False,
):
    if cmsgs is None:
        cmsgs = (agent_start_cmsg(),)
    return client.AgentStartFrame(
        encode_chpb_message(envelope or agent_start_envelope()),
        cmsgs,
        message_truncated,
        control_truncated,
    )


def transaction_frame(reply, fds=()):
    return client.ScmFrame(encode_chpb_message(reply), fds)


def run_transaction(frame_, *, request=QUERY_REQUEST, expected_principal=PRINCIPAL):
    operations = FakeOperations(frame_)
    result = client.receive_transaction_reply(request, expected_principal, operations)
    return result, operations


def assert_transaction_rejected(
    frame_, *, request=QUERY_REQUEST, expected_principal=PRINCIPAL, operations=None
):
    operations = FakeOperations(frame_) if operations is None else operations
    with pytest.raises(client.BrokerClientError):
        client.receive_transaction_reply(request, expected_principal, operations)
    return operations


def test_public_api_types_are_frozen_and_slotted():
    for type_ in (client.ScmFrame, client.AttestedHome):
        assert getattr(type_, "__dataclass_params__").frozen
        assert getattr(type_, "__slots__")
    assert tuple(field.name for field in fields(client.ScmFrame)) == ("payload", "fds")
    assert tuple(field.name for field in fields(client.AttestedHome)) == (
        "fd",
        "reply",
        "attestation",
    )


def test_agent_start_cmsg_and_frame_api_is_exact_and_has_no_defaults():
    cmsg = client.AgentStartCmsg(socket.SOL_SOCKET, socket.SCM_RIGHTS, (61,))
    frame_ = client.AgentStartFrame(b"payload", (cmsg,), False, False)

    for type_, instance in (
        (client.AgentStartCmsg, cmsg),
        (client.AgentStartFrame, frame_),
    ):
        assert getattr(type_, "__dataclass_params__").frozen
        assert getattr(type_, "__slots__")
        assert not hasattr(instance, "__dict__")
        assert all(
            parameter.default is inspect.Parameter.empty
            for parameter in inspect.signature(type_).parameters.values()
        )

    assert tuple(field.name for field in fields(client.AgentStartCmsg)) == (
        "level",
        "cmsg_type",
        "fds",
    )
    assert tuple(field.name for field in fields(client.AgentStartFrame)) == (
        "payload",
        "cmsgs",
        "message_truncated",
        "control_truncated",
    )


def test_public_error_and_operations_protocol_are_minimal():
    assert issubclass(client.BrokerClientError, ValueError)
    assert {"receive_frame", "fstat", "close"} <= set(
        client.BrokerClientOperations.__dict__
    )
    assert get_type_hints(client.BrokerClientOperations.receive_frame)["request"] == (
        BrokerRequest
    )


@pytest.mark.parametrize(
    ("request_", "transaction"),
    (
        (QUERY_REQUEST, TRANSACTION),
        (TERMINAL_REQUEST, TRANSACTION),
        (PROVISION_REQUEST, TRANSACTION),
        (REPLACE_REQUEST, REPLACE_TRANSACTION),
        (DEPROVISION_REQUEST, DEPROVISION_TRANSACTION),
    ),
)
def test_receive_transaction_reply_accepts_all_transaction_request_types(
    request_, transaction
):
    reply = transaction_reply(request_, transaction)

    result, operations = run_transaction(transaction_frame(reply), request=request_)

    assert result == reply
    assert operations.received == [request_]
    assert operations.fstat_calls == []
    assert operations.closed == []


def test_receive_transaction_reply_rejects_attestation_request_before_receive():
    operations = FakeOperations(transaction_frame(transaction_reply(QUERY_REQUEST)))

    with pytest.raises(client.BrokerClientError):
        client.receive_transaction_reply(REQUEST, PRINCIPAL, operations)

    assert operations.received == []
    assert operations.closed == []


@pytest.mark.parametrize(
    ("request_", "expected_principal"),
    (
        (replace(QUERY_REQUEST, kind=ChpbMessageKind.REPLY), PRINCIPAL),
        (QUERY_REQUEST, replace(PRINCIPAL, cgroup_ino=0)),
    ),
)
def test_transaction_request_and_principal_are_validated_before_receive(
    request_, expected_principal
):
    operations = FakeOperations(transaction_frame(transaction_reply(QUERY_REQUEST)))

    with pytest.raises(client.BrokerClientError):
        client.receive_transaction_reply(request_, expected_principal, operations)

    assert operations.received == []
    assert operations.closed == []


@pytest.mark.parametrize(
    ("received_frame", "closed"),
    (
        (
            SimpleNamespace(
                payload=encode_chpb_message(transaction_reply(QUERY_REQUEST)),
                fds=(0, 2),
            ),
            [0, 2],
        ),
        (client.ScmFrame("not-bytes", ()), []),
        (
            client.ScmFrame(encode_chpb_message(transaction_reply(QUERY_REQUEST)), []),
            [],
        ),
        (
            client.ScmFrame(
                encode_chpb_message(transaction_reply(QUERY_REQUEST)), (0,)
            ),
            [0],
        ),
    ),
)
def test_transaction_frame_requires_exact_bytes_payload_and_empty_tuple_fds(
    received_frame, closed
):
    operations = assert_transaction_rejected(received_frame)

    assert operations.closed == closed
    assert operations.fstat_calls == []


def test_transaction_frame_cleanup_deduplicates_real_nonnegative_fds_and_masks_close_errors():
    received_frame = client.ScmFrame(
        encode_chpb_message(transaction_reply(QUERY_REQUEST)),
        (0, 0, -1, True, "fd", 3),
    )
    operations = FakeOperations(
        received_frame, close_error=RuntimeError("close failed")
    )

    with pytest.raises(client.BrokerClientError):
        client.receive_transaction_reply(QUERY_REQUEST, PRINCIPAL, operations)

    assert operations.closed == [0, 3]
    assert operations.fstat_calls == []


def test_transaction_receive_failure_does_not_close_unreceived_fds():
    operations = FakeOperations(
        transaction_frame(transaction_reply(QUERY_REQUEST)),
        receive_error=OSError("not received"),
    )

    with pytest.raises(client.BrokerClientError):
        client.receive_transaction_reply(QUERY_REQUEST, PRINCIPAL, operations)

    assert operations.received == [QUERY_REQUEST]
    assert operations.closed == []
    assert operations.fstat_calls == []


def test_transaction_payload_must_decode_to_exact_canonical_broker_reply():
    raw_request = encode_chpb_message(QUERY_REQUEST)
    operations = assert_transaction_rejected(client.ScmFrame(raw_request, ()))

    assert operations.closed == []


def test_transaction_reply_request_id_must_match():
    reply = replace(transaction_reply(QUERY_REQUEST), request_id=OTHER_ID)
    operations = assert_transaction_rejected(transaction_frame(reply))

    assert operations.closed == []


def test_transaction_reply_rejects_ok_and_attestation():
    operations = assert_transaction_rejected(
        client.ScmFrame(encode_chpb_message(REPLY), ())
    )

    assert operations.closed == []


def test_transaction_reply_rejects_attestation_even_on_error(monkeypatch):
    invalid_reply = BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        REQUEST_ID,
        BrokerResultCode.INVALID_MESSAGE,
        None,
        ATTESTATION,
    )
    monkeypatch.setattr(client, "decode_chpb_message", lambda _payload: invalid_reply)
    operations = assert_transaction_rejected(client.ScmFrame(b"ignored", ()))

    assert operations.closed == []


@pytest.mark.parametrize(
    "request_", (QUERY_REQUEST, TERMINAL_REQUEST, PROVISION_REQUEST)
)
def test_canonical_error_without_transaction_is_passed_through(request_):
    reply = BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        request_.request_id,
        BrokerResultCode.INVALID_MESSAGE,
        None,
        None,
    )

    result, operations = run_transaction(transaction_frame(reply), request=request_)

    assert result == reply
    assert operations.closed == []
    assert operations.fstat_calls == []


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("transaction_id", OTHER_ID),
        ("agent_id", "other_agent"),
        ("manifest_generation", 8),
        ("unit_generation", 10),
        ("cgroup_dev", 18),
        ("cgroup_ino", 30),
        ("invocation_id", "2" * 32),
        ("mcs_pair", "c2,c3"),
        ("fencing_epoch", 12),
        ("policy_generation", 14),
        ("projection_digest", "2" * 64),
    ),
)
def test_transaction_reply_binds_transaction_id_full_principal_and_policy(field, value):
    binding = BINDING
    if field == "transaction_id":
        binding = replace(binding, transaction_id=value)
    elif field in {
        "agent_id",
        "manifest_generation",
        "unit_generation",
        "cgroup_dev",
        "cgroup_ino",
        "invocation_id",
        "mcs_pair",
        "fencing_epoch",
    }:
        binding = replace(binding, principal=replace(PRINCIPAL, **{field: value}))
    else:
        binding = replace(binding, policy=replace(POLICY, **{field: value}))
    reply = transaction_reply(QUERY_REQUEST, replace(TRANSACTION, binding=binding))

    operations = assert_transaction_rejected(transaction_frame(reply))

    assert operations.closed == []


def test_query_reply_does_not_require_unknown_mutation_operation_or_store_uuid():
    binding = replace(
        BINDING,
        operation=ChpbTransactionOperation.REPLACE,
        store_uuid=OTHER_ID,
    )
    reply = transaction_reply(QUERY_REQUEST, replace(TRANSACTION, binding=binding))

    result, operations = run_transaction(transaction_frame(reply))

    assert result == reply
    assert operations.closed == []


@pytest.mark.parametrize(
    ("request_", "transaction", "binding"),
    (
        (
            PROVISION_REQUEST,
            TRANSACTION,
            replace(BINDING, operation=ChpbTransactionOperation.REPLACE),
        ),
        (
            REPLACE_REQUEST,
            REPLACE_TRANSACTION,
            replace(REPLACE_BINDING, operation=ChpbTransactionOperation.PROVISION),
        ),
        (
            DEPROVISION_REQUEST,
            DEPROVISION_TRANSACTION,
            replace(DEPROVISION_BINDING, store_uuid=OTHER_ID),
        ),
    ),
)
def test_mutation_reply_requires_full_request_binding(request_, transaction, binding):
    reply = transaction_reply(request_, replace(transaction, binding=binding))

    operations = assert_transaction_rejected(transaction_frame(reply), request=request_)

    assert operations.closed == []


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("agent_id", "other_agent"),
        ("manifest_generation", 8),
        ("unit_generation", 10),
        ("fencing_epoch", 12),
    ),
)
def test_pre_receive_expectation_drift_rejects_without_receive(field, value):
    request = replace(REQUEST, expected=replace(EXPECTED, **{field: value}))
    operations = FakeOperations(frame())

    with pytest.raises(client.BrokerClientError):
        client.receive_attested_home(request, PRINCIPAL, operations)

    assert operations.received == []
    assert operations.fstat_calls == []
    assert operations.closed == []


def test_pre_receive_validates_request_kind_and_principal_before_receive():
    wrong_kind = replace(REQUEST, kind=ChpbMessageKind.REPLY)
    invalid_principal = replace(PRINCIPAL, cgroup_ino=0)

    for request, expected_principal in (
        (wrong_kind, PRINCIPAL),
        (REQUEST, invalid_principal),
    ):
        operations = FakeOperations(frame())
        with pytest.raises(client.BrokerClientError):
            client.receive_attested_home(request, expected_principal, operations)
        assert operations.received == []


def test_receive_uses_exactly_one_frame_and_one_fstat():
    result, operations = run(frame(fds=(0,)))

    assert operations.received == [REQUEST]
    assert operations.fstat_calls == [0]
    assert result == client.AttestedHome(0, REPLY, ATTESTATION)
    assert operations.closed == []


@pytest.mark.parametrize("fds", ((), (10, 11)))
def test_zero_or_multiple_received_fds_close_all_and_fail(fds):
    operations = assert_rejected(frame(fds=fds))

    assert operations.closed == list(fds)
    assert operations.fstat_calls == []


def test_attested_error_closes_each_unique_real_nonnegative_fd_once():
    operations = assert_rejected(frame(fds=(0, 0, -1, True, 2)))

    assert operations.closed == [0, 2]


def test_receive_failure_does_not_close_unreceived_fds():
    operations = FakeOperations(frame(), receive_error=OSError("not received"))

    with pytest.raises(client.BrokerClientError):
        client.receive_attested_home(REQUEST, PRINCIPAL, operations)

    assert operations.received == [REQUEST]
    assert operations.closed == []


def test_noncanonical_payload_is_rejected_and_fd_is_closed():
    raw = encode_chpb_message(REPLY)
    operations = assert_rejected(client.ScmFrame(raw[:-1] + b" \n", (4,)))

    assert operations.closed == [4]
    assert operations.fstat_calls == []


def test_payload_must_decode_to_exact_broker_reply():
    raw_request = encode_chpb_message(
        QueryTransactionRequest(
            CHPB_PROTOCOL,
            ChpbMessageKind.QUERY_TRANSACTION,
            REQUEST_ID,
            TRANSACTION_ID,
            EXPECTED,
        )
    )
    operations = assert_rejected(client.ScmFrame(raw_request, (5,)))

    assert operations.closed == [5]


def test_wrong_reply_request_id_is_rejected():
    reply = replace(REPLY, request_id=OTHER_ID)
    operations = assert_rejected(frame(reply, (6,)))

    assert operations.closed == [6]


def test_wrong_reply_result_is_rejected():
    reply = reply_for(result=BrokerResultCode.COMMITTED, attestation=None)
    operations = assert_rejected(frame(reply, (7,)))

    assert operations.closed == [7]


def test_success_requires_reply_transaction_and_closes_fd(monkeypatch):
    reply = replace(REPLY, transaction=None)
    monkeypatch.setattr(client, "decode_chpb_message", lambda _payload: reply)
    operations = assert_rejected(client.ScmFrame(b"ignored", (17,)))

    assert operations.closed == [17]


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("transaction_id", OTHER_ID),
        ("principal", replace(PRINCIPAL, agent_id="other_agent")),
        ("principal", replace(PRINCIPAL, manifest_generation=8)),
        ("principal", replace(PRINCIPAL, unit_generation=10)),
        ("principal", replace(PRINCIPAL, fencing_epoch=12)),
        ("policy", replace(POLICY, policy_generation=14)),
        ("policy", replace(POLICY, projection_digest="2" * 64)),
    ),
)
def test_reply_transaction_binding_must_match_attestation(field, value, monkeypatch):
    binding = BINDING
    if field == "transaction_id":
        binding = replace(binding, transaction_id=value)
    elif field == "principal":
        binding = replace(binding, principal=value)
    else:
        binding = replace(binding, policy=value)
    reply = replace(REPLY, transaction=replace(TRANSACTION, binding=binding))
    monkeypatch.setattr(client, "decode_chpb_message", lambda _payload: reply)
    operations = assert_rejected(client.ScmFrame(b"ignored", (18,)))

    assert operations.closed == [18]


def test_invalid_frame_list_fds_is_rejected_and_fd_is_closed():
    operations = assert_rejected(client.ScmFrame(encode_chpb_message(REPLY), [14]))

    assert operations.closed == [14]


def test_missing_attestation_is_rejected():
    document = payload_document()
    document["attestation"] = None
    operations = assert_rejected(client.ScmFrame(payload_from_document(document), (8,)))

    assert operations.closed == [8]


def test_missing_attestation_path_is_rejected():
    document = payload_document()
    document["attestation"].pop("canonical_path")
    operations = assert_rejected(client.ScmFrame(payload_from_document(document), (9,)))

    assert operations.closed == [9]


def test_noncanonical_attestation_path_is_rejected():
    document = payload_document()
    document["attestation"]["canonical_path"] = "/run/other-home"
    operations = assert_rejected(
        client.ScmFrame(payload_from_document(document), (15,))
    )

    assert operations.closed == [15]


def test_attestation_mcs_drift_is_rejected():
    document = payload_document()
    document["attestation"]["mcs_pair"] = "c2,c3"
    operations = assert_rejected(
        client.ScmFrame(payload_from_document(document), (16,))
    )

    assert operations.closed == [16]


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("transaction_id", OTHER_ID),
        ("principal", replace(PRINCIPAL, agent_id="other_agent")),
        ("principal", replace(PRINCIPAL, manifest_generation=8)),
        ("principal", replace(PRINCIPAL, unit_generation=10)),
        ("principal", replace(PRINCIPAL, cgroup_dev=18)),
        ("principal", replace(PRINCIPAL, cgroup_ino=30)),
        ("principal", replace(PRINCIPAL, invocation_id="2" * 32)),
        ("principal", replace(PRINCIPAL, mcs_pair="c2,c3")),
        ("principal", replace(PRINCIPAL, fencing_epoch=12)),
        ("policy", replace(POLICY, policy_generation=14)),
        ("policy", replace(POLICY, projection_digest="2" * 64)),
    ),
)
def test_every_returned_binding_drift_is_rejected(field, value):
    binding = BINDING
    attestation_mcs = ATTESTATION.mcs_pair
    if field == "transaction_id":
        binding = replace(binding, transaction_id=value)
    elif field == "principal":
        binding = replace(binding, principal=value)
        attestation_mcs = value.mcs_pair
    else:
        binding = replace(binding, policy=value)
    attestation = replace(ATTESTATION, binding=binding, mcs_pair=attestation_mcs)
    operations = assert_rejected(
        frame(reply_for(binding=binding, attestation=attestation), (10,))
    )

    assert operations.closed == [10]


def test_request_policy_expectation_is_bound_after_receive():
    request = replace(REQUEST, expected=replace(EXPECTED, policy_generation=14))
    operations = assert_rejected(frame(fds=(11,)), request=request)

    assert operations.closed == [11]


@pytest.mark.parametrize(
    ("field", "value"),
    (("dev", 18), ("ino", 32), ("mode", 0o40701)),
)
def test_fd_stat_dev_ino_mode_must_match_attested_directory(field, value):
    stat = replace(EXPECTED_STAT, **{field: value})
    operations = FakeOperations(frame(fds=(12,)), stat=stat)

    with pytest.raises(client.BrokerClientError):
        client.receive_attested_home(REQUEST, PRINCIPAL, operations)

    assert operations.fstat_calls == [12]
    assert operations.closed == [12]


def test_fstat_failure_closes_received_fd():
    operations = FakeOperations(frame(fds=(13,)), fstat_error=OSError("stat failed"))

    with pytest.raises(client.BrokerClientError):
        client.receive_attested_home(REQUEST, PRINCIPAL, operations)

    assert operations.closed == [13]


def test_success_returns_attested_home_and_leaves_exact_fd_open():
    result, operations = run(frame(fds=(14,)))

    assert result.fd == 14
    assert result.reply == REPLY
    assert result.attestation == ATTESTATION
    assert operations.closed == []


def test_client_source_has_no_forbidden_transport_or_integration_surface():
    source_path = Path(client.__file__)
    source = source_path.read_text()
    tree = ast.parse(source)
    forbidden_text = (
        "socket",
        "recvmsg",
        "sendmsg",
        "proc",
        "server",
        "v1",
        "compat",
        "fallback",
    )
    lowered = source.lower()
    for token in forbidden_text:
        assert token not in lowered

    forbidden_modules = {"socket", "server", "launcher"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(
                alias.name.split(".")[0] not in forbidden_modules
                and "launcher" not in alias.name
                for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            assert node.module is None or (
                node.module.split(".")[0] not in forbidden_modules
                and "launcher" not in node.module
            )
            assert all("launcher" not in alias.name for alias in node.names)


def test_agent_start_client_borrows_one_attested_fd_until_the_caller_exits():
    claim = agent_start_claim()
    envelope = agent_start_envelope()
    operations = FakeAgentStartOperations(
        agent_start_frame(envelope),
        stat=FdStat(DIRECTORY.dev, DIRECTORY.ino, DIRECTORY.mode, 65534, 65534),
    )

    with client.receive_attested_agent_start(
        claim, agent_start_expectation(), operations
    ) as result:
        assert type(result) is client.AttestedAgentStart
        assert result.fd == 61
        assert result.envelope == envelope
        assert operations.leased
        assert operations.closed == []

    assert operations.received == [claim]
    assert operations.fstat_calls == [61]
    assert not operations.leased
    assert operations.closed == [61]


@pytest.mark.parametrize("close_error", [None, OSError("close reporting failure")])
def test_agent_start_client_closes_fd_on_fstat_interruption(close_error):
    interruption = KeyboardInterrupt()
    operations = FakeAgentStartOperations(
        agent_start_frame(), fstat_error=interruption, close_error=close_error
    )

    with (
        pytest.raises(KeyboardInterrupt) as caught,
        client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ),
    ):
        pytest.fail("the caller received a result after interrupted validation")

    assert caught.value is interruption
    assert operations.closed == [61]


def test_agent_start_frame_owner_closes_fd_when_client_frame_adoption_is_interrupted():
    frame_ = agent_start_frame()
    operations = FakeAgentStartOperations(frame_)
    observer = client.receive_attested_agent_start
    observer_code = inspect.unwrap(observer).__code__
    frame_stores = {
        instruction.offset
        for instruction in dis.get_instructions(observer_code)
        if instruction.opname == "STORE_FAST" and instruction.argval == "frame"
    }
    assert frame_stores
    expected = agent_start_expectation()
    interruption = KeyboardInterrupt()

    def interrupt_at_store(code, offset):
        if code is observer_code and offset in frame_stores and operations.received:
            raise interruption

    def interrupt(frame, event, _arg):
        if frame.f_code is observer_code:
            if event == "call":
                frame.f_trace_opcodes = True
            elif event == "opcode":
                interrupt_at_store(frame.f_code, frame.f_lasti)
        return interrupt

    calling_frame = sys._getframe()

    @contextmanager
    def instrument_adoption():
        monitoring = getattr(sys, "monitoring", None)
        if monitoring is not None:
            tool_id = next(
                index for index in range(6) if monitoring.get_tool(index) is None
            )
            event = monitoring.events.INSTRUCTION
            monitoring.use_tool_id(tool_id, "agent-start-frame-adoption-test")
            try:
                monitoring.register_callback(tool_id, event, interrupt_at_store)
                monitoring.set_local_events(tool_id, observer_code, event)
                yield
            finally:
                monitoring.set_local_events(tool_id, observer_code, 0)
                monitoring.register_callback(tool_id, event, None)
                monitoring.free_tool_id(tool_id)
            return

        previous_trace = sys.gettrace()
        previous_opcode_tracing = calling_frame.f_trace_opcodes
        calling_frame.f_trace_opcodes = True
        sys.settrace(interrupt)
        try:
            yield
        finally:
            sys.settrace(previous_trace)
            calling_frame.f_trace_opcodes = previous_opcode_tracing

    with (
        pytest.raises(KeyboardInterrupt) as caught,
        instrument_adoption(),
        observer(agent_start_claim(), expected, operations),
    ):
        pytest.fail("the caller received a result after interrupted adoption")

    assert caught.value is interruption
    assert operations.fstat_calls == []
    assert operations.closed == [61]


def test_agent_start_frame_owner_closes_received_fds_when_lease_entry_fails():
    interruption = KeyboardInterrupt()
    operations = FakeAgentStartOperations(
        None,
        owned_fds=(61, 62),
        enter_error=interruption,
        close_error=OSError("close reporting failure"),
    )

    with (
        pytest.raises(KeyboardInterrupt) as caught,
        client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ),
    ):
        pytest.fail("the caller received a result after the lease failed to open")

    assert caught.value is interruption
    assert operations.fstat_calls == []
    assert operations.closed == [61, 62]


@pytest.mark.parametrize("failure", [OSError("consumer failed"), KeyboardInterrupt()])
def test_agent_start_consumer_unwind_survives_transport_close_failure(failure):
    operations = FakeAgentStartOperations(
        agent_start_frame(), close_error=OSError("close reporting failure")
    )

    with pytest.raises(type(failure)) as caught:
        with client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ) as result:
            assert operations.leased
            assert result.fd == 61
            raise failure

    assert caught.value is failure
    assert not operations.leased
    assert operations.closed == [61]


def test_agent_start_malformed_frame_leaves_all_received_fds_to_transport_owner():
    operations = FakeAgentStartOperations(
        agent_start_frame(control_truncated=True),
        owned_fds=(61, 62),
        close_error=OSError("close reporting failure"),
    )

    with (
        pytest.raises(client.BrokerClientError, match="agent start frame is truncated"),
        client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ),
    ):
        pytest.fail("the caller received a result from a truncated frame")

    assert operations.fstat_calls == []
    assert operations.closed == [61, 62]


def test_agent_start_client_rejects_injected_frame_drift_and_closes_each_fd_once(
    monkeypatch,
):
    claim = agent_start_claim()
    envelope = agent_start_envelope()
    cases = (
        (agent_start_frame(envelope, ()), ()),
        (
            agent_start_frame(
                envelope,
                (agent_start_cmsg(level=socket.SOL_SOCKET + 1),),
            ),
            (61,),
        ),
        (
            agent_start_frame(
                envelope,
                (agent_start_cmsg(cmsg_type=socket.SCM_RIGHTS + 1),),
            ),
            (61,),
        ),
        (
            agent_start_frame(
                envelope,
                (
                    agent_start_cmsg(),
                    agent_start_cmsg((62,), cmsg_type=socket.SCM_RIGHTS + 1),
                ),
            ),
            (61, 62),
        ),
        (
            agent_start_frame(
                envelope,
                (agent_start_cmsg(), agent_start_cmsg((61, 62))),
            ),
            (61, 62),
        ),
        (agent_start_frame(envelope, (agent_start_cmsg(()),)), ()),
        (agent_start_frame(envelope, (agent_start_cmsg((61, 62)),)), (61, 62)),
        (agent_start_frame(envelope, (agent_start_cmsg((-1,)),)), ()),
        (agent_start_frame(envelope, (agent_start_cmsg((True,)),)), ()),
        (agent_start_frame(envelope, (agent_start_cmsg((2**31,)),)), ()),
        (
            agent_start_frame(
                envelope,
                (agent_start_cmsg((61, -1, True, 62)),),
            ),
            (61, 62),
        ),
        (agent_start_frame(envelope, [agent_start_cmsg()]), (61,)),
        (agent_start_frame(envelope, (agent_start_cmsg([61]),)), (61,)),
        (agent_start_frame(envelope, message_truncated=True), (61,)),
        (agent_start_frame(envelope, control_truncated=True), (61,)),
    )
    decoded = []

    def record_decode(payload):
        decoded.append(payload)
        raise AssertionError("malformed ancillary data reached decode")

    monkeypatch.setattr(client, "decode_chpb_message", record_decode)
    for frame_, expected_closed in cases:
        operations = FakeAgentStartOperations(frame_)
        with (
            pytest.raises(client.BrokerClientError),
            client.receive_attested_agent_start(
                claim, agent_start_expectation(), operations
            ),
        ):
            pytest.fail("the caller received a result from malformed ancillary data")
        assert operations.closed == list(expected_closed)
        assert operations.received == [claim]
        assert operations.fstat_calls == []
    assert decoded == []


@pytest.mark.parametrize(
    "changed_binding",
    [
        "claim",
        "release",
        "invocation",
        "cgroup_dev",
        "cgroup_ino",
        "unit_mcs",
        "executable",
        "executable_digest",
        "home",
    ],
)
def test_agent_start_client_rejects_valid_envelopes_with_wrong_local_binding(
    changed_binding,
):
    envelope = agent_start_envelope()
    changes = {
        "claim": {"request_id": OTHER_ID},
        "release": {
            "release": replace(
                envelope.release,
                payloads=(
                    ReleasePayloadDigestV2("python_runtime", "9" * 64),
                    *envelope.release.payloads[1:],
                ),
            )
        },
        "invocation": {"principal": replace(PRINCIPAL, invocation_id="e" * 32)},
        "cgroup_dev": {"principal": replace(PRINCIPAL, cgroup_dev=18)},
        "cgroup_ino": {"principal": replace(PRINCIPAL, cgroup_ino=30)},
        "unit_mcs": {
            "principal": replace(PRINCIPAL, mcs_pair="c1,c3"),
            "identity": replace(envelope.identity, mcs_pair="c1,c3"),
            "unit_name": r"the-hive-agent@c1\x2cc3.service",
            "environment": AgentStartEnvironmentProjection(
                (
                    ("CODEX_HOME", "/var/lib/private/the-hive-agent-c1,c3"),
                    ("GEMINI_CLI_HOME", "/var/lib/private/the-hive-agent-c1,c3"),
                    ("HOME", "/var/lib/private/the-hive-agent-c1,c3"),
                )
            ),
        },
        "executable": {
            "executable": replace(
                envelope.executable, path="/usr/libexec/the-hive/other-entry"
            )
        },
        "executable_digest": {
            "identity": replace(envelope.identity, executable_fingerprint="e" * 64),
            "executable": replace(envelope.executable, fingerprint="e" * 64),
        },
        "home": {
            "home_preparation": replace(
                envelope.home_preparation, directory=replace(DIRECTORY, ino=32)
            )
        },
    }[changed_binding]
    operations = FakeAgentStartOperations(
        agent_start_frame(replace(envelope, **changes))
    )

    with (
        pytest.raises(
            client.BrokerClientError, match="agent start envelope binding drifted"
        ),
        client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ),
    ):
        pytest.fail("the caller received an envelope with a different local binding")

    assert operations.closed == [61]
    assert operations.fstat_calls == []


@pytest.mark.parametrize("match", [True, False])
def test_agent_start_client_checks_principal_pinned_by_launcher(match):
    envelope = agent_start_envelope()
    expected = replace(
        agent_start_expectation(),
        principal_id=envelope.principal.agent_id if match else "dw-" + "7" * 32,
    )
    operations = FakeAgentStartOperations(agent_start_frame(envelope))
    if match:
        with client.receive_attested_agent_start(agent_start_claim(), expected, operations) as received:
            assert received.envelope == envelope
    else:
        with (
            pytest.raises(client.BrokerClientError, match="agent start envelope binding drifted"),
            client.receive_attested_agent_start(agent_start_claim(), expected, operations),
        ):
            pytest.fail("different principal received Worker start")
    assert operations.closed == [61]


def test_agent_start_client_requires_the_exact_local_gemini_selection():
    envelope = agent_start_envelope()
    worker = "dw-" + "7" * 32
    selected = AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3-flash", "low",
    )
    envelope = replace(
        envelope, codex_selection=None, gemini_selection=selected,
        principal=replace(envelope.principal, agent_id=worker),
        expected=replace(envelope.expected, agent_id=worker),
        identity=replace(envelope.identity, agent_id=worker),
    )
    expected = replace(agent_start_expectation(), principal_id=worker, gemini_selection=selected)
    operations = FakeAgentStartOperations(agent_start_frame(envelope))
    with client.receive_attested_agent_start(agent_start_claim(), expected, operations) as received:
        assert received.envelope.gemini_selection == selected
    assert operations.closed == [61]
    for wrong in (None, replace(selected, account_id="another-project")):
        operations = FakeAgentStartOperations(agent_start_frame(envelope))
        with (
            pytest.raises(client.BrokerClientError, match="agent start envelope binding drifted"),
            client.receive_attested_agent_start(
                agent_start_claim(), replace(expected, gemini_selection=wrong), operations
            ),
        ):
            pytest.fail("the launcher accepted a different provider or account")
        assert operations.closed == [61]


def test_agent_start_client_accepts_server_preparation_and_fresh_generation():
    envelope = agent_start_envelope()
    envelope = replace(
        envelope,
        snapshot_generation=14,
        identity=replace(envelope.identity, slot_snapshot="slot-2"),
        home_preparation=replace(envelope.home_preparation, preparation_ref="2" * 64),
    )
    operations = FakeAgentStartOperations(agent_start_frame(envelope))

    with client.receive_attested_agent_start(
        agent_start_claim(), agent_start_expectation(), operations
    ) as result:
        assert result.envelope == envelope
        assert operations.closed == []

    assert operations.closed == [61]


@pytest.mark.parametrize("kind", ["ordinary_reply", "malformed_bytes", "bootstrap"])
def test_agent_start_client_rejects_unqualified_root_payload_and_closes_fd(kind):
    frame_ = agent_start_frame()
    if kind == "ordinary_reply":
        payload = encode_chpb_message(REPLY)
    elif kind == "bootstrap":
        payload = frame_.payload.replace(
            b"/usr/libexec/the-hive/codex-entry",
            b"/usr/libexec/the-hive-agent-launcher",
        )
    else:
        payload = b"invalid"
    operations = FakeAgentStartOperations(replace(frame_, payload=payload))

    with (
        pytest.raises(client.BrokerClientError),
        client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ),
    ):
        pytest.fail("the caller received a result from an unqualified root payload")

    assert operations.closed == [61]
    assert operations.fstat_calls == []


@pytest.mark.parametrize(
    "invalid", ["claim", "envelope_as_expectation", "unit", "mcs", "executable", "home"]
)
def test_agent_start_client_rejects_invalid_local_expectation_before_receiving(invalid):
    claim = agent_start_claim()
    expected = agent_start_expectation()
    if invalid == "claim":
        claim = replace(claim, request_id="A" * 32)
    elif invalid == "envelope_as_expectation":
        expected = agent_start_envelope()
    else:
        changes = {
            "unit": {"unit_name": "wrong.service"},
            "mcs": {"mcs_pair": "c2,c1"},
            "executable": {
                "executable": replace(
                    expected.executable, path=expected.release.launcher_path
                )
            },
            "home": {"home_directory": replace(DIRECTORY, mode=0o100700)},
        }[invalid]
        expected = replace(expected, **changes)
    operations = FakeAgentStartOperations(agent_start_frame())

    with (
        pytest.raises(client.BrokerClientError),
        client.receive_attested_agent_start(claim, expected, operations),
    ):
        pytest.fail("the caller received a result for an invalid local expectation")

    assert operations.received == []
    assert operations.closed == []


@pytest.mark.parametrize(
    "stat",
    [
        FdStat(DIRECTORY.dev + 1, DIRECTORY.ino, DIRECTORY.mode, 0, 0),
        FdStat(DIRECTORY.dev, DIRECTORY.ino + 1, DIRECTORY.mode, 0, 0),
        FdStat(DIRECTORY.dev, DIRECTORY.ino, 0o100700, 0, 0),
    ],
)
def test_agent_start_client_rejects_fd_stat_drift_and_close_errors_are_fail_closed(
    stat,
):
    operations = FakeAgentStartOperations(
        agent_start_frame(),
        stat=stat,
        close_error=OSError("close failed"),
    )

    with (
        pytest.raises(client.BrokerClientError),
        client.receive_attested_agent_start(
            agent_start_claim(), agent_start_expectation(), operations
        ),
    ):
        pytest.fail("the caller received a descriptor that does not match the Home pin")

    assert operations.fstat_calls == [61]
    assert operations.closed == [61]
