import dataclasses
import json

import pytest

import the_hive.fleet_home_broker_protocol as protocol
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    AgentStartCodexSelection,
    AgentStartEnvironmentProjection,
    AgentStartEnvelope,
    AgentStartExecutablePin,
    AgentStartGeminiSelection,
    AgentStartHomePreparation,
    CANONICAL_AGENT_HOME,
    CHPB_PROTOCOL,
    MAX_CHPB_GENERATION,
    MAX_CHPB_MCS_CATEGORY,
    MAX_CHPB_MESSAGE_BYTES,
    MAX_CHPB_OBJECT_FIELDS,
    AttestHomeRequest,
    DeprovisionHomeRequest,
    B2aRecoveryPhase,
    BindingExpectation,
    BrokerCheckpoint,
    BrokerObjectState,
    BrokerObservation,
    BrokerRecoveryAction,
    BrokerRegistryState,
    BrokerReply,
    BrokerResultCode,
    ChpbMessageKind,
    ChpbValidationCode,
    ChpbValidationError,
    DirectoryIdentity,
    GetTerminalResultRequest,
    ChpbTransactionOperation,
    HomeAttestation,
    PolicyBinding,
    PrincipalBinding,
    QueryTransactionRequest,
    ReplaceHomeRequest,
    RecoveryDecision,
    TransactionBinding,
    TransactionStatus,
    ProvisionHomeRequest,
    b2a_phase_for_checkpoint,
    checkpoint_for_b2a_phase,
    decide_broker_recovery,
    decode_chpb_message,
    encode_chpb_message,
    is_checkpoint_transition_allowed,
    validate_chpb_message,
    validate_principal_binding,
    validate_transaction_binding,
    validate_transaction_status,
)
from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ReleasePayloadDigestV2,
    encode_control_release_v2,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity


AGENT = "bee_1"
A = "a" * 64
INVOCATION = "1" * 32
REQUEST_ID = INVOCATION
T = "2" * 32
U = "3" * 32
V = "4" * 32


def principal(**changes):
    values = {
        "agent_id": AGENT,
        "manifest_generation": 3,
        "unit_generation": 9,
        "cgroup_dev": 0,
        "cgroup_ino": 1,
        "invocation_id": INVOCATION,
        "mcs_pair": "c0,c1",
        "fencing_epoch": 4,
    }
    values.update(changes)
    return PrincipalBinding(**values)


def policy(**changes):
    values = {"policy_generation": 7, "projection_digest": A}
    values.update(changes)
    return PolicyBinding(**values)


def binding(operation=ChpbTransactionOperation.PROVISION, **changes):
    values = {
        "operation": operation,
        "transaction_id": T,
        "store_uuid": U,
        "principal": principal(),
        "policy": policy(),
    }
    values.update(changes)
    return TransactionBinding(**values)


def expected(**changes):
    values = {
        "agent_id": AGENT,
        "manifest_generation": 3,
        "unit_generation": 9,
        "policy_generation": 7,
        "projection_digest": A,
        "fencing_epoch": 4,
    }
    values.update(changes)
    return BindingExpectation(**values)


def observation(
    state=BrokerObjectState.ABSENT, registry=BrokerRegistryState.NOT_APPLICABLE, index=0
):
    return BrokerObservation(state, registry, index)


def status(
    checkpoint=BrokerCheckpoint.CREATE_INTENT,
    obs=None,
    total=1,
    operation=ChpbTransactionOperation.PROVISION,
):
    if obs is None:
        obs = observation()
    return TransactionStatus(
        binding(operation),
        b2a_phase_for_checkpoint(checkpoint),
        checkpoint,
        obs,
        total,
        None,
    )


def operation_for_checkpoint(checkpoint: BrokerCheckpoint) -> ChpbTransactionOperation:
    if checkpoint in {
        BrokerCheckpoint.REPLACEMENT_PREPARE_INTENT,
        BrokerCheckpoint.REPLACEMENT_PREPARED,
        BrokerCheckpoint.SWITCH_INTENT,
        BrokerCheckpoint.SWITCHED,
    }:
        return ChpbTransactionOperation.REPLACE
    if checkpoint in {
        BrokerCheckpoint.DEPROVISION_INTENT,
        BrokerCheckpoint.DEPROVISIONED,
    }:
        return ChpbTransactionOperation.DEPROVISION
    return ChpbTransactionOperation.PROVISION


def attestation(bind=None):
    bind = bind or binding()
    return HomeAttestation(
        bind, CANONICAL_AGENT_HOME, DirectoryIdentity(0, 1, 0o40700), A, "c0,c1"
    )


def request(kind=ChpbMessageKind.ATTEST_HOME, request_id=REQUEST_ID, transaction_id=T):
    klass = {
        ChpbMessageKind.ATTEST_HOME: AttestHomeRequest,
        ChpbMessageKind.QUERY_TRANSACTION: QueryTransactionRequest,
        ChpbMessageKind.GET_TERMINAL_RESULT: GetTerminalResultRequest,
        ChpbMessageKind.PROVISION_HOME: ProvisionHomeRequest,
        ChpbMessageKind.REPLACE_HOME: ReplaceHomeRequest,
        ChpbMessageKind.DEPROVISION_HOME: DeprovisionHomeRequest,
    }[kind]
    if kind is ChpbMessageKind.PROVISION_HOME:
        return klass(
            CHPB_PROTOCOL,
            kind,
            request_id,
            transaction_id,
            expected(),
            binding(ChpbTransactionOperation.PROVISION),
        )
    if kind is ChpbMessageKind.REPLACE_HOME:
        return klass(
            CHPB_PROTOCOL,
            kind,
            request_id,
            transaction_id,
            expected(),
            binding(ChpbTransactionOperation.REPLACE),
        )
    if kind is ChpbMessageKind.DEPROVISION_HOME:
        return klass(
            CHPB_PROTOCOL,
            kind,
            request_id,
            transaction_id,
            expected(),
            binding(ChpbTransactionOperation.DEPROVISION),
        )
    return klass(CHPB_PROTOCOL, kind, request_id, transaction_id, expected())


def release():
    return ControlReleaseSpecV2(
        2,
        "0.10.5",
        (
            ReleasePayloadDigestV2("python_runtime", "a" * 64),
            ReleasePayloadDigestV2("root_helpers", "b" * 64),
            ReleasePayloadDigestV2("selinux_policy", "c" * 64),
            ReleasePayloadDigestV2("systemd_units", "d" * 64),
        ),
        "CHPB/2",
        "org.the_hive.HomeBrokerControl2",
        "StartDynamicTeamlead",
        "the-hive-agent@.service",
        "/usr/libexec/the-hive-agent-launcher",
    )


def agent_start_envelope(**changes):
    principal_value = principal()
    expected_value = expected()
    identity = BrokerIdentity(
        AGENT,
        3,
        "c0,c1",
        "slot-1",
        7,
        A,
        "e" * 64,
        4,
    )
    value = AgentStartEnvelope(
        CHPB_PROTOCOL,
        ChpbMessageKind.AGENT_START_ENVELOPE,
        REQUEST_ID,
        release(),
        "0.10.5",
        13,
        principal_value,
        expected_value,
        "the-hive-agent@c0\\x2cc1.service",
        identity,
        AgentStartExecutablePin("/usr/libexec/the-hive/codex-entry", "e" * 64),
        AgentStartEnvironmentProjection(
            (
                ("CODEX_HOME", "/var/lib/private/the-hive-agent-c0,c1"),
                ("GEMINI_CLI_HOME", "/var/lib/private/the-hive-agent-c0,c1"),
                ("HOME", "/var/lib/private/the-hive-agent-c0,c1"),
            )
        ),
        AgentStartHomePreparation(DirectoryIdentity(0, 1, 0o40700), "d" * 64),
        AgentStartCodexSelection("gpt-6-sol", "low"),
    )
    return dataclasses.replace(value, **changes)


def test_binding_doc_projects_operation_and_nested_bindings():
    value = binding(ChpbTransactionOperation.REPLACE)

    assert protocol._binding_doc(value) == {
        "operation": "replace",
        "policy": protocol._policy_doc(value.policy),
        "principal": protocol._principal_doc(value.principal),
        "store_uuid": U,
        "transaction_id": T,
    }


def test_agent_start_home_path_uses_maximum_logical_mcs_category():
    assert protocol.agent_start_home_path_for_mcs("c0,c1023") == (
        "/var/lib/private/the-hive-agent-c0,c1023"
    )


def test_agent_home_and_mcs_unit_use_the_canonical_r3_systemd_binding():
    assert CANONICAL_AGENT_HOME == "/run/the-hive-agent/home"
    assert protocol.agent_unit_name_for_mcs("c0,c1") == (
        "the-hive-agent@c0\\x2cc1.service"
    )


def test_digest_requires_lowercase_hex_of_requested_size():
    assert protocol._digest("f" * 32, 32) == "f" * 32
    assert protocol._digest("e" * 64, 64) == "e" * 64

    with pytest.raises(ChpbValidationError) as error:
        protocol._digest("F" * 32, 32)
    assert error.value.code is ChpbValidationCode.INVALID_FIELD


def test_enum_requires_the_exact_enum_class():
    assert (
        protocol._enum(ChpbMessageKind.REPLY, ChpbMessageKind) is ChpbMessageKind.REPLY
    )

    with pytest.raises(ChpbValidationError) as error:
        protocol._enum(BrokerResultCode.OK, ChpbMessageKind)
    assert error.value.code is ChpbValidationCode.INVALID_TYPE


def test_expectation_doc_projects_all_binding_expectations():
    assert protocol._expectation_doc(expected()) == {
        "agent_id": AGENT,
        "fencing_epoch": 4,
        "manifest_generation": 3,
        "policy_generation": 7,
        "projection_digest": A,
        "unit_generation": 9,
    }


def test_observation_doc_serializes_enum_values_and_population_index():
    assert protocol._observation_doc(
        observation(BrokerObjectState.STAGING_PREFIX, BrokerRegistryState.OLD, 2)
    ) == {
        "object_state": "staging_prefix",
        "population_index": 2,
        "registry_state": "old",
    }


def test_policy_doc_projects_generation_and_digest():
    assert protocol._policy_doc(policy()) == {
        "policy_generation": 7,
        "projection_digest": A,
    }


def test_principal_doc_projects_all_principal_identity_fields():
    assert protocol._principal_doc(principal()) == {
        "agent_id": AGENT,
        "cgroup_dev": 0,
        "cgroup_ino": 1,
        "fencing_epoch": 4,
        "invocation_id": INVOCATION,
        "manifest_generation": 3,
        "mcs_pair": "c0,c1",
        "unit_generation": 9,
    }


def test_status_doc_projects_nested_status_and_optional_terminal_result():
    value = TransactionStatus(
        binding(),
        B2aRecoveryPhase.COMMITTED,
        BrokerCheckpoint.COMMITTED,
        observation(BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.CURRENT, 1),
        1,
        BrokerResultCode.COMMITTED,
    )

    assert protocol._status_doc(value) == {
        "binding": protocol._binding_doc(value.binding),
        "b2a_phase": "committed",
        "checkpoint": "committed",
        "observation": protocol._observation_doc(value.observation),
        "population_total": 1,
        "terminal_result": "committed",
    }


def test_validate_expectation_rejects_noncanonical_projection_digest():
    with pytest.raises(ChpbValidationError) as error:
        protocol._validate_expectation(expected(projection_digest="A" * 64))
    assert error.value.code is ChpbValidationCode.INVALID_FIELD


def test_validate_observation_rejects_population_above_protocol_limit():
    with pytest.raises(ChpbValidationError) as error:
        protocol._validate_observation(observation(index=257))
    assert error.value.code is ChpbValidationCode.INVALID_FIELD


def test_validate_policy_rejects_wrong_contract_type():
    with pytest.raises(ChpbValidationError) as error:
        protocol._validate_policy(expected())
    assert error.value.code is ChpbValidationCode.INVALID_TYPE


def test_b2a_phase_for_checkpoint_rejects_non_checkpoint_input():
    with pytest.raises(ChpbValidationError) as error:
        b2a_phase_for_checkpoint(B2aRecoveryPhase.COMMITTED)
    assert error.value.code is ChpbValidationCode.INVALID_TYPE


def test_encode_chpb_message_emits_canonical_utf8_json_with_newline():
    value = request(ChpbMessageKind.PROVISION_HOME)

    assert encode_chpb_message(value) == (
        b'{"binding":{"operation":"provision","policy":{"policy_generation":7,'
        b'"projection_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},'
        b'"principal":{"agent_id":"bee_1","cgroup_dev":0,"cgroup_ino":1,'
        b'"fencing_epoch":4,"invocation_id":"11111111111111111111111111111111",'
        b'"manifest_generation":3,"mcs_pair":"c0,c1","unit_generation":9},'
        b'"store_uuid":"33333333333333333333333333333333",'
        b'"transaction_id":"22222222222222222222222222222222"},'
        b'"expected":{"agent_id":"bee_1","fencing_epoch":4,"manifest_generation":3,'
        b'"policy_generation":7,"projection_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
        b'"unit_generation":9},"kind":"provision_home","protocol":"CHPB/2",'
        b'"request_id":"11111111111111111111111111111111",'
        b'"transaction_id":"22222222222222222222222222222222"}\n'
    )


def test_public_contract_types_are_frozen_and_slotted():
    for klass in (
        PrincipalBinding,
        PolicyBinding,
        TransactionBinding,
        BindingExpectation,
        DirectoryIdentity,
        BrokerObservation,
        TransactionStatus,
        HomeAttestation,
        AttestHomeRequest,
        QueryTransactionRequest,
        GetTerminalResultRequest,
        ProvisionHomeRequest,
        ReplaceHomeRequest,
        DeprovisionHomeRequest,
        BrokerReply,
        RecoveryDecision,
    ):
        assert dataclasses.is_dataclass(klass)
        assert klass.__dataclass_params__.frozen
        assert hasattr(klass, "__slots__")


def test_validate_principal_binding_accepts_exact_boundaries():
    assert validate_principal_binding(
        principal(manifest_generation=1, unit_generation=1, fencing_epoch=0)
    ) == principal(manifest_generation=1, unit_generation=1, fencing_epoch=0)
    assert validate_principal_binding(
        principal(
            manifest_generation=MAX_CHPB_GENERATION,
            unit_generation=MAX_CHPB_GENERATION,
            fencing_epoch=MAX_CHPB_GENERATION,
        )
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("manifest_generation", True),
        ("unit_generation", False),
        ("fencing_epoch", True),
        ("cgroup_dev", -1),
        ("cgroup_ino", 0),
        ("manifest_generation", 0),
        ("unit_generation", MAX_CHPB_GENERATION + 1),
        ("fencing_epoch", MAX_CHPB_GENERATION + 1),
        ("agent_id", "Bee_1"),
        ("invocation_id", "z" * 32),
        ("mcs_pair", "c2,c1"),
    ],
)
def test_validate_principal_binding_rejects_bool_as_int_and_each_out_of_range_field(
    field, value
):
    with pytest.raises(ChpbValidationError):
        validate_principal_binding(principal(**{field: value}))


def test_validate_transaction_binding_binds_store_principal_policy_and_epoch():
    value = validate_transaction_binding(binding())
    assert value.store_uuid == U
    assert value.principal.fencing_epoch == 4
    assert (
        validate_transaction_binding(
            binding(principal=principal(agent_id="other"))
        ).principal.agent_id
        == "other"
    )


@pytest.mark.parametrize("checkpoint", list(BrokerCheckpoint))
def test_validate_transaction_status_requires_exact_phase_checkpoint_terminal_combination(
    checkpoint,
):
    terminal = {
        BrokerCheckpoint.COMMITTED: BrokerResultCode.COMMITTED,
        BrokerCheckpoint.DEPROVISIONED: BrokerResultCode.COMMITTED,
        BrokerCheckpoint.ROLLED_BACK: BrokerResultCode.ROLLED_BACK,
        BrokerCheckpoint.BLOCKED_DRIFT: BrokerResultCode.BLOCKED_DRIFT,
    }.get(checkpoint)
    value = TransactionStatus(
        binding(operation_for_checkpoint(checkpoint)),
        b2a_phase_for_checkpoint(checkpoint),
        checkpoint,
        observation(),
        1,
        terminal,
    )
    assert validate_transaction_status(value) == value
    if terminal is None:
        with pytest.raises(ChpbValidationError):
            validate_transaction_status(
                dataclasses.replace(value, terminal_result=BrokerResultCode.COMMITTED)
            )


def test_all_string_and_mcs_boundaries_are_exact():
    assert validate_principal_binding(principal(agent_id="a"))
    assert validate_principal_binding(principal(agent_id="a" + "b" * 127))
    assert validate_principal_binding(
        principal(mcs_pair=f"c0,c{MAX_CHPB_MCS_CATEGORY}")
    )
    for pair in ("c0,c0", "c01,c2", "c0,c1024", "c-1,c2", "c0,c2,x"):
        with pytest.raises(ChpbValidationError):
            validate_principal_binding(principal(mcs_pair=pair))


def test_wire_contract_contains_no_list_field():
    raw = encode_chpb_message(request())
    assert b"[" not in raw
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw.replace(b'"expected":{', b'"x":[],"expected":{'))


def test_encode_each_message_variant_matches_golden_chpb2_bytes():
    for kind in ChpbMessageKind:
        if kind not in (
            ChpbMessageKind.REPLY,
            ChpbMessageKind.AGENT_START_CLAIM,
            ChpbMessageKind.AGENT_START_ENVELOPE,
        ):
            raw = encode_chpb_message(request(kind))
            assert raw.endswith(b"\n")
            assert (
                raw
                == json.dumps(
                    json.loads(raw),
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode()
                + b"\n"
            )


def test_decode_each_golden_message_roundtrips_byte_exactly():
    for kind in (
        ChpbMessageKind.ATTEST_HOME,
        ChpbMessageKind.QUERY_TRANSACTION,
        ChpbMessageKind.GET_TERMINAL_RESULT,
        ChpbMessageKind.PROVISION_HOME,
        ChpbMessageKind.REPLACE_HOME,
        ChpbMessageKind.DEPROVISION_HOME,
    ):
        raw = encode_chpb_message(request(kind))
        assert encode_chpb_message(decode_chpb_message(raw)) == raw


def test_reply_golden_bytes_and_roundtrips_cover_all_reply_variants():
    pending = status(BrokerCheckpoint.CREATE_INTENT)
    committed = dataclasses.replace(
        status(
            BrokerCheckpoint.COMMITTED,
            observation(
                BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.CURRENT, 1
            ),
            1,
        ),
        terminal_result=BrokerResultCode.COMMITTED,
    )
    rolled_back = dataclasses.replace(
        status(
            BrokerCheckpoint.ROLLED_BACK,
            observation(
                BrokerObjectState.ROLLED_BACK, BrokerRegistryState.NOT_APPLICABLE, 1
            ),
            1,
        ),
        terminal_result=BrokerResultCode.ROLLED_BACK,
    )
    blocked = dataclasses.replace(
        status(
            BrokerCheckpoint.BLOCKED_DRIFT,
            observation(BrokerObjectState.DRIFT, BrokerRegistryState.FOREIGN, 1),
            1,
        ),
        terminal_result=BrokerResultCode.BLOCKED_DRIFT,
    )
    replies = (
        BrokerReply(
            CHPB_PROTOCOL,
            ChpbMessageKind.REPLY,
            REQUEST_ID,
            BrokerResultCode.INVALID_MESSAGE,
            None,
            None,
        ),
        BrokerReply(
            CHPB_PROTOCOL,
            ChpbMessageKind.REPLY,
            REQUEST_ID,
            BrokerResultCode.PENDING,
            pending,
            None,
        ),
        BrokerReply(
            CHPB_PROTOCOL,
            ChpbMessageKind.REPLY,
            REQUEST_ID,
            BrokerResultCode.COMMITTED,
            committed,
            None,
        ),
        BrokerReply(
            CHPB_PROTOCOL,
            ChpbMessageKind.REPLY,
            REQUEST_ID,
            BrokerResultCode.ROLLED_BACK,
            rolled_back,
            None,
        ),
        BrokerReply(
            CHPB_PROTOCOL,
            ChpbMessageKind.REPLY,
            REQUEST_ID,
            BrokerResultCode.BLOCKED_DRIFT,
            blocked,
            None,
        ),
        BrokerReply(
            CHPB_PROTOCOL,
            ChpbMessageKind.REPLY,
            REQUEST_ID,
            BrokerResultCode.OK,
            committed,
            attestation(),
        ),
    )
    golden_error = b'{"attestation":null,"kind":"reply","protocol":"CHPB/2","request_id":"11111111111111111111111111111111","result":"invalid_message","transaction":null}\n'
    assert encode_chpb_message(replies[0]) == golden_error
    for reply in replies:
        raw = encode_chpb_message(reply)
        assert decode_chpb_message(raw) == reply
        assert encode_chpb_message(decode_chpb_message(raw)) == raw


def test_agent_start_contract_types_are_frozen_slotted_and_scalar_only():
    claim = AgentStartClaim(
        CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, REQUEST_ID
    )
    envelope = agent_start_envelope()

    for value in (
        claim,
        envelope,
        envelope.executable,
        envelope.environment,
        envelope.home_preparation,
        envelope.codex_selection,
    ):
        klass = type(value)
        assert dataclasses.is_dataclass(value)
        assert klass.__dataclass_params__.frozen
        assert hasattr(klass, "__slots__")
        assert not hasattr(value, "__dict__")

    assert tuple(field.name for field in dataclasses.fields(AgentStartClaim)) == (
        "protocol",
        "kind",
        "request_id",
    )
    assert tuple(field.name for field in dataclasses.fields(AgentStartEnvelope)) == (
        "protocol",
        "kind",
        "request_id",
        "release",
        "release_payload_version",
        "snapshot_generation",
        "principal",
        "expected",
        "unit_name",
        "identity",
        "executable",
        "environment",
        "home_preparation",
        "codex_selection",
        "gemini_selection",
    )


def test_agent_start_claim_and_envelope_roundtrip_with_snapshot_generation():
    claim = AgentStartClaim(
        CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, REQUEST_ID
    )
    envelope = agent_start_envelope()

    claim_raw = encode_chpb_message(claim)
    envelope_raw = encode_chpb_message(envelope)

    assert claim_raw == (
        b'{"kind":"agent_start_claim","protocol":"CHPB/2",'
        b'"request_id":"' + REQUEST_ID.encode() + b'"}\n'
    )
    envelope_doc = json.loads(envelope_raw)
    assert envelope_doc["codex_selection"] == {
        "model": "gpt-6-sol",
        "reasoning": "low",
    }
    assert type(envelope_doc["release"]) is str
    assert "attestation" not in envelope_doc
    assert envelope_doc["environment"] == {
        "codex_home": "/var/lib/private/the-hive-agent-c0,c1",
        "gemini_cli_home": "/var/lib/private/the-hive-agent-c0,c1",
        "home": "/var/lib/private/the-hive-agent-c0,c1",
    }
    assert envelope_doc["home_preparation"] == {
        "directory": {"dev": 0, "ino": 1, "mode": 0o40700},
        "preparation_ref": "d" * 64,
    }
    assert decode_chpb_message(claim_raw) == claim
    assert decode_chpb_message(envelope_raw) == envelope
    assert decode_chpb_message(envelope_raw).snapshot_generation == 13
    assert encode_chpb_message(decode_chpb_message(envelope_raw)) == envelope_raw
    assert (
        json.loads(envelope_raw)["release"]
        == encode_control_release_v2(envelope.release).decode()
    )


@pytest.mark.parametrize("model", ("gpt-6-sol", "gpt-6.2-sol", "gpt-12.14-sol"))
@pytest.mark.parametrize("reasoning", ("low", "medium", "high", "xhigh"))
def test_private_envelope_preserves_the_exact_codex_effort(model, reasoning):
    envelope = agent_start_envelope(
        codex_selection=AgentStartCodexSelection(model, reasoning)
    )
    raw = encode_chpb_message(envelope)
    assert json.loads(raw)["codex_selection"] == {
        "model": model,
        "reasoning": reasoning,
    }
    assert decode_chpb_message(raw).codex_selection == envelope.codex_selection


@pytest.mark.parametrize(
    "selection",
    (
        None,
        {},
        {"model": "gpt-6-sol"},
        {"model": "gpt-6-sol", "reasoning": None},
        {"model": "gpt-6-sol", "reasoning": "max"},
        {"model": "gpt-6-sol", "reasoning": "ultra"},
        {"model": "gpt-6-sol", "reasoning": "Low"},
        {"model": "gpt-6-sol", "reasoning": "low", "argv": ["--oss"]},
        {"model": "gpt-6-astra", "reasoning": "low"},
        {"model": "gpt-6.1-terra", "reasoning": "low"},
        {"model": "gpt-6-luna", "reasoning": "low"},
        {"model": "sol", "reasoning": "low"},
        {"model": "gpt-6.2-sol-preview", "reasoning": "low"},
        {"model": "gpt-6.2-sol\n", "reasoning": "low"},
    ),
)
def test_private_envelope_requires_a_closed_codex_selection(selection):
    document = json.loads(encode_chpb_message(agent_start_envelope()))
    if selection is None:
        del document["codex_selection"]
    else:
        document["codex_selection"] = selection
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode() + b"\n"

    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw)


@pytest.mark.parametrize(
    ("model", "reasoning", "accepted"),
    (
        ("gpt-6-luna", "low", True),
        ("gpt-6.2-sol", "max", True),
        ("gpt-6.1-sol", "max", False),
        ("gpt-6-luna", "ultra", False),
        ("gpt-6-astra", "low", False),
        ("gpt-6-terra", "low", False),
    ),
)
def test_private_worker_envelope_preserves_bound_codex_selection(model, reasoning, accepted):
    envelope = agent_start_envelope()
    worker = "dw-" + "a" * 32
    worker_envelope = dataclasses.replace(
        envelope,
        principal=dataclasses.replace(envelope.principal, agent_id=worker),
        expected=dataclasses.replace(envelope.expected, agent_id=worker),
        identity=dataclasses.replace(envelope.identity, agent_id=worker),
        codex_selection=AgentStartCodexSelection(model, reasoning),
    )
    if accepted:
        assert decode_chpb_message(encode_chpb_message(worker_envelope)) == worker_envelope
        with pytest.raises(ChpbValidationError):
            encode_chpb_message(dataclasses.replace(worker_envelope, expected=envelope.expected))
    else:
        with pytest.raises(ChpbValidationError):
            encode_chpb_message(worker_envelope)


def test_private_gemini_start_wire_is_exclusive_and_worker_only():
    original = agent_start_envelope()
    worker = "dw-" + "7" * 32
    selected = AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3-flash", "low",
    )
    envelope = dataclasses.replace(
        original, codex_selection=None, gemini_selection=selected,
        principal=dataclasses.replace(original.principal, agent_id=worker),
        expected=dataclasses.replace(original.expected, agent_id=worker),
        identity=dataclasses.replace(original.identity, agent_id=worker),
    )
    wire = encode_chpb_message(envelope)
    assert decode_chpb_message(wire) == envelope
    document = json.loads(wire)
    assert "codex_selection" not in document
    assert document["gemini_selection"]["credential_binding_id"] == selected.credential_binding_id
    document["codex_selection"] = {"model": "gpt-6-sol", "reasoning": "low"}
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message((json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode())
    assert error.value.code is ChpbValidationCode.UNKNOWN_FIELD
    with pytest.raises(ChpbValidationError):
        encode_chpb_message(dataclasses.replace(original, codex_selection=None, gemini_selection=selected))
    for rejected in (
        dataclasses.replace(selected, account_id="../foreign"),
        dataclasses.replace(selected, model="gpt-6-sol"),
        dataclasses.replace(selected, reasoning="ultra"),
        dataclasses.replace(selected, credential_binding_id="unverified"),
    ):
        with pytest.raises(ChpbValidationError):
            encode_chpb_message(dataclasses.replace(envelope, gemini_selection=rejected))


@pytest.mark.parametrize(
    "pair",
    ("c01,c2", "c2,c1", "c1,c1", "c1,c1024", r"c1\x2cc2", "c1,c2/other"),
)
def test_agent_start_state_directory_requires_canonical_logical_mcs(pair):
    with pytest.raises(ChpbValidationError):
        protocol.agent_start_home_path_for_mcs(pair)


@pytest.mark.parametrize(
    "unexpected_path",
    (
        "/run/the-hive-agent/home",
        "/var/lib/private/the-hive-agent-c0,c2",
        "/var/lib/private/the-hive-agent-c1,c0",
        r"/var/lib/private/the-hive-agent-c0\x2cc1",
    ),
)
def test_agent_start_envelope_rejects_home_path_drift_on_wire(unexpected_path):
    document = json.loads(encode_chpb_message(agent_start_envelope()))
    for key in document["environment"]:
        document["environment"][key] = unexpected_path
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw)


def test_agent_start_environment_rejects_mixed_home_paths_and_path_override():
    document = json.loads(encode_chpb_message(agent_start_envelope()))
    mixed_home = document["environment"] | {
        "gemini_cli_home": "/var/lib/private/the-hive-agent-c0,c2",
    }
    environment_with_path = document["environment"] | {"PATH": "/bin"}
    for environment in (mixed_home, environment_with_path):
        document["environment"] = environment
        raw = (
            json.dumps(document, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        )
        with pytest.raises(ChpbValidationError):
            decode_chpb_message(raw)


def test_agent_start_envelope_rejects_an_attestation_instead_of_home_preparation():
    document = json.loads(encode_chpb_message(agent_start_envelope()))
    del document["home_preparation"]
    document["attestation"] = dataclasses.asdict(attestation())
    payload = (
        json.dumps(document, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    )

    with pytest.raises(ChpbValidationError):
        decode_chpb_message(payload)


@pytest.mark.parametrize(
    "claim",
    (
        AgentStartClaim("CHPB/1", ChpbMessageKind.AGENT_START_CLAIM, REQUEST_ID),
        AgentStartClaim(CHPB_PROTOCOL, ChpbMessageKind.REPLY, REQUEST_ID),
        AgentStartClaim(CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, "A" * 32),
        AgentStartClaim(CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, "0" * 31),
    ),
)
def test_agent_start_claim_rejects_schema_kind_and_correlation_drift(claim):
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(claim)


def test_agent_start_claim_rejects_unknown_wire_fields():
    claim = AgentStartClaim(
        CHPB_PROTOCOL, ChpbMessageKind.AGENT_START_CLAIM, REQUEST_ID
    )
    document = json.loads(encode_chpb_message(claim))
    document["target"] = "teamleiterin"
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode() + b"\n"

    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw)


@pytest.mark.parametrize(
    "changes",
    (
        {"release_payload_version": "0.10.4"},
        {"snapshot_generation": 0},
        {"snapshot_generation": True},
        {"unit_name": "codex-master-agent@c0-c1.service"},
        {
            "executable": AgentStartExecutablePin(
                "/usr/libexec/the-hive-agent-launcher", "e" * 64
            )
        },
        {"executable": AgentStartExecutablePin("/tmp/../agent", "e" * 64)},
        {
            "executable": AgentStartExecutablePin(
                "/usr/libexec/the-hive/codex-entry", "f" * 64
            )
        },
        {
            "home_preparation": AgentStartHomePreparation(
                DirectoryIdentity(0, 1, 0o40700), "d" * 63
            )
        },
        {
            "home_preparation": AgentStartHomePreparation(
                DirectoryIdentity(0, 1, 0o40755), "d" * 64
            )
        },
        {"home_preparation": attestation()},
        {
            "environment": AgentStartEnvironmentProjection(
                (("OPENAI_API_KEY", "secret"),)
            )
        },
        {"principal": principal(mcs_pair="c0,c2")},
    ),
)
def test_agent_start_envelope_rejects_cross_binding_drift(changes):
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(agent_start_envelope(**changes))


def test_decode_rejects_unknown_missing_and_duplicate_fields():
    raw = encode_chpb_message(request())
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw.replace(b'"kind":', b'"extra":1,"kind":'))
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw.replace(b',"transaction_id"', b""))
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw.replace(b'"kind":', b'"kind":"attest_home","kind":'))


def test_decode_rejects_bom_invalid_utf8_float_nan_array_and_bool_integer():
    for raw in (
        b"\xef\xbb\xbf{}\n",
        b"\xff\n",
        b'{"expected":{},"kind":"attest_home","protocol":"CHPB/2","request_id":true,"transaction_id":"'
        + T.encode()
        + b'"}\n',
        b'{"x":1.0}\n',
        b'{"x":NaN}\n',
        b"[]\n",
    ):
        with pytest.raises(ChpbValidationError):
            decode_chpb_message(raw)


def test_decode_rejects_wrong_key_order_whitespace_crlf_and_newline_variants():
    raw = encode_chpb_message(request())
    doc = json.loads(raw)
    wrong = (
        json.dumps(
            dict(reversed(tuple(doc.items()))),
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        + b"\n"
    )
    assert wrong != raw
    for candidate in (
        wrong,
        raw.replace(b"\n", b"\r\n"),
        raw[:-1],
        raw + b"\n",
        raw.replace(b",", b", "),
    ):
        with pytest.raises(ChpbValidationError):
            decode_chpb_message(candidate)


def test_decode_enforces_64k_depth_field_and_string_limits():
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(b"{" + b'"x":{' * 6 + b"null" + b"}" * 6 + b"}\n")
    raw = encode_chpb_message(request()).replace(AGENT.encode(), b"a" * 129)
    with pytest.raises(ChpbValidationError):
        decode_chpb_message(raw)


def test_decode_enforces_real_64k_and_16_field_boundaries():
    valid = encode_chpb_message(request())
    at_limit = valid + b" " * (MAX_CHPB_MESSAGE_BYTES - len(valid))
    with pytest.raises(ChpbValidationError) as at_limit_error:
        decode_chpb_message(at_limit)
    assert at_limit_error.value.code is ChpbValidationCode.NON_CANONICAL
    over_limit = valid + b" " * (MAX_CHPB_MESSAGE_BYTES + 1 - len(valid))
    with pytest.raises(ChpbValidationError) as over_limit_error:
        decode_chpb_message(over_limit)
    assert over_limit_error.value.code is ChpbValidationCode.MESSAGE_TOO_LARGE
    document = json.loads(valid)
    for index in range(MAX_CHPB_OBJECT_FIELDS - len(document)):
        document[f"extra_{index}"] = 0
    sixteen = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as sixteen_error:
        decode_chpb_message(sixteen)
    assert sixteen_error.value.code is ChpbValidationCode.UNKNOWN_FIELD
    document["extra_over"] = 0
    seventeen = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as seventeen_error:
        decode_chpb_message(seventeen)
    assert seventeen_error.value.code is ChpbValidationCode.INVALID_FIELD


def test_validate_chpb_message_enforces_reply_payload_combinations():
    assert validate_chpb_message(request())
    reply = BrokerReply(
        CHPB_PROTOCOL,
        ChpbMessageKind.REPLY,
        REQUEST_ID,
        BrokerResultCode.PENDING,
        status(),
        None,
    )
    assert validate_chpb_message(reply)
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(
            dataclasses.replace(reply, kind=ChpbMessageKind.ATTEST_HOME)
        )
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(
            dataclasses.replace(
                reply, result=BrokerResultCode.INVALID_MESSAGE, transaction=status()
            )
        )


def test_validate_mutating_requests_reject_binding_expectation_mismatch():
    assert validate_chpb_message(request(ChpbMessageKind.PROVISION_HOME))
    wrong = dataclasses.replace(
        request(ChpbMessageKind.REPLACE_HOME), expected=expected(manifest_generation=4)
    )
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(wrong)
    bad_tx_id = dataclasses.replace(
        request(ChpbMessageKind.DEPROVISION_HOME),
        transaction_id=U,
        binding=request(ChpbMessageKind.DEPROVISION_HOME).binding,
    )
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(bad_tx_id)


@pytest.mark.parametrize(
    "kind,operation",
    [
        (ChpbMessageKind.PROVISION_HOME, ChpbTransactionOperation.REPLACE),
        (ChpbMessageKind.PROVISION_HOME, ChpbTransactionOperation.DEPROVISION),
        (ChpbMessageKind.REPLACE_HOME, ChpbTransactionOperation.PROVISION),
        (ChpbMessageKind.REPLACE_HOME, ChpbTransactionOperation.DEPROVISION),
        (ChpbMessageKind.DEPROVISION_HOME, ChpbTransactionOperation.PROVISION),
        (ChpbMessageKind.DEPROVISION_HOME, ChpbTransactionOperation.REPLACE),
    ],
)
def test_validate_mutating_requests_reject_binding_operation_mismatch(kind, operation):
    base = request(kind)
    wrong = dataclasses.replace(
        base, binding=dataclasses.replace(base.binding, operation=operation)
    )
    with pytest.raises(ChpbValidationError):
        validate_chpb_message(wrong)


@pytest.mark.parametrize(
    "kind",
    [
        ChpbMessageKind.PROVISION_HOME,
        ChpbMessageKind.REPLACE_HOME,
        ChpbMessageKind.DEPROVISION_HOME,
    ],
)
def test_validate_mutating_requests_fail_closed_when_binding_is_not_transaction_binding(
    kind,
):
    value = request(kind)
    wrong = dataclasses.replace(value, binding="x")
    with pytest.raises(ChpbValidationError) as error:
        validate_chpb_message(wrong)
    assert error.value.code is ChpbValidationCode.INVALID_TYPE


def test_decode_rejects_mutation_request_without_binding_key():
    document = json.loads(encode_chpb_message(request(ChpbMessageKind.PROVISION_HOME)))
    del document["binding"]
    raw = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.INVALID_FIELD


def test_decode_rejects_mutation_request_with_unknown_top_level_key():
    document = json.loads(encode_chpb_message(request(ChpbMessageKind.REPLACE_HOME)))
    document["extra"] = 1
    raw = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.UNKNOWN_FIELD


def test_decode_rejects_mutation_request_with_unknown_binding_key():
    document = json.loads(
        encode_chpb_message(request(ChpbMessageKind.DEPROVISION_HOME))
    )
    document["binding"]["extra"] = 1
    raw = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.UNKNOWN_FIELD


def test_decode_rejects_mutation_request_with_non_string_binding_operation():
    document = json.loads(encode_chpb_message(request(ChpbMessageKind.PROVISION_HOME)))
    document["binding"]["operation"] = True
    raw = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.INVALID_TYPE


def test_decode_rejects_mutation_request_with_missing_binding_operation_key():
    document = json.loads(encode_chpb_message(request(ChpbMessageKind.PROVISION_HOME)))
    del document["binding"]["operation"]
    raw = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.INVALID_FIELD


def test_decode_rejects_mutation_request_with_unknown_string_binding_operation():
    document = json.loads(encode_chpb_message(request(ChpbMessageKind.PROVISION_HOME)))
    document["binding"]["operation"] = "mutate"
    raw = (
        json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        + b"\n"
    )
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.INVALID_FIELD


def test_decode_rejects_mutation_request_with_duplicate_binding_key():
    message = request(ChpbMessageKind.PROVISION_HOME)
    document = json.loads(encode_chpb_message(message))
    binding_raw = json.dumps(
        document["binding"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    expected_raw = json.dumps(
        document["expected"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    raw = (
        "{"
        f'"binding":{binding_raw},'
        f'"binding":{binding_raw},'
        f'"expected":{expected_raw},'
        f'"kind":{json.dumps(document["kind"])},'
        f'"protocol":{json.dumps(document["protocol"])},'
        f'"request_id":{json.dumps(document["request_id"])},'
        f'"transaction_id":{json.dumps(document["transaction_id"])}'
        "}\n"
    ).encode()
    with pytest.raises(ChpbValidationError) as error:
        decode_chpb_message(raw)
    assert error.value.code is ChpbValidationCode.DUPLICATE_KEY


def test_b2a_mapping_is_total_bijective_and_exact_for_all_15_phases():
    assert len(B2aRecoveryPhase) == 17
    assert len(BrokerCheckpoint) == 17
    assert {checkpoint_for_b2a_phase(p) for p in B2aRecoveryPhase} == set(
        BrokerCheckpoint
    )


def test_b2a_mapping_matches_literal_brief_table_for_all_15_pairs():
    expected = {
        B2aRecoveryPhase.ABSENT_CREATE_PENDING: BrokerCheckpoint.CREATE_INTENT,
        B2aRecoveryPhase.ABSENT_PIN_PENDING: BrokerCheckpoint.STAGING_PINNED,
        B2aRecoveryPhase.ABSENT_POPULATE_PENDING: BrokerCheckpoint.POPULATE_PENDING,
        B2aRecoveryPhase.ABSENT_PUBLISH_PENDING: BrokerCheckpoint.PUBLISH_INTENT,
        B2aRecoveryPhase.ABSENT_PUBLISHED: BrokerCheckpoint.PUBLISHED,
        B2aRecoveryPhase.PREPARE_PENDING: BrokerCheckpoint.REPLACEMENT_PREPARE_INTENT,
        B2aRecoveryPhase.PREPARED: BrokerCheckpoint.REPLACEMENT_PREPARED,
        B2aRecoveryPhase.SWITCH_PENDING: BrokerCheckpoint.SWITCH_INTENT,
        B2aRecoveryPhase.SWITCHED: BrokerCheckpoint.SWITCHED,
        B2aRecoveryPhase.CAS_PENDING: BrokerCheckpoint.REGISTRY_CAS_INTENT,
        B2aRecoveryPhase.COMMIT_PENDING: BrokerCheckpoint.FINALIZE_INTENT,
        B2aRecoveryPhase.ROLLBACK_PENDING: BrokerCheckpoint.ROLLBACK_INTENT,
        B2aRecoveryPhase.DEPROVISION_PENDING: BrokerCheckpoint.DEPROVISION_INTENT,
        B2aRecoveryPhase.DEPROVISIONED: BrokerCheckpoint.DEPROVISIONED,
        B2aRecoveryPhase.COMMITTED: BrokerCheckpoint.COMMITTED,
        B2aRecoveryPhase.ROLLED_BACK: BrokerCheckpoint.ROLLED_BACK,
        B2aRecoveryPhase.BLOCKED: BrokerCheckpoint.BLOCKED_DRIFT,
    }
    assert len(expected) == 17
    for phase, checkpoint in expected.items():
        assert checkpoint_for_b2a_phase(phase) is checkpoint
        assert b2a_phase_for_checkpoint(checkpoint) is phase


@pytest.mark.parametrize(
    "checkpoint,operation",
    [
        (BrokerCheckpoint.CREATE_INTENT, ChpbTransactionOperation.DEPROVISION),
        (
            BrokerCheckpoint.REPLACEMENT_PREPARE_INTENT,
            ChpbTransactionOperation.PROVISION,
        ),
        (BrokerCheckpoint.REPLACEMENT_PREPARED, ChpbTransactionOperation.DEPROVISION),
        (BrokerCheckpoint.DEPROVISION_INTENT, ChpbTransactionOperation.PROVISION),
        (BrokerCheckpoint.DEPROVISION_INTENT, ChpbTransactionOperation.REPLACE),
    ],
)
def test_validate_transaction_status_rejects_operation_checkpoint_mismatch(
    checkpoint, operation
):
    with pytest.raises(ChpbValidationError):
        validate_transaction_status(status(checkpoint=checkpoint, operation=operation))


def test_b2a_mapping_functions_are_exact_inverses():
    for phase in B2aRecoveryPhase:
        assert b2a_phase_for_checkpoint(checkpoint_for_b2a_phase(phase)) is phase
    for checkpoint in BrokerCheckpoint:
        assert (
            checkpoint_for_b2a_phase(b2a_phase_for_checkpoint(checkpoint)) is checkpoint
        )


def test_checkpoint_transition_table_accepts_only_documented_edges():
    allowed = {
        BrokerCheckpoint.CREATE_INTENT: {
            BrokerCheckpoint.STAGING_PINNED,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.STAGING_PINNED: {
            BrokerCheckpoint.POPULATE_PENDING,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.POPULATE_PENDING: {
            BrokerCheckpoint.POPULATE_PENDING,
            BrokerCheckpoint.PUBLISH_INTENT,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.PUBLISH_INTENT: {
            BrokerCheckpoint.PUBLISHED,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.PUBLISHED: {
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.REPLACEMENT_PREPARE_INTENT: {
            BrokerCheckpoint.REPLACEMENT_PREPARED,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.REPLACEMENT_PREPARED: {
            BrokerCheckpoint.SWITCH_INTENT,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.SWITCH_INTENT: {
            BrokerCheckpoint.SWITCHED,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.SWITCHED: {
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.REGISTRY_CAS_INTENT: {
            BrokerCheckpoint.FINALIZE_INTENT,
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.FINALIZE_INTENT: {
            BrokerCheckpoint.COMMITTED,
            BrokerCheckpoint.DEPROVISIONED,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.ROLLBACK_INTENT: {
            BrokerCheckpoint.ROLLED_BACK,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.DEPROVISION_INTENT: {
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerCheckpoint.DEPROVISIONED,
            BrokerCheckpoint.BLOCKED_DRIFT,
        },
        BrokerCheckpoint.DEPROVISIONED: {BrokerCheckpoint.DEPROVISIONED},
        BrokerCheckpoint.COMMITTED: {BrokerCheckpoint.COMMITTED},
        BrokerCheckpoint.ROLLED_BACK: {BrokerCheckpoint.ROLLED_BACK},
        BrokerCheckpoint.BLOCKED_DRIFT: {BrokerCheckpoint.BLOCKED_DRIFT},
    }
    for source in BrokerCheckpoint:
        for target in BrokerCheckpoint:
            assert is_checkpoint_transition_allowed(source, target) is (
                target in allowed[source]
            )


def _decision(status_value, obs):
    return decide_broker_recovery(status_value, obs)


@pytest.mark.parametrize(
    "checkpoint,obj,reg,index,action,next_checkpoint,result",
    [
        (
            BrokerCheckpoint.CREATE_INTENT,
            BrokerObjectState.ABSENT,
            BrokerRegistryState.NOT_APPLICABLE,
            0,
            BrokerRecoveryAction.CREATE_STAGING,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.CREATE_INTENT,
            BrokerObjectState.STAGING_EMPTY,
            BrokerRegistryState.NOT_APPLICABLE,
            0,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.STAGING_PINNED,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.STAGING_PINNED,
            BrokerObjectState.STAGING_EMPTY,
            BrokerRegistryState.NOT_APPLICABLE,
            0,
            BrokerRecoveryAction.POPULATE_NEXT,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.STAGING_PINNED,
            BrokerObjectState.STAGING_PREFIX,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.POPULATE_PENDING,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.POPULATE_PENDING,
            BrokerObjectState.STAGING_PREFIX,
            BrokerRegistryState.NOT_APPLICABLE,
            0,
            BrokerRecoveryAction.POPULATE_NEXT,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.POPULATE_PENDING,
            BrokerObjectState.STAGING_COMPLETE,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.PUBLISH_INTENT,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.PUBLISH_INTENT,
            BrokerObjectState.STAGING_COMPLETE,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PUBLISH_HOME,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.PUBLISH_INTENT,
            BrokerObjectState.FINAL_COMPLETE,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.PUBLISHED,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.PUBLISHED,
            BrokerObjectState.FINAL_COMPLETE,
            BrokerRegistryState.OLD,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.REPLACEMENT_PREPARE_INTENT,
            BrokerObjectState.REPLACEMENT_ORIGINAL,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PREPARE_REPLACEMENT,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.REPLACEMENT_PREPARED,
            BrokerObjectState.REPLACEMENT_PREPARED,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.SWITCH_INTENT,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.SWITCH_INTENT,
            BrokerObjectState.REPLACEMENT_PREPARED,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.SWITCH_REPLACEMENT,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.SWITCHED,
            BrokerObjectState.REPLACEMENT_SWITCHED,
            BrokerRegistryState.OLD,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerObjectState.FINAL_COMPLETE,
            BrokerRegistryState.OLD,
            1,
            BrokerRecoveryAction.CAS_REGISTRY,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.REGISTRY_CAS_INTENT,
            BrokerObjectState.FINAL_COMPLETE,
            BrokerRegistryState.CURRENT,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.FINALIZE_INTENT,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.FINALIZE_INTENT,
            BrokerObjectState.FINAL_COMPLETE,
            BrokerRegistryState.CURRENT,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.COMMITTED,
            BrokerResultCode.COMMITTED,
        ),
        (
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerObjectState.ROLLBACK_READY,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.ROLLBACK,
            None,
            BrokerResultCode.PENDING,
        ),
        (
            BrokerCheckpoint.ROLLBACK_INTENT,
            BrokerObjectState.ROLLED_BACK,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.ROLLED_BACK,
            BrokerResultCode.ROLLED_BACK,
        ),
        (
            BrokerCheckpoint.DEPROVISION_INTENT,
            BrokerObjectState.ABSENT,
            BrokerRegistryState.NOT_APPLICABLE,
            1,
            BrokerRecoveryAction.PERSIST_CHECKPOINT,
            BrokerCheckpoint.DEPROVISIONED,
            BrokerResultCode.COMMITTED,
        ),
    ],
)
def test_recovery_decision_covers_every_documented_crash_row(
    checkpoint, obj, reg, index, action, next_checkpoint, result
):
    total = max(1, index)
    old = status(checkpoint, observation(), total, operation_for_checkpoint(checkpoint))
    decision = _decision(old, observation(obj, reg, index))
    assert decision.action is action
    assert decision.next_checkpoint is next_checkpoint
    assert decision.result is result


def test_recovery_default_is_blocked_drift():
    decision = decide_broker_recovery(
        status(), observation(BrokerObjectState.DRIFT, BrokerRegistryState.FOREIGN, 0)
    )
    assert decision == RecoveryDecision(
        BrokerRecoveryAction.RETURN_BLOCKED,
        B2aRecoveryPhase.BLOCKED,
        BrokerCheckpoint.BLOCKED_DRIFT,
        BrokerResultCode.BLOCKED_DRIFT,
    )


def test_rollback_intent_absent_observation_is_not_terminal_rollback():
    decision = _decision(
        status(BrokerCheckpoint.ROLLBACK_INTENT),
        observation(BrokerObjectState.ABSENT, BrokerRegistryState.NOT_APPLICABLE, 1),
    )
    assert decision.action is BrokerRecoveryAction.RETURN_BLOCKED


def test_deprovision_intent_with_final_complete_not_applicable_is_blocked():
    status_value = status(
        BrokerCheckpoint.DEPROVISION_INTENT,
        observation(
            BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.NOT_APPLICABLE, 1
        ),
        1,
        ChpbTransactionOperation.DEPROVISION,
    )
    d = _decision(status_value, status_value.observation)
    assert d.action is BrokerRecoveryAction.RETURN_BLOCKED


def test_deprovision_requires_durable_cas_and_finalize_intents_before_removal():
    initial = status(
        BrokerCheckpoint.DEPROVISION_INTENT,
        observation(BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.CURRENT, 0),
        1,
        ChpbTransactionOperation.DEPROVISION,
    )

    assert decide_broker_recovery(initial, initial.observation) == RecoveryDecision(
        BrokerRecoveryAction.PERSIST_CHECKPOINT,
        B2aRecoveryPhase.CAS_PENDING,
        BrokerCheckpoint.REGISTRY_CAS_INTENT,
        BrokerResultCode.PENDING,
    )
    cas_intent = dataclasses.replace(
        initial,
        b2a_phase=B2aRecoveryPhase.CAS_PENDING,
        checkpoint=BrokerCheckpoint.REGISTRY_CAS_INTENT,
    )
    assert decide_broker_recovery(
        cas_intent,
        observation(
            BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.NOT_APPLICABLE, 0
        ),
    ) == RecoveryDecision(
        BrokerRecoveryAction.PERSIST_CHECKPOINT,
        B2aRecoveryPhase.COMMIT_PENDING,
        BrokerCheckpoint.FINALIZE_INTENT,
        BrokerResultCode.PENDING,
    )
    finalize_intent = dataclasses.replace(
        cas_intent,
        b2a_phase=B2aRecoveryPhase.COMMIT_PENDING,
        checkpoint=BrokerCheckpoint.FINALIZE_INTENT,
        observation=observation(
            BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.NOT_APPLICABLE, 0
        ),
    )
    assert decide_broker_recovery(
        finalize_intent, finalize_intent.observation
    ) == RecoveryDecision(
        BrokerRecoveryAction.DEPROVISION_HOME,
        None,
        None,
        BrokerResultCode.PENDING,
    )


def test_publish_intent_with_only_final_persists_published():
    d = decide_broker_recovery(
        status(BrokerCheckpoint.PUBLISH_INTENT),
        observation(
            BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.NOT_APPLICABLE, 1
        ),
    )
    assert d.next_checkpoint is BrokerCheckpoint.PUBLISHED


def test_publish_intent_with_staging_and_final_blocks():
    d = decide_broker_recovery(
        status(BrokerCheckpoint.PUBLISH_INTENT),
        observation(
            BrokerObjectState.STAGING_AND_FINAL, BrokerRegistryState.NOT_APPLICABLE, 1
        ),
    )
    assert d.action is BrokerRecoveryAction.RETURN_BLOCKED


def test_registry_foreign_generation_blocks():
    d = decide_broker_recovery(
        status(BrokerCheckpoint.REGISTRY_CAS_INTENT),
        observation(BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.FOREIGN, 1),
    )
    assert d.action is BrokerRecoveryAction.RETURN_BLOCKED


def test_population_index_is_monotonic_and_complete_before_publish():
    current = status(
        BrokerCheckpoint.POPULATE_PENDING,
        observation(
            BrokerObjectState.STAGING_PREFIX, BrokerRegistryState.NOT_APPLICABLE, 2
        ),
        3,
    )
    assert (
        decide_broker_recovery(
            current,
            observation(
                BrokerObjectState.STAGING_PREFIX, BrokerRegistryState.NOT_APPLICABLE, 3
            ),
        ).action
        is BrokerRecoveryAction.RETURN_BLOCKED
    )
    assert (
        decide_broker_recovery(
            current,
            observation(
                BrokerObjectState.STAGING_PREFIX, BrokerRegistryState.NOT_APPLICABLE, 0
            ),
        ).action
        is BrokerRecoveryAction.RETURN_BLOCKED
    )
    assert (
        decide_broker_recovery(
            current,
            observation(
                BrokerObjectState.STAGING_COMPLETE,
                BrokerRegistryState.NOT_APPLICABLE,
                3,
            ),
        ).next_checkpoint
        is BrokerCheckpoint.PUBLISH_INTENT
    )


def test_terminal_recovery_is_idempotent_only_for_exact_observation():
    committed = dataclasses.replace(
        status(
            BrokerCheckpoint.COMMITTED,
            observation(
                BrokerObjectState.FINAL_COMPLETE, BrokerRegistryState.CURRENT, 1
            ),
            1,
        ),
        terminal_result=BrokerResultCode.COMMITTED,
    )
    assert (
        decide_broker_recovery(committed, committed.observation).action
        is BrokerRecoveryAction.RETURN_COMMITTED
    )
    assert (
        decide_broker_recovery(
            committed,
            observation(BrokerObjectState.DRIFT, BrokerRegistryState.CURRENT, 1),
        ).action
        is BrokerRecoveryAction.RETURN_BLOCKED
    )


def test_terminal_recovery_is_idempotent_for_deprovision_only_at_absent_not_applicable():
    deprovisioned = dataclasses.replace(
        status(
            BrokerCheckpoint.DEPROVISIONED,
            observation(
                BrokerObjectState.ABSENT, BrokerRegistryState.NOT_APPLICABLE, 1
            ),
            1,
            operation=ChpbTransactionOperation.DEPROVISION,
        ),
        terminal_result=BrokerResultCode.COMMITTED,
    )
    assert (
        decide_broker_recovery(deprovisioned, deprovisioned.observation).action
        is BrokerRecoveryAction.RETURN_COMMITTED
    )
    assert (
        decide_broker_recovery(
            deprovisioned,
            observation(
                BrokerObjectState.STAGING_EMPTY, BrokerRegistryState.NOT_APPLICABLE, 1
            ),
        ).action
        is BrokerRecoveryAction.RETURN_BLOCKED
    )


def test_deprovision_commits_when_absent_is_observed():
    d = decide_broker_recovery(
        status(
            BrokerCheckpoint.DEPROVISION_INTENT,
            operation=ChpbTransactionOperation.DEPROVISION,
        ),
        observation(BrokerObjectState.ABSENT, BrokerRegistryState.NOT_APPLICABLE, 1),
    )
    assert d == RecoveryDecision(
        BrokerRecoveryAction.PERSIST_CHECKPOINT,
        B2aRecoveryPhase.DEPROVISIONED,
        BrokerCheckpoint.DEPROVISIONED,
        BrokerResultCode.COMMITTED,
    )


def test_deprovision_recovery_fails_closed_for_non_absent_terminal_state():
    current = status(
        BrokerCheckpoint.DEPROVISION_INTENT,
        operation=ChpbTransactionOperation.DEPROVISION,
    )
    assert (
        decide_broker_recovery(
            current,
            observation(
                BrokerObjectState.STAGING_EMPTY, BrokerRegistryState.NOT_APPLICABLE, 0
            ),
        ).action
        is BrokerRecoveryAction.RETURN_BLOCKED
    )
