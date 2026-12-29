from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import runpy
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from test_fleet_control_release_v2 import SPEC
from the_hive import fleet_v1_boot_owner as owner, queen_launch
from the_hive.codex_usage_credential_authority import ProfileCredentialBinding
from the_hive.dynamic_teamlead_a3_registry import RootFleetV2RegistryStore
from the_hive.fleet_registry import (
    AuthKind, FleetAccountV2, FleetRuntimePrincipalV2, FleetSnapshotV2,
    LimitState, Provider, RunnerKind, SecretState,
)
from the_hive.fleet_registry_v2_migration import _canonical_bytes
from the_hive.fleet_worker_credential_enrollment import (
    GeminiWorkerEnrollmentRequest,
    read_worker_credential_enrollments_locked,
    require_gemini_worker_enrollment_locked,
)


BACKEND = "known-account"
BINDING = "hmac-sha256:" + "a" * 64
ENROLLMENT = owner.WorkerCredentialEnrollment(
    "native-worker", "Worker_Profile", BINDING, "Worker_Meter", sha256(BACKEND.encode()).hexdigest(),
)


@pytest.fixture
def worker_authority(tmp_path, monkeypatch):
    directory = tmp_path / "state"
    directory.mkdir(mode=0o700)
    lock = directory / ".hive-state.lock"
    lock.touch(mode=0o600)
    account = FleetAccountV2(
        ENROLLMENT.account_id, "worker", Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION,
        SecretState.CONFIGURED, LimitState.READY, True, None, None, None, credential_binding_id=BINDING,
    )
    principal = FleetRuntimePrincipalV2(
        "tl-" + "a" * 32, account.account_id, ENROLLMENT.profile_id, BINDING, "teamleiterin", "persistent",
        account.provider, RunnerKind.CODEX_CLI, "gpt-6.2-sol", "low", True,
    )
    raw = _canonical_bytes(FleetSnapshotV2(2, 1, (account,), (), (principal,)))
    registry_path = directory / "registry.json"
    registry_path.write_bytes(raw)
    registry_path.chmod(0o600)
    info = lock.stat()
    registry = RootFleetV2RegistryStore(directory, expected_lock_identity=(info.st_dev, info.st_ino))
    authority = SimpleNamespace(
        registry=registry, pid1_root=7, operator_owner=(1000, 1000), teamlead_slots=(),
        gpt1_auth=SimpleNamespace(account_sha256="b" * 64), read_selected_pool_base=lambda raw: raw,
    )
    checks = []

    def qualify(entries):
        assert len(entries) == 1
        entry = entries[0]
        assert (entry.expected_backend_account_id, entry.access_verifier) == (BACKEND, 7)
        checks.append(entry)
        return ((entry.fleet_account_ref, ProfileCredentialBinding(entry.profile_id, BINDING)),)

    labels = {}
    monkeypatch.setattr(owner, "os", SimpleNamespace(
        geteuid=lambda: 0, getegid=lambda: 0,
        setxattr=lambda descriptor, name, value: labels.__setitem__((descriptor, name), value),
        getxattr=lambda descriptor, name: labels[descriptor, name],
    ))
    monkeypatch.setattr(owner.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_gid=uid, pw_dir="/operator"))
    monkeypatch.setattr(owner, "_lease_installed_worker_project_authority", lambda *a, **k: nullcontext(authority))
    monkeypatch.setattr(owner, "_worker_openai_access_verifier", lambda fd: fd)
    credentials = SimpleNamespace(_qualify_openai_profile_batch=qualify)
    monkeypatch.setattr(owner, "_lease_worker_credentials", lambda *a: nullcontext((Path("/usage"), credentials)))
    monkeypatch.setattr(queen_launch, "_usage_account_for_profile", lambda *a: ENROLLMENT.usage_account_id)
    monkeypatch.setattr(queen_launch, "_queen_usage_account", lambda *a: {"backend_account_id": BACKEND})
    return authority, registry_path, raw, checks


def _enroll(entry=ENROLLMENT):
    owner.enroll_installed_worker_credentials(SPEC, entry, deadline_ns=monotonic_ns() + 5_000_000_000)


def test_worker_renewal_accepts_only_a_matching_root_enrollment(worker_authority):
    authority, path, raw, checks = worker_authority
    profile = ProfileCredentialBinding(ENROLLMENT.profile_id, BINDING)
    with authority.registry._lease_current_snapshot():
        with pytest.raises(owner.root.RootSystemBusError, match="root_worker_renewal_backend_unverified"):
            owner._require_worker_renewal_backend(
                authority, ENROLLMENT.account_id, profile, ENROLLMENT.usage_account_id, BACKEND,
            )
    _enroll()
    _enroll()
    assert len(checks) == 2
    assert path.read_bytes() == raw
    with authority.registry._lease_current_snapshot():
        assert read_worker_credential_enrollments_locked(authority.registry) == (ENROLLMENT,)
        owner._require_worker_renewal_backend(
            authority, ENROLLMENT.account_id, profile, ENROLLMENT.usage_account_id, BACKEND,
        )
        for account, credential, meter, backend in (
            ("other", profile, ENROLLMENT.usage_account_id, BACKEND),
            (ENROLLMENT.account_id, replace(profile, binding_id="hmac-sha256:" + "c" * 64),
             ENROLLMENT.usage_account_id, BACKEND),
            (ENROLLMENT.account_id, profile, "another_meter", BACKEND),
            (ENROLLMENT.account_id, profile, ENROLLMENT.usage_account_id, "different-backend"),
        ):
            with pytest.raises(owner.root.RootSystemBusError, match="root_worker_renewal_backend_unverified"):
                owner._require_worker_renewal_backend(authority, account, credential, meter, backend)


def test_worker_renewal_agrees_between_broker_preflight_and_home_publication(worker_authority, monkeypatch):
    authority, _, _, _ = worker_authority
    renewed = ProfileCredentialBinding(ENROLLMENT.profile_id, "hmac-sha256:" + "d" * 64)
    original = replace(renewed, binding_id=BINDING)
    _enroll()
    checks = []

    def verify_access(qualification, binding):
        assert binding == renewed.binding_id
        checks.append(qualification.access_verifier)

    credentials = SimpleNamespace(
        _qualify_openai_profile_batch=lambda _: ((ENROLLMENT.account_id, renewed),),
        _lock=nullcontext(), _require_open=lambda: None, _managed_access_only_auth=verify_access,
    )
    usage = Path("/usage")
    monkeypatch.setattr(owner, "_lease_worker_credentials", lambda *a: nullcontext((usage, credentials)))
    assert owner.qualify_worker_credentials(
        SPEC, operator_home=Path("/operator"), operator_uid=1000, operator_gid=1000,
        require_broker=lambda: None, deadline_ns=monotonic_ns() + 5_000_000_000,
    ) == {ENROLLMENT.profile_id: renewed.binding_id}
    assert checks == [7]
    with authority.registry._lease_current_snapshot():
        profile, qualification = owner._worker_home_credential(
            authority, SimpleNamespace(
                usage_account_id=ENROLLMENT.usage_account_id, renewed_binding_id=renewed.binding_id,
            ), usage, 1000, ENROLLMENT.account_id, original,
        )
    assert profile == renewed
    assert qualification.expected_backend_account_id == BACKEND
    assert qualification.access_verifier == 7


@pytest.mark.parametrize("change", (
    {"registered_binding_id": "hmac-sha256:" + "c" * 64},
    {"usage_account_id": "another_meter"},
    {"backend_account_sha256": "d" * 64},
))
def test_worker_owner_rejects_operator_inputs_that_disagree_with_live_authority(worker_authority, change):
    authority, _, _, checks = worker_authority
    with pytest.raises(owner.root.RootSystemBusError, match="root_worker_credential_enrollment_unverified"):
        _enroll(replace(ENROLLMENT, **change))
    with authority.registry._lease_current_snapshot():
        assert read_worker_credential_enrollments_locked(authority.registry) == ()
    assert checks == []


def test_worker_owner_rejects_a_mismatched_private_document_pin(tmp_path, monkeypatch):
    script = Path(__file__).parents[1] / "scripts/the-hive-home-broker-release-v2"
    enroll = runpy.run_path(str(script))["_enroll_worker"]
    path = tmp_path / "enrollment.json"
    path.write_text("{}")
    path.chmod(0o600)

    def reject_import(_archives):
        pytest.fail("unapproved enrollment reached the native runtime")

    monkeypatch.setitem(enroll.__globals__, "_lease_approved_runtime", reject_import)
    with pytest.raises(ValueError):
        enroll(b"", {}, str(path), "0" * 64)


def test_gemini_enrollment_anchors_existing_account_without_rewriting_pool(worker_authority):
    authority, path, _, checks = worker_authority
    with authority.registry._lease_current_snapshot() as snapshot:
        account = FleetAccountV2(
            "gemini-project",
            "Gemini fixture",
            Provider.GEMINI_API,
            AuthKind.API_KEY,
            SecretState.CONFIGURED,
            LimitState.READY,
            True,
            None,
            None,
            None,
        )
        snapshot = replace(snapshot, accounts=(*snapshot.accounts, account))
    expected_pool = _canonical_bytes(snapshot)
    path.write_bytes(expected_pool)
    key = [b"fixture-gemini-key"]
    read_accounts = []

    def read_key(account_id):
        read_accounts.append(account_id)
        return key[0]

    authority.read_legacy_gemini_credential = read_key
    authority.read_legacy_gemini_quota = lambda: {
        "limits.json": None, "rate-limits.json": None, "usage.json": None,
    }

    def enroll(request):
        owner.enroll_installed_gemini_worker_credentials(
            SPEC, request, deadline_ns=monotonic_ns() + 5_000_000_000
        )

    with pytest.raises(
        owner.root.RootSystemBusError,
        match="root_worker_gemini_credential_enrollment_unverified",
    ):
        enroll(GeminiWorkerEnrollmentRequest("unregistered"))
    assert read_accounts == []

    request = GeminiWorkerEnrollmentRequest(account.account_id)
    enroll(request)
    enroll(request)
    receipt = path.with_name("worker-gemini-credential-enrollments.json")
    assert receipt.stat().st_mode & 0o777 == 0o600
    assert key[0] not in receipt.read_bytes()
    with authority.registry._lease_current_snapshot():
        binding = require_gemini_worker_enrollment_locked(
            authority.registry, account.account_id, key[0]
        )
        assert binding.startswith("hmac-sha256:")
        assert read_worker_credential_enrollments_locked(authority.registry) == ()

    previous_receipt = receipt.read_bytes()
    key[0] = b"updated-fixture-gemini-key"
    with pytest.raises(ValueError, match="worker_gemini_enrollment_conflict"):
        enroll(request)
    assert receipt.read_bytes() == previous_receipt
    with authority.registry._lease_current_snapshot():
        with pytest.raises(ValueError, match="worker_gemini_credential_unverified"):
            require_gemini_worker_enrollment_locked(
                authority.registry, account.account_id, key[0]
            )

    enroll(replace(request, expected_binding_id=binding))
    with authority.registry._lease_current_snapshot():
        rotated = require_gemini_worker_enrollment_locked(
            authority.registry, account.account_id, key[0]
        )
    assert rotated != binding
    assert path.read_bytes() == expected_pool
    assert checks == []


@pytest.mark.parametrize(
    "condition",
    (
        "ready", "expired_limit", "expired_registry_limit", "limit_elapsed_during_probe", "limited",
        "rejected_response", "empty_output_limit", "provider_429", "accounting_failed",
    ),
)
def test_gemini_enrollment_qualifies_only_an_explicit_metered_request(worker_authority, monkeypatch, condition):
    from the_hive import fleet_gemini_worker_evidence as evidence, fleet_runners
    from the_hive.fleet_service import FleetRateLimitError, FleetService

    authority, path, _, _ = worker_authority
    registry = authority.registry
    expired = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    expired_limit = condition in ("expired_limit", "expired_registry_limit")
    probe_succeeds = expired_limit or condition in ("ready", "limit_elapsed_during_probe")
    account = FleetAccountV2(
        "the-hive-1", "Fixture", Provider.GEMINI_API, AuthKind.API_KEY, SecretState.CONFIGURED,
        LimitState.LIMITED if expired_limit or condition == "limited" else LimitState.UNKNOWN, True,
        (datetime.now(UTC) + timedelta(minutes=5)).isoformat() if condition == "limited" else
        expired if expired_limit else None, None, "provider_429" if expired_limit else None,
    )
    with registry._lease_current_snapshot() as snapshot:
        snapshot = replace(snapshot, accounts=(*snapshot.accounts, account))
    expected_pool = _canonical_bytes(snapshot)
    path.write_bytes(expected_pool)
    authority.read_legacy_gemini_credential = lambda account_id: b"fixture-gemini-key"
    imported_limits = None
    if condition == "expired_limit":
        imported_limits = evidence._quota_document({
            account.account_id: {
                "reset_at_utc": expired, "reason": "provider_429",
            },
        }, 1)
    authority.read_legacy_gemini_quota = lambda: {
        "limits.json": imported_limits, "rate-limits.json": None, "usage.json": None,
    }
    calls = []

    def generate(secret, *, model, reasoning, timeout_seconds):
        assert secret == "fixture-gemini-key"
        assert (model, reasoning) == ("gemini-3.1-flash-lite", "low")
        assert 0 < timeout_seconds <= 10
        # Another owner can read the durable reservation while the provider call runs.
        with registry._lease_current_snapshot():
            ledgers = evidence._quota_documents_locked(registry)
        claim = json.loads(ledgers["rate-limits.json"])["accounts"][account.account_id]
        assert claim["in_flight"] == claim["models"][model]["in_flight"]
        if condition == "limit_elapsed_during_probe":
            with registry._state.existing_pinned_locked(registry._lock_identity, exclusive=True):
                limits = evidence._quota_document({
                    account.account_id: {"reset_at_utc": datetime.now(UTC).isoformat(), "reason": "provider_429"},
                }, 1)
                registry._state._replace_private_bytes_locked(evidence._LIMITS, limits)
        calls.append(True)
        if condition == "provider_429":
            raise fleet_runners.FleetRunnerError("account_limited")
        if condition == "empty_output_limit":
            return {
                "candidates": [{"finishReason": "MAX_TOKENS"}],
                "usageMetadata": {"promptTokenCount": 4, "thoughtsTokenCount": 256},
            }
        return {
            "candidates": [{
                "finishReason": "MAX_TOKENS" if condition == "rejected_response" else "STOP",
                "content": {"role": "model", "parts": [{"text": "OK"}]},
            }],
            "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 1, "thoughtsTokenCount": 2},
        }

    monkeypatch.setattr(fleet_runners, "generate_gemini_worker_qualification", generate)
    request = GeminiWorkerEnrollmentRequest(account.account_id)

    def enroll(entry):
        return owner.enroll_installed_gemini_worker_credentials(
            SPEC, entry, deadline_ns=monotonic_ns() + 10_000_000_000,
        )

    assert enroll(request) is None
    assert calls == []
    with pytest.raises(ValueError, match="worker_gemini_enrollment_invalid"):
        replace(request, probe_model="gemini-3.1-flash-lite")
    requested = replace(request, probe_model="gemini-3.1-flash-lite", probe_reasoning="low")
    if condition == "accounting_failed":
        def fail_accounting(*_args, **_kwargs):
            raise OSError("fixture disk write failed")

        monkeypatch.setattr(FleetService, "record_gemini_provider_response", fail_accounting)
    if condition == "limited":
        with pytest.raises(FleetRateLimitError, match="gemini_account_limited"):
            enroll(requested)
        assert calls == []
    elif probe_succeeds:
        proof = enroll(requested)
        assert (proof.selection.account_id, proof.selection.model, proof.selection.reasoning) == (
            account.account_id, requested.probe_model, requested.probe_reasoning,
        )
        assert enroll(requested) == proof
    elif condition in ("rejected_response", "empty_output_limit"):
        with pytest.raises(fleet_runners.FleetRunnerError, match="^gemini_worker_probe_output_limit$"):
            enroll(requested)
    else:
        with pytest.raises((fleet_runners.FleetRunnerError, OSError)):
            enroll(requested)
    assert len(calls) == int(condition != "limited")
    with registry._lease_current_snapshot():
        proofs = evidence._read_proofs_locked(registry)
        ledgers = evidence._quota_documents_locked(registry)
    assert len(proofs) == int(probe_succeeds)
    assert path.read_bytes() == expected_pool
    if expired_limit:
        from the_hive.worker_model_resolution import qualified_gemini_worker_routes

        with registry._state.existing_pinned_locked(registry._lock_identity, exclusive=True):
            current = evidence._decode_pool_snapshot(registry._read_bytes())
            assert current == snapshot
            rate = json.loads(ledgers["rate-limits.json"])["accounts"]
            state = rate[account.account_id]
            state["next_allowed_at_utc"] = expired
            state["models"][requested.probe_model]["next_allowed_at_utc"] = expired
            registry._state._replace_private_bytes_locked(evidence._RATE, evidence._quota_document(rate, 2))
            routes = evidence.read_root_gemini_routes(registry, current)
        assert len(routes) == 1
        assert qualified_gemini_worker_routes(
            current, routes, datetime.now(UTC), enrolled_bindings={account.account_id: proof.selection.credential_binding_id},
        ) == routes
        older = replace(routes[0], observed_at=datetime.fromisoformat(expired) - timedelta(seconds=1))
        assert not qualified_gemini_worker_routes(
            current, (older,), datetime.now(UTC), enrolled_bindings={account.account_id: proof.selection.credential_binding_id},
        )
    recorded = json.loads(ledgers["usage.json"])["accounts"].get(account.account_id, [])
    assert len(recorded) == int(condition not in ("limited", "accounting_failed"))
    if probe_succeeds or condition == "rejected_response":
        assert (recorded[0]["input_tokens"], recorded[0]["output_tokens"], recorded[0]["status"]) == (4, 3, "probe")
    if condition == "empty_output_limit":
        assert (recorded[0]["input_tokens"], recorded[0]["output_tokens"], recorded[0]["status"]) == (4, 256, "probe")
    if condition in ("expired_limit", "limit_elapsed_during_probe"):
        assert account.account_id not in json.loads(ledgers["limits.json"])["accounts"]
    if condition != "limited":
        rate = json.loads(ledgers["rate-limits.json"])["accounts"][account.account_id]
        assert (rate["in_flight"] is not None) == (condition == "accounting_failed")
        assert (rate["models"][requested.probe_model]["cooldown_until_utc"] is not None) == (condition == "provider_429")


@pytest.mark.parametrize("condition", ("fresh", "resume", "conflict", "corrupt"))
def test_root_quota_initializes_from_legacy_without_resetting_current_usage(worker_authority, condition):
    from the_hive import fleet_gemini_worker_evidence as evidence

    authority, path, _, _ = worker_authority
    registry = authority.registry
    account = FleetAccountV2(
        "the-hive-1", "Fixture", Provider.GEMINI_API, AuthKind.API_KEY,
        SecretState.CONFIGURED, LimitState.READY, True, None, None, None,
    )
    with registry._lease_current_snapshot() as snapshot:
        snapshot = replace(snapshot, accounts=(*snapshot.accounts, account))
    expected_pool = _canonical_bytes(snapshot)
    path.write_bytes(expected_pool)
    now = datetime.now(UTC)
    lease_deadline = (now + timedelta(minutes=3)).isoformat()
    rate = {
        "next_allowed_at_utc": now.isoformat(),
        "cooldown_until_utc": lease_deadline,
        "in_flight": {"reservation_id": "a" * 32, "expires_at_utc": lease_deadline},
        "consecutive_429": 2,
    }
    usage = {"at_utc": now.isoformat(), "model": "gemini-3.1-flash-lite", "input_tokens": 15, "status": "completed"}
    legacy = {
        "limits.json": None,
        "rate-limits.json": json.dumps({
            "schema_version": 1, "accounts": {account.account_id: rate},
        }).encode(),
        "usage.json": json.dumps({
            "schema_version": 1, "accounts": {account.account_id: [usage]},
        }).encode(),
    }
    if condition == "corrupt":
        legacy["usage.json"] = b"invalid"
    reads = []

    def read_old():
        reads.append(True)
        return legacy

    def publish(source=read_old):
        evidence.initialize_root_gemini_quota_locked(
            registry, snapshot, read_legacy=source, prepare_staged=lambda _: None,
        )

    with registry._state.existing_pinned_locked(registry._lock_identity, exclusive=True):
        if condition in {"conflict", "resume"}:
            initial = evidence._quota_document(
                {"other": {"reset_at_utc": None, "reason": "manual"}} if condition == "conflict" else {}, 1,
            )
            registry._state._replace_private_bytes_locked(evidence._LIMITS, initial)
        if condition in {"corrupt", "conflict"}:
            with pytest.raises(ValueError):
                publish()
            assert not (path.parent / evidence._USAGE).exists()
            assert not (path.parent / evidence._RATE).exists()
            return
        publish()
        stored = evidence._quota_documents_locked(registry)
        assert json.loads(stored["rate-limits.json"])["accounts"][account.account_id] == rate | {"models": {}}
        assert json.loads(stored["usage.json"])["accounts"][account.account_id][0]["input_tokens"] == 15
        updated = evidence._quota_document({account.account_id: [usage | {"input_tokens": 35}]}, 1)
        registry._state._replace_private_bytes_locked(evidence._USAGE, updated)
        publish(lambda: pytest.fail("the active V2 counters must not be reimported"))
        assert evidence._quota_documents_locked(registry)["usage.json"] == updated
        assert reads == [True]
    assert path.read_bytes() == expected_pool


@pytest.mark.parametrize("condition", ("ready", "unknown_proven", "no_baseline", "quota_used", "stale", "rotated", "bad_quota"))
def test_native_gemini_route_requires_exact_model_proof_and_current_quota(worker_authority, condition, monkeypatch):
    from the_hive import fleet_gemini_worker_evidence as evidence
    from the_hive.fleet_home_broker_protocol import AgentStartGeminiSelection
    from the_hive.fleet_service import FleetRateLimitError, FleetSecretError
    from the_hive.fleet_worker_credential_enrollment import publish_gemini_worker_enrollment_locked

    authority, path, _, _ = worker_authority
    registry = authority.registry
    account = FleetAccountV2(
        "the-hive-1", "Fixture", Provider.GEMINI_API, AuthKind.API_KEY,
        SecretState.CONFIGURED, LimitState.UNKNOWN if condition == "unknown_proven" else LimitState.READY,
        True, None, None, None,
    )
    with registry._lease_current_snapshot() as snapshot:
        snapshot = replace(snapshot, accounts=(*snapshot.accounts, account))
    expected_pool = _canonical_bytes(snapshot)
    path.write_bytes(expected_pool)
    now = datetime.now(UTC)
    observed = now - timedelta(seconds=901 if condition == "stale" else 1)
    key = b"fixture-gemini-key"
    model = "gemini-3.1-flash-lite"
    with registry._state.existing_pinned_locked(registry._lock_identity, exclusive=True):
        publish_gemini_worker_enrollment_locked(
            registry, GeminiWorkerEnrollmentRequest(account.account_id), key,
            prepare_staged=lambda _: None,
        )
        binding = require_gemini_worker_enrollment_locked(registry, account.account_id, key)
        selection = AgentStartGeminiSelection(account.account_id, binding, model, "low")
        proof = evidence.GeminiWorkerModelProof(selection, observed)
        evidence.publish_gemini_worker_model_proof_locked(
            registry, proof, now=observed, prepare_staged=lambda _: None,
        )
        if condition != "no_baseline":
            events = [{
                "at_utc": observed.isoformat(), "model": model, "input_tokens": 4_000_000,
                "status": "completed",
            }] if condition == "quota_used" else []
            usage = json.dumps({"schema_version": 1, "accounts": {account.account_id: events}}).encode()
            rate = b"invalid rate data" if condition == "bad_quota" else b'{"schema_version":2,"accounts":{}}'
            registry._state._replace_private_bytes_locked(evidence._USAGE, usage)
            registry._state._replace_private_bytes_locked(evidence._RATE, rate)
            registry._state._replace_private_bytes_locked(
                evidence._LIMITS, b'{"schema_version":1,"accounts":{}}',
            )
        if condition == "rotated":
            publish_gemini_worker_enrollment_locked(
                registry, GeminiWorkerEnrollmentRequest(account.account_id, binding),
                b"replacement-fixture-key", prepare_staged=lambda _: None,
            )
    with registry._lease_current_snapshot() as current:
        routes = evidence.read_root_gemini_routes(registry, current)
    if condition in ("ready", "unknown_proven"):
        (route,) = routes
        assert (route.account_id, route.model, route.credential_binding_id, route.reasoning) == (
            account.account_id, model, binding, "low",
        )
        assert route.expires_at == observed + timedelta(minutes=15)
        key_reads = []
        current_key = key

        def read_key(account_id):
            key_reads.append(account_id)
            return current_key

        quota = evidence.root_gemini_quota_service(
            registry, selection, read_legacy_key=read_key, prepare_staged=lambda _: None,
        )
        with pytest.raises(FleetRateLimitError, match="gemini_credential_unverified"):
            quota.reserve_gemini_request(account.account_id, model="gemini-3-flash", pool_credential_binding_id=binding)
        assert key_reads == []
        reservation = quota.reserve_gemini_request(
            account.account_id, model=model, pool_credential_binding_id=binding,
        )
        with registry._lease_current_snapshot() as current:
            assert evidence.read_root_gemini_routes(registry, current) == ()
        with pytest.raises(FleetSecretError, match="gemini_reservation_unavailable"):
            quota.read_gemini_pool_secret(replace(reservation, reservation_id="0" * 32))
        assert key_reads == []
        assert quota.read_gemini_pool_secret(reservation) == key.decode("ascii")
        if condition == "ready":
            from the_hive.fleet_registry import FleetDynamicWorkerPrincipalV2
            from the_hive.fleet_worker_credential_enrollment import gemini_worker_account_digest
            from the_hive.worker_spawn_ledger import SpawnPhase

            worker = FleetDynamicWorkerPrincipalV2(
                principal_id="dw-" + "7" * 32, ticket_id="ticket-gemini", ticket_ledger_revision=1,
                ticket_fence_epoch=1, ticket_resolution_generation=1, ticket_policy_digest="policy",
                ticket_policy_generation=1, capability_binding_digest="capability",
                resolution_decision_digest="resolution", resolver_offer_generation="offer",
                lease_binding_reference=None, class_id="arbeitsbiene", lifecycle="ephemeral",
                model=model, reasoning="low", enabled=True, resolution_evidence=None,
                reservation_lease_binding_reference=None, reservation_account_binding_digest=None,
                reservation_profile_binding_digest=None,
            )
            credential_order = evidence.GeminiWorkerCredentialOrder(
                SPEC, worker.principal_id, worker.ticket_id, selection,
                reservation.reservation_id, reservation.expires_at_utc,
            )
            assert evidence.GeminiWorkerCredentialOrder.decode(credential_order.encode()) == credential_order
            ticket = SimpleNamespace(
                ticket_id=worker.ticket_id, phase=SpawnPhase.START_GRANTED,
                account_binding_digest=gemini_worker_account_digest(selection),
            )
            with monkeypatch.context() as native:
                native.setattr(authority, "read_legacy_gemini_credential", read_key, raising=False)
                native.setattr(evidence, "_decode_pool_snapshot", lambda _raw: replace(
                    snapshot, runtime_principals=(worker,),
                ))
                native.setattr(registry, "_worker_answer_ticket_locked", lambda _ticket_id: (ticket, ticket))
                native.setattr(evidence, "worker_registry_intent_matches", lambda *args: args == (worker, ticket, ticket))
                encode_snapshot = evidence.fleet_document
                native.setattr(evidence, "fleet_document", lambda current: encode_snapshot(
                    replace(current, runtime_principals=()),
                ))

                def read_native(order):
                    return owner.read_running_gemini_credential_once(
                        order.encode(), require_broker=lambda: None, deadline_ns=monotonic_ns() + 5_000_000_000,
                    )

                with pytest.raises(FleetSecretError, match="gemini_credential_unverified"):
                    read_native(credential_order)
                ticket.phase = SpawnPhase.RUNNING
                native.setattr(evidence, "_fresh_gemini_proofs_locked", lambda *args: ())
                with registry._lease_current_snapshot() as current:
                    assert evidence.read_root_gemini_routes(registry, current) == ()
                with pytest.raises(FleetSecretError, match="gemini_reservation_unavailable"):
                    read_native(replace(credential_order, reservation_id="0" * 32))
                assert key_reads == [account.account_id]
                assert read_native(credential_order) == key
                ticket.phase = SpawnPhase.DRAINING
                with pytest.raises(FleetSecretError, match="gemini_credential_unverified"):
                    read_native(credential_order)
        current_key = b"unexpected-key"
        with pytest.raises(FleetSecretError, match="gemini_credential_unverified"):
            quota.read_gemini_pool_secret(reservation)
        assert key_reads == [account.account_id] * (3 if condition == "ready" else 2)
        quota.record_gemini_usage(
            account.account_id, model=model, input_tokens=7, output_tokens=3, include_status=False,
        )
        quota.release_gemini_request(reservation, outcome="completed")
        with registry._lease_current_snapshot():
            ledgers = evidence._quota_documents_locked(registry)
        rate = json.loads(ledgers["rate-limits.json"])["accounts"][account.account_id]
        assert rate["in_flight"] is None
        assert rate["models"][model]["in_flight"] is None
        (usage,) = json.loads(ledgers["usage.json"])["accounts"][account.account_id]
        assert (usage["input_tokens"], usage["output_tokens"], usage["model"]) == (7, 3, model)
    else:
        assert not routes
    assert key not in (path.parent / evidence._PROOFS).read_bytes()
    assert path.read_bytes() == expected_pool
