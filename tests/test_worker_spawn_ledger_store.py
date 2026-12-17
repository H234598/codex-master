from __future__ import annotations

import json
import multiprocessing
import os
import stat
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from pathlib import Path

import pytest

from test_dynamic_worker_coordinator import _build_harness
from the_hive import fleet_v1_boot_owner, worker_spawn_ledger
from the_hive.dynamic_teamlead_a3_registry import RootFleetV2RegistryStore
from the_hive.dynamic_worker_start import start_reserved_worker
from the_hive.fleet_registry import (
    AuthKind,
    FleetAccountV2,
    FleetSnapshot,
    LimitState,
    Provider,
    SecretState,
    fleet_document,
    worker_registry_row_digest,
)
from the_hive.fleet_registry_v2_migration import _canonical_bytes
from the_hive.hive.state import HiveStateStore
from the_hive.runtime_account_allocator import _lease_binding_reference_from_document
from the_hive.worker_resume import CapsuleGeneration, WorkerResumeCapsuleV2
from the_hive.worker_spawn_ledger import (
    FenceEpoch,
    LedgerRevision,
    SpawnDenied,
    SpawnLedgerStateV2,
    SpawnPhase,
    WorkerSpawnLedger,
)
from the_hive.worker_spawn_ledger_store import (
    WorkerSpawnLedgerStore,
    WorkerSpawnLedgerStoreError,
    _encode_state,
)


_LOCK = ".hive-state.lock"
_LEDGER = "worker-spawn-ledger.json"
_SPAWN_READY_TIMEOUT_SECONDS = 90


def _write_private(path: Path, payload: bytes) -> None:
    path.write_bytes(payload)
    path.chmod(0o600)


def _identity(path: Path) -> tuple[int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino


@pytest.fixture
def state_root(tmp_path):
    root = tmp_path / "existing-private-state"
    root.mkdir(mode=0o700)
    _write_private(root / _LOCK, b"")
    # Provisioning belongs to the owner. The store opens only existing state.
    _write_private(
        root / _LEDGER,
        b'{"consumed_capsule_digests":[],"failure_journals":[],"registry_intents":[],'
        b'"schema_version":2,"state_revision":0,"tickets":[],"used_lease_binding_references":[]}\n',
    )
    return root


def _store(root):
    return WorkerSpawnLedgerStore(root, expected_lock_identity=_identity(root / _LOCK))


def _next(state, **changes):
    return replace(
        state, state_revision=LedgerRevision(state.state_revision.value + 1), **changes
    )


def _requested(ticket, request_id):
    return replace(
        ticket,
        ticket_id=f"ticket:{request_id}",
        request_id=request_id,
        ledger_revision=LedgerRevision(1),
        phase=SpawnPhase.REQUESTED,
        claimed_by_principal_id=None,
    )


def test_durable_store_runs_b5_and_confirmed_quarantine_with_exact_tickets(state_root):
    harness = _build_harness()
    _write_private(state_root / _LEDGER, _encode_state(harness.backend.read()))
    store = _store(state_root)
    harness.backend = store
    harness.ledger = WorkerSpawnLedger(
        state_port=store,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )
    harness.port = harness.restart_port()
    ticket = harness.ledger.read(harness.ticket.request_id)
    assert ticket == harness.ticket and ticket is not harness.ticket
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        harness.port.coordinate(replace(ticket), harness.carrier)
    assert harness.registry.cas_calls == 0

    # A different instance adds another request while the first ticket is current.
    other = _store(state_root)
    current = other.read()
    unrelated = _requested(ticket, "unrelated-request")
    assert other.compare_and_swap(
        current.state_revision, _next(current, tickets=current.tickets + (unrelated,))
    )
    assert harness.ledger.read(ticket.request_id) is ticket

    receipt = harness.port.coordinate(ticket, harness.carrier)
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        harness.port.quarantine_unknown_or_started(ticket)
    assert (
        harness.port.quarantine_unknown_or_started(receipt)["status"] == "QUARANTINED"
    )
    state = _store(state_root).read()
    assert state.tickets[0].phase is SpawnPhase.QUARANTINED
    assert (
        state.tickets[0].lease_binding_reference
        == state.used_lease_binding_references[0]
    )
    assert state.registry_intents[0].ticket_id == state.failure_journals[0].ticket_id
    assert harness.registry.cas_calls == 1
    assert harness.home_cleanup_calls == harness.adapter.releases == 0
    data = (state_root / _LEDGER).read_bytes()
    assert all(
        word not in data
        for word in (b"secret", b"profile", b"prompt", b"credential", b"capacity")
    )


def test_canonical_identity_survives_copy_on_unrelated_cas_but_cannot_be_replayed(
    state_root,
):
    store = _store(state_root)
    ticket = _requested(_build_harness().ticket, "initial-request")
    initial = store.read()
    assert store.compare_and_swap(
        initial.state_revision, _next(initial, tickets=(ticket,))
    )
    assert store.read().tickets[0] is ticket

    current = store.read()
    copied = replace(ticket)
    other = _requested(ticket, "second-request")
    assert store.compare_and_swap(
        current.state_revision, _next(current, tickets=(copied, other))
    )
    assert store.read().tickets[0] is ticket
    assert store.read().tickets[1] is other

    latest = store.read()
    advanced = replace(
        ticket,
        ledger_revision=LedgerRevision(2),
        phase=SpawnPhase.CLAIMED,
        claimed_by_principal_id=ticket.authorized_teamlead_id,
    )
    winner = _store(state_root)
    assert winner.compare_and_swap(
        latest.state_revision, _next(latest, tickets=(advanced, other))
    )
    assert not store.compare_and_swap(latest.state_revision, _next(latest))
    new = store.read()
    assert new.tickets[0] == advanced and new.tickets[0] is not advanced
    assert new.tickets[1] is other
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        store.compare_and_swap(new.state_revision, _next(new, tickets=(ticket, other)))

    # Replacing the named ledger with previously observed state cannot restore old identity.
    _write_private(state_root / _LEDGER, _encode_state(latest))
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()


def test_external_commit_after_lock_exit_cannot_make_old_identity_current(
    state_root, monkeypatch
):
    store = _store(state_root)
    other = _store(state_root)
    initial = store.read()
    ticket = _requested(_build_harness().ticket, "racing-request")
    acquire = HiveStateStore.existing_pinned_locked

    @contextmanager
    def interleave(self, identity, *, exclusive=False):
        with acquire(self, identity, exclusive=exclusive):
            yield
        if self is store._state and exclusive:
            durable = other.read()
            assert durable.tickets[0] == ticket and durable.tickets[0] is not ticket
            claimed = replace(
                durable.tickets[0],
                ledger_revision=LedgerRevision(2),
                phase=SpawnPhase.CLAIMED,
                claimed_by_principal_id=ticket.authorized_teamlead_id,
            )
            assert other.compare_and_swap(
                durable.state_revision, _next(durable, tickets=(claimed,))
            )

    monkeypatch.setattr(HiveStateStore, "existing_pinned_locked", interleave)
    assert store.compare_and_swap(
        initial.state_revision, _next(initial, tickets=(ticket,))
    )
    observed = store.read()
    assert observed.state_revision == LedgerRevision(2)
    assert observed.tickets[0].phase is SpawnPhase.CLAIMED
    assert observed.tickets[0] is not ticket
    assert store.read().tickets[0] is observed.tickets[0]


def _race_process(root, name, barrier, results):
    store = _store(root)
    state = store.read()
    ticket = _requested(_build_harness().ticket, name)
    barrier.wait(timeout=_SPAWN_READY_TIMEOUT_SECONDS)
    committed = store.compare_and_swap(
        state.state_revision, _next(state, tickets=(ticket,))
    )
    results.put((os.getpid(), name, committed))


def test_two_separate_processes_race_one_exact_cas(state_root):
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(3)
    results = context.Queue()
    children = [
        context.Process(target=_race_process, args=(state_root, name, barrier, results))
        for name in ("left", "right")
    ]
    try:
        for child in children:
            child.start()
        # Both interpreters must read the same revision before the CAS result timeout starts.
        barrier.wait(timeout=_SPAWN_READY_TIMEOUT_SECONDS)
        observed = [results.get(timeout=15), results.get(timeout=15)]
        for child in children:
            child.join(timeout=10)
            assert child.exitcode == 0
    finally:
        for child in children:
            if child.is_alive():
                child.kill()
                child.join(timeout=10)
        results.close()
        results.join_thread()

    assert len({pid for pid, _, _ in observed}) == 2
    [winner] = [name for _, name, committed in observed if committed]
    stored = _store(state_root).read()
    assert stored.state_revision == LedgerRevision(1)
    assert [ticket.request_id for ticket in stored.tickets] == [winner]


@pytest.mark.parametrize(
    "change",
    [
        lambda data: b'{"schema_version":2,' + data[1:],
        lambda data: data.replace(b'"schema_version":2', b'"schema_version":true'),
        lambda data: data.replace(
            b'"state_revision":0', b'"state_revision":9223372036854775808'
        ),
        lambda data: data.replace(b'"state_revision":0', b'"state_revision":1.0'),
        lambda data: data.replace(b'"state_revision":0', b'"state_revision":NaN'),
        lambda data: b'{"prompt":"unscoped",' + data[1:],
        lambda data: b" " * (4 * 1024 * 1024 + 1),
    ],
)
def test_corrupt_state_is_never_reset(state_root, change):
    file = state_root / _LEDGER
    bad = change(file.read_bytes())
    _write_private(file, bad)
    store = _store(state_root)
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))
    assert file.read_bytes() == bad


def test_missing_symlink_and_replaced_lock_fail_closed(state_root):
    lock = state_root / _LOCK
    file = state_root / _LEDGER
    store = _store(state_root)
    file.unlink()
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))
    assert not file.exists()

    target = state_root / "independent-state.json"
    initial = _encode_state(SpawnLedgerStateV2.empty())
    _write_private(target, initial)
    file.symlink_to(target)
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))
    assert target.read_bytes() == initial

    file.unlink()
    _write_private(file, initial)
    lock.rename(state_root / "original.lock")
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    assert not lock.exists()
    _write_private(lock, b"")
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    assert file.read_bytes() == initial


@pytest.mark.parametrize("fail_at", ["parent_fsync", "lock_exit"])
def test_failed_confirmation_does_not_adopt_replacement_or_retry(
    state_root, monkeypatch, fail_at
):
    store = _store(state_root)
    initial = store.read()
    ticket = _requested(_build_harness().ticket, "possibly-published")
    replaces = []
    real_replace = os.replace

    def track_replace(source, target, **kwargs):
        replaces.append(target)
        return real_replace(source, target, **kwargs)

    monkeypatch.setattr(os, "replace", track_replace)
    with monkeypatch.context() as during_write:
        if fail_at == "parent_fsync":
            real_fsync = os.fsync

            def fail_directory(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("fsync uncertain")
                return real_fsync(fd)

            during_write.setattr(os, "fsync", fail_directory)
        else:
            acquire = HiveStateStore.existing_pinned_locked

            @contextmanager
            def reject_exit(self, identity, *, exclusive=False):
                with acquire(self, identity, exclusive=exclusive):
                    yield
                raise OSError("lock exit uncertain")

            during_write.setattr(HiveStateStore, "existing_pinned_locked", reject_exit)

        with pytest.raises(WorkerSpawnLedgerStoreError, match="write_unconfirmed"):
            store.compare_and_swap(
                initial.state_revision, _next(initial, tickets=(ticket,))
            )

    assert replaces == [_LEDGER]
    observed = store.read()
    assert observed.tickets[0] == ticket and observed.tickets[0] is not ticket
    assert store.read().tickets[0] is observed.tickets[0]
    assert not store.compare_and_swap(
        initial.state_revision, _next(initial, tickets=(ticket,))
    )
    assert replaces == [_LEDGER]


def test_resume_and_lease_tombstones_survive_fresh_process_scope_and_cannot_be_removed(
    state_root,
):
    one = "sha256:" + "1" * 64
    two = "sha256:" + "2" * 64
    ref = _lease_binding_reference_from_document(two)
    source = replace(
        _build_harness().ticket,
        phase=SpawnPhase.CHECKPOINTED,
        ledger_revision=LedgerRevision(7),
        lease_binding_reference=ref,
        account_binding_digest=two,
        resume_capsule_digest=one,
        resume_capsule_generation=CapsuleGeneration(3),
    )
    harness = _build_harness()
    _write_private(
        state_root / _LEDGER,
        _encode_state(SpawnLedgerStateV2(LedgerRevision(7), (source,), (), (ref,))),
    )
    store = _store(state_root)
    ledger = WorkerSpawnLedger(
        state_port=store,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )
    capsule = WorkerResumeCapsuleV2(
        schema_version=2,
        capsule_digest=one,
        capsule_generation=CapsuleGeneration(3),
        bee_digest="sha256:" + "3" * 64,
        session_digest="sha256:" + "4" * 64,
        topic_digest=source.topic_digest,
        policy_digest=source.policy_digest,
        account_binding_digest=two,
    )
    binding = {
        "new_fence_epoch": FenceEpoch(7),
        "expected_revision": source.ledger_revision,
        "expected_capsule_generation": capsule.capsule_generation,
        "teamlead": harness.teamlead,
    }
    ledger.claim_resume_capsule(
        source, capsule, new_request_id="resumed-request", **binding
    )

    reopened = _store(state_root)
    observed = reopened.read()
    assert observed == store.read()
    assert observed.tickets[1].source_resume_capsule_generation == CapsuleGeneration(3)
    resumed_ledger = WorkerSpawnLedger(
        state_port=reopened,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )
    with pytest.raises(SpawnDenied, match="resume capsule already consumed"):
        resumed_ledger.claim_resume_capsule(
            observed.tickets[0], capsule, new_request_id="replayed-request", **binding
        )
    for changes in (
        {"consumed_capsule_digests": ()},
        {"used_lease_binding_references": ()},
    ):
        with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
            store.compare_and_swap(observed.state_revision, _next(observed, **changes))
    assert json.loads((state_root / _LEDGER).read_bytes())[
        "consumed_capsule_digests"
    ] == [one]


def _ledger_on(store, harness):
    return WorkerSpawnLedger(
        state_port=store,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )


def _durable_harness(state_root):
    harness = _build_harness()
    _write_private(state_root / _LEDGER, _encode_state(harness.backend.read()))
    harness.backend = _store(state_root)
    harness.ledger = _ledger_on(harness.backend, harness)
    harness.port = harness.restart_port()
    return harness


def _ticket_authority(harness, ticket):
    return {
        "expected_revision": ticket.ledger_revision,
        "expected_fence_epoch": ticket.fence_epoch,
        "teamlead": harness.teamlead,
    }


def test_durable_worker_registry_recovers_lost_acks_across_pool_updates(state_root):
    first = _build_harness()
    second = _build_harness(request_id="second-request", principal_id="dw-" + "8" * 32)
    third = _build_harness(request_id="third-request", principal_id="dw-" + "9" * 32)
    workers = (first, second, third)
    tickets = tuple(worker.ticket for worker in workers)
    initial = replace(
        first.backend.read(),
        state_revision=LedgerRevision(
            sum(ticket.ledger_revision.value for ticket in tickets)
        ),
        tickets=tickets,
    )
    _write_private(state_root / _LEDGER, _encode_state(initial))
    _write_private(
        state_root / "registry.json", _canonical_bytes(first.registry.snapshot)
    )
    state = _store(state_root)
    registry = RootFleetV2RegistryStore(
        state_root, expected_lock_identity=_identity(state_root / _LOCK)
    )

    def coordinate(worker):
        ticket = worker.ledger.read(worker.ticket.request_id)
        return worker.port.coordinate(ticket, worker.carrier)

    interleaving = iter((second, third))

    def commit_then_lose_ack(snapshot, *, expected_generation):
        registry.commit_snapshot(snapshot, expected_generation=expected_generation)
        coordinate(next(interleaving))
        raise TimeoutError("lost registry acknowledgement after durable update")

    for worker in workers:
        worker.backend = state
        worker.ledger = _ledger_on(state, worker)
        worker.registry_port = worker.module._DynamicWorkerRegistryPortV1(
            read_snapshot=registry.load,
            compare_and_swap=commit_then_lose_ack
            if worker is first
            else registry.commit_snapshot,
        )
        worker.port = worker.restart_port()

    receipt = coordinate(first)
    assert tuple(row.principal_id for row in registry.load().runtime_principals) == (
        first.port.principal_id,
        second.port.principal_id,
    )
    assert first.port.compensate_not_started(receipt)["status"] == "ROLLED_BACK"
    assert tuple(row.principal_id for row in registry.load().runtime_principals) == (
        second.port.principal_id,
        third.port.principal_id,
    )
    assert {
        ticket.request_id: ticket.phase for ticket in _store(state_root).read().tickets
    } == {
        first.ticket.request_id: SpawnPhase.ROLLED_BACK,
        second.ticket.request_id: SpawnPhase.REGISTRY_RESERVED,
        third.ticket.request_id: SpawnPhase.REGISTRY_RESERVED,
    }


@pytest.mark.parametrize(
    "grant_outcome",
    [
        "confirmed",
        "lost_acknowledgement",
        "store_error_before_write",
        "registry_drift",
        "revoked_lease",
        "expired_lease",
        "revoked_during_grant",
        "prepare_denied",
    ],
)
def test_durable_worker_start_binds_the_grant_and_running_to_the_receipt(
    state_root,
    monkeypatch,
    grant_outcome,
):
    harness = _durable_harness(state_root)
    original = harness.registry.snapshot
    _write_private(
        state_root / "registry.json",
        json.dumps(fleet_document(harness.registry.snapshot)).encode(),
    )
    registry = RootFleetV2RegistryStore(
        state_root, expected_lock_identity=_identity(state_root / _LOCK)
    )
    harness.registry_port = harness.module._DynamicWorkerRegistryPortV1(
        read_snapshot=registry.load,
        compare_and_swap=registry.commit_snapshot,
    )
    port = harness.restart_port()
    ticket = harness.ledger.read(harness.ticket.request_id)
    receipt = port.coordinate(ticket, harness.carrier)
    observer = _ledger_on(_store(state_root), harness)
    reserved = registry.load()
    assert observer.read(ticket.request_id).phase is SpawnPhase.REGISTRY_RESERVED
    assert len(reserved.runtime_principals) == 1
    (intent,) = _store(state_root).read().registry_intents
    (worker,) = reserved.runtime_principals
    assert intent.principal_digest == worker_registry_row_digest(worker)
    if grant_outcome == "confirmed":
        selected_sha256 = sha256(_canonical_bytes(original)).hexdigest()

        def verify_regular_pool(snapshot):
            with registry._state.existing_pinned_locked(
                registry._lock_identity, nonblocking=True
            ):
                return fleet_v1_boot_owner._regular_pool_snapshot(
                    registry,
                    _canonical_bytes(snapshot),
                    selected_sha256,
                    lambda: FleetSnapshot(1, original.generation - 1, (), ()),
                    error_code="root_review_assignment_unavailable",
                )

        assert verify_regular_pool(reserved) == reserved
        unselected_account = FleetAccountV2(
            "new-account",
            "New account",
            Provider.OPENAI_CHATGPT,
            AuthKind.CHATGPT_SESSION,
            SecretState.CONFIGURED,
            LimitState.READY,
            True,
            None,
            None,
            None,
            credential_binding_id="hmac-sha256:" + "f" * 64,
        )
        for unauthorized in (
            replace(reserved, runtime_principals=(replace(worker, enabled=False),)),
            replace(reserved, accounts=(unselected_account,)),
        ):
            with pytest.raises(
                fleet_v1_boot_owner.root.RootSystemBusError,
                match="root_review_assignment_unavailable",
            ):
                verify_regular_pool(unauthorized)

    calls = []

    def execute(bound):
        assert bound is receipt
        assert observer.read(ticket.request_id).phase is SpawnPhase.START_GRANTED
        calls.append("start")

    if grant_outcome == "store_error_before_write":
        replace_private_bytes = harness.backend._state.replace_private_bytes

        def fail_before_grant_write(relative_path, raw):
            candidate = json.loads(raw)
            if (
                candidate["tickets"][0]["phase"] == "START_GRANTED"
                and not candidate["failure_journals"]
            ):
                raise OSError("the store failed before publishing the durable grant")
            return replace_private_bytes(relative_path, raw)

        monkeypatch.setattr(
            harness.backend._state, "replace_private_bytes", fail_before_grant_write
        )
    elif grant_outcome in {
        "lost_acknowledgement",
        "registry_drift",
        "revoked_during_grant",
    }:
        compare_and_swap = harness.backend.compare_and_swap

        def intervene_at_grant(revision, replacement):
            committed = compare_and_swap(revision, replacement)
            if (
                committed
                and replacement.tickets[0].phase is SpawnPhase.START_GRANTED
                and not replacement.failure_journals
            ):
                if grant_outcome == "lost_acknowledgement":
                    raise OSError(
                        "the acknowledgement was lost after the durable write"
                    )
                if grant_outcome == "revoked_during_grant":
                    harness.allocator.revoke(
                        receipt._attempt.lease_binding.lease, "revoked during grant"
                    )
                else:
                    registry.commit_snapshot(
                        replace(
                            reserved,
                            generation=reserved.generation + 1,
                            runtime_principals=(),
                        ),
                        expected_generation=reserved.generation,
                    )
            return committed

        monkeypatch.setattr(harness.backend, "compare_and_swap", intervene_at_grant)

    def unexpected_prepare(_bound):
        pytest.fail("the same receipt entered preparation twice")

    def unexpected_start(_bound):
        pytest.fail("the same receipt entered native execution twice")

    def replay():
        return start_reserved_worker(
            port,
            receipt,
            prepare=unexpected_prepare,
            execute=unexpected_start,
        )

    def prepare(bound):
        assert bound is receipt
        assert replay()["reason"] == "dynamic_worker_start_replay_denied"
        with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
            port.compensate_not_started(receipt)
        lease = bound._attempt.lease_binding.lease
        if grant_outcome == "revoked_lease":
            harness.allocator.revoke(lease, "test revocation during preparation")
        if grant_outcome == "expired_lease":

            class ExpiredClock(datetime):
                @classmethod
                def now(cls, tz=None):
                    return lease.expires_at_utc

            monkeypatch.setattr(worker_spawn_ledger, "datetime", ExpiredClock)
        return grant_outcome != "prepare_denied"

    outcome = start_reserved_worker(port, receipt, prepare=prepare, execute=execute)
    if grant_outcome == "prepare_denied":
        assert outcome["status"] == "not_started"
        assert observer.read(ticket.request_id).phase is SpawnPhase.ROLLED_BACK
        assert calls == []
    elif grant_outcome != "confirmed":
        assert outcome["status"] == "quarantined"
        assert observer.read(ticket.request_id).phase is SpawnPhase.QUARANTINED
        assert calls == []
    else:
        assert outcome["status"] == "started"
        assert observer.read(ticket.request_id).phase is SpawnPhase.RUNNING
        assert calls == ["start"]

    assert replay()["reason"] == "dynamic_worker_start_replay_denied"
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        port.compensate_not_started(receipt)
    expected_registry = (
        replace(reserved, generation=reserved.generation + 1, runtime_principals=())
        if grant_outcome in {"registry_drift", "prepare_denied"}
        else reserved
    )
    assert registry.load() == expected_registry
    released = grant_outcome in {
        "revoked_lease",
        "revoked_during_grant",
        "prepare_denied",
    }
    assert harness.adapter.releases == int(released)


def test_cas_cannot_reopen_a_legally_denied_ticket_or_restart_b5(state_root):
    harness = _durable_harness(state_root)
    store = harness.backend
    ticket = harness.ledger.read(harness.ticket.request_id)
    denied = harness.ledger.append_phase(
        ticket, SpawnPhase.DENIED, **_ticket_authority(harness, ticket)
    )
    state = store.read()
    substitute = replace(
        denied,
        phase=SpawnPhase.CLAIMED,
        ledger_revision=LedgerRevision(denied.ledger_revision.value + 1),
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        store.compare_and_swap(
            state.state_revision, _next(state, tickets=(substitute,))
        )
    reopened = _store(state_root)
    harness.backend = reopened
    harness.ledger = _ledger_on(reopened, harness)
    harness.port = harness.restart_port()
    persisted = harness.ledger.read(denied.request_id)
    assert persisted.phase is SpawnPhase.DENIED
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        harness.port.coordinate(persisted, harness.carrier)
    assert harness.registry.cas_calls == 0
    assert "home.commit" not in harness.events


@pytest.mark.parametrize("defect", ["reverse", "failure_code", "journal_revision"])
def test_cas_rejects_rewritten_compensation_history(state_root, defect):
    from the_hive.worker_spawn_ledger import (
        CompensationStatusV1,
        WorkerFailureCodeV1,
        WorkerFailureOriginV1,
    )

    harness = _durable_harness(state_root)
    ticket = harness.ledger.read(harness.ticket.request_id)
    ticket = harness.ledger.record_failure(
        ticket,
        primary_failure_code=WorkerFailureCodeV1.PRE_A3_FAILURE,
        primary_failure_origin=WorkerFailureOriginV1.PRE_A3,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASE_PENDING,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.advance_compensation_status(
        ticket,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASED,
        **_ticket_authority(harness, ticket),
    )
    state = harness.backend.read()
    journal = state.failure_journals[0]
    next_revision = LedgerRevision(ticket.ledger_revision.value + 1)
    changes = {
        "reverse": {
            "compensation_status": CompensationStatusV1.REGISTRY_RELEASE_PENDING,
            "ledger_revision": next_revision,
        },
        "failure_code": {
            "primary_failure_code": WorkerFailureCodeV1.START_STATE_UNKNOWN,
            "primary_failure_origin": WorkerFailureOriginV1.RECOVERY_UNKNOWN,
            "compensation_status": CompensationStatusV1.QUARANTINED,
            "ledger_revision": next_revision,
        },
        "journal_revision": {"ledger_revision": next_revision},
    }
    candidate = _next(
        state,
        tickets=(replace(ticket, ledger_revision=next_revision),),
        failure_journals=(replace(journal, **changes[defect]),),
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(state.state_revision, candidate)
    assert harness.backend.read() == state


@pytest.mark.parametrize(
    "change",
    [
        {"authorized_teamlead_authority_digest": "sha256:" + "f" * 64},
        {"topic_digest": "sha256:" + "f" * 64},
        {"resolution_decision_digest": "sha256:" + "f" * 64},
        {"claimed_by_principal_id": None},
    ],
)
def test_cas_rejects_changed_authority_or_binding_on_legal_phase_edge(
    state_root, change
):
    harness = _durable_harness(state_root)
    state = harness.backend.read()
    ticket = state.tickets[0]
    substitute = replace(
        ticket,
        phase=SpawnPhase.OFFER_VALIDATED,
        ledger_revision=LedgerRevision(ticket.ledger_revision.value + 1),
        **change,
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(
            state.state_revision, _next(state, tickets=(substitute,))
        )
    assert harness.backend.read() == state


def test_observer_accepts_multiple_external_legal_writes_with_metadata(state_root):
    from the_hive.worker_spawn_ledger import (
        CompensationStatusV1,
        WorkerFailureCodeV1,
        WorkerFailureOriginV1,
    )

    harness = _durable_harness(state_root)
    observer = _store(state_root)
    before = observer.read()
    ticket = harness.ledger.read(harness.ticket.request_id)
    ticket = harness.ledger.record_registry_intent(
        ticket, **_ticket_authority(harness, ticket)
    )
    ticket = harness.ledger.append_phase(
        ticket, SpawnPhase.OFFER_VALIDATED, **_ticket_authority(harness, ticket)
    )
    ticket = harness.ledger.record_failure(
        ticket,
        primary_failure_code=WorkerFailureCodeV1.PRE_A3_FAILURE,
        primary_failure_origin=WorkerFailureOriginV1.PRE_A3,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASE_PENDING,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.advance_compensation_status(
        ticket,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASED,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.advance_compensation_status(
        ticket,
        compensation_status=CompensationStatusV1.COMPENSATED,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.append_phase(
        ticket, SpawnPhase.DENIED, **_ticket_authority(harness, ticket)
    )
    after = observer.read()
    assert after == harness.backend.read()
    assert after.state_revision.value - before.state_revision.value == 6
    assert after.tickets[0] == ticket


def test_cas_rejects_rebinding_an_already_issued_resume_capsule(state_root):
    digest = "sha256:" + "1" * 64
    account = "sha256:" + "2" * 64
    first_reference = _lease_binding_reference_from_document("sha256:" + "3" * 64)
    second_reference = _lease_binding_reference_from_document("sha256:" + "4" * 64)
    ticket = replace(
        _build_harness().ticket,
        phase=SpawnPhase.LEASE_RESERVED,
        ledger_revision=LedgerRevision(4),
        lease_binding_reference=first_reference,
        account_binding_digest=account,
    )
    prior = replace(
        ticket,
        ticket_id="ticket:prior-request",
        request_id="prior-request",
        ledger_revision=LedgerRevision(5),
        lease_binding_reference=second_reference,
        resume_capsule_digest=digest,
        resume_capsule_generation=CapsuleGeneration(3),
    )
    initial = SpawnLedgerStateV2(
        LedgerRevision(9), (ticket, prior), (), (first_reference, second_reference)
    )
    _write_private(state_root / _LEDGER, _encode_state(initial))
    store = _store(state_root)
    state = store.read()
    substitute = replace(
        state.tickets[0],
        ledger_revision=LedgerRevision(5),
        resume_capsule_digest=digest,
        resume_capsule_generation=CapsuleGeneration(3),
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        store.compare_and_swap(
            state.state_revision, _next(state, tickets=(substitute, state.tickets[1]))
        )
    assert store.read() == state


def test_cas_cannot_advance_without_a_ticket_operation(state_root):
    harness = _durable_harness(state_root)
    state = harness.backend.read()
    ticket = state.tickets[0]
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(state.state_revision, _next(state))
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(
            state.state_revision,
            _next(
                state,
                tickets=(
                    replace(
                        ticket,
                        ledger_revision=LedgerRevision(
                            ticket.ledger_revision.value + 1
                        ),
                    ),
                ),
            ),
        )
