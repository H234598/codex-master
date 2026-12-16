from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError
from dataclasses import replace
import fcntl
import json
import multiprocessing
import os
from pathlib import Path, PurePosixPath
import stat
import threading

import pytest

from the_hive import dynamic_teamlead_a3_registry as registry
from the_hive.codex_usage_credential_authority import ProfileCredentialBinding
from the_hive.dynamic_teamlead_a3_registry import FleetV2RegistryOperations
from the_hive.fleet_registry import (
    MAX_DOCUMENT_BYTES,
    MAX_GENERATION,
    FleetSnapshot,
    FleetSnapshotV2,
    fleet_document,
    normalize_fleet_document,
)
from the_hive.fleet_registry_v2_migration import prepare_fleet_registry_v2_migration

from test_dynamic_teamlead_coordinator import account, snapshot as coordination_snapshot
from test_fleet_root_runtime_host import (
    reconciled_host,
    runtime_principal,
    source_snapshot,
    stopped_window,
)


class InMemoryStore:
    def __init__(
        self,
        current: object,
        *,
        result: object | None = None,
        load_error: Exception | None = None,
        commit_error: Exception | None = None,
    ) -> None:
        self.current = current
        self.result = result
        self.load_error = load_error
        self.commit_error = commit_error
        self.load_calls = 0
        self.commit_calls: list[tuple[object, int]] = []

    def load(self) -> object:
        self.load_calls += 1
        if self.load_error is not None:
            raise self.load_error
        return self.current

    def commit_snapshot(
        self,
        snapshot: object,
        *,
        expected_generation: int,
    ) -> object:
        self.commit_calls.append((snapshot, expected_generation))
        if self.commit_error is not None:
            raise self.commit_error
        if self.result is None:
            self.current = snapshot
            return snapshot
        return self.result


def snapshot(generation: int = 7, schema_version: int = 2) -> FleetSnapshotV2:
    return FleetSnapshotV2(schema_version, generation, (), (), ())


@pytest.mark.parametrize(
    "captured",
    (FleetSnapshot(1, 7, (), ()), object(), snapshot(schema_version=1), snapshot(0)),
)
def test_rejects_non_v2_or_invalid_captured_snapshot(captured: object) -> None:
    with pytest.raises(ValueError):
        FleetV2RegistryOperations(InMemoryStore(snapshot()), captured)  # type: ignore[arg-type]


def test_commits_exact_captured_v2_source_once() -> None:
    captured = snapshot()
    candidate = snapshot(8)
    store = InMemoryStore(captured)
    operations = FleetV2RegistryOperations(store, captured)

    returned = operations.commit_snapshot(candidate, expected_generation=7)

    assert type(returned) is FleetSnapshotV2
    assert returned == candidate
    assert store.load_calls == 1
    assert store.commit_calls == [(candidate, 7)]


@pytest.mark.parametrize(
    "loaded",
    (FleetSnapshot(1, 7, (), ()), object(), snapshot(schema_version=1)),
)
def test_rejects_v1_or_non_v2_loaded_source_before_commit(loaded: object) -> None:
    captured = snapshot()
    store = InMemoryStore(loaded)
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(snapshot(8), expected_generation=7)

    assert store.commit_calls == []


def test_rejects_source_drift_before_commit() -> None:
    captured = snapshot()
    store = InMemoryStore(replace(captured, generation=8))
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(snapshot(8), expected_generation=7)

    assert store.commit_calls == []


def test_rejects_same_generation_source_content_drift_before_commit() -> None:
    captured = snapshot()
    store = InMemoryStore(
        replace(captured, runtime_principals=(object(),)),
    )
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(snapshot(8), expected_generation=7)

    assert store.commit_calls == []


@pytest.mark.parametrize("expected_generation", (6, 8, True, "7"))
def test_rejects_wrong_expected_generation_before_commit(
    expected_generation: object,
) -> None:
    captured = snapshot()
    store = InMemoryStore(captured)
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(  # type: ignore[arg-type]
            snapshot(8),
            expected_generation=expected_generation,
        )

    assert store.commit_calls == []


@pytest.mark.parametrize("candidate", (snapshot(7), snapshot(9), object()))
def test_rejects_non_next_or_non_v2_candidate_before_commit(candidate: object) -> None:
    captured = snapshot()
    store = InMemoryStore(captured)
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(candidate, expected_generation=7)  # type: ignore[arg-type]

    assert store.commit_calls == []


def test_propagates_load_exception_and_rejects_duplicate_attempt() -> None:
    captured = snapshot()
    store = InMemoryStore(captured, load_error=RuntimeError("load failed"))
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(RuntimeError, match="load failed"):
        operations.commit_snapshot(snapshot(8), expected_generation=7)
    with pytest.raises(ValueError, match="already used"):
        operations.commit_snapshot(snapshot(8), expected_generation=7)

    assert store.commit_calls == []
    assert store.load_calls == 1


def test_propagates_store_exception_without_retry() -> None:
    captured = snapshot()
    store = InMemoryStore(captured, commit_error=RuntimeError("commit failed"))
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(RuntimeError, match="commit failed"):
        operations.commit_snapshot(snapshot(8), expected_generation=7)
    with pytest.raises(ValueError, match="already used"):
        operations.commit_snapshot(snapshot(8), expected_generation=7)

    assert store.commit_calls == [(snapshot(8), 7)]
    assert store.load_calls == 1


def test_rejects_wrong_store_return_type_without_retry() -> None:
    captured = snapshot()
    store = InMemoryStore(captured, result=object())
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(snapshot(8), expected_generation=7)
    with pytest.raises(ValueError, match="already used"):
        operations.commit_snapshot(snapshot(8), expected_generation=7)

    assert store.commit_calls == [(snapshot(8), 7)]


def test_rejects_stale_return_generation_without_retry() -> None:
    captured = snapshot()
    candidate = snapshot(8)
    store = InMemoryStore(captured, result=snapshot(7))
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(candidate, expected_generation=7)
    with pytest.raises(ValueError, match="already used"):
        operations.commit_snapshot(candidate, expected_generation=7)

    assert store.commit_calls == [(candidate, 7)]


def test_rejects_same_generation_store_content_drift_without_retry() -> None:
    captured = snapshot()
    candidate = snapshot(8)
    store = InMemoryStore(
        captured,
        result=replace(candidate, runtime_principals=(object(),)),
    )
    operations = FleetV2RegistryOperations(store, captured)

    with pytest.raises(ValueError):
        operations.commit_snapshot(candidate, expected_generation=7)
    with pytest.raises(ValueError, match="already used"):
        operations.commit_snapshot(candidate, expected_generation=7)

    assert store.commit_calls == [(candidate, 7)]


def test_concurrent_calls_make_at_most_one_store_attempt() -> None:
    class FalseLatch:
        def __init__(self) -> None:
            self._barrier = threading.Barrier(2)

        def __bool__(self) -> bool:
            try:
                self._barrier.wait(timeout=0.2)
            except threading.BrokenBarrierError:
                pass
            return False

    captured = snapshot()
    candidate = snapshot(8)
    store = InMemoryStore(captured)
    operations = FleetV2RegistryOperations(store, captured)
    operations._used = FalseLatch()  # type: ignore[assignment]
    start = threading.Barrier(2)
    errors: list[Exception] = []

    def attempt() -> None:
        start.wait()
        try:
            operations.commit_snapshot(candidate, expected_generation=7)
        except Exception as error:
            errors.append(error)

    threads = (threading.Thread(target=attempt), threading.Thread(target=attempt))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2)

    assert not any(thread.is_alive() for thread in threads)
    assert store.load_calls == 1
    assert store.commit_calls == [(candidate, 7)]
    assert len(errors) == 1
    assert isinstance(errors[0], ValueError)
    assert "already used" in str(errors[0])


def test_rejects_duplicate_commit_after_success() -> None:
    captured = snapshot()
    candidate = snapshot(8)
    store = InMemoryStore(captured)
    operations = FleetV2RegistryOperations(store, captured)

    assert operations.commit_snapshot(candidate, expected_generation=7) == candidate
    with pytest.raises(ValueError, match="already used"):
        operations.commit_snapshot(candidate, expected_generation=7)

    assert store.commit_calls == [(candidate, 7)]


def _write_private_fixture(path: Path, payload: bytes = b"") -> None:
    path.write_bytes(payload)
    path.chmod(0o600)


def _fleet_bytes(value: FleetSnapshotV2) -> bytes:
    return json.dumps(fleet_document(value), ensure_ascii=False).encode("utf-8")


@pytest.fixture
def pool_state(tmp_path: Path) -> Path:
    root = tmp_path / "pool-state"
    root.mkdir(mode=0o700)
    _write_private_fixture(root / ".hive-state.lock")
    _write_private_fixture(root / "registry.json", _fleet_bytes(snapshot()))
    return root


def _lock_identity(root):
    info = (root / ".hive-state.lock").lstat()
    return info.st_dev, info.st_ino


def _root_store(root):
    return registry.RootFleetV2RegistryStore(
        root, expected_lock_identity=_lock_identity(root)
    )


def test_review_publication_waits_for_the_pinned_registry_lock(pool_state):
    store = _root_store(pool_state)
    thread_id = "019de489-f2de-7e78-9aef-9753d389f712"
    assignment = registry.PreparedRootReviewAssignment(
        "019de489-f2de-7e78-9aef-9753d389f710", "repo", "queen", "agent",
        "019de489-f2de-7e78-9aef-9753d389f711", "a" * 64, "Review fixture",
        registry.DirectoryIdentity(1, 2, stat.S_IFDIR | 0o555),
    )
    store.prepare_review_assignment(assignment, before_create=lambda: None)
    store.claim_review_submission(assignment, thread_id=thread_id, before_create=lambda: None)
    result = pool_state / f"completed-review-{assignment.assignment_id}.json"
    with ThreadPoolExecutor(1) as pool, (pool_state / ".hive-state.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            pending = pool.submit(
                store.publish_review_result, assignment,
                thread_id=thread_id, turn_id="turn", text="Review fixture result",
            )
            with pytest.raises(TimeoutError):
                pending.result(timeout=0.15)
            assert not result.exists()
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
        pending.result(timeout=3)
    assert json.loads(result.read_bytes())["text"] == "Review fixture result"
    with pytest.raises(registry.RootFleetV2RegistryError, match="review_result_unavailable"):
        store.publish_review_result(
            assignment, thread_id=thread_id, turn_id="turn", text="Different result",
        )
    assert json.loads(result.read_bytes())["text"] == "Review fixture result"


@pytest.fixture
def stopped_registry_migration():
    host, _, window, source = stopped_window()
    principal = replace(runtime_principal(), model="gpt-6-sol", reasoning="low")
    prepared = prepare_fleet_registry_v2_migration(
        source,
        expected_generation=source.generation,
        profile_bindings={
            principal.account_id: ProfileCredentialBinding(
                principal.profile_id, principal.credential_binding_id
            )
        },
        runtime_principals=(principal,),
        quiescence_probe=lambda: host.probe_quiescence(window),
    )
    return host, window, prepared


def test_root_initializer_reserves_deferred_accounts_for_the_installer(pool_state):
    source = source_snapshot()
    principal = replace(runtime_principal(), model="gpt-6-sol", reasoning="low")
    primary = next(
        account for account in source.accounts if account.account_id == principal.account_id
    )
    deferred = replace(primary, account_id="openai-registered-only")
    source = replace(source, accounts=(*source.accounts, deferred))
    host = reconciled_host()
    window = host.open_quiescence_window(host.stop_admission(), source)
    prepared = prepare_fleet_registry_v2_migration(
        source,
        expected_generation=source.generation,
        profile_bindings={
            principal.account_id: ProfileCredentialBinding(
                principal.profile_id, principal.credential_binding_id
            )
        },
        runtime_principals=(principal,),
        quiescence_probe=lambda: host.probe_quiescence(window),
        deferred_profile_accounts=frozenset({deferred.account_id}),
    )
    registry_path = pool_state / "registry.json"
    registry_path.unlink()
    lock = _lock_identity(pool_state)
    with pytest.raises(
        registry.RootFleetV2RegistryError,
        match="fleet_v2_registry_deferred_accounts_require_installer",
    ):
        _root_store(pool_state).initialize_migrated_snapshot(
            prepared, host=host, window=window
        )
    assert not registry_path.exists()
    assert _lock_identity(pool_state) == lock


def test_root_initializes_the_prepared_pool_without_replacing_its_existing_lock(
    pool_state, stopped_registry_migration
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    registry_path.unlink()
    lock = _lock_identity(pool_state)
    store = _root_store(pool_state)

    committed = store.initialize_migrated_snapshot(prepared, host=host, window=window)

    assert committed.generation == 18
    assert sorted(item.account_id for item in committed.accounts) == [
        "gemini-secondary",
        "openai-primary",
    ]
    assert committed.series == ()
    assert len(committed.runtime_principals) == 1
    principal = committed.runtime_principals[0]
    assert (principal.model, principal.reasoning) == ("gpt-6-sol", "low")
    assert _root_store(pool_state).load() == committed
    assert stat.S_IMODE(registry_path.stat().st_mode) == 0o600
    inode = registry_path.stat().st_ino
    assert (
        store.initialize_migrated_snapshot(prepared, host=host, window=window)
        == committed
    )
    assert registry_path.stat().st_ino == inode
    assert _lock_identity(pool_state) == lock


def test_root_initial_migration_keeps_an_existing_registry(
    pool_state, stopped_registry_migration
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    original = registry_path.read_bytes()
    inode = registry_path.stat().st_ino

    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_exists"):
        _root_store(pool_state).initialize_migrated_snapshot(
            prepared, host=host, window=window
        )

    assert (
        registry_path.read_bytes() == original and registry_path.stat().st_ino == inode
    )


def test_root_initial_registry_publication_cannot_replace_a_concurrent_file(
    pool_state, stopped_registry_migration, monkeypatch
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    original = registry_path.read_bytes()
    registry_path.unlink()
    store = _root_store(pool_state)
    verify = store._state._verify_held_existing_locks
    concurrent_inode = None

    def publish_foreign_before_rename():
        nonlocal concurrent_inode
        verify()
        if concurrent_inode is None and any(pool_state.glob(".registry.json.*")):
            _write_private_fixture(registry_path, original)
            concurrent_inode = registry_path.stat().st_ino

    monkeypatch.setattr(
        store._state, "_verify_held_existing_locks", publish_foreign_before_rename
    )
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_exists"):
        store.initialize_migrated_snapshot(prepared, host=host, window=window)

    assert concurrent_inode is not None
    assert registry_path.stat().st_ino == concurrent_inode
    assert registry_path.read_bytes() == original
    assert not list(pool_state.glob(".registry.json.*"))


def test_root_initial_migration_rejects_a_fifo_without_waiting(
    pool_state, stopped_registry_migration
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    registry_path.unlink()
    os.mkfifo(registry_path, mode=0o600)
    original = registry_path.lstat()
    context = multiprocessing.get_context("fork")

    def attempt():
        with pytest.raises(
            registry.RootFleetV2RegistryError, match="registry_unavailable"
        ):
            _root_store(pool_state).initialize_migrated_snapshot(
                prepared, host=host, window=window
            )

    child = context.Process(target=attempt)
    child.start()
    try:
        child.join(timeout=3)
        assert child.exitcode == 0
    finally:
        if child.is_alive():
            child.terminate()
            child.join(timeout=3)
        child.close()

    assert stat.S_ISFIFO(registry_path.lstat().st_mode)
    assert registry_path.lstat().st_ino == original.st_ino


def test_root_initial_migration_refuses_a_revoked_quiescence_window(
    pool_state, stopped_registry_migration
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    registry_path.unlink()
    lease = host.begin_lease_or_reservation()
    host.end_lease_or_reservation(lease)

    with pytest.raises(registry.RootFleetV2RegistryError, match="migration_quiescence"):
        _root_store(pool_state).initialize_migrated_snapshot(
            prepared, host=host, window=window
        )

    assert not registry_path.exists()


def test_root_initial_migration_requires_the_sealed_migration(
    pool_state, stopped_registry_migration
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    registry_path.unlink()

    with pytest.raises(registry.RootFleetV2RegistryError, match="candidate_invalid"):
        _root_store(pool_state).initialize_migrated_snapshot(
            prepared.candidate, host=host, window=window
        )

    assert not registry_path.exists()


def test_root_initial_migration_yields_to_the_current_registry_lock_owner(
    pool_state, stopped_registry_migration
):
    host, window, prepared = stopped_registry_migration
    registry_path = pool_state / "registry.json"
    registry_path.unlink()
    with (pool_state / ".hive-state.lock").open("rb") as owner:
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(
            registry.RootFleetV2RegistryError, match="registry_unavailable"
        ):
            _root_store(pool_state).initialize_migrated_snapshot(
                prepared, host=host, window=window
            )

    assert not registry_path.exists()


def test_root_pool_registry_loads_and_commits_the_in_place_document(pool_state):
    path = pool_state / "registry.json"
    initial = _fleet_bytes(snapshot())
    store = _root_store(pool_state)
    assert store.load() == snapshot()
    assert path.read_bytes() == initial
    candidate = replace(snapshot(8), accounts=(account(),))

    assert store.commit_snapshot(candidate, expected_generation=7) == candidate
    assert _root_store(pool_state).load() == candidate
    assert path.stat().st_uid == os.geteuid()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert set(item.name for item in pool_state.iterdir()) == {
        ".hive-state.lock",
        "registry.json",
    }


@pytest.mark.parametrize(
    "defect",
    [
        "missing",
        "corrupt",
        "v1",
        "series",
        "duplicate",
        "nan",
        "oversize",
        "schema_float",
    ],
)
def test_root_pool_registry_neither_loads_nor_initializes_an_invalid_document(
    pool_state, defect
):
    path = pool_state / "registry.json"
    if defect == "missing":
        path.unlink()
        contents = None
    else:
        raw = {
            "corrupt": b"not-json",
            "v1": b'{"schema_version":1,"generation":7,"accounts":[],"series":[]}',
            "series": b'{"schema_version":2,"generation":7,"accounts":[],"series":[{}],"runtime_principals":[]}',
            "duplicate": b'{"schema_version":2,"generation":7,"generation":7,"accounts":[],"series":[],"runtime_principals":[]}',
            "nan": b'{"schema_version":2,"generation":NaN,"accounts":[],"series":[],"runtime_principals":[]}',
            "oversize": b" " * (MAX_DOCUMENT_BYTES + 1),
            "schema_float": b'{"schema_version":2.0,"generation":7,"accounts":[],"series":[],"runtime_principals":[]}',
        }
        contents = raw[defect]
        _write_private_fixture(path, contents)
    store = _root_store(pool_state)
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.load()
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.commit_snapshot(snapshot(8), expected_generation=7)
    if contents is None:
        assert not path.exists()
    else:
        assert path.read_bytes() == contents


def test_root_pool_registry_rejects_a_valid_series_registry_in_place(pool_state):
    fixture = Path(__file__).parent / "fixtures" / "fleet-registry-v2.json"
    existing = fixture.read_bytes()
    with_series = normalize_fleet_document(json.loads(existing))
    assert type(with_series) is FleetSnapshotV2 and with_series.series
    path = pool_state / "registry.json"
    _write_private_fixture(path, existing)
    store = _root_store(pool_state)
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.load()
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.commit_snapshot(
            snapshot(with_series.generation + 1),
            expected_generation=with_series.generation,
        )
    assert path.read_bytes() == existing


def test_root_pool_registry_reads_existing_principal_without_a_cas(
    pool_state, monkeypatch
):
    existing = coordination_snapshot()
    path = pool_state / "registry.json"
    _write_private_fixture(path, _fleet_bytes(existing))
    original = path.stat()

    def forbid_publication(*_args, **_kwargs):
        pytest.fail("reading a selected principal must not publish the registry")

    monkeypatch.setattr(
        registry.HiveStateStore, "replace_private_bytes", forbid_publication
    )
    observed = _root_store(pool_state).load()
    assert observed == existing and observed.runtime_principals
    assert path.stat().st_ino == original.st_ino
    assert path.stat().st_mtime_ns == original.st_mtime_ns


def test_root_pool_registry_rejects_missing_root_and_does_not_create_lock(pool_state):
    identity = _lock_identity(pool_state)
    missing = pool_state / "missing"
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        registry.RootFleetV2RegistryStore(missing, expected_lock_identity=identity)
    assert not missing.exists()
    lock = pool_state / ".hive-state.lock"
    lock.unlink()
    store = registry.RootFleetV2RegistryStore(
        pool_state, expected_lock_identity=identity
    )
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.load()
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.commit_snapshot(snapshot(8), expected_generation=7)
    assert not lock.exists()


@pytest.mark.parametrize("linked_name", [".hive-state.lock", "registry.json"])
def test_root_pool_registry_rejects_symlink_without_touching_target(
    pool_state, linked_name
):
    identity = _lock_identity(pool_state)
    path = pool_state / linked_name
    target = pool_state.parent / "outside"
    path.rename(target)
    original = target.read_bytes()
    path.symlink_to(target)
    store = registry.RootFleetV2RegistryStore(
        pool_state, expected_lock_identity=identity
    )
    with pytest.raises(registry.RootFleetV2RegistryError):
        store.load()
    with pytest.raises(registry.RootFleetV2RegistryError):
        store.commit_snapshot(snapshot(8), expected_generation=7)
    assert path.is_symlink() and target.read_bytes() == original


@pytest.mark.parametrize(
    ("expected", "candidate", "code"),
    [
        (6, snapshot(7), "generation_conflict"),
        (7, snapshot(9), "candidate_invalid"),
        (7, snapshot(8, schema_version=1), "candidate_invalid"),
        (True, snapshot(2), "candidate_invalid"),
        (MAX_GENERATION, snapshot(MAX_GENERATION + 1), "candidate_invalid"),
    ],
)
def test_root_pool_registry_rejects_stale_and_out_of_bound_commits(
    pool_state,
    expected,
    candidate,
    code,
):
    path = pool_state / "registry.json"
    initial = path.read_bytes()
    with pytest.raises(registry.RootFleetV2RegistryError, match=code):
        _root_store(pool_state).commit_snapshot(candidate, expected_generation=expected)
    assert path.read_bytes() == initial


def _root_pool_commit_contender(
    root, identity, name, barrier, results, during_read=None
):
    store = registry.RootFleetV2RegistryStore(root, expected_lock_identity=identity)
    if during_read is not None:
        acquired, resume = during_read
        read = store._read_bytes

        def held_read():
            data = read()
            acquired.set()
            assert resume.wait(8)
            return data

        store._read_bytes = held_read
    candidate = replace(snapshot(8), accounts=(account(label=name),))
    if barrier is not None:
        barrier.wait(timeout=5)
    try:
        stored = store.commit_snapshot(candidate, expected_generation=7)
    except registry.RootFleetV2RegistryError as exc:
        results.put((name, exc.code))
    else:
        assert stored == candidate
        results.put((name, "committed"))


def test_root_pool_registry_serializes_two_real_processes_on_the_existing_lock(
    pool_state,
):
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    results = context.Queue()
    names = ("First writer", "Second writer")
    identity = _lock_identity(pool_state)
    writers = [
        context.Process(
            target=_root_pool_commit_contender,
            args=(pool_state, identity, name, barrier, results),
        )
        for name in names
    ]
    try:
        for writer in writers:
            writer.start()
        answers = dict(results.get(timeout=10) for _ in writers)
        for writer in writers:
            writer.join(timeout=5)
            assert writer.exitcode == 0
    finally:
        for writer in writers:
            if writer.is_alive():
                writer.terminate()
                writer.join(timeout=5)
        results.close()
        results.join_thread()

    assert sorted(answers.values()) == [
        "committed",
        "fleet_v2_registry_generation_conflict",
    ]
    winner = next(name for name, result in answers.items() if result == "committed")
    assert _root_store(pool_state).load() == replace(
        snapshot(8),
        accounts=(account(label=winner),),
    )


def test_root_pool_registry_rejects_replaced_lock_for_both_real_processes(pool_state):
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    acquired, resume = context.Event(), context.Event()
    lock = pool_state / ".hive-state.lock"
    identity = _lock_identity(pool_state)
    original_registry = (pool_state / "registry.json").read_bytes()
    first = context.Process(
        target=_root_pool_commit_contender,
        args=(
            pool_state,
            identity,
            "First",
            None,
            results,
            (acquired, resume),
        ),
    )
    second = context.Process(
        target=_root_pool_commit_contender,
        args=(pool_state, identity, "Second", None, results),
    )
    processes = []
    try:
        first.start()
        processes.append(first)
        assert acquired.wait(5)
        lock.rename(lock.with_name("retained-lock"))
        _write_private_fixture(lock)
        assert _lock_identity(pool_state) != identity
        second.start()
        processes.append(second)
        assert results.get(timeout=5) == ("Second", "fleet_v2_registry_unavailable")
        resume.set()
        assert results.get(timeout=5) == ("First", "fleet_v2_registry_unavailable")
        for process in processes:
            process.join(timeout=5)
            assert process.exitcode == 0
    finally:
        resume.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
        results.close()
        results.join_thread()
    assert (pool_state / "registry.json").read_bytes() == original_registry


def test_root_pool_registry_does_not_acknowledge_lock_drift_after_publication(
    pool_state, monkeypatch
):
    store = _root_store(pool_state)
    lock = pool_state / ".hive-state.lock"
    replace_file = os.replace
    calls = []

    def replace_and_change_lock(source, target, **kwargs):
        replace_file(source, target, **kwargs)
        if target == "registry.json":
            calls.append(target)
            replace_file(lock, lock.with_name("retained-lock"))
            _write_private_fixture(lock)

    monkeypatch.setattr(os, "replace", replace_and_change_lock)
    with pytest.raises(
        registry.RootFleetV2RegistryError, match="registry_write_unconfirmed"
    ):
        store.commit_snapshot(snapshot(8), expected_generation=7)
    with pytest.raises(registry.RootFleetV2RegistryError, match="registry_unavailable"):
        store.load()
    assert calls == ["registry.json"]
    assert normalize_fleet_document(
        json.loads((pool_state / "registry.json").read_bytes())
    ) == snapshot(8)


def test_pinned_state_lock_cannot_promote_a_shared_or_read_only_lease(pool_state):
    identity = _lock_identity(pool_state)
    state = registry.HiveStateStore(pool_state, create=False)
    read_only = registry.HiveStateStore(pool_state, create=False, read_only=True)
    with state.existing_pinned_locked(identity):
        with pytest.raises(ValueError, match="state_read_only"):
            state.replace_private_bytes(PurePosixPath("registry.json"), b"fixture")
        with pytest.raises(ValueError, match="state_read_only"):
            with state.existing_pinned_locked(identity, exclusive=True):
                pytest.fail("a shared lease was promoted")
    with pytest.raises(ValueError, match="state_read_only"):
        with read_only.existing_pinned_locked(identity, exclusive=True):
            pytest.fail("a read-only store acquired a write lease")
    assert _root_store(pool_state).load() == snapshot()


def test_root_pool_registry_read_lease_refuses_an_existing_kernel_writer(pool_state):
    store = _root_store(pool_state)
    descriptor = os.open(pool_state / ".hive-state.lock", os.O_RDONLY | os.O_CLOEXEC)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(registry.RootFleetV2RegistryError, match="unavailable"):
            with store._lease_current_snapshot():
                pytest.fail("a read lease entered behind the exclusive lock")
    finally:
        os.close(descriptor)

    with store._lease_current_snapshot() as bound:
        assert bound == snapshot()


def test_root_pool_registry_read_lease_does_not_wait_behind_local_state_owner(pool_state):
    store = _root_store(pool_state)
    entered, release = threading.Event(), threading.Event()

    def own_lock():
        state = registry.HiveStateStore(pool_state, create=False)
        with state.existing_pinned_locked(_lock_identity(pool_state), exclusive=True):
            entered.set()
            assert release.wait(5)

    def try_read():
        with pytest.raises(registry.RootFleetV2RegistryError, match="unavailable"):
            with store._lease_current_snapshot():
                pytest.fail("a read lease entered behind the local state owner")

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(own_lock)
        try:
            assert entered.wait(5)
            pool.submit(try_read).result(timeout=2)
        finally:
            release.set()
        owner.result(timeout=5)


def test_root_pool_registry_lease_excludes_mutation_and_preserves_caller_exception(
    pool_state,
):
    store = _root_store(pool_state)
    before = store.load()
    injected = RuntimeError("caller aborted")

    with pytest.raises(RuntimeError, match="caller aborted") as caught:
        with store._lease_current_snapshot() as bound:
            assert bound == before
            native = os.open(pool_state / ".hive-state.lock", os.O_RDONLY | os.O_CLOEXEC)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(native, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(native)
            raise injected

    assert caught.value is injected
    assert store.load() == before


def test_root_pool_registry_read_lease_detects_replaced_lock_on_exit(pool_state):
    store = _root_store(pool_state)
    lock = pool_state / ".hive-state.lock"
    with pytest.raises(registry.RootFleetV2RegistryError, match="unavailable"):
        with store._lease_current_snapshot() as bound:
            assert bound == snapshot()
            lock.rename(lock.with_name("retained-lock"))
            _write_private_fixture(lock)


def test_root_pool_registry_read_lease_remains_owned_after_a_foreign_exit(pool_state):
    store = _root_store(pool_state)
    lease = store._lease_current_snapshot()
    descriptor = os.open(pool_state / ".hive-state.lock", os.O_RDONLY | os.O_CLOEXEC)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool, lease:
            foreign_exit = pool.submit(lease.__exit__, None, None, None)
            with pytest.raises(ValueError, match="state_read_owner_changed"):
                foreign_exit.result(timeout=2)
            with pytest.raises(BlockingIOError):
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)

        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(descriptor)


def test_root_pool_registry_read_lease_does_not_reacquire_the_global_state_guard(
    pool_state, monkeypatch
):
    from the_hive.hive import state as hive_state

    store = _root_store(pool_state)
    reading, resume = threading.Event(), threading.Event()
    read_bytes = store._read_bytes

    def held_read():
        reading.set()
        assert resume.wait(5)
        return read_bytes()

    def read():
        with store._lease_current_snapshot() as bound:
            return bound

    monkeypatch.setattr(store, "_read_bytes", held_read)
    with ThreadPoolExecutor(max_workers=1) as pool:
        reader = pool.submit(read)
        try:
            assert reading.wait(5)
            with hive_state._PROCESS_LOCKS_GUARD:
                resume.set()
                assert reader.result(timeout=2) == snapshot()
        finally:
            resume.set()


def test_root_pool_registry_reports_unconfirmed_after_rename_and_never_retries(
    pool_state, monkeypatch
):
    fsync = os.fsync
    replace_file = os.replace
    writes = []

    def fail_parent_fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory write failed")
        return fsync(fd)

    def track_rename(source, target, **kwargs):
        writes.append(target)
        return replace_file(source, target, **kwargs)

    monkeypatch.setattr(os, "fsync", fail_parent_fsync)
    monkeypatch.setattr(os, "replace", track_rename)
    store = _root_store(pool_state)
    candidate = snapshot(8)
    with pytest.raises(
        registry.RootFleetV2RegistryError, match="registry_write_unconfirmed"
    ):
        store.commit_snapshot(candidate, expected_generation=7)

    assert writes == ["registry.json"]
    assert store.load() == candidate
    with pytest.raises(
        registry.RootFleetV2RegistryError, match="registry_generation_conflict"
    ):
        store.commit_snapshot(candidate, expected_generation=7)
    assert writes == ["registry.json"]
    assert set(path.name for path in pool_state.iterdir()) == {
        ".hive-state.lock",
        "registry.json",
    }


def test_root_pool_registry_checks_exact_persisted_bytes_before_acknowledgment(
    pool_state, monkeypatch
):
    original_read = registry.HiveStateStore._read_private_bytes_locked
    reads = []

    def different_readback(self, path, *, max_bytes):
        data = original_read(self, path, max_bytes=max_bytes)
        reads.append(path)
        # Equivalent JSON is still a different readback from the encoded candidate.
        return data + b" " if len(reads) == 2 else data

    monkeypatch.setattr(
        registry.HiveStateStore, "_read_private_bytes_locked", different_readback
    )
    store = _root_store(pool_state)
    with pytest.raises(
        registry.RootFleetV2RegistryError, match="registry_write_unconfirmed"
    ):
        store.commit_snapshot(snapshot(8), expected_generation=7)
    assert len(reads) == 2
    assert store.load() == snapshot(8)
