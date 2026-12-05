"""Prospective Producer origin contracts using explicitly labeled test doubles.

These tests never initialize or write canonical Host, HiveState, Native, or
production lifecycle state. The fake Host ledger exercises the production
append method and the real WorktreeLifecycleStore-to-Host-source bridge.
"""

from __future__ import annotations

from contextlib import contextmanager
import threading
from types import SimpleNamespace

import pytest

from the_hive.hive.lifecycle_owner import (
    HostLifecycleSource,
    _Session,
    _SOURCE_ATTESTATION_SESSION,
    _validate_producer_origin,
)
from the_hive.hive.state import HiveStateError
from the_hive.worktree_lifecycle import (
    ProcessIdentity,
    ProducerRun,
    WorktreeBinding,
    WorktreeLifecycleStore,
    _producer_digest,
    _producer_payload,
)


def _run(producer_id: str, run_id: str | None = None) -> ProducerRun:
    binding = WorktreeBinding(
        "repo:1:2", __import__("pathlib").Path("/fixture/worktree"),
        __import__("pathlib").Path("/fixture/common.git"), 1, 2, 3,
    )
    return ProducerRun(
        producer_id, "fixture-project", run_id or "run-" + producer_id,
        "principal", 1, "assignment", "session", "sha256:" + "a" * 64,
        "sha256:" + "b" * 64,
        str(binding.git_common_directory) + "\x00fixture", binding, "disk",
        ProcessIdentity(101, 202, "test-boot"), 7, 8, 10,
    )


class _FakeLedger:
    """Test double for the canonical Host CAS critical section."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.row = {"producer_origin": {}}
        self.data = {}

    @contextmanager
    def locked(self):
        with self.lock:
            yield self.data, self.row


class _FakeStore:
    """Test double for the already-held local lifecycle payload and owner."""

    def __init__(self) -> None:
        self.rows = {}

    def _owner_observe_local(self):
        return b"fixture lifecycle bytes", None

    def _owner_validate_bytes(self, _raw):
        return {}

    def _producer_match(self, _document, run):
        row = self.rows.get(run.producer_id)
        if row is None or row["run"] != _producer_payload(run):
            raise HiveStateError("producer_run_stale")
        return row


def _harness():
    source = object.__new__(HostLifecycleSource)
    source.projects = ("fixture-project",)
    source.local_state = SimpleNamespace(physical_identity=(7, 8))
    ledger = _FakeLedger()
    source._ledger = ledger.locked
    source._save = lambda _data: None
    store = _FakeStore()
    session = object.__new__(_Session)
    session.origin = source
    session.store = store
    session.read_only = False
    session.coordinator = SimpleNamespace(_active=SimpleNamespace(get=lambda: session))
    token = _SOURCE_ATTESTATION_SESSION.set(session)
    lifecycle_store = object.__new__(WorktreeLifecycleStore)
    lifecycle_store._coordinator = lambda: SimpleNamespace(session=lambda: session)
    return source, ledger, store, session, token, lifecycle_store


def _record(lifecycle_store, run, kind, previous_state):
    lifecycle_store._record_host_producer_event(
        run, kind, previous_state=previous_state
    )


def test_real_store_bridge_binds_producer_transition_to_host_evidence():
    """The real store bridge persists a lifecycle row's actual producer phase."""
    source, ledger, store, _session, token, lifecycle_store = _harness()
    try:
        run = _run("producer-1")
        row = {
            "run": _producer_payload(run), "phase": "prepared", "runtime": None,
        }
        store.rows[run.producer_id] = row
        _record(lifecycle_store, run, "prepared", None)
        previous = _producer_digest(row)
        row = {**row, "phase": "bound", "runtime": {"scope": {"family": "test-family"}}}
        store.rows[run.producer_id] = row
        _record(lifecycle_store, run, "bound", previous)
        previous = _producer_digest(row)
        row = {**row, "phase": "teardown_claimed"}
        store.rows[run.producer_id] = row
        _record(lifecycle_store, run, "teardown_claimed", previous)
        previous = _producer_digest(row)
        row = {**row, "phase": "ended"}
        store.rows[run.producer_id] = row
        _record(lifecycle_store, run, "ended", previous)
        chain = ledger.row["producer_origin"][run.producer_id]
        assert chain["events"][0]["run"]["project_id"] == run.project_id
        assert chain["events"][0]["run"]["run_id"] == run.run_id
        assert chain["events"][0]["run"]["storage"] == [7, 8]
        assert chain["events"][0]["run"]["worktree"]
        assert chain["events"][0]["owner"]
        assert [event["kind"] for event in chain["events"]] == [
            "prepared", "bound", "teardown_claimed", "ended",
        ]
        assert chain["events"][1]["family"] != chain["events"][0]["family"]
        _validate_producer_origin(ledger.row["producer_origin"])
    finally:
        _SOURCE_ATTESTATION_SESSION.reset(token)


def test_missing_cross_store_append_cannot_be_bridged_by_later_event():
    """A local commit whose Host evidence append was interrupted stays a gap."""
    _source, _ledger, store, _session, token, lifecycle_store = _harness()
    try:
        run = _run("producer-gap")
        row = {
            "run": _producer_payload(run), "phase": "prepared", "runtime": None,
        }
        store.rows[run.producer_id] = row
        _record(lifecycle_store, run, "prepared", None)
        store.rows[run.producer_id] = {
            **row, "phase": "teardown_claimed",
            "runtime": {"scope": {"family": "test-family"}},
        }
        before_teardown_claim = _producer_digest(row)
        with pytest.raises(HiveStateError, match="gap_or_replay"):
            _record(lifecycle_store, run, "teardown_claimed", before_teardown_claim)
    finally:
        _SOURCE_ATTESTATION_SESSION.reset(token)


def test_replayed_or_stale_run_identity_is_rejected():
    """A replay cannot reuse a Producer ID with altered project or run identity."""
    _source, _ledger, store, _session, token, lifecycle_store = _harness()
    try:
        run = _run("producer-replay")
        store.rows[run.producer_id] = {
            "run": _producer_payload(run), "phase": "prepared", "runtime": None,
        }
        _record(lifecycle_store, run, "prepared", None)
        altered = _run("producer-replay", "different-run")
        with pytest.raises(HiveStateError, match="producer_run_stale"):
            _record(lifecycle_store, altered, "prepared", None)
    finally:
        _SOURCE_ATTESTATION_SESSION.reset(token)


def test_concurrent_producers_keep_independent_serialized_chains():
    """Concurrent producer evidence uses distinct runs under the fake Host lock."""
    source, ledger, store, session, token, lifecycle_store = _harness()
    runs = [_run("producer-a"), _run("producer-b")]
    for run in runs:
        store.rows[run.producer_id] = {
            "run": _producer_payload(run), "phase": "prepared", "runtime": None,
        }

    errors = []

    def append(run):
        local_token = _SOURCE_ATTESTATION_SESSION.set(session)
        try:
            _record(lifecycle_store, run, "prepared", None)
        except BaseException as exc:  # surfaced in the owning test thread
            errors.append(exc)
        finally:
            _SOURCE_ATTESTATION_SESSION.reset(local_token)

    try:
        threads = [threading.Thread(target=append, args=(run,)) for run in runs]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert set(ledger.row["producer_origin"]) == {run.producer_id for run in runs}
        _validate_producer_origin(ledger.row["producer_origin"])
    finally:
        _SOURCE_ATTESTATION_SESSION.reset(token)


def test_legacy_complete_origin_remains_fail_closed():
    """Producer evidence does not convert an unproven legacy history into ENROLL."""
    with pytest.raises(HiveStateError, match="lifecycle_complete_origin_unavailable"):
        HostLifecycleSource.attest(
            None, "ENROLL", identity={"test": "identity"},
            original_bytes=None, proposed_digest="0" * 64,
        )
