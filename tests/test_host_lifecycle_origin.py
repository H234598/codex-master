"""Fail-closed contracts for host lifecycle origin evidence.

These tests deliberately avoid opening the production Host state or creating
test doubles that could be mistaken for an authoritative origin producer.
"""

import pwd

import pytest

from the_hive.hive.lifecycle_owner import (
    HostLifecycleSource,
    LifecycleOriginStatement,
)
from the_hive.hive.state import HiveStateError, HiveStateStore


def test_missing_host_operator_has_a_typed_error(monkeypatch):
    def missing_account(account):
        if account != "teladi":
            pytest.fail(f"Unexpected operator lookup: {account}")
        raise KeyError(account)

    monkeypatch.setattr(pwd, "getpwnam", missing_account)
    with pytest.raises(HiveStateError, match="host_operator_unavailable"):
        HiveStateStore.canonical_host(read_only=True)


def test_observation_cannot_create_a_lifecycle_source_lock(tmp_path, monkeypatch):
    host_root = tmp_path / "host"
    local_root = tmp_path / "local"
    host_root.mkdir(mode=0o700)
    local_root.mkdir(mode=0o700)

    def open_host(cls, *, read_only):
        if not read_only:
            pytest.fail("A Lifecycle observation requested the writable Host owner")
        return cls(host_root, read_only=True, create=False)

    monkeypatch.setattr(HiveStateStore, "canonical_host", classmethod(open_host))
    source = HostLifecycleSource(
        config_path=tmp_path / "config",
        classes_path=tmp_path / "classes",
        native_registry_path=tmp_path / "native",
        state_root=local_root,
        observation=True,
    )
    with pytest.raises(FileNotFoundError):
        with source.hold():
            pytest.fail("A missing source lock cannot qualify an observation")
    if tuple(host_root.iterdir()) or tuple(local_root.iterdir()):
        pytest.fail("The unsuccessful observation wrote to Host or local state")
    with pytest.raises(HiveStateError, match="lifecycle_read_only"):
        source._save({"revision": 0})


@pytest.mark.parametrize("kind", ["ENROLL", "IMPORT", "REBIND"])
def test_host_lifecycle_origin_without_authoritative_history_stays_closed(kind):
    with pytest.raises(
        HiveStateError, match="lifecycle_complete_origin_unavailable"
    ):
        HostLifecycleSource.attest(
            None,
            kind,
            identity={"test": "identity"},
            original_bytes=None,
            proposed_digest="0" * 64,
        )


def test_partial_lifecycle_origin_sources_cannot_be_called_complete():
    with pytest.raises(
        HiveStateError, match="lifecycle_origin_coverage_incomplete"
    ):
        LifecycleOriginStatement(
            kind="ENROLL",
            identity_digest="0" * 64,
            original_digest=None,
            proposed_digest="1" * 64,
            covered_projects=("codex-master",),
            coverage_start="current-observation",
            coverage_end="current-observation",
            source_heads=(("registration", "current", "2" * 64),),
        )
