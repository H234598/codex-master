"""Guard a protection refresh without pretending to attest lifecycle origin."""

from contextlib import ExitStack, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
import fcntl
import json
import os
from types import SimpleNamespace

import pytest

from the_hive.hive import config, lifecycle_owner
from the_hive.hive.state import HiveStateError, HiveStateStore
from the_hive import worktree_lifecycle


@dataclass
class FixtureMetadata:
    schema_version: int
    registry_source: str
    registry_identity: str
    projection_digest: str
    owner_uid: int
    observer_gid: int
    observer_groups: tuple[int, ...]
    vaults: tuple[str, ...]
    documentation: tuple[str, ...]
    directories: tuple[str, ...]
    protection_owner: SimpleNamespace
    historical_protections: list[SimpleNamespace]


def generation(revision, *, projects=("test-project",), boundary="existing", directories=("stable",), gid=1000):
    metadata = FixtureMetadata(
        schema_version=2,
        registry_source="registry",
        registry_identity="registry-source",
        projection_digest="projection",
        owner_uid=1000,
        observer_gid=gid,
        observer_groups=(gid,),
        vaults=("vault",),
        documentation=("docs",),
        directories=directories,
        protection_owner=SimpleNamespace(lineage_id="same", revision=revision),
        historical_protections=[SimpleNamespace(
            origin="protected-legacy",
            logical_boundary="same-logical-boundary",
            physical_boundary=SimpleNamespace(path="same-physical-path", observation=boundary),
        )],
    )
    return SimpleNamespace(
        digest=f"sha256:{revision:064x}",
        vault_metadata=metadata,
        canonical_payload=lambda: {
            "repositories": projects,
            "host_instructions_digest": f"policy-{revision}",
            "vault_metadata": (revision, boundary),
        },
    )


def test_refresh_scope_only_allows_bound_observations():
    prior = generation(2, boundary="absent")
    assert lifecycle_owner._only_protection_observations_changed(prior, generation(3))
    assert not lifecycle_owner._only_protection_observations_changed(prior, generation(4))
    assert not lifecycle_owner._only_protection_observations_changed(prior, generation(3, projects=("different",)))
    assert not lifecycle_owner._only_protection_observations_changed(prior, generation(3, directories=("moved",)))
    assert not lifecycle_owner._only_protection_observations_changed(prior, generation(3, gid=1001))
    changed = generation(3)
    changed.vault_metadata.registry_identity = "different registry inode"
    assert not lifecycle_owner._only_protection_observations_changed(prior, changed)


@pytest.mark.parametrize("obstruction,error", [
    (None, None),
    ("fence", "lifecycle_registration_refresh_requires_uncommitted_source"),
    ("certificate", "lifecycle_registration_refresh_requires_uncommitted_source"),
    ("reservation", "lifecycle_registration_refresh_requires_uncommitted_source"),
    ("witness", "lifecycle_registration_refresh_has_witness"),
    ("anchor", "lifecycle_registration_refresh_has_anchor"),
    ("no_protection", "lifecycle_registration_refresh_requires_protected_legacy"),
])
def test_registration_refresh_preserves_opaque_legacy_reference(tmp_path, monkeypatch, obstruction, error):
    prior, current = generation(2), generation(3)
    certificate = {"test-only": "pinned"}
    row = {"root": [1, 2], "registration": prior.digest, "fence": 0, "committed": None,
           "pending": None, "native_certificate": certificate}
    ledger = {"reservations": {}, "revision": 0, "lifecycle_sources": {"test": row}}
    references = [] if obstruction == "no_protection" else [{"reference_id": "opaque-old", "created_at": 1}]
    raw = json.dumps({"schema_version": 1, "revision": 0, "worktrees": {}, "native_references": references}).encode()
    if obstruction == "fence":
        row["fence"] = 1
    if obstruction == "certificate":
        row["native_certificate"] = {"test-only": "other"}
    if obstruction == "reservation":
        ledger["reservations"]["test"] = {}
    if obstruction == "witness":
        (tmp_path / ".lifecycle-witness-evidence-test").write_text("interrupted")

    @contextmanager
    def witness_lock():
        descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield descriptor, None
        finally:
            os.close(descriptor)

    monkeypatch.setattr(lifecycle_owner, "HiveStateStore", lambda *a, **k: SimpleNamespace(
        _lifecycle_witness_lock=witness_lock))
    monkeypatch.setattr(config, "_protection_config", lambda value: prior)
    monkeypatch.setattr(worktree_lifecycle, "_ram_host_document", lambda document, owner: document)
    checkpoint = SimpleNamespace(
        immediate_predecessor=lambda: {"revision": 2, "config_bytes_base64": "eA=="},
        record={"revision": 3, "config_generation": current.digest},
        revalidate=lambda: None,
    )
    local = SimpleNamespace(
        physical_identity=(1, 2),
        read_existing_locked=nullcontext,
        _lifecycle_anchor_parent=lambda: nullcontext((None, None)),
        _lifecycle_anchor=lambda parent, key: {} if obstruction == "anchor" else None,
        _read_private_bytes_locked=lambda *a, **k: raw,
    )
    writes = []
    source = SimpleNamespace(
        config=current, local_state=local, native_certificate=certificate,
        host=SimpleNamespace(read_host_authority_locked=lambda path: ledger),
        _revalidate_acquired_inputs=lambda: None,
        _save=lambda document: writes.append(document),
    )
    before = dict(row)
    refresh = lifecycle_owner.HostLifecycleSource._refresh_uncommitted_registration
    if error is not None:
        with pytest.raises(HiveStateError, match=error):
            refresh(source, checkpoint, ledger, row, {})
        assert row == before and not writes
    else:
        refresh(source, checkpoint, ledger, row, {})
        assert row == dict(before, registration=current.digest) and writes == [ledger]
        assert json.loads(raw)["native_references"] == references


def bound_fixture(tmp_path, monkeypatch):
    """Use actual state locks and xattrs with synthetic provider observations."""
    host_root = tmp_path / "host-owner"
    host_root.mkdir(mode=0o700)
    host = HiveStateStore(host_root / "authority")
    local_root = tmp_path / "local-owner"
    local_root.mkdir(mode=0o700)
    local = HiveStateStore(local_root / "hive")
    witness = tmp_path / "witness"
    witness.mkdir(mode=0o700)
    monkeypatch.setattr(lifecycle_owner, "_vault_root_path", lambda: witness)
    prior, current = generation(2, boundary="absent"), generation(3)
    checkpoint = SimpleNamespace(
        immediate_predecessor=lambda: {"revision": 2, "config_bytes_base64": "eA=="},
        record={"revision": 3, "config_generation": current.digest},
        revalidate=lambda: None,
    )
    monkeypatch.setattr(config, "_protection_config", lambda value: prior)
    source = lifecycle_owner.HostLifecycleSource(
        config_path=tmp_path / "codex-hive.json", classes_path=tmp_path / "codex-agent-classes.json",
        state_root=local._root, native_registry_path=tmp_path / "native.json",
    )
    source.host, source.local_state, source.config = host, local, current
    source.key = lifecycle_owner.digest(str(local._root))
    source.native_certificate = {
        "files": [{"path": str(source.native_registry_path), "digest": "1" * 64, "stamp": [0] * 9}],
        "pin_root": str(tmp_path / "pins"), "pin_identity": [0] * 5,
        "pin_stamp": [0] * 2, "native_parent": [0] * 5,
    }
    monkeypatch.setattr(source, "_revalidate_acquired_inputs", lambda: None)
    row = {
        "root": list(local.physical_identity), "registration": prior.digest,
        "fence": 0, "committed": None, "pending": None,
        "native_certificate": source.native_certificate,
    }
    ledger = {
        "schema_version": 1, "ledger_epoch": "f" * 64, "revision": 7, "reservations": {},
        "host": {"machine_id": worktree_lifecycle._ram_machine_id(), "operator_uid": os.geteuid(),
                 "root": list(host.physical_identity)},
        "lifecycle_sources": {source.key: row},
    }
    payload = (b'{"schema_version":1,"revision":1,"worktrees":{},'
               b'"native_references":[{"reference_id":"historical","created_at":1}]}\n')
    with host.locked():
        host.initialize_host_authority_locked(worktree_lifecycle._HOST_RAM_PATH, ledger)
    with local.locked():
        local._replace_private_bytes_locked(worktree_lifecycle._STATE_PATH, payload)
    return source, checkpoint, witness, ledger, payload


def test_refresh_writes_only_the_host_registration_under_real_locks(tmp_path, monkeypatch):
    source, checkpoint, witness, initial, local_bytes = bound_fixture(tmp_path, monkeypatch)
    with source.host.locked():
        location = worktree_lifecycle._HOST_RAM_PATH
        ledger = source.host.read_host_authority_locked(location)
        source._refresh_uncommitted_registration(checkpoint, ledger, ledger["lifecycle_sources"][source.key], {})
        verified = source.host.read_host_authority_locked(location)
    expected = json.loads(json.dumps(initial))
    expected["revision"] += 1
    expected["lifecycle_sources"][source.key]["registration"] = source.config.digest
    assert verified == expected
    assert (source.local_state._root / worktree_lifecycle._STATE_PATH).read_bytes() == local_bytes
    assert sorted(path.name for path in witness.iterdir()) == [".lifecycle-witness.lock"]
    with source.local_state.read_existing_locked():
        with source.local_state._lifecycle_anchor_parent() as (parent, key):
            assert source.local_state._lifecycle_anchor(parent, key) is None


def test_interrupted_refresh_remains_unqualified_until_owner_recovery(tmp_path, monkeypatch):
    source, checkpoint, _, _, local_bytes = bound_fixture(tmp_path, monkeypatch)
    location = worktree_lifecycle._HOST_RAM_PATH
    host_path = source.host._root / location
    before_host = host_path.read_bytes()

    def interrupt(*args):
        raise OSError("fixture interrupted after pending anchor")

    with source.host.locked():
        ledger = source.host.read_host_authority_locked(location)
        monkeypatch.setattr(source.host, "_replace_private_bytes_locked", interrupt)
        with pytest.raises(OSError, match="fixture interrupted"):
            source._refresh_uncommitted_registration(checkpoint, ledger, ledger["lifecycle_sources"][source.key], {})
        with pytest.raises(HiveStateError, match="^host_authority_commit_uncertain$"):
            source.host.read_host_authority_locked(location)
    assert host_path.read_bytes() == before_host
    assert (source.local_state._root / worktree_lifecycle._STATE_PATH).read_bytes() == local_bytes


def test_refresh_cannot_take_a_live_source_namespace(tmp_path, monkeypatch):
    source, checkpoint, _, _, _ = bound_fixture(tmp_path, monkeypatch)
    host = source.host
    monkeypatch.setattr(HiveStateStore, "canonical_host", classmethod(lambda cls: host))
    lock = host._root / f".lifecycle-source-{source.key}.lock"
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH)
        with pytest.raises(HiveStateError, match="^lifecycle_registration_source_active$"):
            with source._hold(refresh_checkpoint=checkpoint):
                pytest.fail("live lifecycle source was taken over")
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("drift", [None, "instructions", "project"])
def test_refresh_entry_point_allows_the_normal_source_to_reopen(tmp_path, monkeypatch, drift):
    from the_hive import native_registry, server
    from the_hive.hive import repositories
    from the_hive.runtime_layout import MAINTENANCE_CONFIG_NAME

    source, checkpoint, _, _, local_bytes = bound_fixture(tmp_path, monkeypatch)
    host = source.host
    target = source.config
    target.schema_version = 3
    target.repositories = ({"repo_id": "test-project"},)
    monkeypatch.delattr(source, "_revalidate_acquired_inputs")
    monkeypatch.setattr(HiveStateStore, "canonical_host", classmethod(lambda cls: host))
    monkeypatch.setattr(HiveStateStore, "open_vault_protection_checkpoint",
                        staticmethod(lambda: nullcontext(checkpoint)))
    monkeypatch.setattr(config, "load_agent_class_catalog_snapshot_bytes",
                        lambda raw: SimpleNamespace(classes={}))
    monkeypatch.setattr(config, "load_hive_config_bytes", lambda raw, classes: target)
    monkeypatch.setattr(config, "load_maintenance_declarations", lambda *a, **k: None)
    monkeypatch.setattr(config, "select_protected_runtime_config",
                        lambda *a, **k: (target, (str(source.config_path), target.digest)))
    metadata = SimpleNamespace(close=lambda: None, revalidate_held=lambda: None)
    metadata_modes = []

    def pinned_metadata(value, *, allow_absent_history=False):
        assert value is target.vault_metadata
        metadata_modes.append(allow_absent_history)
        return SimpleNamespace(open=lambda: metadata)

    monkeypatch.setattr(repositories, "_PinnedMetadata", pinned_metadata)
    monkeypatch.setattr(server, "native_agent_registry_lock", nullcontext)
    monkeypatch.setattr(server, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(server, "STATE_ROOT", source.state_root.parent)
    monkeypatch.setattr(server, "NATIVE_AGENT_REGISTRY_FILE", source.native_registry_path)

    policy = tmp_path / "AGENTS.md"
    policy.write_bytes(b"fixture policy\n")
    target.host_instructions = policy
    target.host_instructions_digest = lifecycle_owner.digest(policy.read_bytes())
    if drift == "instructions":
        policy.write_bytes(b"changed fixture policy\n")
    project_checks = []

    def check_project():
        project_checks.append("checked")
        if drift == "project":
            raise HiveStateError("fixture project binding changed")

    access = SimpleNamespace(revalidate=check_project,
                             location=lambda name: SimpleNamespace(revalidate=lambda: None))
    runtime = SimpleNamespace(config=target, state=source.local_state,
                              hold_lifecycle_project_accesses=lambda: nullcontext({"test-project": access}))
    monkeypatch.setattr(server, "build_current_hive_runtime", lambda **kwargs: nullcontext(runtime))

    for path in (source.config_path, source.classes_path, source.config_path.with_name(MAINTENANCE_CONFIG_NAME)):
        path.write_text("{}\n", encoding="utf-8")
    source.native_registry_path.write_bytes(lifecycle_owner.encode(native_registry.empty_registry()))
    pin_root = tmp_path / "pin-owner"
    pin_root.mkdir(mode=0o700)
    pins = SimpleNamespace(_store=SimpleNamespace(state_root=pin_root),
                           session_ids=lambda: (), revalidate=lambda: None)
    monkeypatch.setattr(native_registry, "hold_retained_pin_bindings", lambda: nullcontext(pins))
    with ExitStack() as stack:
        *_, certificate = source._capture_native(pins, stack)
    ledger_path = worktree_lifecycle._HOST_RAM_PATH
    with host.locked():
        fixture_ledger = host.read_host_authority_locked(ledger_path)
        fixture_ledger["lifecycle_sources"][source.key]["native_certificate"] = certificate
        host.replace_host_authority_locked(ledger_path, fixture_ledger)

    with pytest.raises(HiveStateError, match="^lifecycle_source_binding_changed$"):
        with source.hold():
            pytest.fail("stale registration was accepted before refresh")
    if drift is not None:
        expected = ("lifecycle_registration_refresh_policy_changed" if drift == "instructions"
                    else "fixture project binding changed")
        with pytest.raises(HiveStateError, match=f"^{expected}$"):
            source.refresh_protected_legacy_registration()
        assert metadata_modes == [True, False]
        with host.locked():
            assert host.read_host_authority_locked(ledger_path) == fixture_ledger
        return
    assert source.refresh_protected_legacy_registration() == target.digest
    assert len(project_checks) >= 2
    with source.hold() as (freshness, origin):
        assert freshness is origin is source and source.read_committed() is None
        assert source.read_pending() is None
        assert source.original == local_bytes
        proof = lifecycle_owner.ProtectedLegacyStatement(
            "1" * 64, lifecycle_owner.digest(local_bytes), source.projects, source.heads,
        )
        assert ("registration", str(source.config_path), target.digest.removeprefix("sha256:")) \
            in proof.current_source_heads
    assert metadata_modes == [True, False, True]
    with host.locked():
        verified = host.read_host_authority_locked(ledger_path)
    fixture_ledger["revision"] += 1
    fixture_ledger["lifecycle_sources"][source.key]["registration"] = target.digest
    assert verified == fixture_ledger


@pytest.mark.parametrize("drift", [None, "mount", "bytes"])
def test_legacy_attestation_compares_canonical_mount_observations(tmp_path, monkeypatch, drift):
    source, _, _, _, raw = bound_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(source, "revalidate", lambda: None)
    source.local_input = SimpleNamespace(revalidate=lambda: None)
    source.original = raw
    source.projects = ("test-project",)
    source.heads = tuple((name, f"fixture/{name}", "2" * 64)
                         for name in sorted(lifecycle_owner._ORIGIN_CATEGORIES))
    local = source.local_state
    with local.locked():
        observed = lifecycle_owner._node(local._held_root_descriptor())
        identity = {"root": json.loads(lifecycle_owner.encode(observed))}
        if drift == "mount":
            identity["root"]["mount"]["mountpoint"] += "/changed"
        session = object.__new__(lifecycle_owner._Session)
        session.origin = source
        session.read_only = False
        session.identity = identity
        session.coordinator = SimpleNamespace(_active=ContextVar("current-fixture", default=session),
                                              runtime=SimpleNamespace(config=source.config))
        token = lifecycle_owner._SOURCE_ATTESTATION_SESSION.set(session)
        try:
            if drift is not None:
                with pytest.raises(HiveStateError, match="^lifecycle_protected_origin_mismatch$"):
                    source.attest_protected_legacy(identity, raw + b"\n" if drift == "bytes" else raw)
            else:
                proof = source.attest_protected_legacy(identity, raw)
                assert proof.original_digest == lifecycle_owner.digest(raw)
                assert proof.historical_interval == proof.reference_joins == "unknown"
        finally:
            lifecycle_owner._SOURCE_ATTESTATION_SESSION.reset(token)
