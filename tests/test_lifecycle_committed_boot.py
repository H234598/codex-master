"""Private disk fixtures for the quiescent Host/State/Witness boot CAS."""

from copy import deepcopy
from contextlib import ExitStack
from dataclasses import asdict, dataclass, replace
import json
import os
from pathlib import Path
from threading import RLock
from types import SimpleNamespace

import pytest

from the_hive.hive import config, lifecycle_boot, lifecycle_owner as owner, repositories, state
from the_hive.hive.source_input import HiveRuntimeError, _SourceInput
from the_hive.hook_session_pin_store import _binding_name
from the_hive.native_registry import empty_registry
from the_hive.hive.lifecycle_owner import digest, encode
from the_hive.hive.lifecycle_boot_observations import _BootObservations
from the_hive import worktree_lifecycle as lifecycle
from the_hive.runtime_process import G5ScopeIdentity
from the_hive.worktree_lifecycle import _HOST_RAM_PATH, _STATE_PATH, WorktreeLifecycleStore


@pytest.mark.parametrize("replace_directory", [False, True])
def test_native_certificate_keeps_one_pin_directory_open(
    tmp_path, monkeypatch, replace_directory,
):
    registry = tmp_path / "native.json"
    registry.write_bytes(encode(empty_registry()))
    pin_root = tmp_path / "pins"
    pin_root.mkdir()
    sessions = ("first", "second")
    for session in sessions:
        (pin_root / _binding_name(session)).write_bytes(session.encode())
    pins = SimpleNamespace(
        _store=SimpleNamespace(state_root=pin_root),
        session_ids=lambda: sessions,
        revalidate=lambda: None,
    )
    checks = []
    revalidate_directory = repositories._OpenedDirectory.revalidate
    revalidate_file = _SourceInput._revalidate_file

    def check_directory(directory):
        if directory.path == pin_root:
            checks.append("directory")
        revalidate_directory(directory)

    def check_file(value):
        revalidate_file(value)
        if value.parent.path == pin_root:
            checks.append("pin")
            if replace_directory and value.name == _binding_name(sessions[-1]):
                pin_root.rename(tmp_path / "previous-pins")
                pin_root.mkdir()

    monkeypatch.setattr(repositories._OpenedDirectory, "revalidate", check_directory)
    monkeypatch.setattr(_SourceInput, "_revalidate_file", check_file)

    with ExitStack() as stack:
        if replace_directory:
            with pytest.raises(repositories.RepositoryError, match="storage_directory_changed"):
                owner._capture_native_inputs(registry, pins, stack)
            assert checks == ["directory", "pin", "pin", "directory"]
            return
        inputs, pin, _, _, certificate = owner._capture_native_inputs(registry, pins, stack)
        assert checks == ["directory", "pin", "pin", "directory"]
        assert len(inputs) == len(certificate["files"]) == 3
        assert all(value.parent is pin for value in inputs[1:])
        for value in inputs:
            value.revalidate()


@pytest.mark.parametrize("change", [None, "file", "directory_during_read"])
def test_native_certificate_checks_shared_directory_around_all_pin_reads(
    tmp_path, monkeypatch, change,
):
    registry = tmp_path / "native.json"
    registry.write_bytes(encode(empty_registry()))
    pin_root = tmp_path / "pins"
    pin_root.mkdir()
    sessions = ("first", "second", "third")
    for session in sessions:
        (pin_root / _binding_name(session)).write_bytes(session.encode())
    pins = SimpleNamespace(
        _store=SimpleNamespace(state_root=pin_root),
        session_ids=lambda: sessions,
        revalidate=lambda: None,
    )
    with ExitStack() as stack:
        inputs, directory, stamp, _, certificate = owner._capture_native_inputs(registry, pins, stack)
        source = object.__new__(owner.HostLifecycleSource)
        source.native_inputs = inputs
        source.native_certificate = certificate
        source.pin_directory = directory
        source.pin_stamp = stamp
        source._input_guard = RLock()
        checks = []
        revalidate_directory = type(directory).revalidate
        revalidate_file = _SourceInput._revalidate_file

        def revalidate_parent(candidate):
            if candidate is directory:
                checks.append("directory")
            return revalidate_directory(candidate)

        def read_file(candidate):
            revalidate_file(candidate)
            if candidate.parent is directory:
                checks.append("pin")
            if change == "directory_during_read" and candidate is inputs[-1]:
                pin_root.rename(tmp_path / "previous-pins")
                pin_root.mkdir()

        monkeypatch.setattr(type(directory), "revalidate", revalidate_parent)
        monkeypatch.setattr(_SourceInput, "_revalidate_file", read_file)
        if change == "file":
            (pin_root / inputs[-1].name).write_bytes(b"changed")
            with pytest.raises(HiveRuntimeError, match="source_input_changed"):
                source._match_native(certificate)
        elif change == "directory_during_read":
            with pytest.raises(repositories.RepositoryError, match="storage_directory_changed"):
                source._match_native(certificate)
        else:
            source._match_native(certificate)
            assert checks == ["directory", "pin", "pin", "pin", "directory"]


@pytest.mark.parametrize("mount_changed", [False, True])
def test_native_certificate_refresh_uses_one_checked_mount_observation(
    tmp_path, monkeypatch, mount_changed,
):
    registry = tmp_path / "native.json"
    registry.write_bytes(encode(empty_registry()))
    pin_root = tmp_path / "pins"
    pin_root.mkdir()
    sessions = ("first", "second")
    for session in sessions:
        (pin_root / _binding_name(session)).write_bytes(session.encode())
    pins = SimpleNamespace(
        _store=SimpleNamespace(state_root=pin_root),
        session_ids=lambda: sessions,
        revalidate=lambda: None,
    )
    with ExitStack() as stack:
        _, directory, _, _, certificate = owner._capture_native_inputs(registry, pins, stack)
        mount_id = directory.mount.mount_id
    before = repositories._mount_table()
    after = before
    if mount_changed:
        after = {**before, mount_id: (*before[mount_id][:-1], ("ro",))}
        assert after[mount_id] != before[mount_id]
    mounts = iter((before, after))
    monkeypatch.setattr(repositories, "_mount_table", lambda: next(mounts))

    source = object.__new__(owner.HostLifecycleSource)
    source.native_registry_path = registry
    source.pin_root = str(pin_root)
    source.native_certificate = {**certificate, "pin_stamp": [0, 0]}
    source.native_stack = ExitStack()
    source.heads = ()
    source._input_guard = RLock()
    try:
        if mount_changed:
            with pytest.raises(repositories.RepositoryError, match="metadata_directory_changed"):
                source._match_native(certificate)
        else:
            source._match_native(certificate)
            assert source.native_certificate == certificate
            assert all(value.parent is source.pin_directory for value in source.native_inputs[1:])
        assert next(mounts, None) is None
    finally:
        source.native_stack.close()


def test_approved_mount_pairs_are_accounted_for_when_regular_checks_pass():
    def mount(filesystem, path, boot):
        return dict(filesystem=filesystem, mountpoint=path, boot_id=boot, root="/",
                    options=["rw"], super_options=["rw"], source=filesystem)

    def node(inode, directory_mount, path):
        return dict(path=path, mount=directory_mount,
                    identity=dict(device=7, inode=inode, uid=1000, gid=1000,
                                  mode=0o700, acl_digest="unchanged"))

    scope = lifecycle_boot._BootScope(
        3, 4, mount("btrfs", "/home", "previous"), mount("btrfs", "/home", "current"),
    )
    a = node(1, mount("tmpfs", "/run", "previous"), "/run")
    b = node(2, mount("tmpfs", "/run", "current"), "/run")
    c = node(3, mount("fuseblk", "/run/media/disk", "previous"), "/run/media/disk")
    d = node(3, mount("fuseblk", "/run/media/disk", "current"), "/run/media/disk")
    assert scope.mount(a["mount"], b["mount"]) and not scope.observations(a, b)
    assert scope.observations(c, d)

    def historical(ancestor, terminal):
        return dict(origin="retained", logical_boundary=dict(
            path="/home/retired", first_missing_component="/home/retired", directories=[],
            terminal_directory=None, alias=None,
        ), physical_boundary=dict(
            path=terminal["path"], first_missing_component=None, directories=[ancestor],
            terminal_directory=terminal, alias=None,
        ))

    approved_mounts = (
        (a["mount"], b["mount"], (7, 7)),
        (c["mount"], d["mount"], (7, 7)),
    )

    def compare(observed, approvals):
        return scope.compare_approved_foreign_denies(
            historical(a, c), historical(b, observed), approved_aliases={},
            approved_ancestors={"/run": (a, b)}, approved_mounts=approvals,
        )

    assert compare(d, approved_mounts)
    unrelated = (c["mount"], dict(d["mount"], source="unobserved"), (7, 7))
    assert not compare(d, (*approved_mounts, unrelated))
    assert not compare(dict(d, identity=dict(d["identity"], inode=4)), approved_mounts)


def test_approved_alias_with_unchanged_inode_is_accounted_for():
    previous_mount = dict(filesystem="btrfs", mountpoint="/home", boot_id="previous")
    current_mount = dict(previous_mount, boot_id="current")
    scope = lifecycle_boot._BootScope(3, 4, previous_mount, current_mount)
    path, target = "/home/retired", "/run/media/disk/retired"
    identity = dict(device=3, inode=10, uid=1000, gid=1000, mode=0o120777,
                    acl_digest="unchanged")
    before = dict(path=path, link_text=target, identity=identity, ctime_ns="10")
    after = dict(before, identity=dict(identity, device=4))
    assert scope.observations(before, after)

    def historical(alias):
        logical = dict(path=path, first_missing_component=None, directories=[],
                       terminal_directory=None, alias=alias)
        physical = dict(path=target, first_missing_component=target, directories=[],
                        terminal_directory=None, alias=None)
        return dict(origin="retained", logical_boundary=logical, physical_boundary=physical)

    def compare(aliases):
        return scope.compare_approved_foreign_denies(
            historical(before), historical(after), approved_aliases=aliases,
            approved_ancestors={}, approved_mounts=(),
        )

    assert compare({path: (before, after)})
    assert not compare({path: (before, dict(after, link_text="/unobserved"))})
    assert not compare({"/unobserved": (before, after)})


def _ended_records(path, common, source, fault):
    observed_path = path.with_name("other") if fault == "path" else path
    binding = lifecycle.WorktreeBinding(
        "repo:fixture", observed_path, Path(common["path"]), source["device"],
        source["inode"] + (fault == "inode"), 1,
    )
    process = lifecycle.ProcessIdentity(1, 1, "before")
    generation = "sha256:" + "a" * 64
    common_key = f'{common["path"]}\0{common["device"]}:{common["inode"]}'
    producer = lifecycle.ProducerRun(
        "p", "other" if fault == "project" else "project", "run", "principal", 1,
        "assignment", "session", generation, generation, common_key, binding,
        "disk", process, source["device"], 1, 1,
    )
    quality = lifecycle.SourceQualityRun(
        "q", "run", binding, binding, common_key, str(path.parent), source["device"],
        1, 1, generation, "registered_source_quality", "guard", "principal", "test",
        "a" * 64, "b" * 64, process, source["device"], 1, 1,
    )
    if fault == "quality_inode":
        quality = replace(quality, main=replace(binding, inode=binding.inode + 1))
    if fault == "quality_common":
        quality = replace(quality, common_key=common_key + "0")
    worktrees = {}
    if fault.startswith(("joined_", "quality_source_", "nested_")):
        retained = replace(
            binding, canonical_source_path=path.parent / ".hive/worktrees/retired",
            inode=640,
        )
        observed = retained
        if fault.endswith("_path"):
            observed = replace(observed, canonical_source_path=path.parent / "foreign")
        if fault.endswith("_inode"):
            observed = replace(observed, inode=641)
        if fault.endswith("_device"):
            observed = replace(observed, device=observed.device + 12)
        if fault.startswith(("joined_", "nested_")):
            lease = lifecycle.UseLease(
                "use", observed, "principal", "session", "assignment",
                1, 1, process, None, None, 1,
            )
            producer = replace(producer, binding=observed, use_lease=lease)
        if fault.startswith(("quality_source_", "nested_")):
            quality = replace(quality, source=observed)
        tree = lifecycle._empty_tree(retained)
        if fault != "joined_missing_end":
            tree["use_history"].append({
                "lease_id": "use", "event": "process_exit_observed", "observed_at": 2,
            })
        worktrees[lifecycle._binding_key(retained)] = tree
    unit = "the-hive-resource-" + "0" * 32 + ".scope"
    storage = {"path": str(path), "device": source["device"], "inode": 1, "mount_id": 1}
    runtime = {
        "producer_id": "p", "holder_pid": 1, "holder_start_ticks": 1, "boot_id": "before",
        "pidfd_device": 1, "pidfd_inode": 1, "runtime_manifest": generation,
        "helper": "b" * 64, "launch_sha256": "c" * 64,
        "scope": asdict(G5ScopeIdentity(unit, "/the-hive.slice/" + unit, "1" * 32, 1, 1)),
        "mount": dict.fromkeys(lifecycle.RamMountIdentity.__dataclass_fields__, 1),
        "storage": {kind: storage for kind in ("disk", "scratch", "artifacts")},
    }
    runtime["mount"].update(filesystem="btrfs", max_bytes=0, options=["nodev", "nosuid", "noexec"])
    return {
        "schema_version": 5, "ram_runs": {}, "native_associations": {}, "worktrees": worktrees,
        "producer_runs": {"p": {
            "run": lifecycle._producer_payload(producer), "phase": "ended", "revision": 4,
            "runtime": runtime, "end": "d" * 64, "ended_at": 2, "teardown": "e" * 64,
            "claim": asdict(lifecycle.ProducerClaim("p", "claim", 3, process)),
            "results": {"artifacts_path": str(path), "manifest_digest": "a" * 64, "persistence_receipt": "b" * 64},
        }},
        "quality_runs": {"q": {
            "run": lifecycle._quality_run_payload(quality), "phase": "ended", "revision": 2,
            "steps": [], "failure": None, "end": "d" * 64, "ended_at": 2,
            "storage_retirement": "not_authorized",
        }},
    }


@pytest.fixture
def boot(tmp_path, monkeypatch, request):
    mode = getattr(request, "param", "")
    reobserve = mode.startswith("reobserve")
    def store(name):
        parent = tmp_path / name
        parent.mkdir(mode=0o700)
        return state.HiveStateStore(parent / ("hive" if reobserve and name == "local" else "state"))

    host, local, witness = map(store, ("host", "local", "witness"))
    monkeypatch.setattr(owner, "_vault_root_path", lambda: witness._root)
    monkeypatch.setattr("the_hive.worktree_lifecycle._ram_machine_id", lambda: "1" * 32)
    volume = "11111111-2222-3333-4444-555555555555"
    monkeypatch.setattr(state, "_vault_filesystem_uuid", lambda path: volume)
    new_device = host.physical_identity[0]
    old_device = new_device if mode == "reobserve_a_equal" else new_device + 1
    before_mount = repositories.MountIdentity(
        1, 1, "before", 1, 1, 1, "0:1", "/home", tmp_path, "btrfs", "/dev/fixture",
        ("rw",), ("rw", "subvol=/home"),
    )
    after_boot_id = "00000000-0000-4000-8000-000000000003" if mode == "reobserve_approved" else "after"
    after_mount = replace(before_mount, boot_id=after_boot_id,
                          device=before_mount.device if old_device == new_device else "0:2",
                          mount_id=2, unique_id=2)
    monkeypatch.setattr(repositories, "_mount_identity", lambda fd: after_mount)
    monkeypatch.setattr(owner, "_mount_identity", lambda fd: after_mount)

    def old_pair(pair):
        return [old_device, pair[1]]

    def old_node(node):
        return {
            "node": dict(node["node"], device=old_device),
            "mount": json.loads(encode(asdict(before_mount))),
        }

    node = repositories.NodeIdentity(new_device, 400, os.geteuid(), os.getegid(), 0o40700, "sha256:" + "a" * 64)
    directory = repositories.MetadataDirectory(tmp_path, node, after_mount)
    prior_directory = replace(directory, identity=replace(node, device=old_device), mount=before_mount)
    container = tmp_path / "project" if reobserve else tmp_path
    common = {"path": str(container / "repo/.git"), "device": new_device, "inode": 403}
    physical = {"node": asdict(node), "mount": json.loads(encode(asdict(after_mount)))}
    roots = [physical] * 3
    if reobserve:
        common_path = Path(common["path"])
        common_path.mkdir(parents=True)

        def observed(path):
            fd = repositories._open_directory(path)
            try:
                return json.loads(encode(owner._node(fd)))
            finally:
                os.close(fd)

        roots = [observed(path) for path in (container, common_path.parent, common_path)]
        physical = roots[1]
        common.update(inode=roots[2]["node"]["inode"])
    old_common = dict(common, device=old_device)
    repo = {"repo_id": "project", "common_git_identity": common}
    projects = [{
        "repo_id": "project", "common": common, "generation": "new",
        "roots": roots, "source": physical,
    }]
    old_projects = [{
        "repo_id": "project", "common": old_common, "generation": "old",
        "roots": [old_node(pin) for pin in roots], "source": old_node(physical),
    }]
    runtime_project_rows = owner._Session.project_rows
    monkeypatch.setattr(owner._Session, "project_rows", lambda self, runtime, accesses: projects)

    def manifest(revision, registration, folder, repository):
        def payload():
            return {
                "repositories": [repository],
                "vault_metadata": {
                    "directories": [json.loads(encode(asdict(folder)))],
                    "protection_owner": {"lineage_id": "fixed", "revision": revision},
                },
            }
        return SimpleNamespace(
            digest=registration, canonical_payload=payload,
            vault_metadata=SimpleNamespace(directories=(folder,)),
        )

    old_config = manifest(7, "a" * 64, prior_directory, dict(repo, common_git_identity=old_common))
    new_config = manifest(8, "b" * 64, directory, repo)
    monkeypatch.setattr(config, "_protection_config", lambda raw: old_config)
    checkpoint = SimpleNamespace(
        record_digest="sha256:" + "c" * 64,
        record={"config_generation": new_config.digest, "revision": 8},
        immediate_predecessor=lambda: {"revision": 7, "config_bytes_base64": "e30="},
        revalidate=lambda: None,
    )
    source = owner.HostLifecycleSource(
        config_path=None, classes_path=None, state_root=local._root, native_registry_path=None,
    )
    source.host, source.local_state = host, local
    source.key = digest(str(local._root))
    source.config = new_config
    epoch = "d" * 64
    source.epoch = epoch
    source.enrollment = digest([epoch, source.key, "protected-legacy"])
    source.lineage = digest([epoch, source.key])
    source.native_certificate = {
        "files": [{"path": str(tmp_path / "native"), "stamp": [new_device] + [1] * 8, "digest": "e" * 64}],
        "pin_root": str(tmp_path / "pin"), "pin_identity": [new_device] + [1] * 4,
        "native_parent": [new_device] + [1] * 4, "pin_stamp": [1, 1],
    }
    source.native_inputs = (SimpleNamespace(fd=None, parent=SimpleNamespace(fd=None)),)
    source.pin_directory = SimpleNamespace(fd=None)
    source.projects = ("project",)
    location = SimpleNamespace(revalidate=lambda: None, canonical_path=tmp_path / "repo")
    accesses = {"project": SimpleNamespace(
        revalidate=lambda: None, location=lambda name: location, project_container=tmp_path,
    )}
    monkeypatch.setattr(source, "_revalidate_acquired_inputs", lambda: None)
    monkeypatch.setattr(source, "_check", lambda **kwargs: None)
    monkeypatch.setattr(source, "_match_native", lambda cert: None)
    runtime = SimpleNamespace(state=local)
    coordinator = owner.LifecycleCoordinator(runtime, source)
    document = {
        "schema_version": 1, "revision": 1, "worktrees": {},
        "native_references": [{"reference_id": "opaque-old", "created_at": 1}],
    }
    if hasattr(request, "param") and not reobserve:
        document.update(_ended_records(
            location.canonical_path, old_common, old_projects[0]["source"]["node"], request.param,
        ))
    raw = encode(document)
    with witness._lifecycle_witness_lock() as (root, lock), local.locked():
        local._replace_private_bytes_locked(_STATE_PATH, raw)
        session = owner._Session(
            coordinator, WorktreeLifecycleStore(local), source, source, {}, host, root, lock,
            boot_lineage=(source.enrollment, source.lineage),
        )
        identity = dict(session.identity, projects=old_projects, lock=old_pair(session.identity["lock"]))
        for field in ("root", "witness_root", "witness_lock", "anchor_parent"):
            identity[field] = old_node(identity[field])
        statement = asdict(owner.ProtectedLegacyStatement(
            digest(identity), digest(raw), ("project",),
            tuple((kind, kind, digest(kind)) for kind in sorted(owner._ORIGIN_CATEGORIES)),
        ))
        protection = {"statement": statement, "native_references": document["native_references"]}
        previous = None
        for index in range(5):
            transaction = digest(["tx", index])
            evidence = {"kind": "UPDATE", "identity": identity, "protection": protection}
            if index == 0:
                evidence.update(
                    kind="ADOPT_PROTECTED_LEGACY", previous=None, transaction=transaction,
                    origin=statement, old_payload=digest(raw), payload=digest(raw),
                )
                witness._lifecycle_witness_write_once(kind="staging", transaction_id=transaction, data=raw)
            meta = encode(evidence)
            witness._lifecycle_witness_write_once(
                kind="transaction", transaction_id=transaction, data=meta,
            )
            head = state.LifecycleWitnessHead(
                index * 2, previous, transaction, source.enrollment, source.lineage,
                "pending", document["schema_version"], 1, digest(raw),
                digest({key: (row["revision"], row["fence"]) for key, row in document["worktrees"].items()}),
                digest(identity), digest(meta),
            )
            pending = witness._lifecycle_witness_compare_append(previous, head)
            final = replace(head, sequence=head.sequence + 1, previous_digest=pending, phase="committed")
            previous = witness._lifecycle_witness_compare_append(pending, final)
        with local._lifecycle_anchor_parent() as (parent, key):
            anchor = local._encode({
                "root": old_pair(list(local.physical_identity)), "lock": identity["lock"],
                "committed": digest(raw), "pending": None,
            })
            os.setxattr(parent, key, anchor)
        committed = state.LifecycleFreshnessCommitted(
            source.enrollment, source.lineage, 10, 5, 9, previous, digest(raw), digest(identity),
        )
    old_native = json.loads(encode(source.native_certificate))
    old_native["files"][0]["stamp"][0] = old_native["pin_identity"][0] = old_native["native_parent"][0] = old_device
    ledger = {
        "schema_version": 1, "ledger_epoch": epoch, "revision": 20, "reservations": {},
        "host": {"machine_id": "1" * 32, "operator_uid": os.geteuid(), "root": old_pair(list(host.physical_identity))},
        "lifecycle_sources": {source.key: {
            "root": old_pair(list(local.physical_identity)), "registration": old_config.digest,
            "fence": 5, "committed": asdict(committed), "pending": None, "native_certificate": old_native,
        }},
    }
    with host.locked():
        host.initialize_host_authority_locked(_HOST_RAM_PATH, ledger)
    attribute = lifecycle_boot._HOST_ANCHOR
    value = json.loads(os.getxattr(host._root.parent, attribute))
    value.update(root=ledger["host"]["root"], lock=old_pair(value["lock"]))
    stale_anchor = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    os.setxattr(host._root.parent, attribute, stale_anchor)
    request = lifecycle_boot.BootContinuation(
        digest(stale_anchor), digest(host._encode(ledger)), digest(anchor), previous, "c" * 64, volume,
    )
    return SimpleNamespace(
        host=host, local=local, witness=witness, source=source, runtime=runtime, request=request,
        checkpoint=checkpoint, raw=raw, committed=committed, local_key=key, accesses=accesses,
        manifest=manifest, directory=directory, repo=repo, projects=projects,
        old_config=old_config, mode=mode, runtime_project_rows=runtime_project_rows,
    )


def _continue(boot, request=None):
    with boot.host.locked(create=False):
        return lifecycle_boot.continue_locked(
            boot.source, boot.checkpoint, boot.runtime, boot.accesses, request or boot.request,
        )


@pytest.mark.parametrize(
    "boot, error", [
        ("valid", None), ("inode", "lifecycle_producer_project_binding_invalid"),
        ("project", "lifecycle_historical_project_changed"),
        ("path", "lifecycle_historical_source_path_changed"),
        ("quality_inode", "lifecycle_quality_project_binding_invalid"),
        ("quality_common", "lifecycle_historical_project_changed"),
    ], indirect=["boot"],
)
def test_boot_preserves_only_qualified_ended_records(boot, error):
    parent = boot.host._root.parent
    attribute = lifecycle_boot._HOST_ANCHOR
    before = os.getxattr(parent, attribute)
    if error is not None:
        with pytest.raises(state.HiveStateError, match=error):
            _continue(boot)
        assert os.getxattr(parent, attribute) == before
        return
    receipt = _continue(boot)
    document = json.loads(boot.raw)
    assert receipt["ended_runs"] == {
        kind: {key: {"project": "project", "digest": digest(row)} for key, row in document[kind].items()}
        for kind in ("producer_runs", "quality_runs")
    }
    assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
    assert _continue(boot) == receipt
    with boot.host.locked(), boot.witness._lifecycle_witness_lock() as (root, lock), boot.local.locked():
        coordinator = owner.LifecycleCoordinator(boot.runtime, boot.source)
        boot.local._lifecycle_coordinator = coordinator
        session = owner._Session(
            coordinator, WorktreeLifecycleStore(boot.local), boot.source, boot.source,
            boot.accesses, boot.host, root, lock,
        )
        token = coordinator._active.set(session)
        try:
            assert session.verify_stable()[2:] == (boot.request.witness, boot.committed)
            document["producer_runs"]["p"]["teardown"] = "f" * 64
            with pytest.raises(state.HiveStateError, match="lifecycle_producer_project_binding_invalid"):
                session.check_project_membership(document, boot_binding=receipt)
        finally:
            coordinator._active.reset(token)


def test_partial_plan_write_before_host_pending_can_retry(boot, monkeypatch):
    parent = boot.host._root.parent
    anchor = os.getxattr(parent, lifecycle_boot._HOST_ANCHOR)
    original_write = os.write
    started = False

    def interrupt(fd, data):
        nonlocal started
        if started:
            raise OSError("fixture stopped during plan write")
        started = True
        return original_write(fd, data[:19])

    with monkeypatch.context() as first:
        first.setattr(os, "write", interrupt)
        with pytest.raises(OSError, match="stopped during plan write"):
            _continue(boot)
    assert started
    assert os.getxattr(parent, lifecycle_boot._HOST_ANCHOR) == anchor
    assert not list(boot.witness._root.glob(".lifecycle-witness-boot-plan-*"))
    assert _continue(boot)["witness"] == boot.request.witness


@pytest.mark.parametrize("name", ["stage", "final"])
def test_plan_name_rebinding_does_not_reach_host_pending(boot, monkeypatch, name):
    root = boot.witness._root
    attribute = lifecycle_boot._HOST_ANCHOR
    anchor = os.getxattr(boot.host._root.parent, attribute)
    if name == "stage":
        verify_lock = state.HiveStateStore._verify_lifecycle_witness_lock

        def rebind_stage(self, root_fd, lock):
            verify_lock(self, root_fd, lock)
            for entry in root.glob(".lifecycle-boot-stage-*"):
                entry.rename(root / "retained-stage")
                entry.write_bytes(b"replacement stage")
                entry.chmod(0o600)

        monkeypatch.setattr(state.HiveStateStore, "_verify_lifecycle_witness_lock", rebind_stage)
        reason = "lifecycle_boot_plan_stage_changed"
    else:
        write_once = state.HiveStateStore._lifecycle_witness_write_once

        def rebind_final(self, *, kind, transaction_id, data):
            write_once(self, kind=kind, transaction_id=transaction_id, data=data)
            if kind == "boot-plan":
                entry = root / (".lifecycle-witness-boot-plan-" + transaction_id)
                entry.rename(root / "retained-plan")
                entry.write_bytes(b"replacement final")
                entry.chmod(0o600)

        monkeypatch.setattr(state.HiveStateStore, "_lifecycle_witness_write_once", rebind_final)
        reason = "lifecycle_witness_evidence_changed"
    with pytest.raises(state.HiveStateError, match=reason):
        _continue(boot)
    assert os.getxattr(boot.host._root.parent, attribute) == anchor


@pytest.mark.parametrize(
    "boot, reason", [
        ("nested_valid", None),
        ("joined_path", "lifecycle_historical_source_path_changed"),
        ("joined_inode", "lifecycle_historical_checkout_unwitnessed"),
        ("joined_device", "lifecycle_historical_checkout_unwitnessed"),
        ("joined_missing_end", "lifecycle_historical_lease_unwitnessed"),
        ("quality_source_path", "lifecycle_historical_source_path_changed"),
        ("quality_source_inode", "lifecycle_historical_checkout_unwitnessed"),
        ("quality_source_device", "lifecycle_historical_checkout_unwitnessed"),
    ], indirect=["boot"],
)
def test_ended_checkout_requires_witnessed_tree_and_project_boundary(boot, reason):
    raw = json.loads(boot.raw)
    checkout = Path(next(iter(raw["worktrees"].values()))["binding"]["canonical_source_path"])
    assert not checkout.exists()
    before = os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR)
    if reason is not None:
        with pytest.raises(state.HiveStateError, match=reason):
            _continue(boot)
        assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == before
        return
    receipt = _continue(boot)
    assert all(next(iter(group.values()))["checkout_verified"] for group in receipt["ended_runs"].values())
    assert _continue(boot) == receipt
    assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
    assert not checkout.exists()


def test_next_checkpoint_cannot_use_unanchored_plan(boot, monkeypatch):
    parent = boot.host._root.parent
    attribute = lifecycle_boot._HOST_ANCHOR
    anchor = os.getxattr(parent, attribute)
    with monkeypatch.context() as first:
        def stop_before_host_pending(*args, **kwargs):
            raise OSError("fixture stopped before Host Pending")
        first.setattr(boot.host, "_write_authority_anchor", stop_before_host_pending)
        with pytest.raises(OSError, match="before Host Pending"):
            _continue(boot)
    assert len(list(boot.witness._root.glob(".lifecycle-witness-boot-plan-*"))) == 1
    assert os.getxattr(parent, attribute) == anchor
    r8 = boot.source.config
    third_mount = replace(boot.directory.mount, boot_id="third", mount_id=3, unique_id=3)
    monkeypatch.setattr(owner, "_mount_identity", lambda fd: third_mount)
    monkeypatch.setattr(repositories, "_mount_identity", lambda fd: third_mount)
    monkeypatch.setattr(config, "_protection_config", lambda raw: r8)
    boot.source.config = boot.manifest(9, "f" * 64, replace(boot.directory, mount=third_mount), boot.repo)
    boot.checkpoint.record_digest = "sha256:" + "9" * 64
    boot.checkpoint.record = {"config_generation": boot.source.config.digest, "revision": 9}
    boot.checkpoint.immediate_predecessor = lambda: {"revision": 8, "config_bytes_base64": "e30="}
    with pytest.raises(state.HiveStateError, match="lifecycle_boot_registration_changed"):
        _continue(boot, replace(boot.request, checkpoint="9" * 64))
    assert os.getxattr(parent, attribute) == anchor


@pytest.mark.parametrize(("boot", "fault"), [
    ("reobserve", None), ("reobserve_a_equal", None), ("reobserve_b_equal", None),
    ("reobserve", "no_lease"), ("reobserve", "other_volume"), ("reobserve", "same_boot"),
    ("reobserve", "common_inode"), ("reobserve", "project_inode"),
    ("reobserve", "principal_change"), ("reobserve", "project_missing"),
    ("reobserve", "project_returns"), ("reobserve", "foreign_deny_missing"),
    ("reobserve", "foreign_deny_present"), ("reobserve", "r9_foreign_deny_missing"),
    ("reobserve", "r9_pending"), ("reobserve", "r9_path"), ("reobserve", "r9_offline_vault"),
    ("reobserve", "r9_offline_host"), ("reobserve", "r9_offline_host_pending"),
    ("reobserve", "r9_inode"), ("reobserve", "r9_witness"),
    ("reobserve", "r9_vault_pending"), ("reobserve", "r9_vault_pending_bad_host"),
    ("reobserve", "r9_vault_wrong_registration"), ("reobserve", "r9_vault_same_boot"),
    ("reobserve_approved", "r9_approved_replay"),
    ("reobserve", "r9_vault_checkout_replaced"),
    ("reobserve", "r9_vault_common_redirected_before_commit"),
    ("reobserve", "r9_vault_after_later_boot"),
    ("reobserve_direct", "r9_vault_after_later_boot"),
    ("reobserve", "r9_vault_after_pending_later_boot"),
    ("reobserve", "r9_vault_pending_then_boot"),
    ("reobserve", "r9_vault_pending_then_device_change"),
    ("reobserve", "vault_rebind_devices_twice"),
], indirect=["boot"])
def test_same_r8_reobserves_boot_c_with_real_vault_lease(boot, monkeypatch, tmp_path, fault):
    """Keep actual Vault files, flock and CAS; model only mount observations and seed."""
    from contextlib import ExitStack, nullcontext
    r9_offline = fault in {"r9_offline_vault", "r9_offline_host", "r9_offline_host_pending"}
    foreign_missing = fault in {"foreign_deny_missing", "r9_foreign_deny_missing", "r9_offline_host_pending"}
    foreign_deny = foreign_missing or fault == "foreign_deny_present"

    registry = tmp_path / "synthetic-vault-registry.json"
    vaults = {f"v{i}": {"path": str(tmp_path / f"vault-{i}")} for i in range(7)}
    foreign_root = tmp_path / "removable"
    aliases = {}
    if foreign_deny:
        physical = foreign_root / "retained"
        physical.mkdir(mode=0o700, parents=True)
        logical = tmp_path / "historical-alias"
        logical.symlink_to(physical)
        aliases[logical] = physical
        vaults["v6"]["path"] = str(logical)
    for row in vaults.values():
        path = Path(row["path"])
        if path not in aliases:
            path.mkdir(mode=0o700)
    documentation = Path(vaults["v0"]["path"]) / "docs"
    documentation.mkdir(mode=0o700)
    registry.write_bytes(encode({"vaults": vaults}))
    registry.chmod(0o600)
    observe_node = repositories._node_identity
    ancestors = {(info.st_dev, info.st_ino) for info in (Path("/").stat(), Path("/home").stat())}
    device_c = boot.host.physical_identity[0]

    def fixture_ancestors(info, acl):
        observed = observe_node(info, acl)
        if (info.st_dev, info.st_ino) in ancestors and observed.uid == 65534:
            observed = replace(observed, uid=0)
        return replace(observed, device=device_c)

    # The sandbox synthesizes nobody-owned ancestors. Test the real Owner
    # locks and inodes with a fixture-only root owner observation there.
    monkeypatch.setattr(repositories, "_node_identity", fixture_ancestors)
    real_lstat = Path.lstat

    def fixture_lstat(path):
        info = real_lstat(path)
        if path in {Path("/"), Path("/home")} and info.st_uid == 65534:
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, "lstat", fixture_lstat)
    fixture_groups = sorted(set(os.getgroups()))
    monkeypatch.setattr(os, "getgroups", lambda: fixture_groups)
    seed = repositories.qualify_registered_metadata(registry, aliases=aliases, documentation_roots=(documentation,))
    retained = seed.vaults[-1]
    del vaults[retained.registration_id]
    registry.write_bytes(encode({"vaults": vaults}))
    live = repositories.qualify_registered_metadata(registry, aliases={}, documentation_roots=(documentation,))
    boundary, opened = repositories._observe_historical_boundary(retained.physical_root, live.owner_uid)
    repositories._close_historical_descriptors(opened.values())
    logical_boundary = boundary
    if foreign_deny:
        logical_boundary, opened = repositories._observe_historical_boundary(
            retained.logical_root, live.owner_uid, alias_target=retained.physical_root,
        )
        repositories._close_historical_descriptors(opened.values())
    vault_root = boot.witness._root
    monkeypatch.setattr(state, "_vault_root_path", lambda: vault_root)
    mount_c = boot.directory.mount
    mount_a = boot.old_config.vault_metadata.directories[0].mount
    device_a = boot.old_config.vault_metadata.directories[0].identity.device
    direct = boot.mode == "reobserve_direct"
    interrupted = fault == "r9_vault_after_pending_later_boot"
    later_boot = fault == "r9_vault_after_later_boot" or interrupted
    device_b = device_c if direct or boot.mode == "reobserve_b_equal" else device_c + 2
    mount_b = replace(mount_c, boot_id="boot-b", device=mount_c.device if device_b == device_c else "0:8",
                      mount_id=8, unique_id=8)
    if direct:
        mount_b = mount_c
    seed_raw = b"private-seed"
    monkeypatch.setattr(config, "_VAULT_SEED_SHA256", digest(seed_raw))
    lineage = state._vault_digest(state._vault_encode({
        "owner_uid": os.getuid(), "registry_source": str(registry),
        "bootstrap_source_raw_digest": digest(seed_raw),
    }))
    mock_configs = {}

    def declaration(raw, revision, generation, mount, device, frames):
        observed = seed if revision == 0 else live
        def rebind(item):
            return replace(item, identity=replace(item.identity, device=device), mount=mount)
        history = ()
        if revision != 0:
            origin = config._protection_origin(frames[0]["record"], retained)

            def rebind_history(item):
                result = rebind(item)
                if foreign_deny and item.path.is_relative_to(foreign_root):
                    foreign = replace(mount, mountpoint=foreign_root, filesystem="fuseblk",
                                      source="/dev/fixture-foreign")
                    return replace(result, mount=foreign)
                return result

            observed_boundary = replace(
                boundary, directories=tuple(map(rebind_history, boundary.directories)),
                terminal_directory=rebind_history(boundary.terminal_directory),
            )
            if revision == 9 and foreign_missing:
                observed_boundary = replace(
                    observed_boundary, first_missing_component=foreign_root, terminal_directory=None,
                    directories=tuple(pin for pin in observed_boundary.directories
                                      if not pin.path.is_relative_to(foreign_root)),
                )
            logical_observation = observed_boundary
            if foreign_deny:
                alias = logical_boundary.alias
                logical_observation = replace(
                    logical_boundary, directories=tuple(map(rebind, logical_boundary.directories)),
                    alias=replace(alias, identity=replace(alias.identity, device=device)),
                )
            history = (repositories.HistoricalVaultProtection(origin, logical_observation, observed_boundary),)
        metadata = replace(
            observed,
            directories=tuple(map(rebind, observed.directories)),
            registry_identity=replace(observed.registry_identity, device=device),
            schema_version=1 if revision == 0 else 2,
            historical_protections=history,
            protection_owner=None if revision == 0 else repositories.ProtectionOwnerReference(lineage, revision),
        )
        common_device = device_a if revision == 9 and r9_offline else device
        common = repositories.CommonGitIdentity(
            Path(boot.repo["common_git_identity"]["path"]), common_device, boot.repo["common_git_identity"]["inode"],
        )
        repository = {"repo_id": "project", "project_container": str(tmp_path / "project"),
                      "common_git_identity": common}
        def payload():
            return {
                "repositories": [dict(repository, common_git_identity=common.to_payload())],
                "vault_metadata": metadata.to_payload(),
            }
        mock_configs[raw] = SimpleNamespace(
            schema_version=3, digest=generation, vault_metadata=metadata,
            repositories=[repository],
            canonical_payload=payload,
        )

    monkeypatch.setattr(config, "_protection_config", mock_configs.__getitem__)
    frames = []
    for revision in range(9):
        raw = seed_raw if revision == 0 else f"private-config-{revision}".encode()
        declaration(
            raw, revision, boot.old_config.digest if revision == 7 else "sha256:" + digest(raw),
            mount_b if revision == 8 else mount_a, device_b if revision == 8 else device_a,
            frames,
        )
        frames.append(state._vault_record(raw, revision, frames[-1]["record_digest"] if frames else None, lineage))
    accepted = mock_configs[b"private-config-8"]
    boot.source.config = accepted
    journal = vault_root / state._VAULT_JOURNAL
    lock = vault_root / state._VAULT_LOCK
    lock.touch(mode=0o600)
    lines = [state._vault_encode(frame) + b"\n" for frame in frames]
    journal_bytes = b"".join(lines)
    journal.write_bytes(journal_bytes)
    journal.chmod(0o600)
    anchor = dict(
        phase="committed", schema_version=1, owner_uid=os.getuid(), lineage_id=lineage,
        root_node=dict(state._vault_node(vault_root.stat()), device=device_b),
        lock_node=dict(state._vault_node(lock.stat()), device=device_b),
        journal_node=dict(state._vault_node(journal.stat()), device=device_b),
        base=state._vault_head(b"".join(lines[:-1]), frames[:-1]),
        target=state._vault_head(journal_bytes, frames),
    )
    anchor_raw = state._vault_encode(anchor)
    os.setxattr(vault_root, state._VAULT_ATTRIBUTE, anchor_raw)
    record_digest = frames[-1]["record_digest"]
    if device_b != device_c:
        state.HiveStateStore.rebind_committed_vault_checkpoint(
            expected_anchor_digest=state._vault_digest(anchor_raw), expected_record_digest=record_digest,
            expected_filesystem_uuid=boot.request.filesystem_uuid,
        )
    if fault == "vault_rebind_devices_twice":
        before_second_rebind = os.getxattr(vault_root, state._VAULT_ATTRIBUTE)
        assert json.loads(before_second_rebind).keys() == anchor.keys()
        current_device = device_c + 3
        current_mount = replace(mount_c, boot_id="later-boot", device="0:30", mount_id=30, unique_id=30)
        original_node = state._vault_node
        owner_inodes = {path.stat().st_ino for path in (vault_root, lock, journal)}

        def reobserved_node(info):
            node = original_node(info)
            return dict(node, device=current_device) if info.st_ino in owner_inodes else node

        monkeypatch.setattr(state, "_vault_node", reobserved_node)
        monkeypatch.setattr(repositories, "_mount_identity", lambda fd: current_mount)
        def rebind(filesystem_uuid=boot.request.filesystem_uuid):
            return state.HiveStateStore.rebind_committed_vault_checkpoint(
                expected_anchor_digest=state._vault_digest(before_second_rebind), expected_record_digest=record_digest,
                expected_filesystem_uuid=filesystem_uuid,
            )

        with monkeypatch.context() as foreign:
            different_uuid = "22222222-3333-4444-5555-666666666666"
            foreign.setattr(state, "_vault_filesystem_uuid", lambda _root: different_uuid)
            with pytest.raises(state.VaultProtectionError, match="vault_protection_rebind_volume_mismatch"):
                rebind(different_uuid)
        with monkeypatch.context() as cut:
            def stop_before_anchor(*_args, **_kwargs):
                raise OSError("Volume evidence durable")

            cut.setattr(state, "_vault_set_anchor", stop_before_anchor)
            with pytest.raises(OSError, match="Volume evidence durable"):
                rebind()
        assert os.getxattr(vault_root, state._VAULT_ATTRIBUTE) == before_second_rebind
        receipt = rebind()
        assert receipt.record_digest == record_digest
        assert json.loads(os.getxattr(vault_root, state._VAULT_ATTRIBUTE)).keys() == anchor.keys()
        assert journal.read_bytes() == journal_bytes
        with state.HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
            assert checkpoint.record_digest == record_digest
        return
    assert journal.read_bytes() == journal_bytes
    request = replace(boot.request, checkpoint=record_digest.removeprefix("sha256:"))
    orphan = b"unanchored observation from boot B"
    orphan_id = digest(asdict(request))
    if not direct:
        boot.witness._lifecycle_witness_write_once(kind="boot-plan", transaction_id=orphan_id, data=orphan)
    witness_heads = {
        path: path.read_bytes() for path in vault_root.glob(".lifecycle-witness-head-*")
    }
    host_anchor = os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR)
    monkeypatch.setattr(
        repositories.RepositoryRegistry, "_git",
        staticmethod(lambda _root, *_args: str(accepted.repositories[0]["common_git_identity"].path)),
    )
    if fault == "other_volume":
        monkeypatch.setattr(state, "_vault_filesystem_uuid", lambda path: "other")
    elif fault == "common_inode":
        original_open = repositories._open_data_directory

        def substituted(path):
            pinned = original_open(path)
            if path == tmp_path / "project/repo/.git":
                pinned.identity = replace(pinned.identity, inode=pinned.identity.inode + 1)
            return pinned

        monkeypatch.setattr(repositories, "_open_data_directory", substituted)
    elif fault == "project_inode":
        repo = tmp_path / "project/repo"
        moved = repo.with_name("old-repo")
        repo.rename(moved)
        repo.mkdir()
        (moved / ".git").rename(repo / ".git")
    with state.HiveStateStore.open_vault_protection_checkpoint() as checkpoint, ExitStack() as stack:
        assert _BootObservations.required(checkpoint, request) is not direct
        if fault == "same_boot":
            before, after = (json.loads(encode(asdict(mount))) for mount in (
                mount_b, replace(mount_c, boot_id=mount_b.boot_id),
            ))
            with pytest.raises(state.HiveStateError, match="volume_changed"):
                lifecycle_boot._BootScope(device_b, device_c, before, after)
        elif (
            fault not in {None, "principal_change", "project_missing", "project_returns", "foreign_deny_missing"}
            and not fault.startswith("r9_")
        ):
            qualifier = SimpleNamespace() if fault == "no_lease" else checkpoint
            errors = {
                "no_lease": (state.HiveStateError, "observation_lease_required"),
                "other_volume": (state.HiveStateError, "observation_volume_changed"),
                "common_inode": (state.HiveStateError, "observation_project_changed"),
                "foreign_deny_present": (state.HiveStateError, "observation_historical_scope_closed"),
            }
            if fault == "project_inode":
                observations = _BootObservations.open(stack, checkpoint, request, accepted, boot.host, boot.local)
                with boot.host.locked(create=False), pytest.raises(state.HiveStateError, match="binding_changed"):
                    lifecycle_boot.continue_locked(
                        boot.source, checkpoint, None, observations.projects, request,
                        boot_observations=observations,
                    )
            else:
                error, reason = errors[fault]
                if fault == "foreign_deny_present":
                    observe_directory = repositories._observe_metadata_directory

                    def check_ancestors(path, *args, **kwargs):
                        assert not path.is_relative_to(foreign_root)
                        return observe_directory(path, *args, **kwargs)

                    monkeypatch.setattr(repositories, "_observe_metadata_directory", check_ancestors)
                with pytest.raises(error, match=reason):
                    _BootObservations.open(stack, qualifier, request, accepted, boot.host, boot.local)
            assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == host_anchor
        else:
            if not direct:
                with pytest.raises(repositories.RepositoryError, match="metadata_directory_changed"):
                    repositories._PinnedMetadata(accepted.vault_metadata).open()
            from the_hive import native_registry, server
            from the_hive.hive.principals import PrincipalRegistry
            from the_hive.hive.runtime import HiveRuntimeError, _expected_principals

            policy_path = tmp_path / "AGENTS.md"
            policy_path.write_bytes(b"synthetic host policy\n")
            accepted.host_instructions = policy_path
            accepted.host_instructions_digest = digest(policy_path.read_bytes())
            accepted.principals = ()
            boot.source.config_path = tmp_path / "codex-hive.json"
            boot.source.classes_path = tmp_path / "codex-agent-classes.json"
            boot.source.native_registry_path = tmp_path / "native.json"
            for path in (boot.source.config_path, boot.source.classes_path):
                path.write_bytes(b"{}")
            source_lock = boot.host._root / (".lifecycle-source-" + boot.source.key + ".lock")
            source_lock.touch(mode=0o600)
            monkeypatch.setattr(server, "repo_root", lambda: tmp_path)
            monkeypatch.setattr(server, "STATE_ROOT", boot.local._root.parent)
            monkeypatch.setattr(server, "NATIVE_AGENT_REGISTRY_FILE", boot.source.native_registry_path)
            monkeypatch.setattr(server, "native_agent_registry_lock", nullcontext)
            monkeypatch.setattr(native_registry, "hold_retained_pin_bindings", lambda: nullcontext(object()))
            monkeypatch.setattr(state.HiveStateStore, "canonical_host", classmethod(lambda cls: boot.host))
            classes = {}
            if fault in {"principal_change", "r9_approved_replay"}:
                accepted.principals = ({"principal_id": "worker", "class_id": "goddess",
                                        "parent_principal_id": None, "repo_id": None},)
                classes["goddess"] = SimpleNamespace(authority_profile="fixture", scope_kind="global")
                principals = PrincipalRegistry(boot.local)
                principals.create(_expected_principals(accepted, classes)["worker"])
            monkeypatch.setattr(config, "load_agent_class_catalog_snapshot_bytes", lambda raw: SimpleNamespace(classes=classes))
            monkeypatch.setattr(config, "load_hive_config_bytes", lambda raw, classes: accepted)
            monkeypatch.setattr(config, "select_protected_runtime_config", lambda *args, **kwargs: (accepted, None))
            def capture_native(pins, native_stack):
                if fault == "principal_change":
                    principals.retire("worker", expected_version=1)
                if fault == "project_returns":
                    (tmp_path / "offline-project").rename(tmp_path / "project")
                return (boot.source.native_inputs, boot.source.pin_directory, (1, 1),
                        digest(boot.source.native_certificate), boot.source.native_certificate)

            monkeypatch.setattr(boot.source, "_capture_native", capture_native)
            if direct:
                boot.runtime.config = accepted
                boot.runtime.hold_lifecycle_project_accesses = lambda: nullcontext(boot.accesses)
                monkeypatch.setattr(server, "build_current_hive_runtime", lambda **kwargs: nullcontext(boot.runtime))
            else:
                monkeypatch.setattr(server, "build_current_hive_runtime", lambda **kwargs: pytest.fail("opened normal runtime"))
            if fault == "principal_change":
                with pytest.raises(HiveRuntimeError, match="hive_principal_state_mismatch"):
                    boot.source.continue_committed_boot(request)
                assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == host_anchor
                assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
                return
            attachment = None
            if fault == "r9_approved_replay":
                from the_hive.hive.lifecycle_boot_observations import _ApprovedForeignBootInput

                raw = b"private-config-9"
                prepared_approval = config.PreparedVaultProtectionSuccessor(raw, 8, record_digest)
                attachment = _ApprovedForeignBootInput(
                    prepared_approval, digest(raw),
                    tuple(tmp_path / name for name in ("alias", "first", "second")),
                    tuple(tmp_path / name for name in ("internal-approval-mount", "external-approval-mount")),
                )
                # Real pins for the foreign lookup are covered by the separate
                # read-only probe. Keep real Host/Vault writes in this fixture.
                ordinary_observer = _BootObservations.open

                def pinned_fixture_observation(cls, *args, approved_foreign=None):
                    result = ordinary_observer(*args)
                    result._approved_foreign = approved_foreign
                    if approved_foreign is not None:
                        result.revalidate_held()
                    return result

                monkeypatch.setattr(_BootObservations, "open", classmethod(pinned_fixture_observation))

            def continue_boot(approved=attachment):
                if approved is None:
                    return boot.source.continue_committed_boot(request)
                return boot.source.continue_committed_boot(request, approved_foreign=approved)

            if fault in {"project_missing", "project_returns"} or r9_offline:
                (tmp_path / "project").rename(tmp_path / "offline-project")
            if foreign_missing:
                foreign_root.rename(tmp_path / "disconnected")
            if fault == "project_returns":
                with pytest.raises(state.HiveStateError, match="observation_project_availability_changed"):
                    continue_boot()
                assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == host_anchor
                assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
                assert journal.read_bytes() == journal_bytes
                return

            write = state.HiveStateStore._write_authority_anchor
            with monkeypatch.context() as cut:
                def stop_after_pending(parent, value, **kwargs):
                    write(parent, value, **kwargs)
                    if "boot" in value:
                        raise OSError("Boot C pending durable")
                cut.setattr(state.HiveStateStore, "_write_authority_anchor", staticmethod(stop_after_pending))
                with pytest.raises(OSError, match="Boot C pending durable"):
                    continue_boot()
            if attachment is not None:
                anchor_path = boot.host._root.parent
                marker_raw = os.getxattr(anchor_path, lifecycle_boot._HOST_ANCHOR)
                marker = json.loads(marker_raw)
                evidence = boot.witness._lifecycle_witness_read_evidence(
                    kind="boot-plan", transaction_id=marker["boot_plan_id"],
                    expected_digest=marker["boot_plan"],
                )
                assert json.loads(evidence)["approved_foreign"] == {
                    "digest": digest(attachment.binding(request)), "boot_id": mount_c.boot_id,
                }
                wrong_raw = b"other-review"
                wrong = replace(attachment, prepared=replace(attachment.prepared, config_bytes=wrong_raw),
                                reviewed_sha256=digest(wrong_raw))
                for substituted in (None, wrong):
                    with pytest.raises(state.HiveStateError, match="lifecycle_boot_pending_approval_changed"):
                        continue_boot(substituted)
                    assert os.getxattr(anchor_path, lifecycle_boot._HOST_ANCHOR) == marker_raw
                    assert journal.read_bytes() == journal_bytes
            if not interrupted:
                receipt = continue_boot()
                assert continue_boot() == receipt
                with boot.host.locked(create=False):
                    row = boot.host.read_host_authority_locked(_HOST_RAM_PATH)["lifecycle_sources"][boot.source.key]
                    assert row["registration"] == accepted.digest and row["fence"] == 5
                    assert row["committed"] == asdict(boot.committed)
                    assert row["committed"]["witness_sequence"] == 9
                assert receipt["witness"] == boot.request.witness
                if fault == "project_missing" or r9_offline:
                    retained_project, = receipt["identity"]["projects"]
                    previous, = boot.old_config.canonical_payload()["repositories"]
                    assert retained_project["repo_id"] == previous["repo_id"]
                    assert retained_project["common"] == previous["common_git_identity"]
                    assert retained_project["generation"] == "old"
                    assert not (tmp_path / "project").exists()
                if attachment is not None:
                    assert row["boot_binding"]["approved_foreign"] == attachment.binding(request)
                if direct:
                    assert "registration_observation" not in receipt
                else:
                    with pytest.raises(repositories.RepositoryError, match="metadata_directory_changed"):
                        repositories._PinnedMetadata(accepted.vault_metadata).open()
        assert checkpoint.record_digest == record_digest
    assert journal.read_bytes() == journal_bytes
    assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
    assert all(path.read_bytes() == raw for path, raw in witness_heads.items())
    if not direct:
        assert (vault_root / (".lifecycle-witness-boot-plan-" + orphan_id)).read_bytes() == orphan
    if not (fault or "").startswith("r9_"):
        return

    raw_r9 = b"private-config-9"
    if later_boot:
        mount_c = replace(mount_c, boot_id="later-boot", mount_id=30, unique_id=30)
        monkeypatch.setattr(repositories, "_mount_identity", lambda fd: mount_c)
        monkeypatch.setattr(owner, "_mount_identity", lambda fd: mount_c)
    declaration(raw_r9, 9, "sha256:" + digest(raw_r9), mount_c, device_c, frames)
    r9 = mock_configs[raw_r9]
    r9.host_instructions = accepted.host_instructions
    r9.host_instructions_digest = accepted.host_instructions_digest
    r9.principals = accepted.principals
    if fault == "r9_path":
        alternative = tmp_path / "project-foreign"
        (alternative / "repo").mkdir(parents=True)
        r9.repositories[0]["project_container"] = str(alternative)
    r9.digest = config._hive_digest(r9.canonical_payload())

    def revalidate_r9():
        assert r9.digest == config._hive_digest(r9.canonical_payload())

    r9.revalidate_digest = revalidate_r9
    prepared = config.PreparedVaultProtectionSuccessor(raw_r9, 8, record_digest)

    def certified_native(self, certificate, stack):
        assert certificate == boot.source.native_certificate
        directory = repositories._open_data_directory(tmp_path)
        stack.callback(directory.close)
        item = os.fstat(directory.fd)
        return (), directory, (item.st_mtime_ns, item.st_ctime_ns), digest(certificate), certificate

    monkeypatch.setattr(owner.HostLifecycleSource, "_capture_certified_native", certified_native)
    if later_boot:
        old_anchor = os.getxattr(vault_root, state._VAULT_ATTRIBUTE)
        with pytest.raises(state.VaultProtectionError, match="vault_protection_boot_predecessor_unqualified"):
            state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
        assert os.getxattr(vault_root, state._VAULT_ATTRIBUTE) == old_anchor
        assert journal.read_bytes() == journal_bytes

        with boot.local.locked(create=False), boot.local._lifecycle_anchor_parent() as (parent, key):
            local_digest = digest(os.getxattr(parent, key))
        later = replace(request,
                        host_anchor=digest(os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR)),
                        host_payload=digest((boot.host._root / _HOST_RAM_PATH).read_bytes()),
                        local_anchor=local_digest)
        receipt = boot.source.continue_committed_boot(later)
        assert boot.source.continue_committed_boot(later) == receipt
        assert receipt["witness"] == boot.request.witness
        assert state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared).revision == 9
        assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
        assert all(path.read_bytes() == raw for path, raw in witness_heads.items())
        return
    if fault == "r9_vault_same_boot":
        previous_config = mock_configs[b"private-config-7"]
        accepted_mount = next(item.mount for item in accepted.vault_metadata.directories if item.path == Path("/"))
        previous_config.vault_metadata = replace(previous_config.vault_metadata, directories=tuple(
            replace(item, mount=accepted_mount) for item in previous_config.vault_metadata.directories
        ))
        # Test the same-boot classification without rewriting accepted frames.
        with monkeypatch.context() as ordinary:
            ordinary.setattr(state.HiveStateStore, "canonical_host", classmethod(
                lambda cls: pytest.fail("ordinary append opened Host authority"),
            ))
            with lifecycle_boot.hold_vault_boot_admission(frames, frames[-1]):
                pass
        return
    if fault == "r9_vault_wrong_registration":
        with boot.host.locked(create=False):
            ledger = boot.host.read_host_authority_locked(_HOST_RAM_PATH)
            ledger["lifecycle_sources"][boot.source.key]["registration"] = boot.old_config.digest
            boot.host.replace_host_authority_locked(_HOST_RAM_PATH, ledger)
    if fault == "r9_vault_checkout_replaced":
        checkout = tmp_path / "project/repo"
        previous_checkout = checkout.with_name("prior-repo")
        checkout.rename(previous_checkout)
        checkout.mkdir()
        (previous_checkout / ".git").rename(checkout / ".git")
    if fault in {"r9_path", "r9_vault_wrong_registration", "r9_vault_checkout_replaced"}:
        before_anchor = os.getxattr(vault_root, state._VAULT_ATTRIBUTE)
        with pytest.raises(state.VaultProtectionError, match="vault_protection_boot_predecessor_unqualified"):
            state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
        assert journal.read_bytes() == journal_bytes
        assert os.getxattr(vault_root, state._VAULT_ATTRIBUTE) == before_anchor
        return
    if fault == "r9_vault_common_redirected_before_commit":
        sync = state._vault_sync

        def redirect_after_journal_sync(descriptor, reason, stage):
            sync(descriptor, reason, stage)
            if reason == "vault_protection_journal_sync_failed":
                monkeypatch.setattr(repositories.RepositoryRegistry, "_git", staticmethod(
                    lambda *_args: str(tmp_path / "foreign-common"),
                ))

        monkeypatch.setattr(state, "_vault_sync", redirect_after_journal_sync)
        with pytest.raises(state.VaultProtectionError, match="vault_protection_boot_predecessor_unqualified"):
            state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
        assert json.loads(os.getxattr(vault_root, state._VAULT_ATTRIBUTE))["phase"] == "pending"
        return
    pending_followup = fault in {"r9_vault_pending_then_boot", "r9_vault_pending_then_device_change"}
    if pending_followup or fault in {"r9_vault_pending", "r9_vault_pending_bad_host"}:
        set_anchor = state._vault_set_anchor

        def stop_before_commit(files, anchor, *args, **kwargs):
            if anchor["phase"] == "committed":
                raise OSError("R9 Vault pending durable")
            return set_anchor(files, anchor, *args, **kwargs)

        with monkeypatch.context() as cut:
            cut.setattr(state, "_vault_set_anchor", stop_before_commit)
            with pytest.raises(OSError, match="R9 Vault pending durable"):
                state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
        pending_anchor = os.getxattr(vault_root, state._VAULT_ATTRIBUTE)
        pending_payload = journal.read_bytes()
        pending_digest = state._vault_digest(pending_anchor)
        if pending_followup:
            def withdraw():
                return state.HiveStateStore.withdraw_boot_stale_vault_protection_pending(
                    pending_digest, expected_filesystem_uuid=boot.request.filesystem_uuid,
                )

            with pytest.raises(state.VaultProtectionError, match="vault_protection_rebind_volume_mismatch"):
                withdraw()
            device_changed = fault == "r9_vault_pending_then_device_change"
            later_mount = replace(mount_c, boot_id="later-boot", mount_id=30, unique_id=30,
                                  device="0:30" if device_changed else mount_c.device)
            monkeypatch.setattr(repositories, "_mount_identity", lambda fd: later_mount)
            monkeypatch.setattr(owner, "_mount_identity", lambda fd: later_mount)
            ordinary_error = "vault_protection_boot_predecessor_unqualified"
            if device_changed:
                original_node = state._vault_node
                owner_inodes = {path.stat().st_ino for path in (vault_root, lock, journal)}

                def reobserved_node(info):
                    node = original_node(info)
                    return dict(node, device=device_c + 3) if info.st_ino in owner_inodes else node

                monkeypatch.setattr(state, "_vault_node", reobserved_node)
                ordinary_error = "vault_protection_checkpoint_invalid"
            original_host = os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR)
            with pytest.raises(state.VaultProtectionError, match=ordinary_error):
                state.HiveStateStore.recover_vault_protection_pending(pending_digest)
            assert os.getxattr(vault_root, state._VAULT_ATTRIBUTE) == pending_anchor
            assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == original_host
            assert journal.read_bytes() == pending_payload
            assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
            assert all(path.read_bytes() == raw for path, raw in witness_heads.items())
            with monkeypatch.context() as cut:
                def stop_before_restoring_base(*_args, **_kwargs):
                    raise OSError("Base journal prefix durable")

                cut.setattr(state, "_vault_set_anchor", stop_before_restoring_base)
                with pytest.raises(OSError, match="Base journal prefix durable"):
                    withdraw()
            assert os.getxattr(vault_root, state._VAULT_ATTRIBUTE) == pending_anchor
            assert journal.read_bytes() == journal_bytes
            assert withdraw().record_digest == record_digest
            with state.HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
                assert checkpoint.record_digest == record_digest
            evidence = vault_root / (".lifecycle-witness-vault-pending-" + pending_digest.removeprefix("sha256:"))
            assert evidence.read_bytes() == pending_payload
            assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == original_host
            assert all(path.read_bytes() == raw for path, raw in witness_heads.items())
            if not device_changed:
                with boot.local.locked(create=False), boot.local._lifecycle_anchor_parent() as (parent, key):
                    local_digest = digest(os.getxattr(parent, key))
                later_request = replace(
                    request, host_anchor=digest(original_host), local_anchor=local_digest,
                    host_payload=digest((boot.host._root / _HOST_RAM_PATH).read_bytes()),
                )
                assert boot.source.continue_committed_boot(later_request)["witness"] == boot.request.witness
                fresh_raw = b"private-config-9-after-boot"
                declaration(fresh_raw, 9, "sha256:" + digest(fresh_raw), later_mount, device_c, frames)
                fresh = mock_configs[fresh_raw]
                fresh.principals = accepted.principals
                fresh.host_instructions = accepted.host_instructions
                fresh.host_instructions_digest = accepted.host_instructions_digest
                fresh.digest = config._hive_digest(fresh.canonical_payload())

                def revalidate_fresh():
                    assert fresh.digest == config._hive_digest(fresh.canonical_payload())

                fresh.revalidate_digest = revalidate_fresh
                fresh_prepared = config.PreparedVaultProtectionSuccessor(fresh_raw, 8, record_digest)
                new_commit = state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, fresh_prepared)
                assert new_commit.revision == 9
                assert new_commit.record_digest != state._vault_records(pending_payload)[-1]["record_digest"]
                assert evidence.read_bytes() == pending_payload
            return
        if fault == "r9_vault_pending_bad_host":
            with boot.host.locked(create=False):
                ledger = boot.host.read_host_authority_locked(_HOST_RAM_PATH)
                ledger["lifecycle_sources"][boot.source.key]["registration"] = boot.old_config.digest
                boot.host.replace_host_authority_locked(_HOST_RAM_PATH, ledger)
            with pytest.raises(state.VaultProtectionError, match="vault_protection_boot_predecessor_unqualified"):
                state.HiveStateStore.recover_vault_protection_pending(pending_digest)
            assert os.getxattr(vault_root, state._VAULT_ATTRIBUTE) == pending_anchor
            assert journal.read_bytes() == pending_payload
            return
        assert state.HiveStateStore.recover_vault_protection_pending(pending_digest).revision == 9
        assert journal.read_bytes() == pending_payload
    else:
        if fault == "r9_approved_replay":
            from the_hive.hive.lifecycle_boot_observations import _HeldApprovedForeignDenies

            def capture_vault_admission(cls, stack, host, previous, successor, approval, raw):
                assert successor is r9 and digest(raw) == approval["prepared"]
                assert previous.digest == accepted.digest
                assert set(approval) == {"prepared", "paths", "mounts"}
                ordinary = replace(successor.vault_metadata, schema_version=1,
                                   historical_protections=(), protection_owner=None)
                held = repositories._PinnedMetadata(ordinary).open()
                stack.callback(held.close)
                return held

            monkeypatch.setattr(_HeldApprovedForeignDenies, "open_for_vault_admission",
                                classmethod(capture_vault_admission))
            monkeypatch.setattr(repositories, "_observe_historical_boundary",
                                lambda *_a, **_kw: pytest.fail("approved Vault append traversed history"))
            alternate_raw = b"private-config-9-unreviewed-spelling"
            mock_configs[alternate_raw] = r9
            alternate = replace(prepared, config_bytes=alternate_raw)
            before = journal.read_bytes()
            with pytest.raises(state.VaultProtectionError, match="vault_protection_boot_predecessor_unqualified"):
                state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, alternate)
            assert journal.read_bytes() == before
            list_principals = PrincipalRegistry.list
            with monkeypatch.context() as mismatch:
                mismatch.setattr(PrincipalRegistry, "list", lambda self, **kw: tuple(
                    replace(item, config_digest=r9.digest) for item in list_principals(self, **kw)
                ))
                with pytest.raises(state.VaultProtectionError, match="vault_protection_boot_predecessor_unqualified"):
                    state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
            assert journal.read_bytes() == before
            set_anchor = state._vault_set_anchor

            def stop_before_commit(files, anchor, *args, **kwargs):
                if anchor["phase"] == "committed":
                    raise OSError("approved Vault pending durable")
                return set_anchor(files, anchor, *args, **kwargs)

            with monkeypatch.context() as cut:
                cut.setattr(state, "_vault_set_anchor", stop_before_commit)
                with pytest.raises(OSError, match="approved Vault pending durable"):
                    state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
            pending = os.getxattr(vault_root, state._VAULT_ATTRIBUTE)
            assert json.loads(pending)["phase"] == "pending"
            pending_payload = journal.read_bytes()
            receipt = state.HiveStateStore.recover_vault_protection_pending(state._vault_digest(pending))
            assert receipt.revision == 9
            assert journal.read_bytes() == pending_payload
        else:
            state.HiveStateStore.append_vault_protection_checkpoint(8, record_digest, prepared)
    if fault in {"r9_offline_vault", "r9_foreign_deny_missing"}:
        with state.HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
            assert checkpoint.record["revision"] == 9
            assert checkpoint.record["previous_record_digest"] == record_digest
        if fault == "r9_offline_vault":
            assert not (tmp_path / "project").exists()
        else:
            assert not foreign_root.exists()
            history, = r9.vault_metadata.historical_protections
            assert history.physical_boundary.first_missing_component == foreign_root
            assert history.physical_boundary.path == foreign_root / "retained"
            assert history.logical_boundary.alias.link_text == str(history.physical_boundary.path)
        assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
        assert all(path.read_bytes() == raw for path, raw in witness_heads.items())
        return
    if fault == "r9_approved_replay":
        with state.HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
            assert checkpoint.record["revision"] == 9
            assert checkpoint.record["previous_record_digest"] == record_digest
        assert principals.get("worker") == _expected_principals(accepted, classes)["worker"]
        assert principals.get("worker").config_digest != r9.digest
        assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
        assert all(path.read_bytes() == raw for path, raw in witness_heads.items())
        return
    monkeypatch.setattr(config, "select_protected_runtime_config", lambda *args, **kwargs: (r9, None))
    monkeypatch.setattr(owner._Session, "project_rows", boot.runtime_project_rows)

    @dataclass
    class FixtureRuntime:
        state: state.HiveStateStore
        config: object
        repositories: object

        def hold_lifecycle_project_accesses(self, *, allow_unavailable=False):
            if r9_offline:
                assert allow_unavailable
                return nullcontext({})
            return nullcontext(accesses)

    if fault == "r9_witness":
        with boot.host.locked():
            ledger = boot.host.read_host_authority_locked(_HOST_RAM_PATH)
            ledger["lifecycle_sources"][boot.source.key]["boot_binding"]["witness"] = digest(b"foreign")
            boot.host.replace_host_authority_locked(_HOST_RAM_PATH, ledger)
    host_anchor = os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR)
    container = tmp_path / "project"
    worktree = container / "repo"
    common = r9.repositories[0]["common_git_identity"]
    if r9_offline:
        binding = SimpleNamespace(
            repo_id="project", common_git_identity=common, project_container=container, local_root=worktree,
        )
        registry = SimpleNamespace(
            _close_requested=False, _root_pins={}, _bindings={"project": binding},
            _unavailable_bindings={"project": "storage_root_unavailable"},
            _unavailable_witnessed_roots={}, storage_generation="sha256:" + digest(b"runtime generation"),
            get={"project": binding}.__getitem__,
        )
        runtime = FixtureRuntime(boot.local, r9, registry)
        monkeypatch.setattr(server, "build_current_hive_runtime", lambda **kwargs: nullcontext(runtime))
        interrupted_host = fault == "r9_offline_host_pending"
        if interrupted_host:
            prepare = boot.source.prepare_protected_registration
            with monkeypatch.context() as cut:
                def stop_after_prepare(expected, transition):
                    prepare(expected, transition)
                    raise OSError("R9 Host prepare durable")

                cut.setattr(boot.source, "prepare_protected_registration", stop_after_prepare)
                with pytest.raises(OSError, match="R9 Host prepare durable"):
                    boot.source.continue_protected_registration()
        continuation_result = boot.source.continue_protected_registration()
        assert boot.source.continue_protected_registration() == continuation_result
        with boot.host.locked():
            row = boot.host.read_host_authority_locked(_HOST_RAM_PATH)["lifecycle_sources"][boot.source.key]
            assert row["registration"] == r9.digest and row["pending"] is None
            assert row["fence"] == (7 if interrupted_host else 6)
            assert row["committed"]["witness_sequence"] == 11
        ordinary = owner.LifecycleCoordinator(runtime, boot.source)
        ordinary.bind_unavailable_projects()
        monkeypatch.setattr(boot.local, "_lifecycle_coordinator", ordinary, raising=False)
        with ordinary.enter(WorktreeLifecycleStore(boot.local), read_only=True) as session:
            assert session.verify_stable()[0] == boot.raw
            assert session.accesses == {}
        assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
        return
    if fault == "r9_inode":
        worktree.rename(container / "old-repo")
        worktree.mkdir()
        (container / "old-repo/.git").rename(common.path)
    with ExitStack() as stack:
        pins = tuple(repositories._open_data_directory(path) for path in (container, worktree, common.path))
        for pin in pins:
            stack.callback(pin.close)
        location = SimpleNamespace(
            _directory=pins[1], revalidate=pins[1].revalidate, relative_parts=(), canonical_path=worktree,
        )
        def revalidate_access():
            for pin in pins:
                pin.revalidate()

        accesses = {"project": SimpleNamespace(
            generation="sha256:" + digest(b"runtime generation"), location=lambda name: location,
            revalidate=revalidate_access,
        )}
        registry = SimpleNamespace(
            _close_requested=False, _root_pins={"project": pins},
            get=lambda key: SimpleNamespace(common_git_identity=common),
        )
        runtime = FixtureRuntime(boot.local, r9, registry)
        monkeypatch.setattr(server, "build_current_hive_runtime", lambda **kwargs: nullcontext(runtime))
        if fault in {"r9_pending", "r9_vault_pending"}:
            prepare = boot.source.prepare_protected_registration
            with monkeypatch.context() as cut:
                def stop_after_prepare(expected, transition):
                    prepare(expected, transition)
                    raise OSError("R9 Host prepare durable")

                cut.setattr(boot.source, "prepare_protected_registration", stop_after_prepare)
                with pytest.raises(OSError, match="R9 Host prepare durable"):
                    boot.source.continue_protected_registration()
            with boot.host.locked():
                row = boot.host.read_host_authority_locked(_HOST_RAM_PATH)["lifecycle_sources"][boot.source.key]
                assert row["registration"] == r9.digest
                assert row["fence"] == 6 and row["committed"]["fencing_token"] == 5
                assert row["pending"]["transition"]["expected_witness_digest"] == receipt["witness"]
                assert row["committed"] == asdict(boot.committed)
            assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
            result = boot.source.continue_protected_registration()
            assert boot.source.continue_protected_registration() == result
            with boot.host.locked():
                row = boot.host.read_host_authority_locked(_HOST_RAM_PATH)["lifecycle_sources"][boot.source.key]
                assert row["registration"] == r9.digest and row["pending"] is None
                assert row["fence"] == 7 and row["committed"]["witness_sequence"] == 11
        else:
            error = "lifecycle_registration_boot_binding_changed" if fault == "r9_inode" else (
                "lifecycle_registration_boot_predecessor_changed"
            )
            with pytest.raises(state.HiveStateError, match=error):
                boot.source.continue_protected_registration()
            assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == host_anchor
        assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw


@pytest.mark.parametrize("cut", ["none", "host_pending", "local_anchor", "host_payload", "host_commit"])
def test_committed_boot_replays_real_storage_without_advancing_witness(boot, monkeypatch, cut):
    witness_files = {p.name: p.read_bytes() for p in boot.witness._root.iterdir()}
    if cut != "none":
        def interrupted():
            raise OSError("fixture interruption")

        with monkeypatch.context() as simulate:
            if cut in {"host_pending", "host_commit"}:
                original = boot.host._write_authority_anchor

                def write_anchor(parent, anchor, **kwargs):
                    original(parent, anchor, **kwargs)
                    if ("boot" in anchor) == (cut == "host_pending"):
                        interrupted()

                simulate.setattr(boot.host, "_write_authority_anchor", write_anchor)
            elif cut == "local_anchor":
                original = os.setxattr

                def setxattr(fd, key, *args):
                    original(fd, key, *args)
                    if key == boot.local_key:
                        interrupted()

                simulate.setattr(os, "setxattr", setxattr)
            else:
                original = boot.host._replace_private_bytes_locked

                def replace_bytes(*args):
                    original(*args)
                    interrupted()

                simulate.setattr(boot.host, "_replace_private_bytes_locked", replace_bytes)
            with pytest.raises(OSError, match="fixture interruption"):
                _continue(boot)
        if cut != "host_commit":
            with boot.host.locked(), pytest.raises(state.HiveStateError, match="host_authority_replaced"):
                boot.host.read_host_authority_locked(_HOST_RAM_PATH, recover=True)
    receipt = _continue(boot)
    snapshot = (boot.host._root / _HOST_RAM_PATH).read_bytes()
    assert _continue(boot) == receipt
    assert (boot.host._root / _HOST_RAM_PATH).read_bytes() == snapshot
    assert (boot.local._root / _STATE_PATH).read_bytes() == boot.raw
    assert {
        p.name: p.read_bytes() for p in boot.witness._root.iterdir()
        if not p.name.startswith(".lifecycle-witness-boot-plan-")
    } == witness_files
    with boot.host.locked(), boot.witness._lifecycle_witness_lock() as (root, lock), boot.local.locked():
        ledger = boot.host.read_host_authority_locked(_HOST_RAM_PATH)
        row = ledger["lifecycle_sources"][boot.source.key]
        assert ledger["revision"] == 21
        assert row["committed"] == asdict(boot.committed)
        assert row["fence"] == 5 and row["pending"] is None
        coordinator = owner.LifecycleCoordinator(boot.runtime, boot.source)
        session = owner._Session(
            coordinator, WorktreeLifecycleStore(boot.local), boot.source, boot.source,
            boot.accesses, boot.host, root, lock,
        )
        boot.local._lifecycle_coordinator = coordinator
        token = coordinator._active.set(session)
        try:
            assert session.verify_stable()[2:] == (boot.request.witness, boot.committed)
        finally:
            coordinator._active.reset(token)


@pytest.mark.parametrize(
    "fault, reason",
    [("volume", "volume_changed"), ("inode", "identity_changed"), ("payload", "global_head_mismatch"),
     ("pending", "pending_conflict"), ("witness", "witness_changed"),
     ("reservation", "occupancy_unqualified"), ("registration", "binding_changed")],
)
def test_committed_boot_rejects_unqualified_state(boot, monkeypatch, fault, reason):
    request = boot.request
    attribute = lifecycle_boot._HOST_ANCHOR
    if fault == "volume":
        monkeypatch.setattr(state, "_vault_filesystem_uuid", lambda path: "other")
    elif fault in {"inode", "pending"}:
        anchor = json.loads(os.getxattr(boot.host._root.parent, attribute))
        if fault == "inode":
            anchor["lock"][1] += 1
        else:
            anchor["pending"] = "1" * 64
        raw = json.dumps(anchor, sort_keys=True, separators=(",", ":")).encode()
        os.setxattr(boot.host._root.parent, attribute, raw)
        request = replace(request, host_anchor=digest(raw))
    elif fault == "payload":
        (boot.local._root / _STATE_PATH).write_bytes(boot.raw + b"\n")
    elif fault == "reservation":
        path = boot.host._root / _HOST_RAM_PATH
        ledger = json.loads(path.read_bytes())
        ledger["reservations"]["unresolved"] = {}
        raw = boot.host._encode(ledger)
        path.write_bytes(raw)
        anchor = json.loads(os.getxattr(boot.host._root.parent, attribute))
        anchor["committed"] = digest(raw)
        encoded = json.dumps(anchor, sort_keys=True, separators=(",", ":")).encode()
        os.setxattr(boot.host._root.parent, attribute, encoded)
        request = replace(request, host_anchor=digest(encoded), host_payload=digest(raw))
    elif fault == "registration":
        payload = boot.source.config.canonical_payload()
        payload["repositories"] = [dict(payload["repositories"][0], default_branch="changed")]
        monkeypatch.setattr(boot.source.config, "canonical_payload", lambda: payload)
    else:
        request = replace(request, witness="1" * 64)
    anchor_before = os.getxattr(boot.host._root.parent, attribute)
    local_before = os.getxattr(boot.local._root.parent, boot.local_key)
    host_before = (boot.host._root / _HOST_RAM_PATH).read_bytes()
    with pytest.raises(state.HiveStateError, match=reason):
        _continue(boot, request)
    assert os.getxattr(boot.host._root.parent, attribute) == anchor_before
    assert os.getxattr(boot.local._root.parent, boot.local_key) == local_before
    assert (boot.host._root / _HOST_RAM_PATH).read_bytes() == host_before


@pytest.mark.parametrize("cut", ["host_pending", "local_anchor", "host_payload"])
def test_next_boot_continues_exact_pending_predecessor(boot, monkeypatch, cut):
    attribute = lifecycle_boot._HOST_ANCHOR
    host_path, local_path, witness_path = boot.host._root, boot.local._root, boot.witness._root
    witness_files = {p.name: p.read_bytes() for p in witness_path.iterdir()}

    def interrupt(writer):
        def write(*args, **kwargs):
            writer(*args, **kwargs)
            raise OSError("fixture process ended")
        return write

    with monkeypatch.context() as first_boot:
        if cut == "host_pending":
            first_boot.setattr(boot.host, "_write_authority_anchor", interrupt(boot.host._write_authority_anchor))
        elif cut == "host_payload":
            first_boot.setattr(boot.host, "_replace_private_bytes_locked", interrupt(boot.host._replace_private_bytes_locked))
        else:
            setxattr = os.setxattr

            def stop_after_local(fd, key, *args):
                setxattr(fd, key, *args)
                if key == boot.local_key:
                    raise OSError("fixture process ended")

            first_boot.setattr(os, "setxattr", stop_after_local)
        with pytest.raises(OSError, match="fixture process ended"):
            _continue(boot)
    with boot.host.locked(), pytest.raises(state.HiveStateError, match="host_authority_replaced"):
        boot.host.read_host_authority_locked(_HOST_RAM_PATH, recover=True)
    staged_anchor = os.getxattr(host_path.parent, attribute)
    staged = json.loads(staged_anchor)
    current_host = (host_path / _HOST_RAM_PATH).read_bytes()
    current_local = os.getxattr(local_path.parent, boot.local_key)
    if cut != "host_payload":
        assert json.loads(current_host)["lifecycle_sources"][boot.source.key]["registration"] == boot.old_config.digest

    # Reopen the real locks, xattrs and files with a new per-boot device observation.
    r8_config = boot.source.config
    r8_digest = boot.checkpoint.record_digest
    device = boot.host.physical_identity[0] + 2
    r9_mount = replace(boot.directory.mount, boot_id="third", mount_id=3, unique_id=3, device="0:3")
    fd_identity = owner._fd_identity
    monkeypatch.setattr(state.HiveStateStore, "_identity", staticmethod(lambda info: (device, info.st_ino)))
    monkeypatch.setattr(owner, "_fd_identity", lambda fd: replace(fd_identity(fd), device=device))
    monkeypatch.setattr(owner, "_mount_identity", lambda fd: r9_mount)
    monkeypatch.setattr(repositories, "_mount_identity", lambda fd: r9_mount)
    boot.host, boot.local = (state.HiveStateStore(path, create=False) for path in (host_path, local_path))
    boot.source.host, boot.source.local_state = boot.host, boot.local
    boot.runtime.state = boot.local
    r9_dir = replace(boot.directory, identity=replace(boot.directory.identity, device=device), mount=r9_mount)
    common = dict(boot.repo["common_git_identity"], device=device)
    physical = {"node": asdict(r9_dir.identity), "mount": json.loads(encode(asdict(r9_mount)))}
    boot.projects[0].update(common=common, generation="r9", source=physical, roots=[physical] * 3)
    boot.source.config = boot.manifest(9, "f" * 64, r9_dir, dict(boot.repo, common_git_identity=common))
    boot.checkpoint.record_digest = "sha256:" + "9" * 64
    boot.checkpoint.record = {"config_generation": boot.source.config.digest, "revision": 9}
    boot.checkpoint.immediate_predecessor = lambda: {"revision": 8, "config_bytes_base64": "e30="}
    boot.checkpoint.immediate_predecessor_binding = lambda: (
        boot.checkpoint.immediate_predecessor(), r8_digest,
    )
    monkeypatch.setattr(config, "_protection_config", lambda raw: r8_config)
    certificate = boot.source.native_certificate
    certificate["pin_identity"][0] = certificate["native_parent"][0] = certificate["files"][0]["stamp"][0] = device
    request = replace(
        boot.request, host_anchor=digest(staged_anchor), host_payload=digest(current_host),
        local_anchor=digest(current_local), checkpoint="9" * 64,
    )

    # An equal revision or generation is insufficient without the exact chain digest.
    with monkeypatch.context() as wrong:
        wrong.setattr(boot.checkpoint, "immediate_predecessor_binding", lambda: (
            boot.checkpoint.immediate_predecessor(), "sha256:" + "8" * 64,
        ))
        with pytest.raises(state.HiveStateError, match="pending_conflict"):
            _continue(boot, request)
    assert os.getxattr(host_path.parent, attribute) == staged_anchor

    plan_path = witness_path / (".lifecycle-witness-boot-plan-" + staged["boot"])
    plan = plan_path.read_bytes()
    plan_path.write_bytes(plan + b"\n")
    with pytest.raises(state.HiveStateError, match="lifecycle_witness_evidence_changed"):
        _continue(boot, request)
    assert os.getxattr(host_path.parent, attribute) == staged_anchor
    plan_path.write_bytes(plan)

    legacy = {key: value for key, value in staged.items() if key != "boot_plan"}
    legacy_raw = json.dumps(legacy, sort_keys=True, separators=(",", ":")).encode()
    os.setxattr(host_path.parent, attribute, legacy_raw)
    with pytest.raises(state.HiveStateError, match="pending_plan_unavailable"):
        _continue(boot, replace(request, host_anchor=digest(legacy_raw)))
    assert os.getxattr(host_path.parent, attribute) == legacy_raw
    os.setxattr(host_path.parent, attribute, staged_anchor)

    # Take a second interruption after persisting the new Pending marker.
    with monkeypatch.context() as second_boot:
        second_boot.setattr(boot.host, "_write_authority_anchor", interrupt(boot.host._write_authority_anchor))
        with pytest.raises(OSError, match="fixture process ended"):
            _continue(boot, request)
    with boot.host.locked(), pytest.raises(state.HiveStateError, match="host_authority_replaced"):
        boot.host.read_host_authority_locked(_HOST_RAM_PATH, recover=True)
    receipt = _continue(boot, request)
    assert _continue(boot, request) == receipt
    assert receipt["previous_plan"] == {"request": staged["boot"], "digest": staged["boot_plan"]}
    with boot.host.locked():
        ledger = boot.host.read_host_authority_locked(_HOST_RAM_PATH)
    row = ledger["lifecycle_sources"][boot.source.key]
    assert row["registration"] == boot.source.config.digest
    assert row["pending"] is None and row["fence"] == 5
    assert row["committed"] == asdict(boot.committed)
    assert ledger["revision"] == 22
    assert (local_path / _STATE_PATH).read_bytes() == boot.raw
    assert all((witness_path / name).read_bytes() == raw for name, raw in witness_files.items())


@pytest.mark.parametrize(
    "fault, error", [
        (None, None), ("source", "root_volume_changed"), ("uuid", "root_volume_changed"),
        ("device_reused", None), ("uuid_device_reused", "root_volume_changed"),
        ("alias_inode", "binding_changed"), ("physical_ancestor_inode", "binding_changed"),
    ],
)
def test_internal_mount_pairs_do_not_authorize_historical_replacement(boot, monkeypatch, fault, error):
    root = Path("/")
    old_dir = boot.old_config.vault_metadata.directories[0]
    new_dir = boot.directory
    old_root = replace(
        old_dir, path=root, identity=replace(old_dir.identity, device=101),
        mount=replace(old_dir.mount, root="/root", mountpoint=root),
    )
    reused = fault in {"device_reused", "uuid_device_reused"}
    new_root = replace(
        new_dir, path=root, identity=replace(new_dir.identity, device=101 if reused else 102),
        mount=replace(new_dir.mount, root="/root", mountpoint=root),
    )
    if fault == "source":
        new_root = replace(new_root, mount=replace(new_root.mount, source="/dev/foreign"))
    if fault in {"uuid", "uuid_device_reused"}:
        monkeypatch.setattr(state, "_vault_filesystem_uuid", lambda path: (
            "other" if path == root else boot.request.filesystem_uuid
        ))

    def add_root(config, folder, ancestor, *, current):
        baseline = config.canonical_payload()
        observed_root = json.loads(encode(asdict(folder)))
        observed_home = json.loads(encode(asdict(ancestor)))
        alias = {
            "path": str(ancestor.path / "retained-alias"),
            "link_text": "/retained/target",
            "identity": dict(observed_home["identity"], inode=901),
            "link_ctime_ns": "1",
        }
        historical_home = deepcopy(observed_home)
        if current and fault == "alias_inode":
            alias["identity"]["inode"] += 1
            alias["link_ctime_ns"] = "2"
        if current and fault == "physical_ancestor_inode":
            historical_home["identity"]["inode"] += 1
        baseline["vault_metadata"]["directories"].insert(0, observed_root)
        baseline["vault_metadata"]["historical_protections"] = [{
            "origin": {"path": "/retained/target"},
            "logical_boundary": {"alias": alias, "directories": [observed_root, observed_home]},
            "physical_boundary": {"directories": [observed_root, historical_home]},
        }]
        config.vault_metadata.directories = (folder, ancestor)
        config.canonical_payload = lambda: deepcopy(baseline)

    add_root(boot.old_config, old_root, old_dir, current=False)
    add_root(boot.source.config, new_root, new_dir, current=True)
    anchor = os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR)
    if error is None:
        assert _continue(boot)["witness"] == boot.request.witness
    else:
        with pytest.raises(state.HiveStateError, match=error):
            _continue(boot)
        assert os.getxattr(boot.host._root.parent, lifecycle_boot._HOST_ANCHOR) == anchor
