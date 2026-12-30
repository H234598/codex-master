from __future__ import annotations

import multiprocessing
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import secrets
from unittest.mock import Mock
from unittest.mock import patch

import pytest

from the_hive.hive.state import HiveStateStore
from the_hive.hive.config import load_agent_class_catalog, load_hive_config
from the_hive.hive.repositories import RepositoryError, _PinnedMetadata
from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
from the_hive.headless_write_scope import HeadlessWriteScopeStore
from the_hive.resource_cgroup import PreparedAgentScope, SystemdUserCgroupAdapter
from the_hive import runtime_process
from the_hive import server as server_module
from the_hive.worktree_lifecycle import (
    G5ScopeBindingEvidence,
    RuntimeBindingEvidence,
    RuntimeEndEvidence,
    UseLease,
    WorktreeBinding,
    WorktreeLifecycleError,
    WorktreeLifecycleStore,
    WorktreeUseStatus,
)
from the_hive import worktree_lifecycle as lifecycle_module
from the_hive.hook_session_pin_store import HookSessionPinStoreV1
from the_hive.native_original import NativeBindingError, NativeOriginal
from lifecycle_owner_fixture import OwnerFixture, create_owner_fixture, project


def _binding(root: Path) -> WorktreeBinding:
    source = root / "worktree"
    subprocess.run(["git", "init", "--quiet", str(source)], check=True)
    for args in (
        ("git", "config", "user.email", "test@example.invalid"),
        ("git", "config", "user.name", "Lifecycle Test"),
    ):
        subprocess.run(args, cwd=source, check=True, capture_output=True, text=True)
    (source / "baseline.txt").write_text("baseline\n", encoding="utf-8")
    subprocess.run(("git", "add", "baseline.txt"), cwd=source, check=True)
    subprocess.run(
        ("git", "commit", "--quiet", "-m", "baseline"), cwd=source, check=True
    )
    attestation = HeadlessWriteScopeStore(root / "binding-evidence-state").create(
        "agent.test",
        source.resolve(strict=True),
        source.resolve(strict=True),
        base_ref=None,
    )
    return WorktreeBinding.from_creation_attestation(attestation)


@pytest.fixture
def worker_project_owner(tmp_path):
    fixture = create_owner_fixture(tmp_path)
    try:
        with fixture.bindings():
            yield fixture
    finally:
        fixture.close()


@pytest.mark.parametrize("with_alias", [False, True])
def test_committed_lifecycle_keeps_unavailable_project_rows_while_other_project_runs(
    tmp_path, monkeypatch, with_alias
):
    live, live_binding, live_attestation = project(tmp_path, name="online")
    offline, offline_binding, offline_attestation = project(tmp_path, name="offline")
    declarations = [
        {"repo_id": path.name, "remote_identity": "https://github.com/example/repo.git",
         "default_branch": "main", "project_container": str(path),
         "config_digest": "sha256:" + "a" * 64}
        for path in (live, offline)
    ]
    fixture = create_owner_fixture(tmp_path, repositories=declarations)
    parked = tmp_path / "unmounted-project"
    try:
        with fixture.bindings():
            fixture.store._record_created_worktree(live_binding, live_attestation)
            fixture.store._record_created_worktree(offline_binding, offline_attestation)
            offline_use = fixture.store.begin_use(
                offline_binding, principal_id="worker", session_id="retained-offline", assignment_id="retained-offline", now=1,
            )
        fixture.close()
        offline.rename(parked)
        if with_alias:
            offline.symlink_to(parked, target_is_directory=True)
        store = fixture.open(allow_unavailable_projects=True)
        with fixture.bindings():
            registry = fixture.runtime.repositories
            assert registry.validate("online").allowed
            assert not registry.validate("offline").allowed
            with pytest.raises(RepositoryError, match="repository_root_unavailable"):
                registry.resolve_storage_path("offline", "repo")
            with pytest.raises(RepositoryError, match="repository_root_unavailable"):
                registry.scope_digest("offline", "read", ["baseline.txt"])
            unregistered_source = live / ".hive" / "worktrees" / "unregistered"
            unregistered_source.mkdir()
            gate = server_module._resource_gate_inputs(
                fixture.runtime.state, hive_runtime=fixture.runtime, probe_cgroup=False
            )
            caller = {
                "principal_id": "worker",
                "session_id": "online-start",
                "assignment_id": "online-start",
            }
            with server_module._resource_gate_runtime_scope(gate):
                assert server_module._begin_tracked_worktree_use(
                    live / "repo", **caller
                ) is None
                with pytest.raises(
                    server_module.AgentError, match="worktree_origin_unattested"
                ):
                    server_module._begin_tracked_worktree_use(unregistered_source, **caller)
                if with_alias:
                    aliased_source = parked / ".hive" / "worktrees" / "unregistered"
                    aliased_source.mkdir()
                    with pytest.raises(
                        RepositoryError, match="repository_root_unavailable"
                    ):
                        server_module._begin_tracked_worktree_use(aliased_source, **caller)
                else:
                    local_subdir = live / "repo" / "subdir"
                    local_subdir.mkdir()
                    unknown_source = tmp_path / "unknown-source"
                    unknown_source.mkdir()
                    resolve = Path.resolve
                    unreachable = {offline, offline / ".hive" / "worktrees"}

                    def resolve_with_unavailable_project(path, *args, **kwargs):
                        if path in unreachable:
                            raise PermissionError(path)
                        return resolve(path, *args, **kwargs)

                    with monkeypatch.context() as fault:
                        fault.setattr(Path, "resolve", resolve_with_unavailable_project)
                        assert server_module._begin_tracked_worktree_use(
                            local_subdir, **caller
                        ) is None
                        with pytest.raises(
                            server_module.AgentError, match="worktree_origin_unattested"
                        ):
                            server_module._begin_tracked_worktree_use(unknown_source, **caller)
            from the_hive.hive.runtime import _standalone_quality_registry

            roots = {"online": live / "repo", "offline": offline / "repo"}

            @contextmanager
            def bound_quality_runtime(*, repository_roots):
                assert repository_roots == roots
                yield fixture.runtime

            monkeypatch.setattr(server_module, "build_current_hive_runtime", bound_quality_runtime)
            with _standalone_quality_registry(fixture.config, roots) as standalone:
                common = registry.get("online").common_git_identity
                with standalone.storage_access("online", common_git_identity=common.key) as quality_access:
                    assert quality_access.generation == registry.storage_generation
            online_use = store.begin_use(
                live_binding, principal_id="worker", session_id="online-worker", assignment_id="online-worker", now=2,
            )
            assert set(store.snapshot().active_uses) == {offline_use, online_use}
            offline_binding_error = (
                "worktree_binding_changed" if with_alias else "worktree_binding_unavailable"
            )
            with pytest.raises(WorktreeLifecycleError, match=offline_binding_error):
                store.begin_use(
                    offline_binding, principal_id="worker", session_id="offline-worker", assignment_id="offline-worker", now=3,
                )
            with pytest.raises(WorktreeLifecycleError, match="lifecycle_unavailable_project_changed"):
                with store._owner_entry() as owner:
                    payload, _, _, _ = owner.verify_stable()
                    proposal = store._owner_validate_bytes(payload)
                    del proposal["worktrees"][lifecycle_module._binding_key(offline_binding)]
                    proposal["revision"] += 1
                    owner.commit(proposal)
            assert set(store.snapshot().active_uses) == {offline_use, online_use}
            with monkeypatch.context() as fault:
                def interrupt_local_write(_payload):
                    raise OSError("fixture interrupts the local lifecycle write")

                fault.setattr(store, "_owner_write_payload_bytes", interrupt_local_write)
                with pytest.raises(OSError, match="fixture interrupts the local lifecycle write"):
                    store.begin_use(
                        live_binding, principal_id="worker", session_id="interrupted-online",
                        assignment_id="interrupted-online", now=4,
                    )
            with store._coordinator().source.hold() as (freshness, _origin):
                transaction = freshness.read_pending().transition.transaction_id
        fixture.close()
        recovered = fixture.open(allow_unavailable_projects=True)
        with fixture.bindings():
            recovered.recover_lifecycle(transaction)
            recovered_uses = set(recovered.snapshot().active_uses)
            assert {use.session_id for use in recovered_uses} == {
                "retained-offline", "online-worker", "interrupted-online",
            }
            assert offline_use in recovered_uses
        fixture.close()
        if with_alias:
            offline.unlink()
        parked.rename(offline)
        fixture.open()
        with fixture.bindings():
            assert fixture.runtime.repositories.validate("offline").allowed
            assert set(fixture.store.snapshot().active_uses) == recovered_uses
    finally:
        fixture.close()


@pytest.mark.parametrize("redirect", [".hive", ".hive/worktrees"])
def test_worktree_origin_check_keeps_storage_owner_for_collection_alias(
    worker_project_owner, tmp_path, redirect
):
    fixture = worker_project_owner
    project_container = fixture.runtime.repositories.get(
        fixture.config.repositories[0]["repo_id"]
    ).project_container
    assert project_container is not None
    collection_parent = project_container / redirect
    relocated = tmp_path / "relocated"
    collection_parent.rename(relocated)
    collection_parent.symlink_to(relocated, target_is_directory=True)
    worktrees = (project_container / ".hive" / "worktrees").resolve(strict=True)
    candidate = worktrees / "candidate"
    candidate.mkdir()
    gate = server_module._resource_gate_inputs(
        fixture.runtime.state, hive_runtime=fixture.runtime, probe_cgroup=False
    )
    with server_module._resource_gate_runtime_scope(gate):
        with pytest.raises(RepositoryError, match="storage_path_untrusted"):
            server_module._begin_tracked_worktree_use(
                candidate,
                principal_id="worker",
                session_id="checked-source",
                assignment_id="checked-source",
            )


def test_unstarted_headless_abort_releases_only_the_exact_assignment(
    worker_project_owner,
):
    fixture = worker_project_owner
    store = fixture.store
    store._record_created_worktree(fixture.binding, fixture.attestation)
    assignment = store.begin_use(
        fixture.binding, principal_id="headless", session_id="assignment-one",
        assignment_id="assignment-one", now=1,
    )
    sibling = store.begin_use(
        fixture.binding, principal_id="other", session_id="assignment-two",
        assignment_id="assignment-two", now=2,
    )
    with pytest.raises(WorktreeLifecycleError, match="use_lease_stale"):
        store.abort_unstarted_headless_assignment(
            replace(assignment, revision=sibling.revision), now=3,
        )
    assert set(store.snapshot().active_uses) == {assignment, sibling}

    store.abort_unstarted_headless_assignment(assignment, now=3)

    assert store.snapshot().active_uses == (sibling,)
    assert store.last_use_ended_at(fixture.binding) is None


@pytest.mark.parametrize("drift", [None, "second_use", "other_assignment", "write_type", "no_origin", "old_owner"])
def test_worker_project_view_joins_current_registered_use_and_write_scope(tmp_path, worker_project_owner, drift):
    binding = worker_project_owner.binding
    owner = worker_project_owner.store
    scope_store = HeadlessWriteScopeStore(tmp_path / "worker-scope")
    principal = "dw-" + "7" * 32
    source = binding.canonical_source_path
    repository = worker_project_owner.attestation.repository_root
    attestation = scope_store.create(
        principal, repository, source, base_ref=None, managed_worktree_root=source.parent,
    )
    if drift != "no_origin":
        owner._record_created_worktree(binding, attestation)
    scope = scope_store.bind(
        principal, repository, ["baseline.txt"], assignment_id="assignment-1", provider_generation=4,
    )
    if drift == "second_use":
        owner.begin_use(binding, principal_id="other-principal", session_id="other-session", assignment_id="other", now=1)
    lease = owner.begin_use(
        binding, principal_id=principal, session_id="worker-session",
        assignment_id="assignment-2" if drift == "other_assignment" else "assignment-1", now=1,
    )
    if drift == "old_owner":
        lease = replace(lease, owner_process=replace(lease.owner_process, pid=lease.owner_process.pid + 1))
    approved_file = source / "baseline.txt"
    if drift == "write_type":
        approved_file.rename(source / "previous-baseline.txt")
        approved_file.mkdir()

    view = NativeWorkerWorkspace.lease_project_view(owner, lease, scope_store, scope)
    if drift in {"second_use", "no_origin", "old_owner"}:
        with pytest.raises(WorktreeLifecycleError, match="worker_project_use_"), view:
            pytest.fail("unavailable worktree was offered to the Worker")
    elif drift in {"other_assignment", "write_type"}:
        with pytest.raises(NativeBindingError, match="native_worker_project_"), view:
            pytest.fail("changed Worker assignment was offered to the launcher")
    else:
        with view as (identity, workspace):
            file_info = approved_file.stat()
            assert (identity.dev, identity.ino) == (binding.device, binding.inode)
            assert workspace.source == source
            assert workspace.write_roots == (
                ("/run/the-hive-worker-project/baseline.txt", file_info.st_dev, file_info.st_ino, "file"),
            )


def test_worker_source_can_be_borrowed_by_root_from_the_live_registered_owner(worker_project_owner, monkeypatch):
    fixture = worker_project_owner
    binding, lifecycle = fixture.binding, fixture.store
    lifecycle._record_created_worktree(binding, fixture.attestation)
    with subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE,
    ) as holder:
        owner_pidfd = os.pidfd_open(holder.pid)
        other_pidfd = os.pidfd_open(os.getpid())
        try:
            ticks, boot_id = runtime_process._scratch_pid_identity(holder.pid, owner_pidfd)
            identity = lifecycle_module.ProcessIdentity(holder.pid, ticks, boot_id)
            with monkeypatch.context() as scoped:
                scoped.setattr(lifecycle_module, "_current_process_identity", lambda: identity)
                lease = lifecycle.begin_use(
                    binding, principal_id="dw-" + "7" * 32, session_id="worker-session",
                    assignment_id="assignment-1", now=1,
                )
            # The operator may observe a Root PIDFD without being able to signal it.
            with monkeypatch.context() as scoped:
                scoped.setattr(runtime_process.signal, "pidfd_send_signal", Mock(side_effect=PermissionError))
                with lifecycle.lease_worker_source(lease, owner_pidfd=owner_pidfd) as descriptor:
                    info = os.fstat(descriptor)
                    assert (info.st_dev, info.st_ino) == (binding.device, binding.inode)
            with pytest.raises(WorktreeLifecycleError, match="worker_project_use_not_pending"):
                with lifecycle.lease_worker_source(lease):
                    pytest.fail("the lease was borrowed without the original owner")
            with pytest.raises(WorktreeLifecycleError, match="worker_project_owner_unverified"):
                with lifecycle.lease_worker_source(lease, owner_pidfd=other_pidfd):
                    pytest.fail("a different process was accepted as the owner")
            with pytest.raises(WorktreeLifecycleError, match="worker_project_use_unbound"):
                with lifecycle.lease_worker_source(replace(lease, fence=lease.fence + 1), owner_pidfd=owner_pidfd):
                    pytest.fail("a stale lease was accepted")
            assert holder.stdin is not None
            holder.stdin.close()
            assert holder.wait(timeout=5) == 0
            with pytest.raises(WorktreeLifecycleError, match="worker_project_owner_unverified"):
                with lifecycle.lease_worker_source(lease, owner_pidfd=owner_pidfd):
                    pytest.fail("the exited owner was accepted")
        finally:
            os.close(other_pidfd)
            os.close(owner_pidfd)
            if holder.poll() is None:
                holder.terminate()


def test_native_worker_order_reserves_the_registered_worktree_once(worker_project_owner, monkeypatch):
    from the_hive import native_worker_project_owner as native
    from the_hive import fleet_worker_project_permissions as permissions
    from the_hive.fleet_worker_assignment_handoff import WorkerAssignmentQuery, WorkerProjectReservationQuery
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoffError
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder
    from types import SimpleNamespace

    fixture = worker_project_owner
    lifecycle, runtime = fixture.store, fixture.runtime
    principal = "dw-" + "7" * 32
    repo_id = fixture.config.repositories[0]["repo_id"]
    query = WorkerAssignmentQuery(
        TeamleadWorkerOrder("request-one", repo_id, "assignment-1", 1),
        "tl-" + "8" * 32, "queen-one",
    )
    request = WorkerProjectReservationQuery(query, "sha256:" + "a" * 64, "sha256:" + "b" * 64, principal)
    assert WorkerProjectReservationQuery.decode(request.encode()) == request
    approval = SimpleNamespace(
        worker_id=principal, package=SimpleNamespace(workpackage_id="assignment-1", write_paths=("baseline.txt",)),
        topic_digest=request.topic_digest, teamlead=SimpleNamespace(authority_digest=request.teamlead_authority_digest),
    )
    monkeypatch.setattr(native, "_authorize_worker_assignment", lambda runtime, query: approval)
    scope_store = HeadlessWriteScopeStore(
        fixture.root / "worker-scope", storage_registry=runtime.repositories,
    )
    source = fixture.binding.canonical_source_path
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    for node in (source, *source.iterdir()):
        os.setxattr(node, permissions._LABEL, b"old-label\0")
    attestation = scope_store.create(
        principal, fixture.attestation.repository_root, source,
        base_ref=None, managed_worktree_root=source.parent,
    )
    with subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE,
    ) as broker:
        broker_pidfd = os.pidfd_open(broker.pid)
        helper_pidfd = os.pidfd_open(os.getpid())
        try:
            owner = {"broker_pid": broker.pid, "broker_pidfd": broker_pidfd}
            with pytest.raises(WorktreeLifecycleError, match="worker_project_origin_unverified"):
                native._reserve_worker_worktree(runtime, scope_store, request, **owner, now=1)
            lifecycle._record_created_worktree(fixture.binding, attestation)
            changed = replace(request, topic_digest="sha256:" + "c" * 64)
            with pytest.raises(WorkerProjectHandoffError, match="worker_assignment_changed"):
                native._reserve_worker_worktree(runtime, scope_store, changed, **owner, now=1)
            with pytest.raises(WorktreeLifecycleError, match="worker_project_owner_unverified"):
                native._reserve_worker_worktree(
                    runtime, scope_store, request, broker_pid=broker.pid, broker_pidfd=helper_pidfd, now=1,
                )
            lease, created = native._reserve_worker_worktree(runtime, scope_store, request, **owner, now=1)
            assert created
            assert lease.binding == fixture.binding
            assert lease.owner_process.pid == broker.pid
            assert native._reserve_worker_worktree(runtime, scope_store, request, **owner, now=2) == (lease, False)
            project = {"broker_gid": 10012, "mcs_pair": "c1,c9", "generation": 4}
            reserved, raw = native._plan_worker_worktree(runtime, scope_store, request, **owner, **project, now=2)
            assert reserved == lease
            plan = permissions._decode_worker_permission_plan(raw, lease, "c1,c9")
            file_label = b"system_u:object_r:the_hive_worker_project_file_t:s0:c1,c9"
            editable = {entry.path.as_posix() for entry in plan if entry.label == file_label}
            assert editable == {"baseline.txt"}
            assert all(b"the_hive_agent_home_t" not in entry.label for entry in plan)
            assert native._plan_worker_worktree(runtime, scope_store, request, **owner, **project, now=3) == (lease, raw)
            with pytest.raises(WorktreeLifecycleError, match="worker_project_use_busy"):
                lifecycle.begin_use(
                    fixture.binding, principal_id="other", session_id="unrelated",
                    assignment_id="other", now=2,
                )
            with lifecycle.lease_worker_source(lease, owner_pidfd=broker_pidfd) as descriptor:
                assert os.fstat(descriptor).st_ino == fixture.binding.inode
            assert broker.stdin is not None
            broker.stdin.close()
            assert broker.wait(timeout=5) == 0
            assert lifecycle.active_use_for_assignment("assignment-1") == lease
        finally:
            os.close(helper_pidfd)
            os.close(broker_pidfd)
            if broker.poll() is None:
                broker.terminate()


@pytest.mark.parametrize("out_of_scope", (False, True))
def test_native_worker_plan_creates_one_worktree_for_the_approved_order(worker_project_owner, monkeypatch, out_of_scope):
    from the_hive import fleet_worker_project_permissions as permissions
    from the_hive import native_worker_project_owner as native
    from the_hive.fleet_worker_assignment_handoff import (
        WorkerAssignmentAuthorization, WorkerAssignmentQuery, WorkerProjectReservationQuery,
    )
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoffError
    from the_hive.hive.dispatch import WorkPackage
    from the_hive.worker_spawn_ledger import PrincipalRole, TeamleadWorkerOrder, VerifiedPrincipalV2

    fixture = worker_project_owner
    runtime = fixture.runtime
    repo_id = fixture.config.repositories[0]["repo_id"]
    worker = "dw-" + "7" * 32
    lead = VerifiedPrincipalV2("lead-one", PrincipalRole.TEAMLEADER, "sha256:" + "b" * 64)
    package = WorkPackage(
        "assignment-one", "dispatch-one", lead.principal_id, "Edit the baseline.",
        ("edit",), ("baseline.txt",), ("Edit is present.",), (), "review", (), {},
    )
    approval = WorkerAssignmentAuthorization(package, "sha256:" + "a" * 64, lead, worker)
    query = WorkerAssignmentQuery(
        TeamleadWorkerOrder("request-one", repo_id, package.workpackage_id, 1),
        "tl-" + "8" * 32, "queen-one",
    )
    request = WorkerProjectReservationQuery(query, approval.topic_digest, lead.authority_digest, worker)
    monkeypatch.setattr(native, "_authorize_worker_assignment", lambda runtime, query: approval)
    monkeypatch.setattr(server_module, "require_fleet_recovery_ready", lambda operation: None)
    monkeypatch.setattr(server_module, "_resume_headless_rollback_records", lambda: None)
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    store = HeadlessWriteScopeStore(fixture.root / "worker-scope", storage_registry=runtime.repositories)
    create = server_module._worktree_create_for_agent_owned
    created = []

    def create_with_test_labels(*args, **kwargs):
        before = fixture.store.snapshot().revision
        result = create(*args, **kwargs)
        snapshot = fixture.store.snapshot()
        assert snapshot.revision == before + 1
        assert result["worker_lease"] in snapshot.active_uses
        assert result["worker_lease"].assignment_id == package.workpackage_id
        path = store.available_worktree(worker).worktree_path
        for node in (path, *path.iterdir()):
            os.setxattr(node, permissions._LABEL, b"old-label\0")
        created.append(path)
        return result

    monkeypatch.setattr(server_module, "_worktree_create_for_agent_owned", create_with_test_labels)
    broker_pidfd = os.pidfd_open(os.getpid())
    try:
        parameters = dict(
            broker_pid=os.getpid(), broker_pidfd=broker_pidfd, broker_gid=10012, mcs_pair="c1,c9", generation=4,
        )
        def fail_plan(*args, **kwargs):
            raise OSError("permission receipt write failed")

        if out_of_scope:
            changed_assignment = replace(approval, topic_digest="sha256:" + "c" * 64)
            with monkeypatch.context() as changed:
                changed.setattr(
                    native, "_authorize_worker_assignment",
                    lambda runtime, query: changed_assignment if created else approval,
                )
                with pytest.raises(WorkerProjectHandoffError, match="worker_assignment_changed"):
                    native._plan_worker_worktree(runtime, store, request, **parameters, now=1)
        else:
            with monkeypatch.context() as failed:
                failed.setattr(NativeWorkerWorkspace, "persist_permissions", fail_plan)
                with pytest.raises(OSError, match="permission receipt write failed"):
                    native._plan_worker_worktree(runtime, store, request, **parameters, now=1)
        assert fixture.store.active_use_for_assignment(package.workpackage_id) is None
        assert store.available_worktree(worker).lifecycle == "available"

        write_scope = store._write_unlocked

        def fail_after_scope_write(attestation):
            write_scope(attestation)
            if attestation.lifecycle == "bound":
                raise OSError("scope write failed after publication")

        with monkeypatch.context() as failed:
            failed.setattr(store, "_write_unlocked", fail_after_scope_write)
            with pytest.raises(OSError, match="scope write failed after publication"):
                native._plan_worker_worktree(runtime, store, request, **parameters, now=1)
        assert fixture.store.active_use_for_assignment(package.workpackage_id) is None
        assert store.available_worktree(worker).lifecycle == "available"

        lease, plan = native._plan_worker_worktree(runtime, store, request, **parameters, now=1)
        assert created == [lease.binding.canonical_source_path]
        assert fixture.store.binding_for_source(created[0]) == lease.binding
        assert native._plan_worker_worktree(runtime, store, request, **parameters, now=2) == (lease, plan)
        with pytest.raises(WorkerProjectHandoffError, match="worker_project_scope_changed"):
            native._cancel_worker_worktree_plan(
                runtime, store, request, broker_pidfd=broker_pidfd, generation=5, now=2,
            )
        assert fixture.store.active_use_for_assignment(package.workpackage_id) == lease
        for _ in range(2):
            native._cancel_worker_worktree_plan(
                runtime, store, request, broker_pidfd=broker_pidfd, generation=4, now=2,
            )
        assert fixture.store.active_use_for_assignment(package.workpackage_id) is None
        assert store.available_worktree(worker).lifecycle == "available"
        lease, plan = native._plan_worker_worktree(runtime, store, request, **parameters, now=3)
        assert created == [lease.binding.canonical_source_path]
        scope = store.available_worktree(worker, assignment_id=lease.assignment_id)
        changed = created[0] / ("unexpected.txt" if out_of_scope else "baseline.txt")
        changed.write_text("changed\n")
        with store._locked(repo_id=repo_id):
            for _ in range(2):
                if out_of_scope:
                    with pytest.raises(WorkerProjectHandoffError, match="worker_project_attribution_unverified"):
                        native._finalize_worker_write_scope(store, lease)
                else:
                    native._finalize_worker_write_scope(store, lease)
        assert store.read(scope.attestation_id).lifecycle == "consumed"
    finally:
        os.close(broker_pidfd)


@pytest.mark.parametrize("forwarded_workspace", (False, True))
def test_worker_runtime_end_requires_the_durable_invocation_and_empty_scope(
    tmp_path, worker_project_owner, monkeypatch, forwarded_workspace,
):
    from the_hive.dynamic_teamlead_pending_start import Pid1PostStart
    from the_hive.fleet_home_broker_linux import PidfdIdentity
    from the_hive.fleet_home_broker_protocol import WORKER_WORKSPACE_PATH, agent_unit_name_for_mcs
    from the_hive import native_owner_witness

    fixture = worker_project_owner
    binding, owner = fixture.binding, fixture.store
    principal = "dw-" + "7" * 32
    source = binding.canonical_source_path
    attestation = HeadlessWriteScopeStore(tmp_path / "worker-runtime-scope").create(
        principal, fixture.attestation.repository_root, source,
        base_ref=None, managed_worktree_root=source.parent,
    )
    owner._record_created_worktree(binding, attestation)
    lease = owner.begin_use(
        binding, principal_id=principal, session_id="worker-session",
        assignment_id="assignment-1", now=1,
    )
    unit = agent_unit_name_for_mcs("c1,c9")
    control_group = f"/system.slice/{unit}"
    group = tmp_path / "cgroups" / control_group.lstrip("/")
    group.mkdir(parents=True)
    (group / "cgroup.events").write_bytes(b"populated 1\n")
    (group / "cgroup.procs").write_bytes(b"879\n")
    identity = group.stat()
    invocation, start, pid = "a" * 32, 87, 879
    post = Pid1PostStart(unit, invocation, identity.st_dev, identity.st_ino, 1, 1, 65534, 65534, PidfdIdentity(pid, start))
    boot = lifecycle_module._boot_id()
    process = lifecycle_module.RuntimeProcessIdentity(
        pid, start, boot, pid, hashlib.sha256(f"0::{control_group}\n".encode()).hexdigest(),
    )
    monkeypatch.setattr(lifecycle_module, "_runtime_process_identity", lambda pid: process)
    monkeypatch.setattr(runtime_process, "_scratch_pid_identity", lambda pid, fd: (start, boot))
    monkeypatch.setattr(runtime_process, "_CGROUP_ROOT", tmp_path / "cgroups")
    systemd = [control_group, invocation, "loaded"]
    monkeypatch.setattr(runtime_process, "worker_service_unit_snapshot", lambda unit: tuple(systemd))
    physical = os.stat

    def observe_stat(path, *args, **kwargs):
        if path == f"/proc/{pid}/root{WORKER_WORKSPACE_PATH}":
            if forwarded_workspace:
                raise PermissionError("operator cannot read the worker process root")
            path = binding.canonical_source_path
        return physical(path, *args, **kwargs)

    monkeypatch.setattr(lifecycle_module.os, "stat", observe_stat)
    group_fd = os.open(group, os.O_RDONLY | os.O_DIRECTORY)
    owner_fd = os.pidfd_open(os.getpid())
    workspace_fd = os.open(binding.canonical_source_path, os.O_RDONLY | os.O_DIRECTORY)
    options = dict(owner_pidfd=owner_fd, workspace_fd=workspace_fd) if forwarded_workspace else {}
    try:
        if forwarded_workspace:
            require_live = native_owner_witness._live_identity
            monkeypatch.setattr(
                native_owner_witness, "_live_identity",
                lambda descriptor, expected: (2, 3) if (descriptor, expected) == (8, pid)
                else require_live(descriptor, expected),
            )
            with pytest.raises(WorktreeLifecycleError, match="runtime_binding_evidence_mismatch"):
                owner.bind_worker_runtime(lease, post, 8, group_fd, now=2, owner_pidfd=owner_fd, workspace_fd=group_fd)
        with pytest.raises(WorktreeLifecycleError, match="runtime_binding_evidence_mismatch"):
            owner.bind_worker_runtime(lease, replace(post, cgroup_ino=post.cgroup_ino + 1), 8, group_fd, now=2, **options)
        assert owner.active_use_for_assignment(lease.assignment_id) == lease
        bound = owner.bind_worker_runtime(lease, post, 8, group_fd, now=2, **options)
        assert owner.bind_worker_runtime(bound, post, 8, group_fd, now=2, **options) == bound
    finally:
        os.close(group_fd)
        os.close(owner_fd)
        os.close(workspace_fd)
    reopened = WorktreeLifecycleStore(owner._state)
    assert reopened.active_use_for_assignment(lease.assignment_id) == bound
    assert isinstance(bound.runtime_scope, runtime_process.WorkerServiceScopeIdentity)
    assert bound.fence > lease.fence

    reopened.reserve_native_reference(reference_id="unrelated-native-use", now=2)
    run_id = lifecycle_module._worker_artifact_run_id(bound)
    with pytest.raises(WorktreeLifecycleError, match="temporary_producer_reference_conflict"):
        _create_registered_temporary_producer(fixture, bound, run_id="different-run", now=2)
    producer = _create_registered_temporary_producer(fixture, bound, run_id=run_id, now=2)
    registry = fixture.runtime.repositories
    project = registry.get("repo-one")
    assert project.common_git_identity is not None
    with registry.storage_access(
        project.repo_id, common_git_identity=project.common_git_identity.key,
        expected_generation=registry.storage_generation,
    ) as access:
        with reopened.lease_temporary_producer_fd(
            bound, registry, access=access, project_id=project.repo_id, run_id=run_id,
            producer_path=producer,
        ) as descriptor:
            assert os.path.samestat(os.fstat(descriptor), producer.stat())
    with pytest.raises(WorktreeLifecycleError, match="native_reference_active"):
        reopened.assert_maintenance_references_clear(binding)

    with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
        RuntimeEndEvidence.observe(bound, now=3)
    (group / "cgroup.events").write_bytes(b"populated 0\n")
    (group / "cgroup.procs").write_bytes(b"")
    systemd[1] = "b" * 32
    with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
        RuntimeEndEvidence.observe(bound, now=3)
    systemd[1] = invocation
    monkeypatch.setattr(lifecycle_module, "_process_is_active", lambda identity: False)
    end = RuntimeEndEvidence.observe(bound, now=3)
    with pytest.raises(WorktreeLifecycleError, match="worker_project_return_unverified"):
        reopened.end_use(bound, end, now=3)
    systemd[1] = "b" * 32
    restore = Mock(return_value=True)
    with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
        reopened.finish_worker_use(bound, now=3, restore=restore)
    restore.assert_not_called()
    assert reopened.active_use_for_assignment(lease.assignment_id) == bound
    systemd[1] = invocation
    with pytest.raises(WorktreeLifecycleError, match="worker_project_return_unverified"):
        reopened.finish_worker_use(bound, now=3, restore=lambda descriptor: False)
    assert reopened.active_use_for_assignment(lease.assignment_id) == bound

    def restore_project(descriptor):
        source = os.fstat(descriptor)
        assert (source.st_dev, source.st_ino) == (binding.device, binding.inode)
        return True

    completion = reopened.finish_worker_use(bound, now=3, restore=restore_project)
    assert completion.confirms(bound)
    assert not completion.confirms(lease)
    assert reopened.active_use_for_assignment(lease.assignment_id) is None
    recovered = WorktreeLifecycleStore(owner._state).completed_worker_use(bound)
    assert recovered is not None and recovered.confirms(bound)
    assert reopened.completed_worker_use(replace(bound, revision=bound.revision + 1)) is None


def test_retired_pending_worker_return_is_transactional(worker_project_owner):
    fixture = worker_project_owner
    binding, owner = fixture.binding, fixture.store
    owner._record_created_worktree(binding, fixture.attestation)
    lease = owner.begin_use(
        binding, principal_id="dw-" + "7" * 32, session_id="worker-session",
        assignment_id="assignment-1", now=1,
    )
    owner_fd = os.pidfd_open(os.getpid())
    try:
        assert owner.completed_worker_use(lease, retired_pending=True) is None
        with pytest.raises(WorktreeLifecycleError, match="worker_project_return_unverified"):
            owner.finish_retired_pending_worker_use(
                lease, owner_pidfd=owner_fd, now=2, restore=lambda descriptor: False,
            )
        assert owner.active_use_for_assignment(lease.assignment_id) == lease

        def restore(descriptor):
            source = os.fstat(descriptor)
            return (source.st_dev, source.st_ino) == (binding.device, binding.inode)

        completion = owner.finish_retired_pending_worker_use(lease, owner_pidfd=owner_fd, now=3, restore=restore)
        assert completion.confirms(lease)
    finally:
        os.close(owner_fd)
    reopened = WorktreeLifecycleStore(owner._state)
    assert reopened.active_use_for_assignment(lease.assignment_id) is None
    completion = reopened.completed_worker_use(lease, retired_pending=True)
    assert completion is not None and completion.confirms(lease)
    with pytest.raises(WorktreeLifecycleError, match="worker_project_return_unverified"):
        reopened.completed_worker_use(lease)
    assert reopened.use_status(binding) == WorktreeUseStatus(3, False, False)
    claim = reopened.claim_maintenance(binding, now=5)
    assert reopened.last_use_ended_at_for_claim(binding, claim) == 3


def _persist_joined_native_use(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, WorktreeBinding, UseLease, object]:
    state_path = root / "native-reentry-state"
    binding = _binding(root)
    unit_name = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    scope = runtime_process.G5ScopeIdentity(
        unit_name,
        f"/the-hive.slice/{unit_name}",
        secrets.token_hex(16),
        binding.device,
        binding.inode,
    )
    lease = UseLease(
        "use-lease-reentry-distinct",
        binding,
        "principal.reentry",
        "session.reentry",
        "assignment.reentry",
        3,
        5,
        lifecycle_module._current_process_identity(),
        lifecycle_module.RuntimeProcessIdentity(
            456789, 123456, "fixture-boot", 456789, "a" * 64
        ),
        scope,
        1,
    )
    token = lifecycle_module.NativeAssociation(
        "native-reentry-reference",
        "generation-reentry",
        1,
        lifecycle_module._current_process_identity(),
    )
    row = {
        "token": asdict(token),
        "lease": {
            **lifecycle_module._lease_payload(lease),
            "binding": lifecycle_module._binding_payload(binding),
        },
        "revision": 2,
        "phase": "associated",
        "created_at": 2,
        "runtime_end": None,
        "retirement_claim": None,
        "native_coverage": "unissued",
        "pin_resume_service_coverage": "unissued",
        "admission_join": {
            "admission_id": "admission-reentry",
            "admission_revision": 9,
            "agent_lease_id": "agent-lease-distinct",
            "use_lease_id": lease.lease_id,
            "use_lease_revision": lease.revision,
            "use_lease_fence": lease.fence,
            "execution_binding_id": "execution-binding-reentry",
        },
    }
    tree = {
        "binding": lifecycle_module._binding_payload(binding),
        "revision": lease.revision,
        "fence": lease.fence,
        "active_uses": [lifecycle_module._lease_payload(lease)],
        "temporary_producers": [],
        "use_history": [],
    }
    document = {
        "schema_version": 5,
        "revision": 4,
        "worktrees": {lifecycle_module._binding_key(binding): tree},
        "native_references": [
            {"reference_id": "native-opaque-pending", "created_at": 2}
        ],
        "ram_runs": {},
        "producer_runs": {},
        "quality_runs": {},
        "native_associations": {token.reference_id: row},
    }
    state_path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(lifecycle_module, "_validate_live_binding", lambda _binding: None)
    monkeypatch.setattr(lifecycle_module, "_g5_scope_reference_count", lambda *_args: 1)
    assert lease.lease_id != "agent-lease-distinct"
    return state_path, binding, lease, token


def _reopened_json_lifecycle_store(state_path: Path) -> WorktreeLifecycleStore:
    store = WorktreeLifecycleStore.__new__(WorktreeLifecycleStore)
    store._owner_entry = lambda **_kwargs: nullcontext()
    store._read_locked = lambda: json.loads(state_path.read_text(encoding="utf-8"))
    store._write_locked = lambda document: state_path.write_text(
        json.dumps(document), encoding="utf-8"
    )
    store._get_tree = lambda document, key, *_args, **_kwargs: document["worktrees"].get(key)
    return store


def test_native_reentry_replays_exact_ended_family_after_persisted_reopen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path, _binding_value, lease, token = _persist_joined_native_use(
        tmp_path, monkeypatch
    )
    monkeypatch.setattr(runtime_process, "g5_scope_is_empty", lambda _scope: True)
    monkeypatch.setattr(lifecycle_module, "_process_is_active", lambda _process: False)

    reopened = _reopened_json_lifecycle_store(state_path)
    assert reopened.reconcile_native_runtime_ends(now=4) == (token.reference_id,)
    row = reopened.native_association(token)
    assert row["phase"] == "runtime_ended_retained"
    assert row["admission_join"]["agent_lease_id"] == "agent-lease-distinct"
    assert row["admission_join"]["use_lease_id"] == lease.lease_id
    assert row["admission_join"]["agent_lease_id"] != row["admission_join"]["use_lease_id"]
    document = reopened._read_locked()
    assert document["worktrees"][lifecycle_module._binding_key(_binding_value)]["active_uses"] == []

    replayed = _reopened_json_lifecycle_store(state_path)
    assert replayed.reconcile_native_runtime_ends(now=5) == ()
    assert replayed.maintenance_global_reference_reasons() == (
        "native_reference_active",
    )


def test_native_reentry_keeps_scope_repopulation_interleaving_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path, _binding_value, lease, token = _persist_joined_native_use(
        tmp_path, monkeypatch
    )
    observations = iter((True, False))
    monkeypatch.setattr(
        runtime_process,
        "g5_scope_is_empty",
        lambda _scope: next(observations, False),
    )
    monkeypatch.setattr(lifecycle_module, "_process_is_active", lambda _process: False)

    reopened = _reopened_json_lifecycle_store(state_path)
    assert reopened.reconcile_native_runtime_ends(now=4) == ()
    document = reopened._read_locked()
    active = document["worktrees"][lifecycle_module._binding_key(_binding_value)]["active_uses"]
    assert active[0]["lease_id"] == lease.lease_id
    assert document["native_associations"][token.reference_id]["phase"] == "associated"
    assert reopened.maintenance_global_reference_reasons() == (
        "native_reference_active",
    )


def test_native_reentry_rejects_swapped_admission_and_use_lease_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path, _binding_value, lease, token = _persist_joined_native_use(
        tmp_path, monkeypatch
    )
    store = _reopened_json_lifecycle_store(state_path)
    document = store._read_locked()
    row = lifecycle_module._native_associations(document)[token.reference_id]
    row["admission_join"]["use_lease_id"] = row["admission_join"]["agent_lease_id"]
    store._write_locked(document)
    monkeypatch.setattr(runtime_process, "g5_scope_is_empty", lambda _scope: True)
    monkeypatch.setattr(lifecycle_module, "_process_is_active", lambda _process: False)

    reopened = _reopened_json_lifecycle_store(state_path)
    with pytest.raises(WorktreeLifecycleError, match="native_association_invalid"):
        reopened.reconcile_native_runtime_ends(now=4)
    document = reopened._read_locked()
    active = document["worktrees"][lifecycle_module._binding_key(_binding_value)]["active_uses"]
    assert active[0]["lease_id"] == lease.lease_id
    assert document["native_associations"][token.reference_id]["phase"] == "associated"


@pytest.mark.parametrize("case", ["missing_join", "live_process"])
def test_native_reentry_keeps_absent_or_live_rows_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    state_path, binding, lease, token = _persist_joined_native_use(tmp_path, monkeypatch)
    document = json.loads(state_path.read_text(encoding="utf-8"))
    row = document["native_associations"][token.reference_id]
    if case == "missing_join":
        row.pop("admission_join")
        row["revision"] = row["token"]["revision"]
    state_path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(runtime_process, "g5_scope_is_empty", lambda _scope: True)
    monkeypatch.setattr(
        lifecycle_module,
        "_process_is_active",
        lambda _process: case == "live_process",
    )

    reopened = _reopened_json_lifecycle_store(state_path)
    assert reopened.reconcile_native_runtime_ends(now=4) == ()
    persisted = reopened._read_locked()
    active = persisted["worktrees"][lifecycle_module._binding_key(binding)]["active_uses"]
    assert active[0]["lease_id"] == lease.lease_id
    assert persisted["native_associations"][token.reference_id]["phase"] == "associated"
    assert reopened.maintenance_global_reference_reasons() == (
        "native_reference_active",
    )


def _process_owner(
    owner_root: Path, checkpoint_record: dict, binding: WorktreeBinding
) -> OwnerFixture:
    classes = load_agent_class_catalog(Path(__file__).parent / "fixtures/hive/classes-valid.json")
    config = load_hive_config(owner_root / "config.json", classes)
    return OwnerFixture(owner_root, binding, None, config, classes, checkpoint_record)


def _run_lifecycle_operation(
    owner_root: Path,
    checkpoint_record: dict,
    binding: WorktreeBinding,
    operation: str,
    barrier: multiprocessing.Barrier,
    output: multiprocessing.Queue,
) -> None:
    owner = _process_owner(owner_root, checkpoint_record, binding)
    try:
        store = owner.open()
        with owner.bindings():
            barrier.wait(timeout=30)
            try:
                if operation == "claim":
                    outcome = ("claimed", store.claim_maintenance(binding, now=5))
                else:
                    outcome = ("began", store.begin_use(
                        binding,
                        principal_id="principal.racer",
                        session_id="session.racer",
                        assignment_id="assignment.racer",
                        now=6,
                    ))
            except WorktreeLifecycleError as exc:
                outcome = ("blocked", str(exc))
        output.put(outcome)
    finally:
        owner.close()


def _run_lifecycle_processes(
    owner: OwnerFixture, binding: WorktreeBinding, operations: tuple[str, ...],
):
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(len(operations))
    output = context.Queue()
    processes = [
        context.Process(
            target=_run_lifecycle_operation,
            args=(owner.root, owner.checkpoint_record, binding, operation, barrier, output),
        )
        for operation in operations
    ]
    try:
        for process in processes:
            process.start()
        results = tuple(output.get(timeout=45) for _ in processes)
        for process in processes:
            process.join(timeout=10)
        assert all(process.exitcode == 0 for process in processes)
        return results
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join()
        output.close()
        output.join_thread()


def _run_native_operation(
    owner_root: Path,
    checkpoint_record: dict,
    binding: WorktreeBinding,
    operation: str,
    contention: multiprocessing.Event | None,
    held: multiprocessing.Event,
    release: multiprocessing.Event,
    output: multiprocessing.Queue,
) -> None:
    owner = _process_owner(owner_root, checkpoint_record, binding)
    state_root = owner_root / "state"
    locks = state_root / "locks"
    spawn_lock = locks / "spawn-admission.lock"
    flock = fcntl.flock

    def observe_flock(fd, operation):
        descriptor = fd if isinstance(fd, int) else fd.fileno()
        if (
            contention is not None
            and operation == fcntl.LOCK_EX
            and os.path.samestat(os.fstat(descriptor), spawn_lock.stat())
        ):
            with pytest.raises(BlockingIOError):
                flock(fd, operation | fcntl.LOCK_NB)
            contention.set()
        return flock(fd, operation)

    try:
        lifecycle = owner.open()
        pins = HookSessionPinStoreV1.open_at(owner_root / "hook-pins")
        with (
            owner.bindings(),
            patch.object(server_module, "STATE_ROOT", state_root),
            patch.object(server_module, "LOCK_DIR", locks),
            patch.object(server_module, "NATIVE_AGENT_REGISTRY_FILE", state_root / "native-agents.json"),
            patch.object(server_module, "NATIVE_AGENT_REGISTRY_LOCK_FILE", locks / "native-agents.lock"),
            patch.object(server_module, "_worktree_lifecycle_store", return_value=lifecycle),
            patch.object(server_module, "hold_retained_pin_bindings", pins.hold_bindings),
            patch.object(fcntl, "flock", side_effect=observe_flock),
        ):
            with (
                server_module._hold_server_lifecycle_inputs(),
                server_module.spawn_admission_lock(),
                server_module.native_agent_registry_lock(),
            ):
                if operation == "native":
                    result = server_module._native_worktree_lifecycle_denial(
                        reference_id="native.race"
                    )
                    output.put(("native", result))
                else:
                    try:
                        server_module._claim_worktree_maintenance(binding, now=20)
                    except WorktreeLifecycleError as exc:
                        output.put(("claim_denied", str(exc)))
                    else:
                        output.put(("claim", "claimed"))
                held.set()
                assert release.wait(timeout=45)
    except Exception as exc:
        output.put(("error", str(exc)))
        held.set()
        raise
    finally:
        owner.close()


def _runtime_process() -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read()"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )


def _complete_use(
    store: WorktreeLifecycleStore,
    binding: WorktreeBinding,
    *,
    session_id: str = "session.test",
    now: int = 1,
    slice_path: str = "/the-hive.slice",
    runner: subprocess.Popen[bytes] | None = None,
    owner: OwnerFixture | None = None,
) -> UseLease:
    lease = store.begin_use(
        binding,
        principal_id="principal.test",
        session_id=session_id,
        assignment_id="assignment.test",
        now=now,
    )
    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    group = f"{slice_path}/{unit}"
    cgroup_root = binding.canonical_source_path.parent / "test-cgroup"
    cgroup = cgroup_root.joinpath(*slice_path.strip("/").split("/"), unit)
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("777\n", encoding="ascii")
    invocation = secrets.token_hex(16)

    def fake_systemctl(_args, *, environment, deadline):
        del environment, deadline
        return (
            f"ControlGroup={group}\nInvocationID={invocation}\nLoadState=loaded\n"
        ).encode("ascii")

    scope = PreparedAgentScope(
        unit_name=unit,
        socket_name=f"g5-{secrets.token_hex(10)}",
        session_name=f"worktree-{secrets.token_hex(6)}",
        control_group=group,
        gate_pid=os.getpid(),
        challenge=secrets.token_hex(32),
    )
    with (
        patch.object(runtime_process, "_CGROUP_ROOT", cgroup_root),
        patch.object(runtime_process, "_systemctl", fake_systemctl),
    ):
        if runner is None:
            evidence = G5ScopeBindingEvidence.capture(lease, scope, now=now + 1)
        else:
            adapter = SystemdUserCgroupAdapter()
            with patch.object(
                SystemdUserCgroupAdapter, "verified_runner_pid", return_value=runner.pid
            ):
                evidence = G5ScopeBindingEvidence.capture(
                    lease, scope, now=now + 1, adapter=adapter
                )
        lease = store.bind_g5_runtime(lease, evidence, now=now + 1)
        if owner is None:
            reopened = WorktreeLifecycleStore(
                HiveStateStore(binding.canonical_source_path.parent / "state")
            )
        else:
            owner.close()
            store = reopened = owner.open()
        lease = next(
            item
            for item in reopened.snapshot().active_uses
            if item.lease_id == lease.lease_id
        )
        (cgroup / "cgroup.events").write_text(
            "populated 0\nfrozen 0\n", encoding="ascii"
        )
        (cgroup / "cgroup.procs").write_text("", encoding="ascii")
        if runner is not None:
            assert lease.runtime_process is not None
            assert lease.runtime_process.pid == runner.pid
            with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
                RuntimeEndEvidence.observe(lease, now=now + 2)
            runner.terminate()
            runner.wait(timeout=5)
        end_evidence = RuntimeEndEvidence.observe(lease, now=now + 2)
        store.end_use(lease, end_evidence, now=now + 3)
    return lease


def test_native_admission_join_persists_both_independent_lease_ids_and_fence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binding = _binding(tmp_path)
    owner = lifecycle_module._current_process_identity()
    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    scope = runtime_process.G5ScopeIdentity(
        unit, f"/the-hive.slice/{unit}", secrets.token_hex(16), 1, 2
    )
    lease = UseLease(
        "use-lease-generated-independently", binding, "principal.test",
        "session.test", "assignment.test", 4, 7, owner,
        lifecycle_module.RuntimeProcessIdentity(123, 456, "boot", 123, "a" * 64),
        scope, 1,
    )
    token = lifecycle_module.NativeAssociation("native.test", "b" * 48, 1, owner)
    row = {
        "token": asdict(token),
        "lease": {**lifecycle_module._lease_payload(lease),
                  "binding": lifecycle_module._binding_payload(binding)},
        "revision": 1,
        "phase": "associated",
        "created_at": 2,
        "runtime_end": None,
        "retirement_claim": None,
        "native_coverage": "unissued",
        "pin_resume_service_coverage": "unissued",
    }
    tree = {"active_uses": [lifecycle_module._lease_payload(lease)]}
    document = {"revision": 8, "native_references": [{"reference_id": "native.test", "created_at": 2}],
                "native_associations": {"native.test": row}}
    store = WorktreeLifecycleStore.__new__(WorktreeLifecycleStore)
    store._owner_entry = lambda **_kwargs: nullcontext()
    store._read_locked = lambda: document
    store._write_locked = lambda _document: None
    store._get_tree = lambda *_args, **_kwargs: tree
    monkeypatch.setattr(lifecycle_module, "_validate_live_binding", lambda _binding: None)
    monkeypatch.setattr(runtime_process, "bind_g5_scope", lambda *_args: scope)
    assert lifecycle_module._native_associations(document)[token.reference_id].get(
        "admission_join"
    ) is None

    store.bind_native_admission(
        lease,
        reference_id=token.reference_id,
        admission_id="admission.test",
        admission_revision=9,
        agent_lease_id="agent-lease-generated-independently",
        execution_binding_id="native-binding.test",
        expected_revision=token.revision,
        now=3,
    )

    join = row["admission_join"]
    assert join["agent_lease_id"] != join["use_lease_id"]
    assert join["use_lease_id"] == lease.lease_id
    assert join["admission_revision"] == 9
    assert (join["use_lease_revision"], join["use_lease_fence"]) == (4, 7)
    assert row["revision"] == 2
    persisted = lifecycle_module._native_associations(document)[token.reference_id]
    assert persisted["lease"]["runtime_process"] == asdict(lease.runtime_process)
    assert persisted["lease"]["runtime_scope"] == asdict(scope)

    row.update(
        phase="runtime_ended_retained",
        revision=3,
        runtime_end={"scope": asdict(scope), "observed_at": 4},
    )
    retained = lifecycle_module._native_associations(document)[token.reference_id]
    assert retained["phase"] == "runtime_ended_retained"
    assert retained["admission_join"]["execution_binding_id"] == "native-binding.test"
    assert document["native_references"]  # A crash before registry release stays protected.

    for stale in (
        replace(lease, lease_id="agent-lease-generated-independently"),
        replace(lease, revision=lease.revision - 1),
    ):
        with pytest.raises(WorktreeLifecycleError, match="use_lease_stale"):
            store.bind_native_admission(
                stale,
                reference_id=token.reference_id,
                admission_id="admission.other",
                admission_revision=10,
                agent_lease_id="agent-lease-other",
                execution_binding_id="native-binding.other",
                expected_revision=2,
                now=4,
            )


@pytest.mark.parametrize("incarnation_change", [False, True])
def test_native_original_process_identity_is_bound_from_held_scope_handle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    incarnation_change: bool,
) -> None:
    binding = _binding(tmp_path)
    owner = lifecycle_module._current_process_identity()
    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    scope_fd = os.open(binding.canonical_source_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        scope_stat = os.fstat(scope_fd)
        scope = runtime_process.G5ScopeIdentity(
            unit, f"/the-hive.slice/{unit}", secrets.token_hex(16),
            scope_stat.st_dev, scope_stat.st_ino,
        )
        lease = UseLease(
            "use-lease-native-source", binding, "principal.test", "session.test",
            "assignment.test", 4, 7, owner, None, scope, 1,
        )
        identity = lifecycle_module.RuntimeProcessIdentity(
            123, 456, "boot", 123, "a" * 64
        )
        changed_identity = lifecycle_module.RuntimeProcessIdentity(
            123, 457, "boot", 123, "a" * 64
        )
        original = NativeOriginal(Mock(), -1, -1, -1, scope_fd, 123, scope.control_group)
        original.verify_running = Mock()
        tree = {"revision": 4, "fence": 7,
                "active_uses": [lifecycle_module._lease_payload(lease)]}
        document = {"revision": 8}
        store = WorktreeLifecycleStore.__new__(WorktreeLifecycleStore)
        store._owner_entry = lambda **_kwargs: nullcontext()
        store._read_locked = lambda: document
        store._write_locked = lambda _document: None
        store._get_tree = lambda *_args, **_kwargs: tree
        monkeypatch.setattr(lifecycle_module, "_validate_live_binding", lambda _binding: None)
        identities = [
            identity,
            changed_identity if incarnation_change else identity,
            identity,
        ]
        monkeypatch.setattr(
            lifecycle_module,
            "_runtime_process_identity",
            lambda _pid: identities.pop(0) if identities else identity,
        )
        monkeypatch.setattr(lifecycle_module, "_runtime_reference_count", lambda *_args: 0)
        monkeypatch.setattr(lifecycle_module, "_g5_scope_reference_count", lambda *_args: 1)

        if incarnation_change:
            with pytest.raises(
                WorktreeLifecycleError, match="runtime_binding_evidence_mismatch"
            ):
                store.bind_native_original_runtime(lease, original, now=2)
            assert original.verify_running.call_count == 3
            assert tree["active_uses"] == [lifecycle_module._lease_payload(lease)]
            return

        bound = store.bind_native_original_runtime(lease, original, now=2)

        # Liveness is checked around repeated full-incarnation snapshots and
        # once more immediately before the durable write.
        assert original.verify_running.call_count == 5
        assert bound.runtime_process == identity
        assert (bound.revision, bound.fence) == (5, 8)
        assert tree["active_uses"] == [lifecycle_module._lease_payload(bound)]
        with pytest.raises(WorktreeLifecycleError, match="use_lease_stale"):
            store.bind_native_original_runtime(lease, original, now=3)
    finally:
        os.close(scope_fd)


def test_full_user_manager_scope_persists_and_retires_after_cgroup_empty(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree

    lease = _complete_use(
        owner.store,
        binding,
        session_id="session.user-manager-scope",
        now=10,
        slice_path="/user.slice/user-1000.slice/user@1000.service/the-hive.slice",
        owner=owner,
    )

    assert lease.runtime_scope is not None
    assert lease.runtime_scope.control_group == (
        "/user.slice/user-1000.slice/user@1000.service/the-hive.slice/"
        f"{lease.runtime_scope.unit_name}"
    )


def test_missing_lifecycle_owner_fails_closed(tmp_path: Path) -> None:
    binding = _binding(tmp_path)
    store = WorktreeLifecycleStore(HiveStateStore(tmp_path / "state"))

    with pytest.raises(WorktreeLifecycleError, match="lifecycle_source_unavailable"):
        _complete_use(store, binding, now=1)


def test_unknown_worktree_is_not_claimed_as_attested_unused(tmp_path: Path) -> None:
    fixture = create_owner_fixture(tmp_path)
    try:
        with (
            fixture.bindings(),
            pytest.raises(WorktreeLifecycleError, match="worktree_binding_unknown"),
        ):
            fixture.store.claim_maintenance(fixture.binding, now=1)
    finally:
        fixture.close()


@pytest.fixture
def enrolled_worktree(tmp_path: Path) -> Iterator[tuple[OwnerFixture, WorktreeBinding]]:
    owner = create_owner_fixture(tmp_path)
    try:
        assert owner.binding is not None
        assert owner.attestation is not None
        with owner.bindings():
            store = owner.store
            store._record_created_worktree(owner.binding, owner.attestation)
            yield owner, owner.binding
    finally:
        owner.close()


def test_empty_scope_cannot_retire_while_the_original_runner_is_live(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    nested = binding.canonical_source_path / "nested"
    nested.mkdir()
    with subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
        cwd=nested,
        stdin=subprocess.PIPE,
    ) as runner:
        try:
            lease = _complete_use(owner.store, binding, runner=runner, owner=owner)
            assert owner.store.active_use_for_assignment(lease.assignment_id) is None
        finally:
            if runner.poll() is None:
                runner.kill()


def test_storage_accesses_share_the_registry_metadata_pin(worker_project_owner, monkeypatch):
    registry = worker_project_owner.runtime.repositories
    binding = registry.get("repo-one")
    assert binding.common_git_identity is not None
    common_key = binding.common_git_identity.key
    opened = []
    open_metadata = _PinnedMetadata.open

    def observe_open(metadata):
        opened.append(metadata)
        return open_metadata(metadata)

    monkeypatch.setattr(_PinnedMetadata, "open", observe_open)
    shared_pin = registry._metadata_pin
    assert shared_pin is not None
    with registry.storage_access(binding.repo_id, common_git_identity=common_key) as first:
        with registry.storage_access(binding.repo_id, common_git_identity=common_key) as second:
            registry.close()
            first.revalidate()
            second.revalidate()
            assert registry._metadata_pin is shared_pin
            with pytest.raises(RepositoryError, match="repository_registry_closing"):
                with registry.storage_access(binding.repo_id, common_git_identity=common_key):
                    pytest.fail("a closing registry accepted a new borrower")
            vault = worker_project_owner.root / "test-vault"
            displaced = vault.with_name("moved-test-vault")
            vault.rename(displaced)
            try:
                with pytest.raises(RepositoryError):
                    second.revalidate()
            finally:
                displaced.rename(vault)
            second.revalidate()
        first.revalidate()
        assert opened
        assert all(pin.source_fd is None for pin in opened)
        assert shared_pin.source_fd is not None
    assert registry._metadata_pin is None
    assert shared_pin.source_fd is None


def test_repeated_repository_locations_reuse_owned_descriptors(worker_project_owner):
    registry = worker_project_owner.runtime.repositories
    binding = registry.get("repo-one")
    assert binding.common_git_identity is not None
    with registry.storage_access(
        binding.repo_id, common_git_identity=binding.common_git_identity.key,
    ) as access:
        location = access.location("repo")
        descriptor = location.dir_fd
        owned_count = len(access._directories)
        for _ in range(3):
            assert access.location("repo").dir_fd == descriptor
        assert len(access._directories) == owned_count
        assert location.canonical_path == binding.local_root

        displaced = binding.local_root.with_name("moved-repo")
        binding.local_root.rename(displaced)
        try:
            with pytest.raises(RepositoryError):
                access.location("repo")
        finally:
            displaced.rename(binding.local_root)

    with pytest.raises(RepositoryError, match="storage_access_closed"):
        _ = location.dir_fd


def _create_registered_temporary_producer(
    owner: OwnerFixture, lease: UseLease, *, run_id: str, now: int,
) -> Path:
    store = owner.store
    registry = owner.runtime.repositories
    project = registry.get("repo-one")
    assert project.common_git_identity is not None
    with (
        store.hold_owner_inputs(),
        registry.storage_access(
            project.repo_id, common_git_identity=project.common_git_identity.key,
            expected_generation=registry.storage_generation,
        ) as access,
    ):
        return store.create_temporary_producer(
            lease, registry, access=access, project_id=project.repo_id, run_id=run_id, now=now,
        )


def test_pre_spawn_abort_removes_only_bound_temp_origin_and_active_lease(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    store = owner.store
    paths = []
    for index in range(2):
        lease = store.begin_use(
            binding,
            principal_id="principal.pre-spawn",
            session_id="session.pre-spawn",
            assignment_id=f"assignment.pre-spawn-{index}",
            now=10 + index,
        )
        producer_path = _create_registered_temporary_producer(
            owner, lease, run_id=f"run-pre-spawn-{index}", now=10 + index,
        )
        paths.append(producer_path)
        store.abort_temporary_producer_before_spawn(
            lease, producer_path, now=20 + index
        )
        assert not producer_path.exists()
        assert store.active_use_for_assignment(lease.assignment_id) is None

    assert len(paths) == 2
    assert store.snapshot().active_uses == ()
    assert store.temporary_producers(binding) == ()
    assert store.last_use_ended_at(binding) is None


def test_project_temporary_producer_keeps_run_identity_and_private_disk(
    tmp_path: Path, enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    from pathlib import PurePosixPath
    from the_hive.fleet_worker_project_permissions import (
        WorkerProjectPermission, _receipt_bytes, persist_worker_permission_plan,
    )
    from the_hive.native_worker_project_owner import _lease_worker_executor_producer, _worker_artifact_run_id
    from the_hive.runtime_process import _producer_directory

    owner, binding = enrolled_worktree
    store = owner.store
    lease = store.begin_use(
        binding,
        principal_id="principal.project",
        session_id="session.project",
        assignment_id="assignment.project",
        now=10,
    )

    run_id = _worker_artifact_run_id(lease)
    producer = _create_registered_temporary_producer(owner, lease, run_id=run_id, now=11)

    disk = tmp_path / "primary" / ".hive" / "tmp" / run_id / "disk"
    assert producer.parent == disk
    assert producer.is_dir()
    assert disk.stat().st_mode & 0o777 == 0o700
    assert producer.stat().st_mode & 0o777 == 0o700
    registry = owner.runtime.repositories
    project = registry.get("repo-one")
    assert project.common_git_identity is not None
    mcs_pair = "c1,c9"
    plan = (
        WorkerProjectPermission(
            PurePosixPath("."), (binding.device, binding.inode), 0o700, b"source", None,
            b"project", None, 0o700,
        ),
    )
    with (
        store.hold_owner_inputs(),
        registry.storage_access(
            project.repo_id, common_git_identity=project.common_git_identity.key,
            expected_generation=registry.storage_generation,
        ) as access,
    ):
        artifacts = _producer_directory(access, "artifacts", run_id)
        receipt = persist_worker_permission_plan(artifacts, lease, mcs_pair, plan)
        with _lease_worker_executor_producer(
            owner.runtime, store, lease, prepared=lease, permissions=receipt, mcs_pair=mcs_pair,
        ) as (descriptor, raw):
            assert os.path.samestat(os.fstat(descriptor), producer.stat())
            assert raw == _receipt_bytes(lease, mcs_pair, plan)

        def reserve_again():
            return store.create_temporary_producer(
                lease, registry, access=access, project_id=project.repo_id, run_id=run_id, now=11,
                reuse_existing=True,
            )

        assert reserve_again() == producer
        assert list(disk.iterdir()) == [producer]

        def borrow():
            return store.lease_temporary_producer_fd(
                lease, registry, access=access, project_id=project.repo_id, run_id=run_id, producer_path=producer,
            )

        with borrow() as descriptor:
            assert os.path.samestat(os.fstat(descriptor), producer.stat())
        with pytest.raises(OSError):
            os.fstat(descriptor)

        displaced = producer.with_name("displaced-producer")
        producer.rename(displaced)
        producer.mkdir(mode=0o700)
        try:
            with pytest.raises(WorktreeLifecycleError, match="temporary_producer_identity_invalid"):
                reserve_again()
            with pytest.raises(WorktreeLifecycleError, match="temporary_producer_identity_invalid"), borrow():
                pytest.fail("the replacement producer was borrowed")
        finally:
            producer.rmdir()
            displaced.rename(producer)

    store.abort_temporary_producer_before_spawn(lease, producer, now=12)
    assert not producer.exists()
    assert store.active_use_for_assignment(lease.assignment_id) is None


def test_pre_spawn_abort_keeps_changed_or_runtime_bound_temp_protected(
    tmp_path: Path, enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    store = owner.store
    lease = store.begin_use(
        binding,
        principal_id="principal.uncertain",
        session_id="session.uncertain",
        assignment_id="assignment.uncertain",
        now=10,
    )
    producer_path = _create_registered_temporary_producer(owner, lease, run_id="run-uncertain", now=10)
    wrong_path = producer_path.with_name("different-temp-root")
    with pytest.raises(
        WorktreeLifecycleError, match="temporary_producer_identity_invalid"
    ):
        store.abort_temporary_producer_before_spawn(lease, wrong_path, now=11)
    assert producer_path.is_dir()

    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    group = f"/the-hive.slice/{unit}"
    cgroup_root = tmp_path / "cgroups"
    cgroup = cgroup_root / "the-hive.slice" / unit
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("777\n", encoding="ascii")
    invocation = secrets.token_hex(16)
    scope = PreparedAgentScope(
        unit_name=unit,
        socket_name=f"g5-{secrets.token_hex(8)}",
        session_name="uncertain",
        control_group=group,
        gate_pid=os.getpid(),
        challenge=secrets.token_hex(32),
    )

    def fake_systemctl(_args, *, environment, deadline):
        del environment, deadline
        return f"ControlGroup={group}\nInvocationID={invocation}\nLoadState=loaded\n".encode()

    with (
        patch.object(runtime_process, "_CGROUP_ROOT", cgroup_root),
        patch.object(runtime_process, "_systemctl", fake_systemctl),
    ):
        evidence = G5ScopeBindingEvidence.capture(lease, scope, now=11)
        bound_lease = store.bind_g5_runtime(lease, evidence, now=11)
        with pytest.raises(
            WorktreeLifecycleError, match="pre_spawn_abort_runtime_bound"
        ):
            store.abort_temporary_producer_before_spawn(
                bound_lease, producer_path, now=12
            )

    assert producer_path.is_dir()
    assert store.active_use_for_assignment(lease.assignment_id) is not None
    assert store.temporary_producers(binding) == ()


def test_binding_for_subdirectory_resolves_registered_worktree_root(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    nested = Path(binding.canonical_source_path) / "nested"
    nested.mkdir()

    assert owner.store.binding_for_source(nested) == binding


def test_binding_does_not_map_nested_git_repository_to_parent_worktree(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    nested = Path(binding.canonical_source_path) / "nested"
    nested.mkdir()
    subprocess.run(("git", "init", "--quiet"), cwd=nested, check=True)

    assert owner.store.binding_for_source(nested) is None

    assert owner.store.snapshot().maintenance_claims == ()


def test_old_worktree_stays_unclaimable_after_one_observed_use(
    worker_project_owner: OwnerFixture,
) -> None:
    owner = worker_project_owner
    binding = owner.binding
    assert binding is not None

    _complete_use(owner.store, binding, owner=owner)

    with pytest.raises(WorktreeLifecycleError, match="worktree_origin_unattested"):
        owner.store.claim_maintenance(binding, now=10)


def test_lifecycle_exposes_only_recorded_runtime_end_time(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner, binding = enrolled_worktree

    assert owner.store.last_use_ended_at(binding) is None
    _complete_use(owner.store, binding, now=10, owner=owner)
    assert owner.store.last_use_ended_at(binding) == 12
    reads = []
    read_locked = WorktreeLifecycleStore._read_locked

    def observe_read(store):
        reads.append(store)
        return read_locked(store)

    monkeypatch.setattr(WorktreeLifecycleStore, "_read_locked", observe_read)
    store = owner.store
    assert store.use_status(binding) == WorktreeUseStatus(12, False, False)
    assert reads == [store]
    reads.clear()
    assert store.source_use_status(binding.canonical_source_path) == (
        binding, WorktreeUseStatus(12, False, False),
    )
    assert reads == [store]


def test_runtime_leader_exit_does_not_release_use_with_child_in_new_session(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    store = owner.store
    lease = store.begin_use(
        binding,
        principal_id="principal.test",
        session_id="session.test",
        assignment_id="assignment.test",
        now=1,
    )
    leader = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import subprocess,sys; sys.stdin.readline(); "
            "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(600)'], "
            "start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            "print(p.pid, flush=True); sys.stdin.readline()",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )
    child_pid = -1
    try:
        assert leader.stdin is not None
        assert leader.stdout is not None
        leader.stdin.write("\n")
        leader.stdin.flush()
        child_pid = int(leader.stdout.readline())
        evidence = RuntimeBindingEvidence.capture(lease, leader, now=2)
        lease = store.bind_runtime(lease, evidence, now=2)
        leader.stdin.close()
        assert leader.wait(timeout=10) == 0

        with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
            RuntimeEndEvidence.observe(lease, now=3)
        with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
            store.end_use(
                lease,
                RuntimeEndEvidence.observe(lease, now=4),
                now=5,
            )
        assert store.snapshot().active_uses == (lease,)
    finally:
        if leader.poll() is None:
            leader.terminate()
            leader.wait()
        if child_pid > 0:
            try:
                os.kill(child_pid, 15)
            except ProcessLookupError:
                pass


def test_parent_exit_does_not_release_use_while_bound_runtime_is_active(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    ((outcome, pending_lease),) = _run_lifecycle_processes(owner, binding, ("begin",))
    assert outcome == "began"
    assert isinstance(pending_lease, UseLease)

    runtime = _runtime_process()
    try:
        store = owner.store
        bind_evidence = RuntimeBindingEvidence.capture(pending_lease, runtime, now=7)
        lease = store.bind_runtime(pending_lease, bind_evidence, now=8)
        owner.close()
        reopened = owner.open()
        assert reopened.snapshot().active_uses == (lease,)
        with pytest.raises(WorktreeLifecycleError, match="worktree_in_use"):
            reopened.claim_maintenance(binding, now=9)
        with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
            RuntimeEndEvidence.observe(lease, now=10)

        assert runtime.stdin is not None
        runtime.stdin.close()
        runtime.wait()
        with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
            RuntimeEndEvidence.observe(lease, now=11)
        with pytest.raises(WorktreeLifecycleError, match="worktree_in_use"):
            reopened.claim_maintenance(binding, now=12)
    finally:
        if runtime.poll() is None:
            runtime.terminate()
            runtime.wait()


def test_unverified_or_incomplete_end_evidence_keeps_worktree_protected(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    store = owner.store
    lease = store.begin_use(
        binding,
        principal_id="principal.test",
        session_id="session.test",
        assignment_id="assignment.test",
        now=1,
    )

    for evidence in (True, {"ended": True}, {"process_exited": True}):
        with pytest.raises(WorktreeLifecycleError, match="end_evidence_invalid"):
            store.end_use(lease, evidence, now=2)  # type: ignore[arg-type]

    with pytest.raises(WorktreeLifecycleError, match="runtime_binding_pending"):
        RuntimeEndEvidence.observe(lease, now=2)

    assert store.snapshot().active_uses == (lease,)
    with pytest.raises(WorktreeLifecycleError, match="worktree_in_use"):
        store.claim_maintenance(binding, now=3)


def test_one_runtime_process_cannot_be_bound_to_multiple_use_leases(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    store = owner.store
    first = store.begin_use(
        binding,
        principal_id="principal.first",
        session_id="session.first",
        assignment_id="assignment.first",
        now=1,
    )
    second = store.begin_use(
        binding,
        principal_id="principal.second",
        session_id="session.second",
        assignment_id="assignment.second",
        now=2,
    )
    runtime = _runtime_process()
    try:
        first = store.bind_runtime(
            first,
            RuntimeBindingEvidence.capture(first, runtime, now=3),
            now=3,
        )
        second_evidence = RuntimeBindingEvidence.capture(second, runtime, now=4)
        with pytest.raises(
            WorktreeLifecycleError, match="runtime_reference_already_bound"
        ):
            store.bind_runtime(second, second_evidence, now=4)

        active_uses = store.snapshot().active_uses
        by_lease = {item.lease_id: item for item in active_uses}
        assert set(by_lease) == {first.lease_id, second.lease_id}
        assert by_lease[first.lease_id].runtime_process is not None
        assert by_lease[second.lease_id].runtime_process is None
    finally:
        if runtime.poll() is None:
            runtime.terminate()
            runtime.wait()


def test_maintenance_claim_blocks_new_use_and_resume_after_store_reopen(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    claim = owner.store.claim_maintenance(binding, now=5)
    owner.close()
    reopened = owner.open()

    assert reopened.assert_claim(claim) is None
    for session_id in ("new-session", "session.test"):
        with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_active"):
            reopened.begin_use(
                binding,
                principal_id="principal.test",
                session_id=session_id,
                assignment_id="assignment.test",
                now=6,
            )


def test_active_use_excludes_maintenance_claim(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    store = owner.store
    store.begin_use(
        binding,
        principal_id="principal.start",
        session_id="session.start",
        assignment_id="assignment.start",
        now=1,
    )
    assert store.use_status(binding) == WorktreeUseStatus(None, True, False)
    with pytest.raises(WorktreeLifecycleError, match="worktree_in_use"):
        store.claim_maintenance(binding, now=2)


def test_active_maintenance_claim_excludes_use(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    store = owner.store
    store.claim_maintenance(binding, now=5)
    assert store.use_status(binding) == WorktreeUseStatus(None, False, True)
    with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_active"):
        store.begin_use(
            binding,
            principal_id="principal.start",
            session_id="session.start",
            assignment_id="assignment.start",
            now=6,
        )


def test_claim_rejects_wrong_revision_fence_and_replay(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    from dataclasses import replace

    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    store = owner.store
    claim = store.claim_maintenance(binding, now=5)

    with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_mismatch"):
        store.assert_claim(replace(claim, revision=claim.revision + 1))
    with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_mismatch"):
        store.assert_claim(replace(claim, fence=claim.fence + 1))

    with pytest.raises(
        WorktreeLifecycleError, match="maintenance_operation_incomplete"
    ):
        store.finish_maintenance(claim, outcome="retained")
    store.assert_claim(claim)
    with pytest.raises(
        WorktreeLifecycleError, match="maintenance_operation_incomplete"
    ):
        store.finish_maintenance(claim, outcome="replayed")


def test_maintenance_phase_is_persisted_and_claim_recovers_under_new_fence(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    ((outcome, stale_claim),) = _run_lifecycle_processes(owner, binding, ("claim",))
    assert outcome == "claimed"
    owner.close()
    store = owner.open()

    with store._owner_entry(read_only=True):
        document = store._read_locked()
    tree = next(iter(document["worktrees"].values()))
    assert tree["maintenance_operation"]["phase"] == "claimed"

    recovered = store.recover_maintenance_claim(binding, now=6)

    assert recovered.claim_id == stale_claim.claim_id
    assert recovered.owner_process != stale_claim.owner_process
    assert recovered.fence == stale_claim.fence + 1
    with pytest.raises(
        WorktreeLifecycleError, match="maintenance_operation_incomplete"
    ):
        store.finish_maintenance(recovered, outcome="incorrectly-finished")
    with pytest.raises(WorktreeLifecycleError, match="maintenance_recovery_hold"):
        store.assert_claim(recovered)
    with store._owner_entry(read_only=True):
        document = store._read_locked()
    tree = next(iter(document["worktrees"].values()))
    assert tree["maintenance_claim"] is not None
    assert tree["maintenance_operation"]["phase"] == "recovery_hold"


def test_competing_processes_cannot_both_own_maintenance_claim(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    results = _run_lifecycle_processes(owner, binding, ("claim", "claim"))
    assert sorted(result[0] for result in results) == ["blocked", "claimed"]
    claim = next(result[1] for result in results if result[0] == "claimed")
    owner.close()
    reopened = owner.open()
    assert reopened.snapshot().maintenance_claims == (claim,)
    with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_active"):
        reopened.claim_maintenance(binding, now=2)


def test_start_and_maintenance_claim_race_has_one_atomic_winner(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    results = _run_lifecycle_processes(owner, binding, ("begin", "claim"))
    outcomes = {result[0]: result[1] for result in results}
    assert set(outcomes) in ({"blocked", "claimed"}, {"began", "blocked"})
    if "claimed" in outcomes:
        assert outcomes["blocked"] == "maintenance_claim_active"
    else:
        assert outcomes["blocked"] == "worktree_in_use"
    owner.close()
    final = owner.open().snapshot()
    assert len(final.active_uses) + len(final.maintenance_claims) == 1


def test_competing_alias_binding_cannot_create_second_physical_worktree_use(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    from dataclasses import replace

    owner, binding = enrolled_worktree
    alias = replace(binding, repository_id="repo.alias")
    store = owner.store
    original_lease = store.begin_use(
        binding,
        principal_id="principal.original",
        session_id="session.original",
        assignment_id="assignment.original",
        now=1,
    )
    (result,) = _run_lifecycle_processes(owner, alias, ("begin",))

    assert result == ("blocked", "worktree_binding_alias")
    owner.close()
    assert owner.open().snapshot().active_uses == (original_lease,)


def test_binding_rejects_unrelated_git_common_directory(tmp_path: Path) -> None:
    from dataclasses import replace

    binding = _binding(tmp_path)
    unrelated_common = tmp_path / "unrelated-git-common"
    unrelated_common.mkdir()
    alias = replace(binding, git_common_directory=unrelated_common)
    store = WorktreeLifecycleStore(HiveStateStore(tmp_path / "state"))

    with pytest.raises(WorktreeLifecycleError, match="worktree_git_common_mismatch"):
        store.begin_use(
            alias,
            principal_id="principal.test",
            session_id="session.test",
            assignment_id="assignment.test",
            now=1,
        )


def test_native_reference_blocks_maintenance_for_any_project_source(
    tmp_path: Path,
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, first = enrolled_worktree
    second = _binding(tmp_path / "second")
    _complete_use(owner.store, first, owner=owner)
    store = owner.store
    with pytest.raises(WorktreeLifecycleError, match="worktree_binding_unknown"):
        store.claim_maintenance(second, now=5)
    store.reserve_native_reference(reference_id="native.spawn.1", now=6)

    with pytest.raises(WorktreeLifecycleError, match="native_reference_active"):
        store.claim_maintenance(first, now=7)
    with pytest.raises(WorktreeLifecycleError, match="native_reference_active"):
        store.claim_maintenance(second, now=7)


def test_maintenance_claim_blocks_new_native_reference(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    store = owner.store
    claim = store.claim_maintenance(binding, now=2)

    with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_active"):
        store.reserve_native_reference(reference_id="native.spawn.2", now=3)
    store.assert_claim(claim)


def test_unbound_native_reference_stays_protected_without_ttl_or_retire_api(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    store = owner.store
    store.reserve_native_reference(reference_id="native.opaque", now=1)

    with pytest.raises(WorktreeLifecycleError, match="native_reference_active"):
        store.claim_maintenance(binding, now=10**12)


def test_repeated_native_admissions_share_one_bounded_pending_reference(
    worker_project_owner: OwnerFixture,
) -> None:
    store = worker_project_owner.store
    for index in range(3):
        store.reserve_native_reference(reference_id=f"native.resume.{index}", now=index)

    with store._owner_entry(read_only=True):
        document = store._read_locked()
    assert document["native_references"] == [
        {"reference_id": "native-opaque-pending", "created_at": 0}
    ]


def _check_native_reference_at_registry_write(state_root: Path, native_file: Path):
    replace_private_text = server_module.replace_private_text

    def checked_replace(path, *args, **kwargs):
        if path == native_file:
            lifecycle_path = state_root / "worktree-lifecycle-v1.json"
            committed = json.loads(lifecycle_path.read_bytes())
            assert committed["native_references"] == [
                {"reference_id": "native-opaque-pending", "created_at": 2_000}
            ]
        return replace_private_text(path, *args, **kwargs)

    return patch.object(server_module, "replace_private_text", side_effect=checked_replace)


def test_native_writer_persists_reference_before_pruning_expired_reservation(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    state_root = owner.root / "state"
    _complete_use(owner.store, binding, owner=owner)
    lifecycle = owner.store
    native_file = state_root / "native-agents.json"
    with (
        patch.object(server_module, "STATE_ROOT", state_root),
        patch.object(server_module, "LOCK_DIR", state_root / "locks"),
        patch.object(server_module, "NATIVE_AGENT_REGISTRY_FILE", native_file),
        patch.object(
            server_module,
            "NATIVE_AGENT_REGISTRY_LOCK_FILE",
            state_root / "locks" / "native-agents.lock",
        ),
        patch.object(
            server_module, "_worktree_lifecycle_store", return_value=lifecycle
        ),
        patch.object(
            lifecycle, "hold_owner_inputs", wraps=lifecycle.hold_owner_inputs
        ) as hold_inputs,
        _check_native_reference_at_registry_write(state_root, native_file) as replace_registry,
        patch(
            "the_hive.native_registry.retained_pin_session_ids",
            return_value=frozenset(),
        ),
    ):
        server_module._write_native_agent_registry(
            {
                "schema_version": 2,
                "agents": [],
                "sessions": [],
                "reservations": [
                    {
                        "reservation_id": "expired-native",
                        "kind": "native_spawn",
                        "created_at": 1,
                        "parent_session_id": "parent-session",
                    }
                ],
            },
            now=2_000,
        )
        hold_inputs.assert_called_once_with()
        replace_registry.assert_called_once()
        assert json.loads(native_file.read_text(encoding="utf-8"))["reservations"] == []
        with pytest.raises(WorktreeLifecycleError, match="native_reference_active"):
            lifecycle.claim_maintenance(binding, now=2_001)


@pytest.mark.usefixtures("private_pin_host")
def test_native_writer_persists_reference_before_pruning_unpinned_history(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
) -> None:
    owner, binding = enrolled_worktree
    state_root = owner.root / "state"
    _complete_use(owner.store, binding, owner=owner)
    lifecycle = owner.store
    native_file = state_root / "native-agents.json"
    pins = HookSessionPinStoreV1.create_at(owner.root / "hook-pins")
    agents = [
        {
            "session_id": f"parent-{index}",
            "agent_id": f"child-{index}",
            "agent_type": "worker",
            "activity_state": "completed",
            "updated_at": float(index),
        }
        for index in range(1025)
    ]
    with (
        patch.object(server_module, "STATE_ROOT", state_root),
        patch.object(server_module, "LOCK_DIR", state_root / "locks"),
        patch.object(server_module, "NATIVE_AGENT_REGISTRY_FILE", native_file),
        patch.object(
            server_module,
            "NATIVE_AGENT_REGISTRY_LOCK_FILE",
            state_root / "locks" / "native-agents.lock",
        ),
        patch.object(
            server_module, "_worktree_lifecycle_store", return_value=lifecycle
        ),
        _check_native_reference_at_registry_write(state_root, native_file) as replace_registry,
        patch(
            "the_hive.native_registry.hold_retained_pin_bindings", pins.hold_bindings
        ),
    ):
        server_module._write_native_agent_registry(
            {"schema_version": 2, "agents": agents, "sessions": [], "reservations": []},
            now=2_000,
        )
        replace_registry.assert_called_once()
        recorded = json.loads(native_file.read_text(encoding="utf-8"))["agents"]
        assert [row["agent_id"] for row in recorded] == [
            row["agent_id"] for row in agents[1:]
        ]
        with pytest.raises(WorktreeLifecycleError, match="native_reference_active"):
            lifecycle.claim_maintenance(binding, now=2_001)


@pytest.mark.usefixtures("private_pin_host")
@pytest.mark.parametrize(
    ("native_first", "expected"),
    [
        (True, (("native", None), ("claim_denied", "native_reference_active"))),
        (
            False,
            (
                ("claim", "claimed"),
                ("native", {
                    "allowed": False,
                    "error_code": "spawn_capacity_unavailable",
                    "reason_codes": ["maintenance_claim_active"],
                }),
            ),
        ),
    ],
)
def test_native_claim_fence_race_uses_real_hive_state_and_registry_locks(
    enrolled_worktree: tuple[OwnerFixture, WorktreeBinding],
    native_first: bool,
    expected: tuple,
) -> None:
    owner, binding = enrolled_worktree
    _complete_use(owner.store, binding, owner=owner)
    state_root = owner.root / "state"
    HookSessionPinStoreV1.create_at(owner.root / "hook-pins")
    native_file = state_root / "native-agents.json"
    native_file.write_text(
        json.dumps({"schema_version": 2, "agents": [], "sessions": [], "reservations": []}),
        encoding="utf-8",
    )
    native_file.chmod(0o600)
    context = multiprocessing.get_context("spawn")
    output = context.Queue()
    contention = context.Event()
    native_held, release_native = context.Event(), context.Event()
    claim_held, release_claim = context.Event(), context.Event()
    common = (owner.root, owner.checkpoint_record, binding)
    producer = context.Process(
        target=_run_native_operation,
        args=(*common, "native", None if native_first else contention, native_held, release_native, output),
    )
    claimant = context.Process(
        target=_run_native_operation,
        args=(*common, "claim", contention if native_first else None, claim_held, release_claim, output),
    )
    native_side = (producer, native_held, release_native)
    claim_side = (claimant, claim_held, release_claim)
    first, second = (native_side, claim_side) if native_first else (claim_side, native_side)
    first_process, first_held, release_first = first
    second_process, second_held, release_second = second
    try:
        first_process.start()
        assert first_held.wait(timeout=45)
        assert output.get(timeout=15) == expected[0]
        second_process.start()
        assert contention.wait(timeout=30)
        release_first.set()
        assert second_held.wait(timeout=45)
        assert output.get(timeout=15) == expected[1]
        release_second.set()
        for process in (producer, claimant):
            process.join(timeout=15)
            assert process.exitcode == 0
    finally:
        release_native.set()
        release_claim.set()
        for process in (producer, claimant):
            if process.is_alive():
                process.terminate()
                process.join()
        output.close()
        output.join_thread()
