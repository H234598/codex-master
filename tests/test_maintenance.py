from __future__ import annotations

import subprocess
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stdout
import ctypes
from dataclasses import replace
from datetime import datetime, timezone
import os
import multiprocessing
import fcntl
import io
import sys
import stat
import base64
import errno
import hashlib
import json
import secrets
import mmap
from pathlib import Path, PurePosixPath
import shutil
import sysconfig
import tempfile
import tarfile
import time
from types import SimpleNamespace
from typing import Callable
from unittest.mock import patch

import pytest

from lifecycle_owner_fixture import OwnerFixture, create_owner_fixture
from the_hive.maintenance import (
    ArchiveReceipt,
    MaintenanceCandidate,
    MaintenanceError,
    ProjectPolicy,
    apply_candidate,
    _archive_candidate,
    _tree_manifest,
    _verify_root_metadata,
    _xattrs,
    restore_archive,
    scan_candidates,
)
from the_hive.headless_write_scope import HeadlessWriteScopeStore
from the_hive.hive.repositories import CommonGitIdentity, RepositoryBinding, RepositoryRegistry
from the_hive.hive.state import HiveStateStore
from the_hive.hook_session_pin_store import HookSessionPinStoreV1
from the_hive import runtime_process
from the_hive import server as server_module
from the_hive import maintenance as maintenance_module
from the_hive import worktree_lifecycle as lifecycle_module
from the_hive.resource_cgroup import PreparedAgentScope
from the_hive.worktree_lifecycle import (
    G5ScopeBindingEvidence,
    RuntimeEndEvidence,
    UseLease,
    WorktreeBinding,
    WorktreeLifecycleStore,
    WorktreeUseStatus,
    WorktreeSourceOriginSnapshot,
)
from the_hive.worktree_lifecycle import WorktreeLifecycleError


def _git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(path), *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    ).stdout.strip()


def _restore_worker(
    receipt: ArchiveReceipt, destination: Path, results: object
) -> None:
    try:
        results.put(restore_archive(receipt, destination).as_posix())
    except Exception as exc:
        results.put(f"ERROR:{type(exc).__name__}:{exc}")


def _archive_writer_crashes_with_locked_child(
    owner: OwnerFixture,
    binding: WorktreeBinding,
    archive_root: str,
    release_marker: str,
    channel: object,
) -> None:
    with owner.bindings():
        lifecycle = owner.open()
        claim = lifecycle.claim_maintenance(binding, now=100)
        lifecycle.advance_maintenance_phase(claim, phase="archiving")
        lock_fd = os.open(archive_root, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        lifecycle._bind_maintenance_archive_lock(claim, Path(archive_root), lock_fd)
        child_code = (
            "import os,sys,time; marker=sys.argv[1]; deadline=time.monotonic()+35; "
            "exec('while not os.path.exists(marker) and time.monotonic() < deadline:\\n time.sleep(0.01)')"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", child_code, release_marker],
            pass_fds=maintenance_module._maintenance_pass_fds(lock_fd, ()),
            close_fds=True,
        )
        channel.send((os.getpid(), child.pid, claim.revision, claim.fence))
        os._exit(0)



def _recover_after_archive_lock(
    owner: OwnerFixture,
    binding: WorktreeBinding,
    archive_root: str,
    channel: object,
) -> None:
    with owner.bindings():
        lifecycle = owner.open()
        channel.send("waiting")
        claim = maintenance_module._recover_maintenance_claim_under_archive_lock(
            lifecycle, binding, now=200
        )
        try:
            lifecycle.maintenance_operation_for_claim(claim)
        except Exception as exc:
            operation_error = str(exc)
        else:
            operation_error = "operation unexpectedly available"
        try:
            lifecycle.finish_maintenance(claim, outcome="recovered")
        except Exception as exc:
            finish_error = str(exc)
        else:
            finish_error = "finish unexpectedly succeeded"
        channel.send((claim.revision, claim.fence, operation_error, finish_error))



def _temporary_handoff_writer_crashes_with_locked_child(
    owner: OwnerFixture,
    producer: Path,
    candidate: MaintenanceCandidate,
    policy: ProjectPolicy,
    release_marker: str,
    channel: object,
) -> None:
    with owner.bindings():
        lifecycle = owner.open()
        claim = lifecycle.claim_maintenance(candidate.binding, now=int(time.time()))
        lifecycle.advance_maintenance_phase(claim, phase="archiving")
        receipt = maintenance_module.archive_temporary_candidate(
            candidate, policy=policy, lifecycle=lifecycle, claim=claim
        )
        lifecycle.record_maintenance_archive(claim, receipt)
        lifecycle.advance_maintenance_phase(claim, phase="quarantine_started")
        quarantine_root = producer.parent / ".hive-quarantine"
        quarantine_root.mkdir(mode=0o700)
        quarantine_claim = quarantine_root / claim.claim_id
        quarantine_claim.mkdir(mode=0o700)
        producer.rename(quarantine_claim / "temporary")
        lifecycle.advance_maintenance_phase(claim, phase="quarantined")
        lifecycle.hold_maintenance_claim(claim)

        lock_fd = os.open(policy.archive_root, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        child_code = (
            "import os,sys,time; marker=sys.argv[1]; "
            "exec('while not os.path.exists(marker):\\n time.sleep(0.01)')"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", child_code, release_marker],
            pass_fds=maintenance_module._maintenance_pass_fds(lock_fd, ()),
            close_fds=True,
        )
        channel.send(
            (os.getpid(), child.pid, claim.claim_id, claim.revision, claim.fence)
        )
        os.close(lock_fd)
        os._exit(0)


def _run_temporary_recovery_cli_process(
    owner: OwnerFixture,
    producer: str,
    archive_root: Path,
    channel: object,
) -> None:
    original_flock = fcntl.flock
    archive_identity = archive_root.stat()
    announced = False

    def announce_lock_attempt(descriptor: int | io.IOBase, operation: int) -> None:
        nonlocal announced
        fd = descriptor if isinstance(descriptor, int) else descriptor.fileno()
        if (
            operation == fcntl.LOCK_EX
            and not announced
            and os.path.samestat(os.fstat(fd), archive_identity)
        ):
            announced = True
            channel.send("flock_attempting")
        original_flock(descriptor, operation)

    captured = io.StringIO()
    previous_stdout = sys.stdout
    sys.stdout = captured
    try:
        with owner.bindings():
            lifecycle = owner.open()
            gate = server_module.ResourceGateRuntime(
                state=owner.runtime.state,
                expected_boot_id=server_module.read_current_resource_boot_id(),
                now_utc=lambda: datetime.now(timezone.utc),
                monotonic_ns=time.monotonic_ns,
                cgroup_profile=None,
                cgroup_adapter=None,
                hive_runtime=owner.runtime,
            )
            with (
                server_module._resource_gate_runtime_scope(gate),
                patch.object(
                    server_module,
                    "_worktree_lifecycle_store",
                    lambda **_kwargs: lifecycle,
                ),
                patch.object(maintenance_module.fcntl, "flock", announce_lock_attempt),
            ):
                exit_code = server_module.main_cli(
                    [
                        "worktree-maintenance",
                        "recover",
                        "--repository-id",
                        "repo-one",
                        "--source",
                        producer,
                    ]
                )
    except Exception as exc:
        channel.send(("error", type(exc).__name__, str(exc)))
    else:
        channel.send(("cli", exit_code, captured.getvalue()))
    finally:
        sys.stdout = previous_stdout
        owner.close()


def _file_snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file() and not path.is_symlink()
    }


def _finish_fixture_use(
    lifecycle: WorktreeLifecycleStore, binding: WorktreeBinding, *, now: int
) -> None:
    lease = lifecycle.begin_use(
        binding,
        principal_id="principal.fixture",
        session_id="session.fixture",
        assignment_id="assignment.fixture",
        now=now,
    )
    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    group = f"/the-hive.slice/{unit}"
    cgroup_root = binding.canonical_source_path.parent / "fixture-cgroups"
    cgroup = cgroup_root / "the-hive.slice" / unit
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("777\n", encoding="ascii")
    invocation = secrets.token_hex(16)

    def fake_systemctl(_args, *, environment, deadline):
        del environment, deadline
        return f"ControlGroup={group}\nInvocationID={invocation}\nLoadState=loaded\n".encode()

    scope = PreparedAgentScope(
        unit_name=unit,
        socket_name=f"g5-{secrets.token_hex(8)}",
        session_name=f"worktree-{secrets.token_hex(5)}",
        control_group=group,
        gate_pid=os.getpid(),
        challenge=secrets.token_hex(32),
    )
    with (
        patch.object(runtime_process, "_CGROUP_ROOT", cgroup_root),
        patch.object(runtime_process, "_systemctl", fake_systemctl),
    ):
        evidence = G5ScopeBindingEvidence.capture(lease, scope, now=now + 1)
        lease = lifecycle.bind_g5_runtime(lease, evidence, now=now + 1)
        (cgroup / "cgroup.events").write_text(
            "populated 0\nfrozen 0\n", encoding="ascii"
        )
        (cgroup / "cgroup.procs").write_text("", encoding="ascii")
        end_evidence = RuntimeEndEvidence.observe(lease, now=now + 2)
        lifecycle.end_use(lease, end_evidence, now=now + 3)


def _create_ended_temp_producer(
    lifecycle: WorktreeLifecycleStore,
    binding: WorktreeBinding,
    temp_root: Path | None = None,
    *,
    now: int,
    create_producer: Callable[[UseLease, int], Path] | None = None,
) -> Path:
    started_at = now - 8 * 86400
    lease = lifecycle.begin_use(
        binding,
        principal_id="principal.temp-owner-fixture",
        session_id="session.temp-owner-fixture",
        assignment_id=f"assignment.temp-owner-{secrets.token_hex(5)}",
        now=started_at,
    )
    if create_producer is None:
        with patch.object(tempfile, "gettempdir", lambda: str(temp_root)):
            producer = lifecycle.create_temporary_producer(lease, now=started_at)
    else:
        producer = create_producer(lease, started_at)
    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    group = f"/the-hive.slice/{unit}"
    cgroup_root = (
        binding.canonical_source_path.parent / f"cgroups-{secrets.token_hex(5)}"
    )
    cgroup = cgroup_root / "the-hive.slice" / unit
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("777\n", encoding="ascii")
    invocation = secrets.token_hex(16)

    def fake_systemctl(_args, *, environment, deadline):
        del environment, deadline
        return f"ControlGroup={group}\nInvocationID={invocation}\nLoadState=loaded\n".encode()

    scope = PreparedAgentScope(
        unit_name=unit,
        socket_name=f"g5-{secrets.token_hex(8)}",
        session_name=f"worktree-{secrets.token_hex(5)}",
        control_group=group,
        gate_pid=os.getpid(),
        challenge=secrets.token_hex(32),
    )
    with (
        patch.object(runtime_process, "_CGROUP_ROOT", cgroup_root),
        patch.object(runtime_process, "_systemctl", fake_systemctl),
    ):
        evidence = G5ScopeBindingEvidence.capture(lease, scope, now=now - 8 * 86400 + 1)
        lease = lifecycle.bind_g5_runtime(lease, evidence, now=now - 8 * 86400 + 1)
        (cgroup / "cgroup.events").write_text(
            "populated 0\nfrozen 0\n", encoding="ascii"
        )
        (cgroup / "cgroup.procs").write_text("", encoding="ascii")
        end_evidence = RuntimeEndEvidence.observe(lease, now=now - 8 * 86400 + 2)
        lifecycle.end_use(lease, end_evidence, now=now - 8 * 86400 + 3)
    return producer


def _other_filesystem_tempdir(project_root: Path, *, prefix: str):
    project_device = project_root.stat(follow_symlinks=False).st_dev
    for parent in dict.fromkeys((Path(tempfile.gettempdir()), Path("/dev/shm"))):
        try:
            parent_before = parent.stat(follow_symlinks=False)
            if not stat.S_ISDIR(parent_before.st_mode):
                continue
            temporary = tempfile.TemporaryDirectory(prefix=prefix, dir=parent)
        except OSError:
            continue
        root = Path(temporary.name)
        try:
            root_info = root.stat(follow_symlinks=False)
            parent_after = parent.stat(follow_symlinks=False)
        except OSError:
            temporary.cleanup()
            continue
        if (
            stat.S_ISDIR(root_info.st_mode)
            and root_info.st_dev != project_device
            and root_info.st_dev == parent_before.st_dev
            and (parent_before.st_dev, parent_before.st_ino)
            == (parent_after.st_dev, parent_after.st_ino)
            and root_info.st_uid == os.geteuid()
            and root_info.st_gid == os.getegid()
            and stat.S_IMODE(root_info.st_mode) == 0o700
        ):
            return temporary
        temporary.cleanup()
    pytest.skip("runner does not provide a writable, owned second filesystem")


def _small_linked_worktree_fixture(
    project: Path, source_parent: Path, state_root: Path
) -> tuple[Path, WorktreeBinding, WorktreeLifecycleStore, ProjectPolicy]:
    origin = project / "origin"
    origin.mkdir()
    _git(origin, "init", "-q")
    _git(origin, "config", "user.email", "test@example.invalid")
    _git(origin, "config", "user.name", "Fixture")
    (origin / "tracked.txt").write_text("original\n")
    _git(origin, "add", ".")
    _git(origin, "commit", "-qm", "base")
    source = source_parent / "worktree"
    _git(origin, "worktree", "add", "-qb", "fixture", str(source))
    attestation = HeadlessWriteScopeStore(state_root / "origin-evidence").create(
        "fixture", source.resolve(), source.resolve(), base_ref=None
    )
    binding = WorktreeBinding.from_creation_attestation(attestation)
    lifecycle = WorktreeLifecycleStore(HiveStateStore(state_root / "lifecycle"))
    lifecycle._record_created_worktree(binding, attestation)
    _finish_fixture_use(lifecycle, binding, now=int(time.time()) - 31 * 86400)
    policy = ProjectPolicy(source, (source_parent, project), project / ".hive-archive")
    return source, binding, lifecycle, policy


def _canonical_temp_owner_fixture(tmp_path: Path):
    root = tmp_path / "project"
    root.mkdir()
    checkout = Path(server_module.__file__).resolve().parents[2]
    shutil.copy2(checkout / "codex-hive.json", root / "codex-hive.json")
    shutil.copy2(
        checkout / "codex-agent-classes.json", root / "codex-agent-classes.json"
    )
    _git(root, "init", "-qb", "main")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "Fixture")
    _git(root, "remote", "add", "origin", "https://github.com/H234598/codex-master.git")
    (root / "tracked.txt").write_text("base\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    worktree_root = root / ".codex-master-worktrees"
    worktree_root.mkdir()
    worktree = worktree_root / "worker"
    _git(root, "worktree", "add", "-qb", "fixture", str(worktree))
    attestation = HeadlessWriteScopeStore(tmp_path / "origin-evidence").create(
        "fixture", root, worktree, base_ref=None
    )
    lifecycle = WorktreeLifecycleStore(HiveStateStore(tmp_path / "state" / "hive"))
    binding = WorktreeBinding.from_creation_attestation(attestation)
    lifecycle._record_created_worktree(binding, attestation)
    return root, worktree, worktree_root, lifecycle, binding


@pytest.mark.parametrize(
    ("owner_has_project", "owner_available", "reason"),
    (
        (False, True, "maintenance_project_owner_unavailable"),
        (True, True, "maintenance_project_binding_mismatch"),
        (False, False, "maintenance_project_owner_unavailable"),
    ),
)
def test_maintenance_lists_declared_project_without_authorizing_its_storage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    owner_has_project: bool,
    owner_available: bool,
    reason: str,
) -> None:
    declaration = RepositoryBinding(
        repo_id="registered-project",
        remote_identity="https://github.com/example/registered-project.git",
        local_root=tmp_path / "registered" / "repo",
        default_branch="main",
        config_digest="sha256:" + "a" * 64,
        project_container=tmp_path / "registered",
    )
    other_binding = replace(
        declaration, default_branch="other", project_container=None
    )
    bindings = (other_binding,) if owner_has_project else ()
    runtime = SimpleNamespace(
        config=SimpleNamespace(
            revalidate_digest=lambda: None,
        ),
        repositories=RepositoryRegistry(bindings),
        state=None,
    )
    monkeypatch.setattr(
        server_module, "_maintenance_repository_registry",
        lambda: (RepositoryRegistry(()), (declaration,)),
    )
    def open_test_owner(**_args):
        if not owner_available:
            raise server_module.AgentError("maintenance_owner_unavailable")
        return nullcontext(runtime)

    monkeypatch.setattr(server_module, "build_current_hive_runtime", open_test_owner)
    monkeypatch.setattr(server_module, "_maintenance_status_resources", lambda _gate: {})

    plan = server_module._worktree_maintenance_plan_current(runtime)
    status = server_module._worktree_maintenance_status()
    assert plan["candidates"] == []
    assert [row["repository_id"] for row in plan["projects"]] == [declaration.repo_id]
    assert plan["projects"][0]["reason"] == reason
    assert [row["repository_id"] for row in status["projects"]] == [declaration.repo_id]
    assert status["projects"][0]["claims"]["state"] == "unknown"
    assert status["projects"][0]["claims"]["reason"] == reason
    with pytest.raises(server_module.AgentError, match="maintenance_light_observation_unqualified"):
        server_module._maintenance_cadence_inputs(status)


def test_maintenance_project_scope_matches_github_transport_aliases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    declaration = RepositoryBinding(
        repo_id="registered-project",
        remote_identity="https://github.com/example/registered-project.git",
        local_root=tmp_path / "registered" / "repo",
        default_branch="main",
        config_digest="sha256:" + "a" * 64,
        project_container=tmp_path / "registered",
    )
    owner = SimpleNamespace(
        repo_id=declaration.repo_id,
        local_root=declaration.local_root,
        project_container=declaration.project_container,
        default_branch=declaration.default_branch,
        remote_identity="git@github.com:example/registered-project.git",
        common_git_identity=object(),
    )
    runtime = SimpleNamespace(repositories=SimpleNamespace(
        get=lambda _key: owner, validate=lambda _key: SimpleNamespace(allowed=True),
    ))
    monkeypatch.setattr(
        server_module, "_maintenance_repository_registry",
        lambda: (RepositoryRegistry(()), (declaration,)),
    )
    assert server_module._maintenance_project_scope(runtime) == ((declaration, owner, None),)


def test_plan_keeps_missing_and_wrong_branch_checkouts_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = RepositoryBinding(
        repo_id="missing-project",
        remote_identity="https://github.com/example/missing-project.git",
        local_root=tmp_path / "missing" / "repo",
        default_branch="main",
        config_digest="sha256:" + "a" * 64,
        project_container=tmp_path / "missing",
    )
    wrong = replace(
        missing, repo_id="wrong-branch-project",
        remote_identity="https://github.com/example/wrong-branch-project.git",
        local_root=tmp_path / "wrong" / "repo",
        project_container=tmp_path / "wrong",
    )
    wrong.local_root.mkdir(parents=True)
    _git(wrong.local_root, "init", "-qb", "work")
    _git(wrong.local_root, "remote", "add", "origin", wrong.remote_identity)
    declarations = (missing, wrong)
    identity_registry = RepositoryRegistry(
        replace(binding, project_container=None) for binding in declarations
    )
    owned = {
        item.repo_id: replace(
            item, documentation_root=tmp_path / "doc" / item.repo_id,
            common_git_identity=CommonGitIdentity(item.local_root / ".git", 1, 1),
        )
        for item in declarations
    }
    runtime = SimpleNamespace(
        config=SimpleNamespace(revalidate_digest=lambda: None),
        repositories=SimpleNamespace(get=owned.__getitem__, validate=identity_registry.validate),
    )
    monkeypatch.setattr(
        server_module, "_maintenance_repository_registry",
        lambda: (RepositoryRegistry(()), declarations),
    )
    result = server_module._worktree_maintenance_plan_current(runtime)
    assert result["candidates"] == []
    assert [
        (row["repository_id"], row["status"], row["reason"]) for row in result["projects"]
    ] == [
        (missing.repo_id, "protected", "repository_root_unavailable"),
        (wrong.repo_id, "protected", "repository_branch_mismatch"),
    ]


@pytest.fixture
def archive_owner(tmp_path: Path):
    with ExitStack() as stack:
        def open_owner(*, repositories: list[dict] | None = None, protected: bool = False) -> OwnerFixture:
            owner = create_owner_fixture(
                tmp_path / "owner", repositories=repositories, protected=protected, open_initial=False,
            )
            stack.callback(owner.close)
            stack.enter_context(owner.bindings())
            owner.open(first=True, protected=protected)
            return owner

        yield open_owner


def test_installed_maintenance_plan_uses_each_configured_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    archive_owner,
) -> None:
    runtime = tmp_path / "runtime-image"
    runtime.mkdir()
    source = Path(server_module.__file__).resolve().parents[2]
    shutil.copy2(source / "codex-agent-classes.json", runtime / "codex-agent-classes.json")
    config = json.loads((source / "codex-hive.json").read_text())
    shutil.copy2(source / "codex-hive.json", runtime / "codex-hive.json")
    config["repositories"] = []
    config["principals"] = []
    expected = {}
    for repo_id in ("codex-master", "katmed-esp", "wrong-origin"):
        container = tmp_path / repo_id
        checkout = container / "repo"
        checkout.mkdir(parents=True)
        _git(checkout, "init", "-qb", "main")
        _git(checkout, "-c", "user.email=test@example.invalid", "-c", "user.name=Fixture",
             "commit", "--allow-empty", "-qm", "base")
        remote = f"https://github.com/example/{repo_id}.git"
        _git(checkout, "remote", "add", "origin", remote if repo_id != "wrong-origin"
             else "https://github.com/example/unrelated.git")
        config["repositories"].append({
            "repo_id": repo_id, "remote_identity": remote, "default_branch": "main",
            "config_digest": "sha256:" + "a" * 64, "project_container": str(container),
        })
        expected[repo_id] = container
        for collection in ("worktrees", "tmp", "archives", "restores"):
            (container / ".hive" / collection).mkdir(parents=True)
        (container / ".hive" / "tmp" / "unknown-run").mkdir()
    (runtime / "codex-maintenance.json").write_text(json.dumps(config))
    monkeypatch.setattr(server_module, "repo_root", lambda: runtime)
    owner = archive_owner(repositories=config["repositories"])
    lifecycle = owner.store
    foreign = expected["codex-master"] / ".hive/worktrees/foreign"
    katmed = expected["katmed-esp"] / "repo"
    managed = expected["katmed-esp"] / ".hive/worktrees"
    original = managed / foreign.name
    _git(katmed, "worktree", "add", "-qb", "foreign", str(original))
    attestation = HeadlessWriteScopeStore(tmp_path / "foreign-evidence").create(
        "foreign", katmed, original, base_ref=None, managed_worktree_root=managed,
    )
    # Model a misplaced lifecycle record while retaining Git's physical identity.
    _git(katmed, "worktree", "move", str(original), str(foreign))
    attestation = replace(attestation, worktree_path=foreign)
    lifecycle._record_created_worktree(
        WorktreeBinding.from_creation_attestation(attestation), attestation
    )
    before = lifecycle.snapshot()
    monkeypatch.setattr(server_module, "STATE_ROOT", owner.root)
    monkeypatch.chdir(expected["katmed-esp"] / "repo")
    gate = server_module.ResourceGateRuntime(
        state=owner.runtime.state,
        expected_boot_id=server_module.read_current_resource_boot_id(),
        now_utc=lambda: datetime.now(timezone.utc),
        monotonic_ns=time.monotonic_ns,
        cgroup_profile=None,
        cgroup_adapter=None,
        hive_runtime=owner.runtime,
    )

    with server_module._resource_gate_runtime_scope(gate):
        assert server_module.main_cli(["worktree-maintenance", "plan"]) == 0
    plan = json.loads(capsys.readouterr().out)
    projects = {item["repository_id"]: item for item in plan["projects"]}
    assert projects["wrong-origin"]["reason"] == "repository_remote_mismatch"
    for repo_id in ("codex-master", "katmed-esp"):
        project = projects[repo_id]
        container = expected[repo_id]
        assert project["repository_root"] == str(container / "repo")
        assert project["worktree_root"] == str(container / ".hive/worktrees")
        assert project["archive_root"] == str(container / ".hive/archives")
        assert project["restore_root"] == str(container / ".hive/restores")
        assert project["temporary_root"] == str(container / ".hive/tmp")
        assert server_module._maintenance_project(repo_id).local_root == container / "repo"
    assert {(item["repository_id"], item["eligible"]) for item in plan["candidates"]} == {
        ("codex-master", False), ("katmed-esp", False),
    }
    foreign_row = next(item for item in plan["candidates"] if item["source"] == str(foreign))
    assert not foreign_row["eligible"]
    assert "worktree_repository_mismatch" in foreign_row["reasons"]
    with server_module._resource_gate_runtime_scope(gate):
        with pytest.raises(server_module.AgentError, match="maintenance_source_outside_project"):
            server_module._archive_worktree_by_id("katmed-esp", foreign)
    assert lifecycle.snapshot() == before


@pytest.mark.parametrize(
    ("owner_error", "reason"),
    [
        (None, "worktree_origin_unattested"),
        ("lifecycle_global_head_mismatch", "lifecycle_or_source_unavailable"),
    ],
)
def test_maintenance_plan_reads_source_origin_proof_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner_error: str | None, reason: str,
) -> None:
    root = tmp_path / "repo"
    common = root / ".git"
    common.mkdir(parents=True)
    worktrees = tmp_path / ".hive" / "worktrees"
    worktrees.mkdir(parents=True)
    sources = [worktrees / f"unregistered-{index}" for index in range(4)]
    for source in sources:
        source.mkdir()

    common_stat = common.stat()
    project = SimpleNamespace(
        repo_id="registered-project", config_digest="sha256:" + "a" * 64,
        local_root=root, common_git_identity=CommonGitIdentity(
            common, common_stat.st_dev, common_stat.st_ino
        ),
    )
    storage_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    access = SimpleNamespace(
        location=lambda name: SimpleNamespace(dir_fd=storage_fd),
        collection=lambda name: SimpleNamespace(
            canonical_path=worktrees.parent / name, revalidate=lambda: None,
        ),
    )
    runtime = SimpleNamespace(
        config=SimpleNamespace(revalidate_digest=lambda: None),
        repositories=SimpleNamespace(
            validate=lambda repo_id: SimpleNamespace(allowed=True),
            storage_access=lambda *args, **kwargs: nullcontext(access),
            storage_generation="test-generation",
        ),
    )
    monkeypatch.setattr(
        server_module, "_maintenance_project_scope",
        lambda runtime: ((project, project, None),),
    )

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    lifecycle = WorktreeLifecycleStore(HiveStateStore(state_root, read_only=True))
    owner_entries = []
    reads = []

    @contextmanager
    def owner_entry(*, read_only: bool):
        assert read_only
        owner_entries.append(read_only)
        yield

    def read_locked():
        reads.append(True)
        if owner_error is not None:
            raise WorktreeLifecycleError(owner_error)
        return {
            **lifecycle_module._empty_document(),
            "native_references": [{"reference_id": "opaque-old", "created_at": 1}],
        }

    def open_lifecycle(*, read_only: bool):
        assert read_only
        return lifecycle

    monkeypatch.setattr(lifecycle, "_owner_entry", owner_entry)
    monkeypatch.setattr(lifecycle, "_read_locked", read_locked)
    monkeypatch.setattr(server_module, "_worktree_lifecycle_store", open_lifecycle)

    try:
        preview = server_module._worktree_maintenance_plan_current(runtime)
    finally:
        os.close(storage_fd)

    assert owner_entries == reads == [True]
    assert [row["source"] for row in preview["candidates"]] == list(map(str, sources))
    for row in preview["candidates"]:
        assert row["reasons"] == [reason]
        assert row["eligible"] is False
        assert row["source_identity"] is row["source_manifest_sha256"] is None
        assert row["host_gate"] == "not_checked"
    assert list(state_root.iterdir()) == []


def _control_reference_inventory(
    monkeypatch: pytest.MonkeyPatch, *, mapped_path: Path | None = None
) -> None:
    original_listdir = os.listdir
    original_scandir = os.scandir

    def fixture_listdir(path: str | os.PathLike[str] | int) -> list[str]:
        if path == "/proc":
            return [str(os.getpid())]
        return original_listdir(path)

    class Entries:
        def __init__(self, paths: list[str]) -> None:
            self.paths = paths

        def __iter__(self):
            return iter(SimpleNamespace(path=path) for path in self.paths)

        def close(self) -> None:
            return None

    def fixture_scandir(path: str | os.PathLike[str] | int):
        value = os.fspath(path) if not isinstance(path, int) else ""
        if value.endswith("/map_files"):
            paths = [str(mapped_path)] if mapped_path is not None else []
            return Entries(paths)
        return original_scandir(path)

    monkeypatch.setattr(os, "listdir", fixture_listdir)
    monkeypatch.setattr(os, "scandir", fixture_scandir)


@pytest.mark.parametrize("swap_kind", ["rename", "rewrite"])
def test_temp_restore_uses_the_tar_file_that_was_validated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    swap_kind: str,
    registered_archive_producer,
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    receipt = maintenance_module.archive_temporary_candidate(
        candidate, policy=policy, lifecycle=lifecycle
    )
    expected = _file_snapshot(producer)
    tar_path = receipt.archive / "temporary.tar"
    saved_tar = receipt.archive / "temporary.saved"
    evil_tar = tmp_path / "replacement.tar"
    with tarfile.open(evil_tar, "w") as archive:
        data = b"replacement from swapped path"
        member = tarfile.TarInfo("evil.txt")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    original_extract = maintenance_module._run_tar_extract

    def swap_tar_then_extract(
        archive_path, destination_fd, *, lock_fd=None, archive_fd=None
    ):
        if swap_kind == "rename":
            tar_path.rename(saved_tar)
            shutil.copyfile(evil_tar, tar_path)
        else:
            with tar_path.open("r+b") as stream:
                stream.seek(0)
                stream.write(evil_tar.read_bytes())
                stream.truncate()
        kwargs = {} if archive_fd is None else {"archive_fd": archive_fd}
        return original_extract(archive_path, destination_fd, lock_fd=lock_fd, **kwargs)

    monkeypatch.setattr(maintenance_module, "_run_tar_extract", swap_tar_then_extract)
    restored = restore_archive(receipt, tmp_path / "restored")

    assert _file_snapshot(restored) == expected
    assert not (restored / "evil.txt").exists()


def test_temp_archive_rechecks_source_after_independent_restore(
    monkeypatch: pytest.MonkeyPatch, registered_archive_producer
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    original_restore = maintenance_module._restore_archive_unlocked

    def restore_then_change_source(*args, **kwargs):
        result = original_restore(*args, **kwargs)
        (producer / "payload.txt").write_text(
            "changed after verification\n", encoding="utf-8"
        )
        return result

    monkeypatch.setattr(
        maintenance_module, "_restore_archive_unlocked", restore_then_change_source
    )

    with pytest.raises(
        MaintenanceError, match="temporary_source_changed_before_publish"
    ):
        maintenance_module.archive_temporary_candidate(
            candidate, policy=policy, lifecycle=lifecycle
        )


def test_server_archive_owner_composes_from_repository_id_and_source_path() -> None:
    assert callable(server_module._archive_worktree_by_id)
    with pytest.raises(Exception, match="repository_unknown"):
        server_module._archive_worktree_by_id("missing", Path("/tmp/worktree"))


def test_worktree_maintenance_without_subcommand_defaults_to_read_only_plan(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    preview = {"operation": "plan", "preview_digest": "sha256:fixture"}
    monkeypatch.setattr(
        server_module, "_worktree_maintenance_plan", lambda *, preview_only: preview
    )

    exit_code = server_module.main_cli(["worktree-maintenance"])

    assert exit_code == 0
    assert json.loads(capsys.readouterr().out) == preview


def test_maintenance_cli_plan_uses_read_only_owner_without_composing_launch_services(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = SimpleNamespace(state=None)
    calls = []

    def open_owner(**options):
        source = options.pop("lifecycle_source")
        expected = {"repository_roots": None, "read_only": True}
        if options != expected or not source.observation:
            pytest.fail(f"Unexpected maintenance read owner options: {options}")
        calls.append("read-only owner")
        return nullcontext(runtime)

    def plan(owner):
        assert owner is runtime
        gate = server_module._RESOURCE_GATE_RUNTIME.get()
        assert gate.hive_runtime is runtime and gate.cgroup_adapter is None
        return {"operation": "plan", "read_only": True, "caller_coverage": server_module._maintenance_caller_coverage()}

    monkeypatch.setattr(server_module, "HiveRuntime", SimpleNamespace)
    monkeypatch.setattr(server_module, "build_current_hive_runtime", open_owner)
    monkeypatch.setattr(server_module, "_worktree_maintenance_plan_current", plan)
    monkeypatch.setattr(
        server_module, "_compose_resource_gate_runtime",
        lambda: pytest.fail("the CLI preview must not compose launch services"),
    )
    monkeypatch.setattr(server_module, "read_current_resource_boot_id", lambda: "boot")
    assert server_module._worktree_maintenance_cli_preview() == {
        "operation": "plan", "read_only": True, "caller_coverage": server_module._maintenance_caller_coverage(),
    }
    assert calls == ["read-only owner"]


def test_maintenance_read_owner_preserves_registry_when_lifecycle_source_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from the_hive.hive.state import HiveStateError

    registry_owner = object()
    attempts = []

    def open_owner(*, repository_roots, read_only, lifecycle_source=None):
        if repository_roots is not None or not read_only:
            pytest.fail("Maintenance fallback requested an unbound or writable owner")
        attempts.append(lifecycle_source is not None)
        if lifecycle_source is not None:
            if not lifecycle_source.observation:
                pytest.fail("Maintenance tried to load a writable Lifecycle source")
            raise HiveStateError("lifecycle_native_source_unavailable")
        return registry_owner

    monkeypatch.setattr(server_module, "build_current_hive_runtime", open_owner)
    if server_module._build_maintenance_read_owner() is not registry_owner:
        pytest.fail("Maintenance did not return the Registry fallback")
    if attempts != [True, False]:
        pytest.fail(f"Unexpected Lifecycle observation attempts: {attempts}")


def test_maintenance_cli_approves_the_digest_from_the_same_read_only_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    preview = {
        "operation": "plan",
        "read_only": True,
        "contract_digest": "sha256:" + "a" * 64,
        "preview_digest": "sha256:" + "b" * 64,
    }

    def plan(*, preview_only: bool):
        assert preview_only is True
        return preview

    state_root = tmp_path / "state"
    monkeypatch.setattr(server_module, "STATE_ROOT", state_root)
    monkeypatch.setattr(server_module, "_worktree_maintenance_plan", plan)
    assert server_module.main_cli(["worktree-maintenance", "plan"]) == 0
    observed = json.loads(capsys.readouterr().out)
    assert observed == preview
    assert not state_root.exists()

    assert server_module.main_cli([
        "worktree-maintenance", "approve", "--preview-digest", observed["preview_digest"],
    ]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["operation"] == "approve"
    assert result["approval"]["preview_digest"] == observed["preview_digest"]
    assert result["approval"]["contract_digest"] == observed["contract_digest"]


@pytest.mark.parametrize("error", [None, "lifecycle_registration_continuation_scope_changed"])
def test_maintenance_cli_reaches_canonical_protected_registration_owner(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], error: str | None,
) -> None:
    from the_hive.hive.lifecycle_owner import HostLifecycleSource
    from the_hive.hive.state import HiveStateError

    root = server_module.repo_root()
    receipt = {"issuer_revision": 3, "issuer_fencing_token": 2}
    calls = []

    def continue_registration(source):
        calls.append(source)
        assert source.config_path == root / "codex-hive.json"
        assert source.classes_path == root / "codex-agent-classes.json"
        assert source.state_root == server_module.STATE_ROOT / "hive"
        assert source.native_registry_path == server_module.NATIVE_AGENT_REGISTRY_FILE
        if error is not None:
            raise HiveStateError(error)
        return receipt

    monkeypatch.setattr(HostLifecycleSource, "continue_protected_registration", continue_registration)
    command = "continue-protected-registration"
    result = server_module.main_cli(["worktree-maintenance", command])

    assert len(calls) == 1
    if error is None:
        assert result == 0
        assert json.loads(capsys.readouterr().out) == {"operation": command, "receipt": receipt}
    else:
        assert result == 1
        assert json.loads(capsys.readouterr().out) == {"error": error}


def test_maintenance_cli_protects_projects_when_the_owner_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    declarations = tuple(
        RepositoryBinding(
            repo_id=project, remote_identity=f"https://github.com/example/{project}.git",
            local_root=tmp_path / project / "repo", default_branch="main",
            config_digest="sha256:" + "a" * 64, project_container=tmp_path / project,
        )
        for project in ("project-a", "project-b")
    )
    monkeypatch.setattr(
        server_module, "_maintenance_repository_registry",
        lambda: (RepositoryRegistry(()), declarations),
    )
    modes = []

    def unavailable(*, preview_only: bool = False):
        modes.append(preview_only)
        raise server_module.AgentError("maintenance_owner_unavailable")

    monkeypatch.setattr(server_module, "_worktree_maintenance_plan", unavailable)
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path / "state")
    assert server_module.main_cli(["worktree-maintenance", "plan"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["read_only"] is True
    assert result["candidates"] == []
    assert result["preview_digest"] is None and result["contract_digest"] is None
    assert [
        (row["repository_id"], row["status"], row["reason"]) for row in result["projects"]
    ] == [
        (row.repo_id, "protected", "maintenance_project_owner_unavailable")
        for row in declarations
    ]
    assert server_module.main_cli(
        ["worktree-maintenance", "approve", "--preview-digest", "sha256:" + "a" * 64]
    ) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "maintenance_owner_unavailable"
    assert modes == [True, True]
    assert not (tmp_path / "state").exists()


def test_maintenance_service_uses_no_filesystem_namespace_bind_mounts() -> None:
    unit = (
        Path(__file__).parents[1] / "systemd/user/the-hive-worktree-maintenance.service"
    )
    text = unit.read_text(encoding="utf-8")

    assert "ProtectSystem=strict" not in text
    assert "ReadWritePaths=" not in text
    assert "PrivateTmp=yes" not in text
    assert "PrivateDevices=yes" not in text
    assert "ProtectClock=yes" not in text
    assert "ProtectControlGroups=yes" not in text
    assert "ProtectHostname=yes" not in text
    assert "ProtectKernelLogs=yes" not in text
    assert "ProtectKernelModules=yes" not in text
    assert "ProtectKernelTunables=yes" not in text
    assert "NoNewPrivileges=yes" in text
    assert "UMask=0077" in text
    assert "CapabilityBoundingSet=" not in text


def test_worktree_maintenance_contract_ignores_candidate_age_and_membership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = {
        "repository_id": "codex-master",
        "repository_config_digest": "sha256:project-config",
        "repository_root": "/project",
        "repository_device": 1,
        "repository_inode": 2,
        "worktree_root": "/project/worktrees",
        "worktree_root_identity": {"device": 1, "inode": 3},
        "archive_root": "/project/.hive-archive",
        "archive_identity": {"device": 1, "inode": 4},
        "thresholds": {
            "inactive_seconds": 30 * 86400,
            "large_inactive_seconds": 7 * 86400,
            "large_bytes": 10 * 1024**3,
            "temporary_age_seconds": 7 * 86400,
        },
    }
    monkeypatch.setattr(
        server_module, "_maintenance_code_digest", lambda: "sha256:code"
    )
    coverage = {"complete": False, "protocol": "fixture"}

    first = server_module._worktree_maintenance_contract_digest([project], coverage)
    second = server_module._worktree_maintenance_contract_digest([project], coverage)

    assert first == second


def test_worktree_maintenance_contract_changes_with_code_or_target_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = {
        "repository_id": "codex-master",
        "repository_config_digest": "sha256:project-config",
        "repository_root": "/project",
        "repository_device": 1,
        "repository_inode": 2,
        "worktree_root": "/project/worktrees",
        "worktree_root_identity": {"device": 1, "inode": 3},
        "archive_root": "/project/.hive-archive",
        "archive_identity": {"device": 1, "inode": 4},
        "thresholds": {"inactive_seconds": 30 * 86400},
    }
    monkeypatch.setattr(
        server_module, "_maintenance_code_digest", lambda: "sha256:code-a"
    )
    first = server_module._worktree_maintenance_contract_digest(
        [project], {"complete": False}
    )
    monkeypatch.setattr(
        server_module, "_maintenance_code_digest", lambda: "sha256:code-b"
    )
    changed_code = server_module._worktree_maintenance_contract_digest(
        [project], {"complete": False}
    )
    changed_target = dict(project, archive_root="/project/.hive-archive-v2")
    same_code = server_module._worktree_maintenance_contract_digest(
        [changed_target], {"complete": False}
    )
    changed_physical_observation = dict(
        project,
        repository_device=17,
        repository_inode=18,
        mount_namespace_inode=19,
        repository_mount_id=20,
        archive_identity={"device": 21, "inode": 22},
        archive_mount_id=23,
    )
    monkeypatch.setattr(
        server_module, "_maintenance_code_digest", lambda: "sha256:code-a"
    )
    stable_physical_contract = server_module._worktree_maintenance_contract_digest(
        [changed_physical_observation], {"complete": False}
    )

    assert changed_code != first
    assert same_code != first
    assert stable_physical_contract == first


def test_worktree_lifecycle_read_only_fallback_does_not_create_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_root = tmp_path / "missing-state"
    monkeypatch.setattr(server_module, "STATE_ROOT", state_root)

    with pytest.raises(Exception, match="state_not_found"):
        server_module._worktree_lifecycle_store(read_only=True)

    assert not state_root.exists()


def _make_full_maintenance_due(
    monkeypatch: pytest.MonkeyPatch, *, unavailable: tuple[dict[str, object], ...] = (),
) -> None:
    from the_hive.storage_policy import STORAGE_POLICY

    project = {
        "repository_id": "codex-master",
        "registry_generation": "sha256:" + "c" * 64,
        "maintenance_declaration_digest": "sha256:" + "d" * 64,
    }
    for field in ("global_protection", "claims", "filesystem"):
        project[field] = {"state": "known", "value": {}}
    monkeypatch.setattr(
        server_module, "_maintenance_cadence_observation",
        lambda _state: {"operation": "status", "projects": [project, *unavailable]},
    )
    clock = {"boot": "11111111-1111-1111-1111-111111111111", "wall": 1, "mono": 0}
    monkeypatch.setattr(server_module, "_maintenance_cadence_clock", lambda: dict(clock))
    assert server_module._run_worktree_maintenance()["reason"] == "maintenance_cadence_bootstrap"
    clock["wall"] += STORAGE_POLICY.full_check_interval_seconds
    clock["mono"] += STORAGE_POLICY.full_check_interval_seconds * 1_000_000_000


@pytest.mark.parametrize(
    "absence_reason", [None, "maintenance_project_owner_unavailable", "storage_root_unavailable"]
)
def test_worktree_maintenance_run_without_approval_never_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, absence_reason: str | None,
) -> None:
    preview = {
        "contract_digest": "sha256:" + "a" * 64,
        "preview_digest": "sha256:" + "b" * 64,
        "caller_coverage": {"complete": True},
        "candidates": [
            {
                "eligible": True,
                "repository_id": "codex-master",
                "source": "/fixture/worktree",
            }
        ],
    }
    applied = []
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(server_module, "_worktree_maintenance_plan", lambda: preview)
    monkeypatch.setattr(
        server_module, "_read_worktree_maintenance_approval", lambda: None
    )
    monkeypatch.setattr(
        server_module, "_apply_worktree_by_id", lambda *args: applied.append(args)
    )

    unavailable = (
        () if absence_reason is None else (_maintenance_unavailable_project(absence_reason),)
    )
    _make_full_maintenance_due(monkeypatch, unavailable=unavailable)
    result = server_module._run_worktree_maintenance()

    assert result["reason"] == "maintenance_approval_required"
    assert result["inventory_observed"] is True
    assert applied == []


def _maintenance_unavailable_project(reason: str) -> dict[str, object]:
    observation = {
        "state": "unknown", "value": None, "source": "maintenance_registry", "reason": reason,
    }
    return {
        "repository_id": "offline",
        "registry_generation": None,
        "maintenance_declaration_digest": "sha256:" + "e" * 64,
        **dict.fromkeys(("global_protection", "claims", "filesystem"), observation),
    }


def test_maintenance_cadence_rechecks_returned_project_and_rejects_changed_binding():
    absent = _maintenance_unavailable_project("repository_root_unavailable")
    present = {
        **absent,
        "repository_id": "codex-master",
        "registry_generation": "sha256:" + "c" * 64,
        **dict.fromkeys(
            ("global_protection", "claims", "filesystem"), {"state": "known", "value": {}},
        ),
    }
    inputs = server_module._maintenance_cadence_inputs
    before = inputs({"operation": "status", "projects": [present, absent]})
    after = inputs({
        "operation": "status", "projects": [present, {**present, "repository_id": "offline"}],
    })

    assert before != after
    changed = _maintenance_unavailable_project("storage_common_git_changed")
    with pytest.raises(server_module.AgentError, match="maintenance_light_observation_unqualified"):
        inputs({"operation": "status", "projects": [present, changed]})


def test_worktree_maintenance_run_with_incomplete_caller_coverage_never_applies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract = "sha256:" + "a" * 64
    preview = {
        "contract_digest": contract,
        "preview_digest": "sha256:" + "b" * 64,
        "caller_coverage": {"complete": False, "reason": "unattested"},
        "candidates": [
            {
                "eligible": True,
                "repository_id": "codex-master",
                "source": "/fixture/worktree",
            }
        ],
    }
    applied = []
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(server_module, "_worktree_maintenance_plan", lambda: preview)
    monkeypatch.setattr(
        server_module,
        "_read_worktree_maintenance_approval",
        lambda: {
            "contract_digest": contract,
            "preview_digest": preview["preview_digest"],
        },
    )
    monkeypatch.setattr(
        server_module, "_apply_worktree_by_id", lambda *args: applied.append(args)
    )

    _make_full_maintenance_due(monkeypatch)
    result = server_module._run_worktree_maintenance()

    assert result["reason"] == "caller_coverage_unavailable"
    assert applied == []


def test_overlapping_maintenance_cli_run_never_claims_or_changes_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    registered_archive_owner: OwnerFixture,
) -> None:
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path / "state")
    lifecycle = registered_archive_owner.store
    before = lifecycle.snapshot()
    claims = []
    monkeypatch.setattr(
        server_module, "_worktree_lifecycle_store", lambda **_kwargs: lifecycle
    )
    monkeypatch.setattr(
        server_module,
        "_claim_worktree_maintenance",
        lambda *args, **kwargs: claims.append(args),
    )

    with server_module._worktree_maintenance_run_guard():
        exit_code = server_module.main_cli(["worktree-maintenance", "run"])

    assert exit_code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["reason"] == "maintenance_run_overlapping"
    assert claims == []
    assert lifecycle.snapshot() == before


def test_project_share_failure_during_cli_run_leaves_lifecycle_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    registered_archive_owner: OwnerFixture,
) -> None:
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path / "state")
    lifecycle = registered_archive_owner.store
    before = lifecycle.snapshot()
    claims = []
    monkeypatch.setattr(
        server_module, "_worktree_lifecycle_store", lambda **_kwargs: lifecycle
    )
    monkeypatch.setattr(
        server_module,
        "_worktree_maintenance_plan",
        lambda: (_ for _ in ()).throw(
            server_module.AgentError("maintenance_project_scan_unavailable")
        ),
    )
    monkeypatch.setattr(
        server_module,
        "_claim_worktree_maintenance",
        lambda *args, **kwargs: claims.append(args),
    )

    _make_full_maintenance_due(monkeypatch)
    exit_code = server_module.main_cli(["worktree-maintenance", "run"])

    assert exit_code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["reason"] == "maintenance_project_scan_unavailable"
    assert claims == []
    assert lifecycle.snapshot() == before


@pytest.mark.parametrize("mountpoint_exists", [False, True])
def test_missing_project_share_during_cli_run_is_bounded_before_claim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mountpoint_exists: bool,
    registered_archive_owner: OwnerFixture,
) -> None:
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path / "state")
    project_root = tmp_path / "removed-project"
    if mountpoint_exists:
        project_root.mkdir()
    monkeypatch.setattr(server_module, "repo_root", lambda: project_root)
    lifecycle = registered_archive_owner.store
    before = lifecycle.snapshot()
    claims = []
    monkeypatch.setattr(
        server_module, "_worktree_lifecycle_store", lambda **_kwargs: lifecycle
    )
    monkeypatch.setattr(
        server_module,
        "_claim_worktree_maintenance",
        lambda *args, **kwargs: claims.append(args),
    )

    exit_code = server_module.main_cli(["worktree-maintenance", "run"])

    assert exit_code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["reason"] == (
        "maintenance_repository_configuration_unavailable"
        if mountpoint_exists
        else "maintenance_repository_root_unavailable"
    )
    assert claims == []
    assert lifecycle.snapshot() == before


def test_worktree_maintenance_rejects_archive_root_inode_swap_before_claim(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    registered_archive_cli,
) -> None:
    producer, _candidate, policy, lifecycle = registered_archive_cli
    archive_root = policy.archive_root
    archive_root.mkdir(mode=0o700, exist_ok=True)
    original = archive_root.stat(follow_symlinks=False)
    preview = server_module._worktree_maintenance_plan()
    project = next(
        item for item in preview["projects"] if item["repository_id"] == "repo-one"
    )
    assert project["archive_identity"] == {"device": original.st_dev, "inode": original.st_ino}
    server_module._approve_worktree_maintenance(preview["preview_digest"])
    before = lifecycle.snapshot()
    producer_before = _file_snapshot(producer)
    displaced_root = archive_root.with_name("archives.displaced")
    check_volume = server_module._maintenance_archive_volume

    def replace_before_volume_check(access, registered):
        bound = os.fstat(access.collection("archives").dir_fd)
        assert os.path.samestat(bound, original)
        archive_root.rename(displaced_root)
        archive_root.mkdir(mode=0o700)
        return check_volume(access, registered)

    def unexpected_claim(*args, **kwargs):
        pytest.fail("the archive storage check must run before the claim")

    monkeypatch.setattr(server_module, "_maintenance_archive_volume", replace_before_volume_check)
    monkeypatch.setattr(server_module, "_claim_worktree_maintenance", unexpected_claim)
    exit_code = server_module.main_cli(
        ["worktree-maintenance", "apply", "--repository-id", "repo-one", "--source", str(producer)]
    )
    assert exit_code == 1
    assert json.loads(capsys.readouterr().out)["error"] == "storage_directory_changed"
    replacement_info = archive_root.stat(follow_symlinks=False)
    assert replacement_info.st_dev == original.st_dev
    assert replacement_info.st_ino != original.st_ino
    changed_preview = server_module._worktree_maintenance_plan()
    assert changed_preview["contract_digest"] == preview["contract_digest"]
    assert lifecycle.snapshot() == before
    assert _file_snapshot(producer) == producer_before
    assert os.path.samestat(displaced_root.stat(follow_symlinks=False), original)
    assert list(displaced_root.iterdir()) == []
    assert list(archive_root.iterdir()) == []


@contextmanager
def _registered_namespace_archive(tmp_path: Path):
    with ExitStack() as stack:
        monkeypatch = stack.enter_context(pytest.MonkeyPatch.context())
        # User namespaces report each unmapped supplementary group as the same
        # overflow GID. The synthetic owner records group membership as a set.
        groups = sorted(set(os.getgroups()))
        monkeypatch.setattr(os, "getgroups", lambda: groups)
        state_root = tmp_path / "cli-state"
        state_root.mkdir(mode=0o700)
        owner = create_owner_fixture(tmp_path / "mount-owner", open_initial=False)
        owner.state_root = state_root / "hive"
        owner.open(first=True)
        stack.callback(owner.close)
        stack.enter_context(owner.bindings())
        lifecycle = owner.store
        binding = owner.binding
        assert binding is not None
        lifecycle._record_created_worktree(binding, owner.attestation)
        _finish_fixture_use(lifecycle, binding, now=int(time.time()) - 31 * 86400)
        source = binding.canonical_source_path
        (source / "worktree-output.txt").write_text("retained mount fixture\n")
        project = owner.runtime.repositories.get("repo-one")
        archive_root = project.project_container / ".hive" / "archives"
        archive_root.mkdir(mode=0o700, exist_ok=True)

        _configure_archive_cli(tmp_path, monkeypatch, owner)
        monkeypatch.setattr(server_module, "STATE_ROOT", state_root)
        monkeypatch.setattr(
            server_module, "_worktree_lifecycle_store", lambda **_kwargs: lifecycle
        )
        monkeypatch.setattr(
            server_module,
            "_read_native_agent_registry_read_only",
            lambda: ({"agents": {}, "sessions": {}, "reservations": {}}, "ready"),
        )
        with patch.object(
            HiveStateStore, "canonical_host", side_effect=FileNotFoundError
        ):
            pins = HookSessionPinStoreV1.create_at(tmp_path / "hook-pins")
        monkeypatch.setattr(
            server_module, "hold_retained_pin_bindings", pins.hold_bindings
        )
        monkeypatch.setattr(
            maintenance_module, "_REFERENCE_OBSERVER_SOCKET", tmp_path / "observer.sock"
        )
        _control_reference_inventory(monkeypatch)
        with _registered_archive_runtime(owner):
            yield owner, lifecycle, source, archive_root, monkeypatch


def _exercise_archive_mount_swap(tmp_path: Path) -> dict:
    with _registered_namespace_archive(tmp_path) as (
        _owner,
        lifecycle,
        source,
        archive_root,
        monkeypatch,
    ):
        preview = server_module._worktree_maintenance_plan()
        assert any(
            row["source"] == str(source) and row["eligible"]
            for row in preview["candidates"]
        ), preview["candidates"]
        server_module._approve_worktree_maintenance(preview["preview_digest"])
        before = lifecycle.snapshot()
        original_plan = server_module._worktree_maintenance_plan
        mount_ids = {}

        def plan_then_swap():
            result = original_plan()
            if not mount_ids:
                fd, _info, mount_ids["before"] = maintenance_module._open_tree(
                    archive_root
                )
                os.close(fd)
                subprocess.run(
                    ["mount", "--bind", str(archive_root), str(archive_root)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                fd, _info, mount_ids["after"] = maintenance_module._open_tree(
                    archive_root
                )
                os.close(fd)
            return result

        monkeypatch.setattr(server_module, "_worktree_maintenance_plan", plan_then_swap)
        captured = io.StringIO()
        previous_stdout = sys.stdout
        sys.stdout = captured
        try:
            code = server_module.main_cli(
                [
                    "worktree-maintenance",
                    "apply",
                    "--repository-id",
                    "repo-one",
                    "--source",
                    str(source),
                ]
            )
        finally:
            sys.stdout = previous_stdout
        return {
            "exit_code": code,
            "result": json.loads(captured.getvalue()),
            "unchanged_state": lifecycle.snapshot() == before,
            "mount_ids": mount_ids,
            "source_retained": source.is_dir(),
            "archive_empty": not any(archive_root.iterdir()),
        }


def _archive_test_namespace(tmp_path: Path) -> list[str]:
    bubblewrap = shutil.which("bwrap")
    if bubblewrap is None or shutil.which("mount") is None:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail("private mount test tools are required in GitHub CI")
        pytest.skip("private mount test tools are unavailable")
    checkout = Path(__file__).resolve().parents[1]
    namespace = [
        bubblewrap,
        "--unshare-user",
        "--uid",
        "0",
        "--gid",
        "0",
        "--cap-add",
        "CAP_SYS_ADMIN",
        # setns also requires CAP_SYS_CHROOT to restore the saved test namespace.
        "--cap-add",
        "CAP_SYS_CHROOT",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--dir",
        "/run/user/0",
        "--ro-bind",
        str(checkout),
        "/checkout",
        "--ro-bind",
        sysconfig.get_path("purelib"),
        "/test-deps",
        "--bind",
        str(tmp_path),
        "/case",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/case",
        "--setenv",
        "TMPDIR",
        "/case",
        "--setenv",
        "PYTHONPATH",
        "/checkout/tests:/checkout/src:/test-deps",
        "--chdir",
        "/checkout",
    ]
    base_prefix = Path(sys.base_prefix)
    if not base_prefix.is_relative_to("/usr"):
        namespace.extend(["--ro-bind", str(base_prefix), str(base_prefix)])
    capability = subprocess.run(
        [*namespace, "/usr/bin/true"],
        capture_output=True,
        check=False,
        text=True,
    )
    if capability.returncode:
        denied = ("operation not permitted", "permission denied", "unshare failed")
        if os.environ.get("GITHUB_ACTIONS") != "true" and any(
            detail in capability.stderr.lower() for detail in denied
        ):
            pytest.skip("user/mount namespace is unavailable")
        pytest.fail(capability.stderr)
    return namespace


def _run_archive_namespace_probe(tmp_path: Path, function: str) -> dict:
    probe = (
        "import json,sys; from pathlib import Path; import test_maintenance; "
        "run=getattr(test_maintenance,sys.argv[1]); "
        "print(json.dumps(run(Path(sys.argv[2]))))"
    )
    completed = subprocess.run(
        [
            *_archive_test_namespace(tmp_path),
            sys._base_executable,
            "-B",
            "-c",
            probe,
            function,
            "/case",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


@pytest.mark.archive_mount_namespace
def test_archive_share_swap_in_same_namespace_fails_before_claim(
    tmp_path: Path,
) -> None:
    outcome = _run_archive_namespace_probe(tmp_path, "_exercise_archive_mount_swap")
    assert outcome["exit_code"] == 1
    assert outcome["result"]["error"] == "maintenance_archive_filesystem_mismatch"
    assert outcome["unchanged_state"] is True
    assert outcome["mount_ids"]["before"] != outcome["mount_ids"]["after"]
    assert outcome["source_retained"] and outcome["archive_empty"]


def _run_archive_maintenance_after_namespace_change(config: Path) -> dict:
    from the_hive.hive.repositories import (
        RegisteredMetadata,
        RepositoryError,
        _PinnedMetadata,
    )

    metadata = RegisteredMetadata.from_payload(
        json.loads(config.read_bytes())["vault_metadata"]
    )
    groups = sorted(set(os.getgroups()))
    with patch.object(os, "getgroups", return_value=groups):
        try:
            with _PinnedMetadata(metadata).open():
                outcome = "accepted"
        except RepositoryError as error:
            outcome = str(error)
    output = io.StringIO()
    with (
        patch.object(
            server_module,
            "_claim_worktree_maintenance",
            wraps=server_module._claim_worktree_maintenance,
        ) as claim,
        redirect_stdout(output),
    ):
        exit_code = server_module.main_cli(["worktree-maintenance", "run"])
    return {
        "metadata_result": outcome,
        "maintenance_result": json.loads(output.getvalue()),
        "exit_code": exit_code,
        "claim_count": claim.call_count,
        "namespace_inode": os.stat("/proc/self/ns/mnt").st_ino,
    }


def _exercise_archive_approval_namespace_change(tmp_path: Path) -> dict:
    # Call libc directly so this probe uses the same Linux operations on Python 3.11.
    kernel = ctypes.CDLL(None, use_errno=True)
    clone_newns = 0x00020000

    def require_success(result: int) -> None:
        if result != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    # Create the approval namespace under the test process's user namespace so
    # that it can return there after the check in the second mount namespace.
    require_success(kernel.unshare(clone_newns))
    with _registered_namespace_archive(tmp_path) as (
        owner,
        lifecycle,
        source,
        archive_root,
        monkeypatch,
    ):
        preview = server_module._worktree_maintenance_plan()
        assert any(
            row["source"] == str(source) and row["eligible"]
            for row in preview["candidates"]
        ), preview["candidates"]
        approval = server_module._approve_worktree_maintenance(
            preview["preview_digest"]
        )
        _make_full_maintenance_due(monkeypatch)
        before = lifecycle.snapshot()
        namespace_inode = os.stat("/proc/self/ns/mnt").st_ino
        # Keep the owner process and thread bound while changing only its
        # already-private mount namespace. Restore it for the post-run checks.
        with open("/proc/self/ns/mnt", "rb") as original_namespace:
            require_success(kernel.unshare(clone_newns))
            try:
                observed = _run_archive_maintenance_after_namespace_change(
                    owner.root / "config.json"
                )
            finally:
                require_success(kernel.setns(original_namespace.fileno(), clone_newns))
        return {
            "observed": observed,
            "parent_namespace_inode": namespace_inode,
            "approval_retained": (
                server_module._read_worktree_maintenance_approval()
                == approval["approval"]
            ),
            "unchanged_state": lifecycle.snapshot() == before,
            "archive_empty": not any(archive_root.iterdir()),
        }


@pytest.mark.archive_mount_namespace
def test_maintenance_approval_does_not_authorize_another_mount_namespace(
    tmp_path: Path,
) -> None:
    outcome = _run_archive_namespace_probe(
        tmp_path, "_exercise_archive_approval_namespace_change"
    )
    observed = outcome["observed"]
    assert observed["namespace_inode"] != outcome["parent_namespace_inode"]
    assert observed["metadata_result"] == "metadata_directory_changed"
    assert observed["exit_code"] == 0
    assert observed["claim_count"] == 0
    assert observed["maintenance_result"] == {
        "operation": "run",
        "started": False,
        "reason": "metadata_directory_changed",
    }
    assert outcome["approval_retained"]
    assert outcome["unchanged_state"] and outcome["archive_empty"]


def test_worktree_maintenance_approval_gate_requires_same_contract_and_coverage() -> (
    None
):
    contract = "sha256:" + "a" * 64
    preview = {"contract_digest": contract, "caller_coverage": {"complete": True}}
    approval = {"contract_digest": contract}

    assert server_module._worktree_maintenance_approval_allows(preview, approval)
    assert not server_module._worktree_maintenance_approval_allows(preview, None)
    assert not server_module._worktree_maintenance_approval_allows(
        preview, {"contract_digest": "sha256:" + "b" * 64}
    )
    assert not server_module._worktree_maintenance_approval_allows(
        {**preview, "caller_coverage": {"complete": False}}, approval
    )


def test_approved_cli_apply_reaches_existing_owner_on_controlled_worktree(
    capsys: pytest.CaptureFixture[str], registered_archive_cli
) -> None:
    producer, temporary, _policy, lifecycle = registered_archive_cli
    source = temporary.binding.canonical_source_path
    (source / "worktree-output.txt").write_bytes(b"worktree archive output\n" * 65536)
    producer_before = _file_snapshot(producer)
    before = lifecycle.snapshot()
    assert server_module.main_cli(["worktree-maintenance", "plan"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert any(
        candidate.get("source") == str(source) and candidate.get("eligible") is True
        for candidate in preview["candidates"]
    ), [
        (item["source"], item["reasons"], item["host_gate"])
        for item in preview["candidates"]
    ]
    assert lifecycle.snapshot() == before
    assert server_module.main_cli([
        "worktree-maintenance", "approve", "--preview-digest", preview["preview_digest"],
    ]) == 0
    approval = json.loads(capsys.readouterr().out)["approval"]
    assert approval["preview_digest"] == preview["preview_digest"]
    assert approval["contract_digest"] == preview["contract_digest"]
    assert lifecycle.snapshot() == before
    exit_code = server_module.main_cli(
        [
            "worktree-maintenance",
            "apply",
            "--repository-id",
            "repo-one",
            "--source",
            str(source),
        ]
    )

    assert exit_code == 0
    result = json.loads(capsys.readouterr().out)
    assert Path(result["archive"]).is_dir()
    assert not source.exists()
    assert _file_snapshot(producer) == producer_before


def test_worktree_maintenance_restore_dispatch_never_falls_through_to_apply(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    applied = []
    monkeypatch.setattr(
        server_module,
        "_apply_worktree_by_id",
        lambda *args: applied.append(args),
    )
    monkeypatch.setattr(
        server_module,
        "_restore_worktree_archive_by_id",
        lambda *args: Path("/fixture/restored"),
    )

    exit_code = server_module.main_cli(
        [
            "worktree-maintenance",
            "restore",
            "--repository-id",
            "codex-master",
            "--archive-id",
            "archive-fixture",
            "--destination-name",
            "restored-fixture",
        ]
    )

    assert exit_code == 0
    assert json.loads(capsys.readouterr().out) == {
        "operation": "restore",
        "restored": "/fixture/restored",
    }
    assert applied == []


def test_worktree_maintenance_recover_dispatch_never_falls_through_to_apply(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    applied = []
    monkeypatch.setattr(
        server_module,
        "_apply_worktree_by_id",
        lambda *args: applied.append(args),
    )
    monkeypatch.setattr(
        server_module,
        "_recover_worktree_maintenance_by_id",
        lambda *args: {
            "operation": "recover",
            "recovered": True,
            "phase": "recovery_hold",
            "claim_id": "fixture-claim",
            "source": "/fixture/worktree",
        },
    )

    exit_code = server_module.main_cli(
        [
            "worktree-maintenance",
            "recover",
            "--repository-id",
            "codex-master",
            "--source",
            "/fixture/worktree",
        ]
    )

    assert exit_code == 0
    assert json.loads(capsys.readouterr().out) == {
        "operation": "recover",
        "recovered": True,
        "phase": "recovery_hold",
        "claim_id": "fixture-claim",
        "source": "/fixture/worktree",
    }
    assert applied == []


def test_g5_temporary_producer_requires_verified_end_and_expires_after_seven_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registered_archive_owner: OwnerFixture,
) -> None:
    now = int(time.time())
    owner = registered_archive_owner
    binding, lifecycle = owner.binding, owner.store
    registry = owner.runtime.repositories
    project = registry.get("repo-one")
    lifecycle._record_created_worktree(binding, owner.attestation)
    source = binding.canonical_source_path
    policy = ProjectPolicy(
        source, (source.parent,), project.project_container / ".hive" / "archives",
    )
    lease = lifecycle.begin_use(
        binding,
        principal_id="principal.temp-fixture",
        session_id="session.temp-fixture",
        assignment_id="assignment.temp-fixture",
        now=now - 8 * 86400,
    )
    with lifecycle.hold_owner_inputs(), registry.storage_access(
        project.repo_id, common_git_identity=project.common_git_identity.key,
        expected_generation=registry.storage_generation,
    ) as access:
        run_disk = access.location("tmp/disk", object_id="g5-archive-test").canonical_path
        producer_path = lifecycle.create_temporary_producer(
            lease, registry, access=access, project_id=project.repo_id,
            run_id="g5-archive-test", now=lease.started_at,
        )
    assert lifecycle.binding_for_temporary_source(producer_path) == binding
    assert producer_path.parent == run_disk
    assert producer_path.stat().st_mode & 0o777 == 0o700
    assert producer_path.stat().st_dev == project.project_container.stat().st_dev
    assert lifecycle.temporary_producers(binding) == ()

    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    group = f"/the-hive.slice/{unit}"
    cgroup_root = tmp_path / "cgroups"
    cgroup = cgroup_root / "the-hive.slice" / unit
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("777\n", encoding="ascii")
    invocation = secrets.token_hex(16)

    def fake_systemctl(_args, *, environment, deadline):
        del environment, deadline
        return f"ControlGroup={group}\nInvocationID={invocation}\nLoadState=loaded\n".encode()

    scope = PreparedAgentScope(
        unit_name=unit,
        socket_name=f"g5-{secrets.token_hex(8)}",
        session_name=f"worktree-{secrets.token_hex(5)}",
        control_group=group,
        gate_pid=os.getpid(),
        challenge=secrets.token_hex(32),
    )
    with (
        patch.object(runtime_process, "_CGROUP_ROOT", cgroup_root),
        patch.object(runtime_process, "_systemctl", fake_systemctl),
    ):
        evidence = G5ScopeBindingEvidence.capture(lease, scope, now=now - 8 * 86400 + 1)
        lease = lifecycle.bind_g5_runtime(lease, evidence, now=now - 8 * 86400 + 1)
        (cgroup / "cgroup.events").write_text(
            "populated 0\nfrozen 0\n", encoding="ascii"
        )
        (cgroup / "cgroup.procs").write_text("", encoding="ascii")
        end_evidence = RuntimeEndEvidence.observe(lease, now=now - 8 * 86400 + 2)
        lifecycle.end_use(lease, end_evidence, now=now - 8 * 86400 + 3)

    with (
        patch.object(
            lifecycle,
            "snapshot",
            side_effect=AssertionError("unnecessary global snapshot"),
        ),
        patch.object(lifecycle, "_read_locked", wraps=lifecycle._read_locked) as read,
    ):
        candidates = scan_candidates((policy,), lifecycle, now=now)
    assert read.call_count == 1
    temp_candidates = [
        candidate for candidate in candidates if candidate.source == producer_path
    ]
    assert len(temp_candidates) == 1
    assert temp_candidates[0].eligible is True
    assert "temporary_producer_7_days" in temp_candidates[0].reasons
    assert temp_candidates[0].temporary is True
    (producer_path / "nested").mkdir()
    (producer_path / "payload.bin").write_bytes(b"g5 temporary data\x00\xff")
    (producer_path / "nested" / "state.txt").write_text(
        "verified end\n", encoding="utf-8"
    )
    os.setxattr(producer_path, "user.temp-root-fixture", b"root-metadata")
    temp_candidate = next(
        candidate
        for candidate in scan_candidates((policy,), lifecycle, now=now)
        if candidate.source == producer_path
    )
    (producer_path / "payload.bin").write_bytes(b"changed after preview")
    with pytest.raises(MaintenanceError, match="temporary_candidate_stale_or_active"):
        maintenance_module.archive_temporary_candidate(
            temp_candidate, policy=policy, lifecycle=lifecycle
        )
    temp_candidate = next(
        candidate
        for candidate in scan_candidates((policy,), lifecycle, now=now)
        if candidate.source == producer_path
    )
    backup_source = producer_path.with_name(f"{producer_path.name}.saved")
    original_tar_create = maintenance_module._run_tar_create

    def tar_then_swap_source(root_fd, output, *, exclude_git, lock_fd=None, compress=False):
        original_tar_create(
            root_fd, output, exclude_git=exclude_git, lock_fd=lock_fd, compress=compress
        )
        producer_path.rename(backup_source)
        shutil.copytree(backup_source, producer_path, copy_function=shutil.copy2)
        shutil.copystat(backup_source, producer_path)

    try:
        with monkeypatch.context() as swap_patch:
            swap_patch.setattr(
                maintenance_module, "_run_tar_create", tar_then_swap_source
            )
            with pytest.raises(
                MaintenanceError, match="temporary_source_identity_changed"
            ):
                maintenance_module.archive_temporary_candidate(
                    temp_candidate, policy=policy, lifecycle=lifecycle
                )
    finally:
        if producer_path.exists():
            shutil.rmtree(producer_path)
        if backup_source.exists():
            backup_source.rename(producer_path)
    temp_candidate = next(
        candidate
        for candidate in scan_candidates((policy,), lifecycle, now=now)
        if candidate.source == producer_path
    )
    before = _file_snapshot(producer_path)
    receipt = maintenance_module.archive_temporary_candidate(
        temp_candidate, policy=policy, lifecycle=lifecycle
    )
    restored = restore_archive(receipt, tmp_path / "restored-temp")
    assert restored == tmp_path / "restored-temp"
    assert _file_snapshot(restored) == before
    assert os.getxattr(restored, "user.temp-root-fixture") == b"root-metadata"
    assert receipt.archive.parent == policy.archive_root
    assert not any(
        candidate.source == producer_path
        for candidate in scan_candidates((policy,), lifecycle, now=now - 2 * 86400)
    )

    active = lifecycle.begin_use(
        binding,
        principal_id="principal.active-fixture",
        session_id="session.active-fixture",
        assignment_id="assignment.active-fixture",
        now=now,
    )
    assert active.lease_id != lease.lease_id
    assert lifecycle.temporary_producers(binding) == ()
    with pytest.raises(MaintenanceError, match="temporary_candidate_stale_or_active"):
        maintenance_module.archive_temporary_candidate(
            temp_candidate, policy=policy, lifecycle=lifecycle
        )
    assert not any(
        candidate.source == producer_path
        for candidate in scan_candidates((policy,), lifecycle, now=now)
    )


@pytest.mark.parametrize("protected", [False, True], ids=["fresh", "adopted-legacy"])
def test_g5_resume_revalidates_the_original_producer_and_native_association(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, archive_owner, protected: bool,
) -> None:
    owner = archive_owner(protected=protected)
    lifecycle = owner.store
    lifecycle._record_created_worktree(owner.binding, owner.attestation)
    lease = lifecycle.begin_use(
        owner.binding, principal_id="principal.fixture", session_id="session.fixture",
        assignment_id="assignment.fixture", now=10,
    )
    registry = owner.runtime.repositories
    project = registry.get("repo-one")

    def disk_access():
        return registry.storage_access(
            project.repo_id, common_git_identity=project.common_git_identity.key,
            expected_generation=registry.storage_generation,
        )

    with lifecycle.hold_owner_inputs(), disk_access() as access:
        producer_path = lifecycle.create_temporary_producer(
            lease, registry, access=access, project_id=project.repo_id, run_id="run-fixture", now=10,
        )

    unit = f"the-hive-resource-{secrets.token_hex(16)}.scope"
    group = f"/the-hive.slice/{unit}"
    cgroup_root = tmp_path / "cgroups"
    cgroup = cgroup_root / group.lstrip("/")
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
    invocation = secrets.token_hex(16)
    monkeypatch.setattr(runtime_process, "_CGROUP_ROOT", cgroup_root)
    monkeypatch.setattr(
        runtime_process, "_systemctl",
        lambda *_args, **_kwargs: f"ControlGroup={group}\nInvocationID={invocation}\nLoadState=loaded\n".encode(),
    )
    scope = PreparedAgentScope(
        unit_name=unit, socket_name="g5-fixture", session_name="session-fixture",
        control_group=group, gate_pid=os.getpid(), challenge=secrets.token_hex(32),
    )
    evidence = G5ScopeBindingEvidence.capture(lease, scope, now=11)
    lease = lifecycle.bind_g5_runtime(lease, evidence, now=11)
    association = lifecycle.associate_native_tracked_use(lease, reference_id="native-fixture", now=11)

    def revalidate(token):
        with lifecycle.hold_owner_inputs(), disk_access() as access:
            lifecycle.revalidate_temporary_producer(
                lease, registry, access=access, project_id=project.repo_id, run_id="run-fixture",
                producer_path=producer_path, native_association=token,
            )

    with pytest.raises(WorktreeLifecycleError, match="native_association_stale"):
        revalidate(association)
    lifecycle.bind_native_admission(
        lease, reference_id=association.reference_id, admission_id="admission-fixture",
        admission_revision=1, agent_lease_id="agent-lease-fixture", execution_binding_id="binding-fixture",
        expected_revision=association.revision, now=11,
    )
    revalidate(association)
    with pytest.raises(WorktreeLifecycleError, match="native_association_stale"):
        revalidate(replace(association, generation="wrong-generation"))
    renamed = producer_path.with_name("original-name")
    producer_path.rename(renamed)
    producer_path.mkdir(mode=0o700)
    with pytest.raises(WorktreeLifecycleError, match="temporary_producer_identity_invalid"):
        revalidate(association)
    producer_path.rmdir()
    renamed.rename(producer_path)
    lifecycle.reserve_native_reference(reference_id="unrelated-native-use", now=12)
    with pytest.raises(WorktreeLifecycleError, match="temporary_producer_reference_conflict"):
        revalidate(association)
    assert lifecycle.snapshot().active_uses == (lease,)


@pytest.fixture
def registered_archive_owner(archive_owner) -> OwnerFixture:
    return archive_owner()


def test_maintenance_producer_states_read_one_owner_document(
    registered_archive_owner: OwnerFixture,
) -> None:
    owner = registered_archive_owner
    lifecycle = owner.store
    project = owner.runtime.repositories.get("repo-one")
    local_device, local_inode = owner.runtime.state.physical_identity
    producers = {}
    for index in range(6):
        run = lifecycle_module.ProducerRun(
            producer_id=f"producer-{index}",
            project_id=project.repo_id,
            run_id=f"run-{index}",
            principal_id="principal",
            principal_version=1,
            assignment_id="assignment",
            session_id="session",
            registry_digest=f"sha256:{'a' * 64}",
            registry_generation=f"sha256:{'b' * 64}",
            common_git_key=project.common_git_identity.key,
            binding=owner.binding,
            medium="disk",
            owner_process=lifecycle_module._current_process_identity(),
            local_device=local_device,
            local_inode=local_inode,
            created_at=1,
        )
        producers[run.producer_id] = {
            "run": lifecycle_module._producer_payload(run),
            "revision": 1,
            "phase": "prepared",
            "runtime": None,
            "end": None,
            "claim": None,
            "results": None,
            "teardown": None,
            "ended_at": None,
        }
    document = {**lifecycle_module._empty_document(), "producer_runs": producers}
    with patch.object(lifecycle, "_read_locked", return_value=document) as read:
        expected = tuple(
            lifecycle.producer_state(run) for run in lifecycle.producer_runs()
        )
        if read.call_count != 7:
            pytest.fail(f"Expected seven individual reads, observed {read.call_count}")
        read.reset_mock()
        if lifecycle.producer_states() != expected or read.call_count != 1:
            pytest.fail("The bulk status must return the same states from one read")

        producers["producer-0"]["run"]["local_inode"] = local_inode + 1
        with pytest.raises(WorktreeLifecycleError, match="producer_local_identity_changed"):
            lifecycle.producer_states()


@pytest.mark.parametrize(("flags", "include_inventory"), [([], True), (["--summary"], False)])
def test_maintenance_cli_status_selects_inventory(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    flags: list[str],
    include_inventory: bool,
) -> None:
    calls = []

    def observe(*, include_inventory: bool):
        calls.append(include_inventory)
        return {"operation": "status", "read_only": True}

    monkeypatch.setattr(server_module, "_worktree_maintenance_status", observe)
    assert server_module.main_cli(["worktree-maintenance", "status", *flags]) == 0
    assert calls == [include_inventory]
    assert json.loads(capsys.readouterr().out) == {"operation": "status", "read_only": True}


def test_maintenance_status_reports_signed_disk_headroom(
    registered_archive_owner: OwnerFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    from the_hive.hive.repositories import StorageLocation

    directory_fd = StorageLocation.dir_fd
    observed_fds = []

    def observe_fd(location):
        fd = directory_fd.__get__(location)
        observed_fds.append(fd)
        return fd

    monkeypatch.setattr(StorageLocation, "dir_fd", property(observe_fd))
    gib = 1024**3
    block_size = 4096
    monkeypatch.setattr(
        os,
        "fstatvfs",
        lambda _fd: SimpleNamespace(
            f_blocks=40 * gib // block_size,
            f_frsize=block_size,
            f_bavail=4 * gib // block_size,
            f_files=1024,
            f_favail=768,
        ),
    )
    gate = SimpleNamespace(now_utc=lambda: datetime(2026, 12, 30, tzinfo=timezone.utc))

    row, paths = server_module._maintenance_status_project(
        registered_archive_owner.runtime,
        "repo-one",
        gate,
        include_inventory=False,
    )

    assert not paths
    assert len(observed_fds) == 1
    assert row["filesystem"]["state"] == "known"
    filesystem = row["filesystem"]["value"]
    assert filesystem["scope"] == "shared_held_filesystem"
    assert filesystem["total_bytes"] == 40 * gib
    assert filesystem["available_bytes"] == 4 * gib
    assert filesystem["reserve_bytes"] == 10 * gib
    assert filesystem["headroom_after_reserve_bytes"] == -6 * gib
    assert filesystem["fixed_inode_available"] == 768


def test_maintenance_summary_reports_positive_lifecycle_evidence(
    registered_archive_owner: OwnerFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = registered_archive_owner
    binding = owner.binding
    snapshot = SimpleNamespace(
        revision=7,
        active_uses=(SimpleNamespace(binding=binding),),
        maintenance_claims=(SimpleNamespace(candidate=binding, claimed_at=6),),
        active_producer_bindings=(),
    )
    lifecycle = SimpleNamespace(
        hold_owner_inputs=nullcontext,
        _owner_entry=lambda *, read_only: nullcontext(),
        snapshot=lambda **_: snapshot,
        maintenance_global_reference_reasons=lambda: ("native_reference_active",),
    )
    monkeypatch.setattr(
        server_module, "_worktree_lifecycle_store", lambda **_: lifecycle
    )
    row = {"repository_id": "repo-one"}
    gate = SimpleNamespace(now_utc=lambda: datetime(2026, 12, 30, tzinfo=timezone.utc))
    server_module._maintenance_status_lifecycle(
        owner.runtime,
        [row],
        {"repo-one": []},
        gate,
        include_inventory=False,
    )

    assert row["protected_candidates"]["reason"] == "candidate_inventory_not_requested"
    assert row["protected_candidates"]["value"] == {
        "revision": 7,
        "candidates": [
            {
                "source": str(binding.canonical_source_path),
                "reasons": [
                    "maintenance_claim_active",
                    "worktree_in_use",
                ],
                "last_use_ended_at": None,
                "cleanup_eligibility": "not_evaluated",
            }
        ],
    }
    assert row["global_protection"]["value"]["reasons"] == ["native_reference_active"]


@pytest.mark.parametrize("include_inventory", (False, True))
@pytest.mark.parametrize("share_worktree", (False, True))
def test_maintenance_status_keeps_shared_and_filters_foreign_producers(
    registered_archive_owner: OwnerFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    include_inventory: bool,
    share_worktree: bool,
) -> None:
    owner = registered_archive_owner
    binding = owner.binding
    foreign_binding = replace(binding, canonical_source_path=Path("/other/worktree"))
    project = owner.runtime.repositories.get("repo-one")
    root_info = project.local_root.stat()
    root_binding = replace(
        binding,
        canonical_source_path=project.local_root,
        device=root_info.st_dev,
        inode=root_info.st_ino,
    )
    local_binding, shared_binding = (
        (root_binding, binding) if share_worktree else (binding, root_binding)
    )
    state = HiveStateStore(tmp_path / "snapshot-state")
    local_device, local_inode = state.physical_identity

    def producer_row(project_id: str, producer_binding: WorktreeBinding):
        producer = lifecycle_module.ProducerRun(
            producer_id=f"producer-{project_id}",
            project_id=project_id,
            run_id=f"run-{project_id}",
            principal_id="principal",
            principal_version=1,
            assignment_id="assignment",
            session_id="session",
            registry_digest=f"sha256:{'a' * 64}",
            registry_generation=f"sha256:{'b' * 64}",
            common_git_key=project.common_git_identity.key,
            binding=producer_binding,
            medium="disk",
            owner_process=lifecycle_module.ProcessIdentity(
                pid=os.getpid(), start_time_ticks=1, boot_id="fixture"
            ),
            local_device=local_device,
            local_inode=local_inode,
            created_at=1,
        )
        return {
            "run": lifecycle_module._producer_payload(producer),
            "revision": 1,
            "phase": "prepared",
            "runtime": None,
            "end": None,
            "claim": None,
            "results": None,
            "teardown": None,
            "ended_at": None,
        }

    lifecycle = WorktreeLifecycleStore(state)
    monkeypatch.setattr(lifecycle, "hold_owner_inputs", nullcontext)
    monkeypatch.setattr(lifecycle, "_owner_entry", lambda *, read_only: nullcontext())
    monkeypatch.setattr(
        lifecycle,
        "_read_locked",
        lambda: {
            **lifecycle_module._empty_document(),
            "revision": 7,
            "producer_runs": {
                "producer-repo-one": producer_row("repo-one", local_binding),
                "producer-repo-alias": producer_row("repo-alias", shared_binding),
                "producer-repo-other": producer_row("repo-other", foreign_binding),
            },
        },
    )
    monkeypatch.setattr(
        lifecycle,
        "maintenance_global_reference_reasons",
        lambda: ("native_reference_active",),
    )
    monkeypatch.setattr(
        server_module, "_worktree_lifecycle_store", lambda **_: lifecycle
    )
    row = {
        "repository_id": "repo-one",
        "candidate_inventory": {"state": "known"},
    }
    gate = SimpleNamespace(now_utc=lambda: datetime(2026, 12, 30, tzinfo=timezone.utc))
    server_module._maintenance_status_lifecycle(
        owner.runtime,
        [row],
        {"repo-one": []},
        gate,
        include_inventory=include_inventory,
    )

    observation = row["protected_candidates"]
    reasons = ["producer_reference_active"]
    if include_inventory:
        reasons.append("runtime_end_evidence_unavailable")
    expected = {
        "revision": 7,
        "candidates": [
            {
                "source": str(source),
                "reasons": reasons,
                "last_use_ended_at": None,
                "cleanup_eligibility": "not_evaluated",
            }
            for source in sorted(
                {local_binding.canonical_source_path, shared_binding.canonical_source_path}
            )
        ],
    }
    status = (
        ("known", None)
        if include_inventory
        else ("unknown", "candidate_inventory_not_requested")
    )
    actual = (observation["state"], observation["reason"], observation["value"])
    if actual != (*status, expected):
        pytest.fail(f"Unexpected project producer observation: {observation}")


@pytest.fixture
def registered_archive_producer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registered_archive_owner: OwnerFixture
):
    owner = registered_archive_owner
    lifecycle = owner.store
    lifecycle._record_created_worktree(owner.binding, owner.attestation)
    registry = owner.runtime.repositories
    project = registry.get("repo-one")

    def create_producer(lease: UseLease, started_at: int) -> Path:
        with lifecycle.hold_owner_inputs(), registry.storage_access(
            project.repo_id, common_git_identity=project.common_git_identity.key,
            expected_generation=registry.storage_generation,
        ) as access:
            return lifecycle.create_temporary_producer(
                lease, registry, access=access, project_id=project.repo_id,
                run_id="archive-fixture", now=started_at,
            )

    producer = _create_ended_temp_producer(
        lifecycle, owner.binding, now=int(time.time()), create_producer=create_producer,
    )
    (producer / "payload.txt").write_text("attested producer output\n", encoding="utf-8")
    # Separate files keep their own extents while compressing together in the tar.
    block = os.urandom(16 * 1024)
    for index in range(16):
        (producer / f"output-{index:02}.bin").write_bytes(block)
    source = owner.binding.canonical_source_path
    policy = ProjectPolicy(
        source, (source.parent,), project.project_container / ".hive" / "archives",
    )
    candidate = next(
        item for item in scan_candidates((policy,), lifecycle, now=int(time.time()))
        if item.temporary and item.source == producer
    )
    monkeypatch.setattr(server_module, "_worktree_lifecycle_store", lambda **_kwargs: lifecycle)
    monkeypatch.setattr(
        server_module,
        "_read_native_agent_registry_read_only",
        lambda: ({"agents": {}, "sessions": {}, "reservations": {}}, "ready"),
    )
    locks = tmp_path / "locks"
    monkeypatch.setattr(server_module, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(server_module, "LOCK_DIR", locks)
    monkeypatch.setattr(server_module, "NATIVE_AGENT_REGISTRY_LOCK_FILE", locks / "native-agents.lock")
    with patch.object(HiveStateStore, "canonical_host", side_effect=FileNotFoundError):
        pins = HookSessionPinStoreV1.create_at(tmp_path / "hook-pins")
    monkeypatch.setattr(server_module, "hold_retained_pin_bindings", pins.hold_bindings)
    monkeypatch.setattr(maintenance_module, "_REFERENCE_OBSERVER_SOCKET", tmp_path / "observer.sock")
    _control_reference_inventory(monkeypatch)
    return producer, candidate, policy, lifecycle


@pytest.fixture
def registered_archive_worktree(registered_archive_producer):
    _producer, temporary, policy, lifecycle = registered_archive_producer
    source = temporary.binding.canonical_source_path
    (source / "worktree-output.txt").write_bytes(b"worktree archive output\n" * 65536)
    candidate = next(
        item for item in scan_candidates((policy,), lifecycle, now=int(time.time()))
        if not item.temporary and item.source == source
    )
    assert candidate.eligible
    return candidate, policy, lifecycle


def _configure_archive_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    owner: OwnerFixture,
):
    runtime = tmp_path / "runtime-image"
    runtime.mkdir()
    checkout = Path(server_module.__file__).resolve().parents[2]
    for name in ("codex-hive.json", "codex-agent-classes.json"):
        shutil.copy2(checkout / name, runtime / name)
    maintenance_config = json.loads((runtime / "codex-hive.json").read_bytes())
    fields = (
        "repo_id",
        "remote_identity",
        "default_branch",
        "config_digest",
        "project_container",
    )
    maintenance_config["repositories"] = [
        {key: entry[key] for key in fields} for entry in owner.config.repositories
    ]
    maintenance_config["principals"] = []
    (runtime / "codex-maintenance.json").write_text(
        json.dumps(maintenance_config), encoding="utf-8"
    )
    monkeypatch.setattr(server_module, "repo_root", lambda: runtime)
    monkeypatch.setattr(
        server_module,
        "_maintenance_caller_coverage",
        lambda: {"complete": True, "protocol": "fixture-only"},
    )


@pytest.fixture
def registered_archive_cli_setup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    registered_archive_owner: OwnerFixture,
    registered_archive_producer,
):
    _configure_archive_cli(tmp_path, monkeypatch, registered_archive_owner)
    return registered_archive_producer


@contextmanager
def _registered_archive_runtime(owner: OwnerFixture):
    gate = server_module.ResourceGateRuntime(
        state=owner.runtime.state,
        expected_boot_id=server_module.read_current_resource_boot_id(),
        now_utc=lambda: datetime.now(timezone.utc),
        monotonic_ns=time.monotonic_ns,
        cgroup_profile=None,
        cgroup_adapter=None,
        hive_runtime=owner.runtime,
    )
    with server_module._resource_gate_runtime_scope(gate):
        yield


@pytest.fixture
def registered_archive_cli(
    registered_archive_owner: OwnerFixture,
    registered_archive_cli_setup,
):
    with _registered_archive_runtime(registered_archive_owner):
        yield registered_archive_cli_setup


def test_maintenance_cadence_reads_bound_owner_without_inventory(
    monkeypatch: pytest.MonkeyPatch,
    registered_archive_owner: OwnerFixture,
    registered_archive_cli,
) -> None:
    lifecycle = registered_archive_owner.store
    before = lifecycle.snapshot()

    def unexpected_inventory(*_args, **_kwargs):
        pytest.fail("cadence observation must not walk candidate inventory")

    monkeypatch.setattr(maintenance_module, "bounded_directory_usage", unexpected_inventory)
    monkeypatch.setattr(WorktreeLifecycleStore, "producer_states", unexpected_inventory)
    monkeypatch.setattr(WorktreeLifecycleStore, "binding_for_source", unexpected_inventory)
    result = server_module._maintenance_cadence_observation(
        registered_archive_owner.runtime.state
    )

    assert result["read_only"]
    projects = result["projects"]
    assert len(projects) == 1
    assert projects[0]["claims"]["value"]["revision"] == before.revision
    assert "candidate_inventory" not in projects[0]
    assert server_module._maintenance_cadence_inputs(result)
    assert lifecycle.snapshot() == before


def test_temp_apply_claims_archives_restores_and_removes_only_bound_producer(
    tmp_path: Path, registered_archive_producer,
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    before = _file_snapshot(producer)
    claim = server_module._claim_worktree_maintenance(
        candidate.binding, now=int(time.time())
    )

    receipt = apply_candidate(
        candidate,
        lifecycle,
        policy=policy,
        claim=claim,
        now=int(time.time()),
    )

    assert not producer.exists()
    assert receipt.archive.exists()
    restored = restore_archive(receipt, tmp_path / "temp-apply-restored")
    assert _file_snapshot(restored) == before
    assert lifecycle.temporary_producers(candidate.binding) == ()
    with pytest.raises(WorktreeLifecycleError, match="maintenance_claim_inactive"):
        lifecycle.assert_claim(claim)


def test_allocated_bytes_reuses_manifest_and_excludes_only_root_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root_git = tmp_path / ".git"
    nested_git = tmp_path / "nested" / ".git"
    root_git.mkdir()
    nested_git.mkdir(parents=True)
    excluded = root_git / "index"
    included = nested_git / "index"
    excluded.write_bytes(b"x" * 8192)
    included.write_bytes(b"y" * 8192)
    entries = _tree_manifest(tmp_path)

    def unexpected_manifest(*_args, **_kwargs):
        pytest.fail("the tree was read a second time for allocation")

    monkeypatch.setattr(maintenance_module, "_tree_manifest", unexpected_manifest)
    assert maintenance_module._allocated_bytes(tmp_path, entries) == included.stat().st_blocks * 512
    included.write_bytes(b"changed")
    with pytest.raises(MaintenanceError, match="source_changed"):
        maintenance_module._allocated_bytes(tmp_path, entries)


def test_archive_tar_entry_budget_covers_small_files_and_pax_attributes(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    for index in range(64):
        (source / f"small-{index}").write_bytes(b"x")
    extended = source / ("long-" + "x" * 150)
    extended.write_bytes(b"x")
    os.setxattr(extended, "user.hive_test", b"value" * 700)

    entries = _tree_manifest(source)
    archive = tmp_path / "fixture.tar"
    fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
    try:
        maintenance_module._tar_create(fd, archive, exclude_git=False)
    finally:
        os.close(fd)

    entry_budget = sum(
        maintenance_module._archive_tar_entry_space(
            entry, len(maintenance_module._json_bytes(entry))
        )
        for entry in entries
    )
    tar_record_bytes = 20 * 512
    assert archive.stat().st_size <= entry_budget + tar_record_bytes
    assert entry_budget > 2 * 1024 * len(entries)


def test_archive_restore_estimate_uses_destination_allocation_unit() -> None:
    entries = [
        {"kind": "directory", "xattrs": {}},
        {"kind": "file", "xattrs": {}, "sparse_extents": [[0, 1]]},
        {"kind": "file", "xattrs": {}, "sparse_extents": [[65535, 2]]},
    ]
    estimate = maintenance_module._archive_space_estimate
    small_unit, large_unit = 4096, 65536
    assert estimate(entries, allocation_unit=large_unit) - estimate(
        entries, allocation_unit=small_unit
    ) == 6 * (large_unit - small_unit)

    trees = ([], [{"kind": "directory", "path": "größer", "xattrs": {}}], entries)
    encode = maintenance_module._json_bytes
    archive_bytes = 4 * 1024 * 1024 + sum(len(encode(tree)) for tree in trees)
    archive_bytes += sum(
        maintenance_module._archive_tar_entry_space(entry, len(encode(entry)))
        for tree in trees
        for entry in tree
    )
    assert estimate(*trees, allocation_unit=small_unit) == 2 * archive_bytes + 7 * small_unit


def test_temporary_archive_rechecks_disk_reserve_under_archive_lock(
    registered_archive_producer,
) -> None:
    from the_hive.storage_policy import STORAGE_POLICY

    producer, candidate, policy, lifecycle = registered_archive_producer
    before = _file_snapshot(producer)
    filesystem_bytes = 100 * 1024**3
    reserve = STORAGE_POLICY.disk_reserve_bytes(filesystem_bytes)
    observations = []

    def statvfs(target):
        observations.append(target)
        unit = 65536 if isinstance(target, int) else 4096
        free = reserve if isinstance(target, int) else filesystem_bytes
        return SimpleNamespace(
            f_blocks=filesystem_bytes // unit,
            f_bavail=free // unit,
            f_frsize=unit,
        )

    with patch("the_hive.maintenance.os.statvfs", side_effect=statvfs):
        with pytest.raises(MaintenanceError, match="archive_space_unavailable"):
            maintenance_module.archive_temporary_candidate(
                candidate, policy=policy, lifecycle=lifecycle
            )

    assert observations[0] == policy.archive_root.parent
    assert len(observations) == 2 and isinstance(observations[1], int)
    assert list(policy.archive_root.iterdir()) == []
    assert _file_snapshot(producer) == before


def test_net_reclaim_rejects_shared_extents(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    payload = source / "payload"
    original = os.urandom(256 * 1024)
    payload.write_bytes(original)
    retained = tmp_path / "retained"
    clone = subprocess.run(
        ["cp", "--reflink=always", "--", payload, retained], capture_output=True
    )
    if clone.returncode:
        pytest.skip("filesystem does not support reflinks")
    source_fd, _, _ = maintenance_module._open_tree(source)
    stage_fd, _, _ = maintenance_module._open_tree(stage)
    try:
        with pytest.raises(maintenance_module.MaintenanceNetSavingsUnproven):
            maintenance_module._require_net_reclaim(stage_fd, source_fd)
    finally:
        os.close(stage_fd)
        os.close(source_fd)
    assert payload.read_bytes() == retained.read_bytes() == original
    assert not list(stage.iterdir())


def test_net_reclaim_rejects_stacked_filesystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    monkeypatch.setattr(
        maintenance_module,
        "_mount_identity",
        lambda _: SimpleNamespace(filesystem="overlay"),
    )
    source_fd, _, _ = maintenance_module._open_tree(source)
    stage_fd, _, _ = maintenance_module._open_tree(stage)
    try:
        with pytest.raises(maintenance_module.MaintenanceNetSavingsUnproven):
            maintenance_module._require_net_reclaim(stage_fd, source_fd)
    finally:
        os.close(stage_fd)
        os.close(source_fd)


def test_net_reclaim_charges_the_entire_staged_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "worktree.tar").write_bytes(os.urandom(32 * 1024))
    (stage / "git-common.tar").write_bytes(os.urandom(32 * 1024))
    monkeypatch.setattr(
        maintenance_module,
        "_mount_identity",
        lambda fd: SimpleNamespace(
            filesystem="ext4", mount_id=maintenance_module._mount_id(fd)
        ),
    )
    monkeypatch.setattr(
        maintenance_module, "_exclusive_tree_bytes", lambda *_: 48 * 1024
    )
    source_fd, _, _ = maintenance_module._open_tree(source)
    stage_fd, _, _ = maintenance_module._open_tree(stage)
    try:
        with pytest.raises(maintenance_module.MaintenanceNetSavingsUnproven):
            maintenance_module._require_net_reclaim(stage_fd, source_fd)
    finally:
        os.close(stage_fd)
        os.close(source_fd)


def test_positive_net_reclaim_supports_compressed_archive_restore(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    stage = tmp_path / "stage"
    stage.mkdir()
    restored = tmp_path / "restored"
    restored.mkdir()
    payload = source / "payload"
    payload.touch()
    if shutil.which("chattr") is not None:
        subprocess.run(["chattr", "+m", payload], capture_output=True)
    data = b"local archived fixture\n" * 65536
    payload.write_bytes(data)
    with payload.open("rb") as stream:
        fd = stream.fileno()
        exclusive = maintenance_module._exclusive_file_bytes(fd, os.fstat(fd))
    if exclusive < len(data) // 2:
        pytest.skip("filesystem does not expose plain exclusive extents for the fixture")
    archive_path = stage / "temporary.tar"
    source_fd, _, _ = maintenance_module._open_tree(source)
    stage_fd, _, _ = maintenance_module._open_tree(stage)
    restored_fd, _, _ = maintenance_module._open_tree(restored)
    try:
        maintenance_module._run_tar_create(
            source_fd, archive_path, exclude_git=False, compress=True
        )
        maintenance_module._require_net_reclaim(stage_fd, source_fd)
        entries = maintenance_module._tree_manifest(source)
        receipt = ArchiveReceipt(stage, "", len(entries))
        with maintenance_module._snapshot_archive_tar(
            receipt,
            archive_path.name,
            hashlib.sha256(archive_path.read_bytes()).hexdigest(),
            entries,
        ) as snapshot:
            maintenance_module._run_tar_extract(
                archive_path, restored_fd, archive_fd=snapshot.fileno()
            )
    finally:
        os.close(restored_fd)
        os.close(stage_fd)
        os.close(source_fd)
    with archive_path.open("rb") as stream:
        assert stream.read(2) == b"\x1f\x8b"
    assert (restored / payload.name).read_bytes() == data


def test_apply_finishes_claim_without_recording_an_archive_if_net_is_unproven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class TestClaimOwner:
        def __init__(self):
            self.calls = []

        def assert_claim(self, claim):
            self.calls.append(("assert", claim))

        def advance_maintenance_phase(self, claim, *, phase):
            self.calls.append((phase, claim))

        def finish_maintenance(self, claim, *, outcome):
            self.calls.append((outcome, claim))

    candidate = MaintenanceCandidate(tmp_path, (), True, temporary=True)
    policy = ProjectPolicy(tmp_path, (tmp_path,), tmp_path / "archive")
    claim = SimpleNamespace(candidate=candidate.binding)
    lifecycle = TestClaimOwner()

    def archive(candidate, *, policy, lifecycle, claim, require_net_reclaim):
        assert require_net_reclaim
        raise maintenance_module.MaintenanceNetSavingsUnproven(
            "maintenance_net_savings_unproven"
        )

    monkeypatch.setattr(maintenance_module, "archive_temporary_candidate", archive)
    with pytest.raises(maintenance_module.MaintenanceNetSavingsUnproven):
        apply_candidate(candidate, lifecycle, policy=policy, claim=claim, now=0)
    assert lifecycle.calls == [
        ("assert", claim),
        ("archiving", claim),
        ("source_retained_no_proven_net_savings", claim),
    ]


def test_scheduled_maintenance_continues_after_a_retained_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    coverage = {"complete": True}
    preview = {
        "contract_digest": "contract",
        "caller_coverage": coverage,
        "candidates": [
            {"repository_id": "source", "source": name, "eligible": True}
            for name in ("/kept", "/reclaimed")
        ],
    }
    monkeypatch.setattr(
        server_module,
        "_read_worktree_maintenance_approval",
        lambda: {"contract_digest": "contract"},
    )
    monkeypatch.setattr(server_module, "_maintenance_caller_coverage", lambda: coverage)

    def apply(repo_id, source, *, _run_preview):
        assert repo_id == "source"
        if source == Path("/kept"):
            raise maintenance_module.MaintenanceNetSavingsUnproven(
                "maintenance_net_savings_unproven"
            )
        return ArchiveReceipt(Path("/archive"), "digest", 2)

    monkeypatch.setattr(server_module, "_apply_worktree_by_id", apply)
    result = server_module._maintenance_run_preview(preview, {})
    assert result == {
        "operation": "run",
        "started": True,
        "processed": [
            {"source": "/reclaimed", "archive": "/archive", "manifest_sha256": "digest"}
        ],
        "retained": [{"source": "/kept", "reason": "maintenance_net_savings_unproven"}],
    }


def test_archive_lock_fd_is_included_in_writer_child_inheritance(
    tmp_path: Path,
) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir(mode=0o700)
    lock_fd = os.open(archive_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        inherited = maintenance_module._maintenance_pass_fds(lock_fd, ())
        assert lock_fd in inherited
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


@pytest.mark.parametrize("fail_parent_call", [False, True])
def test_restore_lock_remains_held_by_child_after_parent_finally(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fail_parent_call: bool,
) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir(mode=0o700)
    release_marker = tmp_path / "release-child"
    child_processes: list[subprocess.Popen[bytes]] = []

    def spawn_child_then_return_or_fail(
        _receipt: ArchiveReceipt, destination: Path, *, lock_fd: int
    ) -> Path:
        child_code = (
            "import os,sys,time; marker=sys.argv[1]; "
            "exec('while not os.path.exists(marker):\\n time.sleep(0.01)')"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", child_code, str(release_marker)],
            pass_fds=maintenance_module._maintenance_pass_fds(lock_fd, ()),
        )
        child_processes.append(child)
        if fail_parent_call:
            raise MaintenanceError("restore_fixture_failure")
        return destination

    monkeypatch.setattr(
        maintenance_module, "_restore_archive_unlocked", spawn_child_then_return_or_fail
    )
    receipt = ArchiveReceipt(archive_root / "unused", "0" * 64, 0)
    challenger_fd = -1
    try:
        if fail_parent_call:
            with pytest.raises(MaintenanceError, match="restore_fixture_failure"):
                restore_archive(receipt, tmp_path / "restore-bundle")
        else:
            assert (
                restore_archive(receipt, tmp_path / "restore-bundle")
                == tmp_path / "restore-bundle"
            )
        child = child_processes[0]
        assert child.poll() is None
        challenger_fd = os.open(archive_root, os.O_RDONLY | os.O_DIRECTORY)
        with pytest.raises(BlockingIOError):
            fcntl.flock(challenger_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release_marker.write_text("release", encoding="ascii")
        assert child.wait() == 0
        fcntl.flock(challenger_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        release_marker.touch(exist_ok=True)
        for child in child_processes:
            if child.poll() is None:
                child.wait()
        if challenger_fd >= 0:
            os.close(challenger_fd)


def test_archive_and_restore_subprocesses_all_inherit_project_archive_lock(
    monkeypatch: pytest.MonkeyPatch, registered_archive_worktree
) -> None:
    candidate, policy, lifecycle = registered_archive_worktree
    original_run = subprocess.run
    original_flock = fcntl.flock
    lock_identity: tuple[int, int] | None = None
    child_lock_checks: list[tuple[tuple[str, ...], bool]] = []

    def record_flock(descriptor, operation: int) -> None:
        nonlocal lock_identity
        if operation == fcntl.LOCK_EX and isinstance(descriptor, int):
            info = os.fstat(descriptor)
            try:
                root_info = policy.archive_root.stat(follow_symlinks=False)
            except FileNotFoundError:
                root_info = None
            if root_info is not None and (info.st_dev, info.st_ino) == (
                root_info.st_dev,
                root_info.st_ino,
            ):
                lock_identity = (info.st_dev, info.st_ino)
        original_flock(descriptor, operation)

    def record_run(*args, **kwargs):
        command = args[0]
        fd_values = kwargs.get("pass_fds", ())
        has_lock = False
        for descriptor in fd_values:
            info = os.fstat(descriptor)
            if lock_identity == (info.st_dev, info.st_ino):
                has_lock = True
                break
        if lock_identity is not None:
            operation = tuple(map(str, command))
            child_lock_checks.append((operation, has_lock))
        return original_run(*args, **kwargs)

    monkeypatch.setattr(maintenance_module.subprocess, "run", record_run)
    monkeypatch.setattr(maintenance_module.fcntl, "flock", record_flock)
    receipt = _archive_candidate(candidate, policy=policy, lifecycle=lifecycle)
    assert receipt.archive.is_dir()
    tar_operations = {
        option for args, _ in child_lock_checks if Path(args[0]).name == "tar"
        for option in ("--create", "--extract") if option in args
    }
    assert tar_operations == {"--create", "--extract"}
    assert all(has_lock for _command, has_lock in child_lock_checks), [
        args[:2] for args, has_lock in child_lock_checks if not has_lock
    ]


def test_archive_error_finally_keeps_lock_until_started_child_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registered_archive_worktree
) -> None:
    candidate, policy, lifecycle = registered_archive_worktree
    release_marker = tmp_path / "release-archive-child"
    child_processes: list[subprocess.Popen[bytes]] = []

    def tar_child_then_fail(
        root_fd: int,
        _output: Path,
        *,
        exclude_git: bool,
        lock_fd: int | None = None,
        compress: bool = False,
    ) -> None:
        del exclude_git, compress
        child_code = (
            "import os,sys,time; marker=sys.argv[1]; "
            "exec('while not os.path.exists(marker):\\n time.sleep(0.01)')"
        )
        child_processes.append(
            subprocess.Popen(
                [sys.executable, "-c", child_code, str(release_marker)],
                pass_fds=maintenance_module._maintenance_pass_fds(lock_fd, (root_fd,)),
            )
        )
        raise MaintenanceError("archive_fixture_failure")

    monkeypatch.setattr(maintenance_module, "_run_tar_create", tar_child_then_fail)
    challenger_fd = -1
    try:
        with pytest.raises(MaintenanceError, match="archive_fixture_failure"):
            _archive_candidate(candidate, policy=policy, lifecycle=lifecycle)
        assert len(child_processes) == 1 and child_processes[0].poll() is None
        challenger_fd = os.open(policy.archive_root, os.O_RDONLY | os.O_DIRECTORY)
        with pytest.raises(BlockingIOError):
            fcntl.flock(challenger_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release_marker.write_text("release", encoding="ascii")
        assert child_processes[0].wait() == 0
        fcntl.flock(challenger_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        release_marker.touch(exist_ok=True)
        for child in child_processes:
            if child.poll() is None:
                child.wait()
        if challenger_fd >= 0:
            os.close(challenger_fd)


@pytest.fixture
def archive_crash_owner(tmp_path: Path):
    owner = create_owner_fixture(tmp_path / "archive-owner")
    try:
        binding = owner.binding
        with owner.bindings():
            owner.store._record_created_worktree(binding, owner.attestation)
            _finish_fixture_use(owner.store, binding, now=int(time.time()) - 31 * 86400)
        project = owner.runtime.repositories.get("repo-one")
        archive_root = project.project_container / ".hive" / "archives"
        archive_root.mkdir(mode=0o700, exist_ok=True)
    finally:
        owner.close()
    release_marker = tmp_path / "release-child"
    try:
        yield owner, archive_root, release_marker
    finally:
        release_marker.touch(exist_ok=True)


def test_archive_child_keeps_lock_after_writer_crash_until_handoff_to_hold(
    archive_crash_owner,
) -> None:
    context = multiprocessing.get_context("fork")
    owner, archive_root, release_marker = archive_crash_owner
    binding = owner.binding
    writer_recv, writer_send = context.Pipe(duplex=False)
    writer = context.Process(
        target=_archive_writer_crashes_with_locked_child,
        args=(
            owner,
            binding,
            str(archive_root),
            str(release_marker),
            writer_send,
        ),
    )
    writer.start()
    writer_send.close()
    assert writer_recv.poll(10), "writer did not report its child lock"
    old_pid, child_pid, old_revision, old_fence = writer_recv.recv()
    writer.join()
    assert writer.exitcode == 0
    writer_recv.close()

    lock_fd = os.open(archive_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(BlockingIOError):
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recovery_recv, recovery_send = context.Pipe(duplex=False)
        recovery = context.Process(
            target=_recover_after_archive_lock,
            args=(owner, binding, str(archive_root), recovery_send),
        )
        recovery.start()
        recovery_send.close()
        assert recovery_recv.poll(10), "recovery worker did not report its lock attempt"
        assert recovery_recv.recv() == "waiting"
        with pytest.raises(BlockingIOError):
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release_marker.write_text("release", encoding="ascii")
        revision, fence, operation_error, finish_error = recovery_recv.recv()
        recovery.join()
        recovery_recv.close()
        assert recovery.exitcode == 0
    finally:
        os.close(lock_fd)

    assert child_pid > 0
    assert revision > old_revision
    assert fence > old_fence
    assert operation_error == "maintenance_recovery_hold"
    assert finish_error == "maintenance_operation_incomplete"
    try:
        with owner.bindings():
            reopened = owner.open()
            claim = reopened.snapshot().maintenance_claims[0]
            assert claim.owner_process.pid != old_pid
    finally:
        owner.close()


def test_recovery_rejects_caller_selected_private_root_while_archive_child_lives(
    archive_crash_owner,
) -> None:
    context = multiprocessing.get_context("fork")
    owner, archive_root, release_marker = archive_crash_owner
    binding = owner.binding
    wrong_root = archive_root.parent / ".wrong-private-root"
    wrong_root.mkdir(mode=0o700)
    writer_recv, writer_send = context.Pipe(duplex=False)
    writer = context.Process(
        target=_archive_writer_crashes_with_locked_child,
        args=(
            owner,
            binding,
            str(archive_root),
            str(release_marker),
            writer_send,
        ),
    )
    writer.start()
    writer_send.close()
    assert writer_recv.poll(10), "writer did not report its child lock"
    _old_pid, child_pid, _revision, _fence = writer_recv.recv()
    writer.join()
    writer_recv.close()
    assert writer.exitcode == 0

    lock_fd = os.open(archive_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(BlockingIOError):
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with owner.bindings():
            lifecycle = owner.open()
            try:
                maintenance_module._recover_maintenance_claim_under_archive_lock(
                    wrong_root, lifecycle, binding, now=200
                )
            except (MaintenanceError, TypeError):
                denied = True
            else:
                denied = False
            assert denied, "recovery accepted a caller-selected private root"
            root_record = lifecycle._maintenance_archive_lock_for_recovery(binding)
            assert root_record[0] == archive_root
            assert lifecycle.snapshot().maintenance_claims[0].owner_process.pid == _old_pid
    finally:
        owner.close()
        release_marker.write_text("release", encoding="ascii")
        os.close(lock_fd)
    assert child_pid > 0


def test_server_archive_owner_derives_policy_and_lifecycle_from_canonical_sources(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    registered_archive_cli,
) -> None:
    producer, temporary, policy, lifecycle = registered_archive_cli
    source = temporary.binding.canonical_source_path
    archive_root = policy.archive_root
    snapshot = lifecycle.snapshot()

    exit_code = server_module.main_cli(
        [
            "worktree-maintenance",
            "archive",
            "--repository-id",
            "repo-one",
            "--source",
            str(source),
        ]
    )
    assert exit_code == 0
    receipt_payload = json.loads(capsys.readouterr().out)

    assert Path(receipt_payload["archive"]).is_dir()
    archive_info = archive_root.stat(follow_symlinks=False)
    assert Path(receipt_payload["archive"]).parent == archive_root
    assert archive_info.st_uid == os.geteuid()
    assert archive_info.st_mode & 0o7777 == 0o700
    restore_exit = server_module.main_cli(
        [
            "worktree-maintenance",
            "restore",
            "--repository-id",
            "repo-one",
            "--archive-id",
            Path(receipt_payload["archive"]).name,
            "--destination-name",
            "restored-worktree",
        ]
    )
    assert restore_exit == 0
    restore_payload = json.loads(capsys.readouterr().out)
    restored_worktree = Path(restore_payload["restored"])
    assert restored_worktree == archive_root.parent / "restores" / "restored-worktree" / "worktree"
    assert (restored_worktree / ".git").is_file()
    assert (restored_worktree / "baseline.txt").read_bytes() == (source / "baseline.txt").read_bytes()

    (producer / "runner-state.json").write_text('{"result":"done"}\n', encoding="utf-8")
    temp_exit = server_module.main_cli(
        [
            "worktree-maintenance",
            "archive-temp",
            "--repository-id",
            "repo-one",
            "--source",
            str(producer),
        ]
    )
    assert temp_exit == 0
    temp_receipt = json.loads(capsys.readouterr().out)
    assert Path(temp_receipt["archive"]).parent == archive_root
    restored = restore_archive(
        ArchiveReceipt(
            Path(temp_receipt["archive"]),
            temp_receipt["manifest_sha256"],
            temp_receipt["entry_count"],
            Path(temp_receipt["archive"]).stat().st_dev,
            Path(temp_receipt["archive"]).stat().st_ino,
        ),
        tmp_path / "temp-restore",
    )
    assert _file_snapshot(restored) == _file_snapshot(producer)
    unknown_temp = tmp_path / "unregistered-temp"
    unknown_temp.mkdir()
    with pytest.raises(server_module.AgentError, match="maintenance_source_unattested"):
        server_module._archive_temporary_by_id("repo-one", unknown_temp)
    with pytest.raises(server_module.AgentError, match="maintenance_selection_invalid"):
        server_module._archive_worktree_by_id(
            "repo-one", ArchiveReceipt(Path("/archive"), "sha256:x", 0)
        )
    assert lifecycle.snapshot() == snapshot


def test_server_cli_applies_only_attested_temp_producer_after_read_only_preflight(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], registered_archive_cli
) -> None:
    producer, _candidate, _policy, lifecycle = registered_archive_cli
    expected = _file_snapshot(producer)
    before = lifecycle.snapshot()
    preview = server_module._worktree_maintenance_plan()
    assert any(
        row["repository_id"] == "repo-one"
        and row["source"] == str(producer)
        and row["eligible"] is True
        for row in preview["candidates"]
    )
    assert lifecycle.snapshot() == before
    assert _file_snapshot(producer) == expected
    server_module._approve_worktree_maintenance(preview["preview_digest"])

    exit_code = server_module.main_cli(
        [
            "worktree-maintenance",
            "apply",
            "--repository-id",
            "repo-one",
            "--source",
            str(producer),
        ]
    )

    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert not producer.exists()
    receipt = ArchiveReceipt(
        Path(payload["archive"]),
        payload["manifest_sha256"],
        payload["entry_count"],
        Path(payload["archive"]).stat().st_dev,
        Path(payload["archive"]).stat().st_ino,
    )
    restored = restore_archive(receipt, tmp_path / "cli-temp-restored")
    assert _file_snapshot(restored) == expected
    assert not lifecycle.snapshot().maintenance_claims


@pytest.mark.parametrize("reference_kind", ["fd", "cwd", "mapping"])
def test_temp_apply_holds_when_open_reference_remains(
    monkeypatch: pytest.MonkeyPatch,
    reference_kind: str,
    registered_archive_producer,
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    claim = server_module._claim_worktree_maintenance(
        candidate.binding, now=int(time.time())
    )
    payload = producer / "payload.txt"
    fd = mapping = None
    old_cwd = Path.cwd()
    try:
        if reference_kind == "fd":
            fd = os.open(payload, os.O_RDONLY)
        elif reference_kind == "cwd":
            os.chdir(producer)
        else:
            fd = os.open(payload, os.O_RDONLY)
            mapping = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        _control_reference_inventory(
            monkeypatch,
            mapped_path=payload if reference_kind == "mapping" else None,
        )
        with pytest.raises(MaintenanceError, match="maintenance_open_reference_active"):
            apply_candidate(
                candidate, lifecycle, policy=policy, claim=claim, now=int(time.time())
            )
        assert producer.exists()
        assert (producer / "payload.txt").read_text(
            encoding="utf-8"
        ) == "attested producer output\n"
        assert any(
            item.claim_id == claim.claim_id
            for item in lifecycle.snapshot().maintenance_claims
        )
    finally:
        os.chdir(old_cwd)
        if mapping is not None:
            mapping.close()
        if fd is not None:
            os.close(fd)


def test_temp_cli_unreadable_reference_inventory_is_no_mutation_before_claim(
    monkeypatch: pytest.MonkeyPatch, registered_archive_cli
) -> None:
    producer, _candidate, _policy, lifecycle = registered_archive_cli
    (producer / "payload.txt").write_text("keep on unavailable inventory\n")
    preview = server_module._worktree_maintenance_plan()
    server_module._approve_worktree_maintenance(preview["preview_digest"])
    original_listdir = os.listdir
    original_scandir = os.scandir

    def fixture_process_inventory(path: str | os.PathLike[str] | int) -> list[str]:
        if path == "/proc":
            return [str(os.getpid())]
        return original_listdir(path)

    def unreadable_own_fd_dir(path: str | os.PathLike[str] | int):
        if path == f"/proc/{os.getpid()}/fd":
            raise PermissionError("fixture inventory unavailable")
        return original_scandir(path)

    monkeypatch.setattr(os, "listdir", fixture_process_inventory)
    monkeypatch.setattr(os, "scandir", unreadable_own_fd_dir)
    before = lifecycle.snapshot()
    blocked = next(
        row for row in server_module._worktree_maintenance_plan()["candidates"]
        if row["repository_id"] == "repo-one" and row["source"] == str(producer)
    )
    assert blocked["eligible"] is False
    assert blocked["host_gate"] == "maintenance_reference_inventory_unavailable"
    with pytest.raises(
        server_module.AgentError, match="maintenance_candidate_not_approved"
    ):
        server_module._apply_worktree_by_id("repo-one", producer)
    assert lifecycle.snapshot() == before
    assert (producer / "payload.txt").read_text(
        encoding="utf-8"
    ) == "keep on unavailable inventory\n"


def test_temp_apply_rejects_identity_swap_after_archive_without_deleting_either_tree(
    registered_archive_producer, monkeypatch: pytest.MonkeyPatch
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    claim = server_module._claim_worktree_maintenance(
        candidate.binding, now=int(time.time())
    )
    original_archive = maintenance_module.archive_temporary_candidate
    saved = producer.with_name(producer.name + ".saved")

    def archive_then_swap(*args, **kwargs):
        receipt = original_archive(*args, **kwargs)
        producer.rename(saved)
        producer.mkdir(mode=0o700)
        (producer / "replacement.txt").write_text("replacement must survive\n")
        return receipt

    monkeypatch.setattr(
        maintenance_module, "archive_temporary_candidate", archive_then_swap
    )
    with pytest.raises(
        WorktreeLifecycleError, match="maintenance_receipt_binding_mismatch"
    ):
        apply_candidate(
            candidate, lifecycle, policy=policy, claim=claim, now=int(time.time())
        )
    assert (saved / "payload.txt").read_text(
        encoding="utf-8"
    ) == "attested producer output\n"
    assert (producer / "replacement.txt").read_text(
        encoding="utf-8"
    ) == "replacement must survive\n"
    assert any(
        item.claim_id == claim.claim_id
        for item in lifecycle.snapshot().maintenance_claims
    )


def test_temp_apply_restores_name_swapped_tree_before_holding_claim(
    monkeypatch: pytest.MonkeyPatch, registered_archive_producer
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    claim = server_module._claim_worktree_maintenance(
        candidate.binding, now=int(time.time())
    )
    filesystem = maintenance_module.LocalFleetHomeV2Filesystem
    rename = filesystem.rename_noreplace_between_at
    displaced_original = producer.with_name(producer.name + ".original")
    raced = False

    def swap_after_identity_check(
        self, source_parent_fd, source_name, target_parent_fd, target_name
    ):
        nonlocal raced
        if source_name == producer.name and target_name == "temporary" and not raced:
            producer.rename(displaced_original)
            producer.mkdir(mode=0o700)
            (producer / "replacement.txt").write_text("replacement tree\n")
            raced = True
        return rename(
            self, source_parent_fd, source_name, target_parent_fd, target_name
        )

    monkeypatch.setattr(
        filesystem, "rename_noreplace_between_at", swap_after_identity_check
    )
    with pytest.raises(MaintenanceError, match="quarantine_identity_changed"):
        apply_candidate(
            candidate, lifecycle, policy=policy, claim=claim, now=int(time.time())
        )

    assert raced
    assert (displaced_original / "payload.txt").read_text(
        encoding="utf-8"
    ) == "attested producer output\n"
    assert (producer / "replacement.txt").read_text(
        encoding="utf-8"
    ) == "replacement tree\n"
    assert not (producer.parent / ".hive-quarantine" / claim.claim_id).exists()
    assert any(
        item.claim_id == claim.claim_id
        for item in lifecycle.snapshot().maintenance_claims
    )


@pytest.mark.parametrize("source_conflict", [False, True])
def test_temp_handoff_identity_read_failure_restores_or_records_collision_hold(
    monkeypatch: pytest.MonkeyPatch,
    source_conflict: bool,
    registered_archive_producer,
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    claim = server_module._claim_worktree_maintenance(
        candidate.binding, now=int(time.time())
    )
    filesystem = maintenance_module.LocalFleetHomeV2Filesystem
    rename = filesystem.rename_noreplace_between_at
    identity_at = filesystem.identity_at
    displaced_original = producer.with_name(producer.name + ".original")
    moved = False
    injected = False

    def race_rename(self, source_parent_fd, source_name, target_parent_fd, target_name):
        nonlocal moved
        if source_name == producer.name and target_name == "temporary" and not moved:
            producer.rename(displaced_original)
            producer.mkdir(mode=0o700)
            (producer / "replacement.txt").write_text("replacement tree\n")
            result = rename(
                self, source_parent_fd, source_name, target_parent_fd, target_name
            )
            if source_conflict:
                producer.mkdir(mode=0o700)
                (producer / "later.txt").write_text("later occupant\n")
            moved = True
            return result
        return rename(
            self, source_parent_fd, source_name, target_parent_fd, target_name
        )

    def fail_first_quarantine_identity(directory_fd, name):
        nonlocal injected
        if moved and name == "temporary" and not injected:
            injected = True
            raise OSError("fixture identity read failure immediately after rename")
        return identity_at(directory_fd, name)

    monkeypatch.setattr(filesystem, "rename_noreplace_between_at", race_rename)
    monkeypatch.setattr(
        filesystem, "identity_at", staticmethod(fail_first_quarantine_identity)
    )
    with pytest.raises(
        MaintenanceError, match="temporary_quarantine_or_removal_failed"
    ):
        apply_candidate(
            candidate, lifecycle, policy=policy, claim=claim, now=int(time.time())
        )

    assert moved and injected
    assert (displaced_original / "payload.txt").read_text(
        encoding="utf-8"
    ) == "attested producer output\n"
    operation = lifecycle.maintenance_operation_for_recovery(claim)
    if source_conflict:
        quarantined = (
            producer.parent / ".hive-quarantine" / claim.claim_id / "temporary"
        )
        assert (producer / "later.txt").read_text(
            encoding="utf-8"
        ) == "later occupant\n"
        assert (quarantined / "replacement.txt").read_text(
            encoding="utf-8"
        ) == "replacement tree\n"
        evidence = operation["collision_evidence"]
        assert evidence["source_name"] == producer.name
        assert evidence["quarantine_name"] == "temporary"
        assert evidence["moved_inode"] == quarantined.stat().st_ino
        assert evidence["moved_device"] == quarantined.stat().st_dev
    else:
        assert (producer / "replacement.txt").read_text(
            encoding="utf-8"
        ) == "replacement tree\n"
        assert not (producer.parent / ".hive-quarantine" / claim.claim_id).exists()
        assert operation["collision_evidence"] is None


def test_temp_apply_failure_after_quarantine_restores_source_and_releases_claim(
    monkeypatch: pytest.MonkeyPatch, registered_archive_producer
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    claim = server_module._claim_worktree_maintenance(
        candidate.binding, now=int(time.time())
    )
    advance = lifecycle.advance_maintenance_phase

    def fail_after_quarantine(claim_arg, *, phase):
        advance(claim_arg, phase=phase)
        if phase == "quarantined":
            raise OSError("fixture crash after durable quarantine phase")

    monkeypatch.setattr(lifecycle, "advance_maintenance_phase", fail_after_quarantine)
    with pytest.raises(
        MaintenanceError, match="temporary_quarantine_or_removal_failed"
    ):
        apply_candidate(
            candidate, lifecycle, policy=policy, claim=claim, now=int(time.time())
        )
    assert producer.exists()
    assert (producer / "payload.txt").read_text(
        encoding="utf-8"
    ) == "attested producer output\n"
    assert not (producer.parent / ".hive-quarantine" / claim.claim_id).exists()
    assert not lifecycle.snapshot().maintenance_claims


def test_temp_recovery_restores_quarantined_source_after_writer_exit(
    monkeypatch: pytest.MonkeyPatch, registered_archive_producer
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_producer
    original = _file_snapshot(producer)
    claim = lifecycle.claim_maintenance(candidate.binding, now=int(time.time()))
    lifecycle.advance_maintenance_phase(claim, phase="archiving")
    receipt = maintenance_module.archive_temporary_candidate(
        candidate, policy=policy, lifecycle=lifecycle, claim=claim
    )
    lifecycle.record_maintenance_archive(claim, receipt)
    lifecycle.advance_maintenance_phase(claim, phase="quarantine_started")
    quarantine_root = producer.parent / ".hive-quarantine"
    quarantine_root.mkdir(mode=0o700)
    quarantine_claim = quarantine_root / claim.claim_id
    quarantine_claim.mkdir(mode=0o700)
    producer.rename(quarantine_claim / "temporary")
    lifecycle.advance_maintenance_phase(claim, phase="quarantined")
    lifecycle.hold_maintenance_claim(claim)

    with monkeypatch.context() as recovery_patch:
        recovery_patch.setattr(
            lifecycle_module, "_process_is_active", lambda _identity: False
        )
        recovered_claim = (
            maintenance_module._recover_maintenance_claim_under_archive_lock(
                lifecycle, candidate.binding, now=int(time.time())
            )
        )
    restored = maintenance_module.recover_temporary_source_after_hold(
        lifecycle, recovered_claim
    )

    assert restored == producer
    assert _file_snapshot(producer) == original
    assert not quarantine_claim.exists()
    assert not lifecycle.snapshot().maintenance_claims


@pytest.mark.parametrize("source_conflict", [False, True])
def test_temp_recovery_waits_for_crashed_writer_child_lock_and_preserves_inode(
    tmp_path: Path,
    request: pytest.FixtureRequest,
    source_conflict: bool,
    registered_archive_cli_setup,
    registered_archive_owner: OwnerFixture,
) -> None:
    context = multiprocessing.get_context("fork")
    producer, candidate, policy, _lifecycle = registered_archive_cli_setup
    owner = registered_archive_owner
    payload = producer / "payload.txt"
    original_inode = producer.stat(follow_symlinks=False).st_ino
    original_content = payload.read_bytes()
    release_marker = tmp_path / "release-maintenance-lock-child"
    request.addfinalizer(lambda: release_marker.touch(exist_ok=True))
    owner.close()
    writer_recv, writer_send = context.Pipe(duplex=False)
    writer = context.Process(
        target=_temporary_handoff_writer_crashes_with_locked_child,
        args=(
            owner,
            producer,
            candidate,
            policy,
            str(release_marker),
            writer_send,
        ),
    )
    writer.start()
    writer_send.close()
    assert writer_recv.poll(30), "writer did not report its inherited lock child"
    old_pid, child_pid, claim_id, old_revision, old_fence = writer_recv.recv()
    writer.join()
    assert writer.exitcode == 0
    writer_recv.close()

    quarantine_root = producer.parent / ".hive-quarantine"
    quarantine_claim = quarantine_root / claim_id
    quarantined = quarantine_claim / "temporary"
    assert not producer.exists()
    assert quarantined.stat(follow_symlinks=False).st_ino == original_inode
    store = owner.open()
    old_claim = store.snapshot().maintenance_claims[0]
    assert old_claim.owner_process.pid == old_pid
    assert old_claim.revision == old_revision
    assert old_claim.fence == old_fence
    owner.close()

    recovery_recv, recovery_send = context.Pipe(duplex=False)
    recovery = context.Process(
        target=_run_temporary_recovery_cli_process,
        args=(
            owner,
            str(producer),
            policy.archive_root,
            recovery_send,
        ),
    )
    recovery.start()
    recovery_send.close()
    assert recovery_recv.poll(30), (
        "canonical recovery owner did not announce its attempt"
    )
    assert recovery_recv.recv() == "flock_attempting"
    store = owner.open()
    locked_fd = os.open(policy.archive_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(BlockingIOError):
            fcntl.flock(locked_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current_claim = store.snapshot().maintenance_claims[0]
        assert current_claim.owner_process.pid == old_pid
        assert not producer.exists()
        assert quarantined.stat(follow_symlinks=False).st_ino == original_inode

        if source_conflict:
            producer.mkdir(mode=0o700)
            (producer / "occupant.txt").write_text(
                "keep this occupant\n", encoding="utf-8"
            )
        release_marker.write_text("release", encoding="ascii")
        assert recovery_recv.poll(30), "recovery did not finish after lock child exit"
        result = recovery_recv.recv()
        recovery.join()
        assert recovery.exitcode == 0
        fcntl.flock(locked_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(locked_fd, fcntl.LOCK_UN)
    finally:
        release_marker.touch(exist_ok=True)
        os.close(locked_fd)
        if recovery.is_alive():
            recovery.join()
        recovery_recv.close()

    if source_conflict:
        assert result[0] == "cli"
        assert result[1] == 1
        assert json.loads(result[2]) == {
            "error": "maintenance_source_restore_ambiguous"
        }
        assert (producer / "occupant.txt").read_text(
            encoding="utf-8"
        ) == "keep this occupant\n"
        assert quarantined.stat(follow_symlinks=False).st_ino == original_inode
        held = store.snapshot().maintenance_claims[0]
        assert held.claim_id == claim_id
        with store._state.locked():
            document = store._state.read_json_locked(
                PurePosixPath("worktree-lifecycle-v1.json"), max_bytes=1024 * 1024
            )
        operation = next(iter(document["worktrees"].values()))["maintenance_operation"]
        assert operation["phase"] == "recovery_hold"
    else:
        assert result[0] == "cli"
        assert result[1] == 0
        cli_result = json.loads(result[2])
        assert cli_result["phase"] == "source_restored"
        assert producer.stat(follow_symlinks=False).st_ino == original_inode
        assert payload.read_bytes() == original_content
        assert not quarantine_claim.exists()
        assert not store.snapshot().maintenance_claims
        with store._state.locked():
            document = store._state.read_json_locked(
                PurePosixPath("worktree-lifecycle-v1.json"), max_bytes=1024 * 1024
            )
        history = next(iter(document["worktrees"].values()))["maintenance_history"]
        finished = next(row for row in history if row["claim_id"] == claim_id)
        assert finished["outcome"] == "source_restored"
        assert finished["revision"] > old_revision
        assert finished["fence"] > old_fence
    assert child_pid > 0


def test_temp_recover_cli_restores_quarantined_source_by_canonical_owner(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    registered_archive_cli,
) -> None:
    producer, candidate, policy, lifecycle = registered_archive_cli
    original = producer.stat()
    payload = (producer / "payload.txt").read_bytes()
    claim = lifecycle.claim_maintenance(candidate.binding, now=int(time.time()))
    lifecycle.advance_maintenance_phase(claim, phase="archiving")
    receipt = maintenance_module.archive_temporary_candidate(
        candidate, policy=policy, lifecycle=lifecycle, claim=claim
    )
    lifecycle.record_maintenance_archive(claim, receipt)
    lifecycle.advance_maintenance_phase(claim, phase="quarantine_started")
    quarantine_root = producer.parent / ".hive-quarantine"
    quarantine_root.mkdir(mode=0o700)
    quarantine_claim = quarantine_root / claim.claim_id
    quarantine_claim.mkdir(mode=0o700)
    producer.rename(quarantine_claim / "temporary")
    lifecycle.advance_maintenance_phase(claim, phase="quarantined")
    lifecycle.hold_maintenance_claim(claim)

    recover_claim = maintenance_module._recover_maintenance_claim_under_archive_lock

    def recover_dead_writer(*args, **kwargs):
        with patch.object(
            lifecycle_module, "_process_is_active", lambda _identity: False
        ):
            return recover_claim(*args, **kwargs)

    monkeypatch.setattr(
        maintenance_module,
        "_recover_maintenance_claim_under_archive_lock",
        recover_dead_writer,
    )
    exit_code = server_module.main_cli(
        [
            "worktree-maintenance",
            "recover",
            "--repository-id",
            "repo-one",
            "--source",
            str(producer),
        ]
    )

    assert exit_code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["phase"] == "source_restored"
    assert os.path.samestat(original, producer.stat())
    assert (producer / "payload.txt").read_bytes() == payload
    assert not quarantine_claim.exists()
    assert not lifecycle.snapshot().maintenance_claims


@pytest.mark.parametrize(
    ("probe", "reason"),
    [
        ("_mount_id", "source_unavailable"),
        ("_xattrs", "extended_attribute_unavailable"),
    ],
)
def test_manifest_closes_root_when_initial_probe_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: str, reason: str
) -> None:
    opened = []

    def reject_metadata(fd: int) -> None:
        opened.append(fd)
        if probe == "_mount_id":
            raise OSError(errno.EIO, "mount metadata unavailable")
        raise MaintenanceError(reason)

    monkeypatch.setattr(maintenance_module, probe, reject_metadata)
    with pytest.raises(MaintenanceError, match=reason):
        _tree_manifest(tmp_path)

    (fd,) = opened
    with pytest.raises(OSError) as exc_info:
        os.fstat(fd)
    assert exc_info.value.errno == errno.EBADF


def test_manifest_records_posix_acl_and_sparse_extents(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    sparse = source / "sparse.bin"
    with sparse.open("wb") as stream:
        stream.truncate(8 * 1024 * 1024)
        stream.seek(0)
        stream.write(b"head")
        stream.seek(7 * 1024 * 1024)
        stream.write(b"tail")
    acl = subprocess.run(
        ["setfacl", "-m", "u:65534:r--", str(sparse)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if acl.returncode:
        pytest.skip("fixture filesystem does not support POSIX ACLs")

    entries = _tree_manifest(source)
    entry = next(item for item in entries if item["path"] == "sparse.bin")

    assert "system.posix_acl_access" in entry["xattrs"]
    assert entry["sparse_extents"]


def test_manifest_records_security_xattrs(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.write_text("data")
    fd = os.open(source, os.O_RDONLY)
    try:
        attrs = _xattrs(fd)
    finally:
        os.close(fd)
    if "security.selinux" not in attrs:
        pytest.skip("fixture filesystem does not expose a security xattr")
    assert attrs["security.selinux"]


def test_manifest_records_symlink_security_xattrs(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    target = source / "target"
    target.write_text("data")
    link = source / "link"
    link.symlink_to("target")

    try:
        source_xattrs = os.listxattr(link, follow_symlinks=False)
    except OSError as exc:
        if exc.errno not in {errno.ENOTSUP, errno.EOPNOTSUPP}:
            raise
        pytest.skip("fixture filesystem cannot inspect symlink xattrs")
    if "security.selinux" not in source_xattrs:
        pytest.skip("fixture symlink does not carry a security xattr")
    source_value = os.getxattr(link, "security.selinux", follow_symlinks=False)
    entry = next(item for item in _tree_manifest(source) if item["path"] == "link")

    assert entry["xattrs"]["security.selinux"] == base64.b64encode(source_value).decode(
        "ascii"
    )


def test_manifest_records_root_acl_and_xattrs_for_both_trees(tmp_path: Path) -> None:
    worktree = tmp_path / "worktree"
    common = tmp_path / "common"
    worktree.mkdir()
    common.mkdir()
    for root in (worktree, common):
        subprocess.run(
            ["setfacl", "-m", "u:65534:r-x", str(root)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        os.setxattr(root, "user.root-fixture", root.name.encode())

    worktree_root = next(
        item for item in _tree_manifest(worktree) if item["path"] == "."
    )
    common_root = next(item for item in _tree_manifest(common) if item["path"] == ".")

    for entry in (worktree_root, common_root):
        assert entry["kind"] == "directory"
        assert "system.posix_acl_access" in entry["xattrs"]
        assert entry["xattrs"]["user.root-fixture"]


def test_preview_is_read_only_and_protects_missing_lifecycle_age(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    marker = source / "keep.txt"
    marker.write_text("unchanged")
    policy = ProjectPolicy(source, (tmp_path,), tmp_path / "archive")
    before = _file_snapshot(tmp_path)

    preview = scan_candidates((policy,), object(), now=10**12)

    assert _file_snapshot(tmp_path) == before
    assert not preview[0].eligible
    assert "lifecycle_or_source_unavailable" in preview[0].reasons


def test_native_protection_preview_does_not_read_candidate_contents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import the_hive.maintenance as maintenance

    source = tmp_path / "worktree"
    temporary = tmp_path / "producer"
    common = tmp_path / "common"
    admin = common / "worktrees" / "worktree"
    source.mkdir()
    temporary.mkdir()
    admin.mkdir(parents=True)
    git_file = source / ".git"
    commondir_file = admin / "commondir"
    git_file.write_text(f"gitdir: {admin}\n")
    commondir_file.write_text("../..\n")
    info = source.stat()
    binding = WorktreeBinding(
        repository_id="repo:1:1",
        canonical_source_path=source,
        git_common_directory=common,
        device=info.st_dev,
        inode=info.st_ino,
        mount_id=1,
    )
    document = lifecycle_module._empty_document()
    document["native_references"].append({"reference_id": "native-opaque-pending", "created_at": 200})
    tree = lifecycle_module._empty_tree(binding, {"attestation_id": "fixture"})
    tree["use_history"].append({"event": "process_exit_observed", "observed_at": 100})
    tree["temporary_producers"].append({"path": str(temporary), "ended_at": 100})
    document["worktrees"][lifecycle_module._binding_key(binding)] = tree
    lifecycle = WorktreeLifecycleStore(HiveStateStore(tmp_path, read_only=True))
    monkeypatch.setattr(lifecycle, "_owner_entry", lambda *, read_only: nullcontext())
    monkeypatch.setattr(lifecycle, "_read_locked", lambda: document)

    def forbidden(*_args, **_kwargs):
        pytest.fail("The protected preview attempted to inspect candidate contents")

    def reject_git_metadata(method):
        def guarded(path, *args, **kwargs):
            if Path(path) in (git_file, commondir_file):
                pytest.fail(f"The protected preview accessed {path.name}")
            return method(path, *args, **kwargs)
        return guarded

    monkeypatch.setattr(Path, "lstat", reject_git_metadata(Path.lstat))
    monkeypatch.setattr(Path, "open", reject_git_metadata(Path.open))
    monkeypatch.setattr(lifecycle_module, "_git_common_directory", forbidden)
    monkeypatch.setattr(maintenance, "_git_layout", forbidden)
    monkeypatch.setattr(maintenance, "_tree_manifest", forbidden)
    monkeypatch.setattr(maintenance, "_allocated_bytes", forbidden)
    worktree, producer = scan_candidates(
        (ProjectPolicy(source, (tmp_path,), tmp_path / "archive"),),
        lifecycle,
        now=100 + 8 * 86400,
        source_origins=lifecycle.source_origin_snapshot(),
    )
    assert (worktree.source, producer.source) == (source, temporary)
    assert producer.temporary
    for candidate in (worktree, producer):
        assert candidate.binding == binding
        assert candidate.last_use_ended_at == 100
        assert candidate.reasons == ("native_reference_active",)
        assert not candidate.eligible
        assert candidate.source_manifest_sha256 is None


def test_preview_source_origin_snapshot_defers_possible_moves_and_new_registrations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    previous = tmp_path / "previous"
    move_target = tmp_path / "moved"
    alias = tmp_path / "alias"
    new_source = tmp_path / "new"
    previous.mkdir()
    new_source.mkdir()
    old_info = previous.stat()
    binding = WorktreeBinding(
        repository_id="repo:1:1",
        canonical_source_path=previous,
        git_common_directory=tmp_path / "common",
        device=old_info.st_dev,
        inode=old_info.st_ino,
        mount_id=1,
    )
    document = lifecycle_module._empty_document()
    worktrees = document["worktrees"]
    worktrees[lifecycle_module._binding_key(binding)] = lifecycle_module._empty_tree(binding)
    lifecycle = WorktreeLifecycleStore(HiveStateStore(tmp_path, read_only=True))
    monkeypatch.setattr(lifecycle, "_owner_entry", lambda *, read_only: nullcontext())
    monkeypatch.setattr(lifecycle, "_read_locked", lambda: document)
    source_origins = lifecycle.source_origin_snapshot()

    previous.rename(move_target)
    alias.symlink_to(move_target, target_is_directory=True)
    previous.mkdir()
    (previous / ".git").mkdir()
    replacement = replace(binding, inode=previous.stat().st_ino)
    worktrees[lifecycle_module._binding_key(replacement)] = lifecycle_module._empty_tree(
        replacement
    )
    new_info = new_source.stat()
    new_common = new_source / ".git"
    new_common.mkdir()
    new_common_info = new_common.stat()
    new_binding = replace(
        binding,
        canonical_source_path=new_source,
        git_common_directory=new_common,
        device=new_info.st_dev,
        inode=new_info.st_ino,
        mount_id=lifecycle_module._mount_id(new_source),
    )
    worktrees[lifecycle_module._binding_key(new_binding)] = lifecycle_module._empty_tree(
        new_binding,
        {
            "attestation_id": "test-attestation",
            "agent_id": "test-agent",
            "repository_device": 1,
            "repository_inode": 1,
            "worktree_device": new_info.st_dev,
            "worktree_inode": new_info.st_ino,
            "common_git_device": new_common_info.st_dev,
            "common_git_inode": new_common_info.st_ino,
            "creation_generation": "test-generation",
            "created_at_utc": "fixture",
        },
    )
    fresh_lookups = []
    lookup = lifecycle.source_maintenance_status

    def fresh_observation(path):
        fresh_lookups.append(path)
        return lookup(path)

    monkeypatch.setattr(lifecycle, "source_maintenance_status", fresh_observation)
    policies = tuple(
        ProjectPolicy(source, (tmp_path,), tmp_path / "archive")
        for source in (move_target, previous, alias, new_source)
    )
    candidates = scan_candidates(
        policies, lifecycle, now=100, source_origins=source_origins,
    )
    assert fresh_lookups == [move_target, previous]
    assert [candidate.reasons for candidate in candidates] == [
        ("worktree_origin_unattested",),
        ("lifecycle_or_source_unavailable",),
        ("lifecycle_or_source_unavailable",),
        ("worktree_origin_unattested",),
    ]
    assert all(
        not candidate.eligible and candidate.binding is None for candidate in candidates
    )

    reads = []

    def read_document():
        reads.append(document)
        return document

    monkeypatch.setattr(lifecycle, "_read_locked", read_document)
    (fresh,) = scan_candidates(policies[-1:], lifecycle, now=100)
    assert len(reads) == 1
    (next_preview,) = scan_candidates(
        policies[-1:], lifecycle, now=100, source_origins=lifecycle.source_origin_snapshot(),
    )
    assert fresh_lookups == [move_target, previous, new_source, new_source]
    assert fresh.binding == next_preview.binding == new_binding


@pytest.mark.parametrize(
    ("use", "expected_reasons"),
    (
        (WorktreeUseStatus(None, False, False), ("runtime_end_evidence_unavailable",)),
        (
            WorktreeUseStatus(None, True, False),
            ("runtime_end_evidence_unavailable", "worktree_in_use"),
        ),
        (
            WorktreeUseStatus(None, False, True),
            ("runtime_end_evidence_unavailable", "maintenance_claim_active"),
        ),
        (WorktreeUseStatus(10 * 86400 - 1, False, False), ("below_inactivity_threshold",)),
        (WorktreeUseStatus(10 * 86400 + 1, False, False), ("runtime_end_time_in_future",)),
    ),
)
def test_preview_defers_tree_reads_for_protected_or_recent_worktrees(
    tmp_path, monkeypatch, use, expected_reasons,
):
    source = tmp_path / "worktree"
    source.mkdir()
    binding = SimpleNamespace(
        canonical_source_path=source, git_common_directory=tmp_path / "common",
    )
    lifecycle = SimpleNamespace(
        binding_for_source=lambda _path: binding,
        use_status=lambda _binding: use,
        temporary_producers=lambda _binding: (),
    )

    def forbidden(*_args, **_kwargs):
        pytest.fail("the preview read files from a worktree it had already ruled out")

    for member in ("_git_layout", "_tree_manifest", "_allocated_bytes"):
        monkeypatch.setattr(maintenance_module, member, forbidden)
    (preview,) = scan_candidates(
        (ProjectPolicy(source, (tmp_path,), tmp_path / "archive"),),
        lifecycle,
        now=10 * 86400,
    )

    assert preview.eligible is False
    assert preview.reasons == expected_reasons
    assert preview.allocated_bytes is preview.source_identity is preview.source_manifest_sha256 is None


@pytest.mark.parametrize("with_snapshot", (False, True))
@pytest.mark.parametrize(
    ("age", "allocated", "expected_reason"),
    (
        (5 * 86400, 1, "inactive_5_days"),
        (3 * 86400, 10 * 1024**3, "large_inactive_3_days"),
        (3 * 86400, 10 * 1024**3 - 1, "below_inactivity_threshold"),
    ),
)
def test_preview_uses_exact_age_and_allocated_size_thresholds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    age: int,
    allocated: int,
    expected_reason: str,
    with_snapshot: bool,
) -> None:
    import the_hive.maintenance as maintenance

    source = tmp_path / "worktree"
    source.mkdir()
    common = tmp_path / "common"
    common.mkdir()
    binding = SimpleNamespace(
        canonical_source_path=source,
        git_common_directory=common,
    )
    lifecycle = SimpleNamespace(
        binding_for_source=lambda path: binding,
        use_status=lambda _binding: WorktreeUseStatus(100, False, False),
    )
    monkeypatch.setattr(
        maintenance, "_git_layout", lambda path, bound: (common, "worktrees/x")
    )
    monkeypatch.setattr(maintenance, "_tree_manifest", lambda path, **kwargs: [])
    monkeypatch.setattr(maintenance, "_allocated_bytes", lambda path, entries: allocated)
    source_origins = (
        WorktreeSourceOriginSnapshot(frozenset({source}), frozenset())
        if with_snapshot else None
    )
    preview = scan_candidates(
        (ProjectPolicy(source, (tmp_path,), tmp_path / "archive"),),
        lifecycle,
        now=100 + age,
        source_origins=source_origins,
    )[0]

    assert preview.eligible is (expected_reason != "below_inactivity_threshold")
    assert expected_reason in preview.reasons


@pytest.mark.parametrize("active_field", ("active_use", "maintenance_claim"))
def test_old_end_history_does_not_override_current_lifecycle_exclusions(
    registered_archive_owner: OwnerFixture,
    active_field: str,
) -> None:
    owner = registered_archive_owner
    binding, lifecycle = owner.binding, owner.store
    source = binding.canonical_source_path
    project = owner.runtime.repositories.get("repo-one")
    lifecycle._record_created_worktree(binding, owner.attestation)
    started = int(time.time()) - 31 * 86400
    _finish_fixture_use(lifecycle, binding, now=started)
    assert lifecycle.last_use_ended_at(binding) is not None
    if active_field == "active_use":
        lifecycle.begin_use(
            binding,
            principal_id="principal.fixture",
            session_id="session.active",
            assignment_id="assignment.active",
            now=started + 5,
        )
        reason = "worktree_in_use"
    else:
        lifecycle.claim_maintenance(binding, now=started + 5)
        reason = "maintenance_claim_active"

    preview = scan_candidates(
        (ProjectPolicy(source, (source.parent,), project.project_container / ".hive" / "archives"),),
        lifecycle,
        now=int(time.time()),
    )[0]

    assert reason in preview.reasons
    assert not preview.eligible


def test_unattested_archive_candidate_cannot_touch_source_or_existing_archive(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "keep.txt").write_text("source")
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    old_archive = archive_root / "prior.zip"
    old_archive.write_bytes(b"old receipt")
    foreign_verify = archive_root / "foreign.verify"
    foreign_verify.mkdir()
    (foreign_verify / "keep").write_text("foreign")
    policy = ProjectPolicy(source, (tmp_path,), archive_root)
    candidate = scan_candidates((policy,), object(), now=1)[0]
    before = _file_snapshot(tmp_path)

    with pytest.raises(MaintenanceError, match="candidate_not_eligible"):
        _archive_candidate(
            candidate,
            policy=ProjectPolicy(candidate.source, (tmp_path,), archive_root),
            lifecycle=object(),
        )

    assert _file_snapshot(tmp_path) == before
    assert old_archive.read_bytes() == b"old receipt"


def test_forged_eligible_boolean_does_not_open_archive_writer(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "keep.txt").write_text("source")
    archive_root = tmp_path / "archive"
    candidate = MaintenanceCandidate(source, (), True)

    with pytest.raises(MaintenanceError, match="candidate_not_eligible"):
        _archive_candidate(
            candidate,
            policy=ProjectPolicy(candidate.source, (tmp_path,), archive_root),
            lifecycle=object(),
        )

    assert not archive_root.exists()
    assert (source / "keep.txt").read_text() == "source"


def test_ineligible_linked_git_worktree_remains_untouched(
    tmp_path: Path,
) -> None:
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q")
    _git(origin, "config", "user.email", "test@example.invalid")
    _git(origin, "config", "user.name", "Fixture")
    (origin / ".gitignore").write_text("ignored.dat\n")
    (origin / "tracked.txt").write_text("base\n")
    _git(origin, "add", ".")
    _git(origin, "commit", "-qm", "base")
    work = tmp_path / "work"
    _git(origin, "worktree", "add", "-qb", "fixture", str(work))
    (work / "staged.txt").write_text("staged\n")
    _git(work, "add", "staged.txt")
    (work / "tracked.txt").write_text("unstaged\n")
    (work / "untracked.txt").write_text("untracked\n")
    (work / "ignored.dat").write_text("ignored\n")
    _git(work, "config", "maintenance.fixture", "preserved")
    status = _git(work, "status", "--porcelain")
    head = _git(work, "rev-parse", "HEAD")
    index = (origin / ".git" / "worktrees" / work.name / "index").read_bytes()
    policy = ProjectPolicy(work, (tmp_path,), tmp_path / "archive")
    candidate = scan_candidates((policy,), object(), now=1)[0]
    before = _file_snapshot(tmp_path)

    with pytest.raises(MaintenanceError, match="candidate_not_eligible"):
        _archive_candidate(candidate, policy=policy, lifecycle=object())

    assert _file_snapshot(tmp_path) == before
    assert _git(work, "status", "--porcelain") == status
    assert _git(work, "rev-parse", "HEAD") == head
    assert (origin / ".git" / "worktrees" / work.name / "index").read_bytes() == index
    assert not policy.archive_root.exists()


def test_invalid_restore_receipt_preserves_existing_and_missing_targets(
    tmp_path: Path,
) -> None:
    archive_path = tmp_path / "existing.zip"
    archive_path.write_bytes(b"untrusted fixture")
    receipt = ArchiveReceipt(archive_path, "0" * 64, 1)
    destination = tmp_path / "existing"
    destination.mkdir()
    foreign = destination / "keep"
    foreign.write_text("foreign")
    missing_destination = tmp_path / "missing"

    with pytest.raises(MaintenanceError, match="archive_identity_invalid"):
        restore_archive(receipt, destination)
    with pytest.raises(MaintenanceError, match="archive_identity_invalid"):
        restore_archive(receipt, missing_destination)

    assert archive_path.read_bytes() == b"untrusted fixture"
    assert foreign.read_text() == "foreign"
    assert not missing_destination.exists()


def test_restore_rejects_manifest_gitdir_escape_before_any_write(
    tmp_path: Path,
) -> None:
    archive_dir = tmp_path / "untrusted-archive"
    archive_dir.mkdir(mode=0o700)
    os.chmod(archive_dir, 0o700)
    for name in ("worktree.tar", "git-common.tar"):
        with tarfile.open(archive_dir / name, "w"):
            pass
    archives = {
        name: hashlib.sha256((archive_dir / name).read_bytes()).hexdigest()
        for name in ("worktree.tar", "git-common.tar")
    }
    manifest = {
        "format": 1,
        "gitdir": "../../escape",
        "source_entries": [],
        "common_entries": [],
        "archives": archives,
    }
    raw_manifest = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    )
    (archive_dir / "manifest.json").write_bytes(raw_manifest)
    info = archive_dir.stat()
    receipt = ArchiveReceipt(
        archive_dir,
        hashlib.sha256(raw_manifest).hexdigest(),
        0,
        info.st_dev,
        info.st_ino,
    )
    escape = tmp_path / "escape"
    escape.mkdir()
    destination = tmp_path / "restored"

    with pytest.raises(MaintenanceError, match="archive_gitdir_invalid"):
        restore_archive(receipt, destination)

    assert list(escape.iterdir()) == []
    assert not destination.exists()


def test_git_config_validator_blocks_fsmonitor_commands(tmp_path: Path) -> None:
    import the_hive.maintenance as maintenance

    config = tmp_path / "config"
    marker = tmp_path / "fsmonitor-ran"
    subprocess.run(
        ["git", "config", "--file", str(config), "core.fsmonitor", f"!touch {marker}"],
        check=True,
    )
    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(MaintenanceError, match="archive_git_config_unsafe"):
            maintenance._validate_git_config_at(directory_fd, "config")
    finally:
        os.close(directory_fd)

    assert not marker.exists()


def test_restore_validates_real_linked_worktree_config_before_git_status(
    tmp_path: Path,
) -> None:
    import the_hive.maintenance as maintenance

    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q")
    _git(origin, "config", "user.email", "fixture@example.invalid")
    _git(origin, "config", "user.name", "Fixture")
    (origin / "tracked.txt").write_text("base\n")
    _git(origin, "add", ".")
    _git(origin, "commit", "-qm", "base")
    worktree = tmp_path / "worktree"
    _git(origin, "worktree", "add", "-qb", "fixture", str(worktree))
    common, gitdir = maintenance._git_layout(worktree, None)
    expected_status, head, index_digest = maintenance._git_status(worktree)
    marker = tmp_path / "fsmonitor-ran"
    _git(origin, "config", "core.fsmonitor", f"! touch {marker}")

    archive_dir = tmp_path / "archive"
    archive_dir.mkdir(mode=0o700)
    os.chmod(archive_dir, 0o700)

    worktree_fd = os.open(worktree, os.O_RDONLY | os.O_DIRECTORY)
    common_fd = os.open(common, os.O_RDONLY | os.O_DIRECTORY)
    try:
        maintenance._tar_create(
            worktree_fd, archive_dir / "worktree.tar", exclude_git=True
        )
        maintenance._tar_create(
            common_fd, archive_dir / "git-common.tar", exclude_git=False
        )
    finally:
        os.close(worktree_fd)
        os.close(common_fd)
    source_entries = maintenance._tree_manifest(worktree, skip_git=True)
    common_entries = maintenance._tree_manifest(common)
    source_info = worktree.stat()
    common_info = common.stat()
    manifest = {
        "format": 1,
        "source": str(worktree),
        "source_device": source_info.st_dev,
        "source_inode": source_info.st_ino,
        "source_mode": source_info.st_mode & 0o7777,
        "source_mtime_ns": source_info.st_mtime_ns,
        "git_common_device": common_info.st_dev,
        "git_common_inode": common_info.st_ino,
        "gitdir": gitdir,
        "git_status": expected_status,
        "git_head": head,
        "git_index_sha256": index_digest,
        "source_entries": source_entries,
        "common_entries": common_entries,
        "archives": {
            name: hashlib.sha256((archive_dir / name).read_bytes()).hexdigest()
            for name in ("worktree.tar", "git-common.tar")
        },
    }
    raw_manifest = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    )
    (archive_dir / "manifest.json").write_bytes(raw_manifest)
    archive_info = archive_dir.stat()
    receipt = ArchiveReceipt(
        archive_dir,
        hashlib.sha256(raw_manifest).hexdigest(),
        len(source_entries) + len(common_entries),
        archive_info.st_dev,
        archive_info.st_ino,
    )
    destination = tmp_path / "restored-bundle"

    with pytest.raises(MaintenanceError, match="archive_git_config_unsafe"):
        restore_archive(receipt, destination)

    assert not marker.exists()
    assert not destination.exists()
    assert not list(tmp_path.glob(".restore-*"))


def test_restore_rejects_tar_symlink_escape_before_extraction(tmp_path: Path) -> None:
    import the_hive.maintenance as maintenance

    archive_dir = tmp_path / "untrusted-archive"
    archive_dir.mkdir(mode=0o700)
    os.chmod(archive_dir, 0o700)
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / "escape-link").symlink_to("../../outside")
    common = tmp_path / "common"
    gitdir = common / "worktrees" / "fixture"
    gitdir.mkdir(parents=True)
    (gitdir / "gitdir").write_text("/unused/.git\n")
    with tarfile.open(archive_dir / "worktree.tar", "w") as bundle:
        bundle.add(worktree, arcname=".")
    with tarfile.open(archive_dir / "git-common.tar", "w") as bundle:
        bundle.add(common, arcname=".")
    manifest = {
        "format": 1,
        "gitdir": "worktrees/fixture",
        "source_entries": maintenance._tree_manifest(worktree, skip_git=True),
        "common_entries": maintenance._tree_manifest(common),
        "archives": {
            name: hashlib.sha256((archive_dir / name).read_bytes()).hexdigest()
            for name in ("worktree.tar", "git-common.tar")
        },
    }
    raw_manifest = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    )
    (archive_dir / "manifest.json").write_bytes(raw_manifest)
    info = archive_dir.stat()
    receipt = ArchiveReceipt(
        archive_dir,
        hashlib.sha256(raw_manifest).hexdigest(),
        len(manifest["source_entries"]) + len(manifest["common_entries"]),
        info.st_dev,
        info.st_ino,
    )
    destination = tmp_path / "restored"

    with pytest.raises(MaintenanceError, match="archive_symlink_target_escape"):
        restore_archive(receipt, destination)

    assert not destination.exists()


def test_apply_candidate_requires_a_live_lifecycle_claim(tmp_path: Path) -> None:
    policy = ProjectPolicy(tmp_path, (tmp_path,), tmp_path / "archive")
    candidate = scan_candidates((policy,), object(), now=1)[0]
    with pytest.raises(MaintenanceError, match="maintenance_claim_unavailable"):
        apply_candidate(candidate, object(), policy=policy, claim=object(), now=1)


def test_apply_refuses_open_fd_write_after_archive_verification(
    registered_archive_worktree,
) -> None:
    candidate, policy, lifecycle = registered_archive_worktree
    source = candidate.source
    tracked = source / "baseline.txt"
    claim = server_module._claim_worktree_maintenance(candidate.binding, now=int(time.time()))
    with tracked.open("ab"):
        with pytest.raises(MaintenanceError, match="maintenance_open_reference_active"):
            apply_candidate(candidate, lifecycle, policy=policy, claim=claim, now=int(time.time()))
        assert tracked.read_bytes() == b"baseline\n"
        with pytest.raises(WorktreeLifecycleError, match="maintenance_operation_incomplete"):
            lifecycle.finish_maintenance(claim, outcome="incorrectly-finished")
        with pytest.raises(WorktreeLifecycleError, match="maintenance_recovery_hold"):
            lifecycle.maintenance_operation_for_claim(claim)


def test_apply_holds_when_proc_reference_inventory_is_incomplete(
    monkeypatch: pytest.MonkeyPatch, registered_archive_worktree
) -> None:
    candidate, policy, lifecycle = registered_archive_worktree
    claim = server_module._claim_worktree_maintenance(candidate.binding, now=int(time.time()))
    original_scandir = os.scandir

    def unreadable_own_fd_dir(path):
        if path == f"/proc/{os.getpid()}/fd":
            raise PermissionError("fixture inventory unavailable")
        return original_scandir(path)

    monkeypatch.setattr(os, "scandir", unreadable_own_fd_dir)
    with pytest.raises(MaintenanceError, match="maintenance_reference_inventory_unavailable"):
        apply_candidate(candidate, lifecycle, policy=policy, claim=claim, now=int(time.time()))
    assert candidate.source.exists()
    with pytest.raises(WorktreeLifecycleError, match="maintenance_recovery_hold"):
        lifecycle.maintenance_operation_for_claim(claim)


def test_linked_worktree_archive_restores_after_original_cross_fs_fixture_is_removed(
    tmp_path: Path, archive_owner,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    archive_root = project / ".hive-archive"
    with _other_filesystem_tempdir(project, prefix="hive-maintenance-source-") as raw:
        source_parent = Path(raw)
        origin = project / "repo"
        origin.mkdir()
        _git(origin, "init", "-qb", "main")
        remote = "https://github.com/example/cross-fs-fixture.git"
        _git(origin, "remote", "add", "origin", remote)
        _git(origin, "config", "user.email", "test@example.invalid")
        _git(origin, "config", "user.name", "Fixture")
        (origin / ".gitignore").write_text("ignored.dat\n")
        (origin / "tracked.txt").write_text("base\n")
        _git(origin, "add", ".")
        _git(origin, "commit", "-qm", "base")
        source = source_parent / "worktree"
        _git(origin, "worktree", "add", "-qb", "fixture", str(source))
        other_worktree = project / "other-worktree"
        _git(origin, "worktree", "add", "-qb", "other", str(other_worktree))
        (other_worktree / "other-only.txt").write_text("other worktree stays\n")
        _git(other_worktree, "add", "other-only.txt")
        other_status = _git(other_worktree, "status", "--porcelain")
        other_head = _git(other_worktree, "rev-parse", "HEAD")
        other_gitdir = (
            other_worktree
            / (other_worktree / ".git")
            .read_text(encoding="utf-8")
            .strip()
            .removeprefix("gitdir: ")
        ).resolve(strict=True)
        attestation = HeadlessWriteScopeStore(tmp_path / "origin-evidence").create(
            "fixture", source.resolve(), source.resolve(), base_ref=None
        )
        common = Path(
            _git(source, "rev-parse", "--path-format=absolute", "--git-common-dir")
        )
        for root, label in ((source, b"worktree"), (common, b"common")):
            subprocess.run(
                ["setfacl", "-m", "u:65534:r-x", str(root)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            os.setxattr(root, "user.root-fixture", label)
        (source / "staged.txt").write_text("staged\n")
        _git(source, "add", "staged.txt")
        (source / "tracked.txt").write_text("unstaged\n")
        (source / "untracked.txt").write_text("untracked\n")
        (source / "ignored.dat").write_text("ignored\n")
        subprocess.run(
            ["setfacl", "-m", "u:65534:r--", str(source / "tracked.txt")],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        os.setxattr(source / "tracked.txt", "user.maintenance-fixture", b"preserved")
        (source / "tracked-link").symlink_to("tracked.txt")
        with (source / "sparse.dat").open("wb") as stream:
            stream.truncate(8 * 1024 * 1024)
            stream.seek(0)
            stream.write(b"head")
            stream.seek(7 * 1024 * 1024)
            stream.write(b"tail")
        _git(source, "config", "maintenance.fixture", "preserved")
        original_status = _git(
            source,
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignored=matching",
        )
        original_head = _git(source, "rev-parse", "HEAD")
        index_path = Path(
            _git(source, "rev-parse", "--path-format=absolute", "--git-path", "index")
        )
        if not index_path.is_absolute():
            index_path = source / index_path
        original_index = index_path.read_bytes()
        original_files = _file_snapshot(source)
        original_manifest = _tree_manifest(source, skip_git=True)
        original_common_manifest = _tree_manifest(common)
        original_root = source.stat()
        assert os.stat(source).st_dev != os.stat(project).st_dev

        binding = WorktreeBinding.from_creation_attestation(attestation)
        owner = archive_owner(repositories=[{
            "repo_id": "cross-fs-fixture", "remote_identity": remote, "default_branch": "main",
            "config_digest": "sha256:" + "a" * 64, "project_container": str(project),
        }])
        lifecycle = owner.store
        lifecycle._record_created_worktree(binding, attestation)
        ended_at = int(time.time()) - 31 * 86400
        _finish_fixture_use(lifecycle, binding, now=ended_at)
        policy = ProjectPolicy(source, (source_parent, project), archive_root)
        candidate = scan_candidates((policy,), lifecycle, now=int(time.time()))[0]
        assert candidate.eligible
        assert candidate.binding == binding
        (source / "ignored.dat").write_text("changed after preview\n")
        with pytest.raises(MaintenanceError, match="candidate_stale_or_unbound"):
            _archive_candidate(candidate, policy=policy, lifecycle=lifecycle)
        assert not archive_root.exists()
        (source / "ignored.dat").write_text("ignored\n")
        original_manifest = _tree_manifest(source, skip_git=True)
        candidate = scan_candidates((policy,), lifecycle, now=int(time.time()))[0]
        assert candidate.eligible
        with patch(
            "the_hive.maintenance.os.statvfs",
            return_value=SimpleNamespace(f_blocks=1, f_frsize=4096, f_bavail=0),
        ):
            with pytest.raises(MaintenanceError, match="archive_space_unavailable"):
                _archive_candidate(candidate, policy=policy, lifecycle=lifecycle)
        assert not archive_root.exists()
        candidate = scan_candidates((policy,), lifecycle, now=int(time.time()))[0]
        gitdir_text = (source / ".git").read_text(encoding="utf-8").strip()
        gitdir = (source / gitdir_text.removeprefix("gitdir: ")).resolve(strict=True)
        swapped_gitdir = gitdir.with_name("fixture-swapped")
        gitdir.rename(swapped_gitdir)
        assert not scan_candidates((policy,), lifecycle, now=int(time.time()))[
            0
        ].eligible
        swapped_gitdir.rename(gitdir)
        swapped_source = source.with_name("worktree-swapped")
        source.rename(swapped_source)
        with pytest.raises(WorktreeLifecycleError):
            lifecycle.claim_maintenance(binding, now=int(time.time()))
        assert not source.exists()
        swapped_source.rename(source)
        candidate = scan_candidates((policy,), lifecycle, now=int(time.time()))[0]
        assert candidate.eligible
        receipt = _archive_candidate(candidate, policy=policy, lifecycle=lifecycle)
        assert receipt.entry_count > 0
        assert receipt.archive.is_dir()
        assert list(archive_root.iterdir()) == [receipt.archive]
        assert source.is_dir()
        assert other_worktree.is_dir()
        assert _git(other_worktree, "status", "--porcelain") == other_status
        assert _git(other_worktree, "rev-parse", "HEAD") == other_head
        assert other_gitdir.is_dir()
        assert (common / "objects").is_dir()
        assert lifecycle.snapshot().maintenance_claims == ()
        context = multiprocessing.get_context("fork")
        results = context.Queue()
        restores = [
            context.Process(
                target=_restore_worker,
                args=(receipt, project / f"parallel-restore-{index}", results),
            )
            for index in range(2)
        ]
        for process in restores:
            process.start()
        restored_paths = [results.get() for _ in restores]
        for process in restores:
            process.join()
            assert process.exitcode == 0
        assert set(restored_paths) == {
            (project / "parallel-restore-0" / "worktree").as_posix(),
            (project / "parallel-restore-1" / "worktree").as_posix(),
        }
        denied_restore = project / "restore-no-space"
        with patch(
            "the_hive.maintenance.shutil.disk_usage",
            return_value=SimpleNamespace(total=1, used=1, free=0),
        ):
            with pytest.raises(MaintenanceError, match="restore_space_unavailable"):
                restore_archive(receipt, denied_restore)
        assert not denied_restore.exists()

        owner.close()
        _git(origin, "worktree", "remove", "--force", str(other_worktree))
        shutil.rmtree(origin)
        restored_bundle = project / "restored-bundle"
        destination = restore_archive(receipt, restored_bundle)
        assert {path.name for path in restored_bundle.iterdir()} == {
            "worktree",
            "git-common",
        }
        assert not list(project.glob(".restored-bundle.git-common-*"))

        restored_index_path = Path(
            _git(
                destination,
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "index",
            )
        )
        if not restored_index_path.is_absolute():
            restored_index_path = destination / restored_index_path
        assert restored_index_path.read_bytes() == original_index
        restored_root = destination.stat()
        assert restored_root.st_mode & 0o7777 == original_root.st_mode & 0o7777
        assert restored_root.st_mtime_ns == original_root.st_mtime_ns
        assert (
            _git(
                destination,
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignored=matching",
            )
            == original_status
        )
        assert _git(destination, "rev-parse", "HEAD") == original_head
        assert _git(destination, "config", "maintenance.fixture") == "preserved"
        assert _tree_manifest(destination, skip_git=True) == original_manifest
        restored_common_fd = os.open(
            restored_bundle / "git-common", os.O_RDONLY | os.O_DIRECTORY
        )
        try:
            _verify_root_metadata(restored_common_fd, original_common_manifest[0])
        finally:
            os.close(restored_common_fd)
        assert {
            path: value
            for path, value in _file_snapshot(destination).items()
            if path != ".git" and not path.startswith(".hive-git-common/")
        } == {path: value for path, value in original_files.items() if path != ".git"}
