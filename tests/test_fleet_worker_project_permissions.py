import os
import json
from contextlib import contextmanager
from dataclasses import replace
from pathlib import PurePosixPath
import stat
from types import SimpleNamespace

import pytest

from the_hive import fleet_worker_project_permissions as permissions
from the_hive import fleet_v1_boot_owner, worktree_lifecycle
from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
from the_hive.runtime_process import WorkerServiceScopeIdentity
from the_hive.worktree_lifecycle import RuntimeProcessIdentity, UseLease, WorktreeBinding, _current_process_identity


def _entry(tag, rights, who=permissions._NO_ID):
    return permissions._ACL_ENTRY.pack(tag, rights, who)


def test_broker_acl_preserves_previously_effective_named_permissions():
    original = permissions._ACL_VERSION + b"".join((
        _entry(permissions._USER_OBJ, 6), _entry(permissions._USER, 7, 10010),
        _entry(permissions._GROUP_OBJ, 7), _entry(permissions._GROUP, 7, 10011),
        _entry(permissions._MASK, 4), _entry(permissions._OTHER, 0),
    ))
    prepared, mode = permissions._broker_acl(original, 0o640, 10012, 6)
    entries = {(tag, who): rights for tag, rights, who in permissions._ACL_ENTRY.iter_unpack(prepared[4:])}
    assert mode == 0o660
    assert entries[(permissions._GROUP, 10012)] == 6
    assert entries[(permissions._USER, 10010)] == 4
    assert entries[(permissions._GROUP, 10011)] == 4
    assert entries[(permissions._GROUP_OBJ, permissions._NO_ID)] == 4
    assert entries[(permissions._MASK, permissions._NO_ID)] == 6


@pytest.mark.parametrize("kind", ["directory", "file"])
def test_worker_applies_and_restores_only_planned_project_permissions(monkeypatch, tmp_path, kind):
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    root = tmp_path / "source"
    root.mkdir(mode=0o700)
    editable = root / "editable"
    editable.mkdir(mode=0o700)
    child = editable / "file"
    child.write_text("unchanged")
    private = root / "private"
    private.touch(mode=0o600)
    for path in (root, editable, child, private):
        os.setxattr(path, permissions._LABEL, b"old-label\0")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        original_root_acl = permissions._read_acl(descriptor)
        writable = editable if kind == "directory" else child
        scope, current = writable.stat(), root.stat()
        write_root = writable.relative_to(root)
        workspace = NativeWorkerWorkspace(
            "/run/hive-project", ((f"/run/hive-project/{write_root}", scope.st_dev, scope.st_ino, kind),),
            root, (current.st_dev, current.st_ino), source_fd=descriptor,
        )
        plan = workspace.permission_plan(10012, "c1,c9")
        protected = next(entry for entry in plan if entry.path == PurePosixPath("private"))
        assert protected.acl == protected.original_acl
        assert protected.mode == protected.original_mode == 0o600

        permissions.apply_worker_project_permissions(descriptor, plan)
        permissions.apply_worker_project_permissions(descriptor, plan)
        root_acl = os.getxattr(root, permissions._ACL)
        assert _entry(permissions._GROUP, 5, 10012) in root_acl[4:]
        assert stat.S_IMODE(root.stat().st_mode) == 0o750
        assert os.getxattr(root, permissions._LABEL) == b"system_u:object_r:the_hive_review_project_t:s0:c1,c9\0"
        child_label = "the_hive_agent_home_t" if kind == "directory" else "the_hive_worker_project_file_t"
        assert os.getxattr(child, permissions._LABEL) == f"system_u:object_r:{child_label}:s0:c1,c9\0".encode()
        if kind == "file":
            assert os.getxattr(editable, permissions._LABEL) == b"system_u:object_r:the_hive_review_project_t:s0:c1,c9\0"
            assert _entry(permissions._GROUP, 1, 10012) in os.getxattr(editable, permissions._ACL)[4:]
            assert stat.S_IMODE(editable.stat().st_mode) == 0o710
        assert os.getxattr(private, permissions._LABEL) == b"system_u:object_r:the_hive_review_project_t:s0:c1,c9\0"
        assert os.getxattr(child, permissions._ACL) == next(entry.acl for entry in plan if entry.path.name == "file")
        assert stat.S_IMODE(private.stat().st_mode) == 0o600

        physical_xattr = os.getxattr

        def test_xattr(path, name, *args, **kwargs):
            return physical_xattr(path, permissions._LABEL if name == "security.selinux" else name, *args, **kwargs)

        from the_hive.fleet_home_broker_protocol import WORKER_WORKSPACE_PATH
        from the_hive.worktree_lifecycle import UseLease, WorktreeBinding, _current_process_identity

        binding = WorktreeBinding(
            "repo-fixture", root, root, current.st_dev, current.st_ino,
            permissions.LocalFleetHomeV2Filesystem.mount_id(descriptor),
        )
        lease = UseLease(
            "lease-fixture", binding, "dw-" + "7" * 32, "session-fixture", "assignment-fixture",
            1, 2, _current_process_identity(), None, None, 1,
        )
        with monkeypatch.context() as scoped:
            scoped.setattr(os, "getxattr", test_xattr)
            resumed = NativeWorkerWorkspace.from_project_view(lease, plan, "c1,c9", descriptor)
        assert resumed.write_roots == ((f"{WORKER_WORKSPACE_PATH}/{write_root}", scope.st_dev, scope.st_ino, kind),)
        assert resumed.source_fd is None

        if kind == "file":
            permissions._return_worker_files(
                descriptor, plan, permissions.worker_project_write_labels("c1,c9"), (61798, 61798),
            )
        else:
            permissions.apply_worker_project_permissions(descriptor, plan, restore=True)
        permissions.apply_worker_project_permissions(descriptor, plan, restore=True)
        assert permissions._read_acl(descriptor) == original_root_acl
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
        assert stat.S_IMODE(editable.stat().st_mode) == 0o700
        assert os.getxattr(child, permissions._LABEL) == b"old-label\0"
        assert child.read_text() == "unchanged"
        assert stat.S_IMODE(child.stat().st_mode) == next(
            entry.original_mode for entry in plan if entry.path.name == "file"
        )
    finally:
        os.close(descriptor)


def test_worker_permission_plan_rejects_files_hardlinked_outside_the_view(monkeypatch, tmp_path):
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    root = tmp_path / "source"
    root.mkdir()
    os.setxattr(root, permissions._LABEL, b"old-label\0")
    outside = tmp_path / "outside"
    outside.write_text("retained")
    child = root / "shared"
    os.link(outside, child)
    target = child.stat()
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(permissions.WorkerProjectPermissionError, match="inode_unsupported"):
            permissions.plan_worker_project_permissions(
                descriptor, (("shared", target.st_dev, target.st_ino, "file"),), 10012, "c1,c9",
            )
        assert outside.read_text() == "retained"
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("missing", ("_birth_ns", "_inode_generation"))
def test_worker_rejects_a_project_without_return_identity_before_applying_permissions(
    monkeypatch, tmp_path, missing,
):
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    root = tmp_path / "source"
    root.mkdir()
    child = root / "editable"
    child.touch(mode=0o600)
    for path in (root, child):
        os.setxattr(path, permissions._LABEL, b"old-label\0")
    target = child.stat()
    monkeypatch.setattr(permissions, missing, lambda _fd: None)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(permissions.WorkerProjectPermissionError, match="return_identity_unavailable"):
            permissions.plan_worker_project_permissions(
                descriptor, (("editable", target.st_dev, target.st_ino, "file"),), 10012, "c1,c9",
            )
        assert os.getxattr(child, permissions._LABEL) == b"old-label\0"
        assert stat.S_IMODE(child.stat().st_mode) == 0o600
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("inherit_group", (False, True))
def test_worker_returns_moved_deleted_and_created_files_in_the_write_scope(tmp_path, monkeypatch, inherit_group):
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    root = tmp_path / "source"
    editable = root / "editable"
    editable.mkdir(parents=True)
    if inherit_group:
        editable.chmod(0o2755)
    original, deleted, protected = editable / "old", editable / "deleted", root / "protected"
    for path in (original, deleted, protected):
        path.write_text("original")
    for path in (root, editable, original, deleted, protected):
        os.setxattr(path, permissions._LABEL, b"old-label\0")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        target = editable.stat()
        plan = permissions.plan_worker_project_permissions(
            descriptor, (("editable", target.st_dev, target.st_ino, "directory"),), 10012, "c1,c9",
        )
        permissions.apply_worker_project_permissions(descriptor, plan)
        moved = editable / "renamed"
        original.rename(moved)
        deleted.unlink()
        child = editable / "new"
        child.write_text("new content")
        label = b"system_u:object_r:the_hive_agent_home_t:s0:c1,c9"
        os.setxattr(child, permissions._LABEL, label + b"\0")
        worker_inode = child.stat().st_ino
        worker_owner = (61798, 61798)
        transfers = []
        open_node = permissions._open_node

        @contextmanager
        def observed_owner(*args):
            with open_node(*args) as (fd, info):
                if info.st_ino == worker_inode and not transfers:
                    fields = list(info)
                    fields[4:6] = (worker_owner[0], target.st_gid if inherit_group else worker_owner[1])
                    info = os.stat_result(fields)
                yield fd, info

        def transfer_owner(fd, uid, gid):
            assert os.fstat(fd).st_ino == worker_inode
            transfers.append((uid, gid))

        monkeypatch.setattr(permissions, "_open_node", observed_owner)
        monkeypatch.setattr(permissions.os, "fchown", transfer_owner)
        moved_protected = editable / "invalid-move"
        protected.rename(moved_protected)
        with pytest.raises(permissions.WorkerProjectPermissionError, match="return_scope_unverified"):
            permissions._return_worker_files(descriptor, plan, permissions.worker_project_write_labels("c1,c9"), worker_owner)
        assert not transfers
        moved_protected.rename(protected)

        permissions._return_worker_files(descriptor, plan, permissions.worker_project_write_labels("c1,c9"), worker_owner)
        permissions._return_worker_files(descriptor, plan, permissions.worker_project_write_labels("c1,c9"), worker_owner)
        assert transfers == [(root.stat().st_uid, root.stat().st_gid)]
        assert child.read_text() == "new content"
        assert moved.read_text() == "original"
        assert not deleted.exists()
        for path in (child, moved, protected):
            assert os.getxattr(path, permissions._LABEL) == b"old-label\0"
    finally:
        os.close(descriptor)


def test_worker_permission_receipt_survives_retry_and_requires_the_same_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(permissions, "_LABEL", "user.hive_test_label")
    root = tmp_path / ".hive" / "worktrees" / "worker"
    root.mkdir(parents=True)
    child = root / "editable"
    child.mkdir()
    link = child / "reference"
    link.symlink_to(tmp_path / "outside")
    for path in (root, child):
        os.setxattr(path, permissions._LABEL, b"old-label\0")
    data = tmp_path / ".hive" / "artifacts" / "assignment"
    data.mkdir(parents=True)
    artifact_fd = os.open(data, os.O_RDONLY | os.O_DIRECTORY)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        artifact = SimpleNamespace(canonical_path=data, relative_parts=(), dir_fd=artifact_fd, revalidate=lambda: None)
        current, approved = root.stat(), child.stat()
        binding = WorktreeBinding(
            "repo-fixture", root, root, current.st_dev, current.st_ino,
            permissions.LocalFleetHomeV2Filesystem.mount_id(descriptor),
        )
        lease = UseLease(
            "lease-fixture", binding, "dw-" + "7" * 32, "session-fixture", "assignment-fixture",
            1, 2, _current_process_identity(), None, None, 1,
        )
        workspace = NativeWorkerWorkspace(
            "/run/hive-project",
            (("/run/hive-project/editable", approved.st_dev, approved.st_ino, "directory"),),
            root, (current.st_dev, current.st_ino), source_fd=descriptor,
        )
        receipt = workspace.persist_permissions(artifact, lease, 10012, "c1,c9")
        scope_path = data / "worker-project-permissions.json"
        assert json.loads(scope_path.read_bytes())["scope"]["version"] == 2
        legacy = tuple(
            replace(entry, birth_ns=None, owner=None, inode_generation=None)
            for entry in permissions.load_worker_permission_plan(artifact, lease, "c1,c9", receipt)
        )
        legacy_path = data.with_name("legacy-assignment")
        legacy_path.mkdir()
        legacy_fd = os.open(legacy_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            legacy_location = SimpleNamespace(
                canonical_path=legacy_path, relative_parts=(), dir_fd=legacy_fd, revalidate=lambda: None,
            )
            legacy_receipt = permissions.persist_worker_permission_plan(legacy_location, lease, "c1,c9", legacy)
            assert json.loads((legacy_path / scope_path.name).read_bytes())["scope"]["version"] == 1
            assert permissions.load_worker_permission_plan(legacy_location, lease, "c1,c9", legacy_receipt) == legacy
        finally:
            os.close(legacy_fd)
        assert workspace.persist_permissions(artifact, lease, 10012, "c1,c9") == receipt
        assert [item.name for item in data.iterdir()] == ["worker-project-permissions.json"]
        with pytest.raises(permissions.WorkerProjectPermissionError, match="receipt_unverified"):
            workspace.persist_permissions(artifact, lease, 10013, "c1,c9")
        with pytest.raises(permissions.WorkerProjectPermissionError, match="receipt_scope_unverified"):
            permissions.apply_worker_permission_receipt(
                artifact, replace(lease, assignment_id="another-assignment"), "c1,c9", receipt, descriptor,
            )
        assert os.getxattr(child, permissions._LABEL) == b"old-label\0"
        with pytest.raises(permissions.WorkerProjectPermissionError, match="receipt_unverified"):
            permissions.load_worker_permission_plan(artifact, lease, "c1,c9", replace(receipt, sha256="0" * 64))

        raw = scope_path.read_bytes()
        with pytest.raises(permissions.WorkerProjectPermissionError, match="receipt_scope_unverified"):
            permissions.require_prepared_worker_source(raw, lease, "c1,c9", receipt, descriptor)
        assert permissions.apply_worker_permission_receipt(artifact, lease, "c1,c9", receipt, descriptor) == raw
        assert workspace.persist_permissions(artifact, lease, 10012, "c1,c9") == receipt
        prepared = permissions.require_prepared_worker_source(raw, lease, "c1,c9", receipt, descriptor)
        assert (prepared.dev, prepared.ino, prepared.mode) == (current.st_dev, current.st_ino, current.st_mode)
        with pytest.raises(permissions.WorkerProjectPermissionError, match="receipt_scope_unverified"):
            permissions.require_prepared_worker_source(raw[:-1] + b" ", lease, "c1,c9", receipt, descriptor)
        assert os.getxattr(child, permissions._LABEL) == b"system_u:object_r:the_hive_agent_home_t:s0:c1,c9\0"
        boot = lease.owner_process.boot_id
        unit = agent_unit_name_for_mcs("c1,c9")
        bound = replace(
            lease, revision=2, fence=3,
            runtime_process=RuntimeProcessIdentity(37, 1, boot, 37, "c" * 64),
            runtime_scope=WorkerServiceScopeIdentity(unit, f"/system.slice/{unit}", "d" * 32, 1, 2, boot),
        )
        completion = object()
        removed = []
        empty = False
        deny_readonly = True
        monkeypatch.setattr(worktree_lifecycle, "_runtime_scope_is_empty", lambda _scope: empty)
        monkeypatch.setattr(worktree_lifecycle, "_process_is_active", lambda _process: False)

        def remove_view(runtime, mcs_pair, identity, *, writable=False):
            assert (runtime, mcs_pair, identity) == (51, "c1,c9", prepared)
            assert os.getxattr(child, permissions._LABEL).endswith((b":c1,c9\0", b"old-label\0"))
            removed.append(writable)
            if deny_readonly and not writable:
                raise ValueError("unconfirmed unmount")

        monkeypatch.setattr(fleet_v1_boot_owner, "remove_worker_project_mount", remove_view)
        monkeypatch.setattr(fleet_v1_boot_owner, "run_worker_host_mount_operation", lambda operation: operation())

        def restore_project(borrowed, permission_bytes):
            assert borrowed == descriptor and permission_bytes == raw
            return fleet_v1_boot_owner._return_worker_project_views(
                51, lease, bound, receipt, permission_bytes, borrowed,
                mcs_pair="c1,c9", worker_owner=(61798, 61798), now=3,
            )

        def finish(use, *, now, restore):
            assert use == bound and now == 3
            assert restore(descriptor) is True
            return completion

        lifecycle = SimpleNamespace(finish_worker_use=finish)
        with pytest.raises(permissions.WorkerProjectPermissionError, match="receipt_scope_unverified"):
            permissions.finish_worker_project_use(
                lifecycle, replace(lease, assignment_id="other"), bound, artifact, receipt,
                mcs_pair="c1,c9", restore_project=restore_project, now=3,
            )

        def finish_project():
            return permissions.finish_worker_project_use(
                lifecycle, lease, bound, artifact, receipt,
                mcs_pair="c1,c9", restore_project=restore_project, now=3,
            )

        with pytest.raises(worktree_lifecycle.WorktreeLifecycleError, match="runtime_process_active"):
            finish_project()
        assert not removed
        empty = True
        with pytest.raises(ValueError, match="unconfirmed unmount"):
            finish_project()
        assert removed == [True, False]
        assert os.getxattr(child, permissions._LABEL).endswith(b":c1,c9\0")
        deny_readonly = False
        assert finish_project() is completion
        assert os.getxattr(child, permissions._LABEL) == b"old-label\0"
        assert finish_project() is completion
        assert removed == [True, False] * 3

        assert permissions.apply_worker_permission_receipt(artifact, lease, "c1,c9", receipt, descriptor) == raw
        unexpected = child / "unexpected"
        unexpected.touch()
        retired = []
        with pytest.raises(permissions.WorkerProjectPermissionError, match="return_scope_unverified"):
            permissions.restore_retired_pending_worker_source(
                raw, lease, "c1,c9", receipt, descriptor, retire_views=retired.append,
            )
        assert not retired
        assert os.getxattr(child, permissions._LABEL).endswith(b":c1,c9\0")
        unexpected.unlink()
        permissions.restore_retired_pending_worker_source(
            raw, lease, "c1,c9", receipt, descriptor, retire_views=retired.append,
        )
        assert retired == [prepared]
        assert os.getxattr(child, permissions._LABEL) == b"old-label\0"
        assert link.readlink() == tmp_path / "outside"
    finally:
        os.close(descriptor)
        os.close(artifact_fd)
