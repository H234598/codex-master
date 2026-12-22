"""Requalify a protected NTFS remount without changing its deny scope."""

import base64
from dataclasses import replace
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from lifecycle_owner_fixture import create_owner_fixture
from the_hive.hive import config, lifecycle_boot, lifecycle_boot_observations as observations
from the_hive.hive import repositories, state


@pytest.fixture
def remount(tmp_path):
    fixture = create_owner_fixture(tmp_path, protected=True, open_initial=False)
    metadata = fixture.config.vault_metadata
    original, = metadata.historical_protections
    root = Path("/run/media/operator/0123456789ABCDEF")
    protected = root / "historical-vault"
    original_directory = original.physical_boundary.terminal_directory
    assert original_directory is not None
    old_mount = replace(
        original_directory.mount, mountpoint=root, root="/", filesystem="fuseblk",
        source="/dev/sdb2", device="8:18", mount_id=1201, unique_id=10001,
    )
    new_mount = replace(old_mount, source="/dev/sde3", device="8:67", mount_id=1202, unique_id=10002)
    retained = replace(
        original.origin.retained_vault, logical_root=protected, physical_root=protected, alias=None,
    )
    origin = replace(original.origin, retained_vault=retained)

    def build(mount, revision, *, inode=64, project_delta=False):
        major, minor = map(int, mount.device.split(":"))
        identity = replace(original_directory.identity, device=os.makedev(major, minor), inode=inode)
        ancestors = tuple(
            replace(original_directory, path=path)
            for path in reversed(root.parents)
        )
        boundary = repositories.HistoricalPathBoundary(
            protected,
            (*ancestors, replace(original_directory, path=root, mount=mount, identity=replace(identity, inode=5))),
            None, None, replace(original_directory, path=protected, mount=mount, identity=identity),
        )
        candidate = replace(
            metadata, historical_protections=(repositories.HistoricalVaultProtection(origin, boundary, boundary),),
            protection_owner=replace(metadata.protection_owner, revision=revision),
        )
        payload = dict(fixture.config.canonical_payload(), vault_metadata=candidate.to_payload())
        if project_delta:
            payload["repositories"] = []
        return SimpleNamespace(
            vault_metadata=candidate, repositories=fixture.config.repositories, canonical_payload=lambda: payload,
        )

    revision = metadata.protection_owner.revision
    return build(old_mount, revision), new_mount, build, revision


@pytest.mark.parametrize("drift", ["none", "inode", "project", "namespace", "parent", "options", "scope"])
def test_remount_keeps_protection_scope(remount, drift):
    previous, new_mount, build, revision = remount
    if drift == "namespace":
        new_mount = replace(new_mount, namespace_inode=new_mount.namespace_inode + 1)
    if drift == "parent":
        new_mount = replace(new_mount, parent_id=new_mount.parent_id + 1)
    if drift == "options":
        new_mount = replace(new_mount, options=(*new_mount.options, "suid"))
    if drift == "scope":
        new_mount = replace(new_mount, mountpoint=Path("/run/media/operator/0000000000000000"))
    successor = build(new_mount, revision + 1, inode=65 if drift == "inode" else 64,
                      project_delta=drift == "project")
    pair = observations._historical_deny_remount(previous, successor)
    assert observations._historical_foreign_mount_changed(previous, successor)
    if drift == "none":
        assert pair[1] == new_mount
        assert pair[0].boot_id == pair[1].boot_id
    else:
        assert pair is None


@pytest.mark.parametrize("drift", ["none", "duplicate-uuid", "wrong-uuid", "replaced-source", "old-still-mounted"])
def test_live_remount_proof_binds_one_block_device(remount, monkeypatch, drift):
    previous, new_mount, build, revision = remount
    pair = observations._historical_deny_remount(previous, build(new_mount, revision + 1))
    name = "/dev/disk/by-uuid/" + new_mount.mountpoint.name
    major, minor = map(int, new_mount.device.split(":"))
    device = SimpleNamespace(st_mode=stat.S_IFBLK, st_uid=0, st_dev=6, st_ino=17, st_rdev=os.makedev(major, minor))
    block_nodes = {new_mount.source: device, name: device}
    if drift == "replaced-source":
        block_nodes[name] = SimpleNamespace(**dict(vars(device), st_ino=18))
    kernel_row = (
        str(new_mount.mount_id), str(new_mount.parent_id), new_mount.device, new_mount.root,
        str(new_mount.mountpoint), new_mount.options, new_mount.filesystem, new_mount.source,
        new_mount.super_options,
    )
    table = {new_mount.mount_id: kernel_row}
    if drift == "old-still-mounted":
        table[pair[0].mount_id] = ()
    uuid = "0000000000000000" if drift == "wrong-uuid" else new_mount.mountpoint.name
    devices = [{"name": new_mount.source, "maj:min": new_mount.device, "uuid": uuid}]
    if drift == "duplicate-uuid":
        devices.append({"name": "/dev/sdz1", "maj:min": "1:2", "uuid": uuid})
    monkeypatch.setattr(observations, "os", SimpleNamespace(
        stat=lambda path, **_: block_nodes[str(path)], path=os.path, major=os.major, minor=os.minor,
    ))
    monkeypatch.setattr(repositories, "_mount_table", lambda: table)
    monkeypatch.setattr(observations.subprocess, "run", lambda *_, **__: SimpleNamespace(
        stdout=json.dumps({"blockdevices": devices}), stderr="",
    ))
    if drift == "none":
        observations._verify_historical_deny_remount_volume(pair)
    else:
        with pytest.raises(state.VaultProtectionError, match="historical_remount_volume_unqualified"):
            observations._verify_historical_deny_remount_volume(pair)


def test_same_boot_vault_append_uses_committed_host_guard(remount, monkeypatch):
    previous, mount, build, revision = remount
    successor = build(mount, revision + 1)
    unsafe = build(mount, revision + 1, inode=65)
    configs = {b"previous": previous, b"successor": successor, b"unsafe": unsafe}

    def frame(raw):
        return {"record": {"config_bytes_base64": base64.b64encode(raw).decode()}, "record_digest": "tip"}

    calls = []

    def verify():
        calls.append("verify")

    def open_predecessor(_stack, digest, old, new, raw, *, historical_remount):
        assert (digest, old, new, raw) == ("tip", previous, successor, b"successor")
        assert historical_remount[1] == mount
        calls.append("hold")

        def check_current(content):
            assert content == raw
            verify()

        return verify, check_current

    monkeypatch.setattr(config, "_protection_config", configs.__getitem__)
    monkeypatch.setattr(lifecycle_boot, "_open_vault_boot_predecessor", open_predecessor)
    frames = [frame(b"previous")] * 3
    with lifecycle_boot.hold_vault_boot_admission(frames, frame(b"successor")) as (revalidate, check):
        revalidate()
        check(b"successor")
    assert calls == ["hold", "verify", "verify"]
    with pytest.raises(state.VaultProtectionError, match="historical_remount_scope_changed"):
        with lifecycle_boot.hold_vault_boot_admission(frames, frame(b"unsafe")):
            pytest.fail("changed protected inode admitted")
