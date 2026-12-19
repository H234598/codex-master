from contextlib import nullcontext
import json
import os
from pathlib import Path, PurePosixPath
import stat
from types import SimpleNamespace

import pytest

from the_hive.hive.state import HiveStateError, HiveStateStore


@pytest.mark.parametrize("kind", ["bootstrap_seed", "accepted"])
def test_vault_read_accepted_record_revalidates_once_and_copies(monkeypatch, kind):
    from the_hive.hive.state import VaultProtectionError, _VaultLease

    record = {"kind": kind, "values": ["held"]}
    lease = object.__new__(_VaultLease)
    lease._closed = True
    lease._shared = SimpleNamespace(expected=(None, None, [{"record": record}]))
    calls = []
    monkeypatch.setattr(lease, "revalidate", lambda: calls.append("checked"))

    if kind == "bootstrap_seed":
        with pytest.raises(VaultProtectionError, match="vault_protection_seed_only"):
            lease.read_accepted_record()
    else:
        returned = lease.read_accepted_record()
        assert returned == record
        returned["values"].append("local")
        assert record["values"] == ["held"]

    assert calls == ["checked"]


def test_held_project_location_revalidates_its_access_once_on_exit(monkeypatch):
    from the_hive.hive import repositories
    from the_hive.hive.runtime import HiveRuntime

    checks = []
    mount_reads = []
    mounted = {1: ("project",)}

    def mount_table():
        mount_reads.append("fresh")
        return mounted

    def check_mount():
        for _ in range(3):
            assert repositories._mount_row(1) == mounted[1]

    def revalidate():
        checks.append("access")
        check_mount()

    def locate(_kind):
        check_mount()
        return location

    monkeypatch.setattr(repositories, "_mount_table", mount_table)
    access = SimpleNamespace(revalidate=revalidate)
    location = SimpleNamespace(relative_parts=(), dir_fd=3, revalidate=access.revalidate)
    access.location = locate
    binding = SimpleNamespace(common_git_identity=SimpleNamespace(key="common"))
    registry = SimpleNamespace(
        _bindings={"repo": binding},
        _config_generation="config",
        storage_generation="storage",
        get=lambda _repo: binding,
        storage_access=lambda *_args, **_kwargs: nullcontext(access),
    )
    config = SimpleNamespace(
        repositories=[{"repo_id": "repo"}], digest="config",
        revalidate_digest=lambda: None,
    )
    runtime = SimpleNamespace(config=config, repositories=registry)
    with HiveRuntime.hold_lifecycle_project_accesses(runtime) as accesses:
        assert accesses["repo"] is access
        assert repositories._MOUNT_OBSERVATION.get() is None
        assert len(mount_reads) == 2
        checks.clear()
    assert checks == ["access"]
    assert len(mount_reads) == 4


def test_vault_config_binding_validates_the_config_and_generation_together(monkeypatch):
    from the_hive.hive.state import _VaultLease

    lease = object.__new__(_VaultLease)
    lease._closed = True
    frame = {
        "record": {"kind": "accepted", "config_bytes_base64": "e30="},
        "record_digest": "sha256:" + "a" * 64,
    }
    lease._shared = SimpleNamespace(expected=(None, None, [frame]))
    checks = []
    monkeypatch.setattr(lease, "revalidate", lambda: checks.append("checked"))

    assert lease.read_accepted_config_binding() == ("e30=", frame["record_digest"])
    assert checks == ["checked"]


@pytest.mark.parametrize("shared_owner", (False, True))
def test_lifecycle_revalidates_each_distinct_owner(shared_owner: bool) -> None:
    from the_hive.hive.lifecycle_owner import revalidate_sources

    events: list[str] = []
    fresh = SimpleNamespace(revalidate=lambda: events.append("fresh"))
    origin = (
        fresh
        if shared_owner
        else SimpleNamespace(revalidate=lambda: events.append("origin"))
    )

    revalidate_sources(fresh, origin)
    assert events == (["fresh"] if shared_owner else ["fresh", "origin"])

    invalid = SimpleNamespace(revalidate=lambda: True)
    with pytest.raises(HiveStateError, match="lifecycle_source_revalidation_invalid"):
        revalidate_sources(fresh, invalid)


@pytest.mark.parametrize(
    ("registration", "accepted"),
    (
        ("sha256:" + "a" * 64, True),
        ("a" * 64, True),
        ("sha256:" + "a" * 63, False),
        ("sha256:" + "g" * 64, False),
    ),
)
def test_host_lifecycle_source_registration_accepts_config_generation(
    registration: str,
    accepted: bool,
) -> None:
    from the_hive.hive.lifecycle_owner import validate_host_lifecycle_sources

    sources = {
        "b" * 64: {
            "root": [1, 2],
            "registration": registration,
            "fence": 0,
            "committed": None,
            "pending": None,
        }
    }
    if accepted:
        validate_host_lifecycle_sources(sources)
    else:
        with pytest.raises(HiveStateError, match="lifecycle_host_source_invalid"):
            validate_host_lifecycle_sources(sources)


@pytest.mark.parametrize(
    ("fault", "expected"),
    (
        ("none", None),
        ("old_inode_different", "host_authority_rebind_identity_changed"),
        ("pending", "host_authority_rebind_anchor_unqualified"),
        ("anchor_mismatch", "host_authority_rebind_anchor_changed"),
        ("nonempty", "host_authority_rebind_ledger_not_empty"),
        ("wrong_volume", "host_authority_rebind_volume_mismatch"),
    ),
)
def test_rebind_committed_empty_ram_ledger_requires_original_volume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
    expected: str | None,
) -> None:
    from the_hive.hive import config, repositories, state
    from the_hive.worktree_lifecycle import (
        _HOST_RAM_PATH,
        _ram_host_document,
        _ram_machine_id,
    )

    tmp_path.chmod(0o700)
    root = tmp_path / "host"
    host = HiveStateStore(root)
    old_device = host.physical_identity[0] + 1
    old_identity = [old_device, host.physical_identity[1]]
    initial = {
        "schema_version": 1,
        "ledger_epoch": "e" * 64,
        "host": {
            "machine_id": _ram_machine_id(),
            "operator_uid": os.geteuid(),
            "root": old_identity,
        },
        "revision": 7,
        "reservations": {"reserved": {}} if fault == "nonempty" else {},
    }
    with host.locked():
        host.initialize_host_authority_locked(_HOST_RAM_PATH, initial)
    attr = "user.the-hive.host-ram-v1"
    anchor = json.loads(os.getxattr(tmp_path, attr))
    anchor["root"][0] = anchor["lock"][0] = old_device
    if fault == "old_inode_different":
        anchor["lock"][1] += 1
    if fault == "pending":
        anchor["pending"] = "1" * 64
    raw_anchor = json.dumps(anchor, sort_keys=True, separators=(",", ":")).encode()
    os.setxattr(tmp_path, attr, raw_anchor)
    before_payload = (root / _HOST_RAM_PATH).read_bytes()

    filesystem = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    mount = SimpleNamespace(
        boot_id="current",
        filesystem="btrfs",
        source="/dev/pinned",
        root="/home",
        mountpoint=tmp_path,
        options=("rw",),
        super_options=("subvol=/home",),
    )
    old_mount = SimpleNamespace(**{**vars(mount), "boot_id": "before"})
    folder = SimpleNamespace(
        identity=SimpleNamespace(device=old_device), mount=old_mount
    )
    protection = SimpleNamespace(
        record={"config_bytes_base64": "e30="},
        require_accepted=lambda: None,
        revalidate=lambda: None,
    )
    monkeypatch.setattr(
        HiveStateStore, "canonical_host", classmethod(lambda _cls: host)
    )
    monkeypatch.setattr(
        HiveStateStore,
        "open_vault_protection_checkpoint",
        staticmethod(lambda: nullcontext(protection)),
    )
    monkeypatch.setattr(
        config,
        "_protection_config",
        lambda _raw: SimpleNamespace(
            vault_metadata=SimpleNamespace(directories=(folder,))
        ),
    )
    monkeypatch.setattr(repositories, "_mount_identity", lambda _fd: mount)
    monkeypatch.setattr(
        state,
        "_vault_filesystem_uuid",
        lambda _root: ("different" if fault == "wrong_volume" else filesystem),
    )
    options = {
        "expected_anchor_digest": "sha256:" + "1" * 64
        if fault == "anchor_mismatch"
        else state._vault_digest(raw_anchor),
        "expected_ledger_digest": "sha256:" + anchor["committed"],
        "expected_filesystem_uuid": filesystem,
    }
    if expected is not None:
        with pytest.raises(HiveStateError, match=f"^{expected}$"):
            HiveStateStore.rebind_empty_host_ram_authority(**options)
        assert os.getxattr(tmp_path, attr) == raw_anchor
        assert (root / _HOST_RAM_PATH).read_bytes() == before_payload
        return
    repaired = HiveStateStore.rebind_empty_host_ram_authority(**options)
    assert (
        repaired["revision"] == 8
        and repaired["ledger_epoch"] == initial["ledger_epoch"]
    )
    assert repaired["reservations"] == {}
    with host.locked():
        assert (
            _ram_host_document(host.read_host_authority_locked(_HOST_RAM_PATH), host)
            == repaired
        )
    assert json.loads(os.getxattr(tmp_path, attr))["pending"] is None


def test_vault_read_lease_uses_read_only_lock_and_journal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import errno
    import fcntl

    from the_hive.hive import state

    root = tmp_path / "owner"
    root.mkdir(mode=0o700)
    lock = root / ".vault-protection.lock"
    journal = root / "vault-protection.jsonl"
    lock.touch(mode=0o600)
    journal.write_bytes(b"fixture\n")
    journal.chmod(0o600)
    monkeypatch.setattr(state, "_vault_root_path", lambda: root)
    real_open = os.open

    def open_from_read_only_mount(path, flags, *args, **kwargs):
        if path in {lock.name, journal.name} and flags & os.O_ACCMODE != os.O_RDONLY:
            raise OSError(errno.EROFS, "read-only mount")
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as mount:
        mount.setattr(os, "open", open_from_read_only_mount)
        files = state._VaultFiles(read_only=True)
        try:
            assert files.journal({"journal_node": None}) == b"fixture\n"
            assert (
                fcntl.fcntl(files.lock_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            )
            assert (
                fcntl.fcntl(files.journal_fd, fcntl.F_GETFL) & os.O_ACCMODE
                == os.O_RDONLY
            )
            os.fsync(files.journal_fd)
            other = state._VaultFiles(read_only=True)
            try:
                assert other.journal({"journal_node": None}) == b"fixture\n"
            finally:
                other.close()
        finally:
            files.close()

    with state._exclusive_vault() as writer:
        assert writer.journal({"journal_node": None}) == b"fixture\n"
        assert fcntl.fcntl(writer.lock_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
        assert fcntl.fcntl(writer.journal_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
        with pytest.raises(
            state.VaultProtectionError, match="vault_protection_owner_busy"
        ):
            state._VaultFiles(read_only=True)

    reader = state._VaultFiles(read_only=True)
    try:
        with pytest.raises(
            state.VaultProtectionError, match="vault_protection_owner_busy"
        ):
            with state._exclusive_vault():
                pytest.fail("writer acquired an active reader lock")
    finally:
        reader.close()


def test_vault_read_lease_rechecks_live_bytes_after_full_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from the_hive.hive import state

    root = tmp_path / "owner"
    root.mkdir(mode=0o700)
    (root / ".vault-protection.lock").touch(mode=0o600)
    journal = root / "vault-protection.jsonl"
    journal.write_bytes(b"journal\n")
    journal.chmod(0o600)
    before = journal.stat()
    anchor = {"phase": "committed", "journal_node": state._vault_node(before)}
    raw_anchor = b"anchor"
    calls = []

    def validate(anchor, data):
        calls.append(data)
        if data == b"corrupt\n":
            raise state.VaultProtectionError("vault_protection_checkpoint_invalid")
        return [{"anchor": anchor, "data": data}]

    monkeypatch.setattr(state, "_vault_root_path", lambda: root)
    monkeypatch.setattr(state._VaultFiles, "anchor", lambda _: (raw_anchor, anchor))
    monkeypatch.setattr(state, "_validate_committed_vault_journal", validate)
    files = state._VaultFiles(read_only=True)
    try:
        expected = files.validate()
        files.require_current(expected)
        assert calls == [b"journal\n"]

        raw_anchor = b"different valid anchor"
        with pytest.raises(
            state.VaultProtectionError, match="vault_protection_generation_changed"
        ):
            files.require_current(expected)
        raw_anchor = b"anchor"
        journal.write_bytes(b"corrupt\n")
        os.utime(journal, ns=(before.st_atime_ns, before.st_mtime_ns))
        with pytest.raises(
            state.VaultProtectionError, match="vault_protection_checkpoint_invalid"
        ):
            files.require_current(expected)
        assert calls == [b"journal\n", b"journal\n", b"corrupt\n"]

        replacement = root / "replacement"
        replacement.write_bytes(b"journal\n")
        replacement.chmod(0o600)
        replacement.replace(journal)
        with pytest.raises(
            state.VaultProtectionError, match="vault_protection_checkpoint_invalid"
        ):
            files.require_current(expected)
    finally:
        files.close()


def test_state_store_round_trips_private_json_and_jsonl(tmp_path: Path) -> None:
    store = HiveStateStore(tmp_path / "state")
    store.replace_json(
        PurePosixPath("principals.json"), {"schema_version": 1, "value": "ok"}
    )
    assert (
        store.read_json(PurePosixPath("principals.json"), max_bytes=4096)["value"]
        == "ok"
    )
    store.append_bounded_jsonl(
        PurePosixPath("audit/events.jsonl"),
        {"event": "one"},
        max_records=2,
        max_bytes=4096,
    )
    store.append_bounded_jsonl(
        PurePosixPath("audit/events.jsonl"),
        {"event": "two"},
        max_records=2,
        max_bytes=4096,
    )
    store.append_bounded_jsonl(
        PurePosixPath("audit/events.jsonl"),
        {"event": "three"},
        max_records=2,
        max_bytes=4096,
    )
    lines = (
        (tmp_path / "state" / "audit" / "events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert [json.loads(line)["event"] for line in lines] == ["two", "three"]


def test_read_only_state_store_rejects_all_mutations(tmp_path: Path) -> None:
    writable = HiveStateStore(tmp_path / "state")
    writable.replace_json(PurePosixPath("principals.json"), {"schema_version": 1})
    before = (tmp_path / "state" / "principals.json").read_bytes()

    read_only = HiveStateStore(tmp_path / "state", read_only=True)
    with pytest.raises(HiveStateError, match="^state_read_only$"):
        read_only.replace_json(PurePosixPath("principals.json"), {"schema_version": 2})
    with pytest.raises(HiveStateError, match="^state_read_only$"):
        read_only.replace_private_bytes(PurePosixPath("private.bin"), b"blocked")
    with pytest.raises(HiveStateError, match="^state_read_only$"):
        read_only.remove_private_bytes(PurePosixPath("principals.json"))
    with pytest.raises(HiveStateError, match="^state_read_only$"):
        read_only.append_bounded_jsonl(
            PurePosixPath("events.jsonl"),
            {"event": "blocked"},
            max_records=4,
            max_bytes=4096,
        )
    assert (tmp_path / "state" / "principals.json").read_bytes() == before
    assert not (tmp_path / "state" / "private.bin").exists()
    assert not (tmp_path / "state" / "events.jsonl").exists()


def test_state_store_uses_private_modes(tmp_path: Path) -> None:
    store = HiveStateStore(tmp_path / "state")
    store.replace_json(PurePosixPath("record.json"), {"ok": True})
    assert stat.S_IMODE((tmp_path / "state").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "state" / "record.json").stat().st_mode) == 0o600
    assert (
        stat.S_IMODE((tmp_path / "state" / ".hive-state.lock").stat().st_mode) == 0o600
    )


def test_state_store_can_use_one_exact_group_shared_non_secret_root(
    tmp_path: Path,
) -> None:
    """The Agent bridge is group-scoped, while the default remains private."""

    root = tmp_path / "agent-state"
    root.mkdir(mode=0o770)
    os.chmod(root, 0o2770)
    store = HiveStateStore(root, shared_gid=os.getegid())
    store.replace_json(PurePosixPath("bindings.json"), {"schema_version": 1})

    assert stat.S_IMODE(root.stat().st_mode) == 0o2770
    assert stat.S_IMODE((root / "bindings.json").stat().st_mode) == 0o660
    assert stat.S_IMODE((root / ".hive-state.lock").stat().st_mode) == 0o660

    (root / "bindings.json").chmod(0o600)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.read_private_bytes(PurePosixPath("bindings.json"), max_bytes=4096)


def test_shared_state_reuses_group_owned_lock_without_chmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "agent-state"
    root.mkdir(mode=0o770)
    os.chmod(root, 0o2770)
    lock = root / ".hive-state.lock"
    lock.touch(mode=0o660)
    lock.chmod(0o660)

    original_fchmod = os.fchmod

    def deny_existing_lock_chmod(descriptor: int, mode: int) -> None:
        if os.fstat(descriptor).st_ino == lock.stat().st_ino:
            raise PermissionError
        original_fchmod(descriptor, mode)

    monkeypatch.setattr("the_hive.hive.state.os.fchmod", deny_existing_lock_chmod)

    with HiveStateStore(root, shared_gid=os.getegid()).locked():
        pass


def test_shared_state_directory_creation_race_never_chmods_other_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "agent-state"
    original_mkdir = Path.mkdir
    original_chmod = os.chmod
    injected = False

    def race_mkdir(path: Path, *args: object, **kwargs: object) -> None:
        nonlocal injected
        if path == root and not injected:
            injected = True
            original_mkdir(path, mode=0o770)
            original_chmod(path, 0o2770)
        original_mkdir(path, *args, **kwargs)

    def deny_foreign_chmod(path: os.PathLike[str] | str, mode: int) -> None:
        if Path(path) == root:
            raise PermissionError
        original_chmod(path, mode)

    monkeypatch.setattr(Path, "mkdir", race_mkdir)
    monkeypatch.setattr("the_hive.hive.state.os.chmod", deny_foreign_chmod)

    HiveStateStore(root, shared_gid=os.getegid())


def test_shared_state_lock_creation_race_never_fchmods_other_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "agent-state"
    root.mkdir(mode=0o770)
    os.chmod(root, 0o2770)
    lock = root / ".hive-state.lock"
    original_open = os.open
    original_fchmod = os.fchmod
    injected = False

    def race_open(path, flags, mode=0o777, *, dir_fd=None):
        nonlocal injected
        if path == lock.name and flags & os.O_CREAT and not injected:
            injected = True
            foreign = original_open(
                path,
                os.O_RDWR | os.O_CREAT | os.O_EXCL,
                0o660,
                dir_fd=dir_fd,
            )
            original_fchmod(foreign, 0o660)
            os.close(foreign)
        return original_open(path, flags, mode, dir_fd=dir_fd)

    def deny_foreign_fchmod(descriptor: int, mode: int) -> None:
        if lock.exists() and os.fstat(descriptor).st_ino == lock.stat().st_ino:
            raise PermissionError
        original_fchmod(descriptor, mode)

    monkeypatch.setattr("the_hive.hive.state.os.open", race_open)
    monkeypatch.setattr("the_hive.hive.state.os.fchmod", deny_foreign_fchmod)

    with HiveStateStore(root, shared_gid=os.getegid()).locked():
        pass


def test_state_store_reuses_exact_0700_root_without_chmod_and_existing_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    lock = root / ".hive-state.lock"
    lock.write_bytes(b"")
    lock.chmod(0o600)
    original_chmod = os.chmod

    def deny_root_chmod(
        path: os.PathLike[str] | str, mode: int, *args: object, **kwargs: object
    ) -> None:
        if Path(path) == root:
            raise PermissionError("root is read-only")
        original_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr("the_hive.hive.state.os.chmod", deny_root_chmod)

    store = HiveStateStore(root)
    store.replace_private_bytes(PurePosixPath("resources/snapshot.bin"), b"complete")

    assert (
        store.read_private_bytes(PurePosixPath("resources/snapshot.bin"), max_bytes=64)
        == b"complete"
    )
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_state_store_still_rejects_untrusted_root_mode_and_root_symlink(
    tmp_path: Path,
) -> None:
    untrusted = tmp_path / "untrusted"
    untrusted.mkdir(mode=0o750)
    with pytest.raises(HiveStateError, match="state_directory_untrusted"):
        HiveStateStore(untrusted)

    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    linked = tmp_path / "linked"
    linked.symlink_to(target, target_is_directory=True)
    with pytest.raises(HiveStateError, match="state_directory_untrusted"):
        HiveStateStore(linked)


@pytest.mark.parametrize(
    "relative", [PurePosixPath("../escape.json"), PurePosixPath("/absolute.json")]
)
def test_state_store_rejects_path_escape(
    tmp_path: Path, relative: PurePosixPath
) -> None:
    store = HiveStateStore(tmp_path / "state")
    with pytest.raises(HiveStateError, match="invalid_state_path"):
        store.replace_json(relative, {"x": 1})


def test_state_store_rejects_symlink_and_hardlink_targets(tmp_path: Path) -> None:
    store = HiveStateStore(tmp_path / "state")
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    link = tmp_path / "state" / "linked.json"
    link.symlink_to(outside)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.replace_json(PurePosixPath("linked.json"), {"x": 1})
    hardlink = tmp_path / "state" / "hardlinked.json"
    hardlink_path = tmp_path / "hardlink-source.json"
    hardlink_path.write_text("{}", encoding="utf-8")
    os.link(hardlink_path, hardlink)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.read_json(PurePosixPath("hardlinked.json"), max_bytes=4096)


def test_state_store_rejects_malformed_and_oversized_documents(tmp_path: Path) -> None:
    store = HiveStateStore(tmp_path / "state")
    path = tmp_path / "state" / "broken.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(HiveStateError, match="invalid_state_json"):
        store.read_json(PurePosixPath("broken.json"), max_bytes=4096)
    with pytest.raises(HiveStateError, match="state_oversize"):
        store.replace_json(PurePosixPath("large.json"), {"x": "a" * (4 * 1024 * 1024)})


def test_hive_state_raw_private_bytes_keep_nofollow_hardlink_parent_swap_and_atomic_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = HiveStateStore(tmp_path / "state")
    relative = PurePosixPath("resources/snapshot.bin")

    store.replace_private_bytes(relative, b"first")
    store.replace_private_bytes(relative, b"second")

    path = tmp_path / "state" / "resources" / "snapshot.bin"
    assert store.read_private_bytes(relative, max_bytes=64) == b"second"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not list(path.parent.glob(".snapshot.bin.*"))

    path.chmod(0o644)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.read_private_bytes(relative, max_bytes=64)
    path.chmod(0o600)

    expected_uid = os.geteuid()
    monkeypatch.setattr(
        HiveStateStore, "_validate_private_directory", staticmethod(lambda _info: None)
    )
    monkeypatch.setattr("the_hive.hive.state.os.geteuid", lambda: expected_uid + 1)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.read_private_bytes(relative, max_bytes=64)
    monkeypatch.undo()

    path.unlink()
    hardlink_source = tmp_path / "hardlink-source.bin"
    hardlink_source.write_bytes(b"hardlinked")
    hardlink_source.chmod(0o600)
    os.link(hardlink_source, path)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.read_private_bytes(relative, max_bytes=64)

    path.unlink()
    parent = path.parent
    displaced_parent = tmp_path / "displaced-resources"
    parent.rename(displaced_parent)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(HiveStateError, match="state_directory_untrusted"):
        store.read_private_bytes(relative, max_bytes=64)


def test_private_bytes_reject_root_swap_inside_and_after_held_store_lock(
    tmp_path: Path,
) -> None:
    store = HiveStateStore(tmp_path / "state")
    relative = PurePosixPath("resources/snapshot.bin")
    store.replace_private_bytes(relative, b"old")

    root = tmp_path / "state"
    displaced_root = tmp_path / "displaced-state"
    replacement_path = root / "resources" / "snapshot.bin"

    with store.locked():
        root.rename(displaced_root)
        root.mkdir(mode=0o700)
        replacement_path.parent.mkdir(mode=0o700)
        replacement_path.write_bytes(b"new")
        replacement_path.chmod(0o600)

        locked_read_error: HiveStateError | None = None
        locked_write_error: HiveStateError | None = None
        try:
            store.read_private_bytes(relative, max_bytes=64)
        except HiveStateError as exc:
            locked_read_error = exc
        try:
            store.replace_private_bytes(relative, b"replacement")
        except HiveStateError as exc:
            locked_write_error = exc

    assert str(locked_read_error) == "state_root_untrusted"
    assert str(locked_write_error) == "state_root_untrusted"
    assert (displaced_root / "resources" / "snapshot.bin").read_bytes() == b"old"
    assert replacement_path.read_bytes() == b"new"

    reacquired_read_error: HiveStateError | None = None
    reacquired_write_error: HiveStateError | None = None
    try:
        store.read_private_bytes(relative, max_bytes=64)
    except HiveStateError as exc:
        reacquired_read_error = exc
    try:
        store.replace_private_bytes(relative, b"replacement")
    except HiveStateError as exc:
        reacquired_write_error = exc

    assert str(reacquired_read_error) == "state_root_untrusted"
    assert str(reacquired_write_error) == "state_root_untrusted"
    assert (displaced_root / "resources" / "snapshot.bin").read_bytes() == b"old"
    assert replacement_path.read_bytes() == b"new"


def test_state_store_removes_one_private_file_locked_without_following_links(
    tmp_path: Path,
) -> None:
    store = HiveStateStore(tmp_path / "state")
    relative = PurePosixPath("resources/v1.json")
    store.replace_private_bytes(relative, b"old")

    store.remove_private_bytes(relative)

    with pytest.raises(HiveStateError, match="state_not_found"):
        store.read_private_bytes(relative, max_bytes=64)

    outside = tmp_path / "outside.json"
    outside.write_bytes(b"keep")
    linked = tmp_path / "state" / "resources" / "v1.json"
    linked.symlink_to(outside)
    with pytest.raises(HiveStateError, match="state_file_untrusted"):
        store.remove_private_bytes(relative)
    assert outside.read_bytes() == b"keep"
