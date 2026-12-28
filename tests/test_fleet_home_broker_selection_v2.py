from contextlib import contextmanager
from dataclasses import replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath

import pytest

from the_hive.fleet_registry import fleet_document

from test_fleet_control_release_v2 import (
    _offline_build,
    _release_sources,
    _release_stage,
)
from test_fleet_root_runtime_host import source_snapshot


@contextmanager
def _directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        yield fd
    finally:
        os.close(fd)


def _identity(path):
    info = path.lstat()
    return info.st_dev, info.st_ino


def _legacy_source(root):
    legacy = root / "fleet"
    legacy.mkdir(mode=0o700)
    locks = root / "locks"
    locks.mkdir(mode=0o700)
    (locks / "spawn-admission.lock").touch(mode=0o600)
    for name in ("mutation.lock", "registry.lock", "registry.json"):
        (legacy / name).touch(mode=0o600)
    snapshot = source_snapshot()
    raw = json.dumps(fleet_document(snapshot)).encode()
    (legacy / "registry.json").write_bytes(raw)
    return legacy, snapshot, raw


def _source_pin(selection, legacy, raw):
    return selection.LegacyFleetSourcePin(
        directory=PurePosixPath("/fleet"),
        owner=(os.geteuid(), os.getegid()),
        directory_identity=_identity(legacy),
        mutation_lock_identity=_identity(legacy / "mutation.lock"),
        registry_lock_identity=_identity(legacy / "registry.lock"),
        registry_identity=_identity(legacy / "registry.json"),
        registry_sha256=sha256(raw).hexdigest(),
        admission_directory_identity=_identity(legacy.parent / "locks"),
        admission_lock_identity=_identity(legacy.parent / "locks" / "spawn-admission.lock"),
    )


def test_legacy_source_reader_holds_writer_and_spawn_admission_locks(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, snapshot, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    admission = tmp_path / "locks" / "spawn-admission.lock"
    lock_paths = (legacy / "mutation.lock", legacy / "registry.lock", admission)
    with _directory(tmp_path) as root:
        with selection._lease_legacy_source(root, pin) as (read_source, _):
            assert read_source() == snapshot
            for path in lock_paths:
                with path.open("rb") as contender:
                    with pytest.raises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in lock_paths:
            with path.open("rb") as contender:
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("kind", ("regular", "symlink", "public", "changed"))
def test_native_gemini_reader_uses_only_the_held_legacy_source(tmp_path, kind):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, _, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    secrets = legacy / "secrets"
    secrets.mkdir(mode=0o700)
    key = secrets / "gemini-secondary.secret"
    if kind == "symlink":
        target = tmp_path / "synthetic.key"
        target.write_bytes(b"fixture")
        key.symlink_to(target)
    else:
        key.write_bytes(b"fixture")
        key.chmod(0o644 if kind == "public" else 0o600)

    with _directory(tmp_path) as root:
        with selection._lease_legacy_source(root, pin, shared_admission=True) as (
            read_source,
            _,
        ):
            reads = []

            def read_pinned_source():
                source = read_source()
                if kind == "changed" and reads:
                    replacement = secrets / "other.secret"
                    replacement.write_bytes(b"other fixture")
                    replacement.chmod(0o600)
                    replacement.replace(key)
                reads.append(True)
                return source

            if kind == "regular":
                assert (
                    selection._read_legacy_gemini_credential(
                        root, pin, read_pinned_source, "gemini-secondary"
                    )
                    == b"fixture"
                )
                assert len(reads) == 2
                assert (legacy / "registry.json").read_bytes() == raw
            else:
                with pytest.raises(selection._InstallStageError, match="fleet_v2_gemini_credential_unverified"):
                    selection._read_legacy_gemini_credential(
                        root, pin, read_pinned_source, "gemini-secondary"
                    )


@pytest.mark.parametrize("drift", (None, "symlink", "public", "quarantine", "replaced"))
def test_legacy_gemini_quota_reads_only_stable_fenced_counter_files(tmp_path, drift):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, _, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    usage = legacy / "usage.json"
    payload = b'{"schema_version":1,"accounts":{}}\n'
    if drift == "symlink":
        replacement = tmp_path / "outside.json"
        replacement.write_bytes(payload)
        usage.symlink_to(replacement)
    else:
        usage.write_bytes(payload)
        usage.chmod(0o644 if drift == "public" else 0o600)
    if drift == "quarantine":
        (legacy / "usage.recovery.json").touch(mode=0o600)
    with _directory(tmp_path) as root, selection._lease_legacy_source(root, pin) as (read_source, _):
        reads = 0

        def verify():
            nonlocal reads
            reads += 1
            if drift == "replaced" and reads == 2:
                replaced = legacy / "replacement.json"
                replaced.write_bytes(payload)
                replaced.chmod(0o600)
                replaced.replace(usage)
            return read_source()

        if drift is None:
            assert selection._read_legacy_gemini_quota(root, pin, verify) == {
                "limits.json": None, "rate-limits.json": None, "usage.json": payload,
            }
            assert reads == 2
        else:
            with pytest.raises(selection._InstallStageError, match="fleet_v2_gemini_quota_unverified"):
                selection._read_legacy_gemini_quota(root, pin, verify)
    assert (legacy / "registry.json").read_bytes() == raw


def test_legacy_source_reader_refuses_when_spawn_admission_is_held(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, _, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    admission = tmp_path / "locks" / "spawn-admission.lock"
    with _directory(tmp_path) as root, admission.open("rb") as incumbent:
        fcntl.flock(incumbent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(
            selection._InstallStageError, match="legacy_registry_source_unverified"
        ):
            with selection._lease_legacy_source(root, pin):
                pytest.fail("the migration entered while a legacy start held admission")
        for name in ("mutation.lock", "registry.lock"):
            with (legacy / name).open("rb") as contender:
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_worker_legacy_source_reader_preserves_the_spawn_fence(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, snapshot, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    admission = tmp_path / "locks" / "spawn-admission.lock"
    with _directory(tmp_path) as root, admission.open("rb") as incumbent:
        fcntl.flock(incumbent, fcntl.LOCK_SH | fcntl.LOCK_NB)
        with pytest.raises(selection._InstallStageError, match="legacy_registry_source_unverified"):
            with selection._lease_legacy_source(root, pin):
                pytest.fail("the installer entered while the broker held admission")
        with selection._lease_legacy_source(root, pin, shared_admission=True) as (read_source, _):
            assert read_source() == snapshot
            for path in (legacy / "mutation.lock", legacy / "registry.lock", admission):
                with path.open("rb") as contender, pytest.raises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with admission.open("rb") as contender, pytest.raises(BlockingIOError):
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("replace_directory", [False, True])
def test_legacy_source_reader_rechecks_admission_identity(tmp_path, replace_directory):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, snapshot, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    locks = tmp_path / "locks"
    admission = locks / "spawn-admission.lock"
    with _directory(tmp_path) as root:
        with pytest.raises(
            selection._InstallStageError, match="legacy_registry_source_unverified"
        ):
            with selection._lease_legacy_source(root, pin) as (read_source, _):
                assert read_source() == snapshot
                if replace_directory:
                    replacement = locks.with_name("displaced")
                    locks.rename(replacement)
                    locks.mkdir(mode=0o700)
                    (replacement / admission.name).rename(admission)
                else:
                    admission.rename(admission.with_name("displaced"))
                    admission.touch(mode=0o600)
                read_source()


def test_legacy_source_reader_detects_content_change_at_the_same_generation(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, snapshot, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    with _directory(tmp_path) as root:
        with pytest.raises(
            selection._InstallStageError, match="legacy_registry_source_unverified"
        ):
            with selection._lease_legacy_source(root, pin) as (read_source, _):
                assert read_source() == snapshot
                updated = json.loads(raw)
                updated["series"][0]["count"] += 1
                (legacy / "registry.json").write_text(json.dumps(updated))
                read_source()


def test_legacy_source_reader_refuses_a_replaced_lock(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, _, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    lock = legacy / "registry.lock"
    lock.rename(legacy / "saved")
    lock.touch(mode=0o600)
    with _directory(tmp_path) as root:
        with pytest.raises(
            selection._InstallStageError, match="legacy_registry_source_unverified"
        ):
            with selection._lease_legacy_source(root, pin):
                pytest.fail("the replaced lock qualified the legacy registry")


def test_deferred_account_homes_hold_the_legacy_pool_lock_and_recheck_absence(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection

    legacy, _, raw = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, raw)
    pool = tmp_path / "pool"
    pool.mkdir(mode=0o700)
    marker = pool / ".codex-fleet-pool.json"
    marker.touch(mode=0o600)
    marker.write_bytes(b'{\n  "kind": "codex_master_fleet_pool",\n  "schema_version": 1\n}\n')
    lock_name = f"pool-root-{sha256(b'/pool').hexdigest()}.lock"
    pool_lock = tmp_path / "locks" / lock_name
    pool_lock.touch(mode=0o600)
    homes = selection.LegacyFleetHomesPin(
        PurePosixPath("/pool"), _identity(pool), _identity(pool_lock)
    )
    rejected = "pool_selection_deferred_home_scope_unverified"

    with _directory(tmp_path) as root:
        with selection._lease_deferred_legacy_homes(root, pin, homes, ("a1", "a2")) as check:
            with pool_lock.open("rb") as contender:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            (pool / "a2").symlink_to("missing")
            with pytest.raises(selection._InstallStageError, match=rejected):
                check()
            (pool / "a2").unlink()
            check()
        with pool_lock.open("rb") as incumbent:
            fcntl.flock(incumbent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(selection._InstallStageError, match=rejected):
                with selection._lease_deferred_legacy_homes(root, pin, homes, ("a1",)):
                    pytest.fail("the installer entered while a Home writer held the pool lock")


@pytest.fixture
def release_selection(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection
    from the_hive import fleet_home_broker_install_stage_v2 as stage
    from the_hive.fleet_control_release_v2 import ReleasePayloadSourceV2

    release = _offline_build(_release_sources())
    digest = sha256(release.manifest).hexdigest()
    package = tmp_path / "package"
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    owner = (os.geteuid(), os.getegid())
    asset = stage._ControlReleaseHostAsset(
        "/state/registry.json", ReleasePayloadSourceV2("registry.json", 0o600, b"pool")
    )
    with _release_stage(package) as (base, base_identity), _directory(tmp_path) as root:
        os.fchmod(base, 0o755)
        stage._install_approved_generation(
            base,
            base_identity,
            release.manifest,
            release.bundles,
            expected_manifest_sha256=digest,
            owner=owner,
        )
        with stage._lease_installation(base, base_identity, owner) as (
            base,
            journal,
            _,
        ):

            def transition(*, rollback=False, scope=None):
                return selection._transition_pool_selection(
                    root,
                    base,
                    journal,
                    owner,
                    digest,
                    asset,
                    scope={"legacy": "approved"} if scope is None else scope,
                    require_quiescence=lambda: None,
                    rollback=rollback,
                )

            yield transition, package / "current-v2", state / "registry.json", digest


def test_selection_reuses_the_same_committed_pool_and_reverts_it(release_selection):
    transition, current, registry, digest = release_selection

    transition()
    original = _identity(registry)
    assert current.readlink() == Path("generations") / digest
    assert registry.read_bytes() == b"pool"
    transition()
    assert _identity(registry) == original

    transition(rollback=True)
    assert not current.is_symlink() and not registry.exists()
    transition(rollback=True)


def test_boot_owner_requires_the_selected_canary_stage_and_pointer(tmp_path):
    from the_hive import fleet_home_broker_selection_v2 as selection
    from the_hive.codex_usage_credential_authority import (
        ProfileCredentialBinding,
        _StagedV1CanaryAuth,
    )
    from the_hive.fleet_home_broker_protocol import DirectoryIdentity

    profile = ProfileCredentialBinding("GPT1", "hmac-sha256:" + "1" * 64)
    home = DirectoryIdentity(9, 47, 0o40700)
    staged = _StagedV1CanaryAuth(profile, home, "c17,c83", "2" * 64, "3" * 64)
    stage_scope = selection._v1_stage_scope(staged, profile, "c17,c83")
    owner = (os.geteuid(), os.getegid())
    release = "a" * 64
    registry = "b" * 64
    boot = "b71110fb-cbd6-4f3d-b192-249bbce4df8c"
    legacy, _, legacy_bytes = _legacy_source(tmp_path)
    pin = _source_pin(selection, legacy, legacy_bytes)
    journal = tmp_path / ".install-v2"
    journal.mkdir(mode=0o700)
    pointer = tmp_path / "current-v2"
    pointer.symlink_to(f"generations/{release}")
    marker = "current-v2.pool-" + "c" * 32
    receipt = {
        "scope": {
            "release": release,
            "targets": [[
                f"{selection._STATE_PATH}/registry.json", 0o600, registry,
                selection._STATE_CONTEXT.encode("ascii").hex(),
            ]],
            "authority": {
                "boot": boot,
                "v1_stage": stage_scope,
                "legacy_path": str(pin.directory),
                "legacy_owner": list(pin.owner),
                "legacy_source": {
                    "objects": [
                        list(pin.directory_identity),
                        list(pin.mutation_lock_identity),
                        list(pin.registry_lock_identity),
                        list(pin.registry_identity),
                    ],
                },
                "legacy_bytes": pin.registry_sha256,
                "legacy_admission": {
                    "objects": [
                        list(pin.admission_directory_identity),
                        list(pin.admission_lock_identity),
                    ],
                },
            },
        },
        "pointer": {"stage": marker, "identity": list(_identity(pointer))},
    }

    with _directory(tmp_path) as install, _directory(journal) as receipts:
        selection._write_receipt(
            receipts, owner, receipt, name=selection._POOL_SELECTION_RECEIPT
        )
        assert selection._require_selected_v1_stage(
            install, receipts, owner, release, boot, registry, stage_scope
        ) == (pin, registry)
        assert selection._require_selected_v1_stage(
            install, receipts, owner, release, boot, None, stage_scope
        ) == (pin, registry)
        rejected = "pool_selection_v1_stage_unverified"
        with pytest.raises(selection._InstallStageError, match=rejected):
            selection._v1_stage_scope(staged, replace(profile, profile_id="other"), "c17,c83")
        with pytest.raises(selection._InstallStageError, match=rejected):
            selection._require_selected_v1_stage(
                install, receipts, owner, release, boot, registry,
                {**stage_scope, "auth_sha256": "4" * 64},
            )
        pointer.rename(tmp_path / "displaced")
        pointer.symlink_to(f"generations/{release}")
        with pytest.raises(selection._InstallStageError, match=rejected):
            selection._require_selected_v1_stage(
                install, receipts, owner, release, boot, registry, stage_scope
            )


@pytest.mark.parametrize(
    "change",
    [
        "device_only",
        "same_boot",
        "other_subvolume",
        "other_legacy_inode",
        "other_admission_inode",
        "unproven_volume",
        "foreign_pool",
        "older_receipt_without_admission",
        "older_same_boot_receipt",
        "same_non_btrfs_admission",
        "renumbered_non_btrfs_admission",
    ],
)
def test_rollback_after_reboot_preserves_the_recorded_volume_and_inodes(
    release_selection, change
):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, _ = release_selection
    boot = "b71110fb-cbd6-4f3d-b192-249bbce4df8c"
    previous_boot = "a22d1e88-1410-43e4-9bc5-54c6fc41d582"
    state_device, state_inode = _identity(registry.parent)
    scope = {
        "boot": boot,
        "legacy_path": "/fleet",
        "legacy_owner": [1000, 1000],
        "legacy_source": {
            "volume": ["1" * 32, 258, "2" * 32],
            "objects": [[108, inode] for inode in (110, 111, 112, 113)],
        },
        "legacy_bytes": "3" * 64,
        "legacy_snapshot": "4" * 64,
        "legacy_admission": {
            "volume": ["1" * 32, 258, "2" * 32],
            "objects": [[108, 310], [108, 311]],
        },
        "state_source": {
            "volume": ["1" * 32, 259, "5" * 32],
            "objects": [[state_device, state_inode], [state_device, state_inode + 1]],
        },
    }
    if change == "unproven_volume":
        scope["legacy_source"]["volume"] = None
    if change in {"same_non_btrfs_admission", "renumbered_non_btrfs_admission"}:
        scope["legacy_admission"]["volume"] = None
    transition(scope=scope)
    receipt = current.parent / ".install-v2" / "host-pool-selection-v2.json"
    previous = json.loads(receipt.read_bytes())
    authority = previous["scope"]["authority"]
    if change not in {"same_boot", "older_same_boot_receipt"}:
        authority["boot"] = previous_boot
    if change != "older_same_boot_receipt":
        for group in ("state_source", "legacy_source", "legacy_admission"):
            if group == "legacy_admission" and change == "same_non_btrfs_admission":
                continue
            for identity in authority[group]["objects"]:
                identity[0] += 1
        for identity in previous["owned"]["/state/registry.json"].values():
            if type(identity) is list:
                identity[0] += 1
    if change in {"older_receipt_without_admission", "older_same_boot_receipt"}:
        del authority["legacy_admission"]
    if change == "other_subvolume":
        authority["state_source"]["volume"][2] = "6" * 32
    if change == "other_legacy_inode":
        authority["legacy_source"]["objects"][1][1] += 1
    if change == "other_admission_inode":
        authority["legacy_admission"]["objects"][1][1] += 1
    if change == "foreign_pool":
        registry.rename(registry.with_name("displaced"))
        registry.touch(mode=0o600)
        registry.write_bytes(b"pool")
    receipt.write_text(
        json.dumps(previous, sort_keys=True, separators=(",", ":")) + "\n"
    )

    if change in {
        "device_only",
        "older_receipt_without_admission",
        "older_same_boot_receipt",
        "same_non_btrfs_admission",
    }:
        transition(rollback=True, scope=scope)
        assert not current.is_symlink() and not registry.exists()
        assert not receipt.exists()
        transition(rollback=True, scope=scope)
    else:
        error = (
            "host_asset_recovery_conflict"
            if change == "foreign_pool"
            else "host_asset_receipt_unverified"
        )
        with pytest.raises(selection._InstallStageError, match=error):
            transition(rollback=True, scope=scope)
        assert current.is_symlink() and registry.read_bytes() == b"pool"
        assert json.loads(receipt.read_bytes()) == previous


def test_selection_can_revert_a_pool_if_pointer_publication_was_interrupted(
    release_selection, monkeypatch
):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, _ = release_selection

    rename = selection.LocalFleetHomeV2Filesystem.rename_noreplace_at

    def interrupt(filesystem, directory, source, target):
        if target == "current-v2":
            raise selection._InstallStageError("interrupted_selection")
        rename(filesystem, directory, source, target)

    with monkeypatch.context() as patch:
        patch.setattr(
            selection.LocalFleetHomeV2Filesystem, "rename_noreplace_at", interrupt
        )
        with pytest.raises(selection._InstallStageError, match="interrupted_selection"):
            transition()
    assert not current.is_symlink() and registry.read_bytes() == b"pool"
    transition(rollback=True)
    assert not current.is_symlink() and not registry.exists()


def test_selection_keeps_the_pointer_when_the_owned_pool_was_replaced(
    release_selection,
):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, digest = release_selection
    transition()
    retained = registry.with_name("retained")
    registry.rename(retained)
    registry.touch(mode=0o600)
    registry.write_bytes(b"pool")

    with pytest.raises(
        selection._InstallStageError, match="host_asset_recovery_conflict"
    ):
        transition(rollback=True)
    assert current.readlink() == Path("generations") / digest
    assert registry.read_bytes() == retained.read_bytes() == b"pool"


def test_selection_cannot_claim_an_unrecorded_current_pointer(release_selection):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, digest = release_selection
    current.symlink_to(Path("generations") / digest)
    with pytest.raises(
        selection._InstallStageError, match="pool_selection_receipt_unverified"
    ):
        transition()
    assert current.readlink() == Path("generations") / digest
    assert not registry.exists()


def test_rollback_preserves_a_foreign_pointer_to_the_same_release(release_selection):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, digest = release_selection
    transition()
    current.rename(current.with_name("displaced"))
    current.symlink_to(Path("generations") / digest)
    foreign = _identity(current)

    with pytest.raises(
        selection._InstallStageError, match="pool_selection_receipt_unverified"
    ):
        transition(rollback=True)

    assert _identity(current) == foreign
    assert registry.read_bytes() == b"pool"


def test_rollback_retry_confirms_pointer_absence_before_removing_the_pool(
    release_selection, monkeypatch
):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, _ = release_selection
    transition()
    install = _identity(current.parent)
    fsync = os.fsync
    confirmations = []

    def interrupt(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == install and not current.is_symlink():
            raise OSError("interrupted directory confirmation")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(selection.os, "fsync", interrupt)
        with pytest.raises((OSError, selection._InstallStageError)):
            transition(rollback=True)
    assert not current.is_symlink() and registry.read_bytes() == b"pool"

    def confirm(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == install:
            confirmations.append((current.is_symlink(), registry.exists()))
        fsync(fd)

    monkeypatch.setattr(selection.os, "fsync", confirm)
    transition(rollback=True)
    assert (False, True) in confirmations
    assert not current.is_symlink() and not registry.exists()


def test_select_retry_confirms_pointer_receipt_before_publishing_the_pointer(
    release_selection, monkeypatch
):
    from the_hive import fleet_home_broker_selection_v2 as selection

    transition, current, registry, digest = release_selection
    journal = current.parent / ".install-v2"
    receipt = journal / "host-pool-selection-v2.json"
    journal_identity = _identity(journal)
    fsync = os.fsync
    confirmed = []

    def interrupt(fd):
        info = os.fstat(fd)
        if (
            (info.st_dev, info.st_ino) == journal_identity
            and receipt.exists()
            and "pointer" in json.loads(receipt.read_bytes())
        ):
            raise OSError("interrupted pointer receipt confirmation")
        fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(selection.os, "fsync", interrupt)
        with pytest.raises((OSError, selection._InstallStageError)):
            transition()
    assert not current.is_symlink() and registry.read_bytes() == b"pool"
    assert "pointer" in json.loads(receipt.read_bytes())

    def confirm(fd):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == journal_identity:
            confirmed.append(not current.is_symlink())
        fsync(fd)

    monkeypatch.setattr(selection.os, "fsync", confirm)
    transition()
    assert True in confirmed
    assert current.readlink() == Path("generations") / digest
