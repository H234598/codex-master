"""Exercise the Root owner's successor transaction in a private filesystem."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_dynamic_worker_coordinator import _build_harness
from the_hive import fleet_home_broker_successor_v2 as successor
from the_hive import fleet_home_broker_install_selinux_v2 as selinux_install
from the_hive.codex_usage_credential_authority import ProfileCredentialBinding
from the_hive.fleet_control_release_v2 import ReleasePayloadSourceV2
from the_hive.fleet_home_v2_cutover import FleetHomeV2CutoverError
from the_hive.fleet_registry import FleetSnapshot
from the_hive.fleet_registry_v2_migration import _canonical_bytes
from the_hive.worker_spawn_ledger import LedgerRevision, SpawnLedgerStateV2
from the_hive.worker_spawn_ledger_store import _encode_state


@pytest.mark.parametrize("interrupt", (
    None, "before_registry", "before_receipt", "foreign_inode", "slot_busy", "primary_backend",
    "primary_usage_account", "worker_backend",
))
def test_teamlead_enrollment_replays_the_same_registry_and_selection(tmp_path, monkeypatch, interrupt):
    from time import monotonic_ns
    from test_fleet_control_release_v2 import SPEC
    from the_hive import dynamic_teamlead_a3_registry, fleet_v1_boot_owner
    from the_hive.fleet_control_release_v2 import encode_control_release_v2
    from the_hive.fleet_v1_boot_owner import _PlannedTeamleadPoolEnrollment
    from the_hive.fleet_worker_credential_enrollment import WorkerCredentialEnrollment, _PATH, _encode

    host, stage, selection = successor.host, successor.stage, successor.selection
    owner = os.geteuid(), os.getegid()
    monkeypatch.setattr(successor, "_OWNER", owner)
    monkeypatch.setattr(successor, "_STATE_PATH", "")
    monkeypatch.setattr(selection, "_STATE_PATH", "")
    root = tmp_path / "pid1"
    journal = root / ".install-v2"
    journal.mkdir(parents=True, mode=0o700)
    (root / "run/the-hive-home-broker").mkdir(parents=True)
    (root / "var/lib/private").mkdir(parents=True, mode=0o700)
    registry_path = root / "registry.json"
    before_registry, before_base = b"live registry with Worker", b"selected base"
    after_registry, after_base = b"same Worker and extra Teamleader", b"selected base and extra Teamleader"
    registry_path.write_bytes(before_registry)
    registry_path.chmod(0o600)
    original_pin = list(stage._identity(registry_path.stat()))
    release = sha256(encode_control_release_v2(SPEC)).hexdigest()
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    pointer = root / stage._CURRENT_POINTER
    pointer.symlink_to(f"generations/{release}")
    principal = "tl-" + "c" * 32
    evidence = {
        "release_sha256": release, "boot_id": boot, "account_id": "native-b", "profile_id": "BW_Work",
        "principal_id": principal, "mcs_pair": "c311,c634", "model": "gpt-6.2-sol", "reasoning": "low",
        "backend_account_sha256": ("f" if interrupt == "primary_backend" else "e") * 64,
        "usage_account_id": "GPT1" if interrupt == "primary_usage_account" else "metered-work",
        "registry_generation": 20,
        "registry_sha256": sha256(before_registry).hexdigest(),
        "candidate_registry_sha256": sha256(after_registry).hexdigest(),
        "selected_base_sha256": sha256(before_base).hexdigest(),
        "candidate_base_sha256": sha256(after_base).hexdigest(),
    }
    if interrupt == "worker_backend":
        enrollment = root / _PATH
        enrollment.write_bytes(_encode((WorkerCredentialEnrollment(
            "other-worker", "other_profile", "hmac-sha256:" + "a" * 64, "other_meter",
            evidence["backend_account_sha256"],
        ),)))
        enrollment.chmod(0o600)
    prepared = _PlannedTeamleadPoolEnrollment(evidence, after_registry, after_base)
    original_pin_reader = stage._read_host_asset_pin
    original_project = stage._install_host_asset_projection
    monkeypatch.setattr(stage, "_read_host_asset_pin", lambda fd, asset, who:
                        original_pin_reader(fd, replace(asset, selinux_context=None), who))
    monkeypatch.setattr(stage, "_install_host_asset_projection", lambda fd, assets, who:
                        original_project(fd, tuple(replace(a, selinux_context=None) for a in assets), who))

    with ExitFds(root, journal) as (root_fd, journal_fd):
        registry = successor._registry_asset(root_fd)
        parent_pin = list(stage._identity(root.stat()))
        lock_pin = [parent_pin[0], parent_pin[1] + 1]
        scope = host._host_asset_scope(
            root_fd, (replace(registry, member=replace(registry.member, data=before_base)),), owner, release, {
                "boot": boot, "v1_stage": {"mcs_pair": "c1,c9", "account_sha256": "f" * 64},
                "state_source": {"volume": None, "objects": [parent_pin, lock_pin]},
            },
        )
        pool = {
            "scope": scope, "owned": {registry.target: {"file": original_pin, "parent": parent_pin}},
            "pointer": {"identity": list(stage._identity(pointer.lstat())), "stage": "current-v2.pool-" + "b" * 32},
        }
        name = stage._POOL_SELECTION_RECEIPT
        successor._write(journal_fd, name, pool)
        original_write = successor._write
        interrupted = False

        def write(fd, target, record):
            nonlocal interrupted
            pending = "pending_teamlead_enrollment" in record
            if not interrupted and interrupt is not None and not pending and interrupt != "before_registry":
                interrupted = True
                raise InterruptedError("before final receipt")
            original_write(fd, target, record)
            if not interrupted and interrupt == "before_registry" and pending:
                interrupted = True
                raise InterruptedError("before Registry rename")

        monkeypatch.setattr(successor, "_write", write)
        masked = False

        def verify_mask():
            assert masked

        @contextmanager
        def install(sha, pair, *, for_pool_selection):
            nonlocal masked
            assert (sha, pair, for_pool_selection) == (release, "c1,c9", True)
            masked = True
            try:
                yield root_fd, root_fd, journal_fd, (), {}, verify_mask
            finally:
                masked = False

        def classify(raw, digest, legacy, ledger, *, selected_registry_generation):
            verify_mask()
            legacy()
            pair = (raw, digest)
            if pair == (before_registry, evidence["selected_base_sha256"]):
                assert selected_registry_generation is None
                return before_base
            assert pair == (after_registry, evidence["candidate_base_sha256"])
            assert selected_registry_generation == 21
            return after_base

        def plan(pid1_root, home_parent, operator, spec, snapshot, current, base, **scope):
            verify_mask()
            assert (pid1_root, spec, snapshot, current, base) == (
                root_fd, SPEC, "decoded current", before_registry, before_base,
            )
            assert os.path.samestat(os.fstat(home_parent), (root / "var/lib/private").stat())
            assert operator == (1000, 1000)
            assert (scope["account_id"], scope["profile_id"], scope["principal_id"]) == ("native-b", "BW_Work", principal)
            assert scope["confirmed_masked_slot"] == "c311,c634"
            return prepared

        def masked_slot(_deadline, command, properties, separator, unit):
            verify_mask()
            assert (command, separator, unit) == ("show", "--", successor.agent_unit_name_for_mcs("c311,c634"))
            assert properties.startswith("--property=LoadState,")
            invocation = b"x" if interrupt == "slot_busy" else b""
            return (b"LoadState=masked\nActiveState=inactive\nSubState=dead\nMainPID=0\n"
                    b"ControlGroup=\nInvocationID=" + invocation + b"\nJob=\n")

        legacy = SimpleNamespace(admission_lock_identity=(7, 9), owner=(1000, 1000), selected_registry_generation=None)
        state_lock = {"boot_id": boot, "root": parent_pin, "lock": lock_pin, "volume": None}
        monkeypatch.setattr(host, "_lease_prepared_host_install", install)
        monkeypatch.setattr(host, "_lease_policy_state_owner", lambda *a: (verify_mask, state_lock))
        monkeypatch.setattr(host, "_systemctl", masked_slot)
        monkeypatch.setattr(successor, "lease_legacy_admission_fence", lambda *a: nullcontext())
        monkeypatch.setattr(successor, "require_admission_mount", lambda *a: verify_mask())
        monkeypatch.setattr(selection, "_require_selected_host_assets", lambda *a: verify_mask())
        monkeypatch.setattr(selection, "_require_protected_v1_stage", lambda *a: verify_mask())
        monkeypatch.setattr(selection, "_legacy_source_from_selection", lambda *a: legacy)
        monkeypatch.setattr(selection, "_lease_legacy_source", lambda *a: nullcontext((verify_mask, None)))
        monkeypatch.setattr(selection, "_regular_pool_base_bytes", classify)
        monkeypatch.setattr(dynamic_teamlead_a3_registry, "_decode_pool_snapshot", lambda raw: "decoded current")
        monkeypatch.setattr(fleet_v1_boot_owner, "_plan_teamlead_pool_enrollment", plan)
        monkeypatch.setattr(fleet_v1_boot_owner, "_require_worker_home_parent", lambda fd: verify_mask())

        def publish():
            successor.apply_prepared_teamlead_enrollment(
                SPEC, canary_mcs_pair="c1,c9", evidence=evidence, deadline_ns=monotonic_ns() + 10_000_000_000,
            )
            return successor._read(journal_fd, name)

        if interrupt in {"slot_busy", "primary_backend", "primary_usage_account", "worker_backend"}:
            with pytest.raises(stage._InstallStageError, match="host_teamlead_pool_publication_unverified"):
                publish()
            assert list(stage._identity(registry_path.stat())) == original_pin
            assert successor._read(journal_fd, name) == pool
            return
        if interrupt is not None:
            with pytest.raises(InterruptedError):
                publish()
            pending = successor._read(journal_fd, name)
            assert pending["scope"] == scope
            assert pending["pending_teamlead_enrollment"]["previous"] == original_pin
            assert registry_path.read_bytes() == (before_registry if interrupt == "before_registry" else after_registry)
            with pytest.raises(stage._InstallStageError, match=selection._V1_STAGE_ERROR):
                selection._require_selected_v1_stage(
                    root_fd, journal_fd, owner, release, boot, None, scope["authority"]["v1_stage"],
                )
            if interrupt == "before_registry":
                def expired_plan(*_args, **_kwargs):
                    pytest.fail("the journaled replacement must survive credential rotation")

                monkeypatch.setattr(fleet_v1_boot_owner, "_plan_teamlead_pool_enrollment", expired_plan)
                with monkeypatch.context() as blocked:
                    overlay_observations = []

                    def retained_overlay(fd, unit):
                        overlay_observations.append((fd, unit))
                        return False

                    blocked.setattr(fleet_v1_boot_owner, "_managed_runner_overlay_absent", retained_overlay)
                    with pytest.raises(stage._InstallStageError, match="host_teamlead_pool_publication_unverified"):
                        publish()
                    assert overlay_observations == [(root_fd, successor.agent_unit_name_for_mcs(evidence["mcs_pair"]))]
                    assert registry_path.read_bytes() == before_registry
                    assert successor._read(journal_fd, name) == pending
            if interrupt == "foreign_inode":
                foreign = root / "foreign"
                foreign.write_bytes(after_registry)
                foreign.chmod(0o600)
                foreign.replace(registry_path)
                with pytest.raises(stage._InstallStageError, match="host_teamlead_pool_publication_unverified"):
                    publish()
                assert successor._read(journal_fd, name) == pending
                return

        final = publish()
        new_pin = list(stage._identity(registry_path.stat()))
        assert new_pin != original_pin
        assert new_pin == final["owned"][registry.target]["file"]
        assert registry_path.read_bytes() == after_registry
        assert final["scope"]["targets"][0][2] == evidence["candidate_base_sha256"]
        assert final["scope"]["authority"]["teamlead_enrollments"][principal]["mcs_pair"] == "c311,c634"
        assert final["scope"]["authority"]["selected_registry_generation"] == 21
        assert final["pointer"] == pool["pointer"]
        assert "pending_teamlead_enrollment" not in final
        assert publish() == final
        assert list(stage._identity(registry_path.stat())) == new_pin


@pytest.mark.parametrize(
    "interrupt",
    [None, "published", "expired_before_publish", "expired_after_publish", "legacy_pending", "foreign_receipt",
     "legacy_installed_same_access", "same_digest_before_exchange"],
)
def test_v1_auth_renewal_recovers_and_requalifies_expired_projection(tmp_path, monkeypatch, interrupt):
    root = tmp_path / "pid1"
    home = root / "v1"
    home.mkdir(parents=True, mode=0o700)
    receipts = root / "receipts"
    receipts.mkdir(mode=0o700)
    old_auth = b"old authenticated access"
    new_auth = b"renewed authenticated access"
    latest = b"requalified authenticated access"
    old = home / "auth.json"
    old.write_bytes(old_auth)
    old.chmod(0o400)
    labels = {old.stat().st_ino: b"v1-label"}
    owner = os.geteuid(), os.getegid()
    monkeypatch.setattr(successor, "_OWNER", owner)
    monkeypatch.setattr(successor, "_V1_BACKING_OWNER", owner)
    monkeypatch.setattr(successor, "agent_start_home_path_for_mcs", lambda mcs: "/v1")
    monkeypatch.setattr(successor, "_v1_gpt1_auth_context", lambda mcs: b"v1-label")
    monkeypatch.setattr(
        successor, "_has_v1_gpt1_auth_context",
        lambda fd, mcs: labels.get(os.fstat(fd).st_ino) == b"v1-label",
    )

    def remember_context(fd, field, value):
        assert field == "security.selinux"
        labels[os.fstat(fd).st_ino] = value.rstrip(b"\0")

    monkeypatch.setattr(successor.os, "setxattr", remember_context)
    info = home.stat()
    source = ProfileCredentialBinding("GPT1", "hmac-sha256:" + "b" * 64)
    original = {
        "mcs_pair": "c1,c9",
        "home": [info.st_dev, info.st_ino, info.st_mode],
        "profile": "GPT1",
        "credential_binding_id": "hmac-sha256:" + "a" * 64,
        "auth_sha256": sha256(old_auth).hexdigest(),
        "account_sha256": "c" * 64,
    }
    old_pool = {"scope": {"authority": {"v1_stage": original}}, "pointer": {"identity": [1, 9]}}
    record = {"committed": False, "pool": old_pool, "incoming": "d" * 64, "pointer": [1, 10]}
    projections = []
    replace_file = os.replace
    clock = 1000
    monkeypatch.setattr(successor, "time", lambda: clock)

    def project_access():
        projections.append(clock)
        return source, new_auth if clock == 1000 else latest, clock + 1

    def replace_and_interrupt(name, target, **kwargs):
        if target == "auth.json" and interrupt in {"expired_before_publish", "legacy_pending"}:
            raise RuntimeError("interrupted while publishing auth")
        replace_file(name, target, **kwargs)
        if target == "auth.json":
            raise RuntimeError("interrupted while publishing auth")

    with ExitFds(root, home, receipts) as (root_fd, home_fd, receipts_fd):
        successor._write(receipts_fd, successor.stage._POOL_SELECTION_RECEIPT, old_pool)
        if interrupt:
            monkeypatch.setattr(successor.os, "replace", replace_and_interrupt)
            with pytest.raises(RuntimeError, match="while publishing auth"):
                successor._advance_v1_auth(root_fd, receipts_fd, record, original, lambda: None, project_access)
            record = successor._read(receipts_fd, successor._RECEIPT)
            monkeypatch.setattr(successor.os, "replace", replace_file)
        if interrupt in {"expired_before_publish", "legacy_pending"}:
            assert old.read_bytes() == old_auth
            if interrupt == "legacy_pending":
                del record["v1_auth_renewal"]["expires_at"]
                successor._write(receipts_fd, successor._RECEIPT, record)
            clock = 1002
        if interrupt in {"expired_after_publish", "foreign_receipt"}:
            assert old.read_bytes() == new_auth
            expired_stage = {**original, "auth_sha256": sha256(new_auth).hexdigest()}
            partial_pool = successor._continued_pool_receipt(record, record["pointer"], expired_stage)
            if interrupt == "foreign_receipt":
                partial_pool["scope"]["authority"]["v1_auth_source_binding"] = "hmac-sha256:" + "f" * 64
            successor._write(receipts_fd, successor.stage._POOL_SELECTION_RECEIPT, partial_pool)
            clock = 1002
        if interrupt == "legacy_installed_same_access":
            installed_inode = old.stat().st_ino
            del record["v1_auth_renewal"]["expires_at"]
            successor._write(receipts_fd, successor._RECEIPT, record)
        if interrupt == "same_digest_before_exchange":
            digest = sha256(new_auth).hexdigest()
            next_file = successor._stage_v1_auth(
                home_fd, ".the-hive-v1-auth-" + digest, new_auth, digest, "c1,c9",
            )
            previous = old.stat()
            record["v1_auth_renewal"].update(
                previous_auth_sha256=digest, previous_file=[previous.st_dev, previous.st_ino],
                file=list(next_file),
            )
            successor._write(receipts_fd, successor._RECEIPT, record)
        if interrupt == "foreign_receipt":
            with pytest.raises(successor.stage._InstallStageError, match="host_v1_auth_renewal_unverified"):
                successor._advance_v1_auth(root_fd, receipts_fd, record, original, lambda: None, project_access)
            assert old.read_bytes() == new_auth
            assert successor._read(receipts_fd, successor.stage._POOL_SELECTION_RECEIPT) == partial_pool
            return
        renewed = successor._advance_v1_auth(root_fd, receipts_fd, record, original, lambda: None, project_access)
        expected = latest if clock == 1002 else new_auth
        assert renewed == {**original, "auth_sha256": sha256(expected).hexdigest()}
        if interrupt == "legacy_installed_same_access":
            assert projections == [1000, 1000]
            assert old.stat().st_ino == installed_inode
        else:
            assert projections == ([1000, 1002] if clock == 1002 else [1000])
        assert old.read_bytes() == expected
        assert record["v1_auth_renewal"]["source_binding"] == source.binding_id
        if interrupt == "expired_after_publish":
            assert record["interrupted_pool_receipt"] == sha256(successor.host._encoded(partial_pool)).hexdigest()
        assert not list(home.glob(".the-hive-v1-auth-*"))


def test_v1_auth_staging_write_error_leaves_no_credential_file(tmp_path, monkeypatch):
    monkeypatch.setattr(successor, "_V1_BACKING_OWNER", (os.geteuid(), os.getegid()))

    def fail_before_yield(*_args):
        raise OSError("test credential metadata error")

    monkeypatch.setattr(successor.os, "fchmod", fail_before_yield)
    home = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    payload = b"private synthetic access"
    try:
        with pytest.raises(FleetHomeV2CutoverError, match="fleet_home_v2_stage_invalid"):
            successor._stage_v1_auth(home, "auth", payload, sha256(payload).hexdigest(), "c1,c9")
        assert not list(tmp_path.iterdir())
    finally:
        os.close(home)


def test_v1_auth_staging_sync_error_after_rename_removes_only_staged_file(tmp_path, monkeypatch):
    monkeypatch.setattr(successor, "_V1_BACKING_OWNER", (os.geteuid(), os.getegid()))
    monkeypatch.setattr(os, "setxattr", lambda *_args: None)
    monkeypatch.setattr(successor, "_has_v1_gpt1_auth_context", lambda *_args: True)
    sync = os.fsync
    tracked = tmp_path / "auth"
    original = tmp_path / "auth.json"
    original.write_bytes(b"prior access")
    payload = b"private synthetic access"

    def fail_after_rename(fd):
        if os.path.samestat(os.fstat(fd), tmp_path.stat()) and tracked.exists():
            raise OSError("test interrupted directory sync")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_after_rename)
    with ExitFds(tmp_path, tmp_path) as (home, _):
        with pytest.raises(OSError, match="test interrupted directory sync"):
            successor._stage_v1_auth(home, tracked.name, payload, sha256(payload).hexdigest(), "c1,c9")
    assert tuple(tmp_path.iterdir()) == (original,)
    assert original.read_bytes() == b"prior access"


@pytest.mark.parametrize("interrupt", [False, True])
def test_successor_replaces_only_the_existing_signed_teamlead_overlay(tmp_path, monkeypatch, interrupt):
    from the_hive.fleet_root_system_bus import _worker_openai_drop_in_path

    stage = successor.stage
    who = os.geteuid(), os.getegid()
    monkeypatch.setattr(successor, "_OWNER", who)
    read_pin, project = stage._read_host_asset_pin, stage._install_host_asset_projection
    monkeypatch.setattr(stage, "_read_host_asset_pin", lambda fd, asset, owner:
                        read_pin(fd, replace(asset, selinux_context=None), owner))
    monkeypatch.setattr(stage, "_install_host_asset_projection", lambda fd, assets, owner:
                        project(fd, tuple(replace(a, selinux_context=None) for a in assets), owner))
    pair, unused = "c311,c634", "c315,c634"
    target = tmp_path / _worker_openai_drop_in_path(successor.agent_unit_name_for_mcs(pair)).lstrip("/")
    missing = tmp_path / _worker_openai_drop_in_path(successor.agent_unit_name_for_mcs(unused)).lstrip("/")
    target.parent.mkdir(parents=True)
    target.write_bytes(b"signed old overlay")
    target.chmod(0o644)
    previous_inode = target.stat().st_ino
    path = successor.WORKER_OPENAI_AGENT_OVERLAY
    filename = path.rsplit("/", 1)[1]
    directory = tuple(path.split("/")[:-1])
    old_tree = {directory: {filename: successor.ReleasePayloadSourceV2(path, 0o644, target.read_bytes())}}
    new_tree = {directory: {filename: successor.ReleasePayloadSourceV2(path, 0o644, b"signed new overlay")}}
    record = {
        "incoming": "e" * 64, "replacements": {}, "committed": False,
        "pool": {"scope": {"authority": {
            "teamlead_enrollments": {"first": {"mcs_pair": pair}, "second": {"mcs_pair": unused}},
        }}},
    }
    journal = tmp_path / "journal"
    journal.mkdir(mode=0o700)
    write = successor._write
    if interrupt:
        def stop_after_receipt(fd, name, value):
            write(fd, name, value)
            if value["replacements"]:
                raise InterruptedError("before overlay rename")

        monkeypatch.setattr(successor, "_write", stop_after_receipt)
    with ExitFds(tmp_path, journal) as (root, receipt):
        if interrupt:
            with pytest.raises(InterruptedError, match="before overlay rename"):
                successor._advance_teamlead_overlays(root, receipt, record, old_tree, new_tree, lambda: None)
            assert target.stat().st_ino == previous_inode
            monkeypatch.setattr(successor, "_write", write)
            record = successor._read(receipt, successor._RECEIPT)
        successor._advance_teamlead_overlays(root, receipt, record, old_tree, new_tree, lambda: None)
        assert target.read_bytes() == b"signed new overlay" and target.stat().st_ino != previous_inode
        assert not missing.parent.exists()
        record["committed"] = True
        successor._advance_teamlead_overlays(root, receipt, record, old_tree, new_tree, lambda: None)


@pytest.mark.parametrize("scenario", ["regular", "bootstrap", "foreign_account", "missing_renewal"])
def test_v1_regular_preparation_adopts_only_the_recorded_same_account_access(
    tmp_path, monkeypatch, scenario,
):
    from the_hive import fleet_v1_boot_owner as boot_owner

    receipts = tmp_path / ".install-v2"
    receipts.mkdir(mode=0o700)
    original = {
        "profile": "GPT1",
        "credential_binding_id": "hmac-sha256:" + "a" * 64,
        "mcs_pair": "c1,c9",
        "home": [1, 2, 0o40700],
        "account_sha256": "b" * 64,
        "auth_sha256": "c" * 64,
    }
    renewed = {**original, "auth_sha256": "d" * 64}
    if scenario == "foreign_account":
        renewed["account_sha256"] = "e" * 64
    authority = {"v1_stage": renewed}
    if scenario != "missing_renewal":
        authority["v1_auth_source_binding"] = "hmac-sha256:" + "f" * 64
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)

    def require_stage(_installed, _journal, _owner, _release, _boot, _registry, actual):
        if actual != renewed:
            raise successor.stage._InstallStageError("unexpected fixture stage")
        return "legacy", "registry"

    def require_protected(_root, _owner, actual):
        assert actual == renewed

    try:
        monkeypatch.setattr(boot_owner, "_lease_parent", lambda *_: nullcontext((descriptor, receipts.name)))
        monkeypatch.setattr(boot_owner, "_read_receipt", lambda *_a, **_kw: {"scope": {"authority": authority}})
        monkeypatch.setattr(boot_owner, "_require_selected_v1_stage", require_stage)
        monkeypatch.setattr(boot_owner, "_require_protected_v1_stage", require_protected)
        monkeypatch.setattr(
            boot_owner, "_lease_legacy_source",
            lambda *args, **kwargs: nullcontext((lambda: None, 1)),
        )
        supplied = original.copy()
        selection = boot_owner._require_installed_v1_selection(
            descriptor, "release", "boot", "registry", supplied,
            accept_renewed_access=scenario != "bootstrap",
        )
        if scenario == "regular":
            with selection:
                assert supplied == renewed
        else:
            with pytest.raises(boot_owner.root.RootSystemBusError):
                with selection:
                    pytest.fail("the old preparation adopted an unrelated credential")
            assert supplied == original
    finally:
        os.close(descriptor)


@pytest.mark.parametrize(
    "interrupt",
    [None, "policy", "host_asset", "receipts", "credential_receipts", "expired_credential_receipts",
     "pointer", "parked_pointer", "registry_replaced",
     "context_drift", "invalid_layout", "ledger_intent", "ledger_published", "worker_registry_advanced", "worker_registry_tampered",
     "worker_unit_added", "foreign_worker_unit", "worker_requirements_added", "foreign_worker_requirements"],
)
def test_successor_preserves_registry_and_fence_across_interruption(tmp_path, monkeypatch, interrupt):
    host, stage, selection = successor.host, successor.stage, successor.selection
    previous, incoming = "a" * 64, "b" * 64
    mcs = "c1,c9"
    owner = os.geteuid(), os.getegid()
    monkeypatch.setattr(successor, "_OWNER", owner)
    monkeypatch.setattr(successor, "_STATE_PATH", "")
    monkeypatch.setattr(selection, "_STATE_PATH", "")
    worker_harness = _build_harness() if interrupt in {"worker_registry_advanced", "worker_registry_tampered"} else None
    legacy_generation = 4 if worker_harness is None else worker_harness.registry.snapshot.generation - 1
    original_registry = (
        b"selected registry" if worker_harness is None else _canonical_bytes(worker_harness.registry.snapshot)
    )
    root = tmp_path / "pid1"
    install = root / "packages"
    journal = install / ".install-v2"
    journal.mkdir(parents=True, mode=0o700)
    (install / "generations").mkdir()
    (install / stage._CURRENT_POINTER).symlink_to(f"generations/{previous}")
    requirements_change = interrupt in {"worker_requirements_added", "foreign_worker_requirements"}
    old_target = "/etc/the-hive/home-broker/openai-gpt1-requirements.toml" if requirements_change else "/relay.socket"
    asset_path = root / old_target.lstrip("/")
    asset_path.parent.mkdir(parents=True, exist_ok=True)
    asset_path.write_bytes(b"old unit")
    asset_path.chmod(0o644)
    registry_path = root / "registry.json"
    registry_path.write_bytes(original_registry)
    registry_path.chmod(0o600)
    ledger_path = root / successor._LEDGER_PATH.name
    fence = root / "run/the-hive-home-broker/legacy-admission.lock"
    fence.parent.mkdir(parents=True)
    fence.touch()
    spent = fence.with_name("v1-activation-spent")
    spent.write_bytes(b"spent activation")

    def asset(path, data, mode):
        return stage._ControlReleaseHostAsset(path, ReleasePayloadSourceV2(Path(path).name, mode, data))

    old_asset = asset(old_target, b"old unit", 0o644)
    new_asset = asset(old_target, b"new unit", 0o644)
    worker_assets = tuple(
        asset(path, b"worker template", 0o644)
        for path in sorted(successor._WORKER_RELAY_TEMPLATES)
    ) if interrupt in {"worker_unit_added", "foreign_worker_unit"} else ()
    if requirements_change:
        worker_assets = (asset(successor.WORKER_PROJECT_REQUIREMENTS_TARGET, b"worker requirements", 0o644),)
    incoming_assets = (new_asset, *worker_assets)
    worker_files = tuple(root / item.target.lstrip("/") for item in worker_assets)
    if worker_files:
        worker_files[0].parent.mkdir(parents=True, exist_ok=True)
    if interrupt in {"foreign_worker_unit", "foreign_worker_requirements"}:
        worker_files[0].write_bytes(worker_assets[0].member.data)
        worker_files[0].chmod(0o644)
    registry = replace(
        asset("/registry.json", original_registry, 0o600),
        selinux_context=selection._STATE_CONTEXT.encode("ascii"),
    )
    live_registry = registry
    enrolled_ledger = _encode_state(SpawnLedgerStateV2.empty())

    def policy_tree(policy: bytes):
        config = "the-hive-home-broker-v2.conf"
        mode = "0755" if policy == b"new policy" and interrupt == "invalid_layout" else "0750"
        return {
            ("systemd", "selinux"): {
                successor._POLICY_PACKAGE: ReleasePayloadSourceV2(successor._POLICY_PACKAGE, 0o644, policy),
                successor._POLICY_FILE_CONTEXTS: ReleasePayloadSourceV2(
                    successor._POLICY_FILE_CONTEXTS, 0o644, b"contexts",
                ),
            },
            ("systemd", "sysusers.d"): {
                config: ReleasePayloadSourceV2(config, 0o644, b"g the-hive-broker -\n"),
            },
            ("systemd", "tmpfiles.d"): {
                config: ReleasePayloadSourceV2(
                    config, 0o644,
                    f"d /run/the-hive-home-broker {mode} root the-hive-broker -\n".encode("ascii"),
                ),
            },
        }

    old_tree, new_tree = policy_tree(b"old policy"), policy_tree(b"new policy")
    old_policy_digest = sha256(b"old policy").hexdigest()
    new_policy_digest = sha256(b"new policy").hexdigest()
    state_lock = {"boot_id": "same boot", "root": [1, 21], "lock": [1, 22], "volume": None}
    stage_scope = {"mcs_pair": mcs}
    expires_after_receipt = interrupt == "expired_credential_receipts"
    renew_auth = interrupt == "credential_receipts" or expires_after_receipt
    renewed_scope = {**stage_scope, "auth_sha256": "d" * 64}
    renewed_binding = "hmac-sha256:" + "e" * 64
    refreshed_scope = {**stage_scope, "auth_sha256": "f" * 64}
    refreshed_binding = "hmac-sha256:" + "b" * 64
    expected_stage = stage_scope
    authority = {
        "boot": state_lock["boot_id"], "v1_stage": stage_scope,
        "state_source": {"volume": None, "objects": [state_lock["root"], state_lock["lock"]]},
    }
    stopped = False
    interrupted = False
    recovered_sync = False
    current_policy = old_policy_digest
    registry_inode, fence_inode, original_inode = registry_path.stat().st_ino, fence.stat().st_ino, asset_path.stat().st_ino

    with ExitFds(root, install, journal) as (root_fd, install_fd, journal_fd):
        def loaded(name):
            return successor._read(journal_fd, name)

        def put(name, value):
            successor._write(journal_fd, name, value)

        old_pointer = stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner)
        assert old_pointer is not None
        put(stage._POOL_SELECTION_RECEIPT, {
            "scope": host._host_asset_scope(root_fd, (registry,), owner, previous, authority),
            "owned": {"/registry.json": {"file": list(stage._identity(registry_path.stat()))}},
            "pointer": {"stage": "current-v2.pool-" + "c" * 32, "identity": list(old_pointer[1])},
        })
        if worker_harness is not None:
            worker_harness.port.coordinate(worker_harness.ticket, worker_harness.carrier)
            snapshot = worker_harness.registry.snapshot
            if interrupt == "worker_registry_tampered":
                (worker,) = snapshot.runtime_principals
                snapshot = replace(snapshot, runtime_principals=(replace(worker, enabled=False),))
            live_registry = replace(registry, member=replace(registry.member, data=_canonical_bytes(snapshot)))
            replacement = root / "worker-registry.json"
            replacement.write_bytes(live_registry.member.data)
            replacement.chmod(0o600)
            replacement.replace(registry_path)
            registry_inode = registry_path.stat().st_ino
            enrolled_ledger = _encode_state(worker_harness.backend.read())
            ledger_path.write_bytes(enrolled_ledger)
            ledger_path.chmod(0o600)
            put(successor._WORKER_LEDGER_RECEIPT, {
                "schema": 1, "state_source": authority["state_source"], "complete": True,
            })
        put(host._RECEIPT, {
            "scope": host._host_asset_scope(root_fd, (old_asset,), owner, previous, None),
            "owned": {old_asset.target: {
                "file": list(stage._identity(asset_path.stat())),
                "parent": list(stage._identity(asset_path.parent.stat())),
                "temporary": ".the-hive-v2-" + "c" * 32,
            }},
        })
        put(host._POLICY_RECEIPT, {
            "scope": {"root": list(stage._identity(root.stat())), "release": previous, "package": old_policy_digest},
            "contexts": {old_asset.target: "fixture"},
            "retained": {"boot_id": state_lock["boot_id"], "nodes": {}, "state_volume": None},
            "state_lock": state_lock,
        })

        def check_mask():
            assert stopped

        @contextmanager
        def lease_install(digest, pair, *, for_pool_selection):
            nonlocal stopped
            assert (digest, pair, for_pool_selection) == (incoming, mcs, True)
            stopped = True
            try:
                yield root_fd, install_fd, journal_fd, incoming_assets, new_tree, check_mask
            finally:
                stopped = False

        def verify_fence(*_args):
            check_mask()
            assert fence.stat().st_ino == fence_inode and spent.read_bytes() == b"spent activation"

        def resolve_file_contexts(_selinux, _journal, _profile, modes, *, required):
            assert old_asset.target in modes and old_asset.target not in required
            return {
                old_asset.target: "drift" if interrupt == "context_drift" else "fixture",
                **{item.target: "fixture" if requirements_change else successor._WORKER_RELAY_UNIT_CONTEXT
                   for item in worker_assets},
            }

        def verify_selection(*_args):
            assert stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner) == old_pointer
            assert _args[5] == sha256(original_registry).hexdigest()

        def verify_legacy():
            check_mask()
            return FleetSnapshot(1, legacy_generation, (), ())

        def verify_host(_root, _base, _journal, assets, _tree, release, *_rest):
            assert assets == ((old_asset,) if release == previous else incoming_assets)
            expected_policy = old_policy_digest if release == previous else new_policy_digest
            assert current_policy == expected_policy
            assert loaded(host._POLICY_RECEIPT)["scope"]["release"] == release

        def replace_policy(_journal, package, expected_previous):
            nonlocal current_policy, interrupted
            check_mask()
            assert (package, expected_previous) == (b"new policy", old_policy_digest)
            assert current_policy in {old_policy_digest, new_policy_digest}
            current_policy = new_policy_digest
            if interrupt == "policy" and not interrupted:
                interrupted = True
                raise InterruptedError("after policy commit")

        original_write = successor._write

        def write(descriptor, name, value):
            nonlocal interrupted
            if name == successor._WORKER_LEDGER_RECEIPT and value["complete"] and interrupt == "ledger_published" and not interrupted:
                interrupted = True
                assert ledger_path.read_bytes() == _encode_state(SpawnLedgerStateV2.empty())
                raise InterruptedError("after publishing the worker ledger")
            original_write(descriptor, name, value)
            if name == successor._WORKER_LEDGER_RECEIPT and not value["complete"] and interrupt == "ledger_intent" and not interrupted:
                interrupted = True
                assert not ledger_path.exists()
                raise InterruptedError("after recording intent to publish the worker ledger")
            if (
                name == stage._POOL_SELECTION_RECEIPT
                and (interrupt == "receipts" or renew_auth) and not interrupted
            ):
                interrupted = True
                raise InterruptedError("after updating receipts")

        original_confirm = selection._confirm_pointer

        def confirm(*args):
            nonlocal interrupted
            original_confirm(*args)
            if interrupt == "pointer" and not interrupted:
                interrupted = True
                raise InterruptedError("after exchanging active pointer")

        original_fsync = os.fsync

        def sync(descriptor):
            nonlocal interrupted, recovered_sync
            info = os.fstat(descriptor)
            after_host_replace = interrupt == "host_asset" and (
                info.st_ino == root.stat().st_ino and asset_path.read_bytes() == new_asset.member.data
            )
            after_parked_unlink = interrupt == "parked_pointer" and (
                info.st_ino == install.stat().st_ino
                and stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner)[0] == incoming
                and not (install / successor._PENDING_POINTER).is_symlink()
            )
            after_worker_unit = interrupt in {"worker_unit_added", "worker_requirements_added"} and (
                info.st_ino == worker_files[0].parent.stat().st_ino and worker_files[0].exists()
            )
            if after_host_replace or after_parked_unlink or after_worker_unit:
                if not interrupted:
                    interrupted = True
                    raise InterruptedError("before directory sync")
                recovered_sync = True
            original_fsync(descriptor)

        original_read_pin = stage._read_host_asset_pin
        original_projection = stage._install_host_asset_projection

        def without_state_label(asset):
            if asset.target in (registry.target, f"/{ledger_path.name}") and asset.selinux_context is not None:
                assert asset.selinux_context == successor._STATE_CONTEXT.encode("ascii")
                return replace(asset, selinux_context=None)
            return asset

        monkeypatch.setattr(stage, "_read_host_asset_pin", lambda fd, asset, who:
                            original_read_pin(fd, without_state_label(asset), who))
        monkeypatch.setattr(stage, "_install_host_asset_projection", lambda fd, assets, who, **options:
                            original_projection(fd, tuple(map(without_state_label, assets)), who, **options))
        monkeypatch.setattr(host, "_lease_prepared_host_install", lease_install)
        monkeypatch.setattr(host, "_require_pid1_view", lambda fd: stage._identity(os.fstat(fd)))
        monkeypatch.setattr(host, "_lease_policy_state_owner", lambda *_: (check_mask, state_lock))
        monkeypatch.setattr(host, "_labeled_host_assets", lambda assets, _: assets)
        monkeypatch.setattr(host, "_reload_host_configuration", lambda _: check_mask())
        monkeypatch.setattr(selection, "_require_selected_v1_stage", verify_selection)
        monkeypatch.setattr(selection, "_require_selected_host_assets", verify_host)
        monkeypatch.setattr(selection, "_legacy_source_from_selection", lambda _: SimpleNamespace(
            admission_lock_identity=(1, 2), owner=(3, 4), selected_registry_generation=None,
        ))
        monkeypatch.setattr(selection, "_lease_legacy_source", lambda *_: nullcontext((verify_legacy, None)))
        def verify_v1_stage(_root, _owner, observed):
            check_mask()
            assert observed == expected_stage

        def advance_v1_auth(_root, descriptor, record, previous_stage, require_masks, _project):
            nonlocal expected_stage
            require_masks()
            assert renew_auth and previous_stage == stage_scope
            if expires_after_receipt and interrupted:
                if expected_stage == renewed_scope:
                    successor._retain_interrupted_pool_receipt(descriptor, record, expected_stage)
                expected_stage, binding = refreshed_scope, refreshed_binding
            else:
                expected_stage, binding = renewed_scope, renewed_binding
            record["v1_auth_renewal"] = {"source_binding": binding, "expires_at": 2**40}
            successor._write(descriptor, successor._RECEIPT, record)
            return expected_stage

        monkeypatch.setattr(selection, "_require_protected_v1_stage", verify_v1_stage)
        monkeypatch.setattr(successor, "_advance_v1_auth", advance_v1_auth)
        monkeypatch.setattr(selection, "_confirm_pointer", confirm)
        monkeypatch.setattr(stage, "_require_published_generation", lambda *_: (None, old_tree))
        monkeypatch.setattr(stage, "_project_control_release_host_assets", lambda *_: (old_asset,))
        monkeypatch.setattr(successor, "_read_retained_labels", lambda *_: {})
        monkeypatch.setattr(successor, "_reconcile_retained_labels", lambda *_a, **_kw: check_mask())
        monkeypatch.setattr(successor, "_lease_policy_store", lambda: nullcontext(SimpleNamespace(replace=replace_policy)))
        monkeypatch.setattr(successor, "_lease_file_context_api", lambda _: nullcontext(object()))
        monkeypatch.setattr(successor, "_policy_file_contexts", resolve_file_contexts)
        monkeypatch.setattr(successor, "lease_legacy_admission_fence", lambda _: nullcontext())
        monkeypatch.setattr(successor, "require_admission_mount", verify_fence)
        monkeypatch.setattr(successor, "_registry_asset", lambda _: live_registry)
        monkeypatch.setattr(successor, "_write", write)
        monkeypatch.setattr(os, "fsync", sync)

        def apply():
            return successor.apply_prepared_control_release_successor(
                previous_manifest_sha256=previous, expected_manifest_sha256=incoming, canary_mcs_pair=mcs,
                renew_v1_gpt1=renew_auth,
            )

        if interrupt in {"registry_replaced", "worker_registry_tampered"}:
            if interrupt == "registry_replaced":
                replacement = root / "replacement.json"
                replacement.write_bytes(registry_path.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(registry_path)
            with pytest.raises(stage._InstallStageError, match=successor._ERROR):
                apply()
            assert current_policy == old_policy_digest
            assert stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner) == old_pointer
            assert loaded(successor._RECEIPT) is None
            return

        if interrupt in {"context_drift", "invalid_layout", "foreign_worker_unit", "foreign_worker_requirements"}:
            expected_error = {
                "context_drift": "host_policy_file_contexts_changed",
                "invalid_layout": "host_layout_rules_unverified",
                "foreign_worker_unit": "host_successor_asset_not_owned",
                "foreign_worker_requirements": "host_successor_asset_not_owned",
            }[interrupt]
            foreign_inode = worker_files[0].stat().st_ino if worker_files else None
            with pytest.raises(stage._InstallStageError, match=expected_error):
                apply()
            assert current_policy == old_policy_digest
            assert loaded(successor._RECEIPT) is None
            assert stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner) == old_pointer
            assert asset_path.read_bytes() == old_asset.member.data
            if foreign_inode is not None:
                assert worker_files[0].stat().st_ino == foreign_inode
                assert all(not path.exists() for path in worker_files[1:])
            return

        if interrupt and interrupt != "worker_registry_advanced":
            with pytest.raises(InterruptedError):
                apply()
            assert loaded(successor._RECEIPT)["committed"] is False
            active_release, _ = stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner)
            assert active_release == (incoming if interrupt in {"pointer", "parked_pointer"} else previous)
        assert apply() == incoming
        if interrupt in {"host_asset", "parked_pointer", "worker_unit_added", "worker_requirements_added"}:
            assert recovered_sync
        new_inode = asset_path.stat().st_ino
        worker_inodes = tuple(path.stat().st_ino for path in worker_files)
        assert apply() == incoming
        assert new_inode != original_inode and asset_path.stat().st_ino == new_inode
        assert asset_path.read_bytes() == b"new unit"
        assert tuple(path.stat().st_ino for path in worker_files) == worker_inodes
        assert tuple(path.read_bytes() for path in worker_files) == tuple(
            item.member.data for item in worker_assets
        )
        assert registry_path.stat().st_ino == registry_inode and registry_path.read_bytes() == live_registry.member.data
        assert fence.stat().st_ino == fence_inode and spent.read_bytes() == b"spent activation"
        assert loaded(successor._RECEIPT)["committed"] is True
        assert loaded(successor._RECEIPT)["worker_ledger_enrolled"] is True
        assert loaded(successor._WORKER_LEDGER_RECEIPT)["complete"] is True
        assert ledger_path.read_bytes() == enrolled_ledger
        assert loaded(stage._POOL_SELECTION_RECEIPT)["scope"]["authority"] == (
            {
                **authority,
                "v1_stage": expected_stage,
                "v1_auth_source_binding": refreshed_binding if expires_after_receipt else renewed_binding,
            }
            if renew_auth else authority
        )
        assert loaded(stage._POOL_SELECTION_RECEIPT)["scope"]["targets"][0][2] == sha256(original_registry).hexdigest()
        assert stage._read_pointer_at(install_fd, stage._CURRENT_POINTER, owner)[0] == incoming
        if interrupt == "worker_registry_advanced":
            changed = live_registry.member.data + b"\n"
            live_registry = replace(live_registry, member=replace(live_registry.member, data=changed))
            registry_path.write_bytes(changed)
            assert registry_path.stat().st_ino == registry_inode
            with pytest.raises(stage._InstallStageError, match=successor._ERROR):
                apply()
        if interrupt is None:
            progressed = _encode_state(replace(SpawnLedgerStateV2.empty(), state_revision=LedgerRevision(1)))
            ledger_path.write_bytes(progressed)
            assert apply() == incoming
            assert ledger_path.read_bytes() == progressed
            ledger_path.unlink()
            with pytest.raises(stage._InstallStageError, match=successor._LEDGER_ERROR):
                apply()
            (journal / successor._WORKER_LEDGER_RECEIPT).unlink()
            with pytest.raises(stage._InstallStageError, match=successor._LEDGER_ERROR):
                apply()
            assert not ledger_path.exists()

            # A committed record from before enrollment can be replayed as-is.
            legacy = loaded(successor._RECEIPT)
            del legacy["worker_ledger_enrolled"]
            write(journal_fd, successor._RECEIPT, legacy)
            receipt_path = journal / successor._RECEIPT
            receipt_inode = receipt_path.stat().st_ino
            assert apply() == incoming
            assert not ledger_path.exists()
            assert not (journal / successor._WORKER_LEDGER_RECEIPT).exists()
            assert loaded(successor._RECEIPT) == legacy
            assert receipt_path.stat().st_ino == receipt_inode

            # A ledger without its receipt is ambiguous even for a legacy replay.
            ledger_path.write_bytes(progressed)
            ledger_path.chmod(0o600)
            with pytest.raises(stage._InstallStageError, match=successor._LEDGER_ERROR):
                apply()
            assert ledger_path.read_bytes() == progressed


@contextmanager
def ExitFds(*paths):
    descriptors = [os.open(path, os.O_DIRECTORY | os.O_CLOEXEC) for path in paths]
    try:
        yield descriptors
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def test_uncommitted_policy_replacement_loads_the_already_installed_package(monkeypatch):
    package = b"successor package"
    events = []
    handle = object()

    def operation(name):
        def call(received_handle, *options):
            assert received_handle is handle
            events.append((name, options))
            return 0
        return call

    api = SimpleNamespace(
        semanage_set_rebuild=operation("rebuild"),
        semanage_set_reload=operation("reload"),
        semanage_commit=operation("commit"),
        semanage_begin_transaction=operation("reopen"),
    )
    store = selinux_install._PolicyStore(api, handle)
    monkeypatch.setattr(store, "_installed_checksum", lambda: sha256(package).hexdigest())
    monkeypatch.setattr(selinux_install, "_policy_loaded", lambda: True)
    store.replace(-1, package, sha256(b"previous package").hexdigest())
    assert events == [("rebuild", (1,)), ("reload", (1,)), ("commit", ()), ("reopen", ())]
