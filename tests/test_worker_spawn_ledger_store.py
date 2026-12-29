from __future__ import annotations

import ast
import json
import multiprocessing
import os
import socket
import stat
import subprocess
import sys
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from test_dynamic_worker_coordinator import _build_harness
from the_hive import fleet_v1_boot_owner, worker_spawn_ledger
from the_hive.dynamic_teamlead_a3_registry import RootFleetV2RegistryError, RootFleetV2RegistryStore
from the_hive.dynamic_worker_start import start_reserved_worker
from the_hive.fleet_registry import (
    AuthKind,
    FleetAccountV2,
    FleetSnapshot,
    LimitState,
    Provider,
    SecretState,
    fleet_document,
    worker_registry_row_digest,
)
from the_hive.fleet_registry_v2_migration import _canonical_bytes
from the_hive.hive.state import HiveStateError, HiveStateStore
from the_hive.runtime_account_allocator import _lease_binding_reference_from_document
from the_hive.worker_resume import CapsuleGeneration, WorkerResumeCapsuleV2
from the_hive.worker_spawn_ledger import (
    FenceEpoch,
    LedgerRevision,
    SpawnDenied,
    SpawnLedgerStateV2,
    SpawnPhase,
    WorkerSpawnLedger,
)
from the_hive.worker_spawn_ledger_store import (
    WorkerSpawnLedgerStore,
    WorkerSpawnLedgerStoreError,
    _encode_state,
)


_LOCK = ".hive-state.lock"
_LEDGER = "worker-spawn-ledger.json"
_SPAWN_READY_TIMEOUT_SECONDS = 90


def _write_private(path: Path, payload: bytes) -> None:
    path.write_bytes(payload)
    path.chmod(0o600)


def _identity(path: Path) -> tuple[int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino


@pytest.fixture
def state_root(tmp_path):
    root = tmp_path / "existing-private-state"
    root.mkdir(mode=0o700)
    _write_private(root / _LOCK, b"")
    # Provisioning belongs to the owner. The store opens only existing state.
    _write_private(
        root / _LEDGER,
        b'{"consumed_capsule_digests":[],"failure_journals":[],"registry_intents":[],'
        b'"schema_version":2,"state_revision":0,"tickets":[],"used_lease_binding_references":[]}\n',
    )
    return root


def _store(root):
    return WorkerSpawnLedgerStore(root, expected_lock_identity=_identity(root / _LOCK))


def _next(state, **changes):
    return replace(
        state, state_revision=LedgerRevision(state.state_revision.value + 1), **changes
    )


def test_worker_start_rechecks_teamlead_and_spawn_ticket_under_registry_read(state_root):
    from the_hive import fleet_root_system_bus as root
    from the_hive.fleet_registry import FleetRuntimePrincipalV2, RunnerKind
    from the_hive.hive.state import HiveStateError

    harness = _build_harness()
    binding = "hmac-sha256:" + "a" * 64
    account = FleetAccountV2(
        "account-teamlead", "Teamlead", Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION,
        SecretState.CONFIGURED, LimitState.READY, True, None, None, None,
        credential_binding_id=binding,
    )
    teamlead = FleetRuntimePrincipalV2(
        "tl-00000000000000000000000000000001", account.account_id, "GPT1", binding,
        "teamleiterin", "persistent", Provider.OPENAI_CHATGPT, RunnerKind.CODEX_CLI,
        "gpt-6.2-sol", "low", True,
    )
    snapshot = replace(harness.registry.snapshot, accounts=(account,), runtime_principals=(teamlead,))
    _write_private(state_root / "registry.json", _canonical_bytes(snapshot))
    identity = _identity(state_root / _LOCK)
    registry = RootFleetV2RegistryStore(state_root, expected_lock_identity=identity)
    provider = SimpleNamespace(_registry=registry)
    ledger = _store(state_root)

    with registry._lease_current_snapshot() as pinned:
        root._RootWorkerUsageProvider._require_worker_teamlead_enabled(provider, teamlead.principal_id)
        assert ledger.read() == SpawnLedgerStateV2.empty()
        assert registry.worker_port("dw-" + "0" * 32).read_snapshot() == pinned
        with pytest.raises(root.RootSystemBusError, match="root_worker_requester_unverified"):
            root._RootWorkerUsageProvider._require_worker_teamlead_enabled(provider, "absent")
        with pytest.raises(HiveStateError, match="state_read_lock_already_held"):
            with ledger._state.existing_pinned_locked((identity[0], identity[1] + 1), borrow_read=True):
                pytest.fail("a different lock identity was borrowed")
        with pytest.raises(WorkerSpawnLedgerStoreError, match="spawn_ledger_unavailable"):
            ledger.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))


def test_only_teamlead_installation_planning_can_offer_a_verified_masked_slot(tmp_path, monkeypatch):
    from the_hive import fleet_home_broker_successor_v2 as successor

    owner = fleet_v1_boot_owner
    principal = "tl-c33484349b0b4a0f86ad653fd5b9ec08"

    def observe(unit):
        assert unit == owner.root.agent_unit_name_for_mcs("c311,c634")
        raise owner.BoundedProcessError("unit is masked")

    def show(_deadline, command, _properties, separator, unit):
        assert (command, separator, unit) == ("show", "--", owner.root.agent_unit_name_for_mcs("c311,c634"))
        return b"LoadState=masked\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nInvocationID=\nJob=\n"

    monkeypatch.setattr(owner, "worker_service_unit_snapshot", observe)
    monkeypatch.setattr(successor.host, "_systemctl", show)
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        deadline = monotonic_ns() + 1_000_000_000
        assert owner._available_managed_runner_slot(
            principal, parent, parent, deadline_ns=deadline, allow_masked=True,
        ) == "c311,c634"
        with pytest.raises(owner.BoundedProcessError, match="unit is masked"):
            owner._available_managed_runner_slot(principal, parent, parent, deadline_ns=deadline)
    finally:
        os.close(parent)


def test_teamlead_planning_skips_an_enrolled_slot_without_a_home(tmp_path, monkeypatch):
    owner = fleet_v1_boot_owner
    principal = "tl-00000000000000000000000000000333"
    expected_collision = "c199,c460"
    checked = []

    def observe(unit):
        checked.append(unit)
        return "", "", "retired"

    monkeypatch.setattr(owner, "worker_service_unit_snapshot", observe)
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        deadline = monotonic_ns() + 1_000_000_000
        assert owner._available_managed_runner_slot(
            principal, parent, parent, deadline_ns=deadline,
        ) == expected_collision
        checked.clear()
        alternative = owner._available_managed_runner_slot(
            principal, parent, parent, deadline_ns=deadline, excluded=frozenset({expected_collision}),
        )
        assert alternative and alternative != expected_collision
        assert checked == [owner.root.agent_unit_name_for_mcs(alternative)]
    finally:
        os.close(parent)


@pytest.mark.parametrize(("principal_prefix", "symlink"), (("dw-", False), ("tl-", True)))
def test_managed_runner_allocation_skips_a_slot_with_a_retained_role_overlay(
    tmp_path, monkeypatch, principal_prefix, symlink,
):
    owner = fleet_v1_boot_owner
    principal = principal_prefix + "3" * 32
    checked = []

    def observe(unit):
        checked.append(unit)
        return "", "", "retired"

    lease_parent = owner._lease_parent
    monkeypatch.setattr(owner, "worker_service_unit_snapshot", observe)
    monkeypatch.setattr(owner, "_lease_parent", lambda fd, path, _owner: (
        lease_parent(fd, path, (os.geteuid(), os.getegid()))
    ))
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        deadline = monotonic_ns() + 1_000_000_000
        candidate = owner._available_managed_runner_slot(principal, parent, parent, deadline_ns=deadline)
        assert candidate is not None
        previous_unit = owner.root.agent_unit_name_for_mcs(candidate)
        overlay = tmp_path / owner.root._worker_openai_drop_in_path(previous_unit).lstrip("/")
        overlay.parent.mkdir(parents=True)
        if symlink:
            overlay.symlink_to("missing")
        else:
            overlay.write_text("[Service]\nPrivateNetwork=yes\n")
        checked.clear()
        alternative = owner._available_managed_runner_slot(principal, parent, parent, deadline_ns=deadline)
        assert alternative and alternative != candidate
        assert checked == [owner.root.agent_unit_name_for_mcs(alternative)]
    finally:
        os.close(parent)


@pytest.mark.parametrize("drift", (None, "already_enabled", "credential_profile", "slot_unavailable", "worker_backend"))
def test_plan_teamlead_enrollment_preserves_the_installed_registry(state_root, monkeypatch, drift):
    from test_dynamic_worker_coordinator import _coordinate_success
    from test_fleet_control_release_v2 import SPEC
    from the_hive import queen_launch
    from the_hive.dynamic_teamlead_a3_registry import _decode_pool_snapshot
    from the_hive.fleet_v1_boot_owner import ProfileCredentialBinding, root
    from the_hive.fleet_registry import FleetSnapshotV2
    from the_hive.fleet_worker_credential_enrollment import (
        WorkerCredentialEnrollment, publish_worker_credential_enrollment_locked,
    )

    owner = fleet_v1_boot_owner
    account = FleetAccountV2(
        "native-b", "B", Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION, SecretState.CONFIGURED,
        LimitState.UNKNOWN, drift == "already_enabled", None, None, None,
    )
    worker_harness = _build_harness()
    _coordinate_success(worker_harness)
    workers = worker_harness.registry.snapshot.runtime_principals
    initial = _decode_pool_snapshot(_canonical_bytes(FleetSnapshotV2(2, 20, (account,), (), workers)))
    raw = _canonical_bytes(initial)
    base = _canonical_bytes(replace(initial, generation=19, runtime_principals=()))
    path = state_root / "registry.json"
    _write_private(path, raw)
    registry = RootFleetV2RegistryStore(state_root, expected_lock_identity=_identity(state_root / _LOCK))
    if drift == "worker_backend":
        with registry._state.existing_pinned_locked(registry._lock_identity, exclusive=True):
            publish_worker_credential_enrollment_locked(registry, WorkerCredentialEnrollment(
                "other-worker", "other_profile", "hmac-sha256:" + "d" * 64, "other_meter",
                sha256(b"backend-id").hexdigest(),
            ), prepare_staged=lambda fd: None)
    authority = SimpleNamespace(
        registry=registry, operator_owner=(1000, 1000), pid1_root=7, home_parent=8,
        read_selected_pool_base=lambda observed: base if observed == raw else pytest.fail("unexpected registry"),
        teamlead_slots=(),
    )
    monkeypatch.setattr(owner, "_lease_installed_worker_project_authority", lambda *a, **k: nullcontext(authority))
    monkeypatch.setattr(owner.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_gid=uid, pw_dir="/operator"))
    monkeypatch.setattr(owner, "_worker_openai_access_verifier", lambda fd: fd)
    monkeypatch.setattr(root, "_read_pid1_unit_boot_id", lambda fd: "01234567-89ab-cdef-0123-456789abcdef")
    monkeypatch.setattr(queen_launch, "_usage_account_for_profile", lambda usage, profile, uid: profile)
    monkeypatch.setattr(queen_launch, "_queen_usage_account", lambda *a: {"backend_account_id": "backend-id"})

    def qualify(request):
        assert len(request) == 1
        assert (request[0].fleet_account_ref, request[0].profile_id) == ("native-b", "BW_Work")
        assert request[0].access_verifier == 7
        profile = "Other" if drift == "credential_profile" else "BW_Work"
        return (("native-b", ProfileCredentialBinding(profile, "hmac-sha256:" + "a" * 64)),)

    credentials = SimpleNamespace(_qualify_openai_profile_batch=qualify)
    monkeypatch.setattr(owner, "_lease_codex_usage_credentials", lambda *a: nullcontext((Path("/usage"), credentials)))
    monkeypatch.setattr(owner, "_available_managed_runner_slot",
                        lambda *a, **k: None if drift == "slot_unavailable" else "c311,c634")
    kwargs = dict(
        account_id="native-b", profile_id="BW_Work", principal_id="tl-" + "a" * 32,
        model="gpt-6.2-sol", reasoning="low", deadline_ns=monotonic_ns() + 1_000_000_000,
    )
    pin = _identity(path)
    if drift is None:
        plan = owner.plan_installed_teamlead_enrollment(SPEC, **kwargs)
        assert plan["mcs_pair"] == "c311,c634"
        assert plan["registry_generation"] == 20
        assert plan["selected_base_sha256"] == sha256(base).hexdigest()
        assert plan["registry_sha256"] == sha256(raw).hexdigest()
        assert plan["candidate_registry_sha256"] != plan["candidate_base_sha256"]
        assert set(plan) == {
            "release_sha256", "boot_id", "account_id", "profile_id", "principal_id", "model",
            "reasoning", "mcs_pair", "registry_generation", "registry_sha256", "selected_base_sha256",
            "candidate_registry_sha256", "candidate_base_sha256", "backend_account_sha256", "usage_account_id",
        }
    else:
        error = "root_teamlead_pool_slot_unavailable" if drift == "slot_unavailable" else "root_teamlead_pool_scope_unverified"
        with pytest.raises(root.RootSystemBusError, match=error):
            owner.plan_installed_teamlead_enrollment(SPEC, **kwargs)
    assert _identity(path) == pin
    assert path.read_bytes() == raw


@pytest.mark.parametrize("drift", (
    None, "latest", "renewed", "unenrolled", "different_slot", "different_backend", "different_qualified_profile", "changed_usage_alias",
))
def test_regular_pool_prepares_the_enrolled_teamlead_slot(state_root, monkeypatch, drift):
    from dataclasses import asdict
    from test_fleet_control_release_v2 import SPEC
    from the_hive import queen_launch
    from the_hive.dynamic_teamlead import DynamicTeamleadRequest, ProfileBinding, prepare_dynamic_teamlead
    from the_hive.fleet_control_release_v2 import encode_control_release_v2
    from the_hive.fleet_home_broker_protocol import ManagedTeamleadEnrollment, ManagedTeamleadSlot
    from the_hive.fleet_registry import FleetRuntimePrincipalV2, FleetSnapshotV2, RunnerKind
    from the_hive.fleet_v1_boot_preparation import RegularV1Preparation

    owner = fleet_v1_boot_owner
    root = owner.root
    principal_id = "tl-" + "c" * 32
    profile = owner.ProfileCredentialBinding("BW_Work", "hmac-sha256:" + "f" * 64)
    slot = ManagedTeamleadSlot(principal_id, profile.profile_id, "c311,c634")
    backend_sha = sha256(b"backend-id").hexdigest()
    account = FleetAccountV2(
        "native-b", "B", Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION, SecretState.CONFIGURED,
        LimitState.READY, True, None, None, None, credential_binding_id=profile.binding_id,
    )
    principal = FleetRuntimePrincipalV2(
        principal_id, account.account_id, profile.profile_id, profile.binding_id, "teamleiterin", "persistent",
        account.provider, RunnerKind.CODEX_CLI, "gpt-6.2-sol", "low", True,
    )
    enrollment = ManagedTeamleadEnrollment(account.account_id, slot, backend_sha, "metered-work")
    snapshot = FleetSnapshotV2(2, 20, (account,), (), (principal,))
    raw_registry = _canonical_bytes(snapshot)
    registry_path = state_root / "registry.json"
    _write_private(registry_path, raw_registry)
    registry = RootFleetV2RegistryStore(state_root, expected_lock_identity=_identity(state_root / _LOCK))
    digest = sha256(encode_control_release_v2(SPEC)).hexdigest()
    preparation = RegularV1Preparation(
        "a" * 32, "01234567-89ab-cdef-0123-456789abcdef", digest, "tl-" + "a" * 32, "b" * 64,
        {
            "identity": asdict(root.BrokerIdentity("tl-" + "a" * 32, 1, "c1,c9", "GPT1", 1, "c" * 64, "d" * 64, 0)),
            "executable_path": "/usr/libexec/hive-agent",
            "home_parent": asdict(root.DirectoryIdentity(7, 40, stat.S_IFDIR | 0o700)),
        },
        (enrollment,),
    )
    assert RegularV1Preparation.decode(preparation.encode()) == preparation
    current_profile = replace(profile, binding_id="hmac-sha256:" + "a" * 64) if drift == "renewed" else profile
    auth = owner._StagedV1CanaryAuth(
        current_profile, root.DirectoryIdentity(7, 41, stat.S_IFDIR | 0o700), slot.mcs_pair,
        "e" * 64, backend_sha,
    )
    unit = root.agent_unit_name_for_mcs(slot.mcs_pair)
    overlay_path = root._worker_openai_drop_in_path(unit)
    profile_view = root._Pid1UnitFileProfile(
        unit, next(role.sha256 for role in SPEC.payloads if role.role == "systemd_units"),
        root._Pid1UnitFileSpec(root._PRODUCT_UNIT_DIRECTORY + SPEC.agent_unit_template, 0o644, "c" * 64, "release"),
        (root._Pid1UnitFileSpec(overlay_path, 0o644, "d" * 64, "host"),),
    )
    view = root._PrivilegedPid1UnitView(preparation.boot_id, digest, profile_view, ((7, 51), (7, 52)))
    authority = owner._InstalledWorkerProjectAuthority(
        1, 2, 3, registry, b"release", None, (1000, 1000),
        teamlead_slots=() if drift == "unenrolled" else preparation.teamlead_slots, regular_scope=preparation,
    )
    monkeypatch.setattr(owner, "_lease_installed_worker_project_authority", lambda *a, **k: nullcontext(authority))
    monkeypatch.setattr(owner.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_gid=uid, pw_dir="/operator"))
    monkeypatch.setattr(queen_launch, "_usage_account_for_profile", lambda *a:
                        "another-meter" if drift == "changed_usage_alias" else enrollment.usage_account_id)
    monkeypatch.setattr(queen_launch, "_queen_usage_account", lambda *a: {
        "backend_account_id": "different-backend" if drift == "different_backend" else "backend-id",
    })
    monkeypatch.setattr(owner, "_worker_openai_access_verifier", lambda fd: fd)
    monkeypatch.setattr(owner, "worker_service_unit_snapshot", lambda unit: ("", "", "retired"))
    issued = []
    credentials = SimpleNamespace(
        _qualify_openai_profile_batch=lambda _: ((
            account.account_id, replace(profile, profile_id="Other_Profile")
            if drift == "different_qualified_profile" else current_profile,
        ),),
        _lock=nullcontext(), _require_open=lambda: None,
        _managed_access_only_auth=lambda entry, binding: b"current access payload",
    )
    monkeypatch.setattr(owner, "_lease_worker_credentials", lambda *a: nullcontext((Path("/usage"), credentials)))
    monkeypatch.setattr(owner.LocalFleetHomeV2Filesystem, "_lstat_absent", lambda *a: "home" not in issued)
    def publish_home(*_args, **_kwargs):
        issued.append("home")
        return preparation.boot_id, None, auth

    def refresh_home(_parent, _name, scope, profile, payload, verify):
        verify()
        assert (scope, profile, payload) == (enrollment, current_profile, b"current access payload")
        issued.append("checked access")
        return auth

    monkeypatch.setattr(owner, "_publish_managed_home", publish_home)
    monkeypatch.setattr(owner, "_refresh_teamlead_home_auth", refresh_home)
    monkeypatch.setattr(owner, "_publish_managed_runner_overlay", lambda *a, **k: issued.append("overlay"))
    monkeypatch.setattr(owner, "_attest_managed_runner_view", lambda *a, **k: view)
    monkeypatch.setattr(root, "_pid1_runner_binding", lambda *a: (1, 2))
    monkeypatch.setattr(root, "_lease_installed_v1_home_parent", lambda *a: nullcontext(17))
    monkeypatch.setattr(root, "_lease_worker_project_receiver", lambda **k: nullcontext(("connection", 18)))
    response = []

    def send(connection, owner_pidfd, frame, raw, *, deadline_ns):
        assert (connection, owner_pidfd, frame) == ("connection", 18, root.TEAMLEAD_RUNNER_PREPARE_FRAME)
        reply = owner.prepare_teamlead_runner_once(raw, require_broker=lambda: None, deadline_ns=deadline_ns)
        if drift == "different_slot":
            reply = reply.replace(b"c311,c634", b"c311,c635")
        response.append(reply)

    monkeypatch.setattr(root, "send_worker_owner_request", send)
    monkeypatch.setattr(root, "receive_worker_project_prepared", lambda *a, **k: response.pop())
    model = "gpt-6.3-sol" if drift == "latest" else principal.model
    request = DynamicTeamleadRequest(principal_id, account.account_id, snapshot.generation, model, "low")
    plan = prepare_dynamic_teamlead(
        snapshot, request, ProfileBinding(profile.profile_id, profile.binding_id, enrollment.usage_account_id),
        allow_sol_revision=True,
    )

    def reserve():
        return root._lease_prepared_teamlead_runner(
            1, SPEC, preparation, registry, plan, enrollment, None, None, deadline_ns=monotonic_ns() + 5_000_000_000,
        )

    if drift in (None, "latest", "renewed"):
        with reserve() as source:
            assert source._teamlead_slot == slot
            assert source._teamlead_auth == auth
            assert source._profile.metered_account_id == "metered-work"
            assert source._runner_view.profile == profile_view
            assert source._binding.home == auth.home
            assert source._binding.codex_selection.model == model
        with reserve() as source:
            assert source._binding.home == auth.home
        assert issued == ["home", "overlay", "checked access", "overlay"]
    else:
        with pytest.raises(root.RootSystemBusError):
            with reserve():
                pytest.fail("unverified Teamleader reached the broker")
        assert issued == (["home", "overlay"] if drift == "different_slot" else [])
    assert registry_path.read_bytes() == raw_registry


@pytest.mark.parametrize("mode", ("renew", "interrupted", "foreign_owner", "symlink"))
def test_teamlead_auth_refresh_replaces_only_the_pinned_home_access(tmp_path, monkeypatch, mode):
    from the_hive import fleet_home_broker_successor_v2 as successor
    from the_hive.fleet_home_broker_protocol import ManagedTeamleadEnrollment, ManagedTeamleadSlot

    owner = fleet_v1_boot_owner
    root = owner.root
    backing = os.geteuid()
    if backing != os.getegid():
        pytest.skip("fixture needs matching user and group")
    monkeypatch.setattr(owner, "_STATE_DIRECTORY_BACKING_ID", backing)
    monkeypatch.setattr(successor, "_V1_BACKING_OWNER", (backing, backing))
    slot = ManagedTeamleadSlot("tl-" + "c" * 32, "BW_Work", "c311,c634")
    enrollment = ManagedTeamleadEnrollment("native-b", slot, "e" * 64, "BW_Work")
    profile = owner.ProfileCredentialBinding(slot.profile_id, "hmac-sha256:" + "f" * 64)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    target = home / "auth.json"
    previous, payload = b"previous access-only fixture", b"renewed access-only fixture"
    foreign = tmp_path / "foreign"
    if mode == "symlink":
        foreign.write_bytes(previous)
        target.symlink_to(foreign)
    else:
        target.write_bytes(previous)
        target.chmod(0o400)
    observed = home.stat()
    identity = root.DirectoryIdentity(observed.st_dev, observed.st_ino, observed.st_mode)

    def getxattr(fd, name):
        if name == owner._TEAMLEAD_HOME_OWNER_XATTR:
            return b"foreign owner" if mode == "foreign_owner" else owner._encode_teamlead_home_owner(enrollment, identity)
        assert name == "security.selinux"
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            return f"system_u:object_r:the_hive_agent_home_t:s0:{slot.mcs_pair}".encode("ascii")
        return successor._v1_gpt1_auth_context(slot.mcs_pair)

    monkeypatch.setattr(os, "getxattr", getxattr)
    monkeypatch.setattr(os, "setxattr", lambda *a: None)
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    checks = []

    def verify():
        checks.append(True)
        if mode == "interrupted" and len(checks) == 2:
            raise InterruptedError("before credential replacement")

    try:
        old_inode = target.lstat().st_ino
        if mode == "renew":
            auth = owner._refresh_teamlead_home_auth(parent, home.name, enrollment, profile, payload, verify)
            new_inode = target.stat().st_ino
            assert auth.home == identity
            assert auth.profile == profile
            assert auth.auth_sha256 == sha256(payload).hexdigest()
            assert auth.account_sha256 == enrollment.backend_account_sha256
            assert new_inode != old_inode and target.read_bytes() == payload
            directory_syncs = []
            sync = os.fsync

            def observe_sync(fd):
                if os.path.samestat(os.fstat(fd), observed):
                    directory_syncs.append(fd)
                sync(fd)

            monkeypatch.setattr(os, "fsync", observe_sync)
            assert owner._refresh_teamlead_home_auth(parent, home.name, enrollment, profile, payload, verify) == auth
            assert target.stat().st_ino == new_inode
            assert len(directory_syncs) == 1
        else:
            expected = root.RootSystemBusError if mode == "foreign_owner" else OSError
            with pytest.raises(expected):
                owner._refresh_teamlead_home_auth(parent, home.name, enrollment, profile, payload, verify)
            assert target.lstat().st_ino == old_inode
            assert target.read_bytes() == previous
            if mode == "symlink":
                assert target.is_symlink() and foreign.read_bytes() == previous
        assert tuple(home.iterdir()) == (target,)
    finally:
        os.close(parent)


def _mock_worker_observer(monkeypatch, owner, *, uid, gid, home):
    account = SimpleNamespace(pw_name="operator", pw_gid=gid, pw_dir=str(home))
    monkeypatch.setattr(owner.pwd, "getpwuid", lambda actual_uid: account if actual_uid == uid else None)
    monkeypatch.setattr(owner.os, "getgrouplist", lambda user, group: [group + 1, group])


def test_worker_observer_rejects_a_mismatched_registered_account(tmp_path, monkeypatch):
    from the_hive import native_worker_project_owner as owner
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoffError

    _mock_worker_observer(monkeypatch, owner, uid=1000, gid=1000, home=tmp_path)
    with pytest.raises(WorkerProjectHandoffError, match="worker_project_observer_unverified"):
        owner._vault_observer_process_options(
            uid=1000, gid=1000, home=str(tmp_path), user="different",
        )


@pytest.mark.parametrize("outcome", ("revoked", "ready", "premature_reply"))
def test_host_worker_publication_waits_for_current_queen(tmp_path, monkeypatch, outcome):
    from the_hive import native_worker_project_owner as owner
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoffError

    uid, gid = os.getuid(), os.getgid()
    if not uid or not gid:
        pytest.skip("operator child test requires a non-root identity")
    actual_popen = subprocess.Popen
    executable = sys.executable
    authorizations = []

    def launch(argv, **scope):
        assert scope["extra_groups"] == (gid, gid + 1)
        child_fd, = scope["pass_fds"]
        assert str(child_fd) in argv
        read_request = (
            "import json,socket,sys; s=socket.socket(fileno=int(sys.argv[1])); "
            "size=int.from_bytes(s.recv(4),'big'); frame=s.recv(size+1); "
            "assert len(frame)==size+1 and frame.startswith(b'+'); "
            "assert json.loads(frame[1:])==['queen-codex-master','codex-master',{'request_id':'example'}]; "
        )
        authorize = "" if outcome == "premature_reply" else "s.sendall(b'QC'); assert s.recv(3)==b'OK'; "
        reply = "s.sendall(b'{\"status\":\"ready\"}'); assert s.recv(3)==b'OK'"
        code = read_request + authorize + reply
        return actual_popen([executable, "-c", code, str(child_fd)], pass_fds=(child_fd,))

    def require_current():
        authorizations.append(True)
        if outcome == "revoked":
            raise WorkerProjectHandoffError("fixture_queen_authorization_revoked")

    _mock_worker_observer(monkeypatch, owner, uid=uid, gid=gid, home=tmp_path)
    monkeypatch.setattr(owner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(owner, "sys", SimpleNamespace(executable=executable, flags=SimpleNamespace(isolated=True)))
    monkeypatch.setattr(owner, "run_worker_host_mount_operation", lambda operation: operation())
    monkeypatch.setattr(owner.subprocess, "Popen", launch)

    def publish():
        return owner.publish_operator_worker_order(
            b'{"request_id":"example"}', "queen-codex-master", "codex-master",
            require_current, monotonic_ns() + 5_000_000_000,
            image=tmp_path, uid=uid, gid=gid, home=str(tmp_path), user="operator",
        )

    if outcome == "ready":
        assert publish() == b'{"status":"ready"}'
    else:
        expected = "fixture_queen_authorization_revoked" if outcome == "revoked" else "worker_order_publication_invalid"
        with pytest.raises(WorkerProjectHandoffError, match=expected):
            publish()
    assert authorizations == ([] if outcome == "premature_reply" else [True])


@pytest.mark.parametrize("outcome", ("restore", "replay", "changed_plan"))
def test_native_worker_return_acknowledges_only_restored_or_already_completed_use(state_root, monkeypatch, outcome):
    from the_hive import native_worker_project_owner as owner
    from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoffError
    from the_hive.runtime_process import WorkerServiceScopeIdentity
    from the_hive.worker_spawn_ledger import WorkerPermissionReceipt
    from the_hive.worktree_lifecycle import RuntimeProcessIdentity, UseLease, WorktreeBinding, _current_process_identity

    uid, gid = os.getuid(), os.getgid()
    if not uid or not gid:
        pytest.skip("operator child test requires a non-root identity")
    current = _current_process_identity()
    prepared = UseLease(
        "root-worker-use", WorktreeBinding("repo:1:2", state_root, state_root, *_identity(state_root), 1),
        "dw-" + "7" * 32, "request-a", "workpackage-one", 3, 5, current, None, None, 1,
    )
    unit = agent_unit_name_for_mcs("c1,c9")
    post = WorkerServiceScopeIdentity(unit, f"/system.slice/{unit}", "a" * 32, 1, 2, current.boot_id, 2000, 2000)
    runtime = RuntimeProcessIdentity(7, 8, current.boot_id, 7, "a" * 64)
    use = replace(prepared, revision=4, fence=6, runtime_process=runtime, runtime_scope=post)
    plan = b"plan"
    request = owner.WorkerProjectReturn(prepared, use, WorkerPermissionReceipt(sha256(plan).hexdigest(), len(plan)), "c1,c9")
    assert owner.WorkerProjectReturn.decode(request.encode()) == request
    actual_popen = subprocess.Popen
    executable = sys.executable
    owner_pidfd = os.pidfd_open(os.getpid())
    touched = []

    def launch(argv, **kwargs):
        assert kwargs["extra_groups"] == (gid, gid + 1)
        private, original = kwargs["pass_fds"]
        assert original == owner_pidfd and str(private) in argv
        code = (
            "import os,socket,struct,sys; sys.stdin.buffer.read(); "
            "s=socket.socket(fileno=int(sys.argv[1])); "
            "fd=os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY); "
            "mode=sys.argv[3]; "
            "exec(\"if mode != 'replay':\\n s.sendmsg([b'R'], "
            "[(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack('=i',fd))]); "
            "s.send(b'P'+(b'plan' if mode=='restore' else b'fake')); assert s.recv(2)==b'OK'\"); "
            "s.send(bytes.fromhex(sys.argv[4])); assert s.recv(1)==b''; os.close(fd)"
        )
        return actual_popen(
            [executable, "-c", code, str(private), str(state_root), outcome, request.completion().hex()],
            pass_fds=(private, original), stdin=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )

    def restore(fd, raw):
        assert (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == _identity(state_root)
        assert raw == plan
        touched.append(True)

    _mock_worker_observer(monkeypatch, owner, uid=uid, gid=gid, home=state_root)
    monkeypatch.setattr(owner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(owner, "sys", SimpleNamespace(executable=executable, flags=SimpleNamespace(isolated=True)))
    monkeypatch.setattr(owner.subprocess, "Popen", launch)
    monkeypatch.setattr(owner, "run_worker_host_mount_operation", lambda operation: operation())
    try:
        def finish():
            return owner.return_operator_worker_project(
                request, owner_pidfd, monotonic_ns() + 5_000_000_000, restore,
                image=state_root, uid=uid, gid=gid, home=str(state_root), user="operator",
            )
        if outcome == "changed_plan":
            with pytest.raises(WorkerProjectHandoffError, match="worker_project_permission_receipt_changed"):
                finish()
        else:
            assert finish() == request.completion()
        assert touched == ([True] if outcome == "restore" else [])
    finally:
        os.close(owner_pidfd)


@pytest.mark.parametrize("drift", (
    None, "phase", "permissions", "assignment", "quarantined", "quarantined_live",
    "administrative_running", "administrative_running_live", "administrative_already_stopped",
    "administrative_quarantined", "administrative_bad_ack",
    "administrative_pending", "administrative_pending_live", "administrative_pending_running", "pending_ordinary",
))
def test_root_worker_project_return_requires_the_current_ledger_grant(state_root, monkeypatch, drift):
    from test_fleet_control_release_v2 import SPEC
    from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
    from the_hive.native_worker_project_owner import WorkerProjectReturn
    from the_hive.runtime_process import WorkerServiceScopeIdentity
    from the_hive.worker_spawn_ledger import WorkerPermissionReceipt
    from the_hive.worktree_lifecycle import RuntimeProcessIdentity, UseLease, WorktreeBinding, _current_process_identity

    boot = fleet_v1_boot_owner
    order_id = "return-request"
    harness = _build_harness(claim_assignment=lambda ledger, teamlead, evidence: ledger._insert_teamlead_assignment(
        order_id, "b5-3-package", "sha256:" + "c" * 64, teamlead, evidence, False,
    ))
    reserved = harness.port.coordinate(harness.ticket, harness.carrier)
    administrative = drift is not None and drift.startswith("administrative_")
    recover_bound = drift in ("administrative_running", "administrative_running_live", "administrative_already_stopped")
    pending = drift is not None and "pending" in drift
    quarantined = drift in (
        "quarantined", "quarantined_live", "administrative_quarantined", "administrative_bad_ack",
        "administrative_pending", "administrative_pending_live", "pending_ordinary",
    )
    if quarantined:
        assert harness.port.claim_start(reserved) is None
        assert harness.port.advance_start(reserved, SpawnPhase.START_GRANTED)
        assert harness.port.quarantine_unknown_or_started(reserved)["status"] == "QUARANTINED"
        ticket = reserved._attempt.ticket
    else:
        phase = {"phase": SpawnPhase.START_GRANTED, "administrative_already_stopped": SpawnPhase.STOPPED}.get(
            drift, SpawnPhase.RUNNING,
        )
        ticket = replace(reserved._attempt.ticket, phase=phase)
    ledger = harness.backend.read()
    (intent,) = ledger.registry_intents
    plan = b"plan"
    receipt = WorkerPermissionReceipt(sha256(plan).hexdigest(), len(plan))
    ledger = replace(
        ledger, tickets=(ticket,),
        registry_intents=(replace(intent, project_permissions=receipt if drift != "permissions" else
                                  replace(receipt, sha256="e" * 64)),),
    )
    _write_private(state_root / _LEDGER, _encode_state(ledger))
    registry = SimpleNamespace(
        _lease_current_snapshot=lambda: nullcontext(harness.registry.snapshot),
        _lock_identity=_identity(state_root / _LOCK),
        _state=SimpleNamespace(
            _root=state_root, _read_private_bytes_locked=lambda *a, **k: (state_root / _LEDGER).read_bytes(),
        ),
    )
    current = _current_process_identity()
    prepared = UseLease(
        "root-worker-use", WorktreeBinding("repo:1:2", state_root, state_root, *_identity(state_root), 1),
        harness.port.principal_id, order_id, ticket.work_package_id if drift != "assignment" else "other",
        3, 5, current, None, None, 1,
    )
    unit = agent_unit_name_for_mcs("c1,c9")
    scope = WorkerServiceScopeIdentity(unit, f"/system.slice/{unit}", "a" * 32, 1, 2, current.boot_id, 2000, 2000)
    runtime = RuntimeProcessIdentity(7, 8, current.boot_id, 7, "a" * 64)
    bound = replace(prepared, revision=4, fence=6, runtime_process=runtime, runtime_scope=scope)
    request = WorkerProjectReturn(prepared, None if pending else bound, receipt, "c1,c9")
    monkeypatch.setattr(boot, "_lease_installed_worker_project_authority",
                        lambda *a, **k: nullcontext(SimpleNamespace(registry=registry, runtime_fd=42, pid1_root=43)))
    restored = []
    observed_end = []
    retired = []

    def observe_end(lease, *, now):
        assert lease == bound and now >= bound.started_at
        observed_end.append(True)
        if drift in ("quarantined_live", "administrative_running_live"):
            from the_hive.worktree_lifecycle import WorktreeLifecycleError
            raise WorktreeLifecycleError("runtime_process_active")

    if quarantined or recover_bound:
        monkeypatch.setattr(boot.RuntimeEndEvidence, "observe", observe_end)

    def restore(runtime_fd, pending, ended, pin, raw, source, **options):
        assert (runtime_fd, pending, ended, pin, raw, source) == (42, prepared, bound, receipt, plan, 11)
        assert options["worker_owner"] == (2000, 2000) and options["mcs_pair"] == "c1,c9"
        restored.append(True)
        return True

    def finish(current_request, restore_project):
        assert current_request == request
        restore_project(11, plan)
        return b"incomplete" if drift == "administrative_bad_ack" else request.completion()

    def retire(worker, completion, *, recover_quarantined):
        assert worker.principal_id == request.lease.principal_id and completion.confirms(request.lease)
        assert recover_quarantined == quarantined and restored == [True]
        if recover_bound:
            final = _store(state_root).read()
            assert final.tickets[0].phase is SpawnPhase.STOPPED
            assert final.registry_intents == ledger.registry_intents
            assert final.failure_journals == ledger.failure_journals
        retired.append(True)

    registry.retire_completed_worker = retire

    monkeypatch.setattr(boot, "_return_worker_project_views", restore)

    def require_retired(root_fd, mcs_pair):
        assert (root_fd, mcs_pair) == (43, "c1,c9")
        if drift == "administrative_pending_live":
            boot.root._fail("root_worker_project_return_unverified")

    def restore_pending(raw, lease, mcs_pair, pin, source, *, retire_views):
        assert (raw, lease, mcs_pair, pin, source) == (plan, prepared, "c1,c9", receipt, 11)
        restored.append(True)

    monkeypatch.setattr(boot, "_require_retired_worker_slot", require_retired)
    monkeypatch.setattr(boot, "restore_retired_pending_worker_source", restore_pending)

    def execute():
        return boot.return_worker_project_once(
            boot.encode_worker_return_order(SPEC, request), finish=finish, require_broker=lambda: None,
            deadline_ns=monotonic_ns() + 1_000_000_000,
            retire_quarantine=administrative and not recover_bound,
            retire_ended=recover_bound,
        )

    if drift in (
        None, "quarantined", "administrative_quarantined", "administrative_pending",
        "administrative_running", "administrative_already_stopped",
    ):
        assert execute() == request.completion() and restored == [True]
    elif drift in ("quarantined_live", "administrative_running_live"):
        from the_hive.worktree_lifecycle import WorktreeLifecycleError
        with pytest.raises(WorktreeLifecycleError, match="runtime_process_active"):
            execute()
        assert not restored
    else:
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_return_unverified"):
            execute()
        assert restored == ([True] if drift == "administrative_bad_ack" else [])
    assert observed_end == ([True] if (quarantined or recover_bound) and not pending else [])
    assert retired == ([True] if drift in (
        "administrative_quarantined", "administrative_pending", "administrative_running", "administrative_already_stopped",
    ) else [])


@pytest.mark.parametrize("state,cgroup_absent,accepted", (
    (("", "", "retired"), True, True),
    (("", "", "not-found"), False, False),
    (("/system.slice/worker", "e" * 32, "loaded"), True, False),
))
def test_retired_pending_worker_slot_requires_idle_unit_and_absent_cgroup(monkeypatch, state, cgroup_absent, accepted):
    boot = fleet_v1_boot_owner
    monkeypatch.setattr(boot, "worker_service_unit_snapshot", lambda unit: state)
    monkeypatch.setattr(boot, "_lease_parent", lambda *args: nullcontext((42, "unit")))
    monkeypatch.setattr(boot.LocalFleetHomeV2Filesystem, "_lstat_absent", staticmethod(lambda *args: cgroup_absent))
    if accepted:
        boot._require_retired_worker_slot(43, "c1,c9")
    else:
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_return_unverified"):
            boot._require_retired_worker_slot(43, "c1,c9")


def test_native_worker_authorization_transfers_full_scoped_payload(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from the_hive import fleet_worker_project_handoff as wire

    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    owner = os.pidfd_open(os.getpid())
    deadline = monotonic_ns() + 2_000_000_000
    body = b"workpackage authorization" * 8000
    monkeypatch.setattr(wire, "_require_project_owner_peer", lambda _: None)
    try:
        with left, right, ThreadPoolExecutor(max_workers=1) as pool:
            transfer = pool.submit(wire.send_worker_authorization, left, owner, body, deadline_ns=deadline)
            assert wire.receive_worker_authorization(right, owner, deadline_ns=deadline) == body
            transfer.result(timeout=1)
            left.send(wire._AUTHORIZATION_SIZE.pack(4))
            left.send(b"wrong packet size")
            with pytest.raises(wire.WorkerProjectHandoffError, match="worker_authorization_invalid"):
                wire.receive_worker_authorization(right, owner, deadline_ns=deadline)
    finally:
        os.close(owner)


@pytest.mark.parametrize("failure", ("ordinary", "capsule_missing", "registry_changed"))
def test_native_project_plan_requires_the_current_allocated_workpackage(tmp_path, monkeypatch, failure):
    from test_fleet_control_release_v2 import SPEC
    from the_hive.fleet_worker_assignment_handoff import (
        WorkerAssignmentAuthorization, WorkerAssignmentQuery, WorkerProjectReservationQuery,
    )
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder

    boot = fleet_v1_boot_owner
    order_id = "plan-request"
    harness = _build_harness(
        resume_requirement=failure == "capsule_missing",
        claim_assignment=lambda ledger, teamlead, evidence: ledger._insert_teamlead_assignment(
            order_id, "b5-3-package", "sha256:" + "c" * 64, teamlead, evidence, failure == "capsule_missing",
        ),
    )
    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    original_stat = os.fstat
    monkeypatch.setattr(boot.os, "fstat", lambda fd: SimpleNamespace(st_gid=42) if fd == directory else original_stat(fd))
    stage = [("", "", "not-found")]
    monkeypatch.setattr(boot, "worker_service_unit_snapshot", lambda unit: stage[0])
    cancellation = None
    sent = []
    acknowledged = []
    rollback = ExitStack()

    def project(ticket, carrier, lease_binding):
        nonlocal cancellation
        assert ticket.phase is SpawnPhase.LEASE_RESERVED
        registry = SimpleNamespace(
            _lease_current_snapshot=lambda: nullcontext(harness.registry.snapshot),
            _state=SimpleNamespace(_read_private_bytes_locked=lambda *a, **k: _encode_state(harness.backend.read())),
        )
        authority = boot._InstalledWorkerProjectAuthority(
            directory, directory, directory, registry, b"release", None, (1000, 1000),
        )
        monkeypatch.setattr(boot, "_lease_installed_worker_project_authority", lambda *a, **k: nullcontext(authority))
        query = WorkerProjectReservationQuery(
            WorkerAssignmentQuery(
                TeamleadWorkerOrder(order_id, "codex-master", ticket.work_package_id, 1),
                "tl-" + "7" * 32, "queen-codex-master",
            ), ticket.topic_digest, ticket.authorized_teamlead_authority_digest, harness.port.principal_id,
        )
        order = boot._WorkerProjectPlanOrder(SPEC, query, ticket.ledger_revision.value, ticket.fence_epoch.value)
        observed = []

        def produce(payload, projection):
            observed.append((WorkerProjectReservationQuery.decode(payload), projection))
            return b"plan" if projection[2] else b"OK"

        for invalid in (
            replace(order, revision=order.revision + 1),
            replace(order, fence=order.fence + 1),
            replace(order, query=replace(query, topic_digest="sha256:" + "f" * 64)),
        ):
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_plan_unverified"):
                boot.plan_worker_project_once(invalid.encode(), plan=produce, require_broker=lambda: None,
                                              deadline_ns=monotonic_ns() + 1_000_000_000)
        for invalid in (
            replace(order, deadline_ns=True),
            replace(order, deadline_ns=0),
            replace(order, deadline_ns=2**63),
            replace(order, cancel=True, deadline_ns=monotonic_ns()),
        ):
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_plan_unverified"):
                boot._WorkerProjectPlanOrder.decode(invalid.encode())
        stage[0] = ("/system.slice/occupied", "a" * 32, "loaded")
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_plan_slot_unavailable"):
            boot.plan_worker_project_once(order.encode(), plan=produce, require_broker=lambda: None,
                                          deadline_ns=monotonic_ns() + 1_000_000_000)
        assert observed == []
        stage[0] = ("", "", "not-found")
        response = boot.plan_worker_project_once(
            order.encode(), plan=produce, require_broker=lambda: None,
            deadline_ns=monotonic_ns() + 1_000_000_000,
        )
        selected, plan = response.split(b"\n", 1)
        assert plan == b"plan"
        pair = selected.decode("ascii")
        boot.root.agent_unit_name_for_mcs(pair)
        assert observed == [(query, (42, ticket.fence_epoch.value, pair))]
        occupied = boot.root.agent_start_home_path_for_mcs(pair).rsplit("/", 1)[-1]
        os.mkdir(occupied, dir_fd=directory)
        try:
            alternate = boot.plan_worker_project_once(
                order.encode(), plan=produce, require_broker=lambda: None,
                deadline_ns=monotonic_ns() + 1_000_000_000,
            ).split(b"\n", 1)[0].decode("ascii")
            assert alternate != pair
            assert observed[-1] == (query, (42, ticket.fence_epoch.value, alternate))
        finally:
            os.rmdir(occupied, dir_fd=directory)

        def cancel():
            return boot.plan_worker_project_once(
                replace(order, cancel=True).encode(), plan=produce, require_broker=lambda: None,
                deadline_ns=monotonic_ns() + 1_000_000_000,
            )

        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_plan_unverified"):
            cancel()
        cancellation = cancel

        # The broker can form the cancellation from the original request when no plan was received.
        root = boot.root
        sessions = object.__new__(root._RootManagedPoolSessions)
        monkeypatch.setattr(type(sessions), "_worker_assignment_query", lambda *_: query.assignment)
        monkeypatch.setattr(root, "_lease_worker_project_receiver", lambda **_: nullcontext((object(), 17)))
        monkeypatch.setattr(root, "send_worker_owner_request", lambda _s, _p, _f, body, **_: sent.append(body))

        def receive(_connection, _owner, *, deadline_ns):
            payload = sent[-1]
            order = boot._WorkerProjectPlanOrder.decode(payload)
            if not order.cancel:
                assert order.deadline_ns == request_deadline == deadline_ns
                raise TimeoutError("project plan reply lost")
            assert order.deadline_ns is None
            reply = boot.plan_worker_project_once(
                payload, plan=produce, require_broker=lambda: None, deadline_ns=deadline_ns,
            )
            acknowledged.append(reply)
            return reply

        monkeypatch.setattr(root, "receive_worker_authorization", receive)
        approval = WorkerAssignmentAuthorization(
            SimpleNamespace(workpackage_id=query.assignment.order.work_package_id, version=1),
            query.topic_digest, harness.teamlead, query.worker_id,
        )
        request_deadline = monotonic_ns() + 1_000_000_000
        with pytest.raises(TimeoutError, match="project plan reply lost"):
            sessions.plan_worker_project(
                object(), approval, ticket, lambda _: None, release=SPEC,
                deadline_ns=request_deadline, rollback=rollback,
            )
        identity = harness.projection_port.project(ticket, carrier, lease_binding)
        return harness.module.WorkerStartProjection(
            ticket, identity, worker_spawn_ledger.WorkerPermissionReceipt("a" * 64, 413),
        )

    try:
        port = replace(harness.port, projection_port=replace(harness.projection_port, project=project))
        receipt = port.coordinate(harness.ticket, harness.carrier)
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_project_plan_unverified"):
            cancellation()
        if failure == "registry_changed":
            harness.registry.snapshot = replace(harness.registry.snapshot, runtime_principals=())
            result = start_reserved_worker(
                port, receipt,
                prepare=lambda *_: pytest.fail("unconfirmed registry reached preparation"),
                execute_project=lambda *_: pytest.fail("unconfirmed registry started a Worker"),
            )
            assert result == {"status": "denied", "reason": "dynamic_worker_start_registry_changed"}
            assert harness.ledger.read(harness.ticket.request_id).phase is SpawnPhase.QUARANTINED
        else:
            result = port.compensate_not_started(receipt)
            assert result["status"] == ("QUARANTINED" if failure == "capsule_missing" else "ROLLED_BACK")
        rollback.close()
        assert [boot._WorkerProjectPlanOrder.decode(payload).cancel for payload in sent] == [False, True]
        assert acknowledged == [b"OK"]
        assert cancellation() == b"OK"
    finally:
        rollback.close()
        os.close(directory)


@pytest.mark.parametrize("drift", (None, "pidfd", "main_pid", "invocation", "label"))
@pytest.mark.parametrize("executor", (False, True, "gemini"))
def test_native_worker_binding_witnesses_the_exact_live_process(monkeypatch, tmp_path, drift, executor):
    from the_hive import fleet_agent_launcher
    from the_hive.dynamic_teamlead_pending_start import Pid1PostStart
    from the_hive.fleet_home_broker_linux import PidfdIdentity
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoff, WorkerRuntimeUse

    boot = fleet_v1_boot_owner
    root = boot.root
    mcs = "c1,c9"
    unit = root.agent_unit_name_for_mcs(mcs)
    group = f"/system.slice/{unit}"
    ref = WorkerProjectHandoff("use-proof", 3, 5, "dw-" + "7" * 32, "workpackage-one")
    post = Pid1PostStart(unit, "a" * 32, 7, 8, 1, 120, 10010, 10010, PidfdIdentity(17, 100))
    expected = WorkerRuntimeUse(ref, post, (2, 3))
    assert WorkerRuntimeUse.decode(expected.encode()) == expected
    identity = SimpleNamespace(agent_id=ref.principal_id, mcs_pair=mcs)
    gemini = executor == "gemini"
    executor_pin = root.AgentStartExecutablePin("/usr/libexec/the-hive-native-codex", "b" * 64)
    home = SimpleNamespace(
        identity=identity, release="released", executable=executor_pin if gemini else "pinned program",
        auth=boot._StagedGeminiWorkerHome(
            ref.principal_id, root.DirectoryIdentity(2, 3, 0o40700), mcs,
            boot.AgentStartGeminiSelection("gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3.1-flash-lite", "low"),
        ) if gemini else None,
    )
    monkeypatch.setattr(boot._WorkerProjectHomeOrder, "decode", lambda raw: home)
    binary = tmp_path / "exe"
    binary.write_bytes(b"fixture")
    binary.chmod(0o755)
    tool_binary = tmp_path / "executor" if gemini else binary
    if gemini:
        tool_binary.write_bytes(b"fixture executor")
        tool_binary.chmod(0o755)
    checked = []

    def check_program(program, pin, mode):
        assert os.path.samestat(os.fstat(program), (tool_binary if pin == executor_pin else binary).stat())
        checked.append((pin, mode))

    monkeypatch.setattr(fleet_agent_launcher, "_check_v2_program", check_program)
    if gemini:
        stat_file = os.stat

        def stat_fixture(path, *args, **kwargs):
            if path == "usr/bin/python3" and kwargs.get("dir_fd") == 42:
                return stat_file(binary)
            return stat_file(path, *args, **kwargs)

        monkeypatch.setattr(os, "stat", stat_fixture)
        monkeypatch.setattr(
            fleet_agent_launcher, "_check_v2_python_interpreter",
            lambda running, installed: checked.append(("interpreter", os.path.samestat(running, installed))),
        )

    @contextmanager
    def proc_pid(_root, _pid):
        descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield descriptor
        finally:
            os.close(descriptor)

    @contextmanager
    def lease(callback, *args):
        if getattr(callback, "args", ())[:1] == ("exe",):
            with binary.open("rb") as program:
                yield program.fileno()
        elif callback is root._openat2 and args[1] == executor_pin.path.removeprefix("/"):
            with tool_binary.open("rb") as program:
                yield program.fileno()
        else:
            yield 37 if args else 36

    process = SimpleNamespace(
        lease_pidfd=lambda pid: nullcontext(31),
        lease_proc_root=lambda: nullcontext(32),
        lease_proc_pid=proc_pid,
        lease_cgroup_root=lambda: nullcontext(34),
        lease_cgroup=lambda fd, path: nullcontext(35),
        _lease=lease,
        cgroup_identity=lambda fd: (7, 8),
        read_pid1_start_proc=lambda fd: root._Pid1StartProcObservation(100, 10010, 10010, group),
        read_proc_label=lambda fd: f"system_u:system_r:the_hive_agent_t:s0:{mcs}".encode() if drift != "label" else b"other",
    )
    registry = SimpleNamespace(
        _lease_current_snapshot=lambda: nullcontext(SimpleNamespace(generation=7)),
        _state=SimpleNamespace(_read_private_bytes_locked=lambda *a, **k: b"root-ledger"),
    )
    @contextmanager
    def installed_authority(*args, **kwargs):
        with proc_pid(None, None) as runtime_fd:
            scope = boot.RegularV1Preparation(
                "fixture", "fixture", "fixture", "v1", "fixture",
                {"executable_path": executor_pin.path, "executable_mode": 0o755,
                 "identity": {"executable_fingerprint": executor_pin.fingerprint}},
            )
            yield SimpleNamespace(
                registry=registry, home_parent=42, runtime_fd=runtime_fd,
                pid1_root=42, regular_scope=scope,
            )

    monkeypatch.setattr(boot, "_lease_installed_worker_project_authority", installed_authority)
    monkeypatch.setattr(boot, "read_worker_project_start", lambda *a, **k: ("worker", "receipt", "ticket"))
    monkeypatch.setattr(boot, "_reopen_worker_project_home", lambda *a, **k: None)
    monkeypatch.setattr(root, "_NativePid1ProcessOperations", lambda: process)
    monkeypatch.setattr(root, "_require_control2_pidfd", lambda *_: None)
    monkeypatch.setattr(root, "pidfs_identity", lambda _: (2, 3 if drift != "pidfd" else 4))
    monkeypatch.setattr(boot, "worker_service_unit_snapshot",
                        lambda _: (group, post.invocation_id if drift != "invocation" else "b" * 32, "loaded"))
    monkeypatch.setattr(boot, "_systemctl", lambda *a: b"17\n" if drift != "main_pid" else b"18\n")
    forwarded = []

    def bind(observed, worker_fd, group_fd, workspace_fd):
        forwarded.append((observed, worker_fd, group_fd, workspace_fd))
        return b"bound use"

    def bind_executor(observed, worker_fd, group_fd, workspace_fd, proof):
        assert (proof.permissions, proof.mcs_pair) == ("receipt", mcs)
        assert os.path.samestat(os.fstat(proof.executable_fd), tool_binary.stat())
        assert os.path.samestat(os.fstat(proof.runtime_fd), tmp_path.stat())
        return bind(observed, worker_fd, group_fd, workspace_fd)

    def execute():
        return boot.bind_worker_project_once(
            boot.encode_worker_runtime_order(expected, b"home"),
            **({"bind_executor": bind_executor} if executor else {"bind": bind}),
            require_broker=lambda: None,
            deadline_ns=monotonic_ns() + 1_000_000_000,
        )

    if drift is None:
        assert execute() == b"bound use"
        assert forwarded == [(expected, 31, 35, 37)]
        assert checked == (
            [("interpreter", True), (executor_pin, 0o755)] if gemini else
            [("pinned program", 0o755)] if executor else []
        )
    else:
        with pytest.raises(root.RootSystemBusError, match="root_worker_runtime_unverified"):
            execute()
        assert forwarded == []
        assert checked == []


@pytest.mark.parametrize("drift", [None, "group", "uid", "extra_group", "membership"])
@pytest.mark.parametrize("broker_gid", [None, 965])
def test_executor_admission_checks_the_held_worker_group_before_release(tmp_path, monkeypatch, drift, broker_gid):
    boot = fleet_v1_boot_owner
    cgroup = tmp_path / "cgroup.procs"
    cgroup.touch()
    unit = boot.root.agent_unit_name_for_mcs("c1,c9")
    group = f"/system.slice/{unit}"
    worker = SimpleNamespace(
        unit_name=unit, main_process=SimpleNamespace(pid=17), agent_uid=10010, agent_gid=10010,
        cgroup_dev=7, cgroup_ino=8,
    )
    observations = iter((
        boot.root._Pid1StartProcObservation(123, 0 if drift == "uid" else 10010, 10010, "/system.slice/owner"),
        boot.root._Pid1StartProcObservation(123, 10010, 10010, "/system.slice/owner" if drift == "membership" else group),
    ))
    allowed_groups = (10010,) if broker_gid is None else (broker_gid, 10010)
    process = SimpleNamespace(
        lease_pidfd=lambda pid: nullcontext(31),
        lease_proc_root=lambda: nullcontext(32),
        lease_proc_pid=lambda fd, pid: nullcontext(33),
        lease_cgroup_root=lambda: nullcontext(34),
        lease_cgroup=lambda fd, path: nullcontext(35),
        read_pid1_start_proc=lambda fd: next(observations),
        cgroup_identity=lambda fd: (7, 9) if drift == "group" and fd == 35 else (7, 8),
        read_proc_groups=lambda fd: (0, *allowed_groups) if drift == "extra_group" else allowed_groups,
    )
    monkeypatch.setattr(boot.root, "_NativePid1ProcessOperations", lambda: process)
    monkeypatch.setattr(boot.root, "_require_control2_pidfd", lambda fd, pid: None)
    checks = []
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        def admit():
            return boot.admit_worker_executor(
                18, worker, descriptor, require_current=lambda: checks.append(True), project_gid=broker_gid,
            )

        if drift is None:
            admit()
            assert checks == [True, True]
        else:
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_executor_scope_unverified"):
                admit()
            assert checks == [True]
        assert cgroup.read_text() == ("18\n" if drift in (None, "membership") else "")
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("kind", ("codex", "gemini", "gemini_with_auth", "gemini_wrong_grant"))
def test_native_worker_home_publishes_only_the_bound_provider_configuration(tmp_path, monkeypatch, kind):
    boot = fleet_v1_boot_owner
    ticket = replace(_build_harness().ticket, phase=SpawnPhase.PROJECTED)
    selected = boot.AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3.1-flash-lite", "low",
    )
    if kind.startswith("gemini") and kind != "gemini_wrong_grant":
        harness = _build_harness()
        harness.port.coordinate(harness.ticket, harness.carrier)
        ticket = replace(
            harness.ledger.read(harness.ticket.request_id), phase=SpawnPhase.PROJECTED,
            account_binding_digest=boot.gemini_worker_account_digest(selected),
        )
    mcs_pair = "c1,c9"
    label = b"system_u:object_r:the_hive_agent_home_t:s0:c1,c9\0"
    destination = tmp_path / Path(boot.root.agent_start_home_path_for_mcs(mcs_pair)).name
    test_uid, test_gid = os.geteuid(), os.getegid()

    class FixtureFilesystem(boot.LocalFleetHomeV2Filesystem):
        def mkdir_private_at(self, parent_fd, name, uid, gid):
            return super().mkdir_private_at(parent_fd, name, uid, test_gid)

        def lease_written_file_at(self, parent_fd, name, data, mode, uid, gid):
            return super().lease_written_file_at(parent_fd, name, data, mode, uid, test_gid)

        def remove_tree_at(self, parent_fd, name, expected, grave_name, uid, gid):
            return super().remove_tree_at(parent_fd, name, expected, grave_name, uid, test_gid)

    monkeypatch.setattr(boot, "_require_worker_home_parent", lambda fd: None)
    monkeypatch.setattr(boot, "LocalFleetHomeV2Filesystem", FixtureFilesystem)
    monkeypatch.setattr(boot, "_STATE_DIRECTORY_BACKING_ID", test_uid)
    staged_checks = []
    monkeypatch.setattr(boot, "_check_v2_staged_auth_file", lambda *args, **kwargs: staged_checks.append(args))
    monkeypatch.setattr(boot, "_worker_home_owner", lambda *args: b"owner")
    set_xattr, get_xattr = os.setxattr, os.getxattr

    def set_test_xattr(fd, name, value):
        set_xattr(fd, "user.hive_context" if name == "security.selinux" else "user.hive_owner", value)

    def get_test_xattr(fd, name):
        assert name == "security.selinux"
        return get_xattr(fd, "user.hive_context")

    monkeypatch.setattr(boot.os, "setxattr", set_test_xattr)
    monkeypatch.setattr(boot.os, "getxattr", get_test_xattr)

    def stage_auth(fd, home):
        if kind.startswith("gemini"):
            if kind == "gemini_with_auth":
                with os.fdopen(os.open("auth.json", os.O_CREAT | os.O_WRONLY, 0o400, dir_fd=fd), "w") as unexpected:
                    unexpected.write("fixture")
            return boot._StagedGeminiWorkerHome("dw-" + "7" * 32, home, mcs_pair, selected)
        return boot._StagedV1CanaryAuth(
            boot.ProfileCredentialBinding("GPT1", "hmac-sha256:" + "a" * 64),
            home, mcs_pair, "b" * 64, "c" * 64,
        )

    @contextmanager
    def before_publication():
        assert not destination.exists()
        yield

    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        def publish():
            return boot._publish_worker_home(
                parent, ticket, mcs_pair, stage_auth=stage_auth,
                lease_publication=before_publication, require_current=lambda: None,
            )

        if kind in {"gemini_with_auth", "gemini_wrong_grant"}:
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
                publish()
            assert list(tmp_path.iterdir()) == []
            assert staged_checks == []
            return
        receipt = publish()
    finally:
        os.close(parent)
    if kind == "gemini":
        assert receipt.auth.selection == selected
        assert set(p.name for p in destination.iterdir()) == {"AGENTS.md", boot.WORKER_EXECUTOR_CONFIG}
        assert staged_checks == []
    else:
        assert len(staged_checks) == 1
    instructions = destination / "AGENTS.md"
    assert instructions.read_bytes() == boot.load_common_policy().common_bytes
    metadata = instructions.stat()
    assert metadata.st_mode & 0o777 == 0o600
    assert (metadata.st_uid, metadata.st_gid) == (test_uid, test_gid)
    assert get_xattr(instructions, "user.hive_context") == label
    configuration = destination / boot.WORKER_EXECUTOR_CONFIG
    assert configuration.read_bytes() == boot.worker_executor_config(mcs_pair)
    assert configuration.stat().st_mode & 0o777 == 0o600
    assert get_xattr(configuration, "user.hive_context") == label


@pytest.mark.parametrize("renewed", (False, True))
@pytest.mark.parametrize("profile_id", ("GPT1", "Worker_Profile"))
def test_native_worker_capacity_requires_openai_signatures_only_for_a_renewed_binding(monkeypatch, renewed, profile_id):
    from test_fleet_control_release_v2 import SPEC
    from the_hive import queen_launch

    boot = fleet_v1_boot_owner
    backend = "fixture-backend"
    registered = boot.ProfileCredentialBinding(profile_id, "hmac-sha256:" + "a" * 64)
    observed = replace(registered, binding_id="hmac-sha256:" + "b" * 64) if renewed else registered
    account = FleetAccountV2(
        "native-c", profile_id, Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION,
        SecretState.CONFIGURED, LimitState.READY, True, None, None, None,
        credential_binding_id=registered.binding_id,
    )
    installed = SimpleNamespace(
        profile=registered, account_sha256=sha256(backend.encode("ascii")).hexdigest(),
    )
    authority = SimpleNamespace(
        pid1_root=1, gpt1_auth=installed,
        teamlead_slots=(boot.ManagedTeamleadEnrollment(
            "native-c", boot.ManagedTeamleadSlot("tl-" + "7" * 32, profile_id, "c1,c9"),
            installed.account_sha256, profile_id,
        ),),
        registry=SimpleNamespace(_lease_current_snapshot=lambda: nullcontext(SimpleNamespace(accounts=(account,)))),
    )
    calls = []
    verifier = object()

    def qualify(entries):
        (entry,) = entries
        assert (entry.fleet_account_ref, entry.profile_id, entry.expected_backend_account_id) == (
            "native-c", profile_id, backend,
        )
        calls.append(entry.access_verifier)
        return (("native-c", observed),)

    def validate_managed_auth(entry, binding_id):
        assert binding_id == observed.binding_id
        calls.append(entry.access_verifier)

    credentials = SimpleNamespace(
        _qualify_openai_profile_batch=qualify, _managed_access_only_auth=validate_managed_auth,
        _lock=nullcontext(), _require_open=lambda: None,
    )
    monkeypatch.setattr(boot, "_lease_installed_worker_project_authority", lambda *_args, **_kw: nullcontext(authority))
    monkeypatch.setattr(boot, "_lease_worker_credentials", lambda *_args: nullcontext((Path("/usage"), credentials)))
    monkeypatch.setattr(boot, "registered_worker_account_profiles", lambda _snapshot: (("native-c", profile_id, registered.binding_id),))
    monkeypatch.setattr(boot, "_worker_openai_access_verifier", lambda _pid1: verifier)
    monkeypatch.setattr(boot.root, "_pid1_now", lambda _deadline: 99)
    monkeypatch.setattr(queen_launch, "_usage_account_for_profile", lambda *_args: profile_id)
    monkeypatch.setattr(queen_launch, "_queen_usage_account", lambda *_args: {"backend_account_id": backend})

    def qualify_capacity():
        return boot.qualify_worker_credentials(
            SPEC, operator_home=Path("/home/operator"), operator_uid=1000, operator_gid=1000,
            require_broker=lambda: None, deadline_ns=100,
        )

    assert qualify_capacity() == {profile_id: observed.binding_id}
    assert calls == [None, verifier if renewed else None]

    if profile_id == "Worker_Profile":
        initial = authority.teamlead_slots
        authority.teamlead_slots = ()
        assert qualify_capacity() == ({} if renewed else {profile_id: registered.binding_id})
        authority.teamlead_slots = (
            replace(initial[0], backend_account_sha256=sha256(b"another backend").hexdigest()),
        )
        assert qualify_capacity() == ({} if renewed else {profile_id: registered.binding_id})
        authority.teamlead_slots = initial

    def incomplete_auth(_entry, _binding_id):
        raise boot.CredentialAuthorityError("credential_canary_managed_auth_incomplete")

    credentials._managed_access_only_auth = incomplete_auth
    assert qualify_capacity() == {}


@pytest.mark.parametrize(("gateway_live", "slot_current", "reason"), (
    (False, True, "control2_ingress_unavailable"),
    (True, False, "root_worker_project_start_unverified"),
    (True, True, "pid1_read_deadline"),
))
def test_expired_start_budget_reports_lost_home_slot_authority_first(gateway_live, slot_current, reason):
    root = fleet_v1_boot_owner.root
    source = Path(root.__file__)
    (guard,) = (
        node for node in ast.walk(ast.parse(source.read_bytes()))
        if isinstance(node, ast.FunctionDef) and node.name == "require_slot"
    )
    ticket = SimpleNamespace(ticket_id=object(), fence_epoch=object())
    projection = object()

    def require_gateway_owner():
        if not gateway_live:
            root._fail("control2_ingress_unavailable")

    namespace = {
        "WorkerSpawnTicketV2": object,
        "expires": 0,
        "_pid1_now": root._pid1_now,
        "_fail": root._fail,
        "projected": (None, SimpleNamespace(ticket=ticket, home_projection=projection)) if slot_current else None,
        "require_gateway_owner": require_gateway_owner,
    }
    exec(compile(ast.Module(body=[guard], type_ignores=[]), str(source), "exec"), namespace)
    with pytest.raises(root.RootSystemBusError, match=reason):
        namespace["require_slot"](ticket, projection)


def test_native_gemini_home_commit_requires_the_projected_account_and_does_not_open_codex_credentials(monkeypatch):
    from test_fleet_control_release_v2 import SPEC

    boot = fleet_v1_boot_owner
    selected = boot.AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3.1-flash-lite", "low",
    )
    account = FleetAccountV2(
        selected.account_id, "Fixture", Provider.GEMINI_API, AuthKind.API_KEY,
        SecretState.CONFIGURED, LimitState.READY, True, None, None, None,
    )
    harness = _build_harness()
    original = harness.home_port.commit

    def verify_gemini_home(current, projection, reservation):
        ticket = replace(current, account_binding_digest=boot.gemini_worker_account_digest(selected))
        ledger = _encode_state(replace(harness.backend.read(), tickets=(ticket,)))
        snapshot = replace(harness.registry.snapshot, accounts=(account,))
        identity = boot.root.BrokerIdentity(
            harness.port.principal_id, 3, "c1,c9", "slot", 7, "a" * 64, "b" * 64, ticket.fence_epoch.value,
        )
        order = boot._WorkerHomeCommitOrder(
            SPEC, snapshot.generation, identity, ticket.request_id, ticket.ledger_revision.value,
            boot._lease_binding_reference_to_document(ticket.lease_binding_reference), None,
            lease_expires_at_utc=reservation._binding_input().lease.expires_at_utc.astimezone(UTC).isoformat(),
            gemini_selection=selected,
        )
        assert boot._WorkerHomeCommitOrder.decode(order.encode()) == order
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
            boot._WorkerHomeCommitOrder.decode(replace(order, profile_id="GPT1").encode())
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
            boot._WorkerHomeCommitOrder.decode(replace(order, lease_expires_at_utc=None).encode())
        registry = SimpleNamespace(
            _lease_current_snapshot=lambda: nullcontext(snapshot),
            _state=SimpleNamespace(_read_private_bytes_locked=lambda *_a, **_kw: ledger),
        )
        stamp = boot._FilesystemIdentity(2, 3, 0o40700, 65534, 65534, 1, 0, 0)
        boot_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        published = []
        enrolled = {account.account_id: selected.credential_binding_id}

        def publish(parent, grant, pair, *, stage_auth, lease_publication, require_current):
            assert (parent, grant.ticket_id, pair) == (2, ticket.ticket_id, identity.mcs_pair)
            require_current()
            with lease_publication():
                staged = stage_auth(3, boot.root.DirectoryIdentity(2, 3, 0o40700))
            published.append(staged)
            return boot._CommittedWorkerHome(ticket.ticket_id, ticket.fence_epoch, boot_id, stamp, staged)

        with monkeypatch.context() as native:
            authority = boot._InstalledWorkerProjectAuthority(1, 2, 3, registry, b"release", None, (1000, 1000))
            native.setattr(boot, "_lease_installed_worker_project_authority", lambda *_a, **_kw: nullcontext(authority))
            native.setattr(boot, "_lease_worker_credentials", lambda *_a: pytest.fail("Codex credentials opened"))
            native.setattr(boot, "_read_gemini_enrollments_locked", lambda _: (b"fixture", enrolled))
            native.setattr(boot, "worker_service_unit_snapshot", lambda _: ("", "", "not-found"))
            native.setattr(boot, "_publish_worker_home", publish)
            native.setattr(boot.root, "_pid1_now", lambda _: 99)
            native.setattr(boot, "_require_worker_home_parent", lambda _: None)
            native.setattr(boot.LocalFleetHomeV2Filesystem, "_lstat_absent", lambda *_a: True)
            arguments = {
                "operator_home": Path("/home/operator"), "operator_uid": 1000, "operator_gid": 1000,
                "require_broker": lambda: None, "deadline_ns": 100,
            }
            wrong = replace(order, gemini_selection=replace(selected, reasoning="high"))
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
                boot.commit_worker_home_once(wrong.encode(), **arguments)
            assert published == []
            raw = boot.commit_worker_home_once(order.encode(), **arguments)
            committed = boot._CommittedWorkerHome.decode(raw)
            assert committed.auth == published[0]
            assert committed.auth.selection == selected
            assert committed.auth.principal_id == identity.agent_id
            enrolled.clear()
            assert boot.commit_worker_home_once(order.encode(), **arguments) == boot._worker_home_rejection(
                order.encode(), "Worker credential changed",
            )
            assert len(published) == 1
        return original(current, projection, reservation)

    object.__setattr__(harness.home_port, "commit", verify_gemini_home)
    harness.port.coordinate(harness.ticket, harness.carrier)


@pytest.mark.parametrize(("renewed", "profile_id"), ((False, "GPT2"), (True, "GPT1"), (True, "Worker_Profile")))
def test_native_home_commit_reads_the_current_projected_account_and_lease(monkeypatch, renewed, profile_id):
    from test_fleet_control_release_v2 import SPEC

    boot = fleet_v1_boot_owner
    binding_id = "hmac-sha256:" + "a" * 64
    renewed_binding_id = "hmac-sha256:" + "e" * 64 if renewed else None
    account = FleetAccountV2(
        "account-worker", "Worker", Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION,
        SecretState.CONFIGURED, LimitState.READY, True, None, None, None,
        credential_binding_id=binding_id,
    )
    harness = _build_harness()
    original = harness.home_port.commit

    def check_home_order(current, projection, reservation):
        state = harness.backend.read()
        account_digest = boot.root._RootWorkerUsageProvider._digest("account", account.account_id)
        ticket = replace(current, account_binding_digest=account_digest)
        state = replace(state, tickets=(ticket,))
        snapshot = replace(harness.registry.snapshot, accounts=(account,))
        identity = boot.root.BrokerIdentity(
            harness.port.principal_id, 3, "c1,c9", "slot", 7, "a" * 64, "b" * 64, ticket.fence_epoch.value,
        )
        order = boot._WorkerHomeCommitOrder(
            SPEC, snapshot.generation, identity, ticket.request_id, ticket.ledger_revision.value,
            boot._lease_binding_reference_to_document(ticket.lease_binding_reference), profile_id, "BH_Privat",
            renewed_binding_id=renewed_binding_id,
            lease_expires_at_utc=reservation._binding_input().lease.expires_at_utc.astimezone(UTC).isoformat(),
        )
        ledger = _encode_state(state)
        assert boot._WorkerHomeCommitOrder.decode(order.encode()) == order
        if renewed:
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
                boot._WorkerHomeCommitOrder.decode(replace(order, lease_expires_at_utc=None).encode())
        read_ticket, account_ref, profile = boot._read_worker_home_commit(snapshot, ledger, order)
        assert read_ticket.request_id == ticket.request_id
        assert account_ref == account.account_id
        assert profile == boot.ProfileCredentialBinding(profile_id, binding_id)
        effective_profile = replace(profile, binding_id=renewed_binding_id or binding_id)
        for stale in (
            replace(order, ledger_revision=order.ledger_revision + 1),
            replace(order, snapshot_generation=snapshot.generation + 1),
            replace(order, request_id="other-request"),
            replace(order, lease_reference="sha256:" + "a" * 64),
            replace(order, identity=replace(identity, fencing_epoch=identity.fencing_epoch + 1)),
        ):
            with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
                boot._read_worker_home_commit(snapshot, ledger, stale)
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
            boot._read_worker_home_commit(replace(snapshot, accounts=()), ledger, order)
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
            boot._WorkerHomeCommitOrder.decode(replace(order, profile_id="../outside").encode())

        provider = object.__new__(boot.root._RootWorkerUsageProvider)
        provider._principal_id = identity.agent_id
        provider._registry = SimpleNamespace(_lease_current_snapshot=lambda: nullcontext(snapshot))
        account_lease = reservation._binding_input()
        held = False

        @contextmanager
        def reserve(allocator, lease, receipt):
            nonlocal held
            assert (allocator, lease, receipt) == (harness.allocator, account_lease.lease, account_lease.receipt)
            held = True
            try:
                registered = boot.ProfileBinding(profile.profile_id, binding_id, "BH_Privat")
                yield SimpleNamespace(
                    profile=replace(registered, credential_binding_id=effective_profile.binding_id),
                    registered_profile=registered,
                    gemini_selection=None,
                ), current.lease_binding_reference
            finally:
                held = False

        monkeypatch.setattr(provider, "lease_account_binding", reserve)
        installed_receiver = boot.root._lease_worker_project_receiver
        monkeypatch.setattr(boot.root, "_lease_worker_project_receiver", lambda **_: nullcontext(("channel", 7)))
        def send(channel, owner_pidfd, operation, payload, *, deadline_ns):
            assert held and (channel, owner_pidfd) == ("channel", 7)
            assert operation == boot.WORKER_HOME_COMMIT_FRAME
            assert boot._WorkerHomeCommitOrder.decode(payload) == order

        monkeypatch.setattr(boot.root, "send_worker_owner_request", send)
        home = boot.root.DirectoryIdentity(2, 3, 0o40700)
        backend = "backend-worker"
        auth = boot._StagedV1CanaryAuth(
            effective_profile, home, identity.mcs_pair, "c" * 64, sha256(backend.encode("ascii")).hexdigest(),
        )
        fid = boot._FilesystemIdentity(2, 3, 0o40700, 65534, 65534, 1, 0, 0)
        boot_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        receipt = boot._CommittedWorkerHome(ticket.ticket_id, ticket.fence_epoch, boot_id, fid, auth)
        monkeypatch.setattr(boot.root, "_control2_boot_id", lambda: boot_id)

        with monkeypatch.context() as native:
            from the_hive import queen_launch

            registry = SimpleNamespace(
                _lease_current_snapshot=lambda: nullcontext(snapshot),
                _state=SimpleNamespace(_read_private_bytes_locked=lambda *_args, **_kw: ledger),
            )
            authority = boot._InstalledWorkerProjectAuthority(
                1, 2, 3, registry, b"release", None, (1000, 1000), replace(auth, profile=profile),
                teamlead_slots=(boot.ManagedTeamleadEnrollment(
                    account.account_id, boot.ManagedTeamleadSlot("tl-" + "7" * 32, profile_id, "c1,c9"),
                    sha256(backend.encode("ascii")).hexdigest(), "BH_Privat",
                ),),
            )
            native.setattr(boot, "_lease_installed_worker_project_authority", lambda *_args, **_kw: nullcontext(authority))
            verifier = object()
            native.setattr(boot, "_worker_openai_access_verifier", lambda root_fd: verifier)
            native.setattr(boot, "worker_service_unit_snapshot", lambda _unit: ("", "", "not-found"))
            native.setattr(boot.root, "_pid1_now", lambda _deadline: 99)
            opened = []

            def open_authority(root_fd, path, flags):
                assert root_fd == authority.pid1_root
                fd = os.open("/dev/null", os.O_RDONLY)
                opened.append((path, fd))
                return fd

            native.setattr(boot.root, "_openat2", open_authority)
            def read_profile(usage, name, uid):
                assert (name, uid) == (profile_id, 1000)
                return "BH_Privat"

            def read_usage(usage, name, uid):
                assert (name, uid) == ("BH_Privat", 1000)
                return {"backend_account_id": backend}

            native.setattr(queen_launch, "_usage_account_for_profile", read_profile)
            native.setattr(queen_launch, "_queen_usage_account", read_usage)

            def materialize(qualification, selected_profile, fd, seen_home, *, mcs_pair):
                assert qualification.fleet_account_ref == account.account_id
                assert qualification.expected_backend_account_id == backend
                assert qualification.access_verifier is (verifier if renewed else None)
                assert (selected_profile, fd, seen_home, mcs_pair) == (effective_profile, 17, home, identity.mcs_pair)
                return auth

            native.setattr(boot, "CodexUsageCredentialAuthority", lambda *_args, **_kw: SimpleNamespace(
                _materialize_worker_auth=materialize, close=lambda: None,
            ))

            def publish(parent, observed, pair, *, stage_auth, lease_publication, require_current):
                assert (parent, observed.request_id, pair) == (authority.home_parent, ticket.request_id, identity.mcs_pair)
                require_current()
                assert stage_auth(17, home) == auth
                return receipt

            native.setattr(boot, "_publish_worker_home", publish)
            native.setattr(boot, "_require_worker_home_parent", lambda fd: None)
            native.setattr(boot.LocalFleetHomeV2Filesystem, "_lstat_absent", lambda *_args: True)
            if renewed:
                native.setattr(queen_launch, "_queen_usage_account", lambda *_args: {
                    "backend_account_id": "different-backend",
                })
                assert boot.commit_worker_home_once(
                    order.encode(), operator_home=Path("/home/operator"), operator_uid=1000, operator_gid=1000,
                    require_broker=lambda: None, deadline_ns=100,
                ) == boot._worker_home_rejection(order.encode(), "Worker backend binding unverified")
                native.setattr(queen_launch, "_queen_usage_account", read_usage)
            wrong_account = replace(order, usage_account_id="Another_Account").encode()
            assert boot.commit_worker_home_once(
                wrong_account, operator_home=Path("/home/operator"),
                operator_uid=1000, operator_gid=1000, require_broker=lambda: None, deadline_ns=100,
            ) == boot._worker_home_rejection(wrong_account, "Worker backend binding unverified")
            opened.clear()
            assert boot.commit_worker_home_once(
                order.encode(), operator_home=Path("/home/operator"), operator_uid=1000, operator_gid=1000,
                require_broker=lambda: None, deadline_ns=100,
            ) == receipt.encode()
            assert [path for path, _fd in opened] == [
                "home/operator/.local/share/codex-usage/profiles",
                "var/lib/codex-master-home-broker/.v1-gpt1-qualification/binding.key",
            ]
            for _path, fd in opened:
                with pytest.raises(OSError):
                    os.fstat(fd)

            if renewed:
                for failure in (FileNotFoundError(), boot.CredentialAuthorityError("credential_openai_signing_keys_unverified")):
                    def keys_unavailable(_root_fd):
                        raise failure

                    native.setattr(boot, "_worker_openai_access_verifier", keys_unavailable)
                    native.setattr(boot, "_publish_worker_home", lambda *_args, **_kw: pytest.fail("Home staging attempted"))
                    assert boot.commit_worker_home_once(
                        order.encode(), operator_home=Path("/home/operator"), operator_uid=1000, operator_gid=1000,
                        require_broker=lambda: None, deadline_ns=100,
                    ) == boot._worker_home_rejection(order.encode(), "Worker signing keys unavailable")
                native.setattr(boot, "_worker_openai_access_verifier", lambda _root_fd: verifier)
                native.setattr(boot, "_publish_worker_home", publish)
            stale = replace(order, lease_expires_at_utc=(datetime.now(UTC) - timedelta(seconds=1)).isoformat()).encode()
            assert boot.commit_worker_home_once(
                stale, operator_home=Path("/home/operator"), operator_uid=1000, operator_gid=1000,
                require_broker=lambda: None, deadline_ns=100,
            ) == boot._worker_home_rejection(stale, "Worker lease expired before Home publication")

            def changed_credential(*_args, **_kwargs):
                raise boot.CredentialAuthorityError("credential_binding_mismatch")

            native.setattr(boot, "CodexUsageCredentialAuthority", lambda *_args, **_kwargs: SimpleNamespace(
                _materialize_worker_auth=changed_credential, close=lambda: None,
            ))
            native.setattr(boot, "_require_worker_home_parent", lambda fd: None)
            for target_absent in (True, False):
                native.setattr(boot.LocalFleetHomeV2Filesystem, "_lstat_absent", lambda *_args: target_absent)
                arguments = {
                    "operator_home": Path("/home/operator"), "operator_uid": 1000, "operator_gid": 1000,
                    "require_broker": lambda: None, "deadline_ns": 100,
                }
                if target_absent:
                    refusal = boot.commit_worker_home_once(order.encode(), **arguments)
                    assert refusal == boot._worker_home_rejection(order.encode(), "Worker credential changed")
                else:
                    with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
                        boot.commit_worker_home_once(order.encode(), **arguments)

        def verify_slot(ticket, projection):
            assert ticket is current and projection is identity
            assert harness.ledger.read(current.request_id) is current

        remote = boot.remote_worker_home_port(
            harness.ledger, provider=provider, release=SPEC, require_current_slot=verify_slot, deadline_ns=100,
        )
        mismatched = replace(receipt, auth=replace(auth, profile=boot.ProfileCredentialBinding("GPT3", binding_id)))
        monkeypatch.setattr(boot.root, "receive_worker_project_prepared", lambda *_args, **_kw: mismatched.encode())
        with pytest.raises(boot.root.RootSystemBusError, match="root_worker_home_scope_unverified"):
            remote.commit(current, identity, reservation)
        assert not held

        for reason in boot._WORKER_HOME_REFUSAL_CODES:
            response = boot._worker_home_rejection(order.encode(), reason)
            monkeypatch.setattr(boot.root, "receive_worker_project_prepared", lambda *_args, response=response, **_kw: response)
            with pytest.raises(boot._WorkerHomeNotPublished, match=reason):
                remote.commit(current, identity, reservation)
            assert not held

        def expired_before_send(*_args):
            raise boot.AllocationDenied("runtime account allocation denied")

        with monkeypatch.context() as expired:
            expired.setattr(provider, "lease_account_binding", expired_before_send)
            expired.setattr(boot.root, "send_worker_owner_request", lambda *_args, **_kw: pytest.fail("Home request sent"))
            with pytest.raises(boot._WorkerHomeNotPublished, match="Worker Home request was not sent"):
                remote.commit(current, identity, reservation)

        for check_number, reason, expected in (
            (2, "pid1_read_deadline", boot._WorkerHomeNotPublished),
            (3, "pid1_read_deadline", boot._WorkerHomeNotPublished),
            (3, "control2_ingress_unavailable", boot.root.RootSystemBusError),
        ):
            checks = 0

            def verify_unpublished_slot(ticket, projection):
                nonlocal checks
                verify_slot(ticket, projection)
                checks += 1
                if checks == check_number:
                    raise boot.root.RootSystemBusError(reason)

            unpublished_remote = boot.remote_worker_home_port(
                harness.ledger, provider=provider, release=SPEC,
                require_current_slot=verify_unpublished_slot, deadline_ns=100,
            )
            with monkeypatch.context() as unpublished:
                if check_number == 2:
                    unpublished.setattr(provider, "lease_account_binding", expired_before_send)
                    unpublished.setattr(
                        boot.root, "send_worker_owner_request", lambda *_args, **_kw: pytest.fail("Home request sent"),
                    )
                else:
                    unpublished.setattr(
                        boot.root, "receive_worker_project_prepared", lambda *_args, **_kw: refusal,
                    )
                with pytest.raises(expected):
                    unpublished_remote.commit(current, identity, reservation)
            assert checks == check_number and not held

        def expired_transport(*_args, **_kwargs):
            raise boot.root.RootSystemBusError("pid1_read_deadline")

        with monkeypatch.context() as expired:
            expired.setattr(boot.root, "_lease_worker_project_receiver", expired_transport)
            expired.setattr(
                boot.root, "send_worker_owner_request", lambda *_args, **_kw: pytest.fail("Home request sent"),
            )
            with pytest.raises(boot._WorkerHomeNotPublished, match="Worker Home request was not sent"):
                remote.commit(current, identity, reservation)

        for transport_error in (boot.DBusException("timed out"), TimeoutError()):
            def unavailable_receiver(*_args, **_kwargs):
                raise transport_error

            with monkeypatch.context() as unavailable:
                if isinstance(transport_error, boot.DBusException):
                    unavailable.setattr(boot.root, "_lease_worker_project_receiver", installed_receiver)
                    unavailable.setattr(boot.root, "_pid1_now", lambda _deadline: 0)
                    unavailable.setattr(
                        boot.root._RootAgentStartAttempt, "_lease_native_system_bus",
                        lambda: nullcontext(SimpleNamespace(call_blocking=unavailable_receiver)),
                    )
                else:
                    unavailable.setattr(boot.root, "_lease_worker_project_receiver", unavailable_receiver)
                unavailable.setattr(
                    boot.root, "send_worker_owner_request", lambda *_args, **_kw: pytest.fail("Home request sent"),
                )
                with pytest.raises(boot._WorkerHomeNotPublished, match="Worker Home request was not sent"):
                    remote.commit(current, identity, reservation)

        with monkeypatch.context() as expired:
            expired.setattr(boot.root, "send_worker_owner_request", expired_transport)
            with pytest.raises(boot.root.RootSystemBusError, match="pid1_read_deadline"):
                remote.commit(current, identity, reservation)
        assert not held

        class ExpiredClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return account_lease.lease.expires_at_utc + timedelta(seconds=1)

        with monkeypatch.context() as expired:
            expired.setattr(boot, "datetime", ExpiredClock)
            expired.setattr(boot.root, "send_worker_owner_request", lambda *_args, **_kw: pytest.fail("Home request sent"))
            with pytest.raises(boot._WorkerHomeNotPublished, match="Worker Home request was not sent"):
                remote.commit(current, identity, reservation)

        monkeypatch.setattr(boot.root, "receive_worker_project_prepared", lambda *_args, **_kw: receipt.encode())
        assert remote.commit(current, identity, reservation) == receipt
        assert not held

        @contextmanager
        def reserve_until_publication(*args):
            with reserve(*args) as binding:
                yield binding
                raise boot.AllocationDenied("runtime account allocation denied")

        with monkeypatch.context() as expired:
            expired.setattr(provider, "lease_account_binding", reserve_until_publication)
            with pytest.raises(boot._WorkerHomeLeaseEnded) as rejected:
                remote.commit(current, identity, reservation)
            assert rejected.value.home_receipt == receipt
        assert not held

        for reason in ("pid1_read_deadline", "root_worker_project_start_unverified"):
            calls = 0

            def verify_after_publication(ticket, projection):
                nonlocal calls
                verify_slot(ticket, projection)
                calls += 1
                if calls == 3:
                    raise boot.root.RootSystemBusError(reason)

            checked_remote = boot.remote_worker_home_port(
                harness.ledger, provider=provider, release=SPEC,
                require_current_slot=verify_after_publication, deadline_ns=100,
            )
            if reason == "pid1_read_deadline":
                with monkeypatch.context() as expired:
                    expired.setattr(provider, "lease_account_binding", reserve_until_publication)
                    with pytest.raises(boot._WorkerHomeLeaseEnded) as rejected:
                        checked_remote.commit(current, identity, reservation)
                assert rejected.value.home_receipt == receipt
            else:
                with pytest.raises(boot.root.RootSystemBusError, match=reason):
                    checked_remote.commit(current, identity, reservation)
            assert calls == 3 and not held
        return original(current, projection, reservation)

    object.__setattr__(harness.home_port, "commit", check_home_order)
    harness.port.coordinate(harness.ticket, harness.carrier)


@pytest.mark.parametrize(
    "mode", ("authorized", "changed_plan", "foreign_sender", "missing_pidfd", "extra_pidfd", "unlabelled_owner"),
)
def test_worker_project_handoff_passes_only_the_original_owner_pidfd(state_root, monkeypatch, mode):
    from struct import pack

    from the_hive.fleet_agent_launch_service_v2 import pidfs_identity
    from the_hive import fleet_worker_project_handoff as wire
    from the_hive.fleet_worker_project_handoff import (
        WorkerProjectHandoff, WorkerProjectHandoffError, _lease_project_packet, send_worker_project_handoff,
    )
    from the_hive.worktree_lifecycle import UseLease, WorktreeBinding, _current_process_identity

    info = state_root.stat()
    binding = WorktreeBinding("repo:1:2", state_root, state_root, info.st_dev, info.st_ino, 1)
    lease = UseLease(
        "root-worker-use", binding, "dw-" + "7" * 32, "worker-session", "workpackage-one", 1, 2,
        _current_process_identity(), None, None, 1,
    )
    reference = WorkerProjectHandoff.from_lease(lease)
    payload = reference.encode()
    home_bytes = b"owner home pin"
    plan = b"x" * (wire._PERMISSION_CHUNK_BYTES + 7)
    permission = worker_spawn_ledger.WorkerPermissionReceipt(sha256(plan).hexdigest(), len(plan))
    sender, receiver = socket.socketpair(type=socket.SOCK_SEQPACKET)
    owner_fd = os.pidfd_open(os.getpid())
    deadline = monotonic_ns() + 5_000_000_000
    try:
        with sender, receiver:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            if mode in {"authorized", "changed_plan"}:
                monkeypatch.setattr(wire, "_require_project_owner_peer", lambda channel: channel is sender)
                sent_plan = b"y" + plan[1:] if mode == "changed_plan" else plan
                send_worker_project_handoff(sender, lease, owner_fd, owner_fd, home_bytes, sent_plan, deadline_ns=deadline)
            elif mode == "unlabelled_owner":
                with pytest.raises((WorkerProjectHandoffError, OSError)):
                    send_worker_project_handoff(sender, lease, owner_fd, owner_fd, home_bytes, plan, deadline_ns=deadline)
                receiver.setblocking(False)
                with pytest.raises(BlockingIOError):
                    receiver.recv(1)
                return
            elif mode == "foreign_sender":
                subprocess.run([
                    sys.executable, "-c",
                    "import socket,struct,sys; s=socket.socket(fileno=int(sys.argv[1])); "
                    "s.sendmsg([bytes.fromhex(sys.argv[3])], "
                    "[(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack('=i',int(sys.argv[2])))])",
                    str(sender.fileno()), str(owner_fd), payload.hex(),
                ], pass_fds=(sender.fileno(), owner_fd), check=True)
            elif mode == "missing_pidfd":
                sender.send(payload)
            else:
                sender.sendmsg([payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=ii", owner_fd, owner_fd))])

            expected_broker = (os.getpid(), os.getuid(), os.getgid())
            handoff = _lease_project_packet(receiver, owner_fd, expected_broker, deadline_ns=deadline)
            if mode in {"authorized", "changed_plan"}:
                with handoff as (received, held_fd):
                    assert received == reference
                    assert held_fd != owner_fd and pidfs_identity(held_fd) == pidfs_identity(owner_fd)
                    assert not os.get_inheritable(held_fd)
                    frame = wire._receive_peer_packet(
                        receiver, expected_broker, owner_fd, deadline, limit=wire._MAX_HOME_BYTES + 1,
                    )
                    assert frame == wire._HOME_FRAME + home_bytes
                    receipt_input = (receiver, owner_fd, expected_broker, permission)
                    if mode == "changed_plan":
                        with pytest.raises(WorkerProjectHandoffError, match="worker_project_permission_receipt_changed"):
                            wire._read_worker_project_permissions(*receipt_input, deadline_ns=deadline)
                    else:
                        assert wire._read_worker_project_permissions(*receipt_input, deadline_ns=deadline) == plan
                with pytest.raises(OSError, match="Bad file descriptor"):
                    os.fstat(held_fd)
                wire.send_worker_project_prepared(receiver, b"prepared", deadline_ns=deadline)
                assert wire.receive_worker_project_prepared(sender, owner_fd, deadline_ns=deadline) == b"prepared"
                receiver.sendmsg([b"unauthorized descriptor"], [
                    (socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=i", owner_fd)),
                ])
                with pytest.raises(WorkerProjectHandoffError, match="worker_project_handoff_invalid"):
                    wire.receive_worker_project_prepared(sender, owner_fd, deadline_ns=deadline)
            else:
                with pytest.raises(WorkerProjectHandoffError, match="worker_project_handoff_invalid"), handoff:
                    pytest.fail("unverified handoff reached the privileged owner")
    finally:
        os.close(owner_fd)


@pytest.mark.parametrize("drift", (None, "lease_revision", "principal"))
def test_privileged_worker_project_handoff_resolves_the_durable_worktree(state_root, monkeypatch, drift):
    from the_hive import fleet_root_system_bus as root
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoff, WorkerProjectHandoffError
    from the_hive.worktree_lifecycle import UseLease, WorktreeBinding, WorktreeLifecycleStore, _current_process_identity

    principal = "dw-" + "7" * 32
    info = state_root.stat()
    binding = WorktreeBinding("repo:1:2", state_root, state_root, info.st_dev, info.st_ino, 1)
    lease = UseLease(
        "root-worker-use", binding, principal, "worker-session", "workpackage-one", 3, 5,
        _current_process_identity(), None, None, 1,
    )
    lifecycle = object.__new__(WorktreeLifecycleStore)
    monkeypatch.setattr(lifecycle, "snapshot", lambda: SimpleNamespace(active_uses=(lease,)))
    approval = SimpleNamespace(logical_principal_id=principal, release=object(), identity=SimpleNamespace(mcs_pair="c1,c9"))
    home_order = SimpleNamespace(release=approval.release, identity=SimpleNamespace(agent_id=principal))
    order = WorkerProjectHandoff.from_lease(lease)
    if drift == "lease_revision":
        order = replace(order, revision=2)
    elif drift == "principal":
        order = replace(order, principal_id="dw-" + "8" * 32)
    channel = object()
    inspect_unit = object()
    snapshot = SimpleNamespace(generation=7)
    registry = SimpleNamespace(
        _lease_current_snapshot=lambda: nullcontext(snapshot),
        _state=SimpleNamespace(_read_private_bytes_locked=lambda *_args, **_kw: b"current worker ledger"),
    )
    permissions = worker_spawn_ledger.WorkerPermissionReceipt(sha256(b"plan").hexdigest(), 4)

    def read_start(current, ledger, selected_principal, *, assignment_id):
        assert (current, ledger, selected_principal, assignment_id) == (
            snapshot, b"current worker ledger", principal, lease.assignment_id,
        )
        return "granted worker", permissions, "durable ticket"

    def read_permissions(receipt):
        assert receipt is permissions
        return b"plan"

    def reopen_home(parent_fd, order, worker, generation, ticket):
        assert (parent_fd, order, worker, generation, ticket) == (
            2, home_order, "granted worker", 7, "durable ticket",
        )
        return approval, "home"

    @contextmanager
    def authenticated_handoff(connection, _enforcement, *, deadline_ns):
        assert connection is channel and deadline_ns == 100
        yield order, 11, b"bound home", read_permissions

    def require_owner():
        return None

    @contextmanager
    def borrow_worktree(request, owner_pidfd, deadline_ns):
        assert (owner_pidfd, deadline_ns) == (11, 100)
        yield request.resolve(lifecycle, principal), 12, require_owner

    def prepare(*args, require_owner, deadline_ns):
        assert args == (
            1, 2, 3, registry, inspect_unit, approval, "home", lease, permissions, b"plan", 12, b"release",
        )
        assert callable(require_owner) and deadline_ns == 100
        return "unit", "project"

    @contextmanager
    def installed_authority(release, *, deadline_ns):
        assert release is approval.release and deadline_ns == 100
        yield fleet_v1_boot_owner._InstalledWorkerProjectAuthority(1, 2, 3, registry, b"release", inspect_unit, (1000, 1000))

    monkeypatch.setattr(fleet_v1_boot_owner, "lease_worker_project_handoff", authenticated_handoff)
    monkeypatch.setattr(fleet_v1_boot_owner._WorkerProjectHomeOrder, "decode", lambda raw: home_order)
    monkeypatch.setattr(fleet_v1_boot_owner, "_reopen_worker_project_home", reopen_home)
    monkeypatch.setattr(fleet_v1_boot_owner, "_decode_worker_permission_plan", lambda *_args: None)
    monkeypatch.setattr(fleet_v1_boot_owner, "read_worker_project_start", read_start)
    monkeypatch.setattr(fleet_v1_boot_owner, "_lease_installed_worker_project_authority", installed_authority)
    monkeypatch.setattr(fleet_v1_boot_owner, "prepare_installed_worker_start", prepare)
    replied = []

    def encode(request, unit, project):
        assert (request, unit, project) == (order, "unit", "project")
        return b"prepared"

    def send_reply(connection, raw, *, deadline_ns):
        assert (connection, raw, deadline_ns) == (channel, b"prepared", 100)
        replied.append(raw)

    monkeypatch.setattr(root, "_encode_worker_project_prepared", encode)
    monkeypatch.setattr(fleet_v1_boot_owner, "send_worker_project_prepared", send_reply)
    args = (channel, borrow_worktree)
    if drift is None:
        assert fleet_v1_boot_owner.prepare_worker_project_handoff_once(*args, deadline_ns=100) == ("unit", "project")
        assert replied == [b"prepared"]
    elif drift == "lease_revision":
        with pytest.raises(WorkerProjectHandoffError, match="worker_project_handoff_invalid"):
            fleet_v1_boot_owner.prepare_worker_project_handoff_once(*args, deadline_ns=100)
        assert not replied
    else:
        with pytest.raises(root.RootSystemBusError, match="root_worker_project_start_unverified"):
            fleet_v1_boot_owner.prepare_worker_project_handoff_once(*args, deadline_ns=100)
        assert not replied


@pytest.mark.parametrize("wrong_lease", (False, True))
def test_native_project_owner_borrows_a_descriptor_from_the_operator_child(state_root, monkeypatch, wrong_lease):
    from the_hive import native_worker_project_owner as owner
    from the_hive.fleet_worker_project_handoff import WorkerProjectHandoff, WorkerProjectHandoffError
    from the_hive.worktree_lifecycle import UseLease, WorktreeBinding, _current_process_identity

    uid, gid = os.getuid(), os.getgid()
    if not uid or not gid:
        pytest.skip("operator child test requires a non-root identity")
    owner_identity = _current_process_identity()
    binding = WorktreeBinding(
        "repo:1:2", state_root, state_root, *_identity(state_root), 1,
    )
    lease = UseLease(
        "root-worker-use", binding, "dw-" + "7" * 32, "worker-session", "workpackage-one", 3, 5,
        owner_identity, None, None, 1,
    )
    request = WorkerProjectHandoff.from_lease(lease)
    owner_pidfd = os.pidfd_open(os.getpid())
    actual_popen = subprocess.Popen
    executable = sys.executable
    children = []

    def launch(argv, **scope):
        assert (scope["user"], scope["group"], scope["extra_groups"]) == (uid, gid, (gid, gid + 1))
        child_fd, original_fd = scope["pass_fds"]
        assert original_fd == owner_pidfd and str(child_fd) in argv
        code = (
            "import os,socket,struct,sys; s=socket.socket(fileno=int(sys.argv[1])); "
            "fd=os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY); "
            "s.sendmsg([bytes.fromhex(sys.argv[3])], "
            "[(socket.SOL_SOCKET,socket.SCM_RIGHTS,struct.pack('=i',fd))]); s.recv(1); os.close(fd)"
        )
        transferred = replace(lease, assignment_id="other-project") if wrong_lease else lease
        child = actual_popen(
            [executable, "-c", code, str(child_fd), str(state_root), owner._encode_lease(transferred).hex()],
            pass_fds=(child_fd, original_fd), stderr=subprocess.DEVNULL,
        )
        children.append(child)
        return child

    _mock_worker_observer(monkeypatch, owner, uid=uid, gid=gid, home=state_root)
    monkeypatch.setattr(owner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(owner, "sys", SimpleNamespace(executable=executable, flags=SimpleNamespace(isolated=True)))
    monkeypatch.setattr(owner, "run_worker_host_mount_operation", lambda operation: operation())
    monkeypatch.setattr(owner.subprocess, "Popen", launch)
    try:
        borrowed = owner.borrow_operator_worktree(
            request, owner_pidfd, monotonic_ns() + 5_000_000_000,
            image=state_root, uid=uid, gid=gid, home=str(state_root), user="operator",
        )
        if wrong_lease:
            with pytest.raises(WorkerProjectHandoffError, match="native_worker_project_lease_unverified"), borrowed:
                pytest.fail("the unrelated source descriptor was accepted")
        else:
            with borrowed as (current, fd, require_current):
                assert current == lease
                assert (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == _identity(state_root)
                assert children[0].poll() is None
                require_current()
            assert children[0].returncode == 0
    finally:
        os.close(owner_pidfd)
    assert children and children[0].poll() is not None


@pytest.mark.parametrize("drift", (None, "profile", "auth", "ticket", "lease", "inode", "legacy-owner"))
def test_worker_project_home_handoff_reopens_only_the_reserved_home(state_root, monkeypatch, drift):
    from test_fleet_control_release_v2 import SPEC
    from the_hive import fleet_root_system_bus as root
    from the_hive.dynamic_teamlead_pending_start import PendingStartBinding

    principal = "dw-" + "7" * 32
    mcs_pair = "c1,c9"
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    profile = root.ProfileCredentialBinding("GPT1", "hmac-sha256:" + "a" * 64)
    ticket_id = "ticket:worker-home"
    lease_reference = _lease_binding_reference_from_document("sha256:" + "1" * 64)
    ticket = SimpleNamespace(
        ticket_id=ticket_id, fence_epoch=FenceEpoch(4), lease_binding_reference=lease_reference,
    )
    identity = root.BrokerIdentity(principal, 3, mcs_pair, "slot", 7, "a" * 64, "b" * 64, 4)
    path = state_root / root.agent_start_home_path_for_mcs(mcs_pair).rsplit("/", 1)[-1]
    path.mkdir(mode=0o700)
    parent = os.open(state_root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            live = fleet_v1_boot_owner.LocalFleetHomeV2Filesystem.parent_identity(descriptor)
        finally:
            os.close(descriptor)
        home_identity = root.DirectoryIdentity(live.device, live.inode + (drift == "inode"), live.mode)
        auth = root._StagedV1CanaryAuth(profile, home_identity, mcs_pair, "c" * 64, "d" * 64)
        owner_auth = auth
        if drift == "profile":
            owner_auth = replace(auth, profile=replace(profile, binding_id="hmac-sha256:" + "e" * 64))
        if drift == "auth":
            owner_auth = replace(auth, auth_sha256="e" * 64)
        owner = fleet_v1_boot_owner._worker_home_owner(ticket, boot, None if drift == "legacy-owner" else owner_auth)
        home = fleet_v1_boot_owner._CommittedWorkerHome(ticket_id, FenceEpoch(4), boot, live, auth)
        binding = PendingStartBinding(
            SPEC, 5, principal, identity, home_identity, "granted-worker-home", live.uid, live.gid,
            root.AgentStartExecutablePin("/usr/libexec/the-hive-native-codex", "b" * 64),
            root.AgentStartCodexSelection("gpt-6.2-sol", "low"),
        )
        order = fleet_v1_boot_owner._WorkerProjectHomeOrder.decode(
            fleet_v1_boot_owner._encode_worker_project_home(binding, home),
        )
        worker = SimpleNamespace(
            principal_id=principal, ticket_id="ticket:foreign" if drift == "ticket" else ticket_id,
            ticket_fence_epoch=4, model="gpt-6.2-sol", reasoning="low",
            reservation_profile_binding_digest=None,
            lease_binding_reference=(
                _lease_binding_reference_from_document("sha256:" + "2" * 64)
                if drift == "lease" else lease_reference
            ),
        )
        checks = []

        def verify_auth(fd, auth_sha256, pair, *, owner):
            assert os.fstat(fd).st_ino == live.inode
            assert (auth_sha256, pair, owner) == (auth.auth_sha256, mcs_pair, (live.uid, live.gid))
            checks.append(True)

        monkeypatch.setattr(root, "_control2_boot_id", lambda: boot)
        monkeypatch.setattr(fleet_v1_boot_owner, "_STATE_DIRECTORY_BACKING_ID", live.uid)
        monkeypatch.setattr(fleet_v1_boot_owner, "_require_worker_home_parent", lambda fd: fd == parent)
        monkeypatch.setattr(fleet_v1_boot_owner, "_check_v2_staged_auth_file", verify_auth)
        labels = {
            "security.selinux": f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}".encode(),
            fleet_v1_boot_owner._WORKER_HOME_OWNER_XATTR: owner,
        }
        monkeypatch.setattr(os, "getxattr", lambda _fd, name: labels[name])
        if drift is None:
            actual_binding, actual_home = fleet_v1_boot_owner._reopen_worker_project_home(parent, order, worker, 5, ticket)
            assert (actual_binding, actual_home) == (binding, home)
            assert checks == [True]
        else:
            with pytest.raises(root.RootSystemBusError, match="root_worker_home_scope_unverified"):
                fleet_v1_boot_owner._reopen_worker_project_home(parent, order, worker, 5, ticket)
            assert not checks
    finally:
        os.close(parent)


@pytest.mark.parametrize("drift", (None, "boot", "state_root", "release", "runtime", "selection", "admission"))
def test_worker_preparation_reopens_the_current_installed_authority(state_root, monkeypatch, drift):
    from test_fleet_control_release_v2 import SPEC
    from the_hive import fleet_root_system_bus as root

    boot = "01234567-89ab-cdef-0123-456789abcdef"
    installed = SimpleNamespace(
        inputs={
            "state_root_identity": list(_identity(state_root)),
            "state_lock_identity": list(_identity(state_root / _LOCK)),
            "identity": dict(agent_id="v1", manifest_generation=3, mcs_pair="c1,c9", slot_snapshot="slot",
                             policy_generation=7, projection_digest="a" * 64, executable_fingerprint="b" * 64,
                             fencing_epoch=4),
            "credential_binding_id": "hmac-sha256:" + "a" * 64,
            "home": dict(dev=7, ino=8, mode=stat.S_IFDIR | 0o700),
            "staged_auth_sha256": "a" * 64, "backend_account_sha256": "b" * 64,
            "broker_group": 12, "runtime_directory": dict(dev=7, ino=9, mode=stat.S_IFDIR | 0o750),
        },
        registry_sha256="b" * 64,
        principal_id="v1",
        teamlead_slots=(),
    )
    expected_release = sha256(root.encode_control_release_v2(SPEC)).hexdigest()
    reads = []
    held_selection = []
    registry_bytes = b"existing worker registry"
    _write_private(state_root / "registry.json", registry_bytes)
    descriptor = os.open(state_root, os.O_RDONLY | os.O_DIRECTORY)

    @contextmanager
    def lease(_self, _op, *args):
        reads.append(args)
        if len(args) == 3 and args[1] == fleet_v1_boot_owner._WORKER_HOME_PARENT.removeprefix("/"):
            home_parent = os.open(state_root, args[2])
            try:
                yield home_parent
            finally:
                os.close(home_parent)
            return
        yield descriptor

    def current_scope(_root, *, boot_id, release_sha256):
        assert (boot_id, release_sha256) == (boot, expected_release)
        scope_reads.append(True)
        return None if drift == "selection" and len(scope_reads) == 2 else installed

    @contextmanager
    def selection(_fd, release, actual_boot, digest, stage, *, shared_admission):
        assert (release, actual_boot, digest) == (expected_release, boot, installed.registry_sha256)
        assert shared_admission is True
        assert stage == {
            "profile": "GPT1",
            "credential_binding_id": installed.inputs["credential_binding_id"],
            "home": [7, 8, stat.S_IFDIR | 0o700],
            "mcs_pair": "c1,c9",
            "auth_sha256": installed.inputs["staged_auth_sha256"],
            "account_sha256": installed.inputs["backend_account_sha256"],
        }
        held_selection.append(True)
        try:
            legacy = SimpleNamespace(
                admission_lock_identity=(7, 42), owner=(1000, 1000),
                selected_registry_generation=None, teamlead_slots=(),
            )
            yield lambda: None, legacy, None, digest
        finally:
            held_selection.pop()

    def attest(_installed, _identity, _pid1_root, release, *, canary_mcs_pair):
        assert (release, canary_mcs_pair) == (expected_release, "c1,c9") and held_selection == [True]
        return object() if drift == "release" else SPEC, (), b"installed systemd archive"

    @contextmanager
    def registry_lease(_registry):
        with _registry._state.existing_pinned_locked(_registry._lock_identity, nonblocking=True):
            yield object()

    def inspect_unit(_unit, _deadline):
        pytest.fail("opening the installed authority must not change units")

    def verify_pool(_registry, raw, selected, _legacy, *, error_code, selected_registry_generation):
        assert selected_registry_generation is None
        assert raw == registry_bytes and selected == installed.registry_sha256
        assert error_code == "root_worker_unit_scope_unverified" and held_selection == [True]

    scope_reads = []
    monkeypatch.setattr(root, "_V1_BOOT_STATE_ROOT", state_root)
    monkeypatch.setattr(root, "_pid1_now", lambda _deadline: 1)
    monkeypatch.setattr(root._NativePid1ProcessOperations, "_lease", lease)
    monkeypatch.setattr(root, "_read_pid1_unit_boot_id", lambda _root: boot)
    monkeypatch.setattr(root, "_control2_boot_id", lambda: "different-boot" if drift == "boot" else boot)
    monkeypatch.setattr(fleet_v1_boot_owner, "read_regular_v1_preparation", current_scope)
    monkeypatch.setattr(root, "_installed_preparation_participants", lambda values, **_: values)
    monkeypatch.setattr(fleet_v1_boot_owner, "_require_pid1_state_owner", lambda *_args: None)
    monkeypatch.setattr(fleet_v1_boot_owner, "_require_installed_v1_selection", selection)
    monkeypatch.setattr(
        fleet_v1_boot_owner, "legacy_admission_identity",
        lambda _inputs: (7, 43 if drift == "admission" else 42, 1000, 1000),
    )
    monkeypatch.setattr(fleet_v1_boot_owner, "_regular_pool_snapshot", verify_pool)
    monkeypatch.setattr(root.RootFleetV2RegistryStore, "_lease_current_snapshot", registry_lease)
    monkeypatch.setattr(fleet_v1_boot_owner, "_attest_active_control_release_with_systemd_archive", attest)
    runtime = root.DirectoryIdentity(7, 0 if drift == "runtime" else 9, stat.S_IFDIR | 0o750)
    monkeypatch.setattr(root, "_lease_installed_v1_runtime", lambda *_args: nullcontext((descriptor, runtime)))
    def verify_home_parent(fd):
        assert os.path.samestat(os.fstat(fd), os.stat(state_root))

    monkeypatch.setattr(fleet_v1_boot_owner, "_require_worker_home_parent", verify_home_parent)
    monkeypatch.setattr(fleet_v1_boot_owner, "_lease_worker_unit_inspection", lambda _deadline: nullcontext(inspect_unit))
    if drift == "state_root":
        installed.inputs["state_root_identity"] = [7, 42]

    try:
        authority = fleet_v1_boot_owner._lease_installed_worker_project_authority(SPEC, deadline_ns=100)
        if drift is None:
            with authority as opened:
                assert opened.systemd_archive == b"installed systemd archive"
                assert opened.registry._state._root_identity == _identity(state_root)
                assert opened.pid1_root == opened.runtime_fd == descriptor
                os.fsync(opened.home_parent)
                assert opened.inspect_unit is inspect_unit
                assert held_selection == [True]
            assert (descriptor, "usr/lib/the-hive-home-broker", root._DIRECTORY_FLAGS) in reads
        else:
            with pytest.raises(root.RootSystemBusError, match="root_worker_unit_scope_unverified"), authority:
                pytest.fail("unverified installed resources reached the privileged preparation")
        assert not held_selection
    finally:
        os.close(descriptor)


def test_worker_preparation_borrows_a_read_only_pid1_unit_inspector(monkeypatch):
    from the_hive import fleet_root_system_bus as root

    calls = []

    @contextmanager
    def native_bus():
        calls.append("open")
        try:
            yield bus
        finally:
            calls.append("closed")

    def read(bus_name, path, interface, method, signature, args, *, timeout):
        assert (bus_name, path, interface, method, signature, args) == (
            root._DBUS_NAME, root._DBUS_PATH, root._DBUS_INTERFACE, "GetNameOwner", "s", (root._SYSTEMD_NAME,),
        )
        assert timeout > 0
        return ":1.3"

    bus = SimpleNamespace(call_blocking=read)

    def observe(connection, sender, host, runner_units):
        assert (connection, sender, host, runner_units) == (bus, ":1.3", None, None)
        return SimpleNamespace(_check_owner=lambda deadline: calls.append(("checked", deadline)))

    def unit_state(_manager, unit, deadline):
        calls.append((unit, deadline))
        return "quiescent"

    monkeypatch.setattr(root._RootAgentStartAttempt, "_lease_native_system_bus", native_bus)
    monkeypatch.setattr(root, "_Pid1StartObserver", observe)
    monkeypatch.setattr(root._Pid1BootManager, "unit_state", unit_state)
    deadline = monotonic_ns() + 1_000_000_000
    with fleet_v1_boot_owner._lease_worker_unit_inspection(deadline) as inspect_unit:
        assert inspect_unit("worker-unit", deadline) == "quiescent"
    assert calls == ["open", ("checked", deadline), ("worker-unit", deadline), "closed"]


@pytest.mark.parametrize("capacity_mode", (
    "verified", "stale", "replayed_fence", "missing_ledger",
    "runtime_mapped", "runtime_other_project", "runtime_other_worker", "runtime_disabled", "runtime_without_mapping",
    "runtime_native_owner", "runtime_native_changed", "runtime_native_auto", "runtime_native_capacity",
))
def test_root_worker_coordinator_binds_the_durable_offer_to_the_pool(state_root, tmp_path, monkeypatch, capacity_mode):
    from datetime import timedelta

    from test_fleet_root_agent_start_integration import reconciled_host
    from test_hive_work_dispatcher import _task9_dispatcher, _worker_assignment_authority, _workpackage
    from the_hive import fleet_root_system_bus as root
    from the_hive import native_worker_project_owner as native_owner
    from the_hive.fleet_registry import FleetRuntimePrincipalV2, RunnerKind
    from the_hive.hive.work_dispatcher import _workpackage_payload
    from the_hive.runtime_account_allocator import CapacityEvidence
    from the_hive.usage_snapshot import (
        AccountUsageEvidenceV2, CurrentQuotaV2, ModelInvocabilityProjectionV1, ModelInvocabilityV1,
        PoolAuthorityV2, UsageEvidenceV2,
    )

    package = _workpackage()
    control, dispatcher = _task9_dispatcher(tmp_path)
    authority, _ = _worker_assignment_authority(tmp_path)
    worker_id = "dw-" + "7" * 32
    runtime_id = "tl-" + "7" * 32 if capacity_mode.startswith("runtime_") else None
    automatic = capacity_mode in ("runtime_native_auto", "runtime_native_capacity")
    deadline = monotonic_ns() + 30_000_000_000 if capacity_mode == "runtime_native_capacity" else 500
    if runtime_id is not None:
        lead, _ = authority.context.principals.register_native_assignment_roles(
            queen_id="queen-codex-master", repo_id="codex-master", dispatch_id=package.dispatch_id,
            agent_id="dw-" + "8" * 32 if capacity_mode == "runtime_other_worker" else worker_id,
            runtime_teamlead_id=runtime_id,
        )
        package = replace(package, owner_teamlead_principal_id=lead.principal_id, state="ready", version=1)
        if automatic:
            package = replace(package, resource_profile={"complexity": "simple"})
        dispatcher.publish_worker_workpackage(
            authority=authority, queen_id="queen-codex-master", repo_id="codex-master",
            workpackage=package, now=datetime.now(UTC),
        )
    else:
        document = control.load_task9()
        control.replace_task9(
            document | {"workpackages": [_workpackage_payload(package)]},
            expected_revision=document["revision"], now=datetime.now(UTC),
        )
    resolver_evidence = []

    def remember_evidence(ledger, teamlead, evidence):
        resolver_evidence.append(evidence)
        return ledger.claim_teamlead_assignment(
            dispatcher=dispatcher, authority=authority, request_id="reference-worker",
            repo_id="codex-master", work_package_id=package.workpackage_id,
            expected_version=package.version, teamlead=teamlead, evidence=evidence, resume_requirement=False,
        )

    harness = _build_harness(
        teamlead_id=package.owner_teamlead_principal_id, principal_id=worker_id, claim_assignment=remember_evidence,
    )
    initial = harness.registry.snapshot
    if runtime_id is not None:
        binding = "hmac-sha256:" + "a" * 64
        account = FleetAccountV2(
            "account-teamlead", "Teamlead", Provider.OPENAI_CHATGPT, AuthKind.CHATGPT_SESSION,
            SecretState.CONFIGURED, LimitState.READY, True, None, None, None, credential_binding_id=binding,
        )
        principal = FleetRuntimePrincipalV2(
            runtime_id, account.account_id, "GPT1", binding, "teamleiterin", "persistent",
            Provider.OPENAI_CHATGPT, RunnerKind.CODEX_CLI, "gpt-6.2-sol", "low", capacity_mode != "runtime_disabled",
        )
        initial = replace(initial, accounts=(account,), runtime_principals=(principal,))
    _write_private(state_root / "registry.json", _canonical_bytes(initial))
    registry = RootFleetV2RegistryStore(state_root, expected_lock_identity=_identity(state_root / _LOCK))
    request_socket = object()
    peer = root.GatewaySocketPeer(17, 1000, 1000, 1, 2)

    def require_teamlead(principal, selected_peer, pidfd):
        assert (principal, selected_peer, pidfd) == (runtime_id or package.owner_teamlead_principal_id, peer, 12)
        if runtime_id is None:
            return None
        repo = "other-project" if capacity_mode == "runtime_other_project" else "codex-master"
        return repo, "queen-codex-master"

    @contextmanager
    def lease_order(channel, principal, *, deadline_ns):
        assert channel is request_socket and deadline_ns == deadline
        require_teamlead(principal, peer, 12)
        order = root.TeamleadWorkerOrder("root-worker", "codex-master", package.workpackage_id, package.version)
        yield root._AcceptedWorkerOrder(order, principal, peer, 12, sessions)

    sessions = SimpleNamespace(lease_worker_order=lease_order, require_teamlead_origin=require_teamlead)
    native_modes = ("runtime_native_owner", "runtime_native_changed", "runtime_native_auto", "runtime_native_capacity")
    if capacity_mode in native_modes:
        runtime = SimpleNamespace(state=control._state, principals=authority.context.principals, authority=authority)
        responses = []
        from the_hive.fleet_worker_assignment_handoff import WorkerSelectionPolicy

        repo = Path(__file__).resolve().parents[1]
        policy = WorkerSelectionPolicy(
            (repo / "codex-agent-classes.json").read_text(), (repo / "codex-model-policy.json").read_text(),
        )

        def send_owner_query(_channel, _pidfd, operation, payload, *, deadline_ns):
            assert operation == root.WORKER_AUTHORIZATION_FRAME
            query = root.WorkerAssignmentQuery.decode(payload)
            response = native_owner._authorize_worker_assignment(runtime, query)
            if automatic:
                response = replace(response, selection_policy=policy)
            if capacity_mode == "runtime_native_changed" and responses:
                response = replace(response, worker_id="dw-" + "8" * 32)
            responses.append(response.encode(query))

        monkeypatch.setattr(root, "_lease_worker_project_receiver", lambda **_: nullcontext(("native-channel", 17)))
        monkeypatch.setattr(root, "send_worker_owner_request", send_owner_query)
        monkeypatch.setattr(root, "receive_worker_authorization", lambda *_args, **_kw: responses[-1])
        for name in (
            "_verified_worker_assignment_scope", "_worker_assignment_query",
            "_read_worker_assignment", "read_worker_assignment",
        ):
            method = getattr(root._RootManagedPoolSessions, name)
            setattr(sessions, name, method.__get__(sessions))
    if automatic:
        def current_usage():
            now = datetime.now(UTC)
            return UsageEvidenceV2(
                (AccountUsageEvidenceV2("GPT1", (), (), (), CurrentQuotaV2(now, now + timedelta(minutes=5), 80.0)),),
                "complete", now, now,
                (PoolAuthorityV2("GPT1", "GPT1", "openai", ("ephemeral",), ("sol",), True, False, False, "low", "xhigh"),),
                ModelInvocabilityProjectionV1("complete", "fixture", (
                    ModelInvocabilityV1("GPT1", "gpt-6-sol", "codex_cli", True, True, True, True),
                    ModelInvocabilityV1("GPT1", "gpt-6.2-sol", "codex_cli", True, True, True, True),
                )), generation_id="current-usage",
            )

        profiles = ((account.account_id, root.ProfileBinding("GPT1", account.credential_binding_id)),)
        sessions.free_worker_profiles = lambda configured: configured
        if capacity_mode == "runtime_native_capacity":
            sessions._host = reconciled_host()
    else:
        profiles = ()

        def current_usage():
            pytest.fail("unexpected Usage read")

    provider = root._RootWorkerUsageProvider(
        registry, sessions, current_usage, profiles, harness.port.principal_id,
    )
    reservations = []

    def issue_capacity(offer):
        assert offer.phase == "OFFER_VALIDATED"
        if automatic:
            selection = offer.resolution_decision
            assert (selection.class_id, selection.model, selection.reasoning) == ("arbeitsbiene", "gpt-6.2-sol", "low")
        now = datetime.now(UTC)
        return CapacityEvidence(
            ticket_id=offer.ticket_id, resolver_offer_generation=offer.resolver_offer_generation,
            policy_generation=offer.policy_generation, capability_binding_digest=offer.capability_binding_digest,
            ledger_revision=offer.ledger_revision,
            fencing_token="wrong-fence" if capacity_mode == "replayed_fence" else offer.fencing_token,
            fence_epoch=offer.fence_epoch, provider_adapter_id=provider.adapter_id,
            capacity_units=1, quota_units=1, cost_units=1, resource_units=1, evidence_revision=1,
            observed_at_utc=now - timedelta(seconds=2),
            expires_at_utc=now + timedelta(seconds=-1 if capacity_mode == "stale" else 30),
        )

    def reserve(digest, evidence):
        assert provider._ticket.capability_binding_digest == digest
        assert provider._ticket.fencing_token == evidence.fencing_token
        if capacity_mode == "runtime_native_capacity":
            assert provider._capacity_deadline_ns == deadline
            assert sessions._host.snapshot().active_leases_or_reservations == 1
            assert evidence.capacity_units == evidence.quota_units == evidence.cost_units == evidence.resource_units == 1
            selection = provider._ticket.resolution_decision
            assert (selection.model, selection.reasoning) == ("gpt-6.2-sol", "low")
        reservations.append(evidence)
        return None

    monkeypatch.setattr(provider, "reserve_capability_atomically", reserve)

    def no_effect(*_args):
        pytest.fail("unavailable capacity reached the launcher")

    def home(ledger):
        assert ledger._allocator._provider_adapter is provider
        assert ledger._state_port._state._root == state_root
        return harness.home_port

    def start():
        if capacity_mode == "runtime_without_mapping":
            actor = replace(harness.teamlead, principal_id=runtime_id)
            source = None
        else:
            actor, source = (harness.teamlead, None) if runtime_id is None else (None, runtime_id)
        options = dict(
            delegable_classes=frozenset({"worker.research"}), issue_capacity=issue_capacity,
            projection=harness.projection_port, home=home, deadline_ns=deadline, dispatcher=dispatcher,
            authority=authority, resolve=lambda _package: (resolver_evidence[0], False),
            prepare=no_effect, launch=no_effect, bind_use=no_effect, finish_use=no_effect,
        )
        if capacity_mode in ("runtime_mapped", *native_modes):
            if capacity_mode != "runtime_mapped":
                del options["dispatcher"], options["authority"]
            if automatic:
                del options["resolve"], options["delegable_classes"]
            if capacity_mode == "runtime_native_capacity":
                del options["issue_capacity"]
            with sessions.lease_worker_order(request_socket, source, deadline_ns=deadline) as accepted:
                return provider.start_worker(accepted_order=accepted, **options)
        return provider.start_worker(actor, request_socket=request_socket, runtime_teamlead_id=source, **options)

    if capacity_mode == "missing_ledger":
        (state_root / _LEDGER).rename(state_root / "unavailable-ledger.json")
        with pytest.raises(WorkerSpawnLedgerStoreError, match="spawn_ledger_unavailable"):
            start()
        assert not (state_root / _LEDGER).exists()
        return
    if capacity_mode in (
        "runtime_other_project", "runtime_other_worker", "runtime_disabled", "runtime_without_mapping", "runtime_native_changed",
    ):
        with pytest.raises(root.RootSystemBusError, match="root_worker_requester_unverified"):
            start()
        assert not _store(state_root).read().tickets
        assert not reservations
        return
    with pytest.raises(root.DynamicWorkerCoordinatorDenied):
        start()
    ticket = _store(state_root).read().tickets[0]
    assert ticket.phase is SpawnPhase.DENIED
    assert ticket.claimed_by_principal_id == package.owner_teamlead_principal_id
    assert registry.load() == initial
    reached_pool = capacity_mode in ("verified", "runtime_mapped", "runtime_native_owner", "runtime_native_auto", "runtime_native_capacity")
    assert len(reservations) == (1 if reached_pool else 0)
    assert (provider._ticket is not None) == reached_pool
    if capacity_mode == "runtime_native_capacity":
        assert sessions._host.snapshot().active_leases_or_reservations == 0


def _requested(ticket, request_id):
    return replace(
        ticket,
        ticket_id=f"ticket:{request_id}",
        request_id=request_id,
        ledger_revision=LedgerRevision(1),
        phase=SpawnPhase.REQUESTED,
        claimed_by_principal_id=None,
    )


@pytest.mark.parametrize(("confirmation", "direct_assignment"), [
    ("verified", False),
    ("missing_launcher", False),
    ("bare_true", False),
    ("other_receipt", False),
    pytest.param("verified", True, id="teamlead-assignment"),
])
def test_durable_project_start_requires_a_launcher_and_delivers_the_pinned_receipt(
    state_root, confirmation, direct_assignment, monkeypatch, tmp_path,
):
    from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
    from the_hive.dynamic_worker_start import start_reserved_worker
    from the_hive.fleet_home_broker_selection_v2 import require_worker_project_start
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder, WorkerPermissionReceipt, WorkerProjectStartConfirmation
    from the_hive.worktree_lifecycle import UseLease, WorktreeBinding, _current_process_identity

    def prepare(_bound):
        return True

    if direct_assignment:
        from test_hive_work_dispatcher import (
            _task9_dispatcher,
            _worker_assignment_authority,
            _workpackage,
        )
        from the_hive.hive.work_dispatcher import _workpackage_payload

        control, dispatcher = _task9_dispatcher(tmp_path)
        authority, _ = _worker_assignment_authority(tmp_path)
        package = _workpackage()
        document = control.load_task9()
        document["workpackages"] = [_workpackage_payload(package)]
        control.replace_task9(
            document, expected_revision=document["revision"],
            now=datetime.now(UTC),
        )

        def claim(ledger, teamlead, evidence):
            return ledger.claim_teamlead_assignment(
                dispatcher=dispatcher, authority=authority, request_id="project-worker",
                repo_id="codex-master", work_package_id=package.workpackage_id,
                expected_version=package.version, teamlead=teamlead, evidence=evidence,
                resume_requirement=False,
            )

        harness = _build_harness(
            state_port=_store(state_root), claim_assignment=claim,
            teamlead_id=package.owner_teamlead_principal_id,
        )

        def revalidate_assignment(_bound):
            harness.ledger.require_current_teamlead_assignment(
                harness.ledger.read(harness.ticket.request_id),
                dispatcher=dispatcher, authority=authority, repo_id="codex-master",
                expected_version=package.version, teamlead=harness.teamlead,
            )
            return True
        prepare = revalidate_assignment
    else:
        harness = _durable_harness(state_root)
    pin = WorkerPermissionReceipt("a" * 64, 413)
    original = harness.projection_port.project

    def project(ticket, resolution, lease):
        return harness.module.WorkerStartProjection(ticket, original(ticket, resolution, lease), pin)

    object.__setattr__(harness.projection_port, "project", project)
    _write_private(state_root / "registry.json", _canonical_bytes(harness.registry.snapshot))
    registry = RootFleetV2RegistryStore(state_root, expected_lock_identity=_identity(state_root / _LOCK))
    original_port = registry.worker_port(harness.port.principal_id)

    def commit(snapshot, *, expected_generation):
        if snapshot.runtime_principals:
            (worker,) = snapshot.runtime_principals
            altered = replace(snapshot, runtime_principals=(replace(worker, enabled=False),))
            with pytest.raises(RootFleetV2RegistryError, match="fleet_v2_worker_registry_scope_denied"):
                original_port.compare_and_swap(altered, expected_generation=expected_generation)
            assert registry.load().generation == expected_generation
        return original_port.compare_and_swap(snapshot, expected_generation=expected_generation)

    port = replace(harness.restart_port(), registry_port=replace(original_port, compare_and_swap=commit))
    current = harness.ledger.read(harness.ticket.request_id)
    receipt = port.coordinate(current, harness.carrier)
    assert _store(state_root).read().registry_intents[0].project_permissions == pin
    (reserved_worker,) = registry.load().runtime_principals
    received = []
    mounted = []

    def root_readback(candidate_pin):
        return require_worker_project_start(
            registry.load(), (state_root / _LEDGER).read_bytes(),
            reserved_worker.principal_id, candidate_pin,
        )

    with pytest.raises(ValueError, match="root_worker_project_start_unverified"):
        root_readback(pin)

    def execute_project(bound, worker, approved):
        from the_hive import fleet_root_system_bus as root

        assert _store(state_root).read().tickets[0].phase is SpawnPhase.START_GRANTED
        assert root_readback(approved) == worker
        with pytest.raises(ValueError, match="root_worker_project_start_unverified"):
            root_readback(WorkerPermissionReceipt("b" * 64, approved.size))
        snapshot = registry.load()
        store = _store(state_root)
        source = object.__new__(root._RootRegistryAgentStartSource)
        source._registry = SimpleNamespace(_state=store._state)
        source._profile = root.ProfileBinding("GPT1", "hmac-sha256:" + "a" * 64)
        source._selection = root._PreparedRootWorkerSelection(
            worker, snapshot.generation, approved, source._profile,
            worker.lease_binding_reference,
        )
        selection = root.AgentStartCodexSelection(worker.model, worker.reasoning)
        source._binding = SimpleNamespace(
            snapshot_generation=snapshot.generation, logical_principal_id=worker.principal_id,
            identity=SimpleNamespace(agent_id=worker.principal_id), codex_selection=selection,
        )
        with store._state.existing_pinned_locked(_identity(state_root / _LOCK), nonblocking=True):
            assert source.require_worker_selection(snapshot) == selection
            source._binding.codex_selection = root.AgentStartCodexSelection("gpt-6.2-sol", "low")
            with pytest.raises(root.RootSystemBusError, match="root_worker_project_start_unverified"):
                source.require_worker_selection(snapshot)
        identity = root.BrokerIdentity(worker.principal_id, 3, "c1,c9", "slot", 7, "a" * 64, "b" * 64, 4)
        binding = PendingStartBinding(
            None, snapshot.generation, worker.principal_id, identity,
            None, "prepared", 0, 0, None, selection,
        )
        view = root.DirectoryIdentity(27, 38, stat.S_IFDIR | 0o750)
        worktree = WorktreeBinding("repo:1:2", state_root, state_root, view.dev, view.ino, 1)
        use = UseLease(
            "lease", worktree, worker.principal_id, "worker-session", harness.ticket.work_package_id,
            1, 1, _current_process_identity(), None, None, 1,
        )

        def verify_source(raw, current_use, mcs_pair, expected_receipt, descriptor):
            assert (raw, current_use, mcs_pair, expected_receipt, descriptor) == (b"bytes", use, "c1,c9", approved, 55)
            return view

        def publish_mount(runtime, mcs_pair, descriptor, observed, *, writable=False):
            assert (runtime, mcs_pair, descriptor, observed) == (56, "c1,c9", 55, view)
            assert effects[-1] is False
            mounted.append(writable)

        effects = []
        plan = object()

        def verify_plan(raw, current_use, mcs_pair, expected_receipt, descriptor):
            return verify_source(raw, current_use, mcs_pair, expected_receipt, descriptor), plan

        def apply_plan(descriptor, received, *, restore=False):
            assert (descriptor, received) == (55, plan)
            effects.append(restore)

        monkeypatch.setattr(fleet_v1_boot_owner, "_verified_worker_source", verify_plan)
        monkeypatch.setattr(fleet_v1_boot_owner, "apply_worker_project_permissions", apply_plan)
        monkeypatch.setattr(fleet_v1_boot_owner, "run_worker_host_mount_operation", lambda operation: operation())
        monkeypatch.setattr(fleet_v1_boot_owner, "require_prepared_worker_source", verify_source)
        monkeypatch.setattr(fleet_v1_boot_owner, "publish_worker_project_mount", publish_mount)
        with pytest.raises(root.RootSystemBusError, match="root_worker_project_start_unverified"):
            fleet_v1_boot_owner._publish_worker_project_views(
                56, registry, replace(binding, snapshot_generation=snapshot.generation + 1), use, approved, b"bytes", 55,
                require_owner=lambda: None,
            )
        with pytest.raises(ValueError, match="root_worker_project_start_unverified"):
            fleet_v1_boot_owner._publish_worker_project_views(
                56, registry, binding, replace(use, assignment_id="other-assignment"), approved, b"bytes", 55,
                require_owner=lambda: None,
            )
        assert not mounted and not effects
        if direct_assignment:
            removed = []

            def rollback(runtime, mcs_pair, observed, *, writable, expected_mount_id):
                assert (runtime, mcs_pair, observed) == (56, "c1,c9", view)
                removed.append((writable, expected_mount_id))

            def mount_before_failure(_runtime, _pair, _descriptor, _observed, *, writable=False):
                assert effects[-1] is False
                if writable:
                    raise ValueError("root_worker_project_mount_unverified")
                return source_mount

            def require_detached(_runtime, _pair):
                if source_mount is None:
                    raise ValueError("root_worker_project_mount_unverified")

            monkeypatch.setattr(fleet_v1_boot_owner, "remove_worker_project_mount", rollback)
            monkeypatch.setattr(fleet_v1_boot_owner, "publish_worker_project_mount", mount_before_failure)
            monkeypatch.setattr(fleet_v1_boot_owner, "require_worker_project_mounts_detached", require_detached)
            for source_mount in (None, 47):
                effects.clear()
                with pytest.raises(ValueError, match="root_worker_project_mount_unverified"):
                    fleet_v1_boot_owner._publish_worker_project_views(
                        56, registry, binding, use, approved, b"bytes", 55,
                        require_owner=lambda: None,
                    )
                assert removed == ([] if source_mount is None else [(False, 47)])
                assert effects == ([False] if source_mount is None else [False, True])

            checks = 0

            def owner_exits():
                nonlocal checks
                checks += 1
                if checks == 4:
                    raise ValueError("worker_project_owner_unverified")

            removed.clear()
            effects.clear()
            monkeypatch.setattr(
                fleet_v1_boot_owner, "publish_worker_project_mount",
                lambda *_args, writable: 48 if writable else 47,
            )
            with pytest.raises(ValueError, match="worker_project_owner_unverified"):
                fleet_v1_boot_owner._publish_worker_project_views(
                    56, registry, binding, use, approved, b"bytes", 55, require_owner=owner_exits,
                )
            assert removed == [(True, 48), (False, 47)]
            assert effects == [False, True]

            monkeypatch.setattr(fleet_v1_boot_owner, "publish_worker_project_mount", publish_mount)
        assert fleet_v1_boot_owner._publish_worker_project_views(
            56, registry, binding, use, approved, b"bytes", 55,
            require_owner=lambda: None,
        ) == view
        assert mounted == [False, True]
        received.append((bound, worker, approved))
        if confirmation == "bare_true":
            return True
        if confirmation == "other_receipt":
            approved = WorkerPermissionReceipt("b" * 64, approved.size)
        return WorkerProjectStartConfirmation._issue(worker.principal_id, worker.lease_binding_reference, approved)

    def unexpected(*_args):
        pytest.fail("project Worker reached the Home-only launcher")

    configured = confirmation != "missing_launcher"
    result = start_reserved_worker(
        port, receipt, prepare=prepare if configured else unexpected,
        execute=unexpected, execute_project=execute_project if configured else None,
    )
    if confirmation == "verified":
        assert result["status"] == "started"
        assert len(received) == 1
        assert received[0][0] is receipt and received[0][2] == pin
        assert _store(state_root).read().tickets[0].phase is SpawnPhase.RUNNING
        with pytest.raises(ValueError, match="root_worker_project_start_unverified"):
            root_readback(pin)
        running = registry.load()
        remove = replace(running, generation=running.generation + 1, runtime_principals=())
        with pytest.raises(RootFleetV2RegistryError, match="fleet_v2_worker_registry_scope_denied"):
            original_port.compare_and_swap(remove, expected_generation=running.generation)
        assert registry.load() == running
        if direct_assignment:
            from the_hive import fleet_root_system_bus as root
            from the_hive.dynamic_teamlead_a3_registry import WorkerTerminalAnswer
            from the_hive.worktree_lifecycle import WorkerUseCompletion, _WORKER_USE_COMPLETION_SEAL

            info = state_root.stat()
            use = UseLease(
                "finished-use", WorktreeBinding("repo:1:2", state_root, state_root, info.st_dev, info.st_ino, 1),
                reserved_worker.principal_id, "project-worker", harness.ticket.work_package_id,
                3, 3, _current_process_identity(), None, None, 1,
            )
            answer = WorkerTerminalAnswer("11111111-2222-4333-8444-555555555555", "turn-1", "Worker result")
            completion = object.__new__(WorkerUseCompletion)
            object.__setattr__(completion, "_seal", _WORKER_USE_COMPLETION_SEAL)
            object.__setattr__(completion, "lease", use)
            with pytest.raises(RootFleetV2RegistryError, match="fleet_v2_worker_registry_scope_denied"):
                registry.retire_completed_worker(reserved_worker, completion)
            order = TeamleadWorkerOrder("project-worker", "codex-master", use.assignment_id, 1)
            assert order.repo_id != use.binding.repository_id
            assert registry.read_completed_worker_answer(order, teamlead_id=harness.teamlead.principal_id) is None
            with pytest.raises(RootFleetV2RegistryError, match="fleet_v2_worker_answer_unavailable"):
                registry.retain_worker_answer(reserved_worker, replace(use, session_id="unassigned"), answer, order=order)
            write = registry._state._replace_private_bytes_locked

            def lost_answer_acknowledgement(path, raw, **options):
                write(path, raw, **options)
                raise HiveStateError("state_write_failed")

            with monkeypatch.context() as patch:
                patch.setattr(registry._state, "_replace_private_bytes_locked", lost_answer_acknowledgement)
                registry.retain_worker_answer(reserved_worker, use, answer, order=order)
            registry.retain_worker_answer(reserved_worker, use, answer, order=order)
            with pytest.raises(RootFleetV2RegistryError, match="fleet_v2_worker_answer_unavailable"):
                registry.retain_worker_answer(reserved_worker, use, replace(answer, text="Different result"), order=order)
            assert registry.read_completed_worker_answer(order, teamlead_id=harness.teamlead.principal_id) is None
            foreign = object.__new__(WorkerUseCompletion)
            object.__setattr__(foreign, "_seal", _WORKER_USE_COMPLETION_SEAL)
            object.__setattr__(foreign, "lease", replace(use, assignment_id="other"))
            with pytest.raises(root.RootSystemBusError, match="root_worker_completion_receipt_unverified"):
                root._record_completed_worker(port, receipt, foreign)
            append = WorkerSpawnLedger.append_phase

            def lost_acknowledgement(ledger, ticket, phase, **options):
                result = append(ledger, ticket, phase, **options)
                if phase is SpawnPhase.DRAINING:
                    raise SpawnDenied("fixture lost the durable transition acknowledgement")
                return result

            monkeypatch.setattr(WorkerSpawnLedger, "append_phase", lost_acknowledgement)
            root._record_completed_worker(port, receipt, completion)
            assert _store(state_root).read().tickets[0].phase is SpawnPhase.STOPPED
            assert registry.read_completed_worker_answer(order, teamlead_id=harness.teamlead.principal_id) is None
            with pytest.raises(RootFleetV2RegistryError, match="fleet_v2_worker_registry_scope_denied"):
                registry.retire_completed_worker(reserved_worker, foreign)
            registry.retire_completed_worker(reserved_worker, completion)
            assert registry.load() == remove
            saved_answer, = state_root.glob("completed-worker-*.json")
            assert json.loads(saved_answer.read_bytes())["text"] == answer.text
            reopened = RootFleetV2RegistryStore(state_root, expected_lock_identity=_identity(state_root / _LOCK))
            assert reopened.read_completed_worker_answer(order, teamlead_id=harness.teamlead.principal_id) == answer.text
            assert registry.read_completed_worker_answer(order, teamlead_id="foreign") is None
            assert registry.read_completed_worker_answer(
                replace(order, repo_id="foreign"), teamlead_id=harness.teamlead.principal_id,
            ) is None
            assert registry.read_completed_worker_answer(
                replace(order, work_package_id="foreign"), teamlead_id=harness.teamlead.principal_id,
            ) is None
            registry.retire_completed_worker(reserved_worker, completion)
            assert registry.load() == remove
    elif not configured:
        assert result["status"] == "not_started"
        assert not received
        assert _store(state_root).read().tickets[0].phase is SpawnPhase.ROLLED_BACK
        assert not registry.load().runtime_principals
    else:
        assert result["status"] == "quarantined"
        assert len(received) == 1
        assert _store(state_root).read().tickets[0].phase is SpawnPhase.QUARANTINED
        assert registry.load().runtime_principals == (reserved_worker,)


@pytest.mark.parametrize("drift", (
    None, "reload", "canary_slot", "other_boot", "other_ticket", "active_unit", "archive", "policy",
))
def test_root_owner_projects_the_signed_overlay_only_for_the_granted_slot(state_root, monkeypatch, drift):
    from the_hive import fleet_root_system_bus as root
    from the_hive.dynamic_teamlead_pending_start import PendingStartBinding
    from the_hive.fleet_control_release_v2 import (
        WORKER_PROJECT_AGENT_OVERLAY, WORKER_PROJECT_REQUIREMENTS, WORKER_PROJECT_REQUIREMENTS_TARGET,
        ControlReleaseV2Error, _WORKER_PROJECT_SYSTEMD_MODES,
    )
    from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
    from the_hive.worker_spawn_ledger import WorkerPermissionReceipt
    from test_fleet_control_release_v2 import SPEC, UNIT_MEMBERS, _systemd_fixture

    source = b"[Service]\nPrivateNetwork=yes\n"
    requirements = b'allowed_sandbox_modes = ["read-only", "workspace-write"]\n'
    entries = dict(UNIT_MEMBERS) | {
        WORKER_PROJECT_AGENT_OVERLAY: source,
        WORKER_PROJECT_REQUIREMENTS: requirements,
    }
    archive = _systemd_fixture(
        entries=tuple((name, entries.get(name, b"fixture")) for name in sorted(_WORKER_PROJECT_SYSTEMD_MODES)),
    )
    release = replace(
        SPEC, payloads=(*SPEC.payloads[:-1], replace(SPEC.payloads[-1], sha256=sha256(archive).hexdigest())),
    )
    registry = RootFleetV2RegistryStore(state_root, expected_lock_identity=_identity(state_root / _LOCK))
    state_id, lock_id = registry._state._root_identity, registry._lock_identity
    _write_private(state_root / _LEDGER, b"test ledger")
    boot = "01234567-89ab-cdef-0123-456789abcdef"
    pair, principal = "c1,c9", "dw-" + "0" * 32
    identity = root.BrokerIdentity(principal, 3, pair, "slot", 7, "a" * 64, "b" * 64, 4)
    home_identity = root.DirectoryIdentity(7, 8, stat.S_IFDIR | 0o700)
    binding = PendingStartBinding(
        release, 7, principal, identity, home_identity, "prepared", 0, 0, None,
        root.AgentStartCodexSelection("gpt-6.2-sol", "low"),
    )
    auth = root._StagedV1CanaryAuth(
        root.ProfileCredentialBinding("GPT1", "hmac-sha256:" + "a" * 64),
        home_identity, pair, "a" * 64, "b" * 64,
    )
    worker = SimpleNamespace(ticket_id="ticket:worker", ticket_fence_epoch=4, model="gpt-6.2-sol", reasoning="low")
    receipt = WorkerPermissionReceipt("d" * 64, 300)
    descriptor = os.open(state_root, os.O_RDONLY | os.O_DIRECTORY)
    mounted = []
    reloads = []
    try:
        committed = fleet_v1_boot_owner._CommittedWorkerHome(
            "ticket:foreign" if drift == "other_ticket" else worker.ticket_id,
            FenceEpoch(4),
            "older-boot" if drift == "other_boot" else boot,
            LocalFleetHomeV2Filesystem.parent_identity(descriptor),
            auth,
        )
        native_stat = os.stat
        monkeypatch.setattr(os, "stat", lambda path, *a, **kw: (
            os.fstat(descriptor) if path == "/proc/1/root" else native_stat(path, *a, **kw)
        ))
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(os, "getegid", lambda: 0)
        monkeypatch.setattr(fleet_v1_boot_owner, "_require_worker_home_parent", lambda fd: None)
        monkeypatch.setattr(root, "_require_root_prepared_home", lambda *_args: None)
        monkeypatch.setattr(root, "_read_pid1_unit_boot_id", lambda fd: boot)
        scope = SimpleNamespace(inputs={
            "state_root_identity": state_id,
            "state_lock_identity": lock_id,
            "identity": {"mcs_pair": pair if drift == "canary_slot" else "c3,c11"},
        })
        monkeypatch.setattr(fleet_v1_boot_owner, "read_regular_v1_preparation", lambda *a, **kw: scope)
        snapshot = SimpleNamespace(generation=7)

        @contextmanager
        def lock(_self):
            yield snapshot

        def verify_scope(current, ledger, requested_principal, requested_receipt):
            assert (current, ledger, requested_principal, requested_receipt) == (snapshot, b"test ledger", principal, receipt)
            return worker

        monkeypatch.setattr(root.RootFleetV2RegistryStore, "_lease_current_snapshot", lock)
        monkeypatch.setattr(registry._state, "_read_private_bytes_locked", lambda *a, **kw: b"test ledger")
        monkeypatch.setattr(fleet_v1_boot_owner, "require_worker_project_start", verify_scope)
        monkeypatch.setattr(fleet_v1_boot_owner, "worker_service_unit_snapshot", lambda unit: (
            ("/active", "1" * 32, "loaded") if drift == "active_unit" else ("", "", "retired")
        ))
        unit = root.agent_unit_name_for_mcs(pair)

        @contextmanager
        def parent(root_fd, target, owner):
            assert (root_fd, target, owner) == (descriptor, f"/etc/systemd/system/{unit}.d", (0, 0))
            yield descriptor, unit + ".d"

        def publish(root_fd, assets, owner):
            assert (root_fd, owner) == (descriptor, (0, 0))
            (asset,) = assets
            assert asset.target == root._worker_openai_drop_in_path(unit)
            assert (asset.member.mode, asset.member.data) == (0o644, source)
            assert asset.selinux_context == b"system_u:object_r:systemd_unit_file_t:s0"
            mounted.append(asset.target)
            return (fleet_v1_boot_owner._ControlReleaseHostAssetPin(asset.target, (1, 2), 0o644, sha256(source).hexdigest()),)

        monkeypatch.setattr(fleet_v1_boot_owner, "_lease_parent", parent)
        monkeypatch.setattr(fleet_v1_boot_owner, "_install_host_asset_projection", publish)
        def read_pin(_fd, asset, _owner):
            if asset.target == WORKER_PROJECT_REQUIREMENTS_TARGET:
                assert asset.member.data == requirements
                assert asset.selinux_context == b"system_u:object_r:etc_t:s0"
                if drift == "policy":
                    raise fleet_v1_boot_owner._InstallStageError("release_host_assets_unverified")
            return fleet_v1_boot_owner._ControlReleaseHostAssetPin(
                asset.target, (1, 2), 0o644, sha256(asset.member.data).hexdigest(),
            )

        monkeypatch.setattr(fleet_v1_boot_owner, "_read_host_asset_pin", read_pin)
        deadline = root.monotonic_ns() + 10_000_000_000

        def systemctl(expires, *arguments):
            assert expires == deadline
            if arguments == ("daemon-reload",):
                reloads.append(unit)
                return b""
            assert arguments == ("show", "--value", "--property=NeedDaemonReload", "--", unit)
            return b"yes\n" if drift == "reload" and not reloads else b"no\n"

        monkeypatch.setattr(fleet_v1_boot_owner, "_systemctl", systemctl)
        args = (descriptor, descriptor, registry, binding, committed, receipt, archive if drift != "archive" else b"bad")
        if drift in (None, "reload"):
            pin, regular = fleet_v1_boot_owner._publish_installed_worker_slot_overlay(*args, deadline_ns=deadline)
            assert mounted == [pin.target]
            assert reloads == ([unit] if drift == "reload" else [])
            assert regular is scope
        else:
            error = {
                "archive": ControlReleaseV2Error, "policy": fleet_v1_boot_owner._InstallStageError,
            }.get(drift, root.RootSystemBusError)
            with pytest.raises(error):
                fleet_v1_boot_owner._publish_installed_worker_slot_overlay(*args, deadline_ns=deadline)
            assert not mounted
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("drift", (None, "drop_in_inode", "active_unit", "owner_pidfd", "boot", "other_slot"))
def test_root_owner_publishes_worker_project_after_attesting_the_slot(monkeypatch, drift):
    from dataclasses import asdict
    from the_hive import fleet_root_system_bus as root
    from test_fleet_control_release_v2 import SPEC
    from the_hive.worktree_lifecycle import WorktreeLifecycleError

    pair = "c1,c9"
    unit_name = root.agent_unit_name_for_mcs(pair)
    overlay_path = root._worker_openai_drop_in_path(unit_name)
    overlay = root._ControlReleaseHostAssetPin(overlay_path, (7, 9), 0o644, "c" * 64)
    vendor = root._ControlReleaseHostAssetPin(root._FEDORA_SERVICE_DROP_IN, (7, 8), 0o644, "d" * 64)
    binding = SimpleNamespace(identity=SimpleNamespace(mcs_pair=pair), release=SPEC)
    home = SimpleNamespace(boot_id="01234567-89ab-cdef-0123-456789abcdef")
    regular = SimpleNamespace(
        inputs={"files": [asdict(vendor)]}, release_sha256="e" * 64,
        boot_id="12345678-9abc-def0-1234-56789abcdef0" if drift == "boot" else home.boot_id,
    )
    receipt = worker_spawn_ledger.WorkerPermissionReceipt("f" * 64, 300)
    lease, registry = object(), object()
    events = []
    def require_source_owner():
        events.append("owner")
        if drift == "owner_pidfd":
            raise WorktreeLifecycleError("worker_project_owner_unverified")

    def publish_overlay(*args, **kwargs):
        assert args == (7, 8, registry, binding, home, receipt, b"archive")
        events.append("drop-in")
        if drift == "other_slot":
            other_path = root._worker_openai_drop_in_path(root.agent_unit_name_for_mcs("c2,c9"))
            return replace(overlay, target=other_path), regular
        return overlay, regular

    def unit_state(service, deadline):
        assert service.name == unit_name and service.drop_ins == (vendor.target, overlay_path)
        events.append("manager")
        if drift == "active_unit":
            return root._BootUnitState("active", "running", "a" * 32, False, "")
        return root._BootUnitState("inactive", "dead", "", False, "")

    view = SimpleNamespace(
        boot_id=home.boot_id, file_identities=((7, 1), vendor.identity, (7, 10) if drift else overlay.identity),
    )
    project = root.DirectoryIdentity(7, 2, stat.S_IFDIR | 0o750)

    def verify_view(**values):
        assert values["worker_project"] is True
        assert values["expected_manifest_sha256"] == regular.release_sha256
        assert values["systemd_units_payload"] == b"archive"
        assert values["observed_drop_in_paths"] == (vendor.target, overlay.target)
        assert values["approved_host_drop_ins"] == tuple(
            root._Pid1UnitFileSpec(pin.target, pin.mode, pin.sha256, "host") for pin in (vendor, overlay)
        )
        events.append("view")
        return view

    def publish_project(*args, require_owner):
        assert args == (9, registry, binding, lease, receipt, b"permission plan", 10)
        require_owner()
        events.append("project")
        return project

    monkeypatch.setattr(fleet_v1_boot_owner, "_publish_installed_worker_slot_overlay", publish_overlay)
    monkeypatch.setattr(root, "_read_privileged_pid1_unit_view", verify_view)
    monkeypatch.setattr(fleet_v1_boot_owner, "_publish_worker_project_views", publish_project)
    args = (7, 8, 9, registry, unit_state, binding, home, lease, receipt, b"permission plan", 10, b"archive")
    options = dict(require_owner=require_source_owner, deadline_ns=100)
    if drift is None:
        assert fleet_v1_boot_owner.prepare_installed_worker_start(*args, **options) == (view, project)
        assert events == ["owner", "drop-in", "manager", "view", "owner", "project"]
    elif drift == "owner_pidfd":
        with pytest.raises(WorktreeLifecycleError, match="worker_project_owner_unverified"):
            fleet_v1_boot_owner.prepare_installed_worker_start(*args, **options)
        assert events == ["owner"]
    else:
        with pytest.raises(root.RootSystemBusError, match="root_worker_unit_scope_unverified"):
            fleet_v1_boot_owner.prepare_installed_worker_start(*args, **options)
        expected_events = ["owner", "drop-in"]
        if drift in {"active_unit", "drop_in_inode"}:
            expected_events.append("manager")
        if drift == "drop_in_inode":
            expected_events.append("view")
        assert events == expected_events


def test_durable_store_runs_b5_and_confirmed_quarantine_with_exact_tickets(state_root):
    harness = _build_harness()
    _write_private(state_root / _LEDGER, _encode_state(harness.backend.read()))
    store = _store(state_root)
    harness.backend = store
    harness.ledger = WorkerSpawnLedger(
        state_port=store,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )
    harness.port = harness.restart_port()
    ticket = harness.ledger.read(harness.ticket.request_id)
    assert ticket == harness.ticket and ticket is not harness.ticket
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        harness.port.coordinate(replace(ticket), harness.carrier)
    assert harness.registry.cas_calls == 0

    # A different instance adds another request while the first ticket is current.
    other = _store(state_root)
    current = other.read()
    unrelated = _requested(ticket, "unrelated-request")
    assert other.compare_and_swap(
        current.state_revision, _next(current, tickets=current.tickets + (unrelated,))
    )
    assert harness.ledger.read(ticket.request_id) is ticket

    receipt = harness.port.coordinate(ticket, harness.carrier)
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        harness.port.quarantine_unknown_or_started(ticket)
    assert (
        harness.port.quarantine_unknown_or_started(receipt)["status"] == "QUARANTINED"
    )
    state = _store(state_root).read()
    assert state.tickets[0].phase is SpawnPhase.QUARANTINED
    assert (
        state.tickets[0].lease_binding_reference
        == state.used_lease_binding_references[0]
    )
    assert state.registry_intents[0].ticket_id == state.failure_journals[0].ticket_id
    assert harness.registry.cas_calls == 1
    assert harness.home_cleanup_calls == harness.adapter.releases == 0
    data = (state_root / _LEDGER).read_bytes()
    assert all(
        word not in data
        for word in (b"secret", b"profile", b"prompt", b"credential", b"capacity")
    )


def test_canonical_identity_survives_copy_on_unrelated_cas_but_cannot_be_replayed(
    state_root,
):
    store = _store(state_root)
    ticket = _requested(_build_harness().ticket, "initial-request")
    initial = store.read()
    assert store.compare_and_swap(
        initial.state_revision, _next(initial, tickets=(ticket,))
    )
    assert store.read().tickets[0] is ticket

    current = store.read()
    copied = replace(ticket)
    other = _requested(ticket, "second-request")
    assert store.compare_and_swap(
        current.state_revision, _next(current, tickets=(copied, other))
    )
    assert store.read().tickets[0] is ticket
    assert store.read().tickets[1] is other

    latest = store.read()
    advanced = replace(
        ticket,
        ledger_revision=LedgerRevision(2),
        phase=SpawnPhase.CLAIMED,
        claimed_by_principal_id=ticket.authorized_teamlead_id,
    )
    winner = _store(state_root)
    assert winner.compare_and_swap(
        latest.state_revision, _next(latest, tickets=(advanced, other))
    )
    assert not store.compare_and_swap(latest.state_revision, _next(latest))
    new = store.read()
    assert new.tickets[0] == advanced and new.tickets[0] is not advanced
    assert new.tickets[1] is other
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        store.compare_and_swap(new.state_revision, _next(new, tickets=(ticket, other)))

    # Replacing the named ledger with previously observed state cannot restore old identity.
    _write_private(state_root / _LEDGER, _encode_state(latest))
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()


def test_external_commit_after_lock_exit_cannot_make_old_identity_current(
    state_root, monkeypatch
):
    store = _store(state_root)
    other = _store(state_root)
    initial = store.read()
    ticket = _requested(_build_harness().ticket, "racing-request")
    acquire = HiveStateStore.existing_pinned_locked

    @contextmanager
    def interleave(self, identity, *, exclusive=False, **read_options):
        with acquire(self, identity, exclusive=exclusive, **read_options):
            yield
        if self is store._state and exclusive:
            durable = other.read()
            assert durable.tickets[0] == ticket and durable.tickets[0] is not ticket
            claimed = replace(
                durable.tickets[0],
                ledger_revision=LedgerRevision(2),
                phase=SpawnPhase.CLAIMED,
                claimed_by_principal_id=ticket.authorized_teamlead_id,
            )
            assert other.compare_and_swap(
                durable.state_revision, _next(durable, tickets=(claimed,))
            )

    monkeypatch.setattr(HiveStateStore, "existing_pinned_locked", interleave)
    assert store.compare_and_swap(
        initial.state_revision, _next(initial, tickets=(ticket,))
    )
    observed = store.read()
    assert observed.state_revision == LedgerRevision(2)
    assert observed.tickets[0].phase is SpawnPhase.CLAIMED
    assert observed.tickets[0] is not ticket
    assert store.read().tickets[0] is observed.tickets[0]


def _race_process(root, name, barrier, results):
    store = _store(root)
    state = store.read()
    ticket = _requested(_build_harness().ticket, name)
    barrier.wait(timeout=_SPAWN_READY_TIMEOUT_SECONDS)
    committed = store.compare_and_swap(
        state.state_revision, _next(state, tickets=(ticket,))
    )
    results.put((os.getpid(), name, committed))


def test_two_separate_processes_race_one_exact_cas(state_root):
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(3)
    results = context.Queue()
    children = [
        context.Process(target=_race_process, args=(state_root, name, barrier, results))
        for name in ("left", "right")
    ]
    try:
        for child in children:
            child.start()
        # Both interpreters must read the same revision before the CAS result timeout starts.
        barrier.wait(timeout=_SPAWN_READY_TIMEOUT_SECONDS)
        observed = [results.get(timeout=15), results.get(timeout=15)]
        for child in children:
            child.join(timeout=10)
            assert child.exitcode == 0
    finally:
        for child in children:
            if child.is_alive():
                child.kill()
                child.join(timeout=10)
        results.close()
        results.join_thread()

    assert len({pid for pid, _, _ in observed}) == 2
    [winner] = [name for _, name, committed in observed if committed]
    stored = _store(state_root).read()
    assert stored.state_revision == LedgerRevision(1)
    assert [ticket.request_id for ticket in stored.tickets] == [winner]


@pytest.mark.parametrize(
    "change",
    [
        lambda data: b'{"schema_version":2,' + data[1:],
        lambda data: data.replace(b'"schema_version":2', b'"schema_version":true'),
        lambda data: data.replace(
            b'"state_revision":0', b'"state_revision":9223372036854775808'
        ),
        lambda data: data.replace(b'"state_revision":0', b'"state_revision":1.0'),
        lambda data: data.replace(b'"state_revision":0', b'"state_revision":NaN'),
        lambda data: b'{"prompt":"unscoped",' + data[1:],
        lambda data: b" " * (4 * 1024 * 1024 + 1),
    ],
)
def test_corrupt_state_is_never_reset(state_root, change):
    file = state_root / _LEDGER
    bad = change(file.read_bytes())
    _write_private(file, bad)
    store = _store(state_root)
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))
    assert file.read_bytes() == bad


def test_missing_symlink_and_replaced_lock_fail_closed(state_root):
    lock = state_root / _LOCK
    file = state_root / _LEDGER
    store = _store(state_root)
    file.unlink()
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))
    assert not file.exists()

    target = state_root / "independent-state.json"
    initial = _encode_state(SpawnLedgerStateV2.empty())
    _write_private(target, initial)
    file.symlink_to(target)
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.compare_and_swap(LedgerRevision(0), _next(SpawnLedgerStateV2.empty()))
    assert target.read_bytes() == initial

    file.unlink()
    _write_private(file, initial)
    lock.rename(state_root / "original.lock")
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    assert not lock.exists()
    _write_private(lock, b"")
    with pytest.raises(WorkerSpawnLedgerStoreError, match="unavailable"):
        store.read()
    assert file.read_bytes() == initial


@pytest.mark.parametrize("fail_at", ["parent_fsync", "lock_exit"])
def test_failed_confirmation_does_not_adopt_replacement_or_retry(
    state_root, monkeypatch, fail_at
):
    store = _store(state_root)
    initial = store.read()
    ticket = _requested(_build_harness().ticket, "possibly-published")
    replaces = []
    real_replace = os.replace

    def track_replace(source, target, **kwargs):
        replaces.append(target)
        return real_replace(source, target, **kwargs)

    monkeypatch.setattr(os, "replace", track_replace)
    with monkeypatch.context() as during_write:
        if fail_at == "parent_fsync":
            real_fsync = os.fsync

            def fail_directory(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("fsync uncertain")
                return real_fsync(fd)

            during_write.setattr(os, "fsync", fail_directory)
        else:
            acquire = HiveStateStore.existing_pinned_locked

            @contextmanager
            def reject_exit(self, identity, *, exclusive=False):
                with acquire(self, identity, exclusive=exclusive):
                    yield
                raise OSError("lock exit uncertain")

            during_write.setattr(HiveStateStore, "existing_pinned_locked", reject_exit)

        with pytest.raises(WorkerSpawnLedgerStoreError, match="write_unconfirmed"):
            store.compare_and_swap(
                initial.state_revision, _next(initial, tickets=(ticket,))
            )

    assert replaces == [_LEDGER]
    observed = store.read()
    assert observed.tickets[0] == ticket and observed.tickets[0] is not ticket
    assert store.read().tickets[0] is observed.tickets[0]
    assert not store.compare_and_swap(
        initial.state_revision, _next(initial, tickets=(ticket,))
    )
    assert replaces == [_LEDGER]


def test_resume_and_lease_tombstones_survive_fresh_process_scope_and_cannot_be_removed(
    state_root,
):
    one = "sha256:" + "1" * 64
    two = "sha256:" + "2" * 64
    ref = _lease_binding_reference_from_document(two)
    source = replace(
        _build_harness().ticket,
        phase=SpawnPhase.CHECKPOINTED,
        ledger_revision=LedgerRevision(7),
        lease_binding_reference=ref,
        account_binding_digest=two,
        resume_capsule_digest=one,
        resume_capsule_generation=CapsuleGeneration(3),
    )
    harness = _build_harness()
    _write_private(
        state_root / _LEDGER,
        _encode_state(SpawnLedgerStateV2(LedgerRevision(7), (source,), (), (ref,))),
    )
    store = _store(state_root)
    ledger = WorkerSpawnLedger(
        state_port=store,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )
    capsule = WorkerResumeCapsuleV2(
        schema_version=2,
        capsule_digest=one,
        capsule_generation=CapsuleGeneration(3),
        bee_digest="sha256:" + "3" * 64,
        session_digest="sha256:" + "4" * 64,
        topic_digest=source.topic_digest,
        policy_digest=source.policy_digest,
        account_binding_digest=two,
    )
    binding = {
        "new_fence_epoch": FenceEpoch(7),
        "expected_revision": source.ledger_revision,
        "expected_capsule_generation": capsule.capsule_generation,
        "teamlead": harness.teamlead,
    }
    ledger.claim_resume_capsule(
        source, capsule, new_request_id="resumed-request", **binding
    )

    reopened = _store(state_root)
    observed = reopened.read()
    assert observed == store.read()
    assert observed.tickets[1].source_resume_capsule_generation == CapsuleGeneration(3)
    resumed_ledger = WorkerSpawnLedger(
        state_port=reopened,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )
    with pytest.raises(SpawnDenied, match="resume capsule already consumed"):
        resumed_ledger.claim_resume_capsule(
            observed.tickets[0], capsule, new_request_id="replayed-request", **binding
        )
    for changes in (
        {"consumed_capsule_digests": ()},
        {"used_lease_binding_references": ()},
    ):
        with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
            store.compare_and_swap(observed.state_revision, _next(observed, **changes))
    assert json.loads((state_root / _LEDGER).read_bytes())[
        "consumed_capsule_digests"
    ] == [one]


def _ledger_on(store, harness):
    return WorkerSpawnLedger(
        state_port=store,
        delegable_nonleadership_class_ids=frozenset({"worker.research"}),
        allocator=harness.allocator,
    )


def _durable_harness(state_root):
    harness = _build_harness()
    _write_private(state_root / _LEDGER, _encode_state(harness.backend.read()))
    harness.backend = _store(state_root)
    harness.ledger = _ledger_on(harness.backend, harness)
    harness.port = harness.restart_port()
    return harness


def _ticket_authority(harness, ticket):
    return {
        "expected_revision": ticket.ledger_revision,
        "expected_fence_epoch": ticket.fence_epoch,
        "teamlead": harness.teamlead,
    }


def test_durable_worker_registry_recovers_lost_acks_across_pool_updates(state_root):
    first = _build_harness()
    second = _build_harness(request_id="second-request", principal_id="dw-" + "8" * 32)
    third = _build_harness(request_id="third-request", principal_id="dw-" + "9" * 32)
    workers = (first, second, third)
    tickets = tuple(worker.ticket for worker in workers)
    initial = replace(
        first.backend.read(),
        state_revision=LedgerRevision(
            sum(ticket.ledger_revision.value for ticket in tickets)
        ),
        tickets=tickets,
    )
    _write_private(state_root / _LEDGER, _encode_state(initial))
    _write_private(
        state_root / "registry.json", _canonical_bytes(first.registry.snapshot)
    )
    state = _store(state_root)
    registry = RootFleetV2RegistryStore(
        state_root, expected_lock_identity=_identity(state_root / _LOCK)
    )

    def coordinate(worker):
        ticket = worker.ledger.read(worker.ticket.request_id)
        return worker.port.coordinate(ticket, worker.carrier)

    interleaving = iter((second, third))

    def commit_then_lose_ack(snapshot, *, expected_generation):
        registry.commit_snapshot(snapshot, expected_generation=expected_generation)
        coordinate(next(interleaving))
        raise TimeoutError("lost registry acknowledgement after durable update")

    for worker in workers:
        worker.backend = state
        worker.ledger = _ledger_on(state, worker)
        worker.registry_port = worker.module._DynamicWorkerRegistryPortV1(
            read_snapshot=registry.load,
            compare_and_swap=commit_then_lose_ack
            if worker is first
            else registry.commit_snapshot,
        )
        worker.port = worker.restart_port()

    receipt = coordinate(first)
    assert tuple(row.principal_id for row in registry.load().runtime_principals) == (
        first.port.principal_id,
        second.port.principal_id,
    )
    assert first.port.compensate_not_started(receipt)["status"] == "ROLLED_BACK"
    assert tuple(row.principal_id for row in registry.load().runtime_principals) == (
        second.port.principal_id,
        third.port.principal_id,
    )
    assert {
        ticket.request_id: ticket.phase for ticket in _store(state_root).read().tickets
    } == {
        first.ticket.request_id: SpawnPhase.ROLLED_BACK,
        second.ticket.request_id: SpawnPhase.REGISTRY_RESERVED,
        third.ticket.request_id: SpawnPhase.REGISTRY_RESERVED,
    }


@pytest.mark.parametrize(
    "grant_outcome",
    [
        "confirmed",
        "lost_acknowledgement",
        "store_error_before_write",
        "registry_drift",
        "revoked_lease",
        "expired_lease",
        "revoked_during_grant",
        "prepare_denied",
        "launch_unconfirmed",
    ],
)
def test_durable_worker_start_binds_the_grant_and_running_to_the_receipt(
    state_root,
    monkeypatch,
    grant_outcome,
):
    harness = _durable_harness(state_root)
    original = harness.registry.snapshot
    _write_private(
        state_root / "registry.json",
        json.dumps(fleet_document(harness.registry.snapshot)).encode(),
    )
    registry = RootFleetV2RegistryStore(
        state_root, expected_lock_identity=_identity(state_root / _LOCK)
    )
    harness.registry_port = harness.module._DynamicWorkerRegistryPortV1(
        read_snapshot=registry.load,
        compare_and_swap=registry.commit_snapshot,
    )
    port = harness.restart_port()
    ticket = harness.ledger.read(harness.ticket.request_id)
    receipt = port.coordinate(ticket, harness.carrier)
    observer = _ledger_on(_store(state_root), harness)
    reserved = registry.load()
    assert observer.read(ticket.request_id).phase is SpawnPhase.REGISTRY_RESERVED
    assert len(reserved.runtime_principals) == 1
    (intent,) = _store(state_root).read().registry_intents
    (worker,) = reserved.runtime_principals
    assert intent.principal_digest == worker_registry_row_digest(worker)
    if grant_outcome == "confirmed":
        selected_sha256 = sha256(_canonical_bytes(original)).hexdigest()

        def verify_regular_pool(snapshot):
            with registry._state.existing_pinned_locked(
                registry._lock_identity, nonblocking=True
            ):
                return fleet_v1_boot_owner._regular_pool_snapshot(
                    registry,
                    _canonical_bytes(snapshot),
                    selected_sha256,
                    lambda: FleetSnapshot(1, original.generation - 1, (), ()),
                    error_code="root_review_assignment_unavailable",
                )

        assert verify_regular_pool(reserved) == reserved
        ledger = _store(state_root).read()
        enrolled_base = _canonical_bytes(replace(original, generation=reserved.generation))
        enrolled_digest = sha256(enrolled_base).hexdigest()
        assert fleet_v1_boot_owner._regular_pool_base_bytes(
            _canonical_bytes(reserved), enrolled_digest,
            lambda: FleetSnapshot(1, original.generation - 1, (), ()),
            lambda: _encode_state(ledger), selected_registry_generation=reserved.generation,
        ) == enrolled_base
        assert fleet_v1_boot_owner._regular_pool_base_bytes(
            enrolled_base, enrolled_digest, lambda: pytest.fail("no Legacy rebind needed for exact bytes"),
            lambda: pytest.fail("empty Registry has no live Worker intents"),
            selected_registry_generation=reserved.generation,
        ) == enrolled_base
        (reserved_ticket,) = ledger.tickets
        stale_lease = _lease_binding_reference_from_document("sha256:" + "b" * 64)
        assert stale_lease != worker.lease_binding_reference
        mismatched_ledger = replace(
            ledger, tickets=(replace(reserved_ticket, lease_binding_reference=stale_lease),),
            used_lease_binding_references=(stale_lease,),
        )
        with pytest.raises(ValueError):
            fleet_v1_boot_owner._regular_pool_base_bytes(
                _canonical_bytes(reserved), selected_sha256,
                lambda: FleetSnapshot(1, original.generation - 1, (), ()),
                lambda: _encode_state(mismatched_ledger),
            )
        unselected_account = FleetAccountV2(
            "new-account",
            "New account",
            Provider.OPENAI_CHATGPT,
            AuthKind.CHATGPT_SESSION,
            SecretState.CONFIGURED,
            LimitState.READY,
            True,
            None,
            None,
            None,
            credential_binding_id="hmac-sha256:" + "f" * 64,
        )
        for unauthorized in (
            replace(reserved, runtime_principals=(replace(worker, enabled=False),)),
            replace(reserved, accounts=(unselected_account,)),
        ):
            with pytest.raises(
                fleet_v1_boot_owner.root.RootSystemBusError,
                match="root_review_assignment_unavailable",
            ):
                verify_regular_pool(unauthorized)

    calls = []

    def execute(bound, granted_worker):
        assert bound is receipt
        granted_ticket = observer.read(ticket.request_id)
        assert granted_ticket.phase is SpawnPhase.START_GRANTED
        assert granted_worker == worker
        assert granted_worker.lease_binding_reference == granted_ticket.lease_binding_reference
        calls.append("start")
        return grant_outcome != "launch_unconfirmed"

    if grant_outcome == "store_error_before_write":
        replace_private_bytes = harness.backend._state.replace_private_bytes

        def fail_before_grant_write(relative_path, raw):
            candidate = json.loads(raw)
            if (
                candidate["tickets"][0]["phase"] == "START_GRANTED"
                and not candidate["failure_journals"]
            ):
                raise OSError("the store failed before publishing the durable grant")
            return replace_private_bytes(relative_path, raw)

        monkeypatch.setattr(
            harness.backend._state, "replace_private_bytes", fail_before_grant_write
        )
    elif grant_outcome in {
        "lost_acknowledgement",
        "registry_drift",
        "revoked_during_grant",
    }:
        compare_and_swap = harness.backend.compare_and_swap

        def intervene_at_grant(revision, replacement):
            committed = compare_and_swap(revision, replacement)
            if (
                committed
                and replacement.tickets[0].phase is SpawnPhase.START_GRANTED
                and not replacement.failure_journals
            ):
                if grant_outcome == "lost_acknowledgement":
                    raise OSError(
                        "the acknowledgement was lost after the durable write"
                    )
                if grant_outcome == "revoked_during_grant":
                    harness.allocator.revoke(
                        receipt._attempt.lease_binding.lease, "revoked during grant"
                    )
                else:
                    registry.commit_snapshot(
                        replace(
                            reserved,
                            generation=reserved.generation + 1,
                            runtime_principals=(),
                        ),
                        expected_generation=reserved.generation,
                    )
            return committed

        monkeypatch.setattr(harness.backend, "compare_and_swap", intervene_at_grant)

    def unexpected_prepare(_bound):
        pytest.fail("the same receipt entered preparation twice")

    def unexpected_start(_bound, _worker):
        pytest.fail("the same receipt entered native execution twice")

    def replay():
        return start_reserved_worker(
            port,
            receipt,
            prepare=unexpected_prepare,
            execute=unexpected_start,
        )

    def prepare(bound):
        assert bound is receipt
        assert replay()["reason"] == "dynamic_worker_start_replay_denied"
        with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
            port.compensate_not_started(receipt)
        lease = bound._attempt.lease_binding.lease
        if grant_outcome == "revoked_lease":
            harness.allocator.revoke(lease, "test revocation during preparation")
        if grant_outcome == "expired_lease":

            class ExpiredClock(datetime):
                @classmethod
                def now(cls, tz=None):
                    return lease.expires_at_utc

            monkeypatch.setattr(worker_spawn_ledger, "datetime", ExpiredClock)
        return grant_outcome != "prepare_denied"

    outcome = start_reserved_worker(port, receipt, prepare=prepare, execute=execute)
    if grant_outcome == "prepare_denied":
        assert outcome["status"] == "not_started"
        assert observer.read(ticket.request_id).phase is SpawnPhase.ROLLED_BACK
        assert calls == []
    elif grant_outcome != "confirmed":
        assert outcome["status"] == "quarantined"
        assert observer.read(ticket.request_id).phase is SpawnPhase.QUARANTINED
        assert calls == (["start"] if grant_outcome == "launch_unconfirmed" else [])
        if grant_outcome == "launch_unconfirmed":
            assert outcome["reason"] == "dynamic_worker_a3_outcome_unknown"
    else:
        assert outcome["status"] == "started"
        assert observer.read(ticket.request_id).phase is SpawnPhase.RUNNING
        assert calls == ["start"]

    assert replay()["reason"] == "dynamic_worker_start_replay_denied"
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        port.compensate_not_started(receipt)
    expected_registry = (
        replace(reserved, generation=reserved.generation + 1, runtime_principals=())
        if grant_outcome in {"registry_drift", "prepare_denied"}
        else reserved
    )
    assert registry.load() == expected_registry
    released = grant_outcome in {
        "revoked_lease",
        "revoked_during_grant",
        "prepare_denied",
    }
    assert harness.adapter.releases == int(released)


def test_worker_quarantine_survives_a_failed_primary_diagnostic(state_root, monkeypatch):
    harness = _durable_harness(state_root)
    ticket = harness.ledger.read(harness.ticket.request_id)
    receipt = harness.port.coordinate(ticket, harness.carrier)
    primary = OSError("grant acknowledgement lost")
    reported = []

    def fail_grant(_port, _receipt, phase):
        assert phase is SpawnPhase.START_GRANTED
        raise primary

    def report(error):
        reported.append(error)
        raise OSError("diagnostic transport unavailable")

    monkeypatch.setattr(type(harness.port), "advance_start", fail_grant)
    outcome = start_reserved_worker(
        harness.port,
        receipt,
        prepare=lambda _receipt: True,
        execute=lambda *_: pytest.fail("uncertain grant reached native execution"),
        report_quarantine_failure=report,
    )
    assert reported == [primary]
    assert outcome == {
        "status": "quarantined",
        "reason": "dynamic_worker_start_grant_outcome_unknown",
    }
    assert _store(state_root).read().tickets[0].phase is SpawnPhase.QUARANTINED


def test_cas_cannot_reopen_a_legally_denied_ticket_or_restart_b5(state_root):
    harness = _durable_harness(state_root)
    store = harness.backend
    ticket = harness.ledger.read(harness.ticket.request_id)
    denied = harness.ledger.append_phase(
        ticket, SpawnPhase.DENIED, **_ticket_authority(harness, ticket)
    )
    state = store.read()
    substitute = replace(
        denied,
        phase=SpawnPhase.CLAIMED,
        ledger_revision=LedgerRevision(denied.ledger_revision.value + 1),
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        store.compare_and_swap(
            state.state_revision, _next(state, tickets=(substitute,))
        )
    reopened = _store(state_root)
    harness.backend = reopened
    harness.ledger = _ledger_on(reopened, harness)
    harness.port = harness.restart_port()
    persisted = harness.ledger.read(denied.request_id)
    assert persisted.phase is SpawnPhase.DENIED
    with pytest.raises(harness.module.DynamicWorkerCoordinatorDenied):
        harness.port.coordinate(persisted, harness.carrier)
    assert harness.registry.cas_calls == 0
    assert "home.commit" not in harness.events


@pytest.mark.parametrize("defect", ["reverse", "failure_code", "journal_revision"])
def test_cas_rejects_rewritten_compensation_history(state_root, defect):
    from the_hive.worker_spawn_ledger import (
        CompensationStatusV1,
        WorkerFailureCodeV1,
        WorkerFailureOriginV1,
    )

    harness = _durable_harness(state_root)
    ticket = harness.ledger.read(harness.ticket.request_id)
    ticket = harness.ledger.record_failure(
        ticket,
        primary_failure_code=WorkerFailureCodeV1.PRE_A3_FAILURE,
        primary_failure_origin=WorkerFailureOriginV1.PRE_A3,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASE_PENDING,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.advance_compensation_status(
        ticket,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASED,
        **_ticket_authority(harness, ticket),
    )
    state = harness.backend.read()
    journal = state.failure_journals[0]
    next_revision = LedgerRevision(ticket.ledger_revision.value + 1)
    changes = {
        "reverse": {
            "compensation_status": CompensationStatusV1.REGISTRY_RELEASE_PENDING,
            "ledger_revision": next_revision,
        },
        "failure_code": {
            "primary_failure_code": WorkerFailureCodeV1.START_STATE_UNKNOWN,
            "primary_failure_origin": WorkerFailureOriginV1.RECOVERY_UNKNOWN,
            "compensation_status": CompensationStatusV1.QUARANTINED,
            "ledger_revision": next_revision,
        },
        "journal_revision": {"ledger_revision": next_revision},
    }
    candidate = _next(
        state,
        tickets=(replace(ticket, ledger_revision=next_revision),),
        failure_journals=(replace(journal, **changes[defect]),),
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(state.state_revision, candidate)
    assert harness.backend.read() == state


@pytest.mark.parametrize(
    "change",
    [
        {"authorized_teamlead_authority_digest": "sha256:" + "f" * 64},
        {"topic_digest": "sha256:" + "f" * 64},
        {"resolution_decision_digest": "sha256:" + "f" * 64},
        {"claimed_by_principal_id": None},
    ],
)
def test_cas_rejects_changed_authority_or_binding_on_legal_phase_edge(
    state_root, change
):
    harness = _durable_harness(state_root)
    state = harness.backend.read()
    ticket = state.tickets[0]
    substitute = replace(
        ticket,
        phase=SpawnPhase.OFFER_VALIDATED,
        ledger_revision=LedgerRevision(ticket.ledger_revision.value + 1),
        **change,
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(
            state.state_revision, _next(state, tickets=(substitute,))
        )
    assert harness.backend.read() == state


def test_observer_accepts_multiple_external_legal_writes_with_metadata(state_root):
    from the_hive.worker_spawn_ledger import (
        CompensationStatusV1,
        WorkerFailureCodeV1,
        WorkerFailureOriginV1,
    )

    harness = _durable_harness(state_root)
    observer = _store(state_root)
    before = observer.read()
    ticket = harness.ledger.read(harness.ticket.request_id)
    ticket = harness.ledger.record_registry_intent(
        ticket, **_ticket_authority(harness, ticket)
    )
    ticket = harness.ledger.append_phase(
        ticket, SpawnPhase.OFFER_VALIDATED, **_ticket_authority(harness, ticket)
    )
    ticket = harness.ledger.record_failure(
        ticket,
        primary_failure_code=WorkerFailureCodeV1.PRE_A3_FAILURE,
        primary_failure_origin=WorkerFailureOriginV1.PRE_A3,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASE_PENDING,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.advance_compensation_status(
        ticket,
        compensation_status=CompensationStatusV1.REGISTRY_RELEASED,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.advance_compensation_status(
        ticket,
        compensation_status=CompensationStatusV1.COMPENSATED,
        **_ticket_authority(harness, ticket),
    )
    ticket = harness.ledger.append_phase(
        ticket, SpawnPhase.DENIED, **_ticket_authority(harness, ticket)
    )
    after = observer.read()
    assert after == harness.backend.read()
    assert after.state_revision.value - before.state_revision.value == 6
    assert after.tickets[0] == ticket


def test_cas_rejects_rebinding_an_already_issued_resume_capsule(state_root):
    digest = "sha256:" + "1" * 64
    account = "sha256:" + "2" * 64
    first_reference = _lease_binding_reference_from_document("sha256:" + "3" * 64)
    second_reference = _lease_binding_reference_from_document("sha256:" + "4" * 64)
    ticket = replace(
        _build_harness().ticket,
        phase=SpawnPhase.LEASE_RESERVED,
        ledger_revision=LedgerRevision(4),
        lease_binding_reference=first_reference,
        account_binding_digest=account,
    )
    prior = replace(
        ticket,
        ticket_id="ticket:prior-request",
        request_id="prior-request",
        ledger_revision=LedgerRevision(5),
        lease_binding_reference=second_reference,
        resume_capsule_digest=digest,
        resume_capsule_generation=CapsuleGeneration(3),
    )
    initial = SpawnLedgerStateV2(
        LedgerRevision(9), (ticket, prior), (), (first_reference, second_reference)
    )
    _write_private(state_root / _LEDGER, _encode_state(initial))
    store = _store(state_root)
    state = store.read()
    substitute = replace(
        state.tickets[0],
        ledger_revision=LedgerRevision(5),
        resume_capsule_digest=digest,
        resume_capsule_generation=CapsuleGeneration(3),
    )
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        store.compare_and_swap(
            state.state_revision, _next(state, tickets=(substitute, state.tickets[1]))
        )
    assert store.read() == state


def test_cas_cannot_advance_without_a_ticket_operation(state_root):
    harness = _durable_harness(state_root)
    state = harness.backend.read()
    ticket = state.tickets[0]
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(state.state_revision, _next(state))
    with pytest.raises(WorkerSpawnLedgerStoreError, match="candidate_invalid"):
        harness.backend.compare_and_swap(
            state.state_revision,
            _next(
                state,
                tickets=(
                    replace(
                        ticket,
                        ledger_revision=LedgerRevision(
                            ticket.ledger_revision.value + 1
                        ),
                    ),
                ),
            ),
        )
