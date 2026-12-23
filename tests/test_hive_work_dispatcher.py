"""Direct source-only coverage for the one dynamic-pool product dispatcher."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections.abc import Callable, Mapping
import copy
import hashlib
import json

import pytest

from the_hive.admission import (
    AdmissionState,
    AdmissionStore,
    AdmissionPriority,
    AdmissionRecord,
    LeaseBinding,
    ResourceBinding,
    ScopeBinding,
    create_admission,
)
from the_hive.dynamic_pool import (
    AccountPoolBindingV1,
    DynamicPoolInventoryEntryV1,
    DynamicPoolInventoryV1,
)
from the_hive.hive.authority import DelegationGrant
from the_hive.hive.admission import create_assignment_admission
from the_hive.hive.control_plane_store import HiveControlPlaneStore
from the_hive.hive.dispatch import (
    AssignmentIntent,
    WorkPackage,
    plan_queen_assignment_from_selection,
)
from the_hive.hive.authority import AuthorityContext, AuthorityEngine
from the_hive.hive.principals import Principal, PrincipalRegistry
from the_hive.hive.repositories import RepositoryBinding, RepositoryRegistry
from the_hive.hive.state import HiveStateStore
from the_hive.hive.state import HiveStateError
from the_hive.hive.types import DispatchPriority, TaskComplexity
from the_hive.hive import work_dispatcher as dispatcher_module
from the_hive.hive.work_dispatcher import HiveWorkDispatcher
from the_hive.selection import SelectionBand, SelectionResult


NOW = datetime(2026, 9, 15, 12, tzinfo=timezone.utc)
DIGEST = "sha256:" + "a" * 64
REQUEST_DIGEST = "sha256:" + "b" * 64


def _leadership_prepare(*, dispatch_id="leadership-one", request_id="leadership-request", prepared_ref="prepare-one"):
    seed = {
        "schema_version": 1, "dispatch_id": dispatch_id, "request_id": request_id,
        "workpackage_id": "workpackage-one", "workpackage_version": 7, "intent_id": "intent-one",
        "operation": "agent_start", "execution_kind": "leadership_session",
        "actor_principal_id": "specialist-one", "actor_version": 1,
        "actor_config_digest": DIGEST, "actor_execution_binding_id": None,
        "execution_subject_id": "specialist-one", "execution_subject_version": 1,
        "repo_id": "codex-master", "scope_mode": "write", "scope": ["src"],
        "write_paths": ["src/task.py"], "task_digest": REQUEST_DIGEST, "target_ref": "agent-one",
        "resource_binding": {"agent_id": "agent-one", "account_key": "account-key",
            "budget_key": "standard", "model_id": "gpt-primary", "expected_usage_micro": 1,
            "account_pool_binding": None},
        "actor_lease_id": None, "actor_lease_fence": None,
        "target_lease_expected": {"expected_state": "available", "lease_id": None, "fence": 0},
        "actor_capacity_capability": "hive.specialist.assign", "execution_capability": "hive.specialist.assign",
        "ingress_generation": 1, "created_at_utc": NOW.isoformat(),
        "expires_at_utc": (NOW + timedelta(seconds=60)).isoformat(),
    }
    canonical = json.dumps(seed, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    request_digest = "sha256:" + hashlib.sha256(canonical).hexdigest()
    transition_digest = "sha256:" + hashlib.sha256(f"1\0prepared\0{request_digest}".encode()).hexdigest()
    record = {
        "kind": "leadership_dispatch_v1", "schema_version": 1, "dispatch_id": dispatch_id,
        "request_id": request_id, "prepared_request_ref": prepared_ref, "operation": "agent_start",
        "execution_kind": "leadership_session", "state": "prepared", "generation": 1,
        "request_digest": request_digest, "admin_request_digest": DIGEST, "seed": seed,
        "actor_grant_id": None, "actor_grant_digest": None, "execution_grant_id": None,
        "execution_grant_digest": None, "admission_id": None, "admission_revision": None,
        "completion_state": "not_started",
        "transitions": [{"generation": 1, "state": "prepared", "digest": transition_digest}],
    }
    record["digest"] = "sha256:" + hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    ).hexdigest()
    return record


def _task9_dispatcher(tmp_path):
    state = HiveStateStore(tmp_path / "state")
    control = HiveControlPlaneStore(state)
    control.initialize_task9(now=NOW)
    return control, HiveWorkDispatcher(control)


def test_leadership_append_reads_real_pool_aggregate_and_planned_workpackage(tmp_path):
    control, dispatcher = _task9_dispatcher(tmp_path)
    pool = dispatcher.persist(workpackage=_workpackage(), intent=_intent(), grant=_grant(),
        selection=_selection(), dynamic_inventory=_inventory(), scope_digest=DIGEST,
        base_admission_id="admission-one", now=NOW)
    planned = replace(_workpackage(), state="planned", version=1)
    document = control.load_task9()
    document["workpackages"] = [dispatcher_module._workpackage_payload(planned)]
    control.replace_task9(document, expected_revision=document["revision"], now=NOW)
    revision = control.load_task9()["revision"]
    assert dispatcher.leadership_workpackage(workpackage_id=planned.workpackage_id, expected_version=1) == planned
    assert control.load_task9()["revision"] == revision
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="stale_leadership_workpackage"):
        dispatcher.leadership_workpackage(workpackage_id=planned.workpackage_id, expected_version=2)
    record = _leadership_prepare()
    assert dispatcher.append_leadership_prepare(record, now=NOW) == record
    assert HiveWorkDispatcher(control).rehydrate_leadership("prepare-one") == record
    assert dispatcher.rehydrate("dispatch-one") == pool
    before = control.load_task9()
    assert [row["kind"] for row in before["pool_dispatches"]] == ["hive_work_dispatcher", "leadership_dispatch_v1"]
    duplicate_ref = _leadership_prepare(dispatch_id="other-dispatch", request_id="other-request")
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="^duplicate_leadership_prepared_ref$"):
        dispatcher.append_leadership_prepare(duplicate_ref, now=NOW)
    assert control.load_task9() == before
    duplicate = _leadership_prepare(dispatch_id="other-dispatch", request_id="request-one", prepared_ref="prepare-two")
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="duplicate_hive_work_request"):
        dispatcher.append_leadership_prepare(duplicate, now=NOW)
    assert control.load_task9() == before


@pytest.mark.parametrize("phase", ("append", "replace"))
def test_leadership_cas_rejects_real_competing_task9_revision_without_overwrite(
    tmp_path, monkeypatch, phase
):
    control, dispatcher = _task9_dispatcher(tmp_path)
    record = _leadership_prepare()
    if phase == "replace":
        dispatcher.append_leadership_prepare(record, now=NOW)
    peer = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    original = control.replace_task9
    snapshot = peer.load_task9()

    def competing(document, *, expected_revision, now):
        assert expected_revision == snapshot["revision"]
        peer.replace_task9(snapshot, expected_revision=snapshot["revision"], now=now)
        return original(document, expected_revision=expected_revision, now=now)

    monkeypatch.setattr(control, "replace_task9", competing)
    with pytest.raises(HiveStateError, match="stale_control_plane_revision"):
        if phase == "append":
            dispatcher.append_leadership_prepare(record, now=NOW)
        else:
            cancelled = dispatcher_module._next_record(record, {"state": "cancelled"})
            dispatcher.replace_leadership_record(record, cancelled, now=NOW)
    current = peer.load_task9()
    assert current["revision"] == snapshot["revision"] + 1
    assert current["pool_dispatches"] == snapshot["pool_dispatches"]


@pytest.mark.parametrize("changes,reason", (
    ({"workpackage_version": True}, "invalid_leadership_seed"),
    ({"scope": ["../escape"]}, "invalid_leadership_scope_paths"),
    ({"write_paths": ["src/task.py", "src/task.py"]}, "duplicate_leadership_scope_path"),
    ({"resource_binding": {}}, "invalid_leadership_resource_binding"),
    ({"target_lease_expected": {"expected_state": "claimed", "lease_id": None, "fence": 0}}, "invalid_leadership_target_lease"),
    ({"actor_lease_id": "lease-one", "actor_lease_fence": None}, "invalid_leadership_actor_lease"),
    ({"operation": "unbound_start"}, "invalid_leadership_operation"),
    ({"expires_at_utc": (NOW + timedelta(seconds=121)).isoformat()}, "invalid_leadership_seed_time"),
))
def test_leadership_seed_validation_is_strict_before_task9_cas(tmp_path, changes, reason):
    control, dispatcher = _task9_dispatcher(tmp_path)
    record = copy.deepcopy(_leadership_prepare())
    record["seed"].update(changes)
    before = control.load_task9()
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match=f"^{reason}$"):
        dispatcher.append_leadership_prepare(record, now=NOW)
    assert control.load_task9() == before


@pytest.mark.parametrize("changes", (
    {"digest": "sha256:" + "0" * 64}, {"transitions": []},
    {"actor_grant_id": "unbound-grant"}, {"admission_id": "unbound-admission"},
))
def test_leadership_record_tampering_is_typed_and_read_only(tmp_path, changes):
    control, dispatcher = _task9_dispatcher(tmp_path)
    record = {**_leadership_prepare(), **changes}
    before = control.load_task9()
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError):
        dispatcher.append_leadership_prepare(record, now=NOW)
    assert control.load_task9() == before


def test_leadership_forward_rebinds_real_grant_principals_scope_and_admission(tmp_path):
    control, dispatcher = _task9_dispatcher(tmp_path)
    record = _leadership_prepare(dispatch_id="dispatch-one", request_id="request-one")
    dispatcher.append_leadership_prepare(record, now=NOW)
    authority, repositories = _real_assignment_authority(tmp_path)
    principals = authority.context.principals
    admissions = AdmissionStore()
    arguments = dict(authority=authority, admission_store=admissions,
        principal_registry=principals, repository_registry=repositories, now=NOW)
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="leadership_forward_state_denied"):
        dispatcher.revalidate_leadership_forward("prepare-one", **arguments)
    grant = authority.issue_grant(grant_id="lead-grant", issuer_principal_id="teamlead-one",
        subject_principal_id="specialist-one", repo_id="codex-master", dispatch_id="dispatch-one",
        capabilities=("hive.specialist.assign",), scope=("src",), write_paths=("src/task.py",),
        max_delegation_depth=1, issued_at_utc=NOW, expires_at_utc=NOW + timedelta(hours=1),
        nonce="lead-nonce", request_digest=record["request_digest"])
    granted = dispatcher_module._next_record(record, {
        "state": "granted", "actor_grant_id": grant.grant_id, "actor_grant_digest": grant.binding_digest(),
        "execution_grant_id": grant.grant_id, "execution_grant_digest": grant.binding_digest(),
    })
    dispatcher.replace_leadership_record(record, granted, now=NOW)
    assert dispatcher.revalidate_leadership_forward("prepare-one", **arguments) == granted
    planned = create_admission(admission_id="lead-admission", request_id="request-one", dispatch_id="dispatch-one",
        workpackage_id="workpackage-one", assignment_intent_id="intent-one", repo_id="codex-master",
        principal_id="specialist-one", parent_principal_id="teamlead-one", grant_id=grant.grant_id,
        grant_digest=grant.binding_digest(), work_item_version=7,
        scope=ScopeBinding("write", ("src/task.py",), repositories.scope_digest("codex-master", "write", ("src/task.py",))),
        resource=ResourceBinding("agent-one", "account-key", "standard", "gpt-primary", 1),
        lease_context=LeaseBinding("available", None), priority=AdmissionPriority("DP1", "selection"), now=NOW)
    reserved = admissions.reserve(planned, now=NOW)
    revalidating = admissions.begin_revalidation(reserved.admission_id, expected_revision=reserved.revision, now=NOW)
    admitted = admissions.complete_revalidation(revalidating.admission_id, expected_revision=revalidating.revision, valid=True, now=NOW)
    executing = admissions.begin_execution(admitted.admission_id, expected_revision=admitted.revision, now=NOW)
    forward = dispatcher_module._next_record(granted, {"state": "executing", "completion_state": "executing",
        "admission_id": executing.admission_id, "admission_revision": executing.revision})
    dispatcher.replace_leadership_record(granted, forward, now=NOW)
    assert dispatcher.revalidate_leadership_forward("prepare-one", **arguments) == forward
    before = control.load_task9()
    admissions.mark_execution_failed(executing.admission_id, expected_revision=executing.revision, now=NOW)
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="leadership_admission_binding_mismatch"):
        dispatcher.revalidate_leadership_forward("prepare-one", **arguments)
    authority.revoke_grant(grant.grant_id, expected_version=grant.version)
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="leadership_grant_(binding_mismatch|denied)"):
        dispatcher.revalidate_leadership_forward("prepare-one", **arguments)
    assert control.load_task9() == before


def _leadership_bound_grant(authority, record, suffix):
    return authority.issue_grant(grant_id="bound-grant-" + suffix,
        issuer_principal_id="teamlead-one", subject_principal_id="specialist-one",
        repo_id="codex-master", dispatch_id=record["dispatch_id"],
        capabilities=("hive.specialist.assign",), scope=("src",), write_paths=("src/task.py",),
        max_delegation_depth=1, issued_at_utc=NOW, expires_at_utc=NOW + timedelta(hours=1),
        nonce="bound-nonce-" + suffix, request_digest=record["request_digest"])


def _leadership_executing_admission(record, grant, repositories, suffix):
    planned = create_admission(admission_id="bound-admission-" + suffix,
        request_id=record["request_id"], dispatch_id=record["dispatch_id"],
        workpackage_id="workpackage-one", assignment_intent_id="intent-one", repo_id="codex-master",
        principal_id="specialist-one", parent_principal_id="teamlead-one", grant_id=grant.grant_id,
        grant_digest=grant.binding_digest(), work_item_version=7,
        scope=ScopeBinding("write", ("src/task.py",), repositories.scope_digest("codex-master", "write", ("src/task.py",))),
        resource=ResourceBinding("agent-one", "account-key", "standard", "gpt-primary", 1),
        lease_context=LeaseBinding("available", None), priority=AdmissionPriority("DP1", "selection"), now=NOW)
    store = AdmissionStore()
    reserved = store.reserve(planned, now=NOW)
    checking = store.begin_revalidation(reserved.admission_id, expected_revision=reserved.revision, now=NOW)
    admitted = store.complete_revalidation(checking.admission_id, expected_revision=checking.revision, valid=True, now=NOW)
    return store, store.begin_execution(admitted.admission_id, expected_revision=admitted.revision, now=NOW)


@pytest.mark.parametrize("mutation", (
    "admin_request_digest", "actor_grant", "actor_grant_digest", "execution_grant",
    "execution_grant_digest", "remove_grants", "admission", "remove_admission", "revision_rollback",
))
def test_leadership_replace_preserves_bound_inputs_and_task9_bytes(tmp_path, mutation):
    control, dispatcher = _task9_dispatcher(tmp_path)
    record = _leadership_prepare()
    dispatcher.append_leadership_prepare(record, now=NOW)
    authority, repositories = _real_assignment_authority(tmp_path)
    first = _leadership_bound_grant(authority, record, "first")
    second = _leadership_bound_grant(authority, record, "second")
    changes = {"state": "cancelled"}
    if mutation == "admin_request_digest":
        changes[mutation] = second.binding_digest()
    else:
        granted = dispatcher_module._next_record(record, {
            "state": "granted", "actor_grant_id": first.grant_id, "actor_grant_digest": first.binding_digest(),
            "execution_grant_id": first.grant_id, "execution_grant_digest": first.binding_digest(),
        })
        dispatcher.replace_leadership_record(record, granted, now=NOW)
        record = granted
        if mutation in {"admission", "remove_admission", "revision_rollback"}:
            _, admission = _leadership_executing_admission(record, first, repositories, "first")
            executing = dispatcher_module._next_record(record, {
                "state": "executing", "completion_state": "executing", "admission_id": admission.admission_id,
                "admission_revision": admission.revision,
            })
            dispatcher.replace_leadership_record(record, executing, now=NOW)
            record = executing
            changes = {"state": "completed", "completion_state": "completed"}
            if mutation == "admission":
                _, other = _leadership_executing_admission(record, first, repositories, "second")
                changes.update(admission_id=other.admission_id, admission_revision=other.revision)
            elif mutation == "remove_admission":
                changes.update(state="blocked", completion_state="not_started", admission_id=None, admission_revision=None)
            else:
                changes["admission_revision"] = admission.revision - 1
        elif mutation == "remove_grants":
            changes.update(actor_grant_id=None, actor_grant_digest=None, execution_grant_id=None, execution_grant_digest=None)
        elif mutation.endswith("_digest"):
            changes[mutation] = second.binding_digest()
        else:
            changes.update({mutation + "_id": second.grant_id, mutation + "_digest": second.binding_digest()})
    candidate = dispatcher_module._next_record(record, changes)
    before = control.load_task9()
    task9_path = tmp_path / "state" / "control-plane" / "task9.json"
    before_bytes = task9_path.read_bytes()
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="^leadership_transition_binding_mismatch$"):
        dispatcher.replace_leadership_record(record, candidate, now=NOW)
    assert control.load_task9() == before
    assert task9_path.read_bytes() == before_bytes
    assert dispatcher.rehydrate_leadership(record["prepared_request_ref"]) == record


@pytest.mark.parametrize("terminal", ("cancelled", "completed", "blocked"))
def test_leadership_replace_preserves_first_bindings_and_owner_revision_progress(tmp_path, terminal):
    control, dispatcher = _task9_dispatcher(tmp_path)
    prepared = _leadership_prepare()
    dispatcher.append_leadership_prepare(prepared, now=NOW)
    authority, repositories = _real_assignment_authority(tmp_path)
    grant = _leadership_bound_grant(authority, prepared, "first")
    granted = dispatcher_module._next_record(prepared, {
        "state": "granted", "actor_grant_id": grant.grant_id, "actor_grant_digest": grant.binding_digest(),
        "execution_grant_id": grant.grant_id, "execution_grant_digest": grant.binding_digest(),
    })
    dispatcher.replace_leadership_record(prepared, granted, now=NOW)
    record = granted
    changes = {"state": terminal}
    if terminal != "cancelled":
        store, admission = _leadership_executing_admission(record, grant, repositories, "first")
        executing = dispatcher_module._next_record(record, {
            "state": "executing", "completion_state": "executing", "admission_id": admission.admission_id,
            "admission_revision": admission.revision,
        })
        dispatcher.replace_leadership_record(record, executing, now=NOW)
        record = executing
        finish = store.finalize if terminal == "completed" else store.mark_execution_failed
        final = finish(admission.admission_id, expected_revision=admission.revision, now=NOW)
        assert final.revision == admission.revision + 1
        changes.update(completion_state="completed" if terminal == "completed" else "failed",
            admission_revision=final.revision)
    candidate = dispatcher_module._next_record(record, changes)
    if terminal != "cancelled":
        dispatcher_module._require_current_admission(store, candidate, principal_registry=authority.context.principals,
            repository_registry=repositories, now=NOW)
    before_revision = control.load_task9()["revision"]
    assert dispatcher.replace_leadership_record(record, candidate, now=NOW) == candidate
    assert control.load_task9()["revision"] == before_revision + 1
    assert dispatcher.rehydrate_leadership(record["prepared_request_ref"]) == candidate


@pytest.mark.parametrize(("previous_state", "terminal"), (
    ("prepared", "cancelled"), ("prepared", "blocked"), ("prepared", "failed"), ("granted", "failed"),
))
def test_leadership_replace_keeps_valid_first_bindings_on_terminal_paths(tmp_path, previous_state, terminal):
    control, dispatcher = _task9_dispatcher(tmp_path)
    record = _leadership_prepare()
    dispatcher.append_leadership_prepare(record, now=NOW)
    authority, repositories = _real_assignment_authority(tmp_path)
    grant = _leadership_bound_grant(authority, record, "first")
    bindings = {"actor_grant_id": grant.grant_id, "actor_grant_digest": grant.binding_digest(),
        "execution_grant_id": grant.grant_id, "execution_grant_digest": grant.binding_digest()}
    if previous_state == "granted":
        granted = dispatcher_module._next_record(record, {"state": "granted", **bindings})
        dispatcher.replace_leadership_record(record, granted, now=NOW)
        record = granted
    changes = {"state": "blocked" if terminal == "failed" else terminal, **bindings}
    if terminal == "failed":
        store, executing = _leadership_executing_admission(record, grant, repositories, "first")
        failed = store.mark_execution_failed(executing.admission_id, expected_revision=executing.revision, now=NOW)
        changes.update(completion_state="failed", admission_id=failed.admission_id, admission_revision=failed.revision)
    candidate = dispatcher_module._next_record(record, changes)
    if terminal == "failed":
        dispatcher_module._require_current_admission(store, candidate, principal_registry=authority.context.principals,
            repository_registry=repositories, now=NOW)
    before_revision = control.load_task9()["revision"]
    dispatcher.replace_leadership_record(record, candidate, now=NOW)
    assert control.load_task9()["revision"] == before_revision + 1
    assert dispatcher.rehydrate_leadership(record["prepared_request_ref"]) == candidate


def _workpackage(*, dispatch_id: str = "dispatch-one") -> WorkPackage:
    return WorkPackage(
        "workpackage-one",
        dispatch_id,
        "teamlead-one",
        "Persist one complete product unit",
        ("src",),
        ("src/task.py",),
        ("tests pass",),
        ("pytest",),
        "teamlead_commit",
        (),
        {"complexity": "complex"},
        state="admission_planned",
        version=7,
    )


def _intent(*, dispatch_id: str = "dispatch-one") -> AssignmentIntent:
    return AssignmentIntent(
        "intent-one",
        "request-one",
        dispatch_id,
        "workpackage-one",
        "codex-master",
        "teamlead-one",
        "grant-one",
        "spezialistin",
        DispatchPriority.DP1,
        TaskComplexity.COMPLEX,
        {"primary_only": True},
        {"mode": "write", "path_count": 1},
        "standard",
        ("decision-one",),
        "sha256:context",
    )


def _grant(*, dispatch_id: str = "dispatch-one") -> DelegationGrant:
    return DelegationGrant(
        1,
        "grant-one",
        "teamlead-one",
        "specialist-one",
        "codex-master",
        dispatch_id,
        ("hive.specialist.assign",),
        ("src",),
        ("src/task.py",),
        1,
        NOW,
        NOW + timedelta(hours=1),
        DIGEST,
        REQUEST_DIGEST,
        "active",
        3,
    )


def _selection() -> SelectionResult:
    return SelectionResult("agent-one", "gpt-primary", SelectionBand.SP3, 0)


def _inventory() -> DynamicPoolInventoryV1:
    return DynamicPoolInventoryV1(
        {
            "agent-one": DynamicPoolInventoryEntryV1(
                account_id="account-one",
                pool_id="dynamic-pool",
                authority_provider="openai",
                runtime_provider="openai_chatgpt",
            ),
        }
    )


def _real_assignment_authority(
    tmp_path: Path, *, role_capabilities: Mapping[str, frozenset[str]] | None = None,
) -> tuple[AuthorityEngine, RepositoryRegistry]:
    repository_root = tmp_path / "repository"
    repository_root.mkdir()
    authority_state = HiveStateStore(tmp_path / "authority-state")
    principals = PrincipalRegistry(authority_state)
    for principal in (
        Principal(
            "godbee-main",
            "gottbiene",
            None,
            "godbee" if role_capabilities is not None else "profile",
            "global",
            None,
            "active",
            DIGEST,
            1,
        ),
        Principal(
            "queen-codex-master",
            "koenigin",
            "godbee-main",
            "queen" if role_capabilities is not None else "profile",
            "repository",
            "codex-master",
            "active",
            DIGEST,
            1,
        ),
        Principal(
            "teamlead-one",
            "teamleiterin",
            "queen-codex-master",
            "teamlead" if role_capabilities is not None else "profile",
            "repository",
            "codex-master",
            "active",
            DIGEST,
            1,
        ),
        Principal(
            "specialist-one",
            "spezialistin",
            "teamlead-one",
            "specialist" if role_capabilities is not None else "profile",
            "repository",
            "codex-master",
            "active",
            DIGEST,
            1,
        ),
    ):
        principals.create(principal)
    repositories = RepositoryRegistry(
        [
            RepositoryBinding(
                "codex-master",
                "https://github.com/example/repo.git",
                repository_root,
                "main",
                DIGEST,
            )
        ]
    )
    return (
        AuthorityEngine(
            AuthorityContext(
                principals,
                repositories,
                role_capabilities if role_capabilities is not None else {"profile": frozenset({"hive.specialist.assign"})},
            ),
            state=authority_state,
            now=lambda: NOW,
        ),
        repositories,
    )


def _worker_assignment_authority(tmp_path: Path) -> tuple[AuthorityEngine, RepositoryRegistry]:
    from the_hive.hive.config import load_agent_class_catalog

    catalog = load_agent_class_catalog(Path(__file__).resolve().parents[1] / "codex-agent-classes.json")
    capabilities = {entry.authority_profile: frozenset(entry.capabilities) for entry in catalog.values()}
    return _real_assignment_authority(tmp_path, role_capabilities=capabilities)


def test_worker_order_publication_continues_with_an_unavailable_other_project(tmp_path):
    from types import SimpleNamespace

    from lifecycle_owner_fixture import create_owner_fixture, project
    from the_hive import server

    live, _, _ = project(tmp_path, name="codex-master")
    offline, _, _ = project(tmp_path, name="offline")
    declarations = [
        {"repo_id": path.name, "remote_identity": "https://github.com/example/repo.git",
         "default_branch": "main", "project_container": str(path), "config_digest": DIGEST}
        for path in (live, offline)
    ]
    fixture = create_owner_fixture(tmp_path, repositories=declarations)
    auth_root = tmp_path / "worker-authority"
    auth_root.mkdir()
    template, template_registry = _worker_assignment_authority(auth_root)
    try:
        fixture.close()
        offline.rename(tmp_path / "disconnected")
        fixture.open(allow_unavailable_projects=True)
        with fixture.bindings():
            registry = fixture.runtime.repositories
            authority = AuthorityEngine(
                replace(template.context, repositories=registry), state=fixture.runtime.state, now=lambda: NOW,
            )
            hive = SimpleNamespace(
                state=fixture.runtime.state, repositories=registry,
                principals=authority.context.principals, authority=authority,
            )
            args = {
                "request_id": "1" * 32, "repo_id": "codex-master", "teamlead_id": "tl-" + "2" * 32,
                "task": "Read baseline", "scope": ["baseline.txt"], "write_paths": ["baseline.txt"],
            }
            ready = server._publish_pool_worker_order(hive, "queen-codex-master", args, lambda: None)
            assert ready["status"] == "ready"
            control = HiveControlPlaneStore(hive.state)
            revision = control.load_task9()["revision"]
            with pytest.raises(server.AgentError, match="repository_not_eligible"):
                server._publish_pool_worker_order(
                    hive, "queen-codex-master", args | {"repo_id": "offline", "request_id": "3" * 32}, lambda: None,
                )
            assert control.load_task9()["revision"] == revision
    finally:
        fixture.close()
        template_registry.close()


def test_worker_assignment_requires_the_catalog_workpackage_capability(tmp_path):
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    dispatcher = HiveWorkDispatcher(control)
    workpackage = replace(_workpackage(), state="ready", version=1)
    allowed_root, legacy_root = tmp_path / "allowed", tmp_path / "legacy"
    allowed_root.mkdir()
    legacy_root.mkdir()
    allowed, _ = _worker_assignment_authority(allowed_root)
    legacy, _ = _real_assignment_authority(legacy_root)
    publication = {"queen_id": "queen-codex-master", "repo_id": "codex-master", "now": NOW}
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="worker_workpackage_authority_denied"):
        dispatcher.publish_worker_workpackage(authority=legacy, workpackage=workpackage, **publication)
    with pytest.raises(HiveStateError, match="control_plane_state_unavailable"):
        control.load_task9()
    assert dispatcher.publish_worker_workpackage(authority=allowed, workpackage=workpackage, **publication) == workpackage
    revision = control.load_task9()["revision"]
    assert dispatcher.publish_worker_workpackage(authority=allowed, workpackage=workpackage, **publication) == workpackage
    assert control.load_task9()["revision"] == revision
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="duplicate_hive_workpackage"):
        dispatcher.publish_worker_workpackage(
            authority=allowed, workpackage=replace(workpackage, objective="Conflicting task"), **publication,
        )

    args = {
        "teamlead_id": workpackage.owner_teamlead_principal_id, "repo_id": "codex-master",
        "workpackage_id": workpackage.workpackage_id, "expected_version": workpackage.version,
    }
    assert dispatcher.authorize_worker_workpackage(authority=allowed, **args)[0] == workpackage
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="worker_workpackage_authority_denied"):
        dispatcher.authorize_worker_workpackage(authority=legacy, **args)


def test_queen_prepares_a_replayable_worker_order_for_the_bound_project(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from the_hive import server
    from the_hive import native_owner_dispatch
    from the_hive.fleet_worker_assignment_handoff import WorkerAssignmentQuery
    from the_hive.native_worker_project_owner import _authorize_worker_assignment
    from the_hive.queen_role import QueenProcessBinding
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder

    authority, repositories = _worker_assignment_authority(tmp_path)
    repository = repositories.get("codex-master")
    for command in (
        ("init", "--quiet", "-b", "main"),
        ("remote", "add", "origin", repository.remote_identity),
        ("-c", "user.name=Hive Test", "-c", "user.email=hive@example.invalid",
         "commit", "--quiet", "--allow-empty", "-m", "baseline"),
    ):
        subprocess.run(["git", *command], cwd=repository.local_root, check=True)
    state = HiveStateStore(tmp_path / "state")
    hive = SimpleNamespace(state=state, repositories=repositories, principals=authority.context.principals, authority=authority)
    home = tmp_path / "Queen1"
    binding = QueenProcessBinding("queen-codex-master", "codex-master", "GPT1", "lease", None)
    monkeypatch.setattr(server, "active_codex_home_path", lambda: home)
    monkeypatch.setattr(server, "_is_isolated_queen_home", lambda path: path == home)
    monkeypatch.setattr(server, "_queen_process_role_for_mcp", lambda path, requester: binding)
    monkeypatch.setattr(server, "_SUPERVISED_MCP_REQUESTER", SimpleNamespace(get=lambda: (1, 2)))

    def publish(payload):
        try:
            result = server._publish_pool_worker_order(hive, binding.principal_id, json.loads(payload), lambda: None)
        except server.AgentError as exc:
            result = {"error": str(exc)}
        return json.dumps(result).encode()

    def forbidden_composer():
        pytest.fail("the protected MCP must not open the Host project state")

    monkeypatch.setattr(server, "_resource_gate_composer_scope", forbidden_composer)
    monkeypatch.setattr(
        native_owner_dispatch, "current_native_owner",
        lambda: SimpleNamespace(registrar=SimpleNamespace(publish_worker_order=publish)),
    )
    visible = server._masterjet_visible_tools(server.TOOLS)
    assert any(tool["name"] == "worker_order_prepare" for tool in visible)
    args = {
        "request_id": "1" * 32, "repo_id": "codex-master", "teamlead_id": "tl-" + "2" * 32,
        "task": "Edit one file", "scope": ["src"], "write_paths": ["src/task.py"], "complexity": "simple",
    }

    with pytest.raises(server.AgentError, match="native_assignment_queen_required"):
        server.call_validated_tool("worker_order_prepare", args, principal_class="teamleiterin")
    with pytest.raises(server.AgentError, match="native_assignment_queen_project_unbound"):
        server.call_validated_tool("worker_order_prepare", args | {"repo_id": "other"}, principal_class="koenigin")
    result = server.call_validated_tool("worker_order_prepare", args, principal_class="koenigin")
    control = HiveControlPlaneStore(state)
    revision = control.load_task9()["revision"]
    assert server.call_validated_tool("worker_order_prepare", args, principal_class="koenigin") == result
    assert control.load_task9()["revision"] == revision
    with pytest.raises(server.AgentError, match="duplicate_hive_workpackage"):
        server.call_validated_tool("worker_order_prepare", args | {"task": "Changed task"}, principal_class="koenigin")
    query = WorkerAssignmentQuery(
        TeamleadWorkerOrder(result["request_id"], result["repo_id"], result["work_package_id"], result["version"]),
        args["teamlead_id"], binding.principal_id,
    )
    approval = _authorize_worker_assignment(hive, query)
    assert approval.worker_id == result["worker_id"]
    assert approval.package.resource_profile["complexity"] == "simple"


def test_worker_package_publication_leaves_an_existing_execution_aggregate_alone(tmp_path):
    control, dispatcher = _task9_dispatcher(tmp_path)
    authority, _ = _worker_assignment_authority(tmp_path)
    workpackage = _workpackage()
    dispatcher.persist(
        workpackage=workpackage, intent=_intent(), grant=_grant(), selection=_selection(),
        dynamic_inventory=_inventory(), scope_digest=DIGEST, base_admission_id="admission-one", now=NOW,
    )
    before = control.load_task9()
    with pytest.raises(dispatcher_module.HiveWorkDispatcherError, match="duplicate_hive_workpackage"):
        dispatcher.publish_worker_workpackage(
            authority=authority, queen_id="queen-codex-master", repo_id="codex-master",
            workpackage=replace(workpackage, state="ready", version=1), now=NOW,
        )
    assert control.load_task9() == before


def _real_assignment_grant(authority: AuthorityEngine) -> DelegationGrant:
    return authority.issue_grant(
        grant_id="grant-one",
        issuer_principal_id="teamlead-one",
        subject_principal_id="specialist-one",
        repo_id="codex-master",
        dispatch_id="dispatch-one",
        capabilities=("hive.specialist.assign",),
        scope=("src",),
        write_paths=("src/task.py",),
        max_delegation_depth=1,
        issued_at_utc=NOW,
        expires_at_utc=NOW + timedelta(hours=1),
        nonce="nonce-one",
        request_digest=REQUEST_DIGEST,
    )


def _executing_assignment_admission(
    tmp_path: Path,
) -> tuple[DelegationGrant, AdmissionRecord, RepositoryRegistry]:
    authority, repositories = _real_assignment_authority(tmp_path)
    grant = _real_assignment_grant(authority)
    plan = plan_queen_assignment_from_selection(
        queen_id="queen-codex-master",
        dispatch_id="dispatch-one",
        workpackage=_planner_input(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
    )
    now = datetime.now(timezone.utc)
    planned = create_assignment_admission(
        plan=plan,
        workpackage=_workpackage(),
        intent=_intent(),
        grant=grant,
        authority=authority,
        repositories=repositories,
        admission_id="admission-real",
        lease_context=LeaseBinding("claimed", "lease-one"),
        budget_key="standard",
        expected_usage_micro=1,
        priority=AdmissionPriority("DP1", "selection"),
        now=now,
    )
    store = AdmissionStore()
    reserved = store.reserve(planned, now=now)
    revalidating = store.begin_revalidation(
        reserved.admission_id, expected_revision=reserved.revision, now=now
    )
    admitted = store.complete_revalidation(
        revalidating.admission_id,
        expected_revision=revalidating.revision,
        valid=True,
        now=now,
    )
    return (
        grant,
        store.begin_execution(
            admitted.admission_id, expected_revision=admitted.revision, now=now
        ),
        repositories,
    )


def _planner_input() -> dict[str, object]:
    return {
        "workpackage_id": "workpackage-one",
        "repo_id": "codex-master",
        "teamlead_principal_id": "teamlead-one",
        "specialist_principal_id": "specialist-one",
        "writer_class_id": "spezialistin",
        "agent_id": "agent-one",
        "account_key": "account-key",
        "model_id": "gpt-primary",
        "model_role": "primary",
        "task_complexity": "complex",
        "scope": ("src",),
        "write_paths": ("src/task.py",),
        "mode": "enforced",
        "pilot_enabled": True,
        "account_confirmed": True,
        "authority_verified": True,
        "repository_verified": True,
        "scope_verified": True,
        "lease_available": True,
        "selection_band": "none",
    }


def _admission() -> AdmissionRecord:
    now = datetime.now(timezone.utc)
    planned = create_admission(
        admission_id="admission-one",
        request_id="request-one",
        dispatch_id="dispatch-one",
        workpackage_id="workpackage-one",
        assignment_intent_id="intent-one",
        repo_id="codex-master",
        principal_id="specialist-one",
        parent_principal_id="teamlead-one",
        grant_id="grant-one",
        grant_digest=_grant().binding_digest(),
        work_item_version=7,
        scope=ScopeBinding("write", ("src/task.py",), DIGEST),
        resource=ResourceBinding(
            "agent-one",
            "account-key",
            "standard",
            "gpt-primary",
            1,
            AccountPoolBindingV1(
                "account-one", "dynamic-pool", "openai", "openai_chatgpt"
            ),
        ),
        lease_context=LeaseBinding("claimed", "lease-one"),
        priority=AdmissionPriority("DP1", "selection"),
        now=now,
    )
    store = AdmissionStore()
    reserved = store.reserve(planned, now=now)
    revalidating = store.begin_revalidation(
        reserved.admission_id, expected_revision=reserved.revision, now=now
    )
    admitted = store.complete_revalidation(
        revalidating.admission_id,
        expected_revision=revalidating.revision,
        valid=True,
        now=now,
    )
    return store.begin_execution(
        admitted.admission_id, expected_revision=admitted.revision, now=now
    )


def _without_admission_id(record: AdmissionRecord) -> AdmissionRecord:
    """Model a damaged typed record that bypassed its constructor boundary."""

    object.__setattr__(record, "admission_id", "")
    return record


class RecordingPoolExecutionPort:
    def __init__(self) -> None:
        self.calls: list[tuple[AdmissionRecord, dict[str, object]]] = []

    def execute(
        self, admission: AdmissionRecord, fresh_lease: Mapping[str, object]
    ) -> dict[str, object]:
        self.calls.append((admission, fresh_lease))
        return {"status": "test_double_executed"}


class RecordingServerBridge:
    def __init__(self, admission: AdmissionRecord) -> None:
        self.admission = admission
        self.calls = 0
        self.plans: list[object] = []
        self.readers: list[object] = []
        self.scope_digest_requests: list[tuple[str, str, tuple[str, ...]]] = []

    def scope_digest(self, repo_id: str, mode: str, paths: tuple[str, ...]) -> str:
        self.scope_digest_requests.append((repo_id, mode, paths))
        return DIGEST

    def base_admission_id(self) -> str:
        """Expose the same base ID the server uses for its retry records."""

        return "admission-one"

    def execute(
        self,
        *,
        plan: object,
        pool_authority_reader: object,
        hive_assignment_callback: object,
    ) -> dict[str, object]:
        self.calls += 1
        self.plans.append(plan)
        self.readers.append(pool_authority_reader)
        assert callable(pool_authority_reader)
        assert callable(hive_assignment_callback)
        return hive_assignment_callback(
            self.admission,
            {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"},
        )


def test_dispatcher_waits_for_original_producer_after_releasing_start_locks(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    import os
    from the_hive import server
    from the_hive import admission_runtime
    from the_hive.headless_write_scope import ScopeBinding as WriteScope
    from the_hive.hive.config import HiveConfig
    from the_hive.hive.events import HiveEventStore
    from the_hive.producer_handle import ProducerHandle
    from the_hive.runtime_process import BoundedProcessResult, ProjectProducer
    from the_hive.worktree_lifecycle import ProcessIdentity, UseLease, WorktreeBinding

    locks = []
    events = []

    @contextmanager
    def locked(name):
        locks.append(name)
        try:
            yield
        finally:
            assert locks.pop() == name

    monkeypatch.setattr(server, "agent_lifecycle_lock", lambda _agent: locked("agent"))
    monkeypatch.setattr(server, "hive_capacity_probe_guard", lambda _operation: locked("capacity"))
    admission = _admission()
    root, tree, common = tmp_path / "repo", tmp_path / "worktree", tmp_path / "repo/.git"
    binding = WorktreeBinding("fixture", tree, common, 1, 2, 3)
    use = UseLease("use", binding, admission.principal_id, "session", admission.assignment_intent_id,
                   1, 1, ProcessIdentity(101, 42, "boot"), None, None, 0)
    scope = WriteScope(
        attestation_id="scope", agent_id=admission.resource.agent_id,
        assignment_id=admission.assignment_intent_id, repository_root=root,
        repository_device=1, repository_inode=1, worktree_path=tree, baseline_commit="base",
        provider_generation=1, declared_write_paths=tuple((path, False) for path in admission.scope.paths),
        worktree_device=1, worktree_inode=2, common_git_dir=common, common_git_device=1,
        common_git_inode=3, branch="work", detached=False, requested_base_ref=None,
        creation_generation="fixture", created_at_utc="fixture", history_reflog_count=1,
        history_reflog_digest="fixture", history_reflog_anchor="fixture", index_flags=(),
        git_metadata_digest="fixture",
    )
    producer = ProjectProducer()
    producer.run = SimpleNamespace(
        producer_id="fixture", project_id=admission.repo_id, principal_id=admission.principal_id,
        assignment_id=admission.assignment_intent_id,
    )
    handle = ProducerHandle(producer, transport="pipes", rows=24, columns=80)
    producer.process_handle = handle
    lifecycle, loan, access, scope_owner, layout, journal = (object() for _ in range(6))
    state = HiveStateStore(tmp_path / "state")
    principals = PrincipalRegistry(state)
    repositories = RepositoryRegistry([])
    runtime = server.HiveRuntime(
        config=HiveConfig(1, "enforced", (), (), {}, DIGEST),
        classes={},
        state=state,
        principals=principals,
        repositories=repositories,
        authority=AuthorityEngine(AuthorityContext(principals, repositories, {})),
        events=HiveEventStore(state),
    )

    def require_binding(current_access, current_binding):
        assert current_access is access and current_binding is binding

    gate = SimpleNamespace(
        hive_runtime=runtime, _native_launch_access=lambda _repo: (lifecycle, loan, access),
        _require_native_worktree_repository=require_binding,
    )
    monkeypatch.setattr(server, "_g5_direct_child_scope_owner", lambda: (gate, scope_owner))
    monkeypatch.setattr(server, "_runtime_layout", lambda: layout)

    def prepare(*sources, **arguments):
        assert sources == (lifecycle, runtime.repositories, access, runtime.principals)
        assert arguments["use_lease"] is use and arguments["write_scope"] is scope
        assert arguments["scope_owner"] is scope_owner and arguments["runtime_layout"] is layout
        assert arguments["write_scope_store"] is journal
        assert locks == ["agent", "capacity"]
        return producer

    def start(argv, environment, *, stdin, timeout_seconds, _execution_borrow):
        assert argv == ("/usr/bin/true",) and environment == {} and stdin == b"fixture"
        assert timeout_seconds == 10 and _execution_borrow is loan
        events.append("process-start")
        handle._release_exec(lambda: setattr(producer, "phase", "running"))
        return handle

    monkeypatch.setattr(ProjectProducer, "prepare", prepare)
    monkeypatch.setattr(producer, "start", start)

    def wait():
        assert not locks
        events.append("process-end")
        producer.phase = "ended"
        return BoundedProcessResult(0, "", "")

    def summarize(result, write_result):
        assert events == ["process-start", "process-end"] and result.returncode == 0 and write_result is None
        return {"status": "complete"}

    class Port:
        def execute(self, record, fresh_lease):
            assert record is admission and locks == ["agent", "capacity"]
            options = dict(use_lease=use, write_scope_store=journal, write_scope=scope,
                           argv=("/usr/bin/true",), environment={}, prompt=b"fixture",
                           timeout_seconds=10, summarize=summarize)
            with pytest.raises(server.AgentError, match="start_not_admitted"):
                server._start_admitted_pool_project_run(record, dict(fresh_lease), **options)
            assert not events
            return server._start_admitted_pool_project_run(record, fresh_lease, **options)

    class Bridge(RecordingServerBridge):
        def execute(self, *, plan, pool_authority_reader, hive_assignment_callback):
            def lease(_agent):
                return {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"}

            executor = server.build_server_lease_executor(
                operations={"hive_assignment_callback": hive_assignment_callback},
                lease_reader=lease,
            )
            owner = admission_runtime.ServerAdmissionRuntime(
                {}, pool_authority_reader=pool_authority_reader
            )
            token = admission_runtime._EXECUTION.set((owner, admission))
            try:
                result = executor(admission, "hive_assignment_callback")
                assert owner._principal_registry is runtime.principals
                return result
            finally:
                admission_runtime._EXECUTION.reset(token)

    monkeypatch.setattr(handle, "wait", wait)
    monkeypatch.setattr(handle, "write_scope_result", lambda: None)
    control = HiveControlPlaneStore(state)
    control.initialize_task9(now=NOW)
    dispatcher = HiveWorkDispatcher(control, execution_port=Port())
    try:
        result = dispatcher.dispatch(
            queen_id="queen-codex-master", workpackage=_workpackage(), intent=_intent(),
            grant=_grant(), selection=_selection(), dynamic_inventory=_inventory(),
            planner_input=_planner_input(), execution_bridge=Bridge(admission),
            pool_authority_reader=lambda: object(), now=NOW,
        )
        assert result == {"status": "complete"}
        assert dispatcher.rehydrate("dispatch-one").state == "bridge_returned"
    finally:
        os.close(handle._wake_read)
        os.close(handle._wake_write)


def test_dispatcher_keeps_bound_state_when_producer_end_is_unverified(tmp_path):
    from the_hive.runtime_process import ProducerHold, ProjectProducer

    hold = ProducerHold("producer_family_end_unverified", ProjectProducer())

    class HeldPort(RecordingPoolExecutionPort):
        def execute(self, admission, fresh_lease):
            super().execute(admission, fresh_lease)
            raise hold

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = HeldPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)

    with pytest.raises(ProducerHold) as raised:
        dispatcher.dispatch(
            queen_id="queen-codex-master",
            workpackage=_workpackage(),
            intent=_intent(),
            grant=_grant(),
            selection=_selection(),
            dynamic_inventory=_inventory(),
            planner_input=_planner_input(),
            execution_bridge=RecordingServerBridge(_admission()),
            pool_authority_reader=lambda: object(),
            now=NOW,
        )

    assert raised.value is hold
    assert len(port.calls) == 1
    assert dispatcher.rehydrate("dispatch-one").state == "bound"


def test_dispatcher_persists_rehydrates_full_unit_binds_once_and_calls_one_bound_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    bridge = RecordingServerBridge(_admission())
    dispatcher = HiveWorkDispatcher(control, execution_port=port)
    calls = 0
    original = dispatcher_module.plan_queen_assignment_from_selection

    def reader() -> object:
        return object()

    def counted_planner(**kwargs: object) -> object:
        nonlocal calls
        calls += 1
        return original(**kwargs)

    monkeypatch.setattr(
        dispatcher_module, "plan_queen_assignment_from_selection", counted_planner
    )

    result = dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=bridge,
        pool_authority_reader=reader,
        now=NOW,
    )

    assert result == {"status": "test_double_executed"}
    assert calls == 1
    assert bridge.calls == 1
    assert bridge.readers == [reader]
    assert bridge.scope_digest_requests == [("codex-master", "write", ("src/task.py",))]
    assert len(port.calls) == 1
    aggregate = dispatcher.rehydrate("dispatch-one")
    assert aggregate.generation == 3
    assert aggregate.state == "bridge_returned"
    assert aggregate.digest.startswith("sha256:")
    assert aggregate.workpackage == _workpackage()
    assert aggregate.intent == _intent()
    assert aggregate.grant == _grant()
    assert aggregate.selection == _selection()
    assert aggregate.dynamic_inventory == _inventory()
    assert aggregate.scope_digest == DIGEST
    assert aggregate.base_admission_id == "admission-one"
    assert tuple(step.state for step in aggregate.transitions) == (
        "persisted",
        "bound",
        "bridge_returned",
    )
    assert (
        HiveWorkDispatcher(control, execution_port=port).rehydrate("dispatch-one")
        == aggregate
    )
    assert len(control.load_task9()["pool_dispatches"]) == 1


def test_dispatcher_callback_rejects_an_id_only_foreign_executing_admission_after_restart(
    tmp_path: Path,
) -> None:
    """A matching aggregate cannot be replayed through another admission ID."""

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    bridge = RecordingServerBridge(
        replace(_admission(), admission_id="admission-foreign")
    )

    result = HiveWorkDispatcher(control, execution_port=port).dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=bridge,
        pool_authority_reader=lambda: object(),
        now=NOW,
    )

    aggregate = HiveWorkDispatcher(control, execution_port=port).rehydrate(
        "dispatch-one"
    )
    assert aggregate.base_admission_id == "admission-one"
    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    assert port.calls == []


def test_dispatcher_callback_accepts_the_canonical_server_retry_admission_id(
    tmp_path: Path,
) -> None:
    """The second server attempt remains bound to its persisted base admission ID."""

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    bridge = RecordingServerBridge(
        replace(_admission(), admission_id="admission-one-attempt-2")
    )

    result = HiveWorkDispatcher(control, execution_port=port).dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=bridge,
        pool_authority_reader=lambda: object(),
        now=NOW,
    )

    assert result == {"status": "test_double_executed"}
    assert [record.admission_id for record, _lease in port.calls] == [
        "admission-one-attempt-2"
    ]


@pytest.mark.parametrize(
    ("base_admission_id", "admission_id", "expected"),
    (
        ("admission-one", "admission-one", True),
        ("admission-one", "admission-one-attempt-2", True),
        ("admission-one", "admission-one-attempt-3", True),
        ("admission-one", "admission-one-attempt-1", False),
        ("admission-one", "admission-one-attempt-4", False),
        ("admission-one", "admission-foreign", False),
        (
            "a" * 128,
            f"{'a' * (128 - len('-attempt-2'))}-attempt-2",
            True,
        ),
    ),
)
def test_dispatcher_accepts_only_the_existing_server_retry_admission_id_form(
    base_admission_id: str, admission_id: str, expected: bool
) -> None:
    assert (
        dispatcher_module._admission_id_matches_base(admission_id, base_admission_id)
        is expected
    )


def test_dispatcher_requires_a_bridge_base_admission_id_before_persisting(
    tmp_path: Path,
) -> None:
    """No aggregate exists when an injected bridge lacks the ID reader contract."""

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)

    class MissingBaseIdBridge:
        def scope_digest(
            self, _repo_id: str, _mode: str, _paths: tuple[str, ...]
        ) -> str:
            return DIGEST

        def execute(self, **_kwargs: object) -> Mapping[str, object]:
            raise AssertionError("bridge must not execute")

    with pytest.raises(
        dispatcher_module.HiveWorkDispatcherError, match="invalid_hive_execution_bridge"
    ):
        HiveWorkDispatcher(
            control, execution_port=RecordingPoolExecutionPort()
        ).dispatch(
            queen_id="queen-codex-master",
            workpackage=_workpackage(),
            intent=_intent(),
            grant=_grant(),
            selection=_selection(),
            dynamic_inventory=_inventory(),
            planner_input=_planner_input(),
            execution_bridge=MissingBaseIdBridge(),
            pool_authority_reader=lambda: object(),
            now=NOW,
        )

    assert control.load_task9()["pool_dispatches"] == []


def test_dispatcher_rehydrate_rejects_a_persisted_base_admission_id_substitution(
    tmp_path: Path,
) -> None:
    """The base ID participates in the persisted aggregate and transition digests."""

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)
    dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=RecordingServerBridge(_admission()),
        pool_authority_reader=lambda: object(),
        now=NOW,
    )
    tampered = control.load_task9()
    tampered_records = list(tampered["pool_dispatches"])
    tampered_records[0] = {
        **tampered_records[0],
        "base_admission_id": "admission-foreign",
    }
    tampered["pool_dispatches"] = tampered_records
    control.replace_task9(tampered, expected_revision=tampered["revision"], now=NOW)

    with pytest.raises(
        dispatcher_module.HiveWorkDispatcherError, match="hive_work_digest_mismatch"
    ):
        dispatcher.rehydrate("dispatch-one")


def test_dispatcher_callback_accepts_real_assignment_admission_and_rejects_digest_tampering(
    tmp_path: Path,
) -> None:
    """The final port accepts the genuine admission's two authoritative digests."""

    grant, admission, repositories = _executing_assignment_admission(tmp_path)
    assert admission.grant_digest == grant.binding_digest()
    assert admission.grant_digest != grant.nonce_digest
    assert admission.scope.canonical_digest != grant.nonce_digest

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "control-state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)
    fresh_lease = {
        "state": "held",
        "held_by_this_server": True,
        "lease_id": "lease-one",
    }

    class GenuineAdmissionBridge:
        def scope_digest(self, repo_id: str, mode: str, paths: tuple[str, ...]) -> str:
            return repositories.scope_digest(repo_id, mode, paths)

        def base_admission_id(self) -> str:
            return admission.admission_id

        def execute(
            self, *, hive_assignment_callback: object, **_kwargs: object
        ) -> Mapping[str, object]:
            assert callable(hive_assignment_callback)
            result = hive_assignment_callback(admission, fresh_lease)
            assert hive_assignment_callback(
                replace(admission, grant_digest=grant.nonce_digest), fresh_lease
            ) == {"allowed": False, "reason_code": "pool_execution_unavailable"}
            assert hive_assignment_callback(
                replace(
                    admission,
                    scope=replace(
                        admission.scope,
                        canonical_digest=grant.nonce_digest,
                    ),
                ),
                fresh_lease,
            ) == {"allowed": False, "reason_code": "pool_execution_unavailable"}
            return result

    result = dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=grant,
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=GenuineAdmissionBridge(),
        pool_authority_reader=lambda: object(),
        now=NOW,
    )

    assert result == {"status": "test_double_executed"}
    assert len(port.calls) == 1


def test_dispatcher_without_product_port_is_unavailable_and_never_calls_a_port(
    tmp_path: Path,
) -> None:
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    dispatcher = HiveWorkDispatcher(control)

    assert dispatcher._hive_assignment_callback(
        _admission(),
        {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"},
    ) == {
        "allowed": False,
        "reason_code": "pool_execution_unavailable",
    }


def test_dispatcher_callback_rejects_unbound_and_foreign_admissions_without_a_port_call(
    tmp_path: Path,
) -> None:
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)
    dispatcher.persist(
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        scope_digest=DIGEST,
        base_admission_id="admission-one",
        now=NOW,
    )

    assert dispatcher._hive_assignment_callback(
        _admission(),
        {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"},
    ) == {
        "allowed": False,
        "reason_code": "pool_execution_unavailable",
    }
    assert port.calls == []

    foreign = replace(
        _admission(), dispatch_id="dispatch-two", assignment_intent_id="intent-foreign"
    )
    bridge = RecordingServerBridge(foreign)
    result = dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(dispatch_id="dispatch-two"),
        intent=_intent(dispatch_id="dispatch-two"),
        grant=_grant(dispatch_id="dispatch-two"),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input={**_planner_input(), "workpackage_id": "workpackage-one"},
        execution_bridge=bridge,
        pool_authority_reader=lambda: object(),
        now=NOW + timedelta(minutes=1),
    )

    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    assert port.calls == []


@pytest.mark.parametrize(
    "tamper",
    (
        lambda record: replace(record, request_id="request-foreign"),
        lambda record: replace(record, workpackage_id="workpackage-foreign"),
        lambda record: replace(record, assignment_intent_id="intent-foreign"),
        lambda record: replace(record, repo_id="repo-foreign"),
        lambda record: replace(record, principal_id="specialist-foreign"),
        lambda record: replace(record, parent_principal_id="teamlead-foreign"),
        lambda record: replace(record, grant_id="grant-foreign"),
        lambda record: replace(record, grant_digest=REQUEST_DIGEST),
        lambda record: replace(record, work_item_version=8),
        lambda record: replace(
            record, scope=ScopeBinding("write", ("src/other.py",), DIGEST)
        ),
        lambda record: replace(
            record, resource=replace(record.resource, agent_id="agent-two")
        ),
        lambda record: replace(
            record, resource=replace(record.resource, model_id="gpt-secondary")
        ),
        lambda record: replace(
            record,
            resource=replace(
                record.resource,
                account_pool_binding=AccountPoolBindingV1(
                    "account-two", "dynamic-pool", "openai", "openai_chatgpt"
                ),
            ),
        ),
    ),
)
def test_dispatcher_callback_requires_every_bound_admission_identity(
    tmp_path: Path, tamper: Callable[[AdmissionRecord], AdmissionRecord]
) -> None:
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)

    class TamperingBridge:
        def scope_digest(
            self, _repo_id: str, _mode: str, _paths: tuple[str, ...]
        ) -> str:
            return DIGEST

        def base_admission_id(self) -> str:
            return "admission-one"

        def execute(
            self, *, hive_assignment_callback: object, **_kwargs: object
        ) -> Mapping[str, object]:
            assert callable(hive_assignment_callback)
            return hive_assignment_callback(
                tamper(_admission()),
                {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"},
            )

    result = dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=TamperingBridge(),
        pool_authority_reader=lambda: object(),
        now=NOW,
    )

    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    assert port.calls == []


@pytest.mark.parametrize(
    "tamper",
    (
        lambda record: replace(record, state=AdmissionState.PLANNED),
        lambda record: replace(record, state=AdmissionState.ADMITTED),
        lambda record: replace(record, state=AdmissionState.FINALIZED),
        _without_admission_id,
        lambda record: replace(record, revision=3),
        lambda record: replace(
            record,
            created_at_utc=record.created_at_utc - timedelta(minutes=2),
            expires_at_utc=record.created_at_utc - timedelta(minutes=1),
        ),
    ),
)
def test_dispatcher_callback_requires_a_current_executing_admission(
    tmp_path: Path, tamper: Callable[[AdmissionRecord], AdmissionRecord]
) -> None:
    """Only a current, lifecycle-valid execution record can reach the port."""

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)

    class TamperingBridge:
        def scope_digest(
            self, _repo_id: str, _mode: str, _paths: tuple[str, ...]
        ) -> str:
            return DIGEST

        def base_admission_id(self) -> str:
            return "admission-one"

        def execute(
            self, *, hive_assignment_callback: object, **_kwargs: object
        ) -> Mapping[str, object]:
            assert callable(hive_assignment_callback)
            return hive_assignment_callback(
                tamper(_admission()),
                {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"},
            )

    result = dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=TamperingBridge(),
        pool_authority_reader=lambda: object(),
        now=NOW,
    )

    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    assert port.calls == []


def test_dispatcher_callback_rejects_a_mismatched_fresh_lease(tmp_path: Path) -> None:
    """The callback independently keeps the executing record's exact lease."""

    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)

    class LeaseDriftBridge:
        def scope_digest(
            self, _repo_id: str, _mode: str, _paths: tuple[str, ...]
        ) -> str:
            return DIGEST

        def base_admission_id(self) -> str:
            return "admission-one"

        def execute(
            self, *, hive_assignment_callback: object, **_kwargs: object
        ) -> Mapping[str, object]:
            assert callable(hive_assignment_callback)
            return hive_assignment_callback(
                _admission(),
                {
                    "state": "held",
                    "held_by_this_server": True,
                    "lease_id": "lease-foreign",
                },
            )

    result = dispatcher.dispatch(
        queen_id="queen-codex-master",
        workpackage=_workpackage(),
        intent=_intent(),
        grant=_grant(),
        selection=_selection(),
        dynamic_inventory=_inventory(),
        planner_input=_planner_input(),
        execution_bridge=LeaseDriftBridge(),
        pool_authority_reader=lambda: object(),
        now=NOW,
    )

    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    assert port.calls == []


def test_dispatcher_persists_exact_d69_binding_before_bridge_and_rehydrates_after_bridge_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "state"))
    control.initialize_task9(now=NOW)
    port = RecordingPoolExecutionPort()
    dispatcher = HiveWorkDispatcher(control, execution_port=port)
    calls = 0
    original = dispatcher_module.plan_queen_assignment_from_selection

    class FailingBridge:
        def scope_digest(
            self, _repo_id: str, _mode: str, _paths: tuple[str, ...]
        ) -> str:
            return DIGEST

        def base_admission_id(self) -> str:
            return "admission-one"

        def execute(self, **_kwargs: object) -> dict[str, object]:
            raise RuntimeError("bridge unavailable")

    def counted_planner(**kwargs: object) -> object:
        nonlocal calls
        calls += 1
        return original(**kwargs)

    monkeypatch.setattr(
        dispatcher_module, "plan_queen_assignment_from_selection", counted_planner
    )

    with pytest.raises(RuntimeError, match="bridge unavailable"):
        dispatcher.dispatch(
            queen_id="queen-codex-master",
            workpackage=_workpackage(),
            intent=_intent(),
            grant=_grant(),
            selection=_selection(),
            dynamic_inventory=_inventory(),
            planner_input=_planner_input(),
            execution_bridge=FailingBridge(),
            pool_authority_reader=lambda: object(),
            now=NOW,
        )

    aggregate = HiveWorkDispatcher(control, execution_port=port).rehydrate(
        "dispatch-one"
    )
    assert calls == 1
    assert aggregate.state == "bound"
    assert aggregate.bound_account_pool_binding == AccountPoolBindingV1(
        "account-one", "dynamic-pool", "openai", "openai_chatgpt"
    )
    assert aggregate.bound_dynamic_pool_digest.startswith("sha256:")
    assert port.calls == []
    with pytest.raises(
        dispatcher_module.HiveWorkDispatcherError, match="duplicate_hive_work_dispatch"
    ):
        dispatcher.dispatch(
            queen_id="queen-codex-master",
            workpackage=_workpackage(),
            intent=_intent(),
            grant=_grant(),
            selection=_selection(),
            dynamic_inventory=_inventory(),
            planner_input=_planner_input(),
            execution_bridge=FailingBridge(),
            pool_authority_reader=lambda: object(),
            now=NOW + timedelta(minutes=1),
        )
    assert calls == 1
