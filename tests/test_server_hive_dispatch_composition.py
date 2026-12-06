"""Simulation coverage for the server-owned, fail-closed Hive composition.

These tests exercise dispatch/admission routing with an in-memory bridge and
stores. They do not prove native process, cgroup, or OS-level execution.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from the_hive import server
from the_hive.admission import (
    AdmissionPriority,
    AdmissionRecord,
    LeaseBinding,
    ResourceBinding,
    ScopeBinding,
    create_admission,
    AdmissionStore,
)
from the_hive.dynamic_pool import (
    AccountPoolBindingV1,
    DynamicPoolInventoryEntryV1,
    DynamicPoolInventoryV1,
)
from the_hive.hive.authority import DelegationGrant
from the_hive.hive.control_plane_store import HiveControlPlaneStore
from the_hive.hive.dispatch import AssignmentIntent, WorkPackage
from the_hive.hive.state import HiveStateStore
from the_hive.hive.types import DispatchPriority, TaskComplexity
from the_hive.selection import SelectionBand, SelectionResult


NOW = datetime(2026, 9, 15, 12, tzinfo=timezone.utc)
DIGEST = "sha256:" + "a" * 64
REQUEST_DIGEST = "sha256:" + "b" * 64


def _workpackage() -> WorkPackage:
    return WorkPackage(
        "workpackage-one", "dispatch-one", "teamlead-one",
        "Persist one product unit", ("src",), ("src/task.py",),
        ("tests pass",), ("pytest",), "teamlead_commit", (),
        {"complexity": "complex"}, state="admission_planned", version=7,
    )


def _intent() -> AssignmentIntent:
    return AssignmentIntent(
        "intent-one", "request-one", "dispatch-one", "workpackage-one",
        "codex-master", "teamlead-one", "grant-one", "spezialistin",
        DispatchPriority.DP1, TaskComplexity.COMPLEX, {"primary_only": True},
        {"mode": "write", "path_count": 1}, "standard", ("decision-one",),
        "sha256:context",
    )


def _grant() -> DelegationGrant:
    return DelegationGrant(
        1, "grant-one", "teamlead-one", "specialist-one", "codex-master",
        "dispatch-one", ("hive.specialist.assign",), ("src",),
        ("src/task.py",), 1, NOW, NOW + timedelta(hours=1), DIGEST,
        REQUEST_DIGEST, "active", 3,
    )


def _selection() -> SelectionResult:
    return SelectionResult("agent-one", "gpt-primary", SelectionBand.SP3, 0)


def _inventory() -> DynamicPoolInventoryV1:
    return DynamicPoolInventoryV1({
        "agent-one": DynamicPoolInventoryEntryV1(
            "account-one", "dynamic-pool", "openai", "openai_chatgpt"
        )
    })


def _planner_input() -> dict[str, object]:
    return {
        "workpackage_id": "workpackage-one", "repo_id": "codex-master",
        "teamlead_principal_id": "teamlead-one",
        "specialist_principal_id": "specialist-one",
        "writer_class_id": "spezialistin", "agent_id": "agent-one",
        "account_key": "account-key", "model_id": "gpt-primary",
        "model_role": "primary", "task_complexity": "complex",
        "scope": ("src",), "write_paths": ("src/task.py",),
        "mode": "enforced", "pilot_enabled": True,
        "account_confirmed": True, "authority_verified": True,
        "repository_verified": True, "scope_verified": True,
        "lease_available": True, "selection_band": "none",
    }


def _admission(*, dispatch_id: str = "dispatch-one", admitted_at: datetime = NOW) -> AdmissionRecord:
    planned = create_admission(
        admission_id="admission-one", request_id="request-one",
        dispatch_id=dispatch_id, workpackage_id="workpackage-one",
        assignment_intent_id="intent-one", repo_id="codex-master",
        principal_id="specialist-one", parent_principal_id="teamlead-one",
        grant_id="grant-one", grant_digest=_grant().binding_digest(),
        work_item_version=7,
        scope=ScopeBinding("write", ("src/task.py",), DIGEST),
        resource=ResourceBinding(
            "agent-one", "account-key", "standard", "gpt-primary", 1,
            AccountPoolBindingV1(
                "account-one", "dynamic-pool", "openai", "openai_chatgpt"
            ),
        ),
        lease_context=LeaseBinding("claimed", "lease-one"),
        priority=AdmissionPriority("DP1", "selection"), now=admitted_at,
    )
    store = AdmissionStore()
    reserved = store.reserve(planned, now=admitted_at)
    checking = store.begin_revalidation(
        reserved.admission_id, expected_revision=reserved.revision, now=admitted_at
    )
    admitted = store.complete_revalidation(
        checking.admission_id, expected_revision=checking.revision,
        valid=True, now=admitted_at,
    )
    return store.begin_execution(
        admitted.admission_id, expected_revision=admitted.revision, now=admitted_at
    )


class _AdmissionBridgeSimulation:
    def __init__(self, admission: AdmissionRecord) -> None:
        self.admission = admission

    def scope_digest(self, repo_id: str, mode: str, paths: tuple[str, ...]) -> str:
        assert (repo_id, mode, paths) == ("codex-master", "write", ("src/task.py",))
        return DIGEST

    def base_admission_id(self) -> str:
        return "admission-one"

    def execute(self, *, plan, pool_authority_reader, hive_assignment_callback):
        assert plan.dispatch_id == "dispatch-one"
        assert callable(pool_authority_reader)
        return hive_assignment_callback(
            self.admission,
            {"state": "held", "held_by_this_server": True, "lease_id": "lease-one"},
        )


def _invoke(control: HiveControlPlaneStore, admission: AdmissionRecord, **kwargs):
    return server.dispatch_server_hive_assignment(
        control_plane=control, queen_id="queen-codex-master",
        workpackage=_workpackage(), intent=_intent(), grant=_grant(),
        selection=_selection(), dynamic_inventory=_inventory(),
        planner_input=_planner_input(), authority_engine=object(),
        repository_registry=object(), admission_id="admission-one",
        lease_context=LeaseBinding("claimed", "lease-one"),
        budget_key="standard", expected_usage_micro=1,
        priority=AdmissionPriority("DP1", "selection"),
        pool_authority_reader=lambda: object(), now=NOW, **kwargs,
    )


def _compose(monkeypatch, tmp_path, admission: AdmissionRecord):
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "hive-state"))
    control.initialize_task9(now=NOW)
    monkeypatch.setattr(
        server, "_build_server_hive_assignment_execution_bridge",
        lambda **_kwargs: _AdmissionBridgeSimulation(admission),
    )
    result = _invoke(control, admission)
    return result, control


def test_server_composer_calls_real_dispatcher_and_keeps_missing_provider_owner_closed(
    tmp_path, monkeypatch
) -> None:
    result, control = _compose(monkeypatch, tmp_path, _admission())

    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    record = control.load_task9()["pool_dispatches"][0]
    assert record["dispatch_id"] == "dispatch-one"
    assert record["state"] == "bridge_returned"
    assert record["scope_digest"] == DIGEST
    assert record["base_admission_id"] == "admission-one"
    assert record["bound_account_pool_binding"]["account_id"] == "account-one"


def test_server_composer_rejects_mismatched_admission_and_duplicate_resume(
    tmp_path, monkeypatch
) -> None:
    result, control = _compose(
        monkeypatch, tmp_path, _admission(dispatch_id="dispatch-other")
    )

    assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
    record = control.load_task9()["pool_dispatches"][0]
    assert record["dispatch_id"] == "dispatch-one"
    assert record["state"] == "bridge_returned"

    # A new owner instance cannot silently treat the persisted dispatch as a
    # fresh resume; restart/resume needs a provider-owned execution binding.
    from the_hive.hive.work_dispatcher import HiveWorkDispatcherError

    with pytest.raises(HiveWorkDispatcherError, match="duplicate_hive_work_dispatch"):
        _invoke(control, _admission())


@pytest.mark.parametrize("case", ["match", "wrong_dispatch", "expired"])
def test_server_composer_binds_the_native_effect_to_the_persisted_assignment(
    tmp_path, monkeypatch, case,
) -> None:
    """Preparing a native launch must not bypass the stored assignment binding."""
    now = datetime.now(timezone.utc)
    admission = _admission(
        dispatch_id="dispatch-other" if case == "wrong_dispatch" else "dispatch-one",
        admitted_at=NOW if case == "expired" else now,
    )
    control = HiveControlPlaneStore(HiveStateStore(tmp_path / "hive-state"))
    control.initialize_task9(now=NOW)
    def bridge(**kwargs):
        assert kwargs["authority_capability"] == "hive.task.execute"
        return _AdmissionBridgeSimulation(admission)

    monkeypatch.setattr(server, "_build_server_hive_assignment_execution_bridge", bridge)
    starts = []

    def effect(admission, lease, **options):
        starts.append((admission.dispatch_id, lease["lease_id"], options))
        return {"status": "started"}

    monkeypatch.setattr(server, "_start_admitted_native_codex_assignment", effect)
    identity = tmp_path.stat()
    target = server._NativeCodexAssignmentTarget(
        "agent-one", "account-key", "gpt-primary", (identity.st_dev, identity.st_ino),
        server.WorktreeBinding(
            "repo:1:2", tmp_path, tmp_path / "common.git",
            identity.st_dev, identity.st_ino, 1,
        ),
        "a" * 64,
    )
    result = _invoke(control, admission, native_start=server._NativeCodexAssignmentStart(
        target=target, prompt="Bound canary", reasoning_effort="high",
    ))
    if case != "match":
        assert result == {"allowed": False, "reason_code": "pool_execution_unavailable"}
        assert not starts
    else:
        assert result == {"status": "started"}
        assert starts == [("dispatch-one", "lease-one", {
            "target": target, "prompt": "Bound canary", "reasoning_effort": "high",
            "agent_class": "spezialistin", "enter_effect": None,
        })]
