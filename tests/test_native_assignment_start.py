"""Verify the boundary between assignment admission and the native launch."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from the_hive import admission_runtime, server
from the_hive.admission import (
    AdmissionPriority,
    AdmissionState,
    LeaseBinding,
    ResourceBinding,
    ScopeBinding,
    create_admission,
)


@pytest.mark.parametrize("case", ["match", "wrong_lease", "no_execution", "non_native"])
def test_native_assignment_runs_only_under_the_exact_claimed_lease(
    monkeypatch, tmp_path, case
):
    """A swapped lease must never reach the same native launcher as a valid one."""
    now = datetime.now(timezone.utc)
    planned = create_admission(
        admission_id="admission-one", request_id="request-one",
        dispatch_id="dispatch-one", workpackage_id="workpackage-one",
        assignment_intent_id="assignment-one", repo_id="codex-master",
        principal_id="specialist-one", parent_principal_id="teamlead-one",
        grant_id="grant-one", grant_digest="sha256:" + "1" * 64,
        work_item_version=1,
        scope=ScopeBinding("write", ("src/task.py",), "sha256:" + "2" * 64),
        resource=ResourceBinding("a1", "account-one", "standard", "gpt-6-sol", 0),
        lease_context=LeaseBinding("claimed", "claim-one"),
        priority=AdmissionPriority("DP1", "selection"), now=now,
    )
    pending = planned
    for state in (AdmissionState.RESERVED, AdmissionState.REVALIDATING,
                  AdmissionState.ADMITTED, AdmissionState.EXECUTING):
        pending = pending.advance(state, now=now)
    owner = admission_runtime.ServerAdmissionRuntime.__new__(
        admission_runtime.ServerAdmissionRuntime
    )
    home = tmp_path / "pool" / "a1"
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", home.parent)
    descriptor = SimpleNamespace(
        agent_id="a1", home=home, enabled=True,
        runner=(server.RunnerKind.GEMINI_CLI if case == "non_native"
                else server.RunnerKind.CODEX_CLI),
        provider=server.Provider.OPENAI_CHATGPT,
    )
    monkeypatch.setattr(server, "current_agent_inventory",
                        lambda: SimpleNamespace(agents={"a1": descriptor}))
    launcher = Mock(return_value={"status": "started"})
    monkeypatch.setattr(server, "_start_agent_unlocked", launcher)
    fresh_lease = {
        "state": "held", "held_by_this_server": True,
        "lease_id": "claim-other" if case == "wrong_lease" else "claim-one",
    }
    token = admission_runtime._EXECUTION.set(
        None if case == "no_execution" else (owner, pending)
    )
    try:
        start = server._start_admitted_native_codex_assignment
        args = dict(cwd=tmp_path, prompt="Bound canary", reasoning_effort="high",
                    agent_class="spezialistin")
        if case != "match":
            with pytest.raises(server.AgentError):
                start(pending, fresh_lease, **args)
            launcher.assert_not_called()
        else:
            assert start(pending, fresh_lease, **args)["status"] == "started"
            launcher.assert_called_once_with(
                "a1", str(tmp_path), "Bound canary", lease=fresh_lease,
                model="gpt-6-sol", model_reasoning_effort="high",
                agent_class="spezialistin",
            )
    finally:
        admission_runtime._EXECUTION.reset(token)
