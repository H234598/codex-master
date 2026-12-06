"""Verify the boundary between assignment admission and the native launch."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import tomllib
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
from the_hive.dynamic_pool import AccountPoolBindingV1
from the_hive.usage_snapshot import AccountUsageEvidenceV2, CurrentQuotaV2, PoolAuthorityV2, UsageEvidenceV2


@pytest.mark.parametrize(
    "case", ["match", "wrong_lease", "no_execution", "non_native", "changed_home",
             "changed_account", "borrowed_pool"]
)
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
        resource=ResourceBinding(
            "a1", "account-one", "standard", "gpt-6-sol", 0,
            AccountPoolBindingV1(
                "account-other" if case == "borrowed_pool" else "account-one",
                "dynamic-pool", "openai", "openai_chatgpt",
            ),
        ),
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
    home.mkdir(mode=0o700, parents=True)
    home_stat = home.stat()
    tree = tmp_path / "worktree"
    tree.mkdir()
    tree_stat = tree.stat()
    target = server._NativeCodexAssignmentTarget(
        agent_id="a1", account_key="account-one", model_id="gpt-6-sol",
        home_identity=(home_stat.st_dev, home_stat.st_ino),
        worktree=server.WorktreeBinding(
            "repo:1:2", tree, tmp_path / "common.git",
            tree_stat.st_dev, tree_stat.st_ino, 1,
        ),
    )
    if case == "changed_home":
        home.rename(home.with_name("retained"))
        home.mkdir(mode=0o700)
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", home.parent)
    descriptor = SimpleNamespace(
        agent_id="a1", home=home, enabled=True,
        runner=(server.RunnerKind.GEMINI_CLI if case == "non_native"
                else server.RunnerKind.CODEX_CLI),
        provider=server.Provider.OPENAI_CHATGPT,
        account_id="another-account" if case == "changed_account" else "account-one",
        model="gpt-6-sol",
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
        args = dict(target=target, prompt="Bound canary", reasoning_effort="high",
                    agent_class="spezialistin")
        if case != "match":
            with pytest.raises(server.AgentError):
                start(pending, fresh_lease, **args)
            launcher.assert_not_called()
        else:
            assert start(pending, fresh_lease, **args)["status"] == "started"
            launcher.assert_called_once_with(
                "a1", str(tree), "Bound canary", lease=fresh_lease,
                model="gpt-6-sol", model_reasoning_effort="high",
                agent_class="spezialistin", native_target=target,
            )
    finally:
        admission_runtime._EXECUTION.reset(token)


def test_native_launcher_rechecks_bound_worktree_before_touching_home(monkeypatch, tmp_path):
    pool, cwd = tmp_path / "pool", tmp_path / "worktree"
    home = pool / "a1"
    home.mkdir(mode=0o700, parents=True)
    pool.chmod(0o700)
    cwd.mkdir()
    home_stat, tree_stat = home.stat(), cwd.stat()
    expected = server.WorktreeBinding(
        "repo:1:2", cwd, tmp_path / "common.git",
        tree_stat.st_dev, tree_stat.st_ino, 1,
    )
    target = server._NativeCodexAssignmentTarget(
        "a1", "account-one", "gpt-6-sol", (home_stat.st_dev, home_stat.st_ino), expected,
    )
    descriptor = SimpleNamespace(
        agent_id="a1", home=home, runner=server.RunnerKind.CODEX_CLI,
        account_id="account-one", model="gpt-6-sol",
    )
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", pool)
    monkeypatch.setattr(server, "canonical_agent_id", lambda agent: agent)
    monkeypatch.setattr(server, "current_agent_inventory",
                        lambda: SimpleNamespace(agents={"a1": descriptor}))
    monkeypatch.setattr(server, "_ollama_descriptor", lambda _agent: None)
    monkeypatch.setattr(server, "ensure_state", lambda: None)
    monkeypatch.setattr(server, "require_fleet_recovery_ready", lambda *_args: None)
    monkeypatch.setattr(server, "agent_config", lambda _agent: {
        "home": home, "runner": home / "codex", "session": "fixture",
    })
    monkeypatch.setattr(server, "_require_managed_codex_daemon_free", lambda *_args: None)
    monkeypatch.setattr(server, "_managed_codex_wrapper_snapshot", lambda *_args: object())
    monkeypatch.setattr(server, "_managed_codex_configured_binary", lambda *_args, **_kw: None)
    monkeypatch.setattr(server, "tmux_alive", lambda *_args: False)
    monkeypatch.setattr(server, "_service_tier_for_agent",
                        lambda _agent: pytest.fail("replacement passed before effect"))
    monkeypatch.setattr(admission_runtime, "current_native_execution", lambda: (
        object(), SimpleNamespace(repo_id="codex-master",
                                  resource=SimpleNamespace(agent_id="a1", model_id="gpt-6-sol")),
    ))
    monkeypatch.setattr(server.ResourceGateRuntime, "native_start_binding",
                        lambda *_args: replace(expected, inode=expected.inode + 1))
    runtime = server.ResourceGateRuntime(
        state=None, expected_boot_id="fixture", now_utc=lambda: None,
        monotonic_ns=lambda: 0, cgroup_profile=None, cgroup_adapter=None,
    )
    token = server._RESOURCE_GATE_RUNTIME.set(runtime)
    try:
        with pytest.raises(server.AgentError, match="native_assignment_worktree_changed"):
            server._start_agent_unlocked("a1", cwd=str(cwd), model="gpt-6-sol", native_target=target)
    finally:
        server._RESOURCE_GATE_RUNTIME.reset(token)


def test_native_scoped_argv_cannot_inherit_full_access(tmp_path):
    cwd = tmp_path / "worktree"
    allowed = cwd / 'with space and "quotes".dir'
    allowed.mkdir(parents=True)
    argv = server._native_assignment_scope_args(
        cwd, ("with space and \"quotes\".dir",),
        ["--no-daemon", "--model", "gpt-6-luna", "--yolo", "-s", "danger-full-access", "--search"],
    )
    assert argv[:3] == ["--no-daemon", "--model", "gpt-6-luna"]
    assert "--yolo" not in argv and "danger-full-access" not in argv
    settings = {}
    for index, value in enumerate(argv):
        if value == "-c":
            settings.update(tomllib.loads(argv[index + 1]))
    profile = settings["permissions"][settings["default_permissions"]]
    assert profile["extends"] == ":read-only"
    assert profile["filesystem"] == {str(allowed): "write"}
    assert settings["approval_policy"] == "never"


@pytest.mark.parametrize("kind", ["escape", "symlink", "single_file"])
def test_native_scope_does_not_turn_an_unsupported_path_into_a_directory_grant(tmp_path, kind):
    cwd = tmp_path / "worktree"
    cwd.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    if kind == "symlink":
        (cwd / "leaf").symlink_to(foreign, target_is_directory=True)
    elif kind == "single_file":
        (cwd / "leaf").write_text("exact file")
    requested = "../foreign" if kind == "escape" else "leaf"
    with pytest.raises(server.AgentError):
        server._native_assignment_scope_args(
            cwd, (requested,), ["--no-daemon", "--yolo", "-s", "danger-full-access", "--search"],
        )


@pytest.mark.parametrize("case", ["match", "direct", "borrowed_quota"])
def test_native_start_preparation_reads_only_the_bound_queens_home(
    monkeypatch, tmp_path, case,
):
    """Direct callers must not be able to prepare an owner-bound native start."""
    home = tmp_path / "pool" / "a1"
    home.mkdir(mode=0o700, parents=True)
    cwd = tmp_path / "tree"
    cwd.mkdir()
    home_id, tree = home.stat(), cwd.stat()
    binding = server.WorktreeBinding(
        "repo:1:2", cwd, tmp_path / "common.git", tree.st_dev, tree.st_ino, 1,
    )
    descriptor = SimpleNamespace(
        agent_id="a1", home=home, enabled=True, account_id="account-one", model="gpt-6-luna",
        provider=server.Provider.OPENAI_CHATGPT, runner=server.RunnerKind.CODEX_CLI,
    )
    selector = Mock(return_value=SimpleNamespace(agents={"a1": descriptor}))
    monkeypatch.setattr(server, "current_agent_inventory", selector)
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", home.parent)
    monkeypatch.setattr(server, "_require_managed_codex_daemon_free", lambda *_args: None)
    monkeypatch.setattr(server, "agent_auth_status", lambda *_args, **_kw: {"authenticated": True})
    checked_model = Mock()
    monkeypatch.setattr(server, "_require_model_runner_admission", checked_model)
    monkeypatch.setattr(server.ResourceGateRuntime, "native_start_binding", lambda *_args: binding)
    then = datetime.now(timezone.utc) - timedelta(seconds=1)
    quota = CurrentQuotaV2(then, then + timedelta(minutes=5), 50.0)
    row = AccountUsageEvidenceV2(
        "another-account" if case == "borrowed_quota" else "account-one", (), (), (), quota,
    )
    evidence = UsageEvidenceV2((row,), "partial", then, then, (
        PoolAuthorityV2("account-one", "pool-one", "openai", ("binding",), ("luna",),
                        True, False, False, "high", "xhigh"),
    ))
    monkeypatch.setattr(server, "read_usage_evidence_v2", lambda **_kwargs: evidence)
    monkeypatch.setattr(server, "master_tool_access_status", lambda: {
        "authorized": True, "principal_class": "koenigin",
    })
    from the_hive import native_owner_dispatch
    monkeypatch.setattr(native_owner_dispatch, "current_native_owner", lambda: SimpleNamespace(
        registrar=SimpleNamespace(codex_payload=object()),
    ))
    runtime = server.ResourceGateRuntime(
        state=None, expected_boot_id="fixture", now_utc=lambda: None,
        monotonic_ns=lambda: 0, cgroup_profile=None, cgroup_adapter=None,
        hive_runtime=SimpleNamespace(principals=SimpleNamespace(list=lambda: (
            SimpleNamespace(principal_id="queen-codex-master", class_id="koenigin",
                            repo_id="codex-master", state="active"),
        ))),
    )
    requester = server._SUPERVISED_MCP_REQUESTER.set(
        None if case == "direct" else (object(), object())
    )
    owner = server._RESOURCE_GATE_RUNTIME.set(runtime)
    try:
        options = dict(repo_id="codex-master", agent="a1", cwd=cwd,
                       prompt="Canary", reasoning_effort="high")
        prepare = server._prepare_native_codex_assignment_start
        if case == "match":
            queen, start, inventory = prepare(**options)
            assert queen == "queen-codex-master"
            assert start.target.home_identity == (home_id.st_dev, home_id.st_ino)
            assert start.target.worktree == binding
            assert inventory.entry_for("a1").account_id == "account-one"
            checked_model.assert_called_once_with("a1", "gpt-6-luna", descriptor=descriptor, evidence=evidence)
        else:
            reason = "native_assignment_queen_required" if case == "direct" else "native_assignment_quota_unavailable"
            with pytest.raises(server.AgentError, match=reason):
                prepare(**options)
            checked_model.assert_not_called()
        assert selector.call_count == int(case != "direct")
    finally:
        server._RESOURCE_GATE_RUNTIME.reset(owner)
        server._SUPERVISED_MCP_REQUESTER.reset(requester)
