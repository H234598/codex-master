"""Verify the boundary between assignment admission and the native launch."""

from dataclasses import replace
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os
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
from the_hive.fleet_codex_system_cache import CodexSystemCacheProof
from the_hive.native_original import NativeBindingError
from the_hive.queen_role import QueenProcessBinding
from the_hive.usage_snapshot import AccountUsageEvidenceV2, CurrentQuotaV2, PoolAuthorityV2, UsageEvidenceV2


def test_isolated_queen_cannot_request_a_native_start_for_another_repository(monkeypatch, tmp_path):
    requester = object()
    home = tmp_path / "Queens/Queen1/codex-home"
    bound = QueenProcessBinding("queen-other", "other", "GPT1", "resume-fixture",
                                "019b2a1c-2236-7d70-8519-57851144d16c")
    monkeypatch.setattr(server, "active_codex_home_path", lambda: home)
    monkeypatch.setattr(server, "_is_isolated_queen_home", lambda current: current == home)
    monkeypatch.setattr(server, "master_tool_access_status", lambda: {"authorized": True, "principal_class": "koenigin"})
    monkeypatch.setattr(server, "_queen_process_role_for_mcp", lambda current, peer: bound if (current, peer) == (home, requester) else None)
    token = server._SUPERVISED_MCP_REQUESTER.set(requester)
    try:
        with pytest.raises(server.AgentError, match="native_assignment_queen_project_unbound"):
            server._native_assignment_queen("codex-master")
    finally:
        server._SUPERVISED_MCP_REQUESTER.reset(token)


def test_protected_start_checks_the_refreshed_cache_against_the_launch_payload(
    monkeypatch, tmp_path,
):
    native = "64551dbab93e744827a5d92c3ec5387d0df1fa0551b7350096c25e711bb4b4e6"
    refreshed = "f441654060e0bf12765d35f4adfeea91be593317e008657224ac9c86f7cfda8d"
    prior = "1b21bd2c4272569d19125c30345e6b63f90bf4a04fe00e1eece6d81fd7e8ef60"
    home = tmp_path / "q2"
    home.mkdir(mode=0o700)
    agent = SimpleNamespace(agent_id="q2", home=home)
    checked = Mock()
    proof = CodexSystemCacheProof(native, refreshed, frozenset({prior}))
    payload = SimpleNamespace(sha256=native, cache_proof=proof, checked_stat=checked)
    observed = Mock()
    monkeypatch.setattr(server, "codex_system_cache_digest", observed)
    monkeypatch.setattr(server, "native_codex_payload_digest", lambda _fd: native)
    unwanted_wrapper_lookup = Mock(side_effect=AssertionError("stock wrapper consulted"))
    monkeypatch.setattr(server, "_managed_codex_wrapper_snapshot", unwanted_wrapper_lookup)

    home_fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # The same Home must be admitted before the first protected launch and
        # again after Codex replaces its previously attested cache.
        for digest in (prior, refreshed):
            observed.return_value = digest
            with server._fleet_attested_codex_cache(home_fd, agent, protected_payload=payload) as roots:
                assert roots == frozenset({"skills/.system"})
            server._fleet_revalidate_start_codex_cache(agent, home.stat(), home_fd, proof=proof)
        assert checked.call_count == 4
        unwanted_wrapper_lookup.assert_not_called()

        payload.cache_proof = None
        with pytest.raises(server.AgentError, match="fleet_home_content_invalid"):
            with server._fleet_attested_codex_cache(home_fd, agent, protected_payload=payload):
                pytest.fail("unattested new tree was declared opaque")

        payload.cache_proof = proof
        checked.side_effect = [None, NativeBindingError("native_codex_payload_binding")]
        with pytest.raises(server.AgentError, match="fleet_home_content_invalid"):
            with server._fleet_attested_codex_cache(home_fd, agent, protected_payload=payload):
                pass
    finally:
        os.close(home_fd)


@pytest.mark.parametrize(
    "case", ["match", "wrong_lease", "no_execution", "non_native", "changed_home",
             "changed_account", "borrowed_pool", "changed_auth"]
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
        auth_sha256=sha256(b"fixture credential").hexdigest(),
    )
    if case == "changed_home":
        home.rename(home.with_name("retained"))
        home.mkdir(mode=0o700)
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", home.parent)
    auth_profiles = tmp_path / "usage"
    account_home = auth_profiles / "account-one" / "codex-home"
    account_home.mkdir(parents=True)
    (account_home / "auth.json").write_text("fixture credential")
    (account_home / "auth.json").chmod(0o600)
    (home / "auth.json").write_text("different" if case == "changed_auth" else "fixture credential")
    (home / "auth.json").chmod(0o600)
    monkeypatch.setattr(server, "CODEX_USAGE_PROFILES_ROOT", auth_profiles)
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
        enter_effect = Mock()
        args = dict(target=target, prompt="Bound canary", reasoning_effort="high",
                    agent_class="spezialistin", enter_effect=enter_effect)
        if case != "match":
            with pytest.raises(server.AgentError):
                start(pending, fresh_lease, **args)
            launcher.assert_not_called()
            enter_effect.assert_not_called()
        else:
            assert start(pending, fresh_lease, **args)["status"] == "started"
            enter_effect.assert_not_called()
            launcher.assert_called_once_with(
                "a1", str(tree), "Bound canary", lease=fresh_lease,
                model="gpt-6-sol", model_reasoning_effort="high",
                agent_class="spezialistin", native_target=target,
                native_enter_effect=enter_effect,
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
        sha256(b"fixture credential").hexdigest(),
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


@pytest.mark.parametrize("kind", ["escape", "symlink"])
def test_native_scope_does_not_turn_an_unsupported_path_into_a_directory_grant(tmp_path, kind):
    cwd = tmp_path / "worktree"
    cwd.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    if kind == "symlink":
        (cwd / "leaf").symlink_to(foreign, target_is_directory=True)
    requested = "../foreign" if kind == "escape" else "leaf"
    with pytest.raises(server.AgentError):
        server._native_assignment_scope_args(
            cwd, (requested,), ["--no-daemon", "--yolo", "-s", "danger-full-access", "--search"],
        )


def test_existing_write_tool_routes_only_an_explicit_native_assignment(monkeypatch, tmp_path):
    """The native request cannot fall back to the legacy unscoped writer."""
    route = Mock(return_value={"status": "started"})
    monkeypatch.setattr(server, "_execute_native_write_assignment", route, raising=False)
    monkeypatch.setattr(server, "single_agent_id", lambda agent, _tool: agent)
    legacy = Mock(side_effect=server.AgentError("legacy_writer"))
    monkeypatch.setattr(server, "_headless_descriptor", lambda _agent: None)
    monkeypatch.setattr(server, "call_agent_lifecycle", legacy)
    request = {
        "agent": "a1", "task": "Bound assignment", "scope": ["src"],
        "write_paths": ["src"], "reasoning_effort": "high",
        "native_assignment": {"repo_id": "codex-master", "cwd": str(tmp_path)},
    }
    assert server.call_validated_tool("agent_assign_write", request, principal_class="koenigin") == {
        "status": "started"
    }
    route.assert_called_once_with("a1", request)
    invalid_requests = (
        ({"native_assignment": {"repo_id": "codex-master"}}, "native_assignment.cwd is required"),
        ({"native_assignment": {"repo_id": "codex-master", "cwd": 1}}, "must be a string"),
        ({"native_assignment": request["native_assignment"] | {"override": True}}, "unknown field"),
        ({"enter": True}, "native_assignment_request_invalid"),
        ({"scope": []}, "native_assignment_request_invalid"),
    )
    for invalid, message in invalid_requests:
        with pytest.raises(server.AgentError, match=message):
            server.call_validated_tool("agent_assign_write", request | invalid, principal_class="koenigin")
    legacy.assert_not_called()
    request.pop("native_assignment")
    with pytest.raises(server.AgentError, match="legacy_writer"):
        server.call_validated_tool("agent_assign_write", request, principal_class="koenigin")
    route.assert_called_once()


@pytest.mark.parametrize("outcome", [
    "escape", "started", "audit_unconfirmed", "before_callback", "denied",
    "replaced_lease", "after_callback",
])
def test_native_ingress_binds_the_grant_before_forwarding_existing_lease(monkeypatch, tmp_path, outcome):
    from the_hive.dynamic_pool import AccountPoolBindingV1, DynamicPoolInventoryEntryV1, DynamicPoolInventoryV1
    from the_hive.hive.admission import create_assignment_admission
    from the_hive.hive.work_dispatcher import HiveWorkDispatcher
    from the_hive.hive.authority import AuthorityContext, AuthorityEngine
    from the_hive.hive.events import HiveEventStore
    from the_hive.hive.principals import Principal, PrincipalRegistry
    from the_hive.hive.repositories import RepositoryBinding, RepositoryRegistry
    from the_hive.hive.state import HiveStateStore

    root = tmp_path / "repo"
    cwd = tmp_path / "tree"
    for location in (root, cwd):
        (location / "src").mkdir(parents=True)
    identities = cwd.stat()
    target = server._NativeCodexAssignmentTarget(
        "a1", "account-one", "gpt-6-luna", (123, 456),
        server.WorktreeBinding(
            "repo:1:2", cwd, tmp_path / "common.git",
            identities.st_dev, identities.st_ino, 1,
        ),
        "a" * 64,
    )
    start = server._NativeCodexAssignmentStart(target, "Canary", "high")
    inventory = DynamicPoolInventoryV1({
        "a1": DynamicPoolInventoryEntryV1("account-one", "pool", "openai", "openai_chatgpt")
    })
    state = HiveStateStore(tmp_path / "state")
    principals = PrincipalRegistry(state)
    digest = "sha256:" + "1" * 64
    principals.create(Principal("god", "gottbiene", None, "godbee", "global", None, "active", digest, 1))
    principals.create(Principal(
        "queen-codex-master", "koenigin", "god", "queen", "repository", "codex-master", "active", digest, 1,
    ))
    repositories = RepositoryRegistry([
        RepositoryBinding("codex-master", "https://github.com/example/repo.git", root, "main", digest),
    ])
    authority = AuthorityEngine(AuthorityContext(principals, repositories, {
        "teamlead": frozenset({"hive.workpackage.assign"}),
        "specialist": frozenset({"hive.task.execute"}),
    }), state=state)
    hive = SimpleNamespace(state=state, principals=principals, repositories=repositories,
                           authority=authority, events=HiveEventStore(state))
    runtime = server.ResourceGateRuntime(
        state=state, expected_boot_id="fixture", now_utc=lambda: None,
        monotonic_ns=lambda: 0, cgroup_profile=None, cgroup_adapter=None, hive_runtime=hive,
    )
    monkeypatch.setattr(server, "_resource_gate_composer_scope", lambda: nullcontext())
    monkeypatch.setattr(server, "_optional_agent_owner_prefix", lambda: nullcontext(True))
    monkeypatch.setattr(server, "agent_lifecycle_lock", lambda _agent: nullcontext())
    monkeypatch.setattr(server, "_prepare_native_codex_assignment_start",
                        lambda **_options: ("queen-codex-master", start, inventory))
    monkeypatch.setattr(server, "agent_config", lambda _agent: {"session": "fixture"})
    monkeypatch.setattr(server, "tmux_alive", lambda _session: False)
    monkeypatch.setattr(server, "agent_home_process_summary", lambda _agent: {"process_count": 0})
    fresh_lease = {
        "state": "held", "held_by_this_server": True, "lease_id": "claim-one",
    }
    lease_now = Mock(side_effect=lambda *_args, **_kw: (
        (fresh_lease | {"lease_id": "claim-other"}) if claimed and outcome == "replaced_lease"
        else fresh_lease if claimed else {"state": "unclaimed"}
    ))
    monkeypatch.setattr(server, "agent_lease_status", lease_now)
    release = Mock()
    monkeypatch.setattr(server, "_release_agent_unlocked", release)
    monkeypatch.setattr(server, "require_fleet_recovery_ready", lambda _operation: None)
    monkeypatch.setattr(server, "require_resource_capacity_preflight", lambda **_kw: None)
    claimed = False

    def claim_one(_agent):
        nonlocal claimed
        claimed = True
        return {"status": "claimed", "lease": fresh_lease}

    claim = Mock(side_effect=claim_one)
    monkeypatch.setattr(server, "_claim_agent_unlocked", claim)
    def native_effect(*_args, **options):
        # Stand in for the real start after admission validation.
        if options.get("enter_effect") is not None:
            options["enter_effect"]()
        if outcome == "after_callback":
            raise RuntimeError("simulated launch failure")
        result = {"status": "started", "lease": "private-value"}
        if outcome == "audit_unconfirmed":
            result["assignment_audit"] = "unconfirmed"
        return result

    launch = Mock(side_effect=native_effect)
    monkeypatch.setattr(server, "_start_admitted_native_codex_assignment", launch)

    def build_bridge(**payload):
        work, intent, grant = payload["workpackage"], payload["intent"], payload["grant"]
        assert work.dispatch_id == intent.dispatch_id == grant.dispatch_id
        assert work.write_paths == grant.write_paths == ("src",)
        assert principals.assignment_dispatch(grant.subject_principal_id) == work.dispatch_id
        assert authority.validate_grant(
            grant.grant_id, subject_principal_id=grant.subject_principal_id,
            repo_id="codex-master", dispatch_id=work.dispatch_id,
            scope=("src",), write_paths=("src",), capability="hive.task.execute",
        ).allowed
        assert payload["lease_context"] == LeaseBinding("claimed", "claim-one")
        def execute(*, plan, pool_authority_reader, hive_assignment_callback):
            assert plan.account_pool_binding == AccountPoolBindingV1(
                "account-one", "pool", "openai", "openai_chatgpt",
            )
            assert plan.dispatch_id == work.dispatch_id
            record = create_assignment_admission(
                plan=plan, workpackage=work, intent=intent, grant=grant,
                authority=authority, repositories=repositories,
                admission_id=payload["admission_id"], lease_context=payload["lease_context"],
                budget_key=payload["budget_key"], expected_usage_micro=payload["expected_usage_micro"],
                priority=payload["priority"], now=grant.issued_at_utc,
                capability=payload["authority_capability"],
            )
            assert record.resource.agent_id == target.agent_id
            assert record.lease_context == LeaseBinding("claimed", "claim-one")
            if outcome in {"before_callback", "replaced_lease"}:
                raise RuntimeError("simulated admission denial")
            if outcome == "denied":
                return {"result": {"allowed": False, "reason_code": "simulated_denial"}}
            for phase in (
                AdmissionState.RESERVED, AdmissionState.REVALIDATING,
                AdmissionState.ADMITTED, AdmissionState.EXECUTING,
            ):
                record = record.advance(phase, now=grant.issued_at_utc)
            return {"result": hive_assignment_callback(record, fresh_lease)}

        return SimpleNamespace(
            base_admission_id=lambda: payload["admission_id"],
            scope_digest=repositories.scope_digest,
            execute=execute,
        )

    forwarded = Mock(side_effect=build_bridge)
    monkeypatch.setattr(server, "_build_server_hive_assignment_execution_bridge", forwarded)
    request = {
        "agent": "a1", "task": "Canary", "scope": ["src"],
        "write_paths": ["../outside" if outcome == "escape" else "src"], "reasoning_effort": "high",
        "native_assignment": {"repo_id": "codex-master", "cwd": str(cwd)},
    }
    token = server._RESOURCE_GATE_RUNTIME.set(runtime)
    try:
        if outcome == "escape":
            with pytest.raises(server.AgentError, match="native_assignment_scope_denied"):
                server._execute_native_write_assignment("a1", request)
            claim.assert_not_called()
            forwarded.assert_not_called()
            release.assert_not_called()
            assert authority.public_grants() == ()
        elif outcome in {"before_callback", "replaced_lease"}:
            with pytest.raises(RuntimeError, match="simulated admission denial"):
                server._execute_native_write_assignment("a1", request)
            claim.assert_called_once_with("a1")
            launch.assert_not_called()
            if outcome == "before_callback":
                release.assert_called_once_with("a1")
            else:
                release.assert_not_called()
        else:
            result = server._execute_native_write_assignment("a1", request)
            expected = "started" if outcome in {"started", "audit_unconfirmed"} else "not_started"
            assert result["status"] == expected
            assert result.get("assignment_audit") == ("unconfirmed" if outcome == "audit_unconfirmed" else None)
            assert "lease" not in result
            if outcome == "denied":
                launch.assert_not_called()
                release.assert_called_once_with("a1")
            else:
                launch.assert_called_once()
                release.assert_not_called()
            claim.assert_called_once_with("a1")
            forwarded.assert_called_once()
            from the_hive.hive.control_plane_store import HiveControlPlaneStore

            persisted = HiveWorkDispatcher(HiveControlPlaneStore(state)).rehydrate(result["dispatch_id"])
            assert persisted.state == "bridge_returned"
            assert persisted.bound_account_pool_binding.account_id == "account-one"
    finally:
        server._RESOURCE_GATE_RUNTIME.reset(token)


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
    auth_profiles = tmp_path / "usage"
    account_home = auth_profiles / "account-one" / "codex-home"
    account_home.mkdir(parents=True)
    for auth in (account_home / "auth.json", home / "auth.json"):
        auth.write_text("fixture credential")
        auth.chmod(0o600)
    monkeypatch.setattr(server, "CODEX_USAGE_PROFILES_ROOT", auth_profiles)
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


def test_native_started_dispatch_is_visible_to_wait_without_reusing_previous_id(monkeypatch):
    start_time = "2026-12-06T18:55:00+00:00"
    previous = {"assignment_id": "older", "created_at_utc": "2026-12-06T18:53:00+00:00"}
    current = {"native_assignment_id": "dispatch-new", "started_at_utc": start_time}
    seen = Mock()
    monkeypatch.setattr(server, "record_assignment", seen)
    assert server._record_started_native_assignment("a1", current, "gpt-6-luna", "low")
    row = seen.call_args.args[0]
    seen.side_effect = OSError("audit write unavailable")
    assert not server._record_started_native_assignment("a1", current, "gpt-6-luna", "low")
    assert row["assignment_id"] == "dispatch-new"
    assert row["created_at_utc"] == current["started_at_utc"]
    assert row["model_reasoning_effort"] == "low"
    assert row["role"] == "arbeitsbiene"
    assert server._assignment_for_native_session(current, previous) is None
    assert server._assignment_for_native_session(current, row) == row
    assert server._assignment_for_native_session({}, previous) == previous

    monkeypatch.setattr(server, "canonical_agent_id", lambda agent: agent)
    monkeypatch.setattr(server, "read_meta", lambda _agent: current)
    monkeypatch.setattr(server, "list_assignments", lambda *_args: {"records": [previous]})
    sent = Mock(return_value={})
    monkeypatch.setattr(server, "send_agent", sent)
    report = server._request_agent_report_unlocked("a1", lease={"state": "held"})
    assert report["assignment_id"] is None
    assert report["result_tool"] is None
    assert sent.call_args.kwargs["report_assignment_id"] is None
    later = previous | {"created_at_utc": "2026-12-06T18:56:00+00:00"}
    assert server._assignment_for_native_session(current, later) == later

    monkeypatch.setattr(server, "canonical_agent_id", lambda agent: agent)
    monkeypatch.setattr(server, "_headless_descriptor", lambda _agent: None)
    monkeypatch.setattr(server, "wait_terminal_status", lambda *_args: "activity_observed")
    status = Mock(return_value={"last_assignment": server._assignment_for_native_session(current, previous)})
    monkeypatch.setattr(server, "status_agent", status)
    assert server.wait_agent("a1", timeout_seconds=0)["assignment_id"] is None
    status.return_value = {"last_assignment": server._assignment_for_native_session(current, row)}
    result = server.wait_agent("a1", timeout_seconds=0)
    assert result["assignment_id"] == "dispatch-new"
    assert result["result_tool"] == "agent_assignment_report"


@pytest.mark.parametrize(("project_name", "declared_path"), [
    ("project", "literal*.txt"), ("project", "literal?.txt"),
    ("project", "literal[0].txt"), ("project[0]", "literal.txt"),
])
def test_native_write_root_rejects_paths_codex_treats_as_globs(tmp_path, project_name, declared_path):
    project = tmp_path / project_name
    project.mkdir()
    (project / declared_path).touch()
    with pytest.raises(server.AgentError, match="native_assignment_filesystem_path_invalid"):
        server._native_assignment_write_roots(project, (declared_path,))


def test_native_write_root_binding_denies_replacement_at_each_recheck(tmp_path):
    project = tmp_path / "project"
    owned = project / "src" / "generated"
    owned.mkdir(parents=True)
    project_stat = project.stat()
    target = server._NativeCodexAssignmentTarget(
        "a1", "account-one", "gpt-6-luna", (4, 9),
        server.WorktreeBinding(
            "repo:1:2", project, tmp_path / "common.git",
            project_stat.st_dev, project_stat.st_ino, 1,
        ),
        "a" * 64,
    )
    captured = server._native_assignment_write_roots(project, ("src/generated",))
    expected = owned.stat()
    assert captured == ((str(owned), expected.st_dev, expected.st_ino, "directory"),)
    bound = replace(target, write_roots=captured)
    bound.require_matching_write_roots(("src/generated",))

    owned.rename(owned.with_name("previous"))
    owned.mkdir()
    with pytest.raises(server.AgentError, match="native_assignment_write_roots_changed"):
        bound.require_matching_write_roots(("src/generated",))

    owned.rmdir()
    owned.symlink_to(project / "src" / "previous", target_is_directory=True)
    with pytest.raises(server.AgentError, match="native_assignment_filesystem_target_type"):
        bound.require_matching_write_roots(("src/generated",))


def test_native_exact_file_pin_does_not_accept_directory_or_hardlink(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    file = project / "owned.txt"
    file.write_text("exact file")
    initial = file.stat()
    pins = server._native_assignment_write_roots(project, ("owned.txt",))
    assert pins == ((str(file), initial.st_dev, initial.st_ino, "file"),)
    legacy = ["--no-daemon", "--yolo", "-s", "danger-full-access", "--search"]
    routed = server._native_assignment_scope_args(project, ("owned.txt",), legacy, roots=pins)
    settings = {}
    for i, arg in enumerate(routed):
        if arg == "-c":
            settings.update(tomllib.loads(routed[i + 1]))
    assert settings["permissions"]["hive-assignment"]["filesystem"] == {str(file): "write"}
    assert settings["cli_auth_credentials_store"] == "file"

    alias = project / "alias"
    alias.hardlink_to(file)
    with pytest.raises(server.AgentError, match="native_assignment_filesystem_target_type"):
        server._native_assignment_write_roots(project, ("owned.txt",))
    alias.unlink()
    file.rename(project / "preserved")
    file.mkdir()
    with pytest.raises(server.AgentError, match="native_assignment_write_roots_changed"):
        server._native_assignment_scope_args(project, ("owned.txt",), legacy, roots=pins)


def test_native_report_keeps_output_emitted_during_process_release(monkeypatch):
    landed = datetime(2026, 12, 6, 18, 0, tzinfo=timezone.utc)
    output_time = landed + timedelta(milliseconds=100)
    seen = []

    class Clock(datetime):
        @classmethod
        def now(cls, _tz):
            return landed if not seen else landed + timedelta(seconds=2)

    def release(*_args, **_options):
        seen.append(output_time.isoformat())
        return "original"

    monkeypatch.setattr(server._dt, "datetime", Clock)
    gate = SimpleNamespace(release_native_scope=release)
    original, started_at = server._release_timed_native_scope(
        gate, object(), executable=1, project=2, argv=("codex",), environment={},
    )
    assert original == "original"
    assert started_at == landed.isoformat()
    record = Mock()
    monkeypatch.setattr(server, "record_assignment", record)
    meta = {"native_assignment_id": "dispatch-early", "started_at_utc": started_at}
    server._record_started_native_assignment("a1", meta, "gpt-6-luna", "low")
    monkeypatch.setattr(server, "canonical_agent_id", lambda agent: agent)
    monkeypatch.setattr(server, "list_assignments", lambda *_args: {"records": [record.call_args.args[0]]})
    monkeypatch.setattr(server, "status_agent", lambda *_args, **_kw: {
        "started_at_utc": started_at, "raw_log_updated_at_utc": seen[0],
    })
    monkeypatch.setattr(server.time, "time", lambda: (landed + timedelta(seconds=3)).timestamp())
    monkeypatch.setattr(server, "safe_tail", lambda *_args: {"output": "early output", "source": "log"})
    assert server.assignment_report("a1", "dispatch-early", 3, 100, "log")["report_status"] == "excerpt_available"
