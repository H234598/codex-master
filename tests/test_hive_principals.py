from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from the_hive.hive import principals as principals_module
from the_hive.hive.principals import (
    ExecutionBinding,
    Principal,
    PrincipalError,
    PrincipalRegistry,
)
from the_hive.hive.state import HiveStateStore


DIGEST = "sha256:" + "a" * 64
NOW = datetime(2026, 8, 6, 12, tzinfo=timezone.utc)


def principal(principal_id: str, class_id: str, parent: str | None, repo: str | None):
    scope = "global" if repo is None else "repository"
    return Principal(
        principal_id, class_id, parent, "profile", scope, repo, "active", DIGEST, 1
    )


def test_principal_public_projection_omits_config_digest() -> None:
    public = principal("queen-repo", "koenigin", "godbee-main", "repo-one").public()
    assert public["principal_id"] == "queen-repo"
    assert "config_digest" not in public


def test_principal_text_validator_rejects_control_characters() -> None:
    assert principals_module._text("profile", "invalid_profile") == "profile"
    with pytest.raises(PrincipalError, match="invalid_profile"):
        principals_module._text("bad\nprofile", "invalid_profile")


def chain(registry: PrincipalRegistry) -> None:
    registry.create(principal("godbee-main", "gottbiene", None, None))
    registry.create(principal("queen-repo", "koenigin", "godbee-main", "repo-one"))
    registry.create(principal("lead-one", "teamleiterin", "queen-repo", "repo-one"))


def binding(
    binding_id: str = "bind-one",
    *,
    dispatch_id: str = "dispatch-one",
    expires_at_utc: str = "2026-08-06T12:01:00Z",
) -> ExecutionBinding:
    return ExecutionBinding(
        binding_id,
        "lead-one",
        "repo-one",
        dispatch_id,
        "a1",
        "private-account",
        "gpt-primary",
        "lease-one",
        "adm-one",
        "active",
        expires_at_utc,
    )


def test_parent_chain_and_repository_scope_are_enforced() -> None:
    registry = PrincipalRegistry()
    chain(registry)
    with pytest.raises(PrincipalError, match="root_principal_has_parent"):
        registry.create(principal("bad-root", "gottbiene", "godbee-main", None))
    with pytest.raises(PrincipalError, match="principal_parent_required"):
        registry.create(principal("bad-queen", "koenigin", None, "repo-one"))
    with pytest.raises(PrincipalError, match="principal_scope_mismatch"):
        registry.create(
            Principal(
                "bad-queen",
                "koenigin",
                "godbee-main",
                "profile",
                "global",
                "repo-one",
                "active",
                DIGEST,
                1,
            )
        )


def test_execution_binding_is_unique_and_public_view_is_private() -> None:
    registry = PrincipalRegistry()
    chain(registry)
    stored = registry.bind_execution(binding())
    assert stored.binding_id == "bind-one"
    public = registry.public_bindings()[0]
    assert "account_key" not in public
    assert "lease_id" not in public
    with pytest.raises(PrincipalError, match="duplicate_active_execution_binding"):
        registry.bind_execution(binding("bind-two"))
    assert registry.release_execution("bind-one").state == "released"
    with pytest.raises(PrincipalError, match="duplicate_execution_binding"):
        registry.bind_execution(binding("bind-one", dispatch_id="dispatch-two"))


def test_active_execution_binding_lookup_returns_exact_live_binding() -> None:
    registry = PrincipalRegistry()
    chain(registry)
    registry.bind_execution(binding("bind-other", dispatch_id="dispatch-two"))
    stored = registry.bind_execution(binding())

    assert (
        registry.get_active_execution_binding(
            "bind-one", "lead-one", "repo-one", now=NOW
        )
        == stored
    )


@pytest.mark.parametrize(
    ("binding_id", "principal_id", "repo_id", "error"),
    [
        ("bind-missing", "lead-one", "repo-one", "execution_binding_not_found"),
        ("bind-one", "other-lead", "repo-one", "execution_binding_mismatch"),
        ("bind-one", "lead-one", "other-repo", "execution_binding_mismatch"),
    ],
)
def test_active_execution_binding_lookup_requires_exact_binding_subject_and_repository(
    binding_id: str,
    principal_id: str,
    repo_id: str,
    error: str,
) -> None:
    registry = PrincipalRegistry()
    chain(registry)
    registry.bind_execution(binding())

    with pytest.raises(PrincipalError, match=error):
        registry.get_active_execution_binding(
            binding_id, principal_id, repo_id, now=NOW
        )


def test_active_execution_binding_lookup_rejects_released_and_expired_binding() -> None:
    registry = PrincipalRegistry()
    chain(registry)
    registry.bind_execution(binding())
    registry.release_execution("bind-one")

    with pytest.raises(PrincipalError, match="execution_binding_inactive"):
        registry.get_active_execution_binding(
            "bind-one", "lead-one", "repo-one", now=NOW
        )

    expired = PrincipalRegistry()
    chain(expired)
    expired.bind_execution(binding(expires_at_utc="2026-08-06T12:00:00Z"))

    with pytest.raises(PrincipalError, match="execution_binding_expired"):
        expired.get_active_execution_binding(
            "bind-one", "lead-one", "repo-one", now=NOW
        )


def test_active_execution_binding_lookup_rejects_retired_principal() -> None:
    registry = PrincipalRegistry()
    chain(registry)
    registry.bind_execution(binding())
    registry.retire("lead-one", expected_version=1)

    with pytest.raises(PrincipalError, match="execution_binding_inactive"):
        registry.get_active_execution_binding(
            "bind-one", "lead-one", "repo-one", now=NOW
        )


def test_active_execution_binding_lookup_rejects_invalid_time_and_remains_reentrant(
    tmp_path: Path,
) -> None:
    state = HiveStateStore(tmp_path / "hive")
    registry = PrincipalRegistry(state)
    chain(registry)
    registry.bind_execution(binding())

    with pytest.raises(PrincipalError, match="invalid_execution_binding_lookup"):
        registry.get_active_execution_binding(
            "bind-one", "lead-one", "repo-one", now=None
        )  # type: ignore[arg-type]
    with state.locked():
        assert (
            registry.get_active_execution_binding(
                "bind-one", "lead-one", "repo-one", now=NOW
            ).binding_id
            == "bind-one"
        )


def test_registry_persists_principals_and_bindings(tmp_path: Path) -> None:
    state = HiveStateStore(tmp_path / "hive")
    first = PrincipalRegistry(state)
    chain(first)
    first.bind_execution(binding())
    second = PrincipalRegistry(state)
    assert second.get("queen-repo").repo_id == "repo-one"
    assert second.public_bindings()[0]["binding_id"] == "bind-one"


def test_native_worker_teamlead_is_bound_to_the_registered_pool_and_dispatch(tmp_path):
    state = HiveStateStore(tmp_path / "hive")
    owner = PrincipalRegistry(state)
    owner.create(principal("godbee-main", "gottbiene", None, None))
    owner.create(principal("queen-repo", "koenigin", "godbee-main", "repo-one"))
    runtime_teamlead = "tl-" + "7" * 32
    worker = "dw-" + "a" * 32
    lead, specialist = owner.register_native_assignment_roles(
        queen_id="queen-repo", repo_id="repo-one", dispatch_id="dispatch-worker", agent_id=worker,
        runtime_teamlead_id=runtime_teamlead,
    )
    args = {
        "principal_id": lead.principal_id, "runtime_teamlead_id": runtime_teamlead, "repo_id": "repo-one",
        "dispatch_id": "dispatch-worker", "worker_id": worker,
    }
    reopened = PrincipalRegistry(state)
    resolved, digest, worker_id = reopened.require_native_worker_teamlead(**args)
    assert (resolved, worker_id) == (lead, worker)
    assert owner.require_native_worker_teamlead(**args) == (lead, digest, worker)
    assert reopened.list() == owner.list()
    assert lead not in owner.list()
    for drift in (
        {"principal_id": specialist.principal_id}, {"runtime_teamlead_id": "tl-" + "8" * 32},
        {"repo_id": "other-repo"}, {"dispatch_id": "other-dispatch"}, {"worker_id": "dw-" + "b" * 32},
    ):
        with pytest.raises(PrincipalError, match="native_worker_teamlead_unbound"):
            reopened.require_native_worker_teamlead(**(args | drift))


def test_native_assignment_retry_repeats_durable_state_publication(tmp_path, monkeypatch):
    state = HiveStateStore(tmp_path / "hive")
    owner = PrincipalRegistry(state)
    owner.create(principal("godbee-main", "gottbiene", None, None))
    owner.create(principal("queen-repo", "koenigin", "godbee-main", "repo-one"))
    options = dict(queen_id="queen-repo", repo_id="repo-one", dispatch_id="dispatch-one", agent_id="a1")
    roles = owner.register_native_assignment_roles(**options)
    reopened = PrincipalRegistry(state)
    calls = []
    persist = reopened._persist

    def track_persist():
        calls.append(True)
        persist()

    monkeypatch.setattr(reopened, "_persist", track_persist)
    assert reopened.register_native_assignment_roles(**options) == roles
    assert calls == [True]


def test_native_assignment_roles_preserve_declarations_and_fence_execution(tmp_path):
    """A second runtime must see the same roles without altering the declared root."""
    state = HiveStateStore(tmp_path / "hive")
    owner = PrincipalRegistry(state)
    owner.create(principal("godbee-main", "gottbiene", None, None))
    owner.create(principal("queen-repo", "koenigin", "godbee-main", "repo-one"))
    declared = owner.list()
    lead, specialist = owner.register_native_assignment_roles(
        queen_id="queen-repo", repo_id="repo-one", dispatch_id="dispatch-one", agent_id="a1",
    )
    reopened = PrincipalRegistry(state)
    assert reopened.list() == declared
    assert reopened.get(lead.principal_id) == lead
    assert reopened.get(specialist.principal_id) == specialist
    assert lead.class_id == "teamleiterin" and lead.parent_principal_id == "queen-repo"
    assert specialist.class_id == "spezialistin"
    assert specialist.parent_principal_id == lead.principal_id
    assert reopened.assignment_dispatch(specialist.principal_id) == "dispatch-one"
    assert reopened.assignment_dispatch("queen-repo") is None

    start = replace(binding(), principal_id=specialist.principal_id)
    for other in (
        replace(start, dispatch_id="dispatch-other"),
        replace(start, agent_id="a2"),
        replace(start, principal_id=lead.principal_id),
    ):
        with pytest.raises(PrincipalError, match="native_assignment_binding_mismatch"):
            reopened.bind_execution(other)
    assert reopened.public_bindings() == ()
    reopened.bind_execution(start)
    assert PrincipalRegistry(state).get_active_execution_binding(
        start.binding_id, specialist.principal_id, "repo-one", now=NOW,
    ) == start
    with pytest.raises(PrincipalError, match="native_assignment_role_collision"):
        reopened.register_native_assignment_roles(
            queen_id="queen-repo", repo_id="repo-one", dispatch_id="dispatch-one", agent_id="a2",
        )
    with pytest.raises(PrincipalError, match="native_assignment_queen_unbound"):
        reopened.register_native_assignment_roles(
            queen_id="queen-repo", repo_id="repo-other", dispatch_id="dispatch-two", agent_id="a1",
        )
    assert reopened.register_native_assignment_roles(
        queen_id="queen-repo", repo_id="repo-one", dispatch_id="dispatch-one", agent_id="a1",
    ) == (lead, specialist)


@pytest.mark.parametrize("valid", (True, False))
def test_registry_retains_and_validates_config_transition(tmp_path: Path, valid: bool) -> None:
    state = HiveStateStore(tmp_path / "hive")
    registry = PrincipalRegistry(state)
    chain(registry)
    path = PurePosixPath("principals.json")
    with state.locked():
        document = state.read_json_locked(path, max_bytes=10000)
        receipt = {
            "previous_digest": "sha256:" + "b" * 64,
            "target_digest": DIGEST,
            "versions": {"godbee-main": 1, "queen-repo": 1, "lead-one": 1 if valid else True},
        }
        document["config_transition"] = receipt
        state.replace_json_locked(path, document)
    if not valid:
        with pytest.raises(PrincipalError, match="principal_state_invalid"):
            PrincipalRegistry(state)
        return
    reopened = PrincipalRegistry(state)
    reopened.bind_execution(binding())
    with state.locked():
        saved = state.read_json_locked(path, max_bytes=10000)
    assert saved["config_transition"] == receipt
    assert saved["bindings"][0]["binding_id"] == "bind-one"


def test_retire_uses_version_cas_and_blocks_new_binding() -> None:
    registry = PrincipalRegistry()
    chain(registry)
    retired = registry.retire("lead-one", expected_version=1)
    assert retired.state == "retired"
    with pytest.raises(PrincipalError, match="principal_inactive"):
        registry.bind_execution(binding())
    with pytest.raises(PrincipalError, match="stale_principal_version"):
        registry.retire("queen-repo", expected_version=0)
