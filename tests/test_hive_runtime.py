from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import traceback
from types import SimpleNamespace

import pytest

from lifecycle_owner_fixture import OwnerFixture, create_owner_fixture
import the_hive.usage_snapshot as usage_snapshot
from the_hive.hive.config import (
    load_agent_class_catalog,
    load_agent_class_catalog_snapshot,
    load_hive_config,
)
from the_hive.hive.runtime import GlobalPilotReadinessV1
from the_hive.dynamic_pool import (
    AccountPoolBindingV1,
    exact_pool_authority_revalidation,
)
from the_hive.hive.events import HiveEventStore
from the_hive.hive.runtime import (
    HiveRuntimeError,
    HiveRuntimeEvidence,
    _compose_hive_runtime_from_catalog_snapshot,
    build_hive_runtime,
    enforced_pilot_gate,
    read_hive_runtime_evidence,
    global_pilot_readiness_from_evidence,
    _read_global_pilot_readiness_for_config,
)
from the_hive.hive.repositories import RepositoryError, RepositoryRegistry
from the_hive.hive import runtime as runtime_module
from the_hive.server import AgentError, build_server_admission_runtime
from the_hive.usage_snapshot import (
    AccountUsageEvidenceV2,
    PoolAuthorityV2,
    TrackerEvidenceV2,
    UsageEvidenceV2,
    UsageLimitV2,
    UsageTrendV2,
    ModelInvocabilityProjectionV1,
    ModelInvocabilityV1,
)
from the_hive.selection.model_policy import load_model_policy

ROOT = Path(__file__).resolve().parents[1]
SHADOW_CONFIG = ROOT / "tests" / "fixtures" / "hive" / "hive-shadow-valid.json"
NOW = datetime(2026, 8, 6, 12, tzinfo=timezone.utc)


def unused_pool_authority_reader() -> UsageEvidenceV2:
    return UsageEvidenceV2(
        accounts=(), status="complete", captured_at=NOW, generated_at=NOW
    )


def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo-one"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "-q", "-b", "main"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "config",
            "remote.origin.url",
            "https://github.com/example/repo.git",
        ],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=Hive Test",
            "-c",
            "user.email=hive-test@example.invalid",
            "commit",
            "--allow-empty",
            "--no-gpg-sign",
            "-q",
            "-m",
            "initial main",
        ],
        check=True,
    )
    return root


def config_bundle():
    classes = load_agent_class_catalog(ROOT / "tests/fixtures/hive/classes-valid.json")
    config = load_hive_config(
        ROOT / "tests/fixtures/hive/hive-enforced-valid.json", classes
    )
    return classes, config


def snapshot_bundle(tmp_path: Path):
    catalog = tmp_path / "classes.json"
    catalog.write_bytes((ROOT / "tests/fixtures/hive/classes-valid.json").read_bytes())
    snapshot = load_agent_class_catalog_snapshot(catalog)
    config = load_hive_config(
        ROOT / "tests/fixtures/hive/hive-enforced-valid.json", snapshot.classes
    )
    return snapshot, config


@pytest.fixture
def protected_runtime_owner(tmp_path: Path) -> Iterator[tuple[OwnerFixture, dict[str, Path]]]:
    owner = create_owner_fixture(tmp_path, open_initial=False)
    roots = {
        row["repo_id"]: Path(row["project_container"]) / "repo"
        for row in owner.config.repositories
    }
    with owner.bindings():
        yield owner, roots


def test_snapshot_composer_pins_digest_and_reuses_immutable_classes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, protected_runtime_owner
) -> None:
    snapshot, _ = snapshot_bundle(tmp_path)
    owner, roots = protected_runtime_owner
    read_bytes = Path.read_bytes

    def reject_catalog_reread(path: Path) -> bytes:
        assert path != tmp_path / "classes.json", "composer reread the snapshot catalog"
        return read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", reject_catalog_reread)
    with _compose_hive_runtime_from_catalog_snapshot(
        owner.config,
        snapshot,
        repository_roots=roots,
        state_root=tmp_path / "state",
        expected_catalog_digest=snapshot.digest,
        materialize_principals=True,
        now=lambda: NOW,
    ) as runtime:
        assert runtime.catalog_digest == snapshot.digest
        assert runtime.classes is snapshot.classes
        assert isinstance(runtime.events, HiveEventStore)


def test_snapshot_composer_rejects_digest_mismatch_type_length_and_case(
    tmp_path: Path,
) -> None:
    snapshot, config = snapshot_bundle(tmp_path)
    drifted_path = tmp_path / "classes-drifted.json"
    drifted_path.write_bytes(
        (ROOT / "tests/fixtures/hive/classes-valid.json").read_bytes() + b"\n"
    )
    drifted = load_agent_class_catalog_snapshot(drifted_path)
    with pytest.raises(HiveRuntimeError, match="catalog_digest_mismatch"):
        _compose_hive_runtime_from_catalog_snapshot(
            config,
            drifted,
            repository_roots={},
            state_root=tmp_path / "state",
            expected_catalog_digest=snapshot.digest,
        )
    for invalid in (
        b"sha256:" + b"a" * 64,
        object(),
        "sha256:" + "a" * 63,
        "SHA256:" + "a" * 64,
        "sha256:" + "A" * 64,
    ):
        with pytest.raises(HiveRuntimeError, match="catalog_digest_mismatch"):
            _compose_hive_runtime_from_catalog_snapshot(
                config,
                snapshot,
                repository_roots={},
                state_root=tmp_path / "state",
                expected_catalog_digest=invalid,
            )


def test_snapshot_composer_rejects_invalid_snapshot_without_public_secret(
    tmp_path: Path,
) -> None:
    marker = (
        "catalog-payload-class-member-principal-repo-home-session-journal-path-secret"
    )

    with pytest.raises(HiveRuntimeError) as raised:
        _compose_hive_runtime_from_catalog_snapshot(
            marker,
            marker,
            repository_roots={},
            state_root=tmp_path / "state",
        )

    assert str(raised.value) == "invalid_catalog_snapshot"
    rendered = "".join(traceback.format_exception(raised.value))
    assert marker not in rendered


def test_runtime_materializes_and_reloads_exact_authoritative_principal_set(
    tmp_path: Path, protected_runtime_owner,
) -> None:
    owner, roots = protected_runtime_owner

    with build_hive_runtime(
        owner.config,
        owner.classes,
        repository_roots=roots,
        state_root=tmp_path / "state",
        materialize_principals=True,
        now=lambda: NOW,
    ) as created:
        assert created.public_status() == {
            "schema_version": 1,
            "mode": "enforced",
            "principal_count": 2,
            "repository_count": 1,
            "feature_flags": {
                "sp0_passive": False,
                "sp1_deadline": False,
                "sp2_secondary_model": False,
                "sp3_fairness": False,
            },
            "raw_output": "not_returned",
        }
        assert created.repositories.validate("repo-one").allowed is True

    with build_hive_runtime(
        owner.config,
        owner.classes,
        repository_roots=roots,
        state_root=tmp_path / "state",
        now=lambda: NOW,
    ) as reloaded:
        assert [item.principal_id for item in reloaded.principals.list()] == [
            "godbee-main",
            "queen-repo-one",
        ]


def test_runtime_requires_explicit_materialization_and_rejects_root_mismatch(
    tmp_path: Path, protected_runtime_owner,
) -> None:
    owner, roots = protected_runtime_owner

    with pytest.raises(HiveRuntimeError, match="hive_principal_set_mismatch"):
        build_hive_runtime(
            owner.config,
            owner.classes,
            repository_roots=roots,
            state_root=tmp_path / "state",
            now=lambda: NOW,
        )
    with pytest.raises(HiveRuntimeError, match="repository_root_set_mismatch"):
        build_hive_runtime(
            owner.config,
            owner.classes,
            repository_roots={},
            state_root=tmp_path / "other-state",
            materialize_principals=True,
            now=lambda: NOW,
        )


def test_legacy_config_cannot_activate_a_runtime(tmp_path: Path) -> None:
    classes, config = config_bundle()
    state_root = tmp_path / "state"
    with pytest.raises(HiveRuntimeError, match="runtime_protection_migration_required"):
        build_hive_runtime(
            config,
            classes,
            repository_roots={"repo-one": repo(tmp_path)},
            state_root=state_root,
            materialize_principals=True,
        )
    assert not state_root.exists()


def test_runtime_rejects_principal_state_drift(tmp_path: Path, protected_runtime_owner) -> None:
    owner, roots = protected_runtime_owner
    build_hive_runtime(
        owner.config,
        owner.classes,
        repository_roots=roots,
        state_root=tmp_path / "state",
        materialize_principals=True,
        now=lambda: NOW,
    ).close()
    state_file = tmp_path / "state" / "principals.json"
    payload = state_file.read_text(encoding="utf-8").replace(
        "queen-repo-one", "queen-drifted"
    )
    state_file.write_text(payload, encoding="utf-8")
    with pytest.raises(
        HiveRuntimeError,
        match="hive_principal_state_invalid|hive_principal_set_mismatch",
    ):
        build_hive_runtime(
            owner.config,
            owner.classes,
            repository_roots=roots,
            state_root=tmp_path / "state",
            now=lambda: NOW,
        )


def test_server_factory_accepts_one_bundle_and_rejects_split_authority_state(
    tmp_path: Path, protected_runtime_owner,
) -> None:
    owner, roots = protected_runtime_owner
    with build_hive_runtime(
        owner.config,
        owner.classes,
        repository_roots=roots,
        state_root=tmp_path / "state",
        materialize_principals=True,
        now=lambda: NOW,
    ) as bundle:
        assert (
            build_server_admission_runtime(
                hive_runtime=bundle,
                pool_authority_reader=unused_pool_authority_reader,
            )
            is not None
        )
        with pytest.raises(AgentError, match="conflicting_repository_runtime"):
            build_server_admission_runtime(
                hive_runtime=bundle,
                repository_registry=RepositoryRegistry(()),
                pool_authority_reader=unused_pool_authority_reader,
            )


def test_runtime_evidence_is_read_only_and_data_sparse_when_state_is_missing(
    tmp_path: Path,
) -> None:
    catalog = ROOT / "codex-agent-classes.json"
    config = SHADOW_CONFIG
    state_root = tmp_path / "state"

    evidence = read_hive_runtime_evidence(
        catalog_path=catalog,
        config_path=config,
        state_root=state_root,
        now=lambda: NOW,
    )

    assert evidence.public() == {
        "schema_version": 1,
        "mode": "shadow",
        "config_digest": evidence.config_digest,
        "catalog_digest": evidence.catalog_digest,
        "repository": "not_configured",
        "principal": "not_configured",
        "authority": "fail_closed",
        "state": "not_configured",
        "pilot": "blocked",
        "reason_codes": [
            "repository_not_configured",
            "principal_not_configured",
            "state_not_configured",
        ],
        "mutation_performed": False,
        "raw_output": "not_returned",
    }
    assert not state_root.exists()


def test_runtime_evidence_returns_schema_complete_fail_closed_dto_for_bad_inputs(
    tmp_path: Path,
) -> None:
    catalog = ROOT / "codex-agent-classes.json"
    config = SHADOW_CONFIG

    for kwargs, reason in (
        ({"state_root": Path("relative-state")}, "hive_runtime_unavailable"),
        ({"config_path": tmp_path / "missing-config.json"}, "hive_config_unavailable"),
        ({"catalog_path": object()}, "hive_runtime_unavailable"),
        ({"config_path": object()}, "hive_runtime_unavailable"),
        ({"state_root": object()}, "hive_runtime_unavailable"),
    ):
        evidence = read_hive_runtime_evidence(
            catalog_path=kwargs.get("catalog_path", catalog),
            config_path=kwargs.get("config_path", config),
            state_root=kwargs.get("state_root", tmp_path / "state"),
            now=lambda: NOW,
        )
        assert isinstance(evidence, HiveRuntimeEvidence)
        public = evidence.public()
        assert public["schema_version"] == 1
        assert public["reason_codes"] == [reason]
        assert public["mutation_performed"] is False
        assert set(public) == {
            "schema_version",
            "mode",
            "config_digest",
            "catalog_digest",
            "repository",
            "principal",
            "authority",
            "state",
            "pilot",
            "reason_codes",
            "mutation_performed",
            "raw_output",
        }


def test_runtime_evidence_reuses_read_only_assembled_runtime_without_materializing_state(
    tmp_path: Path, protected_runtime_owner,
) -> None:
    owner, roots = protected_runtime_owner
    state_root = tmp_path / "state"
    build_hive_runtime(
        owner.config,
        owner.classes,
        repository_roots=roots,
        state_root=state_root,
        materialize_principals=True,
        now=lambda: NOW,
    ).close()
    before = (state_root / "principals.json").read_bytes()

    evidence = read_hive_runtime_evidence(
        catalog_path=ROOT / "tests/fixtures/hive/classes-valid.json",
        config_path=tmp_path / "config.json",
        state_root=state_root,
        repository_roots=roots,
        now=lambda: NOW,
    )

    assert evidence.public()["repository"] == "ready"
    assert evidence.public()["principal"] == "ready"
    assert evidence.public()["authority"] == "fail_closed"
    assert evidence.public()["state"] == "ready"
    assert evidence.public()["mutation_performed"] is False
    assert (state_root / "principals.json").read_bytes() == before


@pytest.mark.parametrize("other_state", ["offline", "wrong_remote"])
def test_repository_evidence_distinguishes_unavailable_projects_from_invalid_live_bindings(tmp_path, other_state):
    from lifecycle_owner_fixture import project

    online, _, _ = project(tmp_path, name="online")
    other, _, _ = project(tmp_path, name="other")
    declarations = [
        {"repo_id": path.name, "remote_identity": "https://github.com/example/repo.git",
         "default_branch": "main", "project_container": str(path), "config_digest": "sha256:" + "a" * 64}
        for path in (online, other)
    ]
    owner = create_owner_fixture(tmp_path, repositories=declarations, open_initial=False)
    if other_state == "offline":
        other.rename(tmp_path / "disconnected")
    else:
        subprocess.run(
            ["git", "-C", str(other / "repo"), "remote", "set-url", "origin", "https://github.com/example/other.git"],
            check=True,
        )
    with owner.bindings():
        evidence = read_hive_runtime_evidence(
            catalog_path=ROOT / "tests/fixtures/hive/classes-valid.json",
            config_path=tmp_path / "config.json",
            state_root=tmp_path / "uninitialized-state",
            repository_roots={path.name: path / "repo" for path in (online, other)},
            now=lambda: NOW,
        )
    assert evidence.repository == ("ready" if other_state == "offline" else "invalid")
    assert ("repository_invalid" in evidence.reason_codes) is (other_state == "wrong_remote")
    assert not evidence.mutation_performed


def test_runtime_evidence_fails_closed_for_untrusted_principal_state(
    tmp_path: Path, protected_runtime_owner,
) -> None:
    owner, roots = protected_runtime_owner
    state_root = tmp_path / "state"
    build_hive_runtime(
        owner.config,
        owner.classes,
        repository_roots=roots,
        state_root=state_root,
        materialize_principals=True,
        now=lambda: NOW,
    ).close()
    principal_state = state_root / "principals.json"
    principal_state.chmod(0o644)

    evidence = read_hive_runtime_evidence(
        catalog_path=ROOT / "tests/fixtures/hive/classes-valid.json",
        config_path=tmp_path / "config.json",
        state_root=state_root,
        repository_roots=roots,
        now=lambda: NOW,
    )

    assert evidence.authority == "fail_closed"
    assert evidence.principal == "invalid"
    assert evidence.state == "ready"
    assert evidence.mutation_performed is False
    assert "hive_runtime_invalid" in evidence.reason_codes


def test_runtime_evidence_does_not_treat_unlocked_state_directory_as_ready(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    evidence = read_hive_runtime_evidence(
        catalog_path=ROOT / "codex-agent-classes.json",
        config_path=SHADOW_CONFIG,
        state_root=state_root,
        now=lambda: NOW,
    )
    assert evidence.state == "unavailable"
    assert evidence.authority == "fail_closed"
    assert evidence.mutation_performed is False


def test_runtime_image_evidence_rejects_stale_checkpoint_storage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def read_inputs(required, *, optional):
        assert required == (
            "codex-agent-classes.json",
            "codex-hive.json",
            "codex-model-policy.json",
        )
        assert optional == ("codex-maintenance.json",)
        return {name: (ROOT / name).read_bytes() for name in (*required, *optional)}

    layout = SimpleNamespace(root=ROOT, read_attested_files=read_inputs)
    monkeypatch.setattr(
        runtime_module.RuntimeLayout, "from_module_path", lambda _path: layout
    )
    monkeypatch.setattr(
        runtime_module,
        "select_protected_runtime_config",
        lambda config, _classes, **_options: (
            config,
            ("/confirmed/config", config.digest),
        ),
    )

    def reject_stale(_config, *, allow_unavailable_projects):
        assert allow_unavailable_projects is True
        raise RepositoryError("metadata_directory_changed")

    monkeypatch.setattr(runtime_module, "_open_runtime_protection", reject_stale)
    state_root = tmp_path / "state"
    evidence = read_hive_runtime_evidence(state_root=state_root)
    assert evidence.reason_codes == ("hive_config_unavailable",)
    assert evidence.authority == "fail_closed"
    assert evidence.mutation_performed is False
    assert not state_root.exists()


@pytest.mark.parametrize(
    ("fault", "wait", "attempts", "reason", "timing"),
    (
        ("vault_protection_owner_busy", True, 2, None, "immediate_retry"),
        ("vault_protection_owner_busy", True, 2, None, "shared_deadline"),
        (
            "vault_protection_owner_busy",
            True,
            2,
            "vault_protection_owner_busy",
            "late_retry",
        ),
        (
            "vault_protection_owner_busy",
            False,
            1,
            "vault_protection_owner_busy",
            "normal",
        ),
        (
            "vault_protection_cold_sync_failed",
            True,
            1,
            "hive_config_unavailable",
            "normal",
        ),
    ),
)
def test_hourly_runtime_retries_only_vault_owner_contention(
    tmp_path, monkeypatch, fault, wait, attempts, reason, timing
):
    from the_hive.hive.hourly_probe import _bounded_global_pilot_readiness
    from the_hive.hive.state import VaultProtectionError

    layout = SimpleNamespace(
        root=ROOT,
        read_attested_files=lambda required, *, optional: {
            name: (ROOT / name).read_bytes() for name in (*required, *optional)
        },
    )
    monkeypatch.setattr(
        runtime_module.RuntimeLayout, "from_module_path", lambda _path: layout
    )
    checks = []
    sleeps = []
    usage_reads = []
    elapsed = 0.0

    def select(config, _classes, **_options):
        nonlocal elapsed
        checks.append(config)
        if len(checks) == 1:
            if timing in {"shared_deadline", "late_retry"}:
                elapsed = 19.5
            raise VaultProtectionError(fault)
        if timing == "late_retry":
            elapsed = 20.25
        return config, None

    def read_usage(*, clock):
        usage_reads.append(clock())
        if timing == "shared_deadline":
            return UsageEvidenceV2((), "busy", None, None)
        return _pilot_readiness_evidence()

    monkeypatch.setattr(runtime_module, "select_protected_runtime_config", select)
    monkeypatch.setattr(
        runtime_module, "_validate_runtime_image_repository_evidence", lambda *_: None
    )
    monkeypatch.setattr(runtime_module, "read_usage_evidence_v2", read_usage)
    monkeypatch.setattr(runtime_module, "monotonic", lambda: elapsed + sum(sleeps))
    monkeypatch.setattr(runtime_module, "sleep", sleeps.append)
    state_root = tmp_path / "unused-state"

    evidence = read_hive_runtime_evidence(
        state_root=state_root,
        now=lambda: NOW,
        wait_for_vault_owner=wait,
        wait_for_usage_publisher=wait,
    )

    assert len(checks) == attempts
    assert evidence.mutation_performed is False
    assert not state_root.exists()
    if reason is None:
        assert usage_reads == [NOW]
        assert evidence.repository == "ready"
        if timing == "shared_deadline":
            assert sleeps == [0.25, 0.25]
            assert evidence.global_pilot_readiness.reason_codes == (
                "usage_generation_missing",
            )
        else:
            assert sleeps == [0.25]
            assert evidence.global_pilot_readiness.freshness == "fresh"
    else:
        assert sleeps == ([0.25] if timing == "late_retry" else [])
        assert usage_reads == []
        assert evidence.reason_codes == (reason,)
        assert evidence.authority == "fail_closed"
        if reason == "vault_protection_owner_busy":
            public = evidence.global_pilot_readiness.public()
            assert public["reason_codes"] == [reason]
            assert _bounded_global_pilot_readiness(public) == public


def _attested_usage_evidence(
    *, now: datetime, status: str = "complete", with_authority: bool = False
) -> UsageEvidenceV2:
    generation = "attested-generation"
    return UsageEvidenceV2(
        accounts=(
            AccountUsageEvidenceV2(
                "attested-pool",
                (
                    UsageLimitV2(
                        "main", 18000, generation, 0.0, 100.0, now + timedelta(hours=1)
                    ),
                ),
                (
                    UsageTrendV2(
                        "main",
                        18000,
                        generation,
                        "complete",
                        now,
                        now + timedelta(hours=1),
                    ),
                ),
                (TrackerEvidenceV2("main", 18000, generation, "complete", now),),
            ),
        ),
        status=status,  # type: ignore[arg-type]
        captured_at=now,
        generated_at=now,
        pool_authorities=(
            PoolAuthorityV2(
                account_id="attested-pool",
                pool_id="dynamic-pool",
                provider="openai",
                allowed_lifecycles=("persistent",),
                allowed_model_families=("sol",),
                hive_available=True,
                persistent_leadership_eligible=True,
                long_running_leadership_eligible=True,
                reasoning_minimum="max",
                reasoning_maximum="max",
            ),
        )
        if with_authority
        else (),
    )


def test_enforced_pilot_gate_does_not_authorize_any_static_usage_or_authority_evidence() -> (
    None
):
    classes, source_config = config_bundle()
    classes = {
        **classes,
        "koenigin": replace(
            classes["koenigin"],
            public_lifecycle="persistent",
            allowed_lifecycles=("persistent",),
            allowed_model_families=("sol",),
            min_reasoning="max",
            max_reasoning="max",
        ),
    }
    config = replace(
        source_config,
        mode="enforced",
        repositories=(
            {
                "repo_id": "codex-master",
                "remote_identity": "https://github.com/H234598/codex-master.git",
                "default_branch": "main",
                "config_digest": "sha256:" + "a" * 64,
            },
        ),
        principals=(
            {
                "principal_id": "godbee-main",
                "class_id": "gottbiene",
                "parent_principal_id": None,
                "repo_id": None,
            },
            {
                "principal_id": "queen-codex-master",
                "class_id": "koenigin",
                "parent_principal_id": "godbee-main",
                "repo_id": "codex-master",
            },
        ),
    )

    usage_only = _attested_usage_evidence(now=NOW)
    usage_with_authority = _attested_usage_evidence(now=NOW, with_authority=True)
    assert usage_only.status == "complete"
    assert usage_only.pool_authorities == ()
    assert usage_with_authority.status == "complete"
    assert usage_with_authority.pool_authorities[0].account_id == "attested-pool"

    assert enforced_pilot_gate(
        config,
        classes,
        {"fresh": True, "model_family": "sol", "reasoning": "max", "long_lived": True},
    ) == {
        "allowed": False,
        "reason_code": "pilot_account_attestation_invalid",
        "raw_output": "not_returned",
    }
    assert enforced_pilot_gate(config, classes, now=lambda: NOW) == {
        "allowed": False,
        "reason_code": "pilot_account_attestation_invalid",
        "raw_output": "not_returned",
    }
    assert enforced_pilot_gate(config, classes, usage_only, now=lambda: NOW) == {
        "allowed": False,
        "reason_code": "pilot_account_attestation_invalid",
        "raw_output": "not_returned",
    }
    assert enforced_pilot_gate(
        config, classes, usage_with_authority, now=lambda: NOW
    ) == {
        "allowed": False,
        "reason_code": "pilot_account_attestation_invalid",
        "raw_output": "not_returned",
    }


def _pilot_readiness_evidence(
    *,
    status: str = "complete",
    model_id: str = "gpt-6-sol",
    runner_invocable: bool = True,
    supported_in_api: bool = True,
) -> UsageEvidenceV2:
    authority_evidence = _attested_usage_evidence(
        now=NOW, status=status, with_authority=True
    )
    return UsageEvidenceV2(
        accounts=authority_evidence.accounts,
        status=authority_evidence.status,
        captured_at=authority_evidence.captured_at,
        generated_at=authority_evidence.generated_at,
        pool_authorities=authority_evidence.pool_authorities,
        generation_id="a" * 32,
        model_invocability=ModelInvocabilityProjectionV1(
            "complete",
            "pool_authority-v3.model_capabilities",
            (
                ModelInvocabilityV1(
                    "attested-pool",
                    model_id,
                    "codex_cli",
                    True,
                    True,
                    supported_in_api,
                    runner_invocable,
                ),
            ),
        ),
    )


def _pilot_configuration():
    classes = load_agent_class_catalog(ROOT / "codex-agent-classes.json")
    config = load_hive_config(ROOT / "codex-hive.json", classes)
    models = load_model_policy(ROOT / "codex-model-policy.json")
    return classes, config, models


@pytest.mark.parametrize(
    ("initial_status", "wait", "ticks", "expected_reads", "expected_sleep", "ready"),
    (
        ("busy", True, (0.0, 1.0, 1.25, 1.26), 2, [0.25], True),
        ("busy", True, (0.0, 20.0), 1, [], False),
        ("busy", True, (0.0, 19.9, 20.0), 1, [0.1], False),
        ("busy", True, (0.0, 19.5, 19.75, 20.0), 2, [0.25], False),
        ("busy", False, (), 1, [], False),
        ("invalid", True, (0.0,), 1, [], False),
        ("unavailable", True, (0.0,), 1, [], False),
    ),
)
def test_pilot_readiness_waits_only_for_hourly_publisher_contention(
    monkeypatch, initial_status, wait, ticks, expected_reads, expected_sleep, ready
):
    classes, config, models = _pilot_configuration()
    reads = []
    sleeps = []
    time_values = iter(ticks)
    clock_values = iter((NOW, NOW + timedelta(seconds=1)))

    def read(*, clock):
        reads.append(clock())
        if len(reads) == 1:
            return UsageEvidenceV2((), initial_status, None, None)
        return _pilot_readiness_evidence()

    monkeypatch.setattr(runtime_module, "read_usage_evidence_v2", read)
    monkeypatch.setattr(runtime_module, "monotonic", lambda: next(time_values))
    monkeypatch.setattr(runtime_module, "sleep", sleeps.append)
    readiness = _read_global_pilot_readiness_for_config(
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: next(clock_values),
        wait_for_usage_publisher=wait,
    )

    assert reads == [
        NOW + timedelta(seconds=offset) for offset in range(expected_reads)
    ]
    assert sleeps == pytest.approx(expected_sleep)
    if ready:
        assert readiness.pilot == "ready"
    else:
        assert readiness.pilot == "blocked"
        assert readiness.reason_codes == ("usage_generation_missing",)


def test_global_pilot_readiness_is_a_redacted_policy_validated_diagnostic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    classes, config, models = _pilot_configuration()

    readiness_evidence = _pilot_readiness_evidence()
    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2",
        lambda *, clock: readiness_evidence,
    )
    readiness = _read_global_pilot_readiness_for_config(
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: NOW,
    )

    assert readiness.pilot == "ready"
    assert readiness.candidate_count == 1
    assert readiness.reason_codes == ()
    assert readiness.public() == {
        "schema_version": 1,
        "pilot": "ready",
        "generation_id": "a" * 32,
        "freshness": "fresh",
        "candidate_count": 1,
        "reason_codes": [],
        "raw_output": "not_returned",
    }
    public_text = str(readiness.public())
    assert "attested-pool" not in public_text
    assert "gpt-6-sol" not in public_text
    assert "codex_cli" not in public_text

    assert (
        enforced_pilot_gate(config, classes, readiness, now=lambda: NOW)["allowed"]
        is False
    )
    caller_readiness = global_pilot_readiness_from_evidence(
        readiness_evidence,
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: NOW,
    )
    assert caller_readiness.pilot == "blocked"
    assert caller_readiness.reason_codes == ("usage_unattested",)
    pseudo_readiness = global_pilot_readiness_from_evidence(
        replace(readiness_evidence, generation_id="b" * 32),
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: NOW,
    )
    assert pseudo_readiness.pilot == "blocked"
    assert pseudo_readiness.reason_codes == ("usage_unattested",)
    assert (
        enforced_pilot_gate(
            config,
            classes,
            readiness,
            now=lambda: NOW,
        )["allowed"]
        is False
    )


def test_global_pilot_readiness_rejects_subclassed_reader_return(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    classes, config, models = _pilot_configuration()
    evidence = _pilot_readiness_evidence()

    class SubclassedReaderEvidence(UsageEvidenceV2):
        pass

    reader_result = SubclassedReaderEvidence(
        evidence.accounts,
        evidence.status,
        evidence.captured_at,
        evidence.generated_at,
        evidence.pool_authorities,
        evidence.model_invocability,
        evidence.generation_id,
    )
    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2",
        lambda *, clock: reader_result,
    )

    readiness = _read_global_pilot_readiness_for_config(
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: NOW,
    )

    assert readiness.pilot == "blocked"
    assert readiness.reason_codes == ("usage_unattested",)
    assert readiness.generation_id is None
    assert readiness.candidate_count == 0


def test_global_pilot_can_use_bound_current_quota_without_forecast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    classes, config, models = _pilot_configuration()
    partial = _pilot_readiness_evidence(status="partial")
    quota_cls = getattr(usage_snapshot, "CurrentQuotaV2")
    current = quota_cls(NOW - timedelta(minutes=1), NOW + timedelta(minutes=14), 72.0)
    healthy = AccountUsageEvidenceV2("attested-pool", (), (), (), current)
    unrelated = AccountUsageEvidenceV2("exhausted-peer", (), (), ())
    evidence = replace(partial, captured_at=None, accounts=(healthy, unrelated))
    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2", lambda *, clock: evidence
    )

    ready = _read_global_pilot_readiness_for_config(
        config=config, classes=classes, model_registry=models, now=lambda: NOW
    )
    assert ready.pilot == "ready"
    assert ready.candidate_count == 1

    evidence = replace(
        evidence, accounts=(replace(healthy, current_quota=None), unrelated)
    )
    blocked = _read_global_pilot_readiness_for_config(
        config=config, classes=classes, model_registry=models, now=lambda: NOW
    )
    assert blocked.pilot == "blocked"
    assert blocked.reason_codes == ("usage_partial",)


@pytest.mark.parametrize(
    ("status", "reason"),
    (
        ("unavailable", "usage_missing"),
        ("partial", "usage_partial"),
        ("stale", "usage_stale"),
    ),
)
def test_global_pilot_readiness_blocks_missing_partial_or_stale_v2(
    status: str, reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    classes, config, models = _pilot_configuration()
    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2",
        lambda *, clock: _pilot_readiness_evidence(status=status),
    )
    readiness = _read_global_pilot_readiness_for_config(
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: NOW,
    )

    assert readiness.pilot == "blocked"
    assert readiness.freshness == (
        "fresh" if status == "complete" else "stale" if status == "stale" else "unknown"
    )
    assert reason in readiness.reason_codes
    assert readiness.candidate_count == 0


@pytest.mark.parametrize(
    "variant",
    (
        "authority_ambiguous",
        "model_conflicting",
        "mapping_missing",
        "usage_only",
        "uninvocable",
        "api_unavailable",
        "model_reasoning_cap",
    ),
)
def test_global_pilot_readiness_fail_closes_ambiguous_conflicting_mapping_and_runner_evidence(
    variant: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    classes, config, models = _pilot_configuration()
    evidence = _pilot_readiness_evidence()
    if variant == "authority_ambiguous":
        evidence = replace(evidence, pool_authorities=evidence.pool_authorities * 2)
        expected = "pool_authority_ambiguous"
    elif variant == "model_conflicting":
        projection = evidence.model_invocability
        evidence = replace(
            evidence,
            model_invocability=replace(
                projection, capabilities=projection.capabilities * 2
            ),
        )
        expected = "model_capability_conflicting"
    elif variant == "mapping_missing":
        evidence = replace(evidence, pool_authorities=())
        expected = "pool_authority_missing"
    elif variant == "usage_only":
        evidence = replace(
            evidence,
            model_invocability=usage_snapshot._UNATTESTED_MODEL_INVOCABILITY,
        )
        expected = "model_capability_missing"
    elif variant == "uninvocable":
        evidence = _pilot_readiness_evidence(runner_invocable=False)
        expected = "model_uninvocable"
    elif variant == "model_reasoning_cap":
        evidence = _pilot_readiness_evidence(model_id="gpt-6.1-sol")
        expected = "model_policy_mismatch"
    else:
        evidence = _pilot_readiness_evidence(supported_in_api=False)
        expected = "model_policy_mismatch"

    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2",
        lambda *, clock: evidence,
    )
    readiness = _read_global_pilot_readiness_for_config(
        config=config,
        classes=classes,
        model_registry=models,
        now=lambda: NOW,
    )
    assert readiness.pilot == "blocked"
    assert expected in readiness.reason_codes
    assert readiness.candidate_count == 0


@pytest.mark.parametrize(
    ("sol_eligible", "worker_model", "expected_reasons"),
    (
        (True, "gpt-6-luna", ("model_capability_missing",)),
        (False, "gpt-6-luna", ("pool_authority_unready", "model_policy_mismatch")),
        (True, "gpt-6-sol", ("model_policy_mismatch",)),
    ),
)
def test_pilot_readiness_classifies_worker_proof_when_leadership_proof_is_missing(
    monkeypatch: pytest.MonkeyPatch,
    sol_eligible: bool,
    worker_model: str,
    expected_reasons: tuple[str, ...],
):
    classes, config, models = _pilot_configuration()
    evidence = _pilot_readiness_evidence(status="partial", model_id="gpt-6-luna")
    (account,) = evidence.accounts
    quota = usage_snapshot.CurrentQuotaV2(
        NOW - timedelta(minutes=1), NOW + timedelta(minutes=14), 72.0,
    )
    account = replace(account, current_quota=quota)
    (authority,) = evidence.pool_authorities
    (capability,) = evidence.model_invocability.capabilities
    evidence = replace(
        evidence,
        accounts=(account, replace(account, account_id="worker-pool")),
        pool_authorities=(
            replace(authority, hive_available=sol_eligible),
            replace(authority, account_id="worker-pool", allowed_model_families=("luna",)),
        ),
        model_invocability=replace(
            evidence.model_invocability,
            capabilities=(
                replace(capability, account_id="worker-pool", model_id=worker_model),
            ),
        ),
    )
    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2", lambda *, clock: evidence,
    )
    readiness = _read_global_pilot_readiness_for_config(
        config=config, classes=classes, model_registry=models, now=lambda: NOW,
    )
    assert readiness.pilot == "blocked"
    assert readiness.candidate_count == 0
    assert readiness.reason_codes == expected_reasons


@pytest.mark.parametrize(
    ("sol_proof", "expected_pilot", "expected_reason"),
    (
        (None, "blocked", "model_capability_missing"),
        ({"runner_invocable": False}, "blocked", "model_uninvocable"),
        ({"supported_in_api": False}, "blocked", "model_policy_mismatch"),
        ({}, "ready", None),
    ),
)
def test_pilot_readiness_checks_proof_for_each_eligible_leadership_route(
    monkeypatch, sol_proof, expected_pilot, expected_reason,
):
    classes, config, models = _pilot_configuration()
    evidence = _pilot_readiness_evidence(model_id="gpt-6-luna")
    (account,) = evidence.accounts
    (authority,) = evidence.pool_authorities
    (luna,) = evidence.model_invocability.capabilities
    accounts = (account,)
    authorities = (authority,)
    capabilities = (luna,)
    if sol_proof is not None:
        # A second eligible account still waits for a Sol proof.
        accounts += (replace(account, account_id="waiting-pool"),)
        authorities += (replace(authority, account_id="waiting-pool"),)
        capabilities += (replace(luna, model_id="gpt-6-sol", **sol_proof),)
    evidence = replace(
        evidence, accounts=accounts, pool_authorities=authorities,
        model_invocability=replace(evidence.model_invocability, capabilities=capabilities),
    )
    monkeypatch.setattr(
        "the_hive.hive.runtime.read_usage_evidence_v2", lambda *, clock: evidence,
    )
    readiness = _read_global_pilot_readiness_for_config(
        config=config, classes=classes, model_registry=models, now=lambda: NOW,
    )
    assert readiness.pilot == expected_pilot
    if expected_reason is None:
        assert readiness.reason_codes == ()
    else:
        assert expected_reason in readiness.reason_codes
        if sol_proof is not None:
            assert "model_capability_missing" not in readiness.reason_codes


def test_global_pilot_diagnostic_readiness_never_turns_runtime_authority_green(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    classes, config, _models = _pilot_configuration()
    readiness = GlobalPilotReadinessV1(
        pilot="ready",
        generation_id="a" * 32,
        freshness="fresh",
        candidate_count=1,
        reason_codes=(),
    )
    monkeypatch.setattr(
        "the_hive.hive.runtime._read_global_pilot_readiness_for_config",
        lambda **_kwargs: readiness,
    )

    evidence = read_hive_runtime_evidence(
        catalog_path=ROOT / "codex-agent-classes.json",
        config_path=ROOT / "codex-hive.json",
        state_root=tmp_path / "state",
        now=lambda: NOW,
    )

    assert evidence.global_pilot_readiness == readiness
    assert evidence.authority == "fail_closed"


def test_external_ready_object_cannot_open_enforced_gate_or_bypass_exact_request_revalidation() -> (
    None
):
    classes, config, models = _pilot_configuration()
    external = GlobalPilotReadinessV1(
        pilot="ready",
        generation_id="a" * 32,
        freshness="fresh",
        candidate_count=1,
        reason_codes=(),
    )
    assert enforced_pilot_gate(config, classes, external, now=lambda: NOW) == {
        "allowed": False,
        "reason_code": "pilot_account_attestation_invalid",
        "raw_output": "not_returned",
    }
    legacy_classes = {
        **classes,
        "koenigin": replace(
            classes["koenigin"],
            allowed_model_families=("terra", "sol"),
            min_reasoning="medium",
            max_reasoning="xhigh",
        ),
    }
    assert enforced_pilot_gate(config, legacy_classes, external, now=lambda: NOW) == {
        "allowed": False,
        "reason_code": "pilot_config_invalid",
        "raw_output": "not_returned",
    }
    binding = AccountPoolBindingV1("attested-pool", "dynamic-pool", "openai")
    assert exact_pool_authority_revalidation(binding, reader=lambda: external) is False
