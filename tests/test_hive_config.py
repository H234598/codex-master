import base64
from contextlib import nullcontext
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
from pathlib import Path
import traceback
from types import SimpleNamespace

import pytest

from the_hive.hive.config import (
    AgentClassCatalogSnapshot,
    HiveConfigError,
    load_agent_class_catalog,
    load_agent_class_catalog_snapshot,
    load_agent_class_catalog_snapshot_bytes,
    load_hive_config,
    load_hive_config_bytes,
    select_protected_runtime_config,
)
from the_hive.hive import config as config_module
from the_hive.hive.state import HiveStateStore, VaultProtectionError


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("attested_read", (False, True))
def test_maintenance_declarations_reject_invalid_repository_id(
    tmp_path: Path,
    attested_read: bool,
) -> None:
    classes = load_agent_class_catalog(ROOT / "codex-agent-classes.json")
    path = tmp_path / "codex-maintenance.json"
    payload = json.loads((ROOT / "codex-maintenance.json").read_bytes())
    payload["repositories"][0]["repo_id"] = "Example"
    path.write_text(json.dumps(payload))
    read = Path.read_bytes if attested_read else None

    with pytest.raises(HiveConfigError, match="invalid_maintenance_repository_id"):
        config_module.load_maintenance_declarations(path, classes, read=read)


@pytest.mark.parametrize(
    "change",
    (
        "none", "branch", "remote", "principal", "repository", "mode", "flags", "digest", "seed",
        "declared_only", "declared_and_accepted", "different_container",
        "different_registration", "missing_baseline_repository",
    ),
)
def test_runtime_config_uses_only_an_accepted_compatible_checkpoint(
    monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    classes = load_agent_class_catalog(ROOT / "codex-agent-classes.json")
    baseline = load_hive_config(ROOT / "codex-hive.json", classes)
    repositories = [
        {**entry, "remote_identity": "git@github.com:H234598/codex-master.git",
         "config_digest": "sha256:" + "b" * 64, "project_container": "/projects/codex-master"}
        for entry in baseline.repositories
    ]
    principals = [dict(entry) for entry in baseline.principals]
    accepted = SimpleNamespace(
        schema_version=3, digest="sha256:" + "c" * 64, mode=baseline.mode,
        feature_flags=dict(baseline.feature_flags), repositories=repositories, principals=principals,
    )
    declared_project = {
        "repo_id": "katmed-esp", "default_branch": "main",
        "remote_identity": "https://github.com/H234598/CatMed_ESP.git",
        "config_digest": "sha256:" + "e" * 64, "project_container": "/projects/Katmed_ESP",
    }
    maintenance = config_module.load_hive_config_payload(
        {**baseline.canonical_payload(), "principals": [], "repositories": [declared_project]},
        classes,
    )
    if change == "branch":
        repositories[0]["default_branch"] = "other"
    elif change == "remote":
        repositories[0]["remote_identity"] = "https://github.com/example/other"
    elif change == "principal":
        principals[0]["class_id"] = "arbeitsbiene"
    elif change == "repository":
        repositories.append({**repositories[0], "repo_id": "another-project"})
    elif change == "mode":
        accepted.mode = "shadow"
    elif change == "flags":
        accepted.feature_flags["sp0_passive"] = True
    elif change in ("declared_and_accepted", "different_container", "different_registration"):
        extra = dict(declared_project)
        if change == "different_container":
            extra["project_container"] = "/projects/other"
        if change == "different_registration":
            extra["config_digest"] = "sha256:" + "f" * 64
        repositories.append(extra)
    elif change == "missing_baseline_repository":
        repositories[:] = [declared_project]

    raw = b"content decoded by the production config parser"
    seen = []

    def parse(data, profiles):
        assert data == raw and profiles is classes
        return accepted

    def require_accepted():
        if change == "seed":
            raise VaultProtectionError("vault_protection_seed_only")
        seen.append("accepted")

    record = {
        "config_bytes_base64": base64.b64encode(raw).decode(),
        "source_config_path": "/projects/codex-master/repo/codex-hive.json",
        "config_generation": "sha256:" + "d" * 64 if change == "digest" else accepted.digest,
        "source_raw_digest": hashlib.sha256(raw).hexdigest(),
    }
    lease = SimpleNamespace(require_accepted=require_accepted, record=record,
                            revalidate=lambda: seen.append("revalidated"))
    monkeypatch.setattr(config_module, "load_hive_config_bytes", parse)
    monkeypatch.setattr(HiveStateStore, "open_vault_protection_checkpoint", lambda: nullcontext(lease))
    if change in ("none", "declared_only", "declared_and_accepted"):
        assert select_protected_runtime_config(
            baseline, classes, maintenance=maintenance if change != "none" else None,
        ) == (
            accepted, (record["source_config_path"], "sha256:" + record["source_raw_digest"]),
        )
        assert seen == ["accepted", "revalidated"]
    elif change == "seed":
        with pytest.raises(VaultProtectionError, match="vault_protection_seed_only"):
            select_protected_runtime_config(baseline, classes, maintenance=maintenance)
        assert seen == []
    else:
        reason = "vault_protection_checkpoint_invalid" if change == "digest" else "runtime_protected_policy_mismatch"
        with pytest.raises(HiveConfigError, match=reason):
            select_protected_runtime_config(baseline, classes, maintenance=maintenance)
        assert seen == ["accepted"]


def test_public_class_and_hive_examples_load_with_stable_digest() -> None:
    classes = load_agent_class_catalog(ROOT / "codex-agent-classes.json")
    config = load_hive_config(ROOT / "codex-hive.json", classes)
    assert classes["gottbiene"].scope_kind == "global"
    assert config.mode == "enforced"
    assert config.repositories == (
        {
            "config_digest": "sha256:d88da7c0121fcad0eac9cb11d3a884a8f41ea9cb2d708fa6142ad1bb82d3de85",
            "default_branch": "main",
            "remote_identity": "https://github.com/H234598/codex-master.git",
            "repo_id": "codex-master",
        },
    )
    assert config.principals == (
        {
            "class_id": "gottbiene",
            "parent_principal_id": None,
            "principal_id": "godbee-main",
            "repo_id": None,
        },
        {
            "class_id": "koenigin",
            "parent_principal_id": "godbee-main",
            "principal_id": "queen-codex-master",
            "repo_id": "codex-master",
        },
    )
    assert config.digest.startswith("sha256:")


def test_public_classes_expose_resolver_profiles() -> None:
    classes = load_agent_class_catalog(ROOT / "codex-agent-classes.json")

    assert classes["goettin"].resolver_profile == (
        "persistent",
        ("persistent",),
        ("sol",),
        "max",
        "max",
    )
    assert classes["gottbiene"].resolver_profile == (
        "persistent",
        ("persistent",),
        ("sol",),
        "max",
        "max",
    )
    assert classes["koenigin"].resolver_profile == (
        "persistent",
        ("persistent",),
        ("sol",),
        "max",
        "max",
    )
    assert classes["teamleiterin"].resolver_profile == (
        "persistent",
        ("persistent",),
        ("sol",),
        "low",
        "xhigh",
    )
    assert classes["teamleiterin"].allowed_model_ids == (
        "gpt-6-sol", "gpt-6.1-sol", "gpt-6.2-sol",
    )
    assert classes["spezialistin"].resolver_profile == (
        "binding",
        ("binding",),
        ("luna", "sol", "astra"),
        "high",
        "xhigh",
    )
    assert classes["arbeitsbiene"].resolver_profile[0] == "ephemeral"


def test_checked_in_example_configs_are_public_and_loadable() -> None:
    examples = ROOT / "examples"
    classes = load_agent_class_catalog(examples / "codex-agent-classes.json")
    config = load_hive_config(examples / "codex-hive.json", classes)
    policy = json.loads(
        (examples / "codex-model-policy.json").read_text(encoding="utf-8")
    )
    assert config.mode == "shadow"
    assert policy["schema_version"] == 1
    assert all("token" not in json.dumps(item).lower() for item in policy["models"])


def test_hive_loader_rejects_unknown_class_and_global_repository_scope(
    tmp_path: Path,
) -> None:
    classes_path = tmp_path / "classes.json"
    classes_path.write_text(
        (ROOT / "codex-agent-classes.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    classes = load_agent_class_catalog(classes_path)
    config_path = tmp_path / "hive.json"
    config_path.write_text(
        '{"schema_version":1,"mode":"shadow","repositories":[],"principals":[{"principal_id":"god","class_id":"unknown","parent_principal_id":null,"repo_id":null}],"feature_flags":{}}',
        encoding="utf-8",
    )
    with pytest.raises(HiveConfigError, match="unknown_principal_class"):
        load_hive_config(config_path, classes)


def test_catalog_snapshot_reads_exactly_once_and_hashes_that_same_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalog = tmp_path / "classes.json"
    raw = (ROOT / "codex-agent-classes.json").read_bytes()
    calls = 0

    def one_read(path: Path) -> bytes:
        nonlocal calls
        assert path == catalog
        calls += 1
        if calls != 1:
            raise AssertionError("second_catalog_byte_read")
        return raw

    monkeypatch.setattr(Path, "read_bytes", one_read)
    snapshot = load_agent_class_catalog_snapshot(catalog)
    assert calls == 1
    assert snapshot.digest == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert snapshot.classes["teamleiterin"].class_id == "teamleiterin"


def test_attested_catalog_and_hive_config_bytes_use_the_same_strict_contract() -> None:
    catalog_raw = (ROOT / "codex-agent-classes.json").read_bytes()
    config_raw = (ROOT / "codex-hive.json").read_bytes()

    snapshot = load_agent_class_catalog_snapshot_bytes(catalog_raw)
    config = load_hive_config_bytes(config_raw, snapshot.classes)

    assert snapshot.digest == "sha256:" + hashlib.sha256(catalog_raw).hexdigest()
    assert config.mode == "enforced"
    with pytest.raises(HiveConfigError, match="hive_config_unavailable"):
        load_hive_config_bytes(b"{", snapshot.classes)


def test_catalog_snapshot_is_deeply_immutable_after_direct_construction() -> None:
    profile = load_agent_class_catalog(ROOT / "codex-agent-classes.json")[
        "teamleiterin"
    ]
    source = {"teamleiterin": profile}
    snapshot = AgentClassCatalogSnapshot(source, "sha256:" + "a" * 64)
    source.clear()
    assert tuple(snapshot.classes) == ("teamleiterin",)
    with pytest.raises(TypeError):
        snapshot.classes["forged"] = profile  # type: ignore[index]
    with pytest.raises(FrozenInstanceError):
        snapshot.classes["teamleiterin"].capabilities += ("forged",)
    with pytest.raises(AttributeError):
        snapshot.classes["teamleiterin"].capabilities.append("forged")  # type: ignore[attr-defined]
    with pytest.raises(HiveConfigError, match="invalid_class_resolver_profile"):
        replace(profile, allowed_lifecycles=["persistent"])


def test_catalog_snapshot_missing_file_is_fail_closed_and_publicly_redacted(
    tmp_path: Path,
) -> None:
    marker = (
        "catalog-payload-class-member-principal-repo-home-session-journal-path-secret"
    )
    missing = tmp_path / f"{marker}.json"

    with pytest.raises(HiveConfigError) as raised:
        load_agent_class_catalog_snapshot(missing)

    assert str(raised.value) == "class_catalog_unavailable"
    assert raised.value.__cause__ is None
    rendered = "".join(traceback.format_exception(raised.value))
    assert marker not in rendered
    assert str(tmp_path) not in rendered


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (
            b'{"catalog-payload-class-member-principal-repo-home-session-journal-secret":"\\xff"}',
            "class_catalog_unavailable",
        ),
        (
            b'{"catalog-payload-class-member-principal-repo-home-session-journal-secret":[]}',
            "invalid_class_catalog",
        ),
    ],
)
def test_catalog_snapshot_invalid_input_is_fail_closed_and_publicly_redacted(
    tmp_path: Path, raw: bytes, reason: str
) -> None:
    marker = "catalog-payload-class-member-principal-repo-home-session-journal-secret"
    catalog = tmp_path / f"{marker}.json"
    catalog.write_bytes(raw)

    with pytest.raises(HiveConfigError) as raised:
        load_agent_class_catalog_snapshot(catalog)

    assert str(raised.value) == reason
    assert raised.value.__cause__ is None
    rendered = "".join(traceback.format_exception(raised.value))
    assert marker not in rendered
    assert str(catalog) not in rendered
