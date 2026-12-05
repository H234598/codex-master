from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from conftest import regular_home_files_for_test

from the_hive import server
from the_hive.fleet_registry import AgentDescriptor, Provider, RunnerKind
from the_hive.fleet_service import FleetConflictError
from the_hive.hive import hourly_probe as hourly_probe_module
from the_hive.hive.hourly_probe import run_probe
from the_hive.runtime_layout import RuntimeLayout


@pytest.fixture(autouse=True)
def runtime_probe_record(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, hermetic_codex_skill_home: Path
) -> None:
    """Materialize the canonical green record; never replace the gate or lock."""

    state_directory = tmp_path / "probe-state"
    repository = tmp_path / "probe-repository"
    command = repository / "bin" / "codex-master-mcp"
    command.parent.mkdir(parents=True)
    runtime = {
        "schema_version": 1,
        "mode": "enforced",
        "counts": {"principals": 1, "repositories": 1},
        "checks": {"authority": "fail_closed", "repository": "ready", "state": "ready"},
        "config_digest": "sha256:" + "a" * 64,
        "catalog_digest": "sha256:" + "b" * 64,
        "repository": "ready",
        "principal": "ready",
        "authority": "fail_closed",
        "state": "ready",
        "pilot": "ready",
        "reason_codes": [],
        "mutation_performed": False,
        "raw_output": "not_returned",
        "global_pilot_readiness": {
            "schema_version": 1,
            "pilot": "ready",
            "generation_id": "c" * 32,
            "freshness": "fresh",
            "candidate_count": 1,
            "reason_codes": [],
            "raw_output": "not_returned",
        },
    }
    healthy = {
        "hive status": (runtime, True),
        "hive doctor": (
            {
                **{
                    key: value
                    for key, value in runtime.items()
                    if key not in {"schema_version", "counts", "authority"}
                },
                "healthy": False,
            },
            True,
        ),
    }
    layout = Mock(spec=RuntimeLayout)
    layout.mcp_entrypoint = command
    layout.read_attested_file.return_value = (
        b'{"principals":[{"principal_id":"queen-one","class_id":"koenigin",'
        b'"repo_id":"codex-master"}]}'
    )
    monkeypatch.setattr(
        hourly_probe_module,
        "_runtime_status_json",
        lambda _layout, *, protected_home_runtime=False: (
            {
                "ok": True,
                "metadata": {"ok": True, "reason_code": "ok"},
                "mcp_surface": {
                    "ok": True,
                    "initialize": True,
                    "tools_list": True,
                    "tool_count": 1,
                    "reason_code": "ok",
                },
                "raw_output": "not_returned",
            },
            True,
            {
                "code": "ok",
                "exit_code": 0,
                "stderr": {"state": "empty", "excerpt": "", "redaction_applied": False},
            },
        ),
    )
    run_probe(
        layout=layout,
        state_directory=state_directory,
        now=lambda: datetime.now(UTC),
        runner=lambda _command, *arguments: healthy[" ".join(arguments)],
    )
    monkeypatch.setattr(
        hourly_probe_module, "_probe_state_root", lambda: state_directory
    )
    monkeypatch.setenv("CODEX_MASTER_MCP_STATE", str(state_directory))
    monkeypatch.delenv("CODEX_AGENT_MCP_STATE", raising=False)


def test_home_snapshot_rejects_symlinks(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "link").symlink_to(tmp_path / "outside")
    with pytest.raises(AssertionError, match="unexpected symlink"):
        regular_home_files_for_test(home)


def test_home_snapshot_rejects_symlink_root(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)
    with pytest.raises(AssertionError, match="untrusted test home"):
        regular_home_files_for_test(alias)


def test_home_snapshot_propagates_unreadable_directory(tmp_path: Path) -> None:
    home = tmp_path / "home"
    inaccessible = home / "private"
    inaccessible.mkdir(parents=True)
    inaccessible.chmod(0)
    try:
        with pytest.raises(PermissionError):
            regular_home_files_for_test(home)
    finally:
        inaccessible.chmod(0o700)


def test_v1_series_apply_remains_compatible_with_dual_schema_reader() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            result = server.fleet_series_apply(
                prefix="d",
                count=2,
                runner="codex_cli",
                provider="ollama_local",
                model="local-model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            snapshot = server.current_fleet_service().load()
            inventory = server.current_agent_inventory()
    assert result["created_count"] == 2
    assert snapshot.schema_version == 1
    assert inventory.agent_ids == ("d1", "d2")


def _runner(root: Path) -> Path:
    path = root / "runner"
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o700)
    return path


def test_series_plan_is_read_only_and_redacted() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
        ):
            result = server.fleet_series_plan(
                prefix="d",
                count=3,
                runner="codex_cli",
                provider="ollama_local",
                model="local-model",
                account_id=None,
                expected_generation=1,
            )
        assert result["mutation_performed"] is False
        assert result["create_count"] == 3
        assert result["pool_root"] == "not_returned"
        assert not (root / "state").exists()
        assert not (root / "pool").exists()


def test_series_apply_grows_only_the_tail_and_publishes_inventory() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            first = server.fleet_series_apply(
                prefix="d",
                count=3,
                runner="codex_cli",
                provider="ollama_local",
                model="local-model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            before = {
                str(path.relative_to(root / "pool" / "d1")): (
                    path.lstat().st_ino,
                    path.lstat().st_mtime_ns,
                    path.read_bytes(),
                )
                for path in regular_home_files_for_test(root / "pool" / "d1")
            }
            second = server.fleet_series_apply(
                prefix="d",
                count=5,
                runner="codex_cli",
                provider="ollama_local",
                model="local-model",
                account_id=None,
                expected_generation=2,
                codex_executable=executable,
            )
            after = {
                str(path.relative_to(root / "pool" / "d1")): (
                    path.lstat().st_ino,
                    path.lstat().st_mtime_ns,
                    path.read_bytes(),
                )
                for path in regular_home_files_for_test(root / "pool" / "d1")
            }
            inventory = server.current_agent_inventory()
        assert first["created_count"] == 3
        assert second["created_count"] == 2
        assert before == after
        assert inventory.agent_ids == ("d1", "d2", "d3", "d4", "d5")
        assert (
            json.loads((root / "pool" / server.FLEET_POOL_MARKER_FILE).read_text())[
                "kind"
            ]
            == "codex_master_fleet_pool"
        )


def test_ollama_home_uses_bounded_codex_profile_and_model_catalog() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=1,
                runner="codex_cli",
                provider="ollama_local",
                model="llama3.2:3b",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
        home = root / "pool" / "d1"
        config = (home / "config.toml").read_text(encoding="utf-8")
        catalog = json.loads((home / "model.json").read_text(encoding="utf-8"))
    assert 'model_provider = "ollama-launch"' in config
    assert f'model_catalog_json = "{home / "model.json"}"' in config
    assert 'base_url = "http://127.0.0.1:11434/v1/"' in config
    assert 'wire_api = "responses"' in config
    assert catalog["models"][0]["slug"] == "llama3.2:3b"
    assert catalog["models"][0]["context_window"] == 131072
    assert catalog["models"][0]["supports_parallel_tool_calls"] is False


@pytest.mark.parametrize("interrupt_after_cas", (False, True))
def test_unchanged_ollama_series_migrates_legacy_common_without_replacing_homes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt_after_cas: bool
) -> None:
    pool = tmp_path / "pool"
    monkeypatch.setattr(server, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", pool)
    monkeypatch.setattr(server, "pool_home_processes", lambda _home: [])
    synthetic_native = _runner(tmp_path)
    monkeypatch.setattr(server, "_canonical_codex_wrapper_path", lambda: synthetic_native)
    monkeypatch.setattr(server, "_native_codex_cli_path_from_wrapper", lambda path: path)
    monkeypatch.setattr(server, "_attested_native_codex_payload_path", lambda path: path)
    options = dict(
        prefix="o-a",
        count=2,
        runner="codex_cli",
        provider="ollama_local",
        model="llama3.2:3b",
        account_id=None,
        skill_profile="worker",
        task_profile="simple_only",
    )
    markers = {}
    preserved = {}
    legacy_configs = {}
    with server.temporary_agent_inventory(None):
        created = server.fleet_series_apply(
            **options, expected_generation=1, codex_executable=synthetic_native
        )
        for home in (pool / "o-a1", pool / "o-a2"):
            marker_path = home / ".codex-fleet-agent.json"
            marker = json.loads(marker_path.read_text())
            marker.pop("common_policy")
            marker["schema_version"] = 1
            for name in ("AGENTS.md", "AGENTS.class-worker.md"):
                old = b"previous Hive instructions\n"
                (home / name).write_bytes(old)
                marker["files"][name] = hashlib.sha256(old).hexdigest()
            markers[marker_path] = json.dumps(marker).encode()
            marker_path.write_bytes(markers[marker_path])
            if interrupt_after_cas:
                config = home / "config.toml"
                config.write_text(
                    'service_tier = "default"\n'
                    'model = "llama3.2:3b"\n'
                    'approval_policy = "never"\n'
                    'sandbox_mode = "danger-full-access"\n'
                    'model_provider = "ollama-launch"\n'
                    '[model_providers.ollama-launch]\n'
                    'name = "Ollama"\n'
                    'base_url = "http://127.0.0.1:11434/v1/"\n'
                    'wire_api = "responses"\n'
                    '[tui]\n'
                    'animations = false\n'
                    f'[projects.{json.dumps(str(home))}]\n'
                    'trust_level = "trusted"\n'
                )
                legacy_configs[config] = tomllib.loads(config.read_text())
            auth = home / "auth.json"
            auth.write_bytes(b"{}")
            auth.chmod(0o600)
            for name in ("codex", "config.toml", "model.json", "auth.json"):
                path = home / name
                if path not in legacy_configs:
                    preserved[path] = (path.read_bytes(), path.stat().st_ino)

        before = server.current_fleet_service().load()
        if interrupt_after_cas:
            config = pool / "o-a1/config.toml"
            original_config = config.read_bytes()
            config.write_bytes(original_config.replace(b"animations = false", b"animations = 0"))
            with pytest.raises(server.AgentError, match="fleet_home_content_invalid"):
                server.fleet_series_plan(**options, expected_generation=before.generation)
            config.write_bytes(original_config)
            marker_path = pool / "o-a1/.codex-fleet-agent.json"
            malformed = json.loads(markers[marker_path])
            malformed["files"]["config.toml"] = None
            marker_path.write_text(json.dumps(malformed))
            with pytest.raises(server.AgentError, match="fleet_home_content_invalid"):
                server.fleet_series_plan(**options, expected_generation=before.generation)
            marker_path.write_bytes(markers[marker_path])
        missing = pool / "o-a2"
        moved = tmp_path / "temporarily-missing"
        missing.rename(moved)
        with pytest.raises(server.AgentError, match="fleet_ollama_common_mixed_materialization"):
            server.fleet_series_plan(**options, expected_generation=before.generation)
        moved.rename(missing)
        plan = server.fleet_series_plan(
            **options, expected_generation=created["generation"]
        )
        assert plan["update_count"] == 2
        assert all(path.read_bytes() == data for path, data in markers.items())

        monkeypatch.setattr(server, "_fleet_tmux_state", lambda _session: "running")
        with pytest.raises(server.AgentError, match="fleet_agent_running"):
            server.fleet_series_apply(**options, expected_generation=before.generation)
        assert server.current_fleet_service().load() == before
        assert all(path.read_bytes() == data for path, data in markers.items())

        monkeypatch.setattr(server, "_fleet_tmux_state", lambda _session: "stopped")
        if interrupt_after_cas:
            class Interrupted(BaseException):
                pass

            apply_inplace = server.apply_q_series_update

            def fault(phase: str) -> None:
                if phase == "after_cas":
                    raise Interrupted

            def interrupt(updates, **kwargs):
                return apply_inplace(updates, **kwargs, _fault=fault)

            monkeypatch.setattr(server, "apply_q_series_update", interrupt)
            with pytest.raises(Interrupted):
                server.fleet_series_apply(**options, expected_generation=before.generation)
            assert server.fleet_recovery_status()["state"] == "inplace_pending"
            model_catalog = pool / "o-a1/model.json"
            model_catalog.write_bytes(b'{"models":[]}')
            with pytest.raises(server.FleetInplaceUpdateError):
                server.fleet_recovery_retry()
            assert server.fleet_recovery_status()["state"] == "inplace_pending"
            model_catalog.write_bytes(preserved[model_catalog][0])
            assert server.fleet_recovery_retry()["state"] == "ready"
        else:
            result = server.fleet_series_apply(**options, expected_generation=before.generation)
            assert result["updated_count"] == 2
            assert result["created_count"] == result["removed_count"] == 0
        after = server.current_fleet_service().load()
        assert after.generation == before.generation + 1
        assert after.series == before.series
        assert not server.fleet_recovery_status()["blocking"]
        assert server.fleet_series_plan(
            **options, expected_generation=after.generation
        )["keep_count"] == 2

    for path in markers:
        assert json.loads(path.read_text())["schema_version"] == 2
        assert "Terra ist in jeder Version gesperrt." in (path.parent / "AGENTS.md").read_text()
    assert {
        path: (path.read_bytes(), path.stat().st_ino) for path in preserved
    } == preserved
    for path, config in legacy_configs.items():
        assert tomllib.loads(path.read_text()) == config | {
            "model_catalog_json": str(path.parent / "model.json"),
            "features": {"daemon_auto_start": False},
        }



@pytest.mark.parametrize("interrupt_after_cas", (False, True))
def test_unchanged_gemini_series_migrates_existing_home_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt_after_cas: bool
) -> None:
    from the_hive.fleet_registry import AuthKind, FleetAccount, FleetSnapshot, LimitState, SecretState

    pool = tmp_path / "pool"
    monkeypatch.setattr(server, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", pool)
    monkeypatch.setattr(server, "pool_home_processes", lambda _home: [])
    monkeypatch.setattr(server, "_fleet_tmux_state", lambda _session: "stopped")
    options = dict(prefix="h", count=1, runner="gemini_cli", provider="gemini_api",
                   model="auto", account_id="fixture", skill_profile="worker")
    with server.temporary_agent_inventory(None):
        service = server.current_fleet_service()
        account = FleetAccount(
            "fixture", "Account", Provider.GEMINI_API, AuthKind.API_KEY,
            SecretState.CONFIGURED, LimitState.READY, True, None, datetime.now(UTC).isoformat(), None,
        )
        service.commit_snapshot(FleetSnapshot(1, 2, (account,), ()), expected_generation=1)
        server.fleet_series_apply(**options, expected_generation=2, gemini_executable=_runner(tmp_path))
        home = pool / "h1"
        journal_marker = home / server.FLEET_AGENT_MARKER_FILE
        payload = json.loads(journal_marker.read_bytes())
        payload.pop("common_policy")
        payload["schema_version"] = 1
        for name in (".gemini/GEMINI.md", ".gemini/AGENTS.class-worker.md"):
            (home / name).write_bytes(b"old common test fixture")
            payload["files"][name] = hashlib.sha256(b"old common test fixture").hexdigest()
        journal_marker.write_bytes(json.dumps(payload).encode())
        history = home / ".gemini/history/project/session.json"
        history.parent.mkdir(parents=True, mode=0o700)
        history.parent.parent.chmod(0o700)
        history.write_bytes(b"preserved session")
        history.chmod(0o600)
        residue = home / "skills/.portable/agents/autofix"
        for path in (residue.parents[2], residue.parents[1], residue.parent, residue):
            path.mkdir(mode=0o700, exist_ok=True)
        managed_skill = residue.parent / "owned-fixture/SKILL.md"
        managed_skill.parent.mkdir(mode=0o700)
        managed_skill.write_bytes(b"existing managed skill")
        managed_skill.chmod(0o600)
        skill_name = managed_skill.relative_to(home).as_posix()
        payload["files"][skill_name] = hashlib.sha256(managed_skill.read_bytes()).hexdigest()
        payload["managed_files"] = sorted(payload["files"])
        journal_marker.write_bytes(json.dumps(payload).encode())
        stable = (home, home / ".gemini", history, home / "gemini", home / ".gemini/settings.json", residue, managed_skill)
        before_inodes = [path.stat().st_ino for path in stable]
        installed = service.load()
        active_leaf = residue / "SKILL.md"
        active_leaf.write_bytes(b"not managed by this home")
        active_leaf.chmod(0o600)
        with pytest.raises(server.AgentError, match="fleet_home_content_invalid"):
            server.fleet_series_plan(**options, expected_generation=installed.generation)
        active_leaf.unlink()
        plan = server.fleet_series_plan(**options, expected_generation=installed.generation)
        assert (plan["create_count"], plan["update_count"], plan["remove_count"]) == (0, 1, 0)

        if not interrupt_after_cas:
            before_marker = journal_marker.read_bytes()
            unexpected = home / "unmanaged"
            unexpected.mkdir(mode=0o700)
            with pytest.raises(server.AgentError, match="fleet_home_content_invalid"):
                server.fleet_series_apply(**options, expected_generation=installed.generation)
            assert service.load() == installed
            assert journal_marker.read_bytes() == before_marker
            assert unexpected.is_dir()
            unexpected.rmdir()

        if interrupt_after_cas:
            class Crash(BaseException):
                pass

            apply_inplace = server.apply_q_series_update

            def fault(phase: str) -> None:
                if phase == "after_cas":
                    raise Crash

            def interrupt(updates, **kwargs):
                return apply_inplace(updates, **kwargs, _fault=fault)

            monkeypatch.setattr(server, "apply_q_series_update", interrupt)
            with pytest.raises(Crash):
                server.fleet_series_apply(**options, expected_generation=installed.generation)
            assert server.fleet_recovery_status()["state"] == "inplace_pending"
            assert server.fleet_recovery_retry()["state"] == "ready"
        else:
            result = server.fleet_series_apply(**options, expected_generation=installed.generation)
            assert (result["created_count"], result["updated_count"], result["removed_count"]) == (0, 1, 0)

        after = service.load()
        assert after.generation == installed.generation + 1
        assert after.series == installed.series
        assert after.accounts == installed.accounts
        assert [path.stat().st_ino for path in stable] == before_inodes
        assert history.read_bytes() == b"preserved session"
        assert json.loads(journal_marker.read_bytes())["schema_version"] == 2
        assert "Terra ist in jeder Version gesperrt." in (home / ".gemini/GEMINI.md").read_text()
        assert server.fleet_series_plan(**options, expected_generation=after.generation)["update_count"] == 0

def test_series_disable_is_registry_only_and_removes_from_dispatch_inventory() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=1,
                runner="codex_cli",
                provider="ollama_local",
                model="local-model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            result = server.fleet_series_disable(prefix="d", expected_generation=2)
            inventory = server.current_agent_inventory()
        assert result["generation"] == 3
        assert inventory.agents["d1"].enabled is False
        assert (root / "pool" / "d1").exists()


def test_series_disable_is_registry_only() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=2,
                runner="codex_cli",
                provider="ollama_local",
                model="local-model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            with (
                patch.object(
                    server,
                    "stop_agent",
                    side_effect=AssertionError("stop I/O attempted"),
                ),
                patch.object(
                    server,
                    "update_watchdog_marker",
                    side_effect=AssertionError("watchdog I/O attempted"),
                ),
            ):
                result = server.fleet_series_disable(prefix="d", expected_generation=2)
            snapshot = server.current_fleet_service().load()

    assert result["generation"] == 3
    assert snapshot.series[0].enabled is False


def test_provider_wrapper_keeps_only_provider_secret() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        agent = AgentDescriptor(
            "d1",
            "d",
            1,
            "D 1",
            RunnerKind.GEMINI_CLI,
            Provider.GEMINI_API,
            "model",
            "SENTINEL-ACCOUNT-ID",
            root / "home",
            "session",
            True,
        )
        text = server.fleet_wrapper_text(agent, root / "gemini")
    assert "GEMINI_CLI_HOME" in text
    assert "unset CODEX_HOME" in text
    assert "HF_TOKEN" in text
    assert "SENTINEL-ACCOUNT-ID" not in text


def test_series_apply_updates_overlapping_homes_and_recreates_missing_homes() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=2,
                runner="codex_cli",
                provider="ollama_local",
                model="model-one",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            updated = server.fleet_series_apply(
                prefix="d",
                count=2,
                runner="codex_cli",
                provider="ollama_local",
                model="model-two",
                account_id=None,
                expected_generation=2,
                codex_executable=executable,
            )
            (root / "pool" / "d2").rename(root / "pool" / "d2-missing")
            recreated = server.fleet_series_apply(
                prefix="d",
                count=2,
                runner="codex_cli",
                provider="ollama_local",
                model="model-two",
                account_id=None,
                expected_generation=3,
                codex_executable=executable,
            )
        assert updated["updated_count"] == 2
        assert recreated["created_count"] == 1
        assert (root / "pool" / "d2" / "config.toml").read_text().find("model-two") >= 0


def test_series_shrink_and_delete_reap_tombstones_after_commit() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=2,
                runner="codex_cli",
                provider="ollama_local",
                model="model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            shrunk = server.fleet_series_apply(
                prefix="d",
                count=1,
                runner="codex_cli",
                provider="ollama_local",
                model="model",
                account_id=None,
                expected_generation=2,
                confirmed_remove_ids=["d2"],
                codex_executable=executable,
            )
            server.fleet_series_disable(prefix="d", expected_generation=3)
            deleted = server.fleet_series_delete(
                prefix="d", expected_generation=4, confirmed_remove_ids=["d1"], yes=True
            )
        hidden = list((root / "pool").glob(".codex-fleet-remove-*"))
    assert shrunk["cleanup_pending"] is True
    assert deleted["cleanup_pending"] is True
    assert len(hidden) == 2


def test_series_update_restores_home_when_registry_commit_conflicts() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=1,
                runner="codex_cli",
                provider="ollama_local",
                model="old-model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            config = root / "pool" / "d1" / "config.toml"
            marker = root / "pool" / "d1" / server.FLEET_AGENT_MARKER_FILE
            before_config = config.read_bytes()
            before_marker = marker.read_bytes()
            with patch.object(
                server.FleetService,
                "commit_snapshot",
                side_effect=FleetConflictError("generation_conflict"),
            ):
                try:
                    server.fleet_series_apply(
                        prefix="d",
                        count=1,
                        runner="codex_cli",
                        provider="ollama_local",
                        model="new-model",
                        account_id=None,
                        expected_generation=2,
                        codex_executable=executable,
                    )
                except server.AgentError as exc:
                    assert str(exc) == "generation_conflict"
                else:
                    raise AssertionError("expected generation conflict")
            assert server.fleet_recovery_status()["state"] == "ready"
        assert config.read_bytes() == before_config
        assert marker.read_bytes() == before_marker


def test_series_retry_finishes_after_crash_between_verify_and_publish() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=1,
                runner="codex_cli",
                provider="ollama_local",
                model="model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            with patch.object(
                server,
                "publish_agent_inventory",
                side_effect=BaseException("simulated_process_crash"),
            ):
                try:
                    server.fleet_series_apply(
                        prefix="d",
                        count=1,
                        runner="codex_cli",
                        provider="ollama_local",
                        model="new-model",
                        account_id=None,
                        expected_generation=2,
                        codex_executable=executable,
                    )
                except BaseException as exc:
                    assert str(exc) == "simulated_process_crash"
                else:
                    raise AssertionError("expected simulated crash")
            assert server.fleet_recovery_status()["state"] == "verified"
            assert server.fleet_recovery_retry()["state"] == "ready"
            assert server.current_fleet_service().load().generation == 3


def test_series_retry_restores_durable_update_backup_before_cas() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            server.fleet_series_apply(
                prefix="d",
                count=1,
                runner="codex_cli",
                provider="ollama_local",
                model="old-model",
                account_id=None,
                expected_generation=1,
                codex_executable=executable,
            )
            config = root / "pool" / "d1" / "config.toml"
            before = config.read_bytes()
            with patch.object(
                server.FleetService,
                "commit_snapshot",
                side_effect=BaseException("simulated_process_crash"),
            ):
                try:
                    server.fleet_series_apply(
                        prefix="d",
                        count=1,
                        runner="codex_cli",
                        provider="ollama_local",
                        model="new-model",
                        account_id=None,
                        expected_generation=2,
                        codex_executable=executable,
                    )
                except BaseException as exc:
                    assert str(exc) == "simulated_process_crash"
                else:
                    raise AssertionError("expected simulated crash")
            assert server.fleet_recovery_status()["state"] == "cas_pending"
            assert server.fleet_recovery_retry()["state"] == "ready"
            assert config.read_bytes() == before
            assert len(list((root / "pool").glob(".codex-fleet-remove-*"))) == 1


def test_series_retry_discards_create_intent_before_home_creation() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
        ):
            with patch.object(
                server,
                "_fleet_create_home",
                side_effect=BaseException("simulated_process_crash"),
            ):
                try:
                    server.fleet_series_apply(
                        prefix="d",
                        count=1,
                        runner="codex_cli",
                        provider="ollama_local",
                        model="model",
                        account_id=None,
                        expected_generation=1,
                        codex_executable=executable,
                    )
                except BaseException as exc:
                    assert str(exc) == "simulated_process_crash"
                else:
                    raise AssertionError("expected simulated crash")
            assert server.fleet_recovery_status()["state"] == "materializing"
            assert server.fleet_recovery_retry()["state"] == "ready"
            assert not (root / "pool" / "d1").exists()


CRASH_POINTS = (
    "after_journal_before_pool",
    "after_intent_before_filesystem",
    "after_filesystem_before_applied",
    "after_materialization_before_cas",
    "after_cas_before_reload",
    "between_reconciliation_actions",
    "after_verify_before_publish",
    "after_publish_before_complete",
    "after_complete_before_remove",
)


_FRESH_RECOVERY_CHILD = r"""
from datetime import UTC, datetime
import json
import os
import sys
from pathlib import Path
from unittest.mock import Mock, patch

from the_hive import server
from the_hive.hive import hourly_probe as hourly_probe_module
from the_hive.hive.hourly_probe import run_probe
from the_hive.runtime_layout import RuntimeLayout

mode, root_text, executable_text, crash_point = sys.argv[1:]
root = Path(root_text)
executable = Path(executable_text)
state_root = root / "state"
pool_root = root / "pool"
probe_state = root / "probe-state"
runtime = {
    "schema_version": 1, "mode": "enforced", "counts": {"principals": 1, "repositories": 1},
    "checks": {"authority": "fail_closed", "repository": "ready", "state": "ready"},
    "config_digest": "sha256:" + "a" * 64, "catalog_digest": "sha256:" + "b" * 64,
    "repository": "ready", "principal": "ready", "authority": "fail_closed", "state": "ready", "pilot": "ready",
    "reason_codes": [], "mutation_performed": False, "raw_output": "not_returned",
    "global_pilot_readiness": {
        "schema_version": 1, "pilot": "ready", "generation_id": "c" * 32,
        "freshness": "fresh", "candidate_count": 1,
        "reason_codes": [], "raw_output": "not_returned",
    },
}
healthy = {
    "hive status": (runtime, True),
    "hive doctor": (
        {
            **{key: value for key, value in runtime.items()
               if key not in {"schema_version", "counts", "authority"}},
            "healthy": False,
        },
        True,
    ),
}
layout = Mock(spec=RuntimeLayout)
layout.mcp_entrypoint = executable
layout.read_attested_file.return_value = (
    b'{"principals":[{"principal_id":"queen-one","class_id":"koenigin",'
    b'"repo_id":"codex-master"}]}'
)
direct_runtime = {
    "ok": True,
    "metadata": {"ok": True, "reason_code": "ok"},
    "mcp_surface": {
        "ok": True, "initialize": True, "tools_list": True,
        "tool_count": 1, "reason_code": "ok",
    },
    "raw_output": "not_returned",
}
direct_diagnostic = {
    "code": "ok", "exit_code": 0,
    "stderr": {"state": "empty", "excerpt": "", "redaction_applied": False},
}
with patch.object(hourly_probe_module, "_runtime_status_json", return_value=(direct_runtime, True, direct_diagnostic)):
    run_probe(
        layout=layout, state_directory=probe_state,
        now=lambda: datetime.now(UTC), runner=lambda _command, *arguments: healthy[" ".join(arguments)],
    )
hourly_probe_module._probe_state_root = lambda: probe_state
os.environ["CODEX_MASTER_MCP_STATE"] = str(probe_state)

with patch.object(server, "STATE_ROOT", state_root), patch.object(
    server, "AGENT_POOL_ROOT", pool_root
), server.temporary_agent_inventory(None):
    if mode == "crash":
        active_point = (
            "after_filesystem_before_applied"
            if crash_point == "between_reconciliation_actions"
            else crash_point
        )
        fired = False

        def crash_hook(marker: str) -> None:
            nonlocal_fired[0] = nonlocal_fired[0] or marker == active_point
            if marker == active_point and nonlocal_fired[0] is True and not raised[0]:
                raised[0] = True
                raise BaseException("fresh_process_crash")

        nonlocal_fired = [False]
        raised = [False]
        try:
            with patch.object(server, "_fleet_recovery_crash_point", side_effect=crash_hook):
                server.fleet_series_apply(
                    prefix="d", count=2 if crash_point == "between_reconciliation_actions" else 1,
                    runner="codex_cli", provider="ollama_local", model="model",
                    account_id=None, expected_generation=1, codex_executable=executable,
                )
        except BaseException as exc:
            if str(exc) != "fresh_process_crash" or not raised[0]:
                raise
        else:
            raise AssertionError("fresh crash hook did not fire")
        print(json.dumps({"mode": mode, "crashed": True}, sort_keys=True))
    elif mode == "recover":
        if crash_point == "between_reconciliation_actions":
            raised = [False]

            def retry_crash_hook(marker: str) -> None:
                if marker == crash_point and not raised[0]:
                    raised[0] = True
                    raise BaseException("fresh_process_crash")

            with patch.object(server, "_fleet_recovery_crash_point", side_effect=retry_crash_hook):
                try:
                    server.fleet_recovery_retry()
                except BaseException as exc:
                    if str(exc) != "fresh_process_crash" or not raised[0]:
                        raise
                else:
                    raise AssertionError("fresh retry crash hook did not fire")
        first = server.fleet_recovery_retry()
        second = server.fleet_recovery_retry()
        if first.get("state") != "ready" or second.get("state") != "ready":
            raise AssertionError((first, second))
        if (state_root / "fleet" / "recovery.json").exists():
            raise AssertionError("recovery journal was not removed")
        print(json.dumps({"mode": mode, "state": second["state"]}, sort_keys=True))
    else:
        raise AssertionError("unknown child mode")
"""


@pytest.mark.parametrize("crash_point", CRASH_POINTS)
def test_series_crash_points_recover_idempotently(crash_point: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        crashed = False
        active_point = (
            "after_filesystem_before_applied"
            if crash_point == "between_reconciliation_actions"
            else crash_point
        )

        def crash_hook(marker: str) -> None:
            nonlocal crashed
            if marker == active_point and not crashed:
                crashed = True
                raise BaseException("simulated_process_crash")

        with (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "AGENT_POOL_ROOT", root / "pool"),
            server.temporary_agent_inventory(None),
            patch.object(server, "_fleet_recovery_crash_point", side_effect=crash_hook),
        ):
            try:
                server.fleet_series_apply(
                    prefix="d",
                    count=2 if crash_point == "between_reconciliation_actions" else 1,
                    runner="codex_cli",
                    provider="ollama_local",
                    model="model",
                    account_id=None,
                    expected_generation=1,
                    codex_executable=executable,
                )
            except BaseException as exc:
                assert str(exc) == "simulated_process_crash"
            else:
                raise AssertionError(f"crash hook did not raise for {crash_point}")
            assert crashed is True, f"crash hook never fired for {crash_point}"
            if crash_point == "between_reconciliation_actions":
                active_point = crash_point
                crashed = False
            if crash_point == "after_complete_before_remove":
                assert server.fleet_recovery_status()["blocking"] is False
            else:
                assert server.fleet_recovery_status()["blocking"] is True
            if crash_point == "between_reconciliation_actions":
                try:
                    server.fleet_recovery_retry()
                except BaseException as exc:
                    assert str(exc) == "simulated_process_crash"
                else:
                    raise AssertionError("crash hook did not raise during retry")
                assert crashed is True, (
                    "crash hook never fired for between_reconciliation_actions"
                )
            first_retry = server.fleet_recovery_retry()
            second_retry = server.fleet_recovery_retry()

        assert first_retry["state"] == "ready"
        assert second_retry["state"] == "ready"
        assert not (root / "state" / "fleet" / "recovery.json").exists()


@pytest.mark.parametrize("crash_point", CRASH_POINTS)
def test_series_crash_points_recover_across_fresh_processes(crash_point: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        executable = _runner(root)
        environment = os.environ.copy()
        environment.pop("CODEX_HOME", None)
        environment.pop("CODEX_AGENT_BIN", None)
        repo_root = Path(__file__).resolve().parents[1]
        source_path = str(repo_root / "src")
        existing_pythonpath = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            source_path
            if not existing_pythonpath
            else source_path + os.pathsep + existing_pythonpath
        )

        def child(mode: str) -> dict[str, object]:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    _FRESH_RECOVERY_CHILD,
                    mode,
                    str(root),
                    str(executable),
                    crash_point,
                ],
                cwd=repo_root,
                env=environment,
                check=True,
                capture_output=True,
                text=True,
            )
            return json.loads(completed.stdout.strip().splitlines()[-1])

        assert child("crash") == {"crashed": True, "mode": "crash"}
        assert child("recover") == {"mode": "recover", "state": "ready"}


def test_rollback_keeps_recovery_backups_when_home_restore_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pool = tmp_path / "pool"
    pool.mkdir(mode=0o700)
    monkeypatch.setattr(server, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(server, "AGENT_POOL_ROOT", pool)
    cleanup_calls: list[object] = []

    def fail_restore(_home: Path, _backup: dict[str, bytes]) -> None:
        raise server.AgentError("fleet_home_rollback_failed")

    monkeypatch.setattr(server, "_fleet_restore_home", fail_restore)
    monkeypatch.setattr(
        server,
        "_fleet_cleanup_tombstones",
        lambda *_args: cleanup_calls.append(True) or False,
    )

    result = server._fleet_rollback_mutation(
        [],
        [(Path("d1"), {})],
        [],
        [(Path("d1"), Path(".codex-fleet-recovery-d1"))],
    )

    assert result is False
    assert cleanup_calls == []
