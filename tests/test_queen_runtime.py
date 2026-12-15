from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from the_hive import server
from the_hive.queen_runtime import QueenRuntimeError, QueenRuntimeHomeManager


def manager(tmp_path: Path) -> QueenRuntimeHomeManager:
    return QueenRuntimeHomeManager(
        root=tmp_path / "Queens", state_root=tmp_path / "state"
    )


def materialize(value: QueenRuntimeHomeManager, generation: int = 1):
    return value.materialize(
        principal_id="queen-codex-master",
        repository_id="codex-master",
        lease_id="lease-1",
        fence="fence-1",
        generation=generation,
    )


def test_materialized_home_is_private_bound_and_monotonic(tmp_path: Path) -> None:
    value = manager(tmp_path)
    first = materialize(value)
    assert first.path.name == "Queen1"
    assert (first.path / "codex-home").is_dir()
    assert (first.path / ".queen-runtime.json").stat().st_mode & 0o777 == 0o600
    assert value.release(first)["released"] is True
    # The counter is durable; a restart cannot reuse a retired home name.
    second = materialize(manager(tmp_path), generation=2)
    assert second.path.name == "Queen2"


def test_repeated_materialization_reuses_the_existing_lease_home(tmp_path: Path) -> None:
    runtime = materialize(manager(tmp_path))
    session = runtime.codex_home / "session.jsonl"
    session.write_text("session data", encoding="utf-8")

    assert materialize(manager(tmp_path)) == runtime
    assert session.read_text(encoding="utf-8") == "session data"
    assert list(runtime.path.parent.iterdir()) == [runtime.path]
    with pytest.raises(QueenRuntimeError, match="queen_runtime_binding_mismatch"):
        materialize(manager(tmp_path), generation=2)


def test_repeated_materialization_rejects_replaced_codex_home(tmp_path: Path) -> None:
    runtime = materialize(manager(tmp_path))
    runtime.codex_home.rmdir()
    profile = tmp_path / "user-profile"
    profile.mkdir()
    runtime.codex_home.symlink_to(profile, target_is_directory=True)

    with pytest.raises(QueenRuntimeError, match="queen_runtime_home_invalid"):
        materialize(manager(tmp_path))
    assert list(profile.iterdir()) == []


def test_materialization_will_not_reuse_a_lock_redirected_to_a_profile(tmp_path: Path) -> None:
    value = manager(tmp_path)
    value.state_root.mkdir(mode=0o700)
    profile_file = tmp_path / "profile-state"
    profile_file.write_text("existing state", encoding="utf-8")
    before = profile_file.stat()
    (value.state_root / "queen-runtime-homes.lock").symlink_to(profile_file)

    with pytest.raises(QueenRuntimeError, match="queen_runtime_lock_invalid"):
        materialize(value)
    assert profile_file.read_text(encoding="utf-8") == "existing state"
    assert profile_file.stat().st_mode == before.st_mode
    assert not value.root.exists()


def test_cleanup_never_removes_a_home_with_changed_binding(tmp_path: Path) -> None:
    value = manager(tmp_path)
    runtime = materialize(value)
    metadata = runtime.path / ".queen-runtime.json"
    changed = json.loads(metadata.read_text(encoding="utf-8"))
    changed["fence"] = "other-fence"
    metadata.write_text(json.dumps(changed), encoding="utf-8")
    result = value.release(runtime)
    assert result == {
        "released": False,
        "quarantined": True,
        "reason": "queen_runtime_metadata_mismatch",
    }
    assert runtime.path.exists()


def test_invalid_binding_and_corrupt_registry_fail_closed(tmp_path: Path) -> None:
    value = manager(tmp_path)
    with pytest.raises(QueenRuntimeError, match="invalid_queen_runtime_binding"):
        value.materialize(
            principal_id="../bad",
            repository_id="repo",
            lease_id="lease",
            fence="fence",
            generation=1,
        )
    value.state_root.mkdir(mode=0o700)
    (value.state_root / "queen-runtime-homes.json").write_text("[]", encoding="utf-8")
    with pytest.raises(QueenRuntimeError, match="queen_runtime_registry_invalid"):
        materialize(value)


def test_starter_preflight_prefers_explicit_working_profile(
    tmp_path, monkeypatch, capsys
) -> None:
    profiles = tmp_path / "profiles"
    explicit = profiles / "GPT1"
    inherited = profiles / "GPT2"
    for path in (profiles, explicit, inherited, explicit / "codex-home", inherited / "codex-home"):
        path.mkdir(mode=0o700)
    monkeypatch.setattr(server, "CODEX_USAGE_PROFILES_ROOT", profiles)
    monkeypatch.chdir(explicit)
    monkeypatch.setenv("CODEX_HOME", str(inherited / "codex-home"))

    def config_only(command, **kwargs):
        assert command == ["codex-usage", "account", "overview", "--config-only", "--format", "json"]
        assert kwargs["stdin"] == subprocess.DEVNULL
        accounts = [{"id": p.name, "profile_dir": str(p)} for p in (explicit, inherited)]
        return subprocess.CompletedProcess(command, 0, json.dumps({"accounts": accounts}).encode())

    monkeypatch.setattr(subprocess, "run", config_only)
    assert server.main_cli(["queen-starter", "preflight"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "read_only": True,
        "account_selection": "explicit_profile",
        "requested_profile": "GPT1",
        "execution_home": "isolated_queen_home",
    }

    monkeypatch.chdir(tmp_path)
    assert server.main_cli(["queen-starter", "preflight"]) == 0
    assert json.loads(capsys.readouterr().out)["requested_profile"] == "GPT2"

    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    assert server.main_cli(["queen-starter", "preflight"]) == 0
    assert json.loads(capsys.readouterr().out)["account_selection"] == "hive_default"


def test_starter_preflight_rejects_profile_home_symlink(tmp_path, monkeypatch, capsys) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "GPT1"
    profiles.mkdir(mode=0o700)
    profile.mkdir(mode=0o700)
    personal = tmp_path / ".codex"
    personal.mkdir(mode=0o700)
    (profile / "codex-home").symlink_to(personal, target_is_directory=True)
    monkeypatch.setattr(server, "CODEX_USAGE_PROFILES_ROOT", profiles)
    monkeypatch.chdir(profile)

    assert server.main_cli(["queen-starter", "preflight"]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "queen_starter_profile_context_invalid"}
