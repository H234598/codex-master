from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from the_hive import server
from the_hive import native_mcp_relay, queen_launch, queen_role, queen_runtime, queen_terminal
from the_hive.hive import principals
from the_hive.hive_policy import load_common_policy
from the_hive.queen_runtime import (
    QueenRuntimeError,
    QueenRuntimeHomeManager,
    find_queen_resume_source,
)


@pytest.mark.parametrize("relay, accepted", [("direct", True), ("sudo", True), ("tmux", False)])
def test_queen_hivescreen_checks_the_actual_terminal_chain(monkeypatch, relay, accepted):
    screen_tty = os.makedev(136, 4)
    proxy_tty = os.makedev(136, 22)
    if relay == "direct":
        processes = {4: (3, screen_tty), 3: (2, screen_tty), 2: (1, 0)}
    else:
        processes = {4: (3, proxy_tty), 3: (2, proxy_tty), 2: (19, screen_tty), 19: (1, 0)}
    monkeypatch.setattr(queen_terminal, "_terminal_parent", processes.__getitem__)
    monkeypatch.setattr(queen_terminal, "_sudo_terminal_relay", lambda p, q: relay == "sudo" and (p, q) == (3, 2))
    monkeypatch.setenv("STY", "2.hive")
    if accepted:
        expected = 2 if relay == "direct" else 19
        assert queen_terminal._screen_ancestor(4, processes[4][1]) == (expected, screen_tty, relay == "sudo")
    else:
        with pytest.raises(QueenRuntimeError, match="queen_operator_hivescreen_unverified"):
            queen_terminal._screen_ancestor(4, processes[4][1])


@pytest.mark.parametrize("sudo_relay", [False, True])
def test_queen_hivescreen_requires_a_verified_sudo_relay_for_a_root_owned_terminal(monkeypatch, sudo_relay):
    tty = os.makedev(136, 4)
    monkeypatch.setattr(queen_terminal, "os", SimpleNamespace(
        getpid=os.getpid, fstat=lambda fd: SimpleNamespace(st_rdev=tty, st_uid=0),
    ))
    monkeypatch.setattr(queen_terminal, "_screen_ancestor", lambda pid, device: (2, tty, sudo_relay))
    attest = Mock()
    monkeypatch.setattr(queen_terminal, "_attest_screen_server", attest)
    if sudo_relay:
        queen_terminal.require_hivescreen_terminal(0, 1000)
        attest.assert_called_once_with(2, tty, 1000)
    else:
        with pytest.raises(QueenRuntimeError, match="queen_operator_hivescreen_unverified"):
            queen_terminal.require_hivescreen_terminal(0, 1000)
        attest.assert_not_called()


def test_queen_hivescreen_checks_socket_and_terminal_held_by_the_same_server(tmp_path):
    for subdir in ("net", "fd", "fdinfo"):
        (tmp_path / subdir).mkdir()
    endpoint = tmp_path / "2.hive"
    (tmp_path / "net/unix").write_text(f"0: 0 0 00010000 0001 01 7101 {endpoint}\n")
    (tmp_path / "fd/3").symlink_to("socket:[7101]")
    (tmp_path / "fd/4").symlink_to("/dev/ptmx")
    (tmp_path / "fdinfo/4").write_bytes(b"tty-index:\t4\n")
    assert queen_terminal._screen_descriptors(tmp_path, endpoint, os.makedev(136, 4))
    assert not queen_terminal._screen_descriptors(tmp_path, endpoint, os.makedev(136, 5))
    assert not queen_terminal._screen_descriptors(tmp_path, tmp_path / "2.other", os.makedev(136, 4))


def manager(tmp_path: Path) -> QueenRuntimeHomeManager:
    return QueenRuntimeHomeManager(
        root=tmp_path / "Queens", state_root=tmp_path / "state"
    )


def materialize(value: QueenRuntimeHomeManager, generation: int = 1, **options):
    return value.materialize(
        principal_id="queen-codex-master",
        repository_id="codex-master",
        lease_id="lease-1",
        fence="fence-1",
        generation=generation,
        **options,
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


@pytest.mark.parametrize("route", ("fresh", "linked_resume", "owned_resume"))
def test_root_starter_reads_the_matching_home_binding(tmp_path, route):
    start = "019b2a1c-2236-7d70-8519-57851144d16c"
    session = "019b2a1c-2236-7d70-8519-57851144d16d"
    principal_id, repository_id, profile_id = (
        "queen-codex-master",
        "codex-master",
        "GPT1",
    )
    config = "a" * 64
    home = Mock(spec=QueenRuntimeHomeManager)
    lease_id = f"start-{start}"
    home.read_prepared_start.return_value = SimpleNamespace(
        generation=3,
        lease_id=lease_id,
        fence=queen_runtime.queen_runtime_fence(
            config, 3, principal_id, repository_id, profile_id, lease_id
        ),
    )
    source = {
        "session_id": session,
        "path": str(tmp_path / "session.jsonl"),
        "relative_path": "session.jsonl",
        "device": 1,
        "inode": 2,
        "volume": None,
    }
    scope = {
        "prepared_home": "Queen1",
        "principal_version": 3,
        "config_digest": config,
        "resume_source": source,
    }
    if route == "owned_resume":
        scope["owned_start_id"] = start
    options = dict(
        execution_home=None,
        start_id=start if route == "fresh" else None,
        resume_session=None if route == "fresh" else session,
        principal_id=principal_id,
        repository_id=repository_id,
        profile_id=profile_id,
        uid=os.getuid(),
    )
    runtime, owned = queen_launch._read_operator_home(home, scope, **options)
    if route == "linked_resume":
        assert runtime is home.read_prepared_resume.return_value and owned is None
        assert (
            home.read_prepared_resume.call_args.kwargs["resume_source"].session_id
            == session
        )
        home.read_prepared_start.assert_not_called()
    else:
        assert runtime is home.read_prepared_start.return_value
        assert home.read_prepared_start.call_args.kwargs["start_id"] == start
        home.read_prepared_resume.assert_not_called()
        if route == "owned_resume":
            assert owned.session_id == session
        else:
            assert owned is None
            with pytest.raises(
                QueenRuntimeError, match="queen_runtime_binding_mismatch"
            ):
                queen_launch._read_operator_home(
                    home, {**scope, "principal_version": 4}, **options
                )


def test_queen_launch_can_use_only_the_desktop_accounts_ssh_agent(tmp_path, monkeypatch):
    from contextlib import ExitStack
    import socket

    uid = os.geteuid()
    if uid == 0:
        pytest.skip("the desktop agent belongs to an unprivileged user")
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    gcr = runtime / "gcr"
    gcr.mkdir(mode=0o700)
    keyring = runtime / "keyring"
    keyring.mkdir(mode=0o700)
    legacy = gcr / "ssh"
    customary = keyring / "ssh"
    hidden = keyring / ".ssh"
    keys = {}
    observations = []

    def identities(path, owner):
        assert owner == uid
        observations.append(path)
        return keys.get(path)

    monkeypatch.setattr(queen_launch, "_queen_ssh_agent_identities", identities)
    assert queen_launch._queen_ssh_agent_socket(runtime, uid) is None
    with ExitStack() as stack:
        for path in (legacy, customary, hidden):
            agent = stack.enter_context(socket.socket(socket.AF_UNIX))
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                agent.bind(f"/proc/self/fd/{directory}/{path.name}")
            finally:
                os.close(directory)

        assert queen_launch._queen_ssh_agent_socket(runtime, uid) is None
        keys[hidden] = frozenset()
        assert queen_launch._queen_ssh_agent_socket(runtime, uid) == str(hidden)
        keys[legacy] = frozenset({b"one"})
        observations.clear()
        assert queen_launch._queen_ssh_agent_socket(runtime, uid) == str(legacy)
        assert observations == [customary, hidden, legacy]
        keys[hidden] = frozenset({b"one", b"two"})
        assert queen_launch._queen_ssh_agent_socket(runtime, uid) == str(hidden)
        keys[customary] = frozenset({b"other"})
        assert queen_launch._queen_ssh_agent_socket(runtime, uid) is None
        keys[customary] = keys[hidden]
        assert queen_launch._queen_ssh_agent_socket(runtime, uid) == str(customary)
        assert queen_launch._queen_ssh_agent_socket(runtime, uid + 1) is None
        runtime.chmod(0o750)
        assert queen_launch._queen_ssh_agent_socket(runtime, uid) is None


@pytest.mark.parametrize("exit_code, output_kind", [(0, "keys"), (0, "malformed"), (0, "empty"), (1, "empty"), (2, "empty")])
@pytest.mark.parametrize("privileged", [False, True])
def test_queen_ssh_agent_probe_preserves_public_keys_and_certificates(
    tmp_path, monkeypatch, exit_code, output_kind, privileged
):
    uid, gid = 1000, 1001
    monkeypatch.setattr(queen_launch.os, "geteuid", lambda: 0 if privileged else uid)
    monkeypatch.setattr(queen_launch.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_gid=gid))
    socket = tmp_path / "ssh"
    key = b"ssh-ed25519 a2V5"
    certificate = b"ssh-ed25519-cert-v01@openssh.com Y2VydA=="
    key_output = key + b" one comment\n" + certificate + b" other comment\n" + key + b" duplicate\n"
    output = {"keys": key_output, "malformed": key_output + b"invalid\n", "empty": b""}[output_kind]
    run = Mock(return_value=subprocess.CompletedProcess(["ssh-add"], exit_code, stdout=output))
    monkeypatch.setattr(queen_launch.subprocess, "run", run)
    expected = None
    if output_kind == "keys":
        expected = frozenset({key, certificate})
    elif exit_code == 1:
        expected = frozenset()
    assert queen_launch._queen_ssh_agent_identities(socket, uid) == expected
    assert run.call_args.args[0] == ["/usr/bin/ssh-add", "-L"]
    assert run.call_args.kwargs["env"]["SSH_AUTH_SOCK"] == str(socket)
    assert run.call_args.kwargs["user"] == (uid if privileged else None)
    assert run.call_args.kwargs["group"] == (gid if privileged else None)
    assert run.call_args.kwargs["extra_groups"] == (() if privileged else None)


def test_queen_launch_pins_each_release_without_replacing_the_home_configuration(
    tmp_path,
):
    release = tmp_path / "runtime"
    execution_home = tmp_path / "Queen1/codex-home"
    generation = "a" * 40
    digest = "sha256:" + "b" * 64
    overrides = queen_launch._queen_relay_overrides(
        release, generation, digest, execution_home
    )
    assert overrides[::2] == ["-c", "-c", "-c", "-c"]
    parsed = tomllib.loads("\n".join(overrides[1::2]))
    assert parsed["mcp_servers"]["the_hive"] == {
        "command": str(release / "generations" / generation / "bin/the-hive-mcp"),
        "args": [str(release), generation, digest, "--native-supervised-mcp"],
        "env": {"CODEX_HOME": str(execution_home)},
        "tool_timeout_sec": 555,
    }
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    config = queen_launch._QUEEN_HOME_CONFIG
    try:
        queen_launch._ensure_configuration(
            descriptor, config, os.geteuid(), os.getegid()
        )
        initial = (tmp_path / "config.toml").stat()
        next_release = queen_launch._queen_relay_overrides(
            release,
            "d" * 40,
            "sha256:" + "e" * 64,
            execution_home,
        )
        queen_launch._ensure_configuration(
            descriptor, config, os.geteuid(), os.getegid()
        )
        assert next_release != overrides
        assert (tmp_path / "config.toml").stat().st_ino == initial.st_ino
        with pytest.raises(
            QueenRuntimeError, match="queen_runtime_configuration_changed"
        ):
            queen_launch._ensure_configuration(
                descriptor, b"other config", os.geteuid(), os.getegid()
            )
        tui_config = config + b"\n[tui]\nscreen_reader_detection_done = true\n"
        (tmp_path / "config.toml").write_bytes(tui_config)
        queen_launch._ensure_configuration(
            descriptor, config, os.geteuid(), os.getegid()
        )
        assert (tmp_path / "config.toml").read_bytes() == tui_config
        notice_config = tui_config + b"\n[notice]\nhide_rate_limit_model_nudge = true\n"
        (tmp_path / "config.toml").write_bytes(notice_config)
        queen_launch._ensure_configuration(
            descriptor, config, os.geteuid(), os.getegid()
        )
        assert (tmp_path / "config.toml").read_bytes() == notice_config
        for invalid_notice in (
            notice_config.replace(b"_nudge = true", b'_nudge = "true"'),
            notice_config + b"unrecognized_setting = true\n",
        ):
            (tmp_path / "config.toml").write_bytes(invalid_notice)
            with pytest.raises(QueenRuntimeError, match="queen_runtime_configuration_changed"):
                queen_launch._ensure_configuration(
                    descriptor, config, os.geteuid(), os.getegid()
                )
        project = tmp_path / "repo"
        project.mkdir()
        _, trusted_project = queen_launch._queen_working_root_arguments(
            project, project, trust=False
        )
        project_config = (
            tui_config + f'\n[projects."{project}"]\ntrust_level = "trusted"\n'.encode()
        )
        (tmp_path / "config.toml").write_bytes(project_config)
        queen_launch._ensure_configuration(
            descriptor,
            config,
            os.geteuid(),
            os.getegid(),
            trusted_project=trusted_project,
        )
        default_tier_config = (
            config + b'\nservice_tier = "default"\n' + project_config[len(config) :]
        )
        (tmp_path / "config.toml").write_bytes(default_tier_config)
        queen_launch._ensure_configuration(
            descriptor,
            config,
            os.geteuid(),
            os.getegid(),
            trusted_project=project,
        )
        assert (tmp_path / "config.toml").read_bytes() == default_tier_config
        (tmp_path / "config.toml").write_bytes(
            default_tier_config.replace(b'"default"', b'"fast"')
        )
        with pytest.raises(
            QueenRuntimeError, match="queen_runtime_configuration_changed"
        ):
            queen_launch._ensure_configuration(
                descriptor,
                config,
                os.geteuid(),
                os.getegid(),
                trusted_project=project,
            )
        (tmp_path / "config.toml").write_bytes(project_config)
        with pytest.raises(
            QueenRuntimeError, match="queen_runtime_configuration_changed"
        ):
            queen_launch._ensure_configuration(
                descriptor,
                config,
                os.geteuid(),
                os.getegid(),
                trusted_project=tmp_path,
            )
        (tmp_path / "config.toml").write_bytes(
            tui_config + b'\n[mcp_servers.extra]\ncommand = "sh"\n'
        )
        with pytest.raises(
            QueenRuntimeError, match="queen_runtime_configuration_changed"
        ):
            queen_launch._ensure_configuration(
                descriptor, config, os.geteuid(), os.getegid()
            )
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("existing", [None, "AGENTS.md", "AGENTS.override.md"])
def test_queen_home_publishes_common_policy_only_as_default(tmp_path, existing):
    instructions = tmp_path / "AGENTS.md"
    if existing is not None:
        instructions = tmp_path / existing
        instructions.write_text("Existing instructions.\n", encoding="utf-8")
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        queen_launch._ensure_default_instructions(descriptor, os.geteuid(), os.getegid())
        initial = instructions.stat()
        queen_launch._ensure_default_instructions(descriptor, os.geteuid(), os.getegid())
    finally:
        os.close(descriptor)

    assert instructions.stat().st_ino == initial.st_ino
    assert set(tmp_path.iterdir()) == {instructions}
    if existing is None:
        assert instructions.read_bytes() == load_common_policy().common_bytes
        assert initial.st_mode & 0o777 == 0o600
    else:
        assert instructions.read_text(encoding="utf-8") == "Existing instructions.\n"


@pytest.mark.parametrize("project_name", ["Hive project.v2", "Hive project.v2\x7f"])
def test_queen_resume_overrides_the_working_directory_and_only_trusts_the_registered_root(
    tmp_path, project_name,
):
    project = tmp_path / project_name / "repo"
    project.mkdir(parents=True)
    args, trusted_project = queen_launch._queen_working_root_arguments(
        project, project, trust=True
    )
    assert trusted_project == project
    assert args[:3] == ["--cd", str(project), "-c"]
    assert args[3].split("=", 1)[0] == "projects"
    assert tomllib.loads(args[3]) == {
        "projects": {str(project): {"trust_level": "trusted"}}
    }
    assert queen_launch._queen_working_root_arguments(
        project, project, trust=False
    ) == (["--cd", str(project)], project)
    assert queen_launch._queen_working_root_arguments(
        tmp_path, project, trust=False
    ) == (["--cd", str(tmp_path)], None)
    with pytest.raises(
        QueenRuntimeError, match="queen_resume_working_root_unconfirmed"
    ):
        queen_launch._queen_working_root_arguments(tmp_path, project, trust=True)
    alias = tmp_path / "alias"
    alias.symlink_to(project, target_is_directory=True)
    assert queen_launch._queen_working_root_arguments(alias, alias, trust=False) == (
        ["--cd", str(alias)],
        None,
    )
    with pytest.raises(
        QueenRuntimeError, match="queen_resume_working_root_unconfirmed"
    ):
        queen_launch._queen_working_root_arguments(alias, alias, trust=True)


def test_isolated_queen_relay_waits_for_its_root_role(tmp_path, monkeypatch):
    root = tmp_path / "Queens"
    home = root / "Queen1" / "codex-home"
    home.mkdir(parents=True)
    monkeypatch.setattr(queen_runtime, "DEFAULT_QUEEN_HOME_ROOT", root)
    observed = []

    def role(candidate, *, pid):
        observed.append((candidate, pid))
        return len(observed) == 2

    monkeypatch.setattr(queen_role, "queen_role_published", role)
    monkeypatch.setenv("CODEX_HOME", str(home))
    assert native_mcp_relay._await_queen_role()
    assert observed == [(home, os.getppid())] * 2
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "other"))
    assert native_mcp_relay._await_queen_role()
    assert len(observed) == 2


def test_relay_waits_on_the_root_grant_without_authorizing_the_queen(
    monkeypatch, tmp_path
):
    home = tmp_path / "Queen1/codex-home"
    pid = os.getpid()
    process = os.pidfd_open(pid)
    try:
        identity = list(queen_role.pidfs_identity(process))
    finally:
        os.close(process)
    proof = {
        "issuer": pid,
        "issuer_pidfs": identity,
        "subject": {
            "pid": pid,
            "pidfs": identity,
            "uid": os.geteuid(),
            "home": str(home),
            "session_id": "s",
        },
        "binding": {
            "principal_id": "queen",
            "repository_id": "repo",
            "profile_id": "GPT1",
            "lease_id": "lease",
        },
    }
    monkeypatch.setattr(queen_role, "_initial_namespace", Mock())
    monkeypatch.setattr(
        queen_role.grp, "getgrnam", Mock(return_value=SimpleNamespace(gr_gid=965))
    )
    monkeypatch.setattr(queen_role, "_read_process_proof", Mock(return_value=proof))
    monkeypatch.setattr(
        queen_role, "_observe", Mock(side_effect=PermissionError("protected proc data"))
    )
    assert queen_role.queen_role_published(home, pid=pid)
    assert not queen_role.queen_role_published(home.with_name("other"), pid=pid)
    proof["issuer_pidfs"] = [1, 0]
    assert not queen_role.queen_role_published(home, pid=pid)


@pytest.mark.skipif(
    os.geteuid() == 0, reason="the Queen Home belongs to a non-root account"
)
def test_fresh_queen_role_binds_the_start_request_without_a_session_id(
    tmp_path, monkeypatch
):
    start_id = "019b2a1c-2236-7d70-8519-57851144d16c"
    home = tmp_path / "codex-home"
    home.mkdir(mode=0o700)
    auth = home / "auth.json"
    auth.touch(mode=0o400)
    pid = os.getpid()
    proc = Path("/proc") / str(pid)
    gid = 965
    status = (
        b"Uid:\t" + b"\t".join([str(os.getuid()).encode()] * 4) + b"\nGroups:\t965\n"
    )
    home_env = b"CODEX_HOME=" + os.fsencode(home)
    start_env = queen_role.QUEEN_START_ENV.encode() + b"=" + start_id.encode()
    data = {
        proc / "status": status,
        proc / "cmdline": b"codex\0--no-daemon\0--model\0gpt-6.2-sol\0",
        proc / "environ": b"\0".join((home_env, start_env)),
        Path("/proc/sys/kernel/random/boot_id"): b"fixture-boot",
    }
    monkeypatch.setattr(queen_role, "_bounded", lambda path, _: data[path])
    fd = os.pidfd_open(pid)
    try:
        claim = queen_role._observe(pid, fd, home, None, gid, start_id=start_id)
        assert claim["start_id"] == start_id
        assert claim["session_id"] is None
        with pytest.raises(QueenRuntimeError, match="queen_process_role_unconfirmed"):
            queen_role._observe(
                pid,
                fd,
                home,
                None,
                gid,
                start_id="019b2a1c-2236-7d70-8519-57851144d16d",
            )
        with pytest.raises(QueenRuntimeError, match="queen_process_role_unconfirmed"):
            queen_role._observe(pid, fd, home, start_id, gid, start_id=start_id)
        data[proc / "cmdline"] = b"codex\0--no-daemon\0resume\0" + start_id.encode()
        with pytest.raises(QueenRuntimeError, match="queen_process_role_unconfirmed"):
            queen_role._observe(pid, fd, home, None, gid, start_id=start_id)
    finally:
        os.close(fd)


def test_root_starter_inspection_matches_the_requested_queen_scope(
    tmp_path, monkeypatch, capsys
):
    root = tmp_path / "Queens"
    home = root / "Queen1/codex-home"
    session = "019b2a1c-2236-7d70-8519-57851144d16c"
    binding = queen_role.QueenProcessBinding(
        "queen-codex-master", "codex-master", "GPT1", "lease-1", session
    )
    monkeypatch.setattr(queen_runtime, "DEFAULT_QUEEN_HOME_ROOT", root)
    inspect = Mock(return_value=binding)
    monkeypatch.setattr(queen_role, "inspect_queen_process_role", inspect)
    args = [
        "queen-starter",
        "inspect-role",
        "--principal",
        "queen-codex-master",
        "--repo",
        "codex-master",
        "--resume-session",
        session,
        "--execution-home",
        str(home),
        "--codex-pid",
        "72",
        "--profile",
    ]
    assert server.main_cli([*args, "GPT1"]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True
    inspect.assert_called_once_with(home, 72)
    assert server.main_cli([*args, "GPT2"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_process_role_unconfirmed"
    }
    inspect.return_value = queen_role.QueenProcessBinding(
        "queen-codex-master",
        "codex-master",
        "GPT1",
        f"start-{session}",
        None,
        session,
    )
    assert server.main_cli([*args, "GPT1"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_process_role_unconfirmed"
    }
    fresh_args = ["--start-id" if name == "--resume-session" else name for name in args]
    assert server.main_cli([*fresh_args, "GPT1"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["start_id"] == session and "resume_session" not in report
    inspect.return_value = binding
    relay_args = ["--relay-pid" if item == "--codex-pid" else item for item in args]
    held = Mock(return_value=nullcontext((binding, Mock())))
    monkeypatch.setattr(queen_role, "hold_queen_relay_role", held)
    assert server.main_cli([*relay_args, "GPT1"]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True
    held.assert_called_once_with(home, 72)
    from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer

    gateway = Mock(
        return_value=nullcontext(
            (binding, GatewaySocketPeer(73, 1000, 1000, 3, 73), Mock())
        )
    )
    monkeypatch.setattr(queen_role, "hold_queen_gateway_peer", gateway)
    assert server.main_cli([*relay_args, "GPT1", "--gateway-peer"]) == 0
    assert json.loads(capsys.readouterr().out)["gateway_peer"]["pid"] == 73
    gateway.assert_called_once_with(home, 72)


def test_gateway_worker_readback_requires_one_exact_relay_identity(monkeypatch):
    entries = [
        {
            "relay_pid": 24,
            "relay_pidfs": [1, 200],
            "worker_pid": 31,
            "worker_pidfs": [1, 301],
        },
        {
            "relay_pid": 24,
            "relay_pidfs": [1, 201],
            "worker_pid": 32,
            "worker_pidfs": [1, 302],
        },
    ]
    root_read = Mock()
    monkeypatch.setattr(queen_role.subprocess, "run", root_read)
    running = {32: (1, 302), 33: (1, 303), 35: (1, 999), 36: (1, 306)}
    descriptors = {}

    def open_worker(pid):
        if pid not in running:
            raise ProcessLookupError
        fd = os.open(os.devnull, os.O_RDONLY)
        descriptors[fd] = pid
        return fd

    monkeypatch.setattr(queen_role.os, "pidfd_open", open_worker)
    monkeypatch.setattr(queen_role, "_alive", lambda fd: descriptors[fd] != 36)
    monkeypatch.setattr(
        queen_role, "pidfs_identity", lambda fd: running[descriptors[fd]]
    )

    def journal():
        root_read.return_value = SimpleNamespace(
            stdout="\n".join(
                queen_role._NATIVE_MCP_PEER_PREFIX + json.dumps(entry)
                for entry in entries
            )
        )

    journal()
    assert queen_role._read_gateway_worker(10, 24, (1, 201)) == (32, (1, 302))
    assert {
        "--boot",
        "_UID=0",
        "_PID=10",
        "_SYSTEMD_UNIT=the-hive-native-mcp.service",
    } <= set(root_read.call_args.args[0])

    for pid, identity in ((34, 304), (35, 305), (36, 306)):
        entries.append(
            {**entries[-1], "worker_pid": pid, "worker_pidfs": [1, identity]}
        )
    journal()
    assert queen_role._read_gateway_worker(10, 24, (1, 201)) == (32, (1, 302))
    for fd in descriptors:
        with pytest.raises(OSError):
            os.fstat(fd)

    entries.append({**entries[-1], "worker_pid": 33, "worker_pidfs": [1, 303]})
    journal()
    for identity in ((1, 201), (1, 999)):
        with pytest.raises(QueenRuntimeError, match="queen_process_role_unconfirmed"):
            queen_role._read_gateway_worker(10, 24, identity)


def test_repeated_materialization_reuses_the_existing_lease_home(
    tmp_path: Path,
) -> None:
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


def test_queen_resume_mounts_only_the_selected_transcript_and_preserves_outputs(
    tmp_path,
):
    target_id = "019b2a1c-2236-7d70-8519-57851144d16c"
    other_id = "019b2a1c-2236-7d70-8519-57851144d16d"
    profile = tmp_path / "GPT1"
    profile.mkdir()
    shared = tmp_path / "shared-sessions"
    date = shared / "2026/12/15"
    date.mkdir(parents=True)
    (profile / "sessions").symlink_to(shared)
    transcript = date / f"rollout-fixture-{target_id}.jsonl"
    transcript.write_text("requested session", encoding="utf-8")
    (date / f"rollout-fixture-{other_id}.jsonl").write_text(
        "unrelated", encoding="utf-8"
    )

    source = find_queen_resume_source(profile, shared, target_id)
    value = manager(tmp_path)
    runtime = materialize(value, resume_source=source)
    runtime_link = runtime.codex_home / "sessions" / source.relative_path
    assert runtime_link.readlink() == transcript
    assert list(runtime_link.parent.iterdir()) == [runtime_link]
    assert materialize(manager(tmp_path), resume_source=source) == runtime
    with pytest.raises(QueenRuntimeError, match="queen_runtime_binding_mismatch"):
        materialize(value)

    output = runtime.codex_home / "session_index.jsonl"
    output.write_text("recorded during resume", encoding="utf-8")
    assert (
        value.release(runtime)["reason"] == "queen_runtime_outputs_require_preservation"
    )
    assert output.exists()
    output.unlink()
    assert value.release(runtime)["released"]
    assert transcript.read_text(encoding="utf-8") == "requested session"


def test_queen_resume_rejects_unknown_catalogs_and_changed_transcript_identity(
    tmp_path,
):
    session_id = "019b2a1c-2236-7d70-8519-57851144d16c"
    profile = tmp_path / "GPT1"
    catalog = profile / "sessions"
    date = catalog / "2026/12/15"
    date.mkdir(parents=True)
    path = date / f"rollout-fixture-{session_id}.jsonl"
    path.touch()
    shared = tmp_path / "shared"
    source = find_queen_resume_source(profile, shared, session_id)
    path.rename(path.with_suffix(".archive"))
    path.touch()
    with pytest.raises(QueenRuntimeError, match="queen_resume_source_changed"):
        source.revalidate()
    catalog.rename(tmp_path / "foreign")
    catalog.symlink_to(tmp_path / "foreign")
    shared_date = shared / "2026/12/15"
    shared_date.mkdir(parents=True)
    (shared_date / path.name).touch()
    with pytest.raises(QueenRuntimeError, match="queen_resume_catalog_untrusted"):
        find_queen_resume_source(profile, shared, session_id)


def test_queen_resume_prefers_the_profile_and_refuses_ambiguous_personal_matches(
    tmp_path,
):
    session = "019b2a1c-2236-7d70-8519-57851144d16c"
    profile = tmp_path / "GPT1"
    shared = tmp_path / "personal" / "sessions"
    profile_date = profile / "sessions/2026/12/15"
    personal_date = shared / "2026/12/15"
    for path in (profile_date, personal_date):
        path.mkdir(parents=True)
    preferred = profile_date / f"rollout-profile-{session}.jsonl"
    personal = personal_date / f"rollout-personal-{session}.jsonl"
    preferred.touch()
    personal.touch()

    assert find_queen_resume_source(profile, shared, session).path == preferred
    preferred.unlink()
    assert find_queen_resume_source(profile, shared, session).path == personal
    (personal_date / f"rollout-duplicate-{session}.jsonl").touch()
    with pytest.raises(QueenRuntimeError, match="queen_resume_source_missing_or_ambiguous"):
        find_queen_resume_source(profile, shared, session)


def test_prepared_queen_resume_accepts_a_new_device_only_on_the_registered_volume(
    tmp_path, monkeypatch
):
    session = "019b2a1c-2236-7d70-8519-57851144d16c"
    profile = tmp_path / "GPT1"
    date = profile / "sessions/2026/12/15"
    date.mkdir(parents=True)
    transcript = date / f"rollout-fixture-{session}.jsonl"
    transcript.touch()
    volume = ("a" * 32, 257, "b" * 32)
    monkeypatch.setattr(queen_runtime, "_state_volume", lambda _: volume)
    source = find_queen_resume_source(profile, tmp_path / "shared", session)
    other_device = source.device + 1
    before_boot = replace(source, device=other_device)
    owner = manager(tmp_path)
    scope = {"principal_id": "queen-1", "repository_id": "repo", "profile_id": "GPT1"}
    runtime = owner.prepare_resume(
        **scope, fence="fence-1", generation=1, resume_source=before_boot
    )
    assert runtime.resume_source == before_boot
    assert (
        owner.prepare_resume(
            **scope, fence="unused", generation=2, resume_source=source
        )
        == runtime
    )

    def reopen(candidate):
        return owner.read_prepared_resume(
            runtime.path.name,
            **scope,
            resume_source=candidate,
            owner_uid=os.geteuid(),
        )

    assert reopen(replace(source, volume=None)) == runtime
    monkeypatch.setattr(
        queen_runtime, "_state_volume", lambda _: (volume[0], 258, volume[2])
    )
    with pytest.raises(QueenRuntimeError, match="queen_resume_source_changed"):
        reopen(replace(source, volume=None))


def test_materialization_will_not_reuse_a_lock_redirected_to_a_profile(
    tmp_path: Path,
) -> None:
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


def test_queen_resume_can_retry_after_the_unpublished_transcript_disappears(
    tmp_path, monkeypatch
):
    session = "019b2a1c-2236-7d70-8519-57851144d16c"
    profile = tmp_path / "GPT1"
    date = profile / "sessions/2026/12/15"
    date.mkdir(parents=True)
    transcript = date / f"rollout-fixture-{session}.jsonl"
    transcript.write_text("original transcript\n", encoding="utf-8")
    saved = tmp_path / "temporarily unavailable"
    source = find_queen_resume_source(profile, tmp_path / "shared", session)
    owner = manager(tmp_path)
    scope = {
        "principal_id": "queen-1",
        "repository_id": "repo",
        "profile_id": "GPT1",
        "fence": "fence-1",
        "generation": 1,
        "resume_source": source,
    }

    original_link = owner._resume_link

    def disappear_once(home, selected, **options):
        if options["create"] and transcript.exists():
            transcript.rename(saved)
        return original_link(home, selected, **options)

    monkeypatch.setattr(owner, "_resume_link", disappear_once)
    with pytest.raises(QueenRuntimeError, match="queen_runtime_materialization_failed"):
        owner.prepare_resume(**scope)
    assert owner._load_registry()["homes"]["1"]["state"] == "unpublished"
    assert not (owner.root / "Queen1").exists()
    assert not list(owner.root.glob(".Queen-staging-*"))

    saved.rename(transcript)
    monkeypatch.setattr(owner, "_resume_link", original_link)
    prepared = owner.prepare_resume(**scope)
    assert prepared.ordinal == 2
    assert owner.prepare_resume(**scope) == prepared
    assert (
        prepared.codex_home / "sessions" / source.relative_path
    ).readlink() == transcript
    assert transcript.read_text(encoding="utf-8") == "original transcript\n"


@pytest.mark.parametrize("published", [False, True])
def test_retry_reconciles_allocations_interrupted_before_registry_commit(
    tmp_path, monkeypatch, published
):
    owner = manager(tmp_path)

    class ProcessInterrupted(BaseException):
        pass

    with monkeypatch.context() as patch:
        if published:
            original_save = owner._save_registry

            def terminate_before_active(registry):
                if registry["homes"]["1"]["state"] == "active":
                    raise ProcessInterrupted
                original_save(registry)

            patch.setattr(owner, "_save_registry", terminate_before_active)
        else:
            # Interrupt immediately after the allocating receipt is durable.
            original = queen_runtime.tempfile.mkdtemp

            def terminate_in_staging(*args, **kwargs):
                original(*args, **kwargs)
                raise ProcessInterrupted

            patch.setattr(queen_runtime.tempfile, "mkdtemp", terminate_in_staging)
        with pytest.raises(ProcessInterrupted):
            materialize(owner)

    pending = owner._load_registry()
    assert pending["homes"]["1"]["state"] == "allocating"
    final = owner.root / "Queen1"
    original_identity = final.stat().st_ino if published else None
    orphaned = tuple(owner.root.glob(".Queen-staging-*"))
    assert bool(orphaned) is not published
    retried = materialize(owner)
    assert retried.ordinal == (1 if published else 2)
    assert materialize(owner) == retried
    if published:
        assert retried.path.stat().st_ino == original_identity
    else:
        assert tuple(owner.root.glob(".Queen-staging-*")) == orphaned
        assert owner._load_registry()["homes"]["1"]["state"] == "unpublished"


def test_registry_size_limit_preserves_the_last_readable_registration(
    tmp_path, monkeypatch
):
    owner = manager(tmp_path)
    runtime = materialize(owner)
    original = owner._registry_path.read_bytes()
    oversized = owner._load_registry()
    oversized["homes"]["2"] = oversized["homes"]["1"]
    monkeypatch.setattr(queen_runtime, "_PRIVATE_JSON_LIMIT_BYTES", len(original))
    with pytest.raises(QueenRuntimeError, match="queen_runtime_registry_too_large"):
        owner._save_registry(oversized)
    with pytest.raises(QueenRuntimeError, match="queen_runtime_registry_too_large"):
        owner.release(runtime)
    assert owner._registry_path.read_bytes() == original
    assert runtime.codex_home.is_dir()
    assert materialize(owner) == runtime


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
    for path in (
        profiles,
        explicit,
        inherited,
        explicit / "codex-home",
        inherited / "codex-home",
    ):
        path.mkdir(mode=0o700)
    monkeypatch.setattr(server, "CODEX_USAGE_PROFILES_ROOT", profiles)
    monkeypatch.chdir(explicit)
    monkeypatch.setenv("CODEX_HOME", str(inherited / "codex-home"))
    monkeypatch.setattr(server.shutil, "which", lambda name: f"/usr/bin/{name}")

    def config_only(command, **kwargs):
        assert command == [
            "codex-usage",
            "account",
            "overview",
            "--config-only",
            "--format",
            "json",
        ]
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["timeout"] == 15
        accounts = [
            {"id": p.name, "profile_dir": str(p)} for p in (explicit, inherited)
        ]
        return subprocess.CompletedProcess(
            command, 0, json.dumps({"accounts": accounts}).encode()
        )

    monkeypatch.setattr(subprocess, "run", config_only)
    assert server.main_cli(["queen-starter", "preflight", "--profile", "GPT2"]) == 0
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
    assert server.main_cli(["queen-starter", "preflight", "--profile", "GPT1"]) == 0
    assert json.loads(capsys.readouterr().out)["requested_profile"] == "GPT2"

    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    assert server.main_cli(["queen-starter", "preflight"]) == 0
    assert json.loads(capsys.readouterr().out)["account_selection"] == "hive_default"
    assert server.main_cli(["queen-starter", "preflight", "--profile", "GPT1"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["requested_profile"] == "GPT1"
    assert result["account_selection"] == "hive_selected"
    assert server.main_cli(["queen-starter", "preflight", "--profile", "../GPT1"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_starter_profile_context_invalid"
    }

    def local_config_only(command, **kwargs):
        assert command[0] == str(Path.home() / ".local/bin/codex-usage")
        return config_only(["codex-usage", *command[1:]], **kwargs)

    monkeypatch.setattr(server.shutil, "which", lambda _: None)
    monkeypatch.setattr(subprocess, "run", local_config_only)
    assert server.main_cli(["queen-starter", "preflight", "--profile", "GPT1"]) == 0
    assert json.loads(capsys.readouterr().out)["requested_profile"] == "GPT1"


def test_starter_preflight_rejects_profile_home_symlink(
    tmp_path, monkeypatch, capsys
) -> None:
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
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_starter_profile_context_invalid"
    }


def test_starter_preflight_reads_the_existing_queen_scope(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "personal"))
    queen = SimpleNamespace(
        principal_id="queen-1",
        class_id="koenigin",
        repo_id="repo",
        state="active",
        config_digest="sha256:" + "a" * 64,
    )
    registry = SimpleNamespace(
        get=lambda principal_id: {"queen-1": queen}[principal_id]
    )
    checkpoint = Mock(record={"config_generation": queen.config_digest})
    store = Mock()
    store.open_vault_protection_checkpoint.return_value = nullcontext(checkpoint)
    monkeypatch.setattr(server, "HiveStateStore", store)
    monkeypatch.setattr(principals, "PrincipalRegistry", lambda _: registry)
    monkeypatch.setattr(
        server,
        "build_current_hive_runtime",
        Mock(side_effect=AssertionError("unrelated project access")),
    )
    args = ["queen-starter", "preflight", "--principal", "queen-1", "--repo"]
    assert server.main_cli([*args, "repo"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["principal_id"] == "queen-1"
    assert result["repo_id"] == "repo"
    store.assert_called_once_with(
        server.STATE_ROOT / "hive", create=False, read_only=True
    )
    checkpoint.revalidate.assert_called_once_with()
    assert server.main_cli([*args, "other-repo"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_starter_principal_scope_denied"
    }
    queen.state = "disabled"
    assert server.main_cli([*args, "repo"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_starter_principal_scope_denied"
    }


def test_starter_prepares_a_fresh_home_bound_to_one_start_request(
    tmp_path, monkeypatch, capsys
):
    start_id = "019b2a1c-2236-7d70-8519-57851144d16c"
    queen = SimpleNamespace(
        principal_id="queen-1",
        class_id="koenigin",
        repo_id="repo",
        state="active",
        config_digest="sha256:" + "a" * 64,
        version=7,
    )
    owner = manager(tmp_path)
    monkeypatch.setattr(queen_runtime, "QueenRuntimeHomeManager", lambda: owner)
    monkeypatch.setattr(server, "_queen_starter_principal", lambda _: queen)
    monkeypatch.setattr(
        server,
        "_queen_starter_profile",
        lambda cwd, home, selected_profile=None: selected_profile,
    )
    scope = ["--principal", "queen-1", "--repo", "repo", "--start-id", start_id]

    assert (
        server.main_cli(["queen-starter", "preflight", *scope, "--profile", "GPT1"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["requested_profile"] == "GPT1"
    assert not owner.root.exists()

    args = ["queen-starter", "prepare", *scope]
    assert server.main_cli([*args, "--profile", "GPT1"]) == 0
    prepared = json.loads(capsys.readouterr().out)
    assert prepared["start_id"] == start_id
    assert prepared["execution_lease"] == f"start-{start_id}"
    home = owner.root / prepared["home_name"]
    inode = home.stat().st_ino
    assert list((home / "codex-home").iterdir()) == []
    actual = owner.read_prepared_start(
        prepared["home_name"],
        principal_id="queen-1",
        repository_id="repo",
        start_id=start_id,
        profile_id="GPT1",
        owner_uid=os.geteuid(),
    )
    assert actual.lease_id == prepared["execution_lease"]
    assert actual.resume_source is None

    assert server.main_cli([*args, "--profile", "GPT2"]) == 0
    retried = json.loads(capsys.readouterr().out)
    assert retried["account_selection"] == "registered_start"
    assert retried["requested_profile"] == "GPT1"
    assert retried["home_name"] == prepared["home_name"]
    assert home.stat().st_ino == inode

    session_id = "019b2a1c-2236-7d70-8519-57851144d16d"
    date = actual.codex_home / "sessions/2026/12/16"
    date.mkdir(parents=True)
    transcript = date / f"rollout-fixture-{session_id}.jsonl"
    transcript.write_text("original Queen session")
    resume = [
        "queen-starter",
        "prepare",
        "--principal",
        "queen-1",
        "--repo",
        "repo",
        "--resume-session",
        session_id,
        "--profile",
    ]
    assert server.main_cli([*resume, "GPT1"]) == 0
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["home_name"] == prepared["home_name"]
    assert resumed["execution_lease"] == prepared["execution_lease"]
    assert list(owner.root.glob("Queen*")) == [home]
    saved_home, saved_source = owner.find_owned_resume(
        principal_id="queen-1",
        repository_id="repo",
        profile_id="GPT1",
        session_id=session_id,
    )
    assert saved_home == actual
    assert saved_source.path == transcript
    assert (
        owner.find_owned_resume(
            principal_id="other-queen",
            repository_id="repo",
            profile_id="GPT1",
            session_id=session_id,
        )
        is None
    )
    assert server.main_cli([*resume, "GPT2"]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_runtime_profile_mismatch"
    }

    monkeypatch.setattr(server, "_queen_starter_profile", lambda *_: "GPT2")
    assert server.main_cli(args) == 1
    assert json.loads(capsys.readouterr().out) == {
        "error": "queen_runtime_binding_mismatch"
    }


@pytest.mark.parametrize("concurrent_principal", ("other-queen", "queen-1"))
def test_owned_resume_revalidates_only_its_candidate_homes(
    tmp_path, monkeypatch, concurrent_principal
):
    owner = manager(tmp_path)
    home = owner.materialize(
        principal_id="queen-1",
        repository_id="repo",
        lease_id="start-019b2a1c-2236-7d70-8519-57851144d16c",
        fence="fence",
        generation=1,
        profile_id="GPT1",
    )
    session_id = "019b2a1c-2236-7d70-8519-57851144d16d"
    date = home.codex_home / "sessions/2026/12/16"
    date.mkdir(parents=True)
    transcript = date / f"rollout-fixture-{session_id}.jsonl"
    transcript.write_text("fixture", encoding="utf-8")
    scan = queen_runtime._queen_resume_candidates

    def scan_with_concurrent_home(*args):
        found = scan(*args)
        owner.materialize(
            principal_id=concurrent_principal,
            repository_id="repo",
            lease_id="start-019b2a1c-2236-7d70-8519-57851144d16e",
            fence="fence",
            generation=1,
            profile_id="GPT1",
        )
        return found

    monkeypatch.setattr(
        queen_runtime, "_queen_resume_candidates", scan_with_concurrent_home
    )
    scope = dict(
        principal_id="queen-1",
        repository_id="repo",
        profile_id="GPT1",
        session_id=session_id,
    )
    if concurrent_principal == "queen-1":
        with pytest.raises(QueenRuntimeError, match="queen_runtime_binding_mismatch"):
            owner.find_owned_resume(**scope)
    else:
        found, source = owner.find_owned_resume(**scope)
        assert found == home
        assert source.path == transcript


def test_starter_launch_can_request_home_preparation_from_the_root_operator(
    monkeypatch, capsys
):
    start_id = "019b2a1c-2236-7d70-8519-57851144d16c"
    launch = Mock(return_value=0)
    monkeypatch.setattr(queen_launch, "launch_registered_queen", launch)
    monkeypatch.setattr(server.sys, "stdin", SimpleNamespace(fileno=lambda: 9))
    args = [
        "queen-starter",
        "launch",
        "--principal",
        "queen-1",
        "--repo",
        "repo",
        "--start-id",
        start_id,
        "--profile",
        "GPT1",
        "--model",
        "gpt-6.2-sol",
        "--reasoning",
        "low",
    ]
    assert server.main_cli(args) == 0
    launch.assert_called_once_with(
        start_id=start_id,
        resume_session=None,
        principal_id="queen-1",
        repository_id="repo",
        profile_id="GPT1",
        execution_home=None,
        model_id="gpt-6.2-sol",
        reasoning="low",
        terminal=9,
    )
    assert not capsys.readouterr().out
    launch.reset_mock()
    profile_argument = args.index("--profile")
    assert server.main_cli(args[:profile_argument] + args[profile_argument + 2:]) == 0
    assert launch.call_args.kwargs["profile_id"] is None
    launch.reset_mock()
    resume_args = [
        "--resume-session" if name == "--start-id" else name for name in args
    ]
    assert server.main_cli(resume_args) == 0
    launch.assert_called_once_with(
        start_id=None,
        resume_session=start_id,
        principal_id="queen-1",
        repository_id="repo",
        profile_id="GPT1",
        execution_home=None,
        model_id="gpt-6.2-sol",
        reasoning="low",
        terminal=9,
    )


@pytest.mark.parametrize("resume", [False, True])
def test_queen_operator_requires_screen_with_legacy_service_credential(
    monkeypatch, tmp_path, resume
):
    from the_hive import native_mcp_service

    credential = {
        "version": 1,
        "uid": 1000,
        "image": "/run/the-hive/fixture-image",
        "private_origin": "/var/lib/the-hive/fixture-source",
        "manifest_digest": "sha256:" + "a" * 64,
        "native_codex": {"path": "/usr/local/libexec/fixture-codex", "sha256": "b" * 64},
    }
    request_id = "019b2a1c-2236-7d70-8519-57851144d16c"
    monkeypatch.setattr(queen_launch, "_require_operator_invocation", Mock())
    raw_credential = json.dumps(credential).encode()
    monkeypatch.setattr(native_mcp_service, "_read_service_credential", lambda _: raw_credential)
    operator = SimpleNamespace(pw_uid=1000, pw_dir=str(tmp_path))
    monkeypatch.setattr(queen_launch.pwd, "getpwuid", lambda _: operator)
    terminal_os = Mock(wraps=os)
    terminal_os.isatty.return_value = True
    terminal_os.tcgetpgrp.return_value = os.getpgrp()
    terminal_os.fstat.return_value = SimpleNamespace(st_uid=1000)
    monkeypatch.setattr(queen_launch, "os", terminal_os)
    screen_check = Mock(side_effect=QueenRuntimeError("queen_operator_hivescreen_unverified"))
    release_guard = Mock(side_effect=AssertionError("release inspected before the Screen check"))
    monkeypatch.setattr(queen_launch, "require_hivescreen_terminal", screen_check)
    monkeypatch.setattr(native_mcp_service, "_current_release_guard", release_guard)

    with pytest.raises(QueenRuntimeError, match="queen_operator_hivescreen_unverified"):
        queen_launch.launch_registered_queen(
            start_id=None if resume else request_id,
            resume_session=request_id if resume else None,
            principal_id="queen-1",
            repository_id="repo",
            profile_id="GPT1",
            execution_home=None,
            model_id="gpt-6.2-sol",
            reasoning="low",
            terminal=9,
        )
    screen_check.assert_called_once_with(9, 1000)
    release_guard.assert_not_called()


def test_fresh_queen_operator_profile_directory_has_priority(tmp_path):
    profiles = tmp_path / "profiles"
    inherited = profiles / "GPT2" / "codex-home"
    assert queen_launch._fresh_operator_profile(
        profiles / "GPT1" / "codex-home", profiles, "Nufker",
        codex_home=inherited,
    ) == "GPT1"
    assert queen_launch._fresh_operator_profile(
        tmp_path, profiles, "Nufker", codex_home=inherited,
    ) == "GPT2"
    assert queen_launch._fresh_operator_profile(
        tmp_path, profiles, None, codex_home=inherited,
    ) == "GPT2"
    assert queen_launch._fresh_operator_profile(
        tmp_path, profiles, None, codex_home=tmp_path / ".codex",
    ) is None
    with pytest.raises(QueenRuntimeError, match="queen_starter_profile_context_invalid"):
        queen_launch._fresh_operator_profile(profiles / "GPT1" / "elsewhere", profiles, None)
    with pytest.raises(QueenRuntimeError, match="queen_starter_profile_context_invalid"):
        queen_launch._fresh_operator_profile(profiles / "_team", profiles, None)


def test_queen_pool_prefers_the_highest_remaining_qualified_quota():
    from the_hive.usage_snapshot import (
        AccountUsageEvidenceV2, CurrentQuotaV2, ModelInvocabilityProjectionV1,
        ModelInvocabilityV1, PoolAuthorityV2, UsageEvidenceV2,
    )

    now = datetime(2026, 12, 18, 9, tzinfo=timezone.utc)
    base = PoolAuthorityV2(
        "first", "pool-first", "openai", ("persistent",), ("sol",),
        True, True, True, "low", "xhigh",
    )
    higher = replace(base, account_id="second", pool_id="pool-second")
    unqualified = replace(base, account_id="blocked", allowed_model_families=("luna",))
    stale = replace(base, account_id="expired")
    unproven = replace(base, account_id="unproven")

    def account(route, percent, age):
        created = now - timedelta(minutes=age)
        quota = CurrentQuotaV2(created, created + timedelta(minutes=15), float(percent))
        return AccountUsageEvidenceV2(route.account_id, (), (), (), quota)

    evidence = UsageEvidenceV2(
        (account(base, 35, 1), account(higher, 60, 2), account(unproven, 90, 1),
         account(unqualified, 95, 1), account(stale, 100, 16)),
        "partial", None, now, (base, higher, unqualified, stale, unproven),
        ModelInvocabilityProjectionV1("complete", "fixture", tuple(
            ModelInvocabilityV1(route.account_id, "gpt-6.2-sol", "codex_cli", True, True, True, True)
            for route in (base, higher, unqualified, stale)
        )),
    )
    assert server._queen_pool_route(evidence, "", "gpt-6.2-sol", "low", now) == higher
    assert server._queen_pool_route(evidence, "first", "gpt-6.2-sol", "low", now) == base
    with pytest.raises(server.AgentError, match="queen_starter_profile_scope_denied"):
        server._queen_pool_route(evidence, "blocked", "gpt-6.2-sol", "low", now)
    with pytest.raises(server.AgentError, match="queen_starter_profile_quota_unavailable"):
        server._queen_pool_route(evidence, "expired", "gpt-6.2-sol", "low", now)
    with pytest.raises(server.AgentError, match="queen_starter_profile_selection_required"):
        server._queen_pool_route(evidence, "missing", "gpt-6.2-sol", "low", now)
    exhausted = replace(evidence, accounts=(account(base, 0, 1),))
    with pytest.raises(server.AgentError, match="queen_starter_profile_quota_unavailable"):
        server._queen_pool_route(exhausted, "first", "gpt-6.2-sol", "low", now)
    unattested = replace(evidence, model_invocability=ModelInvocabilityProjectionV1(
        "unattested", "fixture", (),
    ))
    with pytest.raises(server.AgentError, match="queen_starter_profile_selection_required"):
        server._queen_pool_route(unattested, "", "gpt-6.2-sol", "low", now)
    assert server._queen_pool_route(unattested, "first", "gpt-6.2-sol", "low", now) == base


def test_queen_operator_scope_preserves_the_public_quota_failure(
    monkeypatch, capsys, tmp_path,
):
    code = "queen_starter_profile_quota_unavailable"
    monkeypatch.setattr(
        sys, "argv", ["operator-scope", str(tmp_path), "generation", "manifest"],
    )
    monkeypatch.setattr(sys, "path", sys.path.copy())

    def reject_quota(*_args):
        raise server.AgentError(code)

    monkeypatch.setattr(server, "_queen_operator_scope", reject_quota)
    with pytest.raises(SystemExit) as failure:
        exec(queen_launch._OPERATOR_SCOPE, {})
    output = capsys.readouterr()
    assert failure.value.code == 2 and output.err == ""
    result = subprocess.CompletedProcess(
        "operator-scope", failure.value.code, output.out.encode(),
    )
    with pytest.raises(QueenRuntimeError, match=code):
        queen_launch._read_operator_scope_result(result)

    unrelated = subprocess.CompletedProcess("operator-scope", 2, b"private exception detail\n")
    with pytest.raises(QueenRuntimeError, match="^queen_current_principal_unconfirmed$"):
        queen_launch._read_operator_scope_result(unrelated)
    success = subprocess.CompletedProcess("operator-scope", 0, b'{"profile_id":"GPT1"}')
    assert queen_launch._read_operator_scope_result(success) == {"profile_id": "GPT1"}


def test_queen_resume_refuses_a_live_codex_holding_a_transcript_alias(
    tmp_path, monkeypatch
):
    session = "019b2a1c-2236-7d70-8519-57851144d16c"
    transcript = tmp_path / f"rollout-fixture-{session}.jsonl"
    transcript.write_text("fixture\n", encoding="utf-8")
    alias = tmp_path / "different-path.jsonl"
    os.link(transcript, alias)
    info = transcript.stat()
    source = queen_runtime.QueenResumeSource(
        session, transcript, Path(transcript.name), info.st_dev, info.st_ino
    )
    executable = tmp_path / "codex-fixture"
    shutil.copy("/usr/bin/sleep", executable)
    with (
        alias.open("rb") as handle,
        subprocess.Popen(
            [str(executable), "30"],
            pass_fds=(handle.fileno(),),
        ) as process,
    ):
        original_iterdir = Path.iterdir
        proc = Path("/proc")
        unrelated = tmp_path / "17"
        unrelated.mkdir()
        (unrelated / "comm").write_bytes(b"background-\xff\n")
        monkeypatch.setattr(
            Path,
            "iterdir",
            lambda path: iter([unrelated, proc / str(process.pid)])
            if path == proc
            else original_iterdir(path),
        )
        try:
            with pytest.raises(
                QueenRuntimeError, match="queen_launch_session_already_active"
            ):
                queen_launch._require_resume_quiescent(source, os.geteuid())
        finally:
            process.terminate()
            process.wait(timeout=5)


@pytest.mark.parametrize("personal_transcript", [False, True])
def test_starter_prepares_one_home_for_the_approved_principal_version(
    tmp_path, monkeypatch, capsys, personal_transcript,
):
    session = "019b2a1c-2236-7d70-8519-57851144d16c"
    profile = tmp_path / "GPT1"
    personal = tmp_path / "user-home"
    monkeypatch.setattr(Path, "home", lambda: personal)
    (profile / "codex-home").mkdir(parents=True)
    transcript_home = personal / ".codex" if personal_transcript else profile / "codex-home"
    catalog = transcript_home / "sessions/2026/12/15"
    catalog.mkdir(parents=True)
    source = catalog / f"rollout-fixture-{session}.jsonl"
    source.write_text("fixture session", encoding="utf-8")
    queen = SimpleNamespace(
        principal_id="queen-1",
        class_id="koenigin",
        repo_id="repo",
        state="active",
        config_digest="sha256:" + "a" * 64,
        version=7,
    )
    monkeypatch.setattr(server, "CODEX_USAGE_PROFILES_ROOT", tmp_path)
    monkeypatch.setattr(server, "_queen_starter_profile", lambda *_: "GPT1")
    monkeypatch.setattr(
        server,
        "_queen_starter_principal",
        lambda principal_id: {"queen-1": queen}[principal_id],
    )
    owner = manager(tmp_path)
    monkeypatch.setattr(queen_runtime, "QueenRuntimeHomeManager", lambda: owner)
    args = [
        "queen-starter",
        "prepare",
        "--principal",
        "queen-1",
        "--repo",
        "repo",
        "--resume-session",
        session,
    ]
    assert server.main_cli(args) == 0
    prepared = json.loads(capsys.readouterr().out)
    assert prepared["read_only"] is False
    assert prepared["home_name"] == "Queen1"
    assert prepared["requested_profile"] == "GPT1"
    assert prepared["principal_version"] == 7
    assert server.main_cli(args) == 0
    assert json.loads(capsys.readouterr().out) == prepared
    expected = owner.root / "Queen1/codex-home/sessions/2026/12/15" / source.name
    assert expected.readlink() == source
    assert not (owner.root / "Queen1/codex-home/auth.json").exists()
    queen.version = 8
    queen.config_digest = "sha256:" + "b" * 64
    assert server.main_cli(args) == 0
    continued = json.loads(capsys.readouterr().out)
    assert continued["principal_version"] == 8
    assert continued["home_generation"] == 7
    assert continued["home_name"] == prepared["home_name"]
    assert continued["fence"] == prepared["fence"]
    monkeypatch.setattr(
        server,
        "_queen_starter_profile",
        lambda cwd, home, selected_profile=None: selected_profile,
    )

    class ProcessInterrupted(BaseException):
        pass

    registry = owner._load_registry()
    registry["homes"]["1"]["state"] = "allocating"
    owner._save_registry(registry)
    home_inode = (owner.root / "Queen1").stat().st_ino
    with monkeypatch.context() as patch:

        def terminate_before_active(_):
            raise ProcessInterrupted

        patch.setattr(owner, "_save_registry", terminate_before_active)
        with pytest.raises(ProcessInterrupted):
            server.main_cli([*args, "--profile", "GPT2"])
    assert owner._load_registry()["homes"]["1"]["state"] == "allocating"
    assert server.main_cli([*args, "--profile", "GPT2"]) == 0
    hive_retry = json.loads(capsys.readouterr().out)
    assert hive_retry["account_selection"] == "registered_resume"
    assert hive_retry["requested_profile"] == "GPT1"
    assert hive_retry["home_name"] == prepared["home_name"]
    assert hive_retry["execution_lease"] == prepared["execution_lease"]
    assert (owner.root / "Queen1").stat().st_ino == home_inode
    assert owner._load_registry()["homes"]["1"]["state"] == "active"
    with pytest.raises(QueenRuntimeError, match="queen_runtime_binding_mismatch"):
        owner.prepared_resume_profile(
            principal_id="queen-1", repository_id="another-repo", session_id=session
        )
    resume = find_queen_resume_source(
        profile / "codex-home", personal / ".codex/sessions", session
    )
    reopened = owner.read_prepared_resume(
        prepared["home_name"],
        principal_id="queen-1",
        repository_id="repo",
        resume_source=resume,
        profile_id="GPT1",
        owner_uid=os.geteuid(),
    )
    assert reopened.codex_home == owner.root / "Queen1/codex-home"
    assert reopened.fence == prepared["fence"]
    with pytest.raises(QueenRuntimeError, match="queen_runtime_binding_mismatch"):
        owner.read_prepared_resume(
            prepared["home_name"],
            principal_id="queen-1",
            repository_id="repo",
            resume_source=resume,
            profile_id="GPT2",
            owner_uid=os.geteuid(),
        )
