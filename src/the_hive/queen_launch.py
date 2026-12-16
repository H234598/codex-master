"""Run one prepared Queen resume under the Root operator's lifetime."""

from __future__ import annotations

from contextlib import ExitStack
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import stat
import subprocess
import time
import tomllib

from the_hive.codex_usage_credential_authority import (
    CodexUsageCredentialAuthority,
    _OpenAIProfileQualificationInput,
)
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from the_hive.native_mcp_relay import ROOT_MCP_SOCKET
from the_hive.queen_role import grant_queen_process_role
from the_hive.queen_runtime import (
    DEFAULT_QUEEN_HOME_ROOT,
    QueenRuntimeError,
    QueenRuntimeHome,
    QueenRuntimeHomeManager,
)
from the_hive.selection.model_policy import ModelDefinition, gpt_model_family


_TERMINAL_WAITER = """
import ctypes
import os
import signal
import sys

owner = int(sys.argv[1])
if ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != owner:
    raise SystemExit(75)
os.kill(os.getpid(), signal.SIGSTOP)
executable = int(sys.argv[2])
os.set_inheritable(executable, False)
os.execve(executable, sys.argv[3:], os.environ)
"""


_QUEEN_HOME_CONFIG = b'cli_auth_credentials_store = "file"\n'


def _queen_relay_overrides(
    release_root: Path, generation: str, manifest: str, execution_home: Path,
) -> list[str]:
    if (not release_root.is_absolute() or not execution_home.is_absolute()
            or re.fullmatch(r"[0-9a-f]{40}", generation) is None
            or re.fullmatch(r"sha256:[0-9a-f]{64}", manifest) is None):
        raise QueenRuntimeError("queen_runtime_release_invalid")
    wrapper = release_root / "generations" / generation / "bin/the-hive-mcp"
    arguments = [str(release_root), generation, manifest, "--native-supervised-mcp"]
    return [
        "-c", f"mcp_servers.the_hive.command={json.dumps(str(wrapper), ensure_ascii=False)}",
        "-c", f"mcp_servers.the_hive.args={json.dumps(arguments, ensure_ascii=False)}",
        "-c", f"mcp_servers.the_hive.env.CODEX_HOME={json.dumps(str(execution_home), ensure_ascii=False)}",
    ]


def _queen_working_root_arguments(cwd: Path, registered_root: Path, *, trust: bool) -> list[str]:
    arguments = ["--cd", str(cwd)]
    if trust:
        if cwd != registered_root or cwd.resolve(strict=True) != cwd:
            raise QueenRuntimeError("queen_resume_working_root_unconfirmed")
        key = json.dumps(str(cwd), ensure_ascii=False)
        arguments.extend(("-c", f'projects.{key}.trust_level="trusted"'))
    return arguments


def _ensure_configuration(
    home_fd: int, config: bytes, uid: int, gid: int, *, trusted_project: Path | None = None,
) -> None:
    try:
        _verify_configuration(home_fd, config, uid, gid, trusted_project=trusted_project)
    except FileNotFoundError:
        temporary = f".queen-config-{secrets.token_hex(16)}.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=home_fd)
        try:
            os.fchown(descriptor, uid, gid)
            os.fchmod(descriptor, 0o600)
            if os.write(descriptor, config) != len(config):
                raise QueenRuntimeError("queen_runtime_configuration_unavailable")
            os.fsync(descriptor)
            try:
                os.link(temporary, "config.toml", src_dir_fd=home_fd, dst_dir_fd=home_fd,
                        follow_symlinks=False)
            except FileExistsError:
                pass
        finally:
            try:
                os.unlink(temporary, dir_fd=home_fd)
                os.fsync(home_fd)
            finally:
                os.close(descriptor)
        _verify_configuration(home_fd, config, uid, gid, trusted_project=trusted_project)


def _verify_configuration(
    home_fd: int, config: bytes, uid: int, gid: int, *, trusted_project: Path | None,
) -> None:
    descriptor = os.open("config.toml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=home_fd)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o600)
                or not 0 < info.st_size <= 4096):
            raise QueenRuntimeError("queen_runtime_configuration_changed")
        observed = os.read(descriptor, 4097)
        if observed == config:
            return
        try:
            parsed = tomllib.loads(observed.decode("utf-8"))
            expected = tomllib.loads(config.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise QueenRuntimeError("queen_runtime_configuration_changed") from exc
        tui = parsed.pop("tui", None)
        projects = parsed.pop("projects", None)
        if parsed.get("service_tier") == "default":
            del parsed["service_tier"]
        valid_tui = tui is None or (
            isinstance(tui, dict) and tui.keys() == {"screen_reader_detection_done"}
            and type(tui["screen_reader_detection_done"]) is bool
        )
        valid_projects = projects is None or (
            trusted_project is not None and projects == {str(trusted_project): {"trust_level": "trusted"}}
        )
        if len(observed) != info.st_size or parsed != expected or not valid_tui or not valid_projects:
            raise QueenRuntimeError("queen_runtime_configuration_changed")
    finally:
        os.close(descriptor)


def _terminal_foreground(terminal: int, group: int) -> None:
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTTOU})
    try:
        os.tcsetpgrp(terminal, group)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def _retire_child(child: subprocess.Popen[bytes]) -> None:
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def _await_executable(child: subprocess.Popen[bytes], executable: os.stat_result) -> None:
    process_executable = Path(f"/proc/{child.pid}/exe")
    deadline = time.monotonic() + 5.0
    while child.poll() is None and time.monotonic() < deadline:
        try:
            observed = process_executable.stat()
        except FileNotFoundError:
            break
        if (observed.st_dev, observed.st_ino) == (executable.st_dev, executable.st_ino):
            return
        time.sleep(0.02)
    raise QueenRuntimeError("queen_resume_executable_unconfirmed")


def _await_terminal_waiter(child: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 5.0
    while child.poll() is None and time.monotonic() < deadline:
        event = os.waitid(os.P_PID, child.pid, os.WSTOPPED | os.WNOHANG | os.WNOWAIT)
        if event is not None and event.si_status == signal.SIGSTOP:
            return
        time.sleep(0.02)
    raise QueenRuntimeError("queen_resume_terminal_unconfirmed")


def supervise_queen_resume(
    runtime: QueenRuntimeHome,
    authority: CodexUsageCredentialAuthority,
    qualification: _OpenAIProfileQualificationInput,
    expected_binding: str,
    *,
    executable: Path,
    release_root: Path,
    release_generation: str,
    release_manifest: str,
    cwd: Path,
    terminal: int,
    model: ModelDefinition,
    reasoning: str,
    home_manager: QueenRuntimeHomeManager | None = None,
    trust_working_root: bool = False,
) -> int:
    """Keep the chosen credential and role alive until the exact Codex process exits."""
    if (os.geteuid() != 0 or runtime.resume_source is None or runtime.profile_id != qualification.profile_id
            or runtime.path != DEFAULT_QUEEN_HOME_ROOT / f"Queen{runtime.ordinal}"):
        raise QueenRuntimeError("queen_resume_owner_unconfirmed")
    if (not model.enabled or model.provider != "openai"
            or gpt_model_family(model.model_id) not in {"luna", "sol"}
            or reasoning not in model.reasoning_levels
            or (model.model_id == "gpt-6.1-sol" and reasoning == "max")):
        raise QueenRuntimeError("queen_resume_model_policy_denied")
    endpoint = ROOT_MCP_SOCKET.lstat()
    if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != 0:
        raise QueenRuntimeError("queen_resume_native_mcp_unavailable")
    relay_overrides = _queen_relay_overrides(
        release_root, release_generation, release_manifest, runtime.codex_home,
    )
    broker_gid = grp.getgrnam("the-hive-broker").gr_gid
    with ExitStack() as owner:
        home_fd = os.open(runtime.codex_home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        owner.callback(os.close, home_fd)
        info = os.fstat(home_fd)
        identity = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
        account = pwd.getpwuid(info.st_uid)
        if (info.st_uid == 0 or info.st_gid != account.pw_gid or stat.S_IMODE(info.st_mode) != 0o700
                or runtime.codex_home.resolve(strict=True) != runtime.codex_home
                or not cwd.is_absolute() or not cwd.is_dir()
                or not os.isatty(terminal) or os.fstat(terminal).st_uid != info.st_uid
                or os.tcgetpgrp(terminal) != os.getpgrp()):
            raise QueenRuntimeError("queen_resume_scope_unconfirmed")
        manager = home_manager or QueenRuntimeHomeManager(
            state_root=Path(account.pw_dir) / ".local/state/codex-master-mcp",
        )
        observed = manager.read_prepared_resume(
            runtime.path.name, principal_id=runtime.principal_id, repository_id=runtime.repository_id,
            resume_source=runtime.resume_source, profile_id=runtime.profile_id, owner_uid=account.pw_uid,
        )
        if observed != runtime:
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        working_root = _queen_working_root_arguments(
            cwd, Path(account.pw_dir) / "Projekte" / runtime.repository_id / "repo",
            trust=trust_working_root,
        )
        exe_fd = os.open(executable, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        owner.callback(os.close, exe_fd)
        exe = os.fstat(exe_fd)
        if not stat.S_ISREG(exe.st_mode) or exe.st_mode & 0o022 or not exe.st_mode & 0o111:
            raise QueenRuntimeError("queen_resume_executable_unconfirmed")
        pinned = Path(f"/proc/self/fd/{exe_fd}")
        QueenRuntimeHomeManager._resume_link(
            runtime.codex_home, runtime.resume_source, create=False, owner_uid=account.pw_uid,
        )
        _ensure_configuration(
            home_fd, _QUEEN_HOME_CONFIG, account.pw_uid, account.pw_gid,
            trusted_project=cwd if trust_working_root else None,
        )
        lease = owner.enter_context(authority.lease_queen_access(qualification, expected_binding, home_fd, identity))
        command = [
            "/usr/bin/setpriv", f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}",
            f"--groups={account.pw_gid},{broker_gid}", "--no-new-privs", "--",
            "/usr/bin/python3", "-ISB", "-c", _TERMINAL_WAITER, str(os.getpid()),
            str(exe_fd), str(executable),
            "--no-daemon", "resume", *working_root, "--model", model.model_id, "-c",
            f"model_reasoning_effort={json.dumps(reasoning)}", *relay_overrides,
            runtime.resume_source.session_id,
        ]
        environment = {
            "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": os.environ.get("TERM", "xterm-256color"),
            "HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name,
            "CODEX_HOME": str(runtime.codex_home), "XDG_RUNTIME_DIR": f"/run/user/{account.pw_uid}",
        }
        previous_group = os.tcgetpgrp(terminal)
        child = subprocess.Popen(command, cwd=cwd, env=environment, stdin=terminal, stdout=terminal,
                                 stderr=terminal, pass_fds=(exe_fd,), process_group=0, umask=0o077)
        owner.callback(_terminal_foreground, terminal, previous_group)
        owner.callback(_retire_child, child)
        _await_terminal_waiter(child)
        _terminal_foreground(terminal, child.pid)
        child.send_signal(signal.SIGCONT)
        _await_executable(child, exe)
        with grant_queen_process_role(runtime, lease, child.pid, pinned):
            return child.wait()
