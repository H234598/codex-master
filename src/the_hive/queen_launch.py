"""Run one prepared Queen under the Root operator's lifetime."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, ExitStack, nullcontext
from datetime import UTC, datetime, timedelta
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
import sys
import time
import tomllib
from typing import Any
from uuid import UUID

from the_hive.codex_usage_credential_authority import (
    CodexUsageCredentialAuthority,
    _OpenAIProfileQualificationInput,
)
from the_hive.dynamic_teamlead_gateway_socket import _REGULAR_REQUEST_BUDGET_NS
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from the_hive.fleet_worker_assignment_handoff import PROFILE_ACCOUNT_ID
from the_hive.native_mcp_relay import ROOT_MCP_SOCKET
from the_hive.queen_role import (
    QUEEN_START_ENV,
    grant_queen_process_role,
    hold_queen_principal,
)
from the_hive.queen_runtime import (
    DEFAULT_QUEEN_HOME_ROOT,
    QUEEN_PROFILE_QUOTA_UNAVAILABLE,
    QueenRuntimeError,
    QueenRuntimeHome,
    QueenRuntimeHomeManager,
    QueenResumeSource,
    _read_private_json,
    queen_runtime_fence,
)
from the_hive.queen_terminal import require_hivescreen_terminal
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
os.chdir(sys.argv[3])
os.execve(executable, sys.argv[4:], os.environ)
"""


_QUEEN_HOME_CONFIG = b'cli_auth_credentials_store = "file"\n'


def _queen_relay_overrides(
    release_root: Path,
    generation: str,
    manifest: str,
    execution_home: Path,
) -> list[str]:
    if (
        not release_root.is_absolute()
        or not execution_home.is_absolute()
        or re.fullmatch(r"[0-9a-f]{40}", generation) is None
        or re.fullmatch(r"sha256:[0-9a-f]{64}", manifest) is None
    ):
        raise QueenRuntimeError("queen_runtime_release_invalid")
    wrapper = release_root / "generations" / generation / "bin/the-hive-mcp"
    arguments = [str(release_root), generation, manifest, "--native-supervised-mcp"]
    tool_timeout_seconds = _REGULAR_REQUEST_BUDGET_NS // 10**9 + 15
    return [
        "-c",
        f"mcp_servers.the_hive.command={json.dumps(str(wrapper), ensure_ascii=False)}",
        "-c",
        f"mcp_servers.the_hive.args={json.dumps(arguments, ensure_ascii=False)}",
        "-c",
        f"mcp_servers.the_hive.env.CODEX_HOME={json.dumps(str(execution_home), ensure_ascii=False)}",
        "-c",
        f"mcp_servers.the_hive.tool_timeout_sec={tool_timeout_seconds}",
    ]


def _queen_working_root_arguments(
    cwd: Path, registered_root: Path, *, trust: bool
) -> tuple[list[str], Path | None]:
    trusted_project = (
        cwd if cwd == registered_root and cwd.resolve(strict=True) == cwd else None
    )
    arguments = ["--cd", str(cwd)]
    if trust:
        if trusted_project is None:
            raise QueenRuntimeError("queen_resume_working_root_unconfirmed")
        key = json.dumps(str(cwd), ensure_ascii=False).replace("\x7f", "\\u007f")
        arguments.extend(("-c", f'projects={{ {key} = {{ trust_level = "trusted" }} }}'))
    return arguments, trusted_project


def _ensure_configuration(
    home_fd: int,
    config: bytes,
    uid: int,
    gid: int,
    *,
    trusted_project: Path | None = None,
) -> None:
    try:
        _verify_configuration(
            home_fd, config, uid, gid, trusted_project=trusted_project
        )
    except FileNotFoundError:
        _publish_default_home_file(home_fd, "config.toml", config, uid, gid)
        _verify_configuration(
            home_fd, config, uid, gid, trusted_project=trusted_project
        )


def _publish_default_home_file(
    home_fd: int, name: str, content: bytes, uid: int, gid: int
) -> None:
    temporary = f".queen-config-{secrets.token_hex(16)}.tmp"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=home_fd,
    )
    try:
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, 0o600)
        if os.write(descriptor, content) != len(content):
            raise QueenRuntimeError("queen_runtime_configuration_unavailable")
        os.fsync(descriptor)
        try:
            os.link(
                temporary,
                name,
                src_dir_fd=home_fd,
                dst_dir_fd=home_fd,
                follow_symlinks=False,
            )
        except FileExistsError:
            pass
    finally:
        try:
            os.unlink(temporary, dir_fd=home_fd)
            os.fsync(home_fd)
        finally:
            os.close(descriptor)


def _ensure_default_instructions(home_fd: int, uid: int, gid: int) -> None:
    from the_hive.hive_policy import load_common_policy

    for name in ("AGENTS.override.md", "AGENTS.md"):
        try:
            os.stat(name, dir_fd=home_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        return
    _publish_default_home_file(
        home_fd, "AGENTS.md", load_common_policy().common_bytes, uid, gid
    )


def _optional_boolean_preference(section: object, key: str) -> bool:
    return section is None or (
        isinstance(section, dict) and section.keys() == {key} and type(section[key]) is bool
    )


def _verify_configuration(
    home_fd: int,
    config: bytes,
    uid: int,
    gid: int,
    *,
    trusted_project: Path | None,
) -> None:
    descriptor = os.open(
        "config.toml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=home_fd
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            != (uid, gid, 0o600)
            or not 0 < info.st_size <= 4096
        ):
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
        notice = parsed.pop("notice", None)
        projects = parsed.pop("projects", None)
        if parsed.get("service_tier") == "default":
            del parsed["service_tier"]
        valid_projects = projects is None or (
            trusted_project is not None
            and projects == {str(trusted_project): {"trust_level": "trusted"}}
        )
        if (
            len(observed) != info.st_size
            or parsed != expected
            or not _optional_boolean_preference(tui, "screen_reader_detection_done")
            or not _optional_boolean_preference(notice, "hide_rate_limit_model_nudge")
            or not valid_projects
        ):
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


def _await_executable(
    child: subprocess.Popen[bytes], executable: os.stat_result
) -> None:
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


def _require_resume_quiescent(source: QueenResumeSource, uid: int) -> None:
    """Reject an existing CLI using the same session or transcript, including aliases."""
    source.revalidate(owner_uid=uid)
    identity = (source.path.stat().st_dev, source.inode)
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if process.stat().st_uid != uid or not (
                process / "comm"
            ).read_bytes().lower().startswith(b"codex"):
                continue
            with (process / "cmdline").open("rb") as command:
                argv = command.read(1024 * 1024 + 1)
            if len(argv) > 1024 * 1024 or source.session_id.encode() in argv.split(
                b"\0"
            ):
                raise QueenRuntimeError("queen_launch_session_already_active")
            for descriptor in (process / "fd").iterdir():
                try:
                    info = descriptor.stat()
                except FileNotFoundError:
                    continue
                if (info.st_dev, info.st_ino) == identity:
                    raise QueenRuntimeError("queen_launch_session_already_active")
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError as error:
            raise QueenRuntimeError("queen_resume_process_scope_unconfirmed") from error


def _require_queen_model(
    model: ModelDefinition | None, reasoning: str
) -> ModelDefinition:
    if (
        model is None
        or not model.enabled
        or model.provider != "openai"
        or gpt_model_family(model.model_id) not in {"luna", "sol"}
        or reasoning not in model.reasoning_levels
        or reasoning == "ultra"
        or (model.model_id == "gpt-6.1-sol" and reasoning == "max")
    ):
        raise QueenRuntimeError("queen_resume_model_policy_denied")
    return model


def _revalidate_prepared_session(
    manager: QueenRuntimeHomeManager,
    runtime: QueenRuntimeHome,
    owned_resume: QueenResumeSource | None,
    uid: int,
) -> tuple[str | None, QueenResumeSource | None]:
    resume_source = runtime.resume_source
    start_id = None
    if resume_source is None:
        if not runtime.lease_id.startswith("start-"):
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        start_id = runtime.lease_id.removeprefix("start-")
        observed = manager.read_prepared_start(
            runtime.path.name,
            start_id=start_id,
            principal_id=runtime.principal_id,
            repository_id=runtime.repository_id,
            profile_id=runtime.profile_id,
            owner_uid=uid,
        )
    else:
        observed = manager.read_prepared_resume(
            runtime.path.name,
            resume_source=resume_source,
            principal_id=runtime.principal_id,
            repository_id=runtime.repository_id,
            profile_id=runtime.profile_id,
            owner_uid=uid,
        )
    if observed != runtime:
        raise QueenRuntimeError("queen_runtime_binding_mismatch")
    if owned_resume is None:
        return start_id, resume_source
    sessions = runtime.codex_home / "sessions"
    if (
        resume_source is not None
        or owned_resume.path != (sessions / owned_resume.relative_path)
        or not owned_resume.path.is_relative_to(sessions)
    ):
        raise QueenRuntimeError("queen_runtime_binding_mismatch")
    owned_resume.revalidate(owner_uid=uid)
    return None, owned_resume


def _require_queen_terminal(terminal: int, uid: int, error: str) -> None:
    if not os.isatty(terminal) or os.tcgetpgrp(terminal) != os.getpgrp():
        raise QueenRuntimeError(error)
    require_hivescreen_terminal(terminal, uid)


def _queen_home_owner(
    info: os.stat_result, codex_home: Path, cwd: Path, terminal: int,
) -> pwd.struct_passwd:
    account = pwd.getpwuid(info.st_uid)
    if (
        info.st_uid == 0
        or info.st_gid != account.pw_gid
        or stat.S_IMODE(info.st_mode) != 0o700
        or codex_home.resolve(strict=True) != codex_home
        or not cwd.is_absolute()
        or not cwd.is_dir()
    ):
        raise QueenRuntimeError("queen_resume_scope_unconfirmed")
    _require_queen_terminal(terminal, info.st_uid, "queen_resume_scope_unconfirmed")
    return account


def _queen_ssh_agent_identities(socket: Path, uid: int) -> frozenset[bytes] | None:
    account = None
    if os.geteuid() != uid:
        try:
            account = pwd.getpwuid(uid)
        except KeyError:
            return None
    try:
        result = subprocess.run(
            ["/usr/bin/ssh-add", "-L"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"SSH_AUTH_SOCK": str(socket), "LC_ALL": "C"},
            timeout=1,
            check=False,
            user=uid if account is not None else None,
            group=account.pw_gid if account is not None else None,
            extra_groups=() if account is not None else None,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 1:
        return frozenset()
    if result.returncode:
        return None
    # A key and its certificate can share a fingerprint. Keep the public blobs.
    identities = set()
    for line in result.stdout.splitlines():
        fields = line.split(maxsplit=2)
        if (
            len(fields) < 2
            or re.fullmatch(rb"[A-Za-z0-9._+@-]+", fields[0]) is None
            or re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", fields[1]) is None
        ):
            return None
        identities.add(b" ".join(fields[:2]))
    return frozenset(identities) if identities else None


def _queen_ssh_agent_socket(runtime: Path, uid: int) -> str | None:
    """Pass an owned, reachable agent which covers the current desktop key set."""
    try:
        directory = runtime.lstat()
    except OSError:
        return None
    if uid <= 0 or directory.st_uid != uid or directory.st_mode != (stat.S_IFDIR | 0o700):
        return None
    usable = []
    for candidate in (runtime / "keyring/ssh", runtime / "keyring/.ssh", runtime / "gcr/ssh"):
        try:
            target = candidate.resolve(strict=True)
            info = target.stat(follow_symlinks=False)
        except (OSError, RuntimeError):
            continue
        if target.is_relative_to(runtime) and info.st_uid == uid and stat.S_ISSOCK(info.st_mode):
            identities = _queen_ssh_agent_identities(candidate, uid)
            if identities is not None:
                usable.append((candidate, info, identities))
    # A default must not discard keys exposed by another usable desktop
    # agent. A caller with a required fingerprint can select per SSH use.
    all_keys = frozenset().union(*(identities for _, _, identities in usable))
    for candidate, observed, identities in usable:
        if identities == all_keys:
            try:
                if os.path.samestat(candidate.stat(), observed):
                    return str(candidate)
            except OSError:
                continue
    return None


def supervise_prepared_queen(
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
    registered_root: Path | None = None,
    owned_resume: QueenResumeSource | None = None,
    release_guard: Callable[[], AbstractContextManager[object]] = nullcontext,
) -> int:
    """Keep the chosen credential and role alive until the exact Codex process exits."""
    if (
        os.geteuid() != 0
        or runtime.profile_id != qualification.profile_id
        or runtime.path != DEFAULT_QUEEN_HOME_ROOT / f"Queen{runtime.ordinal}"
    ):
        raise QueenRuntimeError("queen_resume_owner_unconfirmed")
    _require_queen_model(model, reasoning)
    endpoint = ROOT_MCP_SOCKET.lstat()
    if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != 0:
        raise QueenRuntimeError("queen_resume_native_mcp_unavailable")
    relay_overrides = _queen_relay_overrides(
        release_root,
        release_generation,
        release_manifest,
        runtime.codex_home,
    )
    broker_gid = grp.getgrnam("the-hive-broker").gr_gid
    with ExitStack() as owner:
        home_fd = os.open(
            runtime.codex_home,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        owner.callback(os.close, home_fd)
        info = os.fstat(home_fd)
        identity = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
        account = _queen_home_owner(info, runtime.codex_home, cwd, terminal)
        manager = home_manager or QueenRuntimeHomeManager(
            state_root=Path(account.pw_dir) / ".local/state/codex-master-mcp",
        )
        start_id, resume_source = _revalidate_prepared_session(
            manager,
            runtime,
            owned_resume,
            account.pw_uid,
        )
        owner.enter_context(hold_queen_principal(runtime.principal_id))
        working_root, trusted_project = _queen_working_root_arguments(
            cwd,
            registered_root
            if registered_root is not None
            else Path(account.pw_dir) / "Projekte" / runtime.repository_id / "repo",
            trust=trust_working_root,
        )
        exe_fd = os.open(executable, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        owner.callback(os.close, exe_fd)
        exe = os.fstat(exe_fd)
        if (
            not stat.S_ISREG(exe.st_mode)
            or exe.st_mode & 0o022
            or not exe.st_mode & 0o111
        ):
            raise QueenRuntimeError("queen_resume_executable_unconfirmed")
        pinned = Path(f"/proc/self/fd/{exe_fd}")
        if runtime.resume_source is not None:
            QueenRuntimeHomeManager._resume_link(
                runtime.codex_home,
                runtime.resume_source,
                create=False,
                owner_uid=account.pw_uid,
            )
        _ensure_configuration(
            home_fd,
            _QUEEN_HOME_CONFIG,
            account.pw_uid,
            account.pw_gid,
            trusted_project=trusted_project,
        )
        lease = owner.enter_context(
            authority.lease_queen_access(
                qualification, expected_binding, home_fd, identity
            )
        )
        if resume_source is not None:
            _require_resume_quiescent(resume_source, account.pw_uid)
        _ensure_default_instructions(home_fd, account.pw_uid, account.pw_gid)
        command = [
            "/usr/bin/setpriv",
            f"--reuid={account.pw_uid}",
            f"--regid={account.pw_gid}",
            f"--groups={account.pw_gid},{broker_gid}",
            "--no-new-privs",
            "--",
            "/usr/bin/python3",
            "-ISB",
            "-c",
            _TERMINAL_WAITER,
            str(os.getpid()),
            str(exe_fd),
            str(cwd),
            str(executable),
            "--no-daemon",
            *(("resume",) if resume_source is not None else ()),
            *working_root,
            "--model",
            model.model_id,
            "-c",
            f"model_reasoning_effort={json.dumps(reasoning)}",
            *relay_overrides,
        ]
        if resume_source is not None:
            command.append(resume_source.session_id)
        desktop_runtime = Path("/run/user") / str(account.pw_uid)
        environment = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "TERM": os.environ.get("TERM", "xterm-256color"),
            "HOME": account.pw_dir,
            "USER": account.pw_name,
            "LOGNAME": account.pw_name,
            "CODEX_HOME": str(runtime.codex_home),
            "XDG_RUNTIME_DIR": str(desktop_runtime),
        }
        ssh_agent = _queen_ssh_agent_socket(desktop_runtime, account.pw_uid)
        if ssh_agent is not None:
            environment["SSH_AUTH_SOCK"] = ssh_agent
        if start_id is not None:
            environment[QUEEN_START_ENV] = start_id
        startup = owner.enter_context(ExitStack())
        startup.enter_context(release_guard())
        previous_group = os.tcgetpgrp(terminal)
        child = subprocess.Popen(
            command,
            cwd="/",
            env=environment,
            stdin=terminal,
            stdout=terminal,
            stderr=terminal,
            pass_fds=(exe_fd,),
            process_group=0,
            umask=0o077,
        )
        owner.callback(_terminal_foreground, terminal, previous_group)
        owner.callback(_retire_child, child)
        _await_terminal_waiter(child)
        _terminal_foreground(terminal, child.pid)
        child.send_signal(signal.SIGCONT)
        _await_executable(child, exe)
        owner.enter_context(
            grant_queen_process_role(
                runtime,
                lease,
                child.pid,
                pinned,
                owned_resume_session=owned_resume.session_id if owned_resume else None,
            )
        )
        startup.close()
        return child.wait()


supervise_queen_resume = supervise_prepared_queen


_OPERATOR_SCOPE = """
import json
import sys
from pathlib import Path
root, generation, manifest, *selection = sys.argv[1:]
sys.path.insert(0, str(Path(root) / 'generations' / generation / 'src'))
from the_hive.queen_runtime import QUEEN_PROFILE_QUOTA_UNAVAILABLE
from the_hive.server import AgentError, _queen_operator_scope
try:
    scope = _queen_operator_scope(Path(root), generation, manifest, *selection)
except AgentError as error:
    if str(error) != QUEEN_PROFILE_QUOTA_UNAVAILABLE:
        raise
    print(QUEEN_PROFILE_QUOTA_UNAVAILABLE)
    raise SystemExit(2)
print(json.dumps(scope))
"""


def _read_operator_scope_result(result: subprocess.CompletedProcess[bytes]) -> dict[str, Any]:
    quota_unavailable = (QUEEN_PROFILE_QUOTA_UNAVAILABLE + "\n").encode("ascii")
    if result.returncode == 2 and result.stdout == quota_unavailable:
        raise QueenRuntimeError(QUEEN_PROFILE_QUOTA_UNAVAILABLE)
    if result.returncode or len(result.stdout) > 4096:
        raise QueenRuntimeError("queen_current_principal_unconfirmed")
    scope = json.loads(result.stdout)
    if type(scope) is not dict:
        raise QueenRuntimeError("queen_current_principal_unconfirmed")
    return scope


def _read_operator_home(
    manager: QueenRuntimeHomeManager,
    scope: Mapping[str, Any],
    *,
    execution_home: Path | None,
    start_id: str | None,
    resume_session: str | None,
    principal_id: str,
    repository_id: str,
    profile_id: str,
    uid: int,
) -> tuple[QueenRuntimeHome, QueenResumeSource | None]:
    home_name = (
        execution_home.parent.name
        if execution_home is not None
        else scope["prepared_home"]
    )
    resume_source = None
    if resume_session is not None:
        source = scope["resume_source"]
        if source["session_id"] != resume_session:
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        volume = source["volume"]
        resume_source = QueenResumeSource(
            resume_session,
            Path(source["path"]),
            Path(source["relative_path"]),
            source["device"],
            source["inode"],
            tuple(volume) if volume is not None else None,
        )
        start_id = scope.get("owned_start_id")
        if start_id is None:
            return manager.read_prepared_resume(
                home_name,
                principal_id=principal_id,
                repository_id=repository_id,
                resume_source=resume_source,
                profile_id=profile_id,
                owner_uid=uid,
            ), None
    assert start_id is not None
    runtime = manager.read_prepared_start(
        home_name,
        principal_id=principal_id,
        repository_id=repository_id,
        start_id=start_id,
        profile_id=profile_id,
        owner_uid=uid,
    )
    if resume_source is None and (
        runtime.generation != scope["principal_version"]
        or runtime.fence
        != queen_runtime_fence(
            scope["config_digest"],
            runtime.generation,
            principal_id,
            repository_id,
            profile_id,
            runtime.lease_id,
        )
    ):
        raise QueenRuntimeError("queen_runtime_binding_mismatch")
    return runtime, resume_source


def _usage_account_for_profile(usage: Path, profile_id: str, uid: int) -> str:
    if PROFILE_ACCOUNT_ID.fullmatch(profile_id) is None:
        raise QueenRuntimeError("usage_profile_binding_unverified")
    profile = usage / "profiles" / profile_id
    before = profile.lstat()
    if (before.st_uid, before.st_mode) != (uid, stat.S_IFDIR | 0o700):
        raise QueenRuntimeError("usage_profile_binding_unverified")
    metadata = _read_private_json(profile / "profile.json", owner_uid=uid)
    if (
        type(metadata) is not dict or metadata.get("schema_version") != 1
        or type(metadata.get("account_id")) is not str
        or PROFILE_ACCOUNT_ID.fullmatch(metadata["account_id"]) is None
        or not os.path.samestat(before, profile.lstat())
    ):
        raise QueenRuntimeError("usage_profile_binding_unverified")
    return metadata["account_id"]


def _queen_usage_account(usage: Path, profile_id: str, uid: int) -> dict[str, Any]:
    record = _read_private_json(usage / "current" / f"{profile_id}.json", owner_uid=uid)
    now = datetime.now(UTC)
    if not (
        type(record) is dict
        and record.get("account") == profile_id
        and record.get("backend_used") == "app-server"
        and record.get("status") == "ok"
        and record.get("stale") is False
        and record.get("cache_invalidated") is False
        and now - timedelta(minutes=15)
        < datetime.fromisoformat(record["captured_at"])
        <= now
        and now
        < datetime.fromisoformat(record["auth_access_expires_at"])
        - timedelta(minutes=20)
    ):
        raise QueenRuntimeError("queen_launch_profile_evidence_unavailable")
    return record


def _require_operator_invocation(
    stage: Path,
    start_id: str | None,
    resume_session: str | None,
    execution_home: Path | None,
    profile_id: str | None,
) -> None:
    request_id = start_id if start_id is not None else resume_session
    if (
        os.geteuid() != 0
        or not sys.flags.isolated
        or (start_id is None) == (resume_session is None)
        or request_id is None
        or str(UUID(request_id)) != request_id
        or stage.parent != Path("/var/lib/the-hive-native-runtime")
        or re.fullmatch(r"[0-9a-f]{40}", stage.name) is None
        or (
            execution_home is not None
            and (
                execution_home.name != "codex-home"
                or execution_home.parent.parent != DEFAULT_QUEEN_HOME_ROOT
            )
        )
        or (profile_id is None and resume_session is not None)
        or (profile_id is not None and not _valid_operator_profile(profile_id))
    ):
        raise QueenRuntimeError("queen_launch_owner_unconfirmed")


def _valid_operator_profile(value: object) -> bool:
    return isinstance(value, str) and PROFILE_ACCOUNT_ID.fullmatch(value) is not None


def _fresh_operator_profile(
    cwd: Path, profiles: Path, selected: str | None, *, codex_home: Path | None = None,
) -> str | None:
    for origin in (cwd, codex_home):
        if origin is None or origin == profiles or not origin.is_relative_to(profiles):
            continue
        profile, *inside = origin.relative_to(profiles).parts
        if inside not in ([], ["codex-home"]) or not _valid_operator_profile(profile):
            raise QueenRuntimeError("queen_starter_profile_context_invalid")
        return profile
    return selected


def launch_registered_queen(
    *,
    start_id: str | None,
    resume_session: str | None,
    principal_id: str,
    repository_id: str,
    profile_id: str | None,
    execution_home: Path | None,
    model_id: str,
    reasoning: str,
    terminal: int,
) -> int:
    """Run an approved start or resume from the installed Root operator."""
    from the_hive.native_codex_payload import (
        hold_root_native_codex,
        verify_root_code_mode_host,
    )
    from the_hive.native_mcp_bootstrap import attest_supervised_mcp_release
    from the_hive.native_mcp_service import (
        _current_release_guard,
        _parse_service_config,
        _read_service_credential,
    )
    from the_hive.selection.model_policy import load_model_policy_bytes

    stage = Path(sys.prefix).parent
    _require_operator_invocation(
        stage, start_id, resume_session, execution_home, profile_id
    )
    generation = _parse_service_config(_read_service_credential(stage / "credentials"))
    account = pwd.getpwuid(generation.uid)
    _require_queen_terminal(terminal, account.pw_uid, "queen_operator_terminal_unavailable")
    home = Path(account.pw_dir)
    usage = home / ".local/share/codex-usage"
    if start_id is not None:
        inherited_home = os.environ.get("CODEX_HOME")
        profile_id = _fresh_operator_profile(
            Path.cwd(), usage / "profiles", profile_id,
            codex_home=Path(inherited_home) if inherited_home else None,
        )
    release_root = home / ".local/lib/the-hive-runtime"
    manager = QueenRuntimeHomeManager(state_root=home / ".local/state/codex-master-mcp")
    active_release = _current_release_guard(generation)
    with active_release():
        layout = attest_supervised_mcp_release(
            stage / "loader", generation.manifest_digest
        )
        policy = load_model_policy_bytes(
            layout.read_attested_file("codex-model-policy.json")
        )
        model = _require_queen_model(policy.get_exact(model_id), reasoning)
        result = subprocess.run(
            [
                "/usr/bin/setpriv",
                f"--reuid={account.pw_uid}",
                f"--regid={account.pw_gid}",
                "--clear-groups",
                "--no-new-privs",
                "--",
                "/usr/bin/python3",
                "-I",
                "-B",
                "-c",
                _OPERATOR_SCOPE,
                str(release_root),
                stage.name,
                generation.manifest_digest,
                principal_id,
                repository_id,
                profile_id or "",
                model_id,
                reasoning,
                start_id or "",
                resume_session or "",
                "yes" if execution_home is None else "no",
            ],
            env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            cwd=home,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            # This helper imports the runtime and attests the live Vault and Usage bindings.
            timeout=180,
            check=False,
        )
        scope = _read_operator_scope_result(result)
        chosen_profile = scope.get("profile_id")
        if (
            not _valid_operator_profile(chosen_profile)
            or (profile_id is not None and chosen_profile != profile_id)
        ):
            raise QueenRuntimeError("queen_current_principal_unconfirmed")
        profile_id = chosen_profile
        runtime, owned_resume = _read_operator_home(
            manager,
            scope,
            execution_home=execution_home,
            start_id=start_id,
            resume_session=resume_session,
            principal_id=principal_id,
            repository_id=repository_id,
            profile_id=profile_id,
            uid=account.pw_uid,
        )
        executable, digest = generation.native_codex
        if generation.code_mode_host_sha256 is not None:
            verify_root_code_mode_host(executable, generation.code_mode_host_sha256)
    record = _queen_usage_account(usage, profile_id, account.pw_uid)
    qualification = _OpenAIProfileQualificationInput(
        scope["account_ref"], profile_id, record["backend_account_id"], False
    )
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    with ExitStack() as held:
        profiles_fd = os.open(usage / "profiles", flags | os.O_DIRECTORY)
        held.callback(os.close, profiles_fd)
        key_fd = os.open(
            Path(
                "/var/lib/codex-master-home-broker/.v1-gpt1-qualification/binding.key"
            ),
            flags,
        )
        held.callback(os.close, key_fd)
        authority = CodexUsageCredentialAuthority(
            profiles_fd,
            key_fd,
            expected_uid=account.pw_uid,
            expected_gid=account.pw_gid,
        )
        held.callback(authority.close)
        binding = authority.attest(profile_id)
        held.enter_context(hold_root_native_codex(executable, digest))
        working_root = Path(scope["working_root"])
        return supervise_prepared_queen(
            runtime,
            authority,
            qualification,
            binding.binding_id,
            executable=executable,
            release_root=release_root,
            release_generation=stage.name,
            release_manifest=generation.manifest_digest,
            cwd=working_root,
            registered_root=working_root,
            terminal=terminal,
            model=model,
            reasoning=reasoning,
            home_manager=manager,
            owned_resume=owned_resume,
            release_guard=active_release,
        )
