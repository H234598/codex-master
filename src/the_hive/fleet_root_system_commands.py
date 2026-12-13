"""Bounded system-manager commands shared by the Hive root owners."""

import subprocess
from time import monotonic_ns


class _SystemCommandError(ValueError):
    pass


def _run_system_command(
    deadline_ns: int,
    arguments: tuple[str, ...],
    *,
    output_limit: int = 8192,
    systemd_diagnostics: bool = False,
) -> bytes:
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise _SystemCommandError("expired")
    environment = {"LC_ALL": "C"}
    if systemd_diagnostics:
        environment.update(SYSTEMD_LOG_LEVEL="debug", SYSTEMD_LOG_TARGET="console")
    try:
        result = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if systemd_diagnostics else subprocess.DEVNULL,
            env=environment,
            close_fds=True,
            check=True,
            timeout=remaining / 10**9,
        )
    except (OSError, subprocess.SubprocessError):
        raise _SystemCommandError("unavailable") from None
    if len(result.stdout) > output_limit or deadline_ns <= monotonic_ns():
        raise _SystemCommandError("unavailable")
    return result.stdout


def _systemctl_arguments(*arguments: str) -> tuple[str, ...]:
    return (
        "/usr/bin/systemctl",
        "--system",
        "--no-pager",
        "--no-ask-password",
        *arguments,
    )
