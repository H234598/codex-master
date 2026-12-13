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
) -> bytes:
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise _SystemCommandError("expired")
    try:
        result = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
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
