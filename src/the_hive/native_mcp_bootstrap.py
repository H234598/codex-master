"""Protected inputs and identity transition for a root-forked Hive MCP owner."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.runtime_layout import RuntimeLayout

_PR_GET_DUMPABLE = 3
_PR_SET_DUMPABLE = 4
_DUMPABILITY_POLICY = Path("/proc/sys/fs/suid_dumpable")


class NativeMcpBootstrapError(RuntimeError):
    """The bootstrap cannot safely hand control to an unprivileged owner."""


def _prctl(option: int, value: int = 0) -> int:
    syscall = ctypes.CDLL(None, use_errno=True).prctl
    # prctl() is variadic and the unused kernel arguments are unsigned longs.
    result = syscall(ctypes.c_int(option), ctypes.c_ulong(value),
                     ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0))
    if result < 0:
        raise NativeMcpBootstrapError("native_mcp_dumpability_prctl")
    return result


def _get_dumpable() -> int:
    return _prctl(_PR_GET_DUMPABLE)


def _set_nondumpable() -> None:
    _prctl(_PR_SET_DUMPABLE, 0)


def drop_supervised_owner(uid: int, gid: int, groups: tuple[int, ...]) -> None:
    """Drop all privilege in a root-forked child, without an unprivileged exec.

    The caller must exit on error and must not run user code before this step.
    Exec after the drop is not a valid entry to the protected owner. It would
    reset the kernel's dumpability state.
    """
    identities = (uid, gid, *groups)
    if any(type(value) is not int or not 1 <= value < 2**32 - 1 for value in identities):
        raise NativeMcpBootstrapError("native_mcp_unprivileged_target")
    if os.geteuid() != 0:
        raise NativeMcpBootstrapError("native_mcp_root_supervisor_required")
    try:
        # A value of 1 would expose a gap at setresuid(), before the child can
        # disable dumpability. Values 0 and 2 do not give peers that access.
        if _DUMPABILITY_POLICY.read_text(encoding="ascii").strip() not in {"0", "2"}:
            raise NativeMcpBootstrapError("native_mcp_dumpability_policy")
        os.setgroups(groups)
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        if _get_dumpable() not in {0, 2}:
            raise NativeMcpBootstrapError("native_mcp_dumpability_transition")
        _set_nondumpable()
        if (os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid)
                or set(os.getgroups()) != set(groups) or _get_dumpable() != 0):
            raise NativeMcpBootstrapError("native_mcp_identity_transition")
    except (OSError, UnicodeError) as exc:
        raise NativeMcpBootstrapError("native_mcp_identity_io") from exc


def require_protected_runtime_tree(root: Path) -> None:
    """Check root custody before any import from an attested runtime image."""
    def require(path: Path, *, directory: bool) -> None:
        status = path.lstat()
        if (status.st_uid != 0 or status.st_mode & 0o7022
                or (directory and not stat.S_ISDIR(status.st_mode))
                or (not directory and (not stat.S_ISREG(status.st_mode)
                                       or status.st_nlink != 1))):
            raise NativeMcpBootstrapError("native_mcp_runtime_tree")

    def fail_walk(error: OSError) -> None:
        raise error

    if not root.is_absolute() or ".." in root.parts or root == Path("/"):
        raise NativeMcpBootstrapError("native_mcp_runtime_tree")
    try:
        for directory in (*reversed(root.parents), root):
            require(directory, directory=True)
        for path, subdirectories, files in os.walk(root, onerror=fail_walk):
            directory = Path(path)
            for name in subdirectories:
                require(directory / name, directory=True)
            for name in files:
                require(directory / name, directory=False)
    except OSError as exc:
        raise NativeMcpBootstrapError("native_mcp_runtime_tree") from exc


def attest_supervised_mcp_release(root: Path, manifest_digest: str) -> RuntimeLayout:
    """Reuse the released image verifier while still in the root supervisor."""
    from the_hive.runtime_layout import LayoutError, RuntimeLayout

    require_protected_runtime_tree(root)
    try:
        layout = RuntimeLayout.from_runtime_root(root)
    except LayoutError as exc:
        raise NativeMcpBootstrapError("native_mcp_runtime_attestation") from exc
    if layout.root != root or layout.manifest_digest != manifest_digest:
        raise NativeMcpBootstrapError("native_mcp_runtime_pin")
    return layout
