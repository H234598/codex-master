"""Root service boundary for the protected MCP and native witness listeners."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import pwd
import signal
import socket
import stat
import sys

from the_hive.native_mcp_child_launcher import prepare_protected_mcp_launcher
from the_hive.native_codex_payload import hold_root_native_codex
from the_hive.native_mcp_relay import ROOT_MCP_SOCKET
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import (
    DelegatedNativeG5Slice, _G5_CONTROLLERS, _open_witness_cgroup, _read_kernel_membership,
)
from the_hive.native_witness_supervisor import NativeWitnessSupervisor

ROOT_WITNESS_SOCKET = ROOT_MCP_SOCKET.with_name("native-admission-witness.sock")


def _managed_g5_slice(uid: int) -> str:
    if type(uid) is not int or not 0 < uid < 2**32 - 1:
        raise NativeBindingError("native_mcp_service_uid")
    return f"/user.slice/user-{uid}.slice/user@{uid}.service/the.slice/the-hive.slice"


@contextmanager
def _root_service_listener(path: Path, *, gid: int, witness: bool) -> Iterator[socket.socket]:
    base = path.parent.lstat()
    if not stat.S_ISDIR(base.st_mode) or base.st_uid != 0 or base.st_mode & 0o022:
        raise NativeBindingError("native_mcp_service_socket_directory")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        if witness:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        listener.bind(str(path))  # Existing paths are never replaced.
        original = path.lstat()
        try:
            os.chown(path, 0, gid, follow_symlinks=False)
            path.chmod(0o660)
            listener.listen(32)
            yield listener
        finally:
            try:
                observed = path.lstat()
            except FileNotFoundError:
                pass
            else:
                if os.path.samestat(original, observed):
                    path.unlink()


def serve_native_mcp_supervisor(
    *, image: Path, private_origin: Path, manifest_digest: str, uid: int,
    native_codex: tuple[Path, str] | None = None,
) -> int:
    """Serve the fixed Linux endpoints for one root-approved existing owner."""
    if os.geteuid() != 0 or not sys.flags.isolated:
        raise NativeBindingError("native_mcp_service_root")
    scope = _managed_g5_slice(uid)
    account = pwd.getpwuid(uid)
    if account.pw_uid != uid or account.pw_gid <= 0 or not Path(account.pw_dir).is_absolute():
        raise NativeBindingError("native_mcp_service_account")
    with ExitStack() as held:
        payload = (held.enter_context(hold_root_native_codex(*native_codex))
                   if native_codex is not None else None)
        descriptor = held.enter_context(_open_witness_cgroup(scope))
        _controllers = set(_read_kernel_membership(descriptor, "cgroup.controllers", 4096).split())
        if not _G5_CONTROLLERS <= _controllers:
            raise NativeBindingError("native_mcp_service_g5_controllers")
        launch = held.enter_context(prepare_protected_mcp_launcher(
            image=image, private_origin=private_origin, manifest_digest=manifest_digest,
            native_codex=payload,
            uid=uid, gid=account.pw_gid, groups=(), environment={
                "HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name,
                "XDG_RUNTIME_DIR": f"/run/user/{uid}",
            },
        ))
        witness = held.enter_context(_root_service_listener(ROOT_WITNESS_SOCKET, gid=account.pw_gid,
                                                            witness=True))
        ingress = held.enter_context(_root_service_listener(ROOT_MCP_SOCKET, gid=account.pw_gid,
                                                            witness=False))
        supervisor = held.enter_context(NativeWitnessSupervisor(witness))
        supervisor.add_mcp_listener(ingress, authority=DelegatedNativeG5Slice(uid, scope, descriptor),
                                    launch=launch)
        stop = False

        def request_stop(*_) -> None:
            nonlocal stop
            stop = True

        for event in (signal.SIGTERM, signal.SIGINT):
            previous = signal.signal(event, request_stop)
            held.callback(signal.signal, event, previous)
        while not stop:
            supervisor.step(1)
    return 0
