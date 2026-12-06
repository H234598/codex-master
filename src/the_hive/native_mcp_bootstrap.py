"""Protected inputs and identity transition for a root-forked Hive MCP owner."""

from __future__ import annotations

from contextlib import ExitStack
import ctypes
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import stat
import sys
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

_MANIFEST = ".the-hive-runtime-manifest.json"
_METADATA_FILES = {_MANIFEST, "root-install-plan.json", "TheHivePluginBundleV1/release-binding.json"}
_MAX_FILE = 32 * 1024 * 1024


def _validate_private_view_origin(image: Path, origin: Path, uid: int) -> None:
    if (not image.is_absolute() or not origin.is_absolute()
            or ".." in image.parts or ".." in origin.parts
            or image == origin or image.name != origin.name or len(origin.parents) < 3):
        raise NativeMcpBootstrapError("native_mcp_image_origin")
    # The origin sits in a root-only staging directory. The bind view's
    # container is traversable, but no ordinary user can replace its path.
    for path in (*image.parents, *origin.parents):
        node = path.lstat()
        if node.st_uid != 0 or node.st_mode & 0o022 or not stat.S_ISDIR(node.st_mode):
            raise NativeMcpBootstrapError("native_mcp_image_origin")
    if stat.S_IMODE(origin.parent.parent.lstat().st_mode) != 0o700:
        raise NativeMcpBootstrapError("native_mcp_image_origin")
    exposed, hidden = image.lstat(), origin.lstat()
    if (not os.path.samestat(exposed, hidden) or exposed.st_uid != uid
            or not stat.S_ISDIR(exposed.st_mode)):
        raise NativeMcpBootstrapError("native_mcp_image_origin")


def _runtime_file_digest(path: Path, expected_size: int) -> str:
    if type(expected_size) is not int or not 0 < expected_size <= _MAX_FILE:
        raise NativeMcpBootstrapError("native_mcp_image_content")
    digest = sha256()
    remaining = expected_size
    with path.open("rb") as stream:
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            if not block:
                raise NativeMcpBootstrapError("native_mcp_image_content")
            remaining -= len(block)
            digest.update(block)
        if stream.read(1):
            raise NativeMcpBootstrapError("native_mcp_image_content")
    return digest.hexdigest()


def verify_protected_mcp_view(image: Path, origin: Path, uid: int, manifest_digest: str) -> None:
    """Verify the read-only, root-staged bind view before importing its code.

    The root launcher must create a private staging origin and expose only
    this read-only bind. No writable origin descriptor may reach the child.
    """
    try:
        _validate_private_view_origin(image, origin, uid)
        if not os.statvfs(image).f_flag & os.ST_RDONLY:
            raise NativeMcpBootstrapError("native_mcp_image_readonly")
        manifest = image / _MANIFEST
        status = manifest.lstat()
        if (not stat.S_ISREG(status.st_mode) or status.st_uid != uid
                or status.st_nlink != 1 or not 0 < status.st_size <= _MAX_FILE):
            raise NativeMcpBootstrapError("native_mcp_image_content")
        payload = manifest.read_bytes()
        if "sha256:" + sha256(payload).hexdigest() != manifest_digest:
            raise NativeMcpBootstrapError("native_mcp_runtime_pin")
        body = json.loads(payload)
        files, directories = body["files"], body["directories"]
        if not isinstance(files, dict) or not isinstance(directories, dict) or body["generation"] != image.name:
            raise NativeMcpBootstrapError("native_mcp_image_content")
        found_files, found_dirs = set(), set()
        def fail_walk(error: OSError) -> None:
            raise error
        for path, subdirs, names in os.walk(image, onerror=fail_walk):
            directory = Path(path)
            relative = directory.relative_to(image).as_posix()
            observed = directory.lstat()
            expected = directories.get(relative)
            if (not stat.S_ISDIR(observed.st_mode) or observed.st_uid != uid
                    or expected != {"mode": stat.S_IMODE(observed.st_mode), "nlink": observed.st_nlink}):
                raise NativeMcpBootstrapError("native_mcp_image_content")
            found_dirs.add(relative)
            for name in subdirs:
                if not stat.S_ISDIR((directory / name).lstat().st_mode):
                    raise NativeMcpBootstrapError("native_mcp_image_content")
            for name in names:
                file = directory / name
                relative = file.relative_to(image).as_posix()
                expected = files.get(relative)
                observed = file.lstat()
                if not stat.S_ISREG(observed.st_mode) or observed.st_uid != uid or observed.st_nlink != 1:
                    raise NativeMcpBootstrapError("native_mcp_image_content")
                if expected is None:
                    if relative not in _METADATA_FILES:
                        raise NativeMcpBootstrapError("native_mcp_image_content")
                    continue
                if (not isinstance(expected, dict) or expected.get("size") != observed.st_size
                        or expected.get("mode") != stat.S_IMODE(observed.st_mode)
                        or _runtime_file_digest(file, observed.st_size) != expected.get("sha256")):
                    raise NativeMcpBootstrapError("native_mcp_image_content")
                found_files.add(relative)
        if found_files != files.keys() or found_dirs != directories.keys():
            raise NativeMcpBootstrapError("native_mcp_image_content")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise NativeMcpBootstrapError("native_mcp_image_content") from exc


def _close_unrelated_fds(keep: set[int]) -> None:
    for descriptor in keep - {0, 1, 2}:
        if descriptor < 3:
            raise NativeMcpBootstrapError("native_mcp_supervisor_descriptor")
        os.set_inheritable(descriptor, False)
    for name in os.listdir("/proc/self/fd"):
        descriptor = int(name)
        if descriptor not in keep:
            try:
                os.close(descriptor)
            except OSError as exc:
                # The directory listing can include its own already closed FD.
                if exc.errno != errno.EBADF:
                    raise


def serve_protected_mcp_child(
    *, image: Path, private_origin: Path, manifest_digest: str,
    uid: int, gid: int, groups: tuple[int, ...],
    supervisor_credentials: tuple[int, int, int], supervisor_pidfd: int,
    registration_control_fd: int, requester_connection_fd: int | None = None,
    native_codex: tuple[str, int, str, tuple[int, ...], dict[str, object] | None] | None = None,
) -> int:
    """Enter the regular MCP server in the already forked root-supervised child.

    The supervisor supplies inherited stdio and its protected channel factory.
    Only an inherited actual request socket can identify the original MCP peer.
    There is deliberately no command-line or tool-input entry here.
    """
    if (os.geteuid() != 0 or not sys.flags.isolated or supervisor_credentials[1] != 0
            or supervisor_pidfd < 3 or registration_control_fd < 3
            or supervisor_pidfd == registration_control_fd
            or any(name == "the_hive" or name.startswith("the_hive.") for name in sys.modules)):
        raise NativeMcpBootstrapError("native_mcp_supervised_entry")
    keep = {0, 1, 2, supervisor_pidfd, registration_control_fd}
    if requester_connection_fd is not None:
        if (type(requester_connection_fd) is not int or requester_connection_fd < 3
                or requester_connection_fd in keep):
            raise NativeMcpBootstrapError("native_mcp_requester_descriptor")
        keep.add(requester_connection_fd)
    if native_codex is not None:
        fd = native_codex[1]
        if type(fd) is not int or fd < 3 or fd in keep:
            raise NativeMcpBootstrapError("native_codex_payload_descriptor")
        keep.add(fd)
        os.set_inheritable(fd, False)
    verify_protected_mcp_view(image, private_origin, uid, manifest_digest)
    _close_unrelated_fds(keep)
    drop_supervised_owner(uid, gid, groups)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(image / "src"))
    from the_hive.runtime_layout import RuntimeLayout
    from the_hive.native_codex_payload import NativeCodexPayload
    from the_hive.fleet_codex_system_cache import CodexSystemCacheProof
    from the_hive.native_owner_witness import (
        NativeLaunchRegistrar, NativeRegistrationChannelFactory, NativeWitnessProcess,
        pin_native_mcp_requester,
    )

    if RuntimeLayout.from_runtime_root(image).manifest_digest != manifest_digest:
        raise NativeMcpBootstrapError("native_mcp_runtime_pin")
    from the_hive.server import read_proc_environ, serve_mcp

    supervisor = NativeWitnessProcess(*supervisor_credentials, supervisor_pidfd)
    with ExitStack() as held:
        control = held.enter_context(socket.socket(fileno=registration_control_fd))
        factory = NativeRegistrationChannelFactory(control, supervisor=supervisor)
        payload = None
        if native_codex is not None:
            path, reader, digest, snapshot, proof_wire = native_codex
            held.callback(os.close, reader)
            proof = (CodexSystemCacheProof.from_wire(proof_wire, executable_sha256=digest)
                     if proof_wire is not None else None)
            payload = NativeCodexPayload(Path(path), reader, digest, tuple(snapshot), proof)
            payload.checked_stat()
        requester = None
        if requester_connection_fd is not None:
            connection = held.enter_context(socket.socket(fileno=requester_connection_fd))
            proof = held.enter_context(pin_native_mcp_requester(connection, uid=uid))
            if "CODEX_HOME" not in os.environ:
                # Preserve the selected home only after dropping privileges.
                # The actual role gate still checks live peer and ancestry per request.
                peer_environment = read_proc_environ(Path("/proc") / str(proof.process.pid))
                peer_home = peer_environment.get("CODEX_HOME") if peer_environment is not None else None
                proof.revalidate(connection)
                if peer_home and Path(peer_home).is_absolute():
                    os.environ["CODEX_HOME"] = peer_home
            requester = (proof, connection)
        return serve_mcp(native_registrar=NativeLaunchRegistrar(
            supervisor, factory, codex_payload=payload, hook_manifest=manifest_digest),
                         native_requester=requester)
