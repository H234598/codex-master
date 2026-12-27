"""Owned G5-to-Codex handles, not an admission or context issuer.

Only the scope adapter calls ``receive`` while its original gate is held.
SO_PEERCRED identifies that gate. Its *own* transferred pidfd survives exec;
every subsequent protocol fragment additionally needs SCM_CREDENTIALS from
that same process, and the executed ELF is checked against the held file.
"""

from __future__ import annotations

import array
import errno
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import socket
import stat
import struct
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from typing import Any
from threading import RLock

from the_hive.fleet_home_v2_cutover import FleetHomeV2CutoverError, LocalFleetHomeV2Filesystem

_UNCLAIMED: set[NativeOriginal] = set()
_UNCLAIMED_LOCK = RLock()
NATIVE_WRITE_PERMISSION_PROFILE = "hive-assignment"
NATIVE_WRITE_PERMISSION_BASE = ":read-only"


class NativeBindingError(RuntimeError):
    pass


def native_loaded_view_fingerprints(view: dict[str, Any]) -> tuple[str, str]:
    """Digest the exact executor and session-environment projections on the wire."""
    environment = {key: view[key] for key in (
        "model", "reasoning_effort", "project", "executor", "routes", "provider_id", "provider_base_url",
    )}

    def digest(domain: bytes, value: Any) -> str:
        canonical = json.dumps(value, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"), allow_nan=False).encode("utf-8")
        return sha256(domain + b"\0" + canonical).hexdigest()

    return (digest(b"hive-v2-executors", view["executor_view"]),
            digest(b"hive-v2-session-environment", environment))


def encode_native_frame(message: dict[str, Any]) -> bytes:
    raw = json.dumps(message, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(raw) > 65536:
        raise NativeBindingError("native_reply_size")
    return raw


def worker_project_write_labels(mcs_pair: str) -> tuple[bytes, bytes]:
    """Return labels for writable directories and for directly granted files."""
    return (
        f"system_u:object_r:the_hive_agent_home_t:s0:{mcs_pair}".encode("ascii"),
        f"system_u:object_r:the_hive_worker_project_file_t:s0:{mcs_pair}".encode("ascii"),
    )


@contextmanager
def _hold_native_write_root(
    base_fd: int, relative: PurePosixPath, flags: int, project_mount: int | None,
) -> Iterator[int]:
    mount_id = LocalFleetHomeV2Filesystem.mount_id
    current = os.dup(base_fd)
    try:
        for index, part in enumerate(relative.parts):
            component_flags = flags if index + 1 < len(relative.parts) else flags & ~os.O_DIRECTORY
            child = os.open(part, component_flags, dir_fd=current)
            os.close(current)
            current = child
            if project_mount is not None and mount_id(current) != project_mount:
                raise NativeBindingError("native_assignment_filesystem_mount_boundary")
        yield current
    finally:
        os.close(current)


def _native_write_root_path(cwd: Path, raw: str) -> tuple[PurePosixPath, Path]:
    relative = PurePosixPath(raw)
    path = cwd / relative
    if (
        not raw or not raw.isprintable() or relative.is_absolute()
        or ".." in relative.parts or relative.as_posix() != raw
        or any(character in str(path) for character in "*?[]")
    ):
        raise NativeBindingError("native_assignment_filesystem_path_invalid")
    return relative, path


def _native_write_root_identity(
    path: Path, descriptor: int, expected_label: bytes | None, expected_file_label: bytes | None,
) -> tuple[str, int, int, str]:
    opened = os.fstat(descriptor)
    if stat.S_ISDIR(opened.st_mode):
        kind = "directory"
    elif stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1:
        kind = "file"
    else:
        raise NativeBindingError("native_assignment_filesystem_target_type")
    label = expected_file_label if kind == "file" and expected_file_label is not None else expected_label
    if label is not None and os.getxattr(
        f"/proc/self/fd/{descriptor}", "security.selinux",
    ).rstrip(b"\0") != label:
        raise NativeBindingError("native_assignment_filesystem_label_mismatch")
    return str(path), opened.st_dev, opened.st_ino, kind


@contextmanager
def lease_native_write_roots(
    cwd: Path, declared_paths: tuple[str, ...], *,
    project_fd: int | None = None, project_identity: tuple[int, int] | None = None,
    require_same_mount: bool = False,
    expected_label: bytes | None = None,
    expected_file_label: bytes | None = None,
) -> Iterator[tuple[tuple[tuple[str, int, int, str], int], ...]]:
    """Keep the exact authorized inodes open for the duration of a caller's lease.

    A non-recursive Worker bind requires all components to stay on its mount.
    """
    if not declared_paths:
        raise NativeBindingError("native_assignment_filesystem_scope_missing")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    roots: dict[tuple[str, int, int, str], int] = {}
    with ExitStack() as held:
        try:
            fd = os.open(cwd, flags) if project_fd is None else os.dup(project_fd)
            held.callback(os.close, fd)
            base = os.fstat(fd)
            if project_identity is not None and (base.st_dev, base.st_ino) != project_identity:
                raise NativeBindingError("native_assignment_worktree_changed")
            project_mount = LocalFleetHomeV2Filesystem.mount_id(fd) if require_same_mount else None
            for raw in declared_paths:
                relative, path = _native_write_root_path(cwd, raw)
                with _hold_native_write_root(fd, relative, flags, project_mount) as current:
                    root = _native_write_root_identity(path, current, expected_label, expected_file_label)
                    if root not in roots:
                        roots[root] = os.dup(current)
                        held.callback(os.close, roots[root])
        except FleetHomeV2CutoverError as exc:
            raise NativeBindingError("native_assignment_filesystem_mount_unavailable") from exc
        except OSError as exc:
            if exc.errno in {errno.ENOTDIR, errno.ELOOP}:
                raise NativeBindingError("native_assignment_filesystem_directory_required") from exc
            raise NativeBindingError("native_assignment_filesystem_path_unavailable") from exc
        yield tuple(roots.items())


def resolve_native_write_roots(
    cwd: Path, declared_paths: tuple[str, ...], *,
    project_fd: int | None = None, project_identity: tuple[int, int] | None = None,
    require_same_mount: bool = False,
    expected_label: bytes | None = None,
    expected_file_label: bytes | None = None,
) -> tuple[tuple[str, int, int, str], ...]:
    """Read the identity of each authorized root without retaining descriptors."""
    with lease_native_write_roots(
        cwd, declared_paths, project_fd=project_fd, project_identity=project_identity,
        require_same_mount=require_same_mount, expected_label=expected_label, expected_file_label=expected_file_label,
    ) as roots:
        return tuple(root for root, _descriptor in roots)


def native_write_roots_payload(
    roots: tuple[tuple[str, int, int, str], ...],
) -> list[dict[str, str | int]]:
    if type(roots) is not tuple or not 1 <= len(roots) <= 256:
        raise NativeBindingError("native_write_root_binding")
    seen: set[str] = set()
    result: list[dict[str, str | int]] = []
    for entry in roots:
        if type(entry) is not tuple or len(entry) != 4:
            raise NativeBindingError("native_write_root_binding")
        path, device, inode, kind = entry
        if (
            type(path) is not str or not 1 < len(path) <= 4096 or not path.isprintable()
            or not path.startswith("/") or path.startswith("//") or path in seen
            or ".." in PurePosixPath(path).parts or PurePosixPath(path).as_posix() != path
            or type(device) is not int or not 0 <= device < 2**64
            or type(inode) is not int or not 0 < inode < 2**64
            or type(kind) is not str or kind not in {"directory", "file"}
        ):
            raise NativeBindingError("native_write_root_binding")
        seen.add(path)
        result.append({"path": path, "device": device, "inode": inode, "kind": kind})
    # Preserve headroom for the bounded authenticated hello fields.
    if len(json.dumps(result, separators=(",", ":"), allow_nan=False).encode()) > 60_000:
        raise NativeBindingError("native_write_root_binding")
    return result


def native_write_filesystem(roots: tuple[tuple[str, int, int, str], ...]) -> dict[str, str]:
    """Translate the same checked roots for the CLI and the native app-server."""
    return {str(entry["path"]): "write" for entry in native_write_roots_payload(roots)}


def native_original_hello_reply(
    instance: str, *, hook_manifest: str | None, auth_sha256: str | None = None,
    write_roots: tuple[tuple[str, int, int, str], ...] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "version": 2, "sequence": 0, "instance": instance, "allowed": True, "phase": "hello",
    }
    if hook_manifest is not None:
        if type(hook_manifest) is not str or not re.fullmatch(r"sha256:[a-f0-9]{64}", hook_manifest):
            raise NativeBindingError("native_hook_manifest_binding")
        result["hook_manifest"] = hook_manifest
    if auth_sha256 is not None:
        if (hook_manifest is None or type(auth_sha256) is not str
                or not re.fullmatch(r"[a-f0-9]{64}", auth_sha256)):
            raise NativeBindingError("native_auth_binding")
        result["auth_sha256"] = auth_sha256
    if write_roots is not None:
        if auth_sha256 is None:
            raise NativeBindingError("native_write_root_binding")
        result["write_roots"] = native_write_roots_payload(write_roots)
    return result


class NativeOriginal:
    def __init__(self, connection: socket.socket, pidfd: int, executable: int,
                 project: int, scope: int, pid: int, control_group: str,
                 presentation_pidfd: int | None = None) -> None:
        self.connection = connection
        self.pidfd = pidfd
        self.executable = executable
        self.project = project
        self.scope = scope
        self.pid = pid
        self.control_group = control_group
        self.presentation_pidfd = presentation_pidfd
        self._closed = False
        self._claimed = False
        self._systemd_retired = False
        self._state_lock = RLock()
        self._executable_verifier: tuple[Callable[[], None], Callable[[], None]] | None = None

    @classmethod
    def receive(cls, connection: socket.socket, *, executable: int,
                project: int, control_group: str) -> NativeOriginal:
        """Consume an FD from the still-held original gate, never reopen a PID."""
        owned: list[int] = []
        try:
            pid, uid, _ = struct.unpack("3i", connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if pid <= 0 or uid != os.getuid():
                raise NativeBindingError("native_original_peer")
            data, ancillary, flags, _ = connection.recvmsg(
                9, socket.CMSG_SPACE(2 * array.array("i").itemsize), socket.MSG_CMSG_CLOEXEC,
            )
            for level, kind, raw in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    descriptors = array.array("i")
                    descriptors.frombytes(raw[:len(raw) - len(raw) % descriptors.itemsize])
                    owned.extend(descriptors)
            if (flags & ~socket.MSG_CMSG_CLOEXEC or len(ancillary) != 1
                    or ancillary[0][:2] != (socket.SOL_SOCKET, socket.SCM_RIGHTS)):
                raise NativeBindingError("native_original_handles")
            while len(data) < 9:
                part = connection.recv(9 - len(data))
                if not part:
                    raise NativeBindingError("native_original_eof")
                data += part
            if data != b"original\n" or len(owned) not in {1, 2}:
                raise NativeBindingError("native_original_handles")
            os.set_inheritable(owned[0], False)
            # fdinfo is read only for the FD just transferred by our own gate.
            with open(f"/proc/self/fdinfo/{owned[0]}", encoding="ascii") as info:
                fields = dict(line.strip().split(":", 1) for line in info if ":" in line)
            if int(fields.get("Pid", "-1")) != pid:
                raise NativeBindingError("native_original_pidfd")
            presentation = owned[1] if len(owned) == 2 else None
            executable_fd = os.dup(executable)
            owned.append(executable_fd)
            project_fd = os.dup(project)
            owned.append(project_fd)
            scope_fd = os.open("/sys/fs/cgroup" + control_group,
                               os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            owned.append(scope_fd)
            if not stat.S_ISDIR(os.fstat(project_fd).st_mode):
                raise NativeBindingError("native_original_project")
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            result = cls(connection, owned[0], executable_fd, project_fd, scope_fd, pid,
                         control_group, presentation_pidfd=presentation)
            owned = []
            with _UNCLAIMED_LOCK:
                _UNCLAIMED.add(result)
            return result
        finally:
            for descriptor in owned:
                os.close(descriptor)

    def claim_by_admission_owner(self) -> None:
        with self._state_lock:
            if self._closed or self._claimed:
                raise NativeBindingError("native_original_already_claimed")
            self._claimed = True
            with _UNCLAIMED_LOCK:
                _UNCLAIMED.discard(self)

    def release_exec(self) -> None:
        self.connection.sendall(b"exec\n")

    def bind_executable_verifier(self, check: Callable[[], None], close: Callable[[], None]) -> None:
        with self._state_lock:
            if self._closed or not self._claimed or self._executable_verifier is not None:
                raise NativeBindingError("native_original_executable_verifier")
            self._executable_verifier = check, close

    def verify_running(self) -> None:
        if self._closed or select.select([self.pidfd], [], [], 0)[0]:
            raise NativeBindingError("native_original_exited")
        verifier = self._executable_verifier
        if verifier is None:
            held = os.fstat(self.executable)
            actual = os.stat(f"/proc/{self.pid}/exe")
            if (held.st_dev, held.st_ino) != (actual.st_dev, actual.st_ino):
                raise NativeBindingError("native_original_elf")
        else:
            verifier[0]()
        with open(f"/proc/{self.pid}/cgroup", "rb") as source:
            if source.read(4097) != b"0::" + self.control_group.encode("ascii") + b"\n":
                raise NativeBindingError("native_original_scope")
        current = os.stat("/sys/fs/cgroup" + self.control_group, follow_symlinks=False)
        held_scope = os.fstat(self.scope)
        if (current.st_dev, current.st_ino) != (held_scope.st_dev, held_scope.st_ino):
            raise NativeBindingError("native_original_scope_replaced")

    def read(self, *, initial_timeout: float | None = None) -> dict[str, Any]:
        """One JSON line; reject pipelining and credentials from a hook child."""
        data = bytearray()
        deadline = None
        self.connection.settimeout(initial_timeout)
        while len(data) <= 65536:
            part, ancillary, flags, _ = self.connection.recvmsg(
                1, socket.CMSG_SPACE(struct.calcsize("3i")))
            for level, kind, raw in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    descriptors = array.array("i")
                    descriptors.frombytes(raw[:len(raw) - len(raw) % descriptors.itemsize])
                    for descriptor in descriptors:
                        os.close(descriptor)
            if not part or flags or len(ancillary) != 1:
                raise NativeBindingError("native_frame_credentials")
            level, kind, raw = ancillary[0]
            if (level, kind) != (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                raise NativeBindingError("native_frame_credentials")
            pid, uid, _ = struct.unpack("3i", raw)
            if pid != self.pid or uid != os.getuid():
                raise NativeBindingError("native_sender_changed")
            data.extend(part)
            if deadline is None:
                deadline = time.monotonic() + 0.5
            if part == b"\n":
                self.verify_running()
                def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                    result: dict[str, Any] = {}
                    for key, value in pairs:
                        if key in result:
                            raise NativeBindingError("native_duplicate_key")
                        result[key] = value
                    return result
                message = json.loads(data, object_pairs_hook=unique,
                                     parse_constant=lambda _: (_ for _ in ()).throw(
                                         NativeBindingError("native_json_constant")))
                if type(message) is not dict:
                    raise NativeBindingError("native_frame_type")
                return message
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NativeBindingError("native_frame_timeout")
            self.connection.settimeout(remaining)
        raise NativeBindingError("native_frame_size")

    def write(self, message: dict[str, Any]) -> None:
        self.connection.sendall(encode_native_frame(message))

    def _scope_directory_removed(self) -> bool:
        return os.fstat(self.scope).st_nlink == 0

    def family_ended(self) -> bool:
        """Require both the original pidfd and a terminal cgroup observation."""
        with self._state_lock:
            if self._closed or not select.select([self.pidfd], [], [], 0)[0]:
                return False
            if self._systemd_retired:
                return True
            descriptor = -1
            try:
                descriptor = os.open("cgroup.events", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                                     dir_fd=self.scope)
                raw = os.read(descriptor, 4097)
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ENODEV):
                    raise
                return self._scope_directory_removed()
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
            return len(raw) <= 4096 and b"populated 0\n" in raw.splitlines(keepends=True)

    def _mark_systemd_retired(self) -> None:
        """Record the G5 owner's acknowledged retirement of this exact scope."""
        with self._state_lock:
            if self._closed or not select.select([self.pidfd], [], [], 0)[0]:
                raise NativeBindingError("native_family_end_unproven")
            self._systemd_retired = True

    def wait_family_end(self) -> None:
        """Wait on the held kernel sources. Socket EOF is insufficient."""
        if self.family_ended():
            return
        descriptor = -1
        try:
            descriptor = os.open("cgroup.events", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                                 dir_fd=self.scope)
            poller = select.poll()
            poller.register(descriptor, select.POLLPRI | select.POLLERR)
            poller.register(self.pidfd, select.POLLIN)
            root_registered = True
            while True:
                # Acknowledge the notification before checking both sources.
                os.lseek(descriptor, 0, os.SEEK_SET)
                os.read(descriptor, 4097)
                if self.family_ended():
                    return
                if root_registered and select.select([self.pidfd], [], [], 0)[0]:
                    poller.unregister(self.pidfd)
                    root_registered = False
                if any(events & select.POLLNVAL for _, events in poller.poll()):
                    raise NativeBindingError("native_family_wait_invalid")
        except OSError as exc:
            if (exc.errno not in (errno.ENOENT, errno.ENODEV)
                    or not self._scope_directory_removed()):
                raise
            select.select([self.pidfd], [], [])
            if not self.family_ended():
                raise NativeBindingError("native_family_end_unproven") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    def close_after_end(self, *, admission_owner: bool = False) -> None:
        with self._state_lock:
            if self._closed:
                return
            if self._claimed and not admission_owner:
                raise NativeBindingError("native_original_claimed")
            if not self.family_ended():
                raise NativeBindingError("native_family_end_unproven")
            self._closed = True
            try:
                with ExitStack() as cleanup:
                    for descriptor in (self.scope, self.project, self.executable, self.pidfd):
                        cleanup.callback(os.close, descriptor)
                    if self.presentation_pidfd is not None:
                        cleanup.callback(os.close, self.presentation_pidfd)
                    if self._executable_verifier is not None:
                        cleanup.callback(self._executable_verifier[1])
                    self.connection.close()
            finally:
                with _UNCLAIMED_LOCK:
                    _UNCLAIMED.discard(self)


def collect_unclaimed_originals() -> None:
    """Failed starts keep unknown originals; only kernel end permits closure."""
    with _UNCLAIMED_LOCK:
        originals = tuple(_UNCLAIMED)
    for original in originals:
        try:
            if original.family_ended():
                original.close_after_end()
        except (OSError, RuntimeError, ValueError):
            pass
