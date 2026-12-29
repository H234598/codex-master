"""Bounded subprocess support inside one non-delegated systemd cgroup-v2 unit."""

from __future__ import annotations

from array import array
from collections import deque
from collections.abc import Iterator, Sequence, Mapping
import contextlib
import ctypes
from dataclasses import asdict, dataclass
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import termios
import time
from typing import Callable, TYPE_CHECKING, cast

if TYPE_CHECKING:
    from the_hive.hive.lifecycle_owner import _ExecutionInputBorrow
    from the_hive.hive.repositories import (
        RepositoryRegistry,
        StorageAccess,
        StorageLocation,
    )
    from the_hive.hive.principals import PrincipalRegistry
    from the_hive.worktree_lifecycle import (
        WorktreeLifecycleStore,
        ProducerRun,
        RamReservation,
        RamRunBinding,
        RamRuntimeIdentity,
        RamMountIdentity,
        SourceQualityRun,
        QualityStepRun,
    )
    from the_hive.resource_cgroup import (
        SystemdDirectChildScopeOwner,
        DirectChildScopeTicket,
    )
    from the_hive.quality_job_views import (
        ReadonlyJobFile,
        QualitySourceView,
        QualityBindings,
    )
    from the_hive.quality_formatter import FormatterProjection, FormatterAdoption
    from the_hive.producer_handle import ProducerHandle, ProducerDirectory
    from the_hive.headless_write_scope import (
        HeadlessWriteScopeStore,
        ScopeBinding,
        ScopeResult,
    )
    from the_hive.worktree_lifecycle import UseLease

from the_hive.runtime_layout import (
    LayoutError,
    RuntimeLayout,
    validate_runtime_metadata,
)

DEFAULT_STDOUT_LIMIT = 256 * 1024
DEFAULT_STDERR_LIMIT = 64 * 1024
_PRODUCER_TREE_MAX_NODES = 65536
_PRODUCER_TREE_MAX_DEPTH = 64
_PRODUCER_NAMESPACE_TYPES = ("mnt", "user", "pid", "net", "ipc", "uts")
_SYSTEMD_RUN = "/usr/bin/systemd-run"
_SYSTEMCTL = "/usr/bin/systemctl"
_ENV = "/usr/bin/env"
_CGROUP_ROOT = Path("/sys/fs/cgroup")
_RUNTIME_DIRECTORY_ROOT = Path("/run/user")
# ProtectHome=tmpfs recreates the UID runtime root. The Hourly unit exposes only
# the two manager sockets there; bounded child units mask both again.
_PROTECTED_HOME_RUNTIME_DIRECTORY = _RUNTIME_DIRECTORY_ROOT / str(os.geteuid())
BOUNDED_PROCESS_CLEANUP_SECONDS = 0.5
PAIRED_HIVE_DIAGNOSTIC_CLEANUP_SECONDS = 4.0
_PREEXEC_STAGE_CODES = frozenset(
    {
        "command_runtime_directory_unavailable",
        "command_spawn_helper_unavailable",
        "command_cgroup_preflight_unavailable",
        "command_manager_preflight_unavailable",
        "command_native_spawn_unavailable",
        "command_cgroup_bind_unavailable",
    }
)


class BoundedProcessError(RuntimeError):
    """A redacted subprocess failure that never carries child output."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@contextlib.contextmanager
def _preexec_stage(code: str) -> Iterator[None]:
    """Replace only the legacy group collapse with one fixed stage code."""

    if code not in _PREEXEC_STAGE_CODES:
        raise BoundedProcessError("command_group_unavailable")
    try:
        yield
    except BoundedProcessError as exc:
        if exc.code != "command_group_unavailable":
            raise
        raise BoundedProcessError(code) from exc


@dataclass(frozen=True, slots=True)
class BoundedProcessResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class G5ScopeIdentity:
    unit_name: str
    control_group: str
    invocation_id: str
    device: int
    inode: int

    def __post_init__(self) -> None:
        if not re.fullmatch(r"the-hive-resource-[0-9a-f]{32}\.scope", self.unit_name):
            raise BoundedProcessError("command_group_unavailable")
        if (
            not isinstance(self.control_group, str)
            or not 2 <= len(self.control_group) <= 512
        ):
            raise BoundedProcessError("command_group_unavailable")
        if not self.control_group.startswith("/") or self.control_group.endswith("/"):
            raise BoundedProcessError("command_group_unavailable")
        parts = self.control_group[1:].split("/")
        if (
            len(parts) < 2
            or any(
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}", part)
                for part in parts
            )
            or parts[-1] != self.unit_name
            or parts[-2] != "the-hive.slice"
            or parts.count("the-hive.slice") != 1
            or not (
                parts == ["the-hive.slice", self.unit_name] or parts[0] == "user.slice"
            )
        ):
            raise BoundedProcessError("command_group_unavailable")
        if not re.fullmatch(r"[0-9a-f]{32}", self.invocation_id):
            raise BoundedProcessError("command_group_unavailable")
        if type(self.device) is not int or self.device < 0:
            raise BoundedProcessError("command_group_unavailable")
        if type(self.inode) is not int or self.inode <= 0:
            raise BoundedProcessError("command_group_unavailable")


@dataclass(frozen=True, slots=True)
class WorkerServiceScopeIdentity:
    unit_name: str
    control_group: str
    invocation_id: str
    device: int
    inode: int
    boot_id: str
    worker_uid: int | None = None
    worker_gid: int | None = None

    def __post_init__(self) -> None:
        from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs

        match = re.fullmatch(r"the-hive-agent@(c[0-9]+)\\x2c(c[0-9]+)\.service", self.unit_name)
        if (
            match is None
            or agent_unit_name_for_mcs(",".join(match.groups())) != self.unit_name
            or self.control_group != f"/system.slice/{self.unit_name}"
            or not re.fullmatch(r"[0-9a-f]{32}", self.invocation_id)
            or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", self.boot_id)
            or type(self.device) is not int
            or self.device < 0
            or type(self.inode) is not int
            or self.inode <= 0
            or (
                (self.worker_uid is not None or self.worker_gid is not None)
                and any(type(value) is not int or not 1 <= value < 2**32 - 1
                        for value in (self.worker_uid, self.worker_gid))
            )
        ):
            raise BoundedProcessError("command_group_unavailable")


@dataclass(frozen=True, slots=True)
class _NativeSpawnHelper:
    library: object
    spawn: object


@dataclass(frozen=True, slots=True)
class _UnitSnapshot:
    control_group: Path | None
    invocation_id: str | None


@dataclass(frozen=True, slots=True)
class PrivateScratchMountObservation:
    """Kernel observations of a held process, never a mount or exec grant."""

    pid: int
    start_ticks: int
    boot_id: str
    namespace_device: int
    namespace_inode: int
    mount_id: int
    root_device: int
    root_inode: int
    max_bytes: int
    max_inodes: int
    target: Path


@dataclass(frozen=True, slots=True)
class PrivateDiskScratchObservation:
    """Observed project-backed /tmp in one live private mount namespace."""

    pid: int
    start_ticks: int
    boot_id: str
    namespace_device: int
    namespace_inode: int
    tmp_mount_id: int
    target_device: int
    target_inode: int
    target: Path
    registry_generation: str


def _mountinfo_unescape(value: bytes) -> bytes:
    """Decode only mountinfo's four defined octal escape sequences."""
    result = bytearray()
    index = 0
    escapes = {b"040": 32, b"011": 9, b"012": 10, b"134": 92}
    while index < len(value):
        if value[index] != 92:
            result.append(value[index])
            index += 1
            continue
        encoded = value[index + 1 : index + 4]
        if encoded not in escapes:
            raise BoundedProcessError("scratch_mountinfo_invalid")
        result.append(escapes[encoded])
        index += 4
    return bytes(result)


def _private_scratch_mount_rows(
    raw: bytes,
) -> dict[int, tuple[bytes, str, frozenset[str]]]:
    """Select exact mount IDs and private per-mount flags from mountinfo."""
    if not raw or b"\x00" in raw or len(raw) > 4 * 1024 * 1024:
        raise BoundedProcessError("scratch_mountinfo_invalid")
    result: dict[int, tuple[bytes, str, frozenset[str]]] = {}
    try:
        for line in raw.splitlines():
            fields = line.split(b" ")
            separator = fields.index(b"-")
            if separator < 6 or len(fields) < separator + 4:
                raise ValueError
            if (
                re.fullmatch(rb"[0-9]+", fields[0]) is None
                or re.fullmatch(rb"[0-9]+", fields[1]) is None
                or re.fullmatch(rb"[0-9]+:[0-9]+", fields[2]) is None
            ):
                raise ValueError
            mount_id = int(fields[0])
            if mount_id <= 0 or mount_id in result:
                raise ValueError
            root = _mountinfo_unescape(fields[3])
            mountpoint = _mountinfo_unescape(fields[4])
            namespace_root = re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*:\[[0-9]+\]", root)
            if not mountpoint.startswith(b"/") or (
                not root.startswith(b"/")
                and not (namespace_root and fields[separator + 1] == b"nsfs")
            ):
                raise ValueError
            if any(
                field.startswith((b"shared:", b"master:", b"propagate_from:"))
                for field in fields[6:separator]
            ):
                # Store a propagation flag: unrelated shared mounts are normal.
                propagation = {"propagating"}
            else:
                propagation = set()
            flags = {part.decode("ascii") for part in fields[5].split(b",")}
            result[mount_id] = (
                mountpoint,
                fields[separator + 1].decode("ascii"),
                frozenset(flags | propagation),
            )
    except (ValueError, UnicodeError, IndexError) as exc:
        raise BoundedProcessError("scratch_mountinfo_invalid") from exc
    return result


def _scratch_fd_mount_id(descriptor: int) -> int:
    try:
        lines = Path(f"/proc/self/fdinfo/{descriptor}").read_bytes().splitlines()
        values = [
            int(line.split(b":", 1)[1]) for line in lines if line.startswith(b"mnt_id:")
        ]
    except (OSError, ValueError, IndexError) as exc:
        raise BoundedProcessError("scratch_mount_identity_unavailable") from exc
    if len(values) != 1 or values[0] <= 0:
        raise BoundedProcessError("scratch_mount_identity_unavailable")
    return values[0]


def _scratch_pid_identity(pid: int, pidfd: int) -> tuple[int, str]:
    if type(pid) is not int or pid <= 0 or type(pidfd) is not int or pidfd < 0:
        raise BoundedProcessError("scratch_process_invalid")
    try:
        signal.pidfd_send_signal(pidfd, 0)
        info = Path(f"/proc/self/fdinfo/{pidfd}").read_bytes().splitlines()
        pids = [
            int(line.split(b":", 1)[1]) for line in info if line.startswith(b"Pid:")
        ]
        data = Path(f"/proc/{pid}/stat").read_bytes()
        start_ticks = int(data.rsplit(b")", 1)[1].split()[19])
        boot = (
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )
    except (OSError, ValueError, IndexError, UnicodeError) as exc:
        raise BoundedProcessError("scratch_process_unavailable") from exc
    if pids != [pid] or start_ticks < 0 or not re.fullmatch(r"[0-9a-f-]{36}", boot):
        raise BoundedProcessError("scratch_process_changed")
    return start_ticks, boot


def _scratch_check_environment(pid: int) -> None:
    """Check initial exec environment; /tmp remains the backing authority."""
    try:
        with Path(f"/proc/{pid}/environ").open("rb") as source:
            raw = source.read(128 * 1024 + 1)
    except OSError as exc:
        raise BoundedProcessError("scratch_environment_unavailable") from exc
    if len(raw) > 128 * 1024 or not raw.endswith(b"\0"):
        raise BoundedProcessError("scratch_environment_invalid")
    observed: dict[bytes, bytes] = {}
    for item in raw.split(b"\0"):
        name, separator, value = item.partition(b"=")
        if name in {b"TMPDIR", b"TMP", b"TEMP"}:
            if not separator or name in observed:
                raise BoundedProcessError("scratch_environment_invalid")
            observed[name] = value
    if observed != {b"TMPDIR": b"/tmp", b"TMP": b"/tmp", b"TEMP": b"/tmp"}:
        raise BoundedProcessError("scratch_environment_mismatch")


def _nonworktree_process_context(
    pid: int, scope: G5ScopeIdentity, target: Path
) -> None:
    """Check the live child's cgroup and its initial exec environment."""
    try:
        with Path(f"/proc/{pid}/cgroup").open("rb") as stream:
            group = stream.read(16385)
        with Path(f"/proc/{pid}/environ").open("rb") as stream:
            environment = stream.read(128 * 1024 + 1)
    except OSError as exc:
        raise BoundedProcessError("nonworktree_process_context_unavailable") from exc
    if len(group) > 16384 or group != b"0::" + os.fsencode(scope.control_group) + b"\n":
        raise BoundedProcessError("nonworktree_process_scope_changed")
    if len(environment) > 128 * 1024 or not environment.endswith(b"\0"):
        raise BoundedProcessError("nonworktree_environment_invalid")
    expected = os.fsencode(target)
    observed: dict[bytes, bytes] = {}
    for row in environment.split(b"\0"):
        name, separator, value = row.partition(b"=")
        if name in {b"TMPDIR", b"TMP", b"TEMP"}:
            if not separator or name in observed:
                raise BoundedProcessError("nonworktree_environment_invalid")
            observed[name] = value
    if observed != {b"TMPDIR": expected, b"TMP": expected, b"TEMP": expected}:
        raise BoundedProcessError("nonworktree_environment_mismatch")


def _close_owned_resources(actions, *, suppress_errors: bool = False) -> None:
    """Finish all transferred cleanup actions and retain the first failure."""
    first_error = None
    for action in actions:
        try:
            action()
        except BaseException as error:
            if first_error is None:
                first_error = error
    if first_error is not None and not suppress_errors:
        raise first_error


def _close_scratch_fds(*descriptors: int, suppress_errors: bool = False) -> None:
    """Attempt each held descriptor once without replacing an active error."""
    owned = tuple(dict.fromkeys(fd for fd in descriptors if fd >= 0))
    _close_owned_resources(
        [lambda fd=fd: os.close(fd) for fd in owned], suppress_errors=suppress_errors
    )


def _scratch_directory_entries(directory: int) -> list[str]:
    """Enumerate the held inode through an independent directory cursor."""
    cursor = -1
    failed = False
    try:
        cursor = os.open(
            ".",
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory,
        )

        def identity(info):
            # Reading a directory may legitimately advance only its atime.
            return (
                info.st_dev,
                info.st_ino,
                info.st_mode,
                info.st_nlink,
                info.st_uid,
                info.st_gid,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            )

        before = identity(os.fstat(cursor))
        if before != identity(os.fstat(directory)):
            raise BoundedProcessError("scratch_directory_changed")
        entries = sorted(os.listdir(cursor))
        if before != identity(os.fstat(cursor)) or before != identity(
            os.fstat(directory)
        ):
            raise BoundedProcessError("scratch_directory_changed")
    except BaseException:
        failed = True
        raise
    finally:
        owned, cursor = cursor, -1
        _close_scratch_fds(owned, suppress_errors=failed)
    return entries


def _open_scratch_directory(root_fd: int, path: Path) -> int:
    if (
        not path.is_absolute()
        or str(path) != os.path.normpath(str(path))
        or any(part in {".", ".."} for part in path.parts)
    ):
        raise BoundedProcessError("scratch_target_invalid")
    descriptor = os.dup(root_fd)
    try:
        for part in path.parts[1:]:
            child = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=descriptor,
            )
            previous, descriptor = descriptor, child
            os.close(previous)
        return descriptor
    except OSError as exc:
        _close_scratch_fds(descriptor, suppress_errors=True)
        raise BoundedProcessError("scratch_target_unavailable") from exc


def observe_private_ram_scratch(
    *, pid: int, pidfd: int, target: Path, declared_max_bytes: int
) -> PrivateScratchMountObservation:
    """Observe a held child's private tmpfs and /tmp alias through pinned FDs.

    The existing start owner must keep the child held until this observation is
    durably bound by the lifecycle owner. This read alone never releases exec,
    certifies an empty pre-mount target, or proves eventual teardown.
    """
    if (
        not isinstance(target, Path)
        or type(declared_max_bytes) is not int
        or not 1 <= declared_max_bytes <= 2147483648
    ):
        raise BoundedProcessError("scratch_request_invalid")
    primary_error = False
    namespace_fd = root_fd = target_fd = tmp_fd = pinned_pidfd = -1
    try:
        pinned_pidfd = os.dup(pidfd)
        before = _scratch_pid_identity(pid, pinned_pidfd)
        _scratch_check_environment(pid)
        namespace_fd = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
        namespace = os.fstat(namespace_fd)
        own_namespace = os.stat("/proc/self/ns/mnt")
        if (namespace.st_dev, namespace.st_ino) == (
            own_namespace.st_dev,
            own_namespace.st_ino,
        ):
            raise BoundedProcessError("scratch_namespace_not_private")
        root_fd = os.open(
            f"/proc/{pid}/root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        )
        target_fd = _open_scratch_directory(root_fd, target)
        tmp_fd = _open_scratch_directory(root_fd, Path("/tmp"))
        root = os.fstat(target_fd)
        tmp = os.fstat(tmp_fd)
        if (root.st_dev, root.st_ino) != (tmp.st_dev, tmp.st_ino):
            raise BoundedProcessError("scratch_tmp_backing_mismatch")
        stats = os.fstatvfs(target_fd)
        effective_bytes = stats.f_blocks * stats.f_frsize
        if effective_bytes != declared_max_bytes or stats.f_files != 65536:
            raise BoundedProcessError("scratch_limit_mismatch")
        mount_id, tmp_mount_id = (
            _scratch_fd_mount_id(target_fd),
            _scratch_fd_mount_id(tmp_fd),
        )
        with Path(f"/proc/{pid}/mountinfo").open("rb") as mountinfo:
            rows = _private_scratch_mount_rows(mountinfo.read(4 * 1024 * 1024 + 1))
        required = {"nodev", "nosuid", "noexec"}
        for observed, expected in (
            (mount_id, os.fsencode(target)),
            (tmp_mount_id, b"/tmp"),
        ):
            row = rows.get(observed)
            if (
                row is None
                or row[0] != expected
                or row[1] != "tmpfs"
                or not required.issubset(row[2])
                or "propagating" in row[2]
            ):
                raise BoundedProcessError("scratch_mount_contract_invalid")
        after = _scratch_pid_identity(pid, pinned_pidfd)
        _scratch_check_environment(pid)
        current_namespace = os.stat(f"/proc/{pid}/ns/mnt")
        if before != after or (namespace.st_dev, namespace.st_ino) != (
            current_namespace.st_dev,
            current_namespace.st_ino,
        ):
            raise BoundedProcessError("scratch_namespace_changed")
        # Reopen both names through the pinned process root. A replacement
        # between initial open and mountinfo observation is never accepted.
        verified_target = _open_scratch_directory(root_fd, target)
        verified_tmp = -1
        verification_error = False
        try:
            verified_tmp = _open_scratch_directory(root_fd, Path("/tmp"))
            for descriptor, expected_mount in (
                (verified_target, mount_id),
                (verified_tmp, tmp_mount_id),
            ):
                metadata = os.fstat(descriptor)
                if (metadata.st_dev, metadata.st_ino) != (
                    root.st_dev,
                    root.st_ino,
                ) or _scratch_fd_mount_id(descriptor) != expected_mount:
                    raise BoundedProcessError("scratch_target_changed")
        except BaseException:
            verification_error = True
            raise
        finally:
            _close_scratch_fds(
                verified_target, verified_tmp, suppress_errors=verification_error
            )
        return PrivateScratchMountObservation(
            pid,
            before[0],
            before[1],
            namespace.st_dev,
            namespace.st_ino,
            mount_id,
            root.st_dev,
            root.st_ino,
            effective_bytes,
            stats.f_files,
            target,
        )
    except OSError as exc:
        primary_error = True
        raise BoundedProcessError("scratch_observation_unavailable") from exc
    except BaseException:
        primary_error = True
        raise
    finally:
        _close_scratch_fds(
            tmp_fd,
            target_fd,
            root_fd,
            namespace_fd,
            pinned_pidfd,
            suppress_errors=primary_error,
        )


def observe_private_disk_scratch(
    *, pid: int, pidfd: int, location: object
) -> PrivateDiskScratchObservation:
    """Verify /tmp against the existing held registry location, not TMPDIR.

    The location must already exist and remain pinned by its StorageAccess.
    This observation grants no permission to start a process or make a mount.
    """
    # Deferred import avoids the Lifecycle -> runtime_process import cycle.
    from the_hive.hive.repositories import StorageLocation

    if type(location) is not StorageLocation or location.relative_parts:
        raise BoundedProcessError("scratch_project_binding_invalid")
    location.revalidate()
    target = location.canonical_path
    primary_error = False
    namespace_fd = root_fd = target_fd = tmp_fd = pinned_pidfd = -1
    try:
        pinned_pidfd = os.dup(pidfd)
        before = _scratch_pid_identity(pid, pinned_pidfd)
        _scratch_check_environment(pid)
        expected = os.fstat(location.dir_fd)
        namespace_fd = os.open(f"/proc/{pid}/ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
        namespace = os.fstat(namespace_fd)
        own_namespace = os.stat("/proc/self/ns/mnt")
        if (namespace.st_dev, namespace.st_ino) == (
            own_namespace.st_dev,
            own_namespace.st_ino,
        ):
            raise BoundedProcessError("scratch_namespace_not_private")
        root_fd = os.open(
            f"/proc/{pid}/root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        )
        target_fd = _open_scratch_directory(root_fd, target)
        tmp_fd = _open_scratch_directory(root_fd, Path("/tmp"))
        target_info, tmp_info = os.fstat(target_fd), os.fstat(tmp_fd)
        identity = (expected.st_dev, expected.st_ino)
        if (target_info.st_dev, target_info.st_ino) != identity or (
            tmp_info.st_dev,
            tmp_info.st_ino,
        ) != identity:
            raise BoundedProcessError("scratch_tmp_backing_mismatch")
        tmp_mount_id = _scratch_fd_mount_id(tmp_fd)
        with Path(f"/proc/{pid}/mountinfo").open("rb") as mountinfo:
            rows = _private_scratch_mount_rows(mountinfo.read(4 * 1024 * 1024 + 1))
        row = rows.get(tmp_mount_id)
        if (
            row is None
            or row[0] != b"/tmp"
            or row[1] in {"tmpfs", "ramfs"}
            or "propagating" in row[2]
        ):
            raise BoundedProcessError("scratch_mount_contract_invalid")
        after = _scratch_pid_identity(pid, pinned_pidfd)
        _scratch_check_environment(pid)
        current_namespace = os.stat(f"/proc/{pid}/ns/mnt")
        if before != after or (namespace.st_dev, namespace.st_ino) != (
            current_namespace.st_dev,
            current_namespace.st_ino,
        ):
            raise BoundedProcessError("scratch_namespace_changed")
        location.revalidate()
        verified_tmp = _open_scratch_directory(root_fd, Path("/tmp"))
        verification_error = False
        try:
            metadata = os.fstat(verified_tmp)
            if (metadata.st_dev, metadata.st_ino) != identity or _scratch_fd_mount_id(
                verified_tmp
            ) != tmp_mount_id:
                raise BoundedProcessError("scratch_target_changed")
        except BaseException:
            verification_error = True
            raise
        finally:
            _close_scratch_fds(verified_tmp, suppress_errors=verification_error)
        return PrivateDiskScratchObservation(
            pid,
            before[0],
            before[1],
            namespace.st_dev,
            namespace.st_ino,
            tmp_mount_id,
            expected.st_dev,
            expected.st_ino,
            target,
            location.generation,
        )
    except OSError as exc:
        primary_error = True
        raise BoundedProcessError("scratch_observation_unavailable") from exc
    except BaseException:
        primary_error = True
        raise
    finally:
        _close_scratch_fds(
            tmp_fd,
            target_fd,
            root_fd,
            namespace_fd,
            pinned_pidfd,
            suppress_errors=primary_error,
        )


@dataclass(slots=True)
class _SpawnedProcess:
    unit: str
    pidfd: int
    stdin_fd: int
    stdout_fd: int
    stderr_fd: int
    cgroup: Path | None = None
    cgroup_fd: int = -1
    cgroup_identity: tuple[int, int] | None = None
    invocation_id: str | None = None
    returncode: int | None = None
    cgroup_released: bool = False


def _runtime_directory(*, bound_runtime_directory: Path | None = None) -> Path:
    """Return the canonical runtime directory or the one fixed Hourly bind."""

    if bound_runtime_directory is None:
        path = _RUNTIME_DIRECTORY_ROOT / str(os.geteuid())
    elif (
        not isinstance(bound_runtime_directory, Path)
        or bound_runtime_directory != _PROTECTED_HOME_RUNTIME_DIRECTORY
    ):
        raise BoundedProcessError("command_group_unavailable")
    else:
        path = bound_runtime_directory
    try:
        info = path.lstat()
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o022
    ):
        raise BoundedProcessError("command_group_unavailable")
    return path


def minimal_environment(
    *, home: Path, bound_runtime_directory: Path | None = None
) -> dict[str, str]:
    """Return the complete direct-child environment; no caller values leak in."""

    if (
        not isinstance(home, Path)
        or not home.is_absolute()
        or "\x00" in os.fspath(home)
    ):
        raise BoundedProcessError("command_environment_invalid")
    return {
        "HOME": os.fspath(home),
        "LANG": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_RUNTIME_DIR": os.fspath(
            _runtime_directory(bound_runtime_directory=bound_runtime_directory)
        ),
    }


def _close_descriptor(descriptor: int) -> int:
    if descriptor >= 0:
        with contextlib.suppress(OSError):
            os.close(descriptor)
    return -1


def _digest_descriptor(descriptor: int) -> str:
    digest = hashlib.sha256()
    try:
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            digest.update(chunk)
        os.lseek(descriptor, 0, os.SEEK_SET)
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    return digest.hexdigest()


def _load_runtime_spawn_helper(layout: RuntimeLayout) -> _NativeSpawnHelper:
    """Load exactly the verified helper FD from the validated Runtime Image.

    The Runtime Image manifest is an atomic-image integrity contract, not an
    independent signing authority: an actor who can replace that whole private
    image already has runtime-code authority. This binding prevents a helper
    pathname swap or an individual helper/manifest deviation between validation
    and ``dlopen``; stronger authority requires an external trust root.
    """

    if not isinstance(layout, RuntimeLayout):
        raise BoundedProcessError("command_group_unavailable")
    try:
        validate_runtime_metadata(layout)
    except (LayoutError, TypeError, ValueError) as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    descriptor = -1
    try:
        descriptor = os.open(
            layout.spawn_helper,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o022
            or info.st_nlink != 1
            or _digest_descriptor(descriptor) != layout.spawn_helper_digest
        ):
            raise BoundedProcessError("command_group_unavailable")
        bound_identity = (info.st_dev, info.st_ino)
        library = ctypes.CDLL(f"/proc/self/fd/{descriptor}", use_errno=True)
        loaded = os.fstat(descriptor)
        if (loaded.st_dev, loaded.st_ino) != bound_identity:
            raise BoundedProcessError("command_group_unavailable")
        spawn = library.codex_master_pidfd_spawnp
        spawn.argtypes = (
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_char_p),
            ctypes.POINTER(ctypes.c_char_p),
        )
        spawn.restype = ctypes.c_int
    except (AttributeError, OSError) as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    finally:
        descriptor = _close_descriptor(descriptor)
    return _NativeSpawnHelper(library, spawn)


def _remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise BoundedProcessError("command_timeout")
    return value


def _manager_runtime_limit(deadline: float, cleanup_seconds: float) -> str:
    """Encode the runner deadline including its cleanup allowance."""

    microseconds = int((deadline + cleanup_seconds - time.monotonic()) * 1_000_000)
    if microseconds <= 0:
        raise BoundedProcessError("command_timeout")
    return f"{microseconds}us"


def _systemctl(
    arguments: Sequence[str], *, environment: dict[str, str], deadline: float, system: bool = False,
) -> bytes:
    try:
        completed = subprocess.run(
            [_SYSTEMCTL, "--system" if system else "--user", *arguments],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=environment,
            timeout=_remaining(deadline),
        )
    except subprocess.TimeoutExpired as exc:
        raise BoundedProcessError("command_timeout") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    if completed.returncode != 0:
        raise BoundedProcessError("command_group_unavailable")
    return completed.stdout


def _verify_runner_capability(*, environment: dict[str, str], deadline: float) -> None:
    """Require the user manager and cgroup-v2 before launching the command."""

    try:
        controllers = (_CGROUP_ROOT / "cgroup.controllers").read_bytes()
    except OSError as exc:
        raise BoundedProcessError("command_cgroup_preflight_unavailable") from exc
    if not controllers or not hasattr(os, "P_PIDFD") or not hasattr(os, "pipe2"):
        raise BoundedProcessError("command_cgroup_preflight_unavailable")
    with _preexec_stage("command_manager_preflight_unavailable"):
        _systemctl(("show-environment",), environment=environment, deadline=deadline)


def _unit_name() -> str:
    return f"codex-master-runtime-{os.geteuid()}-{secrets.token_hex(16)}.service"


def _bound_read_only_hive_diagnostic(
    arguments: Sequence[str], layout: RuntimeLayout
) -> bool:
    root = layout.root
    return (
        root.parent.name == "generations"
        and len(arguments) == 6
        and tuple(arguments[:5])
        == (
            os.fspath(layout.mcp_entrypoint),
            os.fspath(root.parent.parent),
            root.name,
            layout.manifest_digest,
            "hive",
        )
        and arguments[5] in {"status", "doctor", "hourly-status-pair"}
    )


def _systemd_run_arguments(
    arguments: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    manager_runtime: str,
    unit: str,
    read_only_hive_diagnostic: bool = False,
) -> tuple[str, ...]:
    runtime_directory = environment["XDG_RUNTIME_DIR"]
    clean_environment = tuple(
        f"{name}={value}"
        for name, value in environment.items()
        if name != "XDG_RUNTIME_DIR"
    )
    # In a user unit a mount namespace can also remap root to overflow UID.
    # These pinned diagnostics need host owner identities but no sockets.
    isolation = (
        (
            "--property=NoNewPrivileges=yes",
            "--property=SystemCallArchitectures=native",
            "--property=SystemCallFilter=~@network-io io_uring_setup io_uring_enter io_uring_register pidfd_getfd",
            "--property=SystemCallErrorNumber=EPERM",
        )
        if read_only_hive_diagnostic
        else (
            "--property=InaccessiblePaths="
            f"{runtime_directory}/bus {runtime_directory}/systemd/private",
        )
    )
    return (
        _SYSTEMD_RUN,
        "--user",
        "--no-ask-password",
        f"--unit={unit}",
        "--property=Delegate=no",
        "--property=KillMode=control-group",
        f"--property=RuntimeMaxSec={manager_runtime}",
        "--property=TimeoutStopSec=0",
        "--property=SendSIGKILL=yes",
        "--property=CollectMode=inactive-or-failed",
        "--property=ExitType=main",
        *isolation,
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        f"--working-directory={os.fspath(cwd)}",
        "--",
        _ENV,
        "-i",
        *clean_environment,
        *arguments,
    )


def _terminate_unbound_spawn(pidfd: int) -> None:
    with contextlib.suppress(OSError):
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError, OSError):
        os.waitid(os.P_PIDFD, pidfd, os.WEXITED)


def _spawn_with_pidfd(
    arguments: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    helper: _NativeSpawnHelper,
    unit: str,
) -> _SpawnedProcess:
    """Spawn one systemd-run client with typed glibc state and raw pipe FDs."""

    try:
        encoded_cwd = os.fsencode(cwd)
        encoded_arguments = [os.fsencode(argument) for argument in arguments]
        encoded_environment = [
            os.fsencode(f"{name}={value}") for name, value in environment.items()
        ]
    except (TypeError, ValueError) as exc:
        raise BoundedProcessError("command_arguments_invalid") from exc
    if any(
        b"\x00" in value
        for value in (encoded_cwd, *encoded_arguments, *encoded_environment)
    ):
        raise BoundedProcessError("command_arguments_invalid")
    argv = (ctypes.c_char_p * (len(encoded_arguments) + 1))(*encoded_arguments, None)
    envp = (ctypes.c_char_p * (len(encoded_environment) + 1))(
        *encoded_environment, None
    )
    stdin_child = stdin_parent = stdout_parent = stdout_child = stderr_parent = (
        stderr_child
    ) = -1
    pidfd = -1
    transferred = False
    try:
        stdin_child, stdin_parent = os.pipe2(os.O_CLOEXEC)
        stdout_parent, stdout_child = os.pipe2(os.O_CLOEXEC)
        stderr_parent, stderr_child = os.pipe2(os.O_CLOEXEC)
        for descriptor in (stdin_parent, stdout_parent, stderr_parent):
            os.set_blocking(descriptor, False)
        spawned_pidfd = ctypes.c_int(-1)
        result = helper.spawn(
            ctypes.byref(spawned_pidfd),
            stdin_child,
            stdout_child,
            stderr_child,
            encoded_cwd,
            argv,
            envp,
        )
        if result != 0 or spawned_pidfd.value < 0:
            raise BoundedProcessError("command_group_unavailable")
        pidfd = spawned_pidfd.value
        process = _SpawnedProcess(
            unit, pidfd, stdin_parent, stdout_parent, stderr_parent
        )
        stdin_parent = stdout_parent = stderr_parent = -1
        transferred = True
        return process
    except BoundedProcessError:
        raise
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    finally:
        for descriptor in (stdin_child, stdout_child, stderr_child):
            _close_descriptor(descriptor)
        if not transferred:
            for descriptor in (stdin_parent, stdout_parent, stderr_parent):
                _close_descriptor(descriptor)
            if pidfd >= 0:
                _terminate_unbound_spawn(pidfd)
                _close_descriptor(pidfd)


def _cgroup_path(value: bytes) -> Path:
    try:
        relative = value.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    path = Path(relative)
    if (
        not path.is_absolute()
        or "\x00" in relative
        or any(part in {".", ".."} for part in path.parts)
    ):
        raise BoundedProcessError("command_group_unavailable")
    return _CGROUP_ROOT / path.relative_to(path.anchor)


def _unit_snapshot(
    unit: str, *, environment: dict[str, str], deadline: float
) -> _UnitSnapshot:
    output = _systemctl(
        (
            "show",
            "--property=ControlGroup",
            "--property=InvocationID",
            "--property=LoadState",
            unit,
        ),
        environment=environment,
        deadline=deadline,
    )
    properties: dict[str, str] = {}
    try:
        lines = output.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    for line in lines:
        name, separator, value = line.partition("=")
        if not separator or name in properties:
            raise BoundedProcessError("command_group_unavailable")
        properties[name] = value
    if set(properties) != {"ControlGroup", "InvocationID", "LoadState"}:
        raise BoundedProcessError("command_group_unavailable")
    if properties["LoadState"] == "not-found":
        if properties["ControlGroup"] or properties["InvocationID"]:
            raise BoundedProcessError("command_group_unavailable")
        return _UnitSnapshot(None, None)
    if not properties["ControlGroup"] or not properties["InvocationID"]:
        return _UnitSnapshot(None, None)
    if len(properties["InvocationID"]) != 32 or any(
        character not in "0123456789abcdef" for character in properties["InvocationID"]
    ):
        raise BoundedProcessError("command_group_unavailable")
    return _UnitSnapshot(
        _cgroup_path(properties["ControlGroup"].encode("utf-8")),
        properties["InvocationID"],
    )


def _open_cgroup_directory(cgroup: Path) -> tuple[int, tuple[int, int]]:
    descriptor = -1
    retained = False
    try:
        descriptor = os.open(
            cgroup,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode):
            raise BoundedProcessError("command_group_unavailable")
        retained = True
        return descriptor, (info.st_dev, info.st_ino)
    except BoundedProcessError:
        raise
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    finally:
        if not retained:
            descriptor = _close_descriptor(descriptor)


def _g5_unit_snapshot(unit_name: str) -> tuple[str, str, str]:
    if not re.fullmatch(r"the-hive-resource-[0-9a-f]{32}\.scope", unit_name):
        raise BoundedProcessError("command_group_unavailable")
    return _tracked_unit_snapshot(unit_name, _systemctl)


def _tracked_unit_snapshot(unit_name: str, systemctl: Callable[..., bytes]) -> tuple[str, str, str]:
    return _scope_snapshot(
        unit_name, _manager_unit_properties(unit_name, systemctl, ("ControlGroup", "InvocationID", "LoadState")),
    )


def _manager_unit_properties(
    unit_name: str, systemctl: Callable[..., bytes], properties: tuple[str, ...], *, system: bool = False,
) -> dict[str, str]:
    # The system manager uses the host bus and has no per-user runtime directory.
    environment = {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"} if system else minimal_environment(home=Path.home())
    output = systemctl(
        (
            "show",
            *(f"--property={key}" for key in properties),
            unit_name,
        ),
        environment=environment,
        deadline=time.monotonic() + 5.0,
    )
    try:
        lines = output.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    values: dict[str, str] = {}
    for line in lines:
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise BoundedProcessError("command_group_unavailable")
        values[key] = value
    if set(values) != set(properties):
        raise BoundedProcessError("command_group_unavailable")
    return values


def _scope_snapshot(unit_name: str, values: Mapping[str, str]) -> tuple[str, str, str]:
    if values["LoadState"] == "not-found":
        if values["ControlGroup"] or values["InvocationID"]:
            raise BoundedProcessError("command_group_unavailable")
        return "", "", "not-found"
    if values["LoadState"] != "loaded":
        raise BoundedProcessError("command_group_unavailable")
    if not re.fullmatch(r"[0-9a-f]{32}", values["InvocationID"]):
        raise BoundedProcessError("command_group_unavailable")
    cgroup = _cgroup_path(values["ControlGroup"].encode("ascii"))
    control_group = "/" + str(cgroup.relative_to(_CGROUP_ROOT))
    if control_group.rsplit("/", 1)[-1] != unit_name:
        raise BoundedProcessError("command_group_unavailable")
    return control_group, values["InvocationID"], values["LoadState"]


def _read_g5_cgroup_file(descriptor: int, name: str) -> bytes:
    file_descriptor = -1
    try:
        file_descriptor = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=descriptor,
        )
        chunks = bytearray()
        while len(chunks) <= 4096:
            chunk = os.read(file_descriptor, 4097 - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > 4096:
            raise BoundedProcessError("command_group_unavailable")
        return bytes(chunks)
    except BoundedProcessError:
        raise
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    finally:
        file_descriptor = _close_descriptor(file_descriptor)


def bind_g5_scope(unit_name: str, expected_control_group: str) -> G5ScopeIdentity:
    """Bind a confirmed G5 unit to its current InvocationID and cgroup inode."""

    control_group, invocation_id, _load_state = _g5_unit_snapshot(unit_name)
    if control_group.lstrip("/") != expected_control_group.lstrip("/"):
        raise BoundedProcessError("command_group_unavailable")
    cgroup = _CGROUP_ROOT / control_group.lstrip("/")
    descriptor, identity = _open_cgroup_directory(cgroup)
    try:
        events = _read_g5_cgroup_file(descriptor, "cgroup.events").decode("ascii")
        populated = [
            line for line in events.splitlines() if line.startswith("populated ")
        ]
        processes = _read_g5_cgroup_file(descriptor, "cgroup.procs").split()
        if populated != ["populated 1"] or not processes:
            raise BoundedProcessError("command_group_unavailable")
        confirmed_group, confirmed_invocation, _ = _g5_unit_snapshot(unit_name)
        if confirmed_group != control_group or confirmed_invocation != invocation_id:
            raise BoundedProcessError("command_group_unavailable")
        return G5ScopeIdentity(
            unit_name=unit_name,
            control_group=control_group,
            invocation_id=invocation_id,
            device=identity[0],
            inode=identity[1],
        )
    finally:
        descriptor = _close_descriptor(descriptor)


def g5_scope_is_empty(identity: G5ScopeIdentity) -> bool:
    """Recheck the bound systemd InvocationID and complete cgroup emptiness."""

    if type(identity) is not G5ScopeIdentity:
        return False
    return _tracked_scope_is_empty(identity, _g5_unit_snapshot)


def worker_service_unit_snapshot(unit_name: str) -> tuple[str, str, str]:
    values = _manager_unit_properties(
        unit_name,
        lambda *args, **kwargs: _systemctl(*args, system=True, **kwargs),
        ("ControlGroup", "InvocationID", "LoadState", "ActiveState", "MainPID", "Job"),
        system=True,
    )
    if values["LoadState"] == "not-found" and (
        values["ActiveState"] != "inactive" or values["MainPID"] != "0" or values["Job"]
    ):
        raise BoundedProcessError("command_group_unavailable")
    if (
        values["LoadState"] == "loaded"
        and values["ActiveState"] in ("inactive", "failed")
        and values["MainPID"] == "0"
        and not values["Job"]
        and not values["ControlGroup"]
        and (not values["InvocationID"] or re.fullmatch(r"[0-9a-f]{32}", values["InvocationID"]))
    ):
        # A failed unit can retain its last InvocationID after systemd removes
        # the cgroup. Only an owner who knows that invocation can use it.
        return "", values["InvocationID"], "retired"
    return _scope_snapshot(unit_name, values)


def worker_service_scope_is_empty(identity: WorkerServiceScopeIdentity) -> bool:
    if type(identity) is not WorkerServiceScopeIdentity:
        return False
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return False
    return boot == identity.boot_id and _tracked_scope_is_empty(identity, worker_service_unit_snapshot)


def _tracked_scope_is_empty(
    identity: G5ScopeIdentity | WorkerServiceScopeIdentity,
    snapshot: Callable[[str], tuple[str, str, str]],
) -> bool:
    path = _CGROUP_ROOT / identity.control_group.lstrip("/")
    retired = (("", "", "not-found"), ("", "", "retired"), ("", identity.invocation_id, "retired"))
    try:
        current = snapshot(identity.unit_name)
        control_group, invocation_id, load_state = current
        if load_state in ("not-found", "retired"):
            if current not in retired:
                return False
            try:
                path.lstat()
            except FileNotFoundError:
                return not invocation_id or snapshot(identity.unit_name) in retired
            except OSError:
                return False
            return False
        if (
            control_group != identity.control_group
            or invocation_id != identity.invocation_id
        ):
            return False
        try:
            descriptor, current_identity = _open_cgroup_directory(path)
        except BoundedProcessError as error:
            if not isinstance(error.__cause__, FileNotFoundError):
                return False
            # The manager may collect this exact empty scope between its
            # snapshot and our cgroup open. Reject any replacement invocation.
            if snapshot(identity.unit_name) not in retired:
                return False
            try:
                path.lstat()
            except FileNotFoundError:
                return True
            return False
        try:
            if current_identity != (identity.device, identity.inode):
                return False
            events = _read_g5_cgroup_file(descriptor, "cgroup.events").decode("ascii")
            populated = [
                line for line in events.splitlines() if line.startswith("populated ")
            ]
            processes = _read_g5_cgroup_file(descriptor, "cgroup.procs").split()
            return populated == ["populated 0"] and not processes
        finally:
            descriptor = _close_descriptor(descriptor)
    except (BoundedProcessError, OSError, UnicodeError, ValueError):
        return False


def _bind_cgroup(
    process: _SpawnedProcess, *, environment: dict[str, str], deadline: float
) -> None:
    while True:
        snapshot = _unit_snapshot(
            process.unit, environment=environment, deadline=deadline
        )
        if snapshot.control_group is not None and snapshot.invocation_id is not None:
            descriptor, identity = _open_cgroup_directory(snapshot.control_group)
            try:
                confirmed = _unit_snapshot(
                    process.unit, environment=environment, deadline=deadline
                )
                if confirmed == snapshot:
                    process.cgroup = snapshot.control_group
                    process.cgroup_fd = descriptor
                    process.cgroup_identity = identity
                    process.invocation_id = snapshot.invocation_id
                    return
            finally:
                if process.cgroup_fd != descriptor:
                    descriptor = _close_descriptor(descriptor)
        time.sleep(min(0.005, _remaining(deadline)))


def _bound_cgroup_descriptor(process: _SpawnedProcess) -> int:
    if process.cgroup_fd < 0 or process.cgroup_identity is None:
        raise BoundedProcessError("command_group_unavailable")
    try:
        info = os.fstat(process.cgroup_fd)
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    if (
        not stat.S_ISDIR(info.st_mode)
        or (info.st_dev, info.st_ino) != process.cgroup_identity
    ):
        raise BoundedProcessError("command_group_unavailable")
    return process.cgroup_fd


def _read_bound_cgroup_file(process: _SpawnedProcess, name: str) -> str:
    descriptor = -1
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=_bound_cgroup_descriptor(process),
        )
        chunks = bytearray()
        while True:
            chunk = os.read(descriptor, 4096)
            if not chunk:
                break
            chunks.extend(chunk)
        return chunks.decode("ascii")
    except FileNotFoundError:
        raise
    except (OSError, UnicodeError) as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    finally:
        descriptor = _close_descriptor(descriptor)


def _cgroup_is_empty(process: _SpawnedProcess) -> bool:
    try:
        events = _read_bound_cgroup_file(process, "cgroup.events")
    except FileNotFoundError:
        return True
    populated = [line for line in events.splitlines() if line.startswith("populated ")]
    if populated != ["populated 0"]:
        return False
    try:
        return not _read_bound_cgroup_file(process, "cgroup.procs").split()
    except FileNotFoundError:
        return True


def _wait_for_cgroup_empty(process: _SpawnedProcess, deadline: float) -> bool:
    while time.monotonic() < deadline:
        if _cgroup_is_empty(process):
            return True
        time.sleep(0.005)
    return _cgroup_is_empty(process)


def _kill_bound_cgroup(process: _SpawnedProcess) -> None:
    """Kill only the directory-FD-bound cgroup generation of this process."""

    descriptor = -1
    try:
        descriptor = os.open(
            "cgroup.kill",
            os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=_bound_cgroup_descriptor(process),
        )
        if os.write(descriptor, b"1") != 1:
            raise BoundedProcessError("command_group_unavailable")
    except FileNotFoundError:
        return
    except OSError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    finally:
        descriptor = _close_descriptor(descriptor)


def _wait_for_unit_resolved(
    process: _SpawnedProcess, *, environment: dict[str, str], deadline: float
) -> None:
    while True:
        snapshot = _unit_snapshot(
            process.unit, environment=environment, deadline=deadline
        )
        if snapshot.invocation_id != process.invocation_id:
            return
        time.sleep(min(0.005, _remaining(deadline)))


def _stop_cgroup(
    process: _SpawnedProcess, *, environment: dict[str, str], deadline: float
) -> None:
    try:
        _kill_bound_cgroup(process)
    except BoundedProcessError as exc:
        raise BoundedProcessError("command_cleanup_bounded") from exc
    if not _wait_for_cgroup_empty(process, deadline):
        raise BoundedProcessError("command_cleanup_bounded")
    _wait_for_unit_resolved(process, environment=environment, deadline=deadline)


def _close_bound_cgroup(process: _SpawnedProcess) -> None:
    process.cgroup_fd = _close_descriptor(process.cgroup_fd)
    process.cgroup_identity = None


def _returncode(waited: object) -> int:
    if waited.si_code == os.CLD_EXITED:
        return waited.si_status
    return -waited.si_status


def _wait_for_process(process: _SpawnedProcess, timeout: float) -> int:
    if process.returncode is not None:
        return process.returncode
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited = os.waitid(os.P_PIDFD, process.pidfd, os.WEXITED | os.WNOHANG)
        except InterruptedError:
            continue
        except ChildProcessError as exc:
            raise BoundedProcessError("command_unavailable") from exc
        if waited is not None:
            process.returncode = _returncode(waited)
            return process.returncode
        if time.monotonic() >= deadline:
            raise TimeoutError
        time.sleep(0.005)


def _reap_process(process: _SpawnedProcess, deadline: float) -> None:
    try:
        _wait_for_process(process, max(0.0, deadline - time.monotonic()))
    except (BoundedProcessError, TimeoutError):
        with contextlib.suppress(OSError):
            signal.pidfd_send_signal(process.pidfd, signal.SIGKILL)
        with contextlib.suppress(
            BoundedProcessError, ChildProcessError, OSError, TimeoutError
        ):
            _wait_for_process(process, max(0.0, deadline - time.monotonic()))


def _close_process_descriptors(process: _SpawnedProcess) -> None:
    process.stdin_fd = _close_descriptor(process.stdin_fd)
    process.stdout_fd = _close_descriptor(process.stdout_fd)
    process.stderr_fd = _close_descriptor(process.stderr_fd)


def _close_selector_descriptor(
    selector: selectors.BaseSelector, descriptor: int
) -> None:
    with contextlib.suppress(KeyError):
        selector.unregister(descriptor)
    _close_descriptor(descriptor)


def run_bounded(
    arguments: Sequence[str],
    *,
    cwd: Path,
    home: Path,
    timeout_seconds: float,
    stdout_limit: int = DEFAULT_STDOUT_LIMIT,
    stderr_limit: int = DEFAULT_STDERR_LIMIT,
    input_data: bytes = b"",
    runtime_layout: RuntimeLayout | None = None,
    bound_runtime_directory: Path | None = None,
) -> BoundedProcessResult:
    """Run one command inside a bounded non-delegated cgroup-v2 service."""

    if (
        not isinstance(cwd, Path)
        or not cwd.is_absolute()
        or "\x00" in os.fspath(cwd)
        or not arguments
        or any(
            not isinstance(argument, str) or not argument or "\x00" in argument
            for argument in arguments
        )
        or not isinstance(timeout_seconds, (int, float))
        or isinstance(timeout_seconds, bool)
        or timeout_seconds <= 0
        or not isinstance(stdout_limit, int)
        or not isinstance(stderr_limit, int)
        or stdout_limit <= 0
        or stderr_limit <= 0
        or not isinstance(input_data, bytes)
        or len(input_data) > 64 * 1024
    ):
        raise BoundedProcessError("command_arguments_invalid")
    deadline = time.monotonic() + float(timeout_seconds)
    try:
        layout = (
            RuntimeLayout.from_module_path(Path(__file__))
            if runtime_layout is None
            else runtime_layout
        )
    except LayoutError as exc:
        raise BoundedProcessError("command_group_unavailable") from exc
    with _preexec_stage("command_runtime_directory_unavailable"):
        environment = minimal_environment(
            home=home, bound_runtime_directory=bound_runtime_directory
        )
    with _preexec_stage("command_spawn_helper_unavailable"):
        helper = _load_runtime_spawn_helper(layout)
    _verify_runner_capability(environment=environment, deadline=deadline)
    unit = _unit_name()
    read_only_hive_diagnostic = not input_data and _bound_read_only_hive_diagnostic(
        arguments, layout
    )
    cleanup_seconds = (
        PAIRED_HIVE_DIAGNOSTIC_CLEANUP_SECONDS
        if read_only_hive_diagnostic and arguments[-1] == "hourly-status-pair"
        else BOUNDED_PROCESS_CLEANUP_SECONDS
    )
    command = _systemd_run_arguments(
        arguments,
        cwd=cwd,
        environment=environment,
        manager_runtime=_manager_runtime_limit(deadline, cleanup_seconds),
        unit=unit,
        read_only_hive_diagnostic=read_only_hive_diagnostic,
    )
    process: _SpawnedProcess | None = None
    selector: selectors.BaseSelector | None = None
    outputs = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        with _preexec_stage("command_native_spawn_unavailable"):
            process = _spawn_with_pidfd(
                command, cwd=cwd, environment=environment, helper=helper, unit=unit
            )
        with _preexec_stage("command_cgroup_bind_unavailable"):
            _bind_cgroup(process, environment=environment, deadline=deadline)
        selector = selectors.DefaultSelector()
        streams = {
            process.stdout_fd: ("stdout", stdout_limit),
            process.stderr_fd: ("stderr", stderr_limit),
        }
        for descriptor, (name, _limit) in streams.items():
            selector.register(descriptor, selectors.EVENT_READ, name)
        pending = memoryview(input_data)
        offset = 0
        if pending:
            selector.register(process.stdin_fd, selectors.EVENT_WRITE, "stdin")
        else:
            process.stdin_fd = _close_descriptor(process.stdin_fd)
        while streams or process.stdin_fd >= 0:
            ready = selector.select(_remaining(deadline))
            if not ready:
                raise BoundedProcessError("command_timeout")
            for key, _events in ready:
                descriptor = key.fd
                if key.data == "stdin":
                    try:
                        written = os.write(descriptor, pending[offset:])
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno != errno.EPIPE:
                            raise
                        written = 0
                    if written <= 0:
                        _close_selector_descriptor(selector, descriptor)
                        process.stdin_fd = -1
                        continue
                    offset += written
                    if offset == len(pending):
                        _close_selector_descriptor(selector, descriptor)
                        process.stdin_fd = -1
                    continue
                name, limit = streams[descriptor]
                try:
                    chunk = os.read(
                        descriptor, min(8192, limit + 1 - len(outputs[name]))
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    _close_selector_descriptor(selector, descriptor)
                    streams.pop(descriptor)
                    if descriptor == process.stdout_fd:
                        process.stdout_fd = -1
                    else:
                        process.stderr_fd = -1
                    continue
                outputs[name].extend(chunk)
                if len(outputs[name]) > limit:
                    raise BoundedProcessError(f"command_{name}_limit")
        try:
            returncode = _wait_for_process(process, _remaining(deadline))
        except TimeoutError as exc:
            raise BoundedProcessError("command_timeout") from exc
        if process.cgroup is None or not _wait_for_cgroup_empty(process, deadline):
            raise BoundedProcessError("command_timeout")
        _wait_for_unit_resolved(process, environment=environment, deadline=deadline)
        process.cgroup_released = True
        try:
            stdout = outputs["stdout"].decode("utf-8")
            stderr = outputs["stderr"].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BoundedProcessError("command_output_invalid") from exc
        return BoundedProcessResult(returncode=returncode, stdout=stdout, stderr=stderr)
    except BoundedProcessError:
        raise
    except OSError as exc:
        raise BoundedProcessError("command_unavailable") from exc
    finally:
        if selector is not None:
            selector.close()
        if process is not None:
            cleanup_deadline = time.monotonic() + cleanup_seconds
            _close_process_descriptors(process)
            cleanup_error: BoundedProcessError | None = None
            try:
                if process.cgroup_fd >= 0 and not process.cgroup_released:
                    _stop_cgroup(
                        process, environment=environment, deadline=cleanup_deadline
                    )
            except BoundedProcessError as exc:
                cleanup_error = exc
            finally:
                _reap_process(process, cleanup_deadline)
                process.pidfd = _close_descriptor(process.pidfd)
                _close_bound_cgroup(process)
            if cleanup_error is not None:
                raise cleanup_error


__all__ = [
    "BoundedProcessError",
    "BoundedProcessResult",
    "G5ScopeIdentity",
    "NonWorktreeStartEvidence",
    "NonWorktreeEndEvidence",
    "BOUNDED_PROCESS_CLEANUP_SECONDS",
    "PAIRED_HIVE_DIAGNOSTIC_CLEANUP_SECONDS",
    "DEFAULT_STDERR_LIMIT",
    "DEFAULT_STDOUT_LIMIT",
    "minimal_environment",
    "bind_g5_scope",
    "g5_scope_is_empty",
    "run_bounded",
]

# Prospective direct-child owner. Existing run_bounded/systemd-run bodies stay unchanged.


@dataclass(frozen=True, slots=True)
class OwnedChildSpec:
    kind: str
    executable_fd: int
    executable_sha256: str
    cwd_fd: int
    arguments: tuple[str, ...]
    environment: dict[str, str]
    start_deadline_ns: int
    run_deadline_ns: int
    cleanup_deadline_ns: int
    stdout_limit: int = DEFAULT_STDOUT_LIMIT
    stderr_limit: int = DEFAULT_STDERR_LIMIT
    d17_target_fd: int | None = None


@dataclass(frozen=True, slots=True)
class OwnedChildIdentity:
    nonce: str
    parent_pid: int
    pid: int
    pidfd_device: int | None
    pidfd_inode: int | None
    scope: G5ScopeIdentity
    launch_sha256: str


@dataclass(frozen=True, slots=True)
class OwnedStartReservation:
    task9_executing_sha256: str
    prepared_request_ref: str
    owner_reference: object


@dataclass(frozen=True, slots=True)
class OwnedExecutionBinding:
    reservation: OwnedStartReservation
    child: OwnedChildIdentity
    execution_binding_id: str
    executing_record_sha256: str
    prepared_request_ref: str


@dataclass(frozen=True, slots=True)
class OwnedD17Publication:
    binding: OwnedExecutionBinding
    started_sha256: str
    canonical_payload: bytes


@dataclass(frozen=True, slots=True)
class OwnedCompletion:
    binding: OwnedExecutionBinding
    evidence_sha256: str
    completion_record_sha256: str


@dataclass(frozen=True, slots=True)
class OwnedObservation:
    kind: str
    sha256: str
    canonical_bytes: bytes


@dataclass(frozen=True, slots=True)
class OwnedCompletionEvidence:
    child: OwnedChildIdentity
    exit_code: int
    child_wait: OwnedObservation
    stdout_eof: OwnedObservation
    stderr_eof: OwnedObservation
    kernel_quiescence: OwnedObservation
    failure_code: str | None


@dataclass(frozen=True, slots=True)
class NonWorktreeStartEvidence:
    """Actual direct-child start and pinned registry location, not a RAM grant."""

    receipt_id: str
    child: OwnedChildIdentity
    start_time_ticks: int
    boot_id: str
    execution_binding_id: str
    prepared_request_ref: str
    exec_observation_sha256: str
    runtime_manifest_digest: str
    spawn_helper_digest: str
    storage_path: str
    storage_generation: str
    storage_device: int
    storage_inode: int


@dataclass(frozen=True, slots=True)
class NonWorktreeEndEvidence:
    """Positive direct-child wait, EOF, cgroup and admission completion."""

    start: NonWorktreeStartEvidence
    completion_evidence: OwnedCompletionEvidence
    completion_evidence_sha256: str
    completion_record_sha256: str


@dataclass(frozen=True, slots=True)
class OwnedChildEvent:
    seq: int
    kind: str
    data: bytes = b""
    observation: OwnedObservation | None = None


@dataclass(frozen=True, slots=True)
class OwnedJournalPorts:
    # Proposed in-process composition contract, not existing B implementations.
    # The actual admission owner must bind these callables; no argv/caller booleans do so.
    reserve_execution: Callable[[OwnedChildSpec, int], OwnedStartReservation]
    fail_unstarted: Callable[[OwnedStartReservation, str, int], str]
    persist_executing: Callable[
        [OwnedStartReservation, OwnedChildIdentity, int], OwnedExecutionBinding
    ]
    publish_d17_for_started_child: Callable[
        [OwnedExecutionBinding, OwnedObservation, int], OwnedD17Publication
    ]
    complete_execution: Callable[
        [OwnedExecutionBinding, OwnedCompletionEvidence, int], OwnedCompletion
    ]


class OwnedChildHold(BoundedProcessError):
    def __init__(self, code: str, child: "OwnedDirectChild") -> None:
        super().__init__(code)
        self.child = child


class _OwnedNativeArgs(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_int)
        for name in (
            "cgroup_fd",
            "executable_fd",
            "cwd_fd",
            "stdin_fd",
            "stdout_fd",
            "stderr_fd",
            "control_fd",
            "events_fd",
            "d17_fd",
            "d17_target",
            "release_fd",
            "error_fd",
            "kind",
        )
    ] + [
        ("start_deadline_ns", ctypes.c_int64),
        ("argv", ctypes.POINTER(ctypes.c_char_p)),
        ("envp", ctypes.POINTER(ctypes.c_char_p)),
    ]


class _OwnedNativeResult(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_int), ("pidfd", ctypes.c_int)]


def _owned_native_entry(layout: RuntimeLayout) -> tuple[object, object]:
    verified = _load_runtime_spawn_helper(layout)
    try:
        entry = verified.library.codex_master_owned_child_start_v1
        entry.argtypes = (
            ctypes.POINTER(_OwnedNativeResult),
            ctypes.POINTER(_OwnedNativeArgs),
        )
        entry.restype = ctypes.c_int
    except AttributeError as exc:
        raise BoundedProcessError("owned_child_native_unavailable") from exc
    return verified.library, entry


def _owned_wire_value(value: object) -> object:
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    if isinstance(value, dict):
        return {key: _owned_wire_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_owned_wire_value(item) for item in value]
    return value


def _owned_observation(kind: str, body: object) -> OwnedObservation:
    payload = json.dumps(
        {"kind": kind, "body": _owned_wire_value(body)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return OwnedObservation(kind, hashlib.sha256(payload).hexdigest(), payload)


def _owned_deadline(deadline_ns: int) -> float:
    remaining = (deadline_ns - time.monotonic_ns()) / 1_000_000_000
    if remaining <= 0:
        raise BoundedProcessError("owned_child_deadline")
    return remaining


def _owned_hash_valid(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def owned_completion_evidence_sha256(evidence: OwnedCompletionEvidence) -> str:
    return _owned_observation("completion_evidence", asdict(evidence)).sha256


class OwnedDirectChild:
    """T-held direct child, its actual pidfd/pipes and its one G5 generation."""

    def __init__(
        self, spec: OwnedChildSpec, scope_owner: object, ports: OwnedJournalPorts
    ) -> None:
        from the_hive.resource_cgroup import SystemdDirectChildScopeOwner

        if (
            type(scope_owner) is not SystemdDirectChildScopeOwner
            or type(ports) is not OwnedJournalPorts
        ):
            raise BoundedProcessError("owned_child_owner_unavailable")
        now = time.monotonic_ns()
        if (
            spec.kind not in {"leadership", "mcp"}
            or not spec.arguments
            or not spec.arguments[0]
            or not all(isinstance(x, str) and "\0" not in x for x in spec.arguments)
            or not _owned_hash_valid(spec.executable_sha256)
            or not now
            < spec.start_deadline_ns
            <= spec.run_deadline_ns
            < spec.cleanup_deadline_ns
            or spec.cleanup_deadline_ns > (1 << 63) - 1
            or spec.stdout_limit <= 0
            or spec.stderr_limit <= 0
            or (
                spec.kind == "leadership"
                and (
                    spec.arguments[1:3] != ("--hive-owned-entry", "exec")
                    or spec.d17_target_fd is not None
                )
            )
            or (
                spec.kind == "mcp"
                and (
                    type(spec.d17_target_fd) is not int
                    or not 3 <= spec.d17_target_fd <= 190
                )
            )
        ):
            raise BoundedProcessError("owned_child_spec_invalid")
        self.spec, self.scope_owner, self.ports = spec, scope_owner, ports
        self.ticket = None
        self.scope_identity = None
        self.process = _SpawnedProcess("", -1, -1, -1, -1)
        self._pid = -1
        self.unstarted_completion_sha256 = None
        self.identity = None
        self.reservation = None
        self.binding = None
        self.started = None
        self.evidence = None
        self._eof_observations = {}
        self._child_wait_observation = None
        self.completion = None
        self.failure_code = None
        self._fds: dict[str, int] = {}
        self._sockets: dict[str, socket.socket] = {}
        self._condition = threading.Condition(threading.RLock())
        self._stdin_lock = threading.Lock()
        self.scope_preparation_hold = None
        self._events: deque[OwnedChildEvent] = deque()
        self._event_bytes = 0
        self._seq = 0
        self._cancel = threading.Event()
        self._settled = threading.Event()
        self._finished = threading.Event()
        self._thread = None
        self._group_consumed = False
        self._executable_snapshot = None
        self._nonworktree_starts: dict[
            str, tuple[NonWorktreeStartEvidence, object]
        ] = {}
        self._nonworktree_layout: RuntimeLayout | None = None

    def _own_fd(self, name: str, descriptor: int) -> int:
        self._fds[name] = descriptor
        return descriptor

    def _close_fd(self, name: str) -> None:
        descriptor = self._fds.pop(name, -1)
        _close_descriptor(descriptor)

    def _pipe(self, first: str, second: str) -> None:
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        self._own_fd(first, read_fd)
        self._own_fd(second, write_fd)

    def _close_child_copies(self) -> None:
        for name in (
            "stdin_child",
            "stdout_child",
            "stderr_child",
            "release_child",
            "exec_error_child",
        ):
            self._close_fd(name)
        for name in ("control_child", "events_child", "d17_child"):
            endpoint = self._sockets.pop(name, None)
            if endpoint is not None:
                endpoint.close()

    def _pair(self, parent: str, child: str) -> None:
        one, two = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        one.set_inheritable(False)
        two.set_inheritable(False)
        self._sockets[parent], self._sockets[child] = one, two

    def _emit(
        self, kind: str, data: bytes = b"", observation: OwnedObservation | None = None
    ) -> None:
        with self._condition:
            self._seq += 1
            self._events.append(OwnedChildEvent(self._seq, kind, data, observation))
            self._event_bytes += len(data)
            while len(self._events) > 1024 or self._event_bytes > 1024 * 1024:
                self._event_bytes -= len(self._events.popleft().data)
            self._condition.notify_all()

    def events_after(
        self, after_seq: int, deadline_ns: int
    ) -> tuple[OwnedChildEvent, ...]:
        with self._condition:
            if type(after_seq) is not int or after_seq < 0:
                raise OwnedChildHold("owned_child_read_invalid", self)
            while True:
                if self._events and after_seq < self._events[0].seq - 1:
                    raise OwnedChildHold("owned_child_replay_lost", self)
                events = tuple(event for event in self._events if event.seq > after_seq)
                if events or self._finished.is_set():
                    return events
                self._condition.wait(_owned_deadline(deadline_ns))

    def _pin_inputs(self) -> tuple[int, int, str]:
        executable = self._own_fd("executable", os.dup(self.spec.executable_fd))
        cwd = self._own_fd("cwd", os.dup(self.spec.cwd_fd))
        before = os.fstat(executable)

        def snapshot(x):
            return (
                x.st_dev,
                x.st_ino,
                x.st_mode,
                x.st_uid,
                x.st_nlink,
                x.st_size,
                x.st_mtime_ns,
                x.st_ctime_ns,
            )

        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_mode & 0o022
            or before.st_mode & 0o111 == 0
            or fcntl.fcntl(executable, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
            or os.pread(executable, 4, 0) != b"\x7fELF"
            or not stat.S_ISDIR(os.fstat(cwd).st_mode)
        ):
            raise OwnedChildHold("owned_child_input_unavailable", self)
        digest = hashlib.sha256()
        offset = 0
        while offset < before.st_size:
            chunk = os.pread(executable, min(65536, before.st_size - offset), offset)
            if not chunk:
                raise OwnedChildHold("owned_child_input_changed", self)
            digest.update(chunk)
            offset += len(chunk)
        if digest.hexdigest() != self.spec.executable_sha256 or snapshot(
            os.fstat(executable)
        ) != snapshot(before):
            raise OwnedChildHold("owned_child_input_changed", self)
        self._executable_snapshot = snapshot(before)
        environment = dict(self.spec.environment)
        if any(
            not isinstance(k, str)
            or not k
            or "=" in k
            or "\0" in k
            or not isinstance(v, str)
            or "\0" in v
            for k, v in environment.items()
        ):
            raise OwnedChildHold("owned_child_environment_invalid", self)
        cwd_info = os.fstat(cwd)
        launch = _owned_observation(
            "launch",
            {
                "executable": digest.hexdigest(),
                "cwd": [cwd_info.st_dev, cwd_info.st_ino],
                "argv": self.spec.arguments,
                "environment_sha256": hashlib.sha256(
                    json.dumps(
                        environment,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                    ).encode()
                ).hexdigest(),
            },
        )
        self._encoded_environment = tuple(
            os.fsencode(f"{k}={v}") for k, v in environment.items()
        )
        return executable, cwd, launch.sha256

    def _start(self, layout: RuntimeLayout) -> "OwnedDirectChild":
        try:
            executable, cwd, launch_sha = self._pin_inputs()
            self._library, native = _owned_native_entry(layout)
            self._nonworktree_layout = layout
            reservation = self.ports.reserve_execution(
                self.spec, self.spec.start_deadline_ns
            )
            if (
                type(reservation) is not OwnedStartReservation
                or not _owned_hash_valid(reservation.task9_executing_sha256)
                or not reservation.prepared_request_ref
                or reservation.owner_reference is None
            ):
                raise OwnedChildHold("owned_child_reservation_unavailable", self)
            self.reservation = reservation
            _owned_deadline(self.spec.start_deadline_ns)
            from the_hive.resource_cgroup import DirectScopePreparationHold

            try:
                self.ticket = self.scope_owner.prepare()
            except DirectScopePreparationHold as hold:
                self.scope_preparation_hold = hold
                self.ticket = hold.ticket
                raise
            self.process.unit = self.ticket.unit_name
            group_fd = self._own_fd(
                "cgroup", self.scope_owner.take_cgroup_fd_once(self.ticket)
            )
            group, _invocation, _load = _g5_unit_snapshot(self.ticket.unit_name)
            self.scope_identity = bind_g5_scope(self.ticket.unit_name, group)
            info = os.fstat(group_fd)
            self.process.cgroup_fd = group_fd
            self.process.cgroup_identity = (
                self.scope_identity.device,
                self.scope_identity.inode,
            )
            self.process.invocation_id = self.scope_identity.invocation_id
            if (info.st_dev, info.st_ino) != (
                self.scope_identity.device,
                self.scope_identity.inode,
            ):
                raise OwnedChildHold("owned_child_scope_changed", self)
            self._pipe("stdin_child", "stdin")
            self._pipe("stdout", "stdout_child")
            self._pipe("stderr", "stderr_child")
            self._pipe("release_child", "release")
            self._pipe("exec_error", "exec_error_child")
            self._pipe("wake", "wake_write")
            if self.spec.kind == "leadership":
                self._pair("control", "control_child")
                self._pair("events", "events_child")
            else:
                self._pair("d17", "d17_child")
            argv_bytes = tuple(os.fsencode(x) for x in self.spec.arguments)
            argv = (ctypes.c_char_p * (len(argv_bytes) + 1))(*argv_bytes, None)
            envp = (ctypes.c_char_p * (len(self._encoded_environment) + 1))(
                *self._encoded_environment, None
            )

            def raw(name):
                return self._sockets[name].fileno() if name in self._sockets else -1

            args = _OwnedNativeArgs(
                group_fd,
                executable,
                cwd,
                self._fds["stdin_child"],
                self._fds["stdout_child"],
                self._fds["stderr_child"],
                raw("control_child"),
                raw("events_child"),
                raw("d17_child"),
                self.spec.d17_target_fd or -1,
                self._fds["release_child"],
                self._fds["exec_error_child"],
                1 if self.spec.kind == "leadership" else 2,
                self.spec.start_deadline_ns,
                argv,
                envp,
            )
            result = _OwnedNativeResult(-1, -1)
            error = native(ctypes.byref(result), ctypes.byref(args))
            # Retain the exact native pidfd before any subsequent observation can fail.
            self.process.pidfd = result.pidfd
            self._pid = result.pid
            if result.pid > 0 and result.pidfd >= 0:
                self.identity = OwnedChildIdentity(
                    secrets.token_hex(16),
                    os.getpid(),
                    result.pid,
                    None,
                    None,
                    self.scope_identity,
                    launch_sha,
                )
            if error != 0 or result.pid <= 0 or result.pidfd < 0:
                raise OwnedChildHold("owned_child_native_start_failed", self)
            pidfd_info = os.fstat(result.pidfd)
            self.identity = OwnedChildIdentity(
                self.identity.nonce,
                os.getpid(),
                result.pid,
                pidfd_info.st_dev,
                pidfd_info.st_ino,
                self.scope_identity,
                launch_sha,
            )
            self._close_child_copies()
            for name in (
                "stdin",
                "stdout",
                "stderr",
                "exec_error",
                "wake",
                "wake_write",
            ):
                os.set_blocking(self._fds[name], False)
            self.process.stdin_fd = self._fds["stdin"]
            self.process.stdout_fd = self._fds["stdout"]
            self.process.stderr_fd = self._fds["stderr"]
            self._thread = threading.Thread(
                target=self._pump, name="hive-owned-child", daemon=False
            )
            self._thread.start()
            self._require_start_forward()
            self.scope_owner.release_after_attach(self.ticket, result.pid)
            self._require_start_forward()
            binding = self.ports.persist_executing(
                self.reservation, self.identity, self.spec.start_deadline_ns
            )
            if (
                type(binding) is not OwnedExecutionBinding
                or binding.reservation is not self.reservation
                or binding.child != self.identity
                or not binding.execution_binding_id
                or binding.prepared_request_ref != self.reservation.prepared_request_ref
                or not _owned_hash_valid(binding.executing_record_sha256)
            ):
                raise OwnedChildHold("owned_child_binding_unavailable", self)
            self.binding = binding
            self._require_start_forward()
            if os.write(self._fds["release"], b"\x01") != 1:
                raise OwnedChildHold("owned_child_release_failed", self)
            self._close_fd("release")
            self.started = self._observe_exec()
            if self.spec.kind == "mcp":
                self._require_start_forward()
                publication = self.ports.publish_d17_for_started_child(
                    binding, self.started, self.spec.start_deadline_ns
                )
                if (
                    type(publication) is not OwnedD17Publication
                    or publication.binding is not binding
                    or publication.started_sha256 != self.started.sha256
                ):
                    raise OwnedChildHold("owned_child_d17_unbound", self)
                payload = publication.canonical_payload
                fields = {
                    "principal_id",
                    "class_id",
                    "repo_id",
                    "principal_version",
                    "config_digest",
                    "execution_binding_id",
                    "issued_at_utc",
                    "expires_at_utc",
                }
                if not isinstance(payload, bytes) or not 0 < len(payload) <= 4096:
                    raise OwnedChildHold("owned_child_d17_invalid", self)
                decoded = json.loads(payload)
                canonical = json.dumps(
                    decoded,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                ).encode()
                if (
                    type(decoded) is not dict
                    or payload != canonical
                    or set(decoded) != fields
                    or decoded["execution_binding_id"] != binding.execution_binding_id
                ):
                    raise OwnedChildHold("owned_child_d17_invalid", self)
                self._require_start_forward()
                endpoint = self._sockets.pop("d17")
                try:
                    endpoint.settimeout(_owned_deadline(self.spec.start_deadline_ns))
                    endpoint.sendall(struct.pack("!I", len(payload)) + payload)
                    endpoint.shutdown(socket.SHUT_WR)
                finally:
                    endpoint.close()
            else:
                payload = json.dumps(
                    {
                        "schema": "HiveStartedOwnerBootstrapV1",
                        "owner_pid": os.getpid(),
                        "child_pid": result.pid,
                        "prepared_request_ref": binding.prepared_request_ref,
                    },
                    separators=(",", ":"),
                    ensure_ascii=True,
                ).encode()
                if len(payload) > 4096:
                    raise OwnedChildHold("owned_child_bootstrap_invalid", self)
                self._require_start_forward()
                endpoint = self._sockets["control"]
                endpoint.settimeout(_owned_deadline(self.spec.start_deadline_ns))
                endpoint.sendall(struct.pack("!I", len(payload)) + payload)
            self._settled.set()
            return self
        except Exception as exc:
            self._close_child_copies()
            self._close_fd("release")
            self.failure_code = "owned_child_start_failed"
            self._settled.set()
            if self.process.pidfd >= 0:
                self.cancel()
                if self._thread is None:
                    self._thread = threading.Thread(
                        target=self._pump, name="hive-owned-cleanup", daemon=False
                    )
                    self._thread.start()
                try:
                    self.wait_completion(self.spec.cleanup_deadline_ns)
                except Exception:
                    raise OwnedChildHold(
                        "owned_child_cleanup_unverified", self
                    ) from exc
            else:
                if self._pid > 0 or (
                    self.scope_preparation_hold is not None and self.ticket is None
                ):
                    raise OwnedChildHold(
                        "owned_child_scope_cleanup_unverified", self
                    ) from exc
                if self.ticket is not None:
                    try:
                        self.scope_owner.abort(self.ticket)
                        self._group_consumed = True
                    except Exception:
                        raise OwnedChildHold(
                            "owned_child_cleanup_unverified", self
                        ) from exc
                try:
                    if self.reservation is not None:
                        closed = self.ports.fail_unstarted(
                            self.reservation,
                            "owned_child_not_created",
                            self.spec.cleanup_deadline_ns,
                        )
                        if not _owned_hash_valid(closed):
                            raise OwnedChildHold(
                                "owned_child_unstarted_completion_unverified", self
                            )
                        self.unstarted_completion_sha256 = closed
                except Exception as completion_error:
                    raise OwnedChildHold(
                        "owned_child_unstarted_completion_unverified", self
                    ) from completion_error
                finally:
                    self._close_owned()
            raise OwnedChildHold("owned_child_start_failed", self) from exc

    def _require_start_forward(self) -> None:
        _owned_deadline(self.spec.start_deadline_ns)
        if (
            self._cancel.is_set()
            or self._finished.is_set()
            or self.failure_code is not None
        ):
            raise OwnedChildHold("owned_child_forward_denied", self)
        if (
            os.waitid(
                os.P_PIDFD, self.process.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
            is not None
        ):
            raise OwnedChildHold("owned_child_not_live", self)

    def _observe_exec(self) -> OwnedObservation:
        with selectors.DefaultSelector() as selector:
            selector.register(self._fds["exec_error"], selectors.EVENT_READ)
            while True:
                if not selector.select(_owned_deadline(self.spec.start_deadline_ns)):
                    raise OwnedChildHold("owned_child_exec_unobserved", self)
                try:
                    error = os.read(self._fds["exec_error"], 8)
                except BlockingIOError:
                    continue
                if error:
                    raise OwnedChildHold("owned_child_exec_failed", self)
                break
        self._close_fd("exec_error")
        if (
            os.waitid(
                os.P_PIDFD, self.process.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
            is not None
        ):
            raise OwnedChildHold("owned_child_exec_unobserved", self)
        # PID comes only from this same native clone/pidfd pair, never from client lookup.
        actual = os.stat(f"/proc/{self.identity.pid}/exe")
        expected = os.fstat(self._fds["executable"])
        snapshot = (
            expected.st_dev,
            expected.st_ino,
            expected.st_mode,
            expected.st_uid,
            expected.st_nlink,
            expected.st_size,
            expected.st_mtime_ns,
            expected.st_ctime_ns,
        )
        if (
            snapshot != self._executable_snapshot
            or (actual.st_dev, actual.st_ino) != snapshot[:2]
            or os.waitid(
                os.P_PIDFD, self.process.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT
            )
            is not None
        ):
            raise OwnedChildHold("owned_child_exec_unobserved", self)
        return _owned_observation(
            "exec_observed",
            {
                "child": asdict(self.identity),
                "executable_sha256": self.spec.executable_sha256,
                "observed_monotonic_ns": time.monotonic_ns(),
            },
        )

    def leadership_channels(self) -> tuple[socket.socket, socket.socket]:
        if (
            self.spec.kind != "leadership"
            or self.started is None
            or not self._settled.is_set()
            or self._finished.is_set()
            or self.failure_code is not None
            or "control" not in self._sockets
            or "events" not in self._sockets
        ):
            raise OwnedChildHold("owned_child_channel_unavailable", self)
        # Borrowed by the real T assembly; no origin can be reconstructed from argv.
        return self._sockets["control"], self._sockets["events"]

    def _check_write_live_locked(self) -> None:
        if (
            not self._settled.is_set()
            or self.failure_code is not None
            or self._cancel.is_set()
            or self._finished.is_set()
            or self.process.returncode is not None
            or "stdin" not in self._fds
        ):
            raise OwnedChildHold("owned_child_write_denied", self)

    def write(self, chunk: bytes, deadline_ns: int) -> None:
        if not isinstance(chunk, bytes):
            raise OwnedChildHold("owned_child_write_denied", self)
        view = memoryview(chunk)
        with self._stdin_lock:
            with self._condition:
                self._check_write_live_locked()
                descriptor = os.dup(self._fds["stdin"])
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(descriptor, selectors.EVENT_WRITE)
                    while view:
                        with self._condition:
                            self._check_write_live_locked()
                        if not selector.select(_owned_deadline(deadline_ns)):
                            raise OwnedChildHold("owned_child_write_deadline", self)
                        with self._condition:
                            self._check_write_live_locked()
                            try:
                                count = os.write(descriptor, view)
                            except BlockingIOError:
                                continue
                            if count <= 0:
                                raise OwnedChildHold("owned_child_stdin_closed", self)
                            view = view[count:]
            finally:
                os.close(descriptor)

    def close_stdin(self) -> None:
        with self._condition:
            self._close_fd("stdin")
            self.process.stdin_fd = -1

    def interrupt(self) -> None:
        with self._condition:
            if self.process.pidfd < 0 or self._finished.is_set():
                raise OwnedChildHold("owned_child_signal_denied", self)
            signal.pidfd_send_signal(self.process.pidfd, signal.SIGINT)

    def cancel(self) -> None:
        with self._condition:
            if self.completion is not None or self.process.pidfd < 0:
                return
            self.failure_code = self.failure_code or "owned_child_cancelled"
            self._cancel.set()
            if self.process.pidfd >= 0:
                try:
                    signal.pidfd_send_signal(self.process.pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if "wake_write" in self._fds:
                try:
                    os.write(self._fds["wake_write"], b"1")
                except BlockingIOError:
                    pass

    def wait_completion(self, deadline_ns: int) -> OwnedCompletion:
        if (
            not self._finished.wait(_owned_deadline(deadline_ns))
            or self.completion is None
        ):
            raise OwnedChildHold("owned_child_completion_unverified", self)
        return self.completion

    def capture_nonworktree_start(self, location: object) -> NonWorktreeStartEvidence:
        """Bind an already observed real direct-child exec to a held registry location.

        This is a process/registry receipt, not a scratch namespace, mount,
        pre-exec admission, SSD-results, or cleanup receipt. If the owner or
        open StorageAccess is lost, revalidation and end attestation HOLD.
        """
        from the_hive.hive.repositories import StorageLocation

        if type(location) is not StorageLocation or location.relative_parts:
            raise OwnedChildHold("nonworktree_storage_unavailable", self)
        with self._condition:
            if (
                self.started is None
                or self.binding is None
                or self.identity is None
                or self._nonworktree_layout is None
                or not self._settled.is_set()
                or self._finished.is_set()
                or self.failure_code is not None
            ):
                raise OwnedChildHold("nonworktree_start_unavailable", self)
            location.revalidate()
            validate_runtime_metadata(self._nonworktree_layout)
            self._require_start_forward()
            current = bind_g5_scope(
                self.identity.scope.unit_name, self.identity.scope.control_group
            )
            group = os.fstat(self.process.cgroup_fd)
            if current != self.identity.scope or (group.st_dev, group.st_ino) != (
                current.device,
                current.inode,
            ):
                raise OwnedChildHold("nonworktree_scope_changed", self)
            pidfd_info = os.fstat(self.process.pidfd)
            if (pidfd_info.st_dev, pidfd_info.st_ino) != (
                self.identity.pidfd_device,
                self.identity.pidfd_inode,
            ):
                raise OwnedChildHold("nonworktree_pidfd_changed", self)
            ticks, boot = _scratch_pid_identity(self.identity.pid, self.process.pidfd)
            storage = os.fstat(location.dir_fd)
            if not stat.S_ISDIR(storage.st_mode):
                raise OwnedChildHold("nonworktree_storage_unavailable", self)
            _nonworktree_process_context(
                self.identity.pid, self.identity.scope, location.canonical_path
            )
            location.revalidate()
            self._require_start_forward()
            receipt = NonWorktreeStartEvidence(
                secrets.token_hex(24),
                self.identity,
                ticks,
                boot,
                self.binding.execution_binding_id,
                self.binding.prepared_request_ref,
                self.started.sha256,
                self._nonworktree_layout.manifest_digest,
                self._nonworktree_layout.spawn_helper_digest,
                str(location.canonical_path),
                location.generation,
                storage.st_dev,
                storage.st_ino,
            )
            self._nonworktree_starts[receipt.receipt_id] = (receipt, location)
            return receipt

    def revalidate_nonworktree_start(self, receipt: NonWorktreeStartEvidence) -> None:
        """Recheck the same held owner, execution, kernel identities and storage."""
        from the_hive.hive.repositories import StorageLocation

        if type(receipt) is not NonWorktreeStartEvidence:
            raise OwnedChildHold("nonworktree_receipt_stale", self)
        with self._condition:
            item = self._nonworktree_starts.get(receipt.receipt_id)
            if (
                item is None
                or item[0] is not receipt
                or self._nonworktree_layout is None
            ):
                raise OwnedChildHold("nonworktree_receipt_stale", self)
            location = item[1]
            if type(location) is not StorageLocation:
                raise OwnedChildHold("nonworktree_storage_unavailable", self)
            location.revalidate()
            validate_runtime_metadata(self._nonworktree_layout)
            self._require_start_forward()
            if (
                self.identity != receipt.child
                or self.binding is None
                or (
                    self.binding.execution_binding_id != receipt.execution_binding_id
                    or self.binding.prepared_request_ref != receipt.prepared_request_ref
                )
            ):
                raise OwnedChildHold("nonworktree_binding_changed", self)
            info = os.fstat(self.process.pidfd)
            group = os.fstat(self.process.cgroup_fd)
            storage = os.fstat(location.dir_fd)
            if (
                (info.st_dev, info.st_ino)
                != (receipt.child.pidfd_device, receipt.child.pidfd_inode)
                or (group.st_dev, group.st_ino)
                != (receipt.child.scope.device, receipt.child.scope.inode)
                or (storage.st_dev, storage.st_ino)
                != (receipt.storage_device, receipt.storage_inode)
                or location.generation != receipt.storage_generation
                or str(location.canonical_path) != receipt.storage_path
                or bind_g5_scope(
                    receipt.child.scope.unit_name, receipt.child.scope.control_group
                )
                != receipt.child.scope
                or _scratch_pid_identity(receipt.child.pid, self.process.pidfd)
                != (receipt.start_time_ticks, receipt.boot_id)
            ):
                raise OwnedChildHold("nonworktree_binding_changed", self)
            _nonworktree_process_context(
                receipt.child.pid, receipt.child.scope, location.canonical_path
            )
            location.revalidate()
            self._require_start_forward()

    def capture_nonworktree_end(
        self, receipt: NonWorktreeStartEvidence
    ) -> NonWorktreeEndEvidence:
        """Return only the actual owner's verified wait/EOF/scope completion.

        This is not a RAM teardown or durable result receipt; neither process
        absence nor an unverified caller-supplied return code creates it.
        """
        from the_hive.hive.repositories import StorageLocation

        if type(receipt) is not NonWorktreeStartEvidence:
            raise OwnedChildHold("nonworktree_receipt_stale", self)
        with self._condition:
            item = self._nonworktree_starts.get(receipt.receipt_id)
            if item is None or item[0] is not receipt:
                raise OwnedChildHold("nonworktree_receipt_stale", self)
            location = item[1]
            if type(location) is not StorageLocation:
                raise OwnedChildHold("nonworktree_storage_unavailable", self)
            location.revalidate()
            evidence, completion = self.evidence, self.completion
            if (
                not self._finished.is_set()
                or evidence is None
                or completion is None
                or self.binding is None
                or completion.binding is not self.binding
                or self.binding.execution_binding_id != receipt.execution_binding_id
                or self.binding.prepared_request_ref != receipt.prepared_request_ref
                or evidence.child != receipt.child
                or not self._group_consumed
                or evidence.child_wait.kind != "child_wait"
                or evidence.stdout_eof.kind != "stdout_eof"
                or evidence.stderr_eof.kind != "stderr_eof"
                or evidence.kernel_quiescence.kind != "kernel_quiescence"
                or completion.evidence_sha256
                != owned_completion_evidence_sha256(evidence)
                or not _owned_hash_valid(completion.completion_record_sha256)
            ):
                raise OwnedChildHold("nonworktree_end_unavailable", self)
            storage = os.fstat(location.dir_fd)
            if (
                (storage.st_dev, storage.st_ino)
                != (receipt.storage_device, receipt.storage_inode)
                or location.generation != receipt.storage_generation
                or str(location.canonical_path) != receipt.storage_path
            ):
                raise OwnedChildHold("nonworktree_binding_changed", self)
            location.revalidate()
            return NonWorktreeEndEvidence(
                receipt,
                evidence,
                completion.evidence_sha256,
                completion.completion_record_sha256,
            )

    def _pump(self) -> None:
        hashes = {name: hashlib.sha256() for name in ("stdout", "stderr")}
        counts = {name: 0 for name in hashes}
        eof = self._eof_observations
        waited = None
        try:
            with selectors.DefaultSelector() as selector:
                for name in ("stdout", "stderr", "wake"):
                    if name in self._fds:
                        selector.register(self._fds[name], selectors.EVENT_READ, name)
                selector.register(self.process.pidfd, selectors.EVENT_READ, "pidfd")
                while len(eof) != 2 or waited is None:
                    if time.monotonic_ns() >= self.spec.run_deadline_ns:
                        with self._condition:
                            self.failure_code = (
                                self.failure_code or "owned_child_run_deadline"
                            )
                            self._cancel.set()
                    if self._cancel.is_set() and not self._group_consumed:
                        _kill_bound_cgroup(self.process)
                        self.scope_owner.abort(self.ticket)
                        self._group_consumed = True
                        self.close_stdin()
                    deadline = (
                        self.spec.cleanup_deadline_ns
                        if self._cancel.is_set()
                        else self.spec.run_deadline_ns
                    )
                    ready = selector.select(min(0.05, _owned_deadline(deadline)))
                    for key, _events in ready:
                        name = key.data
                        if name == "wake":
                            try:
                                os.read(key.fd, 4096)
                            except BlockingIOError:
                                pass
                            continue
                        if name == "pidfd":
                            try:
                                with self._condition:
                                    code = _wait_for_process(self.process, 0.0)
                            except TimeoutError:
                                continue
                            waited = _owned_observation(
                                "child_wait",
                                {
                                    "child": asdict(self.identity),
                                    "exit_code": code,
                                    "observed_monotonic_ns": time.monotonic_ns(),
                                },
                            )
                            self._child_wait_observation = waited
                            self._emit("exited", observation=waited)
                            selector.unregister(key.fd)
                            continue
                        try:
                            chunk = os.read(key.fd, 8192)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            eof[name] = _owned_observation(
                                name + "_eof",
                                {
                                    "child": asdict(self.identity),
                                    "bytes": counts[name],
                                    "content_sha256": hashes[name].hexdigest(),
                                    "observed_monotonic_ns": time.monotonic_ns(),
                                },
                            )
                            selector.unregister(key.fd)
                            self._close_fd(name)
                            continue
                        hashes[name].update(chunk)
                        counts[name] += len(chunk)
                        limit = (
                            self.spec.stdout_limit
                            if name == "stdout"
                            else self.spec.stderr_limit
                        )
                        if counts[name] > limit:
                            with self._condition:
                                self.failure_code = (
                                    self.failure_code or "owned_child_output_limit"
                                )
                                self._cancel.set()
                        else:
                            self._emit(name, chunk)
            if not self._settled.wait(_owned_deadline(self.spec.cleanup_deadline_ns)):
                raise OwnedChildHold("owned_child_start_unsettled", self)
            while not g5_scope_is_empty(self.scope_identity):
                _owned_deadline(self.spec.cleanup_deadline_ns)
                if not self._group_consumed:
                    with self._condition:
                        self.failure_code = (
                            self.failure_code or "owned_child_descendants_remained"
                        )
                    _kill_bound_cgroup(self.process)
                    self.scope_owner.abort(self.ticket)
                    self._group_consumed = True
                time.sleep(0.005)
            quiet = _owned_observation(
                "kernel_quiescence",
                {
                    "child": asdict(self.identity),
                    "scope": asdict(self.scope_identity),
                    "observed_monotonic_ns": time.monotonic_ns(),
                },
            )
            self.evidence = OwnedCompletionEvidence(
                self.identity,
                self.process.returncode,
                waited,
                eof["stdout"],
                eof["stderr"],
                quiet,
                self.failure_code,
            )
            if self.binding is None:
                # Physical cleanup may be known, but absent admission completion is still HOLD.
                raise OwnedChildHold("owned_child_binding_unavailable", self)
            evidence_hash = owned_completion_evidence_sha256(self.evidence)
            completion = self.ports.complete_execution(
                self.binding, self.evidence, self.spec.cleanup_deadline_ns
            )
            if (
                type(completion) is not OwnedCompletion
                or completion.binding is not self.binding
                or completion.evidence_sha256 != evidence_hash
                or not _owned_hash_valid(completion.completion_record_sha256)
            ):
                raise OwnedChildHold(
                    "owned_child_admission_completion_unverified", self
                )
            if not self._group_consumed:
                self.scope_owner.close_empty(self.ticket)
                self._group_consumed = True
            self.completion = completion
            self._emit(
                "closed",
                observation=_owned_observation(
                    "completion",
                    {
                        "child": asdict(self.identity),
                        "execution_binding_id": self.binding.execution_binding_id,
                        "evidence_sha256": completion.evidence_sha256,
                        "completion_record_sha256": completion.completion_record_sha256,
                    },
                ),
            )
        except Exception:
            with self._condition:
                self.failure_code = (
                    self.failure_code or "owned_child_cleanup_unverified"
                )
                self._emit("failed")
        finally:
            # Unknown wait/EOF/group state keeps its actual pidfd/pipes and G5 owner in HOLD.
            if self.evidence is not None:
                self._close_owned()
            with self._condition:
                self._finished.set()
                self._condition.notify_all()

    def _close_owned(self) -> None:
        with self._condition:
            for name in tuple(self._fds):
                self._close_fd(name)
            for endpoint in self._sockets.values():
                endpoint.close()
            self._sockets.clear()
            self.process.pidfd = _close_descriptor(self.process.pidfd)


def start_owned_child(
    spec: OwnedChildSpec,
    *,
    runtime_layout: RuntimeLayout,
    scope_owner: object,
    ports: OwnedJournalPorts,
) -> OwnedDirectChild:
    """New private mechanism entry; actual admission composition is a separate caller."""
    return OwnedDirectChild(spec, scope_owner, ports)._start(runtime_layout)


class ProducerHold(BoundedProcessError):
    """Retains the actual owner/handles and persistent reservation on uncertainty."""

    def __init__(
        self, code: str, owner: ProjectProducer | SourceQualityProducer
    ) -> None:
        super().__init__(code)
        self.owner = owner


class _ProducerNativeArgs(ctypes.Structure):
    _fields_ = [
        ("cgroup_fd", ctypes.c_int),
        ("executable_fd", ctypes.c_int),
        ("cwd_fd", ctypes.c_int),
        ("scratch_fd", ctypes.c_int),
        ("stdin_fd", ctypes.c_int),
        ("stdout_fd", ctypes.c_int),
        ("stderr_fd", ctypes.c_int),
        ("control_fd", ctypes.c_int),
        ("error_fd", ctypes.c_int),
        ("medium", ctypes.c_int),
        ("max_bytes", ctypes.c_uint64),
        ("deadline_ns", ctypes.c_int64),
        ("run_deadline_ns", ctypes.c_int64),
        ("scratch_path", ctypes.c_char_p),
        ("argv", ctypes.POINTER(ctypes.c_char_p)),
        ("envp", ctypes.POINTER(ctypes.c_char_p)),
        ("quality", ctypes.c_int),
        ("bind_source_fds", ctypes.c_int * 16),
        ("bind_target_fds", ctypes.c_int * 16),
        ("bind_paths", ctypes.c_char_p * 16),
        ("bind_flags", ctypes.c_int * 16),
        ("bind_count", ctypes.c_int),
        ("view_root_fd", ctypes.c_int),
        ("view_root_path", ctypes.c_char_p),
        ("quality_cwd", ctypes.c_char_p),
        ("view", ctypes.c_int),
        ("terminal_fd", ctypes.c_int),
    ]


def _producer_native_entry(
    layout: RuntimeLayout,
) -> tuple[ctypes.CDLL, Callable[[object, object], int]]:
    from the_hive.runtime_layout import RUNTIME_PRODUCER_ABI

    verified = _load_runtime_spawn_helper(layout)
    if not isinstance(verified.library, ctypes.CDLL):
        raise BoundedProcessError("producer_image_capability_unavailable")
    try:
        version = verified.library.codex_master_producer_abi_v5
        version.argtypes, version.restype = (), ctypes.c_uint
        if version() != RUNTIME_PRODUCER_ABI:
            raise BoundedProcessError("producer_abi_mismatch")
        entry = verified.library.codex_master_producer_start_v5
        entry.argtypes = (
            ctypes.POINTER(_OwnedNativeResult),
            ctypes.POINTER(_ProducerNativeArgs),
        )
        entry.restype = ctypes.c_int
    except AttributeError as exc:
        raise BoundedProcessError("producer_image_capability_unavailable") from exc
    return verified.library, entry


def _producer_reference_visibility(*, require_mount_view: bool = False) -> None:
    """Qualify the required reference observer BEFORE creating a producer.

    Missing permission is a capability HOLD, not permission to skip processes.
    Namespace/mount identities are checked again against the actual mount on
    completion. This qualification does not promise that permissions stay valid.
    """
    from the_hive.maintenance_reference_scan import CLEAR, REFERENCE_OBSERVER_SOCKET, inspect_producer_remotely

    # A nested PID view cannot qualify host reference absence. The real user
    # manager must be visible with the same PID namespace through its bound
    # runtime socket. SO_PEERCRED is kernel supplied (an invisible ancestor has
    # PID 0); this is not an environment or installed-version assertion.
    runtime = _runtime_directory()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(2)
            peer.connect(str(runtime / "systemd/private"))
            pid, uid, _gid = struct.unpack(
                "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            if pid <= 0 or uid != os.geteuid():
                raise BoundedProcessError("producer_host_pid_view_unavailable")
            pidfd = os.pidfd_open(pid)
            try:
                start, _ = _scratch_pid_identity(pid, pidfd)
                verdict = inspect_producer_remotely(
                    REFERENCE_OBSERVER_SOCKET,
                    None,
                    int(require_mount_view),
                    pid=pid,
                    start_ticks=start,
                )
            finally:
                os.close(pidfd)
    except OSError as exc:
        raise BoundedProcessError("producer_host_pid_view_unavailable") from exc
    if verdict != CLEAR:
        raise BoundedProcessError("producer_reference_observer_capability_unavailable")


def _producer_directory(
    access: StorageAccess, kind: str, run_id: str
) -> StorageLocation:
    """Create one exclusive run leaf, relative to the original registry FDs."""
    location = access.location(kind, object_id=run_id)
    if not location.relative_parts:
        raise BoundedProcessError("producer_target_already_exists")
    fd = os.dup(location.dir_fd)
    try:
        for index, part in enumerate(location.relative_parts):
            access.revalidate()
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                if index == len(location.relative_parts) - 1:
                    raise BoundedProcessError(
                        "producer_target_already_exists"
                    ) from None
            following = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=fd,
            )
            previous, fd = fd, following
            os.close(previous)
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise BoundedProcessError("producer_target_untrusted")
        result = access.location(kind, object_id=run_id)
        info, current = os.fstat(fd), os.fstat(result.dir_fd)
        if result.relative_parts or (info.st_dev, info.st_ino) != (
            current.st_dev,
            current.st_ino,
        ):
            raise BoundedProcessError("producer_target_changed")
        return result
    finally:
        os.close(fd)


def _producer_resource_gate(
    location: StorageLocation | _QualityDirectory | ProducerDirectory, amount: int
) -> dict[str, object]:
    """Fresh independent SSD/inode and host-memory pressure checks, no refund."""
    location.revalidate()
    disk = _producer_disk_budget(location.dir_fd, amount)
    memory: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in {"MemAvailable", "MemTotal"}:
            fields = value.split()
            if len(fields) != 2 or fields[1] != "kB":
                raise BoundedProcessError("producer_memory_evidence_invalid")
            memory[key] = int(fields[0]) * 1024
    if set(memory) != {"MemAvailable", "MemTotal"} or memory["MemAvailable"] < amount:
        raise BoundedProcessError("producer_memory_unavailable")
    pressure = Path("/proc/pressure/memory").read_text()
    rows = {
        parts[0]: dict(item.split("=", 1) for item in parts[1:])
        for parts in (line.split() for line in pressure.splitlines())
    }
    if set(rows) != {"some", "full"} or any(
        float(rows[name]["avg10"]) > 0 for name in rows
    ):
        raise BoundedProcessError("producer_memory_pressure")
    location.revalidate()
    return {
        **disk,
        "memory": memory,
        "pressure_sha256": hashlib.sha256(pressure.encode()).hexdigest(),
    }


def _producer_require_disk(fd: int) -> int:
    buffer = ctypes.create_string_buffer(256)
    function = ctypes.CDLL(None, use_errno=True).fstatfs
    function.argtypes, function.restype = (ctypes.c_int, ctypes.c_void_p), ctypes.c_int
    if function(fd, buffer) != 0:
        raise BoundedProcessError("producer_filesystem_unknown")
    magic = ctypes.c_long.from_buffer(buffer).value
    if magic in {0x01021994, 0x858458F6}:
        raise BoundedProcessError("producer_persistent_storage_required")
    return magic


def _producer_btrfs_space(fd: int) -> list[dict[str, int]]:
    """Read SPACE_INFO, using only the locally qualified Linux x86_64 ABI.

    The 64-row ceiling bounds this observation's allocation, never inode supply.
    No allocation, reservation, device query or filesystem mutation occurs here.
    """
    if (
        os.uname().machine != "x86_64"
        or sys.byteorder != "little"
        or ctypes.sizeof(ctypes.c_long) != 8
    ):
        raise BoundedProcessError("producer_btrfs_space_abi_unqualified")
    try:
        header = bytearray(16)
        if fcntl.ioctl(fd, 0xC0109414, header, True) != 0 or len(header) != 16:
            raise BoundedProcessError("producer_btrfs_space_invalid")
        slots, count = struct.unpack("=QQ", header)
        if slots != 0 or not 1 <= count <= 64:
            raise BoundedProcessError("producer_btrfs_space_invalid")
        data = bytearray(16 + 24 * count)
        struct.pack_into("=QQ", data, 0, count, 0)
        if fcntl.ioctl(fd, 0xC0109414, data, True) != 0 or len(data) != 16 + 24 * count:
            raise BoundedProcessError("producer_btrfs_space_invalid")
        if struct.unpack_from("=QQ", data) != (count, count):
            raise BoundedProcessError("producer_btrfs_space_changed")
        rows, seen = [], set()
        for index in range(count):
            flags, total, used = struct.unpack_from("=QQQ", data, 16 + 24 * index)
            profile = flags & 0x7F8  # Linux UAPI RAID0..RAID1C4, including DUP.
            if (
                flags in seen
                or total == 0
                or used > total
                or flags != 1 << 49
                and (
                    flags & ~0x7FF
                    or flags & 7 not in {1, 2, 4, 5}
                    or profile.bit_count() > 1
                )
            ):
                raise BoundedProcessError("producer_btrfs_space_invalid")
            seen.add(flags)
            rows.append({"flags": flags, "total_bytes": total, "used_bytes": used})
        return rows
    except (OSError, struct.error) as error:
        raise BoundedProcessError("producer_btrfs_space_unavailable") from error


def _producer_btrfs_metadata_budget(fd: int, margin: int) -> list[dict[str, int]]:
    rows = _producer_btrfs_space(fd)
    metadata = [row for row in rows if row["flags"] & 4]
    reserves = [row for row in rows if row["flags"] == 1 << 49]
    # Apply the existing five-percent pressure margin to each observed
    # metadata pool. Never translate metadata bytes into a free node count.
    if (
        not metadata
        or len(reserves) != 1
        or not any(row["flags"] & 1 for row in rows)
        or not any(row["flags"] & 2 for row in rows)
        or any(
            (row["total_bytes"] - row["used_bytes"]) * 100
            < row["total_bytes"] * margin
            for row in metadata
        )
        or reserves[0]["used_bytes"] != 0
        or reserves[0]["total_bytes"] > sum(row["total_bytes"] for row in metadata)
    ):
        raise BoundedProcessError("producer_btrfs_metadata_pressure")
    return rows


def _producer_disk_budget(fd: int, amount: int = 0) -> dict[str, object]:
    """Same-held-filesystem pressure observation, not a capacity guarantee.

    Reported inodes retain their separate reserve. Dynamic Btrfs uses observed
    metadata pressure plus the existing finite producer/formatter topology.
    Writes may still fail: callers must retain their lifecycle on any failure.
    """
    from the_hive.storage_policy import STORAGE_POLICY

    if type(amount) is not int or amount < 0:
        raise ValueError("invalid disk budget")
    node = os.fstat(fd)
    mount, magic = _producer_unique_mount_id(fd), _producer_require_disk(fd)
    if magic not in {0xEF53, 0x58465342, 0x9123683E}:
        raise BoundedProcessError("producer_inode_contract_unknown")
    fs = os.fstatvfs(fd)
    if fs.f_files < 0 or not 0 <= fs.f_favail <= fs.f_files:
        raise BoundedProcessError("producer_disk_evidence_invalid")
    try:
        free, remaining = STORAGE_POLICY.disk_headroom_bytes(fs, requested_bytes=amount)
    except ValueError as exc:
        raise BoundedProcessError("producer_disk_evidence_invalid") from exc
    if remaining <= 0:
        raise BoundedProcessError("producer_disk_reserve_unavailable")
    margin = STORAGE_POLICY.filesystem_metadata_reserve_percent
    result: dict[str, object] = {
        "free_disk_bytes": free,
        "remaining_disk_bytes": remaining,
        "mount": mount,
        "filesystem_magic": magic,
        "node_limit": _PRODUCER_TREE_MAX_NODES,
        "depth_limit": _PRODUCER_TREE_MAX_DEPTH,
        "capacity_reserved": False,
    }
    if fs.f_files > 0:
        nodes = fs.f_favail - (fs.f_files * margin + 99) // 100
        if nodes <= 0:
            raise BoundedProcessError("producer_inode_reserve_unavailable")
        result.update(
            inode_mode="reported",
            free_inodes=fs.f_favail,
            node_limit=min(_PRODUCER_TREE_MAX_NODES, nodes),
        )
    elif magic == 0x9123683E and fs.f_favail == 0:
        result.update(
            inode_mode="btrfs_dynamic",
            free_inodes=None,
            space_info=_producer_btrfs_metadata_budget(fd, margin),
        )
    else:
        raise BoundedProcessError("producer_inode_contract_unavailable")
    after = os.fstat(fd)
    if (
        (node.st_dev, node.st_ino) != (after.st_dev, after.st_ino)
        or _producer_unique_mount_id(fd) != mount
        or _producer_require_disk(fd) != magic
    ):
        raise BoundedProcessError("producer_resource_filesystem_changed")
    return result


def _producer_unique_mount_id(fd: int) -> int:
    # Same Linux statx identity contract as the registry owner; mountinfo IDs
    # alone can be reused. Lack of STATX_MNT_ID_UNIQUE is a capability HOLD.
    buffer = ctypes.create_string_buffer(256)
    statx = ctypes.CDLL(None, use_errno=True).statx
    statx.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_void_p,
    )
    statx.restype = ctypes.c_int
    if (
        statx(fd, b"", 0x1000 | 0x100, 0x4000, buffer) != 0
        or not int.from_bytes(buffer.raw[:4], sys.byteorder) & 0x4000
    ):
        raise BoundedProcessError("producer_mount_generation_unavailable")
    return int.from_bytes(buffer.raw[144:152], sys.byteorder)


class ProjectProducer:
    """The lifecycle's non-worktree producer and native private namespace owner.

    prepare -> run_process -> persist_results -> finish. The original access,
    principal registry, image, cgroup ticket and PIDFD remain live throughout.
    Instances are not transferable to another process, profile, or access.
    A failed phase stays persistently active; close() never guesses an end.
    """

    store: WorktreeLifecycleStore
    access: StorageAccess
    principals: PrincipalRegistry
    layout: RuntimeLayout
    scope_owner: SystemdDirectChildScopeOwner
    _library: ctypes.CDLL
    _native: Callable[[object, object], int]
    run: ProducerRun | QualityStepRun
    disk: StorageLocation | _QualityDirectory
    scratch: StorageLocation | _QualityDirectory | ProducerDirectory
    cache: ProducerDirectory
    _source_identity: tuple[int, int, int]
    artifacts: StorageLocation | _QualityDirectory
    phase: str
    amount: int
    _owner_pid: int
    _fds: dict[str, int]
    _control: socket.socket | None
    ticket: DirectChildScopeTicket | None
    pid: int
    pidfd: int
    _ram_run: RamRunBinding | None
    _ram_token: RamReservation | None
    _runtime: dict[str, object] | None
    _mount: dict[str, object] | None
    _end: str | None
    _results: dict[str, object] | None
    _teardown: str | None
    _result_files: list[dict[str, object]]
    _resource_snapshot: dict[str, object]
    _output: dict[str, bytes]
    _holder_wait: tuple[int, int, int]
    _quality_failure: str | None
    _output_complete: bool
    _stream_observations: dict[str, dict[str, object]]

    def __init__(self) -> None:
        self._operation_lock = threading.Lock()
        self._quality: SourceQualityProducer | None = None
        self.process_handle: ProducerHandle | None = None
        self._process_failure: str | None = None
        self._output_complete = True
        self._production_mounts: list[tuple[Path, int, int]] = []
        self._owned_directories: list[ProducerDirectory] = []
        self._write_scope: ScopeBinding | None = None
        self._write_scope_store: HeadlessWriteScopeStore | None = None
        self._scope_result: ScopeResult | None = None
        self._mounted_namespaces: dict[str, tuple[int, int]] = {}

    @classmethod
    def prepare_source_quality(
        cls,
        *,
        context: object,
        store: WorktreeLifecycleStore,
        scope_owner: SystemdDirectChildScopeOwner,
        runtime_layout: RuntimeLayout,
        registry: RepositoryRegistry | None = None,
        access: StorageAccess | None = None,
    ) -> SourceQualityProducer:
        """Runtime-owner bridge: one real guarded source operation, many steps.

        No productive principal, assignment, branch admission or arbitrary
        output root is accepted. The existing context supplies its real guard,
        source and original storage capability directly to this owner.
        """
        return SourceQualityProducer(
            context=context,
            store=store,
            scope_owner=scope_owner,
            runtime_layout=runtime_layout,
            registry=registry,
            access=access,
        )

    @contextlib.contextmanager
    def _operation(self, *, lifecycle_inputs: bool = True) -> Iterator[None]:
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        store = getattr(self, "store", None)
        context = (
            store.hold_owner_inputs()
            if lifecycle_inputs and type(store) is WorktreeLifecycleStore
            else contextlib.nullcontext()
        )
        with context:
            if not self._operation_lock.acquire(blocking=False):
                raise ProducerHold("producer_operation_active", self)
            try:
                yield
            finally:
                self._operation_lock.release()

    @classmethod
    def prepare(
        cls,
        store: WorktreeLifecycleStore,
        registry: RepositoryRegistry,
        access: StorageAccess,
        principals: PrincipalRegistry,
        *,
        scope_owner: SystemdDirectChildScopeOwner,
        runtime_layout: RuntimeLayout,
        project_id: str,
        principal_id: str,
        assignment_id: str,
        session_id: str,
        run_id: str,
        medium: str = "disk",
        declared_max_bytes: int | None = None,
        use_lease: UseLease | None = None,
        write_scope_store: HeadlessWriteScopeStore | None = None,
        write_scope: ScopeBinding | None = None,
    ) -> ProjectProducer:
        from the_hive.hive.principals import PrincipalRegistry
        from the_hive.hive.repositories import RepositoryRegistry, StorageAccess
        from the_hive.resource_cgroup import (
            SystemdDirectChildScopeOwner,
            require_cgroup_preflight,
        )
        from the_hive.worktree_lifecycle import (
            ram_request_bytes,
            WorktreeLifecycleStore,
        )

        if (
            type(scope_owner) is not SystemdDirectChildScopeOwner
            or type(principals) is not PrincipalRegistry
            or type(store) is not WorktreeLifecycleStore
            or type(access) is not StorageAccess
            or type(registry) is not RepositoryRegistry
        ):
            raise BoundedProcessError("producer_owner_invalid")
        if (
            principals._state is None
            or principals._state.physical_identity != store._state.physical_identity
        ):
            raise BoundedProcessError("producer_principal_state_mismatch")
        if medium not in {"disk", "ram"} or (
            medium == "disk" and declared_max_bytes is not None
        ):
            raise BoundedProcessError("producer_medium_invalid")
        amount = ram_request_bytes(declared_max_bytes) if medium == "ram" else 0
        if amount % os.sysconf("SC_PAGE_SIZE"):
            raise BoundedProcessError("producer_tmpfs_page_limit_unrepresentable")
        library, native = _producer_native_entry(runtime_layout)
        require_cgroup_preflight(scope_owner._adapter, scope_owner._profile)
        _producer_reference_visibility(require_mount_view=medium == "ram")
        access.revalidate()
        instance = cls()
        instance.store, instance.access, instance.principals = store, access, principals
        instance.layout, instance.scope_owner = runtime_layout, scope_owner
        instance._library, instance._native = library, native
        instance.amount, instance.phase = amount, "prepared"
        instance._owner_pid = os.getpid()
        instance._fds = {}
        instance._control = None
        instance.ticket = None
        instance.pid, instance.pidfd = -1, -1
        instance._ram_run = None
        instance._ram_token = None
        instance._runtime = None
        instance._mount = None
        instance._end = None
        instance._results = None
        instance._teardown = None
        instance._result_files = []
        if (write_scope_store is None) != (write_scope is None):
            raise BoundedProcessError("producer_write_scope_incomplete")
        if write_scope is not None:
            from the_hive.headless_write_scope import (
                HeadlessWriteScopeStore,
                ScopeBinding,
            )

            if (
                type(write_scope_store) is not HeadlessWriteScopeStore
                or type(write_scope) is not ScopeBinding
                or use_lease is None
                or write_scope.assignment_id != assignment_id
                or write_scope.worktree_path != use_lease.binding.canonical_source_path
                or write_scope.common_git_dir != use_lease.binding.git_common_directory
                or write_scope.repository_root != registry.get(project_id).local_root
                or write_scope_store.storage_registry is not registry
            ):
                raise BoundedProcessError("producer_write_scope_mismatch")
            write_scope_store.revalidate(
                write_scope,
                registry.get(project_id).local_root,
                provider_generation=write_scope.provider_generation,
            )
            instance._write_scope_store, instance._write_scope = (
                write_scope_store,
                write_scope,
            )
        # Reject disk pressure before recording a run or creating directories.
        disk_location = access.location("tmp/disk", object_id=run_id)
        _producer_disk_budget(disk_location.dir_fd, amount)
        instance.run = store.prepare_producer_run(
            registry,
            access,
            principals,
            project_id=project_id,
            principal_id=principal_id,
            assignment_id=assignment_id,
            session_id=session_id,
            run_id=run_id,
            medium=medium,
            now=int(time.time()),
            use_lease=use_lease,
        )
        try:
            instance.disk = _producer_directory(access, "tmp/disk", run_id)
            instance.scratch = (
                instance.disk
                if medium == "disk"
                else _producer_directory(access, "tmp/ram", run_id)
            )
            instance.artifacts = _producer_directory(access, "artifacts", run_id)
            from the_hive.producer_handle import ProducerDirectory

            instance.cache = ProducerDirectory.cache(access, instance.run.producer_id)
            instance._owned_directories.append(instance.cache)
            source = instance.run.binding.canonical_source_path
            instance._fds["source_pin"] = os.open(
                source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
            _producer_require_disk(instance._fds["source_pin"])
            instance._source_identity = (
                os.fstat(instance._fds["source_pin"]).st_dev,
                os.fstat(instance._fds["source_pin"]).st_ino,
                _producer_unique_mount_id(instance._fds["source_pin"]),
            )
            if instance.run.use_lease is None:
                instance._fds["common_pin"] = os.open(
                    instance.run.binding.git_common_directory,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                )
                instance._production_mounts.extend(
                    (
                        (source, instance._fds["source_pin"], 1),
                        (
                            instance.run.binding.git_common_directory,
                            instance._fds["common_pin"],
                            1,
                        ),
                    )
                )
            instance._production_mounts.append(
                (instance.cache.canonical_path, instance.cache.dir_fd, 0)
            )
            instance._resource_snapshot = _producer_resource_gate(instance.disk, amount)
            if medium == "ram":
                instance._ram_run = store.prepare_producer_ram(instance.run, access)
            return instance
        except Exception as exc:
            raise ProducerHold("producer_prepare_incomplete", instance) from exc

    def _revalidate_access(self) -> None:
        with self.store.hold_owner_inputs():
            self._revalidate_access_owned()

    def _revalidate_access_owned(self) -> None:
        if self._quality is not None:
            self._quality.revalidate_step(self)
            return
        from the_hive.worktree_lifecycle import ProducerRun
        from the_hive.hive.repositories import StorageLocation

        if type(self.run) is not ProducerRun:
            raise ProducerHold("producer_run_issuer_invalid", self)
        if os.getpid() != self._owner_pid:
            raise ProducerHold("producer_owner_process_changed", self)
        self.access.revalidate()
        if (
            self.principals._state is None
            or self.principals._state.physical_identity
            != self.store._state.physical_identity
        ):
            raise ProducerHold("producer_principal_state_mismatch", self)
        principal = self.principals.get(self.run.principal_id)
        if (
            principal.state != "active"
            or principal.version != self.run.principal_version
            or self.access.generation != self.run.registry_generation
            or self.access._common_key != self.run.common_git_key
            or self.access._binding.config_digest != self.run.registry_digest
        ):
            raise ProducerHold("producer_owner_binding_changed", self)
        from the_hive.producer_handle import ProducerDirectory

        for location in (self.disk, self.scratch, self.artifacts):
            original = (
                location.anchor if isinstance(location, ProducerDirectory) else location
            )
            if (
                not isinstance(original, StorageLocation)
                or original._access is not self.access
            ):
                raise ProducerHold("producer_original_access_required", self)
            location.revalidate()
        if "source_pin" in self._fds:
            held = os.fstat(self._fds["source_pin"])
            named = self.run.binding.canonical_source_path.stat(follow_symlinks=False)
            if (
                held.st_dev,
                held.st_ino,
                _producer_unique_mount_id(self._fds["source_pin"]),
            ) != self._source_identity or (named.st_dev, named.st_ino) != (
                self.run.binding.device,
                self.run.binding.inode,
            ):
                raise ProducerHold("producer_source_changed", self)
        for directory in self._owned_directories:
            directory.revalidate()
        validate_runtime_metadata(self.layout)

    def _admission_gate(self) -> None:
        from the_hive.resource_cgroup import require_cgroup_preflight

        self._revalidate_access()
        require_cgroup_preflight(self.scope_owner._adapter, self.scope_owner._profile)
        if self._quality is None:
            _producer_reference_visibility(require_mount_view=self.run.medium == "ram")
        _producer_resource_gate(self.disk, self.amount)
        if self._write_scope is not None:
            assert self._write_scope_store is not None
            self._write_scope_store.revalidate(
                self._write_scope,
                self._write_scope.repository_root,
                provider_generation=self._write_scope.provider_generation,
            )

    def _packet(self, expected: int, deadline_ns: int) -> int:
        from the_hive.runtime_layout import RUNTIME_PRODUCER_ABI

        if self._control is None:
            raise ProducerHold("producer_control_closed", self)
        self._control.settimeout(_owned_deadline(deadline_ns))
        fds = array("i")
        count = 2 + len(_PRODUCER_NAMESPACE_TYPES)
        raw, ancillary, flags, _ = self._control.recvmsg(
            17, socket.CMSG_SPACE(count * fds.itemsize), socket.MSG_CMSG_CLOEXEC
        )
        valid_rights = True
        try:
            for level, kind, data in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                    usable = len(data) - len(data) % fds.itemsize
                    fds.frombytes(data[:usable])
                    valid_rights &= usable == len(data)
                else:
                    valid_rights = False
            if len(raw) != 16 or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ProducerHold("producer_protocol_truncated", self)
            abi, phase, error, status = struct.unpack("=IIii", raw)
            if abi != RUNTIME_PRODUCER_ABI or phase != expected or error != 0:
                raise ProducerHold("producer_native_phase_failed", self)
            if phase == 2:
                if not valid_rights or len(ancillary) != 1 or len(fds) != count:
                    raise ProducerHold("producer_mount_descriptors_invalid", self)
                self._bind_mount_observation(fds)
                del fds[:2]
            elif ancillary:
                raise ProducerHold("producer_unexpected_descriptors", self)
            return status
        finally:
            _close_scratch_fds(*fds, suppress_errors=True)

    def _bind_mount_observation(self, fds: array[int]) -> None:
        if (
            self._mounted_namespaces
            or not stat.S_ISDIR(os.fstat(fds[0]).st_mode)
            or not stat.S_ISREG(os.fstat(fds[1]).st_mode)
            or _producer_require_disk(fds[1]) != 0x9FA0
        ):  # procfs
            raise ProducerHold("producer_mount_descriptors_invalid", self)
        namespaces = {}
        for kind, descriptor in zip(_PRODUCER_NAMESPACE_TYPES, fds[2:], strict=True):
            info = os.fstat(descriptor)
            if os.readlink(f"/proc/self/fd/{descriptor}") != f"{kind}:[{info.st_ino}]":
                raise ProducerHold("producer_namespace_descriptor_invalid", self)
            namespaces[kind] = (info.st_dev, info.st_ino)
        self._fds["mounted_root"], self._fds["mounted_info"] = fds[:2]
        self._mounted_namespaces = namespaces

    def _mounted_descriptors(self) -> tuple[int, int]:
        try:
            return self._fds["mounted_root"], self._fds["mounted_info"]
        except KeyError as exc:
            raise ProducerHold("producer_mount_observation_unavailable", self) from exc

    def _mounted_rows(self) -> dict[int, tuple[bytes, str, frozenset[str]]]:
        _, mountinfo = self._mounted_descriptors()
        os.lseek(mountinfo, 0, os.SEEK_SET)
        with os.fdopen(os.dup(mountinfo), "rb") as stream:
            return _private_scratch_mount_rows(stream.read(4 * 1024 * 1024 + 1))

    def _close_mount_observation(self) -> None:
        root = self._fds.pop("mounted_root", -1)
        mountinfo = self._fds.pop("mounted_info", -1)
        _close_scratch_fds(root, mountinfo)

    def _command(self, value: bytes) -> None:
        if self._control is None or self._control.send(value) != 1:
            raise ProducerHold("producer_control_failed", self)

    def _sole_holder(self) -> G5ScopeIdentity:
        self._revalidate_access()
        if self.ticket is None:
            raise ProducerHold("producer_scope_unbound", self)
        _scratch_pid_identity(self.pid, self.pidfd)
        return self.scope_owner.revalidate_sole_holder(self.ticket, self.pid)

    def _observe_mount(self) -> dict[str, object]:
        self._sole_holder()
        root, _ = self._mounted_descriptors()
        target = tmp = -1
        try:
            view = (
                self._quality is not None
                and self._quality._bindings[self.run.producer_id].view is not None
            )
            target_path = Path("/tmp") if view else self.scratch.canonical_path
            target = _open_scratch_directory(root, target_path)
            tmp = _open_scratch_directory(root, Path("/tmp"))
            one, two = os.fstat(target), os.fstat(tmp)
            if (one.st_dev, one.st_ino) != (two.st_dev, two.st_ino):
                raise ProducerHold("producer_tmp_backing_changed", self)
            namespace = self._mounted_namespaces["mnt"]
            own = os.stat("/proc/self/ns/mnt")
            if namespace == (own.st_dev, own.st_ino):
                raise ProducerHold("producer_namespace_not_private", self)
            rows = self._mounted_rows()
            for kind in ("user", "pid"):
                parent_ns = os.stat(f"/proc/self/ns/{kind}")
                if self._mounted_namespaces[kind] == (
                    parent_ns.st_dev,
                    parent_ns.st_ino,
                ):
                    raise ProducerHold("producer_isolation_namespace_missing", self)
            if view:
                assert self._quality is not None
                self._quality.observe_view_root(self, root, rows)
            if not view:
                self._verify_cgroup_mount(root, rows)
            for suffix in () if view else ("bus", "systemd/private"):
                name = f"run/user/{os.geteuid()}/{suffix}"
                descriptor = os.open(
                    name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root
                )
                try:
                    observed = os.fstat(descriptor)
                    expected = os.stat("/dev/null")
                    entry = rows.get(_scratch_fd_mount_id(descriptor))
                    if (
                        (observed.st_dev, observed.st_ino)
                        != (expected.st_dev, expected.st_ino)
                        or entry is None
                        or entry[0] != os.fsencode("/" + name)
                        or not {"ro", "nodev", "nosuid", "noexec"}.issubset(entry[2])
                    ):
                        raise ProducerHold("producer_manager_socket_not_masked", self)
                finally:
                    os.close(descriptor)
            mount_id, tmp_id = _scratch_fd_mount_id(target), _scratch_fd_mount_id(tmp)
            row = rows.get(tmp_id)
            if (
                row is None
                or row[0] != b"/tmp"
                or "propagating" in row[2]
                or not {"nodev", "nosuid", "noexec"}.issubset(row[2])
            ):
                raise ProducerHold("producer_mount_flags_invalid", self)
            fs = os.fstatvfs(target)
            if self.run.medium == "ram":
                target_row = rows.get(mount_id)
                if (
                    target_row is None
                    or target_row[0] != os.fsencode(target_path)
                    or row[1] != "tmpfs"
                    or target_row[1] != "tmpfs"
                    or not {"nodev", "nosuid", "noexec"}.issubset(target_row[2])
                    or "propagating" in target_row[2]
                    or fs.f_blocks * fs.f_frsize != self.amount
                    or fs.f_files != 65536
                ):
                    raise ProducerHold("producer_tmpfs_limit_invalid", self)
            else:
                backing = os.fstat(self.scratch.dir_fd)
                target_row = rows.get(mount_id)
                if (
                    row[1] in {"tmpfs", "ramfs"}
                    or (backing.st_dev, backing.st_ino) != (one.st_dev, one.st_ino)
                    or target_row is None
                    or target_row[0] != os.fsencode(target_path)
                    or "propagating" in target_row[2]
                    or not {"nodev", "nosuid", "noexec"}.issubset(target_row[2])
                ):
                    raise ProducerHold("producer_disk_backing_invalid", self)
            return {
                "namespace_device": namespace[0],
                "namespace_inode": namespace[1],
                "boot_id": _scratch_pid_identity(self.pid, self.pidfd)[1],
                "mount_id": _producer_unique_mount_id(target),
                "root_device": one.st_dev,
                "root_inode": one.st_ino,
                "max_bytes": self.amount,
                "max_inodes": fs.f_files,
                "filesystem": row[1],
                "options": ["nodev", "nosuid", "noexec"],
            }
        finally:
            for fd in (target, tmp):
                if fd >= 0:
                    os.close(fd)

    def _verify_cgroup_mount(
        self, root: int, rows: dict[int, tuple[bytes, str, frozenset[str]]]
    ) -> None:
        cgroup = b"/sys/fs/cgroup"
        paths = {path for path, _, _ in rows.values() if path.startswith(cgroup + b"/")}
        for path in paths | {cgroup}:
            # A read-only bind leaves the covered original in mountinfo. Check
            # the mount reached by the keeper's actual path, not the old row.
            descriptor = _open_scratch_directory(root, Path(os.fsdecode(path)))
            try:
                entry = rows.get(_scratch_fd_mount_id(descriptor))
                if (
                    entry is None
                    or entry[0] != path
                    or entry[1] != "cgroup2"
                    or not {"ro", "nodev", "nosuid", "noexec"}.issubset(entry[2])
                ):
                    raise ProducerHold("producer_cgroup_filesystem_writable", self)
            finally:
                os.close(descriptor)

    def revalidate_held_start(self) -> dict[str, object]:
        if self.phase != "mounted_held" or self._mount != self._observe_mount():
            raise ProducerHold("producer_held_start_invalid", self)
        scope = self._sole_holder()
        start, boot = _scratch_pid_identity(self.pid, self.pidfd)
        pidfd = os.fstat(self.pidfd)
        result: dict[str, object] = {
            "producer_id": self.run.producer_id,
            "holder_pid": self.pid,
            "holder_start_ticks": start,
            "boot_id": boot,
            "pidfd_device": pidfd.st_dev,
            "pidfd_inode": pidfd.st_ino,
            "scope": asdict(scope),
            "mount": self._mount,
            "runtime_manifest": self.layout.manifest_digest,
            "helper": self.layout.spawn_helper_digest,
            "launch_sha256": self._launch_digest,
            "storage": {
                name: {
                    "path": str(location.canonical_path),
                    "device": os.fstat(location.dir_fd).st_dev,
                    "inode": os.fstat(location.dir_fd).st_ino,
                    "mount_id": _producer_unique_mount_id(location.dir_fd),
                }
                for name, location in (
                    ("disk", self.disk),
                    ("scratch", self.scratch),
                    ("artifacts", self.artifacts),
                )
            },
        }
        if self._quality is None and self._write_scope is not None:
            result["write_scope"] = {
                "attestation_id": self._write_scope.attestation_id,
                "assignment_id": self._write_scope.assignment_id,
                "binding_sha256": _owned_observation(
                    "producer_write_scope",
                    {
                        key: str(value) if isinstance(value, Path) else value
                        for key, value in asdict(self._write_scope).items()
                    },
                ).sha256,
            }
        if self._quality is None and self._production_mounts:
            if (
                self.process_handle is not None
                and self.process_handle.transport == "pty"
            ):
                peer = fcntl.ioctl(
                    self._fds["pty_master"],
                    getattr(termios, "TIOCGPTPEER", 0x5441),
                    os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC,
                )
                try:
                    observed = os.fstat(peer)
                    expected = self._transport_endpoints["pty_pin"]
                    if (
                        observed.st_dev,
                        observed.st_ino,
                        observed.st_rdev,
                        _scratch_fd_mount_id(peer),
                    ) != (
                        expected["device"],
                        expected["inode"],
                        expected["rdev"],
                        expected["mount_id"],
                    ):
                        raise ProducerHold("producer_pty_peer_changed", self)
                finally:
                    os.close(peer)
            result["transport"] = {
                "version": 1,
                "kind": self.process_handle.transport
                if self.process_handle is not None
                else "pipes",
                "endpoints": self._transport_endpoints,
                "mounts": self._observe_production_mounts(),
            }
        if self._quality is not None:
            result["quality_mounts"] = self._quality.observe_output_mounts(self)
            result["job_inputs"] = self._quality._bindings[self.run.producer_id].digest
        return result

    def _ram_identity(self) -> RamRuntimeIdentity:
        from the_hive.worktree_lifecycle import RamRuntimeIdentity

        scope = self._sole_holder()
        return RamRuntimeIdentity(
            "owned_direct_child",
            self.run.producer_id,
            scope.invocation_id,
            scope.device,
            scope.inode,
            _scratch_pid_identity(self.pid, self.pidfd)[1],
        )

    def _ram_mounted(self) -> RamMountIdentity:
        from the_hive.worktree_lifecycle import RamMountIdentity

        if self._mount is None:
            raise ProducerHold("producer_mount_unbound", self)
        mount = self._mount
        return RamMountIdentity(
            cast(int, mount["namespace_device"]),
            cast(int, mount["namespace_inode"]),
            cast(str, mount["boot_id"]),
            cast(int, mount["mount_id"]),
            cast(int, mount["root_device"]),
            cast(int, mount["root_inode"]),
            cast(int, mount["max_bytes"]),
            cast(int, mount["max_inodes"]),
            cast(str, mount["filesystem"]),
            tuple(cast(list[str], mount["options"])),
        )

    def _check_ram_mount(self) -> None:
        self.revalidate_held_start()
        _producer_resource_gate(self.disk, self.amount)

    def run_process(
        self,
        argv: Sequence[str],
        environment: dict[str, str],
        *,
        stdin: bytes = b"",
        timeout_seconds: float | None = 60,
        stdout_limit: int = DEFAULT_STDOUT_LIMIT,
        stderr_limit: int = DEFAULT_STDERR_LIMIT,
    ) -> BoundedProcessResult:
        with self._operation():
            return self._run_process(
                argv,
                environment,
                stdin=stdin,
                timeout_seconds=timeout_seconds,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
            )

    def _run_process(
        self,
        argv: Sequence[str],
        environment: dict[str, str],
        *,
        stdin: bytes,
        timeout_seconds: float | None,
        stdout_limit: int,
        stderr_limit: int,
    ) -> BoundedProcessResult:
        """One consumer; result means family wait+EOF, NOT budget release.

        Executables/cwd are on the registered SSD. /tmp is private for every
        descendant even when an MCP tool deletes all environment variables.
        persist_results and finish must follow before closing the original access.
        """
        from the_hive.worktree_lifecycle import (
            RamAdmissionEvidence,
            RamMountEvidence,
            _RAM_PROOF_SEAL,
            _producer_payload,
            _quality_step_payload,
            ProducerRun,
            WorktreeLifecycleStore,
        )

        if type(self.store) is not WorktreeLifecycleStore:
            raise ProducerHold("producer_owner_invalid", self)
        if (
            self.phase != "prepared"
            or not argv
            or not all(isinstance(a, str) and "\0" not in a for a in argv)
            or not Path(argv[0]).is_absolute()
            or type(stdin) is not bytes
            or isinstance(timeout_seconds, bool)
            or (timeout_seconds is None and self.process_handle is None)
            or (
                timeout_seconds is not None
                and not 0
                < timeout_seconds
                <= (604800 if self.process_handle is not None else 3600)
            )
            or type(stdout_limit) is not int
            or type(stderr_limit) is not int
            or not 0 < stdout_limit <= 16 * 1024 * 1024
            or not 0 < stderr_limit <= 16 * 1024 * 1024
        ):
            raise ProducerHold("producer_request_invalid", self)
        if any(
            not isinstance(k, str)
            or not k
            or "=" in k
            or "\0" in k
            or not isinstance(v, str)
            or "\0" in v
            for k, v in environment.items()
        ):
            raise ProducerHold("producer_environment_invalid", self)
        self._admission_gate()
        self.phase = "starting"
        run_deadline = (
            2**63 - 1 - 120_000_000_000
            if timeout_seconds is None
            else time.monotonic_ns() + int(timeout_seconds * 1_000_000_000)
        )
        self._deadline = run_deadline + 120_000_000_000
        start_deadline = min(run_deadline, time.monotonic_ns() + 60_000_000_000)
        if self._quality is not None:
            self._quality.validate_command(self, argv)
        executable = os.open(argv[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self._fds["executable"] = executable
        info = os.fstat(executable)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o022
            or not info.st_mode & 0o111
            or info.st_uid not in {0, os.geteuid()}
            or self._quality is not None
            and info.st_nlink != 1
        ):
            raise ProducerHold("producer_executable_untrusted", self)
        _producer_require_disk(executable)
        digest = _digest_descriptor(executable)
        self._executable_identity = (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        self._executable_digest = digest
        self._verify_executable()
        self._launch_digest = _owned_observation(
            "producer_launch",
            {
                "executable_sha256": digest,
                "argv_sha256": hashlib.sha256(
                    json.dumps(list(argv)).encode()
                ).hexdigest(),
                "producer_id": self.run.producer_id,
            },
        ).sha256
        self.start_reservation = OwnedStartReservation(
            _owned_observation(
                "producer_prepared",
                _producer_payload(self.run)
                if isinstance(self.run, ProducerRun)
                else _quality_step_payload(self.run),
            ).sha256,
            self.run.producer_id,
            self,
        )
        if self.run.medium == "ram":
            if self._ram_run is None or not isinstance(self.run, ProducerRun):
                raise ProducerHold("producer_ram_intent_missing", self)
            admission = RamAdmissionEvidence(
                self._ram_run,
                self.run.producer_id,
                _owned_observation("producer_resource", self._resource_snapshot).sha256,
                _owned_observation(
                    "producer_capability",
                    {
                        "manifest": self.layout.manifest_digest,
                        "helper": self.layout.spawn_helper_digest,
                        "abi": 4,
                    },
                ).sha256,
                self.run.registry_generation[7:],
                _seal=_RAM_PROOF_SEAL,
                _revalidate=self._admission_gate,
            )
            # Before clone, before mount, before any user code. Host commits first.
            self._ram_token = self.store.reserve_ram_scratch(
                self._ram_run,
                admission,
                declared_max_bytes=self.amount,
                now=int(time.time()),
            )
        child_fds: list[int] = []
        peer: socket.socket | None = None
        try:
            self.ticket = self.scope_owner.prepare()
            group_fd = self.scope_owner.take_cgroup_fd_once(self.ticket)
            self._fds["cgroup"] = group_fd
            self._control, peer = socket.socketpair(
                socket.AF_UNIX, socket.SOCK_SEQPACKET
            )
            for name, direction in (
                ("stdin", "write"),
                ("stdout", "read"),
                ("stderr", "read"),
                ("exec", "read"),
            ):
                first, second = os.pipe2(os.O_CLOEXEC)
                self._fds[name] = second if direction == "write" else first
                child_fds.append(first if direction == "write" else second)
            terminal = -1
            if (
                self.process_handle is not None
                and self.process_handle.transport == "pty"
            ):
                master, terminal = os.openpty()
                os.set_inheritable(master, False)
                os.set_inheritable(terminal, False)
                self._fds["pty_master"] = master
                self._fds["pty_pin"] = os.dup(terminal)
                fcntl.ioctl(
                    master,
                    termios.TIOCSWINSZ,
                    struct.pack(
                        "HHHH",
                        self.process_handle.rows,
                        self.process_handle.columns,
                        0,
                        0,
                    ),
                )
                for name in ("stdin", "stdout"):
                    os.close(self._fds[name])
                    self._fds[name] = os.dup(master)
                child_fds.append(terminal)
            self._transport_endpoints = {
                name: {
                    "device": os.fstat(fd).st_dev,
                    "inode": os.fstat(fd).st_ino,
                    "rdev": os.fstat(fd).st_rdev,
                    "mount_id": _scratch_fd_mount_id(fd),
                }
                for name, fd in self._fds.items()
                if name in {"stdin", "stdout", "stderr", "pty_pin"}
            }
            # A slave pin would prevent actual PTY EOF. Its identity is saved;
            # parent closes it immediately after the native keeper duplicated it.
            cwd = (
                os.dup(self._quality._authority.source_fd)
                if self._quality is not None
                else os.open(
                    self.run.binding.canonical_source_path,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                )
            )
            self._fds["cwd"] = cwd
            if (os.fstat(cwd).st_dev, os.fstat(cwd).st_ino) != (
                self.run.binding.device,
                self.run.binding.inode,
            ):
                raise ProducerHold("producer_cwd_changed", self)
            env = {**environment, "TMPDIR": "/tmp", "TMP": "/tmp", "TEMP": "/tmp"}
            if self._quality is None and hasattr(self, "cache"):
                env.update(self.cache_environment())
            if self._quality is not None:
                env.update(self._quality.cache_environment())
                if (
                    self._quality._bindings[self.run.producer_id].view is not None
                    and self._quality._bindings[self.run.producer_id].formatter is None
                ):
                    env["HOME"] = "/tmp/home"
                    env["PYTHONDONTWRITEBYTECODE"] = "1"
            args_bytes = tuple(os.fsencode(a) for a in argv)
            env_bytes = tuple(os.fsencode(f"{k}={v}") for k, v in env.items())
            args_array = (ctypes.c_char_p * (len(args_bytes) + 1))(*args_bytes, None)
            env_array = (ctypes.c_char_p * (len(env_bytes) + 1))(*env_bytes, None)
            native_args = _ProducerNativeArgs(
                group_fd,
                executable,
                cwd,
                self.scratch.dir_fd,
                *child_fds[:3],
                peer.fileno(),
                child_fds[3],
                int(self.run.medium == "ram"),
                self.amount,
                self._deadline,
                run_deadline,
                os.fsencode(self.scratch.canonical_path),
                args_array,
                env_array,
            )
            native_args.terminal_fd = terminal
            if self._quality is not None:
                self._quality.bind_native_outputs(self, native_args)
            else:
                self._bind_production_mounts(native_args)
            native_result = _OwnedNativeResult(-1, -1)
            status = self._native(
                ctypes.byref(native_result), ctypes.byref(native_args)
            )
            self.pid, self.pidfd = native_result.pid, native_result.pidfd
            if status or self.pid <= 0 or self.pidfd < 0:
                raise ProducerHold("producer_native_start_unavailable", self)
            for fd in child_fds:
                os.close(fd)
            child_fds.clear()
            if "pty_pin" in self._fds:
                os.close(self._fds.pop("pty_pin"))
            peer.close()
            peer = None
            self._packet(1, start_deadline)
            self.scope_owner.release_after_attach(self.ticket, self.pid)
            self._sole_holder()
            self._admission_gate()
            if self.run.medium == "ram" and os.listdir(self.scratch.dir_fd):
                raise ProducerHold("producer_ram_target_not_empty", self)
            target_stat = os.fstat(self.scratch.dir_fd)
            empty_receipt = _owned_observation(
                "producer_target_before_mount",
                {
                    "device": target_stat.st_dev,
                    "inode": target_stat.st_ino,
                    "run": self.run.producer_id,
                    "medium": self.run.medium,
                },
            ).sha256
            # From this point even an ambiguous control failure may own RAM.
            # Never kill the keeper merely because our local operation failed.
            self._mount_requested = True
            self._command(b"M")
            self._packet(2, start_deadline)
            self.phase = "mounted_held"
            self._mount = self._observe_mount()
            self._runtime = self.revalidate_held_start()
            if self._ram_token is not None:
                self._ram_token = self.store.bind_ram_runtime_and_mount(
                    self._ram_token,
                    RamMountEvidence(
                        self._ram_token,
                        self._ram_identity(),
                        self._ram_mounted(),
                        empty_receipt,
                        _seal=_RAM_PROOF_SEAL,
                        _revalidate=self._check_ram_mount,
                    ),
                    now=int(time.time()),
                )
            # Scope journal precedes host/local locks; no reverse acquisition.
            with self._write_scope_guard():
                ack = self.store.bind_producer_start(self.run, self)
            scope = self._sole_holder()
            pidfd = os.fstat(self.pidfd)
            child = OwnedChildIdentity(
                self.run.producer_id,
                os.getpid(),
                self.pid,
                pidfd.st_dev,
                pidfd.st_ino,
                scope,
                self._launch_digest,
            )
            self.execution_binding = OwnedExecutionBinding(
                self.start_reservation,
                child,
                self.run.producer_id,
                ack,
                self.run.producer_id,
            )
            # Both durable acknowledgements returned. There is no earlier X path.
            with self._write_scope_guard():
                self.store.release_producer_exec(self.run, self)
            if self.process_handle is not None:
                return self._consume_live(
                    stdin, run_deadline, stdout_limit, stderr_limit
                )
            return self._consume(stdin, run_deadline, stdout_limit, stderr_limit)
        except Exception as exc:
            # Preserve the exact handles and ledger; a failure is never a refund.
            if self.phase == "running":
                # Native PID-namespace init cancels only its descendants and
                # retains its mounted scratch, even when this message is lost.
                with contextlib.suppress(OSError, ProducerHold):
                    self._command(b"C")
            if (
                self.pidfd >= 0
                and self.ticket is not None
                and not getattr(self, "_mount_requested", False)
            ):
                try:
                    self.scope_owner.abort(self.ticket)
                except Exception:
                    pass
            raise ProducerHold("producer_run_held_for_recovery", self) from exc
        finally:
            for fd in child_fds:
                os.close(fd)
            if peer is not None:
                peer.close()

    def _release_user_exec_locked(self) -> None:
        """Only the lifecycle owner calls this while holding its ordered locks."""
        self._check_ram_mount()
        self._verify_executable()

        def release() -> None:
            self._command(b"X")
            self.phase = "running"

        if self.process_handle is None:
            release()
        else:
            self.process_handle._release_exec(release)

    def _consume(
        self, stdin: bytes, deadline: int, stdout_limit: int, stderr_limit: int
    ) -> BoundedProcessResult:
        if self._control is None:
            raise ProducerHold("producer_control_closed", self)
        buffers = {"stdout": bytearray(), "stderr": bytearray(), "exec": bytearray()}
        limits = {"stdout": stdout_limit, "stderr": stderr_limit, "exec": 4}
        hashes = {name: hashlib.sha256() for name in buffers}
        counts = dict.fromkeys(buffers, 0)
        cancelled = False

        def cancel_quality(code: str) -> None:
            nonlocal cancelled
            assert self._quality is not None
            if not cancelled:
                # Persist abort before relaxing guard revalidation FOR ENDING
                # ONLY. The lifecycle row disallows any further bind/X.
                self._quality.abort(code)
                self._quality_failure = code
                self._command(b"C")
                cancelled = True

        offset = 0
        status: int | None = None
        with selectors.DefaultSelector() as selector:
            for name in ("stdin", "stdout", "stderr", "exec"):
                os.set_blocking(self._fds[name], False)
                selector.register(
                    self._fds[name],
                    selectors.EVENT_WRITE if name == "stdin" else selectors.EVENT_READ,
                    name,
                )
            selector.register(self._control, selectors.EVENT_READ, "control")
            while selector.get_map():
                if self._quality is not None and not cancelled:
                    if time.monotonic_ns() >= deadline:
                        cancel_quality("quality_timeout")
                    else:
                        try:
                            self._quality.monitor_step(self)
                        except Exception:
                            cancel_quality("quality_authority_or_capability_lost")
                effective_deadline = self._deadline if cancelled else deadline
                duration = _owned_deadline(effective_deadline)
                events = selector.select(
                    min(duration, 0.25) if self._quality is not None else duration
                )
                if not events:
                    if self._quality is not None:
                        continue
                    raise ProducerHold("producer_run_timeout", self)
                for key, _ in events:
                    name = key.data
                    if name == "control":
                        status = self._packet(3, effective_deadline)
                        selector.unregister(key.fileobj)
                        continue
                    if name == "stdin":
                        try:
                            if offset < len(stdin):
                                offset += os.write(
                                    key.fd, stdin[offset : offset + 65536]
                                )
                            if offset < len(stdin):
                                continue
                        except BrokenPipeError:
                            pass
                        except BlockingIOError:
                            continue
                    else:
                        try:
                            chunk = os.read(key.fd, 65536)
                        except BlockingIOError:
                            continue
                        if chunk:
                            hashes[name].update(chunk)
                            counts[name] += len(chunk)
                            available = max(0, limits[name] - len(buffers[name]))
                            buffers[name].extend(chunk[:available])
                            if counts[name] > limits[name]:
                                if self._quality is None:
                                    raise ProducerHold("producer_output_limit", self)
                                self._output_complete = False
                                cancel_quality("quality_output_limit")
                            continue
                    selector.unregister(key.fd)
                    os.close(self._fds.pop(name))
        if status is None:
            raise ProducerHold("producer_family_wait_missing", self)
        if self._quality is not None:
            if buffers["exec"] and self._quality_failure is None:
                self._quality.abort("quality_exec_failed")
                self._quality_failure = "quality_exec_failed"
            self._stream_observations = {
                name: {
                    "bytes": counts[name],
                    "sha256": hashes[name].hexdigest(),
                    "saved_bytes": len(buffers[name]),
                }
                for name in buffers
            }
        self._sole_holder()
        if self._mount != self._observe_mount():
            raise ProducerHold("producer_end_mount_changed", self)
        self._output = {k: bytes(v) for k, v in buffers.items()}
        self._end = _owned_observation(
            "producer_family_wait_and_eof",
            {
                "runtime": self._runtime,
                "wait_status": status,
                "stdout_eof_sha256": hashlib.sha256(self._output["stdout"]).hexdigest(),
                "stderr_eof_sha256": hashlib.sha256(self._output["stderr"]).hexdigest(),
                "exec_error_sha256": hashlib.sha256(self._output["exec"]).hexdigest(),
                "kernel_protocol": "pid_namespace_init_wait4_ECHILD",
                "scope": asdict(self._sole_holder()),
            },
        ).sha256
        self.phase = "family_ended"
        return BoundedProcessResult(
            os.waitstatus_to_exitcode(status),
            self._output["stdout"].decode("utf-8", errors="replace"),
            self._output["stderr"].decode("utf-8", errors="replace"),
        )

    def start(
        self,
        argv: Sequence[str],
        environment: Mapping[str, str],
        *,
        transport: str = "pipes",
        stdin: bytes = b"",
        timeout_seconds: float | None = None,
        rows: int = 24,
        columns: int = 80,
        stdout_limit: int = 16 * 1024 * 1024,
        stderr_limit: int = 16 * 1024 * 1024,
        startup_timeout_seconds: float = 60,
        _execution_borrow: _ExecutionInputBorrow | None = None,
    ) -> ProducerHandle:
        """Return a live handle only after durable bind + X; never replace its owner."""
        from the_hive.producer_handle import ProducerHandle, ProducerDirectory
        from the_hive.hive.lifecycle_owner import _ExecutionInputBorrow
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        handle = None
        try:
            with self._operation():
                if (
                    self._quality is not None
                    or self.phase != "prepared"
                    or self.process_handle is not None
                ):
                    raise ProducerHold("producer_start_conflict", self)
                if (
                    isinstance(startup_timeout_seconds, bool)
                    or not 0 < startup_timeout_seconds <= 120
                ):
                    raise ValueError("invalid startup timeout")
                if (
                    transport not in {"pipes", "pty"}
                    or type(stdin) is not bytes
                    or len(stdin) > 1024 * 1024
                    or any(
                        type(value) is not int or not 1 <= value <= 65535
                        for value in (rows, columns)
                    )
                ):
                    raise ValueError("invalid producer transport or initial input")
                if type(self.store) is not WorktreeLifecycleStore:
                    raise ProducerHold("producer_owner_invalid", self)
                coordinator = self.store._coordinator()
                if _execution_borrow is not None:
                    if type(_execution_borrow) is not _ExecutionInputBorrow:
                        raise ProducerHold("producer_owner_invalid", self)
                    _execution_borrow.validate_for_producer(coordinator, self.access)
                if self.run.medium == "disk":
                    from the_hive.hive.repositories import StorageLocation

                    if not isinstance(self.disk, StorageLocation):
                        raise ProducerHold("producer_disk_owner_invalid", self)
                    root = ProducerDirectory.from_location(self.disk)
                    self._owned_directories.append(root)
                    scratch = root.child("scratch")
                    self.scratch = scratch
                    self._owned_directories.append(scratch)
                handle = ProducerHandle(
                    self, transport=transport, rows=rows, columns=columns
                )
                try:
                    handle._execution_borrow = (
                        _execution_borrow
                        or _ExecutionInputBorrow(coordinator, self.access)
                    )
                except BaseException:
                    wake_fds = (handle._wake_read, handle._wake_write)
                    handle._wake_read = handle._wake_write = -1
                    _close_scratch_fds(*wake_fds, suppress_errors=True)
                    raise
                self.process_handle = handle
            return handle._start(
                tuple(argv),
                dict(environment),
                stdin=stdin,
                timeout_seconds=timeout_seconds,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
                startup_timeout_seconds=startup_timeout_seconds,
            )
        except BaseException:
            if handle is not None and (
                handle._thread is None or handle._thread.ident is None
            ):
                # No worker owns the loan; a failed argument conversion or
                # thread start still releases all original-thread resources.
                try:
                    if handle._execution_borrow is not None:
                        handle._execution_borrow.collect()
                except BaseException:
                    pass
                fds = (handle._wake_read, handle._wake_write)
                handle._wake_read = handle._wake_write = -1
                _close_scratch_fds(*fds, suppress_errors=True)
            raise

    def cache_environment(self) -> dict[str, str]:
        self.cache.revalidate()
        return {
            "XDG_CACHE_HOME": str(self.cache.canonical_path),
            "PYTHONPYCACHEPREFIX": str(self.cache.canonical_path / "pycache"),
            "MYPY_CACHE_DIR": str(self.cache.canonical_path / "mypy"),
        }

    @contextlib.contextmanager
    def _write_scope_guard(self) -> Iterator[None]:
        if self._write_scope is None:
            yield
        else:
            assert self._write_scope_store is not None
            with self._write_scope_store.producer_guard(self._write_scope):
                yield

    def _bind_production_mounts(self, args: _ProducerNativeArgs) -> None:
        args.bind_count = len(self._production_mounts)
        args.bind_source_fds = (ctypes.c_int * 16)(
            *(fd for _path, fd, _flags in self._production_mounts)
        )
        args.bind_target_fds = (ctypes.c_int * 16)(
            *(fd for _path, fd, _flags in self._production_mounts)
        )
        args.bind_paths = (ctypes.c_char_p * 16)(
            *(os.fsencode(path) for path, _fd, _flags in self._production_mounts)
        )
        args.bind_flags = (ctypes.c_int * 16)(
            *(flags for _path, _fd, flags in self._production_mounts)
        )
        if self._production_mounts:
            args.quality_cwd = os.fsencode(self.run.binding.canonical_source_path)

    def _observe_production_mounts(self) -> list[dict[str, object]]:
        root, _ = self._mounted_descriptors()
        rows = self._mounted_rows()
        observed = []
        for path, original, readonly in self._production_mounts:
            fd = _open_scratch_directory(root, path)
            try:
                info, expected = os.fstat(fd), os.fstat(original)
                named = path.lstat()
                entry = rows.get(_scratch_fd_mount_id(fd))
                flags = {"nodev", "nosuid", "noexec"} | ({"ro"} if readonly else set())
                if (
                    (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino)
                    or (named.st_dev, named.st_ino)
                    != (expected.st_dev, expected.st_ino)
                    or entry is None
                    or entry[0] != os.fsencode(path)
                    or not flags.issubset(entry[2])
                    or "propagating" in entry[2]
                    or entry[1] in {"tmpfs", "ramfs"}
                ):
                    raise ProducerHold("producer_cache_or_source_mount_changed", self)
                observed.append(
                    {
                        "path": str(path),
                        "device": info.st_dev,
                        "inode": info.st_ino,
                        "mount_id": _producer_unique_mount_id(fd),
                        "readonly": bool(readonly),
                    }
                )
            finally:
                os.close(fd)
        return observed

    def _consume_live(
        self, stdin: bytes, deadline: int, stdout_limit: int, stderr_limit: int
    ) -> BoundedProcessResult:
        from the_hive.producer_handle import consume_live

        return consume_live(self, stdin, deadline, stdout_limit, stderr_limit)

    def _verify_executable(self) -> None:
        fd = self._fds["executable"]
        info = os.fstat(fd)
        if (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        ) != self._executable_identity or _digest_descriptor(
            fd
        ) != self._executable_digest:
            raise ProducerHold("producer_executable_changed", self)

    def _save_file(self, directory: int, name: str, data: bytes, relative: str) -> None:
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory,
        )
        try:
            offset = 0
            while offset < len(data):
                offset += os.write(fd, data[offset : offset + 65536])
            os.fsync(fd)
            info = os.fstat(fd)
            self._result_files.append(
                {
                    "path": relative,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "device": info.st_dev,
                    "inode": info.st_ino,
                }
            )
        finally:
            os.close(fd)

    def output_bytes(self, channel: str) -> bytes:
        if channel not in {"stdout", "stderr"} or self.phase not in {
            "family_ended",
            "results_durable",
            "teardown_claimed",
            "unmounted",
            "ended",
        }:
            raise ProducerHold("producer_output_not_complete", self)
        return self._output[channel]

    def _copy_scratch(
        self, source: int, destination: int, prefix: str, budget: list[int]
    ) -> None:
        source_mount = _producer_unique_mount_id(source)
        resources = _producer_disk_budget(destination)
        for name in _scratch_directory_entries(source):
            self._copied_nodes = getattr(self, "_copied_nodes", 0) + 1
            if (
                self._copied_nodes > cast(int, resources["node_limit"])
                or len(prefix.split("/")) > _PRODUCER_TREE_MAX_DEPTH
            ):
                raise ProducerHold("producer_result_tree_limit", self)
            info = os.stat(name, dir_fd=source, follow_symlinks=False)
            relative = prefix + "/" + name
            if stat.S_ISDIR(info.st_mode):
                child = output = -1
                failed = False
                try:
                    child = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=source,
                    )
                    opened = os.fstat(child)
                    if (
                        self._quality is not None
                        and prefix == "scratch"
                        and name == "quality-cache"
                    ):
                        self._quality.verify_cache_copy_boundary(self, child)
                        continue  # The exact mount is persisted independently below.
                    if (opened.st_dev, opened.st_ino) != (
                        info.st_dev,
                        info.st_ino,
                    ) or _producer_unique_mount_id(child) != source_mount:
                        raise ProducerHold("producer_result_directory_changed", self)
                    os.mkdir(name, 0o700, dir_fd=destination)
                    output = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=destination,
                    )
                    self._copy_scratch(child, output, relative, budget)
                    os.fsync(output)
                except BaseException:
                    failed = True
                    raise
                finally:
                    descriptors = (child, output)
                    child = output = -1
                    _close_scratch_fds(*descriptors, suppress_errors=failed)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                fd = out = -1
                failed = False
                try:
                    fd = os.open(
                        name,
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                        dir_fd=source,
                    )
                    if (
                        os.fstat(fd) != info
                        or _producer_unique_mount_id(fd) != source_mount
                    ):
                        raise ProducerHold("producer_result_source_changed", self)
                    budget[0] -= info.st_size
                    if budget[0] < 0:
                        raise ProducerHold("producer_result_disk_budget", self)
                    out = os.open(
                        name,
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | os.O_NOFOLLOW
                        | os.O_CLOEXEC,
                        0o600,
                        dir_fd=destination,
                    )
                    digest, copied = hashlib.sha256(), 0
                    while chunk := os.read(fd, 65536):
                        digest.update(chunk)
                        copied += len(chunk)
                        if copied > info.st_size:
                            raise ProducerHold("producer_result_source_changed", self)
                        view = memoryview(chunk)
                        while view:
                            written = os.write(out, view)
                            if written <= 0:
                                raise ProducerHold("producer_result_short_write", self)
                            view = view[written:]
                    after = os.fstat(fd)
                    if (
                        info.st_dev,
                        info.st_ino,
                        info.st_size,
                        info.st_mtime_ns,
                        info.st_ctime_ns,
                    ) != (
                        after.st_dev,
                        after.st_ino,
                        after.st_size,
                        after.st_mtime_ns,
                        after.st_ctime_ns,
                    ) or copied != info.st_size:
                        raise ProducerHold("producer_result_source_changed", self)
                    os.fsync(out)
                    saved = os.fstat(out)
                    self._result_files.append(
                        {
                            "path": relative,
                            "size": copied,
                            "sha256": digest.hexdigest(),
                            "device": saved.st_dev,
                            "inode": saved.st_ino,
                        }
                    )
                except BaseException:
                    failed = True
                    raise
                finally:
                    descriptors = (fd, out)
                    fd = out = -1
                    _close_scratch_fds(*descriptors, suppress_errors=failed)
            else:
                # No traversal of symlinks, sockets, devices or externally linked data.
                raise ProducerHold("producer_result_reference_unresolved", self)
        os.fsync(destination)
        if (
            _producer_unique_mount_id(source) != source_mount
            or _producer_unique_mount_id(destination) != resources["mount"]
        ):
            raise ProducerHold("producer_result_filesystem_changed", self)
        if _producer_disk_budget(destination)["mount"] != resources["mount"]:
            raise ProducerHold("producer_result_filesystem_changed", self)

    def persist_results(self) -> dict[str, object]:
        with self._operation():
            return self._persist_results()

    def _persist_results(self) -> dict[str, object]:
        """Copy the whole scratch tree plus bounded outputs before mount teardown.

        This conservative default avoids claiming that undiscovered files were
        disposable. Special files or changing sources remain a recovery HOLD.
        """
        if self.phase != "family_ended" or self._mount != self._observe_mount():
            raise ProducerHold("producer_results_not_ready", self)
        budget = [
            cast(
                int,
                _producer_disk_budget(self.artifacts.dir_fd)["remaining_disk_bytes"],
            )
        ]
        self._assert_no_foreign_holders()
        for name in ("stdout", "stderr"):
            budget[0] -= len(self._output[name])
            if budget[0] < 0:
                raise ProducerHold("producer_result_disk_budget", self)
            self._save_file(
                self.artifacts.dir_fd, name + ".bin", self._output[name], name + ".bin"
            )
        root, _ = self._mounted_descriptors()
        source = destination = -1
        failed = False
        try:
            view = (
                self._quality is not None
                and self._quality._bindings[self.run.producer_id].view is not None
            )
            source = _open_scratch_directory(
                root, Path("/tmp") if view else self.scratch.canonical_path
            )
            os.mkdir("scratch", 0o700, dir_fd=self.artifacts.dir_fd)
            destination = os.open(
                "scratch",
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self.artifacts.dir_fd,
            )
            self._copy_scratch(source, destination, "scratch", budget)
        except BaseException:
            failed = True
            raise
        finally:
            _close_scratch_fds(destination, source, suppress_errors=failed)
        if self._quality is not None:
            self._quality.persist_output_mounts(self, budget)
        if self._quality is None and self._write_scope is not None:
            assert self._write_scope_store is not None
            if self._scope_result is None:
                self._scope_result = self._write_scope_store.finalize(self._write_scope)
                self._save_file(
                    self.artifacts.dir_fd,
                    "write-scope.json",
                    json.dumps(asdict(self._scope_result), sort_keys=True).encode(),
                    "write-scope.json",
                )
            if not self._scope_result.ok:
                raise ProducerHold("producer_write_scope_violation_retained", self)
        if self._quality is None and self.process_handle is not None:
            self._save_file(
                self.artifacts.dir_fd,
                "transport-outcome.json",
                json.dumps(
                    {
                        "failure": self._process_failure,
                        "output_complete": self._output_complete,
                        "input_bytes": self.process_handle._input_count,
                        "input_sha256": self.process_handle._input_hash.hexdigest(),
                        "streams": self._stream_observations,
                    },
                    sort_keys=True,
                ).encode(),
                "transport-outcome.json",
            )
        manifest = json.dumps(
            {
                "producer": self.run.producer_id,
                "end": self._end,
                "files": self._result_files,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        manifest_digest = hashlib.sha256(manifest).hexdigest()
        self._save_file(
            self.artifacts.dir_fd,
            "producer-results.json",
            manifest,
            "producer-results.json",
        )
        os.fsync(self.artifacts.dir_fd)
        self.artifacts.revalidate()
        self._results = {
            "artifacts_path": str(self.artifacts.canonical_path),
            "manifest_digest": manifest_digest,
            "persistence_receipt": _owned_observation(
                "producer_fsynced_results",
                {"producer": self.run.producer_id, "files": self._result_files},
            ).sha256,
        }
        self._verify_results()
        self.phase = "results_durable"
        return dict(self._results)

    def _verify_results(self) -> None:
        self._revalidate_access()
        _producer_require_disk(self.artifacts.dir_fd)
        if self._results is None:
            raise ProducerHold("producer_results_missing", self)
        for row in self._result_files:
            parts = Path(cast(str, row["path"])).parts
            directory = os.dup(self.artifacts.dir_fd)
            fd = -1
            failed = False
            try:
                for part in parts[:-1]:
                    child = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=directory,
                    )
                    previous, directory = directory, child
                    os.close(previous)
                fd = os.open(
                    parts[-1],
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=directory,
                )
                info = os.fstat(fd)
                if (
                    (info.st_dev, info.st_ino, info.st_size)
                    != (row["device"], row["inode"], row["size"])
                    or not stat.S_ISREG(info.st_mode)
                    or _digest_descriptor(fd) != row["sha256"]
                ):
                    raise ProducerHold("producer_result_changed", self)
            except BaseException:
                failed = True
                raise
            finally:
                _close_scratch_fds(directory, fd, suppress_errors=failed)

    def revalidate_completed(self, runtime: object) -> tuple[str, dict[str, object]]:
        if (
            self.phase not in {"results_durable", "teardown_claimed"}
            or runtime != self._runtime
            or self._end is None
            or self._results is None
            or self._mount != self._observe_mount()
        ):
            raise ProducerHold("producer_end_evidence_invalid", self)
        self._verify_results()
        self._assert_no_foreign_holders()
        return self._end, dict(self._results)

    def _assert_no_foreign_holders(self) -> None:
        """A bounded full proc pass, not an age/PID-negativity release rule.

        Inaccessible process metadata is unknown and therefore HOLD. This can
        require a more capable host observer; it never silently weakens itself
        to the current user's visible processes or counts missing PIDs as proof.
        """
        if self._quality is not None:
            # Disk check completion is a positive family/scope/unmount proof,
            # NOT permission to retire disk storage or a RAM promise. External
            # disk references remain the maintenance owner's separate gate.
            self._quality.revalidate_disk_completion(self)
            return
        from the_hive.maintenance_reference_scan import ACTIVE, CLEAR, REFERENCE_OBSERVER_SOCKET, inspect_producer_remotely

        namespace, ram_device, start = self._producer_reference_target()
        verdict = inspect_producer_remotely(
            REFERENCE_OBSERVER_SOCKET,
            namespace,
            ram_device,
            pid=self.pid,
            start_ticks=start,
        )
        if verdict == ACTIVE:
            raise ProducerHold("producer_foreign_holder_active", self)
        if verdict != CLEAR:
            raise ProducerHold("producer_foreign_holder_unknown", self)

    def _producer_reference_target(self) -> tuple[tuple[int, int], int, int]:
        if self._mount is None:
            raise ProducerHold("producer_mount_unbound", self)
        namespace = (
            cast(int, self._mount["namespace_device"]),
            cast(int, self._mount["namespace_inode"]),
        )
        ram_device = (
            cast(int, self._mount["root_device"]) if self.run.medium == "ram" else 0
        )
        start, _ = _scratch_pid_identity(self.pid, self.pidfd)
        return namespace, ram_device, start

    def finish(self) -> None:
        with self._operation(), contextlib.ExitStack() as resources:
            self._finish(resources)

    def _finish(self, resources: contextlib.ExitStack) -> None:
        from the_hive.maintenance_reference_scan import (
            ACTIVE, CLEAR, REFERENCE_OBSERVER_SOCKET, begin_producer_teardown, inspect_after_producer_exit,
        )
        from the_hive.worktree_lifecycle import (
            RamRuntimeEndEvidence,
            RamDurableResultsEvidence,
            RamTeardownEvidence,
            _RAM_PROOF_SEAL,
        )

        if (
            self.phase != "results_durable"
            or self._end is None
            or self._results is None
            or self.ticket is None
        ):
            raise ProducerHold("producer_finish_not_ready", self)
        claim = self.store.claim_producer_end(self.run, self, now=int(time.time()))
        self.phase = "teardown_claimed"
        ram_runtime = self._ram_identity() if self._ram_token is not None else None
        ram_mount = self._ram_mounted() if self._ram_token is not None else None
        ram_claim = None

        def check_end() -> None:
            self.revalidate_completed(self._runtime)

        if self._ram_token is not None:
            assert ram_runtime is not None
            self._ram_token = self.store.record_ram_runtime_end(
                self._ram_token,
                RamRuntimeEndEvidence(
                    self._ram_token,
                    ram_runtime,
                    self._end,
                    _seal=_RAM_PROOF_SEAL,
                    _revalidate=check_end,
                ),
                now=int(time.time()),
            )
            self._ram_token, ram_claim = self.store.claim_ram_teardown(
                self._ram_token,
                RamDurableResultsEvidence(
                    self._ram_token,
                    str(self.artifacts.canonical_path),
                    cast(str, self._results["manifest_digest"]),
                    cast(str, self._results["persistence_receipt"]),
                    _seal=_RAM_PROOF_SEAL,
                    _revalidate=check_end,
                ),
                now=int(time.time()),
            )
        check_end()
        observer = None
        if self._quality is None:
            namespace, ram_device, start = self._producer_reference_target()
            observer = begin_producer_teardown(
                REFERENCE_OBSERVER_SOCKET,
                namespace,
                ram_device,
                pid=self.pid,
                start_ticks=start,
            )
            if observer is None:
                raise ProducerHold("producer_teardown_observer_unavailable", self)
            resources.enter_context(observer)
        # The observer's procfs pin would prevent a regular unmount.
        self._close_mount_observation()
        self._command(b"T")
        self._packet(4, self._deadline)
        with selectors.DefaultSelector() as selector:
            selector.register(self.pidfd, selectors.EVENT_READ)
            if not selector.select(_owned_deadline(self._deadline)):
                raise ProducerHold("producer_holder_wait_unavailable", self)
        waited = os.waitid(os.P_PIDFD, self.pidfd, os.WEXITED)
        if waited is None or waited.si_code != os.CLD_EXITED or waited.si_status != 0:
            raise ProducerHold("producer_holder_exit_unverified", self)
        if not self.scope_owner.observe_empty(self.ticket):
            raise ProducerHold("producer_scope_not_empty", self)
        root_reference = None
        if observer is not None:
            verdict = inspect_after_producer_exit(observer)
            if verdict == ACTIVE:
                raise ProducerHold("producer_foreign_holder_active", self)
            if verdict != CLEAR:
                raise ProducerHold("producer_foreign_holder_unknown", self)
            # The namespace and tmpfs device numbers can be reallocated once
            # the bound keeper is gone. Seal exactly this post-exit result.
            root_reference = {"mount": self._mount, "verdict": "clear"}
        self._holder_wait = (waited.si_pid, waited.si_code, waited.si_status)
        self._teardown = _owned_observation(
            "producer_regular_unmount_and_wait",
            {
                "runtime": self._runtime,
                "claim": asdict(claim),
                "holder_wait": self._holder_wait,
                "end": self._end,
                "results": self._results,
                "native_protocol_phase": 4,
                "root_reference": root_reference,
            },
        ).sha256
        self.phase = "unmounted"

        def check_teardown() -> None:
            self.revalidate_teardown(self._runtime, self._results)

        check_teardown()
        if self._ram_token is not None:
            assert (
                ram_runtime is not None
                and ram_mount is not None
                and ram_claim is not None
            )
            self._ram_token = self.store.finish_ram_teardown(
                self._ram_token,
                ram_claim,
                RamTeardownEvidence(
                    self._ram_token,
                    ram_claim.claim_id,
                    ram_claim.fence,
                    ram_runtime,
                    ram_mount,
                    self._teardown,
                    _seal=_RAM_PROOF_SEAL,
                    _revalidate=check_teardown,
                ),
                now=int(time.time()),
            )
        self.store.finish_producer(self.run, claim, self)
        self.scope_owner.close_empty(self.ticket)
        self.phase = "ended"
        self._close_handles()

    def revalidate_teardown(self, runtime: object, results: object) -> str:
        if (
            self.phase != "unmounted"
            or runtime != self._runtime
            or results != self._results
            or self._teardown is None
            or not hasattr(self, "_holder_wait")
            or self.ticket is None
        ):
            raise ProducerHold("producer_teardown_unverified", self)
        self._verify_results()
        if not self.scope_owner.observe_empty(self.ticket):
            raise ProducerHold("producer_scope_reused", self)
        if self._quality is not None:
            self._quality.revalidate_disk_completion(self)
        return self._teardown

    def close(self) -> None:
        # Resource disposal is not an admission or payload mutation. The
        # existing ended-phase gate still forbids closing active handles.
        with self._operation(lifecycle_inputs=False):
            self._close_handles()

    def _close_handles(self) -> None:
        """Transfer own handles only after durable release; never delete run data."""
        if self.phase != "ended":
            raise ProducerHold("producer_active_handles_retained", self)
        fds = list(self._fds.values())
        self._fds.clear()
        directories, self._owned_directories = self._owned_directories, []
        fds.append(self.pidfd)
        self.pidfd = -1
        control, self._control = self._control, None
        actions = [lambda: _close_scratch_fds(*fds)]
        actions.extend(directory.close for directory in directories)
        if control is not None:
            actions.append(control.close)
        _close_owned_resources(actions)


__all__ += [
    "OwnedChildSpec",
    "OwnedJournalPorts",
    "OwnedDirectChild",
    "OwnedChildHold",
    "OwnedChildIdentity",
    "OwnedStartReservation",
    "OwnedExecutionBinding",
    "OwnedD17Publication",
    "OwnedCompletionEvidence",
    "OwnedCompletion",
    "owned_completion_evidence_sha256",
    "start_owned_child",
]
__all__ += ["ProjectProducer", "ProducerHold"]


class _QualityGuardLease:
    """Borrow the real central lock inode; never create/replace guard state.

    Holding SH prevents the central owner from ending/changing this guard
    during execution or evidence persistence. Read the pinned record directly
    here: the historical status CLI itself takes EX, so invoking it while
    holding SH would deadlock. No subprocess/status loop or substitute state.
    """

    def __init__(self, guard: object) -> None:
        from the_hive.hive.runtime import _SourceGuard

        if type(guard) is not _SourceGuard:
            raise BoundedProcessError("quality_guard_issuer_invalid")
        guard.revalidate()
        self.observed = dict(guard.observed)
        self.root_path = (
            Path(pwd.getpwuid(os.getuid()).pw_dir)
            / ".local/state/the-hive/qlty-maintenance"
        )
        self.root_fd = self.lock_fd = self.record_fd = -1
        self._closed = False
        self.key = hashlib.sha256(guard.common.key.encode()).hexdigest() + ".work"
        try:
            root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                self.root_fd = _open_scratch_directory(root, self.root_path)
            finally:
                os.close(root)
            self.root_identity = self._identity(os.fstat(self.root_fd))
            self._private(os.fstat(self.root_fd), directory=True)
            self.lock_fd = os.open(
                self.key + ".lock",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self.root_fd,
            )
            self._private(os.fstat(self.lock_fd))
            self.lock_identity = self._identity(os.fstat(self.lock_fd))
            fcntl.flock(self.lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.record_fd = os.open(
                self.key + ".json",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self.root_fd,
            )
            self._private(os.fstat(self.record_fd))
            self.record_identity = self._identity(os.fstat(self.record_fd))
            self.revalidate()
        except BaseException:
            _close_owned_resources([self.close], suppress_errors=True)
            raise

    @staticmethod
    def _identity(info: os.stat_result) -> tuple[int, int]:
        return info.st_dev, info.st_ino

    @staticmethod
    def _private(info: os.stat_result, *, directory: bool = False) -> None:
        if (
            info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
            or not (
                stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
            )
            or not directory
            and (info.st_nlink != 1 or info.st_size > 1048576)
        ):
            raise BoundedProcessError("quality_guard_storage_untrusted")

    def revalidate(self) -> None:
        if self._closed:
            raise BoundedProcessError("quality_guard_lease_closed")
        if self._identity(self.root_path.lstat()) != self.root_identity:
            raise BoundedProcessError("quality_guard_root_changed")
        for suffix, descriptor, expected in (
            (".lock", self.lock_fd, self.lock_identity),
            (".json", self.record_fd, self.record_identity),
        ):
            self._private(os.fstat(descriptor))
            info = os.stat(
                self.key + suffix, dir_fd=self.root_fd, follow_symlinks=False
            )
            if self._identity(info) != expected:
                raise BoundedProcessError("quality_guard_inode_changed")
        raw = os.pread(self.record_fd, 1048577, 0)
        try:
            doc = json.loads(raw)
            rows = doc["guards"]
            if (
                len(raw) > 1048576
                or doc["schema_version"] != 1
                or doc.get("format_guard") is not None
                or not isinstance(rows, list)
                or rows.count(self.observed) != 1
                or any(
                    not isinstance(row, dict)
                    or row.get("phase") not in {"test", "precommit", "freeze"}
                    for row in rows
                )
                or self.observed["phase"] == "precommit"
                and len(rows) != 1
            ):
                raise ValueError
        except (ValueError, TypeError, KeyError) as exc:
            raise BoundedProcessError("quality_guard_lost") from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        fds = (self.record_fd, self.lock_fd, self.root_fd)
        self.record_fd = self.lock_fd = self.root_fd = -1
        actions = []
        if fds[1] >= 0:
            actions.append(lambda: fcntl.flock(fds[1], fcntl.LOCK_UN))
        actions.append(lambda: _close_scratch_fds(*fds))
        _close_owned_resources(actions)


class _QualityAuthority:
    """Internal owner-to-owner bridge to the two actual Runtime contexts.

    Private peer fields are confined to this bridge, never exposed to a Qlty
    caller. The Runtime module is not patched. Its original SourceInputs,
    directory pins, registry/access and central guard remain authoritative.
    No new project registry or productive admission is constructed here.
    """

    def __init__(
        self,
        context: object,
        registry: RepositoryRegistry | None,
        access: StorageAccess | None,
    ) -> None:
        from the_hive.hive.runtime import (
            SourceQualityContext,
            ConfirmedUsageQualityContext,
            SourceQualityLocation,
            ConfirmedUsageQualityLocation,
        )

        if not isinstance(
            context, (SourceQualityContext, ConfirmedUsageQualityContext)
        ) or type(context) not in {SourceQualityContext, ConfirmedUsageQualityContext}:
            raise BoundedProcessError("quality_context_issuer_invalid")
        if isinstance(context, SourceQualityContext):
            if registry is not context._registry or access is not context._access:
                raise BoundedProcessError("quality_original_access_required")
        elif registry is not None or access is not None:
            raise BoundedProcessError("quality_unregistered_context_mismatch")
        self.context = context
        self.registry, self.access = registry, access
        context.revalidate()
        self.source_fd = self.main_fd = self.container_fd = -1
        self.locations: dict[str, tuple[Path, tuple[str, ...], int]] = {}
        self.guard: _QualityGuardLease | None = None
        try:
            self.source_fd = os.dup(context.source_dir_fd)
            self.main_fd = os.open(
                context.main_source,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )
            # Collect borrowed locations BEFORE taking central SH. Their Runtime
            # accessors invoke the old EX-status helper; under SH that would wait.
            location: (
                StorageLocation | SourceQualityLocation | ConfirmedUsageQualityLocation
            )
            for kind in ("artifacts", "tmp/disk", "cache"):
                if kind == "cache" and isinstance(context, SourceQualityContext):
                    assert access is not None
                    location = access.location(kind)
                else:
                    location = context.location(kind)
                self.locations[kind] = (
                    location.canonical_path,
                    location.relative_parts,
                    os.dup(location.dir_fd),
                )
            self.source, self.main = context.source, context.main_source
            self.common, self.generation, self.run_id = (
                context.common_git_identity,
                context.generation,
                context.run_id,
            )
            if isinstance(context, ConfirmedUsageQualityContext):
                self.container = context.project_container
            else:
                assert access is not None
                self.container = access.project_container
            self.container_fd = os.open(
                self.container,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )
            self._pins, self._inputs = tuple(context._pins), tuple(context._inputs)
            self._source_identity = _QualityGuardLease._identity(
                os.fstat(self.source_fd)
            )
            self._main_identity = _QualityGuardLease._identity(os.fstat(self.main_fd))
            self._container_identity = _QualityGuardLease._identity(
                os.fstat(self.container_fd)
            )
            self._container_mount = _producer_unique_mount_id(self.container_fd)
            for fd in (self.source_fd, self.main_fd, self.container_fd):
                _producer_require_disk(fd)
            self.guard = _QualityGuardLease(context._guard)
            self.helper_digest = hashlib.sha256(
                context._guard.helper.content
            ).hexdigest()
            self.revalidate()
        except BaseException:
            _close_owned_resources([self.close], suppress_errors=True)
            raise

    def revalidate(self, *, ending: bool = False) -> None:
        from the_hive.hive.runtime import (
            SourceQualityContext,
            _source_git_path,
            _source_worktrees,
            _host_instructions_binding,
        )
        from the_hive.hive.repositories import RepositoryRegistry, _normalize_remote

        if self.context._closed:
            raise BoundedProcessError("quality_context_closed")
        for pin in self._pins:
            pin.revalidate()
        for item in self._inputs:
            item.revalidate()
        for path, fd, identity in (
            (self.source, self.source_fd, self._source_identity),
            (self.main, self.main_fd, self._main_identity),
            (self.container, self.container_fd, self._container_identity),
        ):
            if (
                _QualityGuardLease._identity(os.fstat(fd)) != identity
                or _QualityGuardLease._identity(path.lstat()) != identity
                or _producer_unique_mount_id(fd) != self._container_mount
            ):
                raise BoundedProcessError("quality_source_identity_changed")
        if isinstance(self.context, SourceQualityContext):
            config = self.context._config
            config.revalidate_digest()
            if config.host_instructions is not None:
                instructions_path, digest = _host_instructions_binding(
                    config.host_instructions
                )
                if (
                    instructions_path != str(config.host_instructions)
                    or digest != config.host_instructions_digest
                ):
                    raise BoundedProcessError("quality_host_binding_changed")
            assert self.access is not None
            self.access.revalidate()
            for root in {self.source, self.main}:
                remote = RepositoryRegistry._git(
                    root, "config", "--get", "remote.origin.url"
                )
                if remote is None or _normalize_remote(remote) != _normalize_remote(
                    self.context._binding.remote_identity
                ):
                    raise BoundedProcessError("quality_remote_changed")
        roots = _source_worktrees(self.common.path)
        if (
            roots[0] != self.main
            or self.source not in roots
            or _source_git_path(self.source, "rev-parse", "--show-toplevel")
            != self.source
            or _source_git_path(
                self.source, "rev-parse", "--path-format=absolute", "--git-common-dir"
            )
            != self.common.path
            or _source_git_path(self.source, "rev-parse", "--absolute-git-dir")
            != self.context._git_directory
            or self.context.generation != self.generation
        ):
            raise BoundedProcessError("quality_source_binding_changed")
        if not ending:
            if self.guard is None:
                raise BoundedProcessError("quality_guard_lease_closed")
            self.guard.revalidate()

    def issue_run(self, local: tuple[int, int], now: int) -> SourceQualityRun:
        from the_hive.hive.runtime import SourceQualityContext
        from the_hive.worktree_lifecycle import (
            SourceQualityRun,
            WorktreeBinding,
            _current_process_identity,
            _mount_id,
        )

        self.revalidate()
        assert self.guard is not None

        def binding(path: Path, fd: int) -> WorktreeBinding:
            info = os.fstat(fd)
            return WorktreeBinding(
                f"repo:{self.common.device:x}:{self.common.inode:x}",
                path,
                self.common.path,
                info.st_dev,
                info.st_ino,
                _mount_id(path),
            )

        row = self.guard.observed
        return SourceQualityRun(
            secrets.token_hex(24),
            self.run_id,
            binding(self.source, self.source_fd),
            binding(self.main, self.main_fd),
            self.common.key,
            str(self.container),
            *self._container_identity,
            self._container_mount,
            self.generation,
            "registered_source_quality"
            if isinstance(self.context, SourceQualityContext)
            else "confirmed_usage_quality",
            cast(str, row["guard_id"]),
            cast(str, row["owner"]),
            cast(str, row["phase"]),
            hashlib.sha256(
                json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
            self.helper_digest,
            _current_process_identity(),
            *local,
            now,
        )

    def close(self) -> None:
        guard, self.guard = self.guard, None
        fds = [fd for _path, _remaining, fd in self.locations.values()]
        self.locations.clear()
        for name in ("source_fd", "main_fd", "container_fd"):
            fds.append(getattr(self, name, -1))
            setattr(self, name, -1)
        actions = [] if guard is None else [guard.close]
        actions.append(lambda: _close_scratch_fds(*fds))
        _close_owned_resources(actions)


class _QualityDirectory:
    """Owned project-disk FD, fixed path and mount; not an arbitrary output root."""

    def __init__(self, path: Path, fd: int, authority: _QualityAuthority) -> None:
        self.canonical_path, self._fd, self._authority = path, fd, authority
        self._identity = _QualityGuardLease._identity(os.fstat(fd))
        self._mount = _producer_unique_mount_id(fd)
        self.generation = authority.generation
        self.revalidate()

    @classmethod
    def create(cls, authority: _QualityAuthority, kind: str) -> _QualityDirectory:
        path, remaining, borrowed = authority.locations[kind]
        fd = os.dup(borrowed)
        primary_error = False
        try:
            if kind != "cache" and not remaining:
                raise BoundedProcessError("quality_run_target_exists")
            for index, part in enumerate(remaining):
                authority.revalidate()
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    if kind != "cache" and index == len(remaining) - 1:
                        raise BoundedProcessError("quality_run_target_exists") from None
                child = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=fd,
                )
                previous, fd = fd, child
                os.close(previous)
                _QualityGuardLease._private(os.fstat(fd), directory=True)
            value = cls(path, fd, authority)
            fd = -1
            return value
        except BaseException:
            primary_error = True
            raise
        finally:
            _close_scratch_fds(fd, suppress_errors=primary_error)

    @property
    def dir_fd(self) -> int:
        self.revalidate()
        return self._fd

    def revalidate(self) -> None:
        if self._fd < 0:
            raise BoundedProcessError("quality_storage_closed")
        info = os.fstat(self._fd)
        _QualityGuardLease._private(info, directory=True)
        if (
            _QualityGuardLease._identity(info) != self._identity
            or _QualityGuardLease._identity(self.canonical_path.lstat())
            != self._identity
            or _producer_unique_mount_id(self._fd) != self._mount
            or self._mount != self._authority._container_mount
        ):
            raise BoundedProcessError("quality_storage_changed")
        _producer_require_disk(self._fd)

    def child(self, name: str) -> _QualityDirectory:
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name) is None:
            raise BoundedProcessError("quality_storage_name_invalid")
        self.revalidate()
        os.mkdir(name, 0o700, dir_fd=self._fd)
        os.fsync(self._fd)
        fd = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=self._fd,
        )
        try:
            return _QualityDirectory(self.canonical_path / name, fd, self._authority)
        except BaseException:
            _close_scratch_fds(fd, suppress_errors=True)
            raise

    def close(self) -> None:
        fd, self._fd = self._fd, -1
        _close_scratch_fds(fd)


@dataclass(frozen=True)
class QualityStepResult:
    """Completed check, not a green verdict or storage-retirement permit."""

    number: int
    name: str
    producer_id: str
    returncode: int
    artifacts: Path
    stdout_path: Path
    stderr_path: Path
    manifest_sha256: str
    failure: str | None
    output_complete: bool


class SourceQualityProducer:
    """One real source-quality operation with sequential held native steps.

    Runtime creates this through its actual context. Keep that context open;
    finish persists evidence and closes this owner's SH lease, THEN the caller
    may end its central check guard. No principal, session or assignment is
    invented. A held failure retains this object and its durable claim.
    """

    def __init__(
        self,
        *,
        context: object,
        store: WorktreeLifecycleStore,
        scope_owner: SystemdDirectChildScopeOwner,
        runtime_layout: RuntimeLayout,
        registry: RepositoryRegistry | None = None,
        access: StorageAccess | None = None,
    ) -> None:
        from the_hive.resource_cgroup import SystemdDirectChildScopeOwner
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        if (
            type(store) is not WorktreeLifecycleStore
            or type(scope_owner) is not SystemdDirectChildScopeOwner
        ):
            raise BoundedProcessError("quality_owner_invalid")
        with store.hold_owner_inputs():
            self._initialize(
                context=context,
                store=store,
                scope_owner=scope_owner,
                runtime_layout=runtime_layout,
                registry=registry,
                access=access,
            )

    def _initialize(
        self, *, context, store, scope_owner, runtime_layout, registry, access
    ):
        from the_hive.resource_cgroup import require_cgroup_preflight

        # No scope, mount, job or persistent claim before actual image/gates.
        self._library, self._native = _producer_native_entry(runtime_layout)
        require_cgroup_preflight(scope_owner._adapter, scope_owner._profile)
        self.store, self.scope_owner, self.layout = store, scope_owner, runtime_layout
        self._owner_pid = os.getpid()
        self._lock = threading.Lock()
        self._failure: str | None = None
        self._closed = False
        self._steps: list[ProjectProducer] = []
        self._results: list[QualityStepResult] = []
        self._directories: list[_QualityDirectory] = []
        self._outputs: dict[
            str, tuple[_QualityDirectory, _QualityDirectory, _QualityDirectory]
        ] = {}
        self._targets: list[tuple[Path, int, tuple[int, int]]] = []
        self._manifest: tuple[str, int, int, int] | None = None
        self._job_files: list[ReadonlyJobFile] = []
        self._file_paths: dict[str, Path] = {}
        self._job_directories: list[_QualityDirectory] = []
        self._views: list[QualitySourceView] = []
        self._formatters: list[FormatterProjection] = []
        self._bindings: dict[str, QualityBindings] = {}
        self._cache_children: dict[str, _QualityDirectory] = {}
        self._authority = _QualityAuthority(context, registry, access)
        try:
            # Qlty's documented global repos/logs/tmp roots, not guessed ENV.
            # Installed cache/tools and cache/sources, HOME, binary and guard
            # paths are unchanged. Targets MUST already exist; no installation.
            home = Path(pwd.getpwuid(os.getuid()).pw_dir)
            self._home = home
            for tail in ("cache/repos", "logs", "tmp"):
                target = home / ".qlty" / tail
                root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                try:
                    fd = _open_scratch_directory(root, target)
                finally:
                    os.close(root)
                self._targets.append(
                    (target, fd, _QualityGuardLease._identity(os.fstat(fd)))
                )
            self._validate_targets()
            # Use the pinned target parent before recording the lifecycle claim.
            _, _, disk_fd = self._authority.locations["tmp/disk"]
            _producer_disk_budget(disk_fd)
            self.run = store.prepare_source_quality_run(self, now=int(time.time()))
        except BaseException:
            self._close_prepared_handles(suppress_errors=True)
            raise
        try:
            self.disk = self._directory("tmp/disk")
            self.artifacts = self._directory("artifacts")
            cache_root = self._directory("cache")
            self.cache = cache_root.child("quality-" + self.run.quality_id)
            self._directories.append(self.cache)
            self.job_cache = self.cache.child("job-cache")
            self._directories.append(self.job_cache)
            _producer_resource_gate(self.disk, 0)
        except Exception as exc:
            raise ProducerHold("quality_prepare_incomplete", self) from exc

    def cache_directory(self, name: str) -> Path:
        """Return the PRIVATE namespace path for a named, project/run-owned cache."""
        with self._operation():
            self._revalidate()
            if name not in self._cache_children:
                directory = self.job_cache.child(name)
                self._directories.append(directory)
                self._cache_children[name] = directory
            return Path("/tmp/quality-cache") / name

    def job_directory(self, name: str) -> _QualityDirectory:
        """Project disk staging for a trusted scanner owner; no arbitrary root."""
        with self._operation():
            self._revalidate()
            directory = self.disk.child("input-" + name)
            self._directories.append(directory)
            self._job_directories.append(directory)
            return directory

    def prepare_readonly_file(
        self, relative: str, data: bytes, *, expected_source_sha256: str
    ) -> ReadonlyJobFile:
        """Pin exact original + fsynced overlay, without interpreting driver definitions."""
        from the_hive.quality_job_views import FilePin, ReadonlyJobFile

        with self._operation():
            self._revalidate()
            if (
                type(data) is not bytes
                or len(data) > 16 * 1024 * 1024
                or relative in self._file_paths
            ):
                raise BoundedProcessError("quality_job_file_invalid")
            original = FilePin(self._authority.source_fd, relative)
            replacement = None
            try:
                if original.sha256 != expected_source_sha256:
                    raise BoundedProcessError("quality_job_original_digest_mismatch")
                directory = self.disk.child(f"file-{len(self._job_files):03d}")
                self._directories.append(directory)
                fd = -1
                write_failed = False
                try:
                    fd = os.open(
                        "content",
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | os.O_NOFOLLOW
                        | os.O_CLOEXEC,
                        0o600,
                        dir_fd=directory.dir_fd,
                    )
                    remaining = memoryview(data)
                    while remaining:
                        count = os.write(fd, remaining)
                        if count <= 0:
                            raise BoundedProcessError(
                                "quality_job_file_write_incomplete"
                            )
                        remaining = remaining[count:]
                    os.fsync(fd)
                except BaseException:
                    write_failed = True
                    raise
                finally:
                    owned, fd = fd, -1
                    _close_scratch_fds(owned, suppress_errors=write_failed)
                os.fsync(directory.dir_fd)
                original.revalidate(full=True)
                replacement = FilePin(directory.dir_fd, "content")
                result = ReadonlyJobFile(self, relative, original, replacement)
                self._file_paths[relative] = directory.canonical_path / "content"
                self._job_files.append(result)
                return result
            except BaseException as primary:

                def cleanup(action, primary=primary):
                    try:
                        action()
                    except BaseException as error:
                        primary.add_note("quality_input_cleanup_failed: " + repr(error))
                        raise

                actions = [original.close] + (
                    [] if replacement is None else [replacement.close]
                )
                _close_owned_resources(
                    [lambda action=action: cleanup(action) for action in actions],
                    suppress_errors=True,
                )
                raise

    def prepare_formatter(
        self, paths: Sequence[str], *, readonly_files: Sequence[ReadonlyJobFile] = ()
    ) -> FormatterProjection:
        """One complete formatter projection per exclusive precommit operation.

        Original source never becomes writable inside the child. Declare all
        requested targets together; subsequent steps are ordinary readonly checks.
        """
        from the_hive.quality_formatter import FormatterProjection

        with self._operation():
            self._revalidate()
            if self._failure is not None or self._formatters:
                raise ProducerHold("formatter_operation_conflict", self)
            if any(
                item.owner is not self or item not in self._job_files
                for item in readonly_files
            ):
                raise BoundedProcessError("quality_job_file_owner_mismatch")
            stage = object.__new__(FormatterProjection)
            try:
                FormatterProjection.__init__(
                    stage, self, tuple(paths), tuple(readonly_files)
                )
            except BaseException as primary:

                def cleanup(action, primary=primary):
                    try:
                        action()
                    except BaseException as error:
                        primary.add_note(
                            "formatter_preparation_cleanup_failed: " + repr(error)
                        )
                        raise

                _close_owned_resources(
                    [
                        lambda: cleanup(stage.close),
                        lambda: cleanup(
                            lambda: self.abort("formatter_preparation_failed")
                        ),
                    ],
                    suppress_errors=True,
                )
                raise
            self._formatters.append(stage)
            self.store.register_quality_formatter(self, stage)
            return stage

    def run_formatter(
        self,
        stage: FormatterProjection,
        name: str,
        argv: Sequence[str],
        environment: Mapping[str, str],
        *,
        stdin: bytes = b"",
        timeout_seconds: float = 60,
        stdout_limit: int = DEFAULT_STDOUT_LIMIT,
        stderr_limit: int = DEFAULT_STDERR_LIMIT,
    ) -> QualityStepResult:
        """Actual native invocation on a disposable projection; no automatic adoption."""
        if (
            stage not in self._formatters
            or stage.owner is not self
            or stage.phase != "prepared"
        ):
            raise ProducerHold("formatter_operation_conflict", self)
        return self.run_step(
            name,
            argv,
            environment,
            formatter=stage,
            stdin=stdin,
            timeout_seconds=timeout_seconds,
            stdout_limit=stdout_limit,
            stderr_limit=stderr_limit,
        )

    def adopt_formatter(
        self, stage: FormatterProjection, *, evidence_paths: Sequence[str]
    ) -> FormatterAdoption:
        """Qlty validates its driver coverage first; this owner validates every byte.

        evidence_paths name genuine files in the completed producer manifest.
        They are not caller Boolean authorization or fabricated Invocation rows.
        The result attests adoption, not a successful overall quality verdict.
        """
        with self._operation():
            if (
                stage not in self._formatters
                or stage.owner is not self
                or self._failure is not None
            ):
                raise ProducerHold("formatter_operation_conflict", self)
            stage.evidence = tuple(evidence_paths)
            return self.store.adopt_quality_formatter(self, stage)

    def reject_formatter(self, stage: FormatterProjection) -> None:
        """Record a failed/refused format operation, never success or uncertain end."""
        with self._operation():
            self.store.reject_quality_formatter(self, stage)

    def seal_source_view(
        self, directory: _QualityDirectory, relative: str, *, executable: Path
    ) -> QualitySourceView:
        """Seal an existing scanner snapshot under an owner-issued staging directory."""
        from the_hive.quality_job_views import (
            QualitySourceView,
            open_relative,
            relative_path,
        )

        with self._operation():
            self._revalidate()
            if directory not in self._job_directories:
                raise BoundedProcessError("quality_view_owner_mismatch")
            path = relative_path(relative)
            fd = open_relative(directory.dir_fd, relative, directory=True)
            try:
                snapshot = _QualityDirectory(
                    directory.canonical_path / path, fd, self._authority
                )
            except BaseException:
                os.close(fd)
                raise
            self._directories.append(snapshot)
            self._job_directories.append(snapshot)
            result = QualitySourceView(self, snapshot, executable)
            self._views.append(result)
            return result

    def _directory(self, kind: str) -> _QualityDirectory:
        result = _QualityDirectory.create(self._authority, kind)
        self._directories.append(result)
        return result

    def _validate_targets(self) -> None:
        for path, fd, identity in self._targets:
            info = os.fstat(fd)
            if (
                info.st_uid != os.geteuid()
                or info.st_mode & 0o022
                or not stat.S_ISDIR(info.st_mode)
                or _QualityGuardLease._identity(info) != identity
                or _QualityGuardLease._identity(path.lstat()) != identity
            ):
                raise BoundedProcessError("quality_qlty_target_changed")
        # Existing mutable Qlty links must resolve through the private repos
        # mount. A real directory or an unrelated link is a concrete migration
        # gate, never an excuse to write another project's cache.
        for name in ("logs", "out", "results", "plugin_cachedir"):
            path = self._authority.source / ".qlty" / name
            try:
                target = Path(os.readlink(path))
            except FileNotFoundError:
                continue  # Qlty may create its normal repo-specific link.
            except OSError as exc:
                raise BoundedProcessError(
                    "quality_qlty_output_migration_required"
                ) from exc
            try:
                parts = target.relative_to(self._targets[0][0]).parts
            except ValueError as exc:
                raise BoundedProcessError(
                    "quality_qlty_output_outside_binding"
                ) from exc
            if (
                len(parts) != 2
                or re.fullmatch(r"[a-f0-9]{32}", parts[0]) is None
                or parts[1] != name
            ):
                raise BoundedProcessError("quality_qlty_output_outside_binding")

    @contextlib.contextmanager
    def _operation(self) -> Iterator[None]:
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        store = getattr(self, "store", None)
        context = (
            store.hold_owner_inputs()
            if type(store) is WorktreeLifecycleStore
            else contextlib.nullcontext()
        )
        with context:
            if not self._lock.acquire(blocking=False):
                raise ProducerHold("quality_operation_active", self)
            try:
                if self._closed or self._owner_pid != os.getpid():
                    raise ProducerHold("quality_owner_closed_or_changed", self)
                yield
            finally:
                self._lock.release()

    def _revalidate(self) -> None:
        if self._closed or self._owner_pid != os.getpid():
            raise ProducerHold("quality_owner_closed_or_changed", self)
        self._authority.revalidate(ending=self._failure is not None)
        self._validate_targets()
        for directory in self._directories:
            directory.revalidate()
        validate_runtime_metadata(self.layout)

    def revalidate_step(self, child: ProjectProducer) -> None:
        if (
            child not in self._steps
            or child._quality is not self
            or child.store is not self.store
        ):
            raise ProducerHold("quality_step_owner_mismatch", self)
        self._revalidate()
        for directory in (
            child.disk,
            child.scratch,
            child.artifacts,
            *self._outputs[child.run.producer_id],
        ):
            directory.revalidate()
        binding = self._bindings.get(child.run.producer_id)
        if binding is not None:
            binding.revalidate(
                full=child.phase in {"prepared", "mounted_held", "family_ended"}
            )

    def cache_environment(self) -> dict[str, str]:
        # These variables have real per-tool contracts. Qlty itself is routed
        # by native mounts, not by an unsupported QLTY_CACHE_DIR variable.
        return {
            "XDG_CACHE_HOME": "/tmp/quality-cache",
            "PYTHONPYCACHEPREFIX": "/tmp/quality-cache/pycache",
            "MYPY_CACHE_DIR": "/tmp/quality-cache/mypy",
        }

    def monitor_step(self, child: ProjectProducer) -> None:
        self.revalidate_step(child)
        if (
            child.phase != "running"
            or child.ticket is None
            or child._runtime is None
            or child._mount is None
        ):
            raise ProducerHold("quality_live_binding_missing", self)
        _scratch_pid_identity(child.pid, child.pidfd)
        scope = self.scope_owner.revalidate_present_holder(child.ticket, child.pid)
        if asdict(scope) != child._runtime["scope"]:
            raise ProducerHold("quality_live_scope_changed", self)
        namespace = os.stat(f"/proc/{child.pid}/ns/mnt")
        if (namespace.st_dev, namespace.st_ino) != (
            child._mount["namespace_device"],
            child._mount["namespace_inode"],
        ):
            raise ProducerHold("quality_live_namespace_changed", self)
        if self.observe_output_mounts(child) != child._runtime["quality_mounts"]:
            raise ProducerHold("quality_live_mount_changed", self)
        _producer_resource_gate(child.disk, 0)

    def run_step(
        self,
        name: str,
        argv: Sequence[str],
        environment: Mapping[str, str],
        *,
        stdin: bytes = b"",
        timeout_seconds: float = 60,
        stdout_limit: int = DEFAULT_STDOUT_LIMIT,
        stderr_limit: int = DEFAULT_STDERR_LIMIT,
        readonly_files: Sequence[ReadonlyJobFile] = (),
        source_view: QualitySourceView | None = None,
        formatter: FormatterProjection | None = None,
    ) -> QualityStepResult:
        """Persist intent -> held native start -> durable bind -> X -> save/end.

        Nonzero exit is returned honestly. Timeout/output overflow/guard loss
        cancel the exact family, save bounded evidence and forbid further steps.
        An ambiguous native phase raises ProducerHold and retains every claim.
        """
        with self._operation():
            if self._failure is not None:
                raise ProducerHold("quality_operation_aborted", self)
            self._revalidate()
            from the_hive.quality_formatter import FormatterProjection

            if formatter is not None and (
                type(formatter) is not FormatterProjection
                or formatter not in self._formatters
                or formatter.phase != "prepared"
                or source_view is not None
                or readonly_files
            ):
                raise ProducerHold("formatter_operation_conflict", self)
            if any(
                item.phase not in {"applied", "rejected"} and item is not formatter
                for item in self._formatters
            ):
                raise ProducerHold("formatter_adoption_pending", self)
            expected_home = str(self._home) if source_view is None else "/tmp/home"
            if environment.get("HOME", expected_home) != expected_home:
                raise ProducerHold("quality_tool_home_mismatch", self)
            from the_hive.quality_job_views import QualitySourceView, ReadonlyJobFile

            if source_view is not None and (
                type(source_view) is not QualitySourceView
                or source_view not in self._views
                or readonly_files
            ):
                raise BoundedProcessError("quality_view_inputs_invalid")
            if len(readonly_files) > 8 or any(
                type(item) is not ReadonlyJobFile or item.owner is not self
                for item in readonly_files
            ):
                raise BoundedProcessError("quality_job_files_invalid")
            # No path override, productive principal, registry substitution or
            # unguarded subprocess is accepted from a consumer.
            step = self.store.prepare_quality_step(
                self, name=name, now=int(time.time())
            )
            child = ProjectProducer()
            child._quality = self
            child.store, child.layout, child.scope_owner = (
                self.store,
                self.layout,
                self.scope_owner,
            )
            child._library, child._native = self._library, self._native
            child.run, child.phase, child.amount = step, "prepared", 0
            child._owner_pid, child._fds, child._control = self._owner_pid, {}, None
            child.ticket, child.pid, child.pidfd = None, -1, -1
            child._ram_run = child._ram_token = None
            child._runtime = child._mount = child._results = None
            child._end = child._teardown = None
            child._result_files = []
            child._quality_failure = None
            child._output_complete = True
            self._steps.append(child)
            if formatter is not None:
                formatter.child = child
            try:
                label = f"step-{step.step_number:06d}"
                child.disk = self.disk.child(label)
                child.scratch = child.disk.child("scratch")
                child.artifacts = self.artifacts.child(label)
                outputs = (
                    self.cache.child(label),
                    child.disk.child("qlty-logs"),
                    child.disk.child("qlty-tmp"),
                )
                self._directories.extend(
                    (child.disk, child.scratch, child.artifacts, *outputs)
                )
                self._outputs[step.producer_id] = outputs
                from the_hive.quality_job_views import QualityBindings

                self._bindings[step.producer_id] = QualityBindings(
                    self, child, tuple(readonly_files), source_view, formatter
                )
                self._bindings[step.producer_id].persist(child)
                child._resource_snapshot = _producer_resource_gate(child.disk, 0)
                result = child.run_process(
                    argv,
                    dict(environment),
                    stdin=stdin,
                    timeout_seconds=timeout_seconds,
                    stdout_limit=stdout_limit,
                    stderr_limit=stderr_limit,
                )
                durable = child.persist_results()
                child.finish()
                receipt = QualityStepResult(
                    step.step_number,
                    name,
                    step.producer_id,
                    result.returncode,
                    child.artifacts.canonical_path,
                    child.artifacts.canonical_path / "stdout.bin",
                    child.artifacts.canonical_path / "stderr.bin",
                    cast(str, durable["manifest_digest"]),
                    child._quality_failure,
                    child._output_complete,
                )
                self._results.append(receipt)
                if formatter is not None:
                    formatter.result = receipt
                    formatter.phase = "executed"
                return receipt
            except Exception as exc:
                raise ProducerHold("quality_step_recovery_required", self) from exc

    def abort(self, failure: str) -> None:
        """Owner-only transition caused by an observed failure, never a release."""
        if self._failure is None:
            self.store.abort_quality_run(self, failure=failure)
            self._failure = failure

    def bind_native_outputs(
        self, child: ProjectProducer, args: _ProducerNativeArgs
    ) -> None:
        self.revalidate_step(child)
        binding = self._bindings[child.run.producer_id]
        if binding.evidence is None:
            raise ProducerHold("quality_job_manifest_missing", self)
        args.quality = 1
        args.bind_count = len(binding.mounts)
        args.bind_source_fds = (ctypes.c_int * 16)(
            *(m.source_fd for m in binding.mounts)
        )
        args.bind_target_fds = (ctypes.c_int * 16)(
            *(m.target_fd for m in binding.mounts)
        )
        args.bind_paths = (ctypes.c_char_p * 16)(
            *(os.fsencode(m.target) for m in binding.mounts)
        )
        args.bind_flags = (ctypes.c_int * 16)(*(m.flags for m in binding.mounts))
        args.quality_cwd = os.fsencode(self._authority.source)
        args.view = int(binding.view is not None)
        if binding.root is not None:
            args.view_root_fd = binding.root.dir_fd
            args.view_root_path = os.fsencode(binding.root.canonical_path)

    def validate_command(self, child: ProjectProducer, argv: Sequence[str]) -> None:
        binding = self._bindings[child.run.producer_id]
        executable = Path(argv[0])
        if executable.is_relative_to(self._authority.source):
            raise BoundedProcessError("quality_source_executable_fd_forbidden")
        from the_hive.quality_job_views import QualitySourceView

        if (
            isinstance(binding.view, QualitySourceView)
            and executable != binding.view.executable
        ):
            raise BoundedProcessError("quality_view_executable_mismatch")
        if binding.formatter is not None and not any(
            executable.is_relative_to(path)
            for path, _fd, _info in binding.formatter.runtime
        ):
            raise BoundedProcessError("formatter_executable_outside_runtime")
        binding.revalidate(full=True)

    def observe_view_root(
        self,
        child: ProjectProducer,
        root: int,
        rows: dict[int, tuple[bytes, str, frozenset[str]]],
    ) -> None:
        binding = self._bindings[child.run.producer_id]
        if binding.root is None:
            raise ProducerHold("quality_view_root_missing", self)
        actual, expected = os.fstat(root), os.fstat(binding.root.dir_fd)
        entry = rows.get(_scratch_fd_mount_id(root))
        if (
            (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino)
            or entry is None
            or entry[0] != b"/"
            or not {"ro", "nodev", "nosuid", "noexec"}.issubset(entry[2])
        ):
            raise ProducerHold("quality_view_root_changed", self)
        for kind in ("net", "ipc", "uts"):
            local = os.stat(f"/proc/self/ns/{kind}")
            if child._mounted_namespaces[kind] == (local.st_dev, local.st_ino):
                raise ProducerHold("quality_view_namespace_missing", self)
        for path in ("/sys/fs/cgroup", "/run/user"):
            try:
                fd = _open_scratch_directory(root, Path(path))
            except FileNotFoundError:
                continue
            os.close(fd)
            raise ProducerHold("quality_view_host_control_exposed", self)
        proc = _open_scratch_directory(root, Path("/proc"))
        try:
            mounted = rows.get(_scratch_fd_mount_id(proc))
            if (
                mounted is None
                or mounted[0] != b"/proc"
                or mounted[1] != "proc"
                or not {"nodev", "nosuid", "noexec"}.issubset(mounted[2])
            ):
                raise ProducerHold("quality_view_proc_changed", self)
        finally:
            os.close(proc)

    def observe_output_mounts(self, child: ProjectProducer) -> list[dict[str, object]]:
        self.revalidate_step(child)
        root = os.dup(child._mounted_descriptors()[0])
        try:
            mounts = child._mounted_rows()
            result = []
            from the_hive.quality_job_views import open_relative, file_digest

            for mapping in self._bindings[child.run.producer_id].mounts:
                fd = open_relative(
                    root,
                    str(mapping.target).lstrip("/"),
                    directory=stat.S_ISDIR(os.fstat(mapping.source_fd).st_mode),
                )
                try:
                    info, expected = os.fstat(fd), os.fstat(mapping.source_fd)
                    entry = mounts.get(_scratch_fd_mount_id(fd))
                    flags = {"nosuid"} | ({"nodev"} if mapping.flags != 3 else set())
                    flags |= ({"noexec"} if mapping.flags != 2 else set()) | (
                        {"ro"} if mapping.flags else set()
                    )
                    if (
                        _QualityGuardLease._identity(info)
                        != _QualityGuardLease._identity(expected)
                        or stat.S_IFMT(info.st_mode) != stat.S_IFMT(expected.st_mode)
                        or info.st_rdev != expected.st_rdev
                        or entry is None
                        or entry[0] != os.fsencode(mapping.target)
                        or mapping.flags != 3
                        and entry[1] in {"tmpfs", "ramfs"}
                        or mapping.flags == 3
                        and "nodev" in entry[2]
                        or "propagating" in entry[2]
                        or not flags.issubset(entry[2])
                    ):
                        raise ProducerHold("quality_output_mount_mismatch", self)
                    if mapping.flags and stat.S_ISDIR(info.st_mode):
                        prefix = os.fsencode(mapping.target).rstrip(b"/") + b"/"
                        if any(
                            path.startswith(prefix) and not flags.issubset(options)
                            for path, _filesystem, options in mounts.values()
                        ):
                            raise ProducerHold(
                                "quality_readonly_submount_changed", self
                            )
                    if (
                        mapping.flags
                        and stat.S_ISREG(info.st_mode)
                        and file_digest(fd) != file_digest(mapping.source_fd)
                    ):
                        raise ProducerHold("quality_job_file_mount_changed", self)
                    result.append(
                        {
                            "target": str(mapping.target),
                            "path": str(mapping.source_path),
                            "device": info.st_dev,
                            "inode": info.st_ino,
                            "mount_id": _producer_unique_mount_id(fd),
                        }
                    )
                finally:
                    os.close(fd)
            return result
        finally:
            os.close(root)

    def verify_cache_copy_boundary(self, child: ProjectProducer, fd: int) -> None:
        info, expected = os.fstat(fd), os.fstat(self.job_cache.dir_fd)
        if (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino):
            raise ProducerHold("quality_cache_copy_boundary_changed", self)
        actual = _producer_unique_mount_id(fd)
        mounts = (
            child._runtime.get("quality_mounts") if child._runtime is not None else None
        )
        if not isinstance(mounts, list) or not any(
            isinstance(m, dict)
            and m.get("target") == "/tmp/quality-cache"
            and m.get("mount_id") == actual
            for m in mounts
        ):
            raise ProducerHold("quality_cache_mount_changed", self)

    def revalidate_disk_completion(self, child: ProjectProducer) -> None:
        self.revalidate_step(child)
        if child.run.medium != "disk" or child._end is None or child._runtime is None:
            raise ProducerHold("quality_family_end_missing", self)
        if child.phase == "unmounted":
            if child._teardown is None or child._holder_wait[1:] != (os.CLD_EXITED, 0):
                raise ProducerHold("quality_holder_end_missing", self)
            return  # Actual phase4 + PIDFD wait + exact empty scope checked by caller.
        if child.phase not in {"family_ended", "results_durable", "teardown_claimed"}:
            raise ProducerHold("quality_family_end_missing", self)
        child._sole_holder()
        if child._runtime["quality_mounts"] != self.observe_output_mounts(child):
            raise ProducerHold("quality_output_mount_changed", self)
        # No claim about inaccessible host processes. SSD sources remain; this
        # is neither disk retirement nor the host RAM-budget release contract.

    def persist_output_mounts(self, child: ProjectProducer, budget: list[int]) -> None:
        self.revalidate_disk_completion(child)
        formatter = self._bindings[child.run.producer_id].formatter
        if formatter is not None:
            formatter.persist(child, budget)
        outputs = (
            *zip(
                ("qlty-repos", "qlty-logs", "qlty-tmp"),
                self._outputs[child.run.producer_id],
                strict=True,
            ),
            ("job-cache", self.job_cache),
        )
        for name, source in outputs:
            os.mkdir(name, 0o700, dir_fd=child.artifacts.dir_fd)
            fd = -1
            failed = False
            try:
                fd = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=child.artifacts.dir_fd,
                )
                child._copy_scratch(source.dir_fd, fd, name, budget)
            except BaseException:
                failed = True
                raise
            finally:
                owned, fd = fd, -1
                _close_scratch_fds(owned, suppress_errors=failed)
        record = json.dumps(
            {
                "failure": child._quality_failure,
                "output_complete": child._output_complete,
                "stream_observations": child._stream_observations,
                "storage_retirement": "not_authorized",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        child._save_file(
            child.artifacts.dir_fd,
            "quality-outcome.json",
            record,
            "quality-outcome.json",
        )

    def finish(self) -> Path:
        """Fsync operation evidence, end the lifecycle claim, release own SH FD."""
        from the_hive.worktree_lifecycle import _quality_run_payload

        with self._operation():
            self._revalidate()
            if any(
                stage.phase not in {"applied", "rejected"} for stage in self._formatters
            ):
                raise ProducerHold("formatter_adoption_pending", self)
            if len(self._results) != len(self._steps) or any(
                child.phase != "ended" for child in self._steps
            ):
                raise ProducerHold("quality_steps_incomplete", self)
            if self._manifest is None:
                data = json.dumps(
                    {
                        "run": _quality_run_payload(self.run),
                        "failure": self._failure,
                        "steps": [
                            {
                                **asdict(row),
                                "artifacts": str(row.artifacts),
                                "stdout_path": str(row.stdout_path),
                                "stderr_path": str(row.stderr_path),
                            }
                            for row in self._results
                        ],
                        "formatters": [
                            {
                                "formatter_id": stage.formatter_id,
                                "phase": stage.phase,
                                "adoption": str(stage.adoption.receipt)
                                if stage.adoption is not None
                                else None,
                                "sha256": stage.adoption.sha256
                                if stage.adoption is not None
                                else None,
                            }
                            for stage in self._formatters
                        ],
                        "storage_retirement": "not_authorized",
                        "host_foreign_reference_absence": "not_claimed",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode()
                fd = os.open(
                    "quality-results.json",
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                    dir_fd=self.artifacts.dir_fd,
                )
                try:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(fd, view) :]
                    os.fsync(fd)
                    info = os.fstat(fd)
                    os.fsync(self.artifacts.dir_fd)
                    self._manifest = (
                        hashlib.sha256(data).hexdigest(),
                        info.st_dev,
                        info.st_ino,
                        info.st_size,
                    )
                finally:
                    os.close(fd)
            self.store.finish_source_quality_run(self, now=int(time.time()))
            path = self.artifacts.canonical_path / "quality-results.json"
            self._close_prepared_handles()
            self._closed = True
            return path

    def revalidate_durable_end(self) -> str:
        self._revalidate()
        for stage in self._formatters:
            if stage.phase == "applied":
                stage.revalidate(full=True)
        if self._manifest is None or len(self._results) != len(self._steps):
            raise ProducerHold("quality_evidence_incomplete", self)
        for child in self._steps:
            if child.phase != "ended" or child._teardown is None:
                raise ProducerHold("quality_step_end_missing", self)
            child._verify_results()
        fd = os.open(
            "quality-results.json",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=self.artifacts.dir_fd,
        )
        try:
            info = os.fstat(fd)
            if (
                _digest_descriptor(fd),
                info.st_dev,
                info.st_ino,
                info.st_size,
            ) != self._manifest:
                raise ProducerHold("quality_evidence_changed", self)
        finally:
            os.close(fd)
        return self._manifest[0]

    def _close_prepared_handles(self, *, suppress_errors: bool = False) -> None:
        objects = [*self._formatters, *self._bindings.values(), *self._views]
        for item in self._job_files:
            objects.extend((item.original, item.replacement))
        objects.extend(reversed(self._directories))
        objects.append(self._authority)
        self._formatters.clear()
        self._bindings.clear()
        self._views.clear()
        self._job_files.clear()
        self._directories.clear()
        fds = [fd for _path, fd, _identity in self._targets]
        self._targets.clear()
        actions = []
        seen = set()
        for value in objects:
            if value is not None and id(value) not in seen:
                seen.add(id(value))
                actions.append(value.close)
        actions.append(lambda: _close_scratch_fds(*fds))
        _close_owned_resources(actions, suppress_errors=suppress_errors)


__all__ += ["SourceQualityProducer", "QualityStepResult"]
