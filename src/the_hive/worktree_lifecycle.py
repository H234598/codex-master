"""Persistent worktree-use leases and fenced maintenance claims."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
import hashlib
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import time
from types import MappingProxyType
from typing import cast, TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.headless_write_scope import ScopeAttestation
    from the_hive.hive.principals import Principal
    from the_hive.quality_formatter import FormatterProjection, FormatterAdoption
    from the_hive.resource_cgroup import PreparedAgentScope, SystemdUserCgroupAdapter
    from the_hive.runtime_process import G5ScopeIdentity, WorkerServiceScopeIdentity

from the_hive.hive.state import (
    MAX_HIVE_STATE_BYTES,
    HiveStateError,
    HiveStateStore,
)
from the_hive.hive.repositories import RepositoryRegistry, StorageAccess


_STATE_PATH = PurePosixPath("worktree-lifecycle-v1.json")
# Keep the existing state file; schema 2 separates object lifetime from history.
_MAX_HISTORY_PER_WORKTREE = 128
_WORKER_RETIRED_BEFORE_BINDING = "worker_retired_before_binding"
_RUNTIME_BINDING_SEAL = object()
_G5_SCOPE_BINDING_SEAL = object()
_END_EVIDENCE_SEAL = object()
_DIRECTORY_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NOFOLLOW", 0)
)


class WorktreeLifecycleError(ValueError):
    """Raised when worktree lifecycle evidence or state is invalid."""


def _required_text(value: object, *, maximum: int = 512) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= maximum
        and not any(ord(char) < 32 for char in value)
    )


def _valid_integer(value: object, *, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


def _last_observed_use_end(history: Iterable[Mapping[str, object]]) -> int | None:
    return max(
        (
            cast(int, row["observed_at"])
            for row in history
            if row.get("event") in ("process_exit_observed", _WORKER_RETIRED_BEFORE_BINDING)
            and _valid_integer(row.get("observed_at"))
        ),
        default=None,
    )


def _require_text(value: object, *, code: str, maximum: int = 512) -> None:
    if not _required_text(value, maximum=maximum):
        raise WorktreeLifecycleError(code)


def _require_integer(value: object, *, code: str, minimum: int = 0) -> None:
    if not _valid_integer(value, minimum=minimum):
        raise WorktreeLifecycleError(code)


def _require_canonical_absolute_path(value: object, *, code: str) -> None:
    if not isinstance(value, Path) or not value.is_absolute():
        raise WorktreeLifecycleError(code)
    if str(value) != os.path.normpath(str(value)):
        raise WorktreeLifecycleError(code)


@dataclass(frozen=True, slots=True)
class WorktreeBinding:
    repository_id: str
    canonical_source_path: Path
    git_common_directory: Path
    device: int
    inode: int
    mount_id: int

    @classmethod
    def from_creation_attestation(cls, attestation: object) -> WorktreeBinding:
        fields = (
            "repository_device",
            "repository_inode",
            "worktree_path",
            "worktree_device",
            "worktree_inode",
            "common_git_dir",
        )
        if any(not hasattr(attestation, field) for field in fields):
            raise WorktreeLifecycleError("worktree_origin_evidence_invalid")
        source = attestation.worktree_path
        if not isinstance(source, Path):
            raise WorktreeLifecycleError("worktree_origin_evidence_invalid")
        return cls(
            repository_id=(
                f"repo:{attestation.repository_device:x}:"
                f"{attestation.repository_inode:x}"
            ),
            canonical_source_path=source,
            git_common_directory=attestation.common_git_dir,
            device=attestation.worktree_device,
            inode=attestation.worktree_inode,
            mount_id=_mount_id(source),
        )

    def __post_init__(self) -> None:
        _require_text(self.repository_id, code="worktree_binding_invalid", maximum=128)
        _require_canonical_absolute_path(
            self.canonical_source_path, code="worktree_binding_invalid"
        )
        _require_canonical_absolute_path(
            self.git_common_directory, code="worktree_binding_invalid"
        )
        _require_integer(self.device, code="worktree_binding_invalid")
        _require_integer(self.inode, code="worktree_binding_invalid", minimum=1)
        _require_integer(self.mount_id, code="worktree_binding_invalid", minimum=1)


@dataclass(frozen=True, slots=True)
class ProcessIdentity:
    pid: int
    start_time_ticks: int
    boot_id: str

    def __post_init__(self) -> None:
        _require_integer(self.pid, code="process_identity_invalid", minimum=1)
        _require_integer(self.start_time_ticks, code="process_identity_invalid")
        _require_text(self.boot_id, code="process_identity_invalid", maximum=64)


@dataclass(frozen=True, slots=True)
class RuntimeProcessIdentity:
    pid: int
    start_time_ticks: int
    boot_id: str
    process_group_id: int
    cgroup_digest: str

    def __post_init__(self) -> None:
        _require_integer(self.pid, code="runtime_identity_invalid", minimum=1)
        _require_integer(self.start_time_ticks, code="runtime_identity_invalid")
        _require_text(self.boot_id, code="runtime_identity_invalid", maximum=64)
        _require_integer(
            self.process_group_id, code="runtime_identity_invalid", minimum=1
        )
        if len(self.cgroup_digest) != 64 or any(
            char not in "0123456789abcdef" for char in self.cgroup_digest
        ):
            raise WorktreeLifecycleError("runtime_identity_invalid")


@dataclass(frozen=True, slots=True)
class InitialWorkerUse:
    session_id: str
    assignment_id: str
    owner_pid: int
    owner_pidfd: int
    now: int


@dataclass(frozen=True, slots=True)
class UseLease:
    lease_id: str
    binding: WorktreeBinding
    principal_id: str
    session_id: str
    assignment_id: str
    revision: int
    fence: int
    owner_process: ProcessIdentity
    runtime_process: RuntimeProcessIdentity | None
    runtime_scope: G5ScopeIdentity | WorkerServiceScopeIdentity | None
    started_at: int

    def __post_init__(self) -> None:
        if type(self.binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("use_lease_invalid")
        if type(self.owner_process) is not ProcessIdentity:
            raise WorktreeLifecycleError("use_lease_invalid")
        if (
            self.runtime_process is not None
            and type(self.runtime_process) is not RuntimeProcessIdentity
        ):
            raise WorktreeLifecycleError("use_lease_invalid")
        if self.runtime_scope is not None:
            from the_hive.runtime_process import G5ScopeIdentity, WorkerServiceScopeIdentity

            if type(self.runtime_scope) not in (G5ScopeIdentity, WorkerServiceScopeIdentity):
                raise WorktreeLifecycleError("use_lease_invalid")
            if type(self.runtime_scope) is WorkerServiceScopeIdentity and (
                self.runtime_process is None
                or self.runtime_process.boot_id != self.runtime_scope.boot_id
            ):
                raise WorktreeLifecycleError("use_lease_invalid")
        _require_text(self.lease_id, code="use_lease_invalid", maximum=128)
        for value in (self.principal_id, self.session_id, self.assignment_id):
            _require_text(value, code="use_lease_invalid")
        _require_integer(self.revision, code="use_lease_invalid", minimum=1)
        _require_integer(self.fence, code="use_lease_invalid", minimum=1)
        _require_integer(self.started_at, code="use_lease_invalid")


@dataclass(frozen=True, slots=True)
class MaintenanceClaim:
    claim_id: str
    candidate: WorktreeBinding
    revision: int
    fence: int
    owner_process: ProcessIdentity
    claimed_at: int

    def __post_init__(self) -> None:
        if type(self.candidate) is not WorktreeBinding:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        if type(self.owner_process) is not ProcessIdentity:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        _require_text(self.claim_id, code="maintenance_claim_invalid", maximum=128)
        _require_integer(self.revision, code="maintenance_claim_invalid", minimum=1)
        _require_integer(self.fence, code="maintenance_claim_invalid", minimum=1)
        _require_integer(self.claimed_at, code="maintenance_claim_invalid")


@dataclass(frozen=True, slots=True)
class WorktreeLifecycleSnapshot:
    revision: int
    active_uses: tuple[UseLease, ...]
    maintenance_claims: tuple[MaintenanceClaim, ...]
    active_producer_bindings: tuple[tuple[str, WorktreeBinding], ...] = ()


@dataclass(frozen=True, slots=True)
class WorktreeUseStatus:
    last_use_ended_at: int | None
    in_use: bool
    claimed: bool


@dataclass(frozen=True, slots=True)
class WorktreeSourceOriginSnapshot:
    """Negative preview evidence from a single verified lifecycle document."""

    paths: frozenset[Path]
    directory_identities: frozenset[tuple[int, int]]
    native_references_active: bool = False
    protected_sources: Mapping[
        tuple[Path, int, int],
        tuple[WorktreeBinding, WorktreeUseStatus, tuple[Mapping[str, object], ...]] | None,
    ] = field(default_factory=lambda: MappingProxyType({}))

    def excludes(self, source: Path, info: os.stat_result) -> bool:
        # A recorded ancestor can affect the nearest-Git-root lookup. An inode
        # match under another path can be a moved worktree or a mount alias.
        return (
            source not in self.paths
            and (info.st_dev, info.st_ino) not in self.directory_identities
            and all(parent not in self.paths for parent in source.parents)
        )


@dataclass(frozen=True, slots=True, init=False)
class RuntimeBindingEvidence:
    """Sealed capture of a running child process returned by a launcher."""

    lease_id: str
    binding_key: str
    principal_id: str
    session_id: str
    assignment_id: str
    runtime_process: RuntimeProcessIdentity | None
    observed_at: int
    _seal: object

    @classmethod
    def capture(
        cls,
        lease: UseLease,
        process: subprocess.Popen[object],
        *,
        now: int,
    ) -> RuntimeBindingEvidence:
        if type(lease) is not UseLease or not isinstance(process, subprocess.Popen):
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        _require_integer(now, code="runtime_binding_evidence_invalid")
        if now < lease.started_at or process.poll() is not None:
            raise WorktreeLifecycleError("runtime_process_not_active")
        identity = _runtime_process_identity(process.pid)
        if identity.process_group_id != identity.pid:
            raise WorktreeLifecycleError("runtime_process_not_isolated")
        evidence = object.__new__(cls)
        object.__setattr__(evidence, "lease_id", lease.lease_id)
        object.__setattr__(evidence, "binding_key", _binding_key(lease.binding))
        object.__setattr__(evidence, "principal_id", lease.principal_id)
        object.__setattr__(evidence, "session_id", lease.session_id)
        object.__setattr__(evidence, "assignment_id", lease.assignment_id)
        object.__setattr__(evidence, "runtime_process", identity)
        object.__setattr__(evidence, "observed_at", now)
        object.__setattr__(evidence, "_seal", _RUNTIME_BINDING_SEAL)
        return evidence


@dataclass(frozen=True, slots=True, init=False)
class G5ScopeBindingEvidence:
    lease_id: str
    binding_key: str
    principal_id: str
    session_id: str
    assignment_id: str
    runtime_scope: G5ScopeIdentity
    runtime_process: RuntimeProcessIdentity | None
    observed_at: int
    _seal: object

    @classmethod
    def capture(
        cls,
        lease: UseLease,
        scope: PreparedAgentScope,
        *,
        now: int,
        adapter: SystemdUserCgroupAdapter | None = None,
    ) -> G5ScopeBindingEvidence:
        from the_hive.resource_cgroup import PreparedAgentScope, SystemdUserCgroupAdapter
        from the_hive.runtime_process import bind_g5_scope

        if type(lease) is not UseLease or type(scope) is not PreparedAgentScope:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        _require_integer(now, code="runtime_binding_evidence_invalid")
        if now < lease.started_at:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        try:
            identity = bind_g5_scope(scope.unit_name, scope.control_group)
        except Exception as exc:
            raise WorktreeLifecycleError("runtime_cgroup_binding_unavailable") from exc
        runtime_process = None
        if adapter is not None:
            if type(adapter) is not SystemdUserCgroupAdapter:
                raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
            pid = adapter.verified_runner_pid(scope)
            runtime_process = _runtime_process_identity(pid)
            _validate_live_binding(lease.binding)
            proc_cwd = Path(f"/proc/{pid}/cwd")
            cwd = proc_cwd.resolve(strict=True)
            if (
                not cwd.is_relative_to(lease.binding.canonical_source_path)
                or not os.path.samestat(cwd.stat(), proc_cwd.stat())
                or _mount_id(cwd) != lease.binding.mount_id
            ):
                raise WorktreeLifecycleError("runtime_worktree_mismatch")
            # A pathname observation alone cannot survive process exit or reuse.
            if adapter.verified_runner_pid(scope) != pid:
                raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
        evidence = object.__new__(cls)
        object.__setattr__(evidence, "lease_id", lease.lease_id)
        object.__setattr__(evidence, "binding_key", _binding_key(lease.binding))
        object.__setattr__(evidence, "principal_id", lease.principal_id)
        object.__setattr__(evidence, "session_id", lease.session_id)
        object.__setattr__(evidence, "assignment_id", lease.assignment_id)
        object.__setattr__(evidence, "runtime_scope", identity)
        object.__setattr__(evidence, "runtime_process", runtime_process)
        object.__setattr__(evidence, "observed_at", now)
        object.__setattr__(evidence, "_seal", _G5_SCOPE_BINDING_SEAL)
        return evidence


@dataclass(frozen=True, slots=True, init=False)
class RuntimeEndEvidence:
    """Opaque evidence that the bound runtime process has exited."""

    lease_id: str
    binding_key: str
    principal_id: str
    session_id: str
    assignment_id: str
    runtime_process: RuntimeProcessIdentity | None
    runtime_scope: G5ScopeIdentity | WorkerServiceScopeIdentity | None
    observed_at: int
    _seal: object

    @classmethod
    def observe(cls, lease: UseLease, *, now: int) -> RuntimeEndEvidence:
        if type(lease) is not UseLease:
            raise WorktreeLifecycleError("end_evidence_invalid")
        _require_integer(now, code="end_evidence_invalid")
        if lease.runtime_scope is not None:
            if not _runtime_scope_is_empty(lease.runtime_scope):
                raise WorktreeLifecycleError("runtime_process_active")
        elif lease.runtime_process is None:
            raise WorktreeLifecycleError("runtime_binding_pending")
        else:
            if _runtime_process_is_active(lease.runtime_process):
                raise WorktreeLifecycleError("runtime_process_active")
            raise WorktreeLifecycleError("runtime_reference_boundary_unavailable")
        if now < lease.started_at or (
            lease.runtime_process is not None
            and _process_is_active(lease.runtime_process)
        ):
            raise WorktreeLifecycleError("runtime_process_active")
        evidence = object.__new__(cls)
        object.__setattr__(evidence, "lease_id", lease.lease_id)
        object.__setattr__(evidence, "binding_key", _binding_key(lease.binding))
        object.__setattr__(evidence, "principal_id", lease.principal_id)
        object.__setattr__(evidence, "session_id", lease.session_id)
        object.__setattr__(evidence, "assignment_id", lease.assignment_id)
        object.__setattr__(evidence, "runtime_process", lease.runtime_process)
        object.__setattr__(evidence, "runtime_scope", lease.runtime_scope)
        object.__setattr__(evidence, "observed_at", now)
        object.__setattr__(evidence, "_seal", _END_EVIDENCE_SEAL)
        return evidence


_WORKER_USE_COMPLETION_SEAL = object()


@dataclass(frozen=True, slots=True, init=False, repr=False)
class WorkerUseCompletion:
    """The owner finished the filesystem handback and committed the lease end."""

    lease: UseLease
    _seal: object

    @classmethod
    def _issue(cls, lease: UseLease) -> WorkerUseCompletion:
        completion = object.__new__(cls)
        object.__setattr__(completion, "lease", lease)
        object.__setattr__(completion, "_seal", _WORKER_USE_COMPLETION_SEAL)
        return completion

    def confirms(self, lease: UseLease) -> bool:
        return (
            type(self) is WorkerUseCompletion
            and getattr(self, "_seal", None) is _WORKER_USE_COMPLETION_SEAL
            and self.lease == lease
        )


@dataclass(frozen=True, slots=True)
class _TreeState:
    binding: WorktreeBinding
    origin: Mapping[str, object] | None
    revision: int
    fence: int
    active_uses: tuple[UseLease, ...]
    maintenance_claim: MaintenanceClaim | None
    use_history: tuple[Mapping[str, object], ...]
    maintenance_history: tuple[Mapping[str, object], ...]
    maintenance_operation: Mapping[str, object] | None
    temporary_producers: tuple[Mapping[str, object], ...]


def _boot_id() -> str:
    try:
        value = (
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )
    except OSError as exc:
        raise WorktreeLifecycleError("process_identity_unavailable") from exc
    _require_text(value, code="process_identity_unavailable", maximum=64)
    return value


def _read_process_stat(pid: int) -> tuple[str, int, int] | None:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise WorktreeLifecycleError("process_identity_unavailable") from exc
    right_paren = text.rfind(")")
    if right_paren < 0:
        raise WorktreeLifecycleError("process_identity_unavailable")
    fields = text[right_paren + 1 :].split()
    if len(fields) <= 19 or len(fields[0]) != 1:
        raise WorktreeLifecycleError("process_identity_unavailable")
    try:
        start_time_ticks = int(fields[19])
        process_group_id = int(fields[2])
    except ValueError as exc:
        raise WorktreeLifecycleError("process_identity_unavailable") from exc
    return fields[0], start_time_ticks, process_group_id


def _current_process_identity() -> ProcessIdentity:
    info = _read_process_stat(os.getpid())
    if info is None:
        raise WorktreeLifecycleError("process_identity_unavailable")
    return ProcessIdentity(os.getpid(), info[1], _boot_id())


def _process_is_active(identity: ProcessIdentity | RuntimeProcessIdentity) -> bool:
    if _boot_id() != identity.boot_id:
        return False
    info = _read_process_stat(identity.pid)
    if info is None or info[1] != identity.start_time_ticks:
        return False
    return info[0] not in {"Z", "X"}


def _cgroup_digest(pid: int) -> str:
    try:
        content = Path(f"/proc/{pid}/cgroup").read_bytes()
    except OSError as exc:
        raise WorktreeLifecycleError("runtime_cgroup_unavailable") from exc
    if not content:
        raise WorktreeLifecycleError("runtime_cgroup_unavailable")
    return hashlib.sha256(content).hexdigest()


def _runtime_process_identity(pid: int) -> RuntimeProcessIdentity:
    info = _read_process_stat(pid)
    if info is None or info[0] in {"Z", "X"}:
        raise WorktreeLifecycleError("runtime_process_not_active")
    return RuntimeProcessIdentity(
        pid=pid,
        start_time_ticks=info[1],
        boot_id=_boot_id(),
        process_group_id=info[2],
        cgroup_digest=_cgroup_digest(pid),
    )


def _runtime_process_is_active(identity: RuntimeProcessIdentity) -> bool:
    if _boot_id() != identity.boot_id:
        return False
    info = _read_process_stat(identity.pid)
    if info is not None and info[1] == identity.start_time_ticks:
        if _cgroup_digest(identity.pid) != identity.cgroup_digest:
            return True
        if info[0] not in {"Z", "X"}:
            return True
    # A Popen leader cannot prove that descendants in other sessions exited.
    return True


def _mount_id(path: Path, *, project_fd: int | None = None) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags) if project_fd is None else os.dup(project_fd)
        try:
            text = Path(f"/proc/self/fdinfo/{descriptor}").read_text(encoding="ascii")
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise WorktreeLifecycleError("worktree_mount_identity_unavailable") from exc
    for line in text.splitlines():
        if line.startswith("mnt_id:"):
            try:
                return int(line.partition(":")[2].strip())
            except ValueError as exc:
                raise WorktreeLifecycleError(
                    "worktree_mount_identity_unavailable"
                ) from exc
    raise WorktreeLifecycleError("worktree_mount_identity_unavailable")


def _validate_live_binding(binding: WorktreeBinding) -> None:
    try:
        source = binding.canonical_source_path
        common = binding.git_common_directory
        if (
            source.resolve(strict=True) != source
            or common.resolve(strict=True) != common
        ):
            raise WorktreeLifecycleError("worktree_binding_changed")
        source_info = source.stat(follow_symlinks=False)
        common_info = common.stat(follow_symlinks=False)
    except WorktreeLifecycleError:
        raise
    except OSError as exc:
        raise WorktreeLifecycleError("worktree_binding_unavailable") from exc
    if (
        not stat.S_ISDIR(source_info.st_mode)
        or not stat.S_ISDIR(common_info.st_mode)
        or source_info.st_dev != binding.device
        or source_info.st_ino != binding.inode
        or _mount_id(source) != binding.mount_id
    ):
        raise WorktreeLifecycleError("worktree_binding_changed")
    actual_common = _git_common_directory(source)
    if actual_common != common:
        raise WorktreeLifecycleError("worktree_git_common_mismatch")


def _git_common_directory(source: Path) -> Path:
    metadata = source / ".git"
    try:
        info = metadata.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise WorktreeLifecycleError("worktree_git_metadata_untrusted")
        if stat.S_ISDIR(info.st_mode):
            git_directory = metadata.resolve(strict=True)
        elif stat.S_ISREG(info.st_mode):
            content = metadata.read_text(encoding="utf-8").strip()
            if not content.startswith("gitdir:"):
                raise WorktreeLifecycleError("worktree_git_metadata_invalid")
            target = Path(content.partition(":")[2].strip())
            git_directory = (
                target if target.is_absolute() else source / target
            ).resolve(strict=True)
        else:
            raise WorktreeLifecycleError("worktree_git_metadata_invalid")
        common_file = git_directory / "commondir"
        if common_file.exists():
            common_target = Path(common_file.read_text(encoding="utf-8").strip())
            common = (
                common_target
                if common_target.is_absolute()
                else git_directory / common_target
            ).resolve(strict=True)
        else:
            common = git_directory
        if not common.is_dir():
            raise WorktreeLifecycleError("worktree_git_metadata_invalid")
        return common
    except WorktreeLifecycleError:
        raise
    except (OSError, UnicodeError) as exc:
        raise WorktreeLifecycleError("worktree_git_metadata_invalid") from exc


def _binding_payload(binding: WorktreeBinding) -> dict[str, object]:
    return {
        "repository_id": binding.repository_id,
        "canonical_source_path": str(binding.canonical_source_path),
        "git_common_directory": str(binding.git_common_directory),
        "device": binding.device,
        "inode": binding.inode,
        "mount_id": binding.mount_id,
    }


def _binding_from_payload(payload: object) -> WorktreeBinding:
    if not isinstance(payload, Mapping) or set(payload) != {
        "repository_id",
        "canonical_source_path",
        "git_common_directory",
        "device",
        "inode",
        "mount_id",
    }:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    if not isinstance(payload["canonical_source_path"], str) or not isinstance(
        payload["git_common_directory"], str
    ):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    return WorktreeBinding(
        repository_id=payload["repository_id"],
        canonical_source_path=Path(payload["canonical_source_path"]),
        git_common_directory=Path(payload["git_common_directory"]),
        device=payload["device"],
        inode=payload["inode"],
        mount_id=payload["mount_id"],
    )


def _binding_key(binding: WorktreeBinding) -> str:
    encoded = json.dumps(
        {"device": binding.device, "inode": binding.inode},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _process_payload(identity: ProcessIdentity) -> dict[str, object]:
    return {
        "pid": identity.pid,
        "start_time_ticks": identity.start_time_ticks,
        "boot_id": identity.boot_id,
    }


def _process_from_payload(payload: object) -> ProcessIdentity:
    if not isinstance(payload, Mapping) or set(payload) != {
        "pid",
        "start_time_ticks",
        "boot_id",
    }:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    return ProcessIdentity(
        pid=payload["pid"],
        start_time_ticks=payload["start_time_ticks"],
        boot_id=payload["boot_id"],
    )


def _runtime_process_payload(
    identity: RuntimeProcessIdentity,
) -> dict[str, object]:
    return {
        "pid": identity.pid,
        "start_time_ticks": identity.start_time_ticks,
        "boot_id": identity.boot_id,
        "process_group_id": identity.process_group_id,
        "cgroup_digest": identity.cgroup_digest,
    }


def _runtime_process_from_payload(payload: object) -> RuntimeProcessIdentity:
    if not isinstance(payload, Mapping) or set(payload) != {
        "pid",
        "start_time_ticks",
        "boot_id",
        "process_group_id",
        "cgroup_digest",
    }:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    return RuntimeProcessIdentity(
        pid=payload["pid"],
        start_time_ticks=payload["start_time_ticks"],
        boot_id=payload["boot_id"],
        process_group_id=payload["process_group_id"],
        cgroup_digest=payload["cgroup_digest"],
    )


def _runtime_scope_payload(identity: G5ScopeIdentity | WorkerServiceScopeIdentity) -> dict[str, object]:
    result = asdict(identity)
    if "worker_uid" in result and result["worker_uid"] is None:
        del result["worker_uid"], result["worker_gid"]
    return result


def _runtime_scope_from_payload(payload: object) -> G5ScopeIdentity | WorkerServiceScopeIdentity:
    from the_hive.runtime_process import G5ScopeIdentity, WorkerServiceScopeIdentity

    fields = {"unit_name", "control_group", "invocation_id", "device", "inode"}
    if not isinstance(payload, Mapping) or set(payload) not in (
        fields, fields | {"boot_id"}, fields | {"boot_id", "worker_uid", "worker_gid"},
    ):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    try:
        if "boot_id" in payload:
            return WorkerServiceScopeIdentity(**payload)
        return G5ScopeIdentity(**payload)
    except Exception as exc:
        raise WorktreeLifecycleError("lifecycle_state_invalid") from exc


def _runtime_scope_is_empty(identity: G5ScopeIdentity | WorkerServiceScopeIdentity) -> bool:
    from the_hive.runtime_process import WorkerServiceScopeIdentity, g5_scope_is_empty, worker_service_scope_is_empty

    if type(identity) is WorkerServiceScopeIdentity:
        return worker_service_scope_is_empty(identity)
    return g5_scope_is_empty(identity)

def _worker_artifact_run_id(lease: UseLease) -> str:
    return "worker-" + hashlib.sha256(lease.lease_id.encode("ascii")).hexdigest()[:32]


def _lease_payload(lease: UseLease) -> dict[str, object]:
    return {
        "lease_id": lease.lease_id,
        "principal_id": lease.principal_id,
        "session_id": lease.session_id,
        "assignment_id": lease.assignment_id,
        "revision": lease.revision,
        "fence": lease.fence,
        "owner_process": _process_payload(lease.owner_process),
        "runtime_process": (
            None
            if lease.runtime_process is None
            else _runtime_process_payload(lease.runtime_process)
        ),
        "runtime_scope": (
            None
            if lease.runtime_scope is None
            else _runtime_scope_payload(lease.runtime_scope)
        ),
        "started_at": lease.started_at,
    }


def _lease_from_payload(binding: WorktreeBinding, payload: object) -> UseLease:
    legacy_fields = {
        "lease_id",
        "principal_id",
        "session_id",
        "assignment_id",
        "revision",
        "fence",
        "owner_process",
        "runtime_process",
        "started_at",
    }
    if not isinstance(payload, Mapping) or frozenset(payload) not in {
        frozenset(legacy_fields),
        frozenset(legacy_fields | {"runtime_scope"}),
    }:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    return UseLease(
        lease_id=payload["lease_id"],
        binding=binding,
        principal_id=payload["principal_id"],
        session_id=payload["session_id"],
        assignment_id=payload["assignment_id"],
        revision=payload["revision"],
        fence=payload["fence"],
        owner_process=_process_from_payload(payload["owner_process"]),
        runtime_process=(
            None
            if payload["runtime_process"] is None
            else _runtime_process_from_payload(payload["runtime_process"])
        ),
        runtime_scope=(
            None
            if payload.get("runtime_scope") is None
            else _runtime_scope_from_payload(payload.get("runtime_scope"))
        ),
        started_at=payload["started_at"],
    )


def _claim_payload(claim: MaintenanceClaim) -> dict[str, object]:
    return {
        "claim_id": claim.claim_id,
        "revision": claim.revision,
        "fence": claim.fence,
        "owner_process": _process_payload(claim.owner_process),
        "claimed_at": claim.claimed_at,
    }


def _claim_from_payload(
    candidate: WorktreeBinding, payload: object
) -> MaintenanceClaim:
    if not isinstance(payload, Mapping) or set(payload) != {
        "claim_id",
        "revision",
        "fence",
        "owner_process",
        "claimed_at",
    }:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    return MaintenanceClaim(
        claim_id=payload["claim_id"],
        candidate=candidate,
        revision=payload["revision"],
        fence=payload["fence"],
        owner_process=_process_from_payload(payload["owner_process"]),
        claimed_at=payload["claimed_at"],
    )


def _runtime_reference_count(
    document: Mapping[str, object], identity: RuntimeProcessIdentity
) -> int:
    expected = _runtime_process_payload(identity)
    count = 0
    for tree in document["worktrees"].values():
        for lease in tree["active_uses"]:
            if lease["runtime_process"] == expected:
                count += 1
    return count


def _g5_scope_reference_count(
    document: Mapping[str, object], identity: G5ScopeIdentity | WorkerServiceScopeIdentity
) -> int:
    expected = _runtime_scope_payload(identity)
    count = 0
    for tree in document["worktrees"].values():
        for lease in tree["active_uses"]:
            if lease["runtime_scope"] == expected:
                count += 1
    return count


def _empty_document() -> dict[str, object]:
    return {
        "schema_version": 2,
        "revision": 0,
        "worktrees": {},
        "native_references": [],
    }


def _empty_tree(
    binding: WorktreeBinding,
    origin: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "binding": _binding_payload(binding),
        "origin": None if origin is None else dict(origin),
        "revision": 0,
        "fence": 0,
        "active_uses": [],
        "maintenance_claim": None,
        "maintenance_operation": None,
        "use_history": [],
        "maintenance_history": [],
        "temporary_producers": [],
    }


def _temporary_producer_records(
    value: Mapping[str, object], *, schema_version: int
) -> tuple[Mapping[str, object], ...]:
    """Upgrade surviving legacy evidence without inventing runtime ends."""
    # _tree_state has already validated the history mappings and active leases.
    active_uses = cast(list[Mapping[str, object]], value["active_uses"])
    rows: object
    if schema_version == 1:
        history = cast(list[Mapping[str, object]], value["use_history"])
        legacy_rows: list[dict[str, object]] = []
        for event in history:
            if event.get("event") != "temporary_producer_started":
                continue
            ends = [
                row.get("observed_at")
                for row in history
                if row.get("event") == "process_exit_observed"
                and row.get("lease_id") == event.get("lease_id")
            ]
            ended_at = ends[0] if len(ends) == 1 else None
            if (
                not _valid_integer(ended_at)
                or not _valid_integer(event.get("created_at"))
                or cast(int, ended_at) < cast(int, event["created_at"])
                or any(
                    lease["lease_id"] == event.get("lease_id") for lease in active_uses
                )
            ):
                ended_at = None
            legacy_rows.append({**event, "ended_at": ended_at})
        rows = legacy_rows
    else:
        rows = value["temporary_producers"]
    if not isinstance(rows, list):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    paths: set[str] = set()
    for row in rows:
        if (
            not isinstance(row, Mapping)
            or set(row)
            != {
                "lease_id",
                "event",
                "path",
                "device",
                "inode",
                "mount_id",
                "created_at",
                "ended_at",
            }
            or row["event"] != "temporary_producer_started"
            or not _required_text(row["lease_id"], maximum=128)
            or not _required_text(row["path"], maximum=4096)
            or not Path(row["path"]).is_absolute()
            or os.path.normpath(row["path"]) != row["path"]
            or not _valid_integer(row["device"])
            or not _valid_integer(row["inode"], minimum=1)
            or not _valid_integer(row["mount_id"], minimum=1)
            or not _valid_integer(row["created_at"])
            or (
                row["ended_at"] is not None
                and (
                    not _valid_integer(row["ended_at"])
                    or row["ended_at"] < row["created_at"]
                )
            )
            or row["path"] in paths
            or (
                row["ended_at"] is not None
                and any(lease["lease_id"] == row["lease_id"] for lease in active_uses)
            )
        ):
            raise WorktreeLifecycleError("lifecycle_state_invalid")
        paths.add(row["path"])
    return tuple(dict(row) for row in rows)


def _tree_state(key: str, value: object, *, schema_version: int = 2) -> _TreeState:
    if not isinstance(value, Mapping):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    legacy_value: Mapping[str, object]
    if schema_version == 2:
        if "temporary_producers" not in value:
            raise WorktreeLifecycleError("lifecycle_state_invalid")
        legacy_value = {k: v for k, v in value.items() if k != "temporary_producers"}
    else:
        legacy_value = value
    if frozenset(legacy_value) not in {
        frozenset(
            {
                "binding",
                "revision",
                "fence",
                "active_uses",
                "maintenance_claim",
                "use_history",
                "maintenance_history",
            }
        ),
        frozenset(
            {
                "binding",
                "origin",
                "revision",
                "fence",
                "active_uses",
                "maintenance_claim",
                "use_history",
                "maintenance_history",
            }
        ),
        frozenset(
            {
                "binding",
                "revision",
                "fence",
                "active_uses",
                "maintenance_claim",
                "maintenance_operation",
                "use_history",
                "maintenance_history",
            }
        ),
        frozenset(
            {
                "binding",
                "origin",
                "revision",
                "fence",
                "active_uses",
                "maintenance_claim",
                "maintenance_operation",
                "use_history",
                "maintenance_history",
            }
        ),
    }:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    binding = _binding_from_payload(value["binding"])
    if _binding_key(binding) != key:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    _require_integer(value["revision"], code="lifecycle_state_invalid")
    _require_integer(value["fence"], code="lifecycle_state_invalid")
    origin = value.get("origin")
    if origin is not None and (
        not isinstance(origin, Mapping)
        or set(origin)
        != {
            "attestation_id",
            "agent_id",
            "repository_device",
            "repository_inode",
            "worktree_device",
            "worktree_inode",
            "common_git_device",
            "common_git_inode",
            "creation_generation",
            "created_at_utc",
        }
        or not _required_text(origin["attestation_id"], maximum=64)
        or not _required_text(origin["agent_id"], maximum=200)
        or not _valid_integer(origin["repository_device"])
        or not _valid_integer(origin["repository_inode"], minimum=1)
        or not _valid_integer(origin["worktree_device"])
        or not _valid_integer(origin["worktree_inode"], minimum=1)
        or not _valid_integer(origin["common_git_device"])
        or not _valid_integer(origin["common_git_inode"], minimum=1)
        or not _required_text(origin["creation_generation"], maximum=64)
        or not _required_text(origin["created_at_utc"], maximum=64)
    ):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    if origin is not None:
        try:
            repository_id = (
                f"repo:{origin['repository_device']:x}:{origin['repository_inode']:x}"
            )
            origin_matches_binding = (
                binding.repository_id == repository_id
                and origin["worktree_device"] == binding.device
                and origin["worktree_inode"] == binding.inode
            )
        except (KeyError, TypeError, ValueError):
            origin_matches_binding = False
        if not origin_matches_binding:
            raise WorktreeLifecycleError("lifecycle_state_invalid")
    if not isinstance(value["active_uses"], list):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    uses = tuple(_lease_from_payload(binding, row) for row in value["active_uses"])
    if len({lease.lease_id for lease in uses}) != len(uses):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    raw_claim = value["maintenance_claim"]
    claim = None if raw_claim is None else _claim_from_payload(binding, raw_claim)
    if claim is not None and (
        uses or claim.revision != value["revision"] or claim.fence != value["fence"]
    ):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    operation = value.get("maintenance_operation")
    if operation is not None:
        operation_keys = {
            "claim_id",
            "phase",
            "operation_kind",
            "source_device",
            "source_inode",
            "source_mount_id",
            "git_common_device",
            "git_common_inode",
            "archive_path",
            "archive_manifest_sha256",
            "archive_device",
            "archive_inode",
            "gitdir_relative",
            "gitdir_device",
            "gitdir_inode",
            "archive_lock_path",
            "archive_lock_device",
            "archive_lock_inode",
            "archive_lock_mount_id",
            "temporary_source_path",
            "temporary_source_device",
            "temporary_source_inode",
            "temporary_source_mount_id",
            "temporary_producer_lease_id",
            "collision_evidence",
        }
        current_legacy_operation_keys = operation_keys - {
            "archive_lock_path",
            "archive_lock_device",
            "archive_lock_inode",
            "archive_lock_mount_id",
        }
        previous_operation_keys = operation_keys - {
            "operation_kind",
            "temporary_source_path",
            "temporary_source_device",
            "temporary_source_inode",
            "temporary_source_mount_id",
            "temporary_producer_lease_id",
        }
        accepted_operation_keys = {
            frozenset(current_legacy_operation_keys),
            frozenset(current_legacy_operation_keys - {"collision_evidence"}),
            frozenset(operation_keys),
            frozenset(operation_keys - {"collision_evidence"}),
            frozenset(previous_operation_keys),
            frozenset(previous_operation_keys - {"collision_evidence"}),
            frozenset(
                previous_operation_keys
                - {
                    "archive_lock_path",
                    "archive_lock_device",
                    "archive_lock_inode",
                    "archive_lock_mount_id",
                }
            ),
            frozenset(
                previous_operation_keys
                - {
                    "archive_lock_path",
                    "archive_lock_device",
                    "archive_lock_inode",
                    "archive_lock_mount_id",
                    "collision_evidence",
                }
            ),
        }
        raw_operation_keys = (
            frozenset(operation) if isinstance(operation, Mapping) else frozenset()
        )
        phase = operation.get("phase") if isinstance(operation, Mapping) else None
        archive_recorded = phase in {
            "archive_verified",
            "quarantine_started",
            "quarantined",
            "deleting",
            "removed",
            "restored",
        } or (phase == "recovery_hold" and operation.get("archive_path") is not None)
        if (
            claim is None
            or not isinstance(operation, Mapping)
            or raw_operation_keys not in accepted_operation_keys
            or operation.get("claim_id") != claim.claim_id
            or phase
            not in {
                "claimed",
                "archiving",
                "archive_verified",
                "quarantine_started",
                "quarantined",
                "deleting",
                "removed",
                "restored",
                "recovery_hold",
            }
            or operation.get("source_device") != binding.device
            or operation.get("source_inode") != binding.inode
            or operation.get("source_mount_id") != binding.mount_id
            or operation.get("operation_kind", "worktree")
            not in {"worktree", "temporary"}
            or (
                "collision_evidence" in operation
                and operation.get("collision_evidence") is not None
                and (
                    not isinstance(operation.get("collision_evidence"), Mapping)
                    or set(operation["collision_evidence"])
                    != {
                        "reason",
                        "source_name",
                        "quarantine_name",
                        "source_parent_device",
                        "source_parent_inode",
                        "quarantine_parent_device",
                        "quarantine_parent_inode",
                        "moved_device",
                        "moved_inode",
                    }
                    or operation["collision_evidence"].get("reason")
                    != "source_name_occupied_after_handoff"
                    or operation["collision_evidence"].get("source_name")
                    != Path(operation.get("temporary_source_path", "")).name
                    or operation["collision_evidence"].get("quarantine_name")
                    != "temporary"
                    or any(
                        not _valid_integer(
                            operation["collision_evidence"].get(key), minimum=1
                        )
                        for key in (
                            "source_parent_device",
                            "source_parent_inode",
                            "quarantine_parent_device",
                            "quarantine_parent_inode",
                            "moved_device",
                            "moved_inode",
                        )
                    )
                    or phase != "recovery_hold"
                )
            )
            or not _valid_integer(operation.get("git_common_device"))
            or not _valid_integer(operation.get("git_common_inode"), minimum=1)
            or archive_recorded != (isinstance(operation.get("archive_path"), str))
            or archive_recorded
            != (isinstance(operation.get("archive_manifest_sha256"), str))
            or archive_recorded != _valid_integer(operation.get("archive_device"))
            or archive_recorded
            != _valid_integer(operation.get("archive_inode"), minimum=1)
            or archive_recorded
            != (
                isinstance(operation.get("gitdir_relative"), str)
                if operation.get("operation_kind", "worktree") == "worktree"
                else operation.get("gitdir_relative") is None
            )
            or archive_recorded
            != (
                _valid_integer(operation.get("gitdir_device"))
                if operation.get("operation_kind", "worktree") == "worktree"
                else operation.get("gitdir_device") is None
            )
            or archive_recorded
            != (
                _valid_integer(operation.get("gitdir_inode"), minimum=1)
                if operation.get("operation_kind", "worktree") == "worktree"
                else operation.get("gitdir_inode") is None
            )
            or (
                operation.get("operation_kind", "worktree") == "temporary"
                and (
                    not isinstance(operation.get("temporary_source_path"), str)
                    or not Path(operation["temporary_source_path"]).is_absolute()
                    or not _valid_integer(operation.get("temporary_source_device"))
                    or not _valid_integer(
                        operation.get("temporary_source_inode"), minimum=1
                    )
                    or not _valid_integer(
                        operation.get("temporary_source_mount_id"), minimum=1
                    )
                    or not isinstance(operation.get("temporary_producer_lease_id"), str)
                )
            )
            or (
                raw_operation_keys == frozenset(operation_keys)
                and (
                    not (
                        operation.get("archive_lock_path") is None
                        and operation.get("archive_lock_device") is None
                        and operation.get("archive_lock_inode") is None
                        and operation.get("archive_lock_mount_id") is None
                    )
                    and not (
                        isinstance(operation.get("archive_lock_path"), str)
                        and Path(operation["archive_lock_path"]).is_absolute()
                        and str(Path(operation["archive_lock_path"]))
                        == os.path.normpath(operation["archive_lock_path"])
                        and _valid_integer(operation.get("archive_lock_device"))
                        and _valid_integer(
                            operation.get("archive_lock_inode"), minimum=1
                        )
                        and _valid_integer(
                            operation.get("archive_lock_mount_id"), minimum=1
                        )
                    )
                )
            )
        ):
            raise WorktreeLifecycleError("lifecycle_state_invalid")
    if claim is not None and operation is None:
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    use_history = value["use_history"]
    maintenance_history = value["maintenance_history"]
    if (
        not isinstance(use_history, list)
        or not isinstance(maintenance_history, list)
        or len(use_history) > _MAX_HISTORY_PER_WORKTREE
        or len(maintenance_history) > _MAX_HISTORY_PER_WORKTREE
        or any(not isinstance(row, Mapping) for row in use_history)
        or any(not isinstance(row, Mapping) for row in maintenance_history)
    ):
        raise WorktreeLifecycleError("lifecycle_state_invalid")
    return _TreeState(
        binding=binding,
        origin=None if origin is None else dict(origin),
        revision=value["revision"],
        fence=value["fence"],
        active_uses=uses,
        maintenance_claim=claim,
        use_history=tuple(dict(row) for row in use_history),
        maintenance_history=tuple(dict(row) for row in maintenance_history),
        maintenance_operation=(None if operation is None else dict(operation)),
        temporary_producers=_temporary_producer_records(
            value, schema_version=schema_version
        ),
    )


def _validate_document(document: object) -> dict[str, object]:
    if not isinstance(document, Mapping) or frozenset(document) not in {frozenset({'schema_version', 'revision', 'worktrees'}), frozenset({'schema_version', 'revision', 'worktrees', 'native_references'}), frozenset({'schema_version', 'revision', 'worktrees', 'native_references', 'ram_runs'}), frozenset({'schema_version', 'revision', 'worktrees', 'native_references', 'ram_runs', 'producer_runs'}), frozenset({'schema_version', 'revision', 'worktrees', 'native_references', 'ram_runs', 'producer_runs', 'quality_runs', 'native_associations'})}:
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    if type(document['schema_version']) is not int or document['schema_version'] not in {1, 2, 3, 4, 5}:
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    if (document['schema_version'] >= 3) != ('ram_runs' in document):
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    if (document['schema_version'] == 5) != ('quality_runs' in document and 'native_associations' in document):
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    if (document['schema_version'] >= 4) != ('producer_runs' in document):
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    _require_integer(document['revision'], code='lifecycle_state_invalid')
    worktrees = document['worktrees']
    if not isinstance(worktrees, Mapping):
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    references = document.get('native_references', [])
    if not isinstance(references, list) or len(references) > 4096:
        raise WorktreeLifecycleError('lifecycle_state_invalid')
    reference_ids: set[str] = set()
    for reference in references:
        if not isinstance(reference, Mapping) or set(reference) != {'reference_id', 'created_at'} or (not _required_text(reference['reference_id'], maximum=128)) or (not _valid_integer(reference['created_at'])) or (reference['reference_id'] in reference_ids):
            raise WorktreeLifecycleError('lifecycle_state_invalid')
        reference_ids.add(reference['reference_id'])
    physical_keys: set[str] = set()
    upgraded_worktrees = {}
    for key, value in worktrees.items():
        if not _required_text(key, maximum=64):
            raise WorktreeLifecycleError('lifecycle_state_invalid')
        tree = _tree_state(key, value, schema_version=min(document['schema_version'], 2))
        upgraded_worktrees[key] = {**value, 'temporary_producers': [dict(row) for row in tree.temporary_producers]}
        physical_key = _binding_key(tree.binding)
        if physical_key in physical_keys:
            raise WorktreeLifecycleError('lifecycle_state_invalid')
        physical_keys.add(physical_key)
    result = dict(document)
    result['schema_version'] = document['schema_version'] if 'ram_runs' in document else 2
    result['worktrees'] = upgraded_worktrees
    result['native_references'] = [dict(reference) for reference in references]
    if 'ram_runs' in document:
        _ram_runs(result)
    if 'producer_runs' in document:
        _producer_runs(result)
    if 'quality_runs' in document:
        _quality_runs(result)
        _native_associations(result)
    return result


class WorktreeLifecycleStore:
    """Store active worktree uses and exclusive maintenance claims."""

    def __init__(self, state: HiveStateStore) -> None:
        if not isinstance(state, HiveStateStore):
            raise WorktreeLifecycleError("lifecycle_state_store_invalid")
        self._state = state

    def _coordinator(self):
        owner = getattr(self._state, "_lifecycle_coordinator", None)
        if owner is None:
            raise HiveStateError("lifecycle_source_unavailable")
        return owner

    @contextmanager
    def _owner_entry(self, *, host=None, read_only=False):
        try:
            with self._coordinator().enter(
                self, host=host, read_only=read_only
            ) as session:
                yield session
        except HiveStateError as exc:
            # Existing Server/Runner callers already handle this owner error.
            raise WorktreeLifecycleError(str(exc)) from exc

    @contextmanager
    def hold_owner_inputs(self):
        """Hold outer owner leases before Native/Archive guards, without State."""
        try:
            with self._coordinator().hold_inputs():
                yield
        except HiveStateError as exc:
            raise WorktreeLifecycleError(str(exc)) from exc

    @contextmanager
    def native_writer_transaction(self):
        """Join the existing Native/Pin writer to its canonical Host transaction."""
        from the_hive.hive.lifecycle_owner import HostLifecycleSource, LifecycleSourceLifetime

        source = self._coordinator().source
        underlying = source.source if type(source) is LifecycleSourceLifetime else source
        if type(underlying) is HostLifecycleSource:
            with underlying.native_writer_transaction():
                yield
        else:
            yield

    def enroll(self):
        with self._coordinator().enter(self, initial=True) as session:
            return session.commit(_empty_document(), kind="ENROLL")

    def import_legacy(self):
        with self._coordinator().enter(self, initial=True) as session:
            original, _anchor = self._owner_observe_local()
            if original is None:
                raise HiveStateError("lifecycle_import_source_missing")
            document = self._owner_validate_bytes(original)
            return session.commit(document, kind="IMPORT", original=original)

    def adopt_protected_legacy(self):
        """Begin prospective tracking without asserting complete old history.

        The existing owner must independently attest its held current sources.
        Adoption retains the byte stream and every opaque reference. It cannot
        discharge old uncertainty or authorize destructive maintenance.
        """
        with self._coordinator().enter(self, initial=True) as session:
            original, _anchor = self._owner_observe_local()
            if original is None:
                raise HiveStateError("lifecycle_import_source_missing")
            document = self._owner_validate_bytes(original)
            return session.commit(
                document, kind="ADOPT_PROTECTED_LEGACY", original=original
            )

    def _prospective_native_references(self, document):
        return self._coordinator().session().prospective_native_references(document)

    def _append_prospective_native_reference(self, document, reference_id, now) -> str:
        """Record a new reference separately from the other native effects."""
        occupied = {row["reference_id"] for row in document["native_references"]}
        prefix = "prospective-" + hashlib.sha256(reference_id.encode("utf-8")).hexdigest()
        # Historical IDs are arbitrary schema-valid strings. Check the whole
        # existing namespace under the real transaction lock on every effect.
        for _attempt in range(16):
            key = prefix + "-" + secrets.token_hex(16)
            if key not in occupied:
                document["native_references"].append({"reference_id": key, "created_at": now})
                return key
        raise WorktreeLifecycleError("native_reference_identity_unavailable")

    def rebind(self, previous_runtime=None):
        with self._coordinator().enter(
            self, previous=previous_runtime, rebind=True
        ) as session:
            raw, _head, _digest, _fresh = session.verify_stable(allow_previous=True)
            return session.commit(self._owner_validate_bytes(raw), kind="REBIND")

    def recover_lifecycle(self, transaction_id):
        with self._coordinator().enter(self, recovery=True, recover_update=True) as session:
            return session.recover(transaction_id)

    def _owner_active(self):
        owner = self._coordinator()
        session = owner._active.get()
        if session is None or session.store._state is not self._state:
            raise HiveStateError("lifecycle_context_required")

    @staticmethod
    def _owner_validate_bytes(raw):
        if type(raw) is not bytes or len(raw) > MAX_HIVE_STATE_BYTES:
            raise HiveStateError("lifecycle_payload_invalid")

        def reject_constant(value):
            raise ValueError("nonfinite lifecycle number")

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise HiveStateError("lifecycle_duplicate_field")
                result[key] = value
            return result

        try:
            document = json.loads(
                raw, object_pairs_hook=unique, parse_constant=reject_constant
            )
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise HiveStateError("lifecycle_payload_invalid") from exc
        _validate_document(document)
        # Validate without dropping original fields or changing legacy schemas.
        return document

    def _owner_observe_local(self):
        self._owner_active()
        try:
            payload = self._state._read_private_bytes_locked(
                _STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES
            )
        except HiveStateError as exc:
            if str(exc) != "state_not_found":
                raise
            payload = None
        with self._state._lifecycle_anchor_parent() as (parent, key):
            anchor = self._state._lifecycle_anchor(parent, key)
        return payload, anchor

    def _owner_set_anchor(self, committed, pending):
        self._owner_active()
        self._state._ensure_writable()
        with self._state._lifecycle_anchor_parent() as (parent, key):
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise HiveStateError("lifecycle_private_parent_required")
            current = self._state._lifecycle_anchor(parent, key)
            anchor = {
                "root": list(self._state.physical_identity),
                "lock": self._state._authority_lock_identity(),
                "committed": committed,
                "pending": pending,
            }
            os.setxattr(
                parent,
                key,
                self._state._encode(anchor),
                os.XATTR_CREATE if current is None else os.XATTR_REPLACE,
            )
            os.fsync(parent)

    def _owner_write_payload_bytes(self, raw):
        self._owner_active()
        self._owner_validate_bytes(raw)
        self._state._replace_private_bytes_locked(_STATE_PATH, raw)

    @classmethod
    def for_source_quality(cls, runtime) -> WorktreeLifecycleStore:
        """Use the existing operator state, never a caller-selected QA root."""
        store = cls(runtime.state)
        store._coordinator()
        return store

    def prepare_source_quality_run(self, owner: object, *, now: int) -> SourceQualityRun:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            if type(owner) is not SourceQualityProducer or owner.store is not self:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            if self._coordinator().runtime.state is not self._state:
                raise WorktreeLifecycleError('quality_state_authority_mismatch')
            owner._authority.revalidate()
            _require_integer(now, code='lifecycle_time_invalid')
            run = owner._authority.issue_run(self._state.physical_identity, now)
            document = self._read_locked()
            keys = {_binding_key(run.source), _binding_key(run.main)}
            for key, tree in cast(dict[str, dict[str, object]], document['worktrees']).items():
                if key in keys and (tree['maintenance_claim'] is not None or tree['active_uses']):
                    raise WorktreeLifecycleError('quality_source_busy')
            if any((row['phase'] != 'ended' and _binding_key(_producer_from_payload(row['run']).binding) in keys for row in _producer_runs(document).values())):
                raise WorktreeLifecycleError('quality_source_busy')
            if any((_ram_run_from_payload(row['run']).binding_key in keys and (row['reservation'] is None or cast(dict[str, object], row['reservation'])['phase'] != 'released') for row in _ram_runs(document).values())):
                raise WorktreeLifecycleError('quality_source_busy')
            rows = _quality_runs(document)
            for old in rows.values():
                old_run = _quality_run_from_payload(old['run'])
                if (old_run.common_key, old_run.run_id) == (run.common_key, run.run_id):
                    raise WorktreeLifecycleError('quality_run_already_used')
                if old['phase'] != 'ended' and _binding_key(old_run.source) == _binding_key(run.source):
                    raise WorktreeLifecycleError('quality_source_busy')
            rows[run.quality_id] = {'run': _quality_run_payload(run), 'revision': 1, 'phase': 'active', 'steps': [], 'failure': None, 'end': None, 'ended_at': None, 'storage_retirement': 'not_authorized'}
            _upgrade_quality_schema(document)
            document['quality_runs'] = rows
            document['revision'] = cast(int, document['revision']) + 1
            owner._authority.revalidate()
            self._write_locked(document)
            return run

    def quality_runs(self) -> tuple[SourceQualityRun, ...]:
        with self._owner_entry():
            return tuple((_quality_run_from_payload(row['run']) for row in _quality_runs(self._read_locked()).values()))

    def _quality_match(self, document: Mapping[str, object], run: SourceQualityRun) -> dict[str, object]:
        if type(run) is not SourceQualityRun or run.owner_process != _current_process_identity() or (run.local_device, run.local_inode) != self._state.physical_identity:
            raise WorktreeLifecycleError('quality_run_identity_changed')
        row = _quality_runs(document).get(run.quality_id)
        if row is None or row['run'] != _quality_run_payload(run):
            raise WorktreeLifecycleError('quality_run_stale')
        return row

    def prepare_quality_step(self, owner: object, *, name: str, now: int) -> QualityStepRun:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            if type(owner) is not SourceQualityProducer or owner.store is not self:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            owner._authority.revalidate()
            _require_text(name, code='quality_step_invalid', maximum=128)
            _require_integer(now, code='lifecycle_time_invalid')
            document = self._read_locked()
            row = self._quality_match(document, owner.run)
            if any((item['phase'] in {'applying', 'held'} for item in cast(dict[str, dict[str, object]], row.get('formatters', {})).values())):
                raise WorktreeLifecycleError('formatter_adoption_incomplete')
            steps = cast(list[dict[str, object]], row['steps'])
            if row['phase'] != 'active' or len(steps) >= 256 or any((step['phase'] != 'ended' for step in steps)):
                raise WorktreeLifecycleError('quality_step_conflict')
            step = QualityStepRun(owner.run.quality_id, len(steps) + 1, name, secrets.token_hex(24), owner.run.run_id, owner.run.source, _current_process_identity(), now)
            steps.append({'step': _quality_step_payload(step), 'revision': 1, 'phase': 'prepared', 'runtime': None, 'end': None, 'results': None, 'claim': None, 'teardown': None, 'ended_at': None})
            row['revision'] = cast(int, row['revision']) + 1
            document['revision'] = cast(int, document['revision']) + 1
            owner._authority.revalidate()
            self._write_locked(document)
            return step

    def _quality_step_match(self, document: Mapping[str, object], step: QualityStepRun, owner: object) -> tuple[dict[str, object], dict[str, object]]:
        from the_hive.runtime_process import ProjectProducer, SourceQualityProducer
        if type(owner) is not ProjectProducer or owner.store is not self or owner.run != step or (type(owner._quality) is not SourceQualityProducer) or (owner._quality.run.quality_id != step.quality_id) or (step.owner_process != _current_process_identity()):
            raise WorktreeLifecycleError('quality_issuer_invalid')
        row = self._quality_match(document, owner._quality.run)
        steps = cast(list[dict[str, object]], row['steps'])
        if step.step_number > len(steps) or steps[step.step_number - 1]['step'] != _quality_step_payload(step):
            raise WorktreeLifecycleError('quality_step_stale')
        return (row, steps[step.step_number - 1])

    def bind_quality_step(self, step: QualityStepRun, owner: object) -> str:
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            document = self._read_locked()
            row, item = self._quality_step_match(document, step, owner)
            if row['phase'] != 'active' or item['phase'] != 'prepared':
                raise WorktreeLifecycleError('quality_step_conflict')
            runtime = owner.revalidate_held_start()
            item.update(phase='bound', runtime=runtime, revision=cast(int, item['revision']) + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            return _producer_digest(item)

    def release_quality_step(self, step: QualityStepRun, owner: object) -> None:
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            row, item = self._quality_step_match(self._read_locked(), step, owner)
            if row['phase'] != 'active' or item['phase'] != 'bound' or item['runtime'] != owner.revalidate_held_start():
                raise WorktreeLifecycleError('quality_exec_binding_changed')
            owner._release_user_exec_locked()

    def abort_quality_run(self, owner: object, *, failure: str) -> None:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            if type(owner) is not SourceQualityProducer or owner.store is not self:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            _require_text(failure, code='quality_failure_invalid', maximum=128)
            document = self._read_locked()
            row = self._quality_match(document, owner.run)
            if row['phase'] == 'ended':
                raise WorktreeLifecycleError('quality_run_ended')
            row.update(phase='aborting', failure=row['failure'] or failure, revision=cast(int, row['revision']) + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)

    def claim_quality_step_end(self, step: QualityStepRun, owner: object, *, now: int) -> ProducerClaim:
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            _require_integer(now, code='lifecycle_time_invalid')
            document = self._read_locked()
            _row, item = self._quality_step_match(document, step, owner)
            if item['phase'] != 'bound' or now < step.created_at:
                raise WorktreeLifecycleError('quality_step_conflict')
            end, results = owner.revalidate_completed(item['runtime'])
            claim = ProducerClaim(step.producer_id, secrets.token_hex(24), cast(int, item['revision']) + 1, _current_process_identity())
            item.update(phase='teardown_claimed', end=end, results=results, claim=asdict(claim), revision=claim.revision, ended_at=now)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            return claim

    def finish_quality_step(self, step: QualityStepRun, claim: ProducerClaim, owner: object) -> None:
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer or type(claim) is not ProducerClaim or claim.owner != _current_process_identity():
                raise WorktreeLifecycleError('quality_issuer_invalid')
            document = self._read_locked()
            _row, item = self._quality_step_match(document, step, owner)
            if item['phase'] != 'teardown_claimed' or item['claim'] != asdict(claim) or item['revision'] != claim.revision:
                raise WorktreeLifecycleError('quality_claim_stale')
            receipt = owner.revalidate_teardown(item['runtime'], item['results'])
            item.update(phase='ended', teardown=receipt, revision=claim.revision + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)

    def register_quality_formatter(self, owner: object, stage: FormatterProjection) -> None:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            from the_hive.quality_formatter import FormatterProjection
            if type(owner) is not SourceQualityProducer or owner.store is not self or type(stage) is not FormatterProjection or (stage.owner is not owner) or (stage not in owner._formatters):
                raise WorktreeLifecycleError('formatter_issuer_invalid')
            stage.revalidate(full=True)
            document = self._read_locked()
            row = self._quality_match(document, owner.run)
            formats = cast(dict[str, dict[str, object]], row.setdefault('formatters', {}))
            if row['phase'] != 'active' or owner.run.guard_phase != 'precommit' or formats:
                raise WorktreeLifecycleError('formatter_operation_conflict')
            formats[stage.formatter_id] = {'prepared_sha256': stage.sha256, 'phase': 'prepared', 'producer_id': None, 'native_manifest': None, 'receipt': None, 'failure': None}
            row['revision'] = cast(int, row['revision']) + 1
            document['revision'] = cast(int, document['revision']) + 1
            stage.revalidate(full=True)
            self._write_locked(document)

    def adopt_quality_formatter(self, owner: object, stage: FormatterProjection) -> FormatterAdoption:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            from the_hive.quality_formatter import FormatterProjection
            if type(owner) is not SourceQualityProducer or owner.store is not self or type(stage) is not FormatterProjection or (stage.owner is not owner) or (stage not in owner._formatters):
                raise WorktreeLifecycleError('formatter_issuer_invalid')
            document = self._read_locked()
            row = self._quality_match(document, owner.run)
            formats = cast(dict[str, dict[str, object]], row.get('formatters', {}))
            item = formats.get(stage.formatter_id)
            if row['phase'] != 'active' or owner.run.guard_phase != 'precommit' or item is None or (item['phase'] != 'prepared') or (item['prepared_sha256'] != stage.sha256):
                raise WorktreeLifecycleError('formatter_claim_stale')
            stage.validate_adoption()
            assert stage.result is not None and stage.child is not None
            if not isinstance(stage.child.run, QualityStepRun):
                raise WorktreeLifecycleError('formatter_native_end_missing')
            _row, step = self._quality_step_match(document, stage.child.run, stage.child)
            if step['phase'] != 'ended' or cast(dict[str, object], step['results'])['manifest_digest'] != stage.result.manifest_sha256:
                raise WorktreeLifecycleError('formatter_native_end_missing')
            item.update(phase='applying', producer_id=stage.result.producer_id, native_manifest=stage.result.manifest_sha256)
            row['revision'] = cast(int, row['revision']) + 1
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            try:
                receipt = stage._apply_locked()
                item.update(phase='applied', receipt=receipt.sha256)
            except BaseException as error:
                stage.phase = 'held'
                item.update(phase='held', failure=type(error).__name__)
                row['revision'] = cast(int, row['revision']) + 1
                document['revision'] = cast(int, document['revision']) + 1
                try:
                    self._write_locked(document)
                except BaseException as hold_error:
                    error.add_note(
                        'formatter_hold_commit_uncertain: R20 held-state commit failed; '
                        'inspect and recover the durable transaction before resolving '
                        'the retained formatter exchange; no completed hold is asserted'
                    )
                    raise error from hold_error
                raise
            row['revision'] = cast(int, row['revision']) + 1
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            return receipt

    def reject_quality_formatter(self, owner: object, stage: FormatterProjection) -> None:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            from the_hive.quality_formatter import FormatterProjection
            if type(owner) is not SourceQualityProducer or owner.store is not self or type(stage) is not FormatterProjection or (stage.owner is not owner) or (stage not in owner._formatters):
                raise WorktreeLifecycleError('formatter_issuer_invalid')
            document = self._read_locked()
            row = self._quality_match(document, owner.run)
            item = cast(dict[str, dict[str, object]], row.get('formatters', {})).get(stage.formatter_id)
            if item is None or item['phase'] != 'prepared' or stage.phase not in {'prepared', 'executed'} or (stage.child is not None and stage.child.phase != 'ended'):
                raise WorktreeLifecycleError('formatter_rejection_end_unknown')
            receipt = stage._journal('rejected-no-adoption', {'executed': stage.result is not None})
            item.update(phase='rejected', receipt=receipt, failure='formatter_rejected')
            row.update(phase='aborting', failure=row['failure'] or 'formatter_rejected', revision=cast(int, row['revision']) + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            stage.phase = 'rejected'
            owner._failure = owner._failure or 'formatter_rejected'

    def finish_source_quality_run(self, owner: object, *, now: int) -> None:
        with self._owner_entry():
            from the_hive.runtime_process import SourceQualityProducer
            if type(owner) is not SourceQualityProducer or owner.store is not self:
                raise WorktreeLifecycleError('quality_issuer_invalid')
            _require_integer(now, code='lifecycle_time_invalid')
            document = self._read_locked()
            row = self._quality_match(document, owner.run)
            if any((item['phase'] not in {'applied', 'rejected'} for item in cast(dict[str, dict[str, object]], row.get('formatters', {})).values())):
                raise WorktreeLifecycleError('formatter_adoption_incomplete')
            if row['phase'] not in {'active', 'aborting'} or any((step['phase'] != 'ended' for step in cast(list[dict[str, object]], row['steps']))):
                raise WorktreeLifecycleError('quality_run_incomplete')
            receipt = owner.revalidate_durable_end()
            if now < owner.run.created_at:
                raise WorktreeLifecycleError('lifecycle_time_invalid')
            row.update(phase='ended', end=receipt, ended_at=now, revision=cast(int, row['revision']) + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)

    def prepare_producer_run(self, registry: RepositoryRegistry, access: StorageAccess, principals: object, *, project_id: str, principal_id: str, assignment_id: str, session_id: str, run_id: str, medium: str='disk', now: int, use_lease: UseLease | None=None) -> ProducerRun:
        """Persist a non-worktree intent; this grants neither mount nor exec.

                    The original open StorageAccess and persistent PrincipalRegistry remain
                    with the runner through completion. Run IDs are never recycled, including
                    after a crash or a completed producer. No synthetic UseLease is created.
                    """
        with self._owner_entry() as session:
            from the_hive.hive.principals import PrincipalRegistry
            if type(registry) is not RepositoryRegistry or type(access) is not StorageAccess or type(principals) is not PrincipalRegistry or (principals._state is None) or (principals._state.physical_identity != self._state.physical_identity) or (access._registry is not registry) or (access._binding.repo_id != project_id) or (medium not in {'disk', 'ram'}):
                raise WorktreeLifecycleError('producer_owner_invalid')
            for value in (assignment_id, session_id, run_id):
                _require_text(value, code='producer_identity_invalid', maximum=128)
            _require_integer(now, code='lifecycle_time_invalid')
            principal = principals.get(principal_id)
            registered = registry.get(project_id)
            if principal.state != 'active' or principal.repo_id not in {None, project_id} or (not registry.validate(project_id).allowed) or (registered.common_git_identity is None):
                raise WorktreeLifecycleError('producer_principal_unavailable')
            access.revalidate()
            common = registered.common_git_identity
            session.access(project_id, registry, common.key, access.generation)
            source_info = registered.local_root.stat(follow_symlinks=False)
            binding = WorktreeBinding(f'repo:{source_info.st_dev:x}:{source_info.st_ino:x}', registered.local_root, common.path, source_info.st_dev, source_info.st_ino, _mount_id(registered.local_root))
            _validate_live_binding(binding)
            if use_lease is not None:
                if type(use_lease) is not UseLease or use_lease.owner_process != _current_process_identity() or use_lease.principal_id != principal_id or (use_lease.session_id != session_id) or (use_lease.assignment_id != assignment_id) or (use_lease.runtime_scope is not None) or (use_lease.runtime_process is not None) or (use_lease.binding.git_common_directory != common.path) or (not use_lease.binding.canonical_source_path.is_relative_to(access.collection('worktrees').canonical_path)):
                    raise WorktreeLifecycleError('producer_worktree_use_invalid')
                binding = use_lease.binding
            run = ProducerRun(secrets.token_hex(24), project_id, run_id, principal_id, principal.version, assignment_id, session_id, registered.config_digest, access.generation, common.key, binding, medium, _current_process_identity(), *self._state.physical_identity, now, use_lease)
            document = self._read_locked()
            _assert_no_quality_reference(document, _binding_key(binding))
            rows = _producer_runs(document)
            if use_lease is not None:
                self._producer_use(document, run)
                if any(((joined := _producer_from_payload(row['run']).use_lease) is not None and joined.lease_id == use_lease.lease_id and (row['phase'] != 'ended') for row in rows.values())):
                    raise WorktreeLifecycleError('producer_lease_already_joined')
            if self._prospective_native_references(document) or any((tree.get('maintenance_claim') is not None for tree in cast(dict[str, dict[str, object]], document['worktrees']).values())):
                raise WorktreeLifecycleError('producer_reference_conflict')
            if any(((_producer_from_payload(row['run']).project_id, _producer_from_payload(row['run']).run_id) == (project_id, run_id) for row in rows.values())):
                raise WorktreeLifecycleError('producer_run_already_used')
            rows[run.producer_id] = {'run': _producer_payload(run), 'revision': 1, 'phase': 'prepared', 'runtime': None, 'end': None, 'claim': None, 'results': None, 'teardown': None, 'ended_at': None}
            document.update(schema_version=max(4, cast(int, document['schema_version'])), producer_runs=rows, ram_runs=_ram_runs(document))
            document['revision'] = cast(int, document['revision']) + 1
            access.revalidate()
            if self._producer_principal(principal_id) != principal:
                raise WorktreeLifecycleError('producer_principal_changed')
            self._write_locked(document)
            self._record_host_producer_event(run, 'prepared', previous_state=None)
            return run

    def _producer_principal(self, principal_id: str) -> Principal:
        self._owner_active()
        from the_hive.hive.principals import PrincipalRegistry

        return PrincipalRegistry(self._state).get(principal_id)

    def _producer_use(self, document: dict[str, object], run: ProducerRun) -> tuple[dict[str, object], UseLease] | None:
        """Called under the existing local lock; no nested host or scope lock."""
        original = run.use_lease
        if original is None:
            return None
        tree = self._get_tree(document, _binding_key(run.binding), run.binding, create=False)
        if tree is None or tree["maintenance_claim"] is not None or self._prospective_native_references(document):
            raise WorktreeLifecycleError("producer_use_conflict")
        found = [item for item in cast(list[dict[str, object]], tree["active_uses"]) if item["lease_id"] == original.lease_id]
        if len(found) != 1:
            raise WorktreeLifecycleError("producer_use_stale")
        lease = _lease_from_payload(run.binding, found[0])
        row = cast(dict[str, dict[str, object]], document.get("producer_runs", {})).get(run.producer_id)
        runtime = row.get("runtime") if row is not None else None
        scope = _runtime_scope_from_payload(runtime["scope"]) if isinstance(runtime, dict) else None
        expected = original if scope is None else replace(original, revision=lease.revision,
                                                           fence=lease.fence, runtime_scope=scope)
        if lease != expected or lease.owner_process != _current_process_identity():
            raise WorktreeLifecycleError("producer_use_stale")
        _validate_live_binding(run.binding)
        return tree, lease

    def producer_use_lease(self, run: ProducerRun) -> UseLease | None:
        """Current real lease; None after the atomically joined producer end."""
        with self._owner_entry():
            document = self._read_locked()
            row = self._producer_match(document, run)
            if row["phase"] == "ended":
                return None
            joined = self._producer_use(document, run)
            return joined[1] if joined is not None else None

    def _bind_producer_use(self, document: dict[str, object], run: ProducerRun,
                           runtime: Mapping[str, object]) -> None:
        joined = self._producer_use(document, run)
        if joined is None:
            return
        tree, lease = joined
        scope = _runtime_scope_from_payload(runtime["scope"])
        if lease.runtime_scope is not None or _g5_scope_reference_count(document, scope):
            raise WorktreeLifecycleError("producer_use_runtime_conflict")
        tree["revision"] = cast(int, tree["revision"]) + 1
        tree["fence"] = cast(int, tree["fence"]) + 1
        bound = replace(lease, revision=cast(int, tree["revision"]), fence=cast(int, tree["fence"]),
                        runtime_scope=scope)
        uses = cast(list[dict[str, object]], tree["active_uses"])
        uses.remove(_lease_payload(lease))
        uses.append(_lease_payload(bound))

    def _end_producer_use(self, document: dict[str, object], run: ProducerRun,
                          observed_at: int) -> None:
        joined = self._producer_use(document, run)
        if joined is None:
            return
        tree, lease = joined
        if lease.runtime_scope is None or _g5_scope_reference_count(document, lease.runtime_scope) != 1:
            raise WorktreeLifecycleError("producer_use_reference_conflict")
        # The native issuer already proved complete family wait, SSD durability,
        # regular unmount and PIDFD/scope end. No negative PID-only end is used.
        for item in cast(list[dict[str, object]], tree["temporary_producers"]):
            if item["lease_id"] == lease.lease_id:
                item["ended_at"] = observed_at
        expected = {**_lease_payload(lease), "binding": _binding_payload(lease.binding)}
        for reference in _native_associations(document).values():
            if reference["lease"] == expected:
                if reference["phase"] != "associated":
                    raise WorktreeLifecycleError("native_association_stale")
                reference.update(phase="runtime_ended_retained",
                    runtime_end={"scope": asdict(lease.runtime_scope), "observed_at": observed_at},
                    revision=cast(int, reference["revision"]) + 1)
        cast(list[dict[str, object]], tree["active_uses"]).remove(_lease_payload(lease))
        history = cast(list[dict[str, object]], tree["use_history"])
        history.append({"lease_id": lease.lease_id, "event": "process_exit_observed", "observed_at": observed_at})
        del history[:-_MAX_HISTORY_PER_WORKTREE]
        tree["revision"] = cast(int, tree["revision"]) + 1
        tree["fence"] = cast(int, tree["fence"]) + 1


    def producer_runs(self) -> tuple[ProducerRun, ...]:
        """Durable active and ended records, independent of bounded histories."""
        with self._owner_entry(read_only=True):
            return tuple((_producer_from_payload(row['run']) for row in _producer_runs(self._read_locked()).values()))

    def producer_state(self, run: ProducerRun) -> ProducerState:
        """Read the actual phase/end for maintenance; a Run alone is no end."""
        with self._owner_entry(read_only=True):
            row = self._producer_match(self._read_locked(), run)
            return _producer_state_from_row(run, row)

    def producer_states(self) -> tuple[ProducerState, ...]:
        """Read all producer phases from one held owner document."""
        with self._owner_entry(read_only=True):
            rows = _producer_runs(self._read_locked())
            local_identity = self._state.physical_identity
            states = []
            for row in rows.values():
                run = _producer_from_payload(row["run"])
                if (run.local_device, run.local_inode) != local_identity:
                    raise WorktreeLifecycleError("producer_local_identity_changed")
                if row["run"] != _producer_payload(run):
                    raise WorktreeLifecycleError("producer_run_stale")
                states.append(_producer_state_from_row(run, row))
            return tuple(states)

    def recover_producer_commit(self, run: ProducerRun, *, transaction_id: str) -> ProducerState:
        with self._coordinator().enter(self, recovery=True, recover_update=True) as session:
            session.recover(transaction_id)
            self._producer_match(self._read_locked(), run)
        return self.producer_state(run)

    def _producer_match(self, document: Mapping[str, object], run: ProducerRun) -> dict[str, object]:
        if type(run) is not ProducerRun or (run.local_device, run.local_inode) != self._state.physical_identity:
            raise WorktreeLifecycleError('producer_local_identity_changed')
        row = _producer_runs(document).get(run.producer_id)
        if row is None or row['run'] != _producer_payload(run):
            raise WorktreeLifecycleError('producer_run_stale')
        return row

    def bind_producer_start(self, run: ProducerRun | QualityStepRun, owner: object) -> str:
        """Consume the native holder's kernel proof while User-Exec is held."""
        if type(run) is QualityStepRun:
            return self.bind_quality_step(run, owner)
        if not isinstance(run, ProducerRun):
            raise WorktreeLifecycleError('producer_run_invalid')
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer or owner.run != run or owner.store is not self:
                raise WorktreeLifecycleError('producer_issuer_invalid')
            document = self._read_locked()
            row = self._producer_match(document, run)
            if row['phase'] != 'prepared' or self._prospective_native_references(document):
                raise WorktreeLifecycleError('producer_start_conflict')
            runtime = owner.revalidate_held_start()
            previous_state = _producer_digest(row)
            self._bind_producer_use(document, run, runtime)
            identity_fields = ('holder_pid', 'holder_start_ticks', 'boot_id', 'pidfd_device', 'pidfd_inode')
            if any((isinstance(other['runtime'], dict) and all((other['runtime'].get(key) == runtime.get(key) for key in identity_fields)) for other in _producer_runs(document).values() if other is not row)):
                raise WorktreeLifecycleError('producer_runtime_already_bound')
            row.update(phase='bound', runtime=runtime, revision=cast(int, row['revision']) + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            self._record_host_producer_event(run, 'bound', previous_state=previous_state)
            return _producer_digest(row)

    def release_producer_exec(self, run: ProducerRun | QualityStepRun, owner: object) -> None:
        """Serialize the actual X message with local references and host CAS.

                    The already durable bound record remains active across a crash at X.
                    This is not a caller callback or a Boolean admission bypass.
                    """
        if type(run) is QualityStepRun:
            self.release_quality_step(run, owner)
            return
        if not isinstance(run, ProducerRun):
            raise WorktreeLifecycleError('producer_run_invalid')
        from the_hive.runtime_process import ProjectProducer
        if type(owner) is not ProjectProducer or owner.run != run or owner.store is not self:
            raise WorktreeLifecycleError('producer_issuer_invalid')

        def release(local: dict[str, object]) -> None:
            self._producer_use(local, run)
            row = self._producer_match(local, run)
            if row['phase'] != 'bound' or self._prospective_native_references(local) or row['runtime'] != owner.revalidate_held_start():
                raise WorktreeLifecycleError('producer_exec_binding_changed')
            owner._release_user_exec_locked()
        if run.medium == 'ram':
            with self._ram_transaction() as (_host, ledger, local):
                if owner._ram_token is None:
                    raise WorktreeLifecycleError('producer_ram_still_unbound')
                reserved = self._ram_match(ledger, local, owner._ram_token)
                if reserved['phase'] != 'mounted':
                    raise WorktreeLifecycleError('producer_ram_still_unbound')
                release(local)
        else:
            with self._owner_entry():
                release(self._read_locked())

    def claim_producer_end(self, run: ProducerRun | QualityStepRun, owner: object, *, now: int) -> ProducerClaim:
        """Positive family wait + both EOFs + durable SSD evidence; no refund."""
        if type(run) is QualityStepRun:
            return self.claim_quality_step_end(run, owner, now=now)
        if not isinstance(run, ProducerRun):
            raise WorktreeLifecycleError('producer_run_invalid')
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer or owner.run != run or owner.store is not self:
                raise WorktreeLifecycleError('producer_issuer_invalid')
            _require_integer(now, code='lifecycle_time_invalid')
            document = self._read_locked()
            row = self._producer_match(document, run)
            if row['phase'] != 'bound' or now < run.created_at or self._prospective_native_references(document):
                raise WorktreeLifecycleError('producer_end_conflict')
            self._producer_use(document, run)
            end, results = owner.revalidate_completed(row['runtime'])
            previous_state = _producer_digest(row)
            claim = ProducerClaim(run.producer_id, secrets.token_hex(24), cast(int, row['revision']) + 1, _current_process_identity())
            row.update(phase='teardown_claimed', end=end, results=results, claim=asdict(claim), revision=claim.revision, ended_at=now)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            self._record_host_producer_event(run, 'teardown_claimed', previous_state=previous_state)
            return claim

    def finish_producer(self, run: ProducerRun | QualityStepRun, claim: ProducerClaim, owner: object) -> None:
        if type(run) is QualityStepRun:
            self.finish_quality_step(run, claim, owner)
            return
        if not isinstance(run, ProducerRun):
            raise WorktreeLifecycleError('producer_run_invalid')
        with self._owner_entry():
            from the_hive.runtime_process import ProjectProducer
            if type(owner) is not ProjectProducer or owner.run != run or owner.store is not self or (type(claim) is not ProducerClaim) or (claim.owner != _current_process_identity()):
                raise WorktreeLifecycleError('producer_issuer_invalid')
            document = self._read_locked()
            row = self._producer_match(document, run)
            if row['claim'] != asdict(claim) or row['phase'] != 'teardown_claimed' or row['revision'] != claim.revision or self._prospective_native_references(document):
                raise WorktreeLifecycleError('producer_claim_stale')
            for projection in _ram_runs(document).values():
                if projection.get('producer') == _producer_payload(run):
                    token = projection['reservation']
                    if not isinstance(token, dict) or token['phase'] != 'released':
                        raise WorktreeLifecycleError('producer_ram_still_reserved')
            receipt = owner.revalidate_teardown(row['runtime'], row['results'])
            previous_state = _producer_digest(row)
            self._end_producer_use(document, run, cast(int, row['ended_at']))
            row.update(phase='ended', teardown=receipt, revision=claim.revision + 1)
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            self._record_host_producer_event(run, 'ended', previous_state=previous_state)

    def prepare_producer_ram(self, producer: ProducerRun, access: StorageAccess) -> RamRunBinding:
        """Join the SAME host ledger using an explicit producer projection."""
        with self._owner_entry() as session:
            session.access(
                producer.project_id, access._registry,
                producer.common_git_key, producer.registry_generation,
            )
            if producer.medium != 'ram' or type(access) is not StorageAccess:
                raise WorktreeLifecycleError('producer_medium_mismatch')
            access.revalidate()
            if access._binding.repo_id != producer.project_id or access.generation != producer.registry_generation:
                raise WorktreeLifecycleError('producer_storage_changed')
            run = RamRunBinding(secrets.token_hex(24), producer.run_id, producer.project_id, producer.registry_digest, producer.registry_generation, _binding_key(producer.binding), producer.producer_id, *self._state.physical_identity, 'owned_direct_child', str(access.location('tmp/ram', object_id=producer.run_id).canonical_path), str(access.location('artifacts', object_id=producer.run_id).canonical_path))
            local = self._read_locked()
            row = self._producer_match(local, producer)
            if row['phase'] != 'prepared' or any((item.get('producer') == _producer_payload(producer) for item in _ram_runs(local).values())):
                raise WorktreeLifecycleError('producer_ram_already_prepared')
            rows = _ram_runs(local)
            rows[run.run_key] = {'run': asdict(run), 'producer': _producer_payload(producer), 'reservation': None}
            local['ram_runs'] = rows
            local['revision'] = cast(int, local['revision']) + 1
            access.revalidate()
            self._write_locked(local)
            return run

    def initialize_host_ram_authority(self) -> None:
        """Explicit host-owner enrollment; reserve never initializes state."""
        host = HiveStateStore.canonical_host()
        with host.locked():
            host.initialize_host_authority_locked(
                _HOST_RAM_PATH,
                {
                    "schema_version": 1,
                    "ledger_epoch": secrets.token_hex(32),
                    "host": {
                        "machine_id": _ram_machine_id(),
                        "operator_uid": os.geteuid(),
                        "root": list(host.physical_identity),
                    },
                    "revision": 0,
                    "reservations": {},
                },
            )

    @contextmanager
    def _ram_transaction(
        self, *, recover: bool = False
    ) -> Iterator[tuple[HiveStateStore, dict[str, object], dict[str, object]]]:
        host = HiveStateStore.canonical_host()
        if (
            host.physical_identity == self._state.physical_identity
            and host._root != self._state._root
        ):
            raise WorktreeLifecycleError("ram_state_alias")
        # Sole lock order. Existing local-only operations never acquire host.
        with self._owner_entry(host=host):
            ledger = _ram_host_document(
                host.read_host_authority_locked(_HOST_RAM_PATH, recover=recover), host
            )
            local = self._read_locked()
            yield host, ledger, local

    def prepare_ram_run(
        self,
        lease: UseLease,
        registry: RepositoryRegistry,
        *,
        project_id: str,
        run_id: str,
        runner_kind: str,
        now: int,
    ) -> RamRunBinding:
        """Register a child execution under a real lease and registry project.

        This is neither mount nor execution permission. The registry owner must
        retain/revalidate its usage fence through the runner's admission proof.
        """
        if type(lease) is not UseLease or type(registry) is not RepositoryRegistry:
            raise WorktreeLifecycleError("ram_run_owner_invalid")
        _require_integer(now, code="lifecycle_time_invalid")
        if now < lease.started_at or not registry.validate(project_id).allowed:
            raise WorktreeLifecycleError("ram_project_unavailable")
        _validate_live_binding(lease.binding)
        registered = registry.get(project_id)
        result = subprocess.run(
            [
                "git",
                "-C",
                str(registered.local_root),
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        common = Path(result.stdout.strip()).stat(follow_symlinks=False)
        expected = lease.binding.git_common_directory.stat(follow_symlinks=False)
        if (common.st_dev, common.st_ino) != (expected.st_dev, expected.st_ino):
            raise WorktreeLifecycleError("ram_project_binding_mismatch")
        generation = registry.storage_generation
        common_key = (
            f"{lease.binding.git_common_directory}\0{expected.st_dev}:{expected.st_ino}"
        )
        with self._owner_entry() as owner_session:
            access = owner_session.access(project_id, registry, common_key, generation)
            ram = access.location("tmp/ram", object_id=run_id)
            artifacts = access.location("artifacts", object_id=run_id)
            run = RamRunBinding(
                secrets.token_hex(24),
                run_id,
                project_id,
                registered.config_digest,
                generation,
                _binding_key(lease.binding),
                lease.lease_id,
                *self._state.physical_identity,
                runner_kind,
                str(ram.canonical_path),
                str(artifacts.canonical_path),
            )
            with self._owner_entry():
                document = self._read_locked()
                tree = self._get_tree(
                    document, run.binding_key, lease.binding, create=False
                )
                if tree is None or _lease_payload(lease) not in cast(
                    list[dict[str, object]], tree["active_uses"]
                ):
                    raise WorktreeLifecycleError("use_lease_stale")
                if (
                    tree["maintenance_claim"] is not None
                    or self._prospective_native_references(document)
                ):
                    raise WorktreeLifecycleError("ram_reference_conflict")
                rows = _ram_runs(document)
                if any(
                    _ram_run_from_payload(row["run"]).project_id == project_id
                    and _ram_run_from_payload(row["run"]).run_id == run_id
                    for row in rows.values()
                ):
                    raise WorktreeLifecycleError("ram_run_already_prepared")
                rows[run.run_key] = {
                    "run": asdict(run),
                    "lease": {
                        **_lease_payload(lease),
                        "binding": _binding_payload(lease.binding),
                    },
                    "reservation": None,
                }
                document.update(schema_version=max(cast(int, document["schema_version"]), 4 if "producer_runs" in document else 3), ram_runs=rows)
                document["revision"] = cast(int, document["revision"]) + 1
                access.revalidate()
                self._write_locked(document)
            return run

    def _ram_local_run(
        self, local: Mapping[str, object], run: RamRunBinding
    ) -> dict[str, object]:
        if (run.local_device, run.local_inode) != self._state.physical_identity:
            raise WorktreeLifecycleError("ram_local_root_mismatch")
        row = _ram_runs(local).get(run.run_key)
        if row is None or row["run"] != asdict(run):
            raise WorktreeLifecycleError("ram_run_stale")
        return row

    def cancel_prepared_ram_run(self, run: RamRunBinding) -> None:
        """Drop only an intent that never acquired mount/exec authority."""
        with self._ram_transaction() as (_, ledger, local):
            projection = self._ram_local_run(local, run)
            if projection["reservation"] is not None or run.run_key in cast(
                dict[str, dict[str, object]], ledger["reservations"]
            ):
                raise WorktreeLifecycleError("ram_run_already_reserved")
            rows = _ram_runs(local)
            del rows[run.run_key]
            local["ram_runs"] = rows
            local["revision"] = cast(int, local["revision"]) + 1
            self._write_locked(local)

    def _ram_commit(
        self,
        host: HiveStateStore,
        ledger: dict[str, object],
        local: dict[str, object],
        row: dict[str, object],
        *,
        now: int,
    ) -> RamReservation:
        _require_integer(now, code="lifecycle_time_invalid")
        if now < cast(int, row["observed_at"]):
            raise WorktreeLifecycleError("lifecycle_time_invalid")
        row["revision"] = cast(int, row["revision"]) + 1
        row["observed_at"] = now
        ledger["revision"] = cast(int, ledger["revision"]) + 1
        token = _ram_token(cast(str, ledger["ledger_epoch"]), row)
        projection = cast(dict[str, object], row["local"])
        projection["reservation"] = asdict(token)
        rows = _ram_runs(local)
        rows[token.run_key] = projection
        local.update(schema_version=max(cast(int, local["schema_version"]), 4 if "producer_runs" in local else 3), ram_runs=rows)
        local["revision"] = cast(int, local["revision"]) + 1
        _ram_host_document(ledger, host)
        _validate_document(local)
        # Crash/failure here can only leave the promise charged. No caller may
        # release exec until both writes return and it holds this exact token.
        host.replace_host_authority_locked(_HOST_RAM_PATH, ledger)
        self._write_locked(local)
        return token

    def reserve_ram_scratch(
        self,
        run: RamRunBinding,
        admission: RamAdmissionEvidence,
        *,
        declared_max_bytes: int | None = None,
        now: int,
    ) -> RamReservation:
        requested = ram_request_bytes(declared_max_bytes)
        if (
            type(run) is not RamRunBinding
            or type(admission) is not RamAdmissionEvidence
        ):
            raise WorktreeLifecycleError("ram_admission_invalid")
        _ram_evidence(admission)
        if (
            admission.run != run
            or admission.registry_usage_fence != run.registry_generation[7:]
        ) or any(
            not _ram_digest(v)
            for v in (
                admission.resource_receipt,
                admission.capability_receipt,
                admission.registry_usage_fence,
            )
        ):
            raise WorktreeLifecycleError("ram_admission_invalid")
        _require_text(admission.execution_id, code="ram_admission_invalid", maximum=128)
        _require_integer(now, code="lifecycle_time_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(admission)
            projection = self._ram_local_run(local, run)
            rows = cast(dict[str, dict[str, object]], ledger["reservations"])
            if run.run_key in rows or projection["reservation"] is not None:
                raise WorktreeLifecycleError("ram_run_already_reserved")
            binding = _ram_projection_binding(projection)
            _validate_live_binding(binding)
            if "producer" in projection:
                producer = _producer_from_payload(projection["producer"])
                producer_row = self._producer_match(local, producer)
                if producer_row["phase"] != "prepared" or self._prospective_native_references(local):
                    raise WorktreeLifecycleError("producer_start_conflict")
                started_at = producer.created_at
            else:
                lease_raw = cast(dict[str, object], projection["lease"])
                tree = self._get_tree(local, run.binding_key, binding, create=False)
                expected_lease = {k: v for k, v in lease_raw.items() if k != "binding"}
                if tree is None or expected_lease not in cast(list[dict[str, object]], tree["active_uses"]):
                    raise WorktreeLifecycleError("use_lease_stale")
                if tree["maintenance_claim"] is not None or self._prospective_native_references(local):
                    raise WorktreeLifecycleError("ram_reference_conflict")
                started_at = cast(int, lease_raw["started_at"])
            if now < started_at:
                raise WorktreeLifecycleError("lifecycle_time_invalid")
            physical = _ram_physical_bytes()  # Fresh inside the shared host lock.
            promised = sum(
                cast(int, r["declared_max_bytes"])
                for r in rows.values()
                if r["phase"] != "released"
            )
            for existing in rows.values():
                other = _ram_run_from_payload(
                    cast(dict[str, object], existing["local"])["run"]
                )
                if (
                    cast(dict[str, object], existing["admission"])["execution_id"]
                    == admission.execution_id
                ):
                    raise WorktreeLifecycleError("ram_execution_already_reserved")
                if existing["phase"] != "released" and (
                    other.ram_path == run.ram_path
                    or (other.project_id, other.run_id) == (run.project_id, run.run_id)
                ):
                    raise WorktreeLifecycleError("ram_target_already_reserved")
            if promised + requested > physical // 2:
                raise WorktreeLifecycleError("ram_host_budget_exhausted")
            row: dict[str, object] = {
                "reservation_id": secrets.token_hex(24),
                "revision": 0,
                "phase": "reserved_intent",
                "local": dict(projection),
                "declared_max_bytes": requested,
                "physical_ram_bytes": physical,
                "admission": {
                    "execution_id": admission.execution_id,
                    "resource_receipt": admission.resource_receipt,
                    "capability_receipt": admission.capability_receipt,
                    "registry_usage_fence": admission.registry_usage_fence,
                },
                "runtime": None,
                "mount": None,
                "end": None,
                "results": None,
                "claim": None,
                "release": None,
                "observed_at": now,
            }
            rows[run.run_key] = row
            return self._ram_commit(host, ledger, local, row, now=now)

    def _ram_match(
        self,
        ledger: Mapping[str, object],
        local: Mapping[str, object],
        token: RamReservation,
    ) -> dict[str, object]:
        if type(token) is not RamReservation:
            raise WorktreeLifecycleError("ram_reservation_invalid")
        rows = cast(dict[str, dict[str, object]], ledger["reservations"])
        row = rows.get(token.run_key)
        if row is None or _ram_token(cast(str, ledger["ledger_epoch"]), row) != token:
            raise WorktreeLifecycleError("ram_reservation_stale")
        run = _ram_run_from_payload(cast(dict[str, object], row["local"])["run"])
        projection = self._ram_local_run(local, run)
        if projection["reservation"] != asdict(token):
            raise WorktreeLifecycleError("ram_projection_recovery_required")
        return row

    def bind_ram_runtime_and_mount(
        self, reservation: RamReservation, evidence: RamMountEvidence, *, now: int
    ) -> RamReservation:
        if type(evidence) is not RamMountEvidence:
            raise WorktreeLifecycleError("ram_mount_evidence_invalid")
        _ram_evidence(evidence)
        if evidence.reservation != reservation or not _ram_digest(
            evidence.empty_target_receipt
        ):
            raise WorktreeLifecycleError("ram_mount_evidence_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(evidence)
            row = self._ram_match(ledger, local, reservation)
            run = _ram_run_from_payload(cast(dict[str, object], row["local"])["run"])
            admission = cast(dict[str, object], row["admission"])
            if (
                reservation.phase != "reserved_intent"
                or type(evidence.runtime) is not RamRuntimeIdentity
                or type(evidence.mount) is not RamMountIdentity
                or evidence.runtime.kind != run.runner_kind
                or evidence.runtime.execution_id != admission["execution_id"]
                or evidence.runtime.boot_id != evidence.mount.boot_id
                or evidence.mount.max_bytes != row["declared_max_bytes"]
            ):
                raise WorktreeLifecycleError("ram_mount_binding_mismatch")
            for other in cast(
                dict[str, dict[str, object]], ledger["reservations"]
            ).values():
                mounted = other["mount"]
                if (
                    other is not row
                    and other["phase"] != "released"
                    and isinstance(mounted, dict)
                ):
                    if all(
                        mounted[key] == getattr(evidence.mount, key)
                        for key in (
                            "namespace_device",
                            "namespace_inode",
                            "boot_id",
                            "mount_id",
                        )
                    ):
                        raise WorktreeLifecycleError("ram_mount_already_bound")
            row.update(
                phase="mounted",
                runtime=asdict(evidence.runtime),
                mount=asdict(evidence.mount),
            )
            return self._ram_commit(host, ledger, local, row, now=now)

    def record_ram_runtime_end(
        self, reservation: RamReservation, evidence: RamRuntimeEndEvidence, *, now: int
    ) -> RamReservation:
        if type(evidence) is not RamRuntimeEndEvidence:
            raise WorktreeLifecycleError("ram_end_evidence_invalid")
        _ram_evidence(evidence)
        if evidence.reservation != reservation or not _ram_digest(
            evidence.completion_receipt
        ):
            raise WorktreeLifecycleError("ram_end_evidence_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(evidence)
            row = self._ram_match(ledger, local, reservation)
            if reservation.phase != "mounted" or row["runtime"] != asdict(
                evidence.runtime
            ):
                raise WorktreeLifecycleError("ram_end_binding_mismatch")
            row.update(phase="ended_retained", end=evidence.completion_receipt)
            return self._ram_commit(host, ledger, local, row, now=now)

    def claim_ram_teardown(
        self,
        reservation: RamReservation,
        results: RamDurableResultsEvidence,
        *,
        now: int,
    ) -> tuple[RamReservation, MaintenanceClaim]:
        if type(results) is not RamDurableResultsEvidence:
            raise WorktreeLifecycleError("ram_results_evidence_invalid")
        _ram_evidence(results)
        if results.reservation != reservation or not all(
            _ram_digest(v)
            for v in (
                results.manifest_digest,
                results.persistence_receipt,
            )
        ):
            raise WorktreeLifecycleError("ram_results_evidence_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(results)
            row = self._ram_match(ledger, local, reservation)
            projection = cast(dict[str, object], row["local"])
            run = _ram_run_from_payload(projection["run"])
            if (
                reservation.phase != "ended_retained"
                or results.artifacts_path != run.artifacts_path
            ):
                raise WorktreeLifecycleError("ram_teardown_not_ready")
            binding = _ram_projection_binding(projection)
            tree = self._ram_claim_context(local, projection)
            if (
                tree is None
                or tree["maintenance_claim"] is not None
                or self._prospective_native_references(local)
            ):
                raise WorktreeLifecycleError("ram_reference_conflict")
            # A subordinate RAM operation uses the same claim type, process
            # owner and pinned tree fence, plus its own reservation CAS. It
            # never grants worktree deletion rights or changes the parent use.
            claim = MaintenanceClaim(
                secrets.token_hex(24),
                binding,
                cast(int, tree["revision"]),
                cast(int, tree["fence"]),
                _current_process_identity(),
                now,
            )
            row.update(
                phase="teardown_claimed",
                claim=_claim_payload(claim),
                results={
                    "artifacts_path": results.artifacts_path,
                    "manifest_digest": results.manifest_digest,
                    "persistence_receipt": results.persistence_receipt,
                },
            )
            return self._ram_commit(host, ledger, local, row, now=now), claim

    def recover_ram_teardown_claim(
        self,
        reservation: RamReservation,
        evidence: RamClaimRecoveryEvidence,
        *,
        now: int,
    ) -> tuple[RamReservation, MaintenanceClaim]:
        """Transfer only after the runner positively fenced the previous owner.

        A dead PID, boot change, age or unit absence is not this evidence.
        Transfer grants no release and invalidates every previous claim token.
        """
        if type(evidence) is not RamClaimRecoveryEvidence:
            raise WorktreeLifecycleError("ram_claim_recovery_invalid")
        _ram_evidence(evidence)
        if evidence.reservation != reservation or not _ram_digest(
            evidence.prior_owner_fenced_receipt
        ):
            raise WorktreeLifecycleError("ram_claim_recovery_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(evidence)
            row = self._ram_match(ledger, local, reservation)
            old = row["claim"]
            if (
                reservation.phase != "teardown_claimed"
                or not isinstance(old, dict)
                or old["claim_id"] != evidence.claim_id
            ):
                raise WorktreeLifecycleError("ram_claim_recovery_invalid")
            projection = cast(dict[str, object], row["local"])
            binding = _ram_projection_binding(projection)
            tree = self._ram_claim_context(local, projection)
            if (
                tree is None
                or tree["maintenance_claim"] is not None
                or self._prospective_native_references(local)
            ):
                raise WorktreeLifecycleError("ram_reference_conflict")
            claim = MaintenanceClaim(
                secrets.token_hex(24),
                binding,
                cast(int, tree["revision"]),
                cast(int, tree["fence"]),
                _current_process_identity(),
                now,
            )
            row["claim"] = _claim_payload(claim)
            return self._ram_commit(host, ledger, local, row, now=now), claim

    def finish_ram_teardown(
        self,
        reservation: RamReservation,
        claim: MaintenanceClaim,
        evidence: RamTeardownEvidence,
        *,
        now: int,
    ) -> RamReservation:
        if (
            type(evidence) is not RamTeardownEvidence
            or type(claim) is not MaintenanceClaim
        ):
            raise WorktreeLifecycleError("ram_teardown_evidence_invalid")
        _ram_evidence(evidence)
        self._assert_claim_owner(claim)
        if (
            evidence.reservation != reservation
            or evidence.claim_id != claim.claim_id
            or evidence.claim_fence != claim.fence
            or not _ram_digest(evidence.teardown_receipt)
        ):
            raise WorktreeLifecycleError("ram_teardown_evidence_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(evidence)
            # An exact replay may repair a missing local final commit. No new
            # claim or amount is released a second time.
            rows = cast(dict[str, dict[str, object]], ledger["reservations"])
            current = rows.get(reservation.run_key)
            release = {
                "kind": "teardown",
                "token": asdict(reservation),
                "claim": _claim_payload(claim),
                "receipt": evidence.teardown_receipt,
            }
            if current is not None and current["phase"] == "released":
                if (
                    current["release"] != release
                    or ledger["ledger_epoch"] != reservation.ledger_epoch
                ):
                    raise WorktreeLifecycleError("ram_reservation_stale")
                previous_mount = cast(dict[str, object], current["mount"])
                if current["runtime"] != asdict(evidence.runtime) or previous_mount != {
                    **asdict(evidence.mount),
                    "options": list(evidence.mount.options),
                }:
                    raise WorktreeLifecycleError("ram_teardown_binding_mismatch")
                return self._ram_repair_projection(ledger, local, current)
            row = self._ram_match(ledger, local, reservation)
            mount = asdict(evidence.mount)
            if isinstance(cast(dict[str, object], row["mount"])["options"], list):
                mount["options"] = list(evidence.mount.options)
            if (
                reservation.phase != "teardown_claimed"
                or row["claim"] != _claim_payload(claim)
                or row["runtime"] != asdict(evidence.runtime)
                or row["mount"] != mount
                or row["end"] is None
                or row["results"] is None
            ):
                raise WorktreeLifecycleError("ram_teardown_binding_mismatch")
            projection = cast(dict[str, object], row["local"])
            binding = _ram_projection_binding(projection)
            if claim.candidate != binding:
                raise WorktreeLifecycleError("ram_teardown_binding_mismatch")
            tree = self._ram_claim_context(local, projection)
            if (
                tree is None
                or tree["fence"] != claim.fence
                or tree["maintenance_claim"] is not None
                or self._prospective_native_references(local)
            ):
                raise WorktreeLifecycleError("ram_reference_conflict")
            row.update(phase="released", release=release)
            return self._ram_commit(host, ledger, local, row, now=now)

    def cancel_ram_before_materialization(
        self,
        reservation: RamReservation,
        evidence: RamNeverStartedEvidence,
        *,
        now: int,
    ) -> RamReservation:
        if type(evidence) is not RamNeverStartedEvidence:
            raise WorktreeLifecycleError("ram_abort_evidence_invalid")
        _ram_evidence(evidence)
        if evidence.reservation != reservation or not _ram_digest(
            evidence.never_mounted_or_executed_receipt
        ):
            raise WorktreeLifecycleError("ram_abort_evidence_invalid")
        with self._ram_transaction() as (host, ledger, local):
            _ram_revalidate_owner(evidence)
            row = self._ram_match(ledger, local, reservation)
            if (
                reservation.phase != "reserved_intent"
                or row["runtime"] is not None
                or cast(dict[str, object], row["admission"])["execution_id"]
                != evidence.execution_id
            ):
                raise WorktreeLifecycleError("ram_abort_binding_mismatch")
            row.update(
                phase="released",
                release={
                    "kind": "never_started",
                    "token": asdict(reservation),
                    "claim": None,
                    "receipt": evidence.never_mounted_or_executed_receipt,
                },
            )
            return self._ram_commit(host, ledger, local, row, now=now)

    def _ram_repair_projection(
        self,
        ledger: Mapping[str, object],
        local: dict[str, object],
        row: dict[str, object],
    ) -> RamReservation:
        projection = cast(dict[str, object], row["local"])
        run = _ram_run_from_payload(projection["run"])
        self._ram_local_run(local, run)  # A missing/replaced local authority is HOLD.
        token = _ram_token(cast(str, ledger["ledger_epoch"]), row)
        rows = _ram_runs(local)
        rows[run.run_key] = {**projection, "reservation": asdict(token)}
        local.update(schema_version=max(cast(int, local["schema_version"]), 4 if "producer_runs" in local else 3), ram_runs=rows)
        local["revision"] = cast(int, local["revision"]) + 1
        self._write_locked(local)
        return token

    def _ram_claim_context(self, local: dict[str, object], projection: dict[str, object]) -> dict[str, object] | None:
        if "producer" in projection:
            producer = _producer_from_payload(projection["producer"])
            row = self._producer_match(local, producer)
            if row["phase"] != "teardown_claimed":
                raise WorktreeLifecycleError("producer_end_claim_required")
            return {"revision": row["revision"], "fence": row["revision"], "maintenance_claim": None}
        binding = _ram_projection_binding(projection)
        return self._get_tree(local, _binding_key(binding), binding, create=False)

    def recover_ram_reference(self, run: RamRunBinding) -> RamReservation:
        """Finish only a matching host commit and restore its local projection.

        Missing intent, changed local root/epoch or older pending bytes are HOLD.
        Recovery never infers mount/runtime termination and never refunds bytes.
        """
        with self._ram_transaction(recover=True) as (_, ledger, local):
            self._ram_local_run(local, run)
            row = cast(dict[str, dict[str, object]], ledger["reservations"]).get(
                run.run_key
            )
            if row is None or cast(dict[str, object], row["local"])["run"] != asdict(
                run
            ):
                raise WorktreeLifecycleError("ram_recovery_binding_mismatch")
            return self._ram_repair_projection(ledger, local, row)

    def host_ram_snapshot(self) -> HostRamSnapshot:
        host = HiveStateStore.canonical_host()
        with host.locked():
            ledger = _ram_host_document(
                host.read_host_authority_locked(_HOST_RAM_PATH), host
            )
            rows = cast(dict[str, dict[str, object]], ledger["reservations"])
            return HostRamSnapshot(
                cast(str, ledger["ledger_epoch"]),
                cast(int, ledger["revision"]),
                _ram_physical_bytes(),
                sum(
                    cast(int, row["declared_max_bytes"])
                    for row in rows.values()
                    if row["phase"] != "released"
                ),
                tuple(
                    _ram_token(cast(str, ledger["ledger_epoch"]), row)
                    for row in rows.values()
                ),
            )

    def ram_runs(self) -> tuple[RamRunBinding, ...]:
        """Enumerate this actual local owner's durable intents for resume."""
        with self._owner_entry(read_only=True):
            runs = tuple(
                _ram_run_from_payload(row["run"])
                for row in _ram_runs(self._read_locked()).values()
            )
            if any(
                (run.local_device, run.local_inode) != self._state.physical_identity
                for run in runs
            ):
                raise WorktreeLifecycleError("ram_local_root_mismatch")
            return runs

    def ram_reservation_state(self, reservation: RamReservation) -> RamReservationState:
        """Read persisted maxima and exact identities; resume never guesses them."""
        with self._ram_transaction() as (_, ledger, local):
            row = self._ram_match(ledger, local, reservation)
            projection = cast(dict[str, object], row["local"])
            run = _ram_run_from_payload(projection["run"])
            runtime, mount, results = row["runtime"], row["mount"], row["results"]
            binding = _ram_projection_binding(projection)
            return RamReservationState(
                reservation,
                run,
                cast(int, row["declared_max_bytes"]),
                cast(str, cast(dict[str, object], row["admission"])["execution_id"]),
                RamRuntimeIdentity(**runtime) if isinstance(runtime, dict) else None,
                RamMountIdentity(**{**mount, "options": tuple(mount["options"])})
                if isinstance(mount, dict)
                else None,
                _claim_from_payload(binding, row["claim"])
                if row["claim"] is not None
                else None,
                cast(str | None, row["end"]),
                (
                    cast(str, results["manifest_digest"]),
                    cast(str, results["persistence_receipt"]),
                )
                if isinstance(results, dict)
                else None,
            )

    def snapshot(self, *, include_active_producers: bool = False) -> WorktreeLifecycleSnapshot:
        with self._owner_entry(read_only=True):
            document = self._read_locked()
        uses: list[UseLease] = []
        claims: list[MaintenanceClaim] = []
        for key, value in document["worktrees"].items():
            tree = _tree_state(key, value)
            uses.extend(tree.active_uses)
            if tree.maintenance_claim is not None:
                claims.append(tree.maintenance_claim)
        active_producer_bindings = (
            tuple(
                (producer.project_id, producer.binding)
                for producer in (
                    _producer_from_payload(row["run"])
                    for row in _producer_runs(document).values()
                    if row["phase"] != "ended"
                )
            )
            if include_active_producers
            else ()
        )
        return WorktreeLifecycleSnapshot(
            revision=document["revision"],
            active_uses=tuple(
                sorted(
                    uses, key=lambda item: (item.binding.repository_id, item.lease_id)
                )
            ),
            maintenance_claims=tuple(
                sorted(
                    claims,
                    key=lambda item: (item.candidate.repository_id, item.claim_id),
                )
            ),
            active_producer_bindings=active_producer_bindings,
        )

    @staticmethod
    def _is_bound_worker_scratch(lease: UseLease, tree: dict, run_id: str) -> bool:
        from the_hive.fleet_home_broker_protocol import _DYNAMIC_WORKER_PRINCIPAL_ID_RE
        from the_hive.runtime_process import WorkerServiceScopeIdentity

        # The broker has already bound this exclusive worktree to the Worker.
        # Its private producer belongs to the exact lease. Opaque native
        # references still block maintenance and generic producer operations.
        origin = tree.get("origin")
        return (
            type(lease.runtime_scope) is WorkerServiceScopeIdentity
            and _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(lease.principal_id) is not None
            and origin is not None
            and origin["agent_id"] == lease.principal_id
            and tree["active_uses"] == [_lease_payload(lease)]
            and run_id == _worker_artifact_run_id(lease)
        )

    def create_temporary_producer(
        self,
        lease: UseLease,
        registry: RepositoryRegistry,
        *,
        access: StorageAccess,
        project_id: str,
        run_id: str,
        now: int,
        reuse_existing: bool = False,
    ) -> Path:
        """Create a lease-bound producer under the registered project Disk run."""
        if (
            type(lease) is not UseLease
            or type(registry) is not RepositoryRegistry
            or type(access) is not StorageAccess
            or access._registry is not registry
            or access._binding.repo_id != project_id
        ):
            raise WorktreeLifecycleError("use_lease_invalid")
        _require_integer(now, code="lifecycle_time_invalid")
        if now < lease.started_at:
            raise WorktreeLifecycleError("lifecycle_time_invalid")
        _validate_live_binding(lease.binding)
        registered = registry.get(project_id)
        common = registered.common_git_identity
        actual = lease.binding.git_common_directory.stat(follow_symlinks=False)
        if (
            common is None
            or common.path != lease.binding.git_common_directory
            or (common.device, common.inode) != (actual.st_dev, actual.st_ino)
            or not registry.validate(project_id).allowed
        ):
            raise WorktreeLifecycleError("temporary_producer_project_mismatch")
        key = _binding_key(lease.binding)
        access.revalidate()
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(document, key, lease.binding, create=False)
            if tree is None or tree.get("maintenance_claim") is not None:
                raise WorktreeLifecycleError("use_lease_inactive")
            if self._prospective_native_references(document) and not self._is_bound_worker_scratch(
                lease, tree, run_id
            ):
                raise WorktreeLifecycleError("temporary_producer_reference_conflict")
            expected = _lease_payload(lease)
            if sum(row == expected for row in tree["active_uses"]) != 1:
                raise WorktreeLifecycleError("use_lease_stale")
            location = access.location("tmp/disk", object_id=run_id)
            if reuse_existing:
                # Retries may borrow the same registered object for this
                # exact lease and run. A missing or replaced object remains
                # a lifecycle discrepancy rather than gaining new identity.
                producers = [
                    row for row in tree["temporary_producers"]
                    if row["lease_id"] == lease.lease_id and row["ended_at"] is None
                    and Path(row["path"]).parent == location.canonical_path
                ]
                if producers:
                    if len(producers) != 1 or location.relative_parts:
                        raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                    producer = Path(producers[0]["path"])
                    self._require_temporary_producer_identity(producer, producers[0])
                    location.revalidate()
                    return producer
            descriptor = os.dup(location.dir_fd)
            try:
                for component in location.relative_parts:
                    access.revalidate()
                    try:
                        os.mkdir(component, mode=0o700, dir_fd=descriptor)
                        os.fsync(descriptor)
                    except FileExistsError:
                        pass
                    child = os.open(component, _DIRECTORY_FLAGS, dir_fd=descriptor)
                    previous, descriptor = descriptor, child
                    os.close(previous)
                    info = os.fstat(descriptor)
                    if (
                        info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700
                    ):
                        raise WorktreeLifecycleError(
                            "temporary_producer_identity_invalid"
                        )
                location.revalidate()
                base = location.canonical_path
                opened_base = os.fstat(descriptor)
                # Re-open the now existing full chain through the owning access.
                # These descriptors stay pinned until the caller closes access.
                bound_location = access.location("tmp/disk", object_id=run_id)
                bound_base = os.fstat(bound_location.dir_fd)
                named_base = base.stat(follow_symlinks=False)
                if (opened_base.st_dev, opened_base.st_ino) != (
                    named_base.st_dev,
                    named_base.st_ino,
                ) or (opened_base.st_dev, opened_base.st_ino) != (
                    bound_base.st_dev,
                    bound_base.st_ino,
                ):
                    raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                name = "the-hive-g5-" + secrets.token_hex(16)
                os.mkdir(name, mode=0o700, dir_fd=descriptor)
                os.fsync(descriptor)
                created_fd = os.open(name, _DIRECTORY_FLAGS, dir_fd=descriptor)
                try:
                    created_info = os.fstat(created_fd)
                except BaseException:
                    try:
                        os.close(created_fd)
                    except OSError:
                        pass
                    raise
                else:
                    os.close(created_fd)
                path = base / name
                bound_location.revalidate()
                named_base = base.stat(follow_symlinks=False)
                if (opened_base.st_dev, opened_base.st_ino) != (
                    named_base.st_dev,
                    named_base.st_ino,
                ):
                    raise WorktreeLifecycleError("temporary_producer_identity_invalid")
            except BaseException:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                raise
            else:
                os.close(descriptor)
            try:
                info = path.stat(follow_symlinks=False)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700
                    or path.parent != base
                    or (info.st_dev, info.st_ino)
                    != (created_info.st_dev, created_info.st_ino)
                ):
                    raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                mount_id = _mount_id(path)
                if mount_id != _mount_id(base):
                    raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                producer = {
                    "lease_id": lease.lease_id,
                    "event": "temporary_producer_started",
                    "path": str(path),
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "mount_id": mount_id,
                    "created_at": now,
                }
                # _read_locked normalizes validated producer records to dicts.
                records = cast(list[dict[str, object]], tree["temporary_producers"])
                records.append({**producer, "ended_at": None})
                tree["use_history"].append(producer)
                del tree["use_history"][:-_MAX_HISTORY_PER_WORKTREE]
                document["revision"] += 1
                bound_location.revalidate()
                _validate_live_binding(lease.binding)
                named_base = base.stat(follow_symlinks=False)
                if (opened_base.st_dev, opened_base.st_ino) != (
                    named_base.st_dev,
                    named_base.st_ino,
                ):
                    raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                latest = path.stat(follow_symlinks=False)
                if (latest.st_dev, latest.st_ino) != (
                    info.st_dev,
                    info.st_ino,
                ) or _mount_id(path) != mount_id:
                    raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                self._write_locked(document)
                return path
            except Exception:
                # Leave an unrecorded directory protected; path-based cleanup
                # cannot prove ownership after a concurrent replacement.
                raise

    def revalidate_temporary_producer(
        self,
        lease: UseLease,
        registry: RepositoryRegistry,
        *,
        access: StorageAccess,
        project_id: str,
        run_id: str,
        producer_path: Path,
        native_association: NativeAssociation | None = None,
        producer_fd: int | None = None,
    ) -> None:
        """Check the original lease, source and Disk object before a native effect."""
        if (
            type(lease) is not UseLease
            or type(registry) is not RepositoryRegistry
            or type(access) is not StorageAccess
            or access._registry is not registry
            or access._binding.repo_id != project_id
            or not isinstance(producer_path, Path)
        ):
            raise WorktreeLifecycleError("temporary_producer_identity_invalid")
        _validate_live_binding(lease.binding)
        registered = registry.get(project_id)
        common = registered.common_git_identity
        if common is None or common.path != lease.binding.git_common_directory:
            raise WorktreeLifecycleError("temporary_producer_project_mismatch")
        access.revalidate()
        with self._owner_entry(read_only=native_association is not None):
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(lease.binding), lease.binding, create=False
            )
            if (
                tree is None
                or tree.get("maintenance_claim") is not None
                or sum(row == _lease_payload(lease) for row in tree["active_uses"]) != 1
            ):
                raise WorktreeLifecycleError("temporary_producer_reference_conflict")
            own_reference_id = None
            if native_association is not None:
                # The launch's own native reference protects the existing use.
                # Only this exact reference is exempt during its own resume.
                if type(native_association) is not NativeAssociation:
                    raise WorktreeLifecycleError("native_association_invalid")
                reference = _native_associations(document).get(native_association.reference_id)
                if (
                    reference is None
                    or reference["token"] != asdict(native_association)
                    or reference["phase"] != "associated"
                    or reference.get("admission_join") is None
                    or "prospective_reference_id" not in reference
                    or reference["lease"]
                    != {**_lease_payload(lease), "binding": _binding_payload(lease.binding)}
                ):
                    raise WorktreeLifecycleError("native_association_stale")
                own_reference_id = reference["prospective_reference_id"]
            if any(
                row["reference_id"] != own_reference_id
                for row in self._prospective_native_references(document)
            ) and not (
                native_association is None and self._is_bound_worker_scratch(lease, tree, run_id)
            ):
                raise WorktreeLifecycleError("temporary_producer_reference_conflict")
            rows = [
                row
                for row in tree["temporary_producers"]
                if row["lease_id"] == lease.lease_id
                and row["path"] == str(producer_path)
                and row["ended_at"] is None
            ]
            location = access.location("tmp/disk", object_id=run_id)
            if len(rows) != 1 or producer_path.parent != location.canonical_path:
                raise WorktreeLifecycleError("temporary_producer_identity_invalid")
            self._require_temporary_producer_identity(producer_path, rows[0], producer_fd=producer_fd)
            location.revalidate()

    @staticmethod
    def _require_temporary_producer_identity(
        path: Path, record: Mapping[str, object], *, producer_fd: int | None = None,
    ) -> None:
        try:
            info = path.stat(follow_symlinks=False)
            valid = (
                path.resolve(strict=True) == path
                and stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o700
                and (info.st_dev, info.st_ino) == (record["device"], record["inode"])
                and _mount_id(path) == record["mount_id"]
                and _mount_id(path.parent) == record["mount_id"]
            )
            if producer_fd is not None:
                valid = (
                    valid
                    and os.path.samestat(info, os.fstat(producer_fd))
                    and _mount_id(path, project_fd=producer_fd) == record["mount_id"]
                )
        except OSError as exc:
            raise WorktreeLifecycleError("temporary_producer_identity_invalid") from exc
        if not valid:
            raise WorktreeLifecycleError("temporary_producer_identity_invalid")

    @contextmanager
    def lease_temporary_producer_fd(
        self, lease: UseLease, registry: RepositoryRegistry, *,
        access: StorageAccess, project_id: str, run_id: str, producer_path: Path,
    ) -> Iterator[int]:
        """Borrow the recorded disk producer without reopening it by absolute name."""
        if (
            type(access) is not StorageAccess
            or not isinstance(producer_path, Path)
            or producer_path.name in {"", ".", ".."}
        ):
            raise WorktreeLifecycleError("temporary_producer_identity_invalid")
        try:
            location = access.location("tmp/disk", object_id=run_id)
            if location.relative_parts or producer_path.parent != location.canonical_path:
                raise WorktreeLifecycleError("temporary_producer_identity_invalid")
            descriptor = os.open(producer_path.name, _DIRECTORY_FLAGS, dir_fd=location.dir_fd)
        except OSError as exc:
            raise WorktreeLifecycleError("temporary_producer_identity_invalid") from exc
        try:
            self.revalidate_temporary_producer(
                lease, registry, access=access, project_id=project_id, run_id=run_id,
                producer_path=producer_path, producer_fd=descriptor,
            )
            yield descriptor
        finally:
            os.close(descriptor)
            _validate_live_binding(lease.binding)

    def temporary_producers(
        self,
        binding: WorktreeBinding,
        *,
        claim: MaintenanceClaim | None = None,
    ) -> tuple[Mapping[str, object], ...]:
        """Return only temp roots whose persisted directory identity still matches."""
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        _validate_live_binding(binding)
        with self._owner_entry(read_only=claim is None):
            document = self._read_locked()
            rows = self._temporary_producer_rows(document, binding, claim=claim)
        return tuple(self._verified_temporary_producers(rows))

    def _temporary_producer_rows(
        self,
        document: dict[str, object],
        binding: WorktreeBinding,
        *,
        claim: MaintenanceClaim | None = None,
    ) -> tuple[Mapping[str, object], ...]:
        tree = self._get_tree(document, _binding_key(binding), binding, create=False)
        if tree is None or tree.get("origin") is None or tree["active_uses"]:
            return ()
        if claim is None:
            if tree.get("maintenance_claim") is not None:
                return ()
        elif (
            type(claim) is not MaintenanceClaim
            or claim.candidate != binding
            or tree.get("maintenance_claim") != _claim_payload(claim)
        ):
            raise WorktreeLifecycleError("maintenance_claim_mismatch")
        return tuple(dict(row) for row in tree["temporary_producers"])

    @staticmethod
    def _verified_temporary_producers(
        rows: tuple[Mapping[str, object], ...],
    ) -> Iterator[Mapping[str, object]]:
        for row in rows:
            path_text = row.get("path")
            if not isinstance(path_text, str) or row["ended_at"] is None:
                continue
            path = Path(path_text)
            try:
                info = path.stat(follow_symlinks=False)
                if (
                    path.resolve(strict=True) != path
                    or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700
                    or info.st_dev != row.get("device")
                    or info.st_ino != row.get("inode")
                    or _mount_id(path) != row.get("mount_id")
                ):
                    continue
            except OSError:
                continue
            yield row

    def abort_temporary_producer_before_spawn(
        self, lease: UseLease, producer_path: Path, *, now: int
    ) -> None:
        """Discard one empty producer only while its G5 runner was never bound."""
        if type(lease) is not UseLease or not isinstance(producer_path, Path):
            raise WorktreeLifecycleError("pre_spawn_abort_invalid")
        _require_integer(now, code="lifecycle_time_invalid")
        if now < lease.started_at:
            raise WorktreeLifecycleError("pre_spawn_abort_invalid")
        if lease.runtime_scope is not None or lease.runtime_process is not None:
            raise WorktreeLifecycleError("pre_spawn_abort_runtime_bound")
        _validate_live_binding(lease.binding)
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(lease.binding)
            _assert_no_ram_reference(document, key)
            tree = self._get_tree(document, key, lease.binding, create=False)
            if tree is None or tree.get("maintenance_claim") is not None:
                raise WorktreeLifecycleError("use_lease_inactive")
            expected = _lease_payload(lease)
            active = [row for row in tree["active_uses"] if row == expected]
            if len(active) != 1:
                raise WorktreeLifecycleError("use_lease_stale")
            matches = [
                row
                for row in tree["temporary_producers"]
                if row.get("event") == "temporary_producer_started"
                and row.get("lease_id") == lease.lease_id
                and row.get("path") == str(producer_path)
            ]
            if len(matches) != 1:
                raise WorktreeLifecycleError("temporary_producer_identity_invalid")
            row = matches[0]
            if row["ended_at"] is not None:
                raise WorktreeLifecycleError("pre_spawn_abort_runtime_bound")
            parent = producer_path.parent.resolve(strict=True)
            if producer_path.resolve(strict=True) != producer_path:
                raise WorktreeLifecycleError("temporary_producer_identity_invalid")
            parent_fd = os.open(parent, _DIRECTORY_FLAGS)
            try:
                child_fd = os.open(
                    producer_path.name, _DIRECTORY_FLAGS, dir_fd=parent_fd
                )
                try:
                    info = os.fstat(child_fd)
                    if (
                        not stat.S_ISDIR(info.st_mode)
                        or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700
                        or info.st_dev != row.get("device")
                        or info.st_ino != row.get("inode")
                        or _mount_id(producer_path) != row.get("mount_id")
                    ):
                        raise WorktreeLifecycleError(
                            "temporary_producer_identity_invalid"
                        )
                    entries = os.listdir(child_fd)
                    if (
                        entries == ["disk"]
                        and parent.name == "tmp"
                        and parent.parent.name == ".hive"
                    ):
                        os.rmdir("disk", dir_fd=child_fd)
                    elif entries:
                        raise WorktreeLifecycleError("temporary_producer_identity_invalid")
                finally:
                    os.close(child_fd)
                os.rmdir(producer_path.name, dir_fd=parent_fd)
            except OSError as exc:
                raise WorktreeLifecycleError(
                    "temporary_producer_identity_invalid"
                ) from exc
            finally:
                os.close(parent_fd)
            tree["temporary_producers"].remove(row)
            tree["use_history"] = [
                item
                for item in tree["use_history"]
                if not (
                    item.get("event") == "temporary_producer_started"
                    and item.get("path") == str(producer_path)
                )
            ]
            self._record_launch_aborted(document, tree, lease, now)
            self._write_locked(document)

    def last_use_ended_at(self, binding: WorktreeBinding) -> int | None:
        """Return only a recorded, verified runtime-end observation."""
        return self.use_status(binding).last_use_ended_at

    def use_status(self, binding: WorktreeBinding) -> WorktreeUseStatus:
        """Observe one binding's runtime end and outstanding uses together."""
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        _validate_live_binding(binding)
        with self._owner_entry(read_only=True):
            document = self._read_locked()
        return self._use_status_from_document(document, binding)

    def _use_status_from_document(
        self, document: dict[str, object], binding: WorktreeBinding
    ) -> WorktreeUseStatus:
        tree = self._get_tree(document, _binding_key(binding), binding, create=False)
        if tree is None:
            return WorktreeUseStatus(None, False, False)
        in_use = bool(tree["active_uses"])
        claimed = tree["maintenance_claim"] is not None
        ended_at = None
        if tree.get("origin") is not None and not in_use and not claimed:
            ended_at = _last_observed_use_end(tree["use_history"])
        return WorktreeUseStatus(ended_at, in_use, claimed)

    def last_use_ended_at_for_claim(
        self, binding: WorktreeBinding, claim: MaintenanceClaim
    ) -> int | None:
        if type(claim) is not MaintenanceClaim or claim.candidate != binding:
            raise WorktreeLifecycleError("maintenance_claim_mismatch")
        _validate_live_binding(binding)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(binding), binding, create=False
            )
            if (
                tree is None
                or tree.get("maintenance_claim") != _claim_payload(claim)
                or tree["active_uses"]
                or tree.get("origin") is None
            ):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            return _last_observed_use_end(tree["use_history"])

    def source_origin_snapshot(self) -> WorktreeSourceOriginSnapshot:
        """Project persisted source membership through the read-only owner."""
        with self._owner_entry(read_only=True):
            document = self._read_locked()
        paths = set()
        directory_identities = set()
        native_references_active = bool(document["native_references"])
        protected = {}
        for row in document["worktrees"].values():
            # Rows without an origin also participate in fresh binding lookup.
            binding = _binding_from_payload(row["binding"])
            paths.add(binding.canonical_source_path)
            directory_identities.add((binding.device, binding.inode))
            if native_references_active and row.get("origin") is not None:
                # This evidence can only report a protected candidate. Paths
                # still need the fresh binding checks before any claim.
                key = (binding.canonical_source_path, binding.device, binding.inode)
                protected[key] = None if key in protected else (
                    binding,
                    self._use_status_from_document(document, binding),
                    self._temporary_producer_rows(document, binding),
                )
        return WorktreeSourceOriginSnapshot(
            frozenset(paths),
            frozenset(directory_identities),
            native_references_active=native_references_active,
            protected_sources=MappingProxyType(protected),
        )

    def binding_for_source(self, source: Path) -> WorktreeBinding | None:
        binding, _document = self._read_source_binding(source)
        return binding

    def source_use_status(
        self, source: Path
    ) -> tuple[WorktreeBinding, WorktreeUseStatus] | None:
        """Observe a source's binding and use at the same owner revision."""
        binding, document = self._read_source_binding(source)
        if binding is None:
            return None
        return binding, self._use_status_from_document(document, binding)

    def source_maintenance_status(
        self, source: Path
    ) -> tuple[
        WorktreeBinding, WorktreeUseStatus, Iterator[Mapping[str, object]]
    ] | None:
        """Observe use and producer records from the same read-only revision."""
        binding, document = self._read_source_binding(source)
        if binding is None:
            return None
        use = self._use_status_from_document(document, binding)
        rows = self._temporary_producer_rows(document, binding)
        return binding, use, self._verified_temporary_producers(rows)

    def _read_source_binding(
        self, source: Path
    ) -> tuple[WorktreeBinding | None, dict[str, object]]:
        if not isinstance(source, Path) or not source.is_absolute():
            raise WorktreeLifecycleError("worktree_binding_invalid")
        canonical = source.resolve(strict=True)
        try:
            if not stat.S_ISDIR(canonical.stat(follow_symlinks=False).st_mode):
                raise WorktreeLifecycleError("worktree_binding_invalid")
        except WorktreeLifecycleError:
            raise
        except OSError as exc:
            raise WorktreeLifecycleError("worktree_binding_unavailable") from exc
        with self._owner_entry(read_only=True):
            document = self._read_locked()
        matches = []
        for key, value in document["worktrees"].items():
            if not isinstance(value, Mapping) or not isinstance(
                value.get("binding"), Mapping
            ):
                continue
            tree = _tree_state(key, value)
            root = tree.binding.canonical_source_path
            if canonical == root or root in canonical.parents:
                nearest_git_root = None
                for parent in (canonical, *canonical.parents):
                    try:
                        parent.joinpath(".git").lstat()
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        raise WorktreeLifecycleError(
                            "worktree_git_metadata_invalid"
                        ) from exc
                    nearest_git_root = parent
                    break
                if nearest_git_root == root:
                    matches.append(tree)
        if len(matches) > 1:
            raise WorktreeLifecycleError("worktree_binding_ambiguous")
        if not matches or matches[0].origin is None:
            return None, document
        _validate_live_binding(matches[0].binding)
        return matches[0].binding, document

    def binding_for_temporary_source(self, source: Path) -> WorktreeBinding | None:
        """Resolve an exact producer path to its persisted project binding."""
        if not isinstance(source, Path) or not source.is_absolute():
            raise WorktreeLifecycleError("temporary_source_invalid")
        try:
            canonical = source.resolve(strict=True)
        except FileNotFoundError:
            try:
                canonical = source.resolve(strict=False)
            except OSError as exc:
                raise WorktreeLifecycleError("temporary_source_unavailable") from exc
        except OSError as exc:
            raise WorktreeLifecycleError("temporary_source_unavailable") from exc
        with self._owner_entry():
            document = self._read_locked()
        matches: list[WorktreeBinding] = []
        for key, value in document["worktrees"].items():
            tree = _tree_state(key, value)
            if tree.origin is None:
                continue
            if any(
                row.get("event") == "temporary_producer_started"
                and row.get("path") == str(canonical)
                for row in tree.temporary_producers
            ):
                matches.append(tree.binding)
        if len(matches) > 1:
            raise WorktreeLifecycleError("temporary_source_ambiguous")
        return matches[0] if matches else None

    def active_use_for_assignment(
        self,
        assignment_id: str,
        *,
        principal_id: str | None = None,
        session_id: str | None = None,
        lease_id: str | None = None,
    ) -> UseLease | None:
        """Resolve one use, never infer identity from snapshot ordering."""
        _require_text(assignment_id, code="use_identity_invalid")
        for identity in (principal_id, session_id, lease_id):
            if identity is not None:
                _require_text(identity, code="use_identity_invalid")
        matches = [
            lease
            for lease in self.snapshot().active_uses
            if lease.assignment_id == assignment_id
            and (principal_id is None or lease.principal_id == principal_id)
            and (session_id is None or lease.session_id == session_id)
            and (lease_id is None or lease.lease_id == lease_id)
        ]
        if len(matches) > 1:
            raise WorktreeLifecycleError("use_assignment_ambiguous")
        return matches[0] if matches else None

    def _record_created_worktree(
        self, binding: WorktreeBinding, attestation: object, *,
        initial_worker_use: InitialWorkerUse | None = None,
    ) -> UseLease | None:
        """Record the verified creation and any initial Worker use together."""
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        fields = (
            "attestation_id",
            "agent_id",
            "repository_device",
            "repository_inode",
            "worktree_path",
            "worktree_device",
            "worktree_inode",
            "common_git_dir",
            "common_git_device",
            "common_git_inode",
            "creation_generation",
            "created_at_utc",
            "lifecycle",
        )
        if any(not hasattr(attestation, field) for field in fields):
            raise WorktreeLifecycleError("worktree_origin_evidence_invalid")
        if (
            attestation.lifecycle != "available"
            or attestation.worktree_path != binding.canonical_source_path
            or attestation.common_git_dir != binding.git_common_directory
            or attestation.worktree_device != binding.device
            or attestation.worktree_inode != binding.inode
            or not _required_text(attestation.attestation_id, maximum=64)
            or not _required_text(attestation.agent_id, maximum=200)
            or not _required_text(attestation.creation_generation, maximum=64)
            or not _required_text(attestation.created_at_utc, maximum=64)
        ):
            raise WorktreeLifecycleError("worktree_origin_evidence_invalid")
        if initial_worker_use is not None:
            owner = self._worker_use_owner(attestation, initial_worker_use)
            if binding != WorktreeBinding.from_creation_attestation(attestation):
                raise WorktreeLifecycleError("worker_project_origin_unverified")
        _validate_live_binding(binding)
        origin = {
            "attestation_id": attestation.attestation_id,
            "agent_id": attestation.agent_id,
            "repository_device": attestation.repository_device,
            "repository_inode": attestation.repository_inode,
            "worktree_device": attestation.worktree_device,
            "worktree_inode": attestation.worktree_inode,
            "common_git_device": attestation.common_git_device,
            "common_git_inode": attestation.common_git_inode,
            "creation_generation": attestation.creation_generation,
            "created_at_utc": attestation.created_at_utc,
        }
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(binding)
            if key in document["worktrees"]:
                raise WorktreeLifecycleError("worktree_origin_already_recorded")
            tree = _empty_tree(binding, origin)
            document["worktrees"][key] = tree
            if initial_worker_use is None:
                document["revision"] += 1
                lease = None
            else:
                _assert_no_ram_reference(document, key)
                if any(
                    (use["principal_id"], use["session_id"], use["assignment_id"])
                    == (attestation.agent_id, initial_worker_use.session_id, initial_worker_use.assignment_id)
                    for registered in document["worktrees"].values()
                    for use in registered["active_uses"]
                ):
                    raise WorktreeLifecycleError("use_assignment_ambiguous")
                self._require_worker_owner_process(owner, initial_worker_use.owner_pidfd)
                lease = self._new_use(
                    document, tree, binding, principal_id=attestation.agent_id,
                    session_id=initial_worker_use.session_id, assignment_id=initial_worker_use.assignment_id,
                    owner_process=owner, now=initial_worker_use.now,
                )
            self._write_locked(document)
            return lease

    def begin_use(
        self,
        binding: WorktreeBinding,
        *,
        principal_id: str,
        session_id: str,
        assignment_id: str,
        now: int,
    ) -> UseLease:
        return self._begin_use(
            binding, principal_id=principal_id, session_id=session_id,
            assignment_id=assignment_id, now=now, owner_process=_current_process_identity(),
        )

    def begin_worker_use(
        self, attestation: ScopeAttestation, *, session_id: str, assignment_id: str,
        owner_pid: int, owner_pidfd: int, now: int,
    ) -> UseLease:
        """Reserve the registered worktree for an authenticated live broker."""
        owner = self._worker_use_owner(
            attestation, InitialWorkerUse(session_id, assignment_id, owner_pid, owner_pidfd, now),
        )
        return self._begin_use(
            WorktreeBinding.from_creation_attestation(attestation),
            principal_id=attestation.agent_id, session_id=session_id,
            assignment_id=assignment_id, now=now, owner_process=owner,
            worker_origin=attestation, worker_owner_pidfd=owner_pidfd,
        )

    def _worker_use_owner(self, attestation: object, request: InitialWorkerUse) -> ProcessIdentity:
        from the_hive.fleet_home_broker_protocol import _DYNAMIC_WORKER_PRINCIPAL_ID_RE
        from the_hive.headless_write_scope import ScopeAttestation

        if (
            type(request) is not InitialWorkerUse
            or type(attestation) is not ScopeAttestation
            or not _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(attestation.agent_id)
            or attestation.lifecycle not in {"available", "bound"}
            or (attestation.lifecycle == "bound" and attestation.assignment_id != request.assignment_id)
        ):
            raise WorktreeLifecycleError("worker_project_origin_unverified")
        _require_text(request.session_id, code="use_identity_invalid")
        _require_text(request.assignment_id, code="use_identity_invalid")
        _require_integer(request.now, code="lifecycle_time_invalid")
        pid = request.owner_pid
        observed = _read_process_stat(pid) if type(pid) is int and pid > 0 else None
        if observed is None:
            raise WorktreeLifecycleError("worker_project_owner_unverified")
        owner = ProcessIdentity(pid, observed[1], _boot_id())
        self._require_worker_owner_process(owner, request.owner_pidfd)
        return owner

    def _begin_use(
        self, binding: WorktreeBinding, *, principal_id: str, session_id: str,
        assignment_id: str, now: int, owner_process: ProcessIdentity,
        worker_origin: ScopeAttestation | None = None, worker_owner_pidfd: int | None = None,
    ) -> UseLease:
        from the_hive.fleet_home_broker_protocol import _DYNAMIC_WORKER_PRINCIPAL_ID_RE

        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        for value in (principal_id, session_id, assignment_id):
            _require_text(value, code="use_identity_invalid")
        _require_integer(now, code="lifecycle_time_invalid")
        _validate_live_binding(binding)
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(binding)
            tree = self._get_tree(document, key, binding, create=worker_origin is None)
            _assert_no_ram_reference(document, key)
            if tree is not None and tree["maintenance_claim"] is not None:
                raise WorktreeLifecycleError("maintenance_claim_active")
            if worker_origin is not None:
                origin = tree["origin"] if tree is not None else None
                if (
                    origin is None or origin["attestation_id"] != worker_origin.attestation_id
                    or origin["agent_id"] != principal_id
                    or origin["creation_generation"] != worker_origin.creation_generation
                ):
                    raise WorktreeLifecycleError("worker_project_origin_unverified")
                if any(row["ended_at"] is None for row in tree["temporary_producers"]):
                    raise WorktreeLifecycleError("worker_project_use_busy")
                self._require_worker_owner_process(owner_process, worker_owner_pidfd)
                if tree["active_uses"]:
                    if len(tree["active_uses"]) == 1:
                        active = _lease_from_payload(binding, tree["active_uses"][0])
                        if (
                            (active.principal_id, active.session_id, active.assignment_id)
                            == (principal_id, session_id, assignment_id)
                            and active.owner_process == owner_process
                            and active.runtime_process is None and active.runtime_scope is None
                        ):
                            return active
                    raise WorktreeLifecycleError("worker_project_use_busy")
            elif any(_DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(row["principal_id"]) for row in tree["active_uses"]):
                raise WorktreeLifecycleError("worker_project_use_busy")
            lease = self._new_use(
                document, tree, binding, principal_id=principal_id, session_id=session_id,
                assignment_id=assignment_id, owner_process=owner_process, now=now,
            )
            self._write_locked(document)
            return lease

    @staticmethod
    def _new_use(
        document, tree, binding: WorktreeBinding, *, principal_id: str, session_id: str,
        assignment_id: str, owner_process: ProcessIdentity, now: int,
    ) -> UseLease:
        tree["revision"] += 1
        tree["fence"] += 1
        document["revision"] += 1
        lease = UseLease(
            lease_id=secrets.token_urlsafe(24), binding=binding, principal_id=principal_id,
            session_id=session_id, assignment_id=assignment_id, revision=tree["revision"],
            fence=tree["fence"], owner_process=owner_process, runtime_process=None,
            runtime_scope=None, started_at=now,
        )
        tree["active_uses"].append(_lease_payload(lease))
        return lease

    @contextmanager
    def lease_worker_source(self, lease: UseLease, *, owner_pidfd: int | None = None) -> Iterator[int]:
        """Borrow the registered worktree while its use owner is still live."""
        if (
            type(lease) is not UseLease
            or lease.runtime_process is not None
            or lease.runtime_scope is not None
        ):
            raise WorktreeLifecycleError("worker_project_use_not_pending")
        self._require_worker_source_owner(lease, owner_pidfd)
        binding = lease.binding
        source = binding.canonical_source_path
        with self._owner_entry(read_only=True):
            document = self._read_locked()
            self._require_pending_worker_source(document, lease)
            descriptor = os.open(source, _DIRECTORY_FLAGS)
            try:
                info = os.fstat(descriptor)
                if (
                    (info.st_dev, info.st_ino) != (binding.device, binding.inode)
                    or _mount_id(source, project_fd=descriptor) != binding.mount_id
                ):
                    raise WorktreeLifecycleError("worktree_binding_changed")
                self._require_worker_source_owner(lease, owner_pidfd)
                yield descriptor
            finally:
                os.close(descriptor)

    @staticmethod
    def _require_worker_source_owner(lease: UseLease, owner_pidfd: int | None) -> None:
        if owner_pidfd is None:
            if lease.owner_process != _current_process_identity():
                raise WorktreeLifecycleError("worker_project_use_not_pending")
            return
        WorktreeLifecycleStore._require_worker_owner_process(lease.owner_process, owner_pidfd)

    @staticmethod
    def _require_worker_owner_process(owner: ProcessIdentity, owner_pidfd: int | None) -> None:
        from the_hive.native_original import NativeBindingError
        from the_hive.native_owner_witness import _live_identity

        try:
            if type(owner_pidfd) is not int or owner_pidfd < 0 or os.get_inheritable(owner_pidfd):
                raise WorktreeLifecycleError("worker_project_owner_unverified")
            _live_identity(owner_pidfd, owner.pid)
            if not _process_is_active(owner):
                raise WorktreeLifecycleError("worker_project_owner_unverified")
            _live_identity(owner_pidfd, owner.pid)
        except (NativeBindingError, OSError) as exc:
            raise WorktreeLifecycleError("worker_project_owner_unverified") from exc

    def _require_pending_worker_source(self, document: dict[str, object], lease: UseLease) -> dict[str, object]:
        key = _binding_key(lease.binding)
        _assert_no_ram_reference(document, key)
        tree = self._get_tree(document, key, lease.binding, create=False)
        if (
            tree is None
            or tree["origin"] is None
            or tree["maintenance_claim"] is not None
            or tree["active_uses"] != [_lease_payload(lease)]
            or any(row["ended_at"] is None for row in tree["temporary_producers"])
        ):
            raise WorktreeLifecycleError("worker_project_use_unbound")
        _validate_live_binding(lease.binding)
        return tree

    def abort_unstarted_worker_plan(self, lease: UseLease, *, owner_pidfd: int, now: int) -> None:
        """Close a pending Worker use after its owner confirms there was no start."""
        from the_hive.fleet_home_broker_protocol import _DYNAMIC_WORKER_PRINCIPAL_ID_RE

        if (
            type(lease) is not UseLease
            or _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(lease.principal_id) is None
            or lease.runtime_process is not None
            or lease.runtime_scope is not None
        ):
            raise WorktreeLifecycleError("worker_project_use_not_pending")
        _require_integer(now, code="lifecycle_time_invalid", minimum=lease.started_at)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._require_pending_worker_source(document, lease)
            self._require_worker_source_owner(lease, owner_pidfd)
            self._record_launch_aborted(document, tree, lease, now)
            self._write_locked(document)

    def abort_unstarted_headless_assignment(self, lease: UseLease, *, now: int) -> None:
        """Release only this process's pending assignment before invoking its runner."""
        if (
            type(lease) is not UseLease
            or lease.session_id != lease.assignment_id
            or lease.owner_process != _current_process_identity()
            or lease.runtime_process is not None
            or lease.runtime_scope is not None
        ):
            raise WorktreeLifecycleError("pre_spawn_abort_invalid")
        _require_integer(now, code="lifecycle_time_invalid", minimum=lease.started_at)
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(lease.binding)
            _assert_no_ram_reference(document, key)
            tree = self._get_tree(document, key, lease.binding, create=False)
            if (
                tree is None
                or tree["origin"] is None
                or tree["maintenance_claim"] is not None
                or _lease_payload(lease) not in tree["active_uses"]
            ):
                raise WorktreeLifecycleError("use_lease_stale")
            if self._pending_use_has_dependents(document, tree, lease):
                raise WorktreeLifecycleError("runtime_reference_active")
            _validate_live_binding(lease.binding)
            self._record_launch_aborted(document, tree, lease, now)
            self._write_locked(document)

    @staticmethod
    def _pending_use_has_dependents(
        document: Mapping[str, object], tree: Mapping[str, object], lease: UseLease,
    ) -> bool:
        if (
            any(row["lease_id"] == lease.lease_id for row in tree["temporary_producers"])
            or any(
                row["lease"]["lease_id"] == lease.lease_id
                for row in _native_associations(document).values()
            )
        ):
            return True
        for row in _producer_runs(document).values():
            joined = _producer_from_payload(row["run"]).use_lease
            if joined is not None and joined.lease_id == lease.lease_id:
                return True
        return False

    @staticmethod
    def _record_launch_aborted(
        document: dict[str, object], tree: dict[str, object], lease: UseLease, now: int,
    ) -> None:
        tree["active_uses"].remove(_lease_payload(lease))
        tree["use_history"].append({
            "lease_id": lease.lease_id, "event": "launch_aborted_before_spawn", "observed_at": now,
        })
        del tree["use_history"][:-_MAX_HISTORY_PER_WORKTREE]
        tree["revision"] += 1
        tree["fence"] += 1
        document["revision"] += 1

    def bind_runtime(
        self,
        lease: UseLease,
        evidence: RuntimeBindingEvidence,
        *,
        now: int,
    ) -> UseLease:
        if type(lease) is not UseLease or type(evidence) is not RuntimeBindingEvidence:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        if getattr(evidence, "_seal", None) is not _RUNTIME_BINDING_SEAL:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        if lease.runtime_process is not None:
            raise WorktreeLifecycleError("runtime_binding_already_set")
        _require_integer(now, code="lifecycle_time_invalid")
        if now < evidence.observed_at or evidence.observed_at < lease.started_at:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        if (
            evidence.lease_id != lease.lease_id
            or evidence.binding_key != _binding_key(lease.binding)
            or evidence.principal_id != lease.principal_id
            or evidence.session_id != lease.session_id
            or evidence.assignment_id != lease.assignment_id
        ):
            raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
        if not _runtime_process_is_active(evidence.runtime_process):
            raise WorktreeLifecycleError("runtime_process_not_active")
        return self._persist_runtime_scope(lease, None, evidence.runtime_process)

    def bind_worker_runtime(
        self, lease: UseLease, post: object, pidfd: int, group_fd: int, *, now: int,
        owner_pidfd: int | None = None, workspace_fd: int | None = None,
    ) -> UseLease:
        """Bind the already authenticated Root Worker to its registered project use."""
        from the_hive.dynamic_teamlead_pending_start import Pid1PostStart
        from the_hive.fleet_home_broker_protocol import WORKER_WORKSPACE_PATH, _DYNAMIC_WORKER_PRINCIPAL_ID_RE
        from the_hive.native_original import NativeBindingError
        from the_hive.native_owner_witness import _live_identity
        from the_hive.runtime_process import (
            BoundedProcessError, WorkerServiceScopeIdentity, _CGROUP_ROOT, _scratch_pid_identity, worker_service_unit_snapshot,
        )

        if (
            type(lease) is not UseLease
            or type(post) is not Pid1PostStart
            or not _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(lease.principal_id)
            or (workspace_fd is not None and owner_pidfd is None)
        ):
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        self._require_worker_source_owner(lease, owner_pidfd)
        _require_integer(now, code="runtime_binding_evidence_invalid")
        if now < lease.started_at:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")

        pid = post.main_process.pid
        identity = _runtime_process_identity(pid)
        scope = WorkerServiceScopeIdentity(
            post.unit_name, f"/system.slice/{post.unit_name}", post.invocation_id,
            post.cgroup_dev, post.cgroup_ino, identity.boot_id, post.agent_uid, post.agent_gid,
        )

        def verify_pidfd() -> None:
            if workspace_fd is None:
                if _scratch_pid_identity(pid, pidfd) != (post.main_process.start_time, scope.boot_id):
                    raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
            else:
                _live_identity(pidfd, pid)

        def verify_worker() -> None:
            self._require_worker_source_owner(lease, owner_pidfd)
            try:
                group = os.fstat(group_fd)
                selected_group = (_CGROUP_ROOT / scope.control_group.lstrip("/")).lstat()
                verify_pidfd()
                workspace = (
                    os.stat(f"/proc/{pid}/root{WORKER_WORKSPACE_PATH}", follow_symlinks=False)
                    if workspace_fd is None else os.fstat(workspace_fd)
                )
                runtime_group = hashlib.sha256(f"0::{scope.control_group}\n".encode("ascii")).hexdigest()
                if (
                    not stat.S_ISDIR(group.st_mode)
                    or (group.st_dev, group.st_ino) != (scope.device, scope.inode)
                    or (selected_group.st_dev, selected_group.st_ino) != (scope.device, scope.inode)
                    or not stat.S_ISDIR(workspace.st_mode)
                    or (workspace.st_dev, workspace.st_ino) != (lease.binding.device, lease.binding.inode)
                    or identity.start_time_ticks != post.main_process.start_time
                    or identity.cgroup_digest != runtime_group
                    or worker_service_unit_snapshot(scope.unit_name) != (scope.control_group, scope.invocation_id, "loaded")
                    or _runtime_process_identity(pid) != identity
                ):
                    raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
                verify_pidfd()
            except (NativeBindingError, BoundedProcessError, OSError, ValueError) as error:
                raise WorktreeLifecycleError("runtime_binding_evidence_mismatch") from error

        if lease.runtime_process is not None or lease.runtime_scope is not None:
            with self._owner_entry(read_only=True):
                current = self.active_use_for_assignment(lease.assignment_id, lease_id=lease.lease_id)
                if current != lease or lease.runtime_process != identity or lease.runtime_scope != scope:
                    raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
                verify_worker()
                return lease
        return self._persist_runtime_scope(lease, scope, identity, verify_worker=verify_worker)

    def _persist_runtime_scope(
        self, lease: UseLease, scope: G5ScopeIdentity | WorkerServiceScopeIdentity | None,
        process: RuntimeProcessIdentity | None, *, verify_worker: Callable[[], None] | None = None,
    ) -> UseLease:
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(lease.binding)
            if scope is None:
                _assert_no_ram_reference(document, key)
            tree = self._get_tree(document, key, lease.binding, create=False)
            if tree is None:
                raise WorktreeLifecycleError("use_lease_inactive")
            expected = _lease_payload(lease)
            matches = [row for row in tree["active_uses"] if row == expected]
            if len(matches) != 1:
                raise WorktreeLifecycleError("use_lease_stale")
            if scope is not None and _g5_scope_reference_count(document, scope) != 0:
                raise WorktreeLifecycleError("runtime_reference_already_bound")
            if process is not None and _runtime_reference_count(document, process) != 0:
                raise WorktreeLifecycleError("runtime_reference_already_bound")
            if verify_worker is not None:
                self._require_pending_worker_source(document, lease)
                verify_worker()
            tree["revision"] += 1
            tree["fence"] += 1
            document["revision"] += 1
            bound_lease = replace(
                lease,
                revision=tree["revision"],
                fence=tree["fence"],
                runtime_process=process,
                runtime_scope=scope,
            )
            tree["active_uses"].remove(matches[0])
            tree["active_uses"].append(_lease_payload(bound_lease))
            self._write_locked(document)
            return bound_lease

    def bind_g5_runtime(
        self,
        lease: UseLease,
        evidence: G5ScopeBindingEvidence,
        *,
        now: int,
    ) -> UseLease:
        if type(lease) is not UseLease or type(evidence) is not G5ScopeBindingEvidence:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        if getattr(evidence, "_seal", None) is not _G5_SCOPE_BINDING_SEAL:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        if lease.runtime_process is not None or lease.runtime_scope is not None:
            raise WorktreeLifecycleError("runtime_binding_already_set")
        _require_integer(now, code="runtime_binding_evidence_invalid")
        if now < evidence.observed_at or evidence.observed_at < lease.started_at:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        if (
            evidence.lease_id != lease.lease_id
            or evidence.binding_key != _binding_key(lease.binding)
            or evidence.principal_id != lease.principal_id
            or evidence.session_id != lease.session_id
            or evidence.assignment_id != lease.assignment_id
        ):
            raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
        return self._persist_runtime_scope(lease, evidence.runtime_scope, evidence.runtime_process)

    def bind_native_original_runtime(
        self, lease: UseLease, original: object, *, now: int
    ) -> UseLease:
        """Bind process identity only from the held native pidfd and scope fd."""
        from the_hive.native_original import NativeOriginal

        if (type(lease) is not UseLease or type(original) is not NativeOriginal
                or lease.owner_process != _current_process_identity()
                or lease.runtime_scope is None or lease.runtime_process is not None
                or original._closed or original._claimed):
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        _require_integer(now, code="runtime_binding_evidence_invalid")
        if now < lease.started_at:
            raise WorktreeLifecycleError("runtime_binding_evidence_invalid")
        scope_stat = os.fstat(original.scope)
        if ((scope_stat.st_dev, scope_stat.st_ino)
                != (lease.runtime_scope.device, lease.runtime_scope.inode)
                or original.control_group != lease.runtime_scope.control_group):
            raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
        # Keep the pidfd held while reading /proc. It pins the kernel process
        # identity (and therefore its PID number) across these reads; checking
        # liveness on both sides and comparing the full boot/start identity
        # prevents a PID-only snapshot from being committed as another image.
        original.verify_running()
        identity = _runtime_process_identity(original.pid)
        original.verify_running()
        confirmed_identity = _runtime_process_identity(original.pid)
        original.verify_running()
        if identity.pid != original.pid or confirmed_identity != identity:
            raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(document, _binding_key(lease.binding), lease.binding, create=False)
            if tree is None:
                raise WorktreeLifecycleError("use_lease_inactive")
            expected = _lease_payload(lease)
            matches = [row for row in tree["active_uses"] if row == expected]
            if len(matches) != 1:
                raise WorktreeLifecycleError("use_lease_stale")
            if (_runtime_reference_count(document, identity) != 0
                    or _g5_scope_reference_count(document, lease.runtime_scope) != 1):
                raise WorktreeLifecycleError("runtime_reference_already_bound")
            # Reconfirm immediately before persisting, still against the same
            # held pidfd. A process exit may deny binding, but cannot make a
            # different process incarnation satisfy this comparison.
            original.verify_running()
            persisted_identity = _runtime_process_identity(original.pid)
            original.verify_running()
            if persisted_identity != identity:
                raise WorktreeLifecycleError("runtime_binding_evidence_mismatch")
            tree["revision"] += 1
            tree["fence"] += 1
            document["revision"] += 1
            bound_lease = replace(
                lease, revision=tree["revision"], fence=tree["fence"],
                runtime_process=identity,
            )
            tree["active_uses"].remove(matches[0])
            tree["active_uses"].append(_lease_payload(bound_lease))
            self._write_locked(document)
            return bound_lease

    def end_use(self, lease: UseLease, evidence: RuntimeEndEvidence, *, now: int) -> None:
        self._end_use(lease, evidence, now=now)

    def finish_worker_use(
        self, lease: UseLease, *, restore: Callable[[int], bool], now: int,
    ) -> WorkerUseCompletion:
        """Return the registered worktree before releasing its exclusive use."""
        from the_hive.runtime_process import WorkerServiceScopeIdentity

        if (
            type(lease) is not UseLease
            or type(lease.runtime_scope) is not WorkerServiceScopeIdentity
            or not callable(restore)
        ):
            raise WorktreeLifecycleError("worker_project_return_unverified")
        observed = RuntimeEndEvidence.observe(lease, now=now)
        self._end_use(lease, observed, now=now, restore_worker=restore)
        return WorkerUseCompletion._issue(lease)

    def finish_retired_pending_worker_use(
        self, lease: UseLease, *, owner_pidfd: int, now: int, restore: Callable[[int], bool],
    ) -> WorkerUseCompletion:
        """Close a prepared use after the privileged owner returns a retired slot."""
        from the_hive.fleet_home_broker_protocol import _DYNAMIC_WORKER_PRINCIPAL_ID_RE

        if (
            type(lease) is not UseLease
            or _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(lease.principal_id) is None
            or lease.runtime_process is not None
            or lease.runtime_scope is not None
            or not callable(restore)
        ):
            raise WorktreeLifecycleError("worker_project_return_unverified")
        _require_integer(now, code="lifecycle_time_invalid", minimum=lease.started_at)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._require_pending_worker_source(document, lease)
            if self._pending_use_has_dependents(document, tree, lease):
                raise WorktreeLifecycleError("runtime_reference_active")
            self._require_worker_source_owner(lease, owner_pidfd)
            self._return_worker_worktree(lease, restore)
            self._require_worker_source_owner(lease, owner_pidfd)
            _validate_live_binding(lease.binding)
            tree["active_uses"].remove(_lease_payload(lease))
            tree["use_history"].append({
                "lease_id": lease.lease_id,
                "event": _WORKER_RETIRED_BEFORE_BINDING,
                "observed_at": now,
                "worker_return_digest": self._worker_return_digest(lease),
            })
            del tree["use_history"][:-_MAX_HISTORY_PER_WORKTREE]
            tree["revision"] += 1
            tree["fence"] += 1
            document["revision"] += 1
            self._write_locked(document)
        return WorkerUseCompletion._issue(lease)

    def completed_worker_use(
        self, lease: UseLease, *, retired_pending: bool = False,
    ) -> WorkerUseCompletion | None:
        """Recover exactly the return already committed by this lifecycle owner."""
        from the_hive.runtime_process import WorkerServiceScopeIdentity

        if type(lease) is not UseLease or (
            (lease.runtime_scope is not None or lease.runtime_process is not None)
            if retired_pending else type(lease.runtime_scope) is not WorkerServiceScopeIdentity
        ):
            raise WorktreeLifecycleError("worker_project_return_unverified")
        event = _WORKER_RETIRED_BEFORE_BINDING if retired_pending else "process_exit_observed"
        proof = self._worker_return_digest(lease)
        with self._owner_entry(read_only=True):
            tree = self._get_tree(self._read_locked(), _binding_key(lease.binding), lease.binding, create=False)
            if (
                tree is None or any(row["lease_id"] == lease.lease_id for row in tree["active_uses"])
                or not any(
                    row.get("lease_id") == lease.lease_id and row.get("event") == event
                    and row.get("worker_return_digest") == proof
                    for row in tree["use_history"]
                )
            ):
                return None
            return WorkerUseCompletion._issue(lease)

    @staticmethod
    def _worker_return_digest(lease: UseLease) -> str:
        payload = {"binding": _binding_payload(lease.binding), "lease": _lease_payload(lease)}
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def _end_use(
        self, lease: UseLease, evidence: RuntimeEndEvidence, *, now: int,
        restore_worker: Callable[[int], bool] | None = None,
    ) -> None:
        from the_hive.runtime_process import WorkerServiceScopeIdentity

        if type(lease) is not UseLease or type(evidence) is not RuntimeEndEvidence:
            raise WorktreeLifecycleError('end_evidence_invalid')
        if getattr(evidence, '_seal', None) is not _END_EVIDENCE_SEAL:
            raise WorktreeLifecycleError('end_evidence_invalid')
        if lease.runtime_scope is None:
            if lease.runtime_process is None:
                raise WorktreeLifecycleError('runtime_binding_pending')
            raise WorktreeLifecycleError('runtime_reference_boundary_unavailable')
        if evidence.runtime_scope != lease.runtime_scope:
            raise WorktreeLifecycleError('runtime_binding_pending')
        if (type(lease.runtime_scope) is WorkerServiceScopeIdentity) != (restore_worker is not None):
            raise WorktreeLifecycleError("worker_project_return_unverified")
        _require_integer(now, code='lifecycle_time_invalid')
        if now < evidence.observed_at or evidence.observed_at < lease.started_at:
            raise WorktreeLifecycleError("end_evidence_invalid")
        if (
            evidence.lease_id != lease.lease_id
            or evidence.binding_key != _binding_key(lease.binding)
            or evidence.principal_id != lease.principal_id
            or evidence.session_id != lease.session_id
            or evidence.assignment_id != lease.assignment_id
            or evidence.runtime_process != lease.runtime_process
            or evidence.runtime_scope != lease.runtime_scope
        ):
            raise WorktreeLifecycleError("end_evidence_binding_mismatch")
        if not _runtime_scope_is_empty(lease.runtime_scope) or (
            lease.runtime_process is not None
            and _process_is_active(lease.runtime_process)
        ):
            raise WorktreeLifecycleError("runtime_process_active")
        _validate_live_binding(lease.binding)
        with self._owner_entry():
            document = self._read_locked()
            if any(((joined := _producer_from_payload(row['run']).use_lease) is not None and joined.lease_id == lease.lease_id and (row['phase'] != 'ended') for row in _producer_runs(document).values())):
                raise WorktreeLifecycleError('producer_join_owns_use_end')
            key = _binding_key(lease.binding)
            tree = self._get_tree(document, key, lease.binding, create=False)
            if tree is None:
                raise WorktreeLifecycleError('use_lease_inactive')
            expected = _lease_payload(lease)
            matches = [row for row in tree['active_uses'] if row == expected]
            if len(matches) != 1:
                raise WorktreeLifecycleError('use_lease_stale')
            if _g5_scope_reference_count(document, lease.runtime_scope) != 1:
                raise WorktreeLifecycleError('runtime_reference_active')
            # Recheck the family boundary while holding the lifecycle owner
            # transaction so an empty-scope observation cannot race a later
            # use of this scope into a durable end record.
            if not _runtime_scope_is_empty(lease.runtime_scope) or (
                lease.runtime_process is not None
                and _process_is_active(lease.runtime_process)
            ):
                raise WorktreeLifecycleError('runtime_process_active')
            _validate_live_binding(lease.binding)
            if restore_worker is not None:
                self._return_worker_worktree(lease, restore_worker)
                if not _runtime_scope_is_empty(lease.runtime_scope) or _process_is_active(lease.runtime_process):
                    raise WorktreeLifecycleError("runtime_process_active")
                _validate_live_binding(lease.binding)
            for producer in tree['temporary_producers']:
                if producer['lease_id'] == lease.lease_id:
                    if evidence.observed_at < producer['created_at']:
                        raise WorktreeLifecycleError('end_evidence_invalid')
                    producer['ended_at'] = evidence.observed_at
            for reference in _native_associations(document).values():
                if reference['lease'] == {**expected, 'binding': _binding_payload(lease.binding)}:
                    if reference['phase'] != 'associated':
                        raise WorktreeLifecycleError('native_association_stale')
                    reference.update(phase='runtime_ended_retained', runtime_end={'scope': asdict(lease.runtime_scope), 'observed_at': evidence.observed_at}, revision=cast(int, reference['revision']) + 1)
            tree['active_uses'].remove(matches[0])
            ended = {'lease_id': lease.lease_id, 'event': 'process_exit_observed', 'observed_at': evidence.observed_at}
            if restore_worker is not None:
                ended['worker_return_digest'] = self._worker_return_digest(lease)
            tree['use_history'].append(ended)
            del tree['use_history'][:-_MAX_HISTORY_PER_WORKTREE]
            tree['revision'] += 1
            tree['fence'] += 1
            document['revision'] += 1
            self._write_locked(document)

    def _return_worker_worktree(self, lease: UseLease, restore: Callable[[int], bool]) -> None:
        binding = lease.binding
        source = binding.canonical_source_path
        descriptor = os.open(source, _DIRECTORY_FLAGS)
        try:
            info = os.fstat(descriptor)
            if (
                (info.st_dev, info.st_ino) != (binding.device, binding.inode)
                or _mount_id(source, project_fd=descriptor) != binding.mount_id
                or restore(descriptor) is not True
            ):
                raise WorktreeLifecycleError("worker_project_return_unverified")
        finally:
            os.close(descriptor)

    def reconcile_native_runtime_ends(self, *, now: int) -> tuple[str, ...]:
        """Replay only durable native rows with positive process-and-family end.

        The admission and use lease IDs remain separate fields. Missing joins,
        stale revisions/fences, absent scopes, live leaders, nonempty scopes,
        and any failed physical binding check remain untouched and protected.
        Successful rows become runtime-ended-retained; this method deliberately
        does not release principal/native reservations or the broad reference.
        """
        _require_integer(now, code="lifecycle_time_invalid")
        with self._owner_entry(read_only=True):
            document = self._read_locked()
            rows = json.loads(json.dumps(_native_associations(document)))

        completed: list[str] = []
        expected_join_fields = {
            "admission_id",
            "admission_revision",
            "agent_lease_id",
            "use_lease_id",
            "use_lease_revision",
            "use_lease_fence",
            "execution_binding_id",
        }
        for reference_id, row in rows.items():
            if row.get("phase") != "associated":
                continue
            join = row.get("admission_join")
            lease_payload = row.get("lease")
            if (
                not isinstance(join, Mapping)
                or set(join) != expected_join_fields
                or not isinstance(lease_payload, Mapping)
                or not isinstance(lease_payload.get("binding"), Mapping)
            ):
                continue
            # Never substitute agent_lease_id for use_lease_id. The former is
            # admission-owned; the latter must exactly match the persisted use.
            if (
                join.get("use_lease_id") != lease_payload.get("lease_id")
                or join.get("use_lease_revision") != lease_payload.get("revision")
                or join.get("use_lease_fence") != lease_payload.get("fence")
                or not all(
                    isinstance(join.get(field), str) and join.get(field)
                    for field in (
                        "admission_id",
                        "agent_lease_id",
                        "use_lease_id",
                        "execution_binding_id",
                    )
                )
                or type(join.get("admission_revision")) is not int
                or join["admission_revision"] < 1
                or type(join.get("use_lease_revision")) is not int
                or type(join.get("use_lease_fence")) is not int
            ):
                continue
            try:
                binding = _binding_from_payload(lease_payload["binding"])
                _validate_live_binding(binding)
                lease = _lease_from_payload(
                    binding,
                    {
                        key: value
                        for key, value in lease_payload.items()
                        if key != "binding"
                    },
                )
                if lease.runtime_process is None or lease.runtime_scope is None:
                    continue
                evidence = RuntimeEndEvidence.observe(lease, now=now)
                self.end_use(lease, evidence, now=now)
            except (WorktreeLifecycleError, OSError, ValueError, TypeError, KeyError):
                # Ambiguous, absent, replaced, live or stale evidence stays
                # behind the existing active-use/native-reference guards.
                continue
            completed.append(reference_id)
        return tuple(completed)

    def assert_maintenance_references_clear(self, binding: WorktreeBinding) -> None:
        """Observe the claim's reference guards; this does not reserve a claim."""
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        _validate_live_binding(binding)
        with self._owner_entry(read_only=True):
            document = self._read_locked()
            if document["native_references"]:
                raise WorktreeLifecycleError("native_reference_active")
            _assert_no_ram_reference(document, _binding_key(binding))

    def maintenance_global_reference_reasons(self) -> tuple[str, ...]:
        """Observe the existing global barrier without inventing a candidate."""
        with self._owner_entry(read_only=True):
            document = self._read_locked()
            return ("native_reference_active",) if document["native_references"] else ()

    def claim_maintenance(
        self, binding: WorktreeBinding, *, now: int
    ) -> MaintenanceClaim:
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        _require_integer(now, code="lifecycle_time_invalid")
        _validate_live_binding(binding)
        owner_process = _current_process_identity()
        with self._owner_entry():
            document = self._read_locked()
            if document["native_references"]:
                raise WorktreeLifecycleError("native_reference_active")
            key = _binding_key(binding)
            _assert_no_ram_reference(document, key)
            tree = self._get_tree(document, key, binding, create=False)
            if tree is None:
                raise WorktreeLifecycleError("worktree_binding_unknown")
            if tree["active_uses"]:
                raise WorktreeLifecycleError("worktree_in_use")
            if tree.get("origin") is None:
                raise WorktreeLifecycleError("worktree_origin_unattested")
            if not tree["use_history"]:
                raise WorktreeLifecycleError("worktree_binding_unknown")
            if tree["maintenance_claim"] is not None:
                raise WorktreeLifecycleError("maintenance_claim_active")
            tree["revision"] += 1
            tree["fence"] += 1
            document["revision"] += 1
            claim = MaintenanceClaim(
                claim_id=secrets.token_urlsafe(24),
                candidate=binding,
                revision=tree["revision"],
                fence=tree["fence"],
                owner_process=owner_process,
                claimed_at=now,
            )
            tree["maintenance_claim"] = _claim_payload(claim)
            common_info = binding.git_common_directory.stat(follow_symlinks=False)
            tree["maintenance_operation"] = {
                "claim_id": claim.claim_id,
                "phase": "claimed",
                "operation_kind": "worktree",
                "source_device": binding.device,
                "source_inode": binding.inode,
                "source_mount_id": binding.mount_id,
                "git_common_device": common_info.st_dev,
                "git_common_inode": common_info.st_ino,
                "archive_path": None,
                "archive_manifest_sha256": None,
                "archive_device": None,
                "archive_inode": None,
                "gitdir_relative": None,
                "gitdir_device": None,
                "gitdir_inode": None,
                "archive_lock_path": None,
                "archive_lock_device": None,
                "archive_lock_inode": None,
                "archive_lock_mount_id": None,
                "temporary_source_path": None,
                "temporary_source_device": None,
                "temporary_source_inode": None,
                "temporary_source_mount_id": None,
                "temporary_producer_lease_id": None,
                "collision_evidence": None,
            }
            self._write_locked(document)
            return claim

    def associate_native_tracked_use(self, lease: UseLease, *, reference_id: str, now: int) -> NativeAssociation:
        """Associate ONLY an actual active tracked lease, before native effect.

            A native child/source join is not yet issued by the native/pin owners.
            This preserves the global unknown and never infers a child's target from
            its parent's cwd, thread ID, old sentinel or process absence.
            """
        with self._owner_entry():
            if type(lease) is not UseLease or lease.owner_process != _current_process_identity() or lease.runtime_scope is None:
                raise WorktreeLifecycleError('native_tracked_owner_required')
            _require_text(reference_id, code='native_reference_invalid', maximum=128)
            _require_integer(now, code='lifecycle_time_invalid')
            _validate_live_binding(lease.binding)
            from the_hive.runtime_process import bind_g5_scope

            current = bind_g5_scope(lease.runtime_scope.unit_name, lease.runtime_scope.control_group)
            if current != lease.runtime_scope:
                raise WorktreeLifecycleError('native_runtime_changed')
            document = self._read_locked()
            trees = cast(dict[str, dict[str, object]], document['worktrees'])
            if any((tree['maintenance_claim'] is not None for tree in trees.values())):
                raise WorktreeLifecycleError('maintenance_claim_active')
            tree = self._get_tree(document, _binding_key(lease.binding), lease.binding, create=False)
            if tree is None or _lease_payload(lease) not in cast(list[dict[str, object]], tree['active_uses']) or now < lease.started_at:
                raise WorktreeLifecycleError('use_lease_stale')
            rows = _native_associations(document)
            if reference_id in rows:
                raise WorktreeLifecycleError('native_reference_already_used')
            token = NativeAssociation(reference_id, secrets.token_hex(24), 1, _current_process_identity())
            prospective_reference_id = self._append_prospective_native_reference(
                document, reference_id, now
            )
            rows[reference_id] = {
                "token": asdict(token),
                "lease": {**_lease_payload(lease), "binding": _binding_payload(lease.binding)},
                "revision": 1,
                "phase": "associated",
                "created_at": now,
                "runtime_end": None,
                "retirement_claim": None,
                "native_coverage": "unissued",
                "pin_resume_service_coverage": "unissued",
                "prospective_reference_id": prospective_reference_id,
            }
            _upgrade_quality_schema(document)
            document['native_associations'] = rows
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            return token

    def native_association(self, token: NativeAssociation) -> dict[str, object]:
        with self._owner_entry():
            if type(token) is not NativeAssociation:
                raise WorktreeLifecycleError('native_association_invalid')
            row = _native_associations(self._read_locked()).get(token.reference_id)
            if row is None or row['token'] != asdict(token):
                raise WorktreeLifecycleError('native_association_stale')
            return json.loads(json.dumps(row))

    def bind_native_admission(
        self,
        lease: UseLease,
        *,
        reference_id: str,
        admission_id: str,
        admission_revision: int,
        agent_lease_id: str,
        execution_binding_id: str,
        expected_revision: int,
        now: int,
    ) -> int:
        """Persist the admission/use-lease join under the lifecycle fence."""
        from the_hive.runtime_process import bind_g5_scope

        if (type(lease) is not UseLease or lease.owner_process != _current_process_identity()
                or lease.runtime_scope is None):
            raise WorktreeLifecycleError('native_tracked_owner_required')
        for value in (reference_id, admission_id, agent_lease_id, execution_binding_id):
            _require_text(value, code='native_admission_join_invalid', maximum=128)
        for value in (admission_revision, expected_revision, now):
            _require_integer(value, code='native_admission_join_invalid', minimum=1)
        _validate_live_binding(lease.binding)
        if bind_g5_scope(lease.runtime_scope.unit_name, lease.runtime_scope.control_group) != lease.runtime_scope:
            raise WorktreeLifecycleError('native_runtime_changed')
        if bind_g5_scope(lease.runtime_scope.unit_name, lease.runtime_scope.control_group) != lease.runtime_scope:
            raise WorktreeLifecycleError('native_runtime_changed')
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(document, _binding_key(lease.binding), lease.binding, create=False)
            if tree is None or _lease_payload(lease) not in cast(list[dict[str, object]], tree['active_uses']):
                raise WorktreeLifecycleError('use_lease_stale')
            row = _native_associations(document).get(reference_id)
            if (row is None or row['phase'] != 'associated'
                    or row['revision'] != expected_revision
                    or row.get('admission_join') is not None
                    or row['lease'] != {**_lease_payload(lease), 'binding': _binding_payload(lease.binding)}):
                raise WorktreeLifecycleError('native_association_stale')
            row['admission_join'] = {
                'admission_id': admission_id,
                'admission_revision': admission_revision,
                'agent_lease_id': agent_lease_id,
                'use_lease_id': lease.lease_id,
                'use_lease_revision': lease.revision,
                'use_lease_fence': lease.fence,
                'execution_binding_id': execution_binding_id,
            }
            row['revision'] = expected_revision + 1
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            return cast(int, row['revision'])

    def claim_native_retirement(self, token: NativeAssociation, *, expected_revision: int) -> NativeRetirementClaim:
        """Fence the lifecycle half; external native/pin coverage is still due.

            There is deliberately no public 'clear legacy' or caller-bool finish.
            The existing pin/resume/service owners must issue complete fenced
            reconciliation before a final retirement API can remove protection.
            """
        with self._owner_entry():
            if type(token) is not NativeAssociation or token.owner != _current_process_identity():
                raise WorktreeLifecycleError('native_association_owner_mismatch')
            _require_integer(expected_revision, code='native_association_stale', minimum=1)
            document = self._read_locked()
            if self._coordinator().session().protected_legacy is not None:
                raise WorktreeLifecycleError('native_legacy_protection_active')
            row = _native_associations(document).get(token.reference_id)
            if row is None or row['token'] != asdict(token) or row['revision'] != expected_revision or (row['phase'] != 'runtime_ended_retained') or (row['retirement_claim'] is not None):
                raise WorktreeLifecycleError('native_association_stale')
            ended = cast(dict[str, object], row['runtime_end'])
            from the_hive.runtime_process import g5_scope_is_empty

            scope = _runtime_scope_from_payload(ended['scope'])
            if scope is None or not g5_scope_is_empty(scope):
                raise WorktreeLifecycleError('native_runtime_end_unavailable')
            claim = NativeRetirementClaim(token.reference_id, token.generation, secrets.token_hex(24), expected_revision + 1, _current_process_identity())
            row.update(phase='retirement_claimed', revision=claim.revision, retirement_claim=asdict(claim))
            document['revision'] = cast(int, document['revision']) + 1
            self._write_locked(document)
            return claim

    def reserve_native_reference(self, *, reference_id: str, now: int) -> None:
        """Persist an opaque native use before its external side effect.

        The broad reference excludes maintenance. When using an adopted legacy
        baseline, keep each new effect distinct from that baseline.
        """
        _require_text(reference_id, code="native_reference_invalid", maximum=128)
        _require_integer(now, code="lifecycle_time_invalid")
        with self._owner_entry():
            document = self._read_locked()
            if any(
                isinstance(value, Mapping)
                and value.get("maintenance_claim") is not None
                for value in document["worktrees"].values()
            ):
                raise WorktreeLifecycleError("maintenance_claim_active")
            references = document["native_references"]
            if self._coordinator().session().protected_legacy is not None:
                # Newly unknown effects must stay distinct from the witnessed
                # legacy references even if the opaque sentinel is in that set.
                self._append_prospective_native_reference(document, reference_id, now)
            else:
                if any(row["reference_id"] == "native-opaque-pending" for row in references):
                    return
                references.append({"reference_id": "native-opaque-pending", "created_at": now})
            document["revision"] += 1
            self._write_locked(document)

    def assert_claim(self, claim: MaintenanceClaim) -> None:
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(claim.candidate)
            tree = self._get_tree(document, key, claim.candidate, create=False)
            if tree is None or tree["maintenance_claim"] is None:
                raise WorktreeLifecycleError("maintenance_claim_inactive")
            if tree["maintenance_claim"] != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                isinstance(operation, Mapping)
                and operation.get("phase") == "recovery_hold"
            ):
                raise WorktreeLifecycleError("maintenance_recovery_hold")

    def _bind_maintenance_archive_lock(
        self, claim: MaintenanceClaim, archive_root: Path, lock_fd: int
    ) -> None:
        """Persist the physical archive-lock identity before writer subprocesses."""
        if (
            type(claim) is not MaintenanceClaim
            or not isinstance(archive_root, Path)
            or type(lock_fd) is not int
            or lock_fd < 0
        ):
            raise WorktreeLifecycleError("maintenance_archive_lock_invalid")
        self._assert_claim_owner(claim)
        try:
            canonical = archive_root.resolve(strict=True)
            info = os.fstat(lock_fd)
            path_info = archive_root.stat(follow_symlinks=False)
            mount_id = _mount_id(archive_root)
        except OSError as exc:
            raise WorktreeLifecycleError(
                "maintenance_archive_lock_unavailable"
            ) from exc
        if (
            canonical != archive_root
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_gid != os.getegid()
            or stat.S_IMODE(info.st_mode) != 0o700
            or (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino)
        ):
            raise WorktreeLifecycleError("maintenance_archive_lock_invalid")
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("claim_id") != claim.claim_id
                or operation.get("phase") != "archiving"
                or operation.get("archive_lock_path") is not None
            ):
                raise WorktreeLifecycleError("maintenance_archive_lock_already_bound")
            tree["maintenance_operation"] = {
                **operation,
                "archive_lock_path": str(archive_root),
                "archive_lock_device": info.st_dev,
                "archive_lock_inode": info.st_ino,
                "archive_lock_mount_id": mount_id,
            }
            document["revision"] += 1
            self._write_locked(document)

    def _maintenance_archive_lock_for_recovery(
        self, binding: WorktreeBinding
    ) -> tuple[Path, int, int, int]:
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(binding), binding, create=False
            )
            if tree is None or tree.get("maintenance_claim") is None:
                raise WorktreeLifecycleError("maintenance_claim_inactive")
            claim = _claim_from_payload(binding, tree["maintenance_claim"])
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("claim_id") != claim.claim_id
                or not isinstance(operation.get("archive_lock_path"), str)
                or not _valid_integer(operation.get("archive_lock_device"))
                or not _valid_integer(operation.get("archive_lock_inode"), minimum=1)
                or not _valid_integer(operation.get("archive_lock_mount_id"), minimum=1)
            ):
                raise WorktreeLifecycleError("maintenance_archive_lock_unavailable")
            path = Path(operation["archive_lock_path"])
            if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
                raise WorktreeLifecycleError("maintenance_archive_lock_invalid")
            if (
                operation.get("archive_path") is not None
                and Path(operation["archive_path"]).parent != path
            ):
                raise WorktreeLifecycleError("maintenance_archive_lock_mismatch")
            return (
                path,
                operation["archive_lock_device"],
                operation["archive_lock_inode"],
                operation["archive_lock_mount_id"],
            )

    def record_maintenance_archive(
        self, claim: MaintenanceClaim, receipt: object
    ) -> None:
        """Bind only a freshly verified archive receipt to the active claim."""
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        try:
            from the_hive.maintenance import ArchiveReceipt, _read_archive_manifest

            if type(receipt) is not ArchiveReceipt:
                raise WorktreeLifecycleError("maintenance_receipt_invalid")
            manifest = _read_archive_manifest(receipt)
        except WorktreeLifecycleError:
            raise
        except Exception as exc:
            raise WorktreeLifecycleError("maintenance_receipt_invalid") from exc
        binding = claim.candidate
        temporary = manifest.get("kind") == "temporary_tree"
        producer = None
        if temporary:
            producer = next(
                (
                    row
                    for row in self.temporary_producers(binding, claim=claim)
                    if row.get("path") == manifest.get("source")
                ),
                None,
            )
            if (
                producer is None
                or manifest.get("source_device") != producer.get("device")
                or manifest.get("source_inode") != producer.get("inode")
                or manifest.get("source_mount_id") != producer.get("mount_id")
                or manifest.get("producer_lease_id") != producer.get("lease_id")
                or manifest.get("producer_ended_at") != producer.get("ended_at")
            ):
                raise WorktreeLifecycleError("maintenance_receipt_binding_mismatch")
        elif (
            manifest.get("source") != str(binding.canonical_source_path)
            or manifest.get("source_device") != binding.device
            or manifest.get("source_inode") != binding.inode
            or manifest.get("git_common_device")
            != os.stat(binding.git_common_directory, follow_symlinks=False).st_dev
            or manifest.get("git_common_inode")
            != os.stat(binding.git_common_directory, follow_symlinks=False).st_ino
        ):
            raise WorktreeLifecycleError("maintenance_receipt_binding_mismatch")
        try:
            archive_info = receipt.archive.lstat()
            if temporary:
                gitdir_relative = None
                gitdir_info = None
                binding.git_common_directory.stat(follow_symlinks=False)
            else:
                gitdir_relative = manifest["gitdir"]
                gitdir = binding.git_common_directory / gitdir_relative
                gitdir_info = gitdir.stat(follow_symlinks=False)
                if (
                    not stat.S_ISDIR(gitdir_info.st_mode)
                    or gitdir_info.st_uid != os.geteuid()
                    or _mount_id(gitdir) != _mount_id(binding.git_common_directory)
                ):
                    raise WorktreeLifecycleError("maintenance_gitdir_invalid")
                binding.git_common_directory.stat(follow_symlinks=False)
        except WorktreeLifecycleError:
            raise
        except (KeyError, OSError, TypeError) as exc:
            raise WorktreeLifecycleError("maintenance_gitdir_invalid") from exc
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(binding)
            tree = self._get_tree(document, key, binding, create=False)
            if tree is None or tree["maintenance_claim"] != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if not isinstance(operation, Mapping) or operation.get("phase") not in {
                "claimed",
                "archiving",
            }:
                raise WorktreeLifecycleError("maintenance_phase_invalid")
            tree["maintenance_operation"] = {
                **operation,
                "operation_kind": "temporary" if temporary else "worktree",
                "phase": "archive_verified",
                "archive_path": str(receipt.archive),
                "archive_manifest_sha256": receipt.manifest_sha256,
                "archive_device": archive_info.st_dev,
                "archive_inode": archive_info.st_ino,
                "gitdir_relative": gitdir_relative,
                "gitdir_device": None if gitdir_info is None else gitdir_info.st_dev,
                "gitdir_inode": None if gitdir_info is None else gitdir_info.st_ino,
                "temporary_source_path": None if producer is None else producer["path"],
                "temporary_source_device": None
                if producer is None
                else producer["device"],
                "temporary_source_inode": None
                if producer is None
                else producer["inode"],
                "temporary_source_mount_id": None
                if producer is None
                else producer["mount_id"],
                "temporary_producer_lease_id": None
                if producer is None
                else producer["lease_id"],
            }
            document["revision"] += 1
            self._write_locked(document)

    def maintenance_operation_for_claim(
        self, claim: MaintenanceClaim
    ) -> Mapping[str, object]:
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("phase") == "recovery_hold"
            ):
                raise WorktreeLifecycleError("maintenance_recovery_hold")
            return dict(operation)

    def maintenance_operation_for_recovery(
        self, claim: MaintenanceClaim
    ) -> Mapping[str, object]:
        """Read a held operation only through its fenced recovery owner."""
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("phase") != "recovery_hold"
            ):
                raise WorktreeLifecycleError("maintenance_recovery_hold")
            return dict(operation)

    def advance_maintenance_phase(self, claim: MaintenanceClaim, *, phase: str) -> None:
        transitions = {
            "claimed": "archiving",
            "archive_verified": "quarantine_started",
            "quarantine_started": "quarantined",
            "quarantined": "deleting",
        }
        if phase not in set(transitions.values()):
            raise WorktreeLifecycleError("maintenance_phase_invalid")
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or transitions.get(operation.get("phase")) != phase
            ):
                raise WorktreeLifecycleError("maintenance_phase_invalid")
            tree["maintenance_operation"] = {**operation, "phase": phase}
            document["revision"] += 1
            self._write_locked(document)

    def hold_maintenance_claim(self, claim: MaintenanceClaim) -> None:
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if not isinstance(operation, Mapping):
                raise WorktreeLifecycleError("maintenance_journal_invalid")
            tree["maintenance_operation"] = {**operation, "phase": "recovery_hold"}
            document["revision"] += 1
            self._write_locked(document)

    def record_maintenance_collision_hold(
        self, claim: MaintenanceClaim, *, evidence: Mapping[str, object]
    ) -> None:
        """Persist a no-overwrite handoff collision for diagnosis only."""
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        required = {
            "reason",
            "source_name",
            "quarantine_name",
            "source_parent_device",
            "source_parent_inode",
            "quarantine_parent_device",
            "quarantine_parent_inode",
            "moved_device",
            "moved_inode",
        }
        if (
            not isinstance(evidence, Mapping)
            or set(evidence) != required
            or evidence.get("reason") != "source_name_occupied_after_handoff"
            or evidence.get("quarantine_name") != "temporary"
            or any(
                not _valid_integer(evidence.get(key), minimum=1)
                for key in required - {"reason", "source_name", "quarantine_name"}
            )
        ):
            raise WorktreeLifecycleError("maintenance_collision_evidence_invalid")
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("operation_kind") != "temporary"
                or not isinstance(operation.get("temporary_source_path"), str)
                or evidence.get("source_name")
                != Path(operation["temporary_source_path"]).name
                or operation.get("phase")
                not in {"quarantine_started", "quarantined", "recovery_hold"}
            ):
                raise WorktreeLifecycleError("maintenance_phase_invalid")
            tree["maintenance_operation"] = {
                **operation,
                "phase": "recovery_hold",
                "collision_evidence": dict(evidence),
            }
            document["revision"] += 1
            self._write_locked(document)

    def record_maintenance_removal(
        self, claim: MaintenanceClaim, receipt: object
    ) -> None:
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        try:
            from the_hive.maintenance import ArchiveReceipt, _read_archive_manifest

            if type(receipt) is not ArchiveReceipt:
                raise WorktreeLifecycleError("maintenance_receipt_invalid")
            manifest = _read_archive_manifest(receipt)
        except WorktreeLifecycleError:
            raise
        except Exception as exc:
            raise WorktreeLifecycleError("maintenance_receipt_invalid") from exc
        binding = claim.candidate
        if manifest.get("kind") == "temporary_tree":
            operation = self.maintenance_operation_for_claim(claim)
            source_text = operation.get("temporary_source_path")
            if (
                operation.get("operation_kind") != "temporary"
                or not isinstance(source_text, str)
                or manifest.get("source") != source_text
                or manifest.get("source_device")
                != operation.get("temporary_source_device")
                or manifest.get("source_inode")
                != operation.get("temporary_source_inode")
                or manifest.get("source_mount_id")
                != operation.get("temporary_source_mount_id")
                or manifest.get("producer_lease_id")
                != operation.get("temporary_producer_lease_id")
            ):
                raise WorktreeLifecycleError("maintenance_receipt_binding_mismatch")
            source = Path(source_text)
            try:
                source.lstat()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise WorktreeLifecycleError("maintenance_removal_unverified") from exc
            else:
                raise WorktreeLifecycleError("maintenance_removal_incomplete")
            quarantine = source.parent / ".hive-quarantine" / claim.claim_id
            try:
                quarantine.lstat()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise WorktreeLifecycleError("maintenance_removal_unverified") from exc
            else:
                raise WorktreeLifecycleError("maintenance_removal_incomplete")
            with self._owner_entry():
                document = self._read_locked()
                tree = self._get_tree(
                    document, _binding_key(binding), binding, create=False
                )
                if tree is None or tree.get("maintenance_claim") != _claim_payload(
                    claim
                ):
                    raise WorktreeLifecycleError("maintenance_claim_mismatch")
                current = tree.get("maintenance_operation")
                if (
                    not isinstance(current, Mapping)
                    or current.get("phase") != "deleting"
                    or current.get("operation_kind") != "temporary"
                    or current.get("archive_path") != str(receipt.archive)
                    or current.get("archive_manifest_sha256") != receipt.manifest_sha256
                ):
                    raise WorktreeLifecycleError("maintenance_phase_invalid")
                tree["maintenance_operation"] = {**current, "phase": "removed"}
                document["revision"] += 1
                self._write_locked(document)
            return
        gitdir_relative = manifest.get("gitdir")
        if not isinstance(gitdir_relative, str):
            raise WorktreeLifecycleError("maintenance_receipt_invalid")
        try:
            common_info = binding.git_common_directory.stat(follow_symlinks=False)
        except OSError as exc:
            raise WorktreeLifecycleError("maintenance_common_identity_changed") from exc
        if (
            manifest.get("source") != str(binding.canonical_source_path)
            or manifest.get("source_device") != binding.device
            or manifest.get("source_inode") != binding.inode
            or manifest.get("git_common_device") != common_info.st_dev
            or manifest.get("git_common_inode") != common_info.st_ino
        ):
            raise WorktreeLifecycleError("maintenance_receipt_binding_mismatch")
        absent_paths = (
            binding.canonical_source_path,
            binding.git_common_directory / gitdir_relative,
            binding.canonical_source_path.parent / ".hive-quarantine" / claim.claim_id,
            binding.git_common_directory
            / "worktrees"
            / ".hive-quarantine"
            / claim.claim_id,
        )
        for path in absent_paths:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise WorktreeLifecycleError("maintenance_removal_unverified") from exc
            raise WorktreeLifecycleError("maintenance_removal_incomplete")
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(binding), binding, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("phase") != "deleting"
                or operation.get("archive_path") != str(receipt.archive)
                or operation.get("archive_manifest_sha256") != receipt.manifest_sha256
                or operation.get("gitdir_relative") != gitdir_relative
            ):
                raise WorktreeLifecycleError("maintenance_phase_invalid")
            tree["maintenance_operation"] = {**operation, "phase": "removed"}
            document["revision"] += 1
            self._write_locked(document)

    def finish_maintenance(self, claim: MaintenanceClaim, *, outcome: str) -> None:
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        _require_text(outcome, code="maintenance_outcome_invalid", maximum=512)
        self._assert_claim_owner(claim)
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(claim.candidate)
            tree = self._get_tree(document, key, claim.candidate, create=False)
            if tree is None or tree["maintenance_claim"] is None:
                raise WorktreeLifecycleError("maintenance_claim_inactive")
            if tree["maintenance_claim"] != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            required_phase = {
                "source_restored": "restored",
                "source_retained_no_proven_net_savings": "archiving",
            }.get(outcome, "removed")
            if (
                not isinstance(operation, Mapping)
                or operation.get("phase") != required_phase
            ):
                raise WorktreeLifecycleError("maintenance_operation_incomplete")
            if required_phase == "archiving" and operation.get("archive_path") is not None:
                raise WorktreeLifecycleError("maintenance_operation_incomplete")
            if (
                operation.get("phase") == "removed"
                and operation.get("operation_kind") == "temporary"
            ):
                tree["temporary_producers"] = [
                    row
                    for row in tree["temporary_producers"]
                    if (
                        row["path"],
                        row["device"],
                        row["inode"],
                        row["mount_id"],
                        row["lease_id"],
                    )
                    != (
                        operation["temporary_source_path"],
                        operation["temporary_source_device"],
                        operation["temporary_source_inode"],
                        operation["temporary_source_mount_id"],
                        operation["temporary_producer_lease_id"],
                    )
                ]
            tree["maintenance_history"].append(
                {
                    "claim_id": claim.claim_id,
                    "revision": claim.revision,
                    "fence": claim.fence,
                    "outcome": outcome,
                    "operation": tree.get("maintenance_operation"),
                    "finished_at": time.time_ns(),
                }
            )
            del tree["maintenance_history"][:-_MAX_HISTORY_PER_WORKTREE]
            tree["maintenance_claim"] = None
            tree["maintenance_operation"] = None
            tree["revision"] += 1
            tree["fence"] += 1
            document["revision"] += 1
            self._write_locked(document)

    def record_maintenance_source_restored(
        self, claim: MaintenanceClaim, receipt: object
    ) -> None:
        """Close a temp claim only after its exact quarantined tree is restored."""
        if type(claim) is not MaintenanceClaim:
            raise WorktreeLifecycleError("maintenance_claim_invalid")
        self._assert_claim_owner(claim)
        try:
            from the_hive.maintenance import (
                ArchiveReceipt,
                _read_archive_manifest,
                _verify_manifest_tree,
            )

            if type(receipt) is not ArchiveReceipt:
                raise WorktreeLifecycleError("maintenance_receipt_invalid")
            manifest = _read_archive_manifest(receipt)
        except WorktreeLifecycleError:
            raise
        except Exception as exc:
            raise WorktreeLifecycleError("maintenance_receipt_invalid") from exc
        if manifest.get("kind") != "temporary_tree":
            raise WorktreeLifecycleError("maintenance_receipt_invalid")
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            operation = tree.get("maintenance_operation")
            if not isinstance(operation, Mapping):
                raise WorktreeLifecycleError("maintenance_journal_invalid")
        source_text = operation.get("temporary_source_path")
        if (
            operation.get("operation_kind") != "temporary"
            or operation.get("phase")
            not in {"quarantine_started", "quarantined", "recovery_hold"}
            or not isinstance(source_text, str)
            or manifest.get("source") != source_text
            or operation.get("archive_path") != str(receipt.archive)
            or operation.get("archive_manifest_sha256") != receipt.manifest_sha256
        ):
            raise WorktreeLifecycleError("maintenance_phase_invalid")
        source = Path(source_text)
        if (
            manifest.get("source_device") != operation.get("temporary_source_device")
            or manifest.get("source_inode") != operation.get("temporary_source_inode")
            or manifest.get("source_mount_id")
            != operation.get("temporary_source_mount_id")
            or manifest.get("producer_lease_id")
            != operation.get("temporary_producer_lease_id")
        ):
            raise WorktreeLifecycleError("maintenance_receipt_binding_mismatch")
        try:
            info = source.stat(follow_symlinks=False)
        except OSError as exc:
            raise WorktreeLifecycleError("maintenance_source_restore_mismatch") from exc
        try:
            if (
                (info.st_dev, info.st_ino)
                != (
                    operation.get("temporary_source_device"),
                    operation.get("temporary_source_inode"),
                )
                or _mount_id(source) != operation.get("temporary_source_mount_id")
                or source.resolve(strict=True) != source
            ):
                raise WorktreeLifecycleError("maintenance_source_restore_mismatch")
            _verify_manifest_tree(source, manifest["source_entries"], skip_git=False)
        except WorktreeLifecycleError:
            raise
        except Exception as exc:
            raise WorktreeLifecycleError("maintenance_source_restore_mismatch") from exc
        try:
            (source.parent / ".hive-quarantine" / claim.claim_id).lstat()
        except FileNotFoundError:
            pass
        except Exception as exc:
            raise WorktreeLifecycleError("maintenance_source_restore_mismatch") from exc
        else:
            raise WorktreeLifecycleError("maintenance_source_restore_incomplete")
        with self._owner_entry():
            document = self._read_locked()
            tree = self._get_tree(
                document, _binding_key(claim.candidate), claim.candidate, create=False
            )
            if tree is None or tree.get("maintenance_claim") != _claim_payload(claim):
                raise WorktreeLifecycleError("maintenance_claim_mismatch")
            current = tree.get("maintenance_operation")
            if (
                not isinstance(current, Mapping)
                or current.get("phase")
                not in {"quarantine_started", "quarantined", "recovery_hold"}
                or current.get("temporary_source_path") != source_text
                or current.get("archive_manifest_sha256") != receipt.manifest_sha256
            ):
                raise WorktreeLifecycleError("maintenance_phase_invalid")
            tree["maintenance_operation"] = {**current, "phase": "restored"}
            document["revision"] += 1
            self._write_locked(document)

    def recover_maintenance_claim(
        self, binding: WorktreeBinding, *, now: int
    ) -> MaintenanceClaim:
        """Fence a dead writer and preserve its journal for explicit recovery."""
        if type(binding) is not WorktreeBinding:
            raise WorktreeLifecycleError("worktree_binding_invalid")
        _require_integer(now, code="lifecycle_time_invalid")
        _validate_live_binding(binding)
        with self._owner_entry():
            document = self._read_locked()
            key = _binding_key(binding)
            tree = self._get_tree(document, key, binding, create=False)
            if tree is None or tree.get("maintenance_claim") is None:
                raise WorktreeLifecycleError("maintenance_claim_inactive")
            claim = _claim_from_payload(binding, tree["maintenance_claim"])
            if _process_is_active(claim.owner_process):
                raise WorktreeLifecycleError("maintenance_claim_owner_active")
            operation = tree.get("maintenance_operation")
            if (
                not isinstance(operation, Mapping)
                or operation.get("claim_id") != claim.claim_id
            ):
                raise WorktreeLifecycleError("maintenance_journal_invalid")
            recovered = MaintenanceClaim(
                claim_id=claim.claim_id,
                candidate=binding,
                revision=tree["revision"] + 1,
                fence=tree["fence"] + 1,
                owner_process=_current_process_identity(),
                claimed_at=claim.claimed_at,
            )
            tree["revision"] += 1
            tree["fence"] += 1
            document["revision"] += 1
            tree["maintenance_claim"] = _claim_payload(recovered)
            tree["maintenance_operation"] = {**operation, "phase": "recovery_hold"}
            self._write_locked(document)
            return recovered

    def _assert_claim_owner(self, claim: MaintenanceClaim) -> None:
        if claim.owner_process != _current_process_identity():
            raise WorktreeLifecycleError("maintenance_claim_owner_mismatch")
        if not _process_is_active(claim.owner_process):
            raise WorktreeLifecycleError("maintenance_claim_owner_unavailable")

    def _read_locked(self) -> dict[str, object]:
        raw, _head, _digest, _fresh = self._coordinator().verify_current()
        return _validate_document(self._owner_validate_bytes(raw))

    def _write_locked(self, document: dict[str, object]) -> None:
        self._coordinator().commit_current(document)

    def _record_host_producer_event(
        self, run: ProducerRun, kind: str, *, previous_state: str | None
    ) -> None:
        """Publish a committed producer transition through the separate Host owner."""
        from the_hive.hive.lifecycle_owner import HostLifecycleSource

        origin = self._coordinator().session().origin
        if type(origin) is HostLifecycleSource:
            origin.record_producer_event(run, kind, previous_state=previous_state)

    @staticmethod
    def _get_tree(
        document: dict[str, object],
        key: str,
        binding: WorktreeBinding,
        *,
        create: bool = True,
    ) -> dict[str, object] | None:
        worktrees = document["worktrees"]
        tree = worktrees.get(key)
        if tree is None:
            if not create:
                return None
            tree = _empty_tree(binding)
            worktrees[key] = tree
        elif not isinstance(tree, Mapping) or tree.get("binding") != _binding_payload(
            binding
        ):
            raise WorktreeLifecycleError("worktree_binding_alias")
        return tree


# Schema-4 producer values; persistence still requires coordinated owner integration.
@dataclass(frozen=True, slots=True)
class ProducerRun:
    producer_id: str
    project_id: str
    run_id: str
    principal_id: str
    principal_version: int
    assignment_id: str
    session_id: str
    registry_digest: str
    registry_generation: str
    common_git_key: str
    binding: WorktreeBinding
    medium: str
    owner_process: ProcessIdentity
    local_device: int
    local_inode: int
    created_at: int

    def __post_init__(self) -> None:
        for value in (self.producer_id, self.project_id, self.run_id, self.principal_id, self.assignment_id, self.session_id):
            _require_text(value, code='producer_run_invalid', maximum=128)
        for value in (self.registry_digest, self.registry_generation):
            if not isinstance(value, str) or not value.startswith('sha256:') or (not _ram_digest(value[7:])):
                raise WorktreeLifecycleError('producer_run_invalid')
        if type(self.binding) is not WorktreeBinding or type(self.owner_process) is not ProcessIdentity or self.medium not in {'disk', 'ram'} or (not isinstance(self.common_git_key, str)) or (not self.common_git_key.startswith(str(self.binding.git_common_directory) + '\x00')):
            raise WorktreeLifecycleError('producer_run_invalid')
        for number in (self.local_device, self.created_at):
            _require_integer(number, code='producer_run_invalid')
        for number in (self.local_inode, self.principal_version):
            _require_integer(number, code='producer_run_invalid', minimum=1)
        if self.use_lease is not None and (type(self.use_lease) is not UseLease or self.use_lease.binding != self.binding or self.use_lease.principal_id != self.principal_id or (self.use_lease.assignment_id != self.assignment_id) or (self.use_lease.session_id != self.session_id) or (self.use_lease.owner_process != self.owner_process)):
            raise WorktreeLifecycleError('producer_use_binding_invalid')
    use_lease: UseLease | None = None


@dataclass(frozen=True, slots=True)
class ProducerClaim:
    producer_id: str
    claim_id: str
    revision: int
    owner: ProcessIdentity


@dataclass(frozen=True, slots=True)
class ProducerState:
    run: ProducerRun
    revision: int
    phase: str
    runtime: Mapping[str, object] | None
    results: Mapping[str, object] | None
    ended_at: int | None
    teardown_receipt: str | None


def _producer_state_from_row(
    run: ProducerRun, row: Mapping[str, object]
) -> ProducerState:
    return ProducerState(
        run,
        cast(int, row["revision"]),
        cast(str, row["phase"]),
        cast(dict[str, object] | None, row["runtime"]),
        cast(dict[str, object] | None, row["results"]),
        cast(int | None, row["ended_at"]),
        cast(str | None, row["teardown"]),
    )


def _producer_payload(run: ProducerRun) -> dict[str, object]:
    result = {**asdict(run), 'binding': _binding_payload(run.binding)}
    if run.use_lease is None:
        result.pop('use_lease')
    else:
        result['use_lease'] = _lease_payload(run.use_lease)
    return result


def _producer_from_payload(value: object) -> ProducerRun:
    fields = set(ProducerRun.__dataclass_fields__)
    if not isinstance(value, dict) or set(value) not in (fields, fields - {'use_lease'}):
        raise WorktreeLifecycleError('producer_state_invalid')
    binding = _binding_from_payload(value['binding'])
    return ProducerRun(**{**value, 'binding': binding, 'use_lease': _lease_from_payload(binding, value['use_lease']) if 'use_lease' in value else None, 'owner_process': _process_from_payload(value['owner_process'])})


def _producer_digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode()
    ).hexdigest()


def _producer_runtime(value: object, run: ProducerRun | QualityStepRun) -> None:
    fields = {'producer_id', 'holder_pid', 'holder_start_ticks', 'boot_id', 'pidfd_device', 'pidfd_inode', 'scope', 'mount', 'runtime_manifest', 'helper', 'launch_sha256', 'storage'}
    if isinstance(run, QualityStepRun):
        fields.add('quality_mounts')
        if isinstance(value, dict) and 'job_inputs' in value:
            fields.add('job_inputs')
            if not _ram_digest(value['job_inputs']):
                raise WorktreeLifecycleError('quality_job_inputs_invalid')
    if isinstance(value, dict) and 'write_scope' in value and isinstance(run, ProducerRun):
        fields.add('write_scope')
        write_scope = value['write_scope']
        if run.use_lease is None or not isinstance(write_scope, dict) or set(write_scope) != {'attestation_id', 'assignment_id', 'binding_sha256'} or (write_scope['assignment_id'] != run.assignment_id) or (not _ram_digest(write_scope['binding_sha256'])):
            raise WorktreeLifecycleError('producer_write_scope_invalid')
        _require_text(write_scope['attestation_id'], code='producer_write_scope_invalid', maximum=128)
    if isinstance(value, dict) and 'transport' in value and isinstance(run, ProducerRun):
        fields.add('transport')
        transport = value['transport']
        if not isinstance(transport, dict) or set(transport) != {'version', 'kind', 'endpoints', 'mounts'}:
            raise WorktreeLifecycleError('producer_transport_invalid')
        if type(transport['version']) is not int or transport['version'] != 1 or transport['kind'] not in ('pipes', 'pty'):
            raise WorktreeLifecycleError('producer_transport_invalid')
        if not isinstance(transport['endpoints'], dict) or not transport['endpoints'] or (not isinstance(transport['mounts'], list)):
            raise WorktreeLifecycleError('producer_transport_invalid')
        expected_endpoints = {'stdin', 'stdout', 'stderr'} | ({'pty_pin'} if transport['kind'] == 'pty' else set())
        if set(transport['endpoints']) != expected_endpoints or not 1 <= len(transport['mounts']) <= 16:
            raise WorktreeLifecycleError('producer_transport_invalid')
        for endpoint in transport['endpoints'].values():
            if not isinstance(endpoint, dict) or set(endpoint) != {'device', 'inode', 'rdev', 'mount_id'}:
                raise WorktreeLifecycleError('producer_transport_invalid')
            for name, number in endpoint.items():
                _require_integer(number, code='producer_transport_invalid', minimum=1 if name in {'inode', 'mount_id'} else 0)
        paths: set[str] = set()
        for mounted in transport['mounts']:
            if not isinstance(mounted, dict) or set(mounted) != {'path', 'device', 'inode', 'mount_id', 'readonly'}:
                raise WorktreeLifecycleError('producer_transport_invalid')
            _require_text(mounted['path'], code='producer_transport_invalid', maximum=4096)
            _require_canonical_absolute_path(Path(mounted['path']), code='producer_transport_invalid')
            if type(mounted['readonly']) is not bool or mounted['path'] in paths:
                raise WorktreeLifecycleError('producer_transport_invalid')
            paths.add(mounted['path'])
            for name in ('device', 'inode', 'mount_id'):
                _require_integer(mounted[name], code='producer_transport_invalid', minimum=0 if name == 'device' else 1)
    if not isinstance(value, dict) or set(value) != fields or value['producer_id'] != run.producer_id:
        raise WorktreeLifecycleError('producer_runtime_invalid')
    for key in ('holder_pid', 'pidfd_inode'):
        _require_integer(value[key], code='producer_runtime_invalid', minimum=1)
    for key in ('holder_start_ticks', 'pidfd_device'):
        _require_integer(value[key], code='producer_runtime_invalid')
    _require_text(value['boot_id'], code='producer_runtime_invalid', maximum=64)
    manifest = value['runtime_manifest']
    if not isinstance(manifest, str) or not manifest.startswith('sha256:') or (not _ram_digest(manifest[7:])):
        raise WorktreeLifecycleError('producer_runtime_invalid')
    for key in ('helper', 'launch_sha256'):
        if not _ram_digest(value[key]):
            raise WorktreeLifecycleError('producer_runtime_invalid')
    _runtime_scope_from_payload(value['scope'])
    mount = value['mount']
    if not isinstance(mount, dict) or set(mount) != set(RamMountIdentity.__dataclass_fields__):
        raise WorktreeLifecycleError('producer_mount_invalid')
    if run.medium == 'ram':
        RamMountIdentity(**{**mount, 'options': tuple(mount['options'])})
    elif mount['filesystem'] in {'tmpfs', 'ramfs'} or mount['max_bytes'] != 0 or mount['options'] != ['nodev', 'nosuid', 'noexec']:
        raise WorktreeLifecycleError('producer_mount_invalid')
    storage = value['storage']
    if not isinstance(storage, dict) or set(storage) != {'disk', 'scratch', 'artifacts'}:
        raise WorktreeLifecycleError('producer_storage_invalid')
    for location in storage.values():
        if not isinstance(location, dict) or set(location) != {'path', 'device', 'inode', 'mount_id'}:
            raise WorktreeLifecycleError('producer_storage_invalid')
        _require_text(location['path'], code='producer_storage_invalid', maximum=4096)
        _require_canonical_absolute_path(Path(location['path']), code='producer_storage_invalid')
        for key in ('device', 'inode', 'mount_id'):
            _require_integer(location[key], code='producer_storage_invalid', minimum=0 if key == 'device' else 1)
    if isinstance(run, QualityStepRun):
        mounts = value['quality_mounts']
        if not isinstance(mounts, list) or not 1 <= len(mounts) <= 16 or ('job_inputs' not in value and len(mounts) != 3):
            raise WorktreeLifecycleError('quality_mounts_invalid')
        targets = set()
        for mount in mounts:
            if not isinstance(mount, dict) or set(mount) != {'target', 'path', 'device', 'inode', 'mount_id'}:
                raise WorktreeLifecycleError('quality_mounts_invalid')
            for name in ('path', 'target'):
                _require_text(mount[name], code='quality_mounts_invalid', maximum=4096)
                _require_canonical_absolute_path(Path(mount[name]), code='quality_mounts_invalid')
            for name in ('device', 'inode', 'mount_id'):
                _require_integer(mount[name], code='quality_mounts_invalid', minimum=0 if name == 'device' else 1)
            targets.add(mount['target'])
        if len(targets) != len(mounts):
            raise WorktreeLifecycleError('quality_mounts_invalid')


def _producer_runs(document: Mapping[str, object]) -> dict[str, dict[str, object]]:
    rows = document.get("producer_runs", {})
    if not isinstance(rows, dict):
        raise WorktreeLifecycleError("producer_state_invalid")
    used: set[tuple[str, str]] = set()
    for key, row in rows.items():
        if not isinstance(row, dict) or set(row) != {
            "run",
            "revision",
            "phase",
            "runtime",
            "end",
            "claim",
            "results",
            "teardown",
            "ended_at",
        }:
            raise WorktreeLifecycleError("producer_state_invalid")
        run = _producer_from_payload(row["run"])
        if key != run.producer_id or (run.project_id, run.run_id) in used:
            raise WorktreeLifecycleError("producer_state_invalid")
        used.add((run.project_id, run.run_id))
        _require_integer(row["revision"], code="producer_state_invalid", minimum=1)
        if row["phase"] not in {"prepared", "bound", "teardown_claimed", "ended"}:
            raise WorktreeLifecycleError("producer_state_invalid")
        if row["phase"] == "prepared":
            if any(
                row[k] is not None
                for k in ("runtime", "end", "claim", "results", "teardown", "ended_at")
            ):
                raise WorktreeLifecycleError("producer_state_invalid")
        else:
            _producer_runtime(row["runtime"], run)
        if row["phase"] == "bound" and any(
            row[k] is not None
            for k in ("end", "claim", "results", "teardown", "ended_at")
        ):
            raise WorktreeLifecycleError("producer_state_invalid")
        if row["phase"] in {"teardown_claimed", "ended"}:
            if (
                not _ram_digest(row["end"])
                or not isinstance(row["results"], dict)
                or not isinstance(row["claim"], dict)
                or not _valid_integer(row["ended_at"])
                or row["ended_at"] < run.created_at
            ):
                raise WorktreeLifecycleError("producer_state_invalid")
            claim = row["claim"]
            if (
                set(claim) != set(ProducerClaim.__dataclass_fields__)
                or claim["producer_id"] != key
            ):
                raise WorktreeLifecycleError("producer_state_invalid")
            _process_from_payload(claim["owner"])
            _require_integer(
                claim["revision"], code="producer_state_invalid", minimum=1
            )
            _require_text(claim["claim_id"], code="producer_state_invalid", maximum=128)
            if row["revision"] != claim["revision"] + (row["phase"] == "ended"):
                raise WorktreeLifecycleError("producer_state_invalid")
            results = row["results"]
            if (
                set(results)
                != {"artifacts_path", "manifest_digest", "persistence_receipt"}
                or not _ram_digest(results["manifest_digest"])
                or not _ram_digest(results["persistence_receipt"])
                or results["artifacts_path"]
                != row["runtime"]["storage"]["artifacts"]["path"]
            ):
                raise WorktreeLifecycleError("producer_results_invalid")
        if (row["phase"] == "ended") != _ram_digest(row["teardown"]):
            raise WorktreeLifecycleError("producer_state_invalid")
    return cast(dict[str, dict[str, object]], rows)


def _ram_projection_binding(projection: Mapping[str, object]) -> WorktreeBinding:
    if "producer" in projection:
        return _producer_from_payload(projection["producer"]).binding
    lease = projection.get("lease")
    if not isinstance(lease, dict):
        raise WorktreeLifecycleError("ram_local_state_invalid")
    return _binding_from_payload(lease.get("binding"))


@dataclass(frozen=True, slots=True)
class SourceQualityRun:
    quality_id: str
    run_id: str
    source: WorktreeBinding
    main: WorktreeBinding
    common_key: str
    container: str
    container_device: int
    container_inode: int
    container_mount_id: int
    generation: str
    authority_kind: str
    guard_id: str
    guard_owner: str
    guard_phase: str
    guard_sha256: str
    helper_sha256: str
    owner_process: ProcessIdentity
    local_device: int
    local_inode: int
    created_at: int

    def __post_init__(self) -> None:
        for value in (self.quality_id, self.run_id, self.guard_id, self.guard_owner, self.generation,
                      self.authority_kind, self.guard_phase):
            _require_text(value, code="quality_run_invalid", maximum=256)
        _require_text(self.container, code="quality_run_invalid", maximum=4096)
        for number in (self.container_device, self.local_device, self.created_at):
            _require_integer(number, code="quality_run_invalid")
        for number in (self.container_inode, self.container_mount_id, self.local_inode):
            _require_integer(number, code="quality_run_invalid", minimum=1)
        _require_canonical_absolute_path(Path(self.container), code="quality_run_invalid")
        if (self.authority_kind not in {"registered_source_quality", "confirmed_usage_quality"}
            or self.guard_phase not in {"test", "precommit"}
            or not _ram_digest(self.guard_sha256) or not _ram_digest(self.helper_sha256)
            or not self.generation.startswith("sha256:") or not _ram_digest(self.generation[7:])
            or type(self.source) is not WorktreeBinding or type(self.main) is not WorktreeBinding
            or self.source.git_common_directory != self.main.git_common_directory
            or type(self.owner_process) is not ProcessIdentity
            or not isinstance(self.common_key, str) or "\0" not in self.common_key):
            raise WorktreeLifecycleError("quality_run_invalid")


@dataclass(frozen=True, slots=True)
class QualityStepRun:
    quality_id: str
    step_number: int
    name: str
    producer_id: str
    run_id: str
    binding: WorktreeBinding
    owner_process: ProcessIdentity
    created_at: int
    medium: str = "disk"

    def __post_init__(self) -> None:
        for value in (self.quality_id, self.name, self.producer_id, self.run_id):
            _require_text(value, code="quality_step_invalid", maximum=256)
        _require_integer(self.step_number, code="quality_step_invalid", minimum=1)
        _require_integer(self.created_at, code="quality_step_invalid")
        if (self.step_number > 256 or self.medium != "disk"
            or type(self.binding) is not WorktreeBinding or type(self.owner_process) is not ProcessIdentity):
            raise WorktreeLifecycleError("quality_step_invalid")


def _quality_run_payload(run: SourceQualityRun) -> dict[str, object]:
    return {**asdict(run), "source": _binding_payload(run.source), "main": _binding_payload(run.main)}


def _quality_run_from_payload(value: object) -> SourceQualityRun:
    if not isinstance(value, dict) or set(value) != set(SourceQualityRun.__dataclass_fields__):
        raise WorktreeLifecycleError("quality_state_invalid")
    return SourceQualityRun(**{**value, "source": _binding_from_payload(value["source"]),
        "main": _binding_from_payload(value["main"]), "owner_process": _process_from_payload(value["owner_process"])})


def _quality_step_payload(step: QualityStepRun) -> dict[str, object]:
    return {**asdict(step), "binding": _binding_payload(step.binding)}


def _quality_step_from_payload(value: object) -> QualityStepRun:
    if not isinstance(value, dict) or set(value) != set(QualityStepRun.__dataclass_fields__):
        raise WorktreeLifecycleError("quality_state_invalid")
    return QualityStepRun(**{**value, "binding": _binding_from_payload(value["binding"]),
        "owner_process": _process_from_payload(value["owner_process"])})


def _quality_runs(document: Mapping[str, object]) -> dict[str, dict[str, object]]:
    rows = document.get("quality_runs", {})
    if not isinstance(rows, dict):
        raise WorktreeLifecycleError("quality_state_invalid")
    ids: set[tuple[str, str]] = set()
    for key, row in rows.items():
        fields = {"run", "revision", "phase", "steps", "failure", "end", "ended_at", "storage_retirement"}
        if not isinstance(row, dict) or set(row) not in (fields, fields | {"formatters"}):
            raise WorktreeLifecycleError("quality_state_invalid")
        run = _quality_run_from_payload(row["run"])
        if key != run.quality_id or (run.common_key, run.run_id) in ids:
            raise WorktreeLifecycleError("quality_state_invalid")
        ids.add((run.common_key, run.run_id))
        formats = row.get("formatters", {})
        if not isinstance(formats, dict) or len(formats) > 256 or formats and run.guard_phase != "precommit":
            raise WorktreeLifecycleError("formatter_state_invalid")
        for identifier, formatted in formats.items():
            if (not _required_text(identifier, maximum=128) or not isinstance(formatted, dict)
                or set(formatted) != {"prepared_sha256", "phase", "producer_id", "native_manifest", "receipt", "failure"}
                or not _ram_digest(formatted["prepared_sha256"])
                or formatted["phase"] not in {"prepared", "applying", "applied", "held", "rejected"}):
                raise WorktreeLifecycleError("formatter_state_invalid")
            if formatted["phase"] in {"applying", "applied", "held"} and (
                not _required_text(formatted["producer_id"], maximum=128) or not _ram_digest(formatted["native_manifest"])):
                raise WorktreeLifecycleError("formatter_state_invalid")
            if (formatted["phase"] in {"applied", "rejected"}) != _ram_digest(formatted["receipt"]):
                raise WorktreeLifecycleError("formatter_state_invalid")
            if formatted["failure"] is not None and not _required_text(formatted["failure"], maximum=128):
                raise WorktreeLifecycleError("formatter_state_invalid")
            if formatted["phase"] in {"prepared", "rejected"} and any(
                formatted[name] is not None for name in ("producer_id", "native_manifest")
            ):
                raise WorktreeLifecycleError("formatter_state_invalid")
            if ((formatted["phase"] in {"held", "rejected"}) != (formatted["failure"] is not None)
                or formatted["phase"] not in {"applied", "rejected"} and formatted["receipt"] is not None):
                raise WorktreeLifecycleError("formatter_state_invalid")
            if row["phase"] == "ended" and formatted["phase"] not in {"applied", "rejected"}:
                raise WorktreeLifecycleError("formatter_state_invalid")
        _require_integer(row["revision"], code="quality_state_invalid", minimum=1)
        if (row["phase"] not in {"active", "aborting", "ended"}
            or row["storage_retirement"] != "not_authorized"
            or not isinstance(row["steps"], list) or len(row["steps"]) > 256
            or row["failure"] is not None and not _required_text(row["failure"], maximum=128)
            or row["phase"] == "aborting" and row["failure"] is None):
            raise WorktreeLifecycleError("quality_state_invalid")
        active = 0
        completed_manifests: dict[str, str] = {}
        for number, item in enumerate(row["steps"], 1):
            if not isinstance(item, dict) or set(item) != {"step", "revision", "phase", "runtime", "end", "results", "claim", "teardown", "ended_at"}:
                raise WorktreeLifecycleError("quality_state_invalid")
            step = _quality_step_from_payload(item["step"])
            if step.quality_id != key or step.step_number != number or step.binding != run.source:
                raise WorktreeLifecycleError("quality_state_invalid")
            _require_integer(item["revision"], code="quality_state_invalid", minimum=1)
            if item["phase"] not in {"prepared", "bound", "teardown_claimed", "ended"}:
                raise WorktreeLifecycleError("quality_state_invalid")
            active += item["phase"] != "ended"
            if item["phase"] == "prepared":
                if any(item[name] is not None for name in ("runtime", "end", "results", "claim", "teardown", "ended_at")):
                    raise WorktreeLifecycleError("quality_state_invalid")
            else:
                _producer_runtime(item["runtime"], step)
            if item["phase"] == "bound" and any(item[name] is not None for name in ("end", "results", "claim", "teardown", "ended_at")):
                raise WorktreeLifecycleError("quality_state_invalid")
            if item["phase"] in {"teardown_claimed", "ended"}:
                if (not _ram_digest(item["end"]) or not isinstance(item["results"], dict)
                    or not isinstance(item["claim"], dict) or not _valid_integer(item["ended_at"])
                    or item["ended_at"] < step.created_at):
                    raise WorktreeLifecycleError("quality_state_invalid")
                claim = item["claim"]
                if (set(claim) != set(ProducerClaim.__dataclass_fields__) or claim["producer_id"] != step.producer_id
                    or not _required_text(claim["claim_id"], maximum=128)
                    or not _valid_integer(claim["revision"], minimum=1)
                    or item["revision"] != claim["revision"] + (item["phase"] == "ended")):
                    raise WorktreeLifecycleError("quality_state_invalid")
                _process_from_payload(claim["owner"])
                results = item["results"]
                if (set(results) != {"artifacts_path", "manifest_digest", "persistence_receipt"}
                    or not _ram_digest(results["manifest_digest"]) or not _ram_digest(results["persistence_receipt"])
                    or results["artifacts_path"] != item["runtime"]["storage"]["artifacts"]["path"]):
                    raise WorktreeLifecycleError("quality_state_invalid")
            if (item["phase"] == "ended") != _ram_digest(item["teardown"]):
                raise WorktreeLifecycleError("quality_state_invalid")
            if item["phase"] == "ended":
                completed_manifests[step.producer_id] = item["results"]["manifest_digest"]
        if sum(item["phase"] not in {"applied", "rejected"} for item in formats.values()) > 1:
            raise WorktreeLifecycleError("formatter_state_invalid")
        for formatted in formats.values():
            if (formatted["phase"] in {"applying", "held", "applied"}
                and completed_manifests.get(formatted["producer_id"]) != formatted["native_manifest"]):
                raise WorktreeLifecycleError("formatter_state_invalid")
        if active > 1 or active and row["steps"][-1]["phase"] == "ended":
            raise WorktreeLifecycleError("quality_state_invalid")
        if row["phase"] == "ended":
            if active or not _ram_digest(row["end"]) or not _valid_integer(row["ended_at"]) or row["ended_at"] < run.created_at:
                raise WorktreeLifecycleError("quality_state_invalid")
        elif row["end"] is not None or row["ended_at"] is not None:
            raise WorktreeLifecycleError("quality_state_invalid")
    return cast(dict[str, dict[str, object]], rows)


def _upgrade_quality_schema(document: dict[str, object]) -> None:
    document.update(schema_version=5, ram_runs=_ram_runs(document), producer_runs=_producer_runs(document),
        quality_runs=_quality_runs(document), native_associations=_native_associations(document))


@dataclass(frozen=True, slots=True)
class NativeAssociation:
    reference_id: str
    generation: str
    revision: int
    owner: ProcessIdentity


@dataclass(frozen=True, slots=True)
class NativeRetirementClaim:
    reference_id: str
    generation: str
    claim_id: str
    revision: int
    owner: ProcessIdentity


def _native_associations(document: Mapping[str, object]) -> dict[str, dict[str, object]]:
    rows = document.get("native_associations", {})
    if not isinstance(rows, dict):
        raise WorktreeLifecycleError("native_association_invalid")
    if not rows:
        return rows
    required = {
        "token", "lease", "revision", "phase", "created_at", "runtime_end",
        "retirement_claim", "native_coverage", "pin_resume_service_coverage",
    }
    allowed = required | {"admission_join", "prospective_reference_id"}
    references = {
        reference["reference_id"]: reference["created_at"]
        for reference in document["native_references"]
    }
    linked_references = set()
    for key, row in rows.items():
        if (not isinstance(row, dict) or not required <= row.keys() <= allowed
            or row["phase"] not in {"associated", "runtime_ended_retained", "retirement_claimed"}
            or row["native_coverage"] != "unissued" or row["pin_resume_service_coverage"] != "unissued"):
            raise WorktreeLifecycleError("native_association_invalid")
        token = row["token"]
        if not isinstance(token, dict) or set(token) != set(NativeAssociation.__dataclass_fields__) or token["reference_id"] != key:
            raise WorktreeLifecycleError("native_association_invalid")
        _require_text(key, code="native_association_invalid", maximum=128)
        _require_text(token["generation"], code="native_association_invalid", maximum=128)
        _require_integer(token["revision"], code="native_association_invalid", minimum=1)
        _require_integer(row["revision"], code="native_association_invalid", minimum=1)
        _require_integer(row["created_at"], code="native_association_invalid")
        if "prospective_reference_id" in row:
            reference = row["prospective_reference_id"]
            expected_prefix = "prospective-" + hashlib.sha256(key.encode("utf-8")).hexdigest() + "-"
            if (
                not isinstance(reference, str)
                or not reference.startswith(expected_prefix)
                or not re.fullmatch(r"[a-f0-9]{32}", reference[len(expected_prefix):])
                or references.get(reference) != row["created_at"]
                or reference in linked_references
            ):
                raise WorktreeLifecycleError("native_association_invalid")
            linked_references.add(reference)
        owner = _process_from_payload(token["owner"])
        raw = row["lease"]
        if not isinstance(raw, dict) or set(raw) != set(UseLease.__dataclass_fields__):
            raise WorktreeLifecycleError("native_association_invalid")
        lease = _lease_from_payload(_binding_from_payload(raw["binding"]), {k: v for k, v in raw.items() if k != "binding"})
        if lease.runtime_scope is None or lease.owner_process != owner or row["created_at"] < lease.started_at:
            raise WorktreeLifecycleError("native_association_invalid")
        join = row.get("admission_join")
        if join is not None:
            if (not isinstance(join, dict) or set(join) != {"admission_id", "admission_revision", "agent_lease_id", "use_lease_id", "use_lease_revision", "use_lease_fence", "execution_binding_id"}
                    or not all(_required_text(join[name], maximum=128) for name in ("admission_id", "agent_lease_id", "use_lease_id", "execution_binding_id"))
                    or any(not _valid_integer(join[name], minimum=1) for name in ("admission_revision", "use_lease_revision", "use_lease_fence"))
                    or (join["use_lease_id"], join["use_lease_revision"], join["use_lease_fence"]) != (lease.lease_id, lease.revision, lease.fence)):
                raise WorktreeLifecycleError("native_association_invalid")
        if row["phase"] == "associated":
            expected_revision = token["revision"] + (1 if join is not None else 0)
            if row["runtime_end"] is not None or row["retirement_claim"] is not None or row["revision"] != expected_revision:
                raise WorktreeLifecycleError("native_association_invalid")
        else:
            ended = row["runtime_end"]
            if (not isinstance(ended, dict) or set(ended) != {"scope", "observed_at"}
                or _runtime_scope_from_payload(ended["scope"]) != lease.runtime_scope
                or not _valid_integer(ended["observed_at"]) or ended["observed_at"] < lease.started_at):
                raise WorktreeLifecycleError("native_association_invalid")
            expected_revision = token["revision"] + (1 if join is not None else 0)
            expected_revision += 2 if row["phase"] == "retirement_claimed" else 1
            if row["revision"] != expected_revision:
                raise WorktreeLifecycleError("native_association_invalid")
            claim = row["retirement_claim"]
            if row["phase"] == "retirement_claimed":
                if (not isinstance(claim, dict) or set(claim) != set(NativeRetirementClaim.__dataclass_fields__)
                    or claim["reference_id"] != key or claim["generation"] != token["generation"]
                    or claim["revision"] != row["revision"] or _process_from_payload(claim["owner"]) != owner
                    or not _required_text(claim["claim_id"], maximum=128)):
                    raise WorktreeLifecycleError("native_association_invalid")
            elif claim is not None:
                raise WorktreeLifecycleError("native_association_invalid")
    # A source-only association never claims that opaque native coverage closed.
    if rows and not document["native_references"]:
        raise WorktreeLifecycleError("native_legacy_coverage_unresolved")
    return cast(dict[str, dict[str, object]], rows)



# RAM promises are lifecycle objects, not history events. These types are also
# the in-process handoff to the existing runner; none is a JSON approval flag.
_HOST_RAM_PATH = PurePosixPath("worktree-lifecycle-host-ram-v1.json")
_RAM_PROOF_SEAL = object()
_RAM_PHASES = frozenset(
    {
        "reserved_intent",
        "mounted",
        "ended_retained",
        "teardown_claimed",
        "released",
    }
)


def ram_request_bytes(value: int | None = None) -> int:
    """Validate the declared maximum, never the currently occupied bytes."""
    if value is None:
        return 512000000
    if type(value) is not int or not 1 <= value <= 2147483648:
        raise WorktreeLifecycleError("ram_request_invalid")
    return value


def _ram_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _ram_machine_id() -> str:
    descriptor = os.open("/etc/machine-id", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        value = os.read(descriptor, 128).decode("ascii").strip()
    finally:
        os.close(descriptor)
    if len(value) != 32 or any(c not in "0123456789abcdef" for c in value):
        raise WorktreeLifecycleError("ram_host_identity_unavailable")
    return value


def _ram_physical_bytes() -> int:
    pages, page_size = os.sysconf("SC_PHYS_PAGES"), os.sysconf("SC_PAGE_SIZE")
    if (
        type(pages) is not int
        or type(page_size) is not int
        or min(pages, page_size) <= 0
    ):
        raise WorktreeLifecycleError("ram_physical_memory_unavailable")
    return pages * page_size


@dataclass(frozen=True, slots=True)
class RamRunBinding:
    run_key: str
    run_id: str
    project_id: str
    registry_digest: str
    registry_generation: str
    binding_key: str
    lease_id: str
    local_device: int
    local_inode: int
    runner_kind: str
    ram_path: str
    artifacts_path: str

    def __post_init__(self) -> None:
        for value in (self.run_key, self.run_id, self.project_id, self.lease_id):
            _require_text(value, code="ram_run_invalid", maximum=128)
        if (
            not (
                isinstance(self.registry_digest, str)
                and self.registry_digest.startswith("sha256:")
                and _ram_digest(self.registry_digest[7:])
            )
            or not _ram_digest(self.binding_key)
            or self.runner_kind not in {"service", "g5_scope", "owned_direct_child"}
        ):
            raise WorktreeLifecycleError("ram_run_invalid")
        if not (
            isinstance(self.registry_generation, str)
            and self.registry_generation.startswith("sha256:")
            and _ram_digest(self.registry_generation[7:])
        ):
            raise WorktreeLifecycleError("ram_run_invalid")
        for value in (self.ram_path, self.artifacts_path):
            _require_text(value, code="ram_run_invalid", maximum=4096)
            _require_canonical_absolute_path(Path(value), code="ram_run_invalid")
        _require_integer(self.local_device, code="ram_run_invalid")
        _require_integer(self.local_inode, code="ram_run_invalid", minimum=1)


@dataclass(frozen=True, slots=True)
class RamReservation:
    ledger_epoch: str
    reservation_id: str
    revision: int
    run_key: str
    phase: str

    def __post_init__(self) -> None:
        for value in (self.ledger_epoch, self.reservation_id, self.run_key):
            _require_text(value, code="ram_reservation_invalid", maximum=128)
        _require_integer(self.revision, code="ram_reservation_invalid", minimum=1)
        if self.phase not in _RAM_PHASES:
            raise WorktreeLifecycleError("ram_reservation_invalid")


@dataclass(frozen=True, slots=True)
class RamRuntimeIdentity:
    kind: str
    execution_id: str
    invocation_id: str
    cgroup_device: int
    cgroup_inode: int
    boot_id: str

    def __post_init__(self) -> None:
        if self.kind not in {"service", "g5_scope", "owned_direct_child"}:
            raise WorktreeLifecycleError("ram_runtime_invalid")
        for value in (self.execution_id, self.invocation_id, self.boot_id):
            _require_text(value, code="ram_runtime_invalid", maximum=128)
        _require_integer(self.cgroup_device, code="ram_runtime_invalid")
        _require_integer(self.cgroup_inode, code="ram_runtime_invalid", minimum=1)


@dataclass(frozen=True, slots=True)
class RamMountIdentity:
    namespace_device: int
    namespace_inode: int
    boot_id: str
    mount_id: int
    root_device: int
    root_inode: int
    max_bytes: int
    max_inodes: int
    filesystem: str
    options: tuple[str, ...]

    def __post_init__(self) -> None:
        for value in (self.namespace_device, self.root_device):
            _require_integer(value, code="ram_mount_invalid")
        for value in (self.namespace_inode, self.root_inode, self.mount_id):
            _require_integer(value, code="ram_mount_invalid", minimum=1)
        _require_text(self.boot_id, code="ram_mount_invalid", maximum=128)
        ram_request_bytes(self.max_bytes)
        if (
            type(self.max_inodes) is not int
            or self.max_inodes != 65536
            or self.filesystem != "tmpfs"
            or type(self.options) is not tuple
            or not {"nodev", "nosuid", "noexec"}.issubset(self.options)
            or any(not _required_text(option, maximum=128) for option in self.options)
        ):
            raise WorktreeLifecycleError("ram_mount_invalid")


@dataclass(frozen=True, slots=True, kw_only=True)
class _RamOwnerEvidence:
    """Only trusted in-process resource/runner adapters possess the issuer seal.

    Issuers must validate live kernel/registry/resource handles before sealing.
    No public factory accepts a caller's yes/no approval. The next runner slice
    implements the issuers; installed versions do not manufacture these proofs.
    """

    _seal: object = field(repr=False, compare=False)
    _revalidate: Callable[[], object] = field(repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class RamAdmissionEvidence(_RamOwnerEvidence):
    run: RamRunBinding
    execution_id: str
    resource_receipt: str
    capability_receipt: str
    registry_usage_fence: str


@dataclass(frozen=True, slots=True)
class RamMountEvidence(_RamOwnerEvidence):
    reservation: RamReservation
    runtime: RamRuntimeIdentity
    mount: RamMountIdentity
    empty_target_receipt: str


@dataclass(frozen=True, slots=True)
class RamRuntimeEndEvidence(_RamOwnerEvidence):
    reservation: RamReservation
    runtime: RamRuntimeIdentity
    completion_receipt: str


@dataclass(frozen=True, slots=True)
class RamDurableResultsEvidence(_RamOwnerEvidence):
    reservation: RamReservation
    artifacts_path: str
    manifest_digest: str
    persistence_receipt: str


@dataclass(frozen=True, slots=True)
class RamTeardownEvidence(_RamOwnerEvidence):
    reservation: RamReservation
    claim_id: str
    claim_fence: int
    runtime: RamRuntimeIdentity
    mount: RamMountIdentity
    teardown_receipt: str


@dataclass(frozen=True, slots=True)
class RamNeverStartedEvidence(_RamOwnerEvidence):
    reservation: RamReservation
    execution_id: str
    never_mounted_or_executed_receipt: str


@dataclass(frozen=True, slots=True)
class RamClaimRecoveryEvidence(_RamOwnerEvidence):
    reservation: RamReservation
    claim_id: str
    prior_owner_fenced_receipt: str


@dataclass(frozen=True, slots=True)
class HostRamSnapshot:
    ledger_epoch: str
    revision: int
    physical_ram_bytes: int
    promised_bytes: int
    reservations: tuple[RamReservation, ...]


@dataclass(frozen=True, slots=True)
class RamReservationState:
    reservation: RamReservation
    run: RamRunBinding
    declared_max_bytes: int
    execution_id: str
    runtime: RamRuntimeIdentity | None
    mount: RamMountIdentity | None
    claim: MaintenanceClaim | None
    completion_receipt: str | None
    results_receipts: tuple[str, str] | None


def _ram_evidence(value: _RamOwnerEvidence) -> None:
    if getattr(value, "_seal", None) is not _RAM_PROOF_SEAL:
        raise WorktreeLifecycleError("ram_owner_evidence_invalid")


def _ram_revalidate_owner(value: _RamOwnerEvidence) -> None:
    """Under both locks, check held registry/resource/runtime handles again.

    The runner issuer retains StorageAccess, its config/use generation and the
    actual stage-specific handles across this call. It must raise on changed
    identity, pressure, disk/inode, cgroup or capability gates. No blocking
    mount/start/teardown work belongs in this callback. A bool is not a receipt.
    """
    _ram_evidence(value)
    if not callable(value._revalidate) or value._revalidate() is not None:
        raise WorktreeLifecycleError("ram_owner_binding_invalid")


def _ram_run_from_payload(value: object) -> RamRunBinding:
    if not isinstance(value, dict) or set(value) != set(
        RamRunBinding.__dataclass_fields__
    ):
        raise WorktreeLifecycleError("ram_run_invalid")
    return RamRunBinding(**value)


def _ram_runs(document: Mapping[str, object]) -> dict[str, dict[str, object]]:
    raw = document.get("ram_runs", {})
    if not isinstance(raw, dict):
        raise WorktreeLifecycleError("ram_local_state_invalid")
    for key, row in raw.items():
        if not isinstance(row, dict) or frozenset(row) not in {
            frozenset({"run", "lease", "reservation"}),
            frozenset({"run", "producer", "reservation"}),
        }:
            raise WorktreeLifecycleError("ram_local_state_invalid")
        run = _ram_run_from_payload(row["run"])
        if key != run.run_key:
            raise WorktreeLifecycleError("ram_local_state_invalid")
        binding = _ram_projection_binding(row)
        if "producer" in row:
            producer = _producer_from_payload(row["producer"])
            stored = _producer_runs(document).get(producer.producer_id)
            if stored is None or stored["run"] != row["producer"]:
                raise WorktreeLifecycleError("ram_producer_projection_mismatch")
            if (producer.producer_id != run.lease_id or producer.medium != "ram"
                or (producer.project_id, producer.run_id, producer.registry_generation,
                    producer.local_device, producer.local_inode) !=
                   (run.project_id, run.run_id, run.registry_generation, run.local_device, run.local_inode)):
                raise WorktreeLifecycleError("ram_local_state_invalid")
        else:
            lease_raw = cast(dict[str, object], row["lease"])
            lease = _lease_from_payload(binding, {k: v for k, v in lease_raw.items() if k != "binding"})
            if lease.lease_id != run.lease_id:
                raise WorktreeLifecycleError("ram_local_state_invalid")
        if _binding_key(binding) != run.binding_key:
            raise WorktreeLifecycleError("ram_local_state_invalid")
        token = row["reservation"]
        if token is not None:
            if not isinstance(token, dict) or set(token) != set(
                RamReservation.__dataclass_fields__
            ):
                raise WorktreeLifecycleError("ram_local_state_invalid")
            if RamReservation(**token).run_key != key:
                raise WorktreeLifecycleError("ram_local_state_invalid")
    return cast(dict[str, dict[str, object]], raw)


def _assert_no_quality_reference(document: Mapping[str, object], binding_key: str) -> None:
    for row in _quality_runs(document).values():
        quality_run = _quality_run_from_payload(row["run"])
        if row["phase"] != "ended" and binding_key in {_binding_key(quality_run.source), _binding_key(quality_run.main)}:
            raise WorktreeLifecycleError("quality_reference_active")


def _assert_no_ram_reference(document: Mapping[str, object], binding_key: str) -> None:
    _assert_no_quality_reference(document, binding_key)
    for row in _ram_runs(document).values():
        run = _ram_run_from_payload(row['run'])
        token = row['reservation']
        if run.binding_key == binding_key and (token is None or cast(dict[str, object], token)['phase'] != 'released'):
            raise WorktreeLifecycleError('ram_reference_active')
    for producer_row in _producer_runs(document).values():
        producer = _producer_from_payload(producer_row['run'])
        if _binding_key(producer.binding) == binding_key and producer_row['phase'] != 'ended':
            raise WorktreeLifecycleError('producer_reference_active')


def _ram_token(epoch: str, row: Mapping[str, object]) -> RamReservation:
    run = _ram_run_from_payload(cast(dict[str, object], row["local"])["run"])
    return RamReservation(
        epoch,
        cast(str, row["reservation_id"]),
        cast(int, row["revision"]),
        run.run_key,
        cast(str, row["phase"]),
    )


def _ram_host_document(
    value: Mapping[str, object], host: HiveStateStore
) -> dict[str, object]:
    if (
        frozenset(value)
        not in {
            frozenset({"schema_version", "ledger_epoch", "host", "revision", "reservations"}),
            frozenset({"schema_version", "ledger_epoch", "host", "revision", "reservations", "lifecycle_sources"}),
        }
        or type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or not _ram_digest(value["ledger_epoch"])
        or value["host"]
        != {
            "machine_id": _ram_machine_id(),
            "operator_uid": os.geteuid(),
            "root": list(host.physical_identity),
        }
        or not _valid_integer(value["revision"])
        or not isinstance(value["reservations"], dict)
    ):
        raise WorktreeLifecycleError("ram_host_state_invalid")
    if "lifecycle_sources" in value:
        from the_hive.hive.lifecycle_owner import validate_host_lifecycle_sources

        validate_host_lifecycle_sources(value["lifecycle_sources"])
    reservation_ids: set[str] = set()
    execution_ids: set[str] = set()
    active_targets: set[str] = set()
    for key, row in value["reservations"].items():
        if not isinstance(row, dict) or set(row) != {
            "reservation_id",
            "revision",
            "phase",
            "local",
            "declared_max_bytes",
            "physical_ram_bytes",
            "admission",
            "runtime",
            "mount",
            "end",
            "results",
            "claim",
            "release",
            "observed_at",
        }:
            raise WorktreeLifecycleError("ram_host_state_invalid")
        local = row["local"]
        if not isinstance(local, dict):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        _ram_runs({"ram_runs": {key: local}})
        token = _ram_token(cast(str, value["ledger_epoch"]), row)
        if (
            key != token.run_key
            or token.reservation_id in reservation_ids
            or token.revision > cast(int, value["revision"])
            or local["reservation"] != asdict(token)
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        reservation_ids.add(token.reservation_id)
        run = _ram_run_from_payload(local["run"])
        if type(row["declared_max_bytes"]) is not int:
            raise WorktreeLifecycleError("ram_host_state_invalid")
        ram_request_bytes(row["declared_max_bytes"])
        _require_integer(
            row["physical_ram_bytes"], code="ram_host_state_invalid", minimum=1
        )
        _require_integer(row["observed_at"], code="ram_host_state_invalid")
        admission = row["admission"]
        if (
            not isinstance(admission, dict)
            or set(admission)
            != {
                "execution_id",
                "resource_receipt",
                "capability_receipt",
                "registry_usage_fence",
            }
            or not _required_text(admission["execution_id"], maximum=128)
            or any(
                not _ram_digest(admission[k])
                for k in (
                    "resource_receipt",
                    "capability_receipt",
                    "registry_usage_fence",
                )
            )
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        execution = admission["execution_id"]
        if execution in execution_ids:
            raise WorktreeLifecycleError("ram_host_state_invalid")
        execution_ids.add(execution)
        if admission["registry_usage_fence"] != run.registry_generation[7:]:
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if token.phase != "released":
            if run.ram_path in active_targets:
                raise WorktreeLifecycleError("ram_host_state_invalid")
            active_targets.add(run.ram_path)
        runtime, mount = row["runtime"], row["mount"]
        if (runtime is None) != (mount is None):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if runtime is not None:
            if not isinstance(runtime, dict) or set(runtime) != set(
                RamRuntimeIdentity.__dataclass_fields__
            ):
                raise WorktreeLifecycleError("ram_host_state_invalid")
            identity = RamRuntimeIdentity(**runtime)
            if identity.kind != run.runner_kind or identity.execution_id != execution:
                raise WorktreeLifecycleError("ram_host_state_invalid")
        if mount is not None:
            if not isinstance(mount, dict) or set(mount) != set(
                RamMountIdentity.__dataclass_fields__
            ):
                raise WorktreeLifecycleError("ram_host_state_invalid")
            if not isinstance(mount["options"], (list, tuple)):
                raise WorktreeLifecycleError("ram_host_state_invalid")
            mounted = RamMountIdentity(**{**mount, "options": tuple(mount["options"])})
            if (
                mounted.max_bytes != row["declared_max_bytes"]
                or mounted.boot_id != cast(dict[str, object], runtime)["boot_id"]
            ):
                raise WorktreeLifecycleError("ram_host_state_invalid")
        if (runtime is None) != (mount is None):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if token.phase == "reserved_intent" and runtime is not None:
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if (
            token.phase in {"mounted", "ended_retained", "teardown_claimed"}
            and runtime is None
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if token.phase in {"ended_retained", "teardown_claimed"} and not _ram_digest(
            row["end"]
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if row["end"] is not None and not _ram_digest(row["end"]):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        results = row["results"]
        if results is not None and (
            not isinstance(results, dict)
            or set(results)
            != {"artifacts_path", "manifest_digest", "persistence_receipt"}
            or results["artifacts_path"] != run.artifacts_path
            or not _ram_digest(results["manifest_digest"])
            or not _ram_digest(results["persistence_receipt"])
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        claim = row["claim"]
        if claim is not None:
            binding = _ram_projection_binding(local)
            _claim_from_payload(binding, claim)
        if token.phase in {"reserved_intent", "mounted"} and any(
            row[k] is not None for k in ("end", "results", "claim")
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if token.phase == "ended_retained" and (
            results is not None or claim is not None
        ):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if token.phase == "teardown_claimed" and (results is None or claim is None):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if (token.phase == "released") != (row["release"] is not None):
            raise WorktreeLifecycleError("ram_host_state_invalid")
        if token.phase == "released":
            release = row["release"]
            if (
                not isinstance(release, dict)
                or set(release) != {"kind", "token", "claim", "receipt"}
                or not _ram_digest(release["receipt"])
                or not isinstance(release["token"], dict)
                or set(release["token"]) != set(RamReservation.__dataclass_fields__)
            ):
                raise WorktreeLifecycleError("ram_host_state_invalid")
            prior = RamReservation(**release["token"])
            if (
                prior.ledger_epoch != token.ledger_epoch
                or prior.reservation_id != token.reservation_id
                or prior.run_key != token.run_key
                or prior.revision + 1 != token.revision
            ):
                raise WorktreeLifecycleError("ram_host_state_invalid")
            if release["kind"] == "never_started":
                if (
                    prior.phase != "reserved_intent"
                    or any(
                        row[k] is not None
                        for k in ("runtime", "mount", "end", "results", "claim")
                    )
                    or release["claim"] is not None
                ):
                    raise WorktreeLifecycleError("ram_host_state_invalid")
            elif release["kind"] == "teardown":
                if (
                    prior.phase != "teardown_claimed"
                    or mount is None
                    or row["end"] is None
                    or results is None
                    or claim is None
                    or release["claim"] != claim
                ):
                    raise WorktreeLifecycleError("ram_host_state_invalid")
            else:
                raise WorktreeLifecycleError("ram_host_state_invalid")
    return dict(value)
