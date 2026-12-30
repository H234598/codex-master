"""Bounded private JSON/JSONL state primitives for the Hive plane."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
import contextlib
from contextvars import ContextVar
import ctypes
import base64
from dataclasses import asdict, dataclass
from enum import Enum
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import secrets
import stat
import subprocess
import tempfile
from threading import RLock, local, get_ident, current_thread
from typing import Any
from uuid import UUID


MAX_HIVE_STATE_BYTES = 4 * 1024 * 1024
MAX_HIVE_JSONL_RECORDS = 4096
MAX_RELATIVE_STATE_PART = 128
_PROCESS_LOCKS_GUARD = RLock()
_PROCESS_LOCKS: dict[str, RLock] = {}
_PROCESS_LOCK_HELD = local()
_WITNESS_LOCK_HELD = local()
_LIFECYCLE_AGENT_LOCK_HELD = local()
_EXISTING_STATE_LOCKS = ContextVar("existing-state-locks", default=())
_VAULT_JOURNAL = "vault-protection.jsonl"
_VAULT_LOCK = ".vault-protection.lock"
_VAULT_ATTRIBUTE = "user.codex_hive.vault_protection.v1"
_VAULT_REBIND_ATTRIBUTE = "user.codex_hive.vault_rebind_volume.v1"


class HiveStateError(ValueError):
    """Raised when private Hive state is unavailable or unsafe."""


class LifecycleWitnessDecision(Enum):
    """A matrix result; this value alone never authorizes a state operation."""

    HOLD = "hold"
    STABLE = "stable"
    RECOVER = "recover"
    RECEIPT = "receipt"


@dataclass(frozen=True, slots=True)
class LifecycleWitnessObservation:
    """Already observed matrix inputs; no field is an issuer capability."""

    freshness: str
    witness: str
    anchor: str
    payload: str
    bindings_valid: bool
    pending_status: str = "unknown"
    replay_requested: bool = False
    receipt_matches: bool = False
    staging_matches: bool = False
    initial_kind: str | None = None


@dataclass(frozen=True, slots=True)
class LifecycleWitnessHead:
    """A witness record, not a freshness lease or an admission capability."""

    sequence: int
    previous_digest: str | None
    transaction_id: str
    enrollment_id: str
    freshness_lineage: str
    phase: str
    payload_schema: int
    payload_revision: int
    payload_digest: str
    fence_digest: str
    project_binding_digest: str
    transition_digest: str | None = None

    def __post_init__(self) -> None:
        digests = (
            self.transaction_id,
            self.enrollment_id,
            self.freshness_lineage,
            self.payload_digest,
            self.fence_digest,
            self.project_binding_digest,
        )
        if (
            type(self.sequence) is not int
            or self.sequence < 0
            or type(self.payload_schema) is not int
            or self.payload_schema not in {1, 2, 3, 4, 5}
            or type(self.payload_revision) is not int
            or self.payload_revision < 0
            or type(self.phase) is not str
            or self.phase not in {"pending", "committed"}
            or any(
                type(value) is not str
                or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
                for value in digests
            )
            or (
                self.previous_digest is not None
                and (
                    type(self.previous_digest) is not str
                    or len(self.previous_digest) != 64
                    or any(
                        char not in "0123456789abcdef" for char in self.previous_digest
                    )
                )
            )
        ):
            raise HiveStateError("lifecycle_witness_head_invalid")
        if self.transition_digest is not None and not _lifecycle_freshness_digest(
            self.transition_digest
        ):
            raise HiveStateError("lifecycle_witness_head_invalid")


@dataclass(frozen=True, slots=True)
class LifecycleFreshnessCommitted:
    """Issuer-provided state; its construction is not an authority by itself."""

    enrollment_id: str
    freshness_lineage: str
    issuer_revision: int
    fencing_token: int
    witness_sequence: int
    witness_digest: str
    payload_digest: str
    project_binding_digest: str

    def __post_init__(self) -> None:
        if (
            any(
                not _lifecycle_freshness_digest(value)
                for value in (
                    self.enrollment_id,
                    self.freshness_lineage,
                    self.witness_digest,
                    self.payload_digest,
                    self.project_binding_digest,
                )
            )
            or type(self.issuer_revision) is not int
            or self.issuer_revision < 0
            or type(self.fencing_token) is not int
            or self.fencing_token < 1
            or type(self.witness_sequence) is not int
            or self.witness_sequence < 0
        ):
            raise HiveStateError("lifecycle_freshness_value_invalid")


@dataclass(frozen=True, slots=True)
class LifecycleFreshnessTransition:
    enrollment_id: str
    freshness_lineage: str
    transaction_id: str
    expected_issuer_revision: int
    expected_witness_digest: str | None
    proposed_payload_digest: str
    project_binding_digest: str
    evidence_digest: str

    def __post_init__(self) -> None:
        if (
            any(
                not _lifecycle_freshness_digest(value)
                for value in (
                    self.enrollment_id,
                    self.freshness_lineage,
                    self.transaction_id,
                    self.proposed_payload_digest,
                    self.project_binding_digest,
                    self.evidence_digest,
                )
            )
            or (
                self.expected_witness_digest is not None
                and not _lifecycle_freshness_digest(self.expected_witness_digest)
            )
            or type(self.expected_issuer_revision) is not int
            or self.expected_issuer_revision < 0
        ):
            raise HiveStateError("lifecycle_freshness_value_invalid")


@dataclass(frozen=True, slots=True)
class LifecycleFreshnessPending:
    transition: LifecycleFreshnessTransition
    fencing_token: int
    issuer_revision: int

    def __post_init__(self) -> None:
        if (
            type(self.transition) is not LifecycleFreshnessTransition
            or type(self.fencing_token) is not int
            or self.fencing_token < 1
            or type(self.issuer_revision) is not int
            or self.issuer_revision <= self.transition.expected_issuer_revision
        ):
            raise HiveStateError("lifecycle_freshness_value_invalid")


def _lifecycle_freshness_digest(value: object) -> bool:
    return (
        type(value) is str
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


class LifecycleFreshnessLease(ABC):
    """Interface only; no product issuer is supplied by this module."""

    @abstractmethod
    def revalidate(self) -> None:
        """Check the held issuer lease and its fence against its issuer."""

    def read_pending(self) -> LifecycleFreshnessPending | None:
        """Mandatory for transactions; old observation-only adapters hold."""
        raise HiveStateError("lifecycle_freshness_pending_unavailable")

    def resume_pending(self, pending, evidence_digest) -> LifecycleFreshnessPending:
        """CAS-refence exactly one retained pending transition under a new lease."""
        raise HiveStateError("lifecycle_freshness_resume_unavailable")

    @abstractmethod
    def read_committed(self) -> LifecycleFreshnessCommitted:
        """Read the issuer's current committed head under the held lease."""

    @abstractmethod
    def prepare(
        self,
        expected: LifecycleFreshnessCommitted | None,
        transition: LifecycleFreshnessTransition,
    ) -> LifecycleFreshnessPending:
        """CAS a pending transition at the issuer."""

    @abstractmethod
    def commit(
        self, pending: LifecycleFreshnessPending, witness_digest: str
    ) -> LifecycleFreshnessCommitted:
        """CAS-commit the matching pending transition at the issuer."""

    @abstractmethod
    def recover(
        self, pending: LifecycleFreshnessPending, evidence_digest: str
    ) -> LifecycleFreshnessCommitted:
        """Explicitly recover only a fully bound pending transition."""


def classify_lifecycle_witness(
    observation: LifecycleWitnessObservation,
) -> LifecycleWitnessDecision:
    """Apply V2 guard priority, without reading, writing or granting admission."""
    if type(observation) is not LifecycleWitnessObservation or any(
        type(value) is not bool
        for value in (
            observation.bindings_valid,
            observation.replay_requested,
            observation.receipt_matches,
            observation.staging_matches,
        )
    ):
        return LifecycleWitnessDecision.HOLD
    if not observation.bindings_valid:
        return LifecycleWitnessDecision.HOLD
    if observation.initial_kind is not None and (
        type(observation.initial_kind) is not str
        or observation.initial_kind not in {"enroll", "import"}
    ):
        return LifecycleWitnessDecision.HOLD
    if type(
        observation.pending_status
    ) is not str or observation.pending_status not in {
        "none",
        "matching",
    }:
        return LifecycleWitnessDecision.HOLD
    if any(
        type(value) is not str
        for value in (
            observation.freshness,
            observation.witness,
            observation.anchor,
            observation.payload,
        )
    ):
        return LifecycleWitnessDecision.HOLD
    state = (
        observation.freshness,
        observation.witness,
        observation.anchor,
        observation.payload,
    )
    if observation.replay_requested:
        if (
            state == ("F1", "W1", "A1", "P1")
            and observation.receipt_matches
            and observation.pending_status == "none"
        ):
            return LifecycleWitnessDecision.RECEIPT
        return LifecycleWitnessDecision.HOLD
    pending = {
        ("FP", "W0", "A0", "P0"): True,
        ("FP", "WP", "A0", "P0"): True,
        ("FP", "WP", "AP", "P0"): True,
        ("FP", "WP", "AP", "P1"): False,
        ("FP", "WP", "A1", "P1"): False,
        ("FP", "W1", "A1", "P1"): False,
    }
    if observation.initial_kind is not None:
        original_payload = "PØ" if observation.initial_kind == "enroll" else "P0"
        pending = {
            ("FP", "WØ", "AØ", original_payload): True,
            ("FP", "WP", "AØ", original_payload): True,
            ("FP", "WP", "AP", original_payload): True,
            ("FP", "WP", "AP", "P1"): False,
            ("FP", "WP", "A1", "P1"): False,
            ("FP", "W1", "A1", "P1"): False,
        }
    if observation.pending_status == "matching":
        needs_staging = pending.get(state)
        if needs_staging is None or (needs_staging and not observation.staging_matches):
            return LifecycleWitnessDecision.HOLD
        return LifecycleWitnessDecision.RECOVER
    if observation.initial_kind is None and state in {
        ("F0", "W0", "A0", "P0"),
        ("F1", "W1", "A1", "P1"),
    }:
        return LifecycleWitnessDecision.STABLE
    return LifecycleWitnessDecision.HOLD


def _validate_relative(relative: PurePosixPath) -> PurePosixPath:
    if not isinstance(relative, PurePosixPath) or relative.is_absolute():
        raise HiveStateError("invalid_state_path")
    parts = relative.parts
    if {_VAULT_JOURNAL, _VAULT_LOCK} & set(parts):
        raise HiveStateError("vault_protection_reserved")
    if any(part.startswith(".lifecycle-witness") for part in parts):
        raise HiveStateError("lifecycle_witness_reserved")
    if not parts or any(
        not isinstance(part, str)
        or not 1 <= len(part) <= MAX_RELATIVE_STATE_PART
        or part in {".", ".."}
        or any(ord(char) < 32 for char in part)
        for part in parts
    ):
        raise HiveStateError("invalid_state_path")
    return relative


def _ensure_private_directory(path: Path) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        current = path.lstat()
    except OSError as exc:
        raise HiveStateError("state_directory_unavailable") from exc
    if (
        stat.S_ISLNK(current.st_mode)
        or not stat.S_ISDIR(current.st_mode)
        or current.st_mode & 0o077
    ):
        raise HiveStateError("state_directory_untrusted")
    if stat.S_IMODE(current.st_mode) != 0o700:
        try:
            os.chmod(path, 0o700)
        except OSError as exc:
            raise HiveStateError("state_directory_unavailable") from exc


def _validate_existing_private_directory(
    path: Path, *, shared_gid: int | None = None
) -> None:
    """Validate an existing private directory without repairing or creating it."""

    try:
        current = path.lstat()
    except FileNotFoundError:
        raise HiveStateError("state_not_found") from None
    except OSError as exc:
        raise HiveStateError("state_directory_unavailable") from exc
    if stat.S_ISLNK(current.st_mode) or not stat.S_ISDIR(current.st_mode):
        raise HiveStateError("state_directory_untrusted")
    trusted = (
        current.st_uid == os.geteuid() and stat.S_IMODE(current.st_mode) == 0o700
        if shared_gid is None
        else current.st_gid == shared_gid and stat.S_IMODE(current.st_mode) == 0o2770
    )
    if not trusted:
        raise HiveStateError("state_directory_untrusted")


class _ExistingReadContext:
    """Reject a substitute thread before it can consume the owner's generator."""

    def __init__(self, context):
        self.context = context
        self.pid = os.getpid()
        self.thread = current_thread()

    def __enter__(self):
        if self.pid != os.getpid() or self.thread is not current_thread():
            raise HiveStateError("state_read_owner_changed")
        return self.context.__enter__()

    def __exit__(self, kind, error, traceback):
        if self.pid == os.getpid() and self.thread is not current_thread():
            raise HiveStateError("state_read_owner_changed")
        if self.pid != os.getpid():
            inherited = HiveStateError("state_read_owner_changed")
            self.context.__exit__(type(inherited), inherited, None)
            raise inherited
        return self.context.__exit__(kind, error, traceback)


@contextlib.contextmanager
def _hold_existing_process_lock(lock, *, nonblocking: bool):
    if not lock.acquire(blocking=not nonblocking):
        raise HiveStateError("state_read_lock_unavailable")
    try:
        yield
    finally:
        lock.release()


class HiveStateStore:
    """Private state root with no-follow reads and atomic replacement."""

    def _verify_lifecycle_witness_lock(self, root: int, lock: int) -> None:
        self._verify_bound_root_descriptor(root)
        self._verify_bound_root_path()
        opened = os.fstat(lock)
        named = os.stat(".lifecycle-witness.lock", dir_fd=root, follow_symlinks=False)
        self._validate_private_file(opened, MAX_HIVE_STATE_BYTES)
        self._validate_private_file(named, MAX_HIVE_STATE_BYTES)
        if not self._same_file(named, opened):
            raise HiveStateError("lifecycle_witness_lock_changed")

    @contextlib.contextmanager
    def _lifecycle_witness_lock(self, *, create: bool = True) -> Any:
        """Hold the separate witness lock before taking any local State lock."""
        self._ensure_writable()
        held = getattr(_WITNESS_LOCK_HELD, "values", None)
        if held is None:
            held = {}
            _WITNESS_LOCK_HELD.values = held
        if any(owner_pid != os.getpid() for owner_pid, _identity in held):
            raise HiveStateError("lifecycle_witness_inherited_lock")
        key = (os.getpid(), self._root_identity)
        entry = held.get(key)
        if entry is not None:
            root, lock = entry
            self._verify_lifecycle_witness_lock(root, lock)
            try:
                yield root, lock
            except BaseException:
                raise
            else:
                self._verify_lifecycle_witness_lock(root, lock)
            return
        root = self._open_private_root()
        lock = None
        try:
            self._verify_bound_root_descriptor(root)
            self._verify_bound_root_path()
            lock = os.open(
                ".lifecycle-witness.lock",
                os.O_RDWR
                | (os.O_CREAT if create else 0)
                | os.O_NOFOLLOW
                | os.O_CLOEXEC,
                self._file_mode,
                dir_fd=root,
            )
            self._validate_private_file(os.fstat(lock), MAX_HIVE_STATE_BYTES)
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._verify_lifecycle_witness_lock(root, lock)
            held[key] = (root, lock)
            try:
                yield root, lock
            except BaseException:
                raise
            else:
                self._verify_lifecycle_witness_lock(root, lock)
            finally:
                held.pop(key, None)
        except BaseException:
            if lock is not None:
                try:
                    os.close(lock)
                except OSError:
                    pass
            try:
                os.close(root)
            except OSError:
                pass
            raise
        else:
            try:
                if lock is not None:
                    os.close(lock)
            finally:
                os.close(root)

    def _lifecycle_witness_write_once(
        self, *, kind: str, transaction_id: str, data: bytes
    ) -> None:
        """Persist private evidence, never a Lifecycle payload or admission."""
        if (
            type(kind) is not str
            or kind
            not in {"staging", "receipt", "transaction", "boot-plan", "vault-pending"}
            or not isinstance(transaction_id, str)
            or len(transaction_id) != 64
            or any(char not in "0123456789abcdef" for char in transaction_id)
            or type(data) is not bytes
            or len(data) > MAX_HIVE_STATE_BYTES
        ):
            raise HiveStateError("lifecycle_witness_evidence_invalid")
        name = f".lifecycle-witness-{kind}-{transaction_id}"
        with self._lifecycle_witness_lock() as (root, lock):
            self._verify_bound_root_descriptor(root)
            self._verify_bound_root_path()
            named_lock = os.stat(
                ".lifecycle-witness.lock", dir_fd=root, follow_symlinks=False
            )
            if not self._same_file(named_lock, os.fstat(lock)):
                raise HiveStateError("lifecycle_witness_lock_changed")
            if kind in {"boot-plan", "vault-pending"}:
                self._publish_boot_plan(root, lock, name, data)
                return
            try:
                descriptor = os.open(
                    name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    self._file_mode,
                    dir_fd=root,
                )
            except FileExistsError:
                raise HiveStateError("lifecycle_witness_evidence_exists") from None
            try:
                self._validate_private_file(os.fstat(descriptor), MAX_HIVE_STATE_BYTES)
                remaining = memoryview(data)
                while remaining:
                    count = os.write(descriptor, remaining)
                    if count <= 0:
                        raise HiveStateError("lifecycle_witness_write_incomplete")
                    remaining = remaining[count:]
                os.fsync(descriptor)
                self._verify_bound_root_path()
                os.fsync(root)
            except BaseException:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                raise
            else:
                os.close(descriptor)

    def _publish_boot_plan(self, root, lock, name, data):
        """Publish only a complete file and never replace evidence at its final name."""
        temporary = ".lifecycle-boot-stage-" + secrets.token_hex(16)
        fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            self._file_mode,
            dir_fd=root,
        )
        try:
            self._validate_private_file(os.fstat(fd), MAX_HIVE_STATE_BYTES)
            remaining = memoryview(data)
            while remaining:
                count = os.write(fd, remaining)
                if count <= 0:
                    raise HiveStateError("lifecycle_witness_write_incomplete")
                remaining = remaining[count:]
            os.fsync(fd)
            self._verify_lifecycle_witness_lock(root, lock)
            libc = ctypes.CDLL(None, use_errno=True)
            rename = getattr(libc, "renameat2", None)
            if rename is None:
                raise HiveStateError("lifecycle_boot_plan_atomic_publish_unavailable")
            rename.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_uint,
            ]
            rename.restype = ctypes.c_int
            staged = os.fstat(fd)
            named = os.stat(temporary, dir_fd=root, follow_symlinks=False)
            if not self._same_file(staged, named):
                raise HiveStateError("lifecycle_boot_plan_stage_changed")
            if rename(
                root, os.fsencode(temporary), root, os.fsencode(name), 1
            ):  # RENAME_NOREPLACE
                reason = ctypes.get_errno()
                if reason == errno.EEXIST:
                    raise HiveStateError("lifecycle_witness_evidence_exists")
                raise OSError(reason, os.strerror(reason))
            os.fsync(root)
        finally:
            try:
                with contextlib.suppress(FileNotFoundError):
                    named = os.stat(temporary, dir_fd=root, follow_symlinks=False)
                    if self._same_file(os.fstat(fd), named):
                        os.unlink(temporary, dir_fd=root)
            finally:
                os.close(fd)

    def _lifecycle_witness_read_evidence(
        self,
        *,
        kind: str,
        transaction_id: str,
        expected_digest: str,
        sync: bool = False,
    ) -> bytes:
        """Read bound evidence; this does not establish authority or admission."""
        if (
            type(kind) is not str
            or kind
            not in {"staging", "receipt", "transaction", "boot-plan", "vault-pending"}
            or not _lifecycle_freshness_digest(transaction_id)
            or not _lifecycle_freshness_digest(expected_digest)
        ):
            raise HiveStateError("lifecycle_witness_evidence_invalid")
        name = f".lifecycle-witness-{kind}-{transaction_id}"
        held = getattr(_WITNESS_LOCK_HELD, "values", {}).get(
            (os.getpid(), self._root_identity)
        )
        # Borrow the current thread's real witness lock without upgrading a
        # read-only context. The mutation helpers still require a writer.
        context = (
            contextlib.nullcontext(held)
            if held is not None
            else self._lifecycle_witness_lock()
        )
        with context as (root, lock):
            self._verify_lifecycle_witness_lock(root, lock)
            try:
                descriptor = os.open(
                    name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root
                )
            except OSError as exc:
                raise HiveStateError("lifecycle_witness_evidence_unavailable") from exc
            try:
                before = os.fstat(descriptor)
                self._validate_private_file(before, MAX_HIVE_STATE_BYTES)
                named = os.stat(name, dir_fd=root, follow_symlinks=False)
                if not self._same_file(before, named):
                    raise HiveStateError("lifecycle_witness_evidence_changed")
                chunks: list[bytes] = []
                remaining = MAX_HIVE_STATE_BYTES + 1
                while remaining:
                    chunk = os.read(descriptor, remaining)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                data = b"".join(chunks)
                if sync:
                    os.fsync(descriptor)
                    os.fsync(root)
                after = os.fstat(descriptor)
                named = os.stat(name, dir_fd=root, follow_symlinks=False)
                if (
                    len(data) > MAX_HIVE_STATE_BYTES
                    or len(data) != before.st_size
                    or not self._same_file(before, after)
                    or not self._same_file(after, named)
                    or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    or hashlib.sha256(data).hexdigest() != expected_digest
                ):
                    raise HiveStateError("lifecycle_witness_evidence_changed")
                self._verify_lifecycle_witness_lock(root, lock)
            except BaseException:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                raise
            else:
                os.close(descriptor)
                return data

    def _lifecycle_witness_records(
        self, root: int
    ) -> tuple[tuple[LifecycleWitnessHead, str], ...]:
        """Read a complete immutable local chain while its witness lock is held."""
        prefix = ".lifecycle-witness-head-"
        directory = os.open(
            ".",
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=root,
        )
        try:
            self._verify_bound_root_descriptor(directory)
            if not self._same_file(os.fstat(directory), os.fstat(root)):
                raise HiveStateError("lifecycle_witness_root_changed")
            names = sorted(
                name for name in os.listdir(directory) if name.startswith(prefix)
            )
        except BaseException:
            try:
                os.close(directory)
            except OSError:
                pass
            raise
        else:
            os.close(directory)
        if len(names) > MAX_HIVE_JSONL_RECORDS:
            raise HiveStateError("lifecycle_witness_full")
        result: list[tuple[LifecycleWitnessHead, str]] = []
        for sequence, name in enumerate(names):
            if name != f"{prefix}{sequence:020d}":
                raise HiveStateError("lifecycle_witness_chain_invalid")
            descriptor = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root
            )
            try:
                opened = os.fstat(descriptor)
                self._validate_private_file(opened, MAX_HIVE_STATE_BYTES)
                named = os.stat(name, dir_fd=root, follow_symlinks=False)
                if not self._same_file(opened, named):
                    raise HiveStateError("lifecycle_witness_chain_invalid")
                chunks: list[bytes] = []
                remaining = MAX_HIVE_STATE_BYTES + 1
                while remaining:
                    chunk = os.read(descriptor, remaining)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                raw = b"".join(chunks)
                if len(raw) > MAX_HIVE_STATE_BYTES:
                    raise HiveStateError("lifecycle_witness_chain_invalid")
                if not self._same_file(
                    opened, os.stat(name, dir_fd=root, follow_symlinks=False)
                ):
                    raise HiveStateError("lifecycle_witness_chain_invalid")
            finally:
                os.close(descriptor)
            try:
                payload = json.loads(raw)
                if type(payload) is not dict or self._encode(payload) != raw:
                    raise ValueError("noncanonical witness record")
                head = LifecycleWitnessHead(**payload)
            except (ValueError, TypeError, UnicodeError) as exc:
                raise HiveStateError("lifecycle_witness_chain_invalid") from exc
            previous = result[-1][1] if result else None
            if head.sequence != sequence or head.previous_digest != previous:
                raise HiveStateError("lifecycle_witness_chain_invalid")
            if result:
                prior = result[-1][0]
                if (head.enrollment_id, head.freshness_lineage) != (
                    prior.enrollment_id,
                    prior.freshness_lineage,
                ):
                    raise HiveStateError("lifecycle_witness_chain_invalid")
                if head.phase == "pending" and any(
                    old.transaction_id == head.transaction_id for old, _ in result
                ):
                    raise HiveStateError("lifecycle_witness_chain_invalid")
                if prior.phase == head.phase:
                    raise HiveStateError("lifecycle_witness_chain_invalid")
                if head.phase == "committed" and (
                    head.transaction_id,
                    head.enrollment_id,
                    head.freshness_lineage,
                    head.payload_schema,
                    head.payload_revision,
                    head.payload_digest,
                    head.fence_digest,
                    head.project_binding_digest,
                    head.transition_digest,
                ) != (
                    prior.transaction_id,
                    prior.enrollment_id,
                    prior.freshness_lineage,
                    prior.payload_schema,
                    prior.payload_revision,
                    prior.payload_digest,
                    prior.fence_digest,
                    prior.project_binding_digest,
                    prior.transition_digest,
                ):
                    raise HiveStateError("lifecycle_witness_chain_invalid")
            elif head.phase != "pending":
                raise HiveStateError("lifecycle_witness_chain_invalid")
            result.append((head, hashlib.sha256(raw).hexdigest()))
        return tuple(result)

    def _lifecycle_witness_verify_freshness(
        self, lease: LifecycleFreshnessLease
    ) -> tuple[LifecycleWitnessHead, LifecycleFreshnessCommitted]:
        """Compare an already held issuer lease to the local committed head.

        This check alone does not validate project completeness or grant admission.
        The caller must acquire the issuer lease before the witness lock.
        """
        if not isinstance(lease, LifecycleFreshnessLease):
            raise HiveStateError("lifecycle_freshness_lease_invalid")
        lease.revalidate()
        with self._lifecycle_witness_lock() as (root, _lock):
            records = self._lifecycle_witness_records(root)
            if not records or records[-1][0].phase != "committed":
                raise HiveStateError("lifecycle_witness_not_committed")
            head, digest = records[-1]
            fresh = lease.read_committed()
            if (
                type(fresh) is not LifecycleFreshnessCommitted
                or type(fresh.issuer_revision) is not int
                or fresh.issuer_revision < 0
                or type(fresh.fencing_token) is not int
                or fresh.fencing_token < 1
                or type(fresh.witness_sequence) is not int
                or (
                    fresh.enrollment_id,
                    fresh.freshness_lineage,
                    fresh.witness_sequence,
                    fresh.witness_digest,
                    fresh.payload_digest,
                    fresh.project_binding_digest,
                )
                != (
                    head.enrollment_id,
                    head.freshness_lineage,
                    head.sequence,
                    digest,
                    head.payload_digest,
                    head.project_binding_digest,
                )
            ):
                raise HiveStateError("lifecycle_freshness_mismatch")
            lease.revalidate()
            if lease.read_committed() != fresh:
                raise HiveStateError("lifecycle_freshness_changed")
            self._verify_bound_root_path()
            return head, fresh

    def _lifecycle_witness_compare_append(
        self, expected_digest: str | None, head: LifecycleWitnessHead
    ) -> str:
        """CAS an immutable witness record; does not confer any admission."""
        if type(head) is not LifecycleWitnessHead:
            raise HiveStateError("lifecycle_witness_head_invalid")
        with self._lifecycle_witness_lock() as (root, lock):
            self._verify_bound_root_path()
            named = os.stat(
                ".lifecycle-witness.lock", dir_fd=root, follow_symlinks=False
            )
            if not self._same_file(named, os.fstat(lock)):
                raise HiveStateError("lifecycle_witness_lock_changed")
            records = self._lifecycle_witness_records(root)
            current = records[-1][1] if records else None
            if (
                current != expected_digest
                or head.previous_digest != current
                or head.sequence != len(records)
            ):
                raise HiveStateError("lifecycle_witness_cas_conflict")
            if records:
                prior = records[-1][0]
                if (head.enrollment_id, head.freshness_lineage) != (
                    prior.enrollment_id,
                    prior.freshness_lineage,
                ):
                    raise HiveStateError("lifecycle_witness_transition_invalid")
                if head.phase == "pending" and any(
                    old.transaction_id == head.transaction_id for old, _ in records
                ):
                    raise HiveStateError("lifecycle_witness_transition_invalid")
                if prior.phase == head.phase:
                    raise HiveStateError("lifecycle_witness_transition_invalid")
                if head.phase == "committed" and (
                    head.transaction_id,
                    head.enrollment_id,
                    head.freshness_lineage,
                    head.payload_schema,
                    head.payload_revision,
                    head.payload_digest,
                    head.fence_digest,
                    head.project_binding_digest,
                    head.transition_digest,
                ) != (
                    prior.transaction_id,
                    prior.enrollment_id,
                    prior.freshness_lineage,
                    prior.payload_schema,
                    prior.payload_revision,
                    prior.payload_digest,
                    prior.fence_digest,
                    prior.project_binding_digest,
                    prior.transition_digest,
                ):
                    raise HiveStateError("lifecycle_witness_transition_invalid")
            elif head.phase != "pending":
                raise HiveStateError("lifecycle_witness_transition_invalid")
            if len(records) >= MAX_HIVE_JSONL_RECORDS:
                raise HiveStateError("lifecycle_witness_full")
            raw = self._encode(asdict(head))
            name = f".lifecycle-witness-head-{head.sequence:020d}"
            try:
                descriptor = os.open(
                    name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    self._file_mode,
                    dir_fd=root,
                )
            except FileExistsError:
                raise HiveStateError("lifecycle_witness_cas_conflict") from None
            try:
                self._validate_private_file(os.fstat(descriptor), MAX_HIVE_STATE_BYTES)
                remaining = memoryview(raw)
                while remaining:
                    count = os.write(descriptor, remaining)
                    if count <= 0:
                        raise HiveStateError("lifecycle_witness_write_incomplete")
                    remaining = remaining[count:]
                os.fsync(descriptor)
                self._verify_bound_root_path()
                os.fsync(root)
            except BaseException:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                raise
            else:
                os.close(descriptor)
            return hashlib.sha256(raw).hexdigest()

    @staticmethod
    def open_vault_protection_checkpoint():
        """Open the fixed owner; never create, repair or accept a caller root."""
        return _open_vault_checkpoint()

    @staticmethod
    def bootstrap_vault_protection_seed():
        """Explicit one-time import of the fixed, hash-bound historical source."""
        return _bootstrap_vault_checkpoint()

    @staticmethod
    def append_vault_protection_checkpoint(
        expected_revision, expected_record_digest, prepared_successor
    ):
        return _append_vault_checkpoint(
            expected_revision, expected_record_digest, prepared_successor
        )

    @staticmethod
    def recover_vault_protection_pending(expected_pending_digest):
        """Explicit owner recovery, not a reader/exception-handler operation."""
        return _recover_vault_checkpoint(expected_pending_digest)

    @staticmethod
    def withdraw_boot_stale_vault_protection_pending(
        expected_pending_digest, *, expected_filesystem_uuid
    ):
        """Archive an exact unpublished candidate and reopen its accepted base."""
        return _withdraw_boot_stale_vault_checkpoint(
            expected_pending_digest, expected_filesystem_uuid
        )

    @staticmethod
    def rebind_committed_vault_checkpoint(
        *,
        expected_anchor_digest: str,
        expected_record_digest: str,
        expected_filesystem_uuid: str,
    ):
        """Explicitly reattach one reviewed committed checkpoint after a boot."""
        return _rebind_committed_vault_checkpoint(
            expected_anchor_digest, expected_record_digest, expected_filesystem_uuid
        )

    @classmethod
    def canonical_host(cls, *, read_only: bool = False) -> HiveStateStore:
        """Bind the existing confirmed operator's host state, never a profile root.

        This deliberately has no root/ENV argument. Enrollment is separate from
        opening: an absent root is not created by a resource reservation.
        """
        try:
            operator = pwd.getpwnam("teladi")
        except KeyError as exc:
            raise HiveStateError("host_operator_unavailable") from exc
        if operator.pw_uid != os.geteuid() or operator.pw_dir != "/home/teladi":
            raise HiveStateError("host_operator_unavailable")
        root = Path(operator.pw_dir) / ".local/state/codex-master-mcp"
        current = Path(root.anchor)
        for part in root.parts[1:]:
            current /= part
            metadata = current.lstat()
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid not in {0, operator.pw_uid}
                or metadata.st_mode & 0o022
            ):
                raise HiveStateError("host_state_path_untrusted")
        _validate_existing_private_directory(root)
        return cls(root, read_only=read_only)

    @property
    def physical_identity(self) -> tuple[int, int]:
        """Actual pinned state directory identity, also checked on every lock."""
        return self._root_identity

    @contextlib.contextmanager
    def _authority_parent(self) -> Any:
        """Pin the private parent that remembers replacement of a known root."""
        self._held_root_descriptor()
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open(self._root.parent, flags)
        try:
            metadata = os.fstat(descriptor)
            if (
                metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700
            ):
                raise HiveStateError("authority_parent_untrusted")
            named = os.stat(self._root.name, dir_fd=descriptor, follow_symlinks=False)
            if self._identity(named) != self._root_identity:
                raise HiveStateError("state_root_untrusted")
            yield descriptor
            self._held_root_descriptor()
            self._read_authority_anchor(descriptor)
            if self._identity(self._root.parent.lstat()) != self._identity(metadata):
                raise HiveStateError("authority_parent_replaced")
        finally:
            os.close(descriptor)

    def _read_authority_anchor(self, descriptor: int) -> dict[str, object]:
        try:
            raw = os.getxattr(descriptor, "user.the-hive.host-ram-v1")
            anchor = json.loads(raw)
        except (OSError, ValueError, UnicodeError) as exc:
            raise HiveStateError("host_authority_unavailable") from exc
        if (
            not isinstance(anchor, dict)
            or set(anchor) != {"root", "lock", "committed", "pending"}
            or anchor["root"] != list(self._root_identity)
            or anchor["lock"] != self._authority_lock_identity()
            or any(
                value is not None
                and (
                    not isinstance(value, str)
                    or len(value) != 64
                    or any(char not in "0123456789abcdef" for char in value)
                )
                for value in (anchor["committed"], anchor["pending"])
            )
            or anchor["committed"] is None
            and anchor["pending"] is None
        ):
            raise HiveStateError("host_authority_replaced")
        return anchor

    def _authority_lock_identity(self) -> list[int]:
        root = self._held_root_descriptor()
        metadata = os.stat(".hive-state.lock", dir_fd=root, follow_symlinks=False)
        self._validate_private_file(metadata, MAX_HIVE_STATE_BYTES)
        return list(self._identity(metadata))

    @staticmethod
    def _write_authority_anchor(
        descriptor: int, anchor: Mapping[str, object], *, flags: int = 0
    ) -> None:
        os.setxattr(
            descriptor,
            "user.the-hive.host-ram-v1",
            json.dumps(anchor, sort_keys=True, separators=(",", ":")).encode(),
            flags,
        )
        os.fsync(descriptor)

    def initialize_host_authority_locked(
        self, relative: PurePosixPath, payload: Mapping[str, object]
    ) -> None:
        """Explicit enrollment. A durable pending marker precedes the first file.

        Deleting/replacing the ledger or root cannot enroll again while its
        parent remembers it. Removal of the parent and its operator-owned
        security metadata is outside the state writer's authority.
        """
        self._ensure_writable()
        with self._authority_parent() as parent:
            try:
                os.getxattr(parent, "user.the-hive.host-ram-v1")
            except OSError as exc:
                if exc.errno != errno.ENODATA:
                    raise HiveStateError("host_authority_unavailable") from exc
            else:
                raise HiveStateError("host_authority_already_known")
            try:
                self.read_private_json_locked(relative, max_bytes=MAX_HIVE_STATE_BYTES)
            except HiveStateError as exc:
                if str(exc) != "state_not_found":
                    raise
            else:
                raise HiveStateError("host_authority_orphaned")
            digest = hashlib.sha256(self._encode(payload)).hexdigest()
            anchor = {
                "root": list(self._root_identity),
                "lock": self._authority_lock_identity(),
                "committed": None,
                "pending": digest,
            }
            self._write_authority_anchor(parent, anchor, flags=os.XATTR_CREATE)
            self._replace_private_bytes_locked(relative, self._encode(payload))
            anchor.update(committed=digest, pending=None)
            self._write_authority_anchor(parent, anchor, flags=os.XATTR_REPLACE)

    def read_host_authority_locked(
        self, relative: PurePosixPath, *, recover: bool = False
    ) -> Mapping[str, object]:
        """Read authenticated committed bytes; recover only a matching new file.

        If a pending write did not reach the file, do not roll back the marker:
        its missing promises cannot safely be reconstructed from older bytes.
        """
        with self._authority_parent() as parent:
            anchor = self._read_authority_anchor(parent)
            payload = self.read_private_json_locked(
                relative, max_bytes=MAX_HIVE_STATE_BYTES
            )
            digest = hashlib.sha256(self._encode(payload)).hexdigest()
            if anchor["pending"] is not None:
                if not recover or digest != anchor["pending"]:
                    raise HiveStateError("host_authority_commit_uncertain")
                self._ensure_writable()
                anchor.update(committed=digest, pending=None)
                self._write_authority_anchor(parent, anchor, flags=os.XATTR_REPLACE)
            if digest != anchor["committed"]:
                raise HiveStateError("host_authority_content_replaced")
            return payload

    def replace_host_authority_locked(
        self, relative: PurePosixPath, payload: Mapping[str, object]
    ) -> None:
        """Write-ahead identity marker, existing fsync/replace, committed marker."""
        self._ensure_writable()
        self.read_host_authority_locked(relative)
        with self._authority_parent() as parent:
            anchor = self._read_authority_anchor(parent)
            digest = hashlib.sha256(self._encode(payload)).hexdigest()
            anchor["pending"] = digest
            self._write_authority_anchor(parent, anchor, flags=os.XATTR_REPLACE)
            self._replace_private_bytes_locked(relative, self._encode(payload))
            anchor.update(committed=digest, pending=None)
            self._write_authority_anchor(parent, anchor, flags=os.XATTR_REPLACE)

    @classmethod
    def rebind_empty_host_ram_authority(
        cls,
        *,
        expected_anchor_digest: str,
        expected_ledger_digest: str,
        expected_filesystem_uuid: str,
    ) -> Mapping[str, object]:
        """Rebind the empty canonical RAM ledger to its proven volume after boot."""
        from the_hive.hive.config import _protection_config
        from the_hive.hive.repositories import _mount_identity
        from the_hive.worktree_lifecycle import _HOST_RAM_PATH, _ram_host_document

        _vault_hash(expected_anchor_digest)
        _vault_hash(expected_ledger_digest)
        try:
            if str(UUID(expected_filesystem_uuid)) != expected_filesystem_uuid:
                raise ValueError("invalid filesystem UUID")
        except (AttributeError, TypeError, ValueError) as error:
            raise HiveStateError("host_authority_rebind_volume_mismatch") from error

        # Acquire the existing Vault read lease before the canonical Host lock.
        with cls.open_vault_protection_checkpoint() as protection:
            protection.require_accepted()
            record = protection.record
            config = _protection_config(
                base64.b64decode(record["config_bytes_base64"], validate=True)
            )
            host = cls.canonical_host()
            with host.locked(), host._authority_parent() as parent:
                attribute = "user.the-hive.host-ram-v1"
                raw = os.getxattr(parent, attribute)
                if _vault_digest(raw) != expected_anchor_digest:
                    raise HiveStateError("host_authority_rebind_anchor_changed")
                anchor = json.loads(raw)
                if (
                    not isinstance(anchor, dict)
                    or set(anchor) != {"root", "lock", "committed", "pending"}
                    or anchor["pending"] is not None
                    or "sha256:" + str(anchor["committed"]) != expected_ledger_digest
                    or any(
                        type(node) is not list
                        or len(node) != 2
                        or any(type(field) is not int or field <= 0 for field in node)
                        for node in (anchor["root"], anchor["lock"])
                    )
                ):
                    raise HiveStateError("host_authority_rebind_anchor_unqualified")
                old_root, old_lock = anchor["root"], anchor["lock"]
                new_root = list(host.physical_identity)
                new_lock = host._authority_lock_identity()
                if (
                    old_root[0] == new_root[0]
                    or old_lock[0] != old_root[0]
                    or new_lock[0] != new_root[0]
                    or (old_root[1], old_lock[1]) != (new_root[1], new_lock[1])
                ):
                    raise HiveStateError("host_authority_rebind_identity_changed")

                value = host.read_private_json_locked(
                    _HOST_RAM_PATH, max_bytes=MAX_HIVE_STATE_BYTES
                )
                if _vault_digest(host._encode(value)) != expected_ledger_digest:
                    raise HiveStateError("host_authority_content_replaced")
                identity = value.get("host")
                if (
                    not isinstance(identity, dict)
                    or identity.get("root") != old_root
                    or value.get("reservations") != {}
                    or value.get("lifecycle_sources", {}) != {}
                ):
                    raise HiveStateError("host_authority_rebind_ledger_not_empty")
                proposed = _ram_host_document(
                    {**value, "host": {**identity, "root": new_root}}, host
                )
                proposed["revision"] += 1

                root_fd = host._held_root_descriptor()
                mount = _mount_identity(root_fd)
                if (
                    not any(
                        folder.identity.device == old_root[0]
                        and host._root.is_relative_to(folder.mount.mountpoint)
                        and _same_rebind_volume(folder.mount, mount)
                        for folder in config.vault_metadata.directories
                    )
                    or _vault_filesystem_uuid(host._root) != expected_filesystem_uuid
                ):
                    raise HiveStateError("host_authority_rebind_volume_mismatch")
                for name in (".hive-state.lock", str(_HOST_RAM_PATH)):
                    descriptor = os.open(
                        name,
                        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=root_fd,
                    )
                    try:
                        host._validate_private_file(
                            os.fstat(descriptor), MAX_HIVE_STATE_BYTES
                        )
                        if _mount_identity(descriptor) != mount:
                            raise HiveStateError(
                                "host_authority_rebind_volume_mismatch"
                            )
                    finally:
                        os.close(descriptor)
                if (
                    os.getxattr(parent, attribute) != raw
                    or host._authority_lock_identity() != new_lock
                ):
                    raise HiveStateError("host_authority_rebind_anchor_changed")
                host._verify_bound_root_path()
                if (
                    _mount_identity(root_fd) != mount
                    or _vault_filesystem_uuid(host._root) != expected_filesystem_uuid
                ):
                    raise HiveStateError("host_authority_rebind_volume_mismatch")
                if (
                    _vault_digest(
                        host._encode(
                            host.read_private_json_locked(
                                _HOST_RAM_PATH, max_bytes=MAX_HIVE_STATE_BYTES
                            )
                        )
                    )
                    != expected_ledger_digest
                ):
                    raise HiveStateError("host_authority_content_replaced")
                protection.revalidate()
                encoded = host._encode(proposed)
                rebound = {
                    "root": new_root,
                    "lock": new_lock,
                    "committed": anchor["committed"],
                    "pending": hashlib.sha256(encoded).hexdigest(),
                }
                host._write_authority_anchor(parent, rebound, flags=os.XATTR_REPLACE)
                host._replace_private_bytes_locked(_HOST_RAM_PATH, encoded)
                verified = host.read_host_authority_locked(_HOST_RAM_PATH, recover=True)
                if verified != proposed:
                    raise HiveStateError("host_authority_rebind_readback_changed")
                return verified

    def __init__(
        self,
        root: Path,
        *,
        shared_gid: int | None = None,
        read_only: bool = False,
        create: bool = True,
    ) -> None:
        if not isinstance(root, Path) or not root.is_absolute():
            raise HiveStateError("invalid_state_root")
        if type(read_only) is not bool or type(create) is not bool:
            raise HiveStateError("invalid_state_mode")
        if shared_gid is not None and (
            isinstance(shared_gid, bool)
            or not isinstance(shared_gid, int)
            or shared_gid < 0
        ):
            raise HiveStateError("invalid_state_group")
        self._root = root
        self._read_only = read_only
        self._shared_gid = shared_gid
        self._directory_mode = 0o2770 if shared_gid is not None else 0o700
        self._file_mode = 0o660 if shared_gid is not None else 0o600
        if read_only or not create:
            _validate_existing_private_directory(root, shared_gid=shared_gid)
        else:
            self._ensure_directory(root)
        self._lock_path = root / ".hive-state.lock"
        descriptor = self._open_private_root()
        try:
            self._root_identity = self._identity(os.fstat(descriptor))
        finally:
            os.close(descriptor)

    @contextlib.contextmanager
    def _lifecycle_anchor_parent(self) -> Any:
        """Integrity fence of this existing lifecycle file, not a second ledger."""
        self._held_root_descriptor()
        parent = os.open(
            self._root.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        try:
            info = os.fstat(parent)
            named = os.stat(self._root.name, dir_fd=parent, follow_symlinks=False)
            if self._identity(named) != self._root_identity:
                raise HiveStateError("lifecycle_root_replaced")
            # Several legitimate profile roots may share a private parent.
            key = (
                "user.the-hive.lifecycle-"
                + hashlib.sha256(os.fsencode(self._root.name)).hexdigest()[:32]
            )
            yield parent, key
            self._held_root_descriptor()
            named = os.stat(self._root.name, dir_fd=parent, follow_symlinks=False)
            if self._identity(named) != self._root_identity or self._identity(
                self._root.parent.lstat()
            ) != self._identity(info):
                raise HiveStateError("lifecycle_parent_replaced")
        except BaseException:
            try:
                os.close(parent)
            except OSError:
                pass
            raise
        else:
            os.close(parent)

    def _lifecycle_anchor(self, parent: int, key: str) -> dict[str, object] | None:
        try:
            raw = os.getxattr(parent, key)
        except OSError as exc:
            if exc.errno == errno.ENODATA:
                return None
            raise HiveStateError("lifecycle_anchor_unavailable") from exc
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError) as exc:
            raise HiveStateError("lifecycle_anchor_invalid") from exc
        if (
            not isinstance(value, dict)
            or set(value) != {"root", "lock", "committed", "pending"}
            or value["root"] != list(self.physical_identity)
            or value["lock"] != self._authority_lock_identity()
            or any(
                v is not None
                and (
                    not isinstance(v, str)
                    or len(v) != 64
                    or any(c not in "0123456789abcdef" for c in v)
                )
                for v in (value["committed"], value["pending"])
            )
        ):
            raise HiveStateError("lifecycle_anchor_replaced")
        return value

    def _lifecycle_anchor_present_locked(self) -> bool:
        """Read the existing owner anchor under the already held State lock."""
        with self._lifecycle_anchor_parent() as (parent, key):
            return self._lifecycle_anchor(parent, key) is not None

    def read_lifecycle_locked(self, *, recover: bool = False) -> Mapping[str, object]:
        """Authoritative read requires the outer V2 context, never implicit recovery."""
        if recover:
            raise HiveStateError("lifecycle_explicit_owner_recovery_required")
        owner = getattr(self, "_lifecycle_coordinator", None)
        if owner is None:
            raise HiveStateError("lifecycle_source_unavailable")
        raw, _head, _digest, _fresh = owner.session().verify_stable()
        return json.loads(raw)

    def replace_lifecycle_locked(self, payload: Mapping[str, object]) -> None:
        """Route every authoritative replacement through the sole Lifecycle writer."""
        owner = getattr(self, "_lifecycle_coordinator", None)
        if owner is None:
            raise HiveStateError("lifecycle_source_unavailable")
        session = owner.session()
        session.store._write_locked(dict(payload))

    def read_json(
        self, relative: PurePosixPath, *, max_bytes: int
    ) -> Mapping[str, object]:
        self._validate_limit(max_bytes)
        with self._lock():
            return self.read_json_locked(relative, max_bytes=max_bytes)

    def read_json_locked(
        self, relative: PurePosixPath, *, max_bytes: int
    ) -> Mapping[str, object]:
        """Read while the caller already owns :meth:`locked`."""

        path = self._path(relative)
        self._validate_limit(max_bytes)
        raw = self._read_bytes(path, max_bytes)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise HiveStateError("invalid_state_json") from exc
        if not isinstance(payload, Mapping):
            raise HiveStateError("invalid_state_document")
        return dict(payload)

    def read_private_json_locked(
        self, relative: PurePosixPath, *, max_bytes: int
    ) -> Mapping[str, object]:
        """Read JSON using the pinned directory/file descriptors under lock."""
        self._validate_limit(max_bytes)
        raw = self._read_private_bytes_locked(relative, max_bytes=max_bytes)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise HiveStateError("invalid_state_json") from exc
        if not isinstance(payload, dict):
            raise HiveStateError("invalid_state_document")
        return payload

    def replace_json(
        self, relative: PurePosixPath, payload: Mapping[str, object]
    ) -> None:
        self._ensure_writable()
        if not isinstance(payload, Mapping):
            raise HiveStateError("invalid_state_document")
        encoded = self._encode(payload)
        with self._lock():
            self.replace_json_locked(relative, payload, encoded=encoded)

    def replace_json_locked(
        self,
        relative: PurePosixPath,
        payload: Mapping[str, object],
        *,
        encoded: bytes | None = None,
    ) -> None:
        """Replace while the caller already owns :meth:`locked`."""

        self._ensure_writable()
        path = self._path(relative)
        if not isinstance(payload, Mapping):
            raise HiveStateError("invalid_state_document")
        self._atomic_replace(
            path, encoded if encoded is not None else self._encode(payload)
        )

    def read_private_bytes(self, relative: PurePosixPath, *, max_bytes: int) -> bytes:
        """Read one private regular file through the store's existing lock."""

        self._validate_limit(max_bytes)
        with self._lock():
            return self._read_private_bytes_locked(relative, max_bytes=max_bytes)

    def replace_private_bytes(self, relative: PurePosixPath, payload: bytes) -> None:
        """Atomically replace one private regular file through the store lock."""

        self._ensure_writable()
        if type(payload) is not bytes:
            raise HiveStateError("invalid_state_document")
        if len(payload) > MAX_HIVE_STATE_BYTES:
            raise HiveStateError("state_oversize")
        with self._lock():
            self._replace_private_bytes_locked(relative, payload)

    def remove_private_bytes(self, relative: PurePosixPath) -> None:
        """Remove one private regular file through the store lock."""

        self._ensure_writable()
        with self._lock():
            self._remove_private_bytes_locked(relative)

    @contextlib.contextmanager
    def locked(self, *, create: bool = True) -> Any:
        """Hold the cross-process state lock for a read/modify/write CAS."""

        with self._lock(create=create):
            yield self

    def append_bounded_jsonl(
        self,
        relative: PurePosixPath,
        payload: Mapping[str, object],
        *,
        max_records: int,
        max_bytes: int,
    ) -> None:
        self._ensure_writable()
        path = self._path(relative)
        if not isinstance(payload, Mapping):
            raise HiveStateError("invalid_state_document")
        if (
            isinstance(max_records, bool)
            or not 1 <= max_records <= MAX_HIVE_JSONL_RECORDS
        ):
            raise HiveStateError("invalid_state_limit")
        self._validate_limit(max_bytes)
        encoded_line = self._encode(payload).rstrip(b"\n")
        with self._lock():
            existing = b""
            if self._exists(path):
                existing = self._read_bytes(path, max_bytes)
            lines = [line for line in existing.splitlines() if line.strip()]
            if len(lines) >= max_records:
                lines = lines[-(max_records - 1) :]
            candidate = b"\n".join([*lines, encoded_line]) + b"\n"
            if len(candidate) > max_bytes:
                raise HiveStateError("state_oversize")
            self._atomic_replace(path, candidate)

    def read_bounded_jsonl(
        self,
        relative: PurePosixPath,
        *,
        max_records: int,
        max_bytes: int,
    ) -> tuple[dict[str, object], ...]:
        self._validate_jsonl_limits(max_records, max_bytes)
        with self._lock():
            return self.read_bounded_jsonl_locked(
                relative,
                max_records=max_records,
                max_bytes=max_bytes,
            )

    def read_bounded_jsonl_locked(
        self,
        relative: PurePosixPath,
        *,
        max_records: int,
        max_bytes: int,
    ) -> tuple[dict[str, object], ...]:
        """Read bounded JSONL while the caller already owns :meth:`locked`."""

        self._validate_jsonl_limits(max_records, max_bytes)
        path = self._path(relative)
        if not self._exists(path):
            return ()
        raw = self._read_bytes(path, max_bytes)
        records: list[dict[str, object]] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                payload = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
                raise HiveStateError("invalid_state_jsonl") from exc
            if not isinstance(payload, Mapping):
                raise HiveStateError("invalid_state_jsonl")
            records.append(dict(payload))
            if len(records) > max_records:
                raise HiveStateError("state_jsonl_full")
        return tuple(records)

    def _path(self, relative: PurePosixPath) -> Path:
        relative = _validate_relative(relative)
        path = self._root.joinpath(*relative.parts)
        parent = path.parent
        if self._read_only:
            _validate_existing_private_directory(parent, shared_gid=self._shared_gid)
        else:
            self._ensure_directory(parent)
        try:
            root_resolved = self._root.resolve(strict=True)
            parent_resolved = parent.resolve(strict=True)
            parent_resolved.relative_to(root_resolved)
        except (OSError, RuntimeError, ValueError):
            raise HiveStateError("state_path_escape") from None
        return path

    @contextlib.contextmanager
    def _private_parent(self, relative: PurePosixPath) -> Any:
        """Open the relative parent without following or repairing existing entries."""

        relative = _validate_relative(relative)
        parts = relative.parts
        flags = (
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.dup(self._held_root_descriptor())
        except OSError as exc:
            raise HiveStateError("state_directory_unavailable") from exc
        try:
            for part in parts[:-1]:
                try:
                    child = os.open(part, flags, dir_fd=descriptor)
                except FileNotFoundError:
                    if self._read_only:
                        raise HiveStateError("state_not_found") from None
                    created = False
                    try:
                        os.mkdir(part, self._directory_mode, dir_fd=descriptor)
                        created = True
                    except FileExistsError:
                        pass
                    try:
                        child = os.open(part, flags, dir_fd=descriptor)
                        if created:
                            os.fchmod(child, self._directory_mode)
                    except OSError as exc:
                        raise HiveStateError("state_directory_unavailable") from exc
                except OSError as exc:
                    raise HiveStateError("state_directory_untrusted") from exc
                try:
                    self._validate_private_directory(os.fstat(child))
                except Exception:
                    os.close(child)
                    raise
                os.close(descriptor)
                descriptor = child
            yield descriptor, parts[-1]
        finally:
            os.close(descriptor)

    def _open_private_root(self) -> int:
        flags = (
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            descriptor = os.open(self._root, flags)
        except OSError as exc:
            raise HiveStateError("state_directory_unavailable") from exc
        try:
            self._validate_private_directory(os.fstat(descriptor))
            return descriptor
        except Exception:
            os.close(descriptor)
            raise

    def _verify_bound_root_descriptor(self, descriptor: int) -> None:
        self._validate_private_directory(os.fstat(descriptor))
        if self._identity(os.fstat(descriptor)) != self._root_identity:
            raise HiveStateError("state_root_untrusted")

    def _verify_bound_root_path(self) -> None:
        descriptor = self._open_private_root()
        try:
            self._verify_bound_root_descriptor(descriptor)
        finally:
            os.close(descriptor)

    def _held_root_descriptor(self) -> int:
        held = getattr(_PROCESS_LOCK_HELD, "values", None)
        entry = held.get(str(self._lock_path)) if held is not None else None
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise HiveStateError("state_lock_unavailable")
        _depth, descriptor = entry
        self._verify_bound_root_descriptor(descriptor)
        self._verify_bound_root_path()
        self._verify_held_existing_locks()
        return descriptor

    def _verify_held_existing_locks(self) -> None:
        for (
            owner,
            pid,
            thread,
            root,
            lock,
            witness,
            identity,
            _exclusive,
        ) in _EXISTING_STATE_LOCKS.get():
            if owner._root_identity == self._root_identity:
                if pid != os.getpid() or thread is not current_thread():
                    raise HiveStateError("state_read_owner_changed")
                owner._verify_existing_read_lock(
                    root, lock, witness=witness, identity=identity
                )

    def _open_lock_descriptor(
        self, root_descriptor: int, *, create: bool = True
    ) -> int:
        lock_name = self._lock_path.name
        try:
            existing = os.stat(lock_name, dir_fd=root_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise HiveStateError("state_lock_unavailable") from exc
        if existing is not None:
            self._validate_private_file(existing, MAX_HIVE_STATE_BYTES)
        flags = (
            (os.O_RDONLY if self._read_only or not create else os.O_RDWR)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        created = False
        descriptor = None
        try:
            try:
                if self._read_only or not create:
                    descriptor = os.open(lock_name, flags, dir_fd=root_descriptor)
                elif existing is None:
                    try:
                        descriptor = os.open(
                            lock_name,
                            flags | os.O_CREAT | os.O_EXCL,
                            self._file_mode,
                            dir_fd=root_descriptor,
                        )
                        created = True
                    except FileExistsError:
                        existing = os.stat(
                            lock_name,
                            dir_fd=root_descriptor,
                            follow_symlinks=False,
                        )
                        self._validate_private_file(existing, MAX_HIVE_STATE_BYTES)
                        descriptor = os.open(lock_name, flags, dir_fd=root_descriptor)
                else:
                    descriptor = os.open(lock_name, flags, dir_fd=root_descriptor)
            except OSError as exc:
                raise HiveStateError("state_lock_unavailable") from exc
            opened = os.fstat(descriptor)
            if created:
                os.fchmod(descriptor, self._file_mode)
                opened = os.fstat(descriptor)
            self._validate_private_file(opened, MAX_HIVE_STATE_BYTES)
            if existing is not None and not self._same_file(existing, opened):
                raise HiveStateError("state_lock_unavailable")
            return descriptor
        except BaseException as primary:
            owned, descriptor = descriptor, None
            if owned is not None:
                try:
                    os.close(owned)
                except BaseException as cleanup:
                    primary.add_note("state_lock_cleanup_failed: " + str(cleanup))
            raise

    def _ensure_directory(self, path: Path) -> None:
        try:
            created = False
            try:
                path.lstat()
            except FileNotFoundError:
                try:
                    path.mkdir(
                        parents=True,
                        exist_ok=False,
                        mode=self._directory_mode,
                    )
                    created = True
                except FileExistsError:
                    pass
                if created:
                    os.chmod(path, self._directory_mode)
            current = path.lstat()
        except OSError as exc:
            raise HiveStateError("state_directory_unavailable") from exc
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISDIR(current.st_mode):
            raise HiveStateError("state_directory_untrusted")
        self._validate_private_directory(current)

    def _validate_private_directory(self, info: os.stat_result) -> None:
        if not stat.S_ISDIR(info.st_mode):
            raise HiveStateError("state_directory_untrusted")
        if self._shared_gid is None:
            trusted = (
                info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == self._directory_mode
            )
        else:
            trusted = (
                info.st_gid == self._shared_gid
                and stat.S_IMODE(info.st_mode) == self._directory_mode
            )
        if not trusted:
            raise HiveStateError("state_directory_untrusted")

    def _validate_private_file(self, info: os.stat_result, max_bytes: int) -> None:
        if info.st_size > max_bytes:
            raise HiveStateError("state_oversize")
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise HiveStateError("state_file_untrusted")
        if self._shared_gid is None:
            trusted = (
                info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == self._file_mode
            )
        else:
            trusted = (
                info.st_gid == self._shared_gid
                and stat.S_IMODE(info.st_mode) == self._file_mode
            )
        if not trusted:
            raise HiveStateError("state_file_untrusted")

    @staticmethod
    def _same_file(left: os.stat_result, right: os.stat_result) -> bool:
        return HiveStateStore._identity(left) == HiveStateStore._identity(right)

    @staticmethod
    def _identity(info: os.stat_result) -> tuple[int, int]:
        return info.st_dev, info.st_ino

    def _read_private_bytes_locked(
        self, relative: PurePosixPath, *, max_bytes: int, sync: bool = False
    ) -> bytes:
        with self._private_parent(relative) as (parent_descriptor, name):
            try:
                descriptor = os.open(
                    name,
                    os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=parent_descriptor,
                )
            except FileNotFoundError:
                raise HiveStateError("state_not_found") from None
            except OSError as exc:
                raise HiveStateError("state_unavailable") from exc
            try:
                initial = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
                opened = os.fstat(descriptor)
                self._validate_private_file(initial, max_bytes)
                self._validate_private_file(opened, max_bytes)
                if not self._same_file(initial, opened):
                    raise HiveStateError("state_file_untrusted")
                chunks: list[bytes] = []
                remaining = max_bytes + 1
                while remaining:
                    chunk = os.read(descriptor, remaining)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                raw = b"".join(chunks)
                if len(raw) > max_bytes:
                    raise HiveStateError("state_oversize")
                if sync:
                    os.fsync(descriptor)
                    os.fsync(parent_descriptor)
                current = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
                self._validate_private_file(current, max_bytes)
                if not self._same_file(opened, current):
                    raise HiveStateError("state_file_untrusted")
                return raw
            except HiveStateError:
                raise
            except OSError as exc:
                raise HiveStateError("state_unavailable") from exc
            finally:
                os.close(descriptor)

    def _replace_private_bytes_locked(
        self,
        relative: PurePosixPath,
        payload: bytes,
        *,
        create_only: bool = False,
        before_create: Callable[[], None] | None = None,
        prepare_staged: Callable[[int], None] | None = None,
    ) -> None:
        self._ensure_writable()
        with self._private_parent(relative) as (parent_descriptor, name):
            try:
                existing = os.stat(
                    name, dir_fd=parent_descriptor, follow_symlinks=False
                )
            except FileNotFoundError:
                existing = None
            except OSError as exc:
                raise HiveStateError("state_unavailable") from exc
            if existing is not None:
                if create_only:
                    raise HiveStateError("state_file_exists")
                self._validate_private_file(existing, MAX_HIVE_STATE_BYTES)

            temporary = f".{name}.{secrets.token_hex(16)}"
            descriptor: int | None = None
            staged: os.stat_result | None = None
            try:
                descriptor = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                    self._file_mode,
                    dir_fd=parent_descriptor,
                )
                os.fchmod(descriptor, self._file_mode)
                staged = os.fstat(descriptor)
                self._validate_private_file(staged, MAX_HIVE_STATE_BYTES)
                offset = 0
                while offset < len(payload):
                    offset += os.write(descriptor, payload[offset:])
                if prepare_staged is not None:
                    prepare_staged(descriptor)
                os.fsync(descriptor)
                os.close(descriptor)
                descriptor = None

                try:
                    current = os.stat(
                        name, dir_fd=parent_descriptor, follow_symlinks=False
                    )
                except FileNotFoundError:
                    current = None
                if existing is None:
                    if current is not None:
                        raise HiveStateError(
                            "state_file_exists"
                            if create_only
                            else "state_file_untrusted"
                        )
                else:
                    if current is None or not self._same_file(existing, current):
                        raise HiveStateError("state_file_untrusted")
                    self._validate_private_file(current, MAX_HIVE_STATE_BYTES)

                self._verify_held_existing_locks()
                if create_only:
                    from the_hive.fleet_home_v2_cutover import (
                        FleetHomeV2CutoverError,
                        LocalFleetHomeV2Filesystem,
                    )

                    named = os.stat(
                        temporary, dir_fd=parent_descriptor, follow_symlinks=False
                    )
                    if not self._same_file(staged, named):
                        raise HiveStateError("state_file_untrusted")
                    if before_create is not None:
                        before_create()
                    try:
                        LocalFleetHomeV2Filesystem().rename_noreplace_at(
                            parent_descriptor, temporary, name
                        )
                    except FleetHomeV2CutoverError as error:
                        if error.code == "fleet_home_v2_cutover_collision":
                            raise HiveStateError("state_file_exists") from None
                        raise HiveStateError("state_write_failed") from error
                else:
                    os.replace(
                        temporary,
                        name,
                        src_dir_fd=parent_descriptor,
                        dst_dir_fd=parent_descriptor,
                    )
                temporary = ""
                published = os.stat(
                    name, dir_fd=parent_descriptor, follow_symlinks=False
                )
                self._validate_private_file(published, MAX_HIVE_STATE_BYTES)
                if create_only and not self._same_file(staged, published):
                    raise HiveStateError("state_file_untrusted")
                os.fsync(parent_descriptor)
                self._verify_held_existing_locks()
            except HiveStateError:
                raise
            except OSError as exc:
                raise HiveStateError("state_write_failed") from exc
            finally:
                if descriptor is not None:
                    os.close(descriptor)
                if temporary:
                    with contextlib.suppress(OSError):
                        if not create_only or (
                            staged is not None
                            and self._same_file(
                                staged,
                                os.stat(
                                    temporary,
                                    dir_fd=parent_descriptor,
                                    follow_symlinks=False,
                                ),
                            )
                        ):
                            os.unlink(temporary, dir_fd=parent_descriptor)

    def _remove_private_bytes_locked(self, relative: PurePosixPath) -> None:
        self._ensure_writable()
        with self._private_parent(relative) as (parent_descriptor, name):
            try:
                current = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
            except FileNotFoundError:
                return
            except OSError as exc:
                raise HiveStateError("state_unavailable") from exc
            self._validate_private_file(current, MAX_HIVE_STATE_BYTES)
            try:
                os.unlink(name, dir_fd=parent_descriptor)
                os.fsync(parent_descriptor)
            except OSError as exc:
                raise HiveStateError("state_unavailable") from exc

    @staticmethod
    def _validate_limit(max_bytes: int) -> None:
        if isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_HIVE_STATE_BYTES:
            raise HiveStateError("invalid_state_limit")

    @classmethod
    def _validate_jsonl_limits(cls, max_records: int, max_bytes: int) -> None:
        if (
            isinstance(max_records, bool)
            or not 1 <= max_records <= MAX_HIVE_JSONL_RECORDS
        ):
            raise HiveStateError("invalid_state_limit")
        cls._validate_limit(max_bytes)

    @staticmethod
    def _encode(payload: Mapping[str, object]) -> bytes:
        try:
            encoded = json.dumps(
                payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
            )
        except (TypeError, ValueError, RecursionError) as exc:
            raise HiveStateError("invalid_state_document") from exc
        result = (encoded + "\n").encode("utf-8")
        if len(result) > MAX_HIVE_STATE_BYTES:
            raise HiveStateError("state_oversize")
        return result

    @staticmethod
    def _exists(path: Path) -> bool:
        try:
            current = path.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise HiveStateError("state_unavailable") from exc
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or current.st_nlink != 1
        ):
            raise HiveStateError("state_file_untrusted")
        return True

    def _read_bytes(self, path: Path, max_bytes: int) -> bytes:
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            raise HiveStateError("state_not_found") from None
        except OSError as exc:
            raise HiveStateError("state_unavailable") from exc
        try:
            info = os.fstat(descriptor)
            if self._read_only:
                self._validate_private_file(info, max_bytes)
            elif (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_size > max_bytes
            ):
                raise HiveStateError(
                    "state_file_untrusted"
                    if info.st_size <= max_bytes
                    else "state_oversize"
                )
            raw = os.read(descriptor, max_bytes + 1)
            if len(raw) > max_bytes:
                raise HiveStateError("state_oversize")
            return raw
        except OSError as exc:
            raise HiveStateError("state_unavailable") from exc
        finally:
            os.close(descriptor)

    def _atomic_replace(self, path: Path, encoded: bytes) -> None:
        self._ensure_writable()
        if len(encoded) > MAX_HIVE_STATE_BYTES:
            raise HiveStateError("state_oversize")
        parent = path.parent
        descriptor: int | None = None
        temporary: Path | None = None
        try:
            if path.exists() or path.is_symlink():
                self._exists(path)
            descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
            temporary = Path(name)
            os.fchmod(descriptor, self._file_mode)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
            temporary = None
            parent_descriptor = os.open(
                parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            )
            try:
                os.fsync(parent_descriptor)
            finally:
                os.close(parent_descriptor)
        except HiveStateError:
            raise
        except OSError as exc:
            raise HiveStateError("state_write_failed") from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None:
                with contextlib.suppress(OSError):
                    temporary.unlink()

    @contextlib.contextmanager
    def _lock(self, *, create: bool = True) -> Any:
        key = str(self._lock_path)
        with _PROCESS_LOCKS_GUARD:
            process_lock = _PROCESS_LOCKS.setdefault(key, RLock())
        held = getattr(_PROCESS_LOCK_HELD, "values", None)
        if held is None:
            held = {}
            _PROCESS_LOCK_HELD.values = held
        process_lock.acquire()
        entry = held.get(key)
        if entry is not None:
            depth, root_descriptor = entry
            try:
                self._verify_bound_root_descriptor(root_descriptor)
                self._verify_bound_root_path()
            except Exception:
                process_lock.release()
                raise
            held[key] = depth + 1, root_descriptor
            try:
                yield
            finally:
                held[key] = depth, root_descriptor
                process_lock.release()
            return

        root_descriptor: int | None = None
        lock_descriptor: int | None = None
        try:
            root_descriptor = self._open_private_root()
            self._verify_bound_root_descriptor(root_descriptor)
            lock_descriptor = self._open_lock_descriptor(root_descriptor, create=create)
            try:
                fcntl.flock(
                    lock_descriptor, fcntl.LOCK_SH if self._read_only else fcntl.LOCK_EX
                )
            except OSError as exc:
                raise HiveStateError("state_lock_unavailable") from exc
            self._verify_bound_root_descriptor(root_descriptor)
            self._verify_bound_root_path()
            held[key] = 1, root_descriptor
            try:
                yield
            finally:
                held.pop(key, None)
        finally:
            if lock_descriptor is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
                os.close(lock_descriptor)
            if root_descriptor is not None:
                os.close(root_descriptor)
            process_lock.release()

    def _ensure_writable(self) -> None:
        if self._read_only or any(
            owner._root_identity == self._root_identity and not exclusive
            for owner, *_rest, exclusive in _EXISTING_STATE_LOCKS.get()
        ):
            raise HiveStateError("state_read_only")

    def _verify_existing_read_lock(
        self,
        root: int,
        lock: int,
        *,
        witness: bool,
        identity: tuple[int, int] | None = None,
    ) -> None:
        self._verify_bound_root_descriptor(root)
        self._verify_bound_root_path()
        name = ".lifecycle-witness.lock" if witness else self._lock_path.name
        opened = os.fstat(lock)
        named = os.stat(name, dir_fd=root, follow_symlinks=False)
        self._validate_private_file(opened, MAX_HIVE_STATE_BYTES)
        self._validate_private_file(named, MAX_HIVE_STATE_BYTES)
        if not self._same_file(named, opened) or (
            identity is not None and self._identity(opened) != identity
        ):
            raise HiveStateError("state_read_lock_changed")

    def read_existing_locked(self, *, witness: bool = False) -> Any:
        return _ExistingReadContext(self._read_existing_locked(witness=witness))

    def existing_pinned_locked(
        self,
        expected_lock_identity: tuple[int, int],
        *,
        exclusive: bool = False,
        nonblocking: bool = False,
        borrow_read: bool = False,
    ) -> Any:
        """Use the already registered state lock for one read or mutation."""

        if (
            type(expected_lock_identity) is not tuple
            or len(expected_lock_identity) != 2
            or any(
                type(value) is not int or value < 0 for value in expected_lock_identity
            )
            or expected_lock_identity[1] == 0
            or type(exclusive) is not bool
            or type(nonblocking) is not bool
            or type(borrow_read) is not bool
            or (borrow_read and exclusive)
        ):
            raise HiveStateError("state_read_lock_changed")
        return _ExistingReadContext(
            self._read_existing_locked(
                identity=expected_lock_identity,
                exclusive=exclusive,
                nonblocking=nonblocking,
                borrow_read=borrow_read,
            )
        )

    def _holds_pinned_read(self, identity: tuple[int, int]) -> bool:
        return any(
            not witness and not exclusive and pinned == identity
            and pid == os.getpid() and thread is current_thread()
            and owner._root_identity == self._root_identity
            and owner._lock_path == self._lock_path
            for owner, pid, thread, _root, _lock, witness, pinned, exclusive
            in _EXISTING_STATE_LOCKS.get()
        )

    @contextlib.contextmanager
    def _borrow_existing_exclusive(self, expected_lock_identity: tuple[int, int]):
        for (
            owner,
            _pid,
            _thread,
            _root,
            _lock,
            witness,
            identity,
            exclusive,
        ) in _EXISTING_STATE_LOCKS.get():
            if (
                owner is self
                and not witness
                and exclusive
                and identity == expected_lock_identity
            ):
                self._held_root_descriptor()
                try:
                    yield
                finally:
                    self._held_root_descriptor()
                return
        raise HiveStateError("state_read_lock_unavailable")

    @contextlib.contextmanager
    def _read_existing_locked(
        self,
        *,
        witness: bool = False,
        identity: tuple[int, int] | None = None,
        exclusive: bool = False,
        nonblocking: bool = False,
        borrow_read: bool = False,
    ) -> Any:
        """Borrow only existing lock inodes; never initialize or repair state."""
        if exclusive:
            self._ensure_writable()
        pid, thread = os.getpid(), current_thread()
        local_locks = _WITNESS_LOCK_HELD if witness else _PROCESS_LOCK_HELD
        held = getattr(local_locks, "values", None)
        if held is None:
            held = {}
            local_locks.values = held
        key = (pid, self._root_identity) if witness else str(self._lock_path)
        if key in held:
            if borrow_read and identity is not None and self._holds_pinned_read(identity):
                self._held_root_descriptor()
                try:
                    yield self
                finally:
                    self._held_root_descriptor()
                return
            raise HiveStateError("state_read_lock_already_held")
        if witness:
            process_guard = contextlib.nullcontext()
        else:
            with _hold_existing_process_lock(
                _PROCESS_LOCKS_GUARD, nonblocking=nonblocking
            ):
                process_lock = _PROCESS_LOCKS.setdefault(key, RLock())
            process_guard = _hold_existing_process_lock(
                process_lock, nonblocking=nonblocking
            )
        with process_guard:
            root = lock = None
            token = None
            primary = None
            registered = False
            try:
                root = self._open_private_root()
                self._verify_bound_root_descriptor(root)
                if witness:
                    lock = os.open(
                        ".lifecycle-witness.lock",
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=root,
                    )
                else:
                    lock = self._open_lock_descriptor(root, create=False)
                self._verify_existing_read_lock(
                    root, lock, witness=witness, identity=identity
                )
                lock_mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
                if nonblocking:
                    lock_mode |= fcntl.LOCK_NB
                try:
                    fcntl.flock(lock, lock_mode)
                except BlockingIOError:
                    raise HiveStateError("state_read_lock_unavailable") from None
                self._verify_existing_read_lock(
                    root, lock, witness=witness, identity=identity
                )
                held[key] = (root, lock) if witness else (1, root)
                registered = True
                token = _EXISTING_STATE_LOCKS.set(
                    (
                        *_EXISTING_STATE_LOCKS.get(),
                        (self, pid, thread, root, lock, witness, identity, exclusive),
                    )
                )
                yield (root, lock) if witness else self
                if pid != os.getpid() or thread is not current_thread():
                    raise HiveStateError("state_read_owner_changed")
                self._verify_existing_read_lock(
                    root, lock, witness=witness, identity=identity
                )
            except BaseException as error:
                primary = error
                raise
            finally:
                if pid == os.getpid() and thread is not current_thread():
                    raise HiveStateError("state_read_owner_changed")
                if token is not None:
                    _EXISTING_STATE_LOCKS.reset(token)
                if registered:
                    held.pop(key, None)
                cleanup = None
                # Close our copies once; no LOCK_UN on inherited descriptions.
                owned, lock, root = (lock, root), None, None
                for descriptor in owned:
                    if descriptor is not None:
                        try:
                            os.close(descriptor)
                        except BaseException as error:
                            if cleanup is None:
                                cleanup = error
                if cleanup is not None:
                    if primary is None:
                        raise cleanup
                    primary.add_note("state_read_cleanup_failed: " + str(cleanup))


__all__ = ["HiveStateError", "HiveStateStore"]


class VaultProtectionError(HiveStateError):
    def __init__(
        self, reason: str, *, stage: str | None = None, error_number: int | None = None
    ) -> None:
        super().__init__(reason)
        self.stage = stage
        self.error_number = error_number


def _vault_encode(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _vault_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _vault_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        result[key] = value
    return result


def _vault_decode(raw: bytes):
    try:
        value = json.loads(raw, object_pairs_hook=_vault_object)
        if _vault_encode(value) != raw:
            raise ValueError("noncanonical owner bytes")
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError) as error:
        raise VaultProtectionError("vault_protection_checkpoint_invalid") from error


def _vault_fields(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    return value


def _vault_integer(value):
    if type(value) is not int or value < 0:
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    return value


def _vault_hash(value):
    if (
        type(value) is not str
        or len(value) != 71
        or not value.startswith("sha256:")
        or any(c not in "0123456789abcdef" for c in value[7:])
    ):
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    return value


def _vault_node(info):
    return dict(
        device=info.st_dev,
        inode=info.st_ino,
        uid=info.st_uid,
        gid=info.st_gid,
        mode=info.st_mode,
    )


def _vault_head(data, records):
    return dict(
        revision=records[-1]["record"]["revision"],
        record_digest=records[-1]["record_digest"],
        byte_length=len(data),
        chain_digest=_vault_digest(data),
    )


def _vault_records(data):
    from the_hive.hive.config import (
        _validate_protection_record_config,
        _VAULT_SEED_SHA256,
    )

    if not data or len(data) > MAX_HIVE_STATE_BYTES or not data.endswith(b"\n"):
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    records = []
    previous = None
    lineage = None
    for number, line in enumerate(data.split(b"\n")[:-1]):
        frame = _vault_fields(_vault_decode(line), ("record", "record_digest"))
        record = _vault_fields(
            frame["record"],
            (
                "schema_version",
                "owner_uid",
                "lineage_id",
                "revision",
                "kind",
                "previous_record_digest",
                "source_config_path",
                "source_raw_digest",
                "config_generation",
                "metadata_generation",
                "config_bytes_base64",
            ),
        )
        if (
            _vault_integer(record["schema_version"]) != 1
            or _vault_integer(record["owner_uid"]) != os.getuid()
            or _vault_integer(record["revision"]) != number
            or record["kind"]
            != ("bootstrap_seed" if number == 0 else "accepted_config")
            or record["previous_record_digest"]
            != (None if previous is None else previous["record_digest"])
            or _vault_hash(frame["record_digest"])
            != _vault_digest(_vault_encode(record))
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        try:
            config = _validate_protection_record_config(
                record, None if previous is None else previous["record"]
            )
        except (ValueError, TypeError, KeyError, UnicodeError) as error:
            raise VaultProtectionError("vault_protection_checkpoint_invalid") from error
        if number == 0:
            lineage = _vault_digest(
                _vault_encode(
                    dict(
                        owner_uid=os.getuid(),
                        registry_source=str(config.vault_metadata.registry_source),
                        bootstrap_source_raw_digest=_VAULT_SEED_SHA256,
                    )
                )
            )
        if _vault_hash(record["lineage_id"]) != lineage:
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        records.append(frame)
        previous = frame
    return records


def _vault_record(raw, revision, previous_digest, lineage):
    from the_hive.hive.config import _protection_config, _VAULT_CONFIG_SOURCE

    config = _protection_config(raw)
    metadata = config.vault_metadata
    if metadata is None:
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    record = dict(
        schema_version=1,
        owner_uid=os.getuid(),
        lineage_id=lineage,
        revision=revision,
        kind="bootstrap_seed" if revision == 0 else "accepted_config",
        previous_record_digest=previous_digest,
        source_config_path=str(_VAULT_CONFIG_SOURCE),
        source_raw_digest=hashlib.sha256(raw).hexdigest(),
        config_generation=config.digest,
        metadata_generation=metadata.generation,
        config_bytes_base64=base64.b64encode(raw).decode(),
    )
    return dict(record=record, record_digest=_vault_digest(_vault_encode(record)))


def _vault_root_path() -> Path:
    """The private fixture seam is OS-user identity, never a public root arg."""
    operator = pwd.getpwuid(os.getuid())
    if operator.pw_uid != os.getuid() or os.geteuid() != os.getuid():
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    home = Path(operator.pw_dir)
    if not home.is_absolute() or ".." in home.parts:
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    return home / ".local/state/codex-master-mcp/hive"


def _vault_sync(fd, reason, stage):
    try:
        os.fsync(fd)
    except OSError as error:
        raise VaultProtectionError(
            reason, stage=stage, error_number=error.errno
        ) from error


def _vault_directory_observation(path, fd):
    from the_hive.hive.repositories import _fd_identity, _mount_identity

    try:
        return path, fd, _fd_identity(fd), _mount_identity(fd)
    except BaseException:
        os.close(fd)
        raise


class _VaultFiles:
    """Private fixed-address FDs; no productive StateStore construction."""

    def __init__(self, *, initialize=False, read_only=False):
        from the_hive.hive.repositories import _fd_identity, _mount_identity

        self.root = _vault_root_path()
        self._access_mode = os.O_RDONLY if read_only else os.O_RDWR
        self.directories = []
        self.lock_fd = None
        self.journal_fd = None
        self.journal_identity = None
        self.journal_mount = None
        self.locked = False
        self.created = []
        self.lock_created = False
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            current = Path("/")
            fd = os.open(current, flags)
            self.directories.append(_vault_directory_observation(current, fd))
            for part in self.root.parts[1:]:
                parent = fd
                current /= part
                try:
                    fd = os.open(part, flags, dir_fd=parent)
                except FileNotFoundError:
                    if not initialize:
                        raise
                    os.mkdir(part, 0o700, dir_fd=parent)
                    fd = os.open(part, flags, dir_fd=parent)
                    self.created.append((fd, parent))
                observation = _vault_directory_observation(current, fd)
                self.directories.append(observation)
                identity = observation[2]
                if identity.uid not in {0, os.getuid()} or identity.mode & 0o022:
                    raise VaultProtectionError("vault_protection_checkpoint_invalid")
            root_info = os.fstat(self.root_fd)
            if (
                root_info.st_uid != os.getuid()
                or stat.S_IMODE(root_info.st_mode) != 0o700
            ):
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
            if initialize:
                try:
                    os.getxattr(self.root_fd, _VAULT_ATTRIBUTE)
                except OSError as error:
                    if error.errno != errno.ENODATA:
                        raise
                else:
                    raise VaultProtectionError("vault_protection_checkpoint_invalid")
                try:
                    os.stat(_VAULT_JOURNAL, dir_fd=self.root_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise VaultProtectionError("vault_protection_checkpoint_invalid")
            flags = self._access_mode | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            try:
                self.lock_fd = os.open(_VAULT_LOCK, flags, dir_fd=self.root_fd)
            except FileNotFoundError:
                if not initialize:
                    raise
                self.lock_fd = os.open(
                    _VAULT_LOCK,
                    flags | os.O_CREAT | os.O_EXCL,
                    0o600,
                    dir_fd=self.root_fd,
                )
                self.lock_created = True
            self._private(self.lock_fd)
            self.lock_node = _vault_node(os.fstat(self.lock_fd))
            self.lock_identity = _fd_identity(self.lock_fd)
            self.lock_mount = _mount_identity(self.lock_fd)
            self.acquire(fcntl.LOCK_SH if read_only else fcntl.LOCK_EX)
            self.revalidate_paths()
            if initialize:
                if not self.lock_created:
                    raise VaultProtectionError("vault_protection_checkpoint_invalid")
                _vault_sync(
                    self.lock_fd, "vault_protection_initialization_sync_failed", "lock"
                )
                for child, parent in reversed(self.created):
                    _vault_sync(
                        child,
                        "vault_protection_initialization_sync_failed",
                        "created_directory",
                    )
                    _vault_sync(
                        parent,
                        "vault_protection_initialization_sync_failed",
                        "created_parent",
                    )
                _vault_sync(
                    self.root_fd,
                    "vault_protection_initialization_sync_failed",
                    "owner_directory",
                )
                _vault_sync(
                    self.parent_fd,
                    "vault_protection_initialization_sync_failed",
                    "owner_parent",
                )
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                pass
            if isinstance(error, FileNotFoundError):
                raise VaultProtectionError(
                    "vault_protection_checkpoint_missing"
                ) from error
            if isinstance(error, OSError):
                raise VaultProtectionError(
                    "vault_protection_checkpoint_invalid"
                    if error.errno in {errno.ELOOP, errno.ENOTDIR}
                    else "vault_protection_durability_unavailable",
                    error_number=error.errno,
                ) from error
            raise

    @property
    def root_fd(self):
        return self.directories[-1][1]

    @property
    def parent_fd(self):
        return self.directories[-2][1]

    @staticmethod
    def _private(fd):
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")

    def acquire(self, kind):
        try:
            fcntl.flock(self.lock_fd, kind | fcntl.LOCK_NB)
            self.locked = True
        except BlockingIOError as error:
            raise VaultProtectionError("vault_protection_owner_busy") from error

    def revalidate_paths(self):
        from the_hive.hive.repositories import RepositoryError

        try:
            from the_hive.hive.repositories import (
                _fd_identity,
                _mount_identity,
                _open_directory,
            )

            for path, held, identity, mount in self.directories:
                fresh = _open_directory(path)
                try:
                    for fd in (held, fresh):
                        if _fd_identity(fd) != identity or _mount_identity(fd) != mount:
                            raise VaultProtectionError(
                                "vault_protection_generation_changed"
                            )
                finally:
                    os.close(fresh)
            self._private(self.lock_fd)
            named = os.stat(_VAULT_LOCK, dir_fd=self.root_fd, follow_symlinks=False)
            if (
                _vault_node(named) != self.lock_node
                or _fd_identity(self.lock_fd) != self.lock_identity
                or _mount_identity(self.lock_fd) != self.lock_mount
            ):
                raise VaultProtectionError("vault_protection_generation_changed")
        except RepositoryError as error:
            raise VaultProtectionError("vault_protection_generation_changed") from error
        except OSError as error:
            reason = (
                "vault_protection_generation_changed"
                if error.errno in {errno.ELOOP, errno.ENOTDIR, errno.ENOENT}
                else "vault_protection_durability_unavailable"
            )
            raise VaultProtectionError(reason, error_number=error.errno) from error

    def anchor(self):
        raw, value = self._read_anchor()
        if (
            value["root_node"] != _vault_node(os.fstat(self.root_fd))
            or value["lock_node"] != self.lock_node
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        return raw, value

    def _read_anchor(self):
        try:
            raw = os.getxattr(self.root_fd, _VAULT_ATTRIBUTE)
        except OSError as error:
            reason = (
                "vault_protection_checkpoint_missing"
                if error.errno == errno.ENODATA
                else "vault_protection_durability_unavailable"
            )
            raise VaultProtectionError(reason, error_number=error.errno) from error
        value = _vault_fields(
            _vault_decode(raw),
            (
                "schema_version",
                "owner_uid",
                "lineage_id",
                "root_node",
                "lock_node",
                "journal_node",
                "phase",
                "base",
                "target",
            ),
        )
        if (
            _vault_integer(value["schema_version"]) != 1
            or _vault_integer(value["owner_uid"]) != os.getuid()
            or value["root_node"] is None
            or value["lock_node"] is None
            or type(value["phase"]) is not str
            or value["phase"] not in {"pending", "committed"}
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        _vault_hash(value["lineage_id"])
        for node in (value["root_node"], value["lock_node"], value["journal_node"]):
            if node is not None:
                _vault_fields(node, ("device", "inode", "uid", "gid", "mode"))
                for field in node.values():
                    _vault_integer(field)
        for head in (value["base"], value["target"]):
            if head is not None:
                _vault_fields(
                    head, ("revision", "record_digest", "byte_length", "chain_digest")
                )
                _vault_integer(head["revision"])
                if not 0 < _vault_integer(head["byte_length"]) <= MAX_HIVE_STATE_BYTES:
                    raise VaultProtectionError("vault_protection_checkpoint_invalid")
                _vault_hash(head["record_digest"])
                _vault_hash(head["chain_digest"])
        target, base = value["target"], value["base"]
        if (
            target is None
            or (base is None and target["revision"] != 0)
            or (base is not None and target["revision"] != base["revision"] + 1)
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        if value["journal_node"] is None and not (
            value["phase"] == "pending" and base is None
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        return raw, value

    def journal(self, anchor):
        from the_hive.hive.repositories import RepositoryError

        try:
            from the_hive.hive.repositories import _fd_identity, _mount_identity

            if self.journal_fd is None:
                try:
                    self.journal_fd = os.open(
                        _VAULT_JOURNAL,
                        self._access_mode
                        | os.O_NOFOLLOW
                        | os.O_NONBLOCK
                        | os.O_CLOEXEC,
                        dir_fd=self.root_fd,
                    )
                except FileNotFoundError as error:
                    raise VaultProtectionError(
                        "vault_protection_checkpoint_missing"
                    ) from error
            self._private(self.journal_fd)
            node = _vault_node(os.fstat(self.journal_fd))
            named = os.stat(_VAULT_JOURNAL, dir_fd=self.root_fd, follow_symlinks=False)
            if (
                node != _vault_node(named)
                or anchor["journal_node"] is not None
                and node != anchor["journal_node"]
            ):
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
            identity, mount = (
                _fd_identity(self.journal_fd),
                _mount_identity(self.journal_fd),
            )
            if self.journal_identity is None:
                self.journal_identity, self.journal_mount = identity, mount
            elif (identity, mount) != (self.journal_identity, self.journal_mount):
                raise VaultProtectionError("vault_protection_generation_changed")
            size = os.fstat(self.journal_fd).st_size
            if size > MAX_HIVE_STATE_BYTES:
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
            data = bytearray()
            while len(data) <= MAX_HIVE_STATE_BYTES:
                chunk = os.pread(
                    self.journal_fd,
                    min(65536, MAX_HIVE_STATE_BYTES + 1 - len(data)),
                    len(data),
                )
                if not chunk:
                    break
                data.extend(chunk)
            if (
                len(data) != size
                or _fd_identity(self.journal_fd) != identity
                or _mount_identity(self.journal_fd) != mount
            ):
                raise VaultProtectionError("vault_protection_generation_changed")
            return bytes(data)
        except RepositoryError as error:
            raise VaultProtectionError("vault_protection_checkpoint_invalid") from error
        except OSError as error:
            reason = (
                "vault_protection_checkpoint_invalid"
                if error.errno in {errno.ELOOP, errno.ENOTDIR, errno.ENOENT}
                else "vault_protection_durability_unavailable"
            )
            raise VaultProtectionError(reason, error_number=error.errno) from error

    def _read_committed(self):
        self.revalidate_paths()
        raw, anchor = self.anchor()
        if anchor["phase"] == "pending":
            raise VaultProtectionError("vault_protection_recovery_required")
        return raw, anchor, self.journal(anchor)

    def validate(self):
        raw, anchor, data = self._read_committed()
        return raw, data, _validate_committed_vault_journal(anchor, data)

    def require_current(self, expected):
        """Recheck the live bindings and the exact bytes of a validated journal."""
        raw, anchor, data = self._read_committed()
        if raw != expected[0] or data != expected[1]:
            _validate_committed_vault_journal(anchor, data)
            raise VaultProtectionError("vault_protection_generation_changed")

    def confirm(self):
        before = self.validate()
        for fd, stage in (
            (self.journal_fd, "journal"),
            (self.root_fd, "owner_directory"),
            (self.parent_fd, "owner_parent"),
        ):
            _vault_sync(fd, "vault_protection_cold_sync_failed", stage)
        self.require_current(before)
        return before

    def close(self, *, inherited=False):
        lock, self.lock_fd = self.lock_fd, None
        journal, self.journal_fd = self.journal_fd, None
        directories, self.directories = self.directories, []
        locked, self.locked = self.locked, False
        failure = None
        if lock is not None and locked and not inherited:
            try:
                fcntl.flock(lock, fcntl.LOCK_UN)
            except OSError as exc:
                failure = exc
        for fd in [lock, journal, *(row[1] for row in directories)]:
            if fd is None:
                continue
            try:
                os.close(fd)
            except OSError as exc:
                if failure is None:
                    failure = exc
        if failure is not None:
            raise failure


_VAULT_GUARD = RLock()
_VAULT_ACTIVE = None
_VAULT_LIFECYCLE_SOURCE = None
_VAULT_HOST_SOURCES = set()
_SOURCE_CONTEXT_UNSET = object()
_VAULT_SOURCE_CONTEXT = ContextVar(
    "vault_source_context", default=_SOURCE_CONTEXT_UNSET
)


@contextlib.contextmanager
def lifecycle_source_scope(lifetime):
    """Bind each new Vault lease to its own preceding source acquisition."""
    token = _VAULT_SOURCE_CONTEXT.set(lifetime)
    try:
        yield
    finally:
        _VAULT_SOURCE_CONTEXT.reset(token)


def _open_lifecycle_source(lifetime):
    """Reserve the existing Vault owner before opening a preceding source lease."""
    global _VAULT_LIFECYCLE_SOURCE
    from the_hive.hive.lifecycle_owner import HostLifecycleSource

    shared_owner = type(lifetime.source) is HostLifecycleSource
    with _VAULT_GUARD:
        if (
            _VAULT_LIFECYCLE_SOURCE is not None
            or any(source.pid != os.getpid() for source in _VAULT_HOST_SOURCES)
            or (not shared_owner and (_VAULT_ACTIVE is not None or _VAULT_HOST_SOURCES))
            or getattr(_PROCESS_LOCK_HELD, "values", None)
            or getattr(_WITNESS_LOCK_HELD, "values", None)
            or getattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 0)
        ):
            raise HiveStateError("lifecycle_source_lock_order_violation")
        if shared_owner:
            _VAULT_HOST_SOURCES.add(lifetime)
        else:
            _VAULT_LIFECYCLE_SOURCE = lifetime
    try:
        lifetime._open_source()
    except BaseException:
        with _VAULT_GUARD:
            if not lifetime.release_failed:
                _VAULT_HOST_SOURCES.discard(lifetime)
                if _VAULT_LIFECYCLE_SOURCE is lifetime:
                    _VAULT_LIFECYCLE_SOURCE = None
        raise


def _close_lifecycle_source(lifetime):
    global _VAULT_LIFECYCLE_SOURCE
    with _VAULT_GUARD:
        if (
            _VAULT_LIFECYCLE_SOURCE is not lifetime
            and lifetime not in _VAULT_HOST_SOURCES
        ) or lifetime.vaults:
            raise HiveStateError("lifecycle_source_still_borrowed")
    lifetime._close_source()
    with _VAULT_GUARD:
        _VAULT_HOST_SOURCES.discard(lifetime)
        if _VAULT_LIFECYCLE_SOURCE is lifetime:
            _VAULT_LIFECYCLE_SOURCE = None


@dataclass
class _VaultShared:
    files: _VaultFiles
    expected: tuple
    pid: int
    references: int = 0


class _VaultLease:
    """A process-local held SH lease; no caller-created checkpoint is accepted."""

    def __init__(self, shared, lifetime):
        self._shared = shared
        self.lifecycle_source = lifetime
        self._closed = True
        self._creator_thread = get_ident()
        if lifetime is not None:
            lifetime.vault_opened()
        shared.references += 1
        self._closed = False

    def __enter__(self):
        try:
            self.revalidate()
            return self
        except BaseException:
            try:
                self.close()
            except BaseException:
                pass
            raise

    def __exit__(self, *args):
        try:
            self.close()
        except BaseException:
            if not args or args[0] is None:
                raise

    def __del__(self):
        with contextlib.suppress(Exception):
            self.close()

    def revalidate(self):
        if self._closed or self._shared.pid != os.getpid():
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        # Never wait for the Host owner while holding the process Vault guard.
        if self.lifecycle_source is not None:
            self.lifecycle_source.revalidate()
        with _VAULT_GUARD:
            if self._closed or self._shared.pid != os.getpid():
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
            self._shared.files.require_current(self._shared.expected)

    @property
    def record(self):
        self.revalidate()
        return json.loads(_vault_encode(self._shared.expected[2][-1]["record"]))

    @property
    def record_digest(self):
        self.revalidate()
        return self._shared.expected[2][-1]["record_digest"]

    def immediate_predecessor(self):
        """Return the accepted record immediately preceding this held record."""
        return self.immediate_predecessor_binding()[0]

    def immediate_predecessor_binding(self):
        """Return predecessor bytes and digest from the same validated chain."""
        self.require_accepted()
        records = self._shared.expected[2]
        if len(records) < 2 or records[-2]["record"]["kind"] == "bootstrap_seed":
            raise VaultProtectionError("vault_protection_predecessor_unavailable")
        previous, current = records[-2:]
        if current["record"]["previous_record_digest"] != previous["record_digest"]:
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        return json.loads(_vault_encode(previous["record"])), previous["record_digest"]

    def require_accepted(self):
        self.revalidate()
        if self._shared.expected[2][-1]["record"]["kind"] == "bootstrap_seed":
            raise VaultProtectionError("vault_protection_seed_only")

    def read_accepted_record(self):
        """Return a copy of the accepted record from one held-owner check."""
        self.require_accepted()
        return json.loads(_vault_encode(self._shared.expected[2][-1]["record"]))

    def read_accepted_config_binding(self) -> tuple[str, str]:
        """Return the immutable config bytes and record digest checked together."""
        self.require_accepted()
        frame = self._shared.expected[2][-1]
        return frame["record"]["config_bytes_base64"], frame["record_digest"]

    def close(self):
        global _VAULT_ACTIVE
        with _VAULT_GUARD:
            if self._closed:
                return
            # Closing an inherited wrapper must not unlock the parent's flock OFD.
            if self._shared.pid != os.getpid():
                self._closed = True
                return
            if self.lifecycle_source is not None:
                self.lifecycle_source.check_thread()
                if self._creator_thread != get_ident():
                    raise VaultProtectionError("vault_protection_close_owner_mismatch")
            self._closed = True
            self._shared.references -= 1
            if self._shared.references == 0:
                failure = None
                try:
                    self._shared.files.close()
                except OSError as exc:
                    failure = exc
                finally:
                    if _VAULT_ACTIVE is self._shared:
                        _VAULT_ACTIVE = None
                if failure is not None:
                    raise failure
        if self.lifecycle_source is not None:
            self.lifecycle_source.vault_closed()


@contextlib.contextmanager
def _vault_guard():
    if not _VAULT_GUARD.acquire(blocking=False):
        raise VaultProtectionError("vault_protection_owner_busy")
    try:
        yield
    finally:
        _VAULT_GUARD.release()


def _vault_after_fork():
    global _VAULT_GUARD, _VAULT_ACTIVE
    if _VAULT_ACTIVE is not None:
        _VAULT_ACTIVE.files.close(inherited=True)
    _VAULT_ACTIVE = None
    # An inherited source may still own an OFD also held by the parent. Keep
    # its invalid process binding: neither reuse nor acquisition in this child
    # may proceed, and invoking its exit callback could unlock the parent.
    _VAULT_GUARD = RLock()


os.register_at_fork(after_in_child=_vault_after_fork)


def _open_vault_checkpoint():
    global _VAULT_ACTIVE
    lifetime = _VAULT_SOURCE_CONTEXT.get()
    if lifetime is _SOURCE_CONTEXT_UNSET:
        lifetime = _VAULT_LIFECYCLE_SOURCE
    if lifetime is not None:
        lifetime.revalidate()
    with _VAULT_GUARD:
        if lifetime is not None:
            if _VAULT_ACTIVE is None and (
                getattr(_PROCESS_LOCK_HELD, "values", None)
                or getattr(_WITNESS_LOCK_HELD, "values", None)
                or getattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 0)
            ):
                raise HiveStateError("lifecycle_vault_lock_order_violation")
        if _VAULT_ACTIVE is not None:
            if _VAULT_ACTIVE.pid != os.getpid():
                raise VaultProtectionError("vault_protection_generation_changed")
            _VAULT_ACTIVE.files.require_current(_VAULT_ACTIVE.expected)
            return _VaultLease(_VAULT_ACTIVE, lifetime)
        files = _VaultFiles(read_only=True)
        try:
            # Keep writers excluded for both durability checks and the lease.
            expected = files.confirm()
            _VAULT_ACTIVE = _VaultShared(files, expected, os.getpid())
            return _VaultLease(_VAULT_ACTIVE, lifetime)
        except BaseException:
            try:
                files.close()
            except BaseException:
                pass
            raise


@contextlib.contextmanager
def _exclusive_vault(*, initialize=False):
    with _vault_guard():
        if _VAULT_ACTIVE is not None:
            raise VaultProtectionError("vault_protection_owner_busy")
        files = _VaultFiles(initialize=initialize)
        try:
            yield files
        finally:
            files.close()


def _vault_set_anchor(files, value, reason, *, create=False):
    raw = _vault_encode(value)
    try:
        os.setxattr(
            files.root_fd,
            _VAULT_ATTRIBUTE,
            raw,
            os.XATTR_CREATE if create else os.XATTR_REPLACE,
        )
        _vault_sync(files.root_fd, reason, value["phase"])
        if os.getxattr(files.root_fd, _VAULT_ATTRIBUTE) != raw:
            raise VaultProtectionError("vault_protection_generation_changed")
    except OSError as error:
        raise VaultProtectionError(
            reason, stage=value["phase"], error_number=error.errno
        ) from error


@dataclass(frozen=True, slots=True)
class VaultProtectionCommit:
    """A commit receipt only; every subsequent consumer opens its own lease."""

    lineage_id: str
    revision: int
    record_digest: str


def _vault_current(records, check_current=None):
    from the_hive.hive.config import _protection_config, _validate_protection_current

    tail = records[-1]["record"]
    if tail["kind"] != "bootstrap_seed":
        raw = base64.b64decode(tail["config_bytes_base64"], validate=True)
        if check_current is None:
            _validate_protection_current(_protection_config(raw))
        else:
            check_current(raw)


def _finish_vault_commit(
    files, pending, data, *, revalidate_predecessor=None, check_current=None
):
    records = _vault_records(data)
    _vault_current(records, check_current)
    files.revalidate_paths()
    if files.anchor()[1] != pending or files.journal(pending) != data:
        raise VaultProtectionError("vault_protection_generation_changed")
    _vault_sync(files.journal_fd, "vault_protection_journal_sync_failed", "journal")
    stage = (
        "initial_journal_directory" if pending["base"] is None else "journal_namespace"
    )
    _vault_sync(files.root_fd, "vault_protection_namespace_sync_failed", stage)
    _vault_sync(files.parent_fd, "vault_protection_namespace_sync_failed", stage)
    committed = dict(
        pending, phase="committed", journal_node=_vault_node(os.fstat(files.journal_fd))
    )
    if revalidate_predecessor is not None:
        revalidate_predecessor()
    _vault_set_anchor(files, committed, "vault_protection_commit_sync_failed")
    actual = files.validate()
    if actual[0] != _vault_encode(committed) or actual[1] != data:
        raise VaultProtectionError("vault_protection_generation_changed")
    _vault_current(records, check_current)
    files.revalidate_paths()
    return VaultProtectionCommit(
        committed["lineage_id"],
        committed["target"]["revision"],
        committed["target"]["record_digest"],
    )


def _append_vault_frame(
    files, before, frame, *, revalidate_predecessor=None, check_current=None
):
    prefix = b"" if before is None else before[1]
    line = _vault_encode(frame) + b"\n"
    data = prefix + line
    records = _vault_records(data)
    _vault_current(records, check_current)
    if before is not None and files.validate() != before:
        raise VaultProtectionError("vault_protection_generation_changed")
    pending = dict(
        schema_version=1,
        owner_uid=os.getuid(),
        lineage_id=frame["record"]["lineage_id"],
        root_node=_vault_node(os.fstat(files.root_fd)),
        lock_node=files.lock_node,
        journal_node=None
        if before is None
        else _vault_node(os.fstat(files.journal_fd)),
        phase="pending",
        base=None if before is None else _vault_head(prefix, before[2]),
        target=_vault_head(data, records),
    )
    if revalidate_predecessor is not None:
        revalidate_predecessor()
    _vault_set_anchor(
        files, pending, "vault_protection_pending_sync_failed", create=before is None
    )
    files.revalidate_paths()
    try:
        if before is None:
            files.journal_fd = os.open(
                _VAULT_JOURNAL,
                os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_CREAT | os.O_EXCL,
                0o600,
                dir_fd=files.root_fd,
            )
        files._private(files.journal_fd)
        if os.lseek(files.journal_fd, 0, os.SEEK_END) != len(prefix):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        offset = 0
        while offset < len(line):
            written = os.write(files.journal_fd, line[offset:])
            if written <= 0:
                raise OSError(errno.EIO, "short journal write")
            offset += written
    except OSError as error:
        raise VaultProtectionError(
            "vault_protection_append_failed", stage="append", error_number=error.errno
        ) from error
    return _finish_vault_commit(
        files,
        pending,
        data,
        revalidate_predecessor=revalidate_predecessor,
        check_current=check_current,
    )


def _bootstrap_vault_checkpoint():
    from the_hive.hive.config import (
        _read_fixed_protection_seed,
        _protection_config,
        _VAULT_SEED_SHA256,
    )

    raw = _read_fixed_protection_seed()
    config = _protection_config(raw)
    lineage = _vault_digest(
        _vault_encode(
            dict(
                owner_uid=os.getuid(),
                registry_source=str(config.vault_metadata.registry_source),
                bootstrap_source_raw_digest=_VAULT_SEED_SHA256,
            )
        )
    )
    frame = _vault_record(raw, 0, None, lineage)
    with _exclusive_vault(initialize=True) as files:
        return _append_vault_frame(files, None, frame)


def _append_vault_checkpoint(
    expected_revision, expected_record_digest, prepared_successor
):
    from the_hive.hive.config import PreparedVaultProtectionSuccessor
    from the_hive.hive.lifecycle_boot import hold_vault_boot_admission

    if (
        type(prepared_successor) is not PreparedVaultProtectionSuccessor
        or type(prepared_successor.config_bytes) is not bytes
    ):
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    _vault_integer(expected_revision)
    _vault_hash(expected_record_digest)
    with _exclusive_vault() as files:
        before = files.confirm()
        previous = before[2][-1]
        if (
            previous["record"]["revision"] != expected_revision
            or previous["record_digest"] != expected_record_digest
            or (
                prepared_successor.expected_revision,
                prepared_successor.expected_record_digest,
            )
            != (expected_revision, expected_record_digest)
        ):
            raise VaultProtectionError("vault_protection_cas_conflict")
        frame = _vault_record(
            prepared_successor.config_bytes,
            expected_revision + 1,
            expected_record_digest,
            previous["record"]["lineage_id"],
        )
        with hold_vault_boot_admission(before[2], frame) as (revalidate, check_current):
            return _append_vault_frame(
                files,
                before,
                frame,
                revalidate_predecessor=revalidate,
                check_current=check_current,
            )


def _validate_committed_vault_journal(anchor, data):
    records = _vault_records(data)
    if (
        anchor["target"] != _vault_head(data, records)
        or anchor["lineage_id"] != records[-1]["record"]["lineage_id"]
    ):
        raise VaultProtectionError("vault_protection_checkpoint_invalid")
    if anchor["base"] is not None:
        prefix = data[: anchor["base"]["byte_length"]]
        if _vault_head(prefix, _vault_records(prefix)) != anchor["base"]:
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
    return records


def _vault_filesystem_uuid(root: Path) -> str:
    try:
        result = subprocess.run(
            [
                "/usr/bin/findmnt",
                "--noheadings",
                "--output",
                "UUID",
                "--target",
                str(root),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise VaultProtectionError(
            "vault_protection_rebind_filesystem_unavailable"
        ) from error
    value = result.stdout.strip()
    if result.stderr or not value or len(value) > 64 or any(c.isspace() for c in value):
        raise VaultProtectionError("vault_protection_rebind_filesystem_unavailable")
    return value


def _same_rebind_volume(previous, current) -> bool:
    # Device and mount IDs are per-boot. These fields describe the source and
    # the specific subvolume without treating a different mount as equivalent.
    return (
        previous.boot_id != current.boot_id
        and previous.filesystem == current.filesystem == "btrfs"
        and previous.source == current.source
        and previous.root == current.root
        and previous.mountpoint == current.mountpoint
        and previous.options == current.options
        and previous.super_options == current.super_options
    )


def _read_vault_rebind_volume(files, anchor_digest):
    from the_hive.hive.repositories import MountIdentity, RepositoryError

    try:
        evidence = _vault_decode(os.getxattr(files.root_fd, _VAULT_REBIND_ATTRIBUTE))
    except OSError as error:
        if error.errno == errno.ENODATA:
            return None
        raise
    if type(evidence) is not dict or not 1 <= len(evidence) <= 2:
        raise VaultProtectionError("vault_protection_rebind_evidence_invalid")
    volume = evidence.get(anchor_digest)
    if anchor_digest not in evidence:
        return None
    _vault_fields(volume, ("mount", "filesystem_uuid"))
    try:
        mount = MountIdentity.from_payload(volume["mount"])
        if (
            mount.filesystem != "btrfs"
            or not files.root.is_relative_to(mount.mountpoint)
            or str(UUID(volume["filesystem_uuid"])) != volume["filesystem_uuid"]
        ):
            raise ValueError("invalid vault rebind volume")
    except (TypeError, ValueError, AttributeError, RepositoryError) as error:
        raise VaultProtectionError(
            "vault_protection_rebind_evidence_invalid"
        ) from error
    return volume, mount


def _persist_vault_rebind_volume(
    files, old_digest, old, target, mount, filesystem_uuid
):
    # Keep the older entry across interruption. The volume evidence is not a
    # publication receipt when anchor bytes can recur under legacy writers.
    evidence = {} if old is None else {old_digest: old[0]}
    evidence[_vault_digest(_vault_encode(target))] = {
        "filesystem_uuid": filesystem_uuid,
        "mount": dict(asdict(mount), mountpoint=str(mount.mountpoint)),
    }
    raw = _vault_encode(evidence)
    os.setxattr(files.root_fd, _VAULT_REBIND_ATTRIBUTE, raw)
    _vault_sync(files.root_fd, "vault_protection_rebind_sync_failed", "volume_evidence")
    return raw


def _rebind_committed_vault_checkpoint(anchor_digest, record_digest, filesystem_uuid):
    from the_hive.hive.config import _protection_config
    from the_hive.hive.repositories import _mount_identity

    _vault_hash(anchor_digest)
    _vault_hash(record_digest)
    try:
        if (
            type(filesystem_uuid) is not str
            or str(UUID(filesystem_uuid)) != filesystem_uuid
        ):
            raise ValueError("invalid filesystem UUID")
    except ValueError as error:
        raise VaultProtectionError(
            "vault_protection_rebind_filesystem_unavailable"
        ) from error
    with _exclusive_vault() as files:
        files.revalidate_paths()
        raw, anchor = files._read_anchor()
        if (
            anchor["phase"] != "committed"
            or _vault_digest(raw) != anchor_digest
            or anchor["target"]["record_digest"] != record_digest
        ):
            raise VaultProtectionError("vault_protection_cas_conflict")
        nodes = {
            "root_node": _vault_node(os.fstat(files.root_fd)),
            "lock_node": files.lock_node,
            "journal_node": _vault_node(
                os.stat(_VAULT_JOURNAL, dir_fd=files.root_fd, follow_symlinks=False)
            ),
        }
        old_device = anchor["root_node"]["device"]
        new_device = nodes["root_node"]["device"]
        if old_device == new_device or any(
            anchor[name]["device"] != old_device
            or node["device"] != new_device
            or dict(anchor[name], device=new_device) != node
            for name, node in nodes.items()
        ):
            raise VaultProtectionError("vault_protection_rebind_identity_changed")
        rebound = dict(anchor, **nodes)
        data = files.journal(rebound)
        records = _validate_committed_vault_journal(anchor, data)
        head = records[-1]["record"]
        config = _protection_config(
            base64.b64decode(head["config_bytes_base64"], validate=True)
        )
        current = _mount_identity(files.root_fd)
        last_volume = _read_vault_rebind_volume(files, anchor_digest)
        if last_volume is None:
            prior_mount_matches = any(
                folder.identity.device == old_device
                and files.root.is_relative_to(folder.mount.mountpoint)
                and _same_rebind_volume(folder.mount, current)
                for folder in config.vault_metadata.directories
            )
        else:
            volume, last_mount = last_volume
            prior_mount_matches = volume[
                "filesystem_uuid"
            ] == filesystem_uuid and _same_rebind_volume(last_mount, current)
        if (
            head["kind"] != "accepted_config"
            or not prior_mount_matches
            or files.lock_mount != current
            or files.journal_mount != current
            or _vault_filesystem_uuid(files.root) != filesystem_uuid
        ):
            raise VaultProtectionError("vault_protection_rebind_volume_mismatch")
        for fd, stage in (
            (files.journal_fd, "journal"),
            (files.root_fd, "owner_directory"),
            (files.parent_fd, "owner_parent"),
        ):
            _vault_sync(fd, "vault_protection_rebind_sync_failed", stage)
        evidence_raw = _persist_vault_rebind_volume(
            files, anchor_digest, last_volume, rebound, current, filesystem_uuid
        )
        files.revalidate_paths()
        if (
            files._read_anchor() != (raw, anchor)
            or files.journal(rebound) != data
            or os.getxattr(files.root_fd, _VAULT_REBIND_ATTRIBUTE) != evidence_raw
            or _mount_identity(files.root_fd) != current
            or _vault_filesystem_uuid(files.root) != filesystem_uuid
        ):
            raise VaultProtectionError("vault_protection_generation_changed")
        _vault_set_anchor(files, rebound, "vault_protection_rebind_sync_failed")
        if files.confirm() != (_vault_encode(rebound), data, records):
            raise VaultProtectionError("vault_protection_generation_changed")
        return VaultProtectionCommit(
            anchor["lineage_id"], head["revision"], record_digest
        )


def _recover_vault_checkpoint(expected_pending_digest):
    from the_hive.hive.lifecycle_boot import hold_vault_boot_admission

    _vault_hash(expected_pending_digest)
    with _exclusive_vault() as files:
        raw, pending = files.anchor()
        if (
            pending["phase"] != "pending"
            or _vault_digest(raw) != expected_pending_digest
        ):
            raise VaultProtectionError("vault_protection_cas_conflict")
        try:
            data = files.journal(pending)
        except VaultProtectionError as error:
            if str(error) == "vault_protection_checkpoint_missing":
                raise VaultProtectionError(
                    "vault_protection_recovery_incomplete"
                ) from error
            raise
        base = pending["base"]
        if base is not None:
            prefix = data[: base["byte_length"]]
            if _vault_head(prefix, _vault_records(prefix)) != base:
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
        if len(data) < pending["target"]["byte_length"]:
            raise VaultProtectionError("vault_protection_recovery_incomplete")
        records = _vault_records(data)
        if (
            _vault_head(data, records) != pending["target"]
            or records[-1]["record"]["lineage_id"] != pending["lineage_id"]
        ):
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        with hold_vault_boot_admission(records[:-1], records[-1]) as (
            revalidate,
            check_current,
        ):
            return _finish_vault_commit(
                files,
                pending,
                data,
                revalidate_predecessor=revalidate,
                check_current=check_current,
            )


def _withdraw_boot_stale_vault_checkpoint(expected_pending_digest, filesystem_uuid):
    from the_hive.hive.config import _protection_config
    from the_hive.hive.repositories import _mount_identity

    _vault_hash(expected_pending_digest)
    try:
        if (
            type(filesystem_uuid) is not str
            or str(UUID(filesystem_uuid)) != filesystem_uuid
        ):
            raise ValueError("invalid filesystem UUID")
    except (TypeError, ValueError) as error:
        raise VaultProtectionError(
            "vault_protection_rebind_filesystem_unavailable"
        ) from error

    with _exclusive_vault() as files:
        raw, pending = files._read_anchor()
        base = pending["base"]
        if (
            pending["phase"] != "pending"
            or base is None
            or _vault_digest(raw) != expected_pending_digest
        ):
            raise VaultProtectionError("vault_protection_cas_conflict")
        nodes = {
            "root_node": _vault_node(os.fstat(files.root_fd)),
            "lock_node": files.lock_node,
            "journal_node": _vault_node(
                os.stat(_VAULT_JOURNAL, dir_fd=files.root_fd, follow_symlinks=False)
            ),
        }
        old_device = pending["root_node"]["device"]
        new_device = nodes["root_node"]["device"]
        if any(
            pending[name]["device"] != old_device
            or node["device"] != new_device
            or dict(pending[name], device=new_device) != node
            for name, node in nodes.items()
        ):
            raise VaultProtectionError("vault_protection_rebind_identity_changed")
        rebound = dict(pending, **nodes)
        data = files.journal(rebound)
        prefix = data[: base["byte_length"]]
        if len(prefix) != base["byte_length"]:
            raise VaultProtectionError("vault_protection_recovery_incomplete")
        records = _vault_records(prefix)
        if _vault_head(prefix, records) != base:
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        predecessor_size = len(_vault_encode(records[-1])) + 1
        previous = (
            _vault_head(prefix[:-predecessor_size], records[:-1])
            if len(records) > 1
            else None
        )
        base_anchor = dict(pending, phase="committed", base=previous, target=base)
        base_digest = _vault_digest(_vault_encode(base_anchor))
        last_volume = _read_vault_rebind_volume(files, base_digest)
        if (
            last_volume is not None
            and last_volume[0]["filesystem_uuid"] != filesystem_uuid
        ):
            raise VaultProtectionError("vault_protection_rebind_volume_mismatch")

        witness = HiveStateStore(files.root, create=False)
        evidence = {
            "kind": "vault-pending",
            "transaction_id": expected_pending_digest.removeprefix("sha256:"),
        }
        evidence_digest = pending["target"]["chain_digest"].removeprefix("sha256:")
        with witness._lifecycle_witness_lock(create=False) as (
            witness_root,
            witness_lock,
        ):
            if data == prefix:
                original = witness._lifecycle_witness_read_evidence(
                    **evidence, expected_digest=evidence_digest
                )
                if not original.startswith(prefix):
                    raise VaultProtectionError("vault_protection_checkpoint_invalid")
            else:
                original = data
            target_records = _vault_records(original)
            if (
                _vault_head(original, target_records) != pending["target"]
                or target_records[:-1] != records
                or target_records[-1]["record"]["lineage_id"] != pending["lineage_id"]
            ):
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
            target = _protection_config(
                base64.b64decode(
                    target_records[-1]["record"]["config_bytes_base64"], validate=True
                )
            )
            mount = _mount_identity(files.root_fd)
            if not any(
                item.identity.device == old_device
                and files.root.is_relative_to(item.mount.mountpoint)
                and _same_rebind_volume(item.mount, mount)
                for item in target.vault_metadata.directories
            ):
                raise VaultProtectionError("vault_protection_rebind_volume_mismatch")

            def revalidate(expected):
                files.revalidate_paths()
                witness._verify_lifecycle_witness_lock(witness_root, witness_lock)
                if (
                    files._read_anchor() != (raw, pending)
                    or files.journal(rebound) != expected
                    or any(
                        _mount_identity(fd) != mount
                        for fd in (files.root_fd, witness_root, witness_lock)
                    )
                    or files.lock_mount != mount
                    or files.journal_mount != mount
                    or _vault_filesystem_uuid(files.root) != filesystem_uuid
                ):
                    raise VaultProtectionError("vault_protection_generation_changed")

            revalidate(data)
            if data != prefix:
                try:
                    witness._lifecycle_witness_write_once(**evidence, data=original)
                except HiveStateError as error:
                    if str(error) != "lifecycle_witness_evidence_exists":
                        raise
            if (
                witness._lifecycle_witness_read_evidence(
                    **evidence, expected_digest=evidence_digest, sync=True
                )
                != original
            ):
                raise VaultProtectionError("vault_protection_checkpoint_invalid")
            revalidate(data)
            if data != prefix:
                os.ftruncate(files.journal_fd, len(prefix))
            for fd, stage in (
                (files.journal_fd, "journal"),
                (files.root_fd, "owner_directory"),
                (files.parent_fd, "owner_parent"),
            ):
                _vault_sync(fd, "vault_protection_withdraw_sync_failed", stage)
            committed = dict(base_anchor, **nodes)
            volume_raw = _persist_vault_rebind_volume(
                files, base_digest, last_volume, committed, mount, filesystem_uuid
            )
            revalidate(prefix)
            if os.getxattr(files.root_fd, _VAULT_REBIND_ATTRIBUTE) != volume_raw:
                raise VaultProtectionError("vault_protection_generation_changed")
            _vault_set_anchor(files, committed, "vault_protection_withdraw_sync_failed")
            if files.confirm() != (_vault_encode(committed), prefix, records):
                raise VaultProtectionError("vault_protection_generation_changed")
            return VaultProtectionCommit(
                committed["lineage_id"], base["revision"], base["record_digest"]
            )


__all__ = [
    "HiveStateError",
    "HiveStateStore",
    "VaultProtectionError",
    "VaultProtectionCommit",
]
