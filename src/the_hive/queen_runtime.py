"""Lease-bound, temporary runtime homes for logical Hive Queens.

Queen identity and memory remain in the control plane.  This module only owns
the short-lived process home required by a real CLI runtime.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from typing import Any, Iterator
from uuid import UUID

from the_hive.codex_usage_credential_authority import (
    CodexUsageCredentialAuthority,
    QueenAccessLease,
    _OpenAIProfileQualificationInput,
)
from the_hive.fleet_home_broker_install_labels_v2 import (
    _state_volume,
    _valid_state_volume,
)
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem


DEFAULT_QUEEN_HOME_ROOT = Path("/home/teladi/.codex-agents/Queens")
DEFAULT_STATE_ROOT = Path.home() / ".local/state/codex-master-mcp"
QUEEN_PROFILE_QUOTA_UNAVAILABLE = "queen_starter_profile_quota_unavailable"
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_HOME_RE = re.compile(r"^Queen([1-9][0-9]{0,8})$")
_PRIVATE_JSON_LIMIT_BYTES = 4 * 1024 * 1024


class QueenRuntimeError(RuntimeError):
    """A Queen runtime home cannot be safely materialized or cleaned."""


def queen_runtime_fence(
    config_digest: str,
    generation: int,
    principal_id: str,
    repository_id: str,
    profile_id: str,
    request_binding: str,
) -> str:
    return hashlib.sha256(
        json.dumps(
            [
                config_digest,
                generation,
                principal_id,
                repository_id,
                profile_id,
                request_binding,
            ],
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


def _resume_source_volume(path: Path, device: int) -> tuple[str, int, str] | None:
    fd = os.open(
        path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    try:
        if os.fstat(fd).st_dev != device:
            return None
        return _state_volume(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class QueenResumeSource:
    session_id: str
    path: Path
    relative_path: Path
    device: int
    inode: int
    volume: tuple[str, int, str] | None = None

    def revalidate(self, *, owner_uid: int | None = None) -> None:
        info = self.path.lstat()
        uid = os.geteuid() if owner_uid is None else owner_uid
        if (
            self.path.resolve(strict=True) != self.path
            or not self.path.name.endswith(f"-{self.session_id}.jsonl")
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or info.st_mode & 0o022
            or info.st_ino != self.inode
        ):
            raise QueenRuntimeError("queen_resume_source_changed")
        if self.volume is None:
            valid_volume = info.st_dev == self.device
        else:
            valid_volume = _resume_source_volume(self.path, info.st_dev) == self.volume
        if not valid_volume:
            raise QueenRuntimeError("queen_resume_source_changed")


def find_queen_resume_source(
    profile_home: Path,
    shared_sessions: Path,
    session_id: str,
) -> QueenResumeSource:
    """Find the exact resume in the selected profile, then the personal catalog."""
    try:
        if str(UUID(session_id)) != session_id:
            raise ValueError("noncanonical session ID")
    except (TypeError, ValueError, AttributeError) as exc:
        raise QueenRuntimeError("queen_resume_session_invalid") from exc

    selected_catalog = profile_home / "sessions"
    matches = _queen_resume_candidates(selected_catalog, shared_sessions, session_id)
    if not matches and selected_catalog != shared_sessions:
        matches = _queen_resume_candidates(shared_sessions, None, session_id)
    if len(matches) != 1:
        raise QueenRuntimeError("queen_resume_source_missing_or_ambiguous")
    return matches[0]


def _queen_resume_candidates(
    catalog_path: Path,
    shared_sessions: Path | None,
    session_id: str,
) -> list[QueenResumeSource]:
    try:
        if _path_missing(catalog_path):
            return []
        catalog = catalog_path.resolve(strict=True)
        if catalog not in {catalog_path, shared_sessions}:
            raise QueenRuntimeError("queen_resume_catalog_untrusted")
        info = catalog.stat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o022
        ):
            raise QueenRuntimeError("queen_resume_catalog_untrusted")
        matches = []
        for path in catalog.glob(
            f"[0-9][0-9][0-9][0-9]/[0-9][0-9]/[0-9][0-9]/rollout-*-{session_id}.jsonl"
        ):
            info = path.lstat()
            candidate = QueenResumeSource(
                session_id,
                path,
                path.relative_to(catalog),
                info.st_dev,
                info.st_ino,
            )
            candidate.revalidate()
            matches.append(
                replace(candidate, volume=_resume_source_volume(path, info.st_dev))
            )
        return matches
    except OSError as exc:
        raise QueenRuntimeError("queen_resume_source_unavailable") from exc


@dataclass(frozen=True, slots=True)
class QueenRuntimeHome:
    ordinal: int
    principal_id: str
    repository_id: str
    lease_id: str
    fence: str
    generation: int
    path: Path
    resume_source: QueenResumeSource | None = None
    profile_id: str | None = None

    @property
    def codex_home(self) -> Path:
        return self.path / "codex-home"


def _valid_identifier(value: object) -> bool:
    return isinstance(value, str) and bool(_IDENTIFIER_RE.fullmatch(value))


def _private_directory(path: Path) -> None:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except FileExistsError:
        pass
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise QueenRuntimeError("queen_runtime_root_invalid")


def _validate_private_file(
    info: os.stat_result, *, owner_uid: int | None = None
) -> None:
    uid = os.geteuid() if owner_uid is None else owner_uid
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != uid
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise QueenRuntimeError("queen_runtime_file_invalid")


def _read_private_json(path: Path, *, owner_uid: int | None = None) -> Any:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        _validate_private_file(info, owner_uid=owner_uid)
        if info.st_size > _PRIVATE_JSON_LIMIT_BYTES:
            raise QueenRuntimeError("queen_runtime_file_invalid")
        return json.loads(handle.read(_PRIVATE_JSON_LIMIT_BYTES + 1))


def _path_missing(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class QueenRuntimeHomeManager:
    """Materialize and reap numbered Queen homes under one private root."""

    def __init__(
        self,
        *,
        root: Path = DEFAULT_QUEEN_HOME_ROOT,
        state_root: Path = DEFAULT_STATE_ROOT,
    ) -> None:
        self.root = Path(root)
        self.state_root = Path(state_root)
        self._registry_path = self.state_root / "queen-runtime-homes.json"
        self._lock_path = self.state_root / "queen-runtime-homes.lock"

    @contextmanager
    def _locked(self) -> Iterator[None]:
        _private_directory(self.state_root)
        try:
            fd = os.open(
                self._lock_path,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                0o600,
            )
        except OSError as exc:
            raise QueenRuntimeError("queen_runtime_lock_invalid") from exc
        try:
            _validate_private_file(os.fstat(fd))
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _load_registry(self, *, owner_uid: int | None = None) -> dict[str, Any]:
        try:
            raw = _read_private_json(self._registry_path, owner_uid=owner_uid)
        except FileNotFoundError:
            return {"schema_version": 1, "next_ordinal": 1, "homes": {}}
        except (OSError, QueenRuntimeError, TypeError, ValueError) as exc:
            raise QueenRuntimeError("queen_runtime_registry_invalid") from exc
        if (
            not isinstance(raw, dict)
            or raw.get("schema_version") != 1
            or not isinstance(raw.get("next_ordinal"), int)
            or raw["next_ordinal"] < 1
            or not isinstance(raw.get("homes"), dict)
        ):
            raise QueenRuntimeError("queen_runtime_registry_invalid")
        return raw

    @staticmethod
    def _registry_bytes(registry: dict[str, Any]) -> bytes:
        payload = (
            json.dumps(registry, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        if len(payload) > _PRIVATE_JSON_LIMIT_BYTES:
            raise QueenRuntimeError("queen_runtime_registry_too_large")
        return payload

    def _save_registry(self, registry: dict[str, Any]) -> None:
        payload = self._registry_bytes(registry)
        descriptor, name = tempfile.mkstemp(
            prefix=f".{self._registry_path.name}.", dir=self.state_root
        )
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self._registry_path)
            _fsync_directory(self.state_root)
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _entry(runtime: QueenRuntimeHome, *, state: str) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "state": state,
            "principal_id": runtime.principal_id,
            "repository_id": runtime.repository_id,
            "lease_id": runtime.lease_id,
            "fence": runtime.fence,
            "generation": runtime.generation,
            "home_name": runtime.path.name,
        }
        if (source := runtime.resume_source) is not None:
            entry["resume_source"] = {
                "session_id": source.session_id,
                "path": str(source.path),
                "relative_path": str(source.relative_path),
                "device": source.device,
                "inode": source.inode,
            }
            if source.volume is not None:
                entry["resume_source"]["volume"] = list(source.volume)
        if runtime.profile_id is not None:
            entry["profile_id"] = runtime.profile_id
        return entry

    @staticmethod
    def _resume_link(
        codex_home: Path,
        source: QueenResumeSource,
        *,
        create: bool,
        owner_uid: int | None = None,
    ) -> None:
        source.revalidate(owner_uid=owner_uid)
        relative = source.relative_path
        if (
            relative.is_absolute()
            or len(relative.parts) != 4
            or ".." in relative.parts
            or source.path.name != relative.name
        ):
            raise QueenRuntimeError("queen_resume_source_changed")
        destination = codex_home / "sessions" / relative
        if create:
            destination.parent.mkdir(mode=0o700, parents=True)
            destination.symlink_to(source.path)
        if (
            destination.parent.resolve(strict=True) != destination.parent
            or destination.readlink() != source.path
        ):
            raise QueenRuntimeError("queen_resume_link_changed")
        source.revalidate(owner_uid=owner_uid)
        if create:
            for directory in destination.parents:
                _fsync_directory(directory)
                if directory == codex_home:
                    break

    def _existing_home(
        self,
        registry: dict[str, Any],
        *,
        principal_id: str,
        repository_id: str,
        lease_id: str,
        fence: str,
        generation: int,
        resume_source: QueenResumeSource | None,
        profile_id: str | None,
        owner_uid: int | None = None,
        recover_allocation: bool = False,
    ) -> QueenRuntimeHome | None:
        uid = os.geteuid() if owner_uid is None else owner_uid
        existing = None
        recovered = None
        for key, entry in registry["homes"].items():
            if not isinstance(entry, dict):
                raise QueenRuntimeError("queen_runtime_registry_invalid")
            if entry.get("lease_id") != lease_id:
                continue
            if (
                entry.get("state") == "released"
                and entry.get("generation") != generation
            ):
                continue
            match = _HOME_RE.fullmatch(f"Queen{key}")
            if match is None:
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            path = self.root / match.group()
            allocating = recover_allocation and entry.get("state") == "allocating"
            if (allocating or entry.get("state") == "unpublished") and _path_missing(
                path
            ):
                if (entry.get("principal_id"), entry.get("repository_id")) != (
                    principal_id,
                    repository_id,
                ):
                    raise QueenRuntimeError("queen_runtime_binding_mismatch")
                if allocating:
                    registry["homes"][key] = {**entry, "state": "unpublished"}
                continue
            if existing is not None:
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            source = resume_source
            if source is not None and isinstance(
                saved := entry.get("resume_source"), dict
            ):
                volume = saved.get("volume")
                if volume is None:
                    source = replace(source, volume=None)
                elif (
                    not _valid_state_volume(volume)
                    or type(saved.get("device")) is not int
                ):
                    raise QueenRuntimeError("queen_runtime_binding_mismatch")
                elif source.volume is None or list(source.volume) == volume:
                    # Preserve the registration's original device for audit. The
                    # live volume check still has to pass before using the Home.
                    source = replace(
                        source, device=saved["device"], volume=tuple(volume)
                    )
            runtime = QueenRuntimeHome(
                int(match[1]),
                principal_id,
                repository_id,
                lease_id,
                fence,
                generation,
                path,
                source,
                profile_id,
            )
            expected = self._entry(runtime, state="active")
            if entry != (
                {**expected, "state": "allocating"} if allocating else expected
            ):
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            metadata = path / ".queen-runtime.json"
            try:
                for directory in (path, runtime.codex_home):
                    if directory.is_symlink() or not directory.is_dir():
                        raise QueenRuntimeError("queen_runtime_home_invalid")
                    info = directory.stat()
                    if info.st_uid != uid or info.st_mode & 0o077:
                        raise QueenRuntimeError("queen_runtime_home_invalid")
                if _read_private_json(metadata, owner_uid=uid) != expected:
                    raise QueenRuntimeError("queen_runtime_metadata_mismatch")
                if source is not None:
                    self._resume_link(
                        runtime.codex_home, source, create=False, owner_uid=uid
                    )
            except (OSError, ValueError) as exc:
                raise QueenRuntimeError("queen_runtime_home_invalid") from exc
            existing = runtime
            if allocating:
                recovered = key, expected
        if recovered is not None:
            key, expected = recovered
            _fsync_directory(self.root)
            registry["homes"][key] = expected
            self._save_registry(registry)
        return existing

    def materialize(
        self,
        *,
        principal_id: str,
        repository_id: str,
        lease_id: str,
        fence: str,
        generation: int,
        resume_source: QueenResumeSource | None = None,
        profile_id: str | None = None,
    ) -> QueenRuntimeHome:
        """Return the lease's active home or atomically allocate its first one."""
        if not all(
            _valid_identifier(item)
            for item in (principal_id, repository_id, lease_id, fence)
        ):
            raise QueenRuntimeError("invalid_queen_runtime_binding")
        if profile_id is not None and not _valid_identifier(profile_id):
            raise QueenRuntimeError("invalid_queen_runtime_profile")
        if (
            isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation < 1
        ):
            raise QueenRuntimeError("invalid_queen_runtime_generation")
        with self._locked():
            _private_directory(self.root)
            registry = self._load_registry()
            existing = self._existing_home(
                registry,
                principal_id=principal_id,
                repository_id=repository_id,
                lease_id=lease_id,
                fence=fence,
                generation=generation,
                resume_source=resume_source,
                profile_id=profile_id,
                recover_allocation=True,
            )
            if existing is not None:
                return existing
            ordinal = registry["next_ordinal"]
            if ordinal > 999_999_999:
                raise QueenRuntimeError("queen_runtime_ordinal_exhausted")
            path = self.root / f"Queen{ordinal}"
            if path.exists() or path.is_symlink():
                raise QueenRuntimeError("queen_runtime_home_collision")
            runtime = QueenRuntimeHome(
                ordinal,
                principal_id,
                repository_id,
                lease_id,
                fence,
                generation,
                path,
                resume_source,
                profile_id,
            )
            registry["next_ordinal"] = ordinal + 1
            registry["homes"][str(ordinal)] = self._entry(runtime, state="allocating")
            self._save_registry(registry)
            staging = None
            published = False
            try:
                staging = Path(
                    tempfile.mkdtemp(prefix=".Queen-staging-", dir=self.root)
                )
                os.chmod(staging, 0o700)
                codex_home = staging / "codex-home"
                codex_home.mkdir(mode=0o700)
                if resume_source is not None:
                    self._resume_link(codex_home, resume_source, create=True)
                metadata = staging / ".queen-runtime.json"
                with metadata.open("x", encoding="utf-8") as handle:
                    os.fchmod(handle.fileno(), 0o600)
                    json.dump(
                        self._entry(runtime, state="active"), handle, sort_keys=True
                    )
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                _fsync_directory(staging)
                root_fd = os.open(
                    self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                try:
                    LocalFleetHomeV2Filesystem().rename_noreplace_at(
                        root_fd, staging.name, path.name
                    )
                    published = True
                    os.fsync(root_fd)
                finally:
                    os.close(root_fd)
                registry["homes"][str(ordinal)] = self._entry(runtime, state="active")
                self._save_registry(registry)
            except Exception as exc:
                if staging is not None and not published:
                    shutil.rmtree(staging, ignore_errors=True)
                if not published and _path_missing(path):
                    registry["homes"][str(ordinal)] = self._entry(
                        runtime, state="unpublished"
                    )
                    self._save_registry(registry)
                raise QueenRuntimeError("queen_runtime_materialization_failed") from exc
            return runtime

    def _prepared_entry(
        self,
        registry: dict[str, Any],
        lease_id: str,
    ) -> dict[str, Any] | None:
        selected = None
        for key, entry in registry["homes"].items():
            if not isinstance(entry, dict) or entry.get("lease_id") != lease_id:
                continue
            state = entry.get("state")
            if state not in {"active", "allocating"}:
                continue
            name = f"Queen{key}"
            if not _HOME_RE.fullmatch(name):
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            if state == "allocating" and _path_missing(self.root / name):
                continue
            if selected is not None:
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            selected = entry
        return selected

    def prepared_resume_profile(
        self,
        *,
        principal_id: str,
        repository_id: str,
        session_id: str,
    ) -> str | None:
        return self.prepared_home_profile(
            principal_id=principal_id,
            repository_id=repository_id,
            lease_id=f"resume-{session_id}",
        )

    def prepared_home_profile(
        self,
        *,
        principal_id: str,
        repository_id: str,
        lease_id: str,
    ) -> str | None:
        """Recover the registered account for a Hive-initiated retry."""
        entry = self._prepared_entry(self._load_registry(), lease_id)
        if entry is None:
            return None
        profile = entry.get("profile_id")
        if (
            entry.get("principal_id") != principal_id
            or entry.get("repository_id") != repository_id
            or not _valid_identifier(profile)
        ):
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        return profile

    def prepare_resume(
        self,
        *,
        principal_id: str,
        repository_id: str,
        fence: str,
        generation: int,
        resume_source: QueenResumeSource,
        profile_id: str,
    ) -> QueenRuntimeHome:
        """Reuse a bound Home after rechecking the same resume and account."""
        lease_id = f"resume-{resume_source.session_id}"
        with self._locked():
            registry = self._load_registry()
            entry = self._prepared_entry(registry, lease_id)
            if entry is not None:
                if (
                    not _valid_identifier(entry.get("fence"))
                    or type(entry.get("generation")) is not int
                ):
                    raise QueenRuntimeError("queen_runtime_registry_invalid")
                existing = self._existing_home(
                    registry,
                    principal_id=principal_id,
                    repository_id=repository_id,
                    lease_id=lease_id,
                    fence=entry["fence"],
                    generation=entry["generation"],
                    resume_source=resume_source,
                    profile_id=profile_id,
                    recover_allocation=True,
                )
                if existing is None:
                    raise QueenRuntimeError("queen_runtime_binding_mismatch")
                return existing
        return self.materialize(
            principal_id=principal_id,
            repository_id=repository_id,
            lease_id=lease_id,
            fence=fence,
            generation=generation,
            resume_source=resume_source,
            profile_id=profile_id,
        )

    def read_prepared_resume(
        self,
        home_name: str,
        *,
        principal_id: str,
        repository_id: str,
        resume_source: QueenResumeSource,
        profile_id: str,
        owner_uid: int,
    ) -> QueenRuntimeHome:
        return self._read_prepared_home(
            home_name,
            principal_id=principal_id,
            repository_id=repository_id,
            lease_id=f"resume-{resume_source.session_id}",
            resume_source=resume_source,
            profile_id=profile_id,
            owner_uid=owner_uid,
        )

    def read_prepared_start(
        self,
        home_name: str,
        *,
        principal_id: str,
        repository_id: str,
        start_id: str,
        profile_id: str,
        owner_uid: int,
    ) -> QueenRuntimeHome:
        if str(UUID(start_id)) != start_id:
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        return self._read_prepared_home(
            home_name,
            principal_id=principal_id,
            repository_id=repository_id,
            lease_id=f"start-{start_id}",
            resume_source=None,
            profile_id=profile_id,
            owner_uid=owner_uid,
        )

    def find_owned_resume(
        self,
        *,
        principal_id: str,
        repository_id: str,
        profile_id: str,
        session_id: str,
    ) -> tuple[QueenRuntimeHome, QueenResumeSource] | None:
        """Find a session created in this Queen's registered first-start Homes."""
        try:
            if str(UUID(session_id)) != session_id:
                raise ValueError("noncanonical session ID")
        except (TypeError, ValueError, AttributeError) as exc:
            raise QueenRuntimeError("queen_resume_session_invalid") from exc

        def candidates() -> dict[str, dict[str, Any]]:
            homes = {}
            for key, entry in self._load_registry()["homes"].items():
                if not isinstance(entry, dict):
                    raise QueenRuntimeError("queen_runtime_registry_invalid")
                lease_id = entry.get("lease_id")
                if (
                    entry.get("state") == "active"
                    and isinstance(lease_id, str)
                    and lease_id.startswith("start-")
                    and (entry.get("principal_id"), entry.get("repository_id"))
                    == (principal_id, repository_id)
                ):
                    homes[key] = entry
            return homes

        homes = candidates()
        match = None
        for key, entry in homes.items():
            home = self.read_prepared_start(
                f"Queen{key}",
                principal_id=principal_id,
                repository_id=repository_id,
                start_id=entry["lease_id"].removeprefix("start-"),
                profile_id=entry["profile_id"],
                owner_uid=os.geteuid(),
            )
            for source in _queen_resume_candidates(
                home.codex_home / "sessions", None, session_id
            ):
                if match is not None:
                    raise QueenRuntimeError("queen_resume_source_missing_or_ambiguous")
                if home.profile_id != profile_id:
                    raise QueenRuntimeError("queen_runtime_profile_mismatch")
                match = home, source
        if candidates() != homes:
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        return match

    def _read_prepared_home(
        self,
        home_name: str,
        *,
        principal_id: str,
        repository_id: str,
        lease_id: str,
        resume_source: QueenResumeSource | None,
        profile_id: str,
        owner_uid: int,
    ) -> QueenRuntimeHome:
        """Reopen the registered Home for the launch owner without creating state."""
        match = _HOME_RE.fullmatch(home_name)
        if match is None or os.geteuid() not in {0, owner_uid} or owner_uid <= 0:
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        for directory in (self.root, self.state_root):
            info = directory.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != owner_uid
                or info.st_mode & 0o077
            ):
                raise QueenRuntimeError("queen_runtime_home_invalid")
        registry = self._load_registry(owner_uid=owner_uid)
        key = match[1]
        entry = registry["homes"].get(key)
        if (
            not isinstance(entry, dict)
            or entry.get("state") != "active"
            or not _valid_identifier(entry.get("fence"))
            or type(entry.get("generation")) is not int
        ):
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        runtime = self._existing_home(
            registry,
            principal_id=principal_id,
            repository_id=repository_id,
            lease_id=lease_id,
            fence=entry["fence"],
            generation=entry["generation"],
            resume_source=resume_source,
            profile_id=profile_id,
            owner_uid=owner_uid,
        )
        if (
            runtime is None
            or runtime.path.name != home_name
            or self._load_registry(owner_uid=owner_uid)["homes"].get(key) != entry
        ):
            raise QueenRuntimeError("queen_runtime_binding_mismatch")
        return runtime

    @contextmanager
    def lease_access(
        self,
        runtime: QueenRuntimeHome,
        authority: CodexUsageCredentialAuthority,
        qualification: _OpenAIProfileQualificationInput,
        expected_binding: str,
    ) -> Iterator[QueenAccessLease]:
        """Lease the chosen profile's access to this registered Queen Home."""
        if runtime.profile_id is None or runtime.profile_id != qualification.profile_id:
            raise QueenRuntimeError("queen_runtime_profile_mismatch")
        with self._locked():
            registered = self._existing_home(
                self._load_registry(),
                principal_id=runtime.principal_id,
                repository_id=runtime.repository_id,
                lease_id=runtime.lease_id,
                fence=runtime.fence,
                generation=runtime.generation,
                resume_source=runtime.resume_source,
                profile_id=runtime.profile_id,
            )
            if registered != runtime:
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            home_fd = os.open(
                runtime.codex_home,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )
        try:
            info = os.fstat(home_fd)
            home = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
            with authority.lease_queen_access(
                qualification, expected_binding, home_fd, home
            ) as lease:
                yield lease
        finally:
            os.close(home_fd)

    def release(self, runtime: QueenRuntimeHome) -> dict[str, Any]:
        """Remove only a matching active home; preserve any mismatch for review."""
        with self._locked():
            registry = self._load_registry()
            entry = registry["homes"].get(str(runtime.ordinal))
            if not isinstance(entry, dict) or entry != self._entry(
                runtime, state="active"
            ):
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            if runtime.path.parent != self.root or not _HOME_RE.fullmatch(
                runtime.path.name
            ):
                raise QueenRuntimeError("queen_runtime_path_invalid")
            if self.root.is_symlink() or runtime.path.is_symlink():
                raise QueenRuntimeError("queen_runtime_path_invalid")
            try:
                metadata = _read_private_json(runtime.path / ".queen-runtime.json")
            except (OSError, QueenRuntimeError, TypeError, ValueError):
                metadata = None
            if metadata != self._entry(runtime, state="active"):
                registry["homes"][str(runtime.ordinal)] = self._entry(
                    runtime, state="quarantined"
                )
                self._save_registry(registry)
                return {
                    "released": False,
                    "quarantined": True,
                    "reason": "queen_runtime_metadata_mismatch",
                }
            try:
                releasable = self._home_has_no_outputs(runtime)
            except (OSError, QueenRuntimeError):
                releasable = False
            if not releasable:
                return {
                    "released": False,
                    "quarantined": False,
                    "reason": "queen_runtime_outputs_require_preservation",
                }
            # Ensure there is room for the longest outcome before deleting files.
            registry["homes"][str(runtime.ordinal)] = self._entry(
                runtime, state="quarantined"
            )
            self._registry_bytes(registry)
            try:
                self._remove_empty_home(runtime)
            except (OSError, QueenRuntimeError):
                self._save_registry(registry)
                return {
                    "released": False,
                    "quarantined": True,
                    "reason": "queen_runtime_cleanup_failed",
                }
            registry["homes"][str(runtime.ordinal)] = self._entry(
                runtime, state="released"
            )
            self._save_registry(registry)
            return {"released": True, "quarantined": False, "reason": None}

    def _home_has_no_outputs(self, runtime: QueenRuntimeHome) -> bool:
        codex_home = runtime.codex_home
        if (
            {item.name for item in runtime.path.iterdir()}
            != {"codex-home", ".queen-runtime.json"}
            or codex_home.is_symlink()
            or not codex_home.is_dir()
        ):
            return False
        source = runtime.resume_source
        if source is None:
            return not any(codex_home.iterdir())
        self._resume_link(codex_home, source, create=False)
        item = codex_home / "sessions" / source.relative_path
        while item != codex_home:
            if list(item.parent.iterdir()) != [item]:
                return False
            item = item.parent
        return True

    def _remove_empty_home(self, runtime: QueenRuntimeHome) -> None:
        codex_home = runtime.codex_home
        if (source := runtime.resume_source) is not None:
            self._resume_link(codex_home, source, create=False)
            link = codex_home / "sessions" / source.relative_path
            link.unlink()
            parent = link.parent
            while parent != codex_home:
                parent.rmdir()
                parent = parent.parent
        codex_home.rmdir()
        (runtime.path / ".queen-runtime.json").unlink()
        runtime.path.rmdir()


__all__ = [
    "DEFAULT_QUEEN_HOME_ROOT",
    "QueenRuntimeError",
    "QueenRuntimeHome",
    "QueenRuntimeHomeManager",
    "QueenResumeSource",
    "find_queen_resume_source",
]
