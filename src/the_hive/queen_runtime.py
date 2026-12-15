"""Lease-bound, temporary runtime homes for logical Hive Queens.

Queen identity and memory remain in the control plane.  This module only owns
the short-lived process home required by a real CLI runtime.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from typing import Any, Iterator


DEFAULT_QUEEN_HOME_ROOT = Path("/home/teladi/.codex-agents/Queens")
DEFAULT_STATE_ROOT = Path.home() / ".local/state/codex-master-mcp"
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
_HOME_RE = re.compile(r"^Queen([1-9][0-9]{0,8})$")


class QueenRuntimeError(RuntimeError):
    """A Queen runtime home cannot be safely materialized or cleaned."""


@dataclass(frozen=True, slots=True)
class QueenRuntimeHome:
    ordinal: int
    principal_id: str
    repository_id: str
    lease_id: str
    fence: str
    generation: int
    path: Path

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
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise QueenRuntimeError("queen_runtime_root_invalid")


def _validate_private_file(info: os.stat_result) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise QueenRuntimeError("queen_runtime_file_invalid")


def _read_private_json(path: Path) -> Any:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as handle:
        _validate_private_file(os.fstat(handle.fileno()))
        return json.load(handle)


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

    def _load_registry(self) -> dict[str, Any]:
        try:
            raw = _read_private_json(self._registry_path)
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

    def _save_registry(self, registry: dict[str, Any]) -> None:
        descriptor, name = tempfile.mkstemp(
            prefix=f".{self._registry_path.name}.", dir=self.state_root
        )
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(registry, handle, sort_keys=True, separators=(",", ":"))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self._registry_path)
            directory = os.open(self.state_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _entry(runtime: QueenRuntimeHome, *, state: str) -> dict[str, Any]:
        return {
            "state": state,
            "principal_id": runtime.principal_id,
            "repository_id": runtime.repository_id,
            "lease_id": runtime.lease_id,
            "fence": runtime.fence,
            "generation": runtime.generation,
            "home_name": runtime.path.name,
        }

    def _existing_home(
        self,
        registry: dict[str, Any],
        *,
        principal_id: str,
        repository_id: str,
        lease_id: str,
        fence: str,
        generation: int,
    ) -> QueenRuntimeHome | None:
        existing = None
        for key, entry in registry["homes"].items():
            if not isinstance(entry, dict):
                raise QueenRuntimeError("queen_runtime_registry_invalid")
            if entry.get("lease_id") != lease_id:
                continue
            if entry.get("state") == "released" and entry.get("generation") != generation:
                continue
            match = _HOME_RE.fullmatch(f"Queen{key}")
            if match is None or existing is not None:
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            path = self.root / match.group()
            runtime = QueenRuntimeHome(
                int(match[1]), principal_id, repository_id, lease_id, fence, generation, path
            )
            if entry != self._entry(runtime, state="active"):
                raise QueenRuntimeError("queen_runtime_binding_mismatch")
            metadata = path / ".queen-runtime.json"
            try:
                for directory in (path, runtime.codex_home):
                    if directory.is_symlink() or not directory.is_dir():
                        raise QueenRuntimeError("queen_runtime_home_invalid")
                    info = directory.stat()
                    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                        raise QueenRuntimeError("queen_runtime_home_invalid")
                if _read_private_json(metadata) != entry:
                    raise QueenRuntimeError("queen_runtime_metadata_mismatch")
            except (OSError, ValueError) as exc:
                raise QueenRuntimeError("queen_runtime_home_invalid") from exc
            existing = runtime
        return existing

    def materialize(
        self,
        *,
        principal_id: str,
        repository_id: str,
        lease_id: str,
        fence: str,
        generation: int,
    ) -> QueenRuntimeHome:
        """Return the lease's active home or atomically allocate its first one."""
        if not all(
            _valid_identifier(item)
            for item in (principal_id, repository_id, lease_id, fence)
        ):
            raise QueenRuntimeError("invalid_queen_runtime_binding")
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
                ordinal, principal_id, repository_id, lease_id, fence, generation, path
            )
            registry["next_ordinal"] = ordinal + 1
            registry["homes"][str(ordinal)] = self._entry(runtime, state="allocating")
            self._save_registry(registry)
            staging = Path(tempfile.mkdtemp(prefix=".Queen-staging-", dir=self.root))
            try:
                os.chmod(staging, 0o700)
                codex_home = staging / "codex-home"
                codex_home.mkdir(mode=0o700)
                metadata = staging / ".queen-runtime.json"
                metadata.write_text(
                    json.dumps(self._entry(runtime, state="active"), sort_keys=True)
                    + "\n",
                    encoding="utf-8",
                )
                os.chmod(metadata, 0o600)
                os.replace(staging, path)
                registry["homes"][str(ordinal)] = self._entry(runtime, state="active")
                self._save_registry(registry)
            except Exception as exc:
                registry["homes"][str(ordinal)] = self._entry(
                    runtime, state="quarantined"
                )
                self._save_registry(registry)
                if staging.exists():
                    shutil.rmtree(staging, ignore_errors=True)
                raise QueenRuntimeError("queen_runtime_materialization_failed") from exc
            return runtime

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
                shutil.rmtree(runtime.path)
            except OSError:
                registry["homes"][str(runtime.ordinal)] = self._entry(
                    runtime, state="quarantined"
                )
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


__all__ = [
    "DEFAULT_QUEEN_HOME_ROOT",
    "QueenRuntimeError",
    "QueenRuntimeHome",
    "QueenRuntimeHomeManager",
]
