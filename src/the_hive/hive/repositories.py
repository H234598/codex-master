"""Repository identity and path-isolation checks for Hive admissions."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
import ctypes
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from functools import lru_cache
import errno
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import threading
from types import MappingProxyType

from the_hive.hive.types import HiveValidationError, validate_identifier
from the_hive.storage_policy import StorageClass

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_BRANCH_RE = re.compile(r"[A-Za-z0-9._/-]{1,128}\Z")
_CONTROL_CODE_RE = re.compile(r"[\x00-\x1f]")
MAX_REMOTE_LENGTH = 512
MAX_GIT_OUTPUT = 64 * 1024
GIT_TIMEOUT_SECONDS = 5
_HIVE_DIRECTORY = ".hive"
_PROJECT_STORAGE_UNAVAILABLE = frozenset({
    "storage_root_unavailable", "storage_path_untrusted", "storage_common_git_changed",
})
_GIT_ENV = {
    "GIT_CONFIG_COUNT": "0",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": os.defpath,
}


class RepositoryError(ValueError):
    """Raised for an unknown or unsafe repository binding."""


class StorageCollection(str, Enum):
    WORKTREES = "worktrees"
    TEMPORARIES = "tmp"
    ARCHIVES = "archives"
    RESTORES = "restores"


def _validate_storage_root(path: Path) -> None:
    if (
        not isinstance(path, Path)
        or not path.is_absolute()
        or ".." in path.parts
        or path.anchor != "/"
        or _CONTROL_CODE_RE.search(str(path))
    ):
        raise RepositoryError("storage_root_invalid")


def _paths_overlap(one: Path, two: Path) -> bool:
    return one.is_relative_to(two) or two.is_relative_to(one)


def _open_directory(path: Path) -> int:
    """Walk from an open root without following symlink components."""
    _validate_storage_root(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    search_flags = flags | os.O_PATH
    parts = path.parts[1:]
    fd = os.open("/", search_flags if parts else flags)
    try:
        # Ancestors only need search permission. The returned directory must
        # remain readable for callers that inspect or enumerate its entries.
        for index, part in enumerate(parts, start=1):
            following = os.open(
                part, flags if index == len(parts) else search_flags, dir_fd=fd
            )
            previous, fd = fd, following
            os.close(previous)
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _check_storage_chain(path: Path, *, must_exist: bool) -> None:
    """Check existing directory components without resolving symlinks."""
    for item in reversed((path, *path.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if must_exist:
                raise RepositoryError("storage_root_unavailable") from None
            return
        except OSError:
            raise RepositoryError("storage_root_unavailable") from None
        sticky_system_parent = (
            item != path and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        )
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in {0, os.getuid()}
            or (info.st_mode & 0o022 and not sticky_system_parent)
            or not info.st_mode & 0o111
        ):
            raise RepositoryError("storage_path_untrusted")
        try:
            accessible = os.access(
                item, os.X_OK, effective_ids=True, follow_symlinks=False
            )
        except (OSError, NotImplementedError, TypeError, ValueError):
            raise RepositoryError("storage_path_untrusted") from None
        if not accessible:
            raise RepositoryError("storage_path_untrusted")


def _canonical_path(value: object) -> Path:
    if type(value) is str:
        return _canonical_path_text(value)
    if not isinstance(value, (str, Path)):
        raise RepositoryError("metadata_path_invalid")
    if str(Path(value)) != str(value):
        raise RepositoryError("metadata_path_invalid")
    return _canonical_path_text(str(value))


@lru_cache(maxsize=512)
def _canonical_path_text(value: str) -> Path:
    path = Path(value)
    if (
        path.anchor != "/"
        or str(path) != value
        or ".." in path.parts
        or _CONTROL_CODE_RE.search(value)
    ):
        raise RepositoryError("metadata_path_invalid")
    return path


def _path_field(value: object) -> None:
    if not isinstance(value, Path):
        raise RepositoryError("metadata_path_type_invalid")
    _canonical_path(value)


def _integer(value: object) -> int:
    if type(value) is not int or value < 0:
        raise RepositoryError("metadata_integer_invalid")
    return value


def _text(value: object) -> str:
    if type(value) is not str or not value or _CONTROL_CODE_RE.search(value):
        raise RepositoryError("metadata_text_invalid")
    return value


def _record(value: object, names: set[str]) -> dict:
    if type(value) is not dict or set(value) != names:
        raise RepositoryError("metadata_payload_invalid")
    return value


def _sequence(value: object) -> list:
    if type(value) is not list:
        raise RepositoryError("metadata_payload_invalid")
    return value


def _metadata_payload(value: object) -> object:
    if isinstance(value, Path):
        return str(value)
    if type(value) is RegisteredMetadata:
        return value.to_payload()
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _metadata_payload(getattr(value, field.name))
            for field in fields(value)
        }
    if type(value) is tuple:
        return [_metadata_payload(item) for item in value]
    return value


def _metadata_digest(value: object) -> str:
    raw = json.dumps(
        _metadata_payload(value), sort_keys=True, separators=(",", ":")
    ).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class NodeIdentity:
    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    acl_digest: str

    def __post_init__(self) -> None:
        for value in (self.device, self.inode, self.uid, self.gid, self.mode):
            _integer(value)
        if not self.inode or not _DIGEST_RE.fullmatch(_text(self.acl_digest)):
            raise RepositoryError("metadata_identity_invalid")

    @classmethod
    def from_payload(cls, value: object) -> NodeIdentity:
        data = _record(value, {field.name for field in fields(cls)})
        return cls(**data)


@lru_cache(maxsize=256)
def _acl_digest(observed: tuple[tuple[str, str], ...]) -> str:
    return _metadata_digest(observed)


def _acl_identity(fd: int) -> str:
    observations = []
    for name in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            observations.append((name, os.getxattr(fd, name).hex()))
        except OSError as error:
            if error.errno not in {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP}:
                raise RepositoryError("metadata_acl_unavailable") from None
            observations.append((name, f"absent_or_unsupported:{error.errno}"))
    # Observe both attributes on the held descriptor on every check. Only
    # reuse serialization for exactly the same bytes or kernel result.
    return _acl_digest(tuple(observations))


def _node_identity(info: os.stat_result, acl_digest: str) -> NodeIdentity:
    return NodeIdentity(
        info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, acl_digest
    )


def _fd_identity(fd: int) -> NodeIdentity:
    return _node_identity(os.fstat(fd), _acl_identity(fd))


def _mount_table() -> Mapping[int, tuple]:
    return _parse_mount_table(Path("/proc/thread-self/mountinfo").read_bytes())


_MOUNT_OBSERVATION: ContextVar[tuple[Mapping[int, tuple], set[int]] | None] = ContextVar(
    "repository-mount-observation", default=None
)


@contextmanager
def _hold_mount_observation():
    """Recheck the mount rows used by one read-only validation before it returns."""
    if _MOUNT_OBSERVATION.get() is not None:
        yield
        return
    try:
        namespace = os.stat("/proc/thread-self/ns/mnt")
        mounts = _mount_table()
    except (OSError, ValueError):
        raise RepositoryError("metadata_mount_unavailable") from None
    used = set()
    token = _MOUNT_OBSERVATION.set((mounts, used))
    try:
        yield
        try:
            current_namespace = os.stat("/proc/thread-self/ns/mnt")
            current_mounts = _mount_table()
        except (OSError, ValueError):
            raise RepositoryError("metadata_mount_unavailable") from None
        if not os.path.samestat(namespace, current_namespace) or any(
            mounts[mount_id] != current_mounts.get(mount_id) for mount_id in used
        ):
            raise RepositoryError("metadata_directory_changed")
    finally:
        _MOUNT_OBSERVATION.reset(token)


def _mount_row(mount_id: int) -> tuple:
    observation = _MOUNT_OBSERVATION.get()
    if observation is None:
        return _mount_table()[mount_id]
    mounts, used = observation
    row = mounts[mount_id]
    used.add(mount_id)
    return row


@lru_cache(maxsize=1)
def _parse_mount_table(snapshot: bytes) -> Mapping[int, tuple]:
    # Every caller reads mountinfo anew. Only parsing identical bytes is reused.
    result = {}
    for line in snapshot.splitlines():
        first, second = line.split(b" - ", 1)
        left, right = first.split(), second.split()
        if len(left) < 6 or len(right) < 3:
            raise ValueError("invalid_mountinfo")
        if (
            re.fullmatch(rb"[0-9]+", left[0]) is None
            or int(left[0]) == 0
            or re.fullmatch(rb"[0-9]+", left[1]) is None
            or re.fullmatch(rb"[0-9]+:[0-9]+", left[2]) is None
        ):
            raise ValueError("invalid_mountinfo_identity")

        def decode(value: bytes) -> str:
            if b"\x00" in value:
                raise ValueError("invalid_mountinfo_escape")
            if b"\\" not in value:
                return os.fsdecode(value)
            if re.search(rb"\\(?:000|(?![0-3][0-7]{2}))", value):
                raise ValueError("invalid_mountinfo_escape")
            decoded = re.sub(
                rb"\\([0-7]{3})", lambda match: bytes((int(match[1], 8),)), value
            )
            return os.fsdecode(decoded)

        decoded_left = tuple(decode(value) for value in left)
        decoded_right = tuple(decode(value) for value in right)
        # Kernel nsfs mount roots can be namespace handles, e.g. mnt:[id]
        # or net:[id]. Preserve those foreign rows without rewriting them.
        namespace_root = re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*:\[[0-9]+\]", decoded_left[3]
        )
        if not decoded_left[4].startswith("/") or (
            not decoded_left[3].startswith("/")
            and not (namespace_root and decoded_right[0] == "nsfs")
        ):
            raise ValueError("invalid_mountinfo_path")
        mount_id = int(left[0])
        if mount_id in result:
            raise ValueError("duplicate_mountinfo_id")
        options = tuple(decode(value) for value in left[5].split(b","))
        super_options = tuple(decode(value) for value in right[2].split(b","))
        result[mount_id] = (
            *decoded_left[:5],
            options,
            *decoded_right[:2],
            super_options,
        )
    return MappingProxyType(result)


@lru_cache(maxsize=1)
def _statx_function():
    # Reuse the libc binding. Each call still reads the live descriptor.
    try:
        statx = ctypes.CDLL(None, use_errno=True).statx
    except AttributeError:
        raise RepositoryError("metadata_mount_generation_unavailable") from None
    statx.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_void_p,
    ]
    statx.restype = ctypes.c_int
    return statx


def _unique_mount_id(fd: int) -> int:
    # Linux struct statx is 256 bytes; stx_mnt_id is at offset 144.
    # STATX_MNT_ID_UNIQUE prevents reuse of a transient mountinfo ID.
    if (
        sys.platform != "linux"
        or sys.byteorder != "little"
        or ctypes.sizeof(ctypes.c_void_p) != 8
    ):
        raise RepositoryError("metadata_mount_generation_unavailable")
    buffer = ctypes.create_string_buffer(256)
    if (
        _statx_function()(fd, b"", 0x1000 | 0x100, 0x4000, buffer) != 0
        or not int.from_bytes(buffer.raw[:4], "little") & 0x4000
    ):
        raise RepositoryError("metadata_mount_generation_unavailable")
    unique_id = int.from_bytes(buffer.raw[144:152], "little")
    if not unique_id:
        raise RepositoryError("metadata_mount_generation_unavailable")
    return unique_id


@dataclass(frozen=True, slots=True)
class MountIdentity:
    namespace_device: int
    namespace_inode: int
    boot_id: str
    unique_id: int
    mount_id: int
    parent_id: int
    device: str
    root: str
    mountpoint: Path
    filesystem: str
    source: str
    options: tuple[str, ...]
    super_options: tuple[str, ...]

    def __post_init__(self) -> None:
        for value in (
            self.namespace_device,
            self.namespace_inode,
            self.unique_id,
            self.mount_id,
            self.parent_id,
        ):
            _integer(value)
        if not self.unique_id or not self.mount_id:
            raise RepositoryError("metadata_mount_invalid")
        for value in (
            self.boot_id,
            self.device,
            self.root,
            self.filesystem,
            self.source,
        ):
            _text(value)
        _path_field(self.mountpoint)
        for values in (self.options, self.super_options):
            if type(values) is not tuple or any(type(v) is not str for v in values):
                raise RepositoryError("metadata_mount_invalid")
            for value in values:
                _text(value)

    @classmethod
    def from_payload(cls, value: object) -> MountIdentity:
        data = dict(_record(value, {field.name for field in fields(cls)}))
        data["mountpoint"] = _canonical_path(data["mountpoint"])
        for name in ("options", "super_options"):
            data[name] = tuple(_text(item) for item in _sequence(data[name]))
        return cls(**data)


@lru_cache(maxsize=256)
def _mount_identity_from_row(
    namespace_device: int,
    namespace_inode: int,
    boot_id: str,
    unique_id: int,
    mount_id: int,
    row: tuple,
) -> MountIdentity:
    # Only reuse validation of identical observations, never a descriptor read.
    _canonical_path(row[3])
    mountpoint = _canonical_path(row[4])
    return MountIdentity(
        namespace_device,
        namespace_inode,
        boot_id,
        unique_id,
        mount_id,
        int(row[1]),
        row[2],
        row[3],
        mountpoint,
        row[6],
        row[7],
        row[5],
        row[8],
    )


def _mount_identity(fd: int) -> MountIdentity:
    try:
        with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
            mount_id = next(
                int(line.split(b":", 1)[1])
                for line in info
                if line.startswith(b"mnt_id:")
            )
        row = _mount_row(mount_id)
        namespace = os.stat("/proc/thread-self/ns/mnt")
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as source:
            boot_id = source.read().strip()
        return _mount_identity_from_row(
            namespace.st_dev,
            namespace.st_ino,
            boot_id,
            _unique_mount_id(fd),
            mount_id,
            row,
        )
    except (OSError, ValueError, KeyError, StopIteration, IndexError):
        raise RepositoryError("metadata_mount_unavailable") from None


@dataclass(frozen=True, slots=True)
class MetadataDirectory:
    path: Path
    identity: NodeIdentity
    mount: MountIdentity

    def __post_init__(self) -> None:
        _path_field(self.path)
        if (
            type(self.identity) is not NodeIdentity
            or not stat.S_ISDIR(self.identity.mode)
            or type(self.mount) is not MountIdentity
        ):
            raise RepositoryError("metadata_directory_invalid")

    @classmethod
    def from_payload(cls, value: object) -> MetadataDirectory:
        data = _record(value, {"path", "identity", "mount"})
        return cls(
            _canonical_path(data["path"]),
            NodeIdentity.from_payload(data["identity"]),
            MountIdentity.from_payload(data["mount"]),
        )


@dataclass(frozen=True, slots=True)
class MetadataAlias:
    path: Path
    link_text: str
    identity: NodeIdentity
    link_ctime_ns: str

    def __post_init__(self) -> None:
        _path_field(self.path)
        _canonical_path(_text(self.link_text))
        if (
            type(self.link_ctime_ns) is not str
            or re.fullmatch(r"0|[1-9][0-9]*", self.link_ctime_ns) is None
        ):
            raise RepositoryError("metadata_alias_time_invalid")
        if type(self.identity) is not NodeIdentity or not stat.S_ISLNK(
            self.identity.mode
        ):
            raise RepositoryError("metadata_alias_invalid")

    @classmethod
    def from_payload(cls, value: object) -> MetadataAlias:
        data = _record(value, {"path", "link_text", "identity", "link_ctime_ns"})
        return cls(
            _canonical_path(data["path"]),
            _text(data["link_text"]),
            NodeIdentity.from_payload(data["identity"]),
            _text(data["link_ctime_ns"]),
        )


@dataclass(frozen=True, slots=True)
class MetadataVault:
    registration_id: str
    logical_root: Path
    physical_root: Path
    alias: MetadataAlias | None

    def __post_init__(self) -> None:
        _text(self.registration_id)
        _path_field(self.logical_root)
        _path_field(self.physical_root)
        if self.alias is None:
            if self.logical_root != self.physical_root:
                raise RepositoryError("metadata_alias_missing")
        elif (
            type(self.alias) is not MetadataAlias
            or self.alias.path != self.logical_root
            or self.alias.link_text != str(self.physical_root)
        ):
            raise RepositoryError("metadata_alias_invalid")

    @classmethod
    def from_payload(cls, value: object) -> MetadataVault:
        data = _record(
            value, {"registration_id", "logical_root", "physical_root", "alias"}
        )
        alias = (
            None if data["alias"] is None else MetadataAlias.from_payload(data["alias"])
        )
        return cls(
            _text(data["registration_id"]),
            _canonical_path(data["logical_root"]),
            _canonical_path(data["physical_root"]),
            alias,
        )


@dataclass(slots=True)
class _OpenedDirectory:
    path: Path
    fd: int | None
    identity: NodeIdentity
    mount: MountIdentity

    def revalidate(self) -> None:
        if self.fd is None:
            raise RepositoryError("storage_access_closed")
        if (
            _fd_identity(self.fd) != self.identity
            or _mount_identity(self.fd) != self.mount
        ):
            raise RepositoryError("storage_directory_changed")
        fresh = _open_data_directory(self.path)
        try:
            if fresh.identity != self.identity or fresh.mount != self.mount:
                raise RepositoryError("storage_directory_changed")
        except BaseException:
            try:
                fresh.close()
            except OSError:
                pass
            raise
        else:
            fresh.close()

    def close(self) -> None:
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


def _open_data_directory(path: Path) -> _OpenedDirectory:
    _validate_storage_root(path)
    _check_storage_chain(path, must_exist=True)
    try:
        fd = _open_directory(path)
    except OSError as error:
        reason = (
            "storage_root_unavailable"
            if error.errno == errno.ENOENT
            else "storage_path_untrusted"
        )
        raise RepositoryError(reason) from None
    try:
        identity = _fd_identity(fd)
        if (
            not stat.S_ISDIR(identity.mode)
            or identity.uid not in {0, os.getuid()}
            or identity.mode & 0o022
        ):
            raise RepositoryError("storage_path_untrusted")
        return _OpenedDirectory(path, fd, identity, _mount_identity(fd))
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _open_data_child(parent: _OpenedDirectory, name: str) -> _OpenedDirectory:
    if (
        type(name) is not str
        or name in {"", ".", ".."}
        or "/" in name
        or "\x00" in name
    ):
        raise RepositoryError("storage_path_untrusted")
    if parent.fd is None:
        raise RepositoryError("storage_access_closed")
    path = parent.path / name
    _check_storage_chain(path, must_exist=True)
    try:
        fd = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent.fd,
        )
    except OSError as error:
        reason = (
            "storage_root_unavailable"
            if error.errno == errno.ENOENT
            else "storage_path_untrusted"
        )
        raise RepositoryError(reason) from None
    try:
        identity = _fd_identity(fd)
        if (
            not stat.S_ISDIR(identity.mode)
            or identity.uid not in {0, os.getuid()}
            or identity.mode & 0o022
        ):
            raise RepositoryError("storage_path_untrusted")
        return _OpenedDirectory(path, fd, identity, _mount_identity(fd))
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


@dataclass(frozen=True, slots=True)
class MetadataDocumentation:
    registration_id: str
    logical_path: Path
    physical_path: Path

    def __post_init__(self) -> None:
        _text(self.registration_id)
        _path_field(self.logical_path)
        _path_field(self.physical_path)

    @classmethod
    def from_payload(cls, value: object) -> MetadataDocumentation:
        data = _record(value, {"registration_id", "logical_path", "physical_path"})
        return cls(
            _text(data["registration_id"]),
            _canonical_path(data["logical_path"]),
            _canonical_path(data["physical_path"]),
        )


def _documentation_binding(
    path: Path, vaults: tuple[MetadataVault, ...]
) -> MetadataDocumentation:
    candidates = [vault for vault in vaults if path.is_relative_to(vault.logical_root)]
    if not candidates:
        raise RepositoryError("storage_documentation_unregistered")
    vault = max(candidates, key=lambda value: len(value.logical_root.parts))
    return MetadataDocumentation(
        vault.registration_id,
        path,
        vault.physical_root / path.relative_to(vault.logical_root),
    )


def _required_metadata_paths(
    source: Path,
    vaults: tuple[MetadataVault, ...],
    documents: tuple[MetadataDocumentation, ...],
) -> set[Path]:
    paths = {source.parent}
    for vault in vaults:
        paths.add(vault.physical_root)
        paths.add(
            vault.logical_root.parent if vault.alias is not None else vault.logical_root
        )
    paths.update(document.physical_path for document in documents)
    return {parent for path in paths for parent in (path, *path.parents)}


@dataclass(frozen=True, slots=True)
class ProtectionOwnerReference:
    lineage_id: str
    revision: int

    def __post_init__(self) -> None:
        if not _DIGEST_RE.fullmatch(_text(self.lineage_id)) or not _integer(
            self.revision
        ):
            raise RepositoryError("vault_protection_generation_mismatch")

    @classmethod
    def from_payload(cls, value: object) -> ProtectionOwnerReference:
        return cls(**_record(value, {"lineage_id", "revision"}))


@dataclass(frozen=True, slots=True)
class HistoricalProtectionOrigin:
    """An immutable retained config assertion; it grants no registry authority."""

    kind: str
    source_config_path: Path
    source_raw_digest: str
    source_config_generation: str
    source_metadata_generation: str
    source_registry_path: Path
    source_projection_digest: str
    retained_vault: MetadataVault

    def __post_init__(self) -> None:
        if self.kind != "retained_configuration_record":
            raise RepositoryError("historical_origin_invalid")
        for path in (self.source_config_path, self.source_registry_path):
            _path_field(path)
        if re.fullmatch(r"[0-9a-f]{64}", _text(self.source_raw_digest)) is None:
            raise RepositoryError("historical_origin_invalid")
        for value in (
            self.source_config_generation,
            self.source_metadata_generation,
            self.source_projection_digest,
        ):
            if not _DIGEST_RE.fullmatch(_text(value)):
                raise RepositoryError("historical_origin_invalid")
        if type(self.retained_vault) is not MetadataVault:
            raise RepositoryError("historical_origin_invalid")

    @classmethod
    def from_payload(cls, value: object) -> HistoricalProtectionOrigin:
        data = dict(_record(value, {field.name for field in fields(cls)}))
        for name in ("source_config_path", "source_registry_path"):
            data[name] = _canonical_path(data[name])
        data["retained_vault"] = MetadataVault.from_payload(data["retained_vault"])
        return cls(**data)


@dataclass(frozen=True, slots=True)
class HistoricalPathBoundary:
    """Current deny-only boundary, separately bound from historical identity."""

    path: Path
    directories: tuple[MetadataDirectory, ...]
    alias: MetadataAlias | None
    first_missing_component: Path | None
    terminal_directory: MetadataDirectory | None

    def __post_init__(self) -> None:
        _path_field(self.path)
        if (
            type(self.directories) is not tuple
            or len(self.directories) > 4096
            or any(type(item) is not MetadataDirectory for item in self.directories)
            or sum(
                item is not None
                for item in (
                    self.alias,
                    self.first_missing_component,
                    self.terminal_directory,
                )
            )
            != 1
        ):
            raise RepositoryError("historical_boundary_invalid")
        endpoint = self.path
        if self.alias is not None:
            if type(self.alias) is not MetadataAlias or self.alias.path != self.path:
                raise RepositoryError("historical_boundary_invalid")
        elif self.first_missing_component is not None:
            _path_field(self.first_missing_component)
            endpoint = self.first_missing_component
            if endpoint == Path("/") or not self.path.is_relative_to(endpoint):
                raise RepositoryError("historical_boundary_invalid")
        elif (
            type(self.terminal_directory) is not MetadataDirectory
            or self.terminal_directory.path != self.path
        ):
            raise RepositoryError("historical_boundary_invalid")
        if tuple(item.path for item in self.directories) != tuple(
            reversed(endpoint.parents)
        ):
            raise RepositoryError("historical_boundary_parent_set_mismatch")

    @classmethod
    def from_payload(cls, value: object) -> HistoricalPathBoundary:
        data = _record(value, {field.name for field in fields(cls)})
        return cls(
            _canonical_path(data["path"]),
            tuple(
                MetadataDirectory.from_payload(item)
                for item in _sequence(data["directories"])
            ),
            None
            if data["alias"] is None
            else MetadataAlias.from_payload(data["alias"]),
            None
            if data["first_missing_component"] is None
            else _canonical_path(data["first_missing_component"]),
            None
            if data["terminal_directory"] is None
            else MetadataDirectory.from_payload(data["terminal_directory"]),
        )


@dataclass(frozen=True, slots=True)
class HistoricalVaultProtection:
    origin: HistoricalProtectionOrigin
    logical_boundary: HistoricalPathBoundary
    physical_boundary: HistoricalPathBoundary

    def __post_init__(self) -> None:
        if (
            type(self.origin) is not HistoricalProtectionOrigin
            or type(self.logical_boundary) is not HistoricalPathBoundary
            or type(self.physical_boundary) is not HistoricalPathBoundary
        ):
            raise RepositoryError("historical_protection_invalid")
        vault = self.origin.retained_vault
        if (
            self.logical_boundary.path != vault.logical_root
            or self.physical_boundary.path != vault.physical_root
            or self.physical_boundary.alias is not None
            or self.logical_boundary.alias is not None
            and (
                vault.alias is None
                or self.logical_boundary.alias.link_text != str(vault.physical_root)
            )
            or vault.alias is None
            and self.logical_boundary != self.physical_boundary
        ):
            raise RepositoryError("historical_protection_invalid")

    @property
    def order_key(self) -> tuple[str, str, str, str]:
        vault = self.origin.retained_vault
        return (
            self.origin.source_raw_digest,
            vault.registration_id,
            str(vault.logical_root),
            str(vault.physical_root),
        )

    @classmethod
    def from_payload(cls, value: object) -> HistoricalVaultProtection:
        data = _record(value, {"origin", "logical_boundary", "physical_boundary"})
        return cls(
            HistoricalProtectionOrigin.from_payload(data["origin"]),
            HistoricalPathBoundary.from_payload(data["logical_boundary"]),
            HistoricalPathBoundary.from_payload(data["physical_boundary"]),
        )


@dataclass(frozen=True, slots=True)
class RegisteredMetadata:
    """Protected observations from the original owner, never writable targets.

    Numeric identities are expectations of one qualification generation. They
    are not refreshed by path resolution. Only explicit owner requalification
    can produce a new value, which must be rebound in config/image attestation.
    """

    registry_source: Path
    registry_identity: NodeIdentity
    projection_digest: str
    owner_uid: int
    observer_gid: int
    observer_groups: tuple[int, ...]
    vaults: tuple[MetadataVault, ...]
    documentation: tuple[MetadataDocumentation, ...]
    directories: tuple[MetadataDirectory, ...]
    schema_version: int = 1
    historical_protections: tuple[HistoricalVaultProtection, ...] = ()
    protection_owner: ProtectionOwnerReference | None = None

    def __post_init__(self) -> None:
        _path_field(self.registry_source)
        if type(self.schema_version) is not int or self.schema_version not in {1, 2}:
            raise RepositoryError("metadata_version_invalid")
        if type(self.historical_protections) is not tuple:
            raise RepositoryError("historical_protection_invalid")
        if self.schema_version == 1:
            if self.historical_protections or self.protection_owner is not None:
                raise RepositoryError("metadata_version_invalid")
        else:
            if (
                not 1 <= len(self.historical_protections) <= 4096
                or any(
                    type(item) is not HistoricalVaultProtection
                    for item in self.historical_protections
                )
                or type(self.protection_owner) is not ProtectionOwnerReference
            ):
                raise RepositoryError("historical_protection_invalid")
            keys = tuple(item.order_key for item in self.historical_protections)
            if keys != tuple(sorted(set(keys))):
                raise RepositoryError("historical_protection_order_invalid")
            paths: dict[str, tuple[Path, Path]] = {}
            for item in self.historical_protections:
                vault = item.origin.retained_vault
                pair = (vault.logical_root, vault.physical_root)
                if paths.setdefault(vault.registration_id, pair) != pair:
                    raise RepositoryError("historical_protection_remapped")
        if type(self.registry_identity) is not NodeIdentity or not stat.S_ISREG(
            self.registry_identity.mode
        ):
            raise RepositoryError("metadata_registry_identity_invalid")
        for value in (self.owner_uid, self.observer_gid):
            _integer(value)
        if (
            self.registry_identity.uid != self.owner_uid
            or self.registry_identity.mode & 0o002
            or not _DIGEST_RE.fullmatch(_text(self.projection_digest))
        ):
            raise RepositoryError("metadata_registry_identity_invalid")
        if type(self.observer_groups) is not tuple or any(
            type(v) is not int or v < 0 for v in self.observer_groups
        ):
            raise RepositoryError("metadata_principal_invalid")
        if tuple(sorted(set(self.observer_groups))) != self.observer_groups:
            raise RepositoryError("metadata_principal_invalid")
        for values, kind in (
            (self.vaults, MetadataVault),
            (self.documentation, MetadataDocumentation),
            (self.directories, MetadataDirectory),
        ):
            if (
                type(values) is not tuple
                or not values
                or any(type(v) is not kind for v in values)
            ):
                raise RepositoryError("metadata_members_invalid")
        if len(self.vaults) > 256 or len(self.directories) > 4096:
            raise RepositoryError("metadata_members_invalid")
        if len({v.registration_id for v in self.vaults}) != len(self.vaults) or len(
            {v.logical_root for v in self.vaults}
        ) != len(self.vaults):
            raise RepositoryError("metadata_duplicate_registration")
        if len({d.logical_path for d in self.documentation}) != len(self.documentation):
            raise RepositoryError("metadata_duplicate_documentation")
        if len({d.path for d in self.directories}) != len(self.directories):
            raise RepositoryError("metadata_duplicate_directory")
        for document in self.documentation:
            if document != _documentation_binding(document.logical_path, self.vaults):
                raise RepositoryError("metadata_documentation_mismatch")
        if {d.path for d in self.directories} != _required_metadata_paths(
            self.registry_source, self.vaults, self.documentation
        ):
            raise RepositoryError("metadata_parent_set_mismatch")

    @property
    def generation(self) -> str:
        return _registered_metadata_generation(self)

    def to_payload(self) -> dict[str, object]:
        return {
            field.name: _metadata_payload(getattr(self, field.name))
            for field in fields(self)
            if self.schema_version == 2
            or field.name not in {"historical_protections", "protection_owner"}
        }

    @classmethod
    def from_payload(cls, value: object) -> RegisteredMetadata:
        names = {field.name for field in fields(cls)}
        if (
            type(value) is dict
            and type(value.get("schema_version")) is int
            and value["schema_version"] == 1
        ):
            names -= {"historical_protections", "protection_owner"}
        data = dict(_record(value, names))
        if data["schema_version"] == 2:
            data["historical_protections"] = tuple(
                HistoricalVaultProtection.from_payload(item)
                for item in _sequence(data["historical_protections"])
            )
            data["protection_owner"] = ProtectionOwnerReference.from_payload(
                data["protection_owner"]
            )
        data["registry_source"] = _canonical_path(data["registry_source"])
        data["registry_identity"] = NodeIdentity.from_payload(data["registry_identity"])
        data["observer_groups"] = tuple(
            _integer(item) for item in _sequence(data["observer_groups"])
        )
        for name, kind in (
            ("vaults", MetadataVault),
            ("documentation", MetadataDocumentation),
            ("directories", MetadataDirectory),
        ):
            data[name] = tuple(
                kind.from_payload(item) for item in _sequence(data[name])
            )
        return cls(**data)


@lru_cache(maxsize=16)
def _registered_metadata_generation(metadata: RegisteredMetadata) -> str:
    return _metadata_digest(metadata)


def _observe_metadata_directory(
    path: Path, owner_uid: int
) -> tuple[MetadataDirectory, int]:
    try:
        fd = _open_directory(path)
    except OSError:
        raise RepositoryError("metadata_directory_unavailable") from None
    try:
        identity = _fd_identity(fd)
        sticky_parent = identity.uid == 0 and bool(identity.mode & stat.S_ISVTX)
        if (
            identity.uid not in {0, owner_uid}
            or (identity.mode & 0o002 and not sticky_parent)
            or not os.access(".", os.X_OK, dir_fd=fd, effective_ids=True)
        ):
            raise RepositoryError("metadata_directory_unqualified")
        return MetadataDirectory(path, identity, _mount_identity(fd)), fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _observe_alias(
    path: Path, parent_fd: int, physical_root: Path, owner_uid: int
) -> MetadataAlias:
    try:
        before = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
        text = os.readlink(path.name, dir_fd=parent_fd)
        after = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        raise RepositoryError("metadata_alias_unavailable") from None
    acl = _metadata_digest("posix_acl_not_applicable_to_symlink")
    if (
        _node_identity(before, acl) != _node_identity(after, acl)
        or before.st_ctime_ns != after.st_ctime_ns
        or not stat.S_ISLNK(after.st_mode)
        or after.st_uid != owner_uid
        or text != str(physical_root)
    ):
        raise RepositoryError("metadata_alias_changed")
    return MetadataAlias(path, text, _node_identity(after, acl), str(after.st_ctime_ns))


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise RepositoryError("metadata_registry_duplicate_key")
        result[key] = value
    return result


def _read_original_registry(fd: int) -> tuple[tuple[str, Path], ...]:
    os.lseek(fd, 0, os.SEEK_SET)
    raw = bytearray()
    while chunk := os.read(fd, 65536):
        raw.extend(chunk)
        if len(raw) > 1048576:
            raise RepositoryError("metadata_registry_too_large")
    try:
        data = json.loads(raw, object_pairs_hook=_unique_json_object)
        vaults = data["vaults"]
        if type(vaults) is not dict or not vaults:
            raise RepositoryError("metadata_registry_invalid")
        result = tuple(
            sorted(
                (_text(key), _canonical_path(value["path"]))
                for key, value in vaults.items()
            )
        )
    except (ValueError, KeyError, TypeError):
        raise RepositoryError("metadata_registry_invalid") from None
    if len({path for _, path in result}) != len(result):
        raise RepositoryError("metadata_duplicate_registration")
    return result


class _PinnedMetadata:
    """Own no-follow handles for one immutable metadata observation."""

    def __init__(self, metadata: RegisteredMetadata, *, allow_absent_history: bool = False) -> None:
        self.metadata = metadata
        self.allow_absent_history = allow_absent_history
        self.directories: dict[Path, int] = {}
        self.source_fd: int | None = None
        self.history: _PinnedHistoricalBoundaries | None = None

    def open(self) -> _PinnedMetadata:
        if self.source_fd is not None or self.directories:
            raise RepositoryError("metadata_already_open")
        try:
            self.revalidate_principal()
            for expected in self.metadata.directories:
                observed, fd = _observe_metadata_directory(
                    expected.path, self.metadata.owner_uid
                )
                self.directories[expected.path] = fd
                if observed != expected:
                    raise RepositoryError("metadata_directory_changed")
            parent = self.directories[self.metadata.registry_source.parent]
            self.source_fd = os.open(
                self.metadata.registry_source.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent,
            )
            self.history = _PinnedHistoricalBoundaries(
                self.metadata, allow_absent=self.allow_absent_history
            ).open()
            self.revalidate_held()
            return self
        except BaseException as error:
            try:
                self.close()
            except OSError:
                pass
            if isinstance(error, OSError):
                raise RepositoryError("metadata_source_unavailable") from None
            raise

    def revalidate_principal(self) -> None:
        if (os.geteuid(), os.getegid(), tuple(sorted(os.getgroups()))) != (
            self.metadata.owner_uid,
            self.metadata.observer_gid,
            self.metadata.observer_groups,
        ):
            raise RepositoryError("metadata_principal_changed")

    def revalidate_held(self) -> None:
        self.revalidate_principal()
        if self.history is not None:
            self.history.revalidate_held()
        if (
            self.source_fd is None
            or _fd_identity(self.source_fd) != self.metadata.registry_identity
        ):
            raise RepositoryError("metadata_source_changed")
        projection = _read_original_registry(self.source_fd)
        if _metadata_digest(
            projection
        ) != self.metadata.projection_digest or projection != tuple(
            sorted(
                (vault.registration_id, vault.logical_root)
                for vault in self.metadata.vaults
            )
        ):
            raise RepositoryError("metadata_registration_changed")
        for expected in self.metadata.directories:
            fd = self.directories[expected.path]
            if (
                _fd_identity(fd) != expected.identity
                or _mount_identity(fd) != expected.mount
                or not os.access(".", os.X_OK, dir_fd=fd, effective_ids=True)
            ):
                raise RepositoryError("metadata_directory_changed")
        for vault in self.metadata.vaults:
            if vault.alias is not None:
                observed = _observe_alias(
                    vault.logical_root,
                    self.directories[vault.logical_root.parent],
                    vault.physical_root,
                    self.metadata.owner_uid,
                )
                if observed != vault.alias:
                    raise RepositoryError("metadata_alias_changed")

    def close(self) -> None:
        fds = ([] if self.source_fd is None else [self.source_fd]) + list(
            self.directories.values()
        )
        self.source_fd = None
        self.directories.clear()
        failure = None
        history, self.history = self.history, None
        if history is not None:
            try:
                history.close()
            except OSError as error:
                failure = error
        for fd in fds:
            try:
                os.close(fd)
            except OSError as error:
                if failure is None:
                    failure = error
        if failure is not None:
            raise failure


@dataclass(frozen=True, slots=True)
class MetadataStatus:
    registration_id: str
    logical_root: Path
    physical_root: Path
    available: bool
    qualified: bool
    reason_code: str


def _metadata_statuses(
    metadata: RegisteredMetadata, global_reason: str | None
) -> tuple[MetadataStatus, ...]:
    result = []
    expected = {item.path: item for item in metadata.directories}
    for vault in metadata.vaults:
        fd = None
        try:
            observed, fd = _observe_metadata_directory(
                vault.physical_root, metadata.owner_uid
            )
            if observed != expected[vault.physical_root]:
                raise RepositoryError("metadata_directory_changed")
            if vault.alias is not None:
                parent = _open_directory(vault.logical_root.parent)
                try:
                    if (
                        _observe_alias(
                            vault.logical_root,
                            parent,
                            vault.physical_root,
                            metadata.owner_uid,
                        )
                        != vault.alias
                    ):
                        raise RepositoryError("metadata_alias_changed")
                finally:
                    os.close(parent)
            result.append(
                MetadataStatus(
                    vault.registration_id,
                    vault.logical_root,
                    vault.physical_root,
                    True,
                    global_reason is None,
                    global_reason or "metadata_observed_protected",
                )
            )
        except (RepositoryError, OSError) as error:
            reason = (
                str(error)
                if isinstance(error, RepositoryError)
                else "metadata_unavailable"
            )
            result.append(
                MetadataStatus(
                    vault.registration_id,
                    vault.logical_root,
                    vault.physical_root,
                    False,
                    False,
                    reason,
                )
            )
        finally:
            if fd is not None:
                os.close(fd)
    return tuple(result)


@dataclass(frozen=True, slots=True)
class CommonGitIdentity:
    path: Path
    device: int
    inode: int

    def __post_init__(self) -> None:
        _path_field(self.path)
        _integer(self.device)
        if not _integer(self.inode):
            raise RepositoryError("storage_common_git_invalid")

    @property
    def key(self) -> str:
        return f"{self.path}\0{self.device}:{self.inode}"

    def to_payload(self) -> dict:
        return _metadata_payload(self)

    @classmethod
    def from_payload(cls, value: object) -> CommonGitIdentity:
        data = _record(value, {"path", "device", "inode"})
        return cls(
            _canonical_path(data["path"]),
            _integer(data["device"]),
            _integer(data["inode"]),
        )


@dataclass(frozen=True, slots=True)
class RepositoryBinding:
    repo_id: str
    remote_identity: str
    local_root: Path
    default_branch: str
    config_digest: str
    project_container: Path | None = None
    documentation_root: Path | None = None
    common_git_identity: CommonGitIdentity | None = None

    def __post_init__(self) -> None:
        try:
            validate_identifier(self.repo_id, field="repo")
        except HiveValidationError as exc:
            raise RepositoryError("invalid_repository_id") from exc
        if (
            not isinstance(self.remote_identity, str)
            or not 1 <= len(self.remote_identity) <= MAX_REMOTE_LENGTH
            or any(ord(char) < 32 for char in self.remote_identity)
        ):
            raise RepositoryError("invalid_remote_identity")
        if not isinstance(self.local_root, Path) or not self.local_root.is_absolute():
            raise RepositoryError("invalid_repository_root")
        if self.project_container is not None and (
            not isinstance(self.project_container, Path)
            or not self.project_container.is_absolute()
            or self.local_root != self.project_container / "repo"
        ):
            raise RepositoryError("invalid_repository_project_container")
        if not isinstance(self.default_branch, str) or not _BRANCH_RE.fullmatch(
            self.default_branch
        ):
            raise RepositoryError("invalid_default_branch")
        if not isinstance(self.config_digest, str) or not _DIGEST_RE.fullmatch(
            self.config_digest
        ):
            raise RepositoryError("invalid_repository_config_digest")
        for path in (self.project_container, self.documentation_root):
            if path is not None:
                _validate_storage_root(path)
        if (
            self.project_container is not None
            and self.local_root != self.project_container / "repo"
        ):
            raise RepositoryError("storage_repository_mismatch")
        if self.common_git_identity is not None and (
            type(self.common_git_identity) is not CommonGitIdentity
            or self.project_container is None
            or self.documentation_root is None
        ):
            raise RepositoryError("storage_common_git_invalid")


@dataclass(frozen=True, slots=True)
class RepositoryValidation:
    repo_id: str
    allowed: bool
    reason_code: str

    def public(self) -> dict[str, object]:
        return {
            "repo_id": self.repo_id,
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "root": "not_returned",
            "remote": "not_returned",
        }


def _directory_chain_is_real(path: Path) -> bool:
    current = path
    chain: list[Path] = []
    while True:
        chain.append(current)
        if current.parent == current:
            break
        current = current.parent
    for item in reversed(chain):
        try:
            stat_result = item.lstat()
        except OSError:
            return False
        if not item.is_dir() or (
            stat_result.st_mode & 0o022 and not stat_result.st_mode & stat.S_ISVTX
        ):
            return False
        if item.is_symlink():
            return False
    return True


def _normalize_remote(value: str) -> str:
    text = value.strip()
    if text.startswith("git@") and ":" in text:
        host, path = text[4:].split(":", 1)
        text = f"ssh://git@{host.lower()}/{path}"
    elif "://" in text:
        scheme, rest = text.split("://", 1)
        host, separator, path = rest.partition("/")
        text = f"{scheme.lower()}://{host.lower()}{separator}{path}"
    return text.rstrip("/").removesuffix(".git")


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


@dataclass(frozen=True, slots=True)
class StorageLocation:
    """Borrowed directory; it conveys no claim or mutation authority."""

    canonical_path: Path
    relative_parts: tuple[str, ...]
    generation: str
    _directory: _OpenedDirectory
    _access: StorageAccess

    def revalidate(self) -> None:
        self._access.revalidate()
        self._directory.revalidate()
        _check_storage_chain(self.canonical_path, must_exist=False)

    @property
    def dir_fd(self) -> int:
        self.revalidate()
        if self._directory.fd is None:
            raise RepositoryError("storage_access_closed")
        return self._directory.fd


class StorageAccess:
    def __init__(
        self,
        registry: RepositoryRegistry,
        repo_id: str,
        common_key: str,
        expected_generation: str | None,
    ) -> None:
        self._registry = registry
        self._binding = registry.get(repo_id)
        self._common_key = common_key
        self.generation = registry.storage_generation
        if expected_generation is not None and expected_generation != self.generation:
            raise RepositoryError("storage_generation_changed")
        self._protection_pin = None
        self._directories: list[_OpenedDirectory] = []
        self._repository_location: StorageLocation | None = None
        self._open = False
        self._used = False
        self._registered_borrow = False
        self._creator_thread = threading.get_ident()
        self._creator_pid = os.getpid()
        self._creator_thread_instance = threading.current_thread()
        self._execution_refs = 0
        self._close_requested = False

    def __enter__(self) -> StorageAccess:
        if self._used:
            raise RepositoryError("storage_access_closed")
        self._used = True
        metadata = self._registry._vault_metadata
        common = self._binding.common_git_identity
        if metadata is None or common is None:
            raise RepositoryError("metadata_access_unavailable")
        if self._common_key != common.key:
            raise RepositoryError("storage_common_git_changed")
        try:
            from the_hive.hive.state import HiveStateStore, lifecycle_source_scope

            self._registry._borrow_storage_access(self)
            self._registered_borrow = True
            with lifecycle_source_scope(self._registry._lifecycle_source_lifetime):
                self._protection_pin = HiveStateStore.open_vault_protection_checkpoint()
            _check_vault_protection_metadata(metadata, self._protection_pin)
            self._open = True
            self.revalidate()
            return self
        except BaseException:
            try:
                self.close()
            except BaseException:
                pass
            raise

    def __exit__(self, *args: object) -> None:
        try:
            self.close()
        except BaseException:
            if not args or args[0] is None:
                raise

    def close(self) -> None:
        self._registry._check_lifecycle_thread()
        if (self._registry._lifecycle_source_lifetime is not None
            and (self._creator_pid != os.getpid() or self._creator_thread != threading.get_ident()
                 or self._creator_thread_instance is not threading.current_thread())):
            raise RepositoryError("storage_access_close_owner_mismatch")
        with self._registry._borrow_guard:
            self._close_requested = True
            if self._execution_refs:
                return
            self._close_owned()

    def _retain_execution_borrow(self):
        with self._registry._borrow_guard:
            if (self._creator_pid != os.getpid() or self._creator_thread != threading.get_ident()
                or self._creator_thread_instance is not threading.current_thread() or self._close_requested):
                raise RepositoryError("storage_access_borrow_owner_mismatch")
            self.revalidate()
            self._execution_refs += 1

    def _release_execution_borrow(self):
        with self._registry._borrow_guard:
            if (self._creator_pid != os.getpid() or self._creator_thread != threading.get_ident()
                or self._creator_thread_instance is not threading.current_thread() or not self._execution_refs):
                raise RepositoryError("storage_access_borrow_owner_mismatch")
            self._execution_refs -= 1
            if not self._execution_refs and self._close_requested:
                self._close_owned()

    def _close_owned(self):
        self._open = False
        self._repository_location = None
        directories, self._directories = self._directories, []
        protection, self._protection_pin = getattr(self, "_protection_pin", None), None
        failure = None
        for item in [
            *directories,
            *([] if protection is None else [protection]),
        ]:
            try:
                item.close()
            except BaseException as error:
                if failure is None:
                    failure = error
        if self._registered_borrow:
            self._registered_borrow = False
            try:
                self._registry._release_storage_access(self)
            except BaseException as error:
                if failure is None:
                    failure = error
        if failure is not None:
            raise failure

    @_hold_mount_observation()
    def revalidate(self) -> None:
        if self._close_requested:
            from the_hive.hive.lifecycle_owner import _execution_borrow_allows

            if not _execution_borrow_allows(self):
                raise RepositoryError("storage_access_closed")
        if not self._open:
            raise RepositoryError("storage_access_closed")
        if self._protection_pin is None:
            raise RepositoryError("vault_protection_checkpoint_missing")
        _check_vault_protection_metadata(
            self._registry._vault_metadata, self._protection_pin
        )
        container = self._binding.project_container
        documentation = self._binding.documentation_root
        if container is None or documentation is None:
            raise RepositoryError("storage_mapping_missing")
        # The registry retains its protected metadata pins while this access
        # is borrowed. This check also reopens the current canonical paths.
        self._registry._check_storage_vaults(
            container, documentation, expected_generation=self.generation
        )
        self._registry._check_common_git(self._binding)
        for directory in self._directories:
            directory.revalidate()

    @property
    def project_container(self) -> Path:
        self.revalidate()
        if self._binding.project_container is None:
            raise RepositoryError("storage_mapping_missing")
        return self._binding.project_container

    def collection(self, collection: StorageCollection | str) -> StorageLocation:
        try:
            kind = StorageCollection(collection)
        except (TypeError, ValueError):
            raise RepositoryError("storage_collection_invalid") from None
        return self._location((_HIVE_DIRECTORY, kind.value))

    def location(
        self, storage_class: StorageClass | str, *, object_id: str | None = None
    ) -> StorageLocation:
        parts = self._registry._storage_parts(storage_class, object_id)
        if parts != ("repo",):
            return self._location(parts)
        if self._repository_location is None:
            self._repository_location = self._location(parts)
        else:
            self._repository_location.revalidate()
        return self._repository_location

    def codegraph_index(self) -> StorageLocation:
        return self._location(("repo", ".codegraph"))

    def _location(self, parts: tuple[str, ...]) -> StorageLocation:
        container = self.project_container
        candidate = container.joinpath(*parts)
        _check_storage_chain(candidate, must_exist=False)
        start = len(self._directories)
        try:
            current = _open_data_directory(container)
            self._directories.append(current)
            remaining: tuple[str, ...] = ()
            for index, part in enumerate(parts):
                try:
                    following = _open_data_child(current, part)
                except RepositoryError as error:
                    if str(error) != "storage_root_unavailable":
                        raise
                    remaining = parts[index:]
                    break
                self._directories.append(following)
                current = following
            self.revalidate()
            return StorageLocation(candidate, remaining, self.generation, current, self)
        except BaseException:
            acquired = self._directories[start:]
            del self._directories[start:]
            for directory in reversed(acquired):
                try:
                    directory.close()
                except OSError:
                    pass
            raise


@lru_cache(maxsize=32)
def _bound_storage_generation(
    config_generation: str | None,
    metadata: RegisteredMetadata | None,
    record_digest: str | None,
    root_values: tuple,
) -> str:
    # Cache serialization only. The caller still checks the held roots and lease.
    return _metadata_digest((config_generation, metadata, record_digest, root_values))


class RepositoryRegistry:
    """Immutable-in-memory registry with fresh read-only git validation."""

    def __init__(
        self,
        bindings: Iterable[RepositoryBinding],
        *,
        vault_roots: Iterable[Path] | None = None,
        vault_metadata: RegisteredMetadata | None = None,
        config_generation: str | None = None,
        allow_unavailable_projects: bool = False,
    ) -> None:
        self._metadata_pin: _PinnedMetadata | None = None
        self._protection_pin = None
        self._root_pins: dict[str, tuple[_OpenedDirectory, ...]] = {}
        self._unavailable_bindings: dict[str, str] = {}
        self._unavailable_witnessed_roots: dict[str, tuple] = {}
        self._closed = False
        self._close_requested = False
        self._storage_borrowers = set()
        self._owner_contexts = 0
        self._execution_borrowers = 0
        self._borrow_guard = threading.RLock()
        self._lifecycle_source_lifetime = None
        self._owns_lifecycle_source = False
        values = tuple(bindings)
        if len({item.repo_id for item in values}) != len(values):
            raise RepositoryError("duplicate_repository_id")
        self._bindings = {item.repo_id: item for item in values}
        self._vault_roots = None if vault_roots is None else tuple(vault_roots)
        self._vault_metadata = vault_metadata
        self._config_generation = config_generation
        self._allow_unavailable_projects = allow_unavailable_projects
        if vault_metadata is not None and (
            type(vault_metadata) is not RegisteredMetadata
            or vault_roots is not None
            or not isinstance(config_generation, str)
            or not _DIGEST_RE.fullmatch(config_generation)
        ):
            raise RepositoryError("metadata_owner_generation_missing")
        for root in self._vault_roots or ():
            _validate_storage_root(root)
        for binding in values:
            if binding.project_container is None:
                continue
            for other in values:
                if other.repo_id != binding.repo_id and _paths_overlap(
                    binding.project_container,
                    other.project_container or other.local_root,
                ):
                    raise RepositoryError("storage_project_overlap")
        if (
            vault_metadata is not None
            or self._vault_roots is not None
            or any(item.project_container is not None for item in values)
        ):
            from the_hive.hive.state import HiveStateStore

            try:
                self._protection_pin = HiveStateStore.open_vault_protection_checkpoint()
                self._lifecycle_source_lifetime = getattr(
                    self._protection_pin, "lifecycle_source", None
                )
                _check_vault_protection_metadata(vault_metadata, self._protection_pin)
            except BaseException:
                try:
                    self.close()
                except BaseException:
                    pass
                raise
        if vault_metadata is not None:
            try:
                self._metadata_pin = _PinnedMetadata(
                    vault_metadata, allow_absent_history=allow_unavailable_projects
                ).open()
                for binding in values:
                    if binding.project_container is None:
                        continue
                    if binding.documentation_root is None:
                        raise RepositoryError("storage_mapping_missing")
                    self._check_storage_vaults(
                        binding.project_container, binding.documentation_root
                    )
                    common = binding.common_git_identity
                    if common is None:
                        raise RepositoryError("storage_common_git_missing")
                    self._root_pins[binding.repo_id] = ()
                    try:
                        for path in (binding.project_container, binding.local_root, common.path):
                            pin = _open_data_directory(path)
                            self._root_pins[binding.repo_id] += (pin,)
                        self._check_common_git(binding)
                    except RepositoryError as error:
                        if not allow_unavailable_projects or str(error) not in _PROJECT_STORAGE_UNAVAILABLE:
                            raise
                        for pin in self._root_pins.pop(binding.repo_id):
                            pin.close()
                        self._unavailable_bindings[binding.repo_id] = str(error)
            except BaseException:
                try:
                    self.close()
                except BaseException:
                    pass
                raise

    def __enter__(self) -> RepositoryRegistry:
        self._borrow_owner_context()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        try:
            self._release_owner_context()
        except BaseException:
            if exc_type is None:
                raise

    @property
    def storage_generation(self) -> str:
        record_digest = (
            None if self._protection_pin is None else self._protection_pin.record_digest
        )
        return self._storage_generation(record_digest)

    def _storage_generation(self, record_digest: str | None) -> str:
        root_values = {
            key: tuple((pin.path, pin.identity, pin.mount) for pin in pins)
            for key, pins in self._root_pins.items()
        }
        if not self._unavailable_witnessed_roots:
            return _bound_storage_generation(
                self._config_generation,
                self._vault_metadata,
                record_digest,
                tuple(sorted(root_values.items())),
            )
        root_values.update(self._unavailable_witnessed_roots)
        return _metadata_digest(
            (
                self._config_generation,
                self._vault_metadata,
                record_digest,
                tuple(sorted(root_values.items())),
            )
        )

    def _check_lifecycle_thread(self):
        if self._lifecycle_source_lifetime is not None:
            self._lifecycle_source_lifetime.check_thread()

    def _borrow_owner_context(self):
        with self._borrow_guard:
            self._check_lifecycle_thread()
            if self._closed or self._close_requested:
                raise RepositoryError("repository_registry_closing")
            self._owner_contexts += 1

    def _release_owner_context(self, *, close=True):
        with self._borrow_guard:
            self._check_lifecycle_thread()
            if self._owner_contexts:
                self._owner_contexts -= 1
            if not self._owner_contexts:
                if close:
                    self.close()
                return True
            return False

    def _borrow_storage_access(self, access):
        with self._borrow_guard:
            self._check_lifecycle_thread()
            from the_hive.hive.lifecycle_owner import _execution_borrow_allows

            if self._closed or (self._close_requested and not _execution_borrow_allows(self)):
                raise RepositoryError("repository_registry_closing")
            self._storage_borrowers.add(access)

    def _release_storage_access(self, access):
        with self._borrow_guard:
            self._check_lifecycle_thread()
            self._storage_borrowers.discard(access)
            if (self._close_requested and not self._storage_borrowers
                and not self._owner_contexts and not self._execution_borrowers):
                self._close_owned()

    def _retain_execution_borrow(self):
        with self._borrow_guard:
            if self._lifecycle_source_lifetime is None:
                raise RepositoryError("lifecycle_source_unavailable")
            self._lifecycle_source_lifetime.check_owner_thread()
            if self._closed or self._close_requested:
                raise RepositoryError("repository_registry_closing")
            self._execution_borrowers += 1

    def _release_execution_borrow(self):
        with self._borrow_guard:
            self._lifecycle_source_lifetime.check_owner_thread()
            if not self._execution_borrowers:
                raise RepositoryError("repository_execution_borrow_missing")
            self._execution_borrowers -= 1
            if (self._close_requested and not self._storage_borrowers
                and not self._owner_contexts and not self._execution_borrowers):
                self._close_owned()

    def close(self) -> None:
        with self._borrow_guard:
            if self._lifecycle_source_lifetime is not None:
                self._lifecycle_source_lifetime.check_owner_thread()
            self._close_requested = True
            if (self._storage_borrowers or self._owner_contexts
                or self._execution_borrowers or self._closed):
                return
            self._close_owned()

    def _close_owned(self):
        self._closed = True
        metadata, self._metadata_pin = self._metadata_pin, None
        protection, self._protection_pin = self._protection_pin, None
        pins, self._root_pins = self._root_pins, {}
        owned = (
            ([] if metadata is None else [metadata])
            + [p for group in pins.values() for p in group]
            + ([] if protection is None else [protection])
        )
        failure = None
        for item in owned:
            try:
                item.close()
            except BaseException as error:
                if failure is None:
                    failure = error
        lifetime, self._lifecycle_source_lifetime = self._lifecycle_source_lifetime, None
        if lifetime is not None and self._owns_lifecycle_source:
            try:
                lifetime.close()
            except BaseException as error:
                if failure is None:
                    failure = error
        if failure is not None:
            raise failure

    def _check_metadata(self, *, expected_generation: str | None = None) -> None:
        if self._closed or self._metadata_pin is None or self._vault_metadata is None:
            raise RepositoryError("metadata_access_unavailable")
        if self._protection_pin is None:
            raise RepositoryError("vault_protection_checkpoint_missing")
        record_digest = _check_vault_protection_metadata(
            self._vault_metadata, self._protection_pin
        )
        if (
            expected_generation is not None
            and self._storage_generation(record_digest) != expected_generation
        ):
            raise RepositoryError("storage_generation_changed")
        fresh = _PinnedMetadata(
            self._vault_metadata, allow_absent_history=self._allow_unavailable_projects
        ).open()
        fresh.close()
        self._metadata_pin.revalidate_held()

    def _check_common_git(self, binding: RepositoryBinding) -> None:
        self._require_project_storage(binding.repo_id)
        common = binding.common_git_identity
        if common is None or binding.repo_id not in self._root_pins:
            raise RepositoryError("storage_common_git_missing")
        actual = self._git(
            binding.local_root,
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        )
        if actual != str(common.path):
            raise RepositoryError("storage_common_git_changed")
        for pin in self._root_pins[binding.repo_id]:
            pin.revalidate()
        identity = self._root_pins[binding.repo_id][-1].identity
        if (identity.device, identity.inode) != (common.device, common.inode):
            raise RepositoryError("storage_common_git_changed")

    def _require_project_storage(self, repo_id: str) -> None:
        if repo_id in self._unavailable_bindings:
            raise RepositoryError("repository_root_unavailable")

    def storage_access(
        self,
        repo_id: str,
        *,
        common_git_identity: str,
        expected_generation: str | None = None,
    ) -> StorageAccess:
        self._require_project_storage(repo_id)
        return StorageAccess(self, repo_id, common_git_identity, expected_generation)

    def metadata_status(self) -> tuple[MetadataStatus, ...]:
        metadata = self._vault_metadata
        if metadata is None:
            return ()
        try:
            self._check_metadata()
            reason = None
        except RepositoryError as error:
            reason = str(error)
        return _metadata_statuses(metadata, reason)

    @staticmethod
    def _storage_parts(
        storage_class: StorageClass | str, object_id: str | None
    ) -> tuple[str, ...]:
        try:
            kind = StorageClass(storage_class)
        except (ValueError, TypeError):
            raise RepositoryError("storage_class_invalid") from None
        if not kind.requires_object_id:
            if object_id is not None:
                raise RepositoryError("storage_object_id_unexpected")
            return (
                ("repo",) if kind is StorageClass.REPO else (_HIVE_DIRECTORY, "cache")
            )
        if not isinstance(object_id, str):
            raise RepositoryError("storage_object_id_invalid")
        try:
            validate_identifier(object_id, field="storage_object")
        except HiveValidationError:
            raise RepositoryError("storage_object_id_invalid") from None
        if kind in {StorageClass.TMP_DISK, StorageClass.TMP_RAM}:
            return (_HIVE_DIRECTORY, "tmp", object_id, kind.value.split("/")[1])
        return (_HIVE_DIRECTORY, kind.value, object_id)

    def _check_storage_vaults(
        self, container: Path, documentation: Path, *, expected_generation: str | None = None
    ) -> None:
        if self._protection_pin is None:
            raise RepositoryError("vault_protection_checkpoint_missing")
        if self._vault_metadata is not None:
            for item in self._vault_metadata.historical_protections:
                if any(
                    _paths_overlap(container, root)
                    for root in (
                        item.origin.retained_vault.logical_root,
                        item.origin.retained_vault.physical_root,
                    )
                ):
                    raise RepositoryError("storage_vault_overlap")
            for vault in self._vault_metadata.vaults:
                if any(
                    _paths_overlap(container, root)
                    for root in (vault.logical_root, vault.physical_root)
                ):
                    raise RepositoryError("storage_vault_overlap")
            if documentation not in {
                doc.logical_path for doc in self._vault_metadata.documentation
            }:
                raise RepositoryError("storage_documentation_unregistered")
            self._check_metadata(expected_generation=expected_generation)
            return
        _check_vault_protection_metadata(self._vault_metadata, self._protection_pin)
        roots = self._vault_roots or ()
        for root in roots:
            if _paths_overlap(container, root):
                raise RepositoryError("storage_vault_overlap")
            _check_storage_chain(root, must_exist=True)
        if not any(documentation.is_relative_to(root) for root in roots):
            raise RepositoryError("storage_documentation_unregistered")
        _check_storage_chain(documentation, must_exist=True)

    def resolve_storage_path(
        self,
        repo_id: str,
        storage_class: StorageClass | str,
        *,
        object_id: str | None = None,
    ) -> Path:
        """Check a registered storage path without granting mutation authority."""
        binding = self.get(repo_id)
        self._require_project_storage(repo_id)
        container = binding.project_container
        documentation = binding.documentation_root
        if container is None or documentation is None:
            raise RepositoryError("storage_mapping_missing")
        if self._vault_roots is None and self._vault_metadata is None:
            raise RepositoryError("storage_vaults_unconfigured")
        candidate = container.joinpath(*self._storage_parts(storage_class, object_id))
        self._check_storage_vaults(container, documentation)
        _check_storage_chain(container, must_exist=True)
        _check_storage_chain(binding.local_root, must_exist=True)
        _check_storage_chain(candidate, must_exist=False)
        if self._vault_metadata is not None:
            self._check_common_git(binding)
        return candidate

    def get(self, repo_id: str) -> RepositoryBinding:
        try:
            validate_identifier(repo_id, field="repo")
            return self._bindings[repo_id]
        except (HiveValidationError, KeyError) as exc:
            raise RepositoryError("unknown_repository") from exc

    def validate(self, repo_id: str) -> RepositoryValidation:
        binding = self.get(repo_id)
        if repo_id in self._unavailable_bindings:
            return RepositoryValidation(repo_id, False, self._unavailable_bindings[repo_id])
        root = binding.local_root
        try:
            root_stat = root.lstat()
            resolved_root = root.resolve(strict=True)
        except (OSError, RuntimeError):
            return RepositoryValidation(repo_id, False, "repository_root_unavailable")
        if root_stat.st_mode & 0o022 or root.is_symlink() or not root.is_dir():
            return RepositoryValidation(repo_id, False, "repository_root_untrusted")
        if not _directory_chain_is_real(root):
            return RepositoryValidation(repo_id, False, "repository_parent_untrusted")
        if resolved_root != root:
            return RepositoryValidation(repo_id, False, "repository_root_changed")
        top_level = self._git(root, "rev-parse", "--show-toplevel")
        if top_level is None:
            return RepositoryValidation(repo_id, False, "repository_git_unavailable")
        try:
            if Path(top_level).resolve(strict=True) != root:
                return RepositoryValidation(repo_id, False, "repository_root_mismatch")
        except (OSError, RuntimeError):
            return RepositoryValidation(repo_id, False, "repository_root_changed")
        remote = self._git(root, "config", "--get", "remote.origin.url")
        if remote is None or _normalize_remote(remote) != _normalize_remote(
            binding.remote_identity
        ):
            return RepositoryValidation(repo_id, False, "repository_remote_mismatch")
        branch = self._git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
        if branch != binding.default_branch:
            return RepositoryValidation(repo_id, False, "repository_branch_mismatch")
        commit = self._git(
            root,
            "rev-parse",
            "--verify",
            "--quiet",
            f"refs/heads/{binding.default_branch}^{{commit}}",
        )
        if commit is None:
            return RepositoryValidation(repo_id, False, "repository_commit_unavailable")
        if (
            self._git(root, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
            != commit
        ):
            return RepositoryValidation(repo_id, False, "repository_branch_mismatch")
        return RepositoryValidation(repo_id, True, "repository_verified")

    def resolve_path(self, repo_id: str, value: str) -> Path:
        binding = self.get(repo_id)
        self._require_project_storage(repo_id)
        if (
            not isinstance(value, str)
            or not value
            or "\\" in value
            or value.startswith(("/", "~"))
            or "://" in value
            or any(part in {"", ".", ".."} for part in value.split("/"))
        ):
            raise RepositoryError("repository_path_escape")
        try:
            root = binding.local_root.resolve(strict=True)
            candidate = (root / value).resolve(strict=False)
            candidate.relative_to(root)
        except (OSError, RuntimeError, ValueError):
            raise RepositoryError("repository_path_escape") from None
        return candidate

    def public_status(self, repo_id: str) -> dict[str, object]:
        return self.validate(repo_id).public()

    def scope_digest(self, repo_id: str, mode: str, paths: Iterable[str]) -> str:
        """Return the canonical digest used to bind an admission scope."""

        if mode not in {"read", "write"}:
            raise RepositoryError("invalid_scope_mode")
        canonical = tuple(
            sorted(
                os.fspath(
                    self.resolve_path(repo_id, value).relative_to(
                        self.get(repo_id).local_root.resolve(strict=True)
                    )
                )
                for value in paths
            )
        )
        if not canonical:
            raise RepositoryError("invalid_scope_paths")
        payload = f"{repo_id}\0{mode}\0" + "\0".join(canonical)
        return f"sha256:{hashlib.sha256(payload.encode('utf-8')).hexdigest()}"

    @staticmethod
    def config_digest(payload: bytes) -> str:
        if not isinstance(payload, bytes):
            raise RepositoryError("invalid_repository_config")
        return f"sha256:{hashlib.sha256(payload).hexdigest()}"

    @staticmethod
    def _git(root: Path, *args: str) -> str | None:
        process: subprocess.Popen[bytes] | None = None
        selector: selectors.BaseSelector | None = None
        try:
            process = subprocess.Popen(
                ["git", "-C", os.fspath(root), *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env=_GIT_ENV,
                start_new_session=True,
            )
            if process.stdout is None:
                return None
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            chunks: list[bytes] = []
            output_size = 0
            deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _terminate_process_group(process)
                    return None
                events = selector.select(remaining)
                if not events:
                    _terminate_process_group(process)
                    return None
                for key, _ in events:
                    chunk = os.read(
                        key.fd, min(65536, MAX_GIT_OUTPUT + 1 - output_size)
                    )
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output_size += len(chunk)
                    if output_size > MAX_GIT_OUTPUT:
                        _terminate_process_group(process)
                        return None
                    chunks.append(chunk)
            try:
                returncode = process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                _terminate_process_group(process)
                return None
            if returncode != 0:
                return None
            try:
                output = b"".join(chunks).decode("utf-8")
            except UnicodeError:
                return None
        except (OSError, subprocess.SubprocessError):
            if process is not None:
                _terminate_process_group(process)
            return None
        finally:
            if selector is not None:
                selector.close()
            if process is not None and process.stdout is not None:
                process.stdout.close()
        value = output.strip()
        return value or None


__all__ = [
    "RepositoryBinding",
    "RepositoryError",
    "RepositoryRegistry",
    "RepositoryValidation",
]


def _close_historical_descriptors(descriptors: Iterable[int]) -> None:
    """Attempt each detached descriptor once without replacing an active error."""
    active_error = sys.exception()
    failure = None
    for fd in dict.fromkeys(descriptors):
        try:
            os.close(fd)
        except OSError as error:
            if failure is None:
                failure = error
    if failure is not None and active_error is None:
        raise failure


def _observe_historical_boundary(
    path: Path, owner_uid: int, *, alias_target: Path | None = None
) -> tuple[HistoricalPathBoundary, dict[Path, int]]:
    """Observe exact no-follow parents, including a qualified first ENOENT."""
    _path_field(path)
    opened: dict[Path, int] = {}
    observations: list[MetadataDirectory] = []
    try:
        current = Path("/")
        observed, fd = _observe_metadata_directory(current, owner_uid)
        opened[current] = fd
        if path == current:
            return HistoricalPathBoundary(path, (), None, None, observed), opened
        observations.append(observed)
        for part in path.parts[1:]:
            parent = current
            current /= part
            try:
                info = os.stat(part, dir_fd=opened[parent], follow_symlinks=False)
            except FileNotFoundError:
                return HistoricalPathBoundary(
                    path, tuple(observations), None, current, None
                ), opened
            if stat.S_ISLNK(info.st_mode):
                if current != path or alias_target is None:
                    raise RepositoryError("historical_boundary_changed")
                alias = _observe_alias(path, opened[parent], alias_target, owner_uid)
                return HistoricalPathBoundary(
                    path, tuple(observations), alias, None, None
                ), opened
            if not stat.S_ISDIR(info.st_mode):
                raise RepositoryError("historical_boundary_changed")
            observed, fd = _observe_metadata_directory(current, owner_uid)
            opened[current] = fd
            if _node_identity(info, observed.identity.acl_digest) != observed.identity:
                raise RepositoryError("historical_boundary_changed")
            if current == path:
                return HistoricalPathBoundary(
                    path, tuple(observations), None, None, observed
                ), opened
            observations.append(observed)
        raise RepositoryError("historical_boundary_unavailable")
    except BaseException as error:
        descriptors = tuple(opened.values())
        opened.clear()
        _close_historical_descriptors(descriptors)
        if isinstance(error, OSError):
            raise RepositoryError("historical_boundary_unavailable") from error
        if isinstance(error, RepositoryError) and not str(error).startswith(
            "historical_"
        ):
            reason = (
                "historical_boundary_changed"
                if str(error) == "metadata_alias_changed"
                else "historical_boundary_unavailable"
            )
            raise RepositoryError(reason) from error
        raise


class MetadataQualificationError(RepositoryError):
    def __init__(
        self, reason: str, registrations: tuple[tuple[str, Path], ...]
    ) -> None:
        super().__init__(reason)
        self.registrations = registrations


def qualify_registered_metadata(
    registry_source: Path,
    *,
    aliases: dict[Path, Path],
    documentation_roots: tuple[Path, ...],
) -> RegisteredMetadata:
    """Explicit owner qualification from the real original registration.

    This read-only operation creates expectations for a new config generation,
    not storage authority. An operator inventory JSON is not an input format.
    No caller or resolver invokes this to refresh an existing generation.
    """
    source = _canonical_path(registry_source)
    owner = os.geteuid()
    parent = _open_directory(source.parent)
    source_fd = None
    opened: list[int] = []
    projection: tuple[tuple[str, Path], ...] = ()
    try:
        source_fd = os.open(
            source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
        )
        identity = _fd_identity(source_fd)
        if (
            not stat.S_ISREG(identity.mode)
            or identity.uid != owner
            or identity.mode & 0o002
        ):
            raise RepositoryError("metadata_registry_unqualified")
        projection = _read_original_registry(source_fd)
        if set(aliases) - {path for _, path in projection}:
            raise RepositoryError("metadata_alias_unregistered")
        vaults = []
        for registration_id, logical in projection:
            physical = _canonical_path(aliases.get(logical, logical))
            alias = None
            if logical in aliases:
                fd = _open_directory(logical.parent)
                try:
                    alias = _observe_alias(logical, fd, physical, owner)
                finally:
                    os.close(fd)
            vaults.append(MetadataVault(registration_id, logical, physical, alias))
        values = tuple(vaults)
        documents = tuple(
            _documentation_binding(_canonical_path(path), values)
            for path in documentation_roots
        )
        directories = []
        for path in sorted(
            _required_metadata_paths(source, values, documents), key=str
        ):
            observed, fd = _observe_metadata_directory(path, owner)
            opened.append(fd)
            directories.append(observed)
        result = RegisteredMetadata(
            source,
            identity,
            _metadata_digest(projection),
            owner,
            os.getegid(),
            tuple(sorted(os.getgroups())),
            values,
            documents,
            tuple(directories),
        )
        pinned = _PinnedMetadata(result).open()
        pinned.close()
        return result
    except RepositoryError as error:
        raise MetadataQualificationError(str(error), projection) from None
    except OSError:
        raise MetadataQualificationError(
            "metadata_qualification_unavailable", projection
        ) from None
    finally:
        descriptors = [*opened, *([] if source_fd is None else [source_fd]), parent]
        opened.clear()
        _close_historical_descriptors(descriptors)


class _PinnedHistoricalBoundaries:
    def __init__(self, metadata: RegisteredMetadata, *, allow_absent: bool = False) -> None:
        self.metadata = metadata
        self.allow_absent = allow_absent
        self.boundaries: list[
            tuple[HistoricalPathBoundary, Path | None, dict[Path, int]]
        ] = []

    def open(self) -> _PinnedHistoricalBoundaries:
        try:
            for item in self.metadata.historical_protections:
                for expected, target in (
                    (
                        item.logical_boundary,
                        item.origin.retained_vault.physical_root
                        if item.origin.retained_vault.alias is not None
                        else None,
                    ),
                    (item.physical_boundary, None),
                ):
                    actual, opened = _observe_historical_boundary(
                        expected.path, self.metadata.owner_uid, alias_target=target
                    )
                    self.boundaries.append((actual, target, opened))
                    if actual != expected and not self._qualified_absence(expected, actual):
                        raise RepositoryError("historical_boundary_changed")
            self.revalidate_held()
            return self
        except BaseException:
            self.close()
            raise

    def _qualified_absence(
        self, expected: HistoricalPathBoundary, actual: HistoricalPathBoundary
    ) -> bool:
        """Keep the registered deny path while its previously pinned suffix is absent."""
        missing = actual.first_missing_component
        present_count = len(actual.directories)
        expected_paths = expected.directories + (
            (expected.terminal_directory,) if expected.terminal_directory is not None else ()
        )
        return (
            self.allow_absent
            and expected.terminal_directory is not None
            and actual.path == expected.path
            and missing is not None
            and present_count < len(expected_paths)
            and missing == expected_paths[present_count].path
            and actual.directories == expected_paths[:present_count]
        )

    def revalidate_held(self) -> None:
        try:
            for expected, target, opened in self.boundaries:
                directories = expected.directories + (
                    (expected.terminal_directory,)
                    if expected.terminal_directory is not None
                    else ()
                )
                for directory in directories:
                    fd = opened[directory.path]
                    if (
                        _fd_identity(fd) != directory.identity
                        or _mount_identity(fd) != directory.mount
                        or not os.access(".", os.X_OK, dir_fd=fd, effective_ids=True)
                    ):
                        raise RepositoryError("historical_boundary_changed")
                if expected.alias is not None:
                    if (
                        target is None
                        or _observe_alias(
                            expected.path,
                            opened[expected.path.parent],
                            target,
                            self.metadata.owner_uid,
                        )
                        != expected.alias
                    ):
                        raise RepositoryError("historical_boundary_changed")
                if expected.first_missing_component is not None:
                    missing = expected.first_missing_component
                    try:
                        os.stat(
                            missing.name,
                            dir_fd=opened[missing.parent],
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        pass
                    else:
                        raise RepositoryError("historical_boundary_changed")
                actual, fresh = _observe_historical_boundary(
                    expected.path, self.metadata.owner_uid, alias_target=target
                )
                try:
                    if actual != expected:
                        raise RepositoryError("historical_boundary_changed")
                finally:
                    descriptors = tuple(fresh.values())
                    fresh.clear()
                    _close_historical_descriptors(descriptors)
        except OSError as error:
            raise RepositoryError("historical_boundary_unavailable") from error

    def close(self) -> None:
        boundaries, self.boundaries = self.boundaries, []
        descriptors = []
        for _expected, _target, opened in boundaries:
            descriptors.extend(opened.values())
            opened.clear()
        _close_historical_descriptors(descriptors)


@lru_cache(maxsize=2)
def _decode_accepted_vault_metadata(encoded_config: str) -> RegisteredMetadata | None:
    from the_hive.hive.config import _protection_config

    return _protection_config(base64.b64decode(encoded_config, validate=True)).vault_metadata


def _check_vault_protection_metadata(metadata, lease) -> str:
    """Compare common protection to the independently opened owner record."""
    # Revalidate the live lease every time. Only reuse the parse of identical bytes.
    encoded_config, record_digest = lease.read_accepted_config_binding()
    previous = _decode_accepted_vault_metadata(encoded_config)
    if (
        type(metadata) is not RegisteredMetadata
        or metadata.schema_version != 2
        or previous is None
    ):
        raise RepositoryError("vault_protection_history_mismatch")
    if metadata.protection_owner != previous.protection_owner:
        raise RepositoryError("vault_protection_generation_mismatch")
    if metadata.historical_protections != previous.historical_protections:
        raise RepositoryError("vault_protection_history_mismatch")
    for name in (
        "registry_source",
        "registry_identity",
        "projection_digest",
        "owner_uid",
        "observer_gid",
        "observer_groups",
        "vaults",
    ):
        if getattr(metadata, name) != getattr(previous, name):
            raise RepositoryError("vault_protection_history_mismatch")
    required = _required_metadata_paths(previous.registry_source, previous.vaults, ())
    if {item.path: item for item in metadata.directories if item.path in required} != {
        item.path: item for item in previous.directories if item.path in required
    }:
        raise RepositoryError("vault_protection_history_mismatch")
    return record_digest
