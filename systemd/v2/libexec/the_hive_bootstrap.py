"""Verify the published V2 Python generation before importing the Hive."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
import re
import stat
from struct import Struct, error as StructError
from typing import Final, NoReturn
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo


PAYLOAD_PARENT: Final = "/usr/lib/the-hive-home-broker"
_POINTER = "current-v2"
_GENERATIONS = "generations"
_MANIFEST = "codex-master-control-release-v2.json"
_PYTHON_ARCHIVE = "codex-master-control-v2-python-runtime.zip"
_FAILURE = "the-hive V2 bootstrap verification failed"
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MEMBER_COMPONENT = re.compile(r"[a-zA-Z0-9_.@-]{1,255}", re.ASCII)
_ROLES = ("python_runtime", "root_helpers", "selinux_policy", "systemd_units")
_RUNTIME_POLICY_MEMBERS = {
    ("src", "the_hive", "markdown", "common.md"),
    ("src", "the_hive", "markdown", "runtime-migration-policy-v1.json"),
}
_ABI = {
    "broker_protocol": "CHPB/2",
    "system_bus_interface": "org.the_hive.HomeBrokerControl2",
    "system_bus_method": "StartDynamicTeamlead",
    "agent_unit_template": "the-hive-agent@.service",
    "launcher_path": "/usr/libexec/the-hive-agent-launcher",
}
_MANIFEST_LIMIT = 16 * 1024
_ARCHIVE_LIMIT = 32 * 1024 * 1024
_MEMBER_LIMIT = 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_END_RECORD = Struct("<4s4H2LH")
_CENTRAL_ENTRY = Struct("<4s6H3L5H2L")
_Owner = tuple[int, int]
_Tree = dict[tuple[str, ...], dict[str, bytes | None]]


class BootstrapV2Error(ValueError):
    """The active generation could not be verified."""


@dataclass(frozen=True, slots=True)
class VerifiedV2Generation:
    """The physical import root and canonical manifest for the fixed wrapper."""

    import_root: str
    manifest: bytes
    manifest_sha256: str
    payload_version: str
    python_archive_sha256: str


def _fail() -> NoReturn:
    raise BootstrapV2Error(_FAILURE) from None


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_ctime_ns,
        info.st_mtime_ns,
    )


@contextmanager
def _directory(
    parent: int | None, name: str, owner: _Owner, *, published: bool = False
) -> Iterator[int]:
    fd = None
    try:
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_uid, info.st_gid) != owner
            or mode & 0o7022
            or mode & 0o005 != 0o005
            or (published and mode != 0o755)
        ):
            _fail()
        # Ancestor directories can have unrelated changes, while a published
        # generation or payload directory must be immutable during this read.
        fields = slice(None) if published else slice(5)
        expected = _stamp(info)[fields]
        if (
            _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))[fields]
            != expected
        ):
            _fail()
        yield fd
        if (
            _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))[fields]
            != expected
        ):
            _fail()
    finally:
        if fd is not None:
            os.close(fd)


def _require_regular(info: os.stat_result, owner: _Owner, limit: int) -> None:
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o644
        or (info.st_uid, info.st_gid) != owner
        or info.st_nlink != 1
        or not 0 <= info.st_size <= limit
    ):
        _fail()


def _read_file(parent: int, name: str, owner: _Owner, limit: int) -> bytes:
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _require_regular(info, owner, limit)
    expected = _stamp(info)
    fd = None
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=parent)
        if _stamp(os.fstat(fd)) != expected:
            _fail()
        content = bytearray()
        while len(content) <= info.st_size:
            data = os.read(fd, min(65536, info.st_size + 1 - len(content)))
            if not data:
                break
            content.extend(data)
        if (
            len(content) != info.st_size
            or _stamp(os.fstat(fd)) != expected
            or _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != expected
        ):
            _fail()
        return bytes(content)
    finally:
        if fd is not None:
            os.close(fd)


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail()
        result[key] = value
    return result


def _manifest_fields(raw: bytes) -> tuple[str, str]:
    fields = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    if type(fields) is not dict or tuple(fields) != (
        "schema_version",
        "payload_version",
        "payloads",
        *_ABI,
    ):
        _fail()
    version = fields["payload_version"]
    roles = fields["payloads"]
    if (
        type(fields["schema_version"]) is not int
        or fields["schema_version"] != 2
        or type(version) is not str
        or not version
        or version.strip() != version
        or any(ord(char) < 32 for char in version)
        or type(roles) is not list
        or len(roles) != len(_ROLES)
        or any(
            type(fields[key]) is not str or fields[key] != value
            for key, value in _ABI.items()
        )
    ):
        _fail()
    # Match the release encoder's strict UTF-8 validation of the version.
    version.encode("utf-8")
    for role, expected in zip(roles, _ROLES, strict=True):
        if (
            type(role) is not dict
            or tuple(role) != ("role", "sha256")
            or type(role["role"]) is not str
            or role["role"] != expected
            or type(role["sha256"]) is not str
            or _SHA256.fullmatch(role["sha256"]) is None
        ):
            _fail()
    if (
        json.dumps(
            fields, ensure_ascii=True, allow_nan=False, separators=(",", ":")
        ).encode("ascii")
        + b"\n"
        != raw
    ):
        _fail()
    return version, roles[0]["sha256"]


def _central_count(raw: bytes) -> int:
    # Bound ZipFile's central-directory parsing before invoking it. ZIP64,
    # extra fields, comments, multiple disks and slack cannot be canonical.
    signature, disk, disk_start, here, count, size, offset, comment = (
        _END_RECORD.unpack_from(raw, len(raw) - _END_RECORD.size)
    )
    end = len(raw) - _END_RECORD.size
    if (
        signature != b"PK\x05\x06"
        or disk
        or disk_start
        or comment
        or not 1 <= here == count <= _MEMBER_LIMIT
        or size + offset != end
        or raw[-42:-38] == b"PK\x06\x07"
    ):
        _fail()
    for _ in range(count):
        fields = _CENTRAL_ENTRY.unpack_from(raw, offset)
        name_length, extra, comment, disk = fields[10:14]
        if (
            fields[0] != b"PK\x01\x02"
            or not 1 <= name_length <= 4095
            or extra
            or comment
            or disk
        ):
            _fail()
        offset += _CENTRAL_ENTRY.size + name_length
        if offset > end:
            _fail()
    if offset != end:
        _fail()
    return count


def _member_mode(parts: tuple[str, ...]) -> int:
    if len(parts) > 32 or any(
        _MEMBER_COMPONENT.fullmatch(part) is None or part in {".", ".."}
        for part in parts
    ):
        _fail()
    if parts in _RUNTIME_POLICY_MEMBERS or (
        len(parts) > 2
        and parts[:2] == ("src", "the_hive")
        and len(parts[-1]) > 3
        and parts[-1].endswith(".py")
        and "__pycache__" not in parts
    ):
        return 0o644
    if (
        len(parts) == 2
        and parts[0] == "bin"
        and parts[1].startswith("the-hive-")
        and len(parts[1]) > len("the-hive-")
        and "." not in parts[1]
    ):
        return 0o755
    _fail()


def _python_tree(raw: bytes) -> _Tree:
    count = _central_count(raw)
    check = BytesIO()
    tree: _Tree = {(): {}}
    with (
        ZipFile(BytesIO(raw), "r", allowZip64=False) as archive,
        ZipFile(check, "w", allowZip64=False) as canonical,
    ):
        entries = archive.infolist()
        names = tuple(member.filename for member in entries)
        if (
            len(names) != count
            or names != tuple(sorted(set(names)))
            or "bin/the-hive-home-broker" not in names
            or "src/the_hive/__init__.py" not in names
        ):
            _fail()
        payload_bytes = 0
        for member in entries:
            parts = tuple(member.filename.split("/"))
            mode = _member_mode(parts)
            payload_bytes += member.file_size
            if (
                member.compress_type != ZIP_STORED
                or member.file_size != member.compress_size
                or payload_bytes > len(raw)
                or (not member.file_size and mode == 0o755)
            ):
                _fail()
            data = archive.read(member)
            rebuilt = ZipInfo(member.filename, (1980, 1, 1, 0, 0, 0))
            rebuilt.create_system = 3
            rebuilt.external_attr = (stat.S_IFREG | mode) << 16
            canonical.writestr(rebuilt, data, compress_type=ZIP_STORED)
            if parts[0] == "src":
                parent: tuple[str, ...] = ()
                for name in parts[1:-1]:
                    if tree[parent].setdefault(name, None) is not None:
                        _fail()
                    parent += (name,)
                    tree.setdefault(parent, {})
                if parts[-1] in tree[parent]:
                    _fail()
                tree[parent][parts[-1]] = data
    if check.getvalue() != raw:
        _fail()
    return tree


def _verify_extracted(
    directory: int, tree: _Tree, parent: tuple[str, ...], owner: _Owner
) -> None:
    expected = tree[parent]
    missing = set(expected)
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.name not in missing:
                _fail()
            missing.remove(entry.name)
    if missing:
        _fail()
    for name, data in expected.items():
        if data is None:
            with _directory(directory, name, owner, published=True) as child:
                _verify_extracted(child, tree, (*parent, name), owner)
        elif _read_file(directory, name, owner, len(data)) != data:
            _fail()


def _read_pointer(base: int, owner: _Owner) -> tuple[str, tuple[int, ...]]:
    info = os.stat(_POINTER, dir_fd=base, follow_symlinks=False)
    if (
        not stat.S_ISLNK(info.st_mode)
        or (info.st_uid, info.st_gid) != owner
        or info.st_nlink != 1
    ):
        _fail()
    stamp = _stamp(info)
    path = os.readlink(_POINTER, dir_fd=base)
    directory, slash, digest = path.partition("/")
    if (
        directory != _GENERATIONS
        or not slash
        or _SHA256.fullmatch(digest) is None
        or _stamp(os.stat(_POINTER, dir_fd=base, follow_symlinks=False)) != stamp
    ):
        _fail()
    return digest, stamp


def _verify_generation(
    base: int, base_path: str, *, owner: _Owner
) -> VerifiedV2Generation:
    try:
        digest, pointer = _read_pointer(base, owner)
        with (
            _directory(base, _GENERATIONS, owner) as generations,
            _directory(generations, digest, owner, published=True) as generation,
        ):
            manifest = _read_file(generation, _MANIFEST, owner, _MANIFEST_LIMIT)
            if sha256(manifest).hexdigest() != digest:
                _fail()
            version, archive_digest = _manifest_fields(manifest)
            archive = _read_file(generation, _PYTHON_ARCHIVE, owner, _ARCHIVE_LIMIT)
            if sha256(archive).hexdigest() != archive_digest:
                _fail()
            tree = _python_tree(archive)
            with _directory(generation, "src", owner, published=True) as source:
                _verify_extracted(source, tree, (), owner)
        if _read_pointer(base, owner) != (digest, pointer):
            _fail()
        return VerifiedV2Generation(
            f"{base_path}/{_GENERATIONS}/{digest}/src",
            manifest,
            digest,
            version,
            archive_digest,
        )
    except (BadZipFile, OSError, ValueError, RuntimeError, StructError):
        _fail()


def verify_active_generation() -> VerifiedV2Generation:
    """Verify the fixed published root without changing Python import state.

    The install owner must preserve the digest-named generation while a
    wrapper uses this physical import root. The wrapper must use an isolated
    interpreter with bytecode writes disabled and import only from the
    verified root. This reader starts no process and performs no activation.
    """
    owner = (0, 0)
    try:
        with (
            _directory(None, "/", owner) as root,
            _directory(root, "usr", owner) as usr,
            _directory(usr, "lib", owner) as lib,
            _directory(lib, "the-hive-home-broker", owner) as base,
        ):
            return _verify_generation(base, PAYLOAD_PARENT, owner=owner)
    except OSError:
        _fail()
