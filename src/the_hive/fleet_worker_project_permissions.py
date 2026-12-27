"""Prepare recoverable metadata for one isolated Worker worktree."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass, replace
import errno
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
from secrets import token_hex
import stat
import struct

from the_hive.fleet_home_broker_protocol import DirectoryIdentity, agent_unit_name_for_mcs
from the_hive.fleet_home_v2_cutover import FleetHomeV2CutoverError, LocalFleetHomeV2Filesystem
from the_hive.hive.repositories import StorageLocation
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.native_original import worker_project_write_labels
from the_hive.runtime_process import WorkerServiceScopeIdentity
from the_hive.worker_spawn_ledger import WorkerPermissionReceipt
from the_hive.worktree_lifecycle import UseLease, WorkerUseCompletion, WorktreeLifecycleStore


_ACL = "system.posix_acl_access"
_LABEL = "security.selinux"
_ACL_VERSION = b"\x02\x00\x00\x00"
_ACL_ENTRY = struct.Struct("<HHI")
_NO_ID = 0xFFFFFFFF
_USER_OBJ, _USER, _GROUP_OBJ, _GROUP, _MASK, _OTHER = 1, 2, 4, 8, 16, 32
_DIRECTORY = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_RECEIPT_NAME = "worker-project-permissions.json"


class WorkerProjectPermissionError(ValueError):
    """The isolated tree could not be prepared with the approved permissions."""


@dataclass(frozen=True, slots=True)
class WorkerProjectPermission:
    path: PurePosixPath
    identity: tuple[int, int]
    original_mode: int
    original_label: bytes
    original_acl: bytes | None
    label: bytes
    acl: bytes | None
    mode: int
    birth_ns: int | None = None
    owner: tuple[int, int] | None = None
    inode_generation: int | None = None


def _birth_ns(fd: int) -> int | None:
    # Linux statx exposes an inode creation timestamp at stx_btime, offset 80.
    # Inode numbers alone can be reused after a Worker deletes a file.
    buffer = ctypes.create_string_buffer(256)
    try:
        statx = ctypes.CDLL(None, use_errno=True).statx
    except AttributeError:
        return None
    statx.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)
    statx.restype = ctypes.c_int
    mask = 0x0800  # STATX_BTIME
    flags = 0x1000 | 0x100  # AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW
    if statx(fd, b"", flags, mask, buffer) != 0 or not struct.unpack_from("=I", buffer)[0] & mask:
        return None
    seconds, nanos = struct.unpack_from("=qI", buffer, 80)
    return seconds * 1_000_000_000 + nanos


def _inode_generation(fd: int) -> int | None:
    # FS_IOC_GETVERSION is _IOR('v', 1, long) on the supported Linux hosts.
    # Ext4 can recycle both an inode number and its creation timestamp.
    size = ctypes.sizeof(ctypes.c_long)
    request = 0x80000000 | (size << 16) | (ord("v") << 8) | 1
    try:
        value = fcntl.ioctl(fd, request, b"\0" * size)
    except OSError as error:
        if error.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EBADF):
            return None
        raise
    return struct.unpack_from("=I", value)[0]


def _receipt_location(location: StorageLocation, lease: UseLease) -> int:
    work = location.canonical_path.parent.parent
    if (
        location.relative_parts
        or location.canonical_path.parent.name != "artifacts"
        or work.name != ".hive"
        or not lease.binding.canonical_source_path.is_relative_to(work / "worktrees")
    ):
        raise WorkerProjectPermissionError("worker_project_receipt_location_unverified")
    return location.dir_fd


def _receipt_scope(lease: UseLease, mcs_pair: str, *, version: int) -> dict[str, object]:
    agent_unit_name_for_mcs(mcs_pair)
    return {
        "version": version,
        "assignment": lease.assignment_id,
        "principal": lease.principal_id,
        "session": lease.session_id,
        "worktree": str(lease.binding.canonical_source_path),
        "device": lease.binding.device,
        "inode": lease.binding.inode,
        "mount": lease.binding.mount_id,
        "repository": lease.binding.repository_id,
        "boot": lease.owner_process.boot_id,
        "lease": lease.lease_id,
        "revision": lease.revision,
        "fence": lease.fence,
        "mcs": mcs_pair,
    }


def _receipt_bytes(
    lease: UseLease, mcs_pair: str, plan: tuple[WorkerProjectPermission, ...],
) -> bytes:
    if not plan or plan[0].path.parts or plan[0].identity != (lease.binding.device, lease.binding.inode):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")
    stamped = {entry.owner is not None for entry in plan}
    if len(stamped) != 1:
        raise WorkerProjectPermissionError("worker_project_receipt_unverified")
    version = 2 if True in stamped else 1
    rows = [
        [
            str(entry.path), *entry.identity, entry.original_mode, entry.original_label.hex(),
            entry.original_acl.hex() if entry.original_acl is not None else None,
            entry.label.hex(), entry.acl.hex() if entry.acl is not None else None, entry.mode,
            *([entry.birth_ns, list(entry.owner), entry.inode_generation] if entry.owner is not None else ()),
        ]
        for entry in plan
    ]
    return json.dumps(
        {"scope": _receipt_scope(lease, mcs_pair, version=version), "plan": rows},
        sort_keys=True, separators=(",", ":"),
    ).encode() + b"\n"


def _read_receipt(directory: int, receipt: WorkerPermissionReceipt | None) -> bytes:
    if receipt is not None and type(receipt) is not WorkerPermissionReceipt:
        raise WorkerProjectPermissionError("worker_project_receipt_unverified")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(_RECEIPT_NAME, flags, dir_fd=directory), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            info.st_mode != (stat.S_IFREG | 0o600)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or not 1 <= info.st_size <= MAX_HIVE_STATE_BYTES
            or (receipt is not None and info.st_size != receipt.size)
        ):
            raise WorkerProjectPermissionError("worker_project_receipt_unverified")
        raw = stream.read(info.st_size + 1)
        if len(raw) != info.st_size or (receipt is not None and sha256(raw).hexdigest() != receipt.sha256):
            raise WorkerProjectPermissionError("worker_project_receipt_unverified")
        return raw


def persist_worker_permission_plan(
    location: StorageLocation, lease: UseLease, mcs_pair: str, plan: tuple[WorkerProjectPermission, ...],
) -> WorkerPermissionReceipt:
    """Durably publish the original metadata before authorizing any changes."""
    directory = _receipt_location(location, lease)
    data = _receipt_bytes(lease, mcs_pair, plan)
    receipt = WorkerPermissionReceipt(sha256(data).hexdigest(), len(data))
    stage = ".worker-project-permissions-" + token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(stage, flags, 0o600, dir_fd=directory), "wb") as stream:
        own = os.fstat(stream.fileno())
        published = False
        try:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            location.revalidate()
            try:
                LocalFleetHomeV2Filesystem().rename_noreplace_at(directory, stage, _RECEIPT_NAME)
                published = True
            except FleetHomeV2CutoverError as error:
                if str(error) != "fleet_home_v2_cutover_collision":
                    raise
            _read_receipt(directory, receipt)
            os.fsync(directory)
        finally:
            if not published:
                try:
                    staged = os.stat(stage, dir_fd=directory, follow_symlinks=False)
                    if (staged.st_dev, staged.st_ino) == (own.st_dev, own.st_ino):
                        os.unlink(stage, dir_fd=directory)
                except FileNotFoundError:
                    pass
    return receipt


def existing_worker_permission_receipt(
    location: StorageLocation, lease: UseLease, mcs_pair: str, broker_gid: int,
) -> WorkerPermissionReceipt | None:
    directory = _receipt_location(location, lease)
    try:
        raw = _read_receipt(directory, None)
    except FileNotFoundError:
        return None
    plan = _decode_worker_permission_plan(raw, lease, mcs_pair)
    write_labels = worker_project_write_labels(mcs_pair)
    for entry in plan:
        if entry.label in write_labels:
            acl = entry.acl or b""
            body = acl[len(_ACL_VERSION):]
            if (
                not acl.startswith(_ACL_VERSION) or len(body) % _ACL_ENTRY.size
                or not any(tag == _GROUP and gid == broker_gid and rights & 6 == 6
                           for tag, rights, gid in _ACL_ENTRY.iter_unpack(body))
            ):
                raise WorkerProjectPermissionError("worker_project_receipt_unverified")
    return WorkerPermissionReceipt(sha256(raw).hexdigest(), len(raw))


def load_worker_permission_plan(
    location: StorageLocation, lease: UseLease, mcs_pair: str, receipt: WorkerPermissionReceipt,
) -> tuple[WorkerProjectPermission, ...]:
    """Recover only the durable plan pinned by the owner for this Worker use."""
    directory = _receipt_location(location, lease)
    raw = _read_receipt(directory, receipt)
    return _decode_worker_permission_plan(raw, lease, mcs_pair)


def _decode_worker_permission_plan(
    raw: bytes, lease: UseLease, mcs_pair: str,
) -> tuple[WorkerProjectPermission, ...]:
    document = json.loads(raw)
    version = document["scope"].get("version")
    if type(version) is not int or version not in (1, 2) or document["scope"] != _receipt_scope(lease, mcs_pair, version=version):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")
    plan = tuple(
        WorkerProjectPermission(
            PurePosixPath(path), (device, inode), original_mode, bytes.fromhex(original_label),
            bytes.fromhex(original_acl) if original_acl is not None else None,
            bytes.fromhex(label), bytes.fromhex(acl) if acl is not None else None, mode,
            extra[0] if extra else None, tuple(extra[1]) if extra else None,
            extra[2] if extra else None,
        )
        for path, device, inode, original_mode, original_label, original_acl, label, acl, mode, *extra in document["plan"]
    )
    if _receipt_bytes(lease, mcs_pair, plan) != raw:
        raise WorkerProjectPermissionError("worker_project_receipt_unverified")
    return plan


def _verified_worker_source(
    raw: bytes, lease: UseLease, mcs_pair: str, receipt: WorkerPermissionReceipt, source: int,
) -> tuple[DirectoryIdentity, tuple[WorkerProjectPermission, ...]]:
    if (
        type(raw) is not bytes
        or type(lease) is not UseLease
        or type(receipt) is not WorkerPermissionReceipt
        or len(raw) != receipt.size
        or sha256(raw).hexdigest() != receipt.sha256
        or lease.runtime_process is not None
        or lease.runtime_scope is not None
    ):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")
    plan = _decode_worker_permission_plan(raw, lease, mcs_pair)
    root = plan[0]
    info = os.fstat(source)
    if (
        root.birth_ns is None or root.inode_generation is None or root.owner is None
        or not stat.S_ISDIR(info.st_mode)
        or not _matches_permission_inode(source, info, root)
        or LocalFleetHomeV2Filesystem.mount_id(source) != lease.binding.mount_id
        or Path(f"/proc/self/fd/{source}").readlink() != lease.binding.canonical_source_path
        or Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip() != lease.owner_process.boot_id
    ):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")
    return DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode), plan


def require_prepared_worker_source(
    raw: bytes, lease: UseLease, mcs_pair: str, receipt: WorkerPermissionReceipt, source: int,
) -> DirectoryIdentity:
    """Revalidate the granted permission plan against the borrowed, relabelled source."""
    identity, plan = _verified_worker_source(raw, lease, mcs_pair, receipt, source)
    root = plan[0]
    if (
        os.getxattr(source, _LABEL).rstrip(b"\0") != root.label
        or stat.S_IMODE(identity.mode) != root.mode
        or _read_acl(source) != root.acl
    ):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")
    return identity


def apply_worker_permission_receipt(
    location: StorageLocation, lease: UseLease, mcs_pair: str, receipt: WorkerPermissionReceipt,
    source: int, *, restore: bool = False,
) -> bytes:
    """Apply only the plan pinned by the owner to this boot and this borrowed worktree."""
    raw = _read_receipt(_receipt_location(location, lease), receipt)
    plan = _decode_worker_permission_plan(raw, lease, mcs_pair)
    found = os.fstat(source)
    if (
        (found.st_dev, found.st_ino) != (lease.binding.device, lease.binding.inode)
        or LocalFleetHomeV2Filesystem.mount_id(source) != lease.binding.mount_id
        or Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip() != lease.owner_process.boot_id
    ):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")
    apply_worker_project_permissions(source, plan, restore=restore)
    return raw


def _read_acl(fd: int) -> bytes | None:
    try:
        return os.getxattr(fd, _ACL)
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        return None


def _broker_acl(previous: bytes | None, mode: int, broker_gid: int, permissions: int) -> tuple[bytes, int]:
    base = {
        (_USER_OBJ, _NO_ID): (mode >> 6) & 7,
        (_GROUP_OBJ, _NO_ID): (mode >> 3) & 7,
        (_OTHER, _NO_ID): mode & 7,
    }
    if previous is not None:
        if previous[:4] != _ACL_VERSION or (len(previous) - 4) % _ACL_ENTRY.size:
            raise WorkerProjectPermissionError("worker_project_acl_invalid")
        entries = list(_ACL_ENTRY.iter_unpack(previous[4:]))
        for tag, access, identifier in entries:
            if (
                tag not in {_USER_OBJ, _USER, _GROUP_OBJ, _GROUP, _MASK, _OTHER}
                or not 0 <= access <= 7
                or (identifier != _NO_ID) != (tag in {_USER, _GROUP})
            ):
                raise WorkerProjectPermissionError("worker_project_acl_invalid")
        original = {(tag, identifier): access for tag, access, identifier in entries}
        if len(original) != len(entries) or not base.keys() <= original.keys():
            raise WorkerProjectPermissionError("worker_project_acl_invalid")
        old_mask = original.pop((_MASK, _NO_ID), 7)
        base = {
            entry: access & old_mask if entry[0] in {_USER, _GROUP_OBJ, _GROUP} else access
            for entry, access in original.items()
        }
    base[(_GROUP, broker_gid)] = permissions
    mask = 0
    for (tag, _identifier), access in base.items():
        if tag in {_USER, _GROUP_OBJ, _GROUP}:
            mask |= access
    base[(_MASK, _NO_ID)] = mask
    acl = _ACL_VERSION + b"".join(
        _ACL_ENTRY.pack(tag, access, identifier) for (tag, identifier), access in sorted(base.items())
    )
    return acl, (stat.S_IMODE(mode) & ~0o070) | (mask << 3)


@contextmanager
def _open_node(root: int, path: PurePosixPath, mount: int) -> Iterator[tuple[int, os.stat_result]]:
    if path.is_absolute() or ".." in path.parts:
        raise WorkerProjectPermissionError("worker_project_permissions_input_invalid")
    held = os.dup(root)
    try:
        for index, name in enumerate(path.parts):
            flags = _DIRECTORY
            if index == len(path.parts) - 1:
                flags &= ~os.O_DIRECTORY
            node = os.open(name, flags, dir_fd=held)
            os.close(held)
            held = node
            if LocalFleetHomeV2Filesystem.mount_id(held) != mount:
                raise WorkerProjectPermissionError("worker_project_permissions_cross_mount")
        info = os.fstat(held)
        if stat.S_ISLNK(info.st_mode):
            yield held, info
            return
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            raise WorkerProjectPermissionError("worker_project_permissions_inode_unsupported")
        access = os.open(f"/proc/self/fd/{held}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            actual = os.fstat(access)
            if stat.S_ISREG(actual.st_mode) and actual.st_nlink != 1:
                raise WorkerProjectPermissionError("worker_project_permissions_inode_unsupported")
            yield access, actual
        finally:
            os.close(access)
    finally:
        os.close(held)


def _worker_broker_grant(
    path: PurePosixPath, mode: int, writable: bool, ancestors: set[PurePosixPath],
) -> int | None:
    directory = stat.S_ISDIR(mode)
    if writable:
        return 7 if directory or mode & stat.S_IXUSR else 6
    if not directory or path not in ancestors:
        return None
    # The broker opens the mount root for readback and only needs
    # search permission on the directories leading to write roots.
    return 1 if path.parts else 5


def plan_worker_project_permissions(
    root: int,
    approved_roots: tuple[tuple[str, int, int, str], ...],
    broker_gid: int,
    mcs_pair: str,
) -> tuple[WorkerProjectPermission, ...]:
    """Snapshot labels and ACLs before a caller publishes either project view."""
    agent_unit_name_for_mcs(mcs_pair)
    if type(broker_gid) is not int or not 0 < broker_gid < _NO_ID or not approved_roots:
        raise WorkerProjectPermissionError("worker_project_permissions_input_invalid")
    approved = {PurePosixPath(path): (device, inode, kind) for path, device, inode, kind in approved_roots}
    if len(approved) != len(approved_roots) or any(
        path.is_absolute() or not path.parts or ".." in path.parts or path.as_posix() != raw
        for (raw, _, _, _), path in zip(approved_roots, approved, strict=True)
    ):
        raise WorkerProjectPermissionError("worker_project_permissions_input_invalid")
    mount = LocalFleetHomeV2Filesystem.mount_id(root)
    remaining = set(approved)
    ancestors = {parent for path in approved for parent in path.parents}
    observed: list[WorkerProjectPermission] = []
    pending = [PurePosixPath(".")]
    read_label = f"system_u:object_r:the_hive_review_project_t:s0:{mcs_pair}".encode()
    write_label, file_write_label = worker_project_write_labels(mcs_pair)
    while pending:
        path = pending.pop()
        with _open_node(root, path, mount) as (fd, info):
            if stat.S_ISLNK(info.st_mode):
                continue
            birth_ns = _birth_ns(fd)
            inode_generation = _inode_generation(fd)
            if birth_ns is None or inode_generation is None:
                raise WorkerProjectPermissionError("worker_project_return_identity_unavailable")
            directory = stat.S_ISDIR(info.st_mode)
            kind = "directory" if directory else "file"
            if path in approved:
                if approved[path] != (info.st_dev, info.st_ino, kind):
                    raise WorkerProjectPermissionError("worker_project_permissions_identity_changed")
                remaining.remove(path)
            in_writable_directory = any(
                ancestor in approved and approved[ancestor][2] == "directory" for ancestor in path.parents
            )
            writable = path in approved or in_writable_directory
            acl = _read_acl(fd)
            mode = stat.S_IMODE(info.st_mode)
            grant = _worker_broker_grant(path, info.st_mode, writable, ancestors)
            prepared_acl, prepared_mode = (
                _broker_acl(acl, mode, broker_gid, grant) if grant is not None else (acl, mode)
            )
            label = read_label
            if writable:
                label = file_write_label if kind == "file" and not in_writable_directory else write_label
            observed.append(WorkerProjectPermission(
                path, (info.st_dev, info.st_ino), mode,
                os.getxattr(fd, _LABEL).rstrip(b"\0"), acl,
                label, prepared_acl, prepared_mode,
                birth_ns, (info.st_uid, info.st_gid), inode_generation,
            ))
            if directory:
                pending.extend(path / name for name in sorted(os.listdir(fd), reverse=True))
    if remaining:
        raise WorkerProjectPermissionError("worker_project_permissions_scope_missing")
    return tuple(observed)


def apply_worker_project_permissions(
    root: int, plan: tuple[WorkerProjectPermission, ...], *, restore: bool = False,
) -> None:
    """Apply or restore the persisted plan, with each inode pinned during mutation."""
    mount = LocalFleetHomeV2Filesystem.mount_id(root)
    for entry in plan:
        with _open_node(root, entry.path, mount) as (fd, info):
            if not _matches_permission_inode(fd, info, entry) or stat.S_ISLNK(info.st_mode):
                raise WorkerProjectPermissionError("worker_project_permissions_identity_changed")
            acl = _read_acl(fd)
            label = os.getxattr(fd, _LABEL).rstrip(b"\0")
            if (
                acl not in (entry.original_acl, entry.acl)
                or label not in (entry.original_label, entry.label)
                or stat.S_IMODE(info.st_mode) not in (entry.original_mode, entry.mode)
            ):
                raise WorkerProjectPermissionError("worker_project_permissions_metadata_changed")
            wanted_acl = entry.original_acl if restore else entry.acl
            if wanted_acl != acl:
                if wanted_acl is None:
                    os.removexattr(fd, _ACL)
                else:
                    os.setxattr(fd, _ACL, wanted_acl)
            wanted_mode = entry.original_mode if restore else entry.mode
            if stat.S_IMODE(os.fstat(fd).st_mode) != wanted_mode:
                # ACL removal leaves the expanded mode mask in place.
                os.fchmod(fd, wanted_mode)
            wanted_label = entry.original_label if restore else entry.label
            if label != wanted_label:
                os.setxattr(fd, _LABEL, wanted_label + b"\0")


def _matches_permission_inode(fd: int, info: os.stat_result, entry: WorkerProjectPermission) -> bool:
    return (
        (info.st_dev, info.st_ino) == entry.identity
        and (entry.owner is None or (info.st_uid, info.st_gid) == entry.owner)
        and (entry.birth_ns is None or _birth_ns(fd) == entry.birth_ns)
        and (entry.inode_generation is None or _inode_generation(fd) == entry.inode_generation)
    )


def require_worker_return_binding(prepared: UseLease, bound: UseLease, mcs_pair: str) -> None:
    if (
        type(prepared) is not UseLease
        or type(bound) is not UseLease
        or type(bound.runtime_scope) is not WorkerServiceScopeIdentity
        or bound.runtime_process is None
        or bound.runtime_scope.unit_name != agent_unit_name_for_mcs(mcs_pair)
        or prepared.runtime_scope is not None
        or prepared.runtime_process is not None
        or prepared.fence >= bound.fence
        or prepared.revision >= bound.revision
        or replace(
            bound, runtime_scope=None, runtime_process=None,
            fence=prepared.fence, revision=prepared.revision,
        ) != prepared
    ):
        raise WorkerProjectPermissionError("worker_project_receipt_scope_unverified")


def restore_worker_project_source(
    raw: bytes, prepared: UseLease, mcs_pair: str, receipt: WorkerPermissionReceipt, source: int,
    *, worker_owner: tuple[int, int], retire_views: Callable[[DirectoryIdentity], None],
) -> None:
    """Unmount before restoring labels or returning Worker-owned files."""
    identity, plan = _verified_worker_source(raw, prepared, mcs_pair, receipt, source)
    retire_views(identity)
    _return_worker_files(source, plan, worker_project_write_labels(mcs_pair), worker_owner)


def restore_retired_pending_worker_source(
    raw: bytes, prepared: UseLease, mcs_pair: str, receipt: WorkerPermissionReceipt, source: int,
    *, retire_views: Callable[[DirectoryIdentity], None],
) -> None:
    """Restore a retired slot only when all original permission targets still match."""
    identity, plan = _verified_worker_source(raw, prepared, mcs_pair, receipt, source)
    remaining = {entry.path: entry for entry in plan}
    if len(remaining) != len(plan):
        raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
    mount = LocalFleetHomeV2Filesystem.mount_id(source)
    source_uid = os.fstat(source).st_uid
    pending = [PurePosixPath(".")]
    while pending:
        path = pending.pop()
        entry = remaining.pop(path, None)
        with _open_node(source, path, mount) as (fd, info):
            if stat.S_ISLNK(info.st_mode):
                # The launch plan grants no access to the symlink inode itself.
                if entry is not None or info.st_uid != source_uid:
                    raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
                continue
            if entry is None or not _matches_permission_inode(fd, info, entry):
                raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
            if stat.S_ISDIR(info.st_mode):
                pending.extend(path / name for name in os.listdir(fd))
    if remaining:
        raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
    retire_views(identity)
    apply_worker_project_permissions(source, plan, restore=True)


def finish_worker_project_use(
    lifecycle: WorktreeLifecycleStore,
    prepared: UseLease,
    bound: UseLease,
    location: StorageLocation,
    receipt: WorkerPermissionReceipt,
    *,
    mcs_pair: str,
    restore_project: Callable[[int, bytes], bool],
    now: int,
) -> WorkerUseCompletion:
    """Lend the borrowed source and original receipt to the privileged return owner."""
    require_worker_return_binding(prepared, bound, mcs_pair)
    if not callable(restore_project):
        raise WorkerProjectPermissionError("worker_project_return_unverified")
    raw = _read_receipt(_receipt_location(location, prepared), receipt)
    _decode_worker_permission_plan(raw, prepared, mcs_pair)

    def restore(source: int) -> bool:
        return restore_project(source, raw)

    return lifecycle.finish_worker_use(bound, now=now, restore=restore)


def _return_worker_files(
    root: int,
    plan: tuple[WorkerProjectPermission, ...],
    write_labels: tuple[bytes, bytes],
    worker_owner: tuple[int, int],
) -> None:
    paths = {entry.path: entry for entry in plan}
    owner = plan[0].owner
    if (
        owner is None
        or type(worker_owner) is not tuple
        or len(worker_owner) != 2
        or any(type(value) is not int or not 0 < value < _NO_ID for value in worker_owner)
        or owner[0] == worker_owner[0]
        or any(
            entry.birth_ns is None or entry.inode_generation is None or entry.owner is None
            or entry.owner[0] == worker_owner[0]
            for entry in plan
        )
    ):
        raise WorkerProjectPermissionError("worker_project_return_identity_unavailable")
    immutable = {
        (*entry.identity, entry.birth_ns, entry.inode_generation): entry for entry in plan
    }
    if len(immutable) != len(plan) or len(paths) != len(plan):
        raise WorkerProjectPermissionError("worker_project_return_identity_unavailable")
    writable = {path for path, entry in paths.items() if entry.label in write_labels}
    roots = {path for path in writable if path.parent not in writable}
    if not roots or PurePosixPath(".") in roots:
        raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
    mount = LocalFleetHomeV2Filesystem.mount_id(root)
    remaining = set(paths)
    existing: dict[PurePosixPath, WorkerProjectPermission] = {}
    created: list[tuple[PurePosixPath, os.stat_result, int, int | None, bytes, tuple[int, int]]] = []
    pending = [PurePosixPath(".")]
    while pending:
        path = pending.pop()
        with _open_node(root, path, mount) as (fd, info):
            birth = _birth_ns(fd)
            generation = _inode_generation(fd)
            entry = immutable.get((info.st_dev, info.st_ino, birth, generation))
            in_write_scope = path in roots or any(parent in roots for parent in path.parents)
            if entry is not None:
                if (
                    not _matches_permission_inode(fd, info, entry)
                    or (path != entry.path and (not in_write_scope or entry.path not in writable or entry.path in roots))
                ):
                    raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
                remaining.remove(entry.path)
                existing[path] = replace(entry, path=path)
            elif stat.S_ISLNK(info.st_mode) and info.st_uid != worker_owner[0]:
                # The launch plan does not relabel pre-existing symlinks.
                continue
            else:
                node_worker_owner = worker_owner
                if in_write_scope and info.st_uid == worker_owner[0] and info.st_gid != worker_owner[1]:
                    with _open_node(root, path.parent, mount) as (_, parent):
                        if parent.st_mode & stat.S_ISGID and parent.st_gid == info.st_gid:
                            node_worker_owner = (worker_owner[0], parent.st_gid)
                if (
                    not in_write_scope or path in roots or birth is None
                    or (generation is None and not stat.S_ISLNK(info.st_mode))
                    or (info.st_uid, info.st_gid) not in (owner, node_worker_owner)
                ):
                    raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
                label = next(existing[parent].original_label for parent in path.parents if parent in existing)
                created.append((path, info, birth, generation, label, node_worker_owner))
            if stat.S_ISDIR(info.st_mode):
                pending.extend(path / name for name in sorted(os.listdir(fd), reverse=True))
    if any(path not in writable or path in roots for path in remaining):
        raise WorkerProjectPermissionError("worker_project_return_scope_unverified")
    directory_write_label, _ = write_labels
    for path, info, birth, generation, label, node_worker_owner in created:
        _return_created_worker_node(root, mount, path, info, birth, generation, label, owner, node_worker_owner, directory_write_label)
    apply_worker_project_permissions(root, tuple(existing.values()), restore=True)


def _return_created_worker_node(
    root: int, mount: int, path: PurePosixPath, expected: os.stat_result, birth: int, generation: int | None,
    label: bytes, owner: tuple[int, int], worker_owner: tuple[int, int], write_label: bytes,
) -> None:
    with _open_node(root, path, mount) as (fd, current):
        current_owner = (current.st_uid, current.st_gid)
        if (
            (current.st_dev, current.st_ino) != (expected.st_dev, expected.st_ino)
            or _birth_ns(fd) != birth
            or _inode_generation(fd) != generation
        ):
            raise WorkerProjectPermissionError("worker_project_permissions_identity_changed")
        if stat.S_ISLNK(current.st_mode):
            with _open_node(root, path.parent, mount) as (parent, _):
                target = f"/proc/self/fd/{parent}/{path.name}"
                linked = os.lstat(target)
                if not os.path.samestat(linked, current):
                    raise WorkerProjectPermissionError("worker_project_permissions_identity_changed")
                current_label = os.getxattr(target, _LABEL, follow_symlinks=False).rstrip(b"\0")
                if current_owner != worker_owner or current_label not in (write_label, label):
                    raise WorkerProjectPermissionError("worker_project_permissions_metadata_changed")
                if current_label != label:
                    os.setxattr(target, _LABEL, label + b"\0", follow_symlinks=False)
                os.chown(path.name, *owner, dir_fd=parent, follow_symlinks=False)
                returned = os.lstat(target)
                if (
                    not os.path.samestat(returned, current)
                    or (returned.st_uid, returned.st_gid) != owner
                    or os.getxattr(target, _LABEL, follow_symlinks=False).rstrip(b"\0") != label
                ):
                    raise WorkerProjectPermissionError("worker_project_return_unverified")
        else:
            current_label = os.getxattr(fd, _LABEL).rstrip(b"\0")
            if current_owner == owner and current_label == label:
                return
            if current_owner != worker_owner or current_label not in (write_label, label):
                raise WorkerProjectPermissionError("worker_project_permissions_metadata_changed")
            if current_label != label:
                os.setxattr(fd, _LABEL, label + b"\0")
            os.fchown(fd, *owner)
            returned = os.fstat(fd)
            if (returned.st_uid, returned.st_gid) != owner or os.getxattr(fd, _LABEL).rstrip(b"\0") != label:
                raise WorkerProjectPermissionError("worker_project_return_unverified")
