"""Bind retained V2 objects to their original and approved SELinux contexts."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
import errno
import fcntl
import os
from pathlib import Path
import re
import struct

from the_hive.fleet_control_release_v2 import ReleasePayloadSourceV2
from the_hive.fleet_home_broker_install_layout_v2 import _broker_gid
from the_hive.fleet_home_broker_install_stage_v2 import (
    _ControlReleaseHostAsset,
    _DIRECTORY_FLAGS,
    _FILE_FLAGS,
    _InstallStageError,
    _StageTree,
    _host_file_stamp,
    _identity,
    _open_at,
    _read_back,
    _require_directory,
    _require_file,
    _require_host_asset_directory,
)


_PACKAGE_ROOT = "/usr/lib/the-hive-home-broker"
_PACKAGE_CONTEXT = "system_u:object_r:the_hive_home_broker_package_t:s0"
_RUNTIME_PATH = "/run/the-hive-home-broker"
_RUNTIME_CONTEXT = "system_u:object_r:the_hive_home_broker_runtime_t:s0"
_STATE_PATH = "/var/lib/codex-master-home-broker"
_STATE_CONTEXT = "system_u:object_r:the_hive_home_broker_state_t:s0"
_STATE_LOCK_NAME = ".hive-state.lock"
_STATE_LOCK_PATH = f"{_STATE_PATH}/{_STATE_LOCK_NAME}"
_STATE_LOCK_ASSET = _ControlReleaseHostAsset(
    _STATE_LOCK_PATH, ReleasePayloadSourceV2(_STATE_LOCK_NAME, 0o600, b"")
)
_OWNER = (0, 0)
_XATTR = "security.selinux"
_CONTEXT = re.compile(r"[A-Za-z0-9_:,.-]{1,256}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_VOLUME_UUID = re.compile(r"[0-9a-f]{32}")
_BTRFS_IOC_FS_INFO = 0x8400941F
_BTRFS_IOC_GET_SUBVOL_INFO = 0x81F8943C
_Visit = Callable[[str, int, os.stat_result], None]


@dataclass(frozen=True, slots=True)
class _RetainedLabel:
    identity: tuple[int, int]
    mode: int
    observed: str
    required: str
    state_volume: tuple[str, int, str] | None = None


def _read_label(descriptor: int) -> str:
    try:
        label = os.getxattr(descriptor, _XATTR).rstrip(b"\0").decode("ascii")
    except UnicodeError:
        raise _InstallStageError("host_retained_label_unverified") from None
    if _CONTEXT.fullmatch(label) is None:
        raise _InstallStageError("host_retained_label_unverified")
    return label


def _label_boot_id() -> str:
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if _BOOT_ID.fullmatch(boot) is None:
        raise _InstallStageError("host_retained_label_boot_unverified")
    return boot


def _state_volume(descriptor: int) -> tuple[str, int, str] | None:
    # Linux btrfs.h exposes the volume and subvolume IDs at these offsets.
    filesystem = bytearray(1024)
    try:
        fcntl.ioctl(descriptor, _BTRFS_IOC_FS_INFO, filesystem, True)
    except OSError as error:
        if error.errno == errno.ENOTTY:
            return None
        raise
    subvolume = bytearray(504)
    fcntl.ioctl(descriptor, _BTRFS_IOC_GET_SUBVOL_INFO, subvolume, True)
    fs_uuid = filesystem[16:32]
    subvol_uuid = subvolume[296:312]
    tree_id = struct.unpack_from("=Q", subvolume)[0]
    if not any(fs_uuid) or not any(subvol_uuid) or tree_id == 0:
        return None
    return fs_uuid.hex(), tree_id, subvol_uuid.hex()


def _require_named_package_root(root: int, package_root: int) -> None:
    with (
        _open_at(root, "usr", _DIRECTORY_FLAGS) as usr,
        _open_at(usr, "lib", _DIRECTORY_FLAGS) as lib,
    ):
        for descriptor in (usr, lib):
            _require_host_asset_directory(descriptor, _OWNER)
        named = os.stat("the-hive-home-broker", dir_fd=lib, follow_symlinks=False)
        if _identity(named) != _identity(os.fstat(package_root)):
            raise _InstallStageError("host_retained_label_unverified")


def _visit_retained_nodes(
    root: int,
    package_root: int,
    digest: str,
    tree: _StageTree,
    visit: _Visit,
    *,
    include_runtime: bool,
    include_state_lock: bool,
) -> None:
    _require_named_package_root(root, package_root)
    group = _broker_gid()
    if group is None:
        raise _InstallStageError("host_layout_prerequisites_missing")
    for path, mode, owner in (
        (_STATE_PATH, 0o700, _OWNER),
        (_RUNTIME_PATH, 0o750, (0, group)),
    ):
        if path == _RUNTIME_PATH and not include_runtime:
            continue
        with ExitStack() as lease:
            parent = root
            *ancestors, name = path.removeprefix("/").split("/")
            for component in ancestors:
                parent = lease.enter_context(
                    _open_at(parent, component, _DIRECTORY_FLAGS)
                )
                _require_host_asset_directory(parent, _OWNER)
            directory = lease.enter_context(_open_at(parent, name, _DIRECTORY_FLAGS))
            pin = _identity(os.fstat(directory))
            info = _require_directory(directory, owner, pin, mode)
            visit(path, directory, info)
            if path == _STATE_PATH and include_state_lock:
                with _open_at(
                    directory, _STATE_LOCK_NAME, _FILE_FLAGS | os.O_RDONLY | os.O_NONBLOCK
                ) as lock:
                    lock_info = _require_file(lock, _OWNER, _STATE_LOCK_ASSET.member)
                    if lock_info.st_dev != info.st_dev:
                        raise _InstallStageError("host_retained_label_unverified")
                    visit(_STATE_LOCK_PATH, lock, lock_info)
                    opened = _require_file(lock, _OWNER, _STATE_LOCK_ASSET.member)
                    named_lock = os.stat(
                        _STATE_LOCK_NAME, dir_fd=directory, follow_symlinks=False
                    )
                    if (
                        _identity(opened) != _identity(lock_info)
                        or _host_file_stamp(named_lock) != _host_file_stamp(opened)
                    ):
                        raise _InstallStageError("host_retained_label_unverified")
            if _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != pin:
                raise _InstallStageError("host_retained_label_unverified")

    base = _require_host_asset_directory(package_root, _OWNER)
    with (
        _open_at(package_root, "generations", _DIRECTORY_FLAGS) as generations,
        _open_at(generations, digest, _DIRECTORY_FLAGS) as generation,
    ):
        generations_pin = _identity(os.fstat(generations))
        generation_pin = _identity(os.fstat(generation))
        generations_info = _require_directory(
            generations, _OWNER, generations_pin, 0o755
        )
        prefix = (_PACKAGE_ROOT, "generations", digest)

        def visit_generation(path, descriptor, info):
            visit("/".join((*prefix, *path)), descriptor, info)

        _read_back(
            generation,
            (),
            tree,
            _OWNER,
            None,
            0o755,
            0o755,
            device=base.st_dev,
            visit=visit_generation,
        )
        visit(f"{_PACKAGE_ROOT}/generations", generations, generations_info)
        visit(_PACKAGE_ROOT, package_root, base)
        if (
            _identity(
                os.stat("generations", dir_fd=package_root, follow_symlinks=False)
            )
            != generations_pin
            or _identity(os.stat(digest, dir_fd=generations, follow_symlinks=False))
            != generation_pin
        ):
            raise _InstallStageError("host_retained_label_unverified")
    _require_named_package_root(root, package_root)


def _read_retained_labels(
    root: int,
    package_root: int,
    digest: str,
    tree: _StageTree,
    *,
    include_runtime: bool = True,
    include_state_lock: bool = True,
) -> dict[str, _RetainedLabel]:
    observed = {}

    def observe(path, descriptor, info):
        required = {
            _STATE_PATH: _STATE_CONTEXT,
            _STATE_LOCK_PATH: _STATE_CONTEXT,
            _RUNTIME_PATH: _RUNTIME_CONTEXT,
        }.get(path, _PACKAGE_CONTEXT)
        observed[path] = _RetainedLabel(
            _identity(info),
            info.st_mode,
            _read_label(descriptor),
            required,
            _state_volume(descriptor) if path == _STATE_PATH else None,
        )

    _visit_retained_nodes(
        root, package_root, digest, tree, observe,
        include_runtime=include_runtime,
        include_state_lock=include_state_lock,
    )
    return observed


def _verify_retained_label_receipt(
    observed: dict[str, _RetainedLabel], receipt: object
) -> None:
    if type(receipt) is not dict or receipt.keys() != observed.keys():
        raise _InstallStageError("host_retained_label_receipt_unverified")
    for path, node in observed.items():
        recorded = receipt[path]
        if (
            type(recorded) is not list
            or len(recorded) != 3
            or recorded[0] != list(node.identity)
            or type(recorded[1]) is not str
            or _CONTEXT.fullmatch(recorded[1]) is None
            or recorded[2] != node.required
            or node.observed not in recorded[1:]
        ):
            raise _InstallStageError("host_retained_label_receipt_unverified")


def _valid_state_volume(volume: object) -> bool:
    return volume is None or (
        type(volume) is list
        and len(volume) == 3
        and type(volume[1]) is int
        and volume[1] > 0
        and all(
            type(value) is str and _VOLUME_UUID.fullmatch(value) is not None
            for value in (volume[0], volume[2])
        )
    )


def _validate_retained_label_record(record: object) -> None:
    if (
        type(record) is not dict
        or record.keys() != {"boot_id", "nodes", "state_volume"}
        or type(record["boot_id"]) is not str
        or _BOOT_ID.fullmatch(record["boot_id"]) is None
        or type(record["nodes"]) is not dict
    ):
        raise _InstallStageError("host_retained_label_receipt_unverified")
    if not _valid_state_volume(record["state_volume"]):
        raise _InstallStageError("host_retained_label_receipt_unverified")
    required_nodes = {
        _STATE_PATH: _STATE_CONTEXT,
        _RUNTIME_PATH: _RUNTIME_CONTEXT,
    }
    if _STATE_LOCK_PATH in record["nodes"]:
        required_nodes[_STATE_LOCK_PATH] = _STATE_CONTEXT
    for path, required in required_nodes.items():
        node = record["nodes"].get(path)
        if (
            type(node) is not list
            or len(node) != 3
            or type(node[0]) is not list
            or len(node[0]) != 2
            or any(type(value) is not int or value < 0 for value in node[0])
            or type(node[1]) is not str
            or _CONTEXT.fullmatch(node[1]) is None
            or node[2] != required
        ):
            raise _InstallStageError("host_retained_label_receipt_unverified")


def _reconcile_retained_labels(
    root: int,
    package_root: int,
    digest: str,
    tree: _StageTree,
    receipt: dict,
    require_quiescence: Callable[[], None],
    *,
    rollback: bool,
    include_runtime: bool = True,
    include_state_lock: bool = True,
) -> None:
    # Validate the entire recorded scope before changing any of its labels.
    observed = _read_retained_labels(
        root, package_root, digest, tree,
        include_runtime=include_runtime,
        include_state_lock=include_state_lock,
    )
    _verify_retained_label_receipt(observed, receipt)

    def reconcile(path, descriptor, info):
        pin, previous, required = receipt[path]
        current = _read_label(descriptor)
        if list(_identity(info)) != pin or current not in (previous, required):
            raise _InstallStageError("host_retained_label_receipt_unverified")
        expected = previous if rollback else required
        if current != expected:
            require_quiescence()
            os.setxattr(descriptor, _XATTR, expected.encode("ascii") + b"\0")
        os.fsync(descriptor)
        if _read_label(descriptor) != expected or _identity(
            os.fstat(descriptor)
        ) != _identity(info):
            raise _InstallStageError("host_retained_label_unverified")

    _visit_retained_nodes(
        root, package_root, digest, tree, reconcile,
        include_runtime=include_runtime,
        include_state_lock=include_state_lock,
    )


def _restore_retained_labels(
    root: int,
    package_root: int,
    digest: str,
    tree: _StageTree,
    record: dict,
    require_quiescence: Callable[[], None],
) -> None:
    nodes = record["nodes"]
    same_boot = record["boot_id"] == _label_boot_id()
    include_state_lock = _STATE_LOCK_PATH in nodes
    if not same_boot:
        # The current boot's runtime inode falls outside this transaction.
        nodes = {path: node for path, node in nodes.items() if path != _RUNTIME_PATH}
        observed = _read_retained_labels(
            root, package_root, digest, tree,
            include_runtime=False,
            include_state_lock=include_state_lock,
        )
        state = observed[_STATE_PATH]
        volume = record["state_volume"]
        live_volume = (
            list(state.state_volume) if state.state_volume is not None else None
        )
        if volume != live_volume:
            raise _InstallStageError("host_retained_label_receipt_unverified")
        if volume is not None:
            previous_device = nodes[_STATE_PATH][0][0]
            state_paths = (
                (_STATE_PATH, _STATE_LOCK_PATH) if include_state_lock else (_STATE_PATH,)
            )
            for path in state_paths:
                pin, original, required = nodes[path]
                live = observed[path].identity
                if pin != [previous_device, live[1]] or live[0] != state.identity[0]:
                    raise _InstallStageError("host_retained_label_receipt_unverified")
                nodes[path] = [list(live), original, required]
    _reconcile_retained_labels(
        root,
        package_root,
        digest,
        tree,
        nodes,
        require_quiescence,
        rollback=True,
        include_runtime=same_boot,
        include_state_lock=include_state_lock,
    )
