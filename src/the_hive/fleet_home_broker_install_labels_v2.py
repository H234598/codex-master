"""Bind retained V2 objects to their original and approved SELinux contexts."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
import os
import re

from the_hive.fleet_home_broker_install_layout_v2 import _broker_gid
from the_hive.fleet_home_broker_install_stage_v2 import (
    _DIRECTORY_FLAGS,
    _InstallStageError,
    _StageTree,
    _identity,
    _open_at,
    _read_back,
    _require_directory,
    _require_host_asset_directory,
)


_PACKAGE_ROOT = "/usr/lib/the-hive-home-broker"
_PACKAGE_CONTEXT = "system_u:object_r:the_hive_home_broker_package_t:s0"
_RUNTIME_PATH = "/run/the-hive-home-broker"
_RUNTIME_CONTEXT = "system_u:object_r:the_hive_home_broker_runtime_t:s0"
_STATE_PATH = "/var/lib/codex-master-home-broker"
_STATE_CONTEXT = "system_u:object_r:the_hive_home_broker_state_t:s0"
_OWNER = (0, 0)
_XATTR = "security.selinux"
_CONTEXT = re.compile(r"[A-Za-z0-9_:,.-]{1,256}")
_Visit = Callable[[str, int, os.stat_result], None]


@dataclass(frozen=True, slots=True)
class _RetainedLabel:
    identity: tuple[int, int]
    mode: int
    observed: str
    required: str


def _read_label(descriptor: int) -> str:
    try:
        label = os.getxattr(descriptor, _XATTR).rstrip(b"\0").decode("ascii")
    except UnicodeError:
        raise _InstallStageError("host_retained_label_unverified") from None
    if _CONTEXT.fullmatch(label) is None:
        raise _InstallStageError("host_retained_label_unverified")
    return label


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
) -> None:
    _require_named_package_root(root, package_root)
    group = _broker_gid()
    if group is None:
        raise _InstallStageError("host_layout_prerequisites_missing")
    for path, mode, owner in (
        (_STATE_PATH, 0o700, _OWNER),
        (_RUNTIME_PATH, 0o750, (0, group)),
    ):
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
) -> dict[str, _RetainedLabel]:
    observed = {}

    def observe(path, descriptor, info):
        required = {
            _STATE_PATH: _STATE_CONTEXT,
            _RUNTIME_PATH: _RUNTIME_CONTEXT,
        }.get(path, _PACKAGE_CONTEXT)
        observed[path] = _RetainedLabel(
            _identity(info),
            info.st_mode,
            _read_label(descriptor),
            required,
        )

    _visit_retained_nodes(root, package_root, digest, tree, observe)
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


def _reconcile_retained_labels(
    root: int,
    package_root: int,
    digest: str,
    tree: _StageTree,
    receipt: dict,
    require_quiescence: Callable[[], None],
    *,
    rollback: bool,
) -> None:
    # Validate the entire recorded scope before changing any of its labels.
    observed = _read_retained_labels(root, package_root, digest, tree)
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

    _visit_retained_nodes(root, package_root, digest, tree, reconcile)
