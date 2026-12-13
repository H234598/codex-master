"""Bind retained V2 objects to their original and approved SELinux contexts."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import re
from time import monotonic_ns

from the_hive.fleet_home_broker_install_layout_v2 import (
    _broker_gid,
    _require_effective_layout_rules,
)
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
from the_hive.fleet_root_system_commands import (
    _run_system_command,
    _systemctl_arguments,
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
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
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


def _label_boot_id() -> str:
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    if _BOOT_ID.fullmatch(boot) is None:
        raise _InstallStageError("host_retained_label_boot_unverified")
    return boot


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

    _visit_retained_nodes(
        root, package_root, digest, tree, observe, include_runtime=include_runtime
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


def _validate_retained_label_record(record: object) -> None:
    if (
        type(record) is not dict
        or record.keys() != {"boot_id", "nodes"}
        or type(record["boot_id"]) is not str
        or _BOOT_ID.fullmatch(record["boot_id"]) is None
        or type(record["nodes"]) is not dict
    ):
        raise _InstallStageError("host_retained_label_receipt_unverified")
    runtime = record["nodes"].get(_RUNTIME_PATH)
    if (
        type(runtime) is not list
        or len(runtime) != 3
        or type(runtime[0]) is not list
        or len(runtime[0]) != 2
        or any(type(value) is not int or value < 0 for value in runtime[0])
        or type(runtime[1]) is not str
        or _CONTEXT.fullmatch(runtime[1]) is None
        or runtime[2] != _RUNTIME_CONTEXT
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
) -> None:
    # Validate the entire recorded scope before changing any of its labels.
    observed = _read_retained_labels(
        root, package_root, digest, tree, include_runtime=include_runtime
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
        root, package_root, digest, tree, reconcile, include_runtime=include_runtime
    )


def _remove_recreated_runtime_directory(
    root: int,
    require_quiescence: Callable[[], None],
    *,
    policy_owned: bool,
) -> None:
    """Retire the independently qualified empty tmpfiles directory of this boot."""
    name = _RUNTIME_PATH.rsplit("/", 1)[1]
    with ExitStack() as lease:
        run = lease.enter_context(_open_at(root, "run", _DIRECTORY_FLAGS))
        _require_host_asset_directory(run, _OWNER)
        try:
            directory = lease.enter_context(_open_at(run, name, _DIRECTORY_FLAGS))
        except FileNotFoundError:
            return  # A previous rollback may have removed it already.
        gid = _broker_gid()
        if not policy_owned or gid is None:
            raise _InstallStageError("host_retained_label_boot_unverified")
        pin = _identity(os.fstat(directory))
        _require_directory(directory, (0, gid), pin, 0o750)
        deadline = monotonic_ns() + 10_000_000_000
        mount = _run_system_command(
            deadline,
            ("/usr/bin/findmnt", "-n", "-o", "TARGET,FSTYPE", "-T", _RUNTIME_PATH),
        ).split()
        unit = _run_system_command(
            deadline,
            _systemctl_arguments(
                "show",
                "--property=ActiveState,SubState,Result,ExecMainStatus",
                "--",
                "systemd-tmpfiles-setup.service",
            ),
        ).splitlines()
        if (
            mount != [b"/run", b"tmpfs"]
            or set(unit)
            != {
                b"ActiveState=active",
                b"SubState=exited",
                b"Result=success",
                b"ExecMainStatus=0",
            }
            or pin[0] != os.fstat(run).st_dev
            or _read_label(directory) != _RUNTIME_CONTEXT
        ):
            raise _InstallStageError("host_retained_label_boot_unverified")
        _require_effective_layout_rules(root)
        require_quiescence()
        if _identity(os.stat(name, dir_fd=run, follow_symlinks=False)) != pin:
            raise _InstallStageError("host_retained_label_boot_unverified")
        os.rmdir(name, dir_fd=run)
        os.fsync(run)


def _restore_retained_labels(
    root: int,
    package_root: int,
    digest: str,
    tree: _StageTree,
    record: dict,
    require_quiescence: Callable[[], None],
    *,
    policy_owned: bool,
) -> None:
    nodes = record["nodes"]
    same_boot = record["boot_id"] == _label_boot_id()
    if not same_boot:
        nodes = {path: node for path, node in nodes.items() if path != _RUNTIME_PATH}
        observed = _read_retained_labels(
            root, package_root, digest, tree, include_runtime=False
        )
        _verify_retained_label_receipt(observed, nodes)
        _remove_recreated_runtime_directory(
            root, require_quiescence, policy_owned=policy_owned
        )
    _reconcile_retained_labels(
        root,
        package_root,
        digest,
        tree,
        nodes,
        require_quiescence,
        rollback=True,
        include_runtime=same_boot,
    )
