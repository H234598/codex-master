"""SELinux operations for the inactive V2 installation owner."""

from collections.abc import Iterator
from contextlib import contextmanager, ExitStack
import ctypes
import errno
from hashlib import sha256
from importlib import import_module
from importlib.machinery import PathFinder
import os
import site
import stat
import sys
from tempfile import TemporaryDirectory
from types import ModuleType

from the_hive.fleet_home_broker_install_stage_v2 import (
    _DIRECTORY_FLAGS,
    _InstallStageError,
    _open_at,
    _require_host_asset_directory,
)
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem


_POLICY_MODULE = "the_hive_home_broker"
_POLICY_PACKAGE = _POLICY_MODULE + ".pp"
_POLICY_FILE_CONTEXTS = _POLICY_MODULE + ".fc"
_POLICY_CONTEXT = b"system_u:object_r:the_hive_v2_broker_unit_t:s0"
_POLICY_PRIORITY = 400


@contextmanager
def _lease_policy_apis(root: int) -> Iterator[tuple[ModuleType, ModuleType]]:
    """Use Fedora's system bindings without executing site configuration."""
    with ExitStack() as lease:
        paths = []
        for path in site.getsitepackages(prefixes=["/usr"]):
            parent = root
            try:
                for part in path.removeprefix("/").split("/"):
                    parent = lease.enter_context(
                        _open_at(parent, part, _DIRECTORY_FLAGS)
                    )
                    _require_host_asset_directory(parent, (0, 0))
            except FileNotFoundError:
                continue
            paths.append(f"/proc/self/fd/{parent}")
        for name in ("selinux", "semanage", "_semanage"):
            if PathFinder.find_spec(name, paths) is None:
                raise _InstallStageError("host_policy_platform_unavailable")
        original = sys.path[:]
        sys.path[:0] = paths
        try:
            try:
                selinux = import_module("selinux")
                semanage = import_module("semanage")
            except ImportError:
                raise _InstallStageError("host_policy_platform_unavailable") from None
            trusted = [os.path.realpath(path) + "/" for path in paths]
            for name in ("selinux", "selinux._selinux", "semanage", "_semanage"):
                imported = sys.modules.get(name)
                origin = getattr(imported, "__file__", "")
                if not origin or not os.path.realpath(origin).startswith(
                    tuple(trusted)
                ):
                    raise _InstallStageError("host_policy_platform_unavailable")
            yield selinux, semanage
        finally:
            sys.path[:] = original


def _policy_loaded() -> bool:
    selinux = ctypes.CDLL("libselinux.so.1", use_errno=True)
    if selinux.security_getenforce() != 1:
        raise _InstallStageError("host_policy_requires_enforcing_selinux")
    ctypes.set_errno(0)
    if selinux.security_check_context_raw(_POLICY_CONTEXT) == 0:
        return True
    if ctypes.get_errno() == errno.EINVAL:
        return False
    raise _InstallStageError("host_policy_kernel_readback_unverified")


def _require_policy_status(status: int) -> None:
    if type(status) is not int or status < 0:
        raise _InstallStageError("host_policy_store_transaction_unconfirmed")


def _free_policy_data(pointer) -> None:
    if pointer is not None:
        free = ctypes.CDLL(None).free
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
        free(int(pointer))


@contextmanager
def _lease_policy_input(journal: int, name: str, data: bytes) -> Iterator[str]:
    with TemporaryDirectory(prefix="policy-", dir=f"/proc/self/fd/{journal}") as path:
        with _open_at(None, path, _DIRECTORY_FLAGS) as scratch:
            filesystem = LocalFleetHomeV2Filesystem()
            filesystem.write_file_at(scratch, name, data, 0o600, 0, 0)
            yield f"/proc/self/fd/{scratch}/{name}"


class _PolicyStore:
    def __init__(self, api: ModuleType, handle):
        self.api = api
        self.handle = handle

    def contains(self, package_sha256: str) -> bool:
        api, handle = self.api, self.handle
        status, rows, count = api.semanage_module_list_all(handle)
        _require_policy_status(status)
        matches = []
        try:
            for index in range(count):
                row = api.semanage_module_list_nth(rows, index)
                status, name = api.semanage_module_info_get_name(handle, row)
                _require_policy_status(status)
                if name == _POLICY_MODULE:
                    matches.append(
                        tuple(
                            operation(handle, row)
                            for operation in (
                                api.semanage_module_info_get_priority,
                                api.semanage_module_info_get_lang_ext,
                                api.semanage_module_info_get_enabled,
                            )
                        )
                    )
        finally:
            for index in range(count):
                api.semanage_module_info_destroy(
                    handle, api.semanage_module_list_nth(rows, index)
                )
            _free_policy_data(rows)
        if not matches:
            return False
        if len(matches) != 1 or tuple(tuple(item) for item in matches[0]) != (
            (0, _POLICY_PRIORITY),
            (0, "pp"),
            (0, 1),
        ):
            raise _InstallStageError("host_policy_store_conflict")
        status, key = api.semanage_module_key_create(handle)
        _require_policy_status(status)
        try:
            _require_policy_status(
                api.semanage_module_key_set_name(handle, key, _POLICY_MODULE)
            )
            _require_policy_status(
                api.semanage_module_key_set_priority(handle, key, _POLICY_PRIORITY)
            )
            status, digest, _ = api.semanage_module_compute_checksum(handle, key, 0)
            _require_policy_status(status)
            if digest != "sha256:" + package_sha256:
                raise _InstallStageError("host_policy_store_conflict")
            return True
        finally:
            api.semanage_module_key_destroy(handle, key)
            _free_policy_data(key)

    def change(self, journal: int, package: bytes, *, install: bool) -> None:
        api, handle = self.api, self.handle
        package_sha256 = sha256(package).hexdigest()
        present = self.contains(package_sha256)
        if present == install and _policy_loaded() == install:
            return
        if present != install:
            _require_policy_status(
                api.semanage_set_default_priority(handle, _POLICY_PRIORITY)
            )
            if install:
                with _lease_policy_input(journal, _POLICY_PACKAGE, package) as source:
                    _require_policy_status(
                        api.semanage_module_install_file(handle, source)
                    )
            else:
                _require_policy_status(
                    api.semanage_module_remove(handle, _POLICY_MODULE)
                )
        else:
            api.semanage_set_rebuild(handle, 1)
        api.semanage_set_reload(handle, 1)
        _require_policy_status(api.semanage_commit(handle))
        # Commit releases the store lock. Check the new state after taking it again.
        _require_policy_status(api.semanage_begin_transaction(handle))
        if self.contains(package_sha256) != install or _policy_loaded() != install:
            raise _InstallStageError("host_policy_effect_unconfirmed")


@contextmanager
def _lease_policy_store(api: ModuleType) -> Iterator[_PolicyStore]:
    handle = api.semanage_handle_create()
    if not handle:
        raise _InstallStageError("host_policy_store_transaction_unconfirmed")
    try:
        _require_policy_status(api.semanage_connect(handle))
        _require_policy_status(api.semanage_begin_transaction(handle))
        yield _PolicyStore(api, handle)
    finally:
        if api.semanage_is_connected(handle):
            api.semanage_disconnect(handle)
        api.semanage_handle_destroy(handle)


def _policy_file_contexts(
    selinux: ModuleType, journal: int, profile: bytes, modes: dict[str, int]
) -> dict[str, str]:
    with ExitStack() as lease:
        path = lease.enter_context(
            _lease_policy_input(journal, "file_contexts", profile)
        )
        option = selinux.selinux_opt()
        option.type = selinux.SELABEL_OPT_PATH
        option.value = path
        packaged = selinux.selabel_open(selinux.SELABEL_CTX_FILE, option, 1)
        if not packaged:
            raise _InstallStageError("host_policy_file_contexts_unverified")
        lease.callback(selinux.selabel_close, packaged)
        effective = selinux.selabel_open(selinux.SELABEL_CTX_FILE, None, 0)
        if not effective:
            raise _InstallStageError("host_policy_file_contexts_unverified")
        lease.callback(selinux.selabel_close, effective)
        result = {}
        for target, mode in modes.items():
            mode = stat.S_IFREG | mode
            status, label = selinux.selabel_lookup_raw(effective, target, mode)
            if status != 0 or not label or not label.isascii():
                raise _InstallStageError("host_policy_file_contexts_unverified")
            try:
                package_status, expected = selinux.selabel_lookup_raw(
                    packaged, target, mode
                )
            except FileNotFoundError:
                pass  # The release leaves this host path to the OS file-context policy.
            else:
                if package_status != 0 or label != expected:
                    raise _InstallStageError("host_policy_file_contexts_conflict")
            result[target] = label
        if result.get("/usr/lib/systemd/system/the-hive-home-broker.service") != (
            _POLICY_CONTEXT.decode("ascii")
        ):
            raise _InstallStageError("host_policy_file_contexts_unverified")
        return result
