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


_POLICY_MODULE = b"the_hive_home_broker"
_POLICY_PACKAGE = _POLICY_MODULE.decode("ascii") + ".pp"
_POLICY_FILE_CONTEXTS = _POLICY_MODULE.decode("ascii") + ".fc"
_POLICY_CONTEXT = b"system_u:object_r:the_hive_v2_broker_unit_t:s0"
_POLICY_PRIORITY = 400


@contextmanager
def _lease_system_site_paths(root: int) -> Iterator[tuple[str, ...]]:
    """Expose the operating system's package directories without running site hooks."""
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
        original = sys.path[:]
        sys.path.extend(paths)
        try:
            yield tuple(paths)
        finally:
            sys.path[:] = original


@contextmanager
def _lease_file_context_api(root: int) -> Iterator[ModuleType]:
    """Use Fedora's label bindings without executing site configuration."""
    with _lease_system_site_paths(root) as paths:
        if PathFinder.find_spec("selinux", paths) is None:
            raise _InstallStageError("host_policy_platform_unavailable")
        try:
            selinux = import_module("selinux")
        except ImportError:
            raise _InstallStageError("host_policy_platform_unavailable") from None
        trusted = tuple(os.path.realpath(path) + "/" for path in paths)
        for name in ("selinux", "selinux._selinux"):
            imported = sys.modules.get(name)
            origin = getattr(imported, "__file__", "")
            if not origin or not os.path.realpath(origin).startswith(trusted):
                raise _InstallStageError("host_policy_platform_unavailable")
        yield selinux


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


_Pointer = ctypes.c_void_p
_Integer = ctypes.c_int
_Text = ctypes.c_char_p
_Priority = ctypes.c_uint16


def _policy_store_api() -> ctypes.CDLL:
    """Bind the store API directly so list entries retain their native ownership."""
    api = ctypes.CDLL("libsemanage.so.2")
    ref = ctypes.POINTER
    signatures = {
        "handle_create": (_Pointer,),
        "handle_destroy": (None, _Pointer),
        "connect": (_Integer, _Pointer),
        "is_connected": (_Integer, _Pointer),
        "disconnect": (_Integer, _Pointer),
        "begin_transaction": (_Integer, _Pointer),
        "commit": (_Integer, _Pointer),
        "set_default_priority": (_Integer, _Pointer, _Priority),
        "set_reload": (None, _Pointer, _Integer),
        "set_rebuild": (None, _Pointer, _Integer),
        "module_list_all": (_Integer, _Pointer, ref(_Pointer), ref(_Integer)),
        "module_list_nth": (_Pointer, _Pointer, _Integer),
        "module_info_get_name": (_Integer, _Pointer, _Pointer, ref(_Text)),
        "module_info_get_priority": (_Integer, _Pointer, _Pointer, ref(_Priority)),
        "module_info_get_lang_ext": (_Integer, _Pointer, _Pointer, ref(_Text)),
        "module_info_get_enabled": (_Integer, _Pointer, _Pointer, ref(_Integer)),
        "module_info_destroy": (_Integer, _Pointer, _Pointer),
        "module_key_create": (_Integer, _Pointer, ref(_Pointer)),
        "module_key_set_name": (_Integer, _Pointer, _Pointer, _Text),
        "module_key_set_priority": (_Integer, _Pointer, _Pointer, _Priority),
        "module_key_destroy": (_Integer, _Pointer, _Pointer),
        "module_compute_checksum": (
            _Integer,
            _Pointer,
            _Pointer,
            _Integer,
            ref(_Pointer),
            ref(ctypes.c_size_t),
        ),
        "module_install_file": (_Integer, _Pointer, _Text),
        "module_remove": (_Integer, _Pointer, _Text),
    }
    for name, (returns, *arguments) in signatures.items():
        function = getattr(api, "semanage_" + name)
        function.restype = returns
        function.argtypes = tuple(arguments)
    return api


@contextmanager
def _lease_policy_input(journal: int, name: str, data: bytes) -> Iterator[str]:
    with TemporaryDirectory(prefix="policy-", dir=f"/proc/self/fd/{journal}") as path:
        with _open_at(None, path, _DIRECTORY_FLAGS) as scratch:
            filesystem = LocalFleetHomeV2Filesystem()
            filesystem.write_file_at(scratch, name, data, 0o600, 0, 0)
            yield f"/proc/self/fd/{scratch}/{name}"


class _PolicyStore:
    def __init__(self, api: ctypes.CDLL, handle: int):
        self.api = api
        self.handle = handle
        self.free = ctypes.CDLL(None).free
        self.free.argtypes = (_Pointer,)
        self.free.restype = None

    def contains(self, package_sha256: str) -> bool:
        present = self._installed_checksum()
        if present is None:
            return False
        if present != package_sha256:
            raise _InstallStageError("host_policy_store_conflict")
        return True

    def _installed_checksum(self) -> str | None:
        api, handle = self.api, self.handle
        rows, count = _Pointer(), _Integer()
        _require_policy_status(api.semanage_module_list_all(handle, rows, count))
        matches = []
        try:
            for index in range(count.value):
                row = api.semanage_module_list_nth(rows, index)
                name = _Text()
                _require_policy_status(
                    api.semanage_module_info_get_name(handle, row, name)
                )
                if name.value == _POLICY_MODULE:
                    priority, language, enabled = _Priority(), _Text(), _Integer()
                    _require_policy_status(
                        api.semanage_module_info_get_priority(handle, row, priority)
                    )
                    _require_policy_status(
                        api.semanage_module_info_get_lang_ext(handle, row, language)
                    )
                    _require_policy_status(
                        api.semanage_module_info_get_enabled(handle, row, enabled)
                    )
                    matches.append((priority.value, language.value, enabled.value))
        finally:
            for index in range(count.value):
                api.semanage_module_info_destroy(
                    handle, api.semanage_module_list_nth(rows, index)
                )
            self.free(rows)
        if not matches:
            return None
        if matches != [(_POLICY_PRIORITY, b"pp", 1)]:
            raise _InstallStageError("host_policy_store_conflict")
        key, digest, length = _Pointer(), _Pointer(), ctypes.c_size_t()
        _require_policy_status(api.semanage_module_key_create(handle, key))
        try:
            _require_policy_status(
                api.semanage_module_key_set_name(handle, key, _POLICY_MODULE)
            )
            _require_policy_status(
                api.semanage_module_key_set_priority(handle, key, _POLICY_PRIORITY)
            )
            _require_policy_status(
                api.semanage_module_compute_checksum(handle, key, 0, digest, length)
            )
            if not digest or length.value != len(b"sha256:") + 64 + 1:
                raise _InstallStageError("host_policy_store_conflict")
            raw = ctypes.string_at(digest, length.value)
            before, separator, label = raw[:-1].partition(b":")
            if before != b"sha256" or not separator or raw[-1:] != b"\0" or any(
                character not in b"0123456789abcdef" for character in label
            ):
                raise _InstallStageError("host_policy_store_conflict")
            return label.decode("ascii")
        finally:
            api.semanage_module_key_destroy(handle, key)
            self.free(key)
            self.free(digest)

    def replace(self, journal: int, package: bytes, previous_sha256: str) -> None:
        """Install the approved successor in one store transaction without removal."""
        expected = sha256(package).hexdigest()
        present = self._installed_checksum()
        if present not in (previous_sha256, expected):
            raise _InstallStageError("host_policy_store_conflict")
        api, handle = self.api, self.handle
        if present != expected:
            _require_policy_status(api.semanage_set_default_priority(handle, _POLICY_PRIORITY))
            with _lease_policy_input(journal, _POLICY_PACKAGE, package) as source:
                _require_policy_status(api.semanage_module_install_file(handle, os.fsencode(source)))
        else:
            # A previous commit may have updated the store before loading the kernel policy.
            # A valid context name cannot identify the loaded version of this module.
            api.semanage_set_rebuild(handle, 1)
        api.semanage_set_reload(handle, 1)
        _require_policy_status(api.semanage_commit(handle))
        _require_policy_status(api.semanage_begin_transaction(handle))
        if not self.contains(expected) or not _policy_loaded():
            raise _InstallStageError("host_policy_effect_unconfirmed")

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
                        api.semanage_module_install_file(handle, os.fsencode(source))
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
def _lease_policy_store() -> Iterator[_PolicyStore]:
    try:
        api = _policy_store_api()
    except (AttributeError, OSError):
        raise _InstallStageError("host_policy_platform_unavailable") from None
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
    selinux: ModuleType,
    journal: int,
    profile: bytes,
    modes: dict[str, int],
    *,
    required: dict[str, str] | None = None,
) -> dict[str, str]:
    required = {
        "/usr/lib/systemd/system/the-hive-home-broker.service": _POLICY_CONTEXT.decode(
            "ascii"
        ),
        **(required or {}),
    }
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
            status, label = selinux.selabel_lookup_raw(effective, target, mode)
            if status != 0 or not label or not label.isascii():
                raise _InstallStageError("host_policy_file_contexts_unverified")
            try:
                package_status, expected = selinux.selabel_lookup_raw(
                    packaged, target, mode
                )
            except FileNotFoundError:
                if target in required:
                    raise _InstallStageError(
                        "host_policy_file_contexts_unverified"
                    ) from None
            else:
                if package_status != 0 or label != expected:
                    raise _InstallStageError("host_policy_file_contexts_conflict")
            result[target] = label
        if any(result.get(path) != label for path, label in required.items()):
            raise _InstallStageError("host_policy_file_contexts_unverified")
        return result
