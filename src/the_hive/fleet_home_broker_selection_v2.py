"""Root install owner for selecting the first V2 pool and release."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
from secrets import token_hex
import stat

from the_hive.codex_usage_credential_authority import (
    ProfileCredentialBinding,
    _StagedV1CanaryAuth,
    _STATE_DIRECTORY_BACKING_ID,
)
from the_hive.dynamic_teamlead_a3_registry import _decode_pool_snapshot, _unique_registry_object
from the_hive.fleet_agent_launcher import _check_v2_staged_auth_file, _program_stat
from the_hive.fleet_control_release_v2 import ReleasePayloadSourceV2
from the_hive.fleet_home_broker_install_host_v2 import (
    _POLICY_RECEIPT,
    _POLICY_RECEIPT_LIMIT,
    _POOL_SELECTION_RECEIPT,
    _host_asset_scope,
    _host_asset_transaction,
    _lease_parent,
    _labeled_host_assets,
    _lease_prepared_host_install,
    _read_receipt,
    _validate_policy_state_binding,
    _require_pid1_view,
    _valid_identity,
    _write_receipt,
)
from the_hive.fleet_home_broker_install_journal_v2 import (
    _InstallJournalOwner,
    _V2InstallActivationJournal,
)
from the_hive.fleet_home_broker_install_labels_v2 import (
    _BOOT_ID,
    _STATE_CONTEXT,
    _STATE_LOCK_PATH,
    _STATE_PATH,
    _label_boot_id,
    _read_retained_labels,
    _state_volume,
    _validate_retained_label_record,
    _verify_retained_label_receipt,
)
from the_hive.fleet_home_broker_install_layout_v2 import (
    _require_effective_layout_rules,
    _require_host_layout,
)
from the_hive.fleet_home_broker_install_selinux_v2 import (
    _POLICY_PACKAGE,
    _lease_policy_store,
)
from the_hive.fleet_home_broker_install_stage_v2 import (
    _CURRENT_POINTER,
    _DIRECTORY_FLAGS,
    _ControlReleaseHostAsset,
    _InstallStageError,
    _attest_host_asset_projection,
    _identity,
    _open_at,
    _read_host_asset_pin,
    _read_pointer_at,
    _require_directory,
)
from the_hive.fleet_home_broker_protocol import (
    DirectoryIdentity,
    ManagedTeamleadEnrollment,
    ManagedTeamleadSlot,
    agent_start_home_path_for_mcs,
)
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_legacy_admission_fence import (
    LegacyAdmissionFenceError,
    lease_legacy_admission_fence,
)
from the_hive.fleet_v1_admission_mount import LegacyAdmissionMountError, remove_admission_mount
from the_hive.fleet_registry import (
    MAX_DOCUMENT_BYTES,
    MAX_FLEET_SECRET_BYTES,
    AuthKind,
    FleetDynamicWorkerPrincipalV2,
    FleetSnapshot,
    FleetSnapshotV2,
    Provider,
    SecretState,
    _ACCOUNT_ID_RE,
    worker_registry_intent_matches,
    build_inventory,
    normalize_fleet_document,
)
from the_hive.fleet_registry_v2_migration import (
    _canonical_bytes,
    RegistryV2MigrationError,
    _validated_prepared,
)
from the_hive.worker_spawn_ledger import (
    SpawnPhase, WorkerPermissionReceipt, WorkerRegistryIntentV1, WorkerSpawnTicketV2,
)
from the_hive.worker_spawn_ledger_store import _decode_state
from the_hive.fleet_root_runtime_host import (
    FleetRootRuntimeHost,
    FleetRootRuntimeHostError,
    RootQuiescenceWindow,
)


_DEFERRED_HOME_ERROR = "pool_selection_deferred_home_scope_unverified"
_LEGACY_SOURCE_ERROR = "legacy_registry_source_unverified"
_LEGACY_POOL_MARKER_NAME = ".codex-fleet-pool.json"
_LEGACY_POOL_MARKER = (
    b'{\n  "kind": "codex_master_fleet_pool",\n  "schema_version": 1\n}\n'
)
_POOL_POINTER_NAME = re.compile(r"current-v2\.pool-[0-9a-f]{32}")
_ROLLBACK_RECEIPT_ERROR = "host_asset_receipt_unverified"
_SPAWN_ADMISSION_LOCK = "spawn-admission.lock"
_V1_STAGE_ERROR = "pool_selection_v1_stage_unverified"


@dataclass(frozen=True, slots=True)
class LegacyFleetSourcePin:
    directory: PurePosixPath
    owner: tuple[int, int]
    directory_identity: tuple[int, int]
    mutation_lock_identity: tuple[int, int]
    registry_lock_identity: tuple[int, int]
    registry_identity: tuple[int, int]
    registry_sha256: str
    admission_directory_identity: tuple[int, int]
    admission_lock_identity: tuple[int, int]
    selected_registry_generation: int | None = None
    teamlead_slots: tuple[ManagedTeamleadEnrollment, ...] = ()


@dataclass(frozen=True, slots=True)
class LegacyFleetHomesPin:
    directory: PurePosixPath
    directory_identity: tuple[int, int]
    lock_identity: tuple[int, int]


def _legacy_source_metadata(
    info: os.stat_result,
    pin: LegacyFleetSourcePin,
    identity: tuple[int, int],
    *,
    directory: bool = False,
) -> None:
    if (
        _identity(info) != identity
        or (info.st_uid, info.st_gid) != pin.owner
        or (
            stat.S_IFMT(info.st_mode),
            stat.S_IMODE(info.st_mode),
        )
        != ((stat.S_IFDIR, 0o700) if directory else (stat.S_IFREG, 0o600))
        or (not directory and info.st_nlink != 1)
    ):
        raise _InstallStageError(_LEGACY_SOURCE_ERROR)


@contextmanager
def _legacy_directory_view(
    root: int,
    path: PurePosixPath,
    pin: LegacyFleetSourcePin,
    identity: tuple[int, int],
) -> Iterator[int]:
    with ExitStack() as descriptors:
        parent = root
        for component in path.parts[1:]:
            parent = descriptors.enter_context(
                _open_at(parent, component, _DIRECTORY_FLAGS)
            )
        _legacy_source_metadata(
            os.fstat(parent), pin, identity, directory=True
        )
        yield parent


@contextmanager
def _lease_legacy_source(
    root: int, pin: LegacyFleetSourcePin, *, shared_admission: bool = False,
) -> Iterator[tuple[Callable[[], FleetSnapshot], int]]:
    """Keep the V1 writers and spawn admission stopped through selection."""
    if (
        type(pin) is not LegacyFleetSourcePin
        or type(pin.directory) is not PurePosixPath
        or pin.directory.anchor != "/"
        or len(pin.directory.parts) <= 1
        or pin.directory.name != "fleet"
        or ".." in pin.directory.parts
        or type(pin.registry_sha256) is not str
        or re.fullmatch(r"[a-f0-9]{64}", pin.registry_sha256) is None
    ):
        raise _InstallStageError(_LEGACY_SOURCE_ERROR)
    paths = (
        (pin.directory, pin.directory_identity),
        (pin.directory.parent / "locks", pin.admission_directory_identity),
    )
    files = (
        (0, "mutation.lock", pin.mutation_lock_identity),
        (0, "registry.lock", pin.registry_lock_identity),
        (0, "registry.json", pin.registry_identity),
        (1, _SPAWN_ADMISSION_LOCK, pin.admission_lock_identity),
    )
    if (
        pin.directory_identity == pin.admission_directory_identity
        or len({identity for _, _, identity in files}) != len(files)
    ):
        raise _InstallStageError(_LEGACY_SOURCE_ERROR)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with ExitStack() as descriptors:
        opened = {}
        try:
            directories = tuple(
                descriptors.enter_context(
                    _legacy_directory_view(root, path, pin, identity)
                )
                for path, identity in paths
            )
            for index, name, identity in files:
                directory = directories[index]
                if identity[0] != os.fstat(directory).st_dev:
                    raise _InstallStageError(_LEGACY_SOURCE_ERROR)
                fd = descriptors.enter_context(_open_at(directory, name, flags))
                _legacy_source_metadata(os.fstat(fd), pin, identity)
                if name != "registry.json":
                    mode = (
                        fcntl.LOCK_SH
                        if name == _SPAWN_ADMISSION_LOCK and shared_admission
                        else fcntl.LOCK_EX
                    )
                    fcntl.flock(fd, mode | fcntl.LOCK_NB)
                opened[name] = fd
        except OSError:
            raise _InstallStageError(_LEGACY_SOURCE_ERROR) from None

        active = True

        def read_source() -> FleetSnapshot:
            if not active:
                raise _InstallStageError(_LEGACY_SOURCE_ERROR)
            try:
                registry = opened["registry.json"]
                before = os.fstat(registry)
                raw = os.pread(registry, MAX_DOCUMENT_BYTES + 1, 0)
                after = os.fstat(registry)
                if (
                    not 0 < len(raw) <= MAX_DOCUMENT_BYTES
                    or before.st_size != len(raw)
                    or after.st_size != len(raw)
                    or before.st_ctime_ns != after.st_ctime_ns
                    or sha256(raw).hexdigest() != pin.registry_sha256
                ):
                    raise _InstallStageError(_LEGACY_SOURCE_ERROR)
                with ExitStack() as views:
                    named = tuple(
                        views.enter_context(
                            _legacy_directory_view(root, path, pin, identity)
                        )
                        for path, identity in paths
                    )
                    for index, name, identity in files:
                        _legacy_source_metadata(os.fstat(opened[name]), pin, identity)
                        _legacy_source_metadata(
                            os.stat(name, dir_fd=named[index], follow_symlinks=False),
                            pin,
                            identity,
                        )
                snapshot = normalize_fleet_document(
                    json.loads(raw, object_pairs_hook=_unique_registry_object)
                )
                if type(snapshot) is not FleetSnapshot:
                    raise _InstallStageError(_LEGACY_SOURCE_ERROR)
                return snapshot
            except (OSError, ValueError, RecursionError):
                raise _InstallStageError(_LEGACY_SOURCE_ERROR) from None

        read_source()
        try:
            yield read_source, opened[_SPAWN_ADMISSION_LOCK]
            read_source()
        finally:
            active = False


def _read_legacy_gemini_credential(
    root: int,
    pin: LegacyFleetSourcePin,
    read_source: Callable[[], FleetSnapshot],
    account_id: str,
) -> bytes:
    """Read an existing Gemini key under the Root owner's held legacy source lease."""

    error = "fleet_v2_gemini_credential_unverified"
    if type(account_id) is not str or _ACCOUNT_ID_RE.fullmatch(account_id) is None:
        raise _InstallStageError(error)
    snapshot = read_source()
    account = next(
        (row for row in snapshot.accounts if row.account_id == account_id), None
    )
    if (
        account is None
        or not account.enabled
        or account.provider is not Provider.GEMINI_API
        or account.auth_kind is not AuthKind.API_KEY
        or account.secret_state is not SecretState.CONFIGURED
    ):
        raise _InstallStageError(error)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    name = f"{account_id}.secret"
    try:
        with (
            _legacy_directory_view(
                root, pin.directory, pin, pin.directory_identity
            ) as fleet,
            _open_at(fleet, "secrets", _DIRECTORY_FLAGS) as directory,
            _open_at(directory, name, flags) as fd,
        ):
            directory_identity = _identity(os.fstat(directory))
            _legacy_source_metadata(
                os.fstat(directory), pin, directory_identity, directory=True
            )
            before = os.fstat(fd)
            _legacy_source_metadata(before, pin, _identity(before))
            if not 0 < before.st_size <= MAX_FLEET_SECRET_BYTES:
                raise _InstallStageError(error)
            secret = os.pread(fd, MAX_FLEET_SECRET_BYTES + 1, 0)
            if read_source() != snapshot:
                raise _InstallStageError(error)
            _legacy_source_metadata(
                os.stat("secrets", dir_fd=fleet, follow_symlinks=False),
                pin,
                directory_identity,
                directory=True,
            )
            named = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (
                _identity(before)[0] != directory_identity[0]
                or directory_identity[0] != pin.directory_identity[0]
                or len(secret) != before.st_size
                or _program_stat(os.fstat(fd)) != _program_stat(before)
                or _program_stat(named) != _program_stat(before)
            ):
                raise _InstallStageError(error)
            return secret
    except (OSError, ValueError):
        raise _InstallStageError(error) from None


def _read_legacy_gemini_quota(
    root: int, pin: LegacyFleetSourcePin, read_source: Callable[[], FleetSnapshot],
) -> dict[str, bytes | None]:
    """Capture the existing quota documents while the legacy writers are fenced."""
    from the_hive.fleet_service import MAX_LIMIT_BYTES, MAX_RATE_LIMIT_BYTES, MAX_USAGE_BYTES

    error = "fleet_v2_gemini_quota_unverified"
    documents = {
        "limits.json": MAX_LIMIT_BYTES,
        "rate-limits.json": MAX_RATE_LIMIT_BYTES,
        "usage.json": MAX_USAGE_BYTES,
    }
    recovery = ("recovery.json", "limits.recovery.json", "rate-limits.recovery.json", "usage.recovery.json")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    snapshot = read_source()
    try:
        with _legacy_directory_view(root, pin.directory, pin, pin.directory_identity) as fleet:
            def named(name: str) -> os.stat_result | None:
                try:
                    return os.stat(name, dir_fd=fleet, follow_symlinks=False)
                except FileNotFoundError:
                    return None

            captured: dict[str, bytes | None] = {}
            fingerprints = {}
            if any(named(name) is not None for name in recovery):
                raise _InstallStageError(error)
            for name, limit in documents.items():
                initial = named(name)
                if initial is None:
                    fingerprints[name] = captured[name] = None
                    continue
                _legacy_source_metadata(initial, pin, _identity(initial))
                if initial.st_dev != pin.directory_identity[0] or not 0 < initial.st_size <= limit:
                    raise _InstallStageError(error)
                with _open_at(fleet, name, flags) as fd:
                    fingerprint = _program_stat(initial)
                    if _program_stat(os.fstat(fd)) != fingerprint:
                        raise _InstallStageError(error)
                    data = os.pread(fd, limit + 1, 0)
                    if len(data) != initial.st_size or _program_stat(os.fstat(fd)) != fingerprint:
                        raise _InstallStageError(error)
                    captured[name], fingerprints[name] = data, fingerprint
            if read_source() != snapshot or any(named(name) is not None for name in recovery):
                raise _InstallStageError(error)
            for name, fingerprint in fingerprints.items():
                current = named(name)
                if (None if current is None else _program_stat(current)) != fingerprint:
                    raise _InstallStageError(error)
            return captured
    except (OSError, ValueError):
        raise _InstallStageError(error) from None


@contextmanager
def _lease_deferred_legacy_homes(
    root: int,
    legacy: LegacyFleetSourcePin,
    homes: LegacyFleetHomesPin | None,
    home_ids: tuple[str, ...],
) -> Iterator[Callable[[], None]]:
    if (
        type(homes) is not LegacyFleetHomesPin
        or type(homes.directory) is not PurePosixPath
        or homes.directory.anchor != "/"
        or len(homes.directory.parts) <= 1
        or ".." in homes.directory.parts
    ):
        raise _InstallStageError(_DEFERRED_HOME_ERROR)

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    lock_dir = legacy.directory.parent / "locks"
    with ExitStack() as lease:
        try:
            path_digest = sha256(str(homes.directory).encode("utf-8")).hexdigest()
            lock_name = f"pool-root-{path_digest}.lock"
            pool = lease.enter_context(
                _legacy_directory_view(
                    root, homes.directory, legacy, homes.directory_identity
                )
            )
            locks = lease.enter_context(
                _legacy_directory_view(
                    root, lock_dir, legacy, legacy.admission_directory_identity
                )
            )
            lock = lease.enter_context(_open_at(locks, lock_name, flags))
            _legacy_source_metadata(os.fstat(lock), legacy, homes.lock_identity)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            marker = lease.enter_context(_open_at(pool, _LEGACY_POOL_MARKER_NAME, flags))
            marker_identity = _identity(os.fstat(marker))
        except (OSError, ValueError):
            raise _InstallStageError(_DEFERRED_HOME_ERROR) from None

        def verify_absence() -> None:
            try:
                with (
                    _legacy_directory_view(
                        root, homes.directory, legacy, homes.directory_identity
                    ) as named_pool,
                    _legacy_directory_view(
                        root, lock_dir, legacy, legacy.admission_directory_identity
                    ) as named_locks,
                ):
                    _legacy_source_metadata(
                        os.stat(lock_name, dir_fd=named_locks, follow_symlinks=False),
                        legacy,
                        homes.lock_identity,
                    )
                    _legacy_source_metadata(os.fstat(marker), legacy, marker_identity)
                    _legacy_source_metadata(
                        os.stat(
                            _LEGACY_POOL_MARKER_NAME,
                            dir_fd=named_pool,
                            follow_symlinks=False,
                        ),
                        legacy,
                        marker_identity,
                    )
                    if (
                        os.pread(marker, len(_LEGACY_POOL_MARKER) + 1, 0)
                        != _LEGACY_POOL_MARKER
                    ):
                        raise _InstallStageError(_DEFERRED_HOME_ERROR)
                    for home_id in home_ids:
                        try:
                            os.stat(home_id, dir_fd=named_pool, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        raise _InstallStageError(_DEFERRED_HOME_ERROR)
            except (OSError, ValueError):
                raise _InstallStageError(_DEFERRED_HOME_ERROR) from None

        verify_absence()
        yield verify_absence


def _recorded_pool_pointer(receipt: dict | None) -> tuple[str, tuple[int, int]] | None:
    if receipt is None or "pointer" not in receipt:
        return None
    pointer = receipt["pointer"]
    if (
        type(pointer) is not dict
        or set(pointer) != {"stage", "identity"}
        or type(pointer["stage"]) is not str
        or _POOL_POINTER_NAME.fullmatch(pointer["stage"]) is None
        or not _valid_identity(pointer["identity"])
    ):
        raise _InstallStageError("pool_selection_receipt_unverified")
    return pointer["stage"], tuple(pointer["identity"])


def _confirm_pointer(
    install: int,
    owner: tuple[int, int],
    current: tuple[str, tuple[int, int]] | None,
) -> None:
    os.fsync(install)
    if _read_pointer_at(install, _CURRENT_POINTER, owner) != current:
        raise _InstallStageError("stage_pointer_switch_unconfirmed")


def _write_pending_pool_pointer(
    install: int,
    journal: int,
    owner: tuple[int, int],
    release: str,
) -> tuple[str, tuple[int, int]]:
    receipt = _read_receipt(journal, owner, name=_POOL_SELECTION_RECEIPT)
    if receipt is None:
        raise _InstallStageError("pool_selection_receipt_unverified")
    stage = "current-v2.pool-" + token_hex(16)
    os.symlink(f"generations/{release}", stage, dir_fd=install)
    staged = _read_pointer_at(install, stage, owner)
    if staged is None or staged[0] != release:
        raise _InstallStageError("stage_pointer_unverified")
    os.fsync(install)
    receipt["pointer"] = {"stage": stage, "identity": list(staged[1])}
    _write_receipt(journal, owner, receipt, name=_POOL_SELECTION_RECEIPT)
    return stage, staged[1]


def _rollback_source_device(previous: object, current: dict) -> tuple[int, int]:
    if (
        type(previous) is not dict
        or previous.keys() != current.keys()
        or previous["volume"] != current["volume"]
    ):
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)
    old_objects = previous["objects"]
    new_objects = current["objects"]
    if (
        type(old_objects) is not list
        or len(old_objects) != len(new_objects)
        or not all(_valid_identity(pin) for pin in old_objects)
        or (current["volume"] is None and old_objects != new_objects)
    ):
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)
    devices = old_objects[0][0], new_objects[0][0]
    if any(
        old != [devices[0], new[1]] or new[0] != devices[1]
        for old, new in zip(old_objects, new_objects, strict=True)
    ):
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)
    return devices


def _rebind_pool_rollback(receipt: dict, expected: dict, target: str) -> dict:
    """Translate recorded Btrfs device numbers for rollback in memory."""
    previous_scope = receipt["scope"]
    if (
        type(previous_scope) is not dict
        or type(previous_scope.get("authority")) is not dict
    ):
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)
    previous = previous_scope["authority"]
    current = expected["authority"]
    boot = previous.get("boot")
    if (
        type(boot) is not str
        or _BOOT_ID.fullmatch(boot) is None
    ):
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)

    rebound = dict(previous)
    if "v1_stage" not in current:
        # Rollback owns the selected registry and pointer regardless of auth.
        rebound.pop("v1_stage", None)
    if "legacy_admission" in current and "legacy_admission" not in previous:
        # Older receipts did not record the admission lock. The current caller
        # still holds and verifies the real legacy lock before any rollback.
        rebound["legacy_admission"] = current["legacy_admission"]
    state_device = current["state_source"]["objects"][0][0]
    old_device = device = state_device
    if boot != current["boot"]:
        groups = ("legacy_source", "legacy_admission", "state_source")
        for field in groups:
            if field in previous and field in current:
                devices = _rollback_source_device(previous[field], current[field])
                rebound[field] = current[field]
                if field == "state_source":
                    old_device, device = devices
        rebound["boot"] = current["boot"]
    if {**previous_scope, "authority": rebound} != expected:
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)

    owned = receipt["owned"]
    if type(owned) is not dict or not owned.keys() <= {target}:
        raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)
    if owned and old_device != device:
        record = owned[target]
        if (
            type(record) is not dict
            or record.get("parent") != previous["state_source"]["objects"][0]
            or not _valid_identity(record.get("file"))
            or record["file"][0] != old_device
        ):
            raise _InstallStageError(_ROLLBACK_RECEIPT_ERROR)
        owned = {
            target: {
                **record,
                "parent": current["state_source"]["objects"][0],
                "file": [device, record["file"][1]],
            }
        }
    return {**receipt, "scope": expected, "owned": owned}


def _transition_pool_selection(
    root: int,
    install: int,
    journal: int,
    owner: tuple[int, int],
    release: str,
    asset: _ControlReleaseHostAsset,
    *,
    scope: dict,
    require_quiescence: Callable[[], None],
    rollback: bool,
    remove_boot_admission: Callable[[], None] | None = None,
) -> None:
    """Use the package pointer as the commit point while both owners are locked."""
    require_quiescence()
    current = _read_pointer_at(install, _CURRENT_POINTER, owner)
    receipt = _read_receipt(journal, owner, name=_POOL_SELECTION_RECEIPT)
    marker = _recorded_pool_pointer(receipt)
    expected = (release, marker[1]) if marker is not None else None
    staged = _read_pointer_at(install, marker[0], owner) if marker is not None else None
    if (
        (current is not None and current != expected)
        or (staged is not None and staged != expected)
        or (current is not None and staged is not None)
    ):
        raise _InstallStageError("pool_selection_receipt_unverified")
    if current is not None:
        _read_host_asset_pin(root, asset, owner)
    filesystem = LocalFleetHomeV2Filesystem()

    def unselect():
        require_quiescence()
        if _read_pointer_at(install, _CURRENT_POINTER, owner) != current:
            raise _InstallStageError("stage_pointer_precondition_failed")
        if remove_boot_admission is not None:
            remove_boot_admission()
        if current is not None:
            assert marker is not None
            filesystem.rename_noreplace_at(install, _CURRENT_POINTER, marker[0])
        _confirm_pointer(install, owner, None)
        if marker is not None:
            retired = _read_pointer_at(install, marker[0], owner)
            if retired is not None:
                if retired != expected:
                    raise _InstallStageError("pool_selection_receipt_unverified")
                os.unlink(marker[0], dir_fd=install)
                _confirm_pointer(install, owner, None)

    _host_asset_transaction(
        root,
        journal,
        (asset,),
        owner,
        expected_manifest_sha256=release,
        rollback=rollback,
        require_quiescence=require_quiescence,
        receipt_name=_POOL_SELECTION_RECEIPT,
        authority=scope,
        before_rollback=unselect if rollback else None,
        rebind_rollback=lambda recorded, expected: _rebind_pool_rollback(
            recorded, expected, asset.target
        ),
    )
    if rollback:
        return
    require_quiescence()
    if current is None and (marker is None or staged is None):
        marker = _write_pending_pool_pointer(install, journal, owner, release)
    if marker is None:
        raise _InstallStageError("pool_selection_receipt_unverified")
    receipt = _read_receipt(journal, owner, name=_POOL_SELECTION_RECEIPT)
    if (
        receipt is None
        or receipt.get("scope")
        != _host_asset_scope(root, (asset,), owner, release, scope)
        or _recorded_pool_pointer(receipt) != marker
    ):
        raise _InstallStageError("pool_selection_receipt_unverified")
    os.fsync(journal)
    if _read_receipt(journal, owner, name=_POOL_SELECTION_RECEIPT) != receipt:
        raise _InstallStageError("pool_selection_receipt_unverified")
    expected = (release, marker[1])
    if current is None:
        if _read_pointer_at(install, marker[0], owner) != expected:
            raise _InstallStageError("pool_selection_receipt_unverified")
        require_quiescence()
        filesystem.rename_noreplace_at(install, marker[0], _CURRENT_POINTER)
    _confirm_pointer(install, owner, expected)


def _require_selected_host_assets(
    root: int,
    install: int,
    journal: int,
    assets: tuple,
    tree: dict,
    release: str,
    canary_mcs_pair: str,
    state_owner: _InstallJournalOwner,
) -> None:
    _require_host_layout(root, canary_mcs_pair)
    _require_effective_layout_rules(root)
    package = tree.get(("systemd", "selinux"), {}).get(_POLICY_PACKAGE)
    if package is None:
        raise _InstallStageError("pool_selection_host_policy_unverified")
    owner = (0, 0)
    policy_digest = sha256(package.data).hexdigest()
    scope = {
        "root": list(_identity(os.fstat(root))),
        "release": release,
        "package": policy_digest,
    }
    receipt = _read_receipt(
        journal, owner, name=_POLICY_RECEIPT, limit=_POLICY_RECEIPT_LIMIT
    )
    if receipt is None or receipt.get("scope") != scope:
        raise _InstallStageError("pool_selection_host_policy_unverified")
    retained = receipt.get("retained")
    _validate_retained_label_record(retained)
    _validate_policy_state_binding(receipt.get("state_lock"), retained)
    if retained["boot_id"] != _label_boot_id():
        raise _InstallStageError("pool_selection_host_policy_unverified")
    observed = _read_retained_labels(root, install, release, tree)
    _verify_retained_label_receipt(observed, retained["nodes"])
    if (
        observed[_STATE_PATH].identity != state_owner.root_identity
        or observed[_STATE_LOCK_PATH].identity != state_owner.lock_identity
        or any(label.observed != label.required for label in observed.values())
    ):
        raise _InstallStageError("pool_selection_host_policy_unverified")
    with _lease_policy_store() as store:
        if not store.contains(policy_digest):
            raise _InstallStageError("pool_selection_host_policy_unverified")
    _attest_host_asset_projection(
        root, _labeled_host_assets(assets, receipt.get("contexts"))
    )


def _v1_stage_scope(
    staged: _StagedV1CanaryAuth | None,
    profile: ProfileCredentialBinding,
    mcs_pair: str,
) -> dict:
    if (
        type(staged) is not _StagedV1CanaryAuth
        or type(profile) is not ProfileCredentialBinding
        or type(staged.profile) is not ProfileCredentialBinding
        or profile.profile_id != "GPT1"
        or type(profile.binding_id) is not str
        or re.fullmatch(r"hmac-sha256:[a-f0-9]{64}", profile.binding_id) is None
        or staged.profile != profile
        or staged.mcs_pair != mcs_pair
        or type(staged.home) is not DirectoryIdentity
        or type(staged.home.mode) is not int
        or staged.home.mode != (stat.S_IFDIR | 0o700)
        or not _valid_identity([staged.home.dev, staged.home.ino])
        or any(
            type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None
            for digest in (staged.auth_sha256, staged.account_sha256)
        )
    ):
        raise _InstallStageError(_V1_STAGE_ERROR)
    return {
        "profile": profile.profile_id,
        "credential_binding_id": profile.binding_id,
        "home": [staged.home.dev, staged.home.ino, staged.home.mode],
        "mcs_pair": mcs_pair,
        "auth_sha256": staged.auth_sha256,
        "account_sha256": staged.account_sha256,
    }


def _require_protected_v1_stage(root: int, owner: tuple[int, int], stage: dict) -> None:
    mcs_pair = stage["mcs_pair"]
    backing_owner = (_STATE_DIRECTORY_BACKING_ID, _STATE_DIRECTORY_BACKING_ID)
    try:
        target = agent_start_home_path_for_mcs(mcs_pair)
        with (
            _lease_parent(root, target, owner) as (parent, name),
            _open_at(parent, name, _DIRECTORY_FLAGS) as home,
        ):
            parent_stat = os.fstat(parent)
            if parent_stat.st_mode != (stat.S_IFDIR | 0o700):
                raise _InstallStageError(_V1_STAGE_ERROR)
            dev, ino, _ = stage["home"]
            _require_directory(home, backing_owner, (dev, ino), 0o700)
            _check_v2_staged_auth_file(
                home, stage["auth_sha256"], mcs_pair, owner=backing_owner
            )
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if _identity(current) != (dev, ino):
                raise _InstallStageError(_V1_STAGE_ERROR)
    except (OSError, ValueError):
        raise _InstallStageError(_V1_STAGE_ERROR) from None


def _selected_registry_sha256(scope: dict) -> str:
    (target,) = scope["targets"]
    path, mode, digest, label = target
    if (
        path != f"{_STATE_PATH}/registry.json" or mode != 0o600
        or type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None
        or label != _STATE_CONTEXT.encode("ascii").hex()
    ):
        raise _InstallStageError(_V1_STAGE_ERROR)
    return digest


def _regular_pool_base_bytes(
    raw: bytes, selected_sha256: str,
    read_legacy: Callable[[], FleetSnapshot], read_worker_ledger: Callable[[], bytes],
    *, selected_registry_generation: int | None = None,
) -> bytes:
    """Reconstruct the committed selection only across confirmed Worker activity."""
    if sha256(raw).hexdigest() == selected_sha256:
        if selected_registry_generation is not None and _decode_pool_snapshot(raw).generation != selected_registry_generation:
            raise _InstallStageError(_V1_STAGE_ERROR)
        return raw
    snapshot = _decode_pool_snapshot(raw)
    legacy_generation = read_legacy().generation + 1
    selected_generation = legacy_generation if selected_registry_generation is None else selected_registry_generation
    workers = tuple(
        principal for principal in snapshot.runtime_principals
        if type(principal) is FleetDynamicWorkerPrincipalV2
    )
    selected = replace(
        snapshot, generation=selected_generation,
        runtime_principals=tuple(
            principal for principal in snapshot.runtime_principals
            if type(principal) is not FleetDynamicWorkerPrincipalV2
        ),
    )
    base = _canonical_bytes(selected)
    if (
        snapshot.generation < selected_generation
        or (snapshot.generation == selected_generation and selected_registry_generation is None)
        or selected_generation < legacy_generation
        or sha256(base).hexdigest() != selected_sha256
        or len({worker.ticket_id for worker in workers}) != len(workers)
    ):
        raise _InstallStageError(_V1_STAGE_ERROR)

    ledger = _decode_state(read_worker_ledger())
    intents = {intent.ticket_id: intent for intent in ledger.registry_intents if intent.principal_digest}
    tickets = {ticket.ticket_id: ticket for ticket in ledger.tickets}
    if not intents:
        raise _InstallStageError(_V1_STAGE_ERROR)
    for worker in workers:
        ticket, _ = _require_worker_registry_intent(worker, tickets.get(worker.ticket_id), intents.get(worker.ticket_id))
        if ticket.phase not in {
            SpawnPhase.REGISTRY_RESERVED, SpawnPhase.START_GRANTED, SpawnPhase.RUNNING,
            SpawnPhase.DRAINING, SpawnPhase.CHECKPOINTED, SpawnPhase.STOPPED, SpawnPhase.QUARANTINED,
        }:
            raise _InstallStageError(_V1_STAGE_ERROR)
    return base


def _require_worker_registry_intent(
    worker: FleetDynamicWorkerPrincipalV2,
    ticket: WorkerSpawnTicketV2 | None,
    intent: WorkerRegistryIntentV1 | None,
) -> tuple[WorkerSpawnTicketV2, WorkerRegistryIntentV1]:
    if (
        intent is None
        or ticket is None
        or not worker_registry_intent_matches(worker, ticket, intent)
    ):
        raise _InstallStageError(_V1_STAGE_ERROR)
    return ticket, intent


def require_worker_project_start(
    snapshot: FleetSnapshotV2,
    ledger_bytes: bytes,
    principal_id: str,
    project_permissions: WorkerPermissionReceipt,
    *,
    assignment_id: str | None = None,
) -> FleetDynamicWorkerPrincipalV2:
    """Resolve the current Worker row and project receipt at the Root start boundary."""
    if type(project_permissions) is not WorkerPermissionReceipt:
        raise _InstallStageError("root_worker_project_start_unverified")
    worker, approved_permissions, _ = read_worker_project_start(
        snapshot, ledger_bytes, principal_id, assignment_id=assignment_id,
    )
    if approved_permissions != project_permissions:
        raise _InstallStageError("root_worker_project_start_unverified")
    return worker


def read_worker_project_start(
    snapshot: FleetSnapshotV2,
    ledger_bytes: bytes,
    principal_id: str,
    *,
    assignment_id: str | None,
) -> tuple[FleetDynamicWorkerPrincipalV2, WorkerPermissionReceipt, WorkerSpawnTicketV2]:
    """Read the authorization, permission pin and lease-bearing ticket from durable state."""
    worker = next(
        (row for row in snapshot.runtime_principals
         if type(row) is FleetDynamicWorkerPrincipalV2 and row.principal_id == principal_id),
        None,
    )
    if worker is None or not worker.enabled:
        raise _InstallStageError("root_worker_project_start_unverified")
    ledger = _decode_state(ledger_bytes)
    ticket, intent = _require_worker_registry_intent(
        worker,
        next((record for record in ledger.tickets if record.ticket_id == worker.ticket_id), None),
        next((record for record in ledger.registry_intents if record.ticket_id == worker.ticket_id), None),
    )
    if (
        ticket.phase is not SpawnPhase.START_GRANTED
        or type(intent.project_permissions) is not WorkerPermissionReceipt
        or (assignment_id is not None and assignment_id != ticket.work_package_id)
    ):
        raise _InstallStageError("root_worker_project_start_unverified")
    return worker, intent.project_permissions, ticket


def _require_selected_v1_stage(
    install: int,
    journal: int,
    owner: tuple[int, int],
    release: str,
    boot: str,
    registry_sha256: str | None,
    stage: dict,
    *,
    resume_enrollment_sha256: str | None = None,
) -> tuple[LegacyFleetSourcePin, str]:
    """Read the exact Legacy source selected with the protected canary stage."""
    try:
        _require_directory(journal, owner, _identity(os.fstat(journal)), 0o700)
        receipt = _read_receipt(journal, owner, name=_POOL_SELECTION_RECEIPT)
        marker = _recorded_pool_pointer(receipt)
        if receipt is None or marker is None:
            raise _InstallStageError(_V1_STAGE_ERROR)
        if "pending_teamlead_enrollment" in receipt:
            pending = receipt["pending_teamlead_enrollment"]
            if (
                type(pending) is not dict or type(resume_enrollment_sha256) is not str
                or pending.get("plan_sha256") != resume_enrollment_sha256
            ):
                raise _InstallStageError(_V1_STAGE_ERROR)
        scope = receipt["scope"]
        authority = scope["authority"]
        selected_sha256 = _selected_registry_sha256(scope)
        if (
            scope["release"] != release
            or authority["boot"] != boot
            or authority["v1_stage"] != stage
            or (registry_sha256 is not None and registry_sha256 != selected_sha256)
            or _read_pointer_at(install, _CURRENT_POINTER, owner)
            != (release, marker[1])
        ):
            raise _InstallStageError(_V1_STAGE_ERROR)
        return _legacy_source_from_selection(authority), selected_sha256
    except (KeyError, OSError, TypeError, ValueError):
        raise _InstallStageError(_V1_STAGE_ERROR) from None


def _legacy_source_from_selection(authority: dict) -> LegacyFleetSourcePin:
    try:
        source_objects = authority["legacy_source"]["objects"]
        admission_objects = authority["legacy_admission"]["objects"]
        directory, mutation, registry_lock, registry = source_objects
        admission_dir, admission_lock = admission_objects
        legacy_uid, legacy_gid = authority["legacy_owner"]
        selected_generation = authority.get("selected_registry_generation")
        enrollments = authority.get("teamlead_enrollments", {})
        if (
            not all(_valid_identity(identity) for identity in (*source_objects, *admission_objects))
            or any(
                type(value) is not int or not 0 <= value < 2**32 - 1
                for value in (legacy_uid, legacy_gid)
            )
            or type(authority["legacy_path"]) is not str
            or type(enrollments) is not dict
            or bool(enrollments) != ("selected_registry_generation" in authority)
            or (
                "selected_registry_generation" in authority
                and (type(selected_generation) is not int or selected_generation < 1
                     or not authority.get("teamlead_enrollments"))
            )
        ):
            raise _InstallStageError(_V1_STAGE_ERROR)
        slots = []
        for principal, route in sorted(enrollments.items()):
            if (
                type(route) is not dict
                or set(route) != {
                    "account_id", "profile_id", "mcs_pair", "plan_sha256", "backend_account_sha256", "usage_account_id",
                }
                or type(route["account_id"]) is not str or not route["account_id"]
                or type(route["plan_sha256"]) is not str or re.fullmatch(r"[a-f0-9]{64}", route["plan_sha256"]) is None
            ):
                raise _InstallStageError(_V1_STAGE_ERROR)
            slots.append(ManagedTeamleadEnrollment(
                route["account_id"], ManagedTeamleadSlot(principal, route["profile_id"], route["mcs_pair"]),
                route["backend_account_sha256"], route["usage_account_id"],
            ))
        if (
            len({entry.account_id for entry in slots}) != len(slots)
            or len({entry.slot.profile_id for entry in slots}) != len(slots)
            or len({entry.slot.mcs_pair for entry in slots}) != len(slots)
            or len({entry.backend_account_sha256 for entry in slots}) != len(slots)
            or len({entry.usage_account_id for entry in slots}) != len(slots)
            or any(
                entry.slot.mcs_pair == authority["v1_stage"]["mcs_pair"]
                or entry.backend_account_sha256 == authority["v1_stage"]["account_sha256"]
                or entry.usage_account_id == "GPT1"
                for entry in slots
            )
        ):
            raise _InstallStageError(_V1_STAGE_ERROR)
        return LegacyFleetSourcePin(
            directory=PurePosixPath(authority["legacy_path"]),
            owner=(legacy_uid, legacy_gid),
            directory_identity=tuple(directory),
            mutation_lock_identity=tuple(mutation),
            registry_lock_identity=tuple(registry_lock),
            registry_identity=tuple(registry),
            registry_sha256=authority["legacy_bytes"],
            admission_directory_identity=tuple(admission_dir),
            admission_lock_identity=tuple(admission_lock),
            selected_registry_generation=selected_generation,
            teamlead_slots=tuple(slots),
        )
    except (KeyError, OSError, TypeError, ValueError):
        raise _InstallStageError(_V1_STAGE_ERROR) from None


def apply_prepared_control_release_pool_selection(
    *,
    expected_manifest_sha256: str,
    canary_mcs_pair: str,
    legacy: LegacyFleetSourcePin,
    state_owner: _InstallJournalOwner,
    prepared: object,
    host: FleetRootRuntimeHost,
    window: RootQuiescenceWindow,
    legacy_homes: LegacyFleetHomesPin | None = None,
    staged_auth: _StagedV1CanaryAuth | None = None,
    rollback: bool = False,
) -> None:
    """Select the first pool under both owner locks while all V2 units are masked.

    The caller holds the actual admission stop and supplies the protected
    GPT1 stage used by the one authorized activation. Rollback uses the
    recorded pool and does not depend on current credentials.
    """
    owner = (0, 0)
    if (
        (os.geteuid(), os.getegid()) != owner
        or type(legacy) is not LegacyFleetSourcePin
        or type(rollback) is not bool
        or type(host) is not FleetRootRuntimeHost
    ):
        raise _InstallStageError("pool_selection_scope_unverified")
    try:
        migration, encoded = _validated_prepared(prepared)
        if len(encoded) > MAX_DOCUMENT_BYTES:
            raise _InstallStageError("pool_selection_scope_unverified")
    except RegistryV2MigrationError:
        raise _InstallStageError("pool_selection_scope_unverified") from None
    canary_stage = None
    if not rollback:
        enabled = tuple(
            principal
            for principal in migration.candidate.runtime_principals
            if principal.enabled
        )
        if len(enabled) != 1:
            raise _InstallStageError(_V1_STAGE_ERROR)
        canary_stage = _v1_stage_scope(
            staged_auth,
            ProfileCredentialBinding(
                enabled[0].profile_id, enabled[0].credential_binding_id
            ),
            canary_mcs_pair,
        )
    journal_owner = _V2InstallActivationJournal(Path(_STATE_PATH), owner=state_owner)
    asset = _ControlReleaseHostAsset(
        f"{_STATE_PATH}/registry.json",
        ReleasePayloadSourceV2("registry.json", 0o600, encoded),
        _STATE_CONTEXT.encode("ascii"),
    )
    with (
        _lease_prepared_host_install(
            expected_manifest_sha256, canary_mcs_pair, for_pool_selection=True
        ) as (root, install, journal, assets, tree, require_masks),
        ExitStack() as locks,
    ):
        _require_pid1_view(root)
        if rollback:
            try:
                locks.enter_context(lease_legacy_admission_fence(install))
            except LegacyAdmissionFenceError:
                raise _InstallStageError("pool_selection_scope_unverified") from None
        read_source, _ = locks.enter_context(_lease_legacy_source(root, legacy))
        verify_deferred_homes = None
        if not rollback and migration.deferred_profile_accounts:
            inventory = build_inventory(migration.source, Path("."))
            deferred_home_ids = tuple(
                agent.agent_id
                for agent in inventory.agents.values()
                if agent.account_id in migration.deferred_profile_accounts
            )
            verify_deferred_homes = locks.enter_context(
                _lease_deferred_legacy_homes(
                    root, legacy, legacy_homes, deferred_home_ids
                )
            )
        state = journal_owner._state
        locks.enter_context(
            state.existing_pinned_locked(
                state_owner.lock_identity, exclusive=True, nonblocking=True
            )
        )
        locks.enter_context(host._lock)

        if not rollback:
            _require_selected_host_assets(
                root,
                install,
                journal,
                assets,
                tree,
                expected_manifest_sha256,
                canary_mcs_pair,
                state_owner,
            )
        with (
            _legacy_directory_view(
                root, legacy.directory, legacy, legacy.directory_identity
            ) as legacy_directory,
            _legacy_directory_view(
                root,
                legacy.directory.parent / "locks",
                legacy,
                legacy.admission_directory_identity,
            ) as admission_directory,
            _lease_parent(root, asset.target, owner) as (state_directory, _),
        ):
            if _identity(os.fstat(state_directory)) != state_owner.root_identity:
                raise _InstallStageError("pool_selection_scope_unverified")
            legacy_volume = _state_volume(legacy_directory)
            admission_volume = _state_volume(admission_directory)
            state_volume = _state_volume(state_directory)
        scope = {
            "boot": _label_boot_id(),
            "legacy_path": str(legacy.directory),
            "legacy_owner": list(legacy.owner),
            "legacy_source": {
                "volume": list(legacy_volume) if legacy_volume is not None else None,
                "objects": [
                    list(legacy.directory_identity),
                    list(legacy.mutation_lock_identity),
                    list(legacy.registry_lock_identity),
                    list(legacy.registry_identity),
                ],
            },
            "legacy_bytes": legacy.registry_sha256,
            "legacy_snapshot": migration.source_digest,
            "legacy_admission": {
                "volume": (
                    list(admission_volume) if admission_volume is not None else None
                ),
                "objects": [
                    list(legacy.admission_directory_identity),
                    list(legacy.admission_lock_identity),
                ],
            },
            "state_source": {
                "volume": list(state_volume) if state_volume is not None else None,
                "objects": [
                    list(state_owner.root_identity),
                    list(state_owner.lock_identity),
                ],
            },
        }
        if canary_stage is not None:
            scope["v1_stage"] = canary_stage

        def verify_owners():
            require_masks()
            state._verify_held_existing_locks()
            if (
                read_source() != migration.source
                or host._probe_quiescence_locked(window) != migration.quiescence_after
            ):
                raise _InstallStageError("pool_selection_scope_unverified")
            if verify_deferred_homes is not None:
                verify_deferred_homes()
            if canary_stage is not None:
                _require_protected_v1_stage(root, owner, canary_stage)

        def remove_boot_admission() -> None:
            try:
                with (
                    _open_at(root, "run", _DIRECTORY_FLAGS) as run,
                    _open_at(
                        run,
                        "the-hive-home-broker",
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    ) as runtime,
                ):
                    remove_admission_mount(runtime, legacy.admission_lock_identity + legacy.owner)
            except FileNotFoundError:
                return
            except (OSError, LegacyAdmissionMountError):
                raise _InstallStageError("pool_selection_scope_unverified") from None

        try:
            _transition_pool_selection(
                root,
                install,
                journal,
                owner,
                expected_manifest_sha256,
                asset,
                scope=scope,
                require_quiescence=verify_owners,
                rollback=rollback,
                remove_boot_admission=remove_boot_admission if rollback else None,
            )
        except FleetRootRuntimeHostError:
            raise _InstallStageError("pool_selection_scope_unverified") from None
