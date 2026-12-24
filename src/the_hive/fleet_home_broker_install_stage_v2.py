"""Prepare the verified V2 release in the installer owner's private directory."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field
import fcntl
from hashlib import sha256
from io import BytesIO
import json
import os
import re
from secrets import token_hex
import stat
from zipfile import BadZipFile, ZIP_STORED, ZipFile

from the_hive.fleet_control_release_v2 import (
    _BROKER_SYSUSERS,
    _BROKER_TMPFILES,
    ControlReleaseSpecV2,
    ControlReleaseV2Error,
    ReleasePayloadMemberV2,
    ReleasePayloadSourceV2,
    ReleaseRoleArchiveV2,
    decode_control_release_v2,
    encode_control_release_v2,
    verify_control_release_payload_v2,
    _MAX_ROLE_MEMBERS,
    _ROLE_ARCHIVE_LIMIT,
    _CANARY_HELPER_MODES,
    _CANARY_SYSTEMD_MODES,
    _WORKER_SYSTEMD_MODES,
    _WORKER_PROJECT_SYSTEMD_MODES,
    WORKER_PROJECT_REQUIREMENTS,
    WORKER_PROJECT_REQUIREMENTS_TARGET,
)
from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
from the_hive.fleet_home_v2_cutover import (
    FleetHomeV2CutoverError,
    LocalFleetHomeV2Filesystem,
)


_DIRECTORY_MODE = 0o700
_PUBLISHED_DIRECTORY_MODE = 0o755
_MANIFEST_NAME = "codex-master-control-release-v2.json"
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC
_READ_SIZE = 64 * 1024
_STAGE_NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", re.ASCII)
_GENERATION_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_CURRENT_POINTER = "current-v2"
_POOL_SELECTION_RECEIPT = "host-pool-selection-v2.json"
_PREPARATION = object()
_Identity = tuple[int, int]
_StageTree = dict[tuple[str, ...], dict[str, ReleasePayloadSourceV2 | None]]


class _InstallStageError(ValueError):
    """The installer cannot use this staged generation."""


@dataclass(frozen=True, slots=True, init=False)
class _PreparedControlReleaseGeneration:
    """Successful preparation attested to the current installer invocation."""

    release: ControlReleaseSpecV2
    directory_identity: _Identity
    publish_ready: bool
    _issuer: object = field(repr=False, compare=False)
    _pid: int = field(repr=False, compare=False)
    _tree: _StageTree = field(repr=False, compare=False)
    _pins: dict[tuple[str, ...], _Identity] = field(repr=False, compare=False)

    def __init__(self) -> None:
        raise _InstallStageError("stage_preparation_required")


@dataclass(frozen=True, slots=True)
class _ControlReleaseHostAsset:
    target: str
    member: ReleasePayloadSourceV2 = field(repr=False)
    selinux_context: bytes | None = None


@dataclass(frozen=True, slots=True)
class _ControlReleaseHostAssetPin:
    target: str
    identity: _Identity
    mode: int
    sha256: str


def _control_release_host_assets(
    prepared: _PreparedControlReleaseGeneration, *, canary_mcs_pair: str
) -> tuple[_ControlReleaseHostAsset, ...]:
    """Project the verified roles to the one approved host instance."""
    if (
        type(prepared) is not _PreparedControlReleaseGeneration
        or getattr(prepared, "_issuer", None) is not _PREPARATION
        or prepared._pid != os.getpid()
        or not prepared.publish_ready
    ):
        raise _InstallStageError("stage_preparation_required")
    return _project_control_release_host_assets(prepared._tree, canary_mcs_pair)


def _project_control_release_host_assets(
    tree: _StageTree, canary_mcs_pair: str
) -> tuple[_ControlReleaseHostAsset, ...]:
    try:
        agent = agent_unit_name_for_mcs(canary_mcs_pair)
    except ValueError:
        raise _InstallStageError("stage_canary_instance_invalid") from None
    unit_modes = (
        _WORKER_SYSTEMD_MODES
        if "the-hive-worker-openai-relay@.socket" in tree[("systemd", "system")]
        else _CANARY_SYSTEMD_MODES
    )
    source_targets = {
        **{
            path: "/usr/libexec/" + path.rsplit("/", 1)[1]
            for path in _CANARY_HELPER_MODES
        },
        **{
            path: "/usr/lib/systemd/system/" + path.rsplit("/", 1)[1]
            for path in unit_modes
            if path.startswith("systemd/system/")
        },
        "systemd/dbus-1/system.d/org.the_hive.HomeBrokerControl.conf": "/usr/share/dbus-1/system.d/org.the_hive.HomeBrokerControl.conf",
        _BROKER_SYSUSERS: "/usr/lib/sysusers.d/the-hive-home-broker-v2.conf",
        _BROKER_TMPFILES: "/usr/lib/tmpfiles.d/the-hive-home-broker-v2.conf",
        "systemd/openai-canary/agent.conf": f"/etc/systemd/system/{agent}.d/50-the-hive-v1-openai.conf",
        "systemd/openai-canary/openai-gpt1-requirements.toml": "/etc/the-hive/home-broker/openai-gpt1-requirements.toml",
    }
    if WORKER_PROJECT_REQUIREMENTS.rsplit("/", 1)[1] in tree.get(("systemd", "openai-worker"), {}):
        unit_modes = _WORKER_PROJECT_SYSTEMD_MODES
        source_targets[WORKER_PROJECT_REQUIREMENTS] = WORKER_PROJECT_REQUIREMENTS_TARGET
    assets = []
    try:
        for path, target in source_targets.items():
            *parent, name = path.split("/")
            member = tree[tuple(parent)][name]
            expected_mode = (_CANARY_HELPER_MODES | unit_modes)[path]
            if (
                type(member) is not ReleasePayloadSourceV2
                or member.relative_path != path
                or member.mode != expected_mode
            ):
                raise ValueError
            assets.append(_ControlReleaseHostAsset(target, member))
    except (KeyError, ValueError):
        raise _InstallStageError("release_host_assets_unverified") from None
    return tuple(sorted(assets, key=lambda asset: asset.target))


def _host_file_stamp(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _read_host_asset_pin(
    root_fd: int, asset: _ControlReleaseHostAsset, owner: _Identity
) -> _ControlReleaseHostAssetPin:
    *directories, name = asset.target.removeprefix("/").split("/")
    paths = []
    with ExitStack() as lease:
        parent_fd = root_fd
        for component in directories:
            child_fd = lease.enter_context(
                _open_at(parent_fd, component, _DIRECTORY_FLAGS)
            )
            directory = _require_host_asset_directory(child_fd, owner)
            paths.append((parent_fd, component, directory))
            parent_fd = child_fd
        with _open_at(parent_fd, name, _FILE_FLAGS | os.O_RDONLY | os.O_NONBLOCK) as fd:
            member = asset.member
            before = _require_file(fd, owner, member)
            if asset.selinux_context is not None and (
                os.getxattr(fd, "security.selinux").rstrip(b"\0")
                != asset.selinux_context
            ):
                raise _InstallStageError("release_host_assets_unverified")
            expected = memoryview(member.data)
            while expected:
                data = os.read(fd, min(_READ_SIZE, len(expected)))
                if not data or data != expected[: len(data)]:
                    raise _InstallStageError("release_host_assets_unverified")
                expected = expected[len(data) :]
            if os.read(fd, 1):
                raise _InstallStageError("release_host_assets_unverified")

            before_stamp = _host_file_stamp(before)
            if before_stamp != _host_file_stamp(os.fstat(fd)) or before_stamp != (
                _host_file_stamp(os.stat(name, dir_fd=parent_fd, follow_symlinks=False))
            ):
                raise _InstallStageError("release_host_assets_unverified")
        for prefix_fd, component, directory in paths:
            current = os.stat(component, dir_fd=prefix_fd, follow_symlinks=False)
            if _identity(current) != _identity(directory) or (
                current.st_mode,
                current.st_uid,
                current.st_gid,
            ) != (directory.st_mode, directory.st_uid, directory.st_gid):
                raise _InstallStageError("release_host_assets_unverified")
    return _ControlReleaseHostAssetPin(
        asset.target, _identity(before), member.mode, sha256(member.data).hexdigest()
    )


def _attest_control_release_host_assets(
    root_fd: int,
    prepared: _PreparedControlReleaseGeneration,
    *,
    canary_mcs_pair: str,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Verify installed assets from the pinned filesystem view of the owner."""
    assets = _control_release_host_assets(prepared, canary_mcs_pair=canary_mcs_pair)
    return _attest_host_asset_projection(root_fd, assets)


def install_control_release_v2_host_assets(
    root_fd: int,
    prepared: _PreparedControlReleaseGeneration,
    *,
    canary_mcs_pair: str,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    """Install the first release's verified files into the installer's PID1 view.

    The exclusive installer prepares the fixed parent directories beforehand.
    An interrupted install can recheck and reuse already published files.
    """
    owner = (0, 0)
    if (os.geteuid(), os.getegid()) != owner:
        raise _InstallStageError("release_host_assets_unverified")
    assets = _control_release_host_assets(prepared, canary_mcs_pair=canary_mcs_pair)
    return _install_host_asset_projection(root_fd, assets, owner)


def _install_host_asset_projection(
    root_fd: int,
    assets: tuple[_ControlReleaseHostAsset, ...],
    owner: _Identity,
    *,
    before_publication: Callable[[_ControlReleaseHostAsset, int, str, _Identity], None]
    | None = None,
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    filesystem = LocalFleetHomeV2Filesystem()
    try:
        _require_host_asset_directory(root_fd, owner)
        with ExitStack() as lease:
            missing = []
            pins = {}
            parents = {}
            for asset in assets:
                *directories, name = asset.target.removeprefix("/").split("/")
                path = tuple(directories)
                if path not in parents:
                    parent = root_fd
                    for component in directories:
                        parent = lease.enter_context(
                            _open_at(parent, component, _DIRECTORY_FLAGS)
                        )
                        _require_host_asset_directory(parent, owner)
                    parents[path] = parent
                parent = parents[path]
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    missing.append((asset, parent, name))
                else:
                    pin = _read_host_asset_pin(root_fd, asset, owner)
                    pins[pin.target] = pin.identity

            for asset, parent, name in missing:
                member = asset.member
                temporary = ".the-hive-v2-" + token_hex(16)
                with filesystem.lease_written_file_at(
                    parent, temporary, member.data, member.mode, *owner
                ) as staged:
                    identity = _identity(_require_file(staged, owner, member))
                    try:
                        if asset.selinux_context is not None:
                            os.setxattr(
                                staged, "security.selinux", asset.selinux_context + b"\0"
                            )
                            if os.getxattr(staged, "security.selinux").rstrip(b"\0") != (
                                asset.selinux_context
                            ):
                                raise _InstallStageError("release_host_assets_unverified")
                            os.fsync(staged)
                        named = os.stat(temporary, dir_fd=parent, follow_symlinks=False)
                        if _identity(named) != identity:
                            raise _InstallStageError("release_host_assets_unverified")
                        if before_publication is not None:
                            os.fsync(parent)
                            before_publication(asset, parent, temporary, identity)
                        filesystem.rename_noreplace_at(parent, temporary, name)
                    finally:
                        try:
                            remains = os.stat(
                                temporary, dir_fd=parent, follow_symlinks=False
                            )
                        except FileNotFoundError:
                            pass
                        else:
                            if _identity(remains) == identity:
                                os.unlink(temporary, dir_fd=parent)
                    pins[asset.target] = identity

            # A previous invocation may have renamed an asset without flushing
            # its parent. Confirm durability for reused and newly written names.
            for parent in parents.values():
                os.fsync(parent)
            result = tuple(
                _read_host_asset_pin(root_fd, asset, owner) for asset in assets
            )
            if any(pins[pin.target] != pin.identity for pin in result):
                raise _InstallStageError("release_host_assets_unverified")
            return result
    except (OSError, FleetHomeV2CutoverError):
        raise _InstallStageError("release_host_assets_unverified") from None


def _require_host_asset_directory(descriptor: int, owner: _Identity) -> os.stat_result:
    directory = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(directory.st_mode)
        or (directory.st_uid, directory.st_gid) != owner
        or directory.st_mode & 0o022
    ):
        raise _InstallStageError("release_host_assets_unverified")
    return directory


def _attest_host_asset_projection(
    root_fd: int, assets: tuple[_ControlReleaseHostAsset, ...]
) -> tuple[_ControlReleaseHostAssetPin, ...]:
    owner = (0, 0)
    try:
        if (os.geteuid(), os.getegid()) != owner:
            raise _InstallStageError("release_host_assets_unverified")
        _require_host_asset_directory(root_fd, owner)
        return tuple(_read_host_asset_pin(root_fd, asset, owner) for asset in assets)
    except OSError:
        raise _InstallStageError("release_host_assets_unverified") from None


def _verified_tree(
    release: ControlReleaseSpecV2,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    approved_members: dict[str, tuple[ReleasePayloadMemberV2, ...]],
) -> _StageTree:
    if (
        type(release) is not ControlReleaseSpecV2
        or type(bundles) is not tuple
        or len(bundles) != 4
        or any(type(bundle) is not ReleaseRoleArchiveV2 for bundle in bundles)
        or type(approved_members) is not dict
    ):
        raise _InstallStageError("release_unverified")
    approved = approved_members.copy()
    roles = tuple(payload.role for payload in release.payloads)
    if (
        any(type(bundle.role) is not str for bundle in bundles)
        or tuple(bundle.role for bundle in bundles) != roles
        or set(approved) != set(roles)
    ):
        raise _InstallStageError("release_unverified")
    try:
        verified = [
            verify_control_release_payload_v2(
                release, bundle.role, bundle.raw, approved[bundle.role]
            )
            for bundle in bundles
        ]
    except ControlReleaseV2Error:
        raise _InstallStageError("release_unverified") from None

    tree: _StageTree = {(): {}}
    for bundle, members in zip(bundles, verified, strict=True):
        # The same immutable ZIP bytes were already verified, including the
        # whole raw digest, regular modes, exact member names and contents.
        with ZipFile(BytesIO(bundle.raw)) as archive:
            for member in members:
                *directories, name = member.relative_path.split("/")
                path: tuple[str, ...] = ()
                for directory in directories:
                    if tree[path].setdefault(directory, None) is not None:
                        raise _InstallStageError("release_unverified")
                    path += (directory,)
                    tree.setdefault(path, {})
                if name in tree[path]:
                    raise _InstallStageError("release_unverified")
                tree[path][name] = ReleasePayloadSourceV2(
                    member.relative_path,
                    member.mode,
                    archive.read(member.relative_path),
                )
    # Keep the canonical installation inputs with their extracted members.
    # The boot owner can later bind live unit files to the immutable ZIP bytes.
    tree[()][_MANIFEST_NAME] = ReleasePayloadSourceV2(
        _MANIFEST_NAME, 0o644, encode_control_release_v2(release)
    )
    for bundle in bundles:
        tree[()][bundle.filename] = ReleasePayloadSourceV2(
            bundle.filename, 0o644, bundle.raw
        )
    return tree


@contextmanager
def _open_at(
    parent: int | None, name: str, flags: int, mode: int = 0o600
) -> Iterator[int]:
    descriptor = None
    try:
        descriptor = os.open(name, flags, mode, dir_fd=parent)
        yield descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _identity(info: os.stat_result) -> _Identity:
    return info.st_dev, info.st_ino


def _require_directory(
    descriptor: int, owner: _Identity, pin: _Identity, mode: int = _DIRECTORY_MODE
) -> os.stat_result:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != mode
        or (info.st_uid, info.st_gid) != owner
        or _identity(info) != pin
    ):
        raise _InstallStageError("stage_directory_unverified")
    return info


def _require_file(
    descriptor: int, owner: _Identity, source: ReleasePayloadSourceV2
) -> os.stat_result:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != source.mode
        or info.st_nlink != 1
        or (info.st_uid, info.st_gid) != owner
        or info.st_size != len(source.data)
    ):
        raise _InstallStageError("stage_file_unverified")
    return info


def _write_tree(
    descriptor: int,
    path: tuple[str, ...],
    tree: _StageTree,
    owner: _Identity,
    pins: dict[tuple[str, ...], _Identity],
    child_mode: int,
) -> None:
    device = pins[path][0]
    for name, source in tree[path].items():
        child_path = (*path, name)
        if source is None:
            os.mkdir(name, _DIRECTORY_MODE, dir_fd=descriptor)
            with _open_at(descriptor, name, _DIRECTORY_FLAGS) as child:
                pin = _identity(os.fstat(child))
                if pin[0] != device:
                    raise _InstallStageError("stage_directory_unverified")
                _require_directory(child, owner, pin)
                pins[child_path] = pin
                _write_tree(child, child_path, tree, owner, pins, child_mode)
                if child_mode != _DIRECTORY_MODE:
                    os.fchmod(child, child_mode)
                    _require_directory(child, owner, pin, child_mode)
                    os.fsync(child)
        else:
            flags = _FILE_FLAGS | os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with _open_at(descriptor, name, flags) as child:
                remaining = memoryview(source.data)
                while remaining:
                    written = os.write(child, remaining[:_READ_SIZE])
                    if written <= 0:
                        raise _InstallStageError("stage_write_unconfirmed")
                    remaining = remaining[written:]
                os.fchmod(child, source.mode)
                pin = _identity(_require_file(child, owner, source))
                if pin[0] != device:
                    raise _InstallStageError("stage_file_unverified")
                pins[child_path] = pin
                os.fsync(child)
    os.fsync(descriptor)


def _require_names(descriptor: int, expected: set[str]) -> None:
    with os.scandir(descriptor) as entries:
        for entry in entries:
            if entry.name not in expected:
                raise _InstallStageError("stage_contents_unverified")
            expected.remove(entry.name)
    if expected:
        raise _InstallStageError("stage_contents_unverified")


def _read_back(
    descriptor: int,
    path: tuple[str, ...],
    tree: _StageTree,
    owner: _Identity,
    pins: dict[tuple[str, ...], _Identity] | None,
    child_mode: int,
    root_mode: int = _DIRECTORY_MODE,
    *,
    device: int | None = None,
    visit: Callable[[tuple[str, ...], int, os.stat_result], None] | None = None,
) -> None:
    mode = child_mode if path else root_mode
    pin = _identity(os.fstat(descriptor)) if pins is None else pins[path]
    directory = _require_directory(descriptor, owner, pin, mode)
    if device is not None and directory.st_dev != device:
        raise _InstallStageError("stage_readback_unconfirmed")
    _require_names(descriptor, set(tree[path]))
    for name, source in tree[path].items():
        child_path = (*path, name)
        if source is None:
            with _open_at(descriptor, name, _DIRECTORY_FLAGS) as child:
                _read_back(
                    child,
                    child_path,
                    tree,
                    owner,
                    pins,
                    child_mode,
                    root_mode,
                    device=directory.st_dev,
                    visit=visit,
                )
        else:
            # Avoid blocking even if the name was replaced by a FIFO.
            with _open_at(
                descriptor, name, _FILE_FLAGS | os.O_RDONLY | os.O_NONBLOCK
            ) as child:
                before = _require_file(child, owner, source)
                if before.st_dev != directory.st_dev or (
                    pins is not None and _identity(before) != pins[child_path]
                ):
                    raise _InstallStageError("stage_readback_unconfirmed")
                offset = 0
                while offset < len(source.data):
                    data = os.read(child, min(_READ_SIZE, len(source.data) - offset))
                    if not data or data != source.data[offset : offset + len(data)]:
                        raise _InstallStageError("stage_readback_unconfirmed")
                    offset += len(data)
                after = _require_file(child, owner, source)
                if before.st_ctime_ns != after.st_ctime_ns:
                    raise _InstallStageError("stage_readback_unconfirmed")
                if visit is not None:
                    visit(child_path, child, after)
    after = _require_directory(descriptor, owner, pin, mode)
    if directory.st_ctime_ns != after.st_ctime_ns:
        raise _InstallStageError("stage_readback_unconfirmed")
    if visit is not None:
        visit(path, descriptor, after)


def _prepare_generation(
    directory_fd: int,
    directory_identity: _Identity,
    release: ControlReleaseSpecV2,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    approved_members: dict[str, tuple[ReleasePayloadMemberV2, ...]],
    *,
    owner: _Identity,
    publish_ready: bool = False,
) -> _PreparedControlReleaseGeneration:
    """Internal same-owner filesystem implementation, also exercised by tests."""
    if (
        type(directory_fd) is not int
        or directory_fd < 0
        or type(directory_identity) is not tuple
        or len(directory_identity) != 2
        or any(type(value) is not int for value in directory_identity)
        or type(publish_ready) is not bool
        or (os.geteuid(), os.getegid()) != owner
    ):
        raise _InstallStageError("stage_directory_unverified")
    tree = _verified_tree(release, bundles, approved_members)
    child_mode = _PUBLISHED_DIRECTORY_MODE if publish_ready else _DIRECTORY_MODE
    try:
        _require_directory(directory_fd, owner, directory_identity)
        # Reopen the pinned directory itself to avoid sharing its scan offset
        # or changing flags on the owner's borrowed descriptor.
        with _open_at(directory_fd, ".", _DIRECTORY_FLAGS) as stage:
            _require_directory(stage, owner, directory_identity)
            with os.scandir(stage) as entries:
                if next(entries, None) is not None:
                    raise _InstallStageError("stage_not_empty")
            pins = {(): directory_identity}
            _write_tree(stage, (), tree, owner, pins, child_mode)
            # Open a fresh view after writing. Btrfs can preserve an older
            # directory view for a descriptor opened before its entries.
            with _open_at(stage, ".", _DIRECTORY_FLAGS) as readback:
                _read_back(readback, (), tree, owner, pins, child_mode)
            _require_directory(directory_fd, owner, directory_identity)
            if publish_ready:
                os.fchmod(stage, _PUBLISHED_DIRECTORY_MODE)
                os.fsync(stage)
                _require_directory(
                    directory_fd, owner, directory_identity, _PUBLISHED_DIRECTORY_MODE
                )
    except OSError:
        raise _InstallStageError("stage_preparation_unconfirmed") from None
    prepared = object.__new__(_PreparedControlReleaseGeneration)
    object.__setattr__(prepared, "release", release)
    object.__setattr__(prepared, "directory_identity", directory_identity)
    object.__setattr__(prepared, "publish_ready", publish_ready)
    object.__setattr__(prepared, "_issuer", _PREPARATION)
    object.__setattr__(prepared, "_pid", os.getpid())
    object.__setattr__(prepared, "_tree", tree)
    object.__setattr__(prepared, "_pins", pins)
    return prepared


def prepare_control_release_v2_generation(
    directory_fd: int,
    directory_identity: _Identity,
    release: ControlReleaseSpecV2,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    approved_members: dict[str, tuple[ReleasePayloadMemberV2, ...]],
    *,
    publish_ready: bool = False,
) -> _PreparedControlReleaseGeneration:
    """Extract four approved ZIP roles into the install owner's empty stage.

    The install owner independently qualifies the release and owns an existing
    private root:root directory exclusively for this call. It supplies a
    borrowed descriptor and pin and retains control of their lifetime.
    Successful preparation requires both durability and exact readback. A
    failed stage may have residue and must be discarded by its owner. No
    install journal, ready marker or active release pointer is changed here.
    The publish-ready tree must stay under an owner-private parent until its
    eventual publication as the immutable digest-named generation.
    """
    return _prepare_generation(
        directory_fd,
        directory_identity,
        release,
        bundles,
        approved_members,
        owner=(0, 0),
        publish_ready=publish_ready,
    )


def _publish_prepared_generation(
    prepared: _PreparedControlReleaseGeneration,
    stage_parent_fd: int,
    stage_parent_identity: _Identity,
    stage_name: str,
    generations_fd: int,
    generations_identity: _Identity,
    *,
    owner: _Identity,
) -> str:
    if (
        type(prepared) is not _PreparedControlReleaseGeneration
        or getattr(prepared, "_issuer", None) is not _PREPARATION
        or prepared._pid != os.getpid()
        or prepared.publish_ready is not True
        or type(stage_name) is not str
        or _STAGE_NAME.fullmatch(stage_name) is None
        or (os.geteuid(), os.getegid()) != owner
    ):
        raise _InstallStageError("stage_publication_unverified")
    manifest = encode_control_release_v2(prepared.release)
    digest = sha256(manifest).hexdigest()
    candidate = prepared.directory_identity
    try:
        _require_directory(stage_parent_fd, owner, stage_parent_identity)
        _require_directory(
            generations_fd, owner, generations_identity, _PUBLISHED_DIRECTORY_MODE
        )
        if (
            stage_parent_identity[0] != generations_identity[0]
            or candidate[0] != generations_identity[0]
        ):
            raise _InstallStageError("stage_publication_unverified")
        with _open_at(stage_parent_fd, stage_name, _DIRECTORY_FLAGS) as source:
            _read_back(
                source,
                (),
                prepared._tree,
                owner,
                prepared._pins,
                _PUBLISHED_DIRECTORY_MODE,
                _PUBLISHED_DIRECTORY_MODE,
            )
            if (
                _identity(
                    os.stat(stage_name, dir_fd=stage_parent_fd, follow_symlinks=False)
                )
                != candidate
            ):
                raise _InstallStageError("stage_publication_unverified")
            LocalFleetHomeV2Filesystem().rename_noreplace_between_at(
                stage_parent_fd, stage_name, generations_fd, digest
            )
            os.fsync(generations_fd)
            os.fsync(stage_parent_fd)
            with _open_at(generations_fd, digest, _DIRECTORY_FLAGS) as published:
                _read_back(
                    published,
                    (),
                    prepared._tree,
                    owner,
                    prepared._pins,
                    _PUBLISHED_DIRECTORY_MODE,
                    _PUBLISHED_DIRECTORY_MODE,
                )
    except (OSError, FleetHomeV2CutoverError):
        raise _InstallStageError("stage_publication_unconfirmed") from None
    return digest


def publish_control_release_v2_generation(
    prepared: _PreparedControlReleaseGeneration,
    stage_parent_fd: int,
    stage_parent_identity: _Identity,
    stage_name: str,
    generations_fd: int,
    generations_identity: _Identity,
) -> str:
    """Publish the owner's unchanged stage without switching the active release.

    The exclusive installer owns both directory leases from preparation
    through publication. A failed publication may have moved the immutable
    candidate and must be reconciled before another mutation. No previous
    generation or active pointer is overwritten here.
    """
    return _publish_prepared_generation(
        prepared,
        stage_parent_fd,
        stage_parent_identity,
        stage_name,
        generations_fd,
        generations_identity,
        owner=(0, 0),
    )


def _read_pointer_at(
    parent: int, name: str, owner: _Identity
) -> tuple[str, _Identity] | None:
    try:
        before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (
        not stat.S_ISLNK(before.st_mode)
        or (before.st_uid, before.st_gid) != owner
        or before.st_nlink != 1
    ):
        raise _InstallStageError("stage_pointer_unverified")
    target = os.readlink(name, dir_fd=parent)
    prefix, slash, digest = target.partition("/")
    after = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (
        prefix != "generations"
        or slash != "/"
        or _GENERATION_DIGEST.fullmatch(digest) is None
        or _identity(before) != _identity(after)
        or before.st_ctime_ns != after.st_ctime_ns
    ):
        raise _InstallStageError("stage_pointer_unverified")
    return digest, _identity(before)


def _read_generation_file(
    parent: int, name: str, owner: _Identity, maximum: int
) -> bytes:
    flags = _FILE_FLAGS | os.O_RDONLY | os.O_NONBLOCK
    with _open_at(parent, name, flags) as fd:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_dev != os.fstat(parent).st_dev
            or stat.S_IMODE(before.st_mode) != 0o644
            or (before.st_uid, before.st_gid) != owner
            or before.st_nlink != 1
            or not 0 < before.st_size <= maximum
        ):
            raise _InstallStageError("stage_pointer_unverified")
        content = bytearray()
        while len(content) < before.st_size:
            data = os.read(fd, min(_READ_SIZE, before.st_size - len(content)))
            if not data:
                raise _InstallStageError("stage_pointer_unverified")
            content.extend(data)
        raw = bytes(content)
        after = _require_file(fd, owner, ReleasePayloadSourceV2(name, 0o644, raw))
        if before.st_ctime_ns != after.st_ctime_ns or before.st_size != len(raw):
            raise _InstallStageError("stage_pointer_unverified")
        return raw


def _require_published_generation(
    parent: int, digest: str, owner: _Identity
) -> tuple[ControlReleaseSpecV2, _StageTree]:
    with _open_at(parent, digest, _DIRECTORY_FLAGS) as directory:
        info = os.fstat(directory)
        _require_directory(directory, owner, _identity(info), _PUBLISHED_DIRECTORY_MODE)
        if info.st_dev != os.fstat(parent).st_dev:
            raise _InstallStageError("stage_pointer_unverified")
        manifest = _read_generation_file(directory, _MANIFEST_NAME, owner, 16 * 1024)
        if sha256(manifest).hexdigest() != digest:
            raise _InstallStageError("stage_pointer_unverified")
        try:
            version = json.loads(manifest)["payload_version"]
            release = decode_control_release_v2(manifest, version)
            bundles = tuple(
                ReleaseRoleArchiveV2(
                    payload.role,
                    _read_generation_file(
                        directory,
                        ReleaseRoleArchiveV2(payload.role, b"").filename,
                        owner,
                        _ROLE_ARCHIVE_LIMIT[payload.role],
                    ),
                )
                for payload in release.payloads
            )
            approved = _members_of_pinned_bundles(release, bundles)
        except (
            BadZipFile,
            KeyError,
            ValueError,
            TypeError,
            RuntimeError,
            RecursionError,
        ):
            raise _InstallStageError("stage_pointer_unverified") from None
        tree = _verified_tree(release, bundles, approved)
        _read_back(
            directory,
            (),
            tree,
            owner,
            None,
            _PUBLISHED_DIRECTORY_MODE,
            _PUBLISHED_DIRECTORY_MODE,
            device=info.st_dev,
        )
        return release, tree


def _members_of_pinned_bundles(
    release: ControlReleaseSpecV2, bundles: tuple[ReleaseRoleArchiveV2, ...]
) -> dict[str, tuple[ReleasePayloadMemberV2, ...]]:
    if (
        type(bundles) is not tuple
        or any(type(bundle) is not ReleaseRoleArchiveV2 for bundle in bundles)
        or tuple(bundle.role for bundle in bundles)
        != tuple(payload.role for payload in release.payloads)
    ):
        raise _InstallStageError("release_unverified")
    approved = {}
    for payload, bundle in zip(release.payloads, bundles, strict=True):
        raw = bundle.raw
        if (
            type(raw) is not bytes
            or not 0 < len(raw) <= _ROLE_ARCHIVE_LIMIT[payload.role]
            or sha256(raw).hexdigest() != payload.sha256
        ):
            raise _InstallStageError("release_unverified")
        with ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            if not 0 < len(entries) <= _MAX_ROLE_MEMBERS:
                raise _InstallStageError("release_unverified")
            members = []
            for entry in entries:
                if entry.compress_type != ZIP_STORED or entry.file_size > len(raw):
                    raise _InstallStageError("release_unverified")
                members.append(
                    ReleasePayloadMemberV2(
                        entry.filename,
                        sha256(archive.read(entry)).hexdigest(),
                        (entry.external_attr >> 16) & 0o777,
                    )
                )
            approved[payload.role] = tuple(members)
    return approved


@contextmanager
def _install_child(
    parent: int,
    name: str,
    mode: int,
    owner: _Identity,
    *,
    previous_mode: int | None = None,
) -> Iterator[tuple[int, _Identity]]:
    created = False
    try:
        os.mkdir(name, mode, dir_fd=parent)
        created = True
    except FileExistsError:
        pass
    with _open_at(parent, name, _DIRECTORY_FLAGS) as child:
        info = os.fstat(child)
        identity = _identity(info)
        if created:
            os.fchmod(child, mode)
            os.fsync(child)
        observed_mode = stat.S_IMODE(os.fstat(child).st_mode)
        expected_mode = observed_mode if observed_mode == previous_mode else mode
        _require_directory(child, owner, identity, expected_mode)
        if (
            info.st_dev != os.fstat(parent).st_dev
            or _identity(os.stat(name, dir_fd=parent, follow_symlinks=False))
            != identity
        ):
            raise _InstallStageError("stage_directory_unverified")
        os.fsync(parent)
        yield child, identity
        if _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != identity:
            raise _InstallStageError("stage_directory_unverified")


@contextmanager
def _lease_installation(
    base_fd: int, base_identity: _Identity, owner: _Identity
) -> Iterator[tuple[int, int, _Identity]]:
    if (os.geteuid(), os.getegid()) != owner:
        raise _InstallStageError("stage_directory_unverified")
    # A new file description makes separate calls mutually exclusive even if
    # they were given the same borrowed directory descriptor.
    with _open_at(base_fd, ".", _DIRECTORY_FLAGS) as base:
        mode = stat.S_IMODE(os.fstat(base).st_mode)
        if mode not in (0o555, _PUBLISHED_DIRECTORY_MODE):
            raise _InstallStageError("stage_directory_unverified")
        _require_directory(base, owner, base_identity, mode)
        with _install_child(base, ".install-v2", _DIRECTORY_MODE, owner) as (
            staging,
            staging_identity,
        ):
            try:
                fcntl.flock(staging, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise _InstallStageError("stage_install_owner_busy") from None
            yield base, staging, staging_identity


def _install_approved_generation(
    base_fd: int,
    base_identity: _Identity,
    manifest: bytes,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    *,
    expected_manifest_sha256: str,
    owner: _Identity,
) -> str:
    if (
        (os.geteuid(), os.getegid()) != owner
        or type(manifest) is not bytes
        or not 0 < len(manifest) <= 16 * 1024
        or type(expected_manifest_sha256) is not str
        or sha256(manifest).hexdigest() != expected_manifest_sha256
    ):
        raise _InstallStageError("release_unverified")
    try:
        release = decode_control_release_v2(
            manifest, json.loads(manifest)["payload_version"]
        )
        approved = _members_of_pinned_bundles(release, bundles)
    except (BadZipFile, KeyError, ValueError, TypeError, RuntimeError, RecursionError):
        raise _InstallStageError("release_unverified") from None

    digest = expected_manifest_sha256
    try:
        with _lease_installation(base_fd, base_identity, owner) as (
            base,
            staging,
            staging_identity,
        ):
            current = _read_pointer_at(base, _CURRENT_POINTER, owner)
            with _install_child(base, "generations", _PUBLISHED_DIRECTORY_MODE, owner) as (
                generations,
                generations_identity,
            ):
                try:
                    os.stat(digest, dir_fd=generations, follow_symlinks=False)
                except FileNotFoundError:
                    if current is not None and current[0] == digest:
                        raise _InstallStageError("stage_pointer_precondition_failed")
                else:
                    _require_published_generation(generations, digest, owner)
                    os.fsync(generations)
                    os.fsync(staging)
                    return digest
                stage_name = "candidate-" + token_hex(16)
                os.mkdir(stage_name, _DIRECTORY_MODE, dir_fd=staging)
                with _open_at(staging, stage_name, _DIRECTORY_FLAGS) as stage:
                    prepared = _prepare_generation(
                        stage,
                        _identity(os.fstat(stage)),
                        release,
                        bundles,
                        approved,
                        owner=owner,
                        publish_ready=True,
                    )
                    if _read_pointer_at(base, _CURRENT_POINTER, owner) != current:
                        raise _InstallStageError("stage_pointer_precondition_failed")
                    return _publish_prepared_generation(
                        prepared,
                        staging,
                        staging_identity,
                        stage_name,
                        generations,
                        generations_identity,
                        owner=owner,
                    )
    except OSError:
        raise _InstallStageError("stage_publication_unconfirmed") from None


def install_approved_control_release_v2_package(
    manifest: bytes,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    *,
    expected_manifest_sha256: str,
) -> str:
    """Prepare the approved package in PID1's filesystem without selecting it."""
    owner = (0, 0)
    if (os.geteuid(), os.getegid()) != owner:
        raise _InstallStageError("stage_directory_unverified")
    if (
        type(manifest) is not bytes
        or not 0 < len(manifest) <= 16 * 1024
        or sha256(manifest).hexdigest() != expected_manifest_sha256
    ):
        raise _InstallStageError("release_unverified")
    with (
        _open_at(None, "/proc/1/root", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        as root,
        _open_at(root, "usr", _DIRECTORY_FLAGS) as usr,
        _open_at(usr, "lib", _DIRECTORY_FLAGS) as lib,
    ):
        for directory in (root, usr, lib):
            _require_host_asset_directory(directory, owner)
        with _install_child(
            lib, "the-hive-home-broker", 0o755, owner, previous_mode=0o555
        ) as (base, pin):
            return _install_approved_generation(
                base,
                pin,
                manifest,
                bundles,
                expected_manifest_sha256=expected_manifest_sha256,
                owner=owner,
            )


def attest_active_control_release_v2(
    base_fd: int,
    base_identity: _Identity,
    system_root_fd: int,
    expected_manifest_sha256: str,
    *,
    canary_mcs_pair: str,
) -> tuple[ControlReleaseSpecV2, tuple[_ControlReleaseHostAssetPin, ...]]:
    """Rebuild the Boot evidence from the approved digest and the live PID1 view."""
    release, pins, _ = _attest_active_control_release_with_systemd_archive(
        base_fd,
        base_identity,
        system_root_fd,
        expected_manifest_sha256,
        canary_mcs_pair=canary_mcs_pair,
    )
    return release, pins


def _attest_active_control_release_with_systemd_archive(
    base_fd: int,
    base_identity: _Identity,
    system_root_fd: int,
    expected_manifest_sha256: str,
    *,
    canary_mcs_pair: str,
) -> tuple[ControlReleaseSpecV2, tuple[_ControlReleaseHostAssetPin, ...], bytes]:
    owner = (0, 0)
    if (
        (os.geteuid(), os.getegid()) != owner
        or type(expected_manifest_sha256) is not str
        or _GENERATION_DIGEST.fullmatch(expected_manifest_sha256) is None
    ):
        raise _InstallStageError("stage_pointer_unverified")
    try:
        mode = stat.S_IMODE(os.fstat(base_fd).st_mode)
        if mode not in (0o555, _PUBLISHED_DIRECTORY_MODE):
            raise _InstallStageError("stage_pointer_unverified")
        _require_directory(base_fd, owner, base_identity, mode)
        pointer = _read_pointer_at(base_fd, _CURRENT_POINTER, owner)
        if pointer is None or pointer[0] != expected_manifest_sha256:
            raise _InstallStageError("stage_pointer_precondition_failed")
        with _open_at(base_fd, "generations", _DIRECTORY_FLAGS) as generations:
            generation_root = _identity(os.fstat(generations))
            _require_directory(
                generations, owner, generation_root, _PUBLISHED_DIRECTORY_MODE
            )
            if generation_root[0] != base_identity[0]:
                raise _InstallStageError("stage_pointer_unverified")
            release, tree = _require_published_generation(
                generations, expected_manifest_sha256, owner
            )
            assets = _project_control_release_host_assets(tree, canary_mcs_pair)
            pins = _attest_host_asset_projection(system_root_fd, assets)
            if (
                _read_pointer_at(base_fd, _CURRENT_POINTER, owner) != pointer
                or _identity(
                    os.stat("generations", dir_fd=base_fd, follow_symlinks=False)
                )
                != generation_root
            ):
                raise _InstallStageError("stage_pointer_precondition_failed")
    except OSError:
        raise _InstallStageError("stage_pointer_unverified") from None
    systemd_archive = tree[()][ReleaseRoleArchiveV2("systemd_units", b"").filename]
    assert systemd_archive is not None
    return release, pins, systemd_archive.data


def _switch_active_generation(
    base: int,
    base_identity: _Identity,
    expected_current: str | None,
    incoming: str | None,
    *,
    owner: _Identity,
) -> None:
    if (
        (os.geteuid(), os.getegid()) != owner
        or (
            incoming is not None
            and (
                type(incoming) is not str
                or _GENERATION_DIGEST.fullmatch(incoming) is None
            )
        )
        or (
            expected_current is not None
            and (
                type(expected_current) is not str
                or _GENERATION_DIGEST.fullmatch(expected_current) is None
            )
        )
        or incoming == expected_current
    ):
        raise _InstallStageError("stage_pointer_unverified")
    base_mode = stat.S_IMODE(os.fstat(base).st_mode)
    if base_mode not in (0o555, _PUBLISHED_DIRECTORY_MODE):
        raise _InstallStageError("stage_pointer_unverified")
    _require_directory(base, owner, base_identity, base_mode)
    previous = _read_pointer_at(base, _CURRENT_POINTER, owner)
    if (previous[0] if previous is not None else None) != expected_current:
        raise _InstallStageError("stage_pointer_precondition_failed")
    generation_directory = (
        _open_at(base, "generations", _DIRECTORY_FLAGS)
        if incoming is not None
        else nullcontext()
    )
    with generation_directory as generations:
        if incoming is not None:
            generations_info = os.fstat(generations)
            _require_directory(
                generations,
                owner,
                _identity(generations_info),
                _PUBLISHED_DIRECTORY_MODE,
            )
            if generations_info.st_dev != base_identity[0]:
                raise _InstallStageError("stage_pointer_unverified")
            _require_published_generation(generations, incoming, owner)
        filesystem = LocalFleetHomeV2Filesystem()
        temporary = "current-v2.next-" + token_hex(16)
        if incoming is None:
            if _read_pointer_at(base, _CURRENT_POINTER, owner) != previous:
                raise _InstallStageError("stage_pointer_precondition_failed")
            filesystem.rename_noreplace_at(base, _CURRENT_POINTER, temporary)
            os.fsync(base)
            if (
                _read_pointer_at(base, _CURRENT_POINTER, owner) is not None
                or _read_pointer_at(base, temporary, owner) != previous
            ):
                raise _InstallStageError("stage_pointer_switch_unconfirmed")
            os.unlink(temporary, dir_fd=base)
            os.fsync(base)
            return
        os.symlink(f"generations/{incoming}", temporary, dir_fd=base)
        staged = _read_pointer_at(base, temporary, owner)
        if staged is None or staged[0] != incoming:
            raise _InstallStageError("stage_pointer_unverified")
        if _read_pointer_at(base, _CURRENT_POINTER, owner) != previous:
            raise _InstallStageError("stage_pointer_precondition_failed")
        if previous is None:
            filesystem.rename_noreplace_at(base, temporary, _CURRENT_POINTER)
        else:
            filesystem.exchange_at(base, temporary, _CURRENT_POINTER)
        os.fsync(base)
        if (
            _read_pointer_at(base, _CURRENT_POINTER, owner) != staged
            or _read_pointer_at(base, temporary, owner) != previous
        ):
            raise _InstallStageError("stage_pointer_switch_unconfirmed")
        if previous is not None:
            os.unlink(temporary, dir_fd=base)
            os.fsync(base)


def switch_control_release_v2_generation(
    base_fd: int,
    base_identity: _Identity,
    expected_current: str | None,
    incoming: str | None,
) -> None:
    """Switch or restore the active pointer using the package owner's lock.

    The install owner qualifies the rollback target and persists the intended
    transition first. This operation fully revalidates the incoming generation.
    The outgoing pointer is compared without depending on its tree. The owner
    reconciles the pointer and any staged name after an uncertain transition.
    An absent incoming generation restores the uninstalled pointer state.
    """
    try:
        owner = (0, 0)
        with _lease_installation(base_fd, base_identity, owner) as (base, journal, _):
            try:
                os.stat(_POOL_SELECTION_RECEIPT, dir_fd=journal, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise _InstallStageError("stage_pool_selection_requires_owner")
            _switch_active_generation(
                base, base_identity, expected_current, incoming, owner=owner
            )
    except (OSError, FleetHomeV2CutoverError):
        raise _InstallStageError("stage_pointer_switch_unconfirmed") from None
