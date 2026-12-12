"""Prepare the verified V2 release in the installer owner's private directory."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from io import BytesIO
import os
import stat
from zipfile import ZipFile

from the_hive.fleet_control_release_v2 import (
    ControlReleaseSpecV2,
    ControlReleaseV2Error,
    ReleasePayloadMemberV2,
    ReleasePayloadSourceV2,
    ReleaseRoleArchiveV2,
    encode_control_release_v2,
    verify_control_release_payload_v2,
)


_DIRECTORY_MODE = 0o700
_MANIFEST_NAME = "codex-master-control-release-v2.json"
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC
_READ_SIZE = 64 * 1024
_Identity = tuple[int, int]
_StageTree = dict[tuple[str, ...], dict[str, ReleasePayloadSourceV2 | None]]


class _InstallStageError(ValueError):
    """The installer cannot use this staged generation."""


@dataclass(frozen=True, slots=True)
class _PreparedControlReleaseGeneration:
    """Successful preparation attested to the current installer invocation."""

    release: ControlReleaseSpecV2
    directory_identity: _Identity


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
def _open_at(parent: int, name: str, flags: int, mode: int = 0o600) -> Iterator[int]:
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
    descriptor: int, owner: _Identity, pin: _Identity
) -> os.stat_result:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != _DIRECTORY_MODE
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
                _write_tree(child, child_path, tree, owner, pins)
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
    pins: dict[tuple[str, ...], _Identity],
) -> None:
    directory = _require_directory(descriptor, owner, pins[path])
    _require_names(descriptor, set(tree[path]))
    for name, source in tree[path].items():
        child_path = (*path, name)
        if source is None:
            with _open_at(descriptor, name, _DIRECTORY_FLAGS) as child:
                _read_back(child, child_path, tree, owner, pins)
        else:
            # Avoid blocking even if the name was replaced by a FIFO.
            with _open_at(
                descriptor, name, _FILE_FLAGS | os.O_RDONLY | os.O_NONBLOCK
            ) as child:
                before = _require_file(child, owner, source)
                if _identity(before) != pins[child_path]:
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
    after = _require_directory(descriptor, owner, pins[path])
    if directory.st_ctime_ns != after.st_ctime_ns:
        raise _InstallStageError("stage_readback_unconfirmed")


def _prepare_generation(
    directory_fd: int,
    directory_identity: _Identity,
    release: ControlReleaseSpecV2,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    approved_members: dict[str, tuple[ReleasePayloadMemberV2, ...]],
    *,
    owner: _Identity,
) -> _PreparedControlReleaseGeneration:
    """Internal same-owner filesystem implementation, also exercised by tests."""
    if (
        type(directory_fd) is not int
        or directory_fd < 0
        or type(directory_identity) is not tuple
        or len(directory_identity) != 2
        or any(type(value) is not int for value in directory_identity)
        or (os.geteuid(), os.getegid()) != owner
    ):
        raise _InstallStageError("stage_directory_unverified")
    tree = _verified_tree(release, bundles, approved_members)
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
            _write_tree(stage, (), tree, owner, pins)
            # Open a fresh view after writing. Btrfs can preserve an older
            # directory view for a descriptor opened before its entries.
            with _open_at(stage, ".", _DIRECTORY_FLAGS) as readback:
                _read_back(readback, (), tree, owner, pins)
            _require_directory(directory_fd, owner, directory_identity)
    except OSError:
        raise _InstallStageError("stage_preparation_unconfirmed") from None
    return _PreparedControlReleaseGeneration(release, directory_identity)


def prepare_control_release_v2_generation(
    directory_fd: int,
    directory_identity: _Identity,
    release: ControlReleaseSpecV2,
    bundles: tuple[ReleaseRoleArchiveV2, ...],
    approved_members: dict[str, tuple[ReleasePayloadMemberV2, ...]],
) -> _PreparedControlReleaseGeneration:
    """Extract four approved ZIP roles into the install owner's empty stage.

    The install owner independently qualifies the release and owns an existing
    private root:root directory exclusively for this call. It supplies a
    borrowed descriptor and pin and retains control of their lifetime.
    Successful preparation requires both durability and exact readback. A
    failed stage may have residue and must be discarded by its owner. No
    install journal, ready marker or active release pointer is changed here.
    """
    return _prepare_generation(
        directory_fd,
        directory_identity,
        release,
        bundles,
        approved_members,
        owner=(0, 0),
    )
