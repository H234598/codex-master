"""Comparison-only pins for an already accepted protection revision."""

from dataclasses import asdict, dataclass, replace
import base64
import ctypes
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys

from the_hive.hive import repositories
from the_hive.hive.lifecycle_boot import _BootScope, _require
from the_hive.hive.state import VaultProtectionError, _VaultLease, _same_rebind_volume


def _historical_foreign_mount_changed(previous, successor):
    """Detect a changed foreign source even when the candidate also changes scope."""
    old_meta = getattr(previous, "vault_metadata", None)
    new_meta = getattr(successor, "vault_metadata", None)
    if not isinstance(old_meta, repositories.RegisteredMetadata) or not isinstance(
        new_meta, repositories.RegisteredMetadata
    ):
        return False
    origins = {item.origin: item.physical_boundary for item in new_meta.historical_protections}
    for deny in old_meta.historical_protections:
        old_boundary = deny.physical_boundary
        if deny.origin not in origins or old_boundary.terminal_directory is None:
            continue
        old_mount = old_boundary.terminal_directory.mount
        terminal = origins[deny.origin].terminal_directory
        if old_mount.filesystem == "fuseblk" and (
            terminal is None
            or (old_mount.source, old_mount.device) != (terminal.mount.source, terminal.mount.device)
        ):
            return True
    return False


def _historical_deny_remount(previous, successor):
    """Recognize a same-boot renumbering confined to one retained deny mount."""
    changed = _single_historical_deny_delta(previous, successor)
    if changed is None:
        return None
    old, new = changed
    prior = old.physical_boundary.terminal_directory
    current = new.physical_boundary.terminal_directory
    if prior is None or current is None or old.origin != new.origin:
        return None
    a, b = prior.mount, current.mount
    mountpoint = a.mountpoint
    if (
        not _only_historical_mount_numbers_changed(a, b)
        or not all(_mount_source_matches_directory(node) for node in (prior, current))
        or any(pin.path.is_relative_to(mountpoint) for pin in successor.vault_metadata.directories)
        or _project_uses_mount(successor.repositories, mountpoint)
        or not _retained_deny_boundaries_match(old, new, prior, current)
    ):
        return None
    return a, b


def _single_historical_deny_delta(previous, successor):
    old_meta = getattr(previous, "vault_metadata", None)
    new_meta = getattr(successor, "vault_metadata", None)
    if not isinstance(old_meta, repositories.RegisteredMetadata) or not isinstance(
        new_meta, repositories.RegisteredMetadata
    ):
        return None
    if (
        old_meta.protection_owner is None
        or new_meta.protection_owner != replace(
            old_meta.protection_owner, revision=old_meta.protection_owner.revision + 1
        )
        or len(old_meta.historical_protections) != len(new_meta.historical_protections)
        or replace(
            old_meta, protection_owner=new_meta.protection_owner,
            historical_protections=new_meta.historical_protections,
        ) != new_meta
        or dict(previous.canonical_payload(), vault_metadata=None)
        != dict(successor.canonical_payload(), vault_metadata=None)
    ):
        return None
    changed = [
        (old, new) for old, new in zip(
            old_meta.historical_protections, new_meta.historical_protections, strict=True
        ) if old != new
    ]
    return changed[0] if len(changed) == 1 else None


def _mount_source_matches_directory(node):
    number = node.identity.device
    return (
        re.fullmatch(r"/dev/[a-zA-Z0-9]+", node.mount.source) is not None
        and node.mount.device == f"{os.major(number)}:{os.minor(number)}"
    )


def _project_uses_mount(projects, mountpoint):
    return any(
        value is not None and Path(value).is_relative_to(mountpoint)
        for row in projects
        for value in (row.get("project_container"), getattr(row.get("common_git_identity"), "path", None))
    )


def _retained_deny_boundaries_match(old, new, prior, current):
    a, b = prior.mount, current.mount
    mountpoint = a.mountpoint

    def rebound(node):
        if node is None or node.mount != a or node.identity.device != prior.identity.device:
            return node
        return replace(node, mount=b, identity=replace(node.identity, device=current.identity.device))

    def boundary(old_boundary):
        return replace(
            old_boundary,
            directories=tuple(rebound(node) for node in old_boundary.directories),
            terminal_directory=rebound(old_boundary.terminal_directory),
        )

    return (
        current.path == prior.path
        and prior.path.is_relative_to(mountpoint)
        and (
            prior.path == mountpoint
            or any(node.path == mountpoint and node.mount == a for node in old.physical_boundary.directories)
        )
        and boundary(old.logical_boundary) == new.logical_boundary
        and boundary(old.physical_boundary) == new.physical_boundary
    )


def _only_historical_mount_numbers_changed(previous, current):
    mountpoint = previous.mountpoint
    fields = ("source", "device", "unique_id", "mount_id")
    changes = {field: getattr(current, field) for field in fields}
    return (
        previous.filesystem == "fuseblk"
        and previous.root == "/"
        and mountpoint.parent.parent == Path("/run/media")
        and re.fullmatch(r"[0-9A-F]{16}", mountpoint.name) is not None
        and all(getattr(previous, field) != value for field, value in changes.items())
        and replace(previous, **changes) == current
    )


def _verify_historical_deny_remount_volume(mounts):
    """Tie the already pinned mount to the registered NTFS UUID using system metadata."""
    previous, current = mounts
    uuid = current.mountpoint.name
    try:
        source = os.stat(current.source, follow_symlinks=False)
        by_uuid = os.stat(Path("/dev/disk/by-uuid") / uuid)
        result = subprocess.run(
            ["/usr/bin/lsblk", "--json", "--list", "--paths", "--output", "NAME,MAJ:MIN,UUID"],
            stdin=subprocess.DEVNULL, capture_output=True, check=True, text=True, timeout=5,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        devices = json.loads(result.stdout)["blockdevices"]
        matches = [(row["name"], row["maj:min"]) for row in devices if row["uuid"] == uuid]
        observed_device = f"{os.major(source.st_rdev)}:{os.minor(source.st_rdev)}"
        table = repositories._mount_table()
        qualified = (
            stat.S_ISBLK(source.st_mode)
            and source.st_uid == by_uuid.st_uid == 0
            and os.path.samestat(source, by_uuid)
            and observed_device == current.device
            and matches == [(current.source, current.device)]
            and not result.stderr
            and previous.mount_id not in table
            and table.get(current.mount_id) == (
                str(current.mount_id), str(current.parent_id), current.device, current.root,
                str(current.mountpoint), current.options, current.filesystem, current.source,
                current.super_options,
            )
        )
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        qualified = False
    if not qualified:
        raise VaultProtectionError("historical_remount_volume_unqualified")


class _BootProject:
    """Own only existing directory pins; cannot issue a storage grant."""

    def __init__(self, pins):
        self.pins = pins

    @property
    def project_container(self):
        return self.pins[0].path

    def location(self, kind):
        _require(kind == "repo", "observation_scope_changed")
        return self

    @property
    def canonical_path(self):
        return self.pins[1].path

    def revalidate(self):
        for pin in self.pins:
            pin.revalidate()
        common = repositories.RepositoryRegistry._git(
            self.canonical_path, "rev-parse", "--path-format=absolute", "--git-common-dir",
        )
        _require(common == str(self.pins[2].path), "observation_project_changed")


@dataclass(frozen=True)
class _MissingBootProject:
    boundary: repositories.HistoricalPathBoundary
    owner_uid: int
    existing: tuple

    @classmethod
    def open(cls, stack, path, owner_uid, existing):
        boundary, descriptors = repositories._observe_historical_boundary(path, owner_uid)
        stack.callback(repositories._close_historical_descriptors, descriptors.values())
        _require(boundary.first_missing_component is not None, "observation_project_unavailable")
        return cls(boundary, owner_uid, tuple(existing))

    def revalidate(self):
        for pin in self.existing:
            pin.revalidate()
        observed, descriptors = repositories._observe_historical_boundary(
            self.boundary.path, self.owner_uid,
        )
        try:
            _require(observed == self.boundary, "observation_project_availability_changed")
        finally:
            repositories._close_historical_descriptors(descriptors.values())


def _observe_missing_historical_boundary(boundary, cutoff, owner_uid):
    """Prove absence at or above the retired mount without opening the mount."""
    parent, descriptors = repositories._observe_historical_boundary(cutoff.parent, owner_uid)
    try:
        if parent.first_missing_component is not None:
            return replace(parent, path=boundary.path)
        try:
            os.stat(cutoff.name, dir_fd=descriptors[cutoff.parent], follow_symlinks=False)
        except FileNotFoundError:
            return repositories.HistoricalPathBoundary(
                boundary.path, (*parent.directories, parent.terminal_directory), None, cutoff, None,
            )
        _require(False, "observation_historical_scope_closed")
    finally:
        repositories._close_historical_descriptors(descriptors.values())


def _kernel_mount_generation_matches(mount):
    """Use statmount(MNT_BASIC) without opening the historical mount path."""
    _require(sys.platform == "linux" and os.uname().machine == "x86_64",
             "approved_mount_generation_unavailable")
    # Linux x86_64 __NR_statmount and the fixed MNT_ID_REQ_SIZE_VER0 header.
    request = ctypes.create_string_buffer(struct.pack("=IIQQ", 24, 0, mount["unique_id"], 2))
    buffer = ctypes.create_string_buffer(4096)
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    if syscall(ctypes.c_long(457), ctypes.byref(request), ctypes.byref(buffer),
               ctypes.c_size_t(len(buffer)), ctypes.c_uint(0)) != 0:
        return False
    size, _, mask = struct.unpack_from("=IIQ", buffer)
    if not (64 <= size <= len(buffer) and mask & 2):
        return False
    unique, _, legacy, parent = struct.unpack_from("=QQII", buffer, 40)
    return (unique, legacy, parent) == (mount["unique_id"], mount["mount_id"], mount["parent_id"])


def _approved_foreign_binding_valid(binding):
    from the_hive.hive.state import _lifecycle_freshness_digest

    if (type(binding) is not dict or set(binding) != {"prepared", "paths", "mounts"}
            or not _lifecycle_freshness_digest(binding["prepared"])):
        return False
    for key, count in (("paths", 3), ("mounts", 2)):
        group = binding[key]
        if (type(group) is not list or len(group) != count
                or not all(type(text) is str and Path(text).anchor == "/"
                           and str(Path(text)) == text and ".." not in Path(text).parts
                           and all(ord(char) >= 32 for char in text) for text in group)
                or group != sorted(set(group))):
            return False
    return True


@dataclass(frozen=True, slots=True)
class _ApprovedForeignBootInput:
    prepared: object
    reviewed_sha256: str
    paths: tuple[Path, ...]
    mountpoints: tuple[Path, ...]

    def revalidate_request(self, request):
        from the_hive.hive.config import PreparedVaultProtectionSuccessor
        from the_hive.hive.lifecycle_owner import digest

        _require(
            type(self.prepared) is PreparedVaultProtectionSuccessor
            and self.prepared.expected_record_digest == "sha256:" + request.checkpoint
            and digest(self.prepared.config_bytes) == self.reviewed_sha256,
            "approved_prepared_changed",
        )
        for group, count in ((self.paths, 3), (self.mountpoints, 2)):
            _require(type(group) is tuple and len(group) == count, "approved_scope_changed")
            _require(all(type(path) is type(Path()) and path.is_absolute()
                         and path.anchor == "/" and ".." not in path.parts for path in group)
                     and len(set(group)) == count, "approved_scope_changed")

    def binding(self, request):
        self.revalidate_request(request)
        return {
            "prepared": self.reviewed_sha256,
            "paths": sorted(map(str, self.paths)),
            "mounts": sorted(map(str, self.mountpoints)),
        }


class _HeldApprovedForeignDenies:
    """Held, comparison-only observations for one reviewed prepared successor."""

    @classmethod
    def open(cls, stack, checkpoint, request, scope, prepared, reviewed_sha256, paths, mountpoints):
        from the_hive.hive.config import PreparedVaultProtectionSuccessor, _protection_config
        from the_hive.hive.lifecycle_owner import digest

        record, _ = _BootObservations.authority(checkpoint, request)
        _require(
            type(prepared) is PreparedVaultProtectionSuccessor
            and prepared.expected_revision == record["revision"]
            and prepared.expected_record_digest == checkpoint.record_digest
            and digest(prepared.config_bytes) == reviewed_sha256,
            "approved_prepared_changed",
        )
        accepted = _protection_config(base64.b64decode(record["config_bytes_base64"], validate=True))
        candidate = _protection_config(prepared.config_bytes)
        scope.qualify_root_pair(accepted, candidate, request.filesystem_uuid)
        return cls._capture(stack, accepted, candidate, scope, paths, mountpoints,
                            lambda: _BootObservations.authority(checkpoint, request))

    @classmethod
    def open_for_vault_admission(cls, stack, host, previous, successor, approval, raw):
        """Use the committed Host approval while the exclusive Vault owner is held."""
        from the_hive.hive.lifecycle_owner import digest, encode
        from the_hive.hive.state import _vault_filesystem_uuid

        _require(_approved_foreign_binding_valid(approval) and digest(raw) == approval["prepared"],
                 "approved_prepared_changed")
        descriptor = host._held_root_descriptor()
        host._verify_bound_root_descriptor(descriptor)
        observed_mount = repositories._mount_identity(descriptor)
        old = [node for node in previous.vault_metadata.directories
               if host._root.is_relative_to(node.mount.mountpoint)
               and _same_rebind_volume(node.mount, observed_mount)]
        _require(bool(old) and all(node.mount == old[0].mount
                                   and node.identity.device == old[0].identity.device for node in old),
                 "approved_mount_changed")
        before_mount, after_mount = (json.loads(encode(asdict(mount))) for mount in (old[0].mount, observed_mount))
        scope = _BootScope(old[0].identity.device, host.physical_identity[0], before_mount, after_mount)
        scope.qualify_root_pair(previous, successor, _vault_filesystem_uuid(host._root))

        def revalidate_host():
            host._verify_bound_root_path()
            host._verify_bound_root_descriptor(host._held_root_descriptor())

        return cls._capture(stack, previous, successor, scope,
                            tuple(map(Path, approval["paths"])), tuple(map(Path, approval["mounts"])),
                            revalidate_host)

    @classmethod
    def _capture(cls, stack, accepted, candidate, scope, paths, mountpoints, revalidate_owner):
        old_history, new_history = (
            config.vault_metadata.to_payload()["historical_protections"]
            for config in (accepted, candidate)
        )
        _require(len(old_history) == len(new_history) == 1, "approved_scope_changed")
        old, new = old_history[0], new_history[0]
        older, newer = (item["logical_boundary"]["alias"] for item in (old, new))
        _require(older is not None and newer is not None, "approved_scope_changed")
        parents = [
            {Path(pin["path"]): pin for pin in item["physical_boundary"]["directories"]}
            for item in (old, new)
        ]
        alias_path = Path(newer["path"])
        ancestor_paths = set(paths) - {alias_path}
        allowed_mounts = set(mountpoints)
        _require(
            len(paths) == len(set(paths)) == 3 and alias_path in paths
            and ancestor_paths <= parents[0].keys() & parents[1].keys()
            and len(allowed_mounts) == len(mountpoints) == 2
            and allowed_mounts <= parents[0].keys() & parents[1].keys(),
            "approved_scope_changed",
        )
        pairs = []
        selected_mounts = {}
        for path in mountpoints:
            a, b = (snapshot[path] for snapshot in parents)
            before, after = a["mount"], b["mount"]
            _require(before["mountpoint"] == after["mountpoint"] == str(path), "approved_scope_changed")
            pairs.append((before, after, (a["identity"]["device"], b["identity"]["device"])))
            selected_mounts[path] = after
        aliases = {str(alias_path): (older, newer)}
        ancestors = {str(path): tuple(snapshot[path] for snapshot in parents) for path in ancestor_paths}
        _require(scope.configs(accepted, candidate, approved_foreign_deny=(aliases, ancestors, tuple(pairs))),
                 "approved_scope_changed")

        result = cls()
        result.candidate = candidate
        result._revalidate_owner = revalidate_owner
        result._active = True
        stack.callback(result._disable)
        result._mounts = selected_mounts
        row, = candidate.vault_metadata.historical_protections
        result._denies = row.logical_boundary.path, row.physical_boundary.path
        result._alias = row.logical_boundary.alias
        result._owner = candidate.vault_metadata.owner_uid
        result._parents = {}
        result._revalidate_mounts()
        for expected in row.physical_boundary.directories:
            if expected.path in ancestor_paths:
                observed, fd = repositories._observe_metadata_directory(expected.path, result._owner)
                stack.callback(os.close, fd)
                _require(observed == expected, "approved_ancestor_changed")
                result._parents[expected.path] = expected, fd
        active = replace(candidate.vault_metadata, schema_version=1,
                         historical_protections=(), protection_owner=None)
        foreign = tuple(path for path, mount in selected_mounts.items() if mount["filesystem"] == "fuseblk")
        _require(
            len(foreign) == 1
            and all(not item.path.is_relative_to(path)
                    for item in active.directories for path in (*result._denies, *foreign)),
            "approved_scope_changed",
        )
        result._ordinary = repositories._PinnedMetadata(active).open()
        stack.callback(result._ordinary.close)
        result.revalidate_held()
        return result

    def _disable(self):
        self._active = False

    def _revalidate_mounts(self):
        table = repositories._mount_table()
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        namespace = Path("/proc/self/ns/mnt").stat()
        for mount in self._mounts.values():
            row = (str(mount["mount_id"]), str(mount["parent_id"]), mount["device"], mount["root"],
                   mount["mountpoint"], tuple(mount["options"]), mount["filesystem"], mount["source"],
                   tuple(mount["super_options"]))
            _require(
                mount["boot_id"] == boot_id
                and (mount["namespace_device"], mount["namespace_inode"]) == (namespace.st_dev, namespace.st_ino)
                and table.get(mount["mount_id"]) == row
                and _kernel_mount_generation_matches(mount),
                "approved_mount_changed",
            )
        for row in table.values():
            mountpoint = Path(row[4])
            _require(not any(mountpoint.is_relative_to(path) for path in self._denies)
                     and (row[6] != "autofs" or not any(path.is_relative_to(mountpoint) for path in self._denies)),
                     "approved_mount_changed")

    def revalidate_held(self):
        _require(self._active, "approved_observation_released")
        self._revalidate_owner()
        self._revalidate_mounts()
        self._ordinary.revalidate_held()
        for path, (expected, held) in self._parents.items():
            observed, fresh = repositories._observe_metadata_directory(path, self._owner)
            try:
                _require(observed == expected and repositories._fd_identity(held) == expected.identity
                         and repositories._mount_identity(held) == expected.mount, "approved_ancestor_changed")
            finally:
                os.close(fresh)
        alias = self._alias
        parent = self._ordinary.directories[alias.path.parent]
        _require(repositories._observe_alias(alias.path, parent, self._denies[1], self._owner) == alias,
                 "approved_alias_changed")
        self._revalidate_mounts()


class _BootObservations:
    """Owned by one active Vault lease. No HiveConfig or runtime is minted."""

    @staticmethod
    def authority(checkpoint, request):
        _require(type(checkpoint) is _VaultLease and checkpoint.lifecycle_source is None, "observation_lease_required")
        checkpoint.require_accepted()
        prior, prior_digest = checkpoint.immediate_predecessor_binding()
        record = checkpoint.record
        _require(
            checkpoint.record_digest == "sha256:" + request.checkpoint
            and record["previous_record_digest"] == prior_digest
            and record["revision"] == prior["revision"] + 1,
            "checkpoint_changed",
        )
        return record, prior

    @classmethod
    def required(cls, checkpoint, request):
        from the_hive.hive.config import _protection_config

        record, _ = cls.authority(checkpoint, request)
        accepted = _protection_config(base64.b64decode(record["config_bytes_base64"], validate=True))
        files = checkpoint._shared.files
        current = repositories._mount_identity(files.root_fd)
        return any(
            files.root.is_relative_to(item.mount.mountpoint)
            and _same_rebind_volume(item.mount, current)
            for item in accepted.vault_metadata.directories
        )

    @classmethod
    def open(cls, stack, checkpoint, request, accepted, host, local_state, *, approved_foreign=None):
        from the_hive.hive.config import _protection_config
        from the_hive.hive.lifecycle_owner import digest, encode
        from the_hive.hive.state import _vault_filesystem_uuid

        record, prior = cls.authority(checkpoint, request)
        _require(accepted.digest == record["config_generation"], "checkpoint_changed")
        previous = _protection_config(base64.b64decode(prior["config_bytes_base64"], validate=True))
        accepted_metadata = accepted.vault_metadata
        host_fd = host._open_private_root()
        stack.callback(os.close, host_fd)
        host._verify_bound_root_descriptor(host_fd)
        current_mount = repositories._mount_identity(host_fd)
        candidates = [
            item for item in accepted_metadata.directories
            if host._root.is_relative_to(item.mount.mountpoint)
            and _same_rebind_volume(item.mount, current_mount)
        ]
        _require(
            bool(candidates)
            and _vault_filesystem_uuid(host._root) == request.filesystem_uuid,
            "observation_volume_changed",
        )
        old = candidates[0]
        _require(all(item.mount == old.mount and item.identity.device == old.identity.device
                     for item in candidates), "observation_volume_changed")
        crosses_boot = any(
            _same_rebind_volume(item.mount, old.mount)
            and host._root.is_relative_to(item.mount.mountpoint)
            for item in previous.vault_metadata.directories
        )
        def payload_mount(mount):
            return json.loads(encode(asdict(mount)))
        scope = _BootScope(
            old.identity.device, host.physical_identity[0],
            payload_mount(old.mount), payload_mount(current_mount),
        )
        held_foreign = None
        missing_history = {}
        if approved_foreign is None:
            internal = {old.mount.mountpoint, Path("/")}
            live = repositories.qualify_registered_metadata(
                accepted_metadata.registry_source,
                aliases={vault.logical_root: vault.physical_root for vault in accepted_metadata.vaults
                         if vault.alias is not None},
                documentation_roots=tuple(doc.logical_path for doc in accepted_metadata.documentation),
            )
            history = []
            for item in accepted_metadata.historical_protections:
                logical, physical = item.logical_boundary, item.physical_boundary
                observed = []
                for boundary, target in (
                    (logical, item.origin.retained_vault.physical_root if logical.alias is not None else None),
                    (physical, None),
                ):
                    foreign = next((
                        pin.mount.mountpoint for pin in (*boundary.directories, boundary.terminal_directory)
                        if pin is not None
                        and not (pin.mount.filesystem == "btrfs" and pin.mount.mountpoint in internal)
                        and not (
                            pin.mount.filesystem == pin.mount.source == "tmpfs"
                            and pin.mount.mountpoint == Path("/run")
                        )
                    ), None)
                    cutoff = boundary.first_missing_component or foreign
                    if cutoff is not None:
                        _require(
                            boundary.alias is None and cutoff != Path("/")
                            and boundary.path.is_relative_to(cutoff),
                            "observation_historical_scope_closed",
                        )
                        current = _observe_missing_historical_boundary(boundary, cutoff, live.owner_uid)
                        missing_history[str(boundary.path)] = str(current.first_missing_component)
                        observed.append(current)
                        continue
                    _require(
                        boundary.path.is_relative_to(old.mount.mountpoint),
                        "observation_historical_scope_closed",
                    )
                    current, descriptors = repositories._observe_historical_boundary(
                        boundary.path, live.owner_uid, alias_target=target,
                    )
                    repositories._close_historical_descriptors(descriptors.values())
                    observed.append(current)
                history.append(replace(item, logical_boundary=observed[0], physical_boundary=observed[1]))
            live = replace(
                live, schema_version=2, historical_protections=tuple(history),
                protection_owner=accepted_metadata.protection_owner,
            )
        else:
            _require(type(approved_foreign) is _ApprovedForeignBootInput, "approved_prepared_changed")
            approved_foreign.revalidate_request(request)
            held_foreign = _HeldApprovedForeignDenies.open(
                stack, checkpoint, request, scope, approved_foreign.prepared,
                approved_foreign.reviewed_sha256, approved_foreign.paths, approved_foreign.mountpoints,
            )
            # The existing Host proof labels observations with the accepted
            # owner revision. Vault append later checks the exact successor.
            live = replace(held_foreign.candidate.vault_metadata,
                           protection_owner=accepted_metadata.protection_owner)

        result = cls()
        result.state = local_state
        result._checkpoint, result._request = checkpoint, request
        result._approved_foreign = approved_foreign
        result._accepted = accepted
        result.crosses_boot = crosses_boot
        result.vault_metadata = live
        result.missing_history = missing_history
        if held_foreign is None:
            scope.missing_history = missing_history
            scope.qualify_root_pair(accepted, result, request.filesystem_uuid)
            _require(scope.observations(accepted_metadata.to_payload(), live.to_payload()), "observation_metadata_changed")
            result._metadata = repositories._PinnedMetadata(live).open()
            stack.callback(result._metadata.close)
        else:
            result._metadata = held_foreign

        boundaries = tuple(live.vaults) + tuple(item.origin.retained_vault for item in live.historical_protections)
        result.projects = {}
        result.missing_projects = {}
        result.retained_project_rows = ()
        for row in accepted.repositories:
            project = row["repo_id"]
            container = Path(row["project_container"])
            common = row["common_git_identity"]
            _require(not any(
                repositories._paths_overlap(container, root)
                for vault in boundaries for root in (vault.logical_root, vault.physical_root)
            ), "observation_project_scope_changed")
            pins = []
            for path in (container, container / "repo", common.path):
                try:
                    pin = repositories._open_data_directory(path)
                except repositories.RepositoryError as error:
                    if str(error) != "storage_root_unavailable":
                        raise
                    result.missing_projects[project] = _MissingBootProject.open(
                        stack, path, live.owner_uid, pins,
                    )
                    break
                stack.callback(pin.close)
                _require(pin.mount == current_mount, "observation_project_volume_changed")
                pins.append(pin)
            else:
                _require(
                    scope.node(common.to_payload(), {
                        "path": str(common.path), "device": pins[2].identity.device, "inode": pins[2].identity.inode,
                    }), "observation_project_changed",
                )
                result.projects[project] = _BootProject(tuple(pins))
        # This generation labels an observation only. It is not a storage
        # registry generation and is never handed out to regular runtime code.
        result._generation = digest([checkpoint.record_digest, live.to_payload()])
        result.revalidate_held()
        return result

    def revalidate_held(self):
        self.authority(self._checkpoint, self._request)
        self._metadata.revalidate_held()
        for project in self.projects.values():
            project.revalidate()
        for project in self.missing_projects.values():
            project.revalidate()

    def bind_principals(self, read_state, classes, catalog_digest):
        from the_hive.hive.principals import PrincipalRegistry
        from the_hive.hive.runtime import _expected_principals, _verify_principal_parity

        self._expected_principals = _expected_principals(self._accepted, classes)
        self._principal_snapshot = _verify_principal_parity(
            PrincipalRegistry(read_state), self._expected_principals,
        )
        self._catalog_digest = catalog_digest

    def registration_evidence(self, committed, native):
        from the_hive.hive.lifecycle_owner import digest

        return {
            "record": self._checkpoint.record_digest.removeprefix("sha256:"),
            "config": digest(self.canonical_payload()),
            "catalog": self._catalog_digest,
            "native": digest(native),
            "committed": digest(asdict(committed)),
        }

    def revalidate_principals_locked(self):
        from the_hive.hive.principals import PrincipalRegistry
        from the_hive.hive.runtime import _verify_principal_parity

        self.state._held_root_descriptor()
        _require(hasattr(self, "_principal_snapshot"), "observation_principals_unbound")
        current = _verify_principal_parity(PrincipalRegistry(self.state), self._expected_principals)
        _require(current == self._principal_snapshot, "observation_principals_changed")

    def project_rows(self):
        from the_hive.hive.lifecycle_owner import _node, encode

        rows = []
        for key, project in sorted(self.projects.items()):
            pins = project.pins
            rows.append({
                "repo_id": key, "generation": self._generation,
                "common": {"path": str(pins[2].path), "device": pins[2].identity.device,
                           "inode": pins[2].identity.inode},
                "roots": [_node(pin.fd) for pin in pins], "source": _node(pins[1].fd),
            })
        return json.loads(encode(rows))

    def canonical_payload(self):
        payload = self._accepted.canonical_payload()
        payload["vault_metadata"] = self.vault_metadata.to_payload()
        by_project = {
            row["repo_id"]: row["common"]
            for row in (*self.project_rows(), *self.retained_project_rows)
        }
        for repository in payload["repositories"]:
            repository["common_git_identity"] = by_project[repository["repo_id"]]
        return payload
