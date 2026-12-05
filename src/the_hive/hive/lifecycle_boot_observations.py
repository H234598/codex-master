"""Comparison-only pins for an already accepted protection revision."""

from dataclasses import asdict, replace
import base64
import json
import os
from pathlib import Path

from the_hive.hive import repositories
from the_hive.hive.lifecycle_boot import _BootScope, _require
from the_hive.hive.state import _VaultLease, _same_rebind_volume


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
    def open(cls, stack, checkpoint, request, accepted, host, local_state):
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
        # A foreign historical mount requires a separate owner decision. Stop
        # at the accepted observation, before traversing its retained path.
        internal = {old.mount.mountpoint, Path("/")}
        for item in accepted_metadata.historical_protections:
            for boundary in (item.logical_boundary, item.physical_boundary):
                pins = (*boundary.directories, boundary.terminal_directory)
                _require(all(
                    pin is None or pin.mount.filesystem == "btrfs"
                    and pin.mount.mountpoint in internal for pin in pins
                ), "observation_historical_scope_closed")
                _require(
                    boundary.path.is_relative_to(old.mount.mountpoint),
                    "observation_historical_scope_closed",
                )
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

        result = cls()
        result.state = local_state
        result._checkpoint, result._request = checkpoint, request
        result._accepted = accepted
        result.crosses_boot = crosses_boot
        result.vault_metadata = live
        scope.qualify_root_pair(accepted, result, request.filesystem_uuid)
        _require(scope.observations(accepted_metadata.to_payload(), live.to_payload()), "observation_metadata_changed")
        result._metadata = repositories._PinnedMetadata(live).open()
        stack.callback(result._metadata.close)

        boundaries = tuple(live.vaults) + tuple(item.origin.retained_vault for item in live.historical_protections)
        result.projects = {}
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
                pin = repositories._open_data_directory(path)
                stack.callback(pin.close)
                _require(pin.mount == current_mount, "observation_project_volume_changed")
                pins.append(pin)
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
        by_project = {row["repo_id"]: row for row in self.project_rows()}
        for repository in payload["repositories"]:
            repository["common_git_identity"] = by_project[repository["repo_id"]]["common"]
        return payload
