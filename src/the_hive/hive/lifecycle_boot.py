"""Reattach a quiescent committed source using the Host anchor as write-ahead CAS."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
import base64
import json
import os
from pathlib import Path
import pwd
import re
import stat
from uuid import UUID

from the_hive.hive.state import HiveStateError, MAX_HIVE_STATE_BYTES


_HOST_ANCHOR = "user.the-hive.host-ram-v1"
_MOUNT_VOLATILE = {
    "boot_id", "device", "namespace_device", "namespace_inode",
    "mount_id", "unique_id", "parent_id",
}


@dataclass(frozen=True)
class BootContinuation:
    host_anchor: str
    host_payload: str
    local_anchor: str
    witness: str
    checkpoint: str
    filesystem_uuid: str

    def __post_init__(self):
        from the_hive.hive.state import _lifecycle_freshness_digest

        if not all(_lifecycle_freshness_digest(value) for value in (
            self.host_anchor, self.host_payload, self.local_anchor,
            self.witness, self.checkpoint,
        )):
            raise HiveStateError("lifecycle_boot_expected_digest_invalid")
        try:
            if str(UUID(self.filesystem_uuid)) != self.filesystem_uuid:
                raise ValueError
        except (ValueError, TypeError, AttributeError) as error:
            raise HiveStateError("lifecycle_boot_filesystem_invalid") from error


def _require(condition, code):
    if not condition:
        raise HiveStateError("lifecycle_boot_" + code)


@contextmanager
def hold_vault_boot_admission(committed_frames, successor_frame):
    """Keep the acknowledged Host predecessor stable across the Vault CAS.

    Both frame arguments come from the exclusive Vault owner. In particular,
    this path must not open another Vault lease or build a runtime.
    """
    from the_hive.hive.config import _protection_config
    from the_hive.hive.lifecycle_boot_observations import (
        _historical_deny_remount, _historical_foreign_mount_changed,
    )
    from the_hive.hive.state import VaultProtectionError

    if len(committed_frames) < 2:
        yield None, None
        return
    earlier, tip = committed_frames[-2:]

    def config_bytes(frame):
        return base64.b64decode(frame["record"]["config_bytes_base64"], validate=True)

    def config(frame):
        return _protection_config(config_bytes(frame))

    before, previous = config(earlier), config(tip)

    def boot_id(configuration):
        root = next((item for item in configuration.vault_metadata.directories if item.path == Path("/")), None)
        if root is None:
            raise VaultProtectionError("vault_protection_checkpoint_invalid")
        return root.mount.boot_id

    successor_raw = config_bytes(successor_frame)
    successor = _protection_config(successor_raw)
    historical_remount = _historical_deny_remount(previous, successor)
    if (
        historical_remount is None
        and boot_id(previous) == boot_id(successor)
        and _historical_foreign_mount_changed(previous, successor)
    ):
        raise VaultProtectionError("historical_remount_scope_changed")
    if historical_remount is None and (
        len(committed_frames) < 3 or boot_id(before) == boot_id(previous) == boot_id(successor)
    ):
        yield None, None
        return

    with ExitStack() as stack:
        try:
            verify, check_current = _open_vault_boot_predecessor(
                stack, tip["record_digest"], previous, successor, successor_raw,
                historical_remount=historical_remount,
            )
        except (OSError, KeyError, ValueError) as error:
            raise VaultProtectionError("vault_protection_boot_predecessor_unqualified") from error

        def revalidate():
            try:
                verify()
            except (OSError, KeyError, ValueError) as error:
                if isinstance(error, VaultProtectionError) and str(error) == "historical_remount_volume_unqualified":
                    raise
                raise VaultProtectionError("vault_protection_boot_predecessor_unqualified") from error

        yield revalidate, check_current


def _observed_vault_config(previous, successor, *, needs_bridge):
    from the_hive.hive.lifecycle_owner import _only_protected_root_observations_changed

    if needs_bridge:
        return successor
    # The previous revision can be the first after a boot. A later historical
    # remount in that boot has no bridge proof for the previous mount ID. Keep
    # the old authority and pin the new observation only if the existing
    # continuation rules prove the mount-only delta.
    if (
        previous.vault_metadata.directories == successor.vault_metadata.directories
        and _only_protected_root_observations_changed(previous, successor)
    ):
        return successor
    return previous


def _boot_unavailable_projects(boot):
    identity = boot["identity"]
    boot_id = identity["root"]["mount"]["boot_id"]
    # A live boot observation pins every project on the current boot. Only
    # an unavailable project retains its previous authenticated mount.
    return frozenset(
        row["repo_id"] for row in identity["projects"] if row["source"]["mount"]["boot_id"] != boot_id
    )


def _hold_boot_project_observations(stack, boot, repositories, owner_uid):
    from the_hive.hive.lifecycle_boot_observations import _BootProject, _MissingBootProject
    from the_hive.hive.lifecycle_owner import _node, encode
    from the_hive.hive.repositories import RepositoryError, _open_data_directory

    projects = {item["repo_id"]: item for item in repositories}
    anchored = boot["identity"]["projects"]
    unavailable = _boot_unavailable_projects(boot)
    _require(sorted(projects) == [item["repo_id"] for item in anchored], "vault_host_projects_changed")
    project_pins = []
    missing_projects = {}
    for item in anchored:
        repo_id = item["repo_id"]
        project = projects[repo_id]
        container = Path(project["project_container"])
        common = project["common_git_identity"]
        _require(common.to_payload() == item["common"], "vault_host_projects_changed")
        retained = repo_id in unavailable
        pins = []
        for path in (container, container / "repo", common.path):
            try:
                opened = _open_data_directory(path)
            except RepositoryError as error:
                if not retained or str(error) != "storage_root_unavailable":
                    raise
                missing_projects[repo_id] = _MissingBootProject.open(stack, path, owner_uid, pins)
                break
            stack.callback(opened.close)
            pins.append(opened)
        else:
            _require(
                not retained
                and [json.loads(encode(_node(opened.fd))) for opened in pins] == item["roots"]
                and json.loads(encode(_node(pins[1].fd))) == item["source"],
                "vault_host_projects_changed",
            )
            project_pins.append(_BootProject(tuple(pins)))
    return project_pins, missing_projects


def _open_vault_boot_predecessor(
    stack, record_digest, previous, successor, successor_raw, *, historical_remount=None,
):
    from the_hive import server
    from the_hive.hive.config import _validate_protection_current, load_agent_class_catalog_snapshot_bytes
    from the_hive.hive.lifecycle_boot_observations import (
        _HeldApprovedForeignDenies, _verify_historical_deny_remount_volume,
    )
    from the_hive.hive.lifecycle_owner import HostLifecycleSource, _node, digest, encode
    from the_hive.hive.principals import PrincipalRegistry
    from the_hive.hive.repositories import _PinnedMetadata, _open_data_directory
    from the_hive.hive.runtime import _SourceInput, _expected_principals, _verify_principal_parity
    from the_hive.hive.state import HiveStateStore, _vault_root_path
    from the_hive.worktree_lifecycle import _HOST_RAM_PATH, _STATE_PATH, _ram_host_document

    local = HiveStateStore(server.STATE_ROOT / "hive", create=False)
    witness = HiveStateStore(_vault_root_path(), create=False)
    host = HiveStateStore.canonical_host()
    _require(host.physical_identity != local.physical_identity, "vault_host_source_changed")
    stack.enter_context(host.locked(create=False))
    ledger = _ram_host_document(host.read_host_authority_locked(_HOST_RAM_PATH), host)
    key = digest(str(local._root))
    row = ledger.get("lifecycle_sources", {}).get(key)
    _require(
        row is not None and row["registration"] == previous.digest
        and row["root"] == list(local.physical_identity)
        and row["pending"] is None and row["committed"] is not None
        and row["fence"] == row["committed"]["fencing_token"], "vault_host_source_changed",
    )
    boot = row.get("boot_binding", {})
    observation = boot.get("registration_observation")
    needs_bridge = observation is not None and "sha256:" + observation["record"] == record_digest
    approval = boot.get("approved_foreign") if needs_bridge else None
    if needs_bridge:
        candidate = successor.canonical_payload()
        old_owner = previous.vault_metadata.to_payload()["protection_owner"]
        new_owner = candidate["vault_metadata"]["protection_owner"]
        candidate["vault_metadata"]["protection_owner"] = old_owner
        _require(
            new_owner == dict(old_owner, revision=old_owner["revision"] + 1)
            and digest(candidate) == observation["config"]
            and (approval is None or digest(successor_raw) == approval["prepared"])
            and digest(row["committed"]) == observation["committed"]
            and row["committed"]["witness_digest"] == boot["witness"]
            and digest(row.get("native_certificate")) == observation["native"],
            "vault_host_observation_changed",
        )

    root = server.repo_root()
    directory = _open_data_directory(root)
    stack.callback(directory.close)
    catalog = _SourceInput(directory, "codex-agent-classes.json")
    stack.callback(catalog.close)
    if needs_bridge:
        _require(digest(catalog.content) == observation["catalog"], "vault_host_catalog_changed")
    classes = load_agent_class_catalog_snapshot_bytes(catalog.content).classes
    current_config = (
        successor if historical_remount is not None
        else _observed_vault_config(previous, successor, needs_bridge=needs_bridge)
    )
    remount = not needs_bridge and current_config is successor
    # The successor is not accepted yet. Principal generation advances only
    # after this Vault CAS through the separate principal owner.
    principals = _expected_principals(previous, classes)
    if approval is None:
        metadata = _PinnedMetadata(current_config.vault_metadata).open()
        stack.callback(metadata.close)
    else:
        metadata = _HeldApprovedForeignDenies.open_for_vault_admission(
            stack, host, previous, successor, approval, successor_raw,
        )

    certificate = row.get("native_certificate")
    _require(certificate is not None, "vault_host_native_unavailable")
    source = HostLifecycleSource(
        config_path=root / "codex-hive.json", classes_path=root / "codex-agent-classes.json",
        state_root=local._root, native_registry_path=server.NATIVE_AGENT_REGISTRY_FILE,
    )
    source.pin_root = str(Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".local/state/the-hive/hook-session-pins-v1")
    source.native_certificate = certificate
    inputs, pin, stamp, _, _ = source._capture_certified_native(certificate, stack)
    witness_root, witness_lock = stack.enter_context(witness._lifecycle_witness_lock(create=False))
    stack.enter_context(local.locked(create=False))
    parent, local_key = stack.enter_context(local._lifecycle_anchor_parent())
    committed = row["committed"]

    project_pins = []
    missing_projects = {}
    if needs_bridge:
        project_pins, missing_projects = _hold_boot_project_observations(
            stack, boot, successor.repositories, current_config.vault_metadata.owner_uid,
        )

    def verify():
        _require(
            _ram_host_document(host.read_host_authority_locked(_HOST_RAM_PATH), host) == ledger,
            "vault_host_source_changed",
        )
        witness._verify_lifecycle_witness_lock(witness_root, witness_lock)
        records = witness._lifecycle_witness_records(witness_root)
        _require(bool(records), "vault_host_witness_changed")
        head, witness_digest = records[-1]
        payload = local._read_private_bytes_locked(_STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
        anchor = local._lifecycle_anchor(parent, local_key)
        _require(
            head.phase == "committed" and witness_digest == committed["witness_digest"]
            and head.sequence == committed["witness_sequence"]
            and head.project_binding_digest == committed["project_binding_digest"]
            and head.enrollment_id == committed["enrollment_id"]
            and head.freshness_lineage == committed["freshness_lineage"]
            and anchor is not None and anchor["pending"] is None
            and anchor["committed"] == head.payload_digest == committed["payload_digest"] == digest(payload),
            "vault_host_witness_changed",
        )
        if needs_bridge:
            identity = boot["identity"]
            _require(
                identity["root"] == json.loads(encode(_node(local._held_root_descriptor())))
                and identity["lock"] == local._authority_lock_identity()
                and identity["anchor_parent"] == json.loads(encode(_node(parent)))
                and identity["witness_root"] == json.loads(encode(_node(witness_root)))
                and identity["witness_lock"] == json.loads(encode(_node(witness_lock))),
                "vault_host_identity_changed",
            )
        _verify_principal_parity(PrincipalRegistry(local), principals)
        metadata.revalidate_held()
        catalog.revalidate()
        for project in project_pins:
            project.revalidate()
        for project in missing_projects.values():
            project.revalidate()
        for item in inputs:
            item.revalidate()
        pin.revalidate()
        info = os.fstat(pin.fd)
        _require((info.st_mtime_ns, info.st_ctime_ns) == stamp, "vault_host_native_changed")
        if remount or approval is not None:
            check_current(successor_raw)
        elif not needs_bridge:
            _validate_protection_current(previous)

    def check_current(raw):
        _require(raw == successor_raw, "vault_host_observation_changed")
        for project in missing_projects.values():
            project.revalidate()
        _validate_protection_current(
            successor, held_metadata=metadata,
            **({"unavailable_project_ids": missing_projects.keys()} if missing_projects else {}),
        )
        if historical_remount is not None:
            _verify_historical_deny_remount_volume(historical_remount)
            metadata.revalidate_held()

    return verify, check_current if remount or approval is not None or missing_projects else None


class _BootScope:
    """Only per-boot observations may change, on the one qualified volume."""

    def __init__(self, old_device, new_device, old_mount, new_mount):
        self.old = old_device
        self.new = new_device
        self.old_mount = old_mount
        self.new_mount = new_mount
        self.root_pair = None
        self.missing_history = {}
        _require(
            old_mount["filesystem"] == new_mount["filesystem"] == "btrfs"
            and self.mount(old_mount, new_mount),
            "volume_changed",
        )

    def mount(self, old, new):
        return (
            old["boot_id"] == self.old_mount["boot_id"]
            and new["boot_id"] == self.new_mount["boot_id"]
            and old["boot_id"] != new["boot_id"]
            and {k: v for k, v in old.items() if k not in _MOUNT_VOLATILE}
            == {k: v for k, v in new.items() if k not in _MOUNT_VOLATILE}
        )

    def device(self, old, new):
        return old == new or (old, new) == (self.old, self.new)

    def node(self, old, new):
        return self.device(old["device"], new["device"]) and dict(
            old, device=new["device"]
        ) == new

    def pinned_node(self, old, new):
        mounts = old["mount"], new["mount"]
        nodes = old["node"], new["node"]
        if self.root_pair is not None:
            old_device, new_device, old_root, new_root = self.root_pair
            if mounts == (old_root, new_root):
                return (
                    nodes[0]["device"] == old_device
                    and dict(nodes[0], device=new_device) == nodes[1]
                )
        return (
            self.mount(old["mount"], new["mount"])
            and self.node(old["node"], new["node"])
            and (
                old["node"]["device"] == new["node"]["device"]
                or (
                    old["mount"]["source"] == self.old_mount["source"]
                    and new["mount"]["source"] == self.new_mount["source"]
                    and new["mount"]["filesystem"] == "btrfs"
                )
            )
        )

    def qualify_root_pair(self, previous, current, filesystem_uuid):
        """Bind the internal / mount separately from the Host's /home mount."""
        from the_hive.hive.lifecycle_owner import encode
        from the_hive.hive.state import _vault_filesystem_uuid

        root = Path("/")
        old = next((item for item in previous.vault_metadata.directories if item.path == root), None)
        new = next((item for item in current.vault_metadata.directories if item.path == root), None)
        if old is None or new is None:
            return
        old_mount, new_mount = (json.loads(encode(asdict(item.mount))) for item in (old, new))
        if (old_mount, new_mount) == (self.old_mount, self.new_mount):
            _require((old.identity.device, new.identity.device) == (self.old, self.new), "root_volume_changed")
            return
        _require(
            old.mount.mountpoint == new.mount.mountpoint == root
            and old.mount.filesystem == new.mount.filesystem == "btrfs"
            and old.identity.device != self.old and new.identity.device != self.new
            and self.mount(old_mount, new_mount)
            and replace(old.identity, device=new.identity.device) == new.identity
            and _vault_filesystem_uuid(root) == filesystem_uuid,
            "root_volume_changed",
        )
        self.root_pair = old.identity.device, new.identity.device, old_mount, new_mount

    def observations(self, old, new):
        """Walk the typed metadata payload, keeping historical origins exact."""
        if type(old) is not type(new):
            return False
        if type(old) is list:
            return len(old) == len(new) and all(
                self.observations(a, b) for a, b in zip(old, new)
            )
        if type(old) is not dict:
            return old == new
        if old.keys() != new.keys():
            return False
        if old.keys() == {"path", "directories", "alias", "first_missing_component", "terminal_directory"}:
            missing = self.missing_history.get(old["path"])
            if missing is not None:
                return (
                    old["path"] == new["path"]
                    and old["alias"] is None and new["alias"] is None
                    and new["first_missing_component"] == missing
                    and new["terminal_directory"] is None
                    and len(new["directories"]) <= len(old["directories"])
                    and all(self.historical_ancestor(a, b) for a, b in zip(old["directories"], new["directories"]))
                )
        if old.keys() == {"path", "identity", "mount"}:
            return old["path"] == new["path"] and self.pinned_node(
                {"node": old["identity"], "mount": old["mount"]},
                {"node": new["identity"], "mount": new["mount"]},
            )
        if old.keys() == {"device", "inode", "uid", "gid", "mode", "acl_digest"}:
            return self.node(old, new)
        return all(
            old[key] == new[key] if key == "origin"
            else self.observations(old[key], new[key])
            for key in old
        )

    def historical_ancestor(self, old, new):
        if self.observations(old, new):
            return True
        mounts = old["mount"], new["mount"]
        return (
            old["path"] == new["path"]
            and Path(old["path"]).is_relative_to("/run")
            and all(mount["mountpoint"] == "/run" and mount["filesystem"] == "tmpfs"
                    and mount["source"] == "tmpfs" for mount in mounts)
            and self.mount(*mounts)
            and all(old["identity"][key] == new["identity"][key]
                    for key in ("uid", "gid", "mode", "acl_digest"))
        )

    def compare_approved_foreign_denies(
        self, old, new, *, approved_aliases, approved_ancestors, approved_mounts,
    ):
        """Compare a typed deny observation, using exact externally qualified pairs.

        This does not qualify an approval, open a path, or admit any mutation.
        The caller must bind the supplied pairs to owner-held evidence.
        """
        if old.keys() != new.keys() or old["origin"] != new["origin"]:
            return False
        used_aliases, used_ancestors, used_mounts = set(), set(), set()

        def stable_super_options(old_mount, new_mount):
            previous, observed = old_mount["super_options"], new_mount["super_options"]
            if old_mount["filesystem"] != "tmpfs":
                return previous == observed

            def omit_size(options):
                sizes = [item for item in options if re.fullmatch(r"size=[0-9]+k", item)]
                return [item for item in options if item not in sizes] if len(sizes) == 1 else options

            return omit_size(previous) == omit_size(observed)

        def compare_directory(prior, observed, *, terminal):
            if prior is None or observed is None:
                return prior is observed
            if prior["path"] != observed["path"]:
                return False
            a, b = prior["identity"], observed["identity"]
            old_mount, new_mount = prior["mount"], observed["mount"]
            devices = a["device"], b["device"]
            pair = old_mount, new_mount, devices
            try:
                index = approved_mounts.index(pair)
            except ValueError:
                index = None
            if index is not None:
                if (
                    old_mount["filesystem"] not in {"tmpfs", "fuseblk"}
                    or old_mount["boot_id"] != self.old_mount["boot_id"]
                    or new_mount["boot_id"] != self.new_mount["boot_id"]
                    or any(old_mount[key] != new_mount[key]
                           for key in ("filesystem", "mountpoint", "root", "options"))
                    or not stable_super_options(old_mount, new_mount)
                ):
                    return False
                used_mounts.add(index)
            if self.observations(prior, observed):
                return True
            if index is None and not (self.mount(old_mount, new_mount) and self.device(*devices)):
                return False
            if a["inode"] == b["inode"]:
                return dict(a, device=b["device"]) == b
            path = prior["path"]
            if (terminal or new_mount["filesystem"] != "tmpfs"
                    or approved_ancestors.get(path) != (prior, observed)):
                return False
            if dict(a, device=b["device"], inode=b["inode"]) != b:
                return False
            used_ancestors.add(path)
            return True

        def compare_alias(prior, observed):
            if prior is None or observed is None:
                return prior is observed
            path = prior["path"]
            approved = approved_aliases.get(path)
            if approved is not None:
                if approved != (prior, observed):
                    return False
                used_aliases.add(path)
            if self.observations(prior, observed):
                return True
            a, b = prior["identity"], observed["identity"]
            return (
                approved is not None
                and path == observed["path"]
                and prior["link_text"] == observed["link_text"]
                and self.device(a["device"], b["device"])
                and dict(a, device=b["device"], inode=b["inode"]) == b
            )

        for key in ("logical_boundary", "physical_boundary"):
            a, b = old[key], new[key]
            if (
                a.keys() != b.keys() or a["path"] != b["path"]
                or a["first_missing_component"] != b["first_missing_component"]
                or len(a["directories"]) != len(b["directories"])
                or not all(compare_directory(p, q, terminal=False)
                           for p, q in zip(a["directories"], b["directories"]))
                or not compare_directory(a["terminal_directory"], b["terminal_directory"], terminal=True)
                or not compare_alias(a["alias"], b["alias"])
            ):
                return False
        return (
            used_aliases == approved_aliases.keys()
            and used_ancestors == approved_ancestors.keys()
            and used_mounts == set(range(len(approved_mounts)))
        )

    def configs(self, old, new, *, approved_foreign_deny=None):
        old, new = old.canonical_payload(), new.canonical_payload()
        old_meta, new_meta = old.pop("vault_metadata"), new.pop("vault_metadata")
        if approved_foreign_deny is not None:
            old_history, new_history = (
                meta["historical_protections"] for meta in (old_meta, new_meta)
            )
            if len(old_history) != 1 or len(new_history) != 1:
                return False
            aliases, ancestors, mounts = approved_foreign_deny
            if not self.compare_approved_foreign_denies(
                old_history[0], new_history[0], approved_aliases=aliases,
                approved_ancestors=ancestors, approved_mounts=mounts,
            ):
                return False
            old_meta.pop("historical_protections")
            new_meta.pop("historical_protections")
        old_repos, new_repos = old.pop("repositories"), new.pop("repositories")
        old_owner = old_meta.pop("protection_owner")
        new_owner = new_meta.pop("protection_owner")
        return (
            old == new
            and dict(old_owner, revision=old_owner["revision"] + 1) == new_owner
            and self.observations(old_meta, new_meta)
            and len(old_repos) == len(new_repos)
            and all(
                dict(a, common_git_identity=b["common_git_identity"]) == b
                and self.node(a["common_git_identity"], b["common_git_identity"])
                for a, b in zip(old_repos, new_repos)
            )
        )

    def identities(self, old, new, *, unavailable=frozenset()):
        physical = {"root", "witness_root", "witness_lock", "anchor_parent"}
        special = physical | {"projects", "lock"}
        if (
            old.keys() != new.keys()
            or any(old[key] != new[key] for key in old.keys() - special)
            or any(not self.pinned_node(old[key], new[key]) for key in physical)
            or not self.pair(old["lock"], new["lock"])
        ):
            return False
        before, after = old["projects"], new["projects"]
        return len(before) == len(after) and all(
            a == b if a["repo_id"] in unavailable else (
                a["repo_id"] == b["repo_id"]
                and self.node(a["common"], b["common"])
                and self.pinned_node(a["source"], b["source"])
                and len(a["roots"]) == len(b["roots"]) == 3
                and all(self.pinned_node(x, y) for x, y in zip(a["roots"], b["roots"]))
            )
            for a, b in zip(before, after)
        )

    def pair(self, old, new):
        return (
            type(old) is list and len(old) == 2
            and old[1] == new[1] and self.device(old[0], new[0])
        )

    def native(self, old, new):
        return (
            old["pin_root"] == new["pin_root"]
            and old["pin_stamp"] == new["pin_stamp"]
            and all(
                old[k][1:] == new[k][1:] and self.device(old[k][0], new[k][0])
                for k in ("pin_identity", "native_parent")
            )
            and len(old["files"]) == len(new["files"])
            and all(
                dict(a, stamp=b["stamp"]) == b
                and a["stamp"][1:] == b["stamp"][1:]
                and self.device(a["stamp"][0], b["stamp"][0])
                for a, b in zip(old["files"], new["files"])
            )
        )


def _private_file_on_mount(stack, store, root, name, mount):
    from the_hive.hive.repositories import _mount_identity

    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root)
    stack.callback(os.close, fd)
    store._validate_private_file(os.fstat(fd), MAX_HIVE_STATE_BYTES)
    _require(_mount_identity(fd) == mount, "volume_changed")
    return fd


def _read_anchor(raw, *, host):
    from the_hive.hive.lifecycle_owner import digest
    from the_hive.hive.state import _lifecycle_freshness_digest

    value = json.loads(raw)
    keys = {"root", "lock", "committed", "pending"}
    _require(type(value) is dict and (
        set(value) == keys or (host and set(value) in (
            keys | {"boot"}, keys | {"boot", "boot_plan"}, keys | {"boot", "boot_plan", "boot_plan_id"},
        ))
    ), "anchor_changed")
    _require(
        _lifecycle_freshness_digest(value["committed"])
        and all(type(value[k]) is list and len(value[k]) == 2
                and all(type(n) is int and n > 0 for n in value[k]) for k in ("root", "lock")),
        "anchor_changed",
    )
    if "boot" in value:
        _require(_lifecycle_freshness_digest(value["boot"])
                 and _lifecycle_freshness_digest(value["pending"]), "anchor_changed")
        if "boot_plan" in value:
            _require(_lifecycle_freshness_digest(value["boot_plan"]), "anchor_changed")
        if "boot_plan_id" in value:
            _require(_lifecycle_freshness_digest(value["boot_plan_id"]), "anchor_changed")
    else:
        _require(value["pending"] is None, "pending_conflict")
    return value, digest(raw)


def _canonical_boot_id(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _approval_marker_valid(marker):
    from the_hive.hive.state import _lifecycle_freshness_digest

    return (type(marker) is dict and set(marker) == {"digest", "boot_id"}
            and _lifecycle_freshness_digest(marker["digest"])
            and _canonical_boot_id(marker["boot_id"]))


def _require_pending_boot_approval(plan, pending_key, request_key, current):
    stored = plan.get("approved_foreign")
    if stored is None and current is None:
        return
    _require(_approval_marker_valid(current), "pending_approval_changed")
    if pending_key == request_key:
        _require(stored == current, "pending_approval_changed")
        return
    if stored is not None:
        _require(_approval_marker_valid(stored), "pending_approval_changed")
        prior_boot = stored["boot_id"]
    else:
        try:
            row, = plan["ledger"]["lifecycle_sources"].values()
            prior_boot = row["boot_binding"]["identity"]["root"]["mount"]["boot_id"]
        except (KeyError, ValueError, TypeError, AttributeError) as error:
            raise HiveStateError("lifecycle_boot_pending_approval_changed") from error
    _require(_canonical_boot_id(prior_boot) and prior_boot != current["boot_id"], "pending_approval_changed")


def _read_boot_plan(witness, host, anchor, ledger_digest, local_digest):
    """Reopen the exact qualified target, even while the ledger still holds its base."""
    from the_hive.hive.lifecycle_owner import digest, encode

    raw = witness._lifecycle_witness_read_evidence(
        kind="boot-plan", transaction_id=anchor.get("boot_plan_id", anchor["boot"]),
        expected_digest=anchor["boot_plan"],
    )
    plan = json.loads(raw)
    _require(
        type(plan) is dict and raw == encode(plan)
        and set(plan) - {"approved_foreign"} == {
            "checkpoint", "filesystem_uuid", "host", "before_local", "local", "ledger",
        }
        and ("approved_foreign" not in plan or _approval_marker_valid(plan["approved_foreign"]))
        and digest(host._encode(plan["ledger"])) == anchor["pending"]
        and ledger_digest in {anchor["committed"], anchor["pending"]}
        and local_digest in {plan["before_local"], digest(host._encode(plan["local"]))},
        "pending_conflict",
    )
    return plan


def _boot_request_key(request, approved_foreign):
    from the_hive.hive.lifecycle_boot_observations import _ApprovedForeignBootInput
    from the_hive.hive.lifecycle_owner import digest

    if approved_foreign is None:
        return digest(asdict(request))
    _require(type(approved_foreign) is _ApprovedForeignBootInput, "approved_prepared_changed")
    return digest({"boot_request": asdict(request), "approved_foreign": approved_foreign.binding(request)})


def continue_locked(source, checkpoint, runtime, accesses, request, *, boot_observations=None):
    """Host and source locks are held. Publish Host last, leaving a fenced retry."""
    from the_hive.hive.config import _protection_config
    from the_hive.hive.lifecycle_owner import (
        LifecycleCoordinator, _Session, _revalidate_project_accesses,
        digest, encode, validate_host_lifecycle_sources,
    )
    from the_hive.hive.repositories import _mount_identity
    from the_hive.hive.state import (
        LifecycleFreshnessCommitted, _vault_filesystem_uuid,
    )
    from the_hive.worktree_lifecycle import (
        _HOST_RAM_PATH, _STATE_PATH, _ram_host_document, WorktreeLifecycleStore,
    )

    host, local = source.host, source.local_state
    if boot_observations is not None:
        from the_hive.hive.lifecycle_boot_observations import _BootObservations

        _require(
            type(boot_observations) is _BootObservations and runtime is None
            and boot_observations._checkpoint is checkpoint and boot_observations._request == request
            and boot_observations.state is local and boot_observations._accepted is source.config
            and boot_observations.projects is accesses,
            "observation_scope_changed",
        )
        boot_observations.revalidate_held()
    compared = boot_observations if boot_observations is not None else source.config
    coordinator = LifecycleCoordinator(runtime if boot_observations is None else boot_observations, source)
    witness = coordinator.witness
    prior = checkpoint.immediate_predecessor()
    accepted = checkpoint.record
    previous = _protection_config(base64.b64decode(prior["config_bytes_base64"], validate=True))
    _require(
        checkpoint.record_digest == "sha256:" + request.checkpoint
        and accepted["config_generation"] == source.config.digest
        and accepted["revision"] == prior["revision"] + 1,
        "checkpoint_changed",
    )
    approval = getattr(boot_observations, "_approved_foreign", None)
    request_key = _boot_request_key(request, approval)

    with ExitStack() as stack:
        witness_root, witness_lock = stack.enter_context(witness._lifecycle_witness_lock(create=False))
        stack.enter_context(local.locked(create=False))
        parent = stack.enter_context(host._authority_parent())
        local_parent, local_key = stack.enter_context(local._lifecycle_anchor_parent())
        info = os.fstat(local_parent)
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "local_parent_changed")
        host_raw = os.getxattr(parent, _HOST_ANCHOR)
        local_raw = os.getxattr(local_parent, local_key)
        anchor, anchor_digest = _read_anchor(host_raw, host=True)
        local_anchor, local_digest = _read_anchor(local_raw, host=False)
        ledger_raw = host._read_private_bytes_locked(_HOST_RAM_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
        ledger = json.loads(ledger_raw)
        ledger_digest = digest(ledger_raw)
        _require(host._encode(ledger) == ledger_raw, "host_payload_changed")
        plan = None
        superseding = False
        binding_anchor = anchor
        approval_marker = None if approval is None else {
            "digest": digest(approval.binding(request)),
            "boot_id": _mount_identity(host._held_root_descriptor()).boot_id,
        }
        if "boot" in anchor and "boot_plan" not in anchor:
            _require(approval is None and anchor["boot"] == request_key, "pending_plan_unavailable")
        if "boot_plan" in anchor:
            plan = _read_boot_plan(witness, host, anchor, ledger_digest, local_digest)
            _require_pending_boot_approval(plan, anchor["boot"], request_key, approval_marker)
            if anchor["boot"] != request_key:
                # The anchored plan belongs either to the immediate predecessor
                # or to this exact record being reobserved on a later boot.
                prior, prior_digest = checkpoint.immediate_predecessor_binding()
                same_tip = boot_observations is not None and plan["checkpoint"] == checkpoint.record_digest
                _require(
                    (same_tip or plan["checkpoint"] == prior_digest)
                    and request.host_anchor == anchor_digest
                    and request.host_payload == ledger_digest
                    and request.local_anchor == local_digest
                    and plan["filesystem_uuid"] == request.filesystem_uuid,
                    "pending_conflict",
                )
                superseding = True
                binding_anchor = plan["host"]
            ledger = plan["ledger"]
        rows = ledger.get("lifecycle_sources")
        _require(
            type(rows) is dict and set(rows) == {source.key} and ledger.get("reservations") == {},
            "occupancy_unqualified",
        )
        validate_host_lifecycle_sources(rows)
        row = rows[source.key]
        _require(row.get("pending") is None and row.get("committed") is not None, "pending_conflict")
        committed = LifecycleFreshnessCommitted(**row["committed"])
        _require(row["fence"] == committed.fencing_token, "fence_changed")
        epoch = ledger["ledger_epoch"]
        lineage = digest([epoch, source.key])
        enrollment = digest([epoch, source.key, "protected-legacy"])
        session = _Session(
            coordinator, WorktreeLifecycleStore(local), source, source, accesses, host,
            witness_root, witness_lock, boot_lineage=(enrollment, lineage),
            boot_observations=boot_observations,
        )
        records = session.records()
        _require(bool(records), "witness_changed")
        head, witness_digest = records[-1]
        raw = local._read_private_bytes_locked(_STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
        _require(witness_digest == request.witness, "witness_changed")
        document = session._verify_committed_bytes(
            records, raw, local_anchor, committed, None, enrollment, lineage,
        )
        _require(
            not document.get("ram_runs")
            and all(row["phase"] == "ended" for field in ("producer_runs", "quality_runs")
                    for row in document.get(field, {}).values())
            and not any(
                tree.get(field) for tree in document["worktrees"].values()
                for field in ("active_uses", "maintenance_claim", "maintenance_operation")
            ),
            "occupancy_unqualified",
        )
        transaction = session._transaction_metadata(head)
        old_identity = transaction["identity"]
        _require(digest(old_identity) == head.project_binding_digest, "binding_changed")
        previous_boot = row.get("boot_binding")
        if boot_observations is not None and boot_observations.missing_projects:
            last_identity = (
                previous_boot["identity"]
                if previous_boot is not None and previous_boot["witness"] == witness_digest
                else old_identity
            )
            session.retain_unavailable_boot_projects(last_identity)
        proof = {"witness": witness_digest, "identity": session.identity, "request": request_key}
        final_ledger = previous_boot is not None and all(previous_boot[k] == v for k, v in proof.items())
        if final_ledger:
            proof = previous_boot
        if not final_ledger and row.get("boot_binding", {}).get("witness") == witness_digest:
            # A later boot before the next lifecycle commit starts from the
            # last authenticated binding of this same immutable witness.
            old_identity = row["boot_binding"]["identity"]

        new_host = list(host.physical_identity)
        new_lock = host._authority_lock_identity()
        new_local = list(local.physical_identity)
        new_local_lock = local._authority_lock_identity()
        desired_local = dict(local_anchor, root=new_local, lock=new_local_lock)
        host_root = host._held_root_descriptor()
        local_root = local._held_root_descriptor()
        host_mount = _mount_identity(host_root)
        local_mount = _mount_identity(local_root)
        _require(host_mount == local_mount == _mount_identity(witness_root), "volume_changed")
        _require(all(_mount_identity(fd) == host_mount for fd in (
            parent, local_parent, witness_lock,
        )), "volume_changed")
        for owner, fd, name in (
            (host, host_root, ".hive-state.lock"), (host, host_root, str(_HOST_RAM_PATH)),
            (local, local_root, ".hive-state.lock"), (local, local_root, str(_STATE_PATH)),
        ):
            _private_file_on_mount(stack, owner, fd, name, host_mount)
        _require(_vault_filesystem_uuid(host._root) == request.filesystem_uuid, "volume_changed")

        if final_ledger:
            session.check_project_membership(document, boot_binding=proof, committed_document=document)
            _ram_host_document(ledger, host)
            _require(
                row["registration"] == source.config.digest and row["root"] == new_local
                and row["native_certificate"] == source.native_certificate
                and (local_anchor == desired_local or plan is not None and plan["local"] == desired_local),
                "readback_changed",
            )
            if "boot" not in anchor:
                _require(
                    anchor["root"] == new_host and anchor["lock"] == new_lock
                    and anchor["committed"] == ledger_digest, "readback_changed",
                )
                source._revalidate_acquired_inputs()
                _revalidate_project_accesses(accesses)
                checkpoint.revalidate()
                if boot_observations is not None:
                    boot_observations.revalidate_principals_locked()
                os.fsync(parent)
                return proof
            proposed = host._encode(ledger)
        else:
            reobserving = (
                boot_observations is not None and row["registration"] == source.config.digest
            )
            _require(reobserving or row["registration"] == previous.digest, "registration_changed")
            _require(ledger_digest == request.host_payload, "host_payload_changed")
            old_root, old_lock = binding_anchor["root"], binding_anchor["lock"]
            old_device = old_root[0]
            old_mount = old_identity["root"]["mount"]
            scope = _BootScope(old_device, new_host[0], old_mount, session.identity["root"]["mount"])
            if boot_observations is not None:
                scope.missing_history = boot_observations.missing_history
            old_config = source.config if reobserving else previous
            observes_exact_mount = any(
                folder.identity.device == old_device
                and json.loads(encode(asdict(folder.mount))) == old_mount
                and host._root.is_relative_to(folder.mount.mountpoint)
                for folder in old_config.vault_metadata.directories
            )
            if reobserving and not observes_exact_mount:
                # The exact accepted record has already been qualified and its
                # immutable committed entry is still current. The held Vault
                # observation compares accepted metadata to this boot. The
                # Host scope compares the last authenticated physical binding.
                observation = (previous_boot or {}).get("registration_observation")
                _require(
                    observation is not None and previous_boot["witness"] == witness_digest
                    and observation["record"] == request.checkpoint
                    and observation["committed"] == digest(asdict(committed))
                    and observation["native"] == digest(row.get("native_certificate"))
                    and observation["catalog"] == boot_observations._catalog_digest,
                    "registration_observation_changed",
                )
            elif not reobserving:
                _require(boot_observations is None or boot_observations.crosses_boot,
                         "observation_predecessor_not_boot")
                scope.qualify_root_pair(previous, compared, request.filesystem_uuid)
                _require(observes_exact_mount, "volume_changed")
                _require(scope.configs(previous, compared), "binding_changed")
            _require(scope.identities(
                old_identity, session.identity, unavailable=session.unavailable_projects,
            ), "binding_changed")
            ended_runs = session.check_project_membership(
                document, previous_projects=old_identity["projects"], boot_binding=previous_boot,
                committed_document=document,
            )
            if any(ended_runs.values()):
                proof["ended_runs"] = ended_runs
            old_local = [old_identity["root"]["node"][k] for k in ("device", "inode")]
            _require(
                old_root[0] == old_lock[0] == old_local[0] == old_identity["lock"][0] == old_device
                and new_host[0] == new_lock[0] == new_local[0] == new_local_lock[0]
                and scope.pair(old_root, new_host) and scope.pair(old_lock, new_lock)
                and row["root"] == old_local and ledger["host"]["root"] == old_root,
                "identity_changed",
            )
            _require(
                (local_anchor == dict(desired_local, root=old_local, lock=old_identity["lock"])
                 and local_digest == request.local_anchor)
                or ("boot" in anchor and local_anchor == desired_local)
                or superseding,
                "local_anchor_changed",
            )
            certificate = row.get("native_certificate")
            _require(certificate is not None and scope.native(
                certificate, source.native_certificate,
            ), "native_changed")
            _require(len(certificate["files"]) == len(source.native_inputs), "native_changed")
            for record, value in zip(certificate["files"], source.native_inputs):
                if record["stamp"][0] == scope.old:
                    _require(_mount_identity(value.fd) == host_mount, "native_volume_changed")
            if certificate["native_parent"][0] == scope.old:
                _require(_mount_identity(source.native_inputs[0].parent.fd) == host_mount, "native_volume_changed")
            if certificate["pin_identity"][0] == scope.old:
                _require(_mount_identity(source.pin_directory.fd) == host_mount, "native_volume_changed")
            proof["previous_host"] = {
                "root": old_root, "lock": old_lock, "registration": row["registration"],
            }
            if boot_observations is not None:
                boot_observations.revalidate_principals_locked()
                proof["registration_observation"] = boot_observations.registration_evidence(
                    committed, source.native_certificate,
                )
                if approval is not None:
                    proof["approved_foreign"] = approval.binding(request)
            if superseding:
                proof["previous_plan"] = {
                    "request": anchor.get("boot_plan_id", anchor["boot"]), "digest": anchor["boot_plan"],
                }
            row.update(
                root=new_local, registration=source.config.digest, boot_binding=proof,
                native_certificate=source.native_certificate,
            )
            ledger["host"]["root"] = new_host
            ledger["revision"] += 1
            _ram_host_document(ledger, host)
            proposed = host._encode(ledger)

        pending = digest(proposed)
        if "boot" in anchor and not superseding:
            _require(
                anchor["boot"] == request_key and anchor["pending"] == pending
                and anchor["committed"] == request.host_payload,
                "pending_conflict",
            )
        elif not superseding:
            _require(
                anchor_digest == request.host_anchor and anchor["committed"] == request.host_payload,
                "host_anchor_changed",
            )
        source._revalidate_acquired_inputs()
        _revalidate_project_accesses(accesses)
        checkpoint.revalidate()
        if boot_observations is not None:
            boot_observations.revalidate_principals_locked()
        witness._verify_lifecycle_witness_lock(witness_root, witness_lock)
        _require(
            os.getxattr(parent, _HOST_ANCHOR) == host_raw
            and os.getxattr(local_parent, local_key) == local_raw
            and host._read_private_bytes_locked(_HOST_RAM_PATH, max_bytes=MAX_HIVE_STATE_BYTES) == ledger_raw
            and local._read_private_bytes_locked(_STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES) == raw,
            "cas_conflict",
        )
        if "boot" not in anchor or superseding:
            plan_payload = {
                "checkpoint": checkpoint.record_digest,
                "filesystem_uuid": request.filesystem_uuid,
                "host": {"root": new_host, "lock": new_lock},
                "before_local": local_digest,
                "local": desired_local,
                "ledger": json.loads(proposed),
            }
            if approval_marker is not None:
                plan_payload["approved_foreign"] = approval_marker
            boot_plan = encode(plan_payload)
            # Only the Host xattr authorizes a plan. The observation-specific
            # name lets a later boot qualify its own bytes without reading or
            # replacing an orphan from the earlier mount observation.
            evidence_id = digest([request_key, session.binding_digest]) if boot_observations is not None else request_key
            session._ensure_evidence("boot-plan", evidence_id, boot_plan)
            marker = dict(anchor, committed=ledger_digest, pending=pending, boot=request_key,
                          boot_plan=digest(boot_plan))
            if evidence_id != request_key:
                marker["boot_plan_id"] = evidence_id
            else:
                marker.pop("boot_plan_id", None)
            host._write_authority_anchor(
                parent, marker, flags=os.XATTR_REPLACE,
            )
        else:
            # A previous xattr replacement could have succeeded before fsync.
            os.fsync(parent)
        if local_anchor != desired_local:
            os.setxattr(local_parent, local_key, local._encode(desired_local), os.XATTR_REPLACE)
        os.fsync(local_parent)
        _require(local._lifecycle_anchor(local_parent, local_key) == desired_local, "readback_changed")
        if ledger_raw != proposed:
            host._replace_private_bytes_locked(_HOST_RAM_PATH, proposed)
        os.fsync(host_root)
        _require(
            host._read_private_bytes_locked(_HOST_RAM_PATH, max_bytes=MAX_HIVE_STATE_BYTES) == proposed
            and local._read_private_bytes_locked(_STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES) == raw
            and session.records() == records,
            "readback_changed",
        )
        checkpoint.revalidate()
        source._revalidate_acquired_inputs()
        _revalidate_project_accesses(accesses)
        if boot_observations is not None:
            boot_observations.revalidate_principals_locked()
        _require(
            host._authority_lock_identity() == new_lock
            and local._authority_lock_identity() == new_local_lock
            and _mount_identity(host_root) == host_mount
            and _mount_identity(local_root) == host_mount,
            "binding_changed",
        )
        host._write_authority_anchor(
            parent, {"root": new_host, "lock": new_lock, "committed": pending, "pending": None},
            flags=os.XATTR_REPLACE,
        )
        return proof
