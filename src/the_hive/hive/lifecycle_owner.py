"""Lifecycle transactions and prospective leases of the existing host owner.

HostLifecycleSource retains current authentic inputs and the canonical host CAS.
Its protected adoption explicitly cannot certify historical completeness.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, replace
import hashlib
import errno
import fcntl
import json
import os
from pathlib import Path
import secrets
import stat
import threading

from the_hive.hive.state import (
    HiveStateError,
    HiveStateStore,
    LifecycleFreshnessCommitted,
    LifecycleFreshnessLease,
    LifecycleFreshnessPending,
    LifecycleFreshnessTransition,
    LifecycleWitnessHead,
    MAX_HIVE_STATE_BYTES,
    _lifecycle_freshness_digest,
    _validate_existing_private_directory,
    _vault_root_path,
    _PROCESS_LOCK_HELD,
    _WITNESS_LOCK_HELD,
    _LIFECYCLE_AGENT_LOCK_HELD,
)
from the_hive.hive.repositories import (
    MountIdentity,
    NodeIdentity,
    _fd_identity,
    _hold_mount_observation,
    _mount_identity,
    _open_data_directory,
)
from the_hive.hive.source_input import _SourceInput


_SOURCE_ATTESTATION_SESSION = ContextVar("lifecycle-source-attestation-session", default=None)
_NATIVE_SOURCE_WRITER = ContextVar("lifecycle-native-source-writer", default=None)


def encode(value):
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
            default=_path,
        )
        + "\n"
    ).encode("utf-8")


def _path(value):
    if isinstance(value, Path):
        return str(value)
    raise TypeError("unsupported lifecycle identity")


def digest(value):
    return hashlib.sha256(value if type(value) is bytes else encode(value)).hexdigest()


def _only_protection_observations_changed(previous, current):
    """Keep every operational registration and every historical path bound."""
    before, after = previous.canonical_payload(), current.canonical_payload()
    changes = {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}
    if "vault_metadata" not in changes or not changes <= {"vault_metadata", "host_instructions_digest"}:
        return False
    old_meta, new_meta = previous.vault_metadata, current.vault_metadata
    if old_meta is None or new_meta is None or replace(
        old_meta, historical_protections=new_meta.historical_protections,
        protection_owner=new_meta.protection_owner,
    ) != new_meta:
        return False
    old_owner, new_owner = old_meta.protection_owner, new_meta.protection_owner
    if (
        old_owner is None
        or new_owner is None
        or old_owner.lineage_id != new_owner.lineage_id
        or old_owner.revision + 1 != new_owner.revision
    ):
        return False
    prior_boundaries = {item.origin: (item.logical_boundary, item.physical_boundary.path)
                        for item in old_meta.historical_protections}
    current_boundaries = {item.origin: (item.logical_boundary, item.physical_boundary.path)
                           for item in new_meta.historical_protections}
    return prior_boundaries == current_boundaries


def _only_host_instruction_digest_changed(previous, current):
    """Permit a committed rebind of the same observed host policy file."""
    old_meta, new_meta = previous.vault_metadata, current.vault_metadata
    return (
        previous.host_instructions_digest is not None
        and current.host_instructions_digest is not None
        and previous.host_instructions_digest != current.host_instructions_digest
        and old_meta is not None
        and new_meta is not None
        and replace(old_meta, protection_owner=new_meta.protection_owner) == new_meta
        and _only_protection_observations_changed(previous, current)
    )


def _only_protected_root_observations_changed(previous, current):
    """Qualify an owner-observed vault-root replacement or historical remount."""
    before, after = previous.canonical_payload(), current.canonical_payload()
    old_meta, new_meta = before.get("vault_metadata"), after.get("vault_metadata")
    if not isinstance(old_meta, dict) or not isinstance(new_meta, dict):
        return False
    if {**before, "vault_metadata": None} != {**after, "vault_metadata": None}:
        return False
    old_owner, new_owner = old_meta.get("protection_owner"), new_meta.get("protection_owner")
    if (not isinstance(old_owner, dict) or not isinstance(new_owner, dict)
            or old_owner.get("lineage_id") != new_owner.get("lineage_id")
            or new_owner.get("revision") != old_owner.get("revision", -2) + 1):
        return False
    old_history = old_meta.get("historical_protections")
    new_history = new_meta.get("historical_protections")
    if (not isinstance(old_history, list) or not isinstance(new_history, list)
            or not old_history or len(old_history) != len(new_history)):
        return False
    observation_keys = {"protection_owner", "historical_protections", "directories"}
    if ({key: value for key, value in old_meta.items() if key not in observation_keys}
            != {key: value for key, value in new_meta.items() if key not in observation_keys}):
        return False

    changed = False
    old_directories, new_directories = old_meta.get("directories"), new_meta.get("directories")
    if old_directories != new_directories:
        if (not isinstance(old_directories, list) or not isinstance(new_directories, list)
                or len(old_directories) != len(new_directories)):
            return False
        # A requalified root may have a new inode after an atomic directory exchange.
        # The registered path, mount, other attributes and parent chain remain pinned.
        registered_roots = {
            entry["logical_root"] for entry in old_meta.get("vaults", ())
            if entry["logical_root"] == entry["physical_root"] and entry["alias"] is None
        }
        for old, new in zip(old_directories, new_directories, strict=True):
            if old == new:
                continue
            if ({**old, "identity": None} != {**new, "identity": None}
                    or old["path"] not in registered_roots
                    or {**old["identity"], "inode": None} != {**new["identity"], "inode": None}):
                return False
            changed = True

    def same_directory(old, new):
        nonlocal changed
        if (not isinstance(old, dict) or not isinstance(new, dict)
                or old.get("path") != new.get("path")
                or old.get("identity") != new.get("identity")):
            return False
        old_mount, new_mount = old.get("mount"), new.get("mount")
        if not isinstance(old_mount, dict) or not isinstance(new_mount, dict):
            return False
        if ({**old_mount, "unique_id": None, "mount_id": None}
                != {**new_mount, "unique_id": None, "mount_id": None}):
            return False
        if (old_mount.get("unique_id") == new_mount.get("unique_id")) != (
            old_mount.get("mount_id") == new_mount.get("mount_id")
        ):
            return False
        changed |= old_mount != new_mount
        return True

    for old, new in zip(old_history, new_history):
        if (old.get("origin") != new.get("origin")
                or old.get("logical_boundary") != new.get("logical_boundary")):
            return False
        physical, successor = old.get("physical_boundary"), new.get("physical_boundary")
        if (not isinstance(physical, dict) or not isinstance(successor, dict)
                or {**physical, "directories": None, "terminal_directory": None}
                != {**successor, "directories": None, "terminal_directory": None}):
            return False
        old_dirs, new_dirs = physical.get("directories"), successor.get("directories")
        if (not isinstance(old_dirs, list) or not isinstance(new_dirs, list)
                or len(old_dirs) != len(new_dirs)
                or any(not same_directory(a, b) for a, b in zip(old_dirs, new_dirs))):
            return False
        terminal, next_terminal = physical.get("terminal_directory"), successor.get("terminal_directory")
        if (terminal is None) != (next_terminal is None):
            return False
        if terminal is not None and not same_directory(terminal, next_terminal):
            return False
    return changed


def _revalidate_project_accesses(projects):
    for access in projects.values():
        access.revalidate()
        access.location("repo").revalidate()


def _protected_project_additions(previous, current) -> tuple[str, ...]:
    """Qualify an additive registration that preserves every existing binding."""
    before, after = previous.canonical_payload(), current.canonical_payload()
    changed = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    if changed != {"repositories", "vault_metadata"}:
        return ()
    old_meta, new_meta = previous.vault_metadata, current.vault_metadata
    if old_meta is None or new_meta is None or replace(
        old_meta, documentation=new_meta.documentation, directories=new_meta.directories,
        protection_owner=new_meta.protection_owner,
    ) != new_meta:
        return ()
    old_owner, new_owner = old_meta.protection_owner, new_meta.protection_owner
    if (old_owner is None or new_owner is None or old_owner.lineage_id != new_owner.lineage_id
            or new_owner.revision != old_owner.revision + 1):
        return ()
    old_projects = {row["repo_id"]: row for row in previous.repositories}
    new_projects = {row["repo_id"]: row for row in current.repositories}
    added = tuple(sorted(new_projects.keys() - old_projects.keys()))
    if not added or any(new_projects.get(key) != row for key, row in old_projects.items()):
        return ()
    added_docs = {Path(row["documentation_root"]) for key in added
                  if (row := new_projects[key]).get("common_git_identity") is not None
                  and isinstance(row.get("documentation_root"), str)}
    old_docs = {item.logical_path: item for item in old_meta.documentation}
    new_docs = {item.logical_path: item for item in new_meta.documentation}
    if (len(added_docs) != len(added) or new_docs.keys() - old_docs.keys() != added_docs
            or any(new_docs.get(path) != doc for path, doc in old_docs.items())):
        return ()
    before_dirs = {item.path: item for item in old_meta.directories}
    after_dirs = {item.path: item for item in new_meta.directories}
    if any(after_dirs.get(path) != item for path, item in before_dirs.items()):
        return ()
    if any(not any(new_docs[doc].physical_path.is_relative_to(path) for doc in added_docs)
           for path in after_dirs.keys() - before_dirs.keys()):
        return ()
    return added


def _same_projects_except_generation(previous, current, added=()):
    if {key: value for key, value in previous.items() if key != "projects"} != {
        key: value for key, value in current.items() if key != "projects"
    }:
        return False
    before, after = previous.get("projects"), current.get("projects")
    if added and type(before) is list and type(after) is list:
        previous_ids = {row["repo_id"] for row in before}
        if tuple(sorted(row["repo_id"] for row in after if row["repo_id"] not in previous_ids)) != added:
            return False
        after = [row for row in after if row["repo_id"] in previous_ids]
    return (
        type(before) is list and type(after) is list and len(before) == len(after)
        and all(
            {key: value for key, value in old.items() if key != "generation"}
            == {key: value for key, value in new.items() if key != "generation"}
            for old, new in zip(before, after)
        )
    )


def revalidate_sources(fresh, origin):
    if fresh.revalidate() is not None or (
        origin is not fresh and origin.revalidate() is not None
    ):
        raise HiveStateError("lifecycle_source_revalidation_invalid")


def project_ids(origin):
    values = origin.project_ids()
    if (
        type(values) is not tuple
        or not values
        or any(type(value) is not str for value in values)
        or len(values) != len(set(values))
    ):
        raise HiveStateError("lifecycle_project_coverage_invalid")
    return tuple(sorted(values))


class LifecycleOriginLease(ABC):
    """Held interface of the existing registration/provenance owner's extension."""

    @property
    @abstractmethod
    def enrollment_id(self): ...

    @property
    @abstractmethod
    def freshness_lineage(self): ...

    @abstractmethod
    def project_ids(self):
        """Return independently covered complete registered project identifiers."""

    @abstractmethod
    def revalidate(self): ...

    @abstractmethod
    def attest(self, kind, identity, original_bytes, proposed_digest):
        """Return LifecycleOriginStatement after checking actual origin sources.

        ENROLL must prove first creation; IMPORT covers the complete historical
        interval and every reference source; REBIND covers old and new bindings.
        None of these may infer completeness from original_bytes alone.
        """

    def attest_protected_legacy(self, identity, original_bytes):
        """Attest current held sources while explicitly leaving history unknown.

        This capability is separate from complete ENROLL/IMPORT/REBIND proof.
        Existing adapters must opt in using their actual current source fences.
        """
        raise HiveStateError("lifecycle_protected_origin_unavailable")


_ORIGIN_CATEGORIES = frozenset(
    {"registration", "native", "uses", "ram", "producers", "claims", "maintenance"}
)


@dataclass(frozen=True, slots=True)
class LifecycleOriginStatement:
    """A source-issued statement, valid only with its actually held origin lease."""

    kind: str
    identity_digest: str
    original_digest: str | None
    proposed_digest: str
    covered_projects: tuple[str, ...]
    coverage_start: str
    coverage_end: str
    source_heads: tuple[tuple[str, str, str], ...]

    def __post_init__(self):
        def text(value):
            return (
                type(value) is str
                and 0 < len(value) <= 512
                and not any(ord(c) < 32 for c in value)
            )

        if (
            type(self.kind) is not str
            or self.kind not in {"ENROLL", "IMPORT", "REBIND"}
            or not _lifecycle_freshness_digest(self.identity_digest)
            or not _lifecycle_freshness_digest(self.proposed_digest)
            or (
                self.original_digest is not None
                and not _lifecycle_freshness_digest(self.original_digest)
            )
            or type(self.covered_projects) is not tuple
            or not self.covered_projects
            or any(not text(p) for p in self.covered_projects)
            or len(self.covered_projects) != len(set(self.covered_projects))
            or not text(self.coverage_start)
            or not text(self.coverage_end)
            or type(self.source_heads) is not tuple
        ):
            raise HiveStateError("lifecycle_origin_statement_invalid")
        seen = set()
        for row in self.source_heads:
            if (
                type(row) is not tuple
                or len(row) != 3
                or not text(row[0])
                or not text(row[1])
                or not _lifecycle_freshness_digest(row[2])
                or row[0] in seen
            ):
                raise HiveStateError("lifecycle_origin_statement_invalid")
            seen.add(row[0])
        if seen != _ORIGIN_CATEGORIES:
            raise HiveStateError("lifecycle_origin_coverage_incomplete")


@dataclass(frozen=True)
class ProtectedLegacyStatement:
    """Current observations, with no claim about historical completeness.

    The barrier covers every registered project, including later registrations.
    An observed family end cannot narrow this scope or discharge old references.
    """

    identity_digest: str
    original_digest: str
    covered_projects: tuple[str, ...]
    current_source_heads: tuple[tuple[str, str, str], ...]
    historical_interval: str = "unknown"
    reference_joins: str = "unknown"
    protection_scope: str = "all-registered-projects"

    def __post_init__(self):
        if (
            not _lifecycle_freshness_digest(self.identity_digest)
            or not _lifecycle_freshness_digest(self.original_digest)
            or type(self.covered_projects) is not tuple
            or not self.covered_projects
            or any(type(p) is not str or not p for p in self.covered_projects)
            or len(set(self.covered_projects)) != len(self.covered_projects)
            or type(self.current_source_heads) is not tuple
            or self.historical_interval != "unknown"
            or self.reference_joins != "unknown"
            or self.protection_scope != "all-registered-projects"
        ):
            raise HiveStateError("lifecycle_protected_origin_invalid")
        categories = []
        for row in self.current_source_heads:
            if (
                type(row) is not tuple or len(row) != 3
                or type(row[0]) is not str or type(row[1]) is not str or not row[1]
                or not _lifecycle_freshness_digest(row[2])
            ):
                raise HiveStateError("lifecycle_protected_origin_invalid")
            categories.append(row[0])
        if len(categories) != len(_ORIGIN_CATEGORIES) or set(categories) != _ORIGIN_CATEGORIES:
            raise HiveStateError("lifecycle_protected_source_coverage_incomplete")


def _protected_statement(value):
    """Decode only the explicit uncertainty statement, never a complete origin."""
    try:
        fields = dict(value)
        fields["covered_projects"] = tuple(fields["covered_projects"])
        fields["current_source_heads"] = tuple(tuple(row) for row in fields["current_source_heads"])
        return ProtectedLegacyStatement(**fields)
    except (KeyError, TypeError, ValueError) as exc:
        raise HiveStateError("lifecycle_protected_origin_invalid") from exc


class LifecycleSource(ABC):
    @abstractmethod
    def hold(self):
        """Context manager yielding held (freshness, origin), in that order."""


def validate_host_lifecycle_sources(values):
    """Validate the extension of the existing authenticated host ledger."""
    from the_hive.hive.config import _is_catalog_digest

    if type(values) is not dict or len(values) > 4096:
        raise HiveStateError("lifecycle_host_source_invalid")
    for key, row in values.items():
        boot_binding = row.get("boot_binding") if type(row) is dict else None
        if type(row) is dict and "boot_binding" in row:
            if (
                type(boot_binding) is not dict
                or set(boot_binding) - {"previous_plan", "ended_runs", "registration_observation", "approved_foreign"}
                != {"witness", "identity", "request", "previous_host"}
                or not all(_lifecycle_freshness_digest(boot_binding[k]) for k in ("witness", "request"))
                or type(boot_binding["identity"]) is not dict
                or type(boot_binding["previous_host"]) is not dict
                or set(boot_binding["previous_host"]) != {"root", "lock", "registration"}
                or row.get("committed") is None
            ):
                raise HiveStateError("lifecycle_host_source_invalid")
            if "previous_plan" in boot_binding:
                plan = boot_binding["previous_plan"]
                if (
                    type(plan) is not dict or set(plan) != {"request", "digest"}
                    or not all(_lifecycle_freshness_digest(value) for value in plan.values())
                ):
                    raise HiveStateError("lifecycle_host_source_invalid")
            if "registration_observation" in boot_binding:
                observation = boot_binding["registration_observation"]
                if (
                    type(observation) is not dict
                    or set(observation) != {"record", "config", "catalog", "native", "committed"}
                    or not all(_lifecycle_freshness_digest(value) for value in observation.values())
                ):
                    raise HiveStateError("lifecycle_host_source_invalid")
            if "approved_foreign" in boot_binding:
                from the_hive.hive.lifecycle_boot_observations import _approved_foreign_binding_valid

                if ("registration_observation" not in boot_binding
                        or not _approved_foreign_binding_valid(boot_binding["approved_foreign"])):
                    raise HiveStateError("lifecycle_host_source_invalid")
            fields = set(row) - {"boot_binding"}
            ended = boot_binding.get("ended_runs", {})
            if (
                type(ended) is not dict or set(ended) - {"producer_runs", "quality_runs"}
                or any(type(runs) is not dict or any(
                        type(item) is not dict or set(item) - {"checkout_verified"} != {"project", "digest"}
                    or type(item["project"]) is not str
                    or not _lifecycle_freshness_digest(item["digest"])
                        or ("checkout_verified" in item and item["checkout_verified"] is not True)
                    for item in runs.values()
                ) for runs in ended.values())
            ):
                raise HiveStateError("lifecycle_host_source_invalid")
        else:
            fields = set(row) if type(row) is dict else set()
        if (
            not _lifecycle_freshness_digest(key) or type(row) is not dict
            or fields not in (
                {"root", "registration", "fence", "committed", "pending"},
                {"root", "registration", "fence", "committed", "pending", "native_certificate"},
                {"root", "registration", "fence", "committed", "pending", "producer_origin"},
                {"root", "registration", "fence", "committed", "pending", "native_certificate", "producer_origin"},
            )
            or type(row["root"]) is not list or len(row["root"]) != 2
            or any(type(n) is not int or n < 0 for n in row["root"])
            or not (
                _is_catalog_digest(row["registration"])
                or _lifecycle_freshness_digest(row["registration"])
            )
            or type(row["fence"]) is not int or row["fence"] < 0
        ):
            raise HiveStateError("lifecycle_host_source_invalid")
        try:
            if row["committed"] is not None:
                committed = LifecycleFreshnessCommitted(**row["committed"])
                if committed.fencing_token > row["fence"]:
                    raise HiveStateError("lifecycle_host_source_invalid")
            if row["pending"] is not None:
                pending = row["pending"]
                pending = LifecycleFreshnessPending(
                    LifecycleFreshnessTransition(**pending["transition"]),
                    pending["fencing_token"], pending["issuer_revision"],
                )
                if pending.fencing_token > row["fence"]:
                    raise HiveStateError("lifecycle_host_source_invalid")
            if "native_certificate" in row:
                _validate_native_certificate(row["native_certificate"])
            if "producer_origin" in row:
                _validate_producer_origin(row["producer_origin"])
        except (TypeError, KeyError, ValueError) as exc:
            raise HiveStateError("lifecycle_host_source_invalid") from exc


def _validate_producer_origin(value):
    """Validate the bounded prospective event journal held by the Host owner."""
    if type(value) is not dict or len(value) > 4096:
        raise HiveStateError("lifecycle_producer_origin_invalid")
    total_events = 0
    for producer_id, chain in value.items():
        if (type(producer_id) is not str or not 1 <= len(producer_id) <= 128
                or any(ord(char) < 32 for char in producer_id) or type(chain) is not dict
                or set(chain) != {"run_digest", "head", "events"}
                or not _lifecycle_freshness_digest(chain["run_digest"])
                or not _lifecycle_freshness_digest(chain["head"])
                or type(chain["events"]) is not list or not 1 <= len(chain["events"]) <= 8):
            raise HiveStateError("lifecycle_producer_origin_invalid")
        total_events += len(chain["events"])
        if total_events > 2048:
            raise HiveStateError("lifecycle_producer_origin_capacity")
        previous = None
        previous_event = "0" * 64
        first_run = None
        first_binding = None
        for index, event in enumerate(chain["events"], 1):
            if (type(event) is not dict or set(event) != {
                    "sequence", "kind", "previous_event", "previous_state", "state", "run", "binding",
                    "owner", "family", "event_digest"}
                    or event["sequence"] != index
                    or event["kind"] != ("prepared", "bound", "teardown_claimed", "ended")[index - 1]
                    or event["previous_event"] != previous_event
                    or event["previous_state"] != previous
                    or (event["previous_state"] is not None and not _lifecycle_freshness_digest(event["previous_state"]))
                    or not _lifecycle_freshness_digest(event["state"])
                    or type(event["run"]) is not dict
                    or set(event["run"]) != {"project_id", "run_id", "producer_id", "storage", "worktree"}
                    or any(type(event["run"][key]) is not str or not 1 <= len(event["run"][key]) <= 512
                           for key in ("project_id", "run_id", "producer_id", "worktree"))
                    or event["run"]["producer_id"] != producer_id
                    or type(event["run"]["storage"]) is not list or len(event["run"]["storage"]) != 2
                    or any(type(n) is not int or n < 0 for n in event["run"]["storage"])
                    or not _lifecycle_freshness_digest(event["binding"])
                    or type(event["owner"]) is not dict
                    or set(event["owner"]) != {"pid", "start_time_ticks", "boot_id"}
                    or type(event["owner"]["pid"]) is not int or event["owner"]["pid"] < 1
                    or type(event["owner"]["start_time_ticks"]) is not int or event["owner"]["start_time_ticks"] < 0
                    or type(event["owner"]["boot_id"]) is not str or not event["owner"]["boot_id"]
                    or type(event["family"]) is not str
                    or not _lifecycle_freshness_digest(event["event_digest"])):
                raise HiveStateError("lifecycle_producer_origin_invalid")
            if first_run is None:
                first_run, first_binding = event["run"], event["binding"]
            elif event["run"] != first_run or event["binding"] != first_binding:
                raise HiveStateError("lifecycle_producer_origin_binding_changed")
            body = {key: event[key] for key in event if key != "event_digest"}
            if digest(body) != event["event_digest"]:
                raise HiveStateError("lifecycle_producer_origin_invalid")
            previous = event["state"]
            previous_event = event["event_digest"]
        if chain["head"] != chain["events"][-1]["event_digest"]:
            raise HiveStateError("lifecycle_producer_origin_invalid")


def _native_stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _validate_native_certificate(value):
    if (type(value) is not dict or set(value) != {"files", "pin_root", "pin_identity", "pin_stamp", "native_parent"}
            or type(value["files"]) is not list or not value["files"]
            or type(value["pin_root"]) is not str or not Path(value["pin_root"]).is_absolute()):
        raise HiveStateError("lifecycle_native_certificate_invalid")
    for key, length in (("pin_identity", 5), ("pin_stamp", 2), ("native_parent", 5)):
        if (type(value[key]) is not list or len(value[key]) != length
                or any(type(n) is not int or n < 0 for n in value[key])):
            raise HiveStateError("lifecycle_native_certificate_invalid")
    paths = set()
    for item in value["files"]:
        if (type(item) is not dict or set(item) != {"path", "stamp", "digest"}
                or type(item["path"]) is not str or not Path(item["path"]).is_absolute()
                or item["path"] in paths or not _lifecycle_freshness_digest(item["digest"])
                or type(item["stamp"]) is not list or len(item["stamp"]) != 9
                or any(type(n) is not int or n < 0 for n in item["stamp"])):
            raise HiveStateError("lifecycle_native_certificate_invalid")
        paths.add(item["path"])


def _capture_native_inputs(native_registry_path, pins, stack):
    from the_hive.native_registry import normalize_registry
    from the_hive.hook_session_pin_store import _binding_name

    inputs = []
    observations = []

    def read(parent, path, *, revalidate_parent=True):
        value = _SourceInput(parent, path.name, revalidate_parent=revalidate_parent)
        stack.callback(value.close)
        inputs.append(value)
        observations.append({"path": str(path), "stamp": _native_stamp(os.fstat(value.fd)), "digest": digest(value.content)})
        return value.content

    native_parent = _open_data_directory(native_registry_path.parent)
    stack.callback(native_parent.close)
    raw = read(native_parent, native_registry_path)
    try:
        native = json.loads(raw)
        if normalize_registry(native) != native:
            raise ValueError("noncanonical Native state")
    except (TypeError, ValueError) as exc:
        raise HiveStateError("lifecycle_native_source_invalid") from exc
    pin_root = pins._store.state_root
    directory = _open_data_directory(pin_root)
    stack.callback(directory.close)
    # The Pin guard holds the same directory while each entry is verified by FD
    # and by name. Check the directory binding around the entire batch.
    directory.revalidate()
    for session in sorted(pins.session_ids()):
        read(directory, pin_root / _binding_name(session), revalidate_parent=False)
    directory.revalidate()
    info = os.fstat(directory.fd)
    pins.revalidate()
    certificate = {
        "files": observations, "pin_root": str(pin_root),
        "pin_identity": _native_stamp(info)[:5],
        "pin_stamp": [info.st_mtime_ns, info.st_ctime_ns],
        "native_parent": _native_stamp(os.fstat(native_parent.fd))[:5],
    }
    return inputs, directory, tuple(certificate["pin_stamp"]), digest(certificate), certificate


@contextmanager
def hold_pin_owner_update(pins):
    """Serialize an actual Pin-owner write with enrolled Source observations.

    Called only inside the Pin owner's original lock, before its first effect.
    A host without enrolled authority has no Source observations to update.
    Missing or ambiguous previously enrolled state is never initialized here.
    """
    from the_hive.worktree_lifecycle import _HOST_RAM_PATH, _ram_host_document
    from the_hive.hook_session_pin_store import HookSessionPinReadGuardV1

    if type(pins) is not HookSessionPinReadGuardV1:
        raise HiveStateError("lifecycle_pin_owner_context_required")
    pins.revalidate()
    try:
        host = HiveStateStore.canonical_host()
    except FileNotFoundError:
        yield
        return
    with host.locked():
        try:
            data = _ram_host_document(host.read_host_authority_locked(_HOST_RAM_PATH), host)
        except HiveStateError as exc:
            cause = exc.__cause__
            if (str(exc) != "host_authority_unavailable" or not isinstance(cause, OSError)
                    or cause.errno != errno.ENODATA):
                raise
            # No authenticated lifecycle can be productive without this anchor.
            # Continue the pre-existing Pin operation without minting any Source.
            yield
            return
        rows = [row for row in data.get("lifecycle_sources", {}).values()
                if row.get("native_certificate", {}).get("pin_root") == str(pins._store.state_root)]
        for row in rows:
            certificate = row["native_certificate"]
            with ExitStack() as observed:
                actual = _capture_native_inputs(Path(certificate["files"][0]["path"]), pins, observed)[-1]
                if actual != certificate:
                    error = HiveStateError("lifecycle_native_source_changed")
                    error.add_note("changed_fields=" + ",".join(key for key in actual if actual[key] != certificate[key]))
                    raise error
            if row["pending"] is not None:
                raise HiveStateError("lifecycle_pending_recovery_required")
        yield
        pins.revalidate()
        changed = False
        for row in rows:
            certificate = row["native_certificate"]
            with ExitStack() as observed:
                actual = _capture_native_inputs(Path(certificate["files"][0]["path"]), pins, observed)[-1]
                if (actual["files"][0] != certificate["files"][0]
                        or actual["native_parent"] != certificate["native_parent"]
                        or actual["pin_identity"] != certificate["pin_identity"]):
                    raise HiveStateError("lifecycle_native_source_changed")
                if actual != certificate:
                    row["native_certificate"] = actual
                    changed = True
        if changed:
            data["revision"] += 1
            host.replace_host_authority_locked(_HOST_RAM_PATH, data)


class HostLifecycleSource(LifecycleSource, LifecycleOriginLease, LifecycleFreshnessLease):
    """Prospective source owned by the existing canonical host/RAM serializer.

    Registration, Native and Pin inputs are read through their actual owners.
    Their immutable input handles remain held and revalidated. Local lifecycle
    categories retain their original bytes; the normal coordinator subsequently
    binds every change to the same host CAS, witness and local anchor. Nothing
    here certifies old history or enrolls a missing local lifecycle payload.
    """

    def __init__(self, *, config_path, classes_path, state_root, native_registry_path,
                 runtime_inputs=None, observation=False):
        self.config_path, self.classes_path = config_path, classes_path
        self.runtime_inputs = dict(runtime_inputs) if runtime_inputs is not None else None
        self.state_root, self.native_registry_path = state_root, native_registry_path
        self.observation = observation
        self.active = False
        self._input_guard = threading.RLock()
        self._continuation_checkpoint = None
        self._continuation_previous_registration = None
        self._continuation_registration_pending = False
        self._continuation_added_projects = ()
        self._continuation_attested = None
        self._continuation_boot_binding = None

    @contextmanager
    def hold(self):
        with self._hold() as held:
            yield held

    def continue_committed_boot(self, request, *, approved_foreign=None):
        """Recover exactly the reviewed committed source through its canonical owners."""
        from the_hive import server
        from the_hive.hive.lifecycle_boot import BootContinuation
        from the_hive.hive.lifecycle_boot_observations import (
            _ApprovedForeignBootInput, _BootObservations,
        )

        root = server.repo_root()
        if (
            type(request) is not BootContinuation
            or self.config_path != root / "codex-hive.json"
            or self.classes_path != root / "codex-agent-classes.json"
            or self.state_root != server.STATE_ROOT / "hive"
            or self.native_registry_path != server.NATIVE_AGENT_REGISTRY_FILE
        ):
            raise HiveStateError("lifecycle_boot_owner_changed")
        if approved_foreign is not None:
            if type(approved_foreign) is not _ApprovedForeignBootInput:
                raise HiveStateError("lifecycle_boot_approved_prepared_changed")
            approved_foreign.revalidate_request(request)
        with HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
            checkpoint.require_accepted()
            if _BootObservations.required(checkpoint, request):
                if approved_foreign is not None:
                    with self._hold(
                        continuation_checkpoint=checkpoint, boot_request=request,
                        reobserve_boot=True, approved_foreign=approved_foreign,
                    ) as receipt:
                        return receipt
                with self._hold(
                    continuation_checkpoint=checkpoint, boot_request=request, reobserve_boot=True,
                ) as receipt:
                    return receipt
            if approved_foreign is not None:
                raise HiveStateError("lifecycle_boot_approved_scope_changed")
            with server.build_current_hive_runtime(
                repository_roots=None, materialize_principals=False, read_only=True,
            ) as runtime:
                with self._hold(
                    continuation_checkpoint=checkpoint, continuation_runtime=runtime,
                    boot_request=request,
                ) as receipt:
                    return receipt

    def continue_protected_registration(self):
        """Complete an accepted protection change or project admission through the Host owner.

        The read-only runtime proves current project grants before any Host CAS.
        Only this call borrows the held source with the old registration. Normal
        runtime construction still rejects that row until the joint prepare.
        """
        from the_hive import server
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        root = server.repo_root()
        if (
            self.config_path != root / "codex-hive.json"
            or self.classes_path != root / "codex-agent-classes.json"
            or self.state_root != server.STATE_ROOT / "hive"
            or self.native_registry_path != server.NATIVE_AGENT_REGISTRY_FILE
        ):
            raise HiveStateError("lifecycle_registration_refresh_owner_changed")
        with HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
            with server.build_current_hive_runtime(
                repository_roots=None, materialize_principals=False, read_only=True,
            ) as runtime:
                with self._hold(continuation_checkpoint=checkpoint, continuation_runtime=runtime):
                    # The verified runtime owns project grants. The writable State
                    # handle is the same physical root held by this Host source.
                    working = replace(runtime, state=self.local_state)
                    coordinator = LifecycleCoordinator(working, _HeldHostSource(self))
                    if coordinator.continuing_boot:
                        coordinator.bind_unavailable_projects()
                    store = WorktreeLifecycleStore(self.local_state)
                    if getattr(self.local_state, "_lifecycle_coordinator", None) is not None:
                        raise HiveStateError("lifecycle_source_already_bound")
                    self.local_state._lifecycle_coordinator = coordinator
                    try:
                        with coordinator.enter(store, host=self.host, recovery=True) as session:
                            _committed, pending = session.fresh_state()
                            if pending is not None:
                                pending_raw = coordinator.witness._lifecycle_witness_read_evidence(
                                    kind="transaction",
                                    transaction_id=pending.transition.transaction_id,
                                    expected_digest=pending.transition.evidence_digest,
                                )
                                if json.loads(pending_raw).get("kind") != "CONTINUE_PROTECTED_REGISTRATION":
                                    raise HiveStateError("lifecycle_registration_continuation_pending_conflict")
                                result = session.recover(pending.transition.transaction_id)
                            elif self._continuation_registration_pending:
                                raw, _head, _digest, _fresh = session.verify_stable(allow_previous=True)
                                result = session.commit(
                                    store._owner_validate_bytes(raw),
                                    kind="CONTINUE_PROTECTED_REGISTRATION",
                                )
                            else:
                                _raw, head, head_digest, committed = session.verify_stable()
                                meta = session._transaction_metadata(head)
                                if meta["kind"] != "CONTINUE_PROTECTED_REGISTRATION":
                                    raise HiveStateError("lifecycle_registration_continuation_superseded")
                                session._verify_continuation(meta, _raw)
                                result = session._receipt(meta, committed, head_digest)
                    finally:
                        del self.local_state._lifecycle_coordinator
                    checkpoint.revalidate()
                    return result

    def refresh_protected_legacy_registration(self):
        """Advance only an uncommitted registration across a protection refresh."""
        from the_hive import server

        root = server.repo_root()
        if (
            self.config_path != root / "codex-hive.json"
            or self.classes_path != root / "codex-agent-classes.json"
            or self.state_root != server.STATE_ROOT / "hive"
            or self.native_registry_path != server.NATIVE_AGENT_REGISTRY_FILE
        ):
            raise HiveStateError("lifecycle_registration_refresh_owner_changed")
        with HiveStateStore.open_vault_protection_checkpoint() as checkpoint:
            with server.build_current_hive_runtime(
                repository_roots=None, materialize_principals=False, read_only=True,
            ) as runtime:
                with self._hold(refresh_checkpoint=checkpoint, refresh_runtime=runtime):
                    checkpoint.revalidate()
                    return self.config.digest

    @contextmanager
    def _hold(self, *, refresh_checkpoint=None, refresh_runtime=None,
              continuation_checkpoint=None, continuation_runtime=None, boot_request=None,
              reobserve_boot=False, approved_foreign=None):
        from the_hive.hive.runtime import _SourceInput, _open_data_directory
        from the_hive.hive.config import (
            load_agent_class_catalog_snapshot_bytes, load_hive_config_bytes,
            load_maintenance_declarations,
            select_protected_runtime_config,
        )
        from the_hive.hive.repositories import _PinnedMetadata
        from the_hive.native_registry import hold_retained_pin_bindings
        from the_hive.runtime_layout import MAINTENANCE_CONFIG_NAME
        from the_hive.server import native_agent_registry_lock
        from the_hive.worktree_lifecycle import _HOST_RAM_PATH, _ram_host_document

        if self.active:
            raise HiveStateError("lifecycle_source_already_open")
        if self.observation and (
            refresh_checkpoint is not None
            or continuation_checkpoint is not None
            or boot_request is not None
        ):
            raise HiveStateError("lifecycle_read_transition_forbidden")
        self.host = (
            HiveStateStore.canonical_host(read_only=True)
            if self.observation
            else HiveStateStore.canonical_host()
        )
        self.local_state = HiveStateStore(
            self.state_root, create=False, read_only=self.observation
        )
        if self.host.physical_identity == self.local_state.physical_identity:
            raise HiveStateError("lifecycle_source_root_alias")
        self.key = digest(str(self.state_root))
        self.pid, self.thread = os.getpid(), threading.current_thread()
        self.inputs, self.directories = [], []
        with ExitStack() as stack:
            root = self.host._open_private_root()
            stack.callback(os.close, root)
            name = ".lifecycle-source-" + self.key + ".lock"
            access = os.O_RDONLY if self.observation else os.O_RDWR
            flags = access | os.O_NOFOLLOW | os.O_CLOEXEC
            checkpoint = refresh_checkpoint or continuation_checkpoint
            prepared_runtime = refresh_runtime or continuation_runtime
            if checkpoint is None and not self.observation:
                flags |= os.O_CREAT
            self.lock = os.open(name, flags, 0o600, dir_fd=root)
            stack.callback(os.close, self.lock)
            self.host._validate_private_file(os.fstat(self.lock), 0)
            # A lifetime retains the actual namespace inode, not a global
            # writer token. The canonical Host lock fences short transactions.
            try:
                fcntl.flock(self.lock, fcntl.LOCK_SH if checkpoint is None else fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise HiveStateError("lifecycle_registration_source_active") from exc
            self.lock_name, self.lock_root = name, root

            def read(path):
                parent = _open_data_directory(path.parent)
                stack.callback(parent.close)
                self.directories.append(parent)
                value = _SourceInput(parent, path.name)
                stack.callback(value.close)
                self.inputs.append(value)
                if self.runtime_inputs is not None and path in {
                    self.config_path, self.classes_path,
                    self.config_path.with_name(MAINTENANCE_CONFIG_NAME),
                } and self.runtime_inputs.get(path) != value.content:
                    raise HiveStateError("lifecycle_runtime_configuration_changed")
                return value.content

            config_raw, classes_raw = read(self.config_path), read(self.classes_path)
            classes = load_agent_class_catalog_snapshot_bytes(classes_raw)
            baseline = load_hive_config_bytes(config_raw, classes.classes)
            maintenance_path = self.config_path.with_name(MAINTENANCE_CONFIG_NAME)
            maintenance = load_maintenance_declarations(maintenance_path, classes.classes, read=read)
            if self.runtime_inputs is not None and (
                (maintenance is not None) != (maintenance_path in self.runtime_inputs)
            ):
                raise HiveStateError("lifecycle_runtime_configuration_changed")
            self.config, registration = select_protected_runtime_config(
                baseline, classes.classes, maintenance=maintenance
            )
            if self.config.schema_version != 3 or self.config.vault_metadata is None:
                raise HiveStateError("lifecycle_registration_unqualified")
            registration_path, registration_digest = registration or (str(self.config_path), digest(config_raw))
            registration_digest = registration_digest.removeprefix("sha256:")
            if not _lifecycle_freshness_digest(registration_digest):
                raise HiveStateError("lifecycle_registration_unqualified")
            boot_observations = None
            if reobserve_boot:
                from the_hive.hive.lifecycle_boot_observations import _BootObservations

                boot_observations = _BootObservations.open(
                    stack, checkpoint, boot_request, self.config, self.host, self.local_state,
                    **({"approved_foreign": approved_foreign} if approved_foreign is not None else {}),
                )
                self.metadata = boot_observations
                principal_state = HiveStateStore(self.state_root, read_only=True, create=False)
                boot_observations.bind_principals(principal_state, classes.classes, digest(classes_raw))
            else:
                self.metadata = _PinnedMetadata(
                    self.config.vault_metadata, allow_absent_history=checkpoint is None
                ).open()
                stack.callback(self.metadata.close)
            self.projects = tuple(sorted(row["repo_id"] for row in self.config.repositories))
            if not self.projects or len(set(self.projects)) != len(self.projects):
                raise HiveStateError("lifecycle_project_coverage_invalid")
            refresh_projects = None
            unavailable = frozenset()
            if checkpoint is not None:
                from the_hive.hive_policy import _host_instructions_binding

                if boot_observations is None and (
                    prepared_runtime is None
                    or prepared_runtime.config.digest != self.config.digest
                    or prepared_runtime.state.physical_identity != self.local_state.physical_identity
                ):
                    raise HiveStateError("lifecycle_registration_refresh_owner_changed")
                instructions = self.config.host_instructions
                if instructions is None:
                    raise HiveStateError("lifecycle_registration_refresh_policy_changed")
                content = read(instructions)
                if _host_instructions_binding(instructions) != (str(instructions), digest(content)) or (
                    digest(content) != self.config.host_instructions_digest
                ):
                    raise HiveStateError("lifecycle_registration_refresh_policy_changed")
                if boot_observations is not None:
                    refresh_projects = boot_observations.projects
                    unavailable = frozenset(boot_observations.missing_projects)
                else:
                    if continuation_checkpoint is not None and boot_request is None:
                        registry = getattr(prepared_runtime, "repositories", None)
                        unavailable = frozenset(getattr(registry, "_unavailable_bindings", {}))
                    refresh_projects = stack.enter_context(
                        prepared_runtime.hold_lifecycle_project_accesses(allow_unavailable=True)
                        if unavailable else prepared_runtime.hold_lifecycle_project_accesses()
                    )
                covered = refresh_projects.keys() | unavailable
                if tuple(sorted(covered)) != self.projects:
                    raise HiveStateError("lifecycle_project_coverage_missing")
            # Native -> Pin is the existing writer's lock order. Neither lock
            # is retained across execution/IPC; pinned inputs detect changes.
            with ExitStack() as capture:
                self.native_stack = ExitStack()
                stack.callback(lambda: self.native_stack.close())
                if not self.observation:
                    capture.enter_context(native_agent_registry_lock())
                    pins = capture.enter_context(hold_retained_pin_bindings())
                    if pins is None:
                        raise HiveStateError("lifecycle_pin_source_unavailable")
                    native_head = self._use_native_inputs(
                        self._capture_native(pins, self.native_stack)
                    )
                # The read-only path uses the existing Host certificate. Writers
                # serialize Native and Pin effects through the Host lock.
                with self.host.locked(
                    create=boot_request is None and not self.observation
                ):
                    if boot_request is not None:
                        from the_hive.hive.lifecycle_boot import continue_locked

                        receipt = continue_locked(
                            self, checkpoint, prepared_runtime, refresh_projects, boot_request,
                            boot_observations=boot_observations,
                        )
                    else:
                        receipt = None
                    if receipt is not None:
                        yield receipt
                        return
                    ledger = _ram_host_document(self.host.read_host_authority_locked(_HOST_RAM_PATH), self.host)
                    rows = ledger.setdefault("lifecycle_sources", {})
                    previous = rows.get(self.key)
                    expected = {"root": list(self.local_state.physical_identity), "registration": self.config.digest}
                    self._continuation_registration_pending = False
                    self._continuation_previous_registration = None
                    self._continuation_added_projects = ()
                    self._continuation_attested = None
                    if refresh_checkpoint is not None:
                        self._refresh_uncommitted_registration(refresh_checkpoint, ledger, previous, refresh_projects)
                    if continuation_checkpoint is not None:
                        prior_digest, added_projects = self._check_committed_continuation(
                            continuation_checkpoint, previous, refresh_projects,
                            catalog_digest=digest(classes_raw), unavailable=unavailable,
                        )
                        if self._continuation_boot_binding is not None:
                            from the_hive.hive.runtime import _expected_principals

                            self._continuation_boot_principals = _expected_principals(self.config, classes.classes)
                        self._continuation_previous_registration = prior_digest
                        self._continuation_added_projects = added_projects
                        self._continuation_checkpoint = continuation_checkpoint
                        self._continuation_registration_pending = previous["registration"] == prior_digest
                    if previous is not None and any(previous[k] != v for k, v in expected.items()) and not (
                        continuation_checkpoint is not None
                        and previous["root"] == expected["root"]
                        and previous["registration"] == self._continuation_previous_registration
                    ):
                        raise HiveStateError("lifecycle_source_binding_changed")
                    row = previous or {**expected, "fence": 0, "committed": None, "pending": None}
                    certified = row.get("native_certificate")
                    if self.observation:
                        native_head = self._observe_native_inputs(certified)
                    if certified is not None and certified != self.native_certificate:
                        raise HiveStateError("lifecycle_native_source_changed")
                    rows[self.key] = row
                    self.enrollment = digest([ledger["ledger_epoch"], self.key, "protected-legacy"])
                    self.lineage = digest([ledger["ledger_epoch"], self.key])
                    self.epoch = ledger["ledger_epoch"]
                    if certified is None and continuation_checkpoint is not None:
                        raise HiveStateError("lifecycle_native_source_changed")
                    if certified is None:
                        row["native_certificate"] = self.native_certificate
                        self._save(ledger)
                    ram_head = digest([ledger["ledger_epoch"], ledger["host"], ledger["reservations"]])
                    self.original = read(self.state_root / "worktree-lifecycle-v1.json")
                    self.local_input = self.inputs.pop()
                    self.local_state._verify_bound_root_path()
            self.heads = tuple(sorted([
                ("registration", registration_path, registration_digest),
                ("native", str(self.native_registry_path), native_head),
                ("ram", str(self.host._root / _HOST_RAM_PATH), ram_head),
                *((kind, str(self.state_root / "worktree-lifecycle-v1.json"), digest([kind, digest(self.original)]))
                  for kind in ("uses", "producers", "claims", "maintenance")),
            ]))
            self.active = True
            try:
                self.revalidate()
                yield self, self
            finally:
                self.active = False
                self._continuation_previous_registration = None
                self._continuation_checkpoint = None
                self._continuation_added_projects = ()
                self._continuation_attested = None
                self._continuation_boot_binding = None

    def _refresh_uncommitted_registration(self, checkpoint, ledger, row, projects):
        from the_hive.hive.config import _protection_config
        from the_hive.worktree_lifecycle import (
            _HOST_RAM_PATH,
            _STATE_PATH,
            _ram_host_document,
            WorktreeLifecycleStore,
        )

        prior = checkpoint.immediate_predecessor()
        accepted = checkpoint.record
        previous = _protection_config(base64.b64decode(prior["config_bytes_base64"], validate=True))
        if (
            accepted["config_generation"] != self.config.digest
            or accepted["revision"] != prior["revision"] + 1
            or not _only_protection_observations_changed(previous, self.config)
        ):
            raise HiveStateError("lifecycle_registration_refresh_scope_changed")
        if row != {
            "root": list(self.local_state.physical_identity),
            "registration": previous.digest,
            "fence": 0,
            "committed": None,
            "pending": None,
            "native_certificate": self.native_certificate,
        } or ledger["reservations"]:
            raise HiveStateError("lifecycle_registration_refresh_requires_uncommitted_source")

        witness = HiveStateStore(_vault_root_path(), create=False)
        with witness._lifecycle_witness_lock() as (witness_root, _), self.local_state.read_existing_locked():
            if any(name.startswith(".lifecycle-witness-") for name in os.listdir(witness_root)):
                raise HiveStateError("lifecycle_registration_refresh_has_witness")
            with self.local_state._lifecycle_anchor_parent() as (parent, key):
                if self.local_state._lifecycle_anchor(parent, key) is not None:
                    raise HiveStateError("lifecycle_registration_refresh_has_anchor")
                raw = self.local_state._read_private_bytes_locked(_STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES)
                payload = WorktreeLifecycleStore._owner_validate_bytes(raw)
                if (
                    payload["schema_version"] != 1
                    or payload["worktrees"]
                    or not payload.get("native_references")
                ):
                    raise HiveStateError("lifecycle_registration_refresh_requires_protected_legacy")
                self._revalidate_acquired_inputs()
                _revalidate_project_accesses(projects)
                checkpoint.revalidate()
                row["registration"] = self.config.digest
                self._save(ledger)
                confirmed = _ram_host_document(self.host.read_host_authority_locked(_HOST_RAM_PATH), self.host)
                if confirmed != ledger or self.local_state._read_private_bytes_locked(
                    _STATE_PATH, max_bytes=MAX_HIVE_STATE_BYTES
                ) != raw:
                    raise HiveStateError("lifecycle_registration_refresh_readback_changed")
                self._revalidate_acquired_inputs()
                _revalidate_project_accesses(projects)
                checkpoint.revalidate()

    def _check_committed_continuation(
        self, checkpoint, row, projects, *, catalog_digest=None, unavailable=frozenset(),
    ):
        from the_hive.hive.lifecycle_boot import _boot_unavailable_projects
        from the_hive.hive.config import _protection_config
        from the_hive.hive.lifecycle_boot_observations import (
            _historical_deny_remount, _verify_historical_deny_remount_volume,
        )

        prior = checkpoint.immediate_predecessor()
        accepted = checkpoint.record
        previous = _protection_config(base64.b64decode(prior["config_bytes_base64"], validate=True))
        added = _protected_project_additions(previous, self.config)
        boot = (row or {}).get("boot_binding", {})
        observation = boot.get("registration_observation")
        committed = (row or {}).get("committed")
        boot_predecessor = observation is not None and (
            accepted.get("previous_record_digest") == "sha256:" + observation["record"]
            or committed is not None and committed["witness_digest"] == boot["witness"]
        )
        historical_remount = _historical_deny_remount(previous, self.config)
        if (
            accepted["config_generation"] != self.config.digest
            or accepted["revision"] != prior["revision"] + 1
            or not (
                boot_predecessor
                or added
                or historical_remount is not None
                or _only_protected_root_observations_changed(previous, self.config)
                or _only_host_instruction_digest_changed(previous, self.config)
            )
        ):
            raise HiveStateError("lifecycle_registration_continuation_scope_changed")
        if (
            row is None
            or row["root"] != list(self.local_state.physical_identity)
            or row["registration"] not in {previous.digest, self.config.digest}
            or row["committed"] is None
            or row.get("native_certificate") != self.native_certificate
            or (row["registration"] == previous.digest and row["pending"] is not None)
        ):
            raise HiveStateError("lifecycle_registration_continuation_source_changed")
        if boot_predecessor:
            self._qualify_boot_registration(checkpoint, prior, previous, row, boot, catalog_digest)
            added = ()
        if unavailable and (not boot_predecessor or unavailable != _boot_unavailable_projects(boot)):
            raise HiveStateError("lifecycle_project_coverage_missing")
        if historical_remount is not None:
            _verify_historical_deny_remount_volume(historical_remount)
        self._revalidate_acquired_inputs()
        _revalidate_project_accesses(projects)
        checkpoint.revalidate()
        if boot_predecessor:
            self._continuation_boot_binding = boot
        return previous.digest, added

    def _qualify_boot_registration(self, checkpoint, prior, previous, row, boot, catalog_digest):
        """Compare R9 to the Boot-C payload under the exact accepted R8 predecessor."""
        from the_hive.hive.state import _VaultLease

        observation = boot["registration_observation"]
        payload = self.config.canonical_payload()
        old_owner = previous.vault_metadata.to_payload()["protection_owner"]
        metadata = payload["vault_metadata"]
        new_owner = metadata["protection_owner"]
        # The revision is the sole registration change this Host proof allows.
        metadata["protection_owner"] = old_owner
        committed, pending = row["committed"], row["pending"]
        same_entry = (
            committed["witness_digest"] == boot["witness"]
            and digest(committed) == observation["committed"]
        )
        if (
            type(checkpoint) is not _VaultLease or checkpoint.lifecycle_source is not None
            or checkpoint.immediate_predecessor_binding() != (prior, "sha256:" + observation["record"])
            or new_owner != dict(old_owner, revision=old_owner["revision"] + 1)
            or digest(payload) != observation["config"]
            or catalog_digest != observation["catalog"]
            or digest(self.native_certificate) != observation["native"]
            or (row["registration"] == previous.digest and not same_entry)
            or (row["registration"] == self.config.digest and pending is None and same_entry)
            or (pending is not None and (
                not same_entry or pending["transition"]["expected_witness_digest"] != boot["witness"]
            ))
        ):
            raise HiveStateError("lifecycle_registration_boot_predecessor_changed")

    def _verify_boot_registration_session(self, session, previous_witness):
        boot = self._continuation_boot_binding
        if boot is None:
            return
        from the_hive.hive.principals import PrincipalRegistry
        from the_hive.hive.runtime import _verify_principal_parity

        self.local_state._held_root_descriptor()
        with self._ledger() as (_ledger, row):
            if (
                row.get("boot_binding") != boot or previous_witness != boot["witness"]
                or digest(self.native_certificate) != boot["registration_observation"]["native"]
                or session.previous_identity != boot["identity"]
                or not _same_projects_except_generation(boot["identity"], session.identity)
            ):
                raise HiveStateError("lifecycle_registration_boot_binding_changed")
        _verify_principal_parity(PrincipalRegistry(self.local_state), self._continuation_boot_principals)

    def _capture_native(self, pins, stack):
        return _capture_native_inputs(self.native_registry_path, pins, stack)

    def _use_native_inputs(self, values):
        (
            self.native_inputs, self.pin_directory, self.pin_stamp,
            native_head, self.native_certificate,
        ) = values
        self.pin_root = self.native_certificate["pin_root"]
        return native_head

    def _observe_native_inputs(self, certificate):
        if certificate is None:
            raise HiveStateError("lifecycle_native_source_unavailable")
        _validate_native_certificate(certificate)
        self.native_certificate = certificate
        self.pin_root = certificate["pin_root"]
        return self._use_native_inputs(
            self._capture_certified_native(certificate, self.native_stack)
        )

    def _capture_certified_native(self, certificate, stack):
        """Read exactly an authenticated owner manifest without taking Native locks.

        The Host lock is already held. Normal writers hold it across their
        effect and manifest publication, so no inverse Host -> Native lock is
        needed. Uncertified filesystem replacements still fail exact matching.
        """
        _validate_native_certificate(certificate)
        if (certificate["pin_root"] != self.pin_root
                or certificate["files"][0]["path"] != str(self.native_registry_path)
                or certificate["pin_identity"] != self.native_certificate["pin_identity"]
                or certificate["native_parent"] != self.native_certificate["native_parent"]):
            raise HiveStateError("lifecycle_native_source_changed")
        inputs = []
        native_parent = _open_data_directory(self.native_registry_path.parent)
        stack.callback(native_parent.close)
        directory = _open_data_directory(Path(self.pin_root))
        stack.callback(directory.close)
        for index, item in enumerate(certificate["files"]):
            path = Path(item["path"])
            if index and path.parent != Path(self.pin_root):
                raise HiveStateError("lifecycle_native_certificate_invalid")
            value = _SourceInput(directory if index else native_parent, path.name)
            stack.callback(value.close)
            inputs.append(value)
            if digest(value.content) != item["digest"] or _native_stamp(os.fstat(value.fd)) != item["stamp"]:
                raise HiveStateError("lifecycle_native_source_changed")
        info = os.fstat(directory.fd)
        if (_native_stamp(info)[:5] != certificate["pin_identity"]
                or [info.st_mtime_ns, info.st_ctime_ns] != certificate["pin_stamp"]
                or _native_stamp(os.fstat(inputs[0].parent.fd))[:5] != certificate["native_parent"]):
            raise HiveStateError("lifecycle_native_source_changed")
        for value in inputs:
            value.revalidate()
        return inputs, directory, tuple(certificate["pin_stamp"]), digest(certificate), certificate

    def _install_native(self, values, stack):
        previous = self.native_stack
        self.native_stack = stack.pop_all()
        native_head = self._use_native_inputs(values)
        self.heads = tuple((kind, path, native_head if kind == "native" else head) for kind, path, head in self.heads)
        previous.close()

    @_hold_mount_observation()
    def _match_native(self, certificate):
        with self._input_guard:
            if certificate != self.native_certificate:
                with ExitStack() as pending:
                    self._install_native(self._capture_certified_native(certificate, pending), pending)
            # Every pin is opened relative to the same descriptor. Check its
            # canonical location on both sides of the complete set of file reads.
            self.pin_directory.revalidate()
            for value, observation in zip(self.native_inputs, self.native_certificate["files"]):
                if value.parent is self.pin_directory:
                    value._revalidate_file()
                else:
                    value.revalidate()
                if _native_stamp(os.fstat(value.fd)) != observation["stamp"]:
                    raise HiveStateError("lifecycle_native_source_changed")
            self.pin_directory.revalidate()
            info = os.fstat(self.pin_directory.fd)
            if (info.st_mtime_ns, info.st_ctime_ns) != self.pin_stamp:
                raise HiveStateError("lifecycle_pin_source_changed")

    @contextmanager
    def native_writer_transaction(self):
        from the_hive.native_registry import current_encoding_pin_guard
        from the_hive.server import _NATIVE_AGENT_REGISTRY_LOCK_STACK, NATIVE_AGENT_REGISTRY_FILE

        if ("native-agents" not in _NATIVE_AGENT_REGISTRY_LOCK_STACK.get()
                or self.native_registry_path != NATIVE_AGENT_REGISTRY_FILE):
            raise HiveStateError("lifecycle_native_writer_context_required")
        current_encoding_pin_guard()
        with self._ledger():
            token = _NATIVE_SOURCE_WRITER.set(self)
            try:
                yield
            finally:
                _NATIVE_SOURCE_WRITER.reset(token)

    def refresh_native_after_owner_write(self):
        """Follow an actual Native commit while its original Native/Pin locks hold.

        No bytes, owner flags or snapshots are accepted from the caller. A
        previously committed lifecycle reference must precede the Native write.
        Old opaque protection is never narrowed by refreshing current inputs.
        """
        from the_hive.native_registry import current_encoding_pin_guard
        from the_hive.server import _NATIVE_AGENT_REGISTRY_LOCK_STACK, NATIVE_AGENT_REGISTRY_FILE

        if ("native-agents" not in _NATIVE_AGENT_REGISTRY_LOCK_STACK.get()
                or self.native_registry_path != NATIVE_AGENT_REGISTRY_FILE):
            raise HiveStateError("lifecycle_native_writer_context_required")
        pins = current_encoding_pin_guard()
        if _NATIVE_SOURCE_WRITER.get() is not self:
            raise HiveStateError("lifecycle_native_writer_context_required")
        with self._ledger(skip_native=True) as (_data, row):
            if row["committed"] is None or row["pending"] is not None:
                raise HiveStateError("lifecycle_native_reference_uncommitted")
            with self._input_guard, ExitStack() as pending:
                values = self._capture_native(pins, pending)
                certificate = values[-1]
                if (certificate["pin_identity"] != self.native_certificate["pin_identity"]
                        or certificate["native_parent"] != self.native_certificate["native_parent"]):
                    raise HiveStateError("lifecycle_native_source_changed")
                row["native_certificate"] = certificate
                self._save(_data)
                self._install_native(values, pending)

    def _check(self, *, skip_native=False):
        with self._input_guard:
            self._check_inputs(skip_native=skip_native)

    def _check_inputs(self, *, skip_native=False):
        if not self.active or self.pid != os.getpid():
            raise HiveStateError("lifecycle_source_closed")
        if self.thread is not threading.current_thread():
            loan = _EXECUTION_INPUT_BORROW.get()
            if (loan is None or loan.source.source is not self
                    or not _execution_borrow_allows(loan.source)):
                raise HiveStateError("lifecycle_source_thread_mismatch")
        self._revalidate_acquired_inputs(skip_native=skip_native)

    @_hold_mount_observation()
    def _revalidate_acquired_inputs(self, *, skip_native=False):
        self.host._verify_bound_root_descriptor(self.lock_root)
        self.host._verify_bound_root_path()
        opened = os.fstat(self.lock)
        named = os.stat(self.lock_name, dir_fd=self.lock_root, follow_symlinks=False)
        self.host._validate_private_file(opened, 0)
        self.host._validate_private_file(named, 0)
        if not self.host._same_file(opened, named) or not stat.S_ISREG(opened.st_mode):
            raise HiveStateError("lifecycle_source_lock_changed")
        self.local_state._verify_bound_root_path()
        for value in self.inputs:
            value.revalidate()
        self.metadata.revalidate_held()
        if not skip_native:
            for value in self.native_inputs:
                value.revalidate()
            self.pin_directory.revalidate()
            info = os.fstat(self.pin_directory.fd)
            if (info.st_mtime_ns, info.st_ctime_ns) != self.pin_stamp:
                raise HiveStateError("lifecycle_pin_source_changed")

    @contextmanager
    def _ledger(self, *, skip_native=False):
        from the_hive.worktree_lifecycle import _HOST_RAM_PATH, _ram_host_document

        self._check(skip_native=True)
        if skip_native and _NATIVE_SOURCE_WRITER.get() is not self:
            raise HiveStateError("lifecycle_native_writer_context_required")
        held = getattr(_PROCESS_LOCK_HELD, "values", {})
        if held and str(self.host._lock_path) not in held:
            raise HiveStateError("lifecycle_source_lock_order_violation")
        with self.host.locked(create=not self.observation):
            data = _ram_host_document(self.host.read_host_authority_locked(_HOST_RAM_PATH), self.host)
            row = data.get("lifecycle_sources", {}).get(self.key)
            if (row is None
                    or row["root"] != list(self.local_state.physical_identity)
                    or row["registration"] not in {
                        self.config.digest, self._continuation_previous_registration
                    }
                    or data["ledger_epoch"] != self.epoch):
                raise HiveStateError("lifecycle_source_fence_changed")
            if not skip_native:
                self._match_native(row.get("native_certificate"))
            yield data, row

    def _save(self, data):
        from the_hive.worktree_lifecycle import _HOST_RAM_PATH

        if self.observation:
            raise HiveStateError("lifecycle_read_only")
        data["revision"] += 1
        self.host.replace_host_authority_locked(_HOST_RAM_PATH, data)

    def revalidate(self):
        with self._ledger():
            pass

    @property
    def enrollment_id(self):
        self.revalidate()
        return self.enrollment

    @property
    def freshness_lineage(self):
        self.revalidate()
        return self.lineage

    def project_ids(self):
        self.revalidate()
        return self.projects

    def attest(self, kind, identity, original_bytes, proposed_digest):
        raise HiveStateError("lifecycle_complete_origin_unavailable")

    def attest_protected_continuation(self, identity, original_bytes):
        """Bind only current sources and the already witnessed old identity."""
        self.revalidate()
        self.local_input.revalidate()
        session = _SOURCE_ATTESTATION_SESSION.get()
        if (
            self._continuation_checkpoint is None
            or type(session) is not _Session
            or session.origin is not self
            or session.read_only
            or session.coordinator._active.get() is not session
            or session.coordinator.runtime.config.digest != self.config.digest
            or identity != {"previous": session.previous_identity, "current": session.identity}
            or original_bytes != self.original
        ):
            raise HiveStateError("lifecycle_protected_continuation_context_required")
        for repository in self._continuation_added_projects:
            validation = session.coordinator.runtime.repositories.validate(repository)
            if not validation.allowed:
                raise HiveStateError(f"lifecycle_registration_added_repository_unverified:{validation.reason_code}")
        self._continuation_checkpoint.revalidate()
        proof = {
            "mode": "protected_registration_continuation",
            "previous_registration": self._continuation_previous_registration,
            "current_registration": self.config.digest,
            "previous_binding": digest(identity["previous"]),
            "current_binding": digest(identity["current"]),
            "payload": digest(original_bytes),
            "accepted_revision": self._continuation_checkpoint.record["revision"],
            "current_source_heads": self.heads,
            "historical_interval": "unknown",
            "reference_joins": "unknown",
        }
        if self._continuation_added_projects:
            proof["added_projects"] = self._continuation_added_projects
        if self._continuation_boot_binding is not None:
            proof["boot_observation"] = digest(self._continuation_boot_binding)
        return proof

    def record_producer_event(self, run, kind, *, previous_state):
        """Append one real producer transition to the separate canonical Host CAS.

        The lifecycle caller invokes this after its normal owner commit. A gap
        between the local commit and this append remains a gap; a later event
        cannot replay or silently bridge it. This evidence is prospective and
        does not attest lifecycle enrollment or unrelated source categories.
        """
        from the_hive.worktree_lifecycle import (
            ProducerRun, _binding_payload, _current_process_identity,
            _producer_digest, _producer_payload,
        )

        session = _SOURCE_ATTESTATION_SESSION.get()
        if (type(run) is not ProducerRun or type(session) is not _Session
                or session.origin is not self or session.coordinator._active.get() is not session
                or session.read_only or type(kind) is not str):
            raise HiveStateError("lifecycle_producer_origin_owner_required")
        raw, _anchor = session.store._owner_observe_local()
        if raw is None:
            raise HiveStateError("lifecycle_producer_origin_payload_missing")
        document = session.store._owner_validate_bytes(raw)
        actual = session.store._producer_match(document, run)
        if actual["phase"] != kind:
            raise HiveStateError("lifecycle_producer_origin_phase_mismatch")
        runtime = actual.get("runtime")
        family = digest(None if not isinstance(runtime, dict) else runtime.get("scope"))
        body_base = {
            "kind": kind,
            "previous_state": previous_state,
            "state": _producer_digest(actual),
            "run": {
                "project_id": run.project_id,
                "run_id": run.run_id,
                "producer_id": run.producer_id,
                "storage": [run.local_device, run.local_inode],
                "worktree": digest(_binding_payload(run.binding)),
            },
            "binding": digest({"project": run.project_id, "run": run.run_id,
                                "generation": run.registry_generation,
                                "binding": _binding_payload(run.binding)}),
            "owner": asdict(_current_process_identity()),
            "family": family,
        }
        with self._ledger() as (data, row):
            chains = row.setdefault("producer_origin", {})
            if type(chains) is not dict:
                raise HiveStateError("lifecycle_producer_origin_invalid")
            if sum(len(chain.get("events", ())) for chain in chains.values()) >= 2048:
                raise HiveStateError("lifecycle_producer_origin_capacity")
            chain = chains.get(run.producer_id)
            expected_before = None if chain is None else chain["events"][-1]["state"]
            expected_kind = "prepared" if chain is None else {
                "prepared": "bound", "bound": "teardown_claimed",
                "teardown_claimed": "ended",
            }.get(chain["events"][-1]["kind"])
            if previous_state != expected_before or kind != expected_kind:
                raise HiveStateError("lifecycle_producer_origin_gap_or_replay")
            if chain is None:
                chain = {"run_digest": digest(_producer_payload(run)), "head": "0" * 64, "events": []}
                chains[run.producer_id] = chain
            if (chain["run_digest"] != digest(_producer_payload(run)) or len(chain["events"]) >= 8
                    or run.project_id not in self.projects
                    or (run.local_device, run.local_inode) != self.local_state.physical_identity):
                raise HiveStateError("lifecycle_producer_origin_binding_changed")
            event = {
                "sequence": len(chain["events"]) + 1,
                "previous_event": "0" * 64 if not chain["events"] else chain["head"],
                **body_base,
            }
            event["event_digest"] = digest(event)
            chain["events"].append(event)
            chain["head"] = event["event_digest"]
            self._save(data)
        return event["event_digest"]

    def attest_protected_legacy(self, identity, original_bytes):
        self.revalidate()
        self.local_input.revalidate()
        session = _SOURCE_ATTESTATION_SESSION.get()
        if (type(session) is not _Session or session.origin is not self
                or session.read_only or identity is not session.identity
                or session.coordinator._active.get() is not session
                or session.coordinator.runtime.config.digest != self.config.digest):
            raise HiveStateError("lifecycle_source_owner_context_required")
        root = self.local_state._held_root_descriptor()
        if original_bytes != self.original or identity["root"] != json.loads(encode(_node(root))):
            raise HiveStateError("lifecycle_protected_origin_mismatch")
        return ProtectedLegacyStatement(digest(identity), digest(original_bytes), self.projects, self.heads)

    def read_committed(self):
        with self._ledger() as (_data, row):
            value = row["committed"]
            return None if value is None else LifecycleFreshnessCommitted(**value)

    def read_pending(self):
        with self._ledger() as (_data, row):
            value = row["pending"]
            return None if value is None else LifecycleFreshnessPending(
                LifecycleFreshnessTransition(**value["transition"]), value["fencing_token"], value["issuer_revision"]
            )

    def witnessed_boot_identity(self, witness_digest):
        proof = self.boot_binding()
        if proof is not None and proof["witness"] == witness_digest:
            return proof["identity"]
        return None

    def boot_binding(self):
        with self._ledger() as (_data, row):
            return row.get("boot_binding")

    def prepare(self, expected, transition):
        with self._ledger() as (data, row):
            before = None if row["committed"] is None else LifecycleFreshnessCommitted(**row["committed"])
            revision = 0 if before is None else before.issuer_revision
            if (row["pending"] is not None or before != expected
                    or transition.enrollment_id != self.enrollment
                    or transition.freshness_lineage != self.lineage
                    or transition.expected_issuer_revision != revision
                    or transition.expected_witness_digest != (None if before is None else before.witness_digest)):
                raise HiveStateError("lifecycle_source_cas_conflict")
            row["fence"] += 1
            pending = LifecycleFreshnessPending(transition, row["fence"], revision + 1)
            row["pending"] = asdict(pending)
            self._save(data)
            return pending

    def prepare_protected_registration(self, expected, transition):
        """Advance registration and install pending/fence in one Host CAS."""
        session = _SOURCE_ATTESTATION_SESSION.get()
        if (
            self._continuation_checkpoint is None
            or type(session) is not _Session
            or session.origin is not self
            or session.coordinator._active.get() is not session
            or self._continuation_attested != transition.transaction_id
        ):
            raise HiveStateError("lifecycle_protected_continuation_context_required")
        with self._ledger() as (data, row):
            before = None if row["committed"] is None else LifecycleFreshnessCommitted(**row["committed"])
            if (
                row["registration"] != self._continuation_previous_registration
                or row["pending"] is not None
                or before is None
                or before != expected
                or transition.enrollment_id != self.enrollment
                or transition.freshness_lineage != self.lineage
                or transition.expected_issuer_revision != before.issuer_revision
                or transition.expected_witness_digest != before.witness_digest
            ):
                raise HiveStateError("lifecycle_source_cas_conflict")
            self._continuation_checkpoint.revalidate()
            row["fence"] += 1
            pending = LifecycleFreshnessPending(transition, row["fence"], before.issuer_revision + 1)
            row["registration"] = self.config.digest
            row["pending"] = asdict(pending)
            self._save(data)
            return pending

    def commit(self, pending, witness_digest):
        if not _lifecycle_freshness_digest(witness_digest):
            raise HiveStateError("lifecycle_source_cas_conflict")
        with self._ledger() as (data, row):
            if row["pending"] != json.loads(encode(asdict(pending))) or pending.fencing_token != row["fence"]:
                raise HiveStateError("lifecycle_source_cas_conflict")
            transition = pending.transition
            before = row["committed"]
            value = LifecycleFreshnessCommitted(
                self.enrollment, self.lineage, pending.issuer_revision + 1, pending.fencing_token,
                1 if before is None else before["witness_sequence"] + 2,
                witness_digest, transition.proposed_payload_digest, transition.project_binding_digest,
            )
            row.update(committed=asdict(value), pending=None)
            self._save(data)
            return value

    def recover(self, pending, evidence_digest):
        with self._ledger() as (_data, row):
            if (row["pending"] != json.loads(encode(asdict(pending)))
                    or pending.transition.evidence_digest != evidence_digest):
                raise HiveStateError("lifecycle_source_cas_conflict")
            return pending

    def resume_pending(self, pending, evidence_digest):
        self.recover(pending, evidence_digest)
        with self._ledger() as (data, row):
            if row["pending"] != json.loads(encode(asdict(pending))):
                raise HiveStateError("lifecycle_source_cas_conflict")
            row["fence"] += 1
            value = replace(pending, fencing_token=row["fence"], issuer_revision=pending.issuer_revision + 1)
            row["pending"] = asdict(value)
            self._save(data)
            return value


class _HeldHostSource(LifecycleSource):
    """Borrow one already held Host source for its existing coordinator."""

    def __init__(self, source):
        self.source = source

    @contextmanager
    def hold(self):
        self.source.revalidate()
        yield self.source, self.source
        self.source.revalidate()


def _node(fd):
    return {"node": asdict(_fd_identity(fd)), "mount": asdict(_mount_identity(fd))}


_EXECUTION_INPUT_BORROW = ContextVar("lifecycle-execution-input-borrow", default=None)


def _execution_borrow_allows(resource):
    import threading

    loan = _EXECUTION_INPUT_BORROW.get()
    return (type(loan) is _ExecutionInputBorrow and loan.pid == os.getpid()
            and loan.worker_thread is threading.current_thread()
            and loan.worker == threading.get_ident() and loan.running
            and (resource is loan.source or any(resource is item for item in loan.resources)))


class _ExecutionInputBorrow:
    """Lend held inputs to one existing worker; collect on the original thread.

    The raw issuer leases are unchanged and still revalidate every boundary.
    This object neither attests provenance nor admits a new lifecycle state.
    """

    def __init__(self, coordinator, access):
        import threading

        source = coordinator.source
        if type(source) is not LifecycleSourceLifetime:
            raise HiveStateError("lifecycle_execution_source_unavailable")
        source.check_owner_thread()
        prefix = coordinator._prefix.get()
        if (prefix is None or prefix[0] != os.getpid() or prefix[1] is not None
            or coordinator._active.get() is not None
            or getattr(_PROCESS_LOCK_HELD, "values", None)
            or getattr(_WITNESS_LOCK_HELD, "values", None)
            or getattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 0)):
            raise HiveStateError("lifecycle_execution_order_violation")
        from the_hive.hive.repositories import StorageAccess

        if type(access) is not StorageAccess or access._registry is not coordinator.runtime.repositories:
            raise HiveStateError("lifecycle_execution_access_mismatch")
        accesses = [access]
        for group in prefix[4].values():
            for item in group.values():
                if not any(item is prior for prior in accesses):
                    accesses.append(item)
        registries = []
        for item in accesses:
            if not any(item._registry is prior for prior in registries):
                registries.append(item._registry)
        self.pid, self.thread = os.getpid(), threading.get_ident()
        self.owner_thread = threading.current_thread()
        self.coordinator, self.source, self.prefix = coordinator, source, prefix
        self.resources = tuple(accesses + registries)
        self.accesses, self.registries = [], []
        self.worker = None
        self.worker_thread = None
        self.running = self.started = self.finished = self.collected = False
        self._guard = threading.Lock()
        self._source_retained = False
        try:
            source.revalidate()
            for registry in registries:
                registry._retain_execution_borrow()
                self.registries.append(registry)
            for item in accesses:
                item._retain_execution_borrow()
                self.accesses.append(item)
            source.borrows += 1
            self._source_retained = True
        except BaseException:
            try:
                self.collect()
            except BaseException:
                pass
            raise

    def validate_for_producer(self, coordinator, access):
        """Check a pre-lock loan against the producer's exact storage input."""
        import threading

        with self._guard:
            if (self.pid != os.getpid() or self.owner_thread is not threading.current_thread()
                or self.coordinator is not coordinator or coordinator._prefix.get() is not self.prefix
                or self.worker_thread is not None or self.started or self.collected
                or not any(item is access for item in self.accesses)):
                raise HiveStateError("lifecycle_execution_access_mismatch")

    def bind_worker(self, worker):
        """Bind the handle's exact unstarted Thread on the original owner."""
        import threading

        with self._guard:
            if (self.pid != os.getpid() or self.thread != threading.get_ident()
                or self.owner_thread is not threading.current_thread()
                or type(worker) is not threading.Thread or worker.ident is not None
                or self.worker_thread is not None or self.started or self.collected):
                raise HiveStateError("lifecycle_execution_worker_binding_invalid")
            self.worker_thread = worker

    @contextmanager
    def run(self):
        import threading

        with self._guard:
            if (self.pid != os.getpid() or self.thread == threading.get_ident()
                or self.worker_thread is not threading.current_thread()
                or self.started or self.collected):
                raise HiveStateError("lifecycle_execution_borrow_invalid")
            self.worker = threading.get_ident()
            self.started = self.running = True
        token = _EXECUTION_INPUT_BORROW.set(self)
        prefix_token = self.coordinator._prefix.set(self.prefix)
        try:
            self.source.revalidate()
            for access in self.accesses:
                access.revalidate()
            yield
            self.source.revalidate()
        finally:
            self.coordinator._prefix.reset(prefix_token)
            _EXECUTION_INPUT_BORROW.reset(token)
            with self._guard:
                self.running = False
                self.finished = True
            # Resource collection belongs to the original thread, even on error.

    def collect(self):
        import threading

        if (self.pid != os.getpid() or self.thread != threading.get_ident()
            or self.owner_thread is not threading.current_thread()):
            raise HiveStateError("lifecycle_execution_collection_owner_mismatch")
        with self._guard:
            if self.collected:
                return
            if self.running or (self.started and not self.finished):
                raise HiveStateError("lifecycle_execution_still_active")
            self.collected = True
        accesses, self.accesses = self.accesses, []
        registries, self.registries = self.registries, []
        failure = None
        for resource in [*reversed(accesses), *reversed(registries)]:
            try:
                resource._release_execution_borrow()
            except BaseException as error:
                if failure is None:
                    failure = error
        if self._source_retained:
            self._source_retained = False
            self.source.borrows -= 1
            try:
                self.source._finish_close()
            except BaseException as error:
                if failure is None:
                    failure = error
        if failure is not None:
            raise failure


class LifecycleSourceLifetime(LifecycleSource):
    """One source-first runtime lifetime, retained by the existing Vault leases."""

    def __init__(self, source):
        import threading

        if not isinstance(source, LifecycleSource):
            raise HiveStateError("lifecycle_source_unavailable")
        self.source = source
        self.pid = os.getpid()
        self.thread = threading.get_ident()
        self.owner_thread = threading.current_thread()
        self.context = None
        self.values = None
        self.closing = False
        self.closed = False
        self.release_failed = False
        self.vaults = 0
        self.borrows = 0

    def check_owner_thread(self):
        import threading

        if (self.pid != os.getpid() or self.thread != threading.get_ident()
            or self.owner_thread is not threading.current_thread()):
            raise HiveStateError("lifecycle_source_thread_mismatch")

    def check_thread(self):
        if not _execution_borrow_allows(self):
            self.check_owner_thread()

    def _open_source(self):
        self.check_thread()
        context = self.source.hold()
        values = context.__enter__()
        self.context, self.values = context, values
        try:
            fresh, origin = values
            if not isinstance(fresh, LifecycleFreshnessLease) or not isinstance(origin, LifecycleOriginLease):
                raise HiveStateError("lifecycle_source_invalid")
            revalidate_sources(fresh, origin)
        except BaseException:
            import sys

            self.context = None
            self.closed = True
            try:
                context.__exit__(*sys.exc_info())
            except BaseException:
                self.release_failed = True
            raise

    def open(self):
        from the_hive.hive.state import _open_lifecycle_source

        _open_lifecycle_source(self)
        return self

    def revalidate(self):
        self.check_thread()
        if self.closed or self.values is None:
            raise HiveStateError("lifecycle_source_closed")
        revalidate_sources(*self.values)

    @contextmanager
    def hold(self):
        from the_hive.hive.state import lifecycle_source_scope

        self.revalidate()
        self.borrows += 1
        failed = False
        try:
            with lifecycle_source_scope(self):
                yield self.values
                self.revalidate()
        except BaseException:
            failed = True
            raise
        finally:
            self.borrows -= 1
            try:
                self._finish_close()
            except BaseException:
                if not failed:
                    raise

    def vault_opened(self):
        self.check_thread()
        self.vaults += 1

    def vault_closed(self):
        self.check_thread()
        self.vaults -= 1
        self._finish_close()

    def close(self):
        self.check_owner_thread()
        if self.closed:
            return
        self.closing = True
        self._finish_close()

    def _finish_close(self):
        if self.closing and not self.vaults and not self.borrows and not self.closed:
            from the_hive.hive.state import _close_lifecycle_source

            _close_lifecycle_source(self)

    def _close_source(self):
        self.check_owner_thread()
        context, self.context = self.context, None
        self.closed = True
        if context is not None:
            try:
                context.__exit__(None, None, None)
            except BaseException:
                self.release_failed = True
                raise


class LifecycleCoordinator:
    """One runtime's common entry; no second payload database or writer."""

    def __init__(self, runtime, source):
        if not isinstance(source, LifecycleSource):
            raise HiveStateError("lifecycle_source_unavailable")
        self.runtime = runtime
        self.source = source
        root = _vault_root_path()
        # Opening must not bootstrap a new owner root.
        _validate_existing_private_directory(root)
        self.witness = (
            runtime.state
            if runtime.state._root == root and not runtime.state._read_only
            else HiveStateStore(root, create=False, read_only=runtime.state._read_only)
        )
        self._active = ContextVar(f"lifecycle-owner-{id(self)}", default=None)
        self._prefix = ContextVar(f"lifecycle-inputs-{id(self)}", default=None)

    @property
    def continuing_boot(self):
        return (
            type(self.source) is _HeldHostSource
            and self.source.source._continuation_boot_binding is not None
            and bool(getattr(self.runtime.repositories, "_unavailable_bindings", {}))
        )

    def bind_unavailable_projects(self):
        """Keep the last witnessed root identities without granting offline access."""
        registry = self.runtime.repositories
        if not registry._unavailable_bindings:
            return
        with self.source.hold() as (fresh, origin):
            revalidate_sources(fresh, origin)
            with ExitStack() as stack:
                if type(origin) is HostLifecycleSource:
                    stack.enter_context(origin.host.locked())
                root, _lock = stack.enter_context(self.witness.read_existing_locked(witness=True))
                rows = self.witnessed_unavailable_rows(
                    origin, self.witness._lifecycle_witness_records(root),
                )
                for row in rows:
                    binding = registry.get(row["repo_id"])
                    paths = binding.project_container, binding.local_root, binding.common_git_identity.path
                    registry._unavailable_witnessed_roots[binding.repo_id] = tuple(
                        (
                            path,
                            NodeIdentity.from_payload(entry["node"]),
                            MountIdentity.from_payload(entry["mount"]),
                        )
                        for path, entry in zip(paths, row["roots"], strict=True)
                    )
                if not self.continuing_boot and any(row["generation"] != registry.storage_generation for row in rows):
                    raise HiveStateError("lifecycle_project_binding_invalid")
            revalidate_sources(fresh, origin)

    def witnessed_unavailable_rows(self, origin, records):
        confirmed = next((record for record in reversed(records) if record[0].phase == "committed"), None)
        if confirmed is None:
            raise HiveStateError("lifecycle_project_coverage_missing")
        head, witness_digest = confirmed
        raw = self.witness._lifecycle_witness_read_evidence(
            kind="transaction", transaction_id=head.transaction_id, expected_digest=head.transition_digest,
        )
        evidence = json.loads(raw)
        identity = evidence["identity"]
        if raw != encode(evidence) or digest(identity) != head.project_binding_digest:
            raise HiveStateError("lifecycle_project_binding_invalid")
        if type(origin) is HostLifecycleSource:
            identity = origin.witnessed_boot_identity(witness_digest) or identity
        registry = self.runtime.repositories
        missing = registry._unavailable_bindings
        rows = [row for row in identity["projects"] if row["repo_id"] in missing]
        live_common_paths = {
            str(binding.common_git_identity.path)
            for key, binding in registry._bindings.items()
            if key not in missing and binding.common_git_identity is not None
        }
        if sorted(row["repo_id"] for row in rows) != sorted(missing) or any(
            len(row["roots"]) != 3
            or row["common"]["path"] in live_common_paths
            or registry.get(row["repo_id"]).common_git_identity.to_payload() != row["common"]
            for row in rows
        ):
            raise HiveStateError("lifecycle_project_binding_invalid")
        if self.continuing_boot:
            return [dict(row, generation=registry.storage_generation) for row in rows]
        return rows

    def _check_project_coverage(self, origin, accesses, *, allow_unavailable):
        covered = set(accesses)
        if allow_unavailable:
            covered.update(self.runtime.repositories._unavailable_bindings)
        if project_ids(origin) != tuple(sorted(covered)):
            raise HiveStateError("lifecycle_project_coverage_missing")

    def _hold_project_sets(self, stack, previous, origin, *, allow_unavailable):
        runtimes = [self.runtime]
        if previous is not None and previous is not self.runtime:
            runtimes.append(previous)
        project_sets = {
            id(runtime): stack.enter_context(
                runtime.hold_lifecycle_project_accesses(allow_unavailable=True)
                if allow_unavailable else runtime.hold_lifecycle_project_accesses()
            )
            for runtime in sorted(runtimes, key=lambda runtime: runtime.config.digest)
        }
        self._check_project_coverage(origin, project_sets[id(self.runtime)], allow_unavailable=allow_unavailable)
        return project_sets

    @contextmanager
    def hold_inputs(self, *, previous=None, allow_unavailable=True):
        allow_unavailable = allow_unavailable and previous is None
        current = self._prefix.get()
        if current is not None:
            pid, prior, fresh, origin, project_sets = current
            if pid != os.getpid() or (previous is not None and prior is not previous):
                raise HiveStateError("lifecycle_input_order_violation")
            self._check_project_coverage(origin, project_sets[id(self.runtime)], allow_unavailable=allow_unavailable)
            revalidate_sources(fresh, origin)
            yield fresh, origin, project_sets
            return
        if (
            getattr(_PROCESS_LOCK_HELD, "values", None)
            or getattr(_WITNESS_LOCK_HELD, "values", None)
            or getattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 0)
        ):
            raise HiveStateError("lifecycle_lock_order_violation")
        if self.runtime.repositories._close_requested:
            raise HiveStateError("lifecycle_runtime_closing")
        with ExitStack() as stack:
            fresh, origin = stack.enter_context(self.source.hold())
            if not isinstance(fresh, LifecycleFreshnessLease) or not isinstance(origin, LifecycleOriginLease):
                raise HiveStateError("lifecycle_source_invalid")
            revalidate_sources(fresh, origin)
            project_sets = self._hold_project_sets(stack, previous, origin, allow_unavailable=allow_unavailable)
            token = self._prefix.set((os.getpid(), previous, fresh, origin, project_sets))
            try:
                yield fresh, origin, project_sets
            except BaseException:
                raise
            else:
                revalidate_sources(fresh, origin)
            finally:
                self._prefix.reset(token)

    @contextmanager
    def enter(
        self,
        store,
        *,
        host=None,
        recovery=False,
        recover_update=False,
        initial=False,
        previous=None,
        rebind=False,
        read_only=False,
    ):
        if self.runtime.state._read_only and not read_only:
            raise HiveStateError("lifecycle_read_only")
        if read_only and (
            host is not None or recovery or initial or previous is not None or rebind
        ):
            raise HiveStateError("lifecycle_read_transition_forbidden")
        if recover_update and not recovery:
            raise HiveStateError("lifecycle_transition_invalid")
        underlying = self.source.source if type(self.source) is LifecycleSourceLifetime else self.source
        if type(underlying) is HostLifecycleSource:
            canonical = underlying.host
            if host is not None and (
                host.physical_identity != canonical.physical_identity or host._root != canonical._root
            ):
                raise HiveStateError("lifecycle_host_owner_mismatch")
            # Keep the established source/project -> host -> witness -> local
            # order. No host lock crosses an execution borrow or a family wait.
            host = canonical
        if store._state is not self.runtime.state:
            raise HiveStateError("lifecycle_state_owner_mismatch")
        current = self._active.get()
        if current is not None:
            if current.read_only and not read_only:
                raise HiveStateError("lifecycle_read_only")
            current.revalidate()
            if host is not None and current.host is not host:
                raise HiveStateError("lifecycle_lock_order_violation")
            if recovery or initial or previous is not None or rebind:
                raise HiveStateError("lifecycle_nested_transition")
            yield current
            return
        with ExitStack() as stack:
            fresh, origin, project_sets = stack.enter_context(self.hold_inputs(
                previous=previous,
                allow_unavailable=not (initial or rebind) and (
                    not recovery or recover_update or self.continuing_boot
                ),
            ))
            accesses = project_sets[id(self.runtime)]
            unavailable = frozenset(project_ids(origin)) - accesses.keys()
            if host is not None:
                stack.enter_context(host.locked())
            witness_root, _lock = stack.enter_context(
                self.witness.read_existing_locked(witness=True)
                if read_only
                else self.witness._lifecycle_witness_lock()
            )
            stack.enter_context(
                store._state.read_existing_locked()
                if read_only
                else store._state.locked()
            )
            session = _Session(
                self, store, fresh, origin, accesses, host, witness_root, _lock,
                unavailable_projects=unavailable,
            )
            session.read_only = read_only
            if previous is not None:
                session.previous_projects = session.project_rows(
                    previous, project_sets[id(previous)]
                )
            token = self._active.set(session)
            source_token = _SOURCE_ATTESTATION_SESSION.set(session)
            try:
                if not recovery and not initial and previous is None and not rebind:
                    session.verify_stable()
                yield session
            except BaseException:
                raise
            else:
                session.revalidate()
            finally:
                _SOURCE_ATTESTATION_SESSION.reset(source_token)
                self._active.reset(token)

    def _active_session(self):
        session = self._active.get()
        if session is None:
            raise HiveStateError("lifecycle_context_required")
        return session

    def session(self):
        session = self._active_session()
        session.revalidate()
        return session

    def verify_current(self):
        # verify_stable revalidates the held inputs before reading the journals.
        return self._active_session().verify_stable()

    def commit_current(self, document):
        # commit revalidates before preparing a transition and again before publication.
        return self._active_session().commit(document)


class _Session:
    def __init__(
        self,
        coordinator,
        store,
        fresh,
        origin,
        accesses,
        host,
        witness_root,
        witness_lock,
        *,
        boot_lineage=None,
        boot_observations=None,
        unavailable_projects=frozenset(),
    ):
        self.coordinator = coordinator
        self.store = store
        self.read_only = False
        self.fresh = fresh
        self.origin = origin
        self.accesses = accesses
        self.host = host
        self.witness_root = witness_root
        self.witness_lock = witness_lock
        self.pid = os.getpid()
        self.previous_projects = None
        self.previous_identity = None
        self.protected_legacy = None
        self._locations = {}
        self._boot_observations = boot_observations
        self.unavailable_projects = unavailable_projects
        self.unavailable_project_rows = (
            coordinator.witnessed_unavailable_rows(origin, self.records()) if self.unavailable_projects else []
        )
        self.projects = (
            self._current_project_rows()
            if boot_observations is None else boot_observations.project_rows()
        )
        state = store._state
        enrollment, lineage = boot_lineage or (origin.enrollment_id, origin.freshness_lineage)
        self.identity = json.loads(
            encode(
                {
                    "root": _node(state._held_root_descriptor()),
                    "lock": state._authority_lock_identity(),
                    "projects": self.projects,
                    "enrollment": enrollment,
                    "lineage": lineage,
                    "witness_root": _node(witness_root),
                    "witness_lock": _node(witness_lock),
                }
            )
        )
        with state._lifecycle_anchor_parent() as (parent, _key):
            self.identity["anchor_parent"] = json.loads(encode(_node(parent)))
        for value in (enrollment, lineage):
            if not _lifecycle_freshness_digest(value):
                raise HiveStateError("lifecycle_origin_invalid")
        self.binding_digest = digest(self.identity)

    def retain_unavailable_boot_projects(self, previous):
        """Bind unavailable projects to the last authenticated rows without granting access."""
        observations = self._boot_observations
        if observations is None or self.unavailable_projects:
            raise HiveStateError("lifecycle_project_coverage_missing")
        missing = observations.missing_projects
        retained = [row for row in previous["projects"] if row["repo_id"] in missing]
        if sorted(row["repo_id"] for row in retained) != sorted(missing):
            raise HiveStateError("lifecycle_project_coverage_missing")
        observed_config = {
            row["repo_id"]: row["common_git_identity"].to_payload()
            for row in observations._accepted.repositories if row["repo_id"] in missing
        }
        live_common_paths = {row["common"]["path"] for row in self.projects}
        for row in retained:
            common = observed_config[row["repo_id"]]
            if (
                len(row["roots"]) != 3
                or common["path"] in live_common_paths
                or any(row["common"][key] != common[key] for key in ("path", "inode"))
            ):
                raise HiveStateError("lifecycle_project_binding_invalid")
        self.unavailable_projects = frozenset(missing)
        self.unavailable_project_rows = retained
        observations.retained_project_rows = retained
        self.projects = sorted(self.projects + retained, key=lambda row: row["repo_id"])
        self.identity["projects"] = self.projects
        self.binding_digest = digest(self.identity)

    @_hold_mount_observation()
    def project_rows(self, runtime, accesses):
        rows = []
        for key in sorted(accesses):
            access = accesses[key]
            binding = runtime.repositories.get(key)
            location = self._locations.get((id(runtime), key))
            if location is None:
                location = access.location("repo")
                self._locations[(id(runtime), key)] = location
            else:
                location.revalidate()
            if location.relative_parts or binding.common_git_identity is None:
                raise HiveStateError("lifecycle_project_binding_invalid")
            pins = runtime.repositories._root_pins.get(key, ())
            if len(pins) != 3:
                raise HiveStateError("lifecycle_project_binding_invalid")
            physical = []
            for pin in pins:
                pin.revalidate()
                physical.append(_node(pin.fd))
            rows.append(
                {
                    "repo_id": key,
                    "generation": access.generation,
                    "common": binding.common_git_identity.to_payload(),
                    "roots": physical,
                    "source": _node(location._directory.fd),
                }
            )
        return json.loads(encode(rows))

    def _current_project_rows(self):
        live_rows = self.project_rows(self.coordinator.runtime, self.accesses)
        return sorted(live_rows + self.unavailable_project_rows, key=lambda row: row["repo_id"])

    @_hold_mount_observation()
    def revalidate(self):
        if self.pid != os.getpid():
            raise HiveStateError("lifecycle_context_inherited")
        revalidate_sources(self.fresh, self.origin)
        if project_ids(self.origin) != tuple(sorted(self.accesses.keys() | self.unavailable_projects)):
            raise HiveStateError("lifecycle_project_coverage_missing")
        actual = self._current_project_rows()
        if actual != self.projects:
            raise HiveStateError("lifecycle_project_generation_changed")
        self.store._state._held_root_descriptor()
        if self.store._state._authority_lock_identity() != self.identity["lock"]:
            raise HiveStateError("lifecycle_state_lock_changed")
        with self.store._state._lifecycle_anchor_parent() as (parent, _key):
            if json.loads(encode(_node(parent))) != self.identity["anchor_parent"]:
                raise HiveStateError("lifecycle_anchor_parent_changed")
        self.coordinator.witness._verify_lifecycle_witness_lock(
            self.witness_root, self.witness_lock
        )

    def records(self):
        return self.coordinator.witness._lifecycle_witness_records(self.witness_root)

    def access(self, project_id, registry, common_key, generation):
        self.revalidate()
        access = self.accesses.get(project_id)
        if (
            access is None
            or access._registry is not registry
            or access._common_key != common_key
            or access.generation != generation
        ):
            raise HiveStateError("lifecycle_project_binding_invalid")
        return access

    def local(self):
        return self.store._owner_observe_local()

    def _check_historical_main(self, project, binding):
        location = self.accesses[project].location("repo")
        location.revalidate()
        if binding["canonical_source_path"] != str(location.canonical_path):
            raise HiveStateError("lifecycle_historical_source_path_changed")

    @staticmethod
    def _historical_checkout_binding(field, run):
        if field == "producer_runs":
            return run["binding"] if run.get("use_lease") is not None else None
        # A quality run on main must describe the same checkout twice.
        return run["source"] if run["source"] != run["main"] else None

    def _check_historical_checkout(self, field, run, repo, worktrees):
        from the_hive.worktree_lifecycle import _binding_from_payload, _binding_key

        binding = self._historical_checkout_binding(field, run)
        if binding is None:
            return
        # The access owns this container. Do not look up or open the ended
        # checkout itself. The committed payload must retain its exact binding.
        root = self.accesses[repo].project_container / ".hive" / "worktrees"
        path = Path(binding["canonical_source_path"])
        if path == root or not path.is_relative_to(root):
            raise HiveStateError("lifecycle_historical_source_path_changed")
        tree = worktrees.get(_binding_key(_binding_from_payload(binding)))
        if tree is None or tree["binding"] != binding:
            raise HiveStateError("lifecycle_historical_checkout_unwitnessed")
        if field == "producer_runs":
            lease_id = run["use_lease"]["lease_id"]
            if not any(
                item.get("lease_id") == lease_id and item.get("event") == "process_exit_observed"
                for item in tree["use_history"]
            ):
                raise HiveStateError("lifecycle_historical_lease_unwitnessed")

    def _offline_project_records(self, document):
        common_paths = {row["common"]["path"] for row in self.unavailable_project_rows}
        common_keys = {self._project_common_key(row) for row in self.unavailable_project_rows}
        return {
            "worktrees": {key: row for key, row in document.get("worktrees", {}).items()
                          if row["binding"]["git_common_directory"] in common_paths},
            "ram_runs": {key: row for key, row in document.get("ram_runs", {}).items()
                         if row["run"]["project_id"] in self.unavailable_projects},
            "producer_runs": {key: row for key, row in document.get("producer_runs", {}).items()
                              if row["run"]["project_id"] in self.unavailable_projects},
            "quality_runs": {key: row for key, row in document.get("quality_runs", {}).items()
                             if row["run"]["common_key"] in common_keys},
            "native_associations": {key: row for key, row in document.get("native_associations", {}).items()
                                    if row["lease"]["binding"]["git_common_directory"] in common_paths},
        }

    def _project_validation_document(self, document, committed_document, previous_projects):
        if not self.unavailable_projects:
            return document
        if committed_document is None or (previous_projects and self._boot_observations is None):
            raise HiveStateError("lifecycle_project_coverage_missing")
        retained = self._offline_project_records(committed_document)
        if self._offline_project_records(document) != retained:
            raise HiveStateError("lifecycle_unavailable_project_changed")
        # The committed rows remain in the journal. Only the live
        # validation projection omits rows with no available handles.
        return document | {
            category: {key: row for key, row in document.get(category, {}).items() if key not in rows}
            for category, rows in retained.items()
        }

    def check_project_membership(
        self, document, *, previous_projects=(), boot_binding=None, committed_document=None,
    ):
        """Carry only exact ended rows from an authenticated project binding."""
        document = self._project_validation_document(document, committed_document, previous_projects)
        previous = {row["repo_id"]: row for row in previous_projects}
        current = {row["repo_id"]: row for row in self.projects}
        anchored = {
            row["repo_id"]: row
            for row in (boot_binding or {}).get("identity", {}).get("projects", ())
        }
        archived = (boot_binding or {}).get("ended_runs", {})
        remaining = dict(document)
        ended = {}
        for field in ("producer_runs", "quality_runs"):
            remaining[field] = {}
            ended[field] = {}
            for key, row in document.get(field, {}).items():
                if row["phase"] != "ended":
                    remaining[field][key] = row
                    continue
                run = row["run"]
                checkout = self._historical_checkout_binding(field, run)
                proof = archived.get(field, {}).get(key)
                if (
                    proof is not None and proof["digest"] == digest(row)
                    and (checkout is None or proof.get("checkout_verified") is True)
                ):
                    repo = proof["project"]
                    observed = (previous or current).get(repo)
                    target = anchored.get(repo)
                    if (
                        repo in self.accesses and repo in current and observed is not None
                        and target is not None and dict(observed, generation=target["generation"]) == target
                    ):
                        ended[field][key] = proof
                        continue
                if not previous:
                    remaining[field][key] = row
                    continue
                if field == "producer_runs":
                    repo = run["project_id"]
                    project = previous.get(repo)
                else:
                    matches = [
                        item for item in previous.values()
                        if run["common_key"] == self._project_common_key(item)
                    ]
                    project = matches[0] if len(matches) == 1 else None
                    repo = project["repo_id"] if project is not None else None
                if project is None or repo not in current or repo not in self.accesses:
                    raise HiveStateError("lifecycle_historical_project_changed")
                self._check_project_membership(
                    {"worktrees": {}, field: {key: row}}, [project], historical=True,
                )
                self._check_historical_checkout(field, run, repo, document["worktrees"])
                ended[field][key] = {"project": repo, "digest": digest(row)}
                if checkout is not None:
                    ended[field][key]["checkout_verified"] = True
        self._check_project_membership(
            remaining, self.projects, projection_producers=document.get("producer_runs", {}),
        )
        return ended

    @staticmethod
    def _project_common_key(project):
        common = project["common"]
        return f'{common["path"]}\0{common["device"]}:{common["inode"]}'

    def _check_project_membership(
        self, document, project_rows, *, historical=False, projection_producers=None,
    ):
        projects = {row["repo_id"]: row for row in project_rows}
        common_by_project = {
            row["repo_id"]: row["common"]["path"] for row in project_rows
        }
        common_paths = set(common_by_project.values())
        for tree in document["worktrees"].values():
            if tree["binding"]["git_common_directory"] not in common_paths:
                raise HiveStateError("lifecycle_uncovered_project")
        for row in document.get("ram_runs", {}).values():
            projection = row.get("producer")
            binding = (
                projection["binding"] if projection is not None
                else row["lease"]["binding"]
            )
            if (
                row["run"]["project_id"] not in self.accesses
                or binding["git_common_directory"]
                != common_by_project.get(row["run"]["project_id"])
            ):
                raise HiveStateError("lifecycle_uncovered_project")
            if projection is not None:
                stored = (projection_producers or {}).get(projection["producer_id"])
                if stored is None or stored["run"] != projection:
                    raise HiveStateError("lifecycle_producer_projection_mismatch")
        for row in document.get("producer_runs", {}).values():
            run = row["run"]
            project = projects.get(run["project_id"])
            if project is None or run["project_id"] not in self.accesses:
                raise HiveStateError("lifecycle_uncovered_project")
            common = project["common"]
            expected_key = f'{common["path"]}\0{common["device"]}:{common["inode"]}'
            source = project["source"]["node"]
            joined = run.get("use_lease")
            if (
                run["common_git_key"] != expected_key
                or run["binding"]["git_common_directory"] != common["path"]
                or (
                    joined is None
                    and (run["binding"]["device"], run["binding"]["inode"])
                    != (source["device"], source["inode"])
                )
                or (
                    row["phase"] != "ended"
                    and run["registry_generation"] != project["generation"]
                )
            ):
                raise HiveStateError("lifecycle_producer_project_binding_invalid")
            if historical and joined is None:
                self._check_historical_main(run["project_id"], run["binding"])
            if joined is not None and row["phase"] != "ended":
                cache_key = (id(self.coordinator.runtime), run["project_id"], "worktrees")
                collection = self._locations.get(cache_key)
                if collection is None:
                    collection = self.accesses[run["project_id"]].collection("worktrees")
                    self._locations[cache_key] = collection
                collection.revalidate()
                path = Path(run["binding"]["canonical_source_path"])
                if (
                    path == collection.canonical_path
                    or not path.is_relative_to(collection.canonical_path)
                    or not any(
                        tree["binding"] == run["binding"]
                        and any(use["lease_id"] == joined["lease_id"] for use in tree["active_uses"])
                        for tree in document["worktrees"].values()
                    )
                ):
                    raise HiveStateError("lifecycle_producer_join_binding_invalid")
        for row in document.get("quality_runs", {}).values():
            run = row["run"]
            matched = []
            for project in project_rows:
                common = project["common"]
                key = f'{common["path"]}\0{common["device"]}:{common["inode"]}'
                if key == run["common_key"]:
                    matched.append(project)
            if not matched:
                raise HiveStateError("lifecycle_uncovered_quality_project")
            main = run["main"]
            qualified = [project for project in matched if (
                main["git_common_directory"] == project["common"]["path"]
                and (main["device"], main["inode"])
                == (project["source"]["node"]["device"], project["source"]["node"]["inode"])
                and (row["phase"] == "ended" or run["generation"] == project["generation"])
            )]
            if not qualified or (historical and len(qualified) != 1):
                raise HiveStateError("lifecycle_quality_project_binding_invalid")
            if historical:
                self._check_historical_main(qualified[0]["repo_id"], main)
            if run["source"]["git_common_directory"] != main["git_common_directory"]:
                raise HiveStateError("lifecycle_quality_project_binding_invalid")
        for row in document.get("native_associations", {}).values():
            if row["lease"]["binding"]["git_common_directory"] not in common_paths:
                raise HiveStateError("lifecycle_uncovered_native_project")

    def fresh_state(self):
        self.revalidate()
        pending = self.fresh.read_pending()
        committed = self.fresh.read_committed()
        if pending is not None and type(pending) is not LifecycleFreshnessPending:
            raise HiveStateError("lifecycle_freshness_value_invalid")
        if committed is not None and type(committed) is not LifecycleFreshnessCommitted:
            raise HiveStateError("lifecycle_freshness_value_invalid")
        return committed, pending

    def _transaction_metadata(self, head):
        raw = self.coordinator.witness._lifecycle_witness_read_evidence(
            kind="transaction", transaction_id=head.transaction_id,
            expected_digest=head.transition_digest,
        )
        value = json.loads(raw)
        if raw != encode(value):
            raise HiveStateError("lifecycle_transaction_binding_changed")
        return value

    def _check_protected_document(self, document, protection):
        if protection is not None and any(
            row not in document.get("native_references", [])
            for row in protection["native_references"]
        ):
            raise HiveStateError("lifecycle_legacy_protection_removed")

    def _verify_protected_legacy(self, records, document):
        """Derive the barrier from the original witnessed adoption on every open.

        The latest transaction cannot silently drop or rewrite its genesis proof.
        The original byte stream remains the existing immutable staging evidence.
        """
        first = self._transaction_metadata(records[0][0])
        latest = self._transaction_metadata(records[-1][0])
        expected = first.get("protection")
        if latest.get("protection") != expected:
            raise HiveStateError("lifecycle_legacy_protection_changed")
        if first["kind"] != "ADOPT_PROTECTED_LEGACY":
            if expected is not None:
                raise HiveStateError("lifecycle_protected_origin_invalid")
            self.protected_legacy = None
            return
        self._verify_adoption(first)
        self._check_protected_document(document, expected)
        self.protected_legacy = expected

    def _verify_adoption(self, meta):
        protection = meta.get("protection")
        if type(protection) is not dict or set(protection) != {"statement", "native_references"}:
            raise HiveStateError("lifecycle_protected_origin_invalid")
        statement = _protected_statement(protection["statement"])
        original = self.coordinator.witness._lifecycle_witness_read_evidence(
            kind="staging", transaction_id=meta["transaction"],
            expected_digest=statement.original_digest,
        )
        document = self.store._owner_validate_bytes(original)
        if (
            meta["kind"] != "ADOPT_PROTECTED_LEGACY"
            or meta["previous"] is not None
            or meta["origin"] != protection["statement"]
            or statement.identity_digest != digest(meta["identity"])
            or statement.original_digest != meta["old_payload"]
            or statement.original_digest != meta["payload"]
            or not document.get("native_references")
            or protection["native_references"] != document["native_references"]
            or tuple(sorted(statement.covered_projects))
            != tuple(sorted(row["repo_id"] for row in meta["identity"]["projects"]))
        ):
            raise HiveStateError("lifecycle_protected_origin_invalid")

    def _verify_continuation(self, meta, raw):
        """Recheck a protected transition before replaying any local write."""
        records = self.records()
        index = meta.get("sequence")
        if (type(self.origin) is not HostLifecycleSource
                or meta.get("kind") != "CONTINUE_PROTECTED_REGISTRATION"
                or type(index) is not int or index < 1 or len(records) < index
                or records[index - 1][1] != meta.get("previous")
                or records[index - 1][0].phase != "committed"
                or meta.get("old_payload") != meta.get("payload")
                or digest(raw) != meta.get("payload")
                or meta.get("identity") != self.identity):
            raise HiveStateError("lifecycle_protected_continuation_invalid")
        old_head, old_witness = records[index - 1]
        old_identity = self._transaction_metadata(old_head)["identity"]
        if digest(old_identity) != old_head.project_binding_digest:
            raise HiveStateError("lifecycle_protected_continuation_binding_changed")
        old_identity = self.origin.witnessed_boot_identity(old_witness) or old_identity
        if (old_head.payload_digest != digest(raw)
                or not _same_projects_except_generation(
                    old_identity, self.identity, self.origin._continuation_added_projects
                )):
            raise HiveStateError("lifecycle_protected_continuation_binding_changed")
        self.previous_identity = old_identity
        self.origin._verify_boot_registration_session(self, old_witness)
        document = self.store._owner_validate_bytes(raw)
        self._verify_protected_legacy(records[:index], document)
        if self.protected_legacy is None or meta.get("protection") != self.protected_legacy:
            raise HiveStateError("lifecycle_protected_continuation_invalid")
        proof = self.origin.attest_protected_continuation(
            {"previous": old_identity, "current": self.identity}, raw
        )
        if meta.get("origin") != json.loads(encode(proof)):
            raise HiveStateError("lifecycle_protected_continuation_origin_changed")

    def prospective_native_references(self, document):
        """Keep old uncertainty as a maintenance barrier, not a new run's use.

        Only the exact immutable references from the witnessed adoption qualify.
        Newly unresolved references still trigger the existing operation guard.
        """
        self._check_protected_document(document, self.protected_legacy)
        baseline = [] if self.protected_legacy is None else self.protected_legacy["native_references"]
        return [row for row in document["native_references"] if row not in baseline]

    def _verify_committed_bytes(self, records, payload, anchor, committed, pending, enrollment, lineage):
        if pending is not None or not records or committed is None:
            raise HiveStateError("lifecycle_recovery_or_enrollment_required")
        head, head_digest = records[-1]
        if (
            head.phase != "committed"
            or payload is None
            or anchor is None
            or anchor["pending"] is not None
            or anchor["committed"] != digest(payload)
            or head.payload_digest != digest(payload)
            or (head.enrollment_id, head.freshness_lineage)
            != (enrollment, lineage)
            or (
                committed.witness_digest,
                committed.witness_sequence,
                committed.payload_digest,
                committed.project_binding_digest,
                committed.enrollment_id,
                committed.freshness_lineage,
            )
            != (
                head_digest,
                head.sequence,
                head.payload_digest,
                head.project_binding_digest,
                head.enrollment_id,
                head.freshness_lineage,
            )
        ):
            raise HiveStateError("lifecycle_global_head_mismatch")
        document = self.store._owner_validate_bytes(payload)
        self._verify_protected_legacy(records, document)
        fences = digest(
            {k: (v["revision"], v["fence"]) for k, v in document["worktrees"].items()}
        )
        if (
            head.payload_schema != document["schema_version"]
            or head.payload_revision != document["revision"]
            or head.fence_digest != fences
            or not _lifecycle_freshness_digest(head.transition_digest)
        ):
            raise HiveStateError("lifecycle_head_fields_mismatch")
        return document

    def verify_stable(self, *, allow_previous=False):
        if allow_previous and self.unavailable_projects and not self.coordinator.continuing_boot:
            raise HiveStateError("lifecycle_project_coverage_missing")
        committed, pending = self.fresh_state()
        records = self.records()
        payload, anchor = self.local()
        document = self._verify_committed_bytes(
            records, payload, anchor, committed, pending,
            self.origin.enrollment_id, self.origin.freshness_lineage,
        )
        head, head_digest = records[-1]
        boot_identity = (
            self.origin.witnessed_boot_identity(head_digest)
            if type(self.origin) is HostLifecycleSource else None
        )
        expected_binding = head.project_binding_digest if boot_identity is None else digest(boot_identity)
        if expected_binding != self.binding_digest:
            if not allow_previous:
                raise HiveStateError("lifecycle_project_rebind_required")
            if self.previous_projects is not None:
                old = {**self.identity, "projects": self.previous_projects}
            elif boot_identity is not None:
                old = boot_identity
            else:
                raw = self.coordinator.witness._lifecycle_witness_read_evidence(
                    kind="transaction",
                    transaction_id=head.transaction_id,
                    expected_digest=head.transition_digest,
                )
                old = json.loads(raw)["identity"]
            if digest(old) != expected_binding:
                raise HiveStateError("lifecycle_project_rebind_required")
            # Project rebind is not permission to replace the local owner root,
            # lock, witness or parent identity after a restore.
            if {k: v for k, v in old.items() if k != "projects"} != {
                k: v for k, v in self.identity.items() if k != "projects"
            }:
                raise HiveStateError("lifecycle_local_rebind_unqualified")
            self.previous_identity = old
        elif allow_previous:
            self.previous_identity = self.identity
        if allow_previous and type(self.origin) is HostLifecycleSource:
            self.origin._verify_boot_registration_session(self, head_digest)
        self.check_project_membership(
            document, committed_document=document,
            boot_binding=self.origin.boot_binding() if type(self.origin) is HostLifecycleSource else None,
        )
        return payload, head, head_digest, committed

    def _ensure_evidence(self, kind, transaction, raw):
        witness = self.coordinator.witness
        try:
            witness._lifecycle_witness_write_once(
                kind=kind, transaction_id=transaction, data=raw
            )
        except HiveStateError as exc:
            if str(exc) != "lifecycle_witness_evidence_exists":
                raise
            if kind != "boot-plan":
                witness._lifecycle_witness_read_evidence(
                    kind=kind, transaction_id=transaction, expected_digest=digest(raw)
                )
        if kind == "boot-plan":
            # Both newly published and existing plans need the same bound read
            # before the Host anchor can select them.
            witness._lifecycle_witness_read_evidence(
                kind=kind, transaction_id=transaction, expected_digest=digest(raw), sync=True,
            )
            return
        # Re-synchronizing exact verified bytes is safe after an uncertain fsync;
        # it never repeats a payload mutation or a product effect.
        name = f".lifecycle-witness-{kind}-{transaction}"
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.witness_root
        )
        try:
            os.fsync(fd)
            os.fsync(self.witness_root)
        finally:
            os.close(fd)

    def commit(self, document, *, kind="UPDATE", original=None):
        if self.read_only:
            raise HiveStateError("lifecycle_read_only")
        self.store._state._ensure_writable()
        if kind not in {"UPDATE", "ENROLL", "IMPORT", "REBIND", "ADOPT_PROTECTED_LEGACY",
                        "CONTINUE_PROTECTED_REGISTRATION"}:
            raise HiveStateError("lifecycle_transition_invalid")
        self.revalidate()
        raw = original if kind == "ADOPT_PROTECTED_LEGACY" else encode(document)
        self.store._owner_validate_bytes(raw)
        committed, pending = self.fresh_state()
        if pending is not None:
            raise HiveStateError("lifecycle_recovery_required")
        records = self.records()
        old, anchor = self.local()
        if kind in {"ENROLL", "IMPORT", "ADOPT_PROTECTED_LEGACY"}:
            if records or committed is not None:
                raise HiveStateError("lifecycle_already_enrolled")
            if kind == "ENROLL" and (old is not None or anchor is not None):
                raise HiveStateError("lifecycle_not_new")
            if kind == "IMPORT" and (old is None or original != old):
                raise HiveStateError("lifecycle_import_source_mismatch")
            if kind == "ADOPT_PROTECTED_LEGACY" and (
                old is None or original != old or not document.get("native_references")
                or document != self.store._owner_validate_bytes(old)
                or anchor is not None
            ):
                raise HiveStateError("lifecycle_protected_adoption_invalid")
            previous = None
        else:
            old, previous_head, previous, committed = self.verify_stable(
                allow_previous=kind in {"REBIND", "CONTINUE_PROTECTED_REGISTRATION"}
            )
            if (
                kind == "UPDATE"
                and document["revision"] <= previous_head.payload_revision
            ):
                raise HiveStateError("lifecycle_revision_not_advanced")
            if kind in {"REBIND", "CONTINUE_PROTECTED_REGISTRATION"}:
                if document != self.store._owner_validate_bytes(old):
                    raise HiveStateError("lifecycle_rebind_payload_changed")
                # Protected adoption can retain noncanonical original JSON.
                # Rebinding changes identity only and must retain those bytes.
                raw = old
        self.check_project_membership(
            document,
            committed_document=self.store._owner_validate_bytes(old) if self.unavailable_projects and old is not None else None,
            boot_binding=self.origin.boot_binding() if type(self.origin) is HostLifecycleSource else None,
        )
        proof = None
        protection = self.protected_legacy
        if kind == "ADOPT_PROTECTED_LEGACY":
            proof = self.origin.attest_protected_legacy(self.identity, old)
            if (
                type(proof) is not ProtectedLegacyStatement
                or proof.identity_digest != self.binding_digest
                or proof.original_digest != digest(old)
                or tuple(sorted(proof.covered_projects)) != tuple(sorted(self.accesses))
            ):
                raise HiveStateError("lifecycle_protected_origin_invalid")
            proof = asdict(proof)
            protection = {"statement": proof, "native_references": document["native_references"]}
        elif kind == "CONTINUE_PROTECTED_REGISTRATION":
            if (type(self.origin) is not HostLifecycleSource
                    or protection is None
                    or self.previous_identity is None
                    or not _same_projects_except_generation(
                        self.previous_identity, self.identity, self.origin._continuation_added_projects
                    )
                    or old != raw):
                raise HiveStateError("lifecycle_protected_continuation_binding_changed")
            proof = self.origin.attest_protected_continuation(
                {"previous": self.previous_identity, "current": self.identity}, old
            )
            proof = json.loads(encode(proof))
        elif kind != "UPDATE":
            origin_identity = (
                {"current": self.identity, "previous": self.previous_identity}
                if kind == "REBIND"
                else self.identity
            )
            original_bytes = original if original is not None else old
            proof = self.origin.attest(
                kind,
                origin_identity,
                original_bytes,
                digest(raw),
            )
            if (
                type(proof) is not LifecycleOriginStatement
                or proof.kind != kind
                or proof.identity_digest != digest(origin_identity)
                or proof.original_digest
                != (None if original_bytes is None else digest(original_bytes))
                or proof.proposed_digest != digest(raw)
                or tuple(sorted(proof.covered_projects)) != tuple(sorted(self.accesses))
            ):
                raise HiveStateError("lifecycle_origin_invalid")
            proof = asdict(proof)
        self._check_protected_document(document, protection)
        transaction = secrets.token_hex(32)
        meta = {
            "version": 1,
            "kind": kind,
            "transaction": transaction,
            "identity": self.identity,
            "binding": self.binding_digest,
            "previous": previous,
            "old_payload": None if old is None else digest(old),
            "old_anchor": anchor,
            "payload": digest(raw),
            "schema": document["schema_version"],
            "revision": document["revision"],
            "fences": digest(
                {
                    k: (v["revision"], v["fence"])
                    for k, v in document["worktrees"].items()
                }
            ),
            "origin": proof,
            "sequence": len(records),
        }
        if protection is not None:
            meta["protection"] = protection
        meta_raw = encode(meta)
        transition = LifecycleFreshnessTransition(
            self.origin.enrollment_id,
            self.origin.freshness_lineage,
            transaction,
            0 if committed is None else committed.issuer_revision,
            previous,
            digest(raw),
            self.binding_digest,
            digest(meta_raw),
        )
        self._ensure_evidence("staging", transaction, raw)
        self._ensure_evidence("transaction", transaction, meta_raw)
        self.revalidate()
        if kind == "CONTINUE_PROTECTED_REGISTRATION":
            self.origin._continuation_attested = transaction
            token = self.origin.prepare_protected_registration(committed, transition)
        else:
            token = self.fresh.prepare(committed, transition)
        if (
            type(token) is not LifecycleFreshnessPending
            or token.transition != transition
        ):
            raise HiveStateError("lifecycle_freshness_prepare_mismatch")
        return self._forward(meta, token)

    def _head(self, meta):
        return LifecycleWitnessHead(
            sequence=meta["sequence"],
            previous_digest=meta["previous"],
            transaction_id=meta["transaction"],
            enrollment_id=self.origin.enrollment_id,
            freshness_lineage=self.origin.freshness_lineage,
            phase="pending",
            payload_schema=meta["schema"],
            payload_revision=meta["revision"],
            payload_digest=meta["payload"],
            fence_digest=meta["fences"],
            project_binding_digest=meta["binding"],
            transition_digest=digest(meta),
        )

    def _sync_head(self, head, expected_digest):
        name = f".lifecycle-witness-head-{head.sequence:020d}"
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.witness_root
        )
        try:
            opened = os.fstat(fd)
            named = os.stat(name, dir_fd=self.witness_root, follow_symlinks=False)
            self.coordinator.witness._validate_private_file(opened, 4 * 1024 * 1024)
            if not self.coordinator.witness._same_file(opened, named):
                raise HiveStateError("lifecycle_witness_chain_invalid")
            records = self.records()
            if records[-1] != (head, expected_digest):
                raise HiveStateError("lifecycle_witness_chain_invalid")
            os.fsync(fd)
            os.fsync(self.witness_root)
        finally:
            os.close(fd)

    def recover(self, transaction):
        if self.read_only:
            raise HiveStateError("lifecycle_read_only")
        if not _lifecycle_freshness_digest(transaction):
            raise HiveStateError("lifecycle_transaction_invalid")
        committed, pending = self.fresh_state()
        records = self.records()
        if pending is not None:
            if pending.transition.transaction_id != transaction:
                raise HiveStateError("lifecycle_transaction_conflict")
            expected = pending.transition.evidence_digest
        elif records and records[-1][0].transaction_id == transaction:
            expected = records[-1][0].transition_digest
        else:
            raise HiveStateError("lifecycle_transaction_conflict")
        raw = self.coordinator.witness._lifecycle_witness_read_evidence(
            kind="transaction", transaction_id=transaction, expected_digest=expected
        )
        meta = json.loads(raw)
        boot_identity = (
            self.origin.witnessed_boot_identity(records[-1][1])
            if pending is None and type(self.origin) is HostLifecycleSource else None
        )
        if raw != encode(meta) or (boot_identity or meta["identity"]) != self.identity:
            raise HiveStateError("lifecycle_transaction_binding_changed")
        if pending is None:
            self.verify_stable()
            if committed.witness_digest != records[-1][1]:
                raise HiveStateError("lifecycle_freshness_mismatch")
            return self._receipt(meta, committed, records[-1][1], existing_only=True)
        if self.unavailable_projects and not (
            self.coordinator.continuing_boot and meta["kind"] == "CONTINUE_PROTECTED_REGISTRATION"
        ):
            self._verify_unavailable_project_recovery(meta, records)
        if type(self.origin) is HostLifecycleSource and self.origin._continuation_boot_binding is not None:
            staged = self.coordinator.witness._lifecycle_witness_read_evidence(
                kind="staging", transaction_id=transaction, expected_digest=meta["payload"],
            )
            self._verify_continuation(meta, staged)
        rebound = self.fresh.resume_pending(pending, digest(meta))
        if (
            type(rebound) is not LifecycleFreshnessPending
            or rebound.transition != pending.transition
            or rebound.issuer_revision <= pending.issuer_revision
            or rebound.fencing_token <= pending.fencing_token
        ):
            raise HiveStateError("lifecycle_freshness_refence_invalid")
        return self._forward(meta, rebound)

    def _verify_unavailable_project_recovery(self, meta, records):
        if meta["kind"] != "UPDATE":
            raise HiveStateError("lifecycle_project_coverage_missing")
        previous = next((head for head, recorded_digest in records
                         if head.phase == "committed" and recorded_digest == meta["previous"]), None)
        if previous is None or previous.payload_digest != meta["old_payload"]:
            raise HiveStateError("lifecycle_transaction_binding_changed")
        old = self.coordinator.witness._lifecycle_witness_read_evidence(
            kind="staging", transaction_id=previous.transaction_id, expected_digest=previous.payload_digest,
        )
        staged = self.coordinator.witness._lifecycle_witness_read_evidence(
            kind="staging", transaction_id=meta["transaction"], expected_digest=meta["payload"],
        )
        self.check_project_membership(
            self.store._owner_validate_bytes(staged), committed_document=self.store._owner_validate_bytes(old),
            boot_binding=self.origin.boot_binding() if type(self.origin) is HostLifecycleSource else None,
        )

    def _forward(self, meta, token):
        self.revalidate()
        if (
            meta["binding"] != self.binding_digest
            or meta["identity"] != json.loads(encode(self.identity))
            or token.transition.evidence_digest != digest(meta)
            or token.transition.transaction_id != meta["transaction"]
            or token.transition.proposed_payload_digest != meta["payload"]
            or token.transition.expected_witness_digest != meta["previous"]
            or token.transition.project_binding_digest != meta["binding"]
        ):
            raise HiveStateError("lifecycle_transaction_binding_changed")
        _committed, actual = self.fresh_state()
        if actual != token:
            raise HiveStateError("lifecycle_freshness_pending_changed")
        staged = self.coordinator.witness._lifecycle_witness_read_evidence(
            kind="staging", transaction_id=meta["transaction"], expected_digest=meta["payload"]
        )
        if meta["kind"] == "CONTINUE_PROTECTED_REGISTRATION":
            self._verify_continuation(meta, staged)
        proposed = self.store._owner_validate_bytes(staged)
        if meta["kind"] == "ADOPT_PROTECTED_LEGACY":
            self._verify_adoption(meta)
        else:
            records = self.records()
            if records:
                first = self._transaction_metadata(records[0][0])
                if meta.get("protection") != first.get("protection"):
                    raise HiveStateError("lifecycle_legacy_protection_changed")
        self._check_protected_document(proposed, meta.get("protection"))
        pending_head = self._head(meta)
        pending_digest = digest(asdict(pending_head))
        committed_head = replace(
            pending_head,
            phase="committed",
            sequence=pending_head.sequence + 1,
            previous_digest=pending_digest,
        )
        committed_digest = digest(asdict(committed_head))
        records = self.records()
        tail = records[-1] if records else None
        if (None if tail is None else tail[1]) == meta["previous"]:
            payload, anchor = self.local()
            if (None if payload is None else digest(payload)) != meta[
                "old_payload"
            ] or anchor != meta["old_anchor"]:
                raise HiveStateError("lifecycle_initial_local_changed")
            self.coordinator.witness._lifecycle_witness_compare_append(
                meta["previous"], pending_head
            )
        elif tail not in {
            (pending_head, pending_digest),
            (committed_head, committed_digest),
        }:
            raise HiveStateError("lifecycle_witness_transaction_conflict")
        persisted = self.records()[-1]
        self._sync_head(*persisted)
        payload, anchor = self.local()
        old_digest, new_digest = meta["old_payload"], meta["payload"]
        observed = None if payload is None else digest(payload)
        if tail == (committed_head, committed_digest) and (
            observed != new_digest
            or anchor is None
            or anchor["pending"] is not None
            or anchor["committed"] != new_digest
        ):
            raise HiveStateError("lifecycle_local_commit_uncertain")
        if observed not in {old_digest, new_digest}:
            raise HiveStateError("lifecycle_payload_conflict")
        if anchor == meta["old_anchor"] and observed == old_digest:
            self.revalidate()
            self.store._owner_set_anchor(old_digest, new_digest)
            payload, anchor = self.local()
        if anchor is None or anchor["pending"] not in {None, new_digest}:
            raise HiveStateError("lifecycle_anchor_conflict")
        if anchor["pending"] == new_digest:
            if anchor["committed"] != old_digest:
                raise HiveStateError("lifecycle_anchor_conflict")
            if observed != new_digest:
                staged = self.coordinator.witness._lifecycle_witness_read_evidence(
                    kind="staging",
                    transaction_id=meta["transaction"],
                    expected_digest=new_digest,
                )
                self.revalidate()
                self.store._owner_write_payload_bytes(staged)
            self.revalidate()
            self.store._owner_set_anchor(new_digest, None)
        payload, anchor = self.local()
        if (
            payload is None
            or digest(payload) != new_digest
            or anchor is None
            or anchor["pending"] is not None
            or anchor["committed"] != new_digest
        ):
            raise HiveStateError("lifecycle_local_commit_uncertain")
        self.store._owner_validate_bytes(payload)
        records = self.records()
        if records[-1][1] == pending_digest:
            self.revalidate()
            self.coordinator.witness._lifecycle_witness_compare_append(
                pending_digest, committed_head
            )
        elif records[-1] != (committed_head, committed_digest):
            raise HiveStateError("lifecycle_witness_transaction_conflict")
        self._sync_head(committed_head, committed_digest)
        self.revalidate()
        result = self.fresh.commit(token, committed_digest)
        if (
            type(result) is not LifecycleFreshnessCommitted
            or result.fencing_token != token.fencing_token
            or result.issuer_revision <= token.issuer_revision
        ):
            raise HiveStateError("lifecycle_freshness_commit_invalid")
        _raw, _head, _digest, actual = self.verify_stable()
        if result != actual:
            raise HiveStateError("lifecycle_freshness_commit_invalid")
        return self._receipt(meta, result, committed_digest)

    def _receipt(self, meta, fresh, witness_digest, *, existing_only=False):
        receipt = {
            "version": 1,
            "transaction": meta["transaction"],
            "metadata_digest": digest(meta),
            "witness_digest": witness_digest,
            "payload_digest": meta["payload"],
            "binding_digest": meta["binding"],
            "issuer_revision": fresh.issuer_revision,
            "issuer_fencing_token": fresh.fencing_token,
            "enrollment": fresh.enrollment_id,
            "lineage": fresh.freshness_lineage,
        }
        if meta.get("protection") is not None:
            receipt["protection"] = {
                "mode": "protected_legacy",
                "historical_interval": "unknown",
                "reference_joins": "unknown",
                "scope": "all-registered-projects",
                "statement_digest": digest(meta["protection"]["statement"]),
            }
        self.revalidate()
        if existing_only:
            self.coordinator.witness._lifecycle_witness_read_evidence(
                kind="receipt",
                transaction_id=meta["transaction"],
                expected_digest=digest(encode(receipt)),
            )
        else:
            self._ensure_evidence("receipt", meta["transaction"], encode(receipt))
        return receipt
