"""Strict public Hive configuration and cross-reference loader."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
import base64
import os
import stat
import sys
import hashlib
import json
import re
from pathlib import Path
from types import MappingProxyType

from the_hive.hive.repositories import (
    CommonGitIdentity,
    RegisteredMetadata,
    RepositoryError,
)
from the_hive.hive.types import HiveValidationError, validate_identifier


class HiveConfigError(ValueError):
    """Raised for invalid Hive configuration."""


@dataclass(frozen=True, slots=True)
class AgentClassProfile:
    class_id: str
    role_kind: str
    worker_kind: str
    scope_kind: str
    authority_profile: str
    identity_lifetime: str
    memory_lifetime: str
    home_policy: str
    session_policy: str
    write_mode: str
    capabilities: tuple[str, ...]
    delegation_targets: tuple[str, ...]
    max_delegation_depth: int
    public_lifecycle: str = "ephemeral"
    allowed_lifecycles: tuple[str, ...] = ("ephemeral",)
    allowed_model_families: tuple[str, ...] = ("luna",)
    allowed_model_ids: tuple[str, ...] = ()
    min_reasoning: str = "low"
    max_reasoning: str = "xhigh"
    introduces_to_user: bool = False

    def __post_init__(self) -> None:
        for value, field in (
            (self.class_id, "class_id"),
            (self.role_kind, "role_kind"),
            (self.worker_kind, "worker_kind"),
            (self.scope_kind, "scope_kind"),
            (self.authority_profile, "authority_profile"),
            (self.identity_lifetime, "identity_lifetime"),
            (self.memory_lifetime, "memory_lifetime"),
            (self.home_policy, "home_policy"),
            (self.session_policy, "session_policy"),
            (self.write_mode, "write_mode"),
        ):
            if (
                not isinstance(value, str)
                or not 1 <= len(value) <= 128
                or any(ord(char) < 32 for char in value)
            ):
                raise HiveConfigError(f"invalid_{field}")
        if self.scope_kind not in {
            "global",
            "repository",
            "read",
            "write",
        } or self.write_mode not in {"none", "scoped", "integration"}:
            raise HiveConfigError("invalid_class_scope")
        if not _is_string_tuple(self.capabilities) or not _is_string_tuple(
            self.delegation_targets
        ):
            raise HiveConfigError("invalid_class_lists")
        if (
            isinstance(self.max_delegation_depth, bool)
            or not isinstance(self.max_delegation_depth, int)
            or not 0 <= self.max_delegation_depth <= 32
        ):
            raise HiveConfigError("invalid_delegation_depth")
        if (
            self.public_lifecycle not in {"ephemeral", "binding", "persistent"}
            or not _is_string_tuple(self.allowed_lifecycles)
            or not _is_string_tuple(self.allowed_model_families)
            or not _is_string_tuple(self.allowed_model_ids)
            or self.public_lifecycle not in self.allowed_lifecycles
            or not self.allowed_model_families
            or any(
                not isinstance(model_id, str) or not model_id
                for model_id in self.allowed_model_ids
            )
            or len(set(self.allowed_model_ids)) != len(self.allowed_model_ids)
            or self.min_reasoning not in {"low", "medium", "high", "xhigh", "max"}
            or self.max_reasoning not in {"low", "medium", "high", "xhigh", "max"}
            or not isinstance(self.introduces_to_user, bool)
        ):
            raise HiveConfigError("invalid_class_resolver_profile")

    @property
    def resolver_profile(
        self,
    ) -> tuple[str, tuple[str, ...], tuple[str, ...], str, str]:
        return (
            self.public_lifecycle,
            self.allowed_lifecycles,
            self.allowed_model_families,
            self.min_reasoning,
            self.max_reasoning,
        )


def _is_string_tuple(value: object) -> bool:
    return type(value) is tuple and all(type(item) is str for item in value)


def _is_catalog_digest(value: object) -> bool:
    return (
        type(value) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None
    )


def _profile_is_deeply_immutable(profile: object) -> bool:
    return type(profile) is AgentClassProfile and all(
        _is_string_tuple(getattr(profile, field))
        for field in (
            "capabilities",
            "delegation_targets",
            "allowed_lifecycles",
            "allowed_model_families",
            "allowed_model_ids",
        )
    )


@dataclass(frozen=True, slots=True)
class AgentClassCatalogSnapshot:
    classes: Mapping[str, AgentClassProfile]
    digest: str

    def __post_init__(self) -> None:
        if not _is_catalog_digest(self.digest) or not isinstance(self.classes, Mapping):
            raise HiveConfigError("invalid_class_catalog_snapshot")
        frozen: dict[str, AgentClassProfile] = {}
        for class_id, profile in self.classes.items():
            if type(class_id) is not str or type(profile) is not AgentClassProfile:
                raise HiveConfigError("invalid_class_catalog_snapshot")
            if not _profile_is_deeply_immutable(profile):
                raise HiveConfigError("invalid_class_catalog_snapshot")
            frozen[class_id] = profile
        object.__setattr__(self, "classes", MappingProxyType(frozen))


@dataclass(frozen=True, slots=True)
class HiveConfig:
    schema_version: int
    mode: str
    repositories: tuple[Mapping[str, object], ...]
    principals: tuple[Mapping[str, object], ...]
    feature_flags: Mapping[str, bool]
    digest: str
    vault_roots: tuple[Path, ...] | None = None
    vault_metadata: RegisteredMetadata | None = None
    host_instructions: Path | None = None
    host_instructions_digest: str | None = None

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version not in {1, 2, 3}
            or self.mode not in {"disabled", "shadow", "enforced"}
        ):
            raise HiveConfigError("invalid_hive_config")
        if not isinstance(self.repositories, tuple) or not isinstance(
            self.principals, tuple
        ):
            raise HiveConfigError("invalid_hive_config_lists")
        if not isinstance(self.feature_flags, Mapping) or any(
            not isinstance(value, bool) for value in self.feature_flags.values()
        ):
            raise HiveConfigError("invalid_hive_feature_flags")
        if not isinstance(self.digest, str) or not self.digest.startswith("sha256:"):
            raise HiveConfigError("invalid_hive_config_digest")
        _validate_vault_roots(self.schema_version, self.vault_roots)
        if (
            self.host_instructions is not None
            or self.host_instructions_digest is not None
        ):
            if self.schema_version != 3 or not isinstance(self.host_instructions, Path):
                raise HiveConfigError("invalid_host_instructions_binding")
            _storage_path(str(self.host_instructions))
            if (
                type(self.host_instructions_digest) is not str
                or re.fullmatch(r"[0-9a-f]{64}", self.host_instructions_digest) is None
            ):
                raise HiveConfigError("invalid_host_instructions_binding")
        object.__setattr__(
            self,
            "repositories",
            tuple(
                MappingProxyType(dict(_repository_entry(value, self.schema_version)))
                for value in self.repositories
            ),
        )
        if self.schema_version != 3:
            if self.vault_metadata is not None:
                raise HiveConfigError("invalid_hive_metadata_version")
            return
        if type(self.vault_metadata) is not RegisteredMetadata:
            raise HiveConfigError("invalid_hive_metadata")
        documents = {
            Path(str(raw["documentation_root"]))
            for raw in self.repositories
            if "documentation_root" in raw
        }
        if documents != {doc.logical_path for doc in self.vault_metadata.documentation}:
            raise HiveConfigError("hive_metadata_documentation_mismatch")
        frozen_principals = []
        for raw in self.principals:
            item = _strict_mapping(
                raw, {"principal_id", "class_id", "parent_principal_id", "repo_id"}
            )
            if any(
                type(item[name]) is not str or not item[name]
                for name in ("principal_id", "class_id")
            ) or any(
                item[name] is not None and type(item[name]) is not str
                for name in ("parent_principal_id", "repo_id")
            ):
                raise HiveConfigError("invalid_hive_principal")
            frozen_principals.append(MappingProxyType(dict(item)))
        if any(type(key) is not str for key in self.feature_flags):
            raise HiveConfigError("invalid_hive_feature_flags")
        object.__setattr__(self, "principals", tuple(frozen_principals))
        object.__setattr__(
            self, "feature_flags", MappingProxyType(dict(self.feature_flags))
        )
        self.revalidate_digest()

    def canonical_payload(self) -> dict[str, object]:
        repositories = []
        for raw in self.repositories:
            item = dict(raw)
            common = item.get("common_git_identity")
            if type(common) is CommonGitIdentity:
                item["common_git_identity"] = common.to_payload()
            repositories.append(item)
        payload: dict[str, object] = {
            "schema_version": self.schema_version,
            "mode": self.mode,
            "repositories": repositories,
            "principals": [dict(raw) for raw in self.principals],
            "feature_flags": dict(self.feature_flags),
        }
        if self.schema_version == 2:
            payload["vault_roots"] = [str(root) for root in self.vault_roots or ()]
        elif self.schema_version == 3:
            if self.vault_metadata is None:
                raise HiveConfigError("invalid_hive_metadata")
            payload["vault_metadata"] = self.vault_metadata.to_payload()
            if self.host_instructions is not None:
                payload["host_instructions"] = str(self.host_instructions)
                payload["host_instructions_digest"] = self.host_instructions_digest
        return payload

    def revalidate_digest(self) -> None:
        if (
            self.schema_version == 3
            and _hive_digest(self.canonical_payload()) != self.digest
        ):
            raise HiveConfigError("hive_config_generation_mismatch")


def load_agent_class_catalog(path: Path) -> Mapping[str, AgentClassProfile]:
    return load_agent_class_catalog_snapshot(path).classes


def load_agent_class_catalog_snapshot(path: Path) -> AgentClassCatalogSnapshot:
    raw = _read_catalog_bytes(path)
    return load_agent_class_catalog_snapshot_bytes(raw)


def load_agent_class_catalog_snapshot_bytes(raw: bytes) -> AgentClassCatalogSnapshot:
    """Build one immutable catalog snapshot from already-attested bytes."""

    if type(raw) is not bytes:
        raise HiveConfigError("class_catalog_unavailable")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    payload = _decode_catalog_mapping(raw)
    return AgentClassCatalogSnapshot(
        classes=_parse_agent_class_catalog(payload),
        digest=digest,
    )


def _parse_agent_class_catalog(
    payload: Mapping[str, object],
) -> Mapping[str, AgentClassProfile]:
    if (
        set(payload) != {"schema_version", "classes"}
        or payload["schema_version"] != 1
        or not isinstance(payload["classes"], list)
    ):
        raise HiveConfigError("invalid_class_catalog")
    result: dict[str, AgentClassProfile] = {}
    fields = {
        "class_id",
        "role_kind",
        "worker_kind",
        "scope_kind",
        "authority_profile",
        "identity_lifetime",
        "memory_lifetime",
        "home_policy",
        "session_policy",
        "write_mode",
        "capabilities",
        "delegation_targets",
        "max_delegation_depth",
    }
    resolver_fields = {
        "public_lifecycle",
        "allowed_lifecycles",
        "allowed_model_families",
        "allowed_model_ids",
        "min_reasoning",
        "max_reasoning",
        "introduces_to_user",
    }
    for raw in payload["classes"]:
        if (
            not isinstance(raw, Mapping)
            or not fields <= set(raw)
            or set(raw) - fields - resolver_fields
        ):
            raise HiveConfigError("invalid_class_profile")
        try:
            item = AgentClassProfile(
                class_id=raw["class_id"],
                role_kind=raw["role_kind"],
                worker_kind=raw["worker_kind"],
                scope_kind=raw["scope_kind"],
                authority_profile=raw["authority_profile"],
                identity_lifetime=raw["identity_lifetime"],
                memory_lifetime=raw["memory_lifetime"],
                home_policy=raw["home_policy"],
                session_policy=raw["session_policy"],
                write_mode=raw["write_mode"],
                capabilities=tuple(raw["capabilities"]),
                delegation_targets=tuple(raw["delegation_targets"]),
                max_delegation_depth=raw["max_delegation_depth"],
                public_lifecycle=raw.get("public_lifecycle", "ephemeral"),
                allowed_lifecycles=tuple(raw.get("allowed_lifecycles", ("ephemeral",))),
                allowed_model_families=tuple(
                    raw.get("allowed_model_families", ("luna",))
                ),
                allowed_model_ids=tuple(raw.get("allowed_model_ids", ())),
                min_reasoning=raw.get("min_reasoning", "low"),
                max_reasoning=raw.get("max_reasoning", "xhigh"),
                introduces_to_user=raw.get("introduces_to_user", False),
            )
        except (KeyError, TypeError) as exc:
            raise HiveConfigError("invalid_class_profile") from exc
        if item.class_id in result:
            raise HiveConfigError("duplicate_class_id")
        result[item.class_id] = item
    return result


def _read_catalog_bytes(path: Path) -> bytes:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise HiveConfigError("invalid_class_catalog_path")
    try:
        raw = path.read_bytes()
    except (OSError, UnicodeError):
        raise HiveConfigError("class_catalog_unavailable") from None
    if type(raw) is not bytes:
        raise HiveConfigError("class_catalog_unavailable")
    return raw


def _decode_catalog_mapping(raw: bytes) -> Mapping[str, object]:
    if type(raw) is not bytes:
        raise HiveConfigError("class_catalog_unavailable")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise HiveConfigError("class_catalog_unavailable") from None
    if not isinstance(payload, Mapping):
        raise HiveConfigError("invalid_class_catalog")
    return payload


def load_hive_config(
    path: Path, classes: Mapping[str, AgentClassProfile]
) -> HiveConfig:
    if not isinstance(classes, Mapping) or any(
        not isinstance(value, AgentClassProfile) for value in classes.values()
    ):
        raise HiveConfigError("invalid_class_catalog")
    payload = _load(path, "hive_config")
    return load_hive_config_payload(payload, classes)


def load_hive_config_bytes(
    raw: bytes, classes: Mapping[str, AgentClassProfile]
) -> HiveConfig:
    """Parse a Hive config from bytes already read through a trusted FD."""

    if type(raw) is not bytes:
        raise HiveConfigError("hive_config_unavailable")
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_hive_object)
    except (UnicodeError, json.JSONDecodeError):
        raise HiveConfigError("hive_config_unavailable") from None
    if not isinstance(payload, Mapping):
        raise HiveConfigError("invalid_hive_config")
    return load_hive_config_payload(payload, classes)


def load_hive_config_payload(
    payload: Mapping[str, object], classes: Mapping[str, AgentClassProfile]
) -> HiveConfig:
    """Validate one decoded public config without rereading its source."""

    if not isinstance(classes, Mapping) or any(
        not isinstance(value, AgentClassProfile) for value in classes.values()
    ):
        raise HiveConfigError("invalid_class_catalog")
    return _parse_hive_config_payload(payload, classes)


def runtime_repository_remote_identity(remote: str) -> str:
    return re.sub(
        r"^(?:git@github\.com:|ssh://git@github\.com/)", "https://github.com/", remote
    )


def load_maintenance_declarations(
    path: Path,
    classes: Mapping[str, AgentClassProfile],
    *,
    read: Callable[[Path], bytes] | None = None,
) -> HiveConfig | None:
    if not path.exists() and not path.is_symlink():
        return None
    declarations = (
        load_hive_config_bytes(read(path), classes)
        if read is not None else load_hive_config(path, classes)
    )
    for repository in declarations.repositories:
        try:
            validate_identifier(repository["repo_id"], field="repo")
        except HiveValidationError as error:
            raise HiveConfigError("invalid_maintenance_repository_id") from error
    return declarations


def select_protected_runtime_config(
    baseline: HiveConfig,
    classes: Mapping[str, AgentClassProfile],
    *,
    maintenance: HiveConfig | None = None,
) -> tuple[HiveConfig, tuple[str, str] | None]:
    """Select host-local storage bindings from the current accepted owner."""
    from the_hive.hive.repositories import _normalize_remote
    from the_hive.hive.state import HiveStateStore

    if baseline.schema_version != 1 or baseline.mode != "enforced":
        return baseline, None
    with HiveStateStore.open_vault_protection_checkpoint() as lease:
        lease.require_accepted()
        record = lease.record
        raw = base64.b64decode(record["config_bytes_base64"], validate=True)
        protected = load_hive_config_bytes(raw, classes)
        if (
            protected.schema_version != 3
            or protected.digest != record["config_generation"]
            or hashlib.sha256(raw).hexdigest() != record["source_raw_digest"]
        ):
            raise HiveConfigError("vault_protection_checkpoint_invalid")

        configured = {row["repo_id"]: row for row in protected.repositories}
        required = {row["repo_id"]: row for row in baseline.repositories}
        declarations = {row["repo_id"]: row for row in maintenance.repositories} if maintenance else {}

        def matches(observed, expected):
            return (
                observed["default_branch"] == expected["default_branch"]
                and _normalize_remote(runtime_repository_remote_identity(observed["remote_identity"]))
                == _normalize_remote(runtime_repository_remote_identity(expected["remote_identity"]))
                and (
                    "project_container" not in expected
                    or observed.get("project_container") == expected["project_container"]
                )
            )

        # Only the accepted journal contributes storage authority. The release
        # declarations constrain which additions it can expose to this runtime.
        extra = configured.keys() - required.keys()
        if (
            protected.mode != baseline.mode
            or protected.feature_flags != baseline.feature_flags
            or {row["principal_id"]: row for row in protected.principals}
            != {row["principal_id"]: row for row in baseline.principals}
            or not required.keys() <= configured.keys()
            or any(not matches(configured[key], expected) for key, expected in required.items())
            or not extra <= declarations.keys()
            or any(
                "project_container" not in declarations[key]
                or not matches(configured[key], declarations[key])
                or configured[key]["config_digest"] != declarations[key]["config_digest"]
                for key in extra
            )
        ):
            raise HiveConfigError("runtime_protected_policy_mismatch")
        lease.revalidate()
        return protected, (record["source_config_path"], "sha256:" + record["source_raw_digest"])


def _load(path: Path, name: str) -> Mapping[str, object]:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise HiveConfigError(f"invalid_{name}_path")
    try:
        payload = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=_unique_hive_object
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise HiveConfigError(f"{name}_unavailable") from exc
    if not isinstance(payload, Mapping):
        raise HiveConfigError(f"invalid_{name}")
    return payload


def _strict_mapping(value: object, fields: set[str]) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise HiveConfigError("invalid_hive_config_entry")
    return dict(value)


__all__ = [
    "AgentClassCatalogSnapshot",
    "AgentClassProfile",
    "HiveConfig",
    "HiveConfigError",
    "load_agent_class_catalog",
    "load_agent_class_catalog_snapshot",
    "load_agent_class_catalog_snapshot_bytes",
    "load_hive_config",
    "load_hive_config_bytes",
    "load_hive_config_payload",
]


def _parse_hive_config_payload(
    payload: Mapping[str, object], classes: Mapping[str, AgentClassProfile] | None
) -> HiveConfig:
    """Retained records use structural validation, never class/admission authority.

    Public loaders always supply the actual class catalog above. Journal replay
    preserves earlier config assertions without reinterpreting old principals
    against a different current catalog; all productive gates remain separate.
    """
    version = payload.get("schema_version")
    allowed = {"schema_version", "mode", "repositories", "principals", "feature_flags"}
    if version == 2:
        allowed.add("vault_roots")
    elif version == 3:
        allowed.add("vault_metadata")
        if {"host_instructions", "host_instructions_digest"} & set(payload):
            allowed.update({"host_instructions", "host_instructions_digest"})
    if (
        set(payload) != allowed
        or type(version) is not int
        or version not in {1, 2, 3}
        or not isinstance(payload.get("repositories"), list)
        or not isinstance(payload.get("principals"), list)
        or not isinstance(payload.get("feature_flags"), Mapping)
    ):
        raise HiveConfigError("invalid_hive_config")
    repositories = tuple(
        _repository_entry(value, version) for value in payload["repositories"]
    )
    vault_roots = None
    vault_metadata = None
    if version == 2:
        if not isinstance(payload["vault_roots"], list):
            raise HiveConfigError("invalid_hive_vault_roots")
        vault_roots = tuple(_storage_path(value) for value in payload["vault_roots"])
    elif version == 3:
        try:
            vault_metadata = RegisteredMetadata.from_payload(payload["vault_metadata"])
        except (RepositoryError, TypeError) as error:
            raise HiveConfigError("invalid_hive_metadata") from error
    repo_ids = [value["repo_id"] for value in repositories]
    if any(not isinstance(value, str) or not value for value in repo_ids) or len(
        set(repo_ids)
    ) != len(repo_ids):
        raise HiveConfigError("invalid_hive_repositories")
    principals = tuple(
        _strict_mapping(
            value, {"principal_id", "class_id", "parent_principal_id", "repo_id"}
        )
        for value in payload["principals"]
    )
    principal_ids = [value["principal_id"] for value in principals]
    if len(set(principal_ids)) != len(principal_ids):
        raise HiveConfigError("duplicate_principal_id")
    for value in principals:
        if classes is None:
            continue
        class_id = value["class_id"]
        if class_id not in classes:
            raise HiveConfigError("unknown_principal_class")
        profile = classes[class_id]
        repo_id = value["repo_id"]
        if profile.scope_kind == "global" and repo_id is not None:
            raise HiveConfigError("global_principal_has_repository")
        if profile.scope_kind == "repository" and (
            repo_id is None or repo_id not in repo_ids
        ):
            raise HiveConfigError("repository_principal_missing_repository")
    flags = {
        key: value
        for key, value in payload["feature_flags"].items()
        if isinstance(key, str) and isinstance(value, bool)
    }
    if len(flags) != len(payload["feature_flags"]):
        raise HiveConfigError("invalid_hive_feature_flags")
    digest = _hive_digest(payload)
    host_instructions = (
        _storage_path(payload["host_instructions"])
        if "host_instructions" in payload
        else None
    )
    host_digest = payload.get("host_instructions_digest")
    if host_digest is not None and type(host_digest) is not str:
        raise HiveConfigError("invalid_host_instructions_binding")
    return HiveConfig(
        version,
        payload["mode"],
        repositories,
        principals,
        flags,
        digest,
        vault_roots,
        vault_metadata,
        host_instructions,
        host_digest,
    )


def _hive_digest(payload: Mapping[str, object]) -> str:
    canonical = json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _unique_hive_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise HiveConfigError("duplicate_hive_config_key")
        result[key] = value
    return result


def _storage_path(value: object) -> Path:
    """Accept explicit canonical POSIX paths without resolving away redirects."""
    if not isinstance(value, str) or not value:
        raise HiveConfigError("invalid_hive_storage_path")
    path = Path(value)
    if (
        path.anchor != "/"
        or str(path) != value
        or ".." in path.parts
        or any(ord(character) < 32 for character in value)
    ):
        raise HiveConfigError("invalid_hive_storage_path")
    return path


def _validate_vault_roots(version: int, roots: tuple[Path, ...] | None) -> None:
    if version in {1, 3}:
        if roots is not None:
            raise HiveConfigError("invalid_hive_vault_roots")
        return
    if not isinstance(roots, tuple) or not roots:
        raise HiveConfigError("invalid_hive_vault_roots")
    for root in roots:
        if not isinstance(root, Path):
            raise HiveConfigError("invalid_hive_vault_roots")
        _storage_path(str(root))
    if len(set(roots)) != len(roots):
        raise HiveConfigError("invalid_hive_vault_roots")


def _repository_entry(value: object, version: int) -> Mapping[str, object]:
    if version == 1:
        return _repository_config(value)
    fields = {"repo_id", "remote_identity", "default_branch", "config_digest"}
    storage_fields = {"project_container", "documentation_root"}
    if (
        version in {2, 3}
        and isinstance(value, Mapping)
        and (storage_fields | {"common_git_identity"}) & set(value)
    ):
        enabled_fields = storage_fields | (
            {"common_git_identity"} if version == 3 else set()
        )
        entry = dict(_strict_mapping(value, fields | enabled_fields))
        for field in storage_fields:
            _storage_path(entry[field])
        if version == 3:
            common = entry["common_git_identity"]
            try:
                entry["common_git_identity"] = (
                    common
                    if type(common) is CommonGitIdentity
                    else CommonGitIdentity.from_payload(common)
                )
            except RepositoryError as error:
                raise HiveConfigError("invalid_hive_common_git_identity") from error
        return entry
    return _strict_mapping(value, fields)


_VAULT_SEED_PATH = Path(
    "/home/teladi/Projekte/codex-master/.hive/artifacts/storage-order-20261101-2239/config-generation-owner-rh-20261104/codex-hive.preimage.json"
)
_VAULT_SEED_SHA256 = "ba7c02e2d32a41f8c43f567030aa4070b6a172eb07d5958b78e6b6b71e710a59"
_VAULT_SEED_CATALOG_PATH = Path(
    "/home/teladi/Projekte/codex-master/.hive/artifacts/storage-order-20261101-2239/vault-contract-revision-owner-nufker-20261104/inputs/seed-class-catalog.json"
)
_VAULT_SEED_CATALOG_SHA256 = (
    "cade2c0f56c6fd61820eaa197489e6162ffae9f7481ccaefb230a10e5df4b5f8"
)
_VAULT_CONFIG_SOURCE = Path("/home/teladi/Projekte/codex-master/repo/codex-hive.json")


def _protection_config(raw: bytes) -> HiveConfig:
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_hive_object)
        if type(payload) is not dict:
            raise HiveConfigError("invalid_hive_config")
        return _parse_hive_config_payload(payload, None)
    except (UnicodeError, ValueError, TypeError, KeyError) as error:
        raise HiveConfigError("vault_protection_checkpoint_invalid") from error


def _protection_origin(record: Mapping[str, object], vault: object):
    from the_hive.hive.repositories import HistoricalProtectionOrigin

    config = _protection_config(
        base64.b64decode(str(record["config_bytes_base64"]), validate=True)
    )
    metadata = config.vault_metadata
    if metadata is None:
        raise HiveConfigError("vault_protection_checkpoint_invalid")
    return HistoricalProtectionOrigin(
        "retained_configuration_record",
        _VAULT_CONFIG_SOURCE,
        str(record["source_raw_digest"]),
        config.digest,
        metadata.generation,
        metadata.registry_source,
        metadata.projection_digest,
        vault,
    )

def _repository_config(value: object) -> Mapping[str, object]:
    fields = {"repo_id", "remote_identity", "default_branch", "config_digest"}
    if not isinstance(value, Mapping) or "project_container" not in value:
        return _strict_mapping(value, fields)
    row = _strict_mapping(value, fields | {"project_container"})
    path = row["project_container"]
    if (
        type(path) is not str
        or not Path(path).is_absolute()
        or Path(path) == Path("/")
        or str(Path(path)) != path
        or ".." in Path(path).parts
        or any(ord(char) < 32 for char in path)
    ):
        raise HiveConfigError("invalid_repository_project_container")
    return row



def _protection_history(record: Mapping[str, object], current: RegisteredMetadata):
    previous = _protection_config(
        base64.b64decode(str(record["config_bytes_base64"]), validate=True)
    ).vault_metadata
    if previous is None or previous.registry_source != current.registry_source:
        raise HiveConfigError("vault_protection_history_mismatch")
    active = {vault.registration_id: vault for vault in current.vaults}
    origins = {item.origin for item in previous.historical_protections}
    for vault in previous.vaults:
        successor = active.get(vault.registration_id)
        if successor is None:
            origins.add(_protection_origin(record, vault))
        elif (successor.logical_root, successor.physical_root) != (
            vault.logical_root,
            vault.physical_root,
        ):
            raise HiveConfigError("vault_protection_history_mismatch")
    for origin in origins:
        successor = active.get(origin.retained_vault.registration_id)
        if successor is not None and (
            successor.logical_root,
            successor.physical_root,
        ) != (origin.retained_vault.logical_root, origin.retained_vault.physical_root):
            raise HiveConfigError("vault_protection_history_mismatch")
    return origins


def _validate_protection_record_config(
    record: Mapping[str, object], previous: Mapping[str, object] | None
) -> HiveConfig:
    raw = base64.b64decode(str(record["config_bytes_base64"]), validate=True)
    config = _protection_config(raw)
    metadata = config.vault_metadata
    if (
        metadata is None
        or config.schema_version != 3
        or record["source_config_path"] != str(_VAULT_CONFIG_SOURCE)
        or record["source_raw_digest"] != hashlib.sha256(raw).hexdigest()
        or record["config_generation"] != config.digest
        or record["metadata_generation"] != metadata.generation
    ):
        raise HiveConfigError("vault_protection_checkpoint_invalid")
    if previous is None:
        if (
            hashlib.sha256(raw).hexdigest() != _VAULT_SEED_SHA256
            or metadata.schema_version != 1
            or len(metadata.vaults) != 7
        ):
            raise HiveConfigError("vault_protection_checkpoint_invalid")
    else:
        if metadata.schema_version != 2:
            raise HiveConfigError("vault_protection_history_mismatch")
        reference = metadata.protection_owner
        if reference is None or (reference.lineage_id, reference.revision) != (
            record["lineage_id"],
            record["revision"],
        ):
            raise HiveConfigError("vault_protection_generation_mismatch")
        if {
            item.origin for item in metadata.historical_protections
        } != _protection_history(previous, metadata):
            raise HiveConfigError("vault_protection_history_mismatch")
    return config


def _validate_protection_current(
    config: HiveConfig, *, held_metadata=None, allow_unavailable_projects: bool = False,
    unavailable_project_ids=(),
) -> None:
    """Check actual current fences without creating a registry or runtime."""
    from the_hive.hive.repositories import (
        _PinnedMetadata,
        _PROJECT_STORAGE_UNAVAILABLE,
        _open_data_directory,
        _paths_overlap,
        RepositoryError,
        RepositoryRegistry,
    )
    from the_hive.hive_policy import _host_instructions_binding

    config.revalidate_digest()
    metadata = config.vault_metadata
    if metadata is None or metadata.schema_version != 2:
        raise HiveConfigError("vault_protection_history_mismatch")
    pin = (
        _PinnedMetadata(metadata, allow_absent_history=allow_unavailable_projects).open()
        if held_metadata is None else held_metadata
    )
    opened = []
    try:
        if config.host_instructions is not None:
            path, digest = _host_instructions_binding(config.host_instructions)
            if (path, digest) != (
                str(config.host_instructions),
                config.host_instructions_digest,
            ):
                raise HiveConfigError("runtime_host_instructions_changed")
        roots = [
            root
            for vault in metadata.vaults
            for root in (vault.logical_root, vault.physical_root)
        ]
        roots += [
            root
            for item in metadata.historical_protections
            for root in (
                item.origin.retained_vault.logical_root,
                item.origin.retained_vault.physical_root,
            )
        ]
        for row in config.repositories:
            if "project_container" not in row:
                continue
            container = Path(str(row["project_container"]))
            common = row.get("common_git_identity")
            if type(common) is not CommonGitIdentity:
                raise HiveConfigError("storage_common_git_missing")
            if any(_paths_overlap(container, root) for root in roots):
                raise HiveConfigError("storage_vault_overlap")
            start = len(opened)
            try:
                for path in (container, container / "repo", common.path):
                    opened.append(_open_data_directory(path))
                if (opened[-1].identity.device, opened[-1].identity.inode) != (
                    common.device, common.inode,
                ) or RepositoryRegistry._git(
                    container / "repo", "rev-parse", "--path-format=absolute", "--git-common-dir",
                ) != str(common.path):
                    raise HiveConfigError("storage_common_git_changed")
            except (RepositoryError, HiveConfigError) as error:
                runtime_unavailable = allow_unavailable_projects and str(error) in _PROJECT_STORAGE_UNAVAILABLE
                witnessed_unavailable = (
                    row["repo_id"] in unavailable_project_ids and str(error) == "storage_root_unavailable"
                )
                if not runtime_unavailable and not witnessed_unavailable:
                    raise
                for directory in opened[start:]:
                    directory.close()
                del opened[start:]
        pin.revalidate_held()
        for directory in opened:
            directory.revalidate()
    finally:
        active_error = sys.exception()
        failure = None
        owned = [pin, *opened] if held_metadata is None else opened
        for handle in owned:
            try:
                handle.close()
            except OSError as error:
                if failure is None:
                    failure = error
        if failure is not None and active_error is None:
            raise failure


def _read_fixed_protection_seed() -> bytes:
    from the_hive.hive.repositories import _open_directory

    def read(path: Path, expected: str) -> bytes:
        parent = _open_directory(path.parent)
        fd = None
        try:
            fd = os.open(
                path.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=parent,
            )
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise HiveConfigError("vault_protection_checkpoint_invalid")
            data = bytearray()
            while chunk := os.read(fd, 65536):
                data.extend(chunk)
                if len(data) > 4 * 1024 * 1024:
                    raise HiveConfigError("vault_protection_checkpoint_invalid")
            after = os.fstat(fd)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)

            def identity(info):
                return (
                    info.st_dev,
                    info.st_ino,
                    info.st_uid,
                    info.st_gid,
                    info.st_mode,
                    info.st_nlink,
                    info.st_size,
                    info.st_mtime_ns,
                    info.st_ctime_ns,
                )

            if (
                identity(before) != identity(after)
                or identity(after) != identity(named)
                or hashlib.sha256(data).hexdigest() != expected
            ):
                raise HiveConfigError("vault_protection_checkpoint_invalid")
            return bytes(data)
        finally:
            if fd is not None:
                os.close(fd)
            os.close(parent)

    raw = read(_VAULT_SEED_PATH, _VAULT_SEED_SHA256)
    classes = load_agent_class_catalog_snapshot_bytes(
        read(_VAULT_SEED_CATALOG_PATH, _VAULT_SEED_CATALOG_SHA256)
    ).classes
    config = load_hive_config_bytes(raw, classes)
    if config.vault_metadata is None or len(config.vault_metadata.vaults) != 7:
        raise HiveConfigError("vault_protection_checkpoint_invalid")
    return raw


@dataclass(frozen=True, slots=True)
class PreparedVaultProtectionSuccessor:
    """Prepared bytes, not a commit or a caller-supplied protection baseline."""

    config_bytes: bytes
    expected_revision: int
    expected_record_digest: str

    def __post_init__(self) -> None:
        if (
            type(self.config_bytes) is not bytes
            or not self.config_bytes
            or len(self.config_bytes) > 4 * 1024 * 1024
            or type(self.expected_revision) is not int
            or self.expected_revision < 0
            or not _is_catalog_digest(self.expected_record_digest)
        ):
            raise HiveConfigError("vault_protection_checkpoint_invalid")


def prepare_vault_protection_successor(
    config: HiveConfig,
) -> PreparedVaultProtectionSuccessor:
    from the_hive.hive.state import HiveStateStore
    from the_hive.hive.repositories import (
        HistoricalVaultProtection,
        ProtectionOwnerReference,
        qualify_registered_metadata,
        _observe_historical_boundary,
        _close_historical_descriptors,
    )

    if (
        type(config) is not HiveConfig
        or type(config.vault_metadata) is not RegisteredMetadata
    ):
        raise HiveConfigError("invalid_hive_metadata")
    config.revalidate_digest()
    with HiveStateStore.open_vault_protection_checkpoint() as lease:
        previous = lease.record
        supplied = config.vault_metadata
        current = qualify_registered_metadata(
            supplied.registry_source,
            aliases={
                vault.logical_root: vault.physical_root
                for vault in supplied.vaults
                if vault.alias is not None
            },
            documentation_roots=tuple(
                doc.logical_path for doc in supplied.documentation
            ),
        )
        # The supplied observations must be actual current data, not silently refreshed.
        if (
            replace(
                supplied,
                schema_version=1,
                historical_protections=(),
                protection_owner=None,
            )
            != current
        ):
            raise HiveConfigError("metadata_directory_changed")
        historical = []
        for origin in _protection_history(previous, current):
            boundaries = []
            for path, target in (
                (
                    origin.retained_vault.logical_root,
                    origin.retained_vault.physical_root
                    if origin.retained_vault.alias is not None
                    else None,
                ),
                (origin.retained_vault.physical_root, None),
            ):
                boundary, opened = _observe_historical_boundary(
                    path, current.owner_uid, alias_target=target
                )
                try:
                    boundaries.append(boundary)
                finally:
                    descriptors = tuple(opened.values())
                    opened.clear()
                    _close_historical_descriptors(descriptors)
            historical.append(HistoricalVaultProtection(origin, *boundaries))
        metadata = replace(
            current,
            schema_version=2,
            historical_protections=tuple(
                sorted(historical, key=lambda item: item.order_key)
            ),
            protection_owner=ProtectionOwnerReference(
                str(previous["lineage_id"]), int(previous["revision"]) + 1
            ),
        )
        payload = config.canonical_payload()
        payload["vault_metadata"] = metadata.to_payload()
        successor = _parse_hive_config_payload(payload, None)
        _validate_protection_current(successor)
        lease.revalidate()
        raw = json.dumps(
            payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
        ).encode()
        return PreparedVaultProtectionSuccessor(
            raw, int(previous["revision"]), lease.record_digest
        )
