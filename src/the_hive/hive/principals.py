"""Persistent Hive principals and renewable execution bindings."""

from __future__ import annotations

from collections.abc import Mapping
import base64
import contextlib
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from hashlib import sha256
import json
import re
from threading import RLock
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.hive.config import AgentClassProfile

from the_hive.dynamic_pool import (
    AccountPoolBindingV1,
    DynamicPoolBindingError,
    account_pool_binding_from_payload,
    account_pool_binding_payload,
)
from the_hive.admission import AdmissionRecord
from the_hive.hive.capabilities import ROOT_EXECUTIVE_CLASSES
from the_hive.hive.state import HiveStateError, HiveStateStore
from the_hive.hive.types import (
    HiveValidationError,
    validate_identifier,
    validate_utc_datetime,
)


_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_STATES = {"active", "retired"}
_BINDING_STATES = {"active", "released"}
_MAX_LIST_LIMIT = 256
_ROLE_RULES = {
    "gottbiene": (None, "global", False),
    "godbee": (None, "global", False),
    "goettin": (None, "global", False),
    "goddess": (None, "global", False),
    "koenigin": (ROOT_EXECUTIVE_CLASSES, "repository", True),
    "queen": (ROOT_EXECUTIVE_CLASSES, "repository", True),
    "teamleiterin": ({"koenigin", "queen"}, "repository", True),
    "teamlead": ({"koenigin", "queen"}, "repository", True),
    "spezialistin": ({"teamleiterin", "teamlead"}, "repository", True),
    "specialist": ({"teamleiterin", "teamlead"}, "repository", True),
    "arbeitsbiene": ({"spezialistin", "specialist"}, "repository", True),
    "worker": ({"spezialistin", "specialist"}, "repository", True),
}


class PrincipalError(ValueError):
    """Raised when principal or execution-binding state is invalid."""


def _text(value: object, code: str, maximum: int = 128) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= maximum
        or any(ord(char) < 32 for char in value)
    ):
        raise PrincipalError(code)
    return value


@dataclass(frozen=True, slots=True)
class Principal:
    principal_id: str
    class_id: str
    parent_principal_id: str | None
    authority_profile: str
    scope_kind: str
    repo_id: str | None
    state: str
    config_digest: str
    version: int
    created_at_utc: str | None = None

    def __post_init__(self) -> None:
        try:
            validate_identifier(self.principal_id, field="principal")
            validate_identifier(self.class_id, field="class")
            if self.parent_principal_id is not None:
                validate_identifier(self.parent_principal_id, field="parent_principal")
            if self.repo_id is not None:
                validate_identifier(self.repo_id, field="repo")
        except HiveValidationError as exc:
            raise PrincipalError(str(exc)) from exc
        _text(self.authority_profile, "invalid_authority_profile")
        if self.scope_kind not in {"global", "repository", "read", "write"}:
            raise PrincipalError("invalid_scope_kind")
        if self.state not in _STATES:
            raise PrincipalError("invalid_principal_state")
        if not isinstance(self.config_digest, str) or not _DIGEST_RE.fullmatch(
            self.config_digest
        ):
            raise PrincipalError("invalid_principal_config_digest")
        if (
            isinstance(self.version, bool)
            or not isinstance(self.version, int)
            or not 1 <= self.version <= 10**12
        ):
            raise PrincipalError("invalid_principal_version")
        if self.created_at_utc is not None:
            try:
                validate_utc_datetime(
                    datetime.fromisoformat(self.created_at_utc.replace("Z", "+00:00"))
                )
            except (HiveValidationError, TypeError, ValueError):
                raise PrincipalError("invalid_principal_timestamp") from None

    def public(self) -> dict[str, object]:
        return {
            "principal_id": self.principal_id,
            "class_id": self.class_id,
            "parent_principal_id": self.parent_principal_id,
            "authority_profile": self.authority_profile,
            "scope_kind": self.scope_kind,
            "repo_id": self.repo_id,
            "state": self.state,
            "version": self.version,
            "created_at_utc": self.created_at_utc,
        }


@dataclass(frozen=True, slots=True)
class ExecutionBinding:
    binding_id: str
    principal_id: str
    repo_id: str | None
    dispatch_id: str | None
    agent_id: str
    account_key: str
    model_id: str
    lease_id: str
    admission_id: str
    state: str
    expires_at_utc: str
    account_pool_binding: AccountPoolBindingV1 | None = None
    admission_revision: int = 0

    def __post_init__(self) -> None:
        for value, field in (
            (self.binding_id, "binding"),
            (self.principal_id, "principal"),
            (self.agent_id, "agent"),
            (self.model_id, "model"),
            (self.lease_id, "lease"),
            (self.admission_id, "admission"),
        ):
            try:
                validate_identifier(value, field=field)
            except HiveValidationError as exc:
                raise PrincipalError(str(exc)) from exc
        for value, code in ((self.account_key, "invalid_account_key"),):
            _text(value, code)
        if self.repo_id is not None:
            try:
                validate_identifier(self.repo_id, field="repo")
            except HiveValidationError as exc:
                raise PrincipalError(str(exc)) from exc
        if self.dispatch_id is not None:
            try:
                validate_identifier(self.dispatch_id, field="dispatch")
            except HiveValidationError as exc:
                raise PrincipalError(str(exc)) from exc
        if self.state not in _BINDING_STATES:
            raise PrincipalError("invalid_binding_state")
        if self.account_pool_binding is not None and not isinstance(
            self.account_pool_binding, AccountPoolBindingV1
        ):
            raise PrincipalError("invalid_dynamic_pool_binding")
        if (
            type(self.admission_revision) is not int
            or self.admission_revision < 0
            or self.admission_revision > 10**12
        ):
            raise PrincipalError("invalid_admission_revision")
        try:
            validate_utc_datetime(
                datetime.fromisoformat(self.expires_at_utc.replace("Z", "+00:00"))
            )
        except (HiveValidationError, TypeError, ValueError):
            raise PrincipalError("invalid_binding_timestamp") from None

    def public(self) -> dict[str, object]:
        return {
            "binding_id": self.binding_id,
            "principal_id": self.principal_id,
            "repo_id": self.repo_id,
            "dispatch_id": self.dispatch_id,
            "agent_id": self.agent_id,
            "model_id": self.model_id,
            "admission_id": self.admission_id,
            "admission_revision": self.admission_revision,
            "state": self.state,
            "expires_at_utc": self.expires_at_utc,
        }


def execution_binding_from_admission(
    *, binding_id: str, admission: AdmissionRecord
) -> ExecutionBinding:
    """Forward one admitted resource binding into the typed execution seam.

    Registration remains the responsibility of ``PrincipalRegistry``.  This
    pure adapter has no registry, grant, or mutation callback and therefore
    cannot create a live execution binding by itself.
    """

    if not isinstance(admission, AdmissionRecord):
        raise PrincipalError("invalid_admission")
    pool_binding = admission.resource.account_pool_binding
    if not isinstance(pool_binding, AccountPoolBindingV1):
        raise PrincipalError("dynamic_pool_binding_missing")
    lease_id = admission.lease_context.lease_id
    if not isinstance(lease_id, str):
        raise PrincipalError("execution_binding_lease_missing")
    return ExecutionBinding(
        binding_id,
        admission.principal_id,
        admission.repo_id,
        admission.dispatch_id,
        admission.resource.agent_id,
        admission.resource.account_key,
        admission.resource.model_id,
        lease_id,
        admission.admission_id,
        "active",
        admission.expires_at_utc.isoformat(),
        pool_binding,
        admission.revision,
    )


@dataclass(frozen=True, slots=True)
class _NativeAssignmentRoles:
    queen_id: str
    repo_id: str
    dispatch_id: str
    agent_id: str
    config_digest: str
    runtime_teamlead_id: str | None = None

    def __post_init__(self) -> None:
        try:
            for value in (self.queen_id, self.repo_id, self.dispatch_id, self.agent_id):
                validate_identifier(value, field="native_assignment_role")
        except HiveValidationError as exc:
            raise PrincipalError(str(exc)) from exc
        if not isinstance(self.config_digest, str) or not _DIGEST_RE.fullmatch(self.config_digest):
            raise PrincipalError("invalid_native_assignment_config")
        if self.runtime_teamlead_id is not None and (
            type(self.runtime_teamlead_id) is not str
            or re.fullmatch(r"tl-[0-9a-f]{32}", self.runtime_teamlead_id) is None
            or re.fullmatch(r"dw-[0-9a-f]{32}", self.agent_id) is None
        ):
            raise PrincipalError("invalid_native_worker_teamlead_binding")

    @property
    def ids(self) -> tuple[str, str]:
        token = sha256(f"{self.repo_id}:{self.dispatch_id}".encode()).hexdigest()[:40]
        return f"native-lead-{token}", f"native-specialist-{token}"

    def principals(self) -> tuple[Principal, Principal]:
        lead_id, specialist_id = self.ids
        return (
            Principal(lead_id, "teamleiterin", self.queen_id, "teamlead",
                      "repository", self.repo_id, "active", self.config_digest, 1),
            Principal(specialist_id, "spezialistin", lead_id, "specialist",
                      "repository", self.repo_id, "active", self.config_digest, 1),
        )


class PrincipalRegistry:
    """CAS-like principal registry with optional private JSON persistence."""

    def __init__(self, state: HiveStateStore | None = None) -> None:
        if state is not None and not isinstance(state, HiveStateStore):
            raise PrincipalError("invalid_principal_state_store")
        self._state = state
        self._lock = RLock()
        self._principals: dict[str, Principal] = {}
        self._bindings: dict[str, ExecutionBinding] = {}
        self._native_assignments: dict[str, _NativeAssignmentRoles] = {}
        self._native_roles: dict[str, _NativeAssignmentRoles] = {}
        self._config_transition: dict[str, object] | None = None
        if state is not None:
            self._load()

    def get(self, principal_id: str) -> Principal:
        with self._transaction():
            try:
                validate_identifier(principal_id, field="principal")
                return self._resolve_principal(principal_id)
            except (HiveValidationError, KeyError) as exc:
                raise PrincipalError("principal_not_found") from exc

    def list(
        self, *, offset: int = 0, limit: int = _MAX_LIST_LIMIT
    ) -> tuple[Principal, ...]:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise PrincipalError("invalid_principal_offset")
        if isinstance(limit, bool) or not 1 <= limit <= _MAX_LIST_LIMIT:
            raise PrincipalError("invalid_principal_limit")
        with self._transaction():
            return tuple(
                sorted(self._principals.values(), key=lambda item: item.principal_id)[
                    offset : offset + limit
                ]
            )

    def create(self, principal: Principal) -> Principal:
        if not isinstance(principal, Principal):
            raise PrincipalError("invalid_principal")
        with self._transaction():
            if principal.principal_id in self._principals or principal.principal_id in self._native_roles:
                raise PrincipalError("duplicate_principal")
            self._validate_parent(principal)
            self._principals[principal.principal_id] = principal
            self._persist()
            return principal

    def _assignment_queen(self, queen_id: str, repo_id: str) -> Principal:
        queen = self._principals.get(queen_id)
        if (
            queen is None or queen.state != "active"
            or queen.class_id != "koenigin" or queen.repo_id != repo_id
        ):
            raise PrincipalError("native_assignment_queen_unbound")
        return queen

    def _resolve_principal(self, principal_id: str) -> Principal:
        if principal_id in self._principals:
            return self._principals[principal_id]
        record = self._native_roles[principal_id]
        queen = self._assignment_queen(record.queen_id, record.repo_id)
        if queen.config_digest != record.config_digest:
            raise PrincipalError("native_assignment_policy_changed")
        lead, specialist = record.principals()
        return lead if lead.principal_id == principal_id else specialist

    def _index_native_assignment(self, record: _NativeAssignmentRoles) -> None:
        if record.dispatch_id in self._native_assignments or any(
            principal in self._native_roles or principal in self._principals
            for principal in record.ids
        ):
            raise PrincipalError("native_assignment_role_collision")
        self._native_assignments[record.dispatch_id] = record
        for principal in record.ids:
            self._native_roles[principal] = record

    def register_native_assignment_roles(
        self, *, queen_id: str, repo_id: str, dispatch_id: str, agent_id: str,
        runtime_teamlead_id: str | None = None,
    ) -> tuple[Principal, Principal]:
        """Record one private assignment; never add to the configured principal set."""
        with self._transaction():
            queen = self._assignment_queen(queen_id, repo_id)
            record = _NativeAssignmentRoles(
                queen_id, repo_id, dispatch_id, agent_id, queen.config_digest, runtime_teamlead_id,
            )
            previous = self._native_assignments.get(dispatch_id)
            if previous != record:
                self._index_native_assignment(record)
            self._persist()
            return record.principals()

    def require_native_worker_teamlead(
        self, *, principal_id: str, runtime_teamlead_id: str, repo_id: str, dispatch_id: str, worker_id: str | None = None,
    ) -> tuple[Principal, str, str]:
        """Resolve the scoped lead that can issue an order from this existing Pool principal."""
        with self._transaction():
            record = self._native_assignments.get(dispatch_id)
            if (
                record is None
                or record.runtime_teamlead_id is None
                or record.runtime_teamlead_id != runtime_teamlead_id
                or record.repo_id != repo_id
                or (worker_id is not None and record.agent_id != worker_id)
                or record.ids[0] != principal_id
            ):
                raise PrincipalError("native_worker_teamlead_unbound")
            principal = self._resolve_principal(principal_id)
            payload = json.dumps(asdict(record), sort_keys=True, separators=(",", ":")).encode("utf-8")
            return principal, "sha256:" + sha256(payload).hexdigest(), record.agent_id

    def assignment_dispatch(self, principal_id: str) -> str | None:
        with self._transaction():
            record = self._native_roles.get(principal_id)
            return record.dispatch_id if record is not None else None

    def _require_native_assignment_binding(self, binding: ExecutionBinding) -> None:
        record = self._native_roles.get(binding.principal_id)
        if record is not None and (
            binding.principal_id != record.ids[1]
            or binding.dispatch_id != record.dispatch_id
            or binding.agent_id != record.agent_id
            or binding.repo_id != record.repo_id
        ):
            raise PrincipalError("native_assignment_binding_mismatch")

    def retire(self, principal_id: str, *, expected_version: int) -> Principal:
        with self._transaction():
            try:
                validate_identifier(principal_id, field="principal")
                current = self._principals[principal_id]
            except (HiveValidationError, KeyError) as exc:
                raise PrincipalError("principal_not_found") from exc
            if current.version != expected_version:
                raise PrincipalError("stale_principal_version")
            if current.state == "retired":
                return current
            retired = replace(current, state="retired", version=current.version + 1)
            self._principals[principal_id] = retired
            self._persist()
            return retired

    def transition_config_generation(
        self,
        classes: Mapping[str, AgentClassProfile],
        *,
        expected_previous_digest: str,
        expected_target_digest: str,
        expected_versions: Mapping[str, int],
        resume: bool = False,
    ) -> tuple[Principal, ...]:
        """Explicit full-set CAS against the accepted protection-owner config.

        Digests and versions are assertions, never a configuration source.
        Retain the original assertions for an explicit ``resume=True`` retry:
        only the exact target at each original version plus one is confirmed
        again without advancing its records.
        Unreleased bindings block even when their wall-clock lease expired.
        A persistence error is an uncertain outcome; reload and resume rather
        than issuing another transition with newly observed target versions.
        """
        from the_hive.hive.config import load_hive_config_bytes
        from the_hive.hive.runtime import _expected_principals, _open_runtime_protection

        if self._state is None:
            raise PrincipalError("principal_transition_persistence_required")
        if (
            type(resume) is not bool
            or not isinstance(expected_versions, Mapping)
            or any(
                type(value) is not str or not _DIGEST_RE.fullmatch(value)
                for value in (expected_previous_digest, expected_target_digest)
            )
            or expected_previous_digest == expected_target_digest
        ):
            raise PrincipalError("invalid_principal_transition")
        versions = dict(expected_versions)
        if any(
            type(key) is not str or type(value) is not int or not 1 <= value < 10**12
            for key, value in versions.items()
        ):
            raise PrincipalError("invalid_principal_transition_versions")
        receipt = {
            "previous_digest": expected_previous_digest,
            "target_digest": expected_target_digest,
            "versions": versions,
        }
        with HiveStateStore.open_vault_protection_checkpoint() as lease:
            lease.require_accepted()
            record = lease.record
            if record["config_generation"] != expected_target_digest:
                raise PrincipalError("principal_transition_target_mismatch")
            config = load_hive_config_bytes(
                base64.b64decode(record["config_bytes_base64"], validate=True), classes
            )
            if config.digest != expected_target_digest:
                raise PrincipalError("principal_transition_target_mismatch")
            # Reuse all runtime protection checks while retaining the original
            # checkpoint lease across both observations and the entire commit.
            with _open_runtime_protection(config) as protection:
                protection.require_accepted()
                expected = _expected_principals(config, classes)
                with self._transaction():
                    observed = dict(self._principals)
                    observed_receipt = self._config_transition
                    updates = self._configuration_transition(
                        expected, expected_previous_digest, versions, resume, receipt
                    )
                lease.revalidate()
                with self._transaction():
                    if (
                        self._principals != observed
                        or self._config_transition != observed_receipt
                    ):
                        raise PrincipalError("principal_transition_state_changed")
                    # Reload and recheck bindings under the same state lock as
                    # persistence. Unknown/orphan unreleased bindings also deny.
                    if any(
                        item.state != "released" for item in self._bindings.values()
                    ):
                        raise PrincipalError("principal_transition_execution_bound")
                    config.revalidate_digest()
                    protection.revalidate()
                    lease.revalidate()
                    if updates != observed:
                        self._principals = updates
                        self._config_transition = receipt
                    # A visible resume target may follow a failed parent fsync.
                    # Confirm its durability through the same locked owner path.
                    try:
                        self._persist()
                        lease.revalidate()
                    except BaseException:
                        self._principals = observed
                        self._config_transition = observed_receipt
                        raise
                    return tuple(sorted(updates.values(), key=lambda p: p.principal_id))

    def _configuration_transition(
        self,
        expected: Mapping[str, Principal],
        previous: str,
        versions: Mapping[str, int],
        resume: bool,
        receipt: dict[str, object],
    ) -> dict[str, Principal]:
        if (
            not expected
            or set(self._principals) != set(expected)
            or set(versions) != set(expected)
        ):
            raise PrincipalError("principal_transition_set_mismatch")
        if any(item.state != "released" for item in self._bindings.values()):
            raise PrincipalError("principal_transition_execution_bound")
        for key, item in expected.items():
            current = self._principals[key]
            if replace(current, config_digest=item.config_digest, version=1) != item:
                raise PrincipalError("principal_transition_declarative_mismatch")
        if resume and all(
            current.config_digest == expected[key].config_digest
            and current.version == versions[key] + 1
            for key, current in self._principals.items()
        ):
            if self._config_transition != receipt:
                raise PrincipalError("principal_transition_receipt_mismatch")
            return dict(self._principals)
        if any(
            current.config_digest != previous or current.version != versions[key]
            for key, current in self._principals.items()
        ):
            raise PrincipalError("principal_transition_predecessor_mismatch")
        return {
            key: replace(
                current,
                config_digest=expected[key].config_digest,
                version=current.version + 1,
            )
            for key, current in self._principals.items()
        }

    def bind_execution(self, binding: ExecutionBinding) -> ExecutionBinding:
        if not isinstance(binding, ExecutionBinding):
            raise PrincipalError("invalid_execution_binding")
        with self._transaction():
            try:
                principal = self._resolve_principal(binding.principal_id)
            except KeyError as exc:
                raise PrincipalError("principal_not_found") from exc
            if principal.state != "active":
                raise PrincipalError("principal_inactive")
            self._require_native_assignment_binding(binding)
            if binding.binding_id in self._bindings:
                raise PrincipalError("duplicate_execution_binding")
            for current in self._bindings.values():
                if (
                    current.state == "active"
                    and current.principal_id == binding.principal_id
                    and current.dispatch_id == binding.dispatch_id
                ):
                    raise PrincipalError("duplicate_active_execution_binding")
            if principal.repo_id != binding.repo_id:
                raise PrincipalError("binding_repository_mismatch")
            self._bindings[binding.binding_id] = binding
            self._persist()
            return binding

    def release_execution(self, binding_id: str) -> ExecutionBinding:
        with self._transaction():
            try:
                current = self._bindings[binding_id]
            except KeyError as exc:
                raise PrincipalError("execution_binding_not_found") from exc
            if current.state == "released":
                return current
            released = replace(current, state="released")
            self._bindings[binding_id] = released
            self._persist()
            return released

    def public_bindings(self) -> tuple[dict[str, object], ...]:
        with self._transaction():
            return tuple(binding.public() for binding in self._bindings.values())

    def has_active_execution_binding(self, principal_id: str, *, now: datetime) -> bool:
        try:
            normalized_now = validate_utc_datetime(now)
        except Exception:
            raise PrincipalError("invalid_binding_timestamp") from None
        with self._transaction():
            try:
                validate_identifier(principal_id, field="principal")
                principal = self._resolve_principal(principal_id)
            except (HiveValidationError, KeyError):
                raise PrincipalError("principal_not_found") from None
            if principal.state != "active":
                return False
            for binding in self._bindings.values():
                if binding.state != "active" or binding.principal_id != principal_id:
                    continue
                self._require_native_assignment_binding(binding)
                try:
                    expires_at = validate_utc_datetime(
                        datetime.fromisoformat(
                            binding.expires_at_utc.replace("Z", "+00:00")
                        )
                    )
                except Exception:
                    continue
                if expires_at > normalized_now:
                    return True
            return False

    def get_active_execution_binding(
        self,
        binding_id: str,
        principal_id: str,
        repo_id: str | None,
        *,
        now: datetime,
    ) -> ExecutionBinding:
        try:
            validate_identifier(binding_id, field="binding")
            validate_identifier(principal_id, field="principal")
            if repo_id is not None:
                validate_identifier(repo_id, field="repo")
            normalized_now = validate_utc_datetime(now)
        except HiveValidationError:
            raise PrincipalError("invalid_execution_binding_lookup") from None
        with self._transaction():
            try:
                binding = self._bindings[binding_id]
            except KeyError:
                raise PrincipalError("execution_binding_not_found") from None
            if binding.state != "active":
                raise PrincipalError("execution_binding_inactive")
            if binding.principal_id != principal_id or binding.repo_id != repo_id:
                raise PrincipalError("execution_binding_mismatch")
            self._require_native_assignment_binding(binding)
            try:
                principal = self._resolve_principal(binding.principal_id)
            except KeyError:
                raise PrincipalError("execution_binding_invalid") from None
            if principal.state != "active":
                raise PrincipalError("execution_binding_inactive")
            try:
                expires_at = validate_utc_datetime(
                    datetime.fromisoformat(
                        binding.expires_at_utc.replace("Z", "+00:00")
                    )
                )
            except (HiveValidationError, ValueError):
                raise PrincipalError("execution_binding_invalid") from None
            if expires_at <= normalized_now:
                raise PrincipalError("execution_binding_expired")
            return binding

    def _validate_parent(self, principal: Principal) -> None:
        rule = _ROLE_RULES.get(principal.class_id)
        if rule is None:
            raise PrincipalError("unknown_principal_class")
        parent_classes, expected_scope, repo_required = rule
        if expected_scope != principal.scope_kind:
            raise PrincipalError("principal_scope_mismatch")
        if repo_required != (principal.repo_id is not None):
            raise PrincipalError("principal_repository_scope_mismatch")
        if parent_classes is None:
            if principal.parent_principal_id is not None:
                raise PrincipalError("root_principal_has_parent")
            return
        if principal.parent_principal_id is None:
            raise PrincipalError("principal_parent_required")
        try:
            parent = self._principals[principal.parent_principal_id]
        except KeyError as exc:
            raise PrincipalError("principal_parent_not_found") from exc
        if parent.state != "active" or parent.class_id not in parent_classes:
            raise PrincipalError("invalid_principal_parent")
        if principal.repo_id != parent.repo_id and parent.repo_id is not None:
            raise PrincipalError("principal_repository_mismatch")

    def _load(self) -> None:
        assert self._state is not None
        with self._state.locked():
            self._load_locked()

    def _load_locked(self) -> None:
        assert self._state is not None
        self._principals.clear()
        self._bindings.clear()
        self._config_transition = None
        self._native_assignments.clear()
        self._native_roles.clear()
        try:
            payload = self._state.read_json_locked(
                PurePosixPath("principals.json"), max_bytes=4 * 1024 * 1024
            )
        except HiveStateError as exc:
            if str(exc) == "state_not_found":
                return
            raise PrincipalError("principal_state_invalid") from exc
        raw_principals = payload.get("principals")
        raw_bindings = payload.get("bindings")
        version = payload.get("schema_version")
        native_assignments = payload.get("native_assignments", [])
        if (
            type(version) is not int or version not in {1, 2}
            or (version == 2) != ("native_assignments" in payload)
            or not isinstance(native_assignments, list)
            or (version == 2 and not native_assignments)
            or not isinstance(raw_principals, list)
            or not isinstance(raw_bindings, list)
        ):
            raise PrincipalError("principal_state_invalid")
        self._config_transition = self._config_transition_from_payload(payload.get("config_transition"))
        for raw in raw_principals:
            principal = self._principal_from_payload(raw)
            if principal.principal_id in self._principals:
                raise PrincipalError("duplicate_principal")
            self._principals[principal.principal_id] = principal
        for principal in tuple(self._principals.values()):
            self._validate_parent(principal)
        for raw in native_assignments:
            if not isinstance(raw, dict):
                raise PrincipalError("principal_state_invalid")
            try:
                self._index_native_assignment(_NativeAssignmentRoles(**raw))
            except TypeError as exc:
                raise PrincipalError("principal_state_invalid") from exc
        for raw in raw_bindings:
            binding = self._binding_from_payload(raw)
            if binding.binding_id in self._bindings:
                raise PrincipalError("duplicate_execution_binding")
            self._bindings[binding.binding_id] = binding

    @staticmethod
    def _config_transition_from_payload(receipt: object) -> dict[str, object] | None:
        if receipt is None:
            return None
        if (
            not isinstance(receipt, dict)
            or set(receipt) != {"previous_digest", "target_digest", "versions"}
            or any(
                type(receipt[key]) is not str or not _DIGEST_RE.fullmatch(receipt[key])
                for key in ("previous_digest", "target_digest")
            )
            or receipt["previous_digest"] == receipt["target_digest"]
            or not isinstance(receipt["versions"], dict)
            or any(
                type(key) is not str or type(value) is not int or not 1 <= value < 10**12
                for key, value in receipt["versions"].items()
            )
        ):
            raise PrincipalError("principal_state_invalid")
        return receipt

    def _persist(self) -> None:
        if self._state is None:
            return
        self._state.replace_json_locked(
            PurePosixPath("principals.json"),
            {
                "schema_version": 2 if self._native_assignments else 1,
                **(
                    {"native_assignments": [
                        {key: value for key, value in asdict(item).items() if value is not None}
                        for item in self._native_assignments.values()
                    ]}
                    if self._native_assignments else {}
                ),
                **(
                    {"config_transition": self._config_transition}
                    if self._config_transition is not None
                    else {}
                ),
                "principals": [
                    self._principal_payload(item) for item in self._principals.values()
                ],
                "bindings": [
                    self._binding_payload(item) for item in self._bindings.values()
                ],
            },
        )

    @contextlib.contextmanager
    def _transaction(self):
        with self._lock:
            state_lock = (
                self._state.locked()
                if self._state is not None
                else contextlib.nullcontext()
            )
            with state_lock:
                if self._state is not None:
                    self._load_locked()
                yield

    @staticmethod
    def _principal_payload(item: Principal) -> dict[str, object]:
        return {
            "principal_id": item.principal_id,
            "class_id": item.class_id,
            "parent_principal_id": item.parent_principal_id,
            "authority_profile": item.authority_profile,
            "scope_kind": item.scope_kind,
            "repo_id": item.repo_id,
            "state": item.state,
            "config_digest": item.config_digest,
            "version": item.version,
            "created_at_utc": item.created_at_utc,
        }

    @staticmethod
    def _binding_payload(item: ExecutionBinding) -> dict[str, object]:
        return {
            "binding_id": item.binding_id,
            "principal_id": item.principal_id,
            "repo_id": item.repo_id,
            "dispatch_id": item.dispatch_id,
            "agent_id": item.agent_id,
            "account_key": item.account_key,
            "model_id": item.model_id,
            "lease_id": item.lease_id,
            "admission_id": item.admission_id,
            "state": item.state,
            "expires_at_utc": item.expires_at_utc,
            "account_pool_binding": (
                account_pool_binding_payload(item.account_pool_binding)
                if item.account_pool_binding is not None
                else None
            ),
            "admission_revision": item.admission_revision,
        }

    @classmethod
    def _principal_from_payload(cls, raw: object) -> Principal:
        if not isinstance(raw, Mapping):
            raise PrincipalError("principal_state_invalid")
        try:
            return Principal(
                raw["principal_id"],
                raw["class_id"],
                raw.get("parent_principal_id"),
                raw["authority_profile"],
                raw["scope_kind"],
                raw.get("repo_id"),
                raw["state"],
                raw["config_digest"],
                raw["version"],
                raw.get("created_at_utc"),
            )
        except (KeyError, PrincipalError, TypeError) as exc:
            raise PrincipalError("principal_state_invalid") from exc

    @classmethod
    def _binding_from_payload(cls, raw: object) -> ExecutionBinding:
        if not isinstance(raw, Mapping):
            raise PrincipalError("principal_state_invalid")
        try:
            return ExecutionBinding(
                raw["binding_id"],
                raw["principal_id"],
                raw.get("repo_id"),
                raw.get("dispatch_id"),
                raw["agent_id"],
                raw["account_key"],
                raw["model_id"],
                raw["lease_id"],
                raw["admission_id"],
                raw["state"],
                raw["expires_at_utc"],
                (
                    account_pool_binding_from_payload(raw["account_pool_binding"])
                    if raw.get("account_pool_binding") is not None
                    else None
                ),
                raw.get("admission_revision", 0),
            )
        except (DynamicPoolBindingError, KeyError, PrincipalError, TypeError) as exc:
            raise PrincipalError("principal_state_invalid") from exc


__all__ = [
    "ExecutionBinding",
    "Principal",
    "PrincipalError",
    "PrincipalRegistry",
    "execution_binding_from_admission",
]
