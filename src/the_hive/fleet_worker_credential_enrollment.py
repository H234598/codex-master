"""Backend anchors for existing Worker accounts, protected by the Registry lock."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256
import hmac
import json
from pathlib import PurePosixPath
import re
from secrets import token_bytes

from the_hive.codex_usage_credential_authority import _binding_id
from the_hive.dynamic_teamlead import _valid_profile_id
from the_hive.dynamic_teamlead_a3_registry import RootFleetV2RegistryStore
from the_hive.fleet_home_broker_protocol import AgentStartGeminiSelection
from the_hive.fleet_registry import GEMINI_CREDENTIAL_BINDING_DOMAIN, _ACCOUNT_ID_RE
from the_hive.hive.state import HiveStateError


_PATH = PurePosixPath("worker-credential-enrollments.json")
_MAX_BYTES = 64 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_GEMINI_PATH = PurePosixPath("worker-gemini-credential-enrollments.json")


def gemini_worker_account_digest(selection: AgentStartGeminiSelection) -> str:
    """Bind the account lease to the exact Gemini credential, model and reasoning."""
    payload = json.dumps(
        ["hive-gemini-worker", selection.account_id, selection.credential_binding_id,
         selection.model, selection.reasoning],
        separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return "sha256:" + sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class WorkerCredentialEnrollment:
    account_id: str
    profile_id: str
    registered_binding_id: str
    usage_account_id: str
    backend_account_sha256: str

    def __post_init__(self) -> None:
        if (
            type(self.account_id) is not str or not _ACCOUNT_ID_RE.fullmatch(self.account_id)
            or type(self.backend_account_sha256) is not str
            or not _SHA256.fullmatch(self.backend_account_sha256)
            or self.profile_id == "GPT1" or self.usage_account_id == "GPT1"
        ):
            raise ValueError("worker_credential_enrollment_invalid")
        _valid_profile_id(self.profile_id)
        _valid_profile_id(self.usage_account_id)
        _binding_id(self.registered_binding_id)


def _encode(enrollments: tuple[WorkerCredentialEnrollment, ...]) -> bytes:
    for field in ("account_id", "profile_id", "usage_account_id", "backend_account_sha256"):
        if len({getattr(entry, field) for entry in enrollments}) != len(enrollments):
            raise ValueError("worker_credential_enrollment_conflict")
    rows = [asdict(entry) for entry in sorted(enrollments, key=lambda entry: entry.account_id)]
    raw = (json.dumps(rows, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(raw) > _MAX_BYTES:
        raise ValueError("worker_credential_enrollment_invalid")
    return raw


def read_worker_credential_enrollments_locked(
    registry: RootFleetV2RegistryStore,
) -> tuple[WorkerCredentialEnrollment, ...]:
    try:
        raw = registry._state._read_private_bytes_locked(_PATH, max_bytes=_MAX_BYTES)
    except HiveStateError as error:
        if str(error) == "state_not_found":
            return ()
        raise
    return decode_worker_credential_enrollments(raw)


def decode_worker_credential_enrollments(raw: bytes) -> tuple[WorkerCredentialEnrollment, ...]:
    rows = json.loads(raw)
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        raise ValueError("worker_credential_enrollment_invalid")
    try:
        entries = tuple(WorkerCredentialEnrollment(**row) for row in rows)
    except TypeError as error:
        raise ValueError("worker_credential_enrollment_invalid") from error
    if _encode(entries) != raw:
        raise ValueError("worker_credential_enrollment_invalid")
    return entries


def worker_credential_route_conflicts(
    enrollments: tuple[WorkerCredentialEnrollment, ...], *,
    account_id: str, profile_id: str, usage_account_id: str, backend_account_sha256: str,
) -> bool:
    return any(
        entry.account_id == account_id or entry.profile_id == profile_id
        or entry.usage_account_id == usage_account_id or entry.backend_account_sha256 == backend_account_sha256
        for entry in enrollments
    )


def publish_worker_credential_enrollment_locked(
    registry: RootFleetV2RegistryStore, entry: WorkerCredentialEnrollment, *,
    prepare_staged: Callable[[int], None],
) -> None:
    entries = read_worker_credential_enrollments_locked(registry)
    if entry not in entries:
        registry._state._replace_private_bytes_locked(
            _PATH, _encode((*entries, entry)), prepare_staged=prepare_staged,
        )


@dataclass(frozen=True, slots=True, repr=False)
class GeminiWorkerEnrollmentRequest:
    account_id: str
    expected_binding_id: str | None = None
    probe_model: str | None = None
    probe_reasoning: str | None = None

    def __post_init__(self) -> None:
        if (
            type(self.account_id) is not str
            or _ACCOUNT_ID_RE.fullmatch(self.account_id) is None
        ):
            raise ValueError("worker_gemini_enrollment_invalid")
        if self.expected_binding_id is not None:
            _binding_id(self.expected_binding_id)
        if self.probe_model is None and self.probe_reasoning is None:
            return
        from the_hive.fleet_runners import validate_gemini_probe_model

        if (
            self.probe_model is None or self.probe_model != validate_gemini_probe_model(self.probe_model)
            or self.probe_reasoning not in ("low", "medium", "high")
        ):
            raise ValueError("worker_gemini_enrollment_invalid")


def _encode_gemini_enrollments(salt: bytes, bindings: dict[str, str]) -> bytes:
    if len(salt) != 32 or len(set(bindings.values())) != len(bindings):
        raise ValueError("worker_gemini_enrollment_conflict")
    raw = (
        json.dumps(
            {"schema_version": 1, "salt": salt.hex(), "bindings": bindings},
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")
    if len(raw) > _MAX_BYTES:
        raise ValueError("worker_gemini_enrollment_invalid")
    return raw


def _read_gemini_enrollments_locked(
    registry: RootFleetV2RegistryStore,
) -> tuple[bytes | None, dict[str, str]]:
    try:
        raw = registry._state._read_private_bytes_locked(
            _GEMINI_PATH, max_bytes=_MAX_BYTES
        )
    except HiveStateError as error:
        if str(error) == "state_not_found":
            return None, {}
        raise
    value = json.loads(raw)
    if (
        type(value) is not dict
        or set(value) != {"schema_version", "salt", "bindings"}
        or type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or type(value["salt"]) is not str
        or not _SHA256.fullmatch(value["salt"])
        or type(value["bindings"]) is not dict
    ):
        raise ValueError("worker_gemini_enrollment_invalid")
    salt = bytes.fromhex(value["salt"])
    bindings = value["bindings"]
    for account_id, binding in bindings.items():
        GeminiWorkerEnrollmentRequest(account_id, binding)
        if binding is None:
            raise ValueError("worker_gemini_enrollment_invalid")
    if _encode_gemini_enrollments(salt, bindings) != raw:
        raise ValueError("worker_gemini_enrollment_invalid")
    return salt, bindings


def _gemini_binding_id(salt: bytes, key: bytes) -> str:
    if type(key) is not bytes or not key or any(not 32 < item < 127 for item in key):
        raise ValueError("worker_gemini_enrollment_invalid")
    return (
        "hmac-sha256:"
        + hmac.new(salt, GEMINI_CREDENTIAL_BINDING_DOMAIN + key, sha256).hexdigest()
    )


def publish_gemini_worker_enrollment_locked(
    registry: RootFleetV2RegistryStore,
    entry: GeminiWorkerEnrollmentRequest,
    key: bytes,
    *,
    prepare_staged: Callable[[int], None],
) -> None:
    salt, bindings = _read_gemini_enrollments_locked(registry)
    salt = token_bytes(32) if salt is None else salt
    binding = _gemini_binding_id(salt, key)
    current = bindings.get(entry.account_id)
    if current is not None and hmac.compare_digest(current, binding):
        return
    if current != entry.expected_binding_id:
        raise ValueError("worker_gemini_enrollment_conflict")
    bindings[entry.account_id] = binding
    registry._state._replace_private_bytes_locked(
        _GEMINI_PATH,
        _encode_gemini_enrollments(salt, bindings),
        prepare_staged=prepare_staged,
    )


def require_gemini_worker_enrollment_locked(
    registry: RootFleetV2RegistryStore,
    account_id: str,
    key: bytes,
) -> str:
    salt, bindings = _read_gemini_enrollments_locked(registry)
    current = bindings.get(account_id)
    if (
        salt is None
        or current is None
        or not hmac.compare_digest(current, _gemini_binding_id(salt, key))
    ):
        raise ValueError("worker_gemini_credential_unverified")
    return current
