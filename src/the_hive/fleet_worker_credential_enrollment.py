"""Backend anchors for existing Worker accounts, protected by the Registry lock."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
from pathlib import PurePosixPath
import re

from the_hive.codex_usage_credential_authority import _binding_id
from the_hive.dynamic_teamlead import _valid_profile_id
from the_hive.dynamic_teamlead_a3_registry import RootFleetV2RegistryStore
from the_hive.fleet_registry import _ACCOUNT_ID_RE
from the_hive.hive.state import HiveStateError


_PATH = PurePosixPath("worker-credential-enrollments.json")
_MAX_BYTES = 64 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")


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
