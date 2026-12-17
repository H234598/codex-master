"""Read a scoped Worker assignment through the registered Native owner."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from the_hive.hive.dispatch import WorkPackage
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.hive.work_dispatcher import _digest, _workpackage_from_payload, _workpackage_payload
from the_hive.worker_spawn_ledger import PrincipalRole, TeamleadWorkerOrder, VerifiedPrincipalV2

PROFILE_ACCOUNT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)


@dataclass(frozen=True, slots=True, repr=False)
class WorkerAssignmentQuery:
    order: TeamleadWorkerOrder
    runtime_teamlead_id: str
    queen_id: str
    profile_ids: tuple[str, ...] = ()

    def encode(self) -> bytes:
        return json.dumps({
            "order": self.order.encode().decode("utf-8"),
            "runtime_teamlead_id": self.runtime_teamlead_id,
            "queen_id": self.queen_id,
            "profile_ids": self.profile_ids,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "WorkerAssignmentQuery":
        try:
            data = json.loads(raw.decode("utf-8"))
            query = cls(
                TeamleadWorkerOrder.decode(data["order"].encode("utf-8")),
                data["runtime_teamlead_id"], data["queen_id"], tuple(data["profile_ids"]),
            )
            if (
                re.fullmatch(r"tl-[0-9a-f]{32}", query.runtime_teamlead_id) is None
                or not isinstance(query.queen_id, str)
                or not 1 <= len(query.queen_id) <= 128
                or len(query.profile_ids) != len(set(query.profile_ids))
                or any(PROFILE_ACCOUNT_ID.fullmatch(item) is None for item in query.profile_ids)
                or query.encode() != raw
            ):
                raise ValueError
            return query
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise ValueError("invalid Worker assignment query") from error


@dataclass(frozen=True, slots=True, repr=False)
class WorkerSelectionPolicy:
    classes_json: str
    models_json: str

    def __post_init__(self) -> None:
        if not all(type(raw) is str and raw for raw in (self.classes_json, self.models_json)):
            raise ValueError("invalid Worker selection policy")

    def digest(self) -> str:
        raw = json.dumps(asdict(self), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return "sha256:" + sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class WorkerAssignmentAuthorization:
    package: WorkPackage
    topic_digest: str
    teamlead: VerifiedPrincipalV2
    worker_id: str
    selection_policy: WorkerSelectionPolicy | None = None
    profile_usage_accounts: tuple[tuple[str, str], ...] = ()

    def encode(self, query: WorkerAssignmentQuery) -> bytes:
        return json.dumps({
            "query_sha256": sha256(query.encode()).hexdigest(),
            "package": _workpackage_payload(self.package),
            "topic_digest": self.topic_digest,
            "teamlead_authority_digest": self.teamlead.authority_digest,
            "worker_id": self.worker_id,
            "selection_policy": asdict(self.selection_policy) if self.selection_policy is not None else None,
            "profile_usage_accounts": self.profile_usage_accounts,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes, query: WorkerAssignmentQuery) -> "WorkerAssignmentAuthorization":
        try:
            if type(raw) is not bytes or not 1 <= len(raw) <= MAX_HIVE_STATE_BYTES:
                raise ValueError
            data = json.loads(raw.decode("utf-8"))
            package = _workpackage_from_payload(data["package"])
            binding = cls(
                package, data["topic_digest"],
                VerifiedPrincipalV2(package.owner_teamlead_principal_id, PrincipalRole.TEAMLEADER,
                                    data["teamlead_authority_digest"]),
                data["worker_id"],
                WorkerSelectionPolicy(**data["selection_policy"]) if data["selection_policy"] is not None else None,
                tuple(tuple(item) for item in data["profile_usage_accounts"]),
            )
            if (
                package.workpackage_id != query.order.work_package_id
                or package.version != query.order.expected_version
                or re.fullmatch(r"dw-[0-9a-f]{32}", binding.worker_id) is None
                or binding.topic_digest != _digest({
                    "repo_id": query.order.repo_id, "workpackage": _workpackage_payload(package),
                })
                or len({profile for profile, _ in binding.profile_usage_accounts}) != len(binding.profile_usage_accounts)
                or any(
                    profile not in query.profile_ids or PROFILE_ACCOUNT_ID.fullmatch(account) is None
                    for profile, account in binding.profile_usage_accounts
                )
                or binding.encode(query) != raw
            ):
                raise ValueError
            return binding
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise ValueError("invalid Worker assignment authorization") from error


@dataclass(frozen=True, slots=True, repr=False)
class WorkerProjectReservationQuery:
    assignment: WorkerAssignmentQuery
    topic_digest: str
    teamlead_authority_digest: str
    worker_id: str

    def encode(self) -> bytes:
        return json.dumps({
            "assignment": self.assignment.encode().decode("utf-8"),
            "topic_digest": self.topic_digest,
            "teamlead_authority_digest": self.teamlead_authority_digest,
            "worker_id": self.worker_id,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "WorkerProjectReservationQuery":
        try:
            data = json.loads(raw.decode("utf-8"))
            request = cls(
                WorkerAssignmentQuery.decode(data["assignment"].encode("utf-8")),
                data["topic_digest"], data["teamlead_authority_digest"], data["worker_id"],
            )
            if (
                any(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None for digest in (
                    request.topic_digest, request.teamlead_authority_digest,
                ))
                or re.fullmatch(r"dw-[0-9a-f]{32}", request.worker_id) is None
                or request.encode() != raw
            ):
                raise ValueError
            return request
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise ValueError("invalid Worker project reservation") from error

    def matches(self, approval: WorkerAssignmentAuthorization) -> bool:
        return (
            self.topic_digest == approval.topic_digest
            and self.teamlead_authority_digest == approval.teamlead.authority_digest
            and self.worker_id == approval.worker_id
        )
