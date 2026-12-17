"""Read a scoped Worker assignment through the registered Native owner."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re

from the_hive.hive.dispatch import WorkPackage
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.hive.work_dispatcher import _digest, _workpackage_from_payload, _workpackage_payload
from the_hive.worker_spawn_ledger import PrincipalRole, TeamleadWorkerOrder, VerifiedPrincipalV2


@dataclass(frozen=True, slots=True, repr=False)
class WorkerAssignmentQuery:
    order: TeamleadWorkerOrder
    runtime_teamlead_id: str
    queen_id: str

    def encode(self) -> bytes:
        return json.dumps({
            "order": self.order.encode().decode("utf-8"),
            "runtime_teamlead_id": self.runtime_teamlead_id,
            "queen_id": self.queen_id,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "WorkerAssignmentQuery":
        try:
            data = json.loads(raw.decode("utf-8"))
            query = cls(
                TeamleadWorkerOrder.decode(data["order"].encode("utf-8")),
                data["runtime_teamlead_id"], data["queen_id"],
            )
            if (
                re.fullmatch(r"tl-[0-9a-f]{32}", query.runtime_teamlead_id) is None
                or not isinstance(query.queen_id, str)
                or not 1 <= len(query.queen_id) <= 128
                or query.encode() != raw
            ):
                raise ValueError
            return query
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise ValueError("invalid Worker assignment query") from error


@dataclass(frozen=True, slots=True, repr=False)
class WorkerAssignmentAuthorization:
    package: WorkPackage
    topic_digest: str
    teamlead: VerifiedPrincipalV2
    worker_id: str

    def encode(self, query: WorkerAssignmentQuery) -> bytes:
        return json.dumps({
            "query_sha256": sha256(query.encode()).hexdigest(),
            "package": _workpackage_payload(self.package),
            "topic_digest": self.topic_digest,
            "teamlead_authority_digest": self.teamlead.authority_digest,
            "worker_id": self.worker_id,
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
            )
            if (
                package.workpackage_id != query.order.work_package_id
                or package.version != query.order.expected_version
                or re.fullmatch(r"dw-[0-9a-f]{32}", binding.worker_id) is None
                or binding.topic_digest != _digest({
                    "repo_id": query.order.repo_id, "workpackage": _workpackage_payload(package),
                })
                or binding.encode(query) != raw
            ):
                raise ValueError
            return binding
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise ValueError("invalid Worker assignment authorization") from error
