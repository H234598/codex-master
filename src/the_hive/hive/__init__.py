"""Typed, private Hive control-plane building blocks."""

from importlib import import_module as _import_module
from typing import TYPE_CHECKING

from the_hive.hive.types import (
    Clock,
    DispatchPriority,
    HiveValidationError,
    SystemClock,
    TaskComplexity,
)
from the_hive.hive.authority import (
    AuthorityContext,
    AuthorityDecision,
    AuthorityEngine,
    AuthorityError,
    AuthorityRequest,
    DelegationGrant,
)
from the_hive.hive.principals import (
    ExecutionBinding,
    Principal,
    PrincipalError,
    PrincipalRegistry,
    execution_binding_from_admission,
)
from the_hive.hive.repositories import (
    RepositoryBinding,
    RepositoryError,
    RepositoryRegistry,
    RepositoryValidation,
)
from the_hive.hive.state import HiveStateError, HiveStateStore
from the_hive.hive.events import HiveEventError, HiveEventStore
from the_hive.hive.messages import (
    AuthorizationEvidence,
    HiveMessage,
    HiveMessageError,
    PrincipalReference,
    record_child_report,
    validate_message,
)
from the_hive.hive.dispatch import (
    AssignmentIntent,
    GlobalRequest,
    GlobalRequestPlan,
    GlobalSagaExecutionContext,
    HiveDispatchError,
    QueenAssignmentExecutionContext,
    QueenAssignmentPlan,
    RepoDispatch,
    WorkPackage,
    cancel_global_request,
    execute_global_request,
    plan_global_request,
    plan_queen_assignment,
    plan_queen_assignment_from_selection,
    acknowledge_checkpoint,
    request_cooperative_pause,
    resume_paused_workpackage,
    retry_repo_dispatch,
    transition_dispatch,
    transition_request,
    transition_workpackage,
    transition_workpackage_from_report,
    transition_workpackage_at_checkpoint,
)
from the_hive.hive.decisions import (
    DecisionError,
    DecisionRecord,
    record_decision,
    supersede_decision,
    verify_decision_chain,
)
from the_hive.hive.memory import (
    MemoryEntry,
    MemoryError,
    promote_queen_memory_to_global,
    promote_teamlead_report,
)
from the_hive.hive.queue import QueueDecision, QueueError, WorkPriorityKey, WorkQueue
from the_hive.hive.admission import (
    ExecutionAdmission,
    HiveAdmissionError,
    create_assignment_admission,
)
from the_hive.hive.config import (
    AgentClassProfile,
    HiveConfig,
    HiveConfigError,
    load_agent_class_catalog,
    load_hive_config,
)
from the_hive.hive.source_input import HiveRuntimeError

if TYPE_CHECKING:
    from the_hive.hive.runtime import (
        GlobalPilotReadinessV1,
        HiveRuntime,
        HiveRuntimeEvidence,
        build_hive_runtime,
        enforced_pilot_gate,
        global_pilot_readiness_from_evidence,
        read_global_pilot_readiness,
        read_hive_runtime_evidence,
    )
    from the_hive.hive.status import (
        aggregate_godbee_status,
        aggregate_queen_status,
        aggregate_teamlead_status,
    )

# Low-level owners import this package before their individual modules.
# Load the composer and its status projections only when a caller uses them.
_RUNTIME_EXPORTS = (
    "HiveRuntime",
    "GlobalPilotReadinessV1",
    "HiveRuntimeEvidence",
    "build_hive_runtime",
    "enforced_pilot_gate",
    "global_pilot_readiness_from_evidence",
    "read_global_pilot_readiness",
    "read_hive_runtime_evidence",
)
_STATUS_EXPORTS = (
    "aggregate_godbee_status",
    "aggregate_queen_status",
    "aggregate_teamlead_status",
)


def __getattr__(name: str):
    if name in _RUNTIME_EXPORTS:
        return getattr(_import_module(".runtime", __name__), name)
    if name in _STATUS_EXPORTS:
        return getattr(_import_module(".status", __name__), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()).union(__all__))


__all__ = [
    "Clock",
    "DispatchPriority",
    "HiveValidationError",
    "SystemClock",
    "TaskComplexity",
    "AuthorityContext",
    "AuthorityDecision",
    "AuthorityEngine",
    "AuthorityError",
    "AuthorityRequest",
    "DelegationGrant",
    "ExecutionBinding",
    "execution_binding_from_admission",
    "Principal",
    "PrincipalError",
    "PrincipalRegistry",
    "RepositoryBinding",
    "RepositoryError",
    "RepositoryRegistry",
    "RepositoryValidation",
    "HiveStateError",
    "HiveStateStore",
    "HiveEventError",
    "HiveEventStore",
    "AuthorizationEvidence",
    "HiveMessage",
    "HiveMessageError",
    "PrincipalReference",
    "record_child_report",
    "validate_message",
    "AssignmentIntent",
    "GlobalRequest",
    "GlobalRequestPlan",
    "GlobalSagaExecutionContext",
    "HiveDispatchError",
    "QueenAssignmentExecutionContext",
    "QueenAssignmentPlan",
    "RepoDispatch",
    "WorkPackage",
    "cancel_global_request",
    "execute_global_request",
    "plan_global_request",
    "plan_queen_assignment",
    "plan_queen_assignment_from_selection",
    "acknowledge_checkpoint",
    "request_cooperative_pause",
    "resume_paused_workpackage",
    "retry_repo_dispatch",
    "transition_dispatch",
    "transition_request",
    "transition_workpackage",
    "transition_workpackage_from_report",
    "transition_workpackage_at_checkpoint",
    "DecisionError",
    "DecisionRecord",
    "record_decision",
    "supersede_decision",
    "verify_decision_chain",
    "MemoryEntry",
    "MemoryError",
    "promote_queen_memory_to_global",
    "promote_teamlead_report",
    "QueueDecision",
    "QueueError",
    "WorkPriorityKey",
    "WorkQueue",
    "ExecutionAdmission",
    "HiveAdmissionError",
    "create_assignment_admission",
    "AgentClassProfile",
    "HiveConfig",
    "HiveConfigError",
    "load_agent_class_catalog",
    "load_hive_config",
    "HiveRuntime",
    "GlobalPilotReadinessV1",
    "HiveRuntimeError",
    "HiveRuntimeEvidence",
    "build_hive_runtime",
    "enforced_pilot_gate",
    "global_pilot_readiness_from_evidence",
    "read_global_pilot_readiness",
    "read_hive_runtime_evidence",
    "aggregate_godbee_status",
    "aggregate_queen_status",
    "aggregate_teamlead_status",
]
