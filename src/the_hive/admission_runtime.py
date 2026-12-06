"""Runtime boundary for authoritative execution admission.

The selection service deliberately knows nothing about the server's provider,
lease, process, or repository state.  This module is the narrow adapter
contract between both layers.  Every gate must return typed, data-sparse
evidence; a missing gate, malformed result, stale admission, or callback
failure denies execution.  The adapter never performs a mutation itself.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock, Thread
import secrets
from typing import Protocol

from the_hive.admission import AdmissionRecord, AdmissionState
from the_hive.admission_journal import CompletionJournal, CompletionJournalError
from the_hive.dynamic_pool import exact_pool_authority_revalidation
from the_hive.usage_snapshot import PoolAuthorityV2, UsageEvidenceV2, current_account_quota


ADMISSION_RUNTIME_GATES = (
    "authority",
    "repository",
    "scope",
    "account",
    "model",
    "usage",
    "lease",
    "process",
    "auth",
    "config",
)
MAX_REASON_LENGTH = 96
MAX_OPERATION_LENGTH = 128
_EXECUTION: ContextVar[tuple[ServerAdmissionRuntime, AdmissionRecord] | None] = (
    ContextVar("native_original_execution", default=None)
)
_NATIVE_RUNTIMES: set[ServerAdmissionRuntime] = set()
_NATIVE_RUNTIME_LOCK = RLock()


def _has_exact_native_hook_trace(runs: object, delegated: object, call_id: str) -> bool:
    # The authenticated approved executable is the source of the hook outcome.
    # This reference only binds that outcome to a call. It grants no effects.
    if (type(runs) is not list or type(delegated) is not list
            or not 1 <= len(runs) <= 64 or len(delegated) != 1
            or any(type(run) is not str or not 1 <= len(run) <= 8192 for run in runs)
            or len(set(runs)) != len(runs)
            or type(delegated[0]) is not str or delegated[0] not in runs
            or any(not run.endswith(":" + call_id) for run in runs)):
        return False
    scope, separator, handler = delegated[0].removesuffix(":" + call_id).partition(":")
    if not separator or scope != "pre-tool-use":
        return False
    order, separator, path = handler.partition(":")
    return (bool(separator) and 1 <= len(order) <= 20 and order.isascii() and order.isdigit()
            and path.startswith("/") and path.endswith("/hooks/hooks.json") and path.isprintable()
            and all(part not in {"", ".", ".."} for part in path[1:].split("/")))


def collect_native_originals_on_owner_thread() -> None:
    """Collect completed loans only on their issuer, including dispatcher wakes."""
    import os
    import threading
    from the_hive.native_original import collect_unclaimed_originals

    collect_unclaimed_originals()

    with _NATIVE_RUNTIME_LOCK:
        runtimes = tuple(_NATIVE_RUNTIMES)
    for runtime in runtimes:
        with runtime._lock:
            sources = tuple(runtime._native_sources.items())
        for pid, (original, _admission, lease, resources) in sources:
            loans = tuple(loan for loan in resources._native_loans
                          if resources._native_originals.get(id(loan)) is original)
            if any(loan.started and not loan.finished for loan in loans):
                continue
            if any(loan.pid != os.getpid() or loan.owner_thread is not threading.current_thread()
                   for loan in loans):
                continue
            if resources._native_collection_failed:
                continue
            try:
                if not original._closed:
                    if not original.family_ended():
                        continue
                    from the_hive.server import _RESOURCE_GATE_RUNTIME, _end_original_native_family
                    with resources:
                        token = _RESOURCE_GATE_RUNTIME.set(resources)
                        try:
                            _end_original_native_family(original, lease, original._instance)
                            original.close_after_end(admission_owner=True)
                        finally:
                            _RESOURCE_GATE_RUNTIME.reset(token)
                binding_id = getattr(runtime, "_native_execution_bindings", {}).get(pid)
                if binding_id is not None:
                    registry = getattr(runtime, "_principal_registry", None)
                    if registry is None:
                        continue
                    registry.release_execution(binding_id)
                resources.collect_native_finished()
                unloaned = getattr(runtime, "_native_unloaned_sources", set())
                if pid in unloaned:
                    if not loans:
                        resources.release_native()
                    unloaned.discard(pid)
            except Exception:
                # A failed return remains held; do not retry unclear releases
                # or block an unrelated freshly admitted owner operation.
                continue
            with runtime._lock:
                runtime._native_sources.pop(pid, None)
                getattr(runtime, "_native_execution_bindings", {}).pop(pid, None)
                for key, instance in tuple(runtime._native_targets.items()):
                    if instance == original._instance:
                        runtime._native_targets.pop(key)
        with runtime._lock, _NATIVE_RUNTIME_LOCK:
            if not runtime._native_sources:
                _NATIVE_RUNTIMES.discard(runtime)


def current_native_execution() -> tuple[ServerAdmissionRuntime, AdmissionRecord]:
    """Borrow the actual executing owner, never reconstruct one from wire claims."""
    current = _EXECUTION.get()
    if current is None:
        raise AdmissionRuntimeError("native_original_execution_unavailable")
    return current


class AdmissionRuntimeError(RuntimeError):
    """Raised when the runtime adapter cannot authorize or execute safely."""


@dataclass(frozen=True, slots=True)
class RuntimeGateDecision:
    """Bounded public evidence from one authoritative gate."""

    allowed: bool
    reason_code: str

    def __post_init__(self) -> None:
        if not isinstance(self.allowed, bool):
            raise AdmissionRuntimeError("invalid_runtime_gate_decision")
        if (
            not isinstance(self.reason_code, str)
            or not 1 <= len(self.reason_code) <= MAX_REASON_LENGTH
            or any(
                not (char.isalnum() or char in {"_", "-"}) for char in self.reason_code
            )
        ):
            raise AdmissionRuntimeError("invalid_runtime_gate_decision")

    def public(self) -> dict[str, object]:
        return {"allowed": self.allowed, "reason_code": self.reason_code}


class AdmissionGate(Protocol):
    def __call__(self, admission: AdmissionRecord) -> RuntimeGateDecision:
        """Return fresh, typed evidence for one admission gate."""


class AdmissionExecutor(Protocol):
    def __call__(
        self, admission: AdmissionRecord, operation: str
    ) -> Mapping[str, object]:
        """Invoke an existing low-level operation after all gates pass."""


class CompletionEvidence(Protocol):
    def __call__(self, admission: AdmissionRecord) -> bool:
        """Return positive evidence that a crashed operation completed."""


class ServerAdmissionRuntime:
    """Fail-closed adapter used by the server-facing SelectionService.

    The gate mapping is intentionally explicit.  In particular, callers must
    provide the authority, repository, scope, and resource bindings from the
    Hive/Work runtime; those facts cannot be inferred from an agent id or a
    prompt.  Successful revalidation is single-use for one admission revision,
    which prevents a direct executor call from replaying an older decision.
    """

    def __init__(
        self,
        gates: Mapping[str, AdmissionGate | None],
        *,
        execute: AdmissionExecutor | None = None,
        execution_completed: CompletionEvidence | None = None,
        completion_journal: CompletionJournal | None = None,
        principal_registry: object | None = None,
        native_hive_runtime: object | None = None,
        native_authority_owner: object | None = None,
        native_repository_owner: object | None = None,
        pool_authority_reader: Callable[[], UsageEvidenceV2],
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(gates, Mapping):
            raise AdmissionRuntimeError("invalid_runtime_gates")
        unknown = set(gates) - set(ADMISSION_RUNTIME_GATES)
        if unknown:
            raise AdmissionRuntimeError("unknown_runtime_gate")
        if execute is not None and not callable(execute):
            raise AdmissionRuntimeError("invalid_runtime_executor")
        if execution_completed is not None and not callable(execution_completed):
            raise AdmissionRuntimeError("invalid_completion_evidence")
        if completion_journal is not None and (
            not callable(getattr(completion_journal, "record_started", None))
            or not callable(getattr(completion_journal, "record_completed", None))
            or not callable(getattr(completion_journal, "execution_completed", None))
        ):
            raise AdmissionRuntimeError("invalid_completion_journal")
        if completion_journal is not None and execution_completed is not None:
            raise AdmissionRuntimeError("ambiguous_completion_evidence")
        if not callable(pool_authority_reader):
            raise AdmissionRuntimeError("invalid_pool_authority_reader")
        self._gates = dict(gates)
        self._execute = execute
        self._execution_completed = execution_completed
        self._completion_journal = completion_journal
        if principal_registry is not None:
            from the_hive.hive.principals import PrincipalRegistry

            if type(principal_registry) is not PrincipalRegistry:
                raise AdmissionRuntimeError("invalid_principal_registry")
        if native_hive_runtime is not None:
            from the_hive.server import HiveRuntime

            if (type(native_hive_runtime) is not HiveRuntime
                    or native_hive_runtime.principals is not principal_registry):
                raise AdmissionRuntimeError("invalid_native_hive_runtime")
            if (native_authority_owner is not None
                    and native_hive_runtime.authority is not native_authority_owner):
                raise AdmissionRuntimeError("invalid_native_authority_owner")
            if (native_repository_owner is not None
                    and native_hive_runtime.repositories is not native_repository_owner):
                raise AdmissionRuntimeError("invalid_native_repository_owner")
        self._principal_registry = principal_registry
        self._native_hive_runtime = native_hive_runtime
        self._native_authority_owner = native_authority_owner
        self._native_repository_owner = native_repository_owner
        self._native_execution_bindings: dict[int, str] = {}
        self._pool_authority_reader = pool_authority_reader
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._lock = RLock()
        self._revalidated: dict[str, int] = {}
        self._last_failure: RuntimeGateDecision | None = None
        self._native_sources: dict[int, object] = {}
        self._native_targets: dict[tuple[str, str], str] = {}
        self._native_reserving: set[int] = set()
        self._native_unloaned_sources: set[int] = set()

    def bind_native_principal_owner(self, hive_runtime: object) -> None:
        """Bind only the principal owner from the executing HiveRuntime."""
        from the_hive.hive.principals import PrincipalRegistry
        from the_hive.server import HiveRuntime

        if type(hive_runtime) is not HiveRuntime:
            raise AdmissionRuntimeError("native_hive_runtime_unavailable")
        registry = hive_runtime.principals
        if type(registry) is not PrincipalRegistry:
            raise AdmissionRuntimeError("native_principal_registry_unavailable")
        authority_owner = getattr(self, "_native_authority_owner", None)
        repository_owner = getattr(self, "_native_repository_owner", None)
        if (authority_owner is not None
                and hive_runtime.authority is not authority_owner):
            raise AdmissionRuntimeError("native_hive_runtime_conflict")
        if (repository_owner is not None
                and hive_runtime.repositories is not repository_owner):
            raise AdmissionRuntimeError("native_hive_runtime_conflict")
        with self._lock:
            current_runtime = getattr(self, "_native_hive_runtime", None)
            if current_runtime is not None and current_runtime is not hive_runtime:
                raise AdmissionRuntimeError("native_hive_runtime_conflict")
            current_registry = self._principal_registry
            if current_registry is not None and current_registry is not registry:
                raise AdmissionRuntimeError("native_principal_registry_conflict")
            self._native_hive_runtime = hive_runtime
            self._principal_registry = registry

    def revalidate(self, admission: AdmissionRecord) -> bool:
        """Run every gate in a fixed order and remember one successful revision."""

        if not isinstance(admission, AdmissionRecord):
            return self._deny("invalid_admission")
        if admission.state is not AdmissionState.REVALIDATING:
            return self._deny("invalid_admission_state")
        try:
            now = self._now()
            if (
                not isinstance(now, datetime)
                or now.tzinfo is None
                or admission.is_expired(now)
            ):
                return self._deny("admission_expired")
        except (TypeError, ValueError, OverflowError):
            return self._deny("runtime_clock_unavailable")

        for name in ADMISSION_RUNTIME_GATES:
            gate = self._gates.get(name)
            if not callable(gate):
                return self._deny(f"missing_{name}_gate")
            try:
                decision = gate(admission)
            except Exception:
                return self._deny(f"{name}_gate_unavailable")
            if not isinstance(decision, RuntimeGateDecision):
                return self._deny("invalid_runtime_gate_decision")
            if not decision.allowed:
                return self._deny(decision.reason_code)

        with self._lock:
            self._revalidated[admission.admission_id] = admission.revision
            self._last_failure = None
        return True

    def revalidate_before_begin_execution(self, admission: AdmissionRecord) -> bool:
        """Freshly check the reserved dynamic identity immediately before execution."""

        if (
            not isinstance(admission, AdmissionRecord)
            or admission.state is not AdmissionState.ADMITTED
        ):
            return self._deny("invalid_admission_state")
        return self._revalidate_pool_authority(admission)

    def execute(
        self, admission: AdmissionRecord, operation: str
    ) -> Mapping[str, object]:
        """Consume a successful revalidation and call the injected executor once."""

        if not isinstance(admission, AdmissionRecord):
            raise AdmissionRuntimeError("invalid_admission")
        if admission.state is not AdmissionState.EXECUTING:
            raise AdmissionRuntimeError("invalid_admission_state")
        if (
            not isinstance(operation, str)
            or not 1 <= len(operation) <= MAX_OPERATION_LENGTH
            or any(ord(char) < 32 for char in operation)
        ):
            raise AdmissionRuntimeError("invalid_runtime_operation")
        with self._lock:
            revalidated_revision = self._revalidated.get(admission.admission_id)
            if (
                revalidated_revision is None
                or admission.revision <= revalidated_revision
            ):
                raise AdmissionRuntimeError("runtime_not_revalidated")
        if self._completion_journal is not None:
            try:
                self._completion_journal.record_started(admission, operation)
            except (
                CompletionJournalError,
                OSError,
                RuntimeError,
                TypeError,
                ValueError,
            ) as exc:
                raise AdmissionRuntimeError("completion_journal_unavailable") from exc
        with self._lock:
            if self._revalidated.get(admission.admission_id) != revalidated_revision:
                raise AdmissionRuntimeError("runtime_not_revalidated")
            del self._revalidated[admission.admission_id]
        if not self._revalidate_pool_authority(admission):
            raise AdmissionRuntimeError("pool_authority_revalidation_denied")
        if not callable(self._execute):
            raise AdmissionRuntimeError("runtime_execution_unavailable")
        token = _EXECUTION.set((self, admission))
        try:
            result = self._execute(admission, operation)
        finally:
            _EXECUTION.reset(token)
        if not isinstance(result, Mapping):
            raise AdmissionRuntimeError("runtime_result_invalid")
        if self._completion_journal is not None:
            try:
                self._completion_journal.record_completed(admission, operation, result)
            except (
                CompletionJournalError,
                OSError,
                RuntimeError,
                TypeError,
                ValueError,
            ) as exc:
                raise AdmissionRuntimeError("completion_journal_unavailable") from exc
        return dict(result)

    def execution_completed(self, admission: AdmissionRecord) -> bool:
        """Read only positive completion evidence; unknown means incomplete."""

        if self._completion_journal is not None:
            try:
                return self._completion_journal.execution_completed(admission) is True
            except (
                CompletionJournalError,
                OSError,
                RuntimeError,
                TypeError,
                ValueError,
            ):
                return False
        if not callable(self._execution_completed):
            return False
        try:
            result = self._execution_completed(admission)
        except Exception:
            return False
        return result is True

    def last_failure(self) -> dict[str, object] | None:
        """Return only the last bounded gate reason for local diagnostics."""

        with self._lock:
            return None if self._last_failure is None else self._last_failure.public()

    def serve_native_admission(self, connection: object) -> None:
        """Consume the unbound legacy Unix stream and always deny it.

        A connected socket, its SO_PEERCRED values, and wire claims are not
        an original-process, ELF, lease, or project binding. This entry never
        calls revalidate(), execute(), the completion journal, or a context
        factory. The separate v2 path starts with the G5-held original handle
        and enters through ``adopt_native_original``. The caller transfers
        this legacy connection; it is closed on every outcome. No listener or
        runtime activation is installed here.
        """
        from the_hive.native_admission_wire import deny_unbound_native_connection

        deny_unbound_native_connection(connection)

    def adopt_native_original(self, original: object, admission: AdmissionRecord,
                              *, lease: object, resources: object,
                              lifecycle: object, reference_id: str,
                              producer: tuple[str, Path] | None = None,
                              auth_sha256: str | None = None,
                              write_roots: tuple[tuple[str, int, int, str], ...] | None = None) -> None:
        """Retain originals acquired by the actual G5 launch inside execute().

        The source does not issue a context. This runtime revalidates its own
        admission and exclusively reserves each effect. An ambiguous failure
        keeps its reservations and original handles until kernel family end.
        """
        from the_hive.native_original import NativeOriginal, native_original_hello_reply
        from the_hive.worktree_lifecycle import UseLease
        from the_hive.server import ResourceGateRuntime, _RESOURCE_GATE_RUNTIME
        from the_hive.native_owner_dispatch import current_native_owner
        from the_hive.hive.principals import (
            PrincipalError,
            execution_binding_from_admission,
        )
        import os

        dispatcher = current_native_owner()
        current = current_native_execution()
        if current[0] is not self or current[1] is not admission:
            raise AdmissionRuntimeError("native_execution_owner_mismatch")
        if (type(original) is not NativeOriginal or original._closed or original._claimed
                or type(lease) is not UseLease
                or lease.runtime_scope is None
                or lease.principal_id != admission.principal_id
                or not isinstance(reference_id, str) or not reference_id):
            raise AdmissionRuntimeError("native_original_lease_unavailable")
        if (
            admission.state is not AdmissionState.EXECUTING
            or not isinstance(admission.lease_context.lease_id, str)
        ):
            raise AdmissionRuntimeError("native_execution_registration_unavailable")
        if (type(resources) is not ResourceGateRuntime
                or _RESOURCE_GATE_RUNTIME.get() is not resources):
            raise AdmissionRuntimeError("native_original_resources_unavailable")
        # The managed assignment composer may not have received the G5 runtime
        # when it built this adapter. At the actual native start boundary use
        # the already-held ResourceGateRuntime's real HiveRuntime owner; never
        # synthesize a principal registry from admission fields.
        if self._principal_registry is None:
            self.bind_native_principal_owner(resources.hive_runtime)
        if self._principal_registry is None:
            raise AdmissionRuntimeError("native_execution_registration_unavailable")
        project = os.fstat(original.project)
        if (project.st_dev, project.st_ino) != (lease.binding.device, lease.binding.inode):
            raise AdmissionRuntimeError("native_original_project_lease_mismatch")
        scope = os.fstat(original.scope)
        if ((scope.st_dev, scope.st_ino) != (lease.runtime_scope.device, lease.runtime_scope.inode)
                or original.control_group != lease.runtime_scope.control_group):
            raise AdmissionRuntimeError("native_original_scope_lease_mismatch")
        try:
            now = int(datetime.now(timezone.utc).timestamp())
            lease = lifecycle.bind_native_original_runtime(lease, original, now=now)
            association = lifecycle.associate_native_tracked_use(
                lease, reference_id=reference_id, now=now
            )
        except Exception as exc:
            raise AdmissionRuntimeError("native_execution_join_denied") from exc
        with self._lock:
            reservations = getattr(self, "_native_reserving", None)
            if reservations is None:
                reservations = self._native_reserving = set()
            if original.pid in self._native_sources or original.pid in reservations:
                raise AdmissionRuntimeError("native_original_rebound")
            reservations.add(original.pid)
        binding_id = "native-" + secrets.token_hex(24)
        try:
            execution_binding = execution_binding_from_admission(
                binding_id=binding_id, admission=admission
            )
        except (PrincipalError, TypeError, ValueError) as exc:
            with self._lock:
                reservations.discard(original.pid)
            raise AdmissionRuntimeError("native_execution_registration_denied") from exc
        try:
            lifecycle.bind_native_admission(
                lease,
                reference_id=reference_id,
                admission_id=admission.admission_id,
                admission_revision=admission.revision,
                agent_lease_id=admission.lease_context.lease_id,
                execution_binding_id=binding_id,
                expected_revision=association.revision,
                now=now,
            )
        except Exception as exc:
            with self._lock:
                reservations.discard(original.pid)
            raise AdmissionRuntimeError("native_execution_join_denied") from exc
        with self._lock:
            try:
                resources.retain_native()
                try:
                    original.claim_by_admission_owner()
                except BaseException:
                    resources.release_native()
                    raise
                self._native_sources[original.pid] = (original, admission, lease, resources)
                unloaned = getattr(self, "_native_unloaned_sources", None)
                if unloaned is None:
                    unloaned = self._native_unloaned_sources = set()
                unloaned.add(original.pid)
            finally:
                reservations.discard(original.pid)
        with _NATIVE_RUNTIME_LOCK:
            _NATIVE_RUNTIMES.add(self)
        try:
            self._principal_registry.bind_execution(execution_binding)
        except Exception as exc:
            # Keep the original and resource hold discoverable until positive
            # family end even when admission binding itself is denied.
            try:
                original.connection.close()
            except Exception:
                pass
            raise AdmissionRuntimeError("native_execution_registration_denied") from exc
        with self._lock:
            self._native_execution_bindings[original.pid] = binding_id
        try:
            loan = resources.native_execution_borrow(admission.repo_id, original, lease.binding)
        except Exception:
            # The owner collector polls pidfd/cgroup evidence later. Retain the
            # original, binding and resource hold while family end is unclear.
            try:
                original.connection.close()
            except Exception:
                pass
            raise
        with self._lock:
            getattr(self, "_native_unloaned_sources", set()).discard(original.pid)
        # Never report execute() success before the ELF/bootstrap handshake.
        instance = secrets.token_hex(32)
        original._instance = instance
        worker = None
        wait_errors = []
        def return_on_owner():
            if worker is not None and worker.ident is not None:
                worker.join()
            # A worker that could not start has no run() finally. It still
            # cannot release the original resources before kernel family end.
            collect_native_originals_on_owner_thread()
            with self._lock:
                if original.pid in self._native_sources:
                    error = AdmissionRuntimeError("native_original_return_incomplete")
                    if wait_errors:
                        raise error from wait_errors[0]
                    raise error

        completed = dispatcher.register(return_on_owner)

        def revalidate_resume() -> None:
            # Use the launch's own run and directory with fresh storage handles.
            # The worker must not borrow the launch's closed StorageAccess.
            runtime = resources.hive_runtime
            if producer is None or runtime is None or runtime.state is not lifecycle._state:
                raise AdmissionRuntimeError("native_resume_temporary_producer_unavailable")
            run_id, directory = producer
            runtime.config.revalidate_digest()
            registry = runtime.repositories
            common = registry.get(admission.repo_id).common_git_identity
            if common is None:
                raise AdmissionRuntimeError("native_resume_temporary_producer_unavailable")
            with registry.storage_access(
                admission.repo_id,
                common_git_identity=common.key,
                expected_generation=registry.storage_generation,
            ) as access:
                lifecycle.revalidate_temporary_producer(
                    lease,
                    registry,
                    access=access,
                    project_id=admission.repo_id,
                    run_id=run_id,
                    producer_path=directory,
                    native_association=association,
                )

        def run():
            try:
                with loan.run():
                    self._serve_native_original(
                        original, admission, lease, resources, instance, revalidate_resume
                    )
            except BaseException:
                # No new permission after an origin/borrow failure. Keep the
                # original owner references; a foreign thread cannot collect.
                original.connection.close()
            finally:
                try:
                    if not original._closed:
                        original.wait_family_end()
                except BaseException as error:
                    wait_errors.append(error)
                finally:
                    # run() has exited, including validation and error paths.
                    completed()
        try:
            registrar = getattr(dispatcher, "registrar", None)
            hello_reply = native_original_hello_reply(
                instance, hook_manifest=registrar.hook_manifest if registrar is not None else None,
                auth_sha256=auth_sha256, write_roots=write_roots,
            )
            worker = Thread(target=run, name="hive-native-original", daemon=True)
            loan.bind_worker(worker)
            # Root must bind this exact, still-held original before it can
            # reach the managed client's bootstrap on the control descriptor.
            dispatcher.confirm_native_launch(original)
            original.release_exec()
            hello = original.read(initial_timeout=5.0)
            if hello != {"version": 2, "sequence": 0, "phase": "hello"}:
                raise AdmissionRuntimeError("native_original_hello")
            original.write(hello_reply)
        except BaseException:
            original.connection.close()
            try:
                if worker is None:
                    completed()
                else:
                    worker.start()
            except BaseException:
                completed()
            raise
        try:
            worker.start()
        except BaseException:
            original.connection.close()
            completed()
            raise

    def _native_revalidate(self, admission: AdmissionRecord) -> None:
        # execute() consumed the bounded start reservation before adoption.
        # Its immutable deadline is not the lifetime of this authenticated
        # family. Every operation still obtains fresh authority from the
        # original gates below; none of their expiry or revocation is cached.
        now = self._now()
        if (not isinstance(admission, AdmissionRecord)
                or admission.state is not AdmissionState.EXECUTING):
            raise AdmissionRuntimeError("native_admission_not_executing")
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise AdmissionRuntimeError("native_admission_time_invalid")
        for name in ADMISSION_RUNTIME_GATES:
            # NativeOriginal.read verified the original process, ELF, socket
            # and scope. The legacy pane-based process gate is inapplicable.
            if name == "process":
                continue
            gate = self._gates.get(name)
            decision = gate(admission) if callable(gate) else None
            if type(decision) is not RuntimeGateDecision or not decision.allowed:
                raise AdmissionRuntimeError("native_" + name + "_denied")
        if not self._revalidate_pool_authority(admission):
            raise AdmissionRuntimeError("native_pool_denied")

    def _serve_native_original(self, original, admission, lease, resources, instance: str,
                               revalidate_resume: Callable[[], None]) -> None:
        from the_hive.native_original import (
            NativeBindingError, encode_native_frame, native_loaded_view_fingerprints,
        )
        from the_hive.native_registry import NATIVE_EARLY_EFFECT_OPERATIONS, NATIVE_SPAWN_TOOL_NAMES
        import os
        import uuid

        sequence = 1
        root_thread = None
        generations: dict[int, object] = {}
        invocations: dict[tuple[str, str, str], dict[str, object]] = {}
        try:
            while True:
                request = original.read()
                if (type(request.get("version")) is not int or request["version"] != 2
                        or type(request.get("sequence")) is not int
                        or request["sequence"] != sequence
                        or request.get("instance") != instance):
                    raise NativeBindingError("native_replay_or_instance")
                sequence += 1
                if request.get("phase") == "bind_root":
                    root = request.get("thread_id")
                    if (sequence != 2 or set(request) != {
                            "version", "sequence", "instance", "phase", "thread_id"}
                            or type(root) is not str or str(uuid.UUID(root)) != root):
                        raise NativeBindingError("native_root_thread_binding")
                    original.verify_running()
                    root_thread = root
                    original.write({
                        "version": 2, "sequence": request["sequence"], "instance": instance,
                        "phase": "bind_root", "allowed": True, "request": request, "reservation": None,
                    })
                    continue
                if root_thread is None:
                    raise NativeBindingError("native_root_thread_unbound")
                expected = {"version", "sequence", "instance", "phase", "generation",
                            "tool_use_id", "thread_id", "turn_id", "view", "target", "reservation"}
                if set(request) != expected:
                    raise NativeBindingError("native_fields")
                phase, generation, view = request["phase"], request["generation"], request["view"]
                key = (request["thread_id"], request["turn_id"], request["tool_use_id"])
                if (any(type(part) is not str or not 1 <= len(part) <= 128 for part in key)
                        or type(generation) is not int or generation <= 0
                        or type(view) is not dict):
                    raise NativeBindingError("native_invocation")
                if set(view) != {"model", "project", "provider_id", "provider_base_url", "executor",
                        "hook_runs", "delegated_hook_runs", "session_environment_sha256",
                        "loaded_executors_sha256", "original_tool", "original_input",
                        "reasoning_effort", "routes", "executor_view"}:
                    raise NativeBindingError("native_loaded_view_fields")
                runs, delegated = view["hook_runs"], view["delegated_hook_runs"]
                if (not _has_exact_native_hook_trace(runs, delegated, key[2])
                        or type(view["executor_view"]) is not dict or not view["executor_view"]):
                    raise NativeBindingError("native_loaded_runs_unresolved")
                if str(uuid.UUID(key[0])) != key[0]:
                    raise NativeBindingError("native_thread_uuid")
                if any(not all(char.isascii() and (char.isalnum() or char in "_.:-")
                               for char in part) for part in key[1:]):
                    raise NativeBindingError("native_invocation_characters")
                if len(generations) > 4096 or len(invocations) > 4096:
                    raise NativeBindingError("native_connection_budget")
                loaded = (view.get("loaded_executors_sha256"),
                          view.get("session_environment_sha256"))
                if (loaded != native_loaded_view_fingerprints(view)
                        or generation in generations and generations[generation] != loaded):
                    raise NativeBindingError("native_generation_changed")
                if phase not in ("preflight", "reserve", "commit"):
                    raise NativeBindingError("native_phase")
                # The reply echoes the request and ASCII-escapes non-ASCII text.
                # Check that it fits before reserving or committing any target.
                # The reserve owner issues exactly 64 lowercase hex characters.
                reply = {"version": 2, "sequence": request["sequence"], "instance": instance,
                         "phase": phase, "allowed": True, "request": request,
                         "reservation": ("0" * 64 if phase == "reserve" else request["reservation"])}
                encode_native_frame(reply)
                generations[generation] = loaded
                if phase == "preflight":
                    if (key in invocations or request["target"] is not None
                            or request["reservation"] is not None):
                        raise NativeBindingError("native_invocation_replay")
                    if (view.get("model") != admission.resource.model_id
                            or view.get("executor") != "local"
                            or view.get("provider_id") != "openai"
                            or view.get("provider_base_url") not in {None, "https://api.openai.com/v1"}
                            or type(view.get("hook_runs")) is not list):
                        raise NativeBindingError("native_view_unresolved")
                    project = os.stat(view["project"], follow_symlinks=False)
                    held = os.fstat(original.project)
                    if (project.st_dev, project.st_ino) != (held.st_dev, held.st_ino):
                        raise NativeBindingError("native_project_changed")
                    from the_hive.server import _RESOURCE_GATE_RUNTIME
                    with resources:
                        token = _RESOURCE_GATE_RUNTIME.set(resources)
                        try:
                            self._native_revalidate(admission)
                        finally:
                            _RESOURCE_GATE_RUNTIME.reset(token)
                    invocations[key] = {"generation": generation, "view": view,
                                        "reservation": None, "effect_targets": set()}
                    reservation = None
                elif phase == "reserve":
                    invocation = invocations.get(key)
                    target = request["target"]
                    if (invocation is None or invocation["generation"] != generation
                            or invocation["view"] != view
                            or (invocation["reservation"] is not None
                                and not invocation.get("committed", False))
                            or request["reservation"] is not None
                            or type(target) is not dict
                            or set(target) != {"operation", "thread_id", "agent_path", "effective_environment", "executor_view"}
                            or target["operation"] not in {"spawn", "resume", "reload", *NATIVE_EARLY_EFFECT_OPERATIONS}
                            or type(target["thread_id"]) is not str):
                        raise NativeBindingError("native_target_unbound")
                    if str(uuid.UUID(target["thread_id"])) != target["thread_id"]:
                        raise NativeBindingError("native_target_uuid")
                    if (target["operation"] == "spawn"
                            and (view["original_tool"] not in NATIVE_SPAWN_TOOL_NAMES
                                 or target["thread_id"] in {key[0], root_thread})):
                        raise NativeBindingError("native_spawn_original_unbound")
                    if target["operation"] == "resume":
                        args = view["original_input"]
                        selected = args.get("id") if type(args) is dict else None
                        try:
                            requested_thread = str(uuid.UUID(selected)) if type(selected) is str else None
                        except ValueError:
                            requested_thread = None
                        if (view["original_tool"] not in {"resume_agent", "multi_agent_v1__resume_agent"}
                                or requested_thread != target["thread_id"]
                                or target["thread_id"] in {key[0], root_thread}):
                            raise NativeBindingError("native_resume_original_unbound")
                    path = target["agent_path"]
                    if path is not None and (type(path) is not str or len(path) > 4096
                            or not path.startswith("/") or any(ord(char) < 32 for char in path)
                            or path != "/" and any(part in {"", ".", ".."} for part in path[1:].split("/"))):
                        raise NativeBindingError("native_target_path")
                    ancillary = target["operation"] in NATIVE_EARLY_EFFECT_OPERATIONS
                    effect_key = (target["operation"] if ancillary else "agent", target["thread_id"])
                    if (effect_key in invocation["effect_targets"]
                            or len(invocation["effect_targets"]) >= 64):
                        raise NativeBindingError("native_effect_replay_or_budget")
                    invocation["effect_targets"].add(effect_key)
                    # Exclusivity is held by the existing admission owner, not
                    # the producer. No TTL or tool-turn end releases this set.
                    target_key = (admission.repo_id, target["thread_id"])
                    with self._lock:
                        if target_key in self._native_targets:
                            raise NativeBindingError("native_target_reserved")
                        self._native_targets[target_key] = instance
                        invocation["target_key"] = target_key
                    from the_hive.server import (
                        _RESOURCE_GATE_RUNTIME, _authorize_original_early_effect,
                        _reserve_original_native_effect,
                    )
                    # Acquire a fresh owner entry on this thread. Never copy a
                    # caller's stale lock-prefix/contextvars into a worker.
                    with resources:
                        token = _RESOURCE_GATE_RUNTIME.set(resources)
                        try:
                            self._native_revalidate(admission)
                            original.verify_running()
                            if ancillary:
                                _authorize_original_early_effect(original, lease, target, view, instance,
                                                                 root_thread, key[0], revalidate_resume)
                                reservation = secrets.token_hex(32)
                            else:
                                reservation = _reserve_original_native_effect(
                                    original, lease, target, view, instance, revalidate_resume,
                                    root_thread=root_thread, invoking_thread=key[0])
                        finally:
                            _RESOURCE_GATE_RUNTIME.reset(token)
                    invocation["reservation"] = reservation
                    invocation["target"] = target
                    invocation["committed"] = False
                elif phase == "commit":
                    invocation = invocations.get(key)
                    if (invocation is None or invocation.get("committed") is not False
                            or invocation["generation"] != generation or invocation["view"] != view
                            or invocation.get("target") != request["target"]
                            or invocation["reservation"] != request["reservation"]):
                        raise NativeBindingError("native_commit_replay")
                    from the_hive.server import (
                        _RESOURCE_GATE_RUNTIME, _authorize_original_early_effect,
                        _commit_original_native_effect,
                    )
                    reservation = invocation["reservation"]
                    with self._lock:
                        if self._native_targets.get(invocation["target_key"]) != instance:
                            raise NativeBindingError("native_commit_target_owner_mismatch")
                    with resources:
                        token = _RESOURCE_GATE_RUNTIME.set(resources)
                        try:
                            self._native_revalidate(admission)
                            target = request["target"]
                            if target["operation"] in NATIVE_EARLY_EFFECT_OPERATIONS:
                                _authorize_original_early_effect(original, lease, target, view, instance,
                                                                 root_thread, key[0], revalidate_resume)
                            else:
                                _commit_original_native_effect(original, lease, target, instance, reservation)
                        finally:
                            _RESOURCE_GATE_RUNTIME.reset(token)
                    invocation["committed"] = True
                    with self._lock:
                        self._native_targets.pop(invocation["target_key"], None)
                reply["reservation"] = reservation
                original.write(reply)
        except (Exception,):
            # A transport/policy failure has no positive reply and no release.
            pass
        finally:
            # The dispatcher waits for family end and returns the loan. The
            # issuing owner alone retires the scope and releases the handles.
            original.connection.close()

    def _deny(self, reason_code: str) -> bool:
        try:
            decision = RuntimeGateDecision(False, reason_code)
        except AdmissionRuntimeError:
            decision = RuntimeGateDecision(False, "runtime_gate_denied")
        with self._lock:
            self._last_failure = decision
        return False

    def _revalidate_pool_authority(self, admission: AdmissionRecord) -> bool:
        binding = admission.resource.account_pool_binding
        if binding is None:
            return True
        try:
            evidence = self._pool_authority_reader()
            if type(evidence) is UsageEvidenceV2 and evidence.status == "partial":
                allowed = False
                observed = self._now()
                if (
                    isinstance(observed, datetime)
                    and observed.utcoffset() is not None
                    and type(evidence.pool_authorities) is tuple
                    and current_account_quota(
                        evidence, account_id=binding.account_id,
                        now=observed.astimezone(timezone.utc),
                    ) is not None
                ):
                    matches = tuple(
                        item for item in evidence.pool_authorities
                        if type(item) is PoolAuthorityV2
                        and item.account_id == binding.account_id
                        and item.pool_id == binding.pool_id
                        and item.provider == binding.authority_provider
                    )
                    allowed = len(matches) == 1 and matches[0].hive_available is True
            else:
                allowed = exact_pool_authority_revalidation(binding, reader=lambda: evidence)
        except Exception:
            allowed = False
        return allowed or self._deny("pool_authority_revalidation_denied")
