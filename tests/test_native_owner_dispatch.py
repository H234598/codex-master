"""Actual dispatcher/borrow callers with explicit synthetic source inputs.

These tests prove thread and resource lifetime behavior, not provenance issuance
or delegated-cgroup availability. No real repository metadata is opened.
"""
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import replace
import io
import json
import os
import secrets
import threading
import tomllib
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

from the_hive import server
from the_hive import admission_runtime
from the_hive.admission import (
    AdmissionPriority, AdmissionState, LeaseBinding, ResourceBinding, ScopeBinding,
    create_admission,
)
from the_hive.dynamic_pool import AccountPoolBindingV1
from the_hive.hive.principals import PrincipalRegistry
from the_hive.hive.lifecycle_owner import (
    LifecycleSource, LifecycleSourceLifetime, _ExecutionInputBorrow,
)
from the_hive.hive.repositories import StorageAccess
from the_hive.hive.state import HiveStateError, _LIFECYCLE_AGENT_LOCK_HELD
from the_hive.native_owner_dispatch import NativeOwnerDispatch, native_owner_scope, owner_input
from the_hive.native_original import NativeOriginal, NativeBindingError
from the_hive.worktree_lifecycle import UseLease, WorktreeBinding


class FixtureSource(LifecycleSource):
    @contextmanager
    def hold(self):
        yield ()


def loan_fixture():
    """Keep the real borrow guard and retain/release methods under test."""
    source = LifecycleSourceLifetime(FixtureSource())
    source.values = (Mock(revalidate=Mock(return_value=None)),
                     Mock(revalidate=Mock(return_value=None)))
    source.context = Mock()
    registry = SimpleNamespace(_borrow_guard=threading.RLock())
    registry._retain_execution_borrow = Mock()
    registry._release_execution_borrow = Mock(side_effect=source.check_owner_thread)
    access = StorageAccess.__new__(StorageAccess)
    access._registry = registry
    access._creator_pid, access._creator_thread = os.getpid(), threading.get_ident()
    access._creator_thread_instance = threading.current_thread()
    access._close_requested = False
    access._execution_refs = 0
    access.revalidate = Mock(return_value=None)  # No synthetic Vault/root authority.
    coordinator = SimpleNamespace(source=source, runtime=SimpleNamespace(repositories=registry),
                                  _prefix=ContextVar("fixture-prefix"),
                                  _active=ContextVar("fixture-active", default=None))
    coordinator._prefix.set((os.getpid(), None, None, None, {"fixture": {"one": access}}))
    return _ExecutionInputBorrow(coordinator, access), source, access, registry


def test_agent_lock_yields_adopted_project_borrow_to_original_handle(monkeypatch, held_worktree):
    from contextlib import nullcontext
    from the_hive.runtime_process import BoundedProcessResult, ProjectProducer
    from the_hive.worktree_lifecycle import WorktreeLifecycleStore

    initial, source, access, _ = loan_fixture()
    coordinator = initial.coordinator
    initial.collect()
    held_worktree(access)
    resources = server.ResourceGateRuntime(
        state=None, expected_boot_id="fixture", now_utc=lambda: None,
        monotonic_ns=lambda: 0, cgroup_profile=None, cgroup_adapter=None,
        hive_runtime=coordinator.runtime,
    )
    store = WorktreeLifecycleStore.__new__(WorktreeLifecycleStore)
    store.reconcile_native_runtime_ends = Mock(return_value=())
    monkeypatch.setattr(WorktreeLifecycleStore, "_coordinator", lambda _self: coordinator)
    monkeypatch.setattr(server, "_worktree_lifecycle_store", lambda: store)
    producer = ProjectProducer()
    producer.store, producer.access = store, access
    producer.run = SimpleNamespace(producer_id="fixture", medium="ram")
    producer.phase = "prepared"
    release_family = threading.Event()

    def run(*_args, **_kwargs):
        producer.process_handle._release_exec(lambda: setattr(producer, "phase", "running"))
        assert release_family.wait(6)
        return BoundedProcessResult(0, "", "")

    monkeypatch.setattr(producer, "_operation", nullcontext)
    monkeypatch.setattr(producer, "run_process", run)
    monkeypatch.setattr(producer, "persist_results", lambda: None)
    monkeypatch.setattr(producer, "finish", lambda: setattr(producer, "phase", "ended"))
    try:
        with server._resource_gate_runtime_scope(resources), server._native_launch_input_scope():
            lifecycle, loan, project_access = resources._native_launch_access("fixture")
            assert lifecycle is store and project_access is access
            store.reconcile_native_runtime_ends.assert_called_once()
            with pytest.raises(HiveStateError, match="execution_access_mismatch"):
                loan.validate_for_producer(coordinator, StorageAccess.__new__(StorageAccess))
            monkeypatch.setattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 1, raising=False)
            with pytest.raises(HiveStateError, match="execution_order_violation"):
                _ExecutionInputBorrow(coordinator, access)
            producer.start(("/usr/bin/true",), {}, _execution_borrow=loan)
        assert not loan.collected and source.borrows == access._execution_refs == 1
    finally:
        release_family.set()
        if producer.process_handle is not None:
            assert producer.process_handle.wait(6).returncode == 0
    assert loan.collected and source.borrows == access._execution_refs == 0


@pytest.fixture
def held_worktree(tmp_path):
    repository = tmp_path / "repo"
    common = repository / ".git"
    collection = tmp_path / ".hive" / "worktrees"
    worktree = collection / "fixture"
    common.mkdir(parents=True)
    worktree.mkdir(parents=True)
    repo_fd = os.open(repository, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    worktree_fd = os.open(worktree, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        repo_node, worktree_node = os.fstat(repo_fd), os.fstat(worktree_fd)
        binding = WorktreeBinding(
            f"repo:{repo_node.st_dev:x}:{repo_node.st_ino:x}",
            worktree, common, worktree_node.st_dev, worktree_node.st_ino, 1,
        )

        def bind_access(access):
            access._binding = SimpleNamespace(
                repo_id="fixture", common_git_identity=SimpleNamespace(path=common),
            )
            access.location = Mock(return_value=SimpleNamespace(dir_fd=repo_fd))
            access.collection = Mock(return_value=SimpleNamespace(canonical_path=collection))
            return binding, worktree_fd

        yield bind_access
    finally:
        os.close(worktree_fd)
        os.close(repo_fd)


@pytest.mark.parametrize("failure", [None, RuntimeError, KeyboardInterrupt])
def test_actual_borrow_returns_on_issuer_after_worker_end_or_error(failure):
    loan, source, access, registry = loan_fixture()
    owner_thread = threading.current_thread()
    returned = []
    with native_owner_scope() as dispatcher:
        completed = dispatcher.register(lambda: (loan.collect(), returned.append(threading.current_thread())))
        def work():
            try:
                with loan.run():
                    source.revalidate()
                    with pytest.raises(HiveStateError, match="collection_owner_mismatch"):
                        loan.collect()
                    if failure is not None:
                        raise failure("fixture worker failure")
            except (RuntimeError, KeyboardInterrupt):
                pass
            finally:
                completed()
        worker = threading.Thread(target=work)
        loan.bind_worker(worker)
        worker.start()
        # No subsequent tool entry is needed, including a failed/cancelled call.
    worker.join()
    assert returned == [owner_thread]
    assert loan.collected and loan.finished and not loan.running
    assert source.borrows == access._execution_refs == 0
    registry._release_execution_borrow.assert_called_once()


def test_unstarted_borrow_is_returned_on_scope_error():
    loan, source, access, _ = loan_fixture()
    with pytest.raises(ValueError, match="handshake failed"):
        with native_owner_scope() as dispatcher:
            completed = dispatcher.register(loan.collect)
            completed()
            raise ValueError("handshake failed")
    assert loan.collected and not loan.started
    assert source.borrows == access._execution_refs == 0


def test_partial_rpc_frame_services_completion_on_owner_before_input_finishes():
    reader, writer = os.pipe()
    callback_ran = threading.Event()
    owner_thread = threading.current_thread()
    returned = []
    try:
        with os.fdopen(reader, "rb", buffering=0) as stream, native_owner_scope() as dispatcher:
            def collect():
                returned.append(threading.current_thread())
                callback_ran.set()
            completed = dispatcher.register(collect)
            def input_worker():
                os.write(writer, b'{"jsonrpc":')
                completed()
                assert callback_ran.wait(5)
                os.write(writer, b'"2.0","id":1,"method":"ping"}\n')
            worker = threading.Thread(target=input_worker)
            worker.start()
            with patch.object(server.sys, "stdin", SimpleNamespace(buffer=stream)):
                assert server.read_message() == {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            worker.join(5)
            assert not worker.is_alive()
        assert returned == [owner_thread]
    finally:
        os.close(writer)


def test_eof_waits_for_pending_return_and_retains_original_issuer():
    reader, writer = os.pipe()
    returned = []
    try:
        with os.fdopen(reader, "rb", buffering=0) as stream, native_owner_scope() as dispatcher:
            completed = dispatcher.register(lambda: returned.append(threading.current_thread()))
            os.close(writer)
            writer = None
            assert owner_input(stream).readline(1024) == b""
            worker = threading.Thread(target=completed)
            worker.start()
        worker.join()
        assert returned == [threading.current_thread()]
    finally:
        if writer is not None:
            os.close(writer)


def test_content_length_and_buffered_next_message_use_same_dispatch_reader():
    reader, writer = os.pipe()
    try:
        os.write(writer, b'Content-Length: 2\r\n\r\n{}{"jsonrpc":"2.0"}\n')
        with os.fdopen(reader, "rb", buffering=0) as stream, native_owner_scope():
            with patch.object(server.sys, "stdin", SimpleNamespace(buffer=stream)):
                assert server.read_message() == {}
                assert server.read_message() == {"jsonrpc": "2.0"}
    finally:
        os.close(writer)


def test_resource_runtime_returns_exact_hold_and_closes_pending_runtime_on_owner():
    loan, source, access, _ = loan_fixture()
    runtime = server.ResourceGateRuntime(state=None, expected_boot_id="fixture",
        now_utc=lambda: None, monotonic_ns=lambda: 0, cgroup_profile=None,
        cgroup_adapter=None, hive_runtime=Mock())
    original = SimpleNamespace(_closed=False)
    runtime.retain_native()
    runtime._native_loans.append(loan)
    runtime._native_originals[id(loan)] = original
    runtime.close()
    runtime.hive_runtime.close.assert_not_called()
    with native_owner_scope() as dispatcher:
        completed = dispatcher.register(runtime.collect_native_finished)
        def work():
            try:
                with loan.run():
                    pass
            finally:
                original._closed = True
                completed()
        worker = threading.Thread(target=work)
        loan.bind_worker(worker)
        worker.start()
    worker.join()
    assert runtime._native_holds == [0]
    assert runtime._native_loans == [] and runtime._native_originals == {}
    assert source.borrows == access._execution_refs == 0
    runtime.hive_runtime.close.assert_called_once()


def test_dispatch_rejects_foreign_thread_and_reports_failed_return():
    errors = []
    with pytest.raises(RuntimeError, match="native_owner_return_failed"):
        with native_owner_scope() as dispatcher:
            def foreign():
                try:
                    dispatcher.drain()
                except RuntimeError as error:
                    errors.append(str(error))
            worker = threading.Thread(target=foreign)
            worker.start()
            worker.join()
            def fail():
                raise ValueError("fixture release failed")
            dispatcher.register(fail)()
    assert errors == ["native_return_dispatch_owner_mismatch"]
    assert len(dispatcher.failures) == 1


def test_memory_protocol_fixture_preserves_original_stream():
    stream = io.BytesIO(b"{}\n")
    with native_owner_scope():
        assert owner_input(stream) is stream


@pytest.mark.parametrize("failure", [None, "handshake", "worker", "start", "cancel", "witness"])
@pytest.mark.parametrize("pool_available", [True, False])
def test_adoption_uses_actual_borrow_and_dispatcher_return(
    held_worktree, monkeypatch, failure, pool_available
):
    initial, source, access, registry = loan_fixture()
    coordinator = initial.coordinator
    initial.collect()
    registry._release_execution_borrow.reset_mock()
    registry._release_owner_context = Mock(return_value=False)
    binding, worktree_fd = held_worktree(access)
    coordinator.runtime = MagicMock(repositories=registry)
    resources = server.ResourceGateRuntime(state=None, expected_boot_id="fixture",
        now_utc=lambda: None, monotonic_ns=lambda: 0, cgroup_profile=None,
        cgroup_adapter=None, hive_runtime=coordinator.runtime)
    monkeypatch.setattr(server, "_worktree_lifecycle_store",
                        lambda: SimpleNamespace(_coordinator=lambda: coordinator))
    end_threads = []
    monkeypatch.setattr(server, "_end_original_native_family",
                        lambda *_args: end_threads.append(threading.current_thread()))
    lease = UseLease.__new__(UseLease)  # Typed fixture, never a productive issuer.
    use_lease_id = secrets.token_urlsafe(24)
    agent_lease_id = "lease-" + uuid.uuid4().hex
    assert use_lease_id != agent_lease_id
    lifecycle = SimpleNamespace(
        bind_native_original_runtime=Mock(side_effect=lambda lease, *_args, **_kwargs: lease),
        associate_native_tracked_use=Mock(return_value=SimpleNamespace(revision=1)),
        bind_native_admission=Mock(return_value=2),
    )
    reference_id = f"native-tracked-use:{use_lease_id}"
    project = os.dup(worktree_fd)
    try:
        scope_fd = os.dup(worktree_fd)
        for name, value in {"principal_id": "fixture-principal", "runtime_scope": object(),
                            "binding": binding, "lease_id": use_lease_id}.items():
            object.__setattr__(lease, name, value)
        original = NativeOriginal(Mock(), -1, -1, project, -1, 123, "/fixture-only")
        original.scope = scope_fd
        scope_stat = os.fstat(scope_fd)
        object.__setattr__(lease, "runtime_scope", SimpleNamespace(
            device=scope_stat.st_dev, inode=scope_stat.st_ino,
            control_group="/fixture-only"))
        original.control_group = "/fixture-only"
        confirm = Mock()
        if failure != "witness":
            monkeypatch.setattr(NativeOwnerDispatch, "confirm_native_launch",
                                lambda _owner, candidate: confirm(candidate), raising=False)
        def release_exec():
            lifecycle.bind_native_admission.assert_called_once()
            confirm.assert_called_once_with(original)
        original.release_exec = Mock(side_effect=release_exec)
        original.read = Mock(return_value={"version": 2, "sequence": 0, "phase": "hello"})
        original.write = Mock()
        original.wait_family_end = Mock()
        original.family_ended = Mock(return_value=True)
        original.close_after_end = Mock(side_effect=lambda **_kwargs: setattr(original, "_closed", True))
        owner = admission_runtime.ServerAdmissionRuntime.__new__(admission_runtime.ServerAdmissionRuntime)
        owner._lock = threading.RLock()
        owner._native_sources, owner._native_targets = {}, {}
        owner._native_execution_bindings = {}
        owner._principal_registry = SimpleNamespace(
            bind_execution=Mock(side_effect=lambda item: (
                lifecycle.bind_native_admission.assert_called_once(), item
            )[1]),
            release_execution=Mock(),
        )
        worker_threads = []
        def serve(*_args):
            worker_threads.append(threading.current_thread())
            owner._native_targets[("fixture", "reserved-target")] = original._instance
            if failure == "worker":
                raise RuntimeError("fixture worker failure")
        owner._serve_native_original = serve
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        admission = create_admission(
            admission_id="fixture-admission", request_id="fixture-request",
            dispatch_id="fixture-dispatch", workpackage_id="fixture-work",
            assignment_intent_id="fixture-intent", repo_id="fixture",
            principal_id="fixture-principal", parent_principal_id="fixture-parent",
            grant_id="fixture-grant", grant_digest="fixture-digest",
            work_item_version=1, scope=ScopeBinding("write", ("src",), "fixture-scope"),
            resource=ResourceBinding("fixture-agent", "fixture-account", "fixture-budget",
                "fixture-model", 0,
                AccountPoolBindingV1("acct", "pool", "openai") if pool_available else None),
            lease_context=LeaseBinding("claimed", agent_lease_id),
            priority=AdmissionPriority("DP1", "fixture"), now=now,
        )
        for state in (AdmissionState.RESERVED, AdmissionState.REVALIDATING,
                      AdmissionState.ADMITTED, AdmissionState.EXECUTING):
            admission = admission.advance(state, now=now)
        if failure == "handshake":
            original.read.side_effect = RuntimeError("fixture handshake failure")
        if failure == "cancel":
            original.read.side_effect = KeyboardInterrupt("fixture cancellation")
        if failure == "start":
            monkeypatch.setattr(threading.Thread, "start", Mock(side_effect=RuntimeError("fixture start failure")))
        with server._resource_gate_runtime_scope(resources), server._native_launch_input_scope():
            token = admission_runtime._EXECUTION.set((owner, admission))
            try:
                object.__setattr__(lease, "principal_id", admission.resource.agent_id)
                with pytest.raises(admission_runtime.AdmissionRuntimeError, match="native_original_lease_unavailable"):
                    owner.adopt_native_original(original, admission, lease=lease, resources=resources,
                        lifecycle=lifecycle, reference_id=reference_id)
                assert not original._claimed
                object.__setattr__(lease, "principal_id", admission.principal_id)
                if not pool_available:
                    with pytest.raises(admission_runtime.AdmissionRuntimeError,
                                       match="native_execution_registration_denied"):
                        server._adopt_original_native_source(
                            original, owner, admission, lease=lease, resources=resources,
                            lifecycle=lifecycle, reference_id=reference_id
                        )
                elif failure == "witness":
                    with pytest.raises(RuntimeError, match="native_witness_registration_unavailable"):
                        server._adopt_original_native_source(
                            original, owner, admission, lease=lease, resources=resources,
                            lifecycle=lifecycle, reference_id=reference_id
                        )
                    original.release_exec.assert_not_called()
                    original.read.assert_not_called()
                elif failure in {"handshake", "start", "cancel"}:
                    with pytest.raises((RuntimeError, KeyboardInterrupt)):
                        server._adopt_original_native_source(
                            original, owner, admission, lease=lease, resources=resources,
                            lifecycle=lifecycle, reference_id=reference_id
                        )
                else:
                    server._adopt_original_native_source(
                        original, owner, admission, lease=lease, resources=resources,
                        lifecycle=lifecycle, reference_id=reference_id
                    )
            finally:
                admission_runtime._EXECUTION.reset(token)
        assert end_threads == ([threading.current_thread()] if pool_available else [])
        assert all(thread is not threading.current_thread() for thread in worker_threads)
        assert original._closed
        assert owner._native_sources == {}
        assert owner._native_targets == {}
        if pool_available:
            registered = owner._principal_registry.bind_execution.call_args.args[0]
            assert registered.admission_id == admission.admission_id
            assert registered.admission_revision == admission.revision
            assert registered.lease_id == admission.lease_context.lease_id
            assert registered.public()["admission_revision"] == admission.revision
            lifecycle.bind_native_admission.assert_called_once()
            join = lifecycle.bind_native_admission.call_args.kwargs
            assert join["agent_lease_id"] == admission.lease_context.lease_id
            persisted_use_lease = lifecycle.bind_native_admission.call_args.args[0]
            assert persisted_use_lease.lease_id == lease.lease_id
            assert persisted_use_lease.lease_id != join["agent_lease_id"]
            assert join["admission_revision"] == admission.revision
            owner._principal_registry.release_execution.assert_called_once_with(
                registered.binding_id
            )
        else:
            owner._principal_registry.bind_execution.assert_not_called()
            owner._principal_registry.release_execution.assert_not_called()
        assert owner not in admission_runtime._NATIVE_RUNTIMES
        assert resources._native_holds == [0] and resources._native_loans == []
        assert source.borrows == access._execution_refs == 0
        registry._release_execution_borrow.assert_called_once()
    finally:
        if "scope_fd" in locals():
            os.close(scope_fd)
        os.close(project)


def test_execution_binding_stays_active_for_unclear_family_end_and_releases_once(monkeypatch):
    pid = os.getpid()
    class Resources:
        _native_loans = ()
        _native_originals = {}
        _native_collection_failed = False
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            return False
        def collect_native_finished(self):
            return None

    resources = Resources()
    original = SimpleNamespace(pid=pid, _closed=False, _instance="instance",
        family_ended=Mock(return_value=False), close_after_end=Mock())
    registry = SimpleNamespace(release_execution=Mock())
    owner = admission_runtime.ServerAdmissionRuntime.__new__(
        admission_runtime.ServerAdmissionRuntime
    )
    owner._lock = threading.RLock()
    owner._native_sources = {pid: (original, None, None, resources)}
    owner._native_targets = {}
    owner._native_execution_bindings = {pid: "execution-binding"}
    owner._principal_registry = registry
    monkeypatch.setattr(admission_runtime, "_NATIVE_RUNTIMES", {owner})
    monkeypatch.setattr(server, "_end_original_native_family",
        lambda *_args: None)
    admission_runtime.collect_native_originals_on_owner_thread()
    original.family_ended.assert_called_once_with()
    registry.release_execution.assert_not_called()
    assert owner._native_sources[pid][0] is original
    assert owner._native_execution_bindings[pid] == "execution-binding"

    original.family_ended.return_value = True
    original.close_after_end.side_effect = lambda **_kwargs: setattr(original, "_closed", True)
    admission_runtime.collect_native_originals_on_owner_thread()
    admission_runtime.collect_native_originals_on_owner_thread()
    registry.release_execution.assert_called_once_with("execution-binding")
    assert owner._native_sources == {}
    assert owner._native_execution_bindings == {}


def test_borrow_failure_keeps_original_binding_and_resource_hold_until_family_end(
    monkeypatch,
):
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    admission = create_admission(
        admission_id="borrow-failure-admission", request_id="borrow-failure-request",
        dispatch_id="borrow-failure-dispatch", workpackage_id="borrow-failure-work",
        assignment_intent_id="borrow-failure-intent", repo_id="fixture",
        principal_id="fixture-principal", parent_principal_id="fixture-parent",
        grant_id="fixture-grant", grant_digest="fixture-digest", work_item_version=1,
        scope=ScopeBinding("write", ("src",), "fixture-scope"),
        resource=ResourceBinding("fixture-agent", "fixture-account", "fixture-budget",
            "fixture-model", 0, AccountPoolBindingV1("acct", "pool", "openai")),
        lease_context=LeaseBinding("claimed", "fixture-lease"),
        priority=AdmissionPriority("DP1", "fixture"), now=now,
    )
    for state in (AdmissionState.RESERVED, AdmissionState.REVALIDATING,
                  AdmissionState.ADMITTED, AdmissionState.EXECUTING):
        admission = admission.advance(state, now=now)

    class Binding:
        device = 9
        inode = 12
    lease = UseLease.__new__(UseLease)
    lifecycle = SimpleNamespace(
        bind_native_original_runtime=Mock(side_effect=lambda lease, *_args, **_kwargs: lease),
        associate_native_tracked_use=Mock(return_value=SimpleNamespace(revision=1)),
        bind_native_admission=Mock(return_value=2),
    )
    for name, value in {
        "principal_id": admission.principal_id,
        "runtime_scope": object(),
        "binding": Binding(),
        "lease_id": "fixture-use-lease",
    }.items():
        object.__setattr__(lease, name, value)

    hive_runtime = MagicMock()
    resources = server.ResourceGateRuntime(
        state=None, expected_boot_id="fixture", now_utc=lambda: now,
        monotonic_ns=lambda: 0, cgroup_profile=None, cgroup_adapter=None,
        hive_runtime=hive_runtime,
    )
    monkeypatch.setattr(
        server.ResourceGateRuntime,
        "native_execution_borrow",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("borrow failed")),
    )
    original = NativeOriginal(Mock(), -1, -1, -1, -1, 5678, "/fixture-only")
    original._instance = "borrow-failure-instance"
    original.family_ended = Mock(return_value=False)
    original.wait_family_end = Mock(side_effect=AssertionError("owner thread must not wait"))
    original.close_after_end = Mock(side_effect=lambda **_kwargs: setattr(original, "_closed", True))
    owner = admission_runtime.ServerAdmissionRuntime.__new__(
        admission_runtime.ServerAdmissionRuntime
    )
    owner._lock = threading.RLock()
    owner._native_sources = {}
    owner._native_targets = {}
    owner._native_execution_bindings = {}
    owner._principal_registry = SimpleNamespace(
        bind_execution=Mock(side_effect=lambda binding: binding),
        release_execution=Mock(),
    )
    monkeypatch.setattr(admission_runtime, "_NATIVE_RUNTIMES", set())
    monkeypatch.setattr(server, "_end_original_native_family", lambda *_args: None)

    project_reader, project_writer = os.pipe()
    original.project = project_reader
    original.scope = os.dup(project_reader)
    scope_stat = os.fstat(original.scope)
    original.control_group = "/fixture-only"
    object.__setattr__(lease, "runtime_scope", SimpleNamespace(
        device=scope_stat.st_dev, inode=scope_stat.st_ino, control_group="/fixture-only"))
    # Match the exact checked lease identity with a read-only descriptor.
    st = os.fstat(project_reader)
    object.__setattr__(lease, "binding", SimpleNamespace(device=st.st_dev, inode=st.st_ino))
    binding_entered = threading.Event()
    continue_binding = threading.Event()
    first_errors = []
    from the_hive.hive import principals as hive_principals
    make_binding = hive_principals.execution_binding_from_admission

    def blocked_binding(*args, **kwargs):
        binding_entered.set()
        assert continue_binding.wait(5), "test did not release first registration"
        return make_binding(*args, **kwargs)

    monkeypatch.setattr(hive_principals, "execution_binding_from_admission", blocked_binding)

    def first_takeover():
        token = admission_runtime._EXECUTION.set((owner, admission))
        try:
            with native_owner_scope():
                with server._resource_gate_runtime_scope(resources):
                    owner.adopt_native_original(
                        original, admission, lease=lease, resources=resources,
                        lifecycle=lifecycle, reference_id="native-tracked-use:fixture-use-lease"
                    )
        except RuntimeError as exc:
            first_errors.append(exc)
        finally:
            admission_runtime._EXECUTION.reset(token)

    first = threading.Thread(target=first_takeover)
    first.start()
    assert binding_entered.wait(5), "first takeover never reserved the original PID"
    second_token = admission_runtime._EXECUTION.set((owner, admission))
    try:
        with native_owner_scope():
            with server._resource_gate_runtime_scope(resources):
                with pytest.raises(admission_runtime.AdmissionRuntimeError,
                                   match="native_original_rebound"):
                    owner.adopt_native_original(
                        original, admission, lease=lease, resources=resources,
                        lifecycle=lifecycle, reference_id="native-tracked-use:fixture-use-lease"
                    )
    finally:
        admission_runtime._EXECUTION.reset(second_token)
        continue_binding.set()
    first.join(timeout=5)
    assert not first.is_alive(), "first takeover did not unwind"
    assert len(first_errors) == 1 and str(first_errors[0]) == "borrow failed"
    assert original.wait_family_end.call_count == 0
    assert owner._native_sources[original.pid][0] is original
    binding_id = owner._native_execution_bindings[original.pid]
    assert owner._principal_registry.release_execution.call_count == 0
    assert resources._native_holds == [1]
    assert owner._native_unloaned_sources == {original.pid}

    admission_runtime.collect_native_originals_on_owner_thread()
    assert owner._native_sources[original.pid][0] is original
    assert owner._native_execution_bindings[original.pid] == binding_id
    assert resources._native_holds == [1]
    owner._principal_registry.release_execution.assert_not_called()

    original.family_ended.return_value = True
    admission_runtime.collect_native_originals_on_owner_thread()
    admission_runtime.collect_native_originals_on_owner_thread()
    owner._principal_registry.release_execution.assert_called_once_with(binding_id)
    assert resources._native_holds == [0]
    assert owner._native_sources == {}
    assert owner._native_execution_bindings == {}
    assert owner._native_unloaned_sources == set()
    os.close(project_reader)
    os.close(project_writer)
    os.close(original.scope)


def test_native_principal_owner_is_bound_to_one_exact_hive_runtime(monkeypatch):
    class FixtureHiveRuntime:
        def __init__(self, principals):
            self.principals = principals

    monkeypatch.setattr(server, "HiveRuntime", FixtureHiveRuntime)
    principals = PrincipalRegistry()
    hive_runtime = FixtureHiveRuntime(principals)
    owner = admission_runtime.ServerAdmissionRuntime.__new__(
        admission_runtime.ServerAdmissionRuntime
    )
    owner._lock = threading.RLock()
    owner._principal_registry = None

    owner.bind_native_principal_owner(hive_runtime)
    owner.bind_native_principal_owner(hive_runtime)
    assert owner._principal_registry is principals
    assert owner._native_hive_runtime is hive_runtime

    with pytest.raises(admission_runtime.AdmissionRuntimeError,
                       match="native_hive_runtime_conflict"):
        owner.bind_native_principal_owner(FixtureHiveRuntime(principals))


def test_native_adoption_binds_the_real_resource_principal_owner_before_join(monkeypatch):
    class FixtureHiveRuntime:
        def __init__(self, principals):
            self.principals = principals

    monkeypatch.setattr(server, "HiveRuntime", FixtureHiveRuntime)
    principals = PrincipalRegistry()
    hive_runtime = FixtureHiveRuntime(principals)
    owner = admission_runtime.ServerAdmissionRuntime.__new__(
        admission_runtime.ServerAdmissionRuntime
    )
    owner._lock = threading.RLock()
    owner._principal_registry = None
    owner._native_hive_runtime = None
    owner._native_authority_owner = None
    owner._native_repository_owner = None

    admission = SimpleNamespace(
        state=AdmissionState.EXECUTING,
        lease_context=SimpleNamespace(lease_id="admission-lease-independent"),
        principal_id="fixture-principal",
    )
    lease = UseLease.__new__(UseLease)
    object.__setattr__(lease, "principal_id", admission.principal_id)
    object.__setattr__(lease, "runtime_scope", object())
    resources = server.ResourceGateRuntime(
        state=None,
        expected_boot_id="fixture",
        now_utc=lambda: None,
        monotonic_ns=lambda: 0,
        cgroup_profile=None,
        cgroup_adapter=None,
        hive_runtime=hive_runtime,
    )
    original = NativeOriginal(Mock(), -1, -1, -1, -1, 123, "/fixture-only")
    execution_token = admission_runtime._EXECUTION.set((owner, admission))
    try:
        with native_owner_scope(), server._resource_gate_runtime_scope(resources):
            # Invalid held project evidence denies before any lifecycle join,
            # while proving adoption took the principal owner from G5 itself.
            with pytest.raises(OSError):
                owner.adopt_native_original(
                    original,
                    admission,
                    lease=lease,
                    resources=resources,
                    lifecycle=object(),
                    reference_id="native-reference-fixture",
                )
    finally:
        admission_runtime._EXECUTION.reset(execution_token)

    assert owner._principal_registry is principals
    assert owner._native_hive_runtime is hive_runtime


def test_executing_assignment_bridge_binds_its_actual_hive_principal_owner(monkeypatch):
    from datetime import datetime, timezone
    from pathlib import Path

    class FixtureHiveRuntime:
        def __init__(self):
            self.principals = PrincipalRegistry()
            self.authority = object()
            self.repositories = object()

    monkeypatch.setattr(server, "HiveRuntime", FixtureHiveRuntime)
    hive_runtime = FixtureHiveRuntime()
    now = datetime.now(timezone.utc)
    admission = create_admission(
        admission_id="bridge-owner-admission", request_id="bridge-owner-request",
        dispatch_id="bridge-owner-dispatch", workpackage_id="bridge-owner-work",
        assignment_intent_id="bridge-owner-assignment", repo_id="fixture",
        principal_id="fixture-principal", parent_principal_id="fixture-parent",
        grant_id="fixture-grant", grant_digest="fixture-digest", work_item_version=1,
        scope=ScopeBinding("write", ("src",), "fixture-scope"),
        resource=ResourceBinding("fixture-agent", "fixture-account", "fixture-budget",
            "fixture-model", 0, AccountPoolBindingV1("acct", "pool", "openai")),
        lease_context=LeaseBinding("claimed", "fixture-lease"),
        priority=AdmissionPriority("DP1", "fixture"), now=now,
    )
    for state in (AdmissionState.RESERVED, AdmissionState.REVALIDATING,
                  AdmissionState.ADMITTED, AdmissionState.EXECUTING):
        admission = admission.advance(state, now=now)

    owner = admission_runtime.ServerAdmissionRuntime.__new__(
        admission_runtime.ServerAdmissionRuntime
    )
    owner._lock = threading.RLock()
    owner._principal_registry = None
    owner._native_authority_owner = hive_runtime.authority
    owner._native_repository_owner = hive_runtime.repositories
    lease = UseLease.__new__(UseLease)
    source_path = Path("/fixture/worktree")
    for name, value in {
        "principal_id": admission.principal_id,
        "assignment_id": admission.assignment_intent_id,
        "binding": SimpleNamespace(canonical_source_path=source_path),
        "session_id": "fixture-session",
    }.items():
        object.__setattr__(lease, name, value)
    write_scope = object.__new__(server.ScopeBinding)
    for name, value in {
        "assignment_id": admission.assignment_intent_id,
        "agent_id": admission.resource.agent_id,
        "worktree_path": source_path,
        "declared_write_paths": (("src", True),),
    }.items():
        object.__setattr__(write_scope, name, value)
    handle = SimpleNamespace(close_stdin=Mock())
    producer = SimpleNamespace(start=Mock(return_value=handle))
    prepare = Mock(return_value=producer)
    monkeypatch.setattr(
        "the_hive.runtime_process.ProjectProducer.prepare", prepare
    )
    monkeypatch.setattr(
        "the_hive.hive.work_dispatcher.StartedPoolProducer",
        lambda admission, process, summarize: SimpleNamespace(
            admission=admission, handle=process, summarize=summarize
        ),
    )
    gate = SimpleNamespace(
        hive_runtime=hive_runtime,
        _native_launch_access=Mock(return_value=(object(), object(), object())),
        _require_native_worktree_repository=Mock(),
    )
    monkeypatch.setattr(server, "_g5_direct_child_scope_owner", lambda: (gate, object()))
    monkeypatch.setattr(server, "_runtime_layout", lambda: object())
    fresh_lease = {"state": "held", "held_by_this_server": True,
                   "lease_id": "fixture-lease"}
    start_token = server._POOL_PRODUCER_START.set((admission, fresh_lease))
    execution_token = admission_runtime._EXECUTION.set((owner, admission))
    try:
        started = server._start_admitted_pool_project_run(
            admission, fresh_lease, use_lease=lease, write_scope_store=object(),
            write_scope=write_scope, argv=("fixture",), environment={}, prompt=b"",
            timeout_seconds=1.0, summarize=lambda *_args: {},
        )
    finally:
        admission_runtime._EXECUTION.reset(execution_token)
        server._POOL_PRODUCER_START.reset(start_token)

    assert owner._principal_registry is hive_runtime.principals
    assert owner._native_hive_runtime is hive_runtime
    assert prepare.call_args.args[3] is hive_runtime.principals
    assert started.handle is handle
    handle.close_stdin.assert_called_once_with()


def test_server_admission_runtime_reuses_hive_principal_registry(monkeypatch):
    class FakeHiveRuntime:
        pass
    class FakeAuthorityEngine:
        pass
    class FakeRepositoryRegistry:
        pass

    principal_registry = PrincipalRegistry()
    hive_runtime = FakeHiveRuntime()
    hive_runtime.principals = principal_registry
    hive_runtime.authority = FakeAuthorityEngine()
    hive_runtime.repositories = FakeRepositoryRegistry()
    monkeypatch.setattr(server, "HiveRuntime", FakeHiveRuntime)
    monkeypatch.setattr(server, "AuthorityEngine", FakeAuthorityEngine)
    monkeypatch.setattr(server, "RepositoryRegistry", FakeRepositoryRegistry)

    runtime = server.build_server_admission_runtime(
        hive_runtime=hive_runtime, pool_authority_reader=lambda: object()
    )

    assert runtime._principal_registry is principal_registry
    assert runtime._native_hive_runtime is hive_runtime
    assert runtime._native_authority_owner is hive_runtime.authority
    assert runtime._native_repository_owner is hive_runtime.repositories


def test_assignment_composer_passes_existing_resource_hive_runtime(monkeypatch):
    hive_runtime = SimpleNamespace(principals=PrincipalRegistry())
    resources = server.ResourceGateRuntime(
        state=None,
        expected_boot_id="fixture",
        now_utc=lambda: None,
        monotonic_ns=lambda: 0,
        cgroup_profile=None,
        cgroup_adapter=None,
        hive_runtime=hive_runtime,
    )
    captured = {}

    class FakeSelectionService:
        def execute_with_retry(self, _plan_factory, operation):
            captured["operation"] = operation
            return {"status": "fixture"}

    def fake_factory(**kwargs):
        captured.update(kwargs)
        return FakeSelectionService()

    monkeypatch.setattr(server, "build_server_selection_service", fake_factory)
    def callback(*_args):
        return {"status": "unused"}

    with server._resource_gate_runtime_scope(resources):
        result = server.execute_server_hive_assignment(
            plan=SimpleNamespace(account_pool_binding=object()),
            workpackage=object(),
            intent=object(),
            grant=object(),
            authority_engine=object(),
            repository_registry=object(),
            admission_id="assignment-composer-fixture",
            lease_context=object(),
            budget_key="fixture",
            expected_usage_micro=0,
            priority=object(),
            operations={"hive_assignment_callback": callback},
            pool_authority_reader=lambda: object(),
            operation="hive_assignment_callback",
        )

    assert result == {"status": "fixture"}
    assert captured["hive_runtime"] is hive_runtime
    assert captured["operation"] == "hive_assignment_callback"


@pytest.mark.parametrize("stored_principal", [None, "fixture-principal"])
def test_stop_ends_only_the_principal_and_run_in_tracked_metadata(monkeypatch, stored_principal):
    metadata = {
        "agent": "fixture-agent", "run_id": "fixture-run", "session": "fixture-session",
        "worktree_use_lease_id": "fixture-lease", "g5_scope_unit": "fixture.scope",
    }
    if stored_principal is not None:
        metadata["worktree_use_principal_id"] = stored_principal
    bound = SimpleNamespace(runtime_scope=SimpleNamespace(unit_name="fixture.scope"))
    lifecycle = Mock()
    lifecycle.active_use_for_assignment.return_value = bound
    observe = Mock(return_value=object())
    monkeypatch.setattr(server, "_worktree_lifecycle_store", lambda: lifecycle)
    monkeypatch.setattr(server, "read_meta", lambda _agent: metadata)
    monkeypatch.setattr(server.RuntimeEndEvidence, "observe", observe)

    server._end_tracked_worktree_use_for_agent("fixture-agent")

    lifecycle.active_use_for_assignment.assert_called_once_with(
        "fixture-run", principal_id=stored_principal or "fixture-agent",
        session_id="fixture-session", lease_id="fixture-lease",
    )
    assert lifecycle.end_use.call_args.args == (bound, observe.return_value)
    assert "worktree_use_principal_id" not in server.public_agent_meta(metadata)


def test_finished_family_does_not_wait_for_other_live_family_on_same_resources(monkeypatch):
    initial, source, access, _ = loan_fixture()
    coordinator = initial.coordinator
    initial.collect()
    runtime = server.ResourceGateRuntime(state=None, expected_boot_id="fixture",
        now_utc=lambda: None, monotonic_ns=lambda: 0, cgroup_profile=None,
        cgroup_adapter=None, hive_runtime=Mock())
    first = SimpleNamespace(_closed=True, _instance="first")
    second = SimpleNamespace(_closed=False, _instance="second")
    loans = [_ExecutionInputBorrow(coordinator, access), _ExecutionInputBorrow(coordinator, access)]
    loans[1].started = loans[1].running = True
    for loan, original in zip(loans, [first, second]):
        runtime.retain_native()
        runtime._native_loans.append(loan)
        runtime._native_originals[id(loan)] = original
    owner = admission_runtime.ServerAdmissionRuntime.__new__(admission_runtime.ServerAdmissionRuntime)
    owner._lock = threading.RLock()
    owner._native_targets = {("fixture", "one"): "first", ("fixture", "two"): "second"}
    owner._native_sources = {1: (first, None, None, runtime), 2: (second, None, None, runtime)}
    monkeypatch.setattr(admission_runtime, "_NATIVE_RUNTIMES", {owner})
    admission_runtime.collect_native_originals_on_owner_thread()
    assert loans[0].collected and not loans[1].collected
    assert runtime._native_holds == [1] and set(owner._native_sources) == {2}
    assert owner._native_targets == {("fixture", "two"): "second"}
    assert source.borrows == access._execution_refs == 1
    loans[1].running = False
    loans[1].finished = second._closed = True
    admission_runtime.collect_native_originals_on_owner_thread()
    assert source.borrows == access._execution_refs == 0
    assert runtime._native_holds == [0] and owner._native_sources == {}
    assert owner._native_targets == {}


def test_mcp_dispatch_lifetime_keeps_owner_return_active_until_eof(monkeypatch):
    reader, writer = os.pipe()
    owner_thread = threading.current_thread()
    returned = []
    callback_ran = threading.Event()
    worker = None
    def response(_message, **_kwargs):
        nonlocal worker
        from the_hive.native_owner_dispatch import current_native_owner
        def collect():
            returned.append(threading.current_thread())
            callback_ran.set()
        completed = current_native_owner().register(collect)
        def work():
            completed()
            assert callback_ran.wait(5)
            os.close(writer)
        worker = threading.Thread(target=work)
        worker.start()
        return None
    monkeypatch.setattr(server, "_sterile_runtime_surface_response", response)
    with os.fdopen(reader, "rb", buffering=0) as stream:
        monkeypatch.setattr(server.sys, "stdin", SimpleNamespace(buffer=stream))
        os.write(writer, b'{"jsonrpc":"2.0","method":"ping"}\n')
        assert server.serve_mcp(autonomous_runtime_surface=True) == 0
    worker.join(5)
    assert not worker.is_alive() and returned == [owner_thread]


@pytest.mark.parametrize("adopted", [False, True])
@pytest.mark.parametrize("error_type", [RuntimeError, KeyboardInterrupt])
def test_actual_handoff_caller_returns_only_unadopted_original(adopted, error_type):
    original = SimpleNamespace(pid=123, _closed=False, connection=Mock(), wait_family_end=Mock(),
                               close_after_end=Mock())
    owner = SimpleNamespace(_lock=threading.RLock(),
        _native_sources={123: (original,)} if adopted else {},
        adopt_native_original=Mock(side_effect=error_type("fixture rejection")))
    with pytest.raises(error_type, match="fixture rejection"):
        server._adopt_original_native_source(original, owner, object(), lease=object(), resources=object(),
            lifecycle=object(), reference_id="fixture")
    if adopted:
        original.connection.close.assert_not_called()
        original.wait_family_end.assert_not_called()
        original.close_after_end.assert_not_called()
    else:
        original.connection.close.assert_called_once()
        original.wait_family_end.assert_not_called()
        original.close_after_end.assert_not_called()


@pytest.mark.parametrize("adopted", [False, True])
def test_actual_agent_lock_prepares_inputs_before_unchanged_borrow_guard(
    monkeypatch, adopted, held_worktree, tmp_path,
):
    initial, source, access, registry = loan_fixture()
    coordinator = initial.coordinator
    initial.collect()
    binding, _ = held_worktree(access)
    graph_config = tmp_path / "operator.toml"
    graph_config.write_text(
        '[mcp_servers.codegraph]\ncommand = "/usr/bin/node"\n'
        'args = ["/opt/graph.js", "serve", "--mcp"]\n',
        encoding="utf-8",
    )
    resources = server.ResourceGateRuntime(state=None, expected_boot_id="fixture",
        now_utc=lambda: None, monotonic_ns=lambda: 0, cgroup_profile=None,
        cgroup_adapter=None, hive_runtime=coordinator.runtime)
    lifecycle = SimpleNamespace(
        _coordinator=lambda: coordinator,
        binding_for_source=Mock(return_value=binding),
    )
    monkeypatch.setattr(server, "_worktree_lifecycle_store", lambda: lifecycle)
    @contextmanager
    def prefix(**_kwargs):
        yield True
    @contextmanager
    def mutation_lock(*_args, **_kwargs):
        depth = getattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 0)
        _LIFECYCLE_AGENT_LOCK_HELD.depth = depth + 1
        try:
            yield
        finally:
            _LIFECYCLE_AGENT_LOCK_HELD.depth = depth
    monkeypatch.setattr(server, "_optional_agent_owner_prefix", prefix)
    monkeypatch.setattr(server, "_agent_lifecycle_lock_unprefixed", mutation_lock)
    with server._resource_gate_runtime_scope(resources):
        with server.agent_lifecycle_lock("fixture"):
            assert source.borrows == access._execution_refs == 1
            with pytest.raises(HiveStateError, match="execution_order_violation"):
                _ExecutionInputBorrow(coordinator, access)
            with server.agent_lifecycle_lock("fixture"):
                assert source.borrows == access._execution_refs == 1
            registered = resources.native_start_binding(
                "fixture", binding.canonical_source_path
            )
            assert registered == binding
            assert server._project_codegraph_stdio(graph_config, None) == ("root_pending", "")
            graph_state, graph_section = server._project_codegraph_stdio(graph_config, registered)
            assert graph_state == "configured"
            graph = tomllib.loads(graph_section)["mcp_servers"]["codegraph"]
            assert graph["cwd"] == str(binding.canonical_source_path)
            assert graph["args"][-2:] == ["--path", str(binding.canonical_source_path)]
            with pytest.raises(server.AgentError, match="worktree_repository_mismatch"):
                resources.native_start_binding("fixture", binding.canonical_source_path / "sub")
            with pytest.raises(server.AgentError, match="project_access_unavailable"):
                resources.native_start_binding("other", binding.canonical_source_path)
            if adopted:
                foreign = replace(binding, git_common_directory=binding.git_common_directory.parent.parent / "elsewhere")
                with pytest.raises(server.AgentError, match="worktree_repository_mismatch"):
                    resources.native_execution_borrow("fixture", SimpleNamespace(_closed=True), foreign)
                assert resources._native_loans == []
                resources.retain_native()
                loan = resources.native_execution_borrow("fixture", SimpleNamespace(_closed=True), binding)
                assert not loan.collected
        assert getattr(_LIFECYCLE_AGENT_LOCK_HELD, "depth", 0) == 0
        if adopted:
            assert source.borrows == 1
            resources.collect_native_finished()
        assert source.borrows == access._execution_refs == 0
        assert resources._native_holds == [0]


def test_late_borrow_cannot_reconstruct_missing_prelock_inputs(monkeypatch):
    initial, source, access, _ = loan_fixture()
    coordinator = initial.coordinator
    initial.collect()
    resources = server.ResourceGateRuntime(state=None, expected_boot_id="fixture",
        now_utc=lambda: None, monotonic_ns=lambda: 0, cgroup_profile=None,
        cgroup_adapter=None, hive_runtime=coordinator.runtime)
    monkeypatch.setattr(server, "_worktree_lifecycle_store",
                        lambda: SimpleNamespace(_coordinator=lambda: coordinator))
    with pytest.raises(server.AgentError, match="inputs_not_prepared"):
        resources.native_execution_borrow("fixture", SimpleNamespace(_closed=False), None)
    assert source.borrows == access._execution_refs == 0
    assert resources._native_loans == []


def test_original_claim_is_consumed_and_closed_handles_are_not_reused():
    original = NativeOriginal(Mock(), -1, -1, -1, -1, 123, "/fixture-only")
    original.claim_by_admission_owner()
    with pytest.raises(NativeBindingError, match="already_claimed"):
        original.claim_by_admission_owner()
    original._closed = True
    original.wait_family_end = Mock()
    original.close_after_end = Mock()
    owner = SimpleNamespace(_lock=threading.RLock(), _native_sources={},
                            adopt_native_original=Mock(side_effect=RuntimeError("fixture replay")))
    with pytest.raises(RuntimeError, match="fixture replay"):
        server._adopt_original_native_source(original, owner, object(), lease=object(), resources=object(),
            lifecycle=object(), reference_id="fixture")
    original.wait_family_end.assert_not_called()
    original.close_after_end.assert_not_called()


@pytest.mark.parametrize("case", ["unicode_reserve", "commit_boundary", "commit_overflow"])
def test_native_original_checks_echo_budget_before_effect(monkeypatch, tmp_path, case):
    reservation = "a" * 64
    instance = "b" * 64
    thread_id = str(uuid.uuid4())
    view = {
        "model": "gpt-6-sol", "project": str(tmp_path), "provider_id": "openai",
        "provider_base_url": None, "executor": "local",
        "hook_runs": ["pre-tool-use:1:/fixture/the-hive/hooks/hooks.json:call"],
        "delegated_hook_runs": ["pre-tool-use:1:/fixture/the-hive/hooks/hooks.json:call"],
        "original_tool": "spawn_agent",
        "original_input": {}, "reasoning_effort": "low", "routes": {},
        "executor_view": {"local": {}},
    }
    from the_hive.native_original import native_loaded_view_fingerprints
    executors, environment = native_loaded_view_fingerprints(view)
    view.update(loaded_executors_sha256=executors, session_environment_sha256=environment)
    target = {
        "operation": "spawn", "thread_id": thread_id, "agent_path": None,
        "effective_environment": {}, "executor_view": {"local": {"fixture": ""}},
    }
    preflight = {
        "version": 2, "sequence": 2, "instance": instance, "phase": "preflight",
        "generation": 1, "tool_use_id": "call", "thread_id": str(uuid.uuid4()),
        "turn_id": "turn", "view": view, "target": None, "reservation": None,
    }
    bind = {"version": 2, "sequence": 1, "instance": instance, "phase": "bind_root",
            "thread_id": preflight["thread_id"]}
    reserve = dict(preflight, sequence=3, phase="reserve", target=target)
    commit = dict(reserve, sequence=4, phase="commit", reservation=reservation)

    def wire_size(message, *, ascii_only=True):
        return len(json.dumps(message, separators=(",", ":"), ensure_ascii=ascii_only).encode()) + 1

    def reply_size(request):
        return wire_size({
            "version": 2, "sequence": request["sequence"], "instance": instance,
            "phase": request["phase"], "allowed": True, "request": request,
            "reservation": reservation,
        })

    if case == "unicode_reserve":
        target["executor_view"]["local"]["fixture"] = "🙂" * 5600
        assert wire_size(reserve, ascii_only=False) < 65536 < reply_size(reserve)
    else:
        size = 65536 + (case == "commit_overflow")
        target["executor_view"]["local"]["fixture"] = "x" * (size - reply_size(commit))
        assert reply_size(commit) == size and reply_size(reserve) < 65536
        assert wire_size(commit) < 65536

    reserve_effect = Mock(return_value=reservation)
    commit_effect = Mock()
    monkeypatch.setattr(server, "_reserve_original_native_effect", reserve_effect)
    monkeypatch.setattr(server, "_commit_original_native_effect", commit_effect)
    owner = SimpleNamespace(_lock=threading.RLock(), _native_targets={}, _native_revalidate=Mock())
    admission = SimpleNamespace(repo_id="fixture", resource=SimpleNamespace(model_id=view["model"]))
    connection = Mock()
    project_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        original = NativeOriginal(connection, -1, -1, project_fd, -1, 42, "fixture")
        original.read = Mock(side_effect=[bind, preflight, reserve, commit, EOFError()])
        original.verify_running = Mock()
        admission_runtime.ServerAdmissionRuntime._serve_native_original(
            owner, original, admission, Mock(), nullcontext(), instance, Mock(),
        )
    finally:
        os.close(project_fd)

    if case == "unicode_reserve":
        reserve_effect.assert_not_called()
        commit_effect.assert_not_called()
        assert owner._native_targets == {}
        assert connection.sendall.call_count == 2
    elif case == "commit_overflow":
        reserve_effect.assert_called_once()
        commit_effect.assert_not_called()
        assert owner._native_targets == {("fixture", thread_id): instance}
        assert connection.sendall.call_count == 3
    else:
        reserve_effect.assert_called_once()
        commit_effect.assert_called_once()
        assert owner._native_targets == {}
        assert len(connection.sendall.call_args.args[0]) == 65536
    connection.close.assert_called_once()


def test_native_hello_binds_the_supervisor_manifest_without_granting_a_hook_exception():
    from the_hive.native_original import NativeBindingError, native_original_hello_reply

    manifest = "sha256:" + "a" * 64
    hello = native_original_hello_reply("b" * 64, hook_manifest=manifest)
    assert hello == {"version": 2, "sequence": 0, "instance": "b" * 64,
                     "allowed": True, "phase": "hello", "hook_manifest": manifest}
    assert "hook_manifest" not in native_original_hello_reply("b" * 64, hook_manifest=None)
    with pytest.raises(NativeBindingError, match="native_hook_manifest_binding"):
        native_original_hello_reply("b" * 64, hook_manifest="sha256:unsigned-other-release")


def test_supervised_mcp_startup_carries_the_fixed_registrar_to_nested_launcher(monkeypatch):
    from the_hive.native_owner_dispatch import current_native_owner
    from the_hive.native_owner_witness import NativeLaunchRegistrar, NativeWitnessProcess

    registrar = NativeLaunchRegistrar(
        NativeWitnessProcess(101, 0, 0, -1), Mock(side_effect=AssertionError("not a launch"))
    )
    monkeypatch.setattr(server, "_connect_masterjet_admin_socket", Mock(return_value=False))
    monkeypatch.setattr(server, "_disconnect_masterjet_admin_socket", Mock())
    def observe(*, autonomous_runtime_surface, begin_regular):
        assert not autonomous_runtime_surface
        assert begin_regular is None
        assert current_native_owner().registrar is registrar
        with native_owner_scope() as nested:
            assert nested.registrar is registrar
        with pytest.raises(RuntimeError, match="native_witness_registration_rebound"):
            with native_owner_scope(registrar=replace(registrar)):
                pytest.fail("nested scope changed the registrar")
        return 0
    monkeypatch.setattr(server, "_serve_mcp_impl", observe)
    assert server.serve_mcp(native_registrar=registrar) == 0
    with pytest.raises(RuntimeError, match="native_witness_registration_requires_regular_mcp"):
        server.serve_mcp(autonomous_runtime_surface=True, native_registrar=registrar)


def test_dispatcher_cannot_close_wake_pipe_mid_completion(monkeypatch):
    dispatcher = NativeOwnerDispatch()
    original_write = os.write
    original_close = os.close
    entered_write = threading.Event()
    release_write = threading.Event()
    reader_closed = threading.Event()
    errors = []
    returned = Mock()
    completed = dispatcher.register(returned)

    def intercept_write(fd, value):
        if fd == dispatcher.writer:
            entered_write.set()
            assert release_write.wait(3)
        return original_write(fd, value)

    def intercept_close(fd):
        original_close(fd)
        if fd == dispatcher.reader:
            reader_closed.set()

    def finish():
        try:
            completed()
        except OSError as error:
            errors.append(error)

    def unblock():
        # With a locked wake pipe, close waits for the bounded write. The
        # former dispatcher closed it immediately and the write then failed.
        reader_closed.wait(.3)
        release_write.set()

    monkeypatch.setattr(os, "write", intercept_write)
    monkeypatch.setattr(os, "close", intercept_close)
    worker = threading.Thread(target=finish)
    releaser = threading.Thread(target=unblock)
    worker.start()
    try:
        assert entered_write.wait(3)
        dispatcher.drain()
        returned.assert_called_once_with()
        releaser.start()
        dispatcher.close()
    finally:
        release_write.set()
        worker.join(3)
        if releaser.ident is not None:
            releaser.join(3)
    assert not worker.is_alive()
    assert errors == []


def test_native_hello_carries_only_the_bound_credential_digest():
    from the_hive.native_original import NativeBindingError, native_original_hello_reply

    manifest = "sha256:" + "a" * 64
    digest = "c" * 64
    reply = native_original_hello_reply("b" * 64, hook_manifest=manifest, auth_sha256=digest)
    assert reply["auth_sha256"] == digest
    assert set(reply) == {
        "version", "sequence", "instance", "allowed", "phase", "hook_manifest", "auth_sha256",
    }
    for invalid in ("", "c" * 63, "x" * 64, {"digest": digest}, False):
        with pytest.raises(NativeBindingError, match="native_auth_binding"):
            native_original_hello_reply("b" * 64, hook_manifest=manifest, auth_sha256=invalid)
    with pytest.raises(NativeBindingError, match="native_auth_binding"):
        native_original_hello_reply("b" * 64, hook_manifest=None, auth_sha256=digest)


def test_native_g5_adoption_forwards_pin_to_its_original_owner_only():
    from the_hive import server

    runtime = Mock()
    original, admission = object(), object()
    options = {"lease": object(), "resources": object(), "lifecycle": object(),
               "reference_id": "native-fixture", "producer": None}
    server._adopt_original_native_source(original, runtime, admission, **options)
    runtime.adopt_native_original.assert_called_once_with(original, admission, **options)
    runtime.reset_mock()
    roots = (("/fixture/project/src", 9, 11, "directory"),)
    server._adopt_original_native_source(
        original, runtime, admission, auth_sha256="c" * 64, write_roots=roots, **options,
    )
    runtime.adopt_native_original.assert_called_once_with(
        original, admission, auth_sha256="c" * 64, write_roots=roots, **options,
    )


def test_native_hello_carries_unique_bounded_roots_with_the_same_auth_pin():
    from the_hive.native_original import NativeBindingError, native_original_hello_reply

    args = {"instance": "b" * 64, "hook_manifest": "sha256:" + "a" * 64,
            "auth_sha256": "c" * 64}
    pins = (("/fixture/project/src", 9, 11, "directory"), ("/fixture/project/docs", 9, 12, "file"))
    reply = native_original_hello_reply(**args, write_roots=pins)
    assert reply["write_roots"] == [
        {"path": "/fixture/project/src", "device": 9, "inode": 11, "kind": "directory"},
        {"path": "/fixture/project/docs", "device": 9, "inode": 12, "kind": "file"},
    ]
    with pytest.raises(NativeBindingError, match="native_write_root_binding"):
        native_original_hello_reply(**(args | {"auth_sha256": None}), write_roots=pins)
    for invalid in (
        pins + (("/fixture/project/src", 10, 13, "directory"),),
        (("relative", 9, 1, "directory"),), (("/fixture/../escape", 9, 1, "directory"),),
        (("/fixture/project/src", True, 1, "directory"),),
        tuple((f"/fixture/project/{i}/" + "a" * 990, 9, i + 1, "directory") for i in range(65)),
    ):
        with pytest.raises(NativeBindingError, match="native_write_root_binding"):
            native_original_hello_reply(**args, write_roots=invalid)
