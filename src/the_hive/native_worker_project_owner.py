"""Borrow a Worker worktree from the registered operator's Lifecycle owner."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
from dataclasses import replace
from functools import partial
import json
import os
from pathlib import Path
import socket
from struct import pack
import subprocess
import sys
from time import monotonic_ns, time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.headless_write_scope import HeadlessWriteScopeStore
    from the_hive.hive.runtime import HiveRuntime

from the_hive.dynamic_teamlead_gateway_socket import _CREDENTIALS, _receive_peer_packet, _require_live
from the_hive.fleet_worker_assignment_handoff import (
    WorkerAssignmentAuthorization, WorkerAssignmentQuery, WorkerProjectReservationQuery, WorkerSelectionPolicy,
)
from the_hive.fleet_worker_project_handoff import (
    WORKER_CAPACITY_READY, WORKER_CAPACITY_UNAVAILABLE,
    WorkerProjectHandoff, WorkerProjectHandoffError, lease_project_peer_fd,
)
from the_hive.native_mcp_child_launcher import _stop_worker
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.worker_spawn_ledger import PrincipalRole, VerifiedPrincipalV2
from the_hive.worktree_lifecycle import (
    UseLease, WorktreeLifecycleStore, _binding_from_payload, _binding_payload, _lease_from_payload, _lease_payload,
)


_LEASE_BYTES = 16_384
_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_child; raise SystemExit(serve_child())"
)
_AUTHORIZATION_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_authorization_child; "
    "raise SystemExit(serve_authorization_child())"
)
_PROJECT_RESERVATION_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_reservation_child; "
    "raise SystemExit(serve_reservation_child())"
)
_CAPACITY_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_capacity_child; "
    "raise SystemExit(serve_capacity_child())"
)


def _worker_capacity_ready(gate: dict) -> bool:
    return gate.get("raw_output") == "not_returned" and (
        (gate.get("allowed") is True and gate.get("reason_code") == "probe_ready")
        # The broker independently requires fresh evidence for the selected
        # model and account before it can consume this resource admission.
        or (gate.get("allowed") is False and gate.get("reason_code") == "probe_model_evidence_required")
    )


def serve_capacity_child() -> int:
    """Keep the existing probe publication lock held through one broker effect."""
    from the_hive.hive.hourly_probe import probe_capacity_guard

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 2:
        raise WorkerProjectHandoffError("worker_capacity_owner_unverified")
    with socket.socket(fileno=int(sys.argv[1])) as channel, probe_capacity_guard() as gate:
        if not _worker_capacity_ready(gate):
            channel.sendall(WORKER_CAPACITY_UNAVAILABLE)
            return 0
        channel.sendall(WORKER_CAPACITY_READY)
        if channel.recv(1):
            raise WorkerProjectHandoffError("worker_capacity_release_invalid")
    return 0


@contextmanager
def hold_operator_worker_capacity(
    deadline_ns: int, *, image: Path, uid: int, gid: int, home: str, user: str,
) -> Iterator[Callable[[], None]]:
    if (
        os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute()
        or type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0
    ):
        raise WorkerProjectHandoffError("worker_capacity_owner_unverified")
    with ExitStack() as held:
        supervisor, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        held.enter_context(supervisor)
        held.enter_context(child)
        supervisor.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        worker = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", _CAPACITY_CHILD, str(image / "src"), str(child.fileno())],
            user=uid, group=gid, extra_groups=(), pass_fds=(child.fileno(),), cwd="/",
            env={"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        held.callback(_stop_worker, worker)
        child.close()
        child_pidfd = os.pidfd_open(worker.pid)
        held.callback(os.close, child_pidfd)
        result = _receive_peer_packet(
            supervisor, (worker.pid, uid, gid), child_pidfd, deadline_ns, limit=len(WORKER_CAPACITY_UNAVAILABLE),
        )
        if result != WORKER_CAPACITY_READY:
            raise WorkerProjectHandoffError("worker_capacity_probe_unavailable")
        yield partial(_require_live, child_pidfd)
        supervisor.shutdown(socket.SHUT_WR)
        if worker.wait(timeout=max(0, deadline_ns - monotonic_ns()) / 1e9) != 0:
            raise WorkerProjectHandoffError("worker_capacity_release_unconfirmed")


def _authorize_worker_assignment(runtime: "HiveRuntime", query: WorkerAssignmentQuery) -> WorkerAssignmentAuthorization:
    from the_hive.hive.control_plane_store import HiveControlPlaneStore
    from the_hive.hive.work_dispatcher import HiveWorkDispatcher

    order = query.order
    with runtime.state.locked():
        dispatcher = HiveWorkDispatcher(HiveControlPlaneStore(runtime.state))
        package = dispatcher.leadership_workpackage(
            workpackage_id=order.work_package_id, expected_version=order.expected_version,
        )
        principal, authority_digest, worker_id = runtime.principals.require_native_worker_teamlead(
            principal_id=package.owner_teamlead_principal_id, runtime_teamlead_id=query.runtime_teamlead_id,
            repo_id=order.repo_id, dispatch_id=package.dispatch_id,
        )
        if principal.parent_principal_id != query.queen_id:
            raise WorkerProjectHandoffError("worker_assignment_queen_unverified")
        approved, topic_digest = dispatcher.authorize_worker_workpackage(
            authority=runtime.authority, teamlead_id=principal.principal_id, repo_id=order.repo_id,
            workpackage_id=order.work_package_id, expected_version=order.expected_version,
        )
        if approved != package:
            raise WorkerProjectHandoffError("worker_assignment_changed")
        return WorkerAssignmentAuthorization(
            approved, topic_digest,
            VerifiedPrincipalV2(principal.principal_id, PrincipalRole.TEAMLEADER, authority_digest), worker_id,
        )


def serve_authorization_child() -> int:
    """Run the existing WorkPackage and authority readers as the registered operator."""
    from the_hive.server import _runtime_layout, build_current_hive_runtime

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 1:
        raise WorkerProjectHandoffError("worker_assignment_owner_unverified")
    query = WorkerAssignmentQuery.decode(sys.stdin.buffer.read(8193))
    with build_current_hive_runtime(repository_roots=None, materialize_principals=False, read_only=True) as runtime:
        assignment = _authorize_worker_assignment(runtime, query)
        policies = _runtime_layout().read_attested_files(("codex-agent-classes.json", "codex-model-policy.json"))
        raw = replace(assignment, selection_policy=WorkerSelectionPolicy(
            policies["codex-agent-classes.json"].decode("utf-8"),
            policies["codex-model-policy.json"].decode("utf-8"),
        )).encode(query)
    if not 1 <= len(raw) <= MAX_HIVE_STATE_BYTES:
        raise WorkerProjectHandoffError("worker_authorization_size_invalid")
    sys.stdout.buffer.write(raw)
    return 0


def read_operator_worker_assignment(
    payload: bytes, deadline_ns: int, *, image: Path, uid: int, gid: int, home: str, user: str,
) -> bytes:
    if (
        os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute()
        or type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0
    ):
        raise WorkerProjectHandoffError("worker_assignment_owner_unverified")
    query = WorkerAssignmentQuery.decode(payload)
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise WorkerProjectHandoffError("worker_assignment_owner_deadline")
    child = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _AUTHORIZATION_CHILD, str(image / "src")],
        user=uid, group=gid, extra_groups=(), cwd="/",
        env={"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=remaining / 1e9, check=False,
    )
    if child.returncode != 0:
        raise WorkerProjectHandoffError("worker_assignment_owner_unverified")
    WorkerAssignmentAuthorization.decode(child.stdout, query)
    return child.stdout


def _reserve_worker_worktree(
    runtime: "HiveRuntime", scope_store: "HeadlessWriteScopeStore", request: WorkerProjectReservationQuery,
    *, broker_pid: int, broker_pidfd: int, now: int,
) -> UseLease:
    """Use the registered repository and the operator's existing write-scope attestation."""
    query = request.assignment
    approved = _authorize_worker_assignment(runtime, query)
    if not request.matches(approved):
        raise WorkerProjectHandoffError("worker_assignment_changed")
    repository = runtime.repositories.get(query.order.repo_id)
    common = repository.common_git_identity
    if common is None:
        raise WorkerProjectHandoffError("worker_project_origin_unverified")
    with scope_store._locked(repo_id=repository.repo_id):
        attestation = scope_store.available_worktree(approved.worker_id)
        if (
            attestation is None or attestation.repository_root != repository.local_root
            or (attestation.common_git_dir, attestation.common_git_device, attestation.common_git_inode)
            != (common.path, common.device, common.inode)
        ):
            raise WorkerProjectHandoffError("worker_project_origin_unverified")
        lifecycle = WorktreeLifecycleStore(runtime.state)
        with (
            scope_store._hold_registered_worktree(repository.local_root, attestation.worktree_path),
            lifecycle._owner_entry(),
        ):
            if _authorize_worker_assignment(runtime, query) != approved:
                raise WorkerProjectHandoffError("worker_assignment_changed")
            return lifecycle.begin_worker_use(
                attestation, session_id=query.order.request_id,
                assignment_id=approved.package.workpackage_id,
                owner_pid=broker_pid, owner_pidfd=broker_pidfd, now=now,
            )


def serve_reservation_child() -> int:
    from the_hive.headless_write_scope import HeadlessWriteScopeStore
    from the_hive.server import STATE_ROOT, build_current_hive_runtime

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 3:
        raise WorkerProjectHandoffError("worker_project_owner_unverified")
    broker_pid, broker_pidfd = map(int, sys.argv[1:])
    os.set_inheritable(broker_pidfd, False)
    request = WorkerProjectReservationQuery.decode(sys.stdin.buffer.read(8193))
    with build_current_hive_runtime(repository_roots=None, materialize_principals=False) as runtime:
        scope_store = HeadlessWriteScopeStore(
            STATE_ROOT / "headless-write-scope", storage_registry=runtime.repositories,
        )
        lease = _reserve_worker_worktree(
            runtime, scope_store, request, broker_pid=broker_pid, broker_pidfd=broker_pidfd, now=int(time()),
        )
    sys.stdout.buffer.write(_encode_lease(lease))
    return 0


def reserve_operator_worker_project(
    payload: bytes, broker_pid: int, broker_pidfd: int, deadline_ns: int, *,
    image: Path, uid: int, gid: int, home: str, user: str,
) -> bytes:
    if (
        os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute()
        or type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0
    ):
        raise WorkerProjectHandoffError("worker_project_owner_unverified")
    query = WorkerProjectReservationQuery.decode(payload).assignment
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise WorkerProjectHandoffError("worker_project_owner_deadline")
    child = subprocess.run(
        [sys.executable, "-I", "-B", "-c", _PROJECT_RESERVATION_CHILD, str(image / "src"),
         str(broker_pid), str(broker_pidfd)],
        user=uid, group=gid, extra_groups=(), cwd="/", pass_fds=(broker_pidfd,),
        env={"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=remaining / 1e9, check=False,
    )
    if child.returncode != 0 or not 1 <= len(child.stdout) <= _LEASE_BYTES:
        raise WorkerProjectHandoffError("worker_project_reservation_unverified")
    lease = _decode_lease(child.stdout)
    if (
        lease.owner_process.pid != broker_pid or lease.session_id != query.order.request_id
        or lease.assignment_id != query.order.work_package_id
    ):
        raise WorkerProjectHandoffError("worker_project_reservation_unverified")
    WorktreeLifecycleStore._require_worker_source_owner(lease, broker_pidfd)
    return child.stdout


def _encode_lease(lease: UseLease) -> bytes:
    return json.dumps(
        {"binding": _binding_payload(lease.binding), "lease": _lease_payload(lease)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _decode_lease(raw: bytes) -> UseLease:
    try:
        fields = json.loads(raw.decode("utf-8"))
        lease = _lease_from_payload(_binding_from_payload(fields["binding"]), fields["lease"])
        if _encode_lease(lease) != raw or lease.runtime_process is not None or lease.runtime_scope is not None:
            raise ValueError
        return lease
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise WorkerProjectHandoffError("native_worker_project_lease_unverified") from exc


def serve_child() -> int:
    """Run as the registered Lifecycle owner and keep the read transaction held."""
    from the_hive.server import build_current_hive_runtime

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 5:
        raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
    channel_fd, owner_fd, request_hex, deadline = sys.argv[1:]
    owner_pidfd = int(owner_fd)
    os.set_inheritable(owner_pidfd, False)
    request = WorkerProjectHandoff.decode(bytes.fromhex(request_hex))
    with socket.socket(fileno=int(channel_fd)) as channel:
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
        if _CREDENTIALS.unpack(credentials)[1:] != (0, 0):
            raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
        channel.settimeout(max(0, int(deadline) - monotonic_ns()) / 1e9)
        with build_current_hive_runtime(repository_roots=None, materialize_principals=False) as runtime:
            lifecycle = WorktreeLifecycleStore(runtime.state)
            lease = request.resolve(lifecycle, request.principal_id)
            with lifecycle.lease_worker_source(lease, owner_pidfd=owner_pidfd) as descriptor:
                body = _encode_lease(lease)
                if len(body) > _LEASE_BYTES or channel.sendmsg(
                    [body], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=i", descriptor))],
                ) != len(body):
                    raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
                if channel.recv(1):
                    raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
    return 0


@contextmanager
def borrow_operator_worktree(
    request: WorkerProjectHandoff, owner_pidfd: int, deadline_ns: int, *,
    image: Path, uid: int, gid: int, home: str, user: str,
) -> Iterator[tuple[UseLease, int, Callable[[], None]]]:
    """Use a private child of the Native supervisor, with the operator's privileges."""
    if (
        os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute()
        or type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0
    ):
        raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
    with ExitStack() as held:
        supervisor, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        held.enter_context(child)
        supervisor.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        held.callback(supervisor.close)
        worker = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", _CHILD, str(image / "src"),
             str(child.fileno()), str(owner_pidfd), request.encode().hex(), str(deadline_ns)],
            user=uid, group=gid, extra_groups=(), pass_fds=(child.fileno(), owner_pidfd), cwd="/",
            env={"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        held.callback(_stop_worker, worker)
        held.callback(supervisor.close)
        child.close()
        child_pidfd = os.pidfd_open(worker.pid)
        held.callback(os.close, child_pidfd)
        with lease_project_peer_fd(
            supervisor, child_pidfd, (worker.pid, uid, gid), limit=_LEASE_BYTES, deadline_ns=deadline_ns,
        ) as (payload, source_fd):
            lease = _decode_lease(payload)
            if request != WorkerProjectHandoff.from_lease(lease):
                raise WorkerProjectHandoffError("native_worker_project_lease_unverified")

            def require_current() -> None:
                _require_live(child_pidfd)
                WorktreeLifecycleStore._require_worker_source_owner(lease, owner_pidfd)

            require_current()
            yield lease, source_fd, require_current
        supervisor.shutdown(socket.SHUT_WR)
        if worker.wait(timeout=max(0, deadline_ns - monotonic_ns()) / 1e9) != 0:
            raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
