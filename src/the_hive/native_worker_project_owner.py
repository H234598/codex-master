"""Borrow a Worker worktree from the registered operator's Lifecycle owner."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
from dataclasses import asdict, dataclass, replace
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import resource
import socket
import stat
import select
from struct import pack
import subprocess
import sys
from tempfile import mkdtemp
from time import monotonic_ns, time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.headless_write_scope import HeadlessWriteScopeStore
    from the_hive.hive.runtime import HiveRuntime

from the_hive.dynamic_teamlead_gateway_socket import _CREDENTIALS, _receive_peer_packet, _require_live, _send, _wait
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_v1_admission_mount import (
    _attach_worker_view, _clone_worker_view, _unmount_worker_view, run_worker_host_mount_operation,
)
from the_hive.fleet_worker_assignment_handoff import (
    WorkerAssignmentAuthorization, WorkerAssignmentQuery, WorkerProjectReservationQuery, WorkerSelectionPolicy,
)
from the_hive.fleet_worker_project_handoff import (
    WORKER_CAPACITY_READY, WORKER_CAPACITY_UNAVAILABLE, WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE,
    WORKER_PROJECT_DIAGNOSTIC_CODES, WORKER_PROJECT_PLAN_FAILED_EXIT,
    WorkerProjectHandoff, WorkerProjectHandoffError, WorkerRuntimeUse, _read_worker_project_permissions,
    lease_project_peer_fd, send_worker_permission_bytes, worker_project_diagnostic_code,
)
from the_hive.native_owner_witness import (
    WORKER_PUBLICATION_BYTES, WORKER_PUBLICATION_REPLY_BYTES, WORKER_PUBLICATION_SECONDS,
    _hold_socket_peer_pidfd, _live_identity, receive_worker_publication_request, send_worker_publication_request,
)
from the_hive.native_mcp_child_launcher import _stop_worker
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.worker_spawn_ledger import PrincipalRole, VerifiedPrincipalV2, WorkerPermissionReceipt
from the_hive.worktree_lifecycle import (
    InitialWorkerUse, UseLease, WorktreeLifecycleStore,
    _binding_from_payload, _binding_payload, _lease_from_payload, _lease_payload, _worker_artifact_run_id,
)


_LEASE_BYTES = 16_384
_EXECUTOR_SCRATCH_RECEIVED = b"OK"
_EXECUTOR_PROJECT_SOURCE = b"PROJECT"
_WORKER_PROJECT_OPEN_FILES = 4096
_OPERATOR_IMAGE_ROOT = Path("/run/the-hive")
_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_child; raise SystemExit(serve_child())"
)
_AUTHORIZATION_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_authorization_child; "
    "raise SystemExit(serve_authorization_child())"
)
_PROJECT_PLAN_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_project_plan_child; "
    "raise SystemExit(serve_project_plan_child())"
)
_PROJECT_BIND_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_project_bind_child; "
    "raise SystemExit(serve_project_bind_child())"
)
_PROJECT_RETURN_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_project_return_child; "
    "raise SystemExit(serve_project_return_child())"
)
_CAPACITY_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_capacity_child; "
    "raise SystemExit(serve_capacity_child())"
)
_ORDER_PUBLICATION_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_worker_order_publication; "
    "raise SystemExit(serve_worker_order_publication())"
)


@contextmanager
def lease_worker_operator_image(
    image: Path, *, uid: int, gid: int, manifest_digest: str,
) -> Iterator[Path]:
    """Expose the held read-only release to the registered operator in PID 1's namespace."""
    if (
        (os.geteuid(), os.getegid()) != (0, 0) or not image.is_absolute()
        or type(uid) is not int or not 1 <= uid < 2**32 - 1
        or type(gid) is not int or not 1 <= gid < 2**32 - 1
    ):
        raise WorkerProjectHandoffError("native_worker_image_unverified")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    source_fd = os.open(image, flags)
    try:
        source = os.fstat(source_fd)
        if source.st_uid != uid or not os.fstatvfs(source_fd).f_flag & os.ST_RDONLY:
            raise WorkerProjectHandoffError("native_worker_image_unverified")
        manifest_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        with os.fdopen(os.open(".the-hive-runtime-manifest.json", manifest_flags, dir_fd=source_fd), "rb") as stream:
            manifest = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(manifest.st_mode) or manifest.st_uid != uid
                or not 1 <= manifest.st_size <= MAX_HIVE_STATE_BYTES
                or "sha256:" + sha256(stream.read(manifest.st_size + 1)).hexdigest() != manifest_digest
            ):
                raise WorkerProjectHandoffError("native_worker_image_unverified")
        # Linux can clone this view only in the namespace that owns its mount.
        detached = _clone_worker_view(source_fd)
    finally:
        os.close(source_fd)

    def publish():
        parent = _OPERATOR_IMAGE_ROOT.lstat()
        if (
            (parent.st_uid, parent.st_gid) != (0, 0) or not stat.S_ISDIR(parent.st_mode)
            or stat.S_IMODE(parent.st_mode) & 0o022
        ):
            raise WorkerProjectHandoffError("native_worker_image_unverified")
        stage = Path(mkdtemp(prefix=".worker-image-", dir=_OPERATOR_IMAGE_ROOT))
        target = stage / image.name
        try:
            os.chown(stage, 0, gid, follow_symlinks=False)
            stage_pin = stage.lstat()
            target.mkdir(mode=0o700)
            placeholder = target.lstat()
            descriptor = os.open(target, flags)
            try:
                mount_id = _attach_worker_view(detached, descriptor)
            finally:
                os.close(descriptor)
        except BaseException:
            if target.is_dir():
                target.rmdir()
            stage.rmdir()
            raise
        return stage, target, stage_pin, placeholder, mount_id

    try:
        stage, target, stage_pin, placeholder, mount_id = run_worker_host_mount_operation(publish)
    finally:
        os.close(detached)

    def require_stage() -> None:
        if not os.path.samestat(stage.lstat(), stage_pin):
            raise WorkerProjectHandoffError("native_worker_image_unverified")

    def set_operator_traversal(enabled: bool) -> None:
        descriptor = os.open(stage, flags)
        try:
            info = os.fstat(descriptor)
            if not os.path.samestat(info, stage_pin) or (info.st_uid, info.st_gid) != (0, gid):
                raise WorkerProjectHandoffError("native_worker_image_unverified")
            # The operator group can traverse this directory to reach the pinned
            # read-only image. Directory listing remains restricted to root.
            os.fchmod(descriptor, stat.S_IRWXU | (stat.S_IXGRP if enabled else 0))
        finally:
            os.close(descriptor)

    def verify_view() -> None:
        require_stage()
        descriptor = os.open(target, flags)
        try:
            if (
                not os.path.samestat(os.fstat(descriptor), source)
                or LocalFleetHomeV2Filesystem.mount_id(descriptor) != mount_id
                or not os.fstatvfs(descriptor).f_flag & os.ST_RDONLY
            ):
                raise WorkerProjectHandoffError("native_worker_image_unverified")
        finally:
            os.close(descriptor)

    def expose() -> None:
        verify_view()
        set_operator_traversal(True)

    def retire() -> None:
        set_operator_traversal(False)
        verify_view()
        _unmount_worker_view(str(target))
        if not os.path.samestat(target.lstat(), placeholder):
            raise WorkerProjectHandoffError("native_worker_image_unverified")
        target.rmdir()
        stage.rmdir()

    try:
        run_worker_host_mount_operation(expose)
        yield target
    except BaseException as error:
        try:
            run_worker_host_mount_operation(retire)
        except (OSError, ValueError):
            error.add_note("Worker runtime image retirement could not be confirmed")
        raise
    else:
        run_worker_host_mount_operation(retire)


def _worker_capacity_ready(gate: dict) -> bool:
    return gate.get("raw_output") == "not_returned" and (
        (gate.get("allowed") is True and gate.get("reason_code") == "probe_ready")
        # The broker independently requires fresh evidence for the selected
        # model and account before it can consume this resource admission.
        or (
            gate.get("allowed") is False
            and gate.get("reason_code") in (
                "probe_model_evidence_required", "probe_worker_usage_checked_by_broker",
            )
        )
    )


def _vault_observer_process_options(
    *, uid: int, gid: int, home: str, user: str,
) -> dict[str, object]:
    """Run the pinned Host owner as the desktop Vault observer."""
    try:
        account = pwd.getpwuid(uid)
        if (account.pw_name, account.pw_gid, account.pw_dir) != (user, gid, home):
            raise WorkerProjectHandoffError("worker_project_observer_unverified")
        groups = tuple(sorted(set(os.getgrouplist(user, gid))))
    except (KeyError, OSError) as exc:
        raise WorkerProjectHandoffError("worker_project_observer_unverified") from exc
    return {
        "user": uid,
        "group": gid,
        "extra_groups": groups,
        "cwd": "/",
        "env": {
            "HOME": home, "USER": user, "LOGNAME": user,
            "PATH": "/usr/bin:/bin", "LC_ALL": "C",
        },
    }


def serve_worker_order_publication() -> int:
    """Publish through the pinned Host owner after one fresh Queen authorization."""
    from the_hive.server import (
        AgentError, _publish_pool_worker_order, build_current_hive_runtime,
        public_error_payload, validate_tool_call,
    )

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 2:
        raise WorkerProjectHandoffError("worker_order_publication_unverified")
    with socket.socket(fileno=int(sys.argv[1])) as channel:
        channel.settimeout(WORKER_PUBLICATION_SECONDS)
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        root_peer = _CREDENTIALS.unpack(
            channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size),
        )
        if root_peer[0] <= 0 or root_peer[1:] != (0, 0):
            raise WorkerProjectHandoffError("worker_order_publication_unverified")
        try:
            with _hold_socket_peer_pidfd(channel) as pidfd:
                deadline_ns = monotonic_ns() + WORKER_PUBLICATION_SECONDS * 10**9
                request = receive_worker_publication_request(channel, root_peer, pidfd, deadline_ns)
            queen, repo, args = json.loads(request)
            if type(queen) is not str or type(repo) is not str or type(args) is not dict:
                raise AgentError("native_worker_order_publication_invalid")
            _, validated = validate_tool_call("worker_order_prepare", args)
            if validated["repo_id"] != repo:
                raise AgentError("native_assignment_queen_project_unbound")

            def require_current() -> None:
                channel.sendall(b"QC")
                if channel.recv(3) != b"OK":
                    raise AgentError("native_assignment_queen_project_unbound")

            with build_current_hive_runtime(repository_roots=None, materialize_principals=False) as runtime:
                result = _publish_pool_worker_order(runtime, queen, validated, require_current)
        except Exception as exc:
            result = public_error_payload(exc)
        channel.sendall(json.dumps(result, separators=(",", ":"), ensure_ascii=True).encode())
        if channel.recv(3) != b"OK":
            raise WorkerProjectHandoffError("worker_order_publication_unconfirmed")
    return 0


def publish_operator_worker_order(
    payload: bytes, queen_id: str, repository_id: str,
    require_current: Callable[[], None], deadline_ns: int, *,
    image: Path, uid: int, gid: int, home: str, user: str,
) -> bytes:
    if os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute():
        raise WorkerProjectHandoffError("worker_order_publication_unverified")
    try:
        args = json.loads(payload)
        if type(args) is not dict:
            raise ValueError
        request = json.dumps([queen_id, repository_id, args], separators=(",", ":"), ensure_ascii=False).encode()
    except (ValueError, RecursionError):
        raise WorkerProjectHandoffError("worker_order_publication_invalid") from None
    if len(request) > WORKER_PUBLICATION_BYTES or monotonic_ns() >= deadline_ns:
        raise WorkerProjectHandoffError("worker_order_publication_invalid")
    with ExitStack() as held:
        native, operator = socket.socketpair(type=socket.SOCK_SEQPACKET)
        held.enter_context(native)
        held.enter_context(operator)
        native.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        operator.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        native.setblocking(False)
        child = run_worker_host_mount_operation(partial(
            subprocess.Popen,
            [sys.executable, "-I", "-B", "-c", _ORDER_PUBLICATION_CHILD, str(image / "src"), str(operator.fileno())],
            pass_fds=(operator.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **_vault_observer_process_options(uid=uid, gid=gid, home=home, user=user),
        ))
        held.callback(_stop_worker, child)
        operator.close()
        pidfd = os.pidfd_open(child.pid)
        held.callback(os.close, pidfd)
        send_worker_publication_request(native, pidfd, request, deadline_ns)
        credentials = (child.pid, uid, gid)
        result = _receive_peer_packet(native, credentials, pidfd, deadline_ns, limit=WORKER_PUBLICATION_REPLY_BYTES)
        authorized = result == b"QC"
        if authorized:
            require_current()
            _send(native, pidfd, b"OK", deadline_ns)
            result = _receive_peer_packet(native, credentials, pidfd, deadline_ns, limit=WORKER_PUBLICATION_REPLY_BYTES)
        response = json.loads(result)
        if type(response) is not dict or (response.get("status") == "ready" and not authorized):
            raise WorkerProjectHandoffError("worker_order_publication_invalid")
        _send(native, pidfd, b"OK", deadline_ns)
        return result


def serve_capacity_child() -> int:
    """Keep the existing probe publication lock held through one broker effect."""
    from the_hive.dynamic_teamlead_model_evidence import refresh_hourly_probe
    from the_hive.hive.hourly_probe import probe_capacity_guard, read_probe_gate

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 3:
        raise WorkerProjectHandoffError("worker_capacity_owner_unverified")
    descriptor, deadline_ns = map(int, sys.argv[1:])
    if deadline_ns <= monotonic_ns():
        raise WorkerProjectHandoffError("worker_capacity_owner_unverified")
    with socket.socket(fileno=descriptor) as channel:
        if read_probe_gate(worker_capacity=True)["reason_code"] in {"probe_red", "probe_stale"}:
            # The service publishes under the same lock as the capacity guard.
            # Refresh before acquiring that lock, then read the result under it.
            refresh_hourly_probe(Path.home(), deadline_ns)
        with probe_capacity_guard(worker_capacity=True) as gate:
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
        worker = run_worker_host_mount_operation(partial(
            subprocess.Popen,
            [
                sys.executable, "-I", "-B", "-c", _CAPACITY_CHILD, str(image / "src"),
                str(child.fileno()), str(deadline_ns),
            ],
            user=uid, group=gid, extra_groups=(), pass_fds=(child.fileno(),), cwd="/",
            env={"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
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
    from the_hive.queen_launch import _usage_account_for_profile
    from the_hive.queen_runtime import QueenRuntimeError
    from the_hive.server import _runtime_layout, build_current_hive_runtime

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 1:
        raise WorkerProjectHandoffError("worker_assignment_owner_unverified")
    query = WorkerAssignmentQuery.decode(sys.stdin.buffer.read(8193))
    with build_current_hive_runtime(repository_roots=None, materialize_principals=False, read_only=True) as runtime:
        assignment = _authorize_worker_assignment(runtime, query)
        policies = _runtime_layout().read_attested_files(("codex-agent-classes.json", "codex-model-policy.json"))
        usage_root = Path.home() / ".local/share/codex-usage"
        aliases = []
        for profile in query.profile_ids:
            try:
                account = _usage_account_for_profile(usage_root, profile, os.geteuid())
            except (OSError, QueenRuntimeError, ValueError):
                continue
            aliases.append((profile, account))
        raw = replace(
            assignment, profile_usage_accounts=tuple(aliases),
            selection_policy=WorkerSelectionPolicy(
                policies["codex-agent-classes.json"].decode("utf-8"),
                policies["codex-model-policy.json"].decode("utf-8"),
            ),
        ).encode(query)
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
    child = run_worker_host_mount_operation(partial(
        subprocess.run,
        [sys.executable, "-I", "-B", "-c", _AUTHORIZATION_CHILD, str(image / "src")],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=remaining / 1e9, check=False,
        **_vault_observer_process_options(uid=uid, gid=gid, home=home, user=user),
    ))
    if child.returncode != 0:
        raise WorkerProjectHandoffError("worker_assignment_owner_unverified")
    WorkerAssignmentAuthorization.decode(child.stdout, query)
    return child.stdout


def _reserve_worker_worktree(
    runtime: "HiveRuntime", scope_store: "HeadlessWriteScopeStore", request: WorkerProjectReservationQuery,
    *, broker_pid: int, broker_pidfd: int, now: int,
) -> tuple[UseLease, bool]:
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
        attestation = scope_store.available_worktree(
            approved.worker_id, assignment_id=approved.package.workpackage_id,
        )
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
            existing = lifecycle.active_use_for_assignment(
                approved.package.workpackage_id, principal_id=attestation.agent_id, session_id=query.order.request_id,
            )
            lease = lifecycle.begin_worker_use(
                attestation, session_id=query.order.request_id,
                assignment_id=approved.package.workpackage_id,
                owner_pid=broker_pid, owner_pidfd=broker_pidfd, now=now,
            )
            return lease, existing is None


def _require_same_worker_assignment(
    runtime: "HiveRuntime", query: WorkerAssignmentQuery, approval: WorkerAssignmentAuthorization,
) -> None:
    if _authorize_worker_assignment(runtime, query) != approval:
        raise WorkerProjectHandoffError("worker_assignment_changed")


def _plan_worker_worktree(
    runtime: "HiveRuntime", scope_store: "HeadlessWriteScopeStore", request: WorkerProjectReservationQuery,
    *, broker_pid: int, broker_pidfd: int, broker_gid: int, mcs_pair: str, generation: int, now: int,
) -> tuple[UseLease, bytes]:
    from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
    from the_hive.fleet_worker_project_permissions import _read_receipt
    from the_hive.runtime_process import _producer_directory
    from the_hive.server import _worktree_create_for_agent_owned

    query = request.assignment
    registered = runtime.repositories.get(query.order.repo_id)
    if registered.common_git_identity is None:
        raise WorkerProjectHandoffError("worker_project_origin_unverified")
    lifecycle = WorktreeLifecycleStore(runtime.state)
    with scope_store._locked(repo_id=registered.repo_id), lifecycle.hold_owner_inputs():
        approval = _authorize_worker_assignment(runtime, query)
        if not request.matches(approval):
            raise WorkerProjectHandoffError("worker_assignment_changed")
        # Validate the WorkPackage's write declarations before claiming the worktree.
        declarations = scope_store._normalize_declared_paths(approval.package.write_paths)
        attestation = scope_store.available_worktree(approval.worker_id, assignment_id=approval.package.workpackage_id)
        fresh_worktree = attestation is None
        if attestation is None:
            with runtime.repositories.storage_access(
                registered.repo_id, common_git_identity=registered.common_git_identity.key,
                expected_generation=runtime.repositories.storage_generation,
            ) as access:
                _require_same_worker_assignment(runtime, query, approval)
                _live_identity(broker_pidfd, broker_pid)
                worktree = "worker-" + sha256(query.order.request_id.encode("ascii")).hexdigest()[:32]
                result = _worktree_create_for_agent_owned(
                    approval.worker_id, worktree, None, registered=registered, access=access,
                    lifecycle=lifecycle, approved_worker=approval, scope_store=scope_store,
                    initial_worker_use=InitialWorkerUse(
                        query.order.request_id, approval.package.workpackage_id, broker_pid, broker_pidfd, now,
                    ),
                )
                lease = result["worker_lease"]
                attestation = result["worker_attestation"]
                created = True
        else:
            lease, created = _reserve_worker_worktree(
                runtime, scope_store, request, broker_pid=broker_pid, broker_pidfd=broker_pidfd, now=now,
            )
        try:
            if fresh_worktree:
                _require_same_worker_assignment(runtime, query, approval)
            scope = scope_store.bind(
                approval.worker_id, registered.local_root, approval.package.write_paths,
                assignment_id=lease.assignment_id, provider_generation=generation,
                expected_attestation_id=attestation.attestation_id,
            )
            with (
                runtime.repositories.storage_access(
                    registered.repo_id, common_git_identity=registered.common_git_identity.key,
                    expected_generation=runtime.repositories.storage_generation,
                ) as access,
                NativeWorkerWorkspace.lease_project_view(
                    lifecycle, lease, scope_store, scope, owner_pidfd=broker_pidfd,
                ) as (_, workspace),
            ):
                run_id = _worker_artifact_run_id(lease)
                location = access.location("artifacts", object_id=run_id)
                if location.relative_parts:
                    location = _producer_directory(access, "artifacts", run_id)
                info = os.fstat(location.dir_fd)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise WorkerProjectHandoffError("worker_project_receipt_location_unverified")
                receipt = workspace.persist_permissions(location, lease, broker_gid, mcs_pair)
                return lease, _read_receipt(location.dir_fd, receipt)
        except Exception as error:
            if created:
                try:
                    # The child has not sent a reply. This lease has never been eligible for a mount or start.
                    if attestation.lifecycle == "available":
                        current = scope_store._read_unlocked(attestation.attestation_id)
                        if current != attestation:
                            # The journal can publish the record before bind reports a write failure.
                            expected = scope_store._replace(
                                attestation, lifecycle="bound", assignment_id=lease.assignment_id,
                                provider_generation=generation,
                                declared_write_paths=scope_store._verify_declared_paths(
                                    attestation.worktree_path, declarations,
                                ),
                            )
                            if current != expected:
                                raise WorkerProjectHandoffError("worker_project_scope_changed")
                            with scope_store.producer_guard(scope_store._bound_scope(expected)):
                                scope_store._write_unlocked(attestation)
                    lifecycle.abort_unstarted_worker_plan(lease, owner_pidfd=broker_pidfd, now=now)
                except Exception:
                    error.add_note("Worker project preparation rollback could not be confirmed")
            raise


def _cancel_worker_worktree_plan(
    runtime: "HiveRuntime", scope_store: "HeadlessWriteScopeStore", request: WorkerProjectReservationQuery,
    *, broker_pidfd: int, generation: int, now: int,
) -> None:
    """Release an exact pending project after the Native owner confirms pre-start rollback."""
    order = request.assignment.order
    lifecycle = WorktreeLifecycleStore(runtime.state)
    with scope_store._locked(repo_id=order.repo_id), lifecycle._owner_entry():
        lease = lifecycle.active_use_for_assignment(
            order.work_package_id, principal_id=request.worker_id, session_id=order.request_id,
        )
        if lease is None:
            return
        if lease.runtime_process is not None or lease.runtime_scope is not None:
            raise WorkerProjectHandoffError("worker_project_scope_changed")
        document = lifecycle._read_locked()
        tree = lifecycle._require_pending_worker_source(document, lease)
        lifecycle._require_worker_source_owner(lease, broker_pidfd)
        scope = scope_store._read_unlocked(tree["origin"]["attestation_id"])
        if scope.agent_id != lease.principal_id or (
            scope.worktree_path, scope.worktree_device, scope.worktree_inode
        ) != (lease.binding.canonical_source_path, lease.binding.device, lease.binding.inode):
            raise WorkerProjectHandoffError("worker_project_scope_changed")
        if scope.lifecycle == "bound":
            if scope.assignment_id != lease.assignment_id or scope.provider_generation != generation:
                raise WorkerProjectHandoffError("worker_project_scope_changed")
            with scope_store.producer_guard(scope_store._bound_scope(scope)):
                scope_store._write_unlocked(replace(
                    scope, lifecycle="available", assignment_id=None, provider_generation=None, declared_write_paths=(),
                ))
        elif scope.lifecycle != "available":
            raise WorkerProjectHandoffError("worker_project_scope_changed")
        lifecycle.abort_unstarted_worker_plan(lease, owner_pidfd=broker_pidfd, now=now)


def _worker_project_runtime() -> "HiveRuntime":
    from the_hive.server import build_current_hive_runtime

    # Lifecycle holds every registered project's checked descriptors together.
    # A nested project check needs room to open its own fresh set as well.
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = _WORKER_PROJECT_OPEN_FILES
    if hard != resource.RLIM_INFINITY:
        target = min(target, hard)
    if soft != resource.RLIM_INFINITY and soft < target:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    return build_current_hive_runtime(repository_roots=None, materialize_principals=False)


def serve_project_plan_child() -> int:
    from the_hive.fleet_worker_project_permissions import WorkerProjectPermissionError
    from the_hive.headless_write_scope import HeadlessWriteScopeFailure
    from the_hive.server import AgentError
    from the_hive.worktree_lifecycle import WorktreeLifecycleError

    try:
        return _serve_project_plan_child()
    except (
        AgentError, HeadlessWriteScopeFailure, WorkerProjectHandoffError,
        WorkerProjectPermissionError, WorktreeLifecycleError, OSError,
    ) as error:
        code = worker_project_diagnostic_code(error)
        if code is None:
            if isinstance(error, HeadlessWriteScopeFailure):
                code = "worker_project_scope_changed"
            elif isinstance(error, OSError):
                code = "worker_project_plan_io_failure"
        if code is None:
            raise
        sys.stdout.buffer.write(code.encode("ascii"))
        return WORKER_PROJECT_PLAN_FAILED_EXIT


def _serve_project_plan_child() -> int:
    from the_hive.headless_write_scope import HeadlessWriteScopeStore
    from the_hive.server import AgentError, STATE_ROOT

    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 7:
        raise WorkerProjectHandoffError("worker_project_owner_unverified")
    channel_fd, broker_pid, broker_pidfd, broker_gid, generation = map(int, sys.argv[1:6])
    os.set_inheritable(broker_pidfd, False)
    with socket.socket(fileno=channel_fd) as channel:
        os.set_inheritable(channel_fd, False)
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
        if (
            channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET
            or _CREDENTIALS.unpack(credentials)[1:] != (0, 0)
        ):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")
        request = WorkerProjectReservationQuery.decode(sys.stdin.buffer.read(8193))
        with _worker_project_runtime() as runtime:
            scope_store = HeadlessWriteScopeStore(
                STATE_ROOT / "headless-write-scope", storage_registry=runtime.repositories,
                allow_unrelated_tracking_appends=True,
            )
            if not sys.argv[6]:
                _cancel_worker_worktree_plan(
                    runtime, scope_store, request, broker_pidfd=broker_pidfd, generation=generation, now=int(time()),
                )
                sys.stdout.buffer.write(b"OK")
                return 0
            try:
                lease, plan = _plan_worker_worktree(
                    runtime, scope_store, request, broker_pid=broker_pid, broker_pidfd=broker_pidfd,
                    broker_gid=broker_gid, mcs_pair=sys.argv[6], generation=generation, now=int(time()),
                )
            except AgentError as error:
                if str(error) != WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE.decode("ascii"):
                    raise
                _live_identity(broker_pidfd, broker_pid)
                sys.stdout.buffer.write(WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE)
                return 0
    result = _encode_lease(lease) + b"\n" + plan
    if len(result) > MAX_HIVE_STATE_BYTES:
        raise WorkerProjectHandoffError("worker_project_reservation_unverified")
    sys.stdout.buffer.write(result)
    return 0


def plan_operator_worker_project(
    payload: bytes, broker_pid: int, broker_pidfd: int, deadline_ns: int, *,
    image: Path, uid: int, gid: int, home: str, user: str,
    projection: tuple[int, int, str],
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
    native, operator = socket.socketpair(type=socket.SOCK_SEQPACKET)
    try:
        with native, operator:
            child = run_worker_host_mount_operation(partial(
                subprocess.run,
                [sys.executable, "-I", "-B", "-c", _PROJECT_PLAN_CHILD, str(image / "src"),
                 str(operator.fileno()), str(broker_pid), str(broker_pidfd), *(str(value) for value in projection)],
                pass_fds=(operator.fileno(), broker_pidfd),
                input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=remaining / 1e9, check=False,
                **_vault_observer_process_options(uid=uid, gid=gid, home=home, user=user),
            ))
    except subprocess.TimeoutExpired as error:
        raise WorkerProjectHandoffError("worker_project_owner_deadline") from error
    if child.returncode == WORKER_PROJECT_PLAN_FAILED_EXIT and len(child.stdout) <= 96:
        code = child.stdout.decode("ascii", errors="replace")
        if code in WORKER_PROJECT_DIAGNOSTIC_CODES:
            raise WorkerProjectHandoffError(code)
    if projection[2] and child.returncode == 0 and child.stdout == WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE:
        _live_identity(broker_pidfd, broker_pid)
        return child.stdout
    header, _, plan = child.stdout.partition(b"\n")
    if not projection[2] and child.returncode == 0 and child.stdout == b"OK":
        return child.stdout
    if (
        child.returncode != 0 or not 1 <= len(header) <= _LEASE_BYTES
        or len(child.stdout) > MAX_HIVE_STATE_BYTES
        or not plan
    ):
        raise WorkerProjectHandoffError("worker_project_reservation_unverified")
    lease = _decode_lease(header)
    if (
        lease.owner_process.pid != broker_pid or lease.session_id != query.order.request_id
        or lease.assignment_id != query.order.work_package_id
    ):
        raise WorkerProjectHandoffError("worker_project_reservation_unverified")
    WorktreeLifecycleStore._require_worker_source_owner(lease, broker_pidfd)
    return child.stdout


@contextmanager
def _lease_worker_executor_producer(
    runtime: "HiveRuntime", lifecycle: WorktreeLifecycleStore, lease: UseLease, *,
    prepared: UseLease, permissions: WorkerPermissionReceipt, mcs_pair: str,
) -> Iterator[tuple[int, bytes]]:
    """Keep the Worker's registered disk producer pinned through the handoff."""
    from the_hive.fleet_worker_project_permissions import (
        _decode_worker_permission_plan, _read_receipt, _receipt_location,
    )

    runtime.config.revalidate_digest()
    registry = runtime.repositories
    projects = [
        project for row in runtime.config.repositories
        if (project := registry.get(str(row["repo_id"]))).common_git_identity is not None
        and project.common_git_identity.path == lease.binding.git_common_directory
    ]
    if len(projects) != 1:
        raise WorkerProjectHandoffError("worker_executor_scratch_project_unverified")
    project = projects[0]
    with registry.storage_access(
        project.repo_id, common_git_identity=project.common_git_identity.key,
        expected_generation=registry.storage_generation,
    ) as access:
        run_id = _worker_artifact_run_id(lease)
        artifact = access.location("artifacts", object_id=run_id)
        raw = _read_receipt(_receipt_location(artifact, prepared), permissions)
        _decode_worker_permission_plan(raw, prepared, mcs_pair)
        path = lifecycle.create_temporary_producer(
            lease, registry, access=access, project_id=project.repo_id, run_id=run_id,
            now=int(time()), reuse_existing=True,
        )
        with lifecycle.lease_temporary_producer_fd(
            lease, registry, access=access, project_id=project.repo_id, run_id=run_id, producer_path=path,
        ) as descriptor:
            yield descriptor, raw


def _handoff_worker_executor_inputs(
    channel: socket.socket, peer: tuple[int, int, int], bound: UseLease,
    project_source: int, scratch: int, permission_bytes: bytes, deadline_ns: int,
) -> None:
    with _hold_socket_peer_pidfd(channel) as native_pidfd:
        _live_identity(native_pidfd, peer[0])
        for payload, descriptor in (
            (_encode_lease(bound), scratch), (_EXECUTOR_PROJECT_SOURCE, project_source),
        ):
            _wait(channel, native_pidfd, select.POLLOUT, deadline_ns)
            rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=i", descriptor))]
            if channel.sendmsg([payload], rights, socket.MSG_DONTWAIT) != len(payload):
                raise WorkerProjectHandoffError("worker_executor_inputs_handoff_unverified")
        send_worker_permission_bytes(channel, native_pidfd, permission_bytes, deadline_ns=deadline_ns)
        if _receive_peer_packet(
            channel, peer, native_pidfd, deadline_ns, limit=len(_EXECUTOR_SCRATCH_RECEIVED),
        ) != _EXECUTOR_SCRATCH_RECEIVED:
            raise WorkerProjectHandoffError("worker_executor_inputs_handoff_unverified")


def serve_project_bind_child() -> int:
    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) not in {6, 11}:
        raise WorkerProjectHandoffError("worker_project_runtime_unverified")
    channel_fd, owner_fd, worker_fd, group_fd, workspace_fd = map(int, sys.argv[1:6])
    scratch_deadline = None
    if len(sys.argv) == 11:
        if sys.argv[6] != "--executor-scratch":
            raise WorkerProjectHandoffError("worker_project_runtime_unverified")
        scratch_deadline = int(sys.argv[7])
        mcs_pair = sys.argv[8]
        permissions = WorkerPermissionReceipt(sys.argv[9], int(sys.argv[10]))
        if permissions.size > MAX_HIVE_STATE_BYTES:
            raise WorkerProjectHandoffError("worker_project_receipt_unverified")
    for descriptor in (channel_fd, owner_fd, worker_fd, group_fd, workspace_fd):
        os.set_inheritable(descriptor, False)
    with socket.socket(fileno=channel_fd) as channel:
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
        if (
            channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET
            or _CREDENTIALS.unpack(credentials)[1:] != (0, 0)
        ):
            raise WorkerProjectHandoffError("worker_project_runtime_unverified")
        observed = WorkerRuntimeUse.decode(sys.stdin.buffer.read(8193))
        request = observed.project
        with _worker_project_runtime() as runtime:
            lifecycle = WorktreeLifecycleStore(runtime.state)
            with lifecycle.hold_owner_inputs(), ExitStack() as descriptors:
                lease = lifecycle.active_use_for_assignment(
                    request.assignment_id, lease_id=request.lease_id, principal_id=request.principal_id,
                )
                if lease is None or (
                    WorkerProjectHandoff.from_lease(lease) != request
                    and (
                        lease.runtime_scope is None
                        or lease.revision <= request.revision or lease.fence <= request.fence
                    )
                ):
                    raise WorkerProjectHandoffError("worker_project_runtime_unverified")
                if scratch_deadline is not None:
                    with lifecycle.lease_worker_source(lease, owner_pidfd=owner_fd) as source:
                        project_source = os.dup(source)
                    descriptors.callback(os.close, project_source)
                bound = lifecycle.bind_worker_runtime(
                    lease, observed.process, worker_fd, group_fd,
                    now=int(time()), owner_pidfd=owner_fd, workspace_fd=workspace_fd,
                )
                if scratch_deadline is not None:
                    with _lease_worker_executor_producer(
                        runtime, lifecycle, bound, prepared=lease,
                        permissions=permissions, mcs_pair=mcs_pair,
                    ) as (scratch, permission_bytes):
                        _handoff_worker_executor_inputs(
                            channel, _CREDENTIALS.unpack(credentials), bound,
                            project_source, scratch, permission_bytes, scratch_deadline,
                        )
                    return 0
    sys.stdout.buffer.write(_encode_lease(bound))
    return 0


def bind_operator_worker_runtime(
    observed: WorkerRuntimeUse, descriptors: tuple[int, int, int, int], deadline_ns: int, *,
    image: Path, uid: int, gid: int, home: str, user: str,
    prepare_executor: Callable[[UseLease, int, int, bytes], None] | None = None,
    permissions: WorkerPermissionReceipt | None = None, mcs_pair: str | None = None,
) -> bytes:
    """Bind the Worker and optionally borrow its registered producer during preparation."""
    if (
        os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute()
        or type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0
    ):
        raise WorkerProjectHandoffError("worker_project_runtime_unverified")
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise WorkerProjectHandoffError("worker_project_owner_deadline")
    native, operator = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with native, operator, ExitStack() as cleanup:
        held = (operator.fileno(), *descriptors)
        command = [
            sys.executable, "-I", "-B", "-c", _PROJECT_BIND_CHILD, str(image / "src"),
            *(str(fd) for fd in held),
        ]
        options = _vault_observer_process_options(uid=uid, gid=gid, home=home, user=user)
        if prepare_executor is None:
            child = run_worker_host_mount_operation(partial(
                subprocess.run, command, pass_fds=held,
                input=observed.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=remaining / 1e9, check=False, **options,
            ))
            if child.returncode != 0:
                raise WorkerProjectHandoffError("worker_project_runtime_unverified")
            _verify_operator_worker_binding(observed, descriptors[0], child.stdout)
            return child.stdout
        for endpoint in (native, operator):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        if type(permissions) is not WorkerPermissionReceipt or type(mcs_pair) is not str:
            raise WorkerProjectHandoffError("worker_project_receipt_unverified")
        if permissions.size > MAX_HIVE_STATE_BYTES:
            raise WorkerProjectHandoffError("worker_project_receipt_unverified")
        command.extend(("--executor-scratch", str(deadline_ns), mcs_pair, permissions.sha256, str(permissions.size)))
        child = run_worker_host_mount_operation(partial(
            subprocess.Popen, command, pass_fds=held,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options,
        ))
        cleanup.callback(_stop_worker, child)
        operator.close()
        child_pidfd = os.pidfd_open(child.pid)
        cleanup.callback(os.close, child_pidfd)
        child.stdin.write(observed.encode())
        child.stdin.close()
        credentials = (child.pid, uid, gid)
        with (
            lease_project_peer_fd(
                native, child_pidfd, credentials, limit=_LEASE_BYTES, deadline_ns=deadline_ns,
            ) as (payload, scratch),
            lease_project_peer_fd(
                native, child_pidfd, credentials, limit=len(_EXECUTOR_PROJECT_SOURCE), deadline_ns=deadline_ns,
            ) as (source_marker, project_source),
        ):
            bound = _verify_operator_worker_binding(observed, descriptors[0], payload)
            producer = os.fstat(scratch)
            workspace = os.fstat(descriptors[3])
            if (
                not stat.S_ISDIR(producer.st_mode)
                or producer.st_uid != uid
                or stat.S_IMODE(producer.st_mode) != 0o700
                or (workspace.st_dev, workspace.st_ino) != (bound.binding.device, bound.binding.inode)
            ):
                raise WorkerProjectHandoffError("worker_executor_scratch_handoff_unverified")
            source = os.fstat(project_source)
            if (
                source_marker != _EXECUTOR_PROJECT_SOURCE
                or not stat.S_ISDIR(source.st_mode)
                or not os.path.samestat(source, workspace)
            ):
                raise WorkerProjectHandoffError("worker_executor_source_handoff_unverified")
            permission_bytes = _read_worker_project_permissions(
                native, child_pidfd, credentials, permissions, deadline_ns=deadline_ns,
            )
            prepare_executor(bound, project_source, scratch, permission_bytes)
            _send(native, child_pidfd, _EXECUTOR_SCRATCH_RECEIVED, deadline_ns)
        if child.wait(timeout=max(0, deadline_ns - monotonic_ns()) / 1e9) != 0:
            raise WorkerProjectHandoffError("worker_project_runtime_unverified")
        return payload


def _verify_operator_worker_binding(observed: WorkerRuntimeUse, owner_pidfd: int, raw: bytes) -> UseLease:
    from the_hive.runtime_process import WorkerServiceScopeIdentity

    if not 1 <= len(raw) <= _LEASE_BYTES:
        raise WorkerProjectHandoffError("worker_project_runtime_unverified")
    bound = _decode_lease(raw, bound=True)
    request = observed.project
    post = observed.process
    scope, process = bound.runtime_scope, bound.runtime_process
    if (
        (bound.lease_id, bound.principal_id, bound.assignment_id)
        != (request.lease_id, request.principal_id, request.assignment_id)
        or bound.revision <= request.revision or bound.fence <= request.fence
        or type(scope) is not WorkerServiceScopeIdentity
        or (scope.unit_name, scope.invocation_id, scope.device, scope.inode, scope.worker_uid, scope.worker_gid)
        != (post.unit_name, post.invocation_id, post.cgroup_dev, post.cgroup_ino, post.agent_uid, post.agent_gid)
        or process is None
        or (process.pid, process.start_time_ticks) != (post.main_process.pid, post.main_process.start_time)
    ):
        raise WorkerProjectHandoffError("worker_project_runtime_unverified")
    WorktreeLifecycleStore._require_worker_source_owner(bound, owner_pidfd)
    return bound


def _encode_lease(lease: UseLease) -> bytes:
    return json.dumps(
        {"binding": _binding_payload(lease.binding), "lease": _lease_payload(lease)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _decode_lease(raw: bytes, *, bound: bool = False) -> UseLease:
    try:
        fields = json.loads(raw.decode("utf-8"))
        lease = _lease_from_payload(_binding_from_payload(fields["binding"]), fields["lease"])
        if (
            _encode_lease(lease) != raw
            or (lease.runtime_process is not None) != bound or (lease.runtime_scope is not None) != bound
        ):
            raise ValueError
        return lease
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise WorkerProjectHandoffError("native_worker_project_lease_unverified") from exc


@dataclass(frozen=True, slots=True, repr=False)
class WorkerProjectReturn:
    prepared: UseLease
    bound: UseLease | None
    permissions: WorkerPermissionReceipt
    mcs_pair: str

    @property
    def lease(self) -> UseLease:
        return self.prepared if self.bound is None else self.bound

    def encode(self) -> bytes:
        return json.dumps({
            "prepared": _encode_lease(self.prepared).decode("utf-8"),
            "bound": None if self.bound is None else _encode_lease(self.bound).decode("utf-8"),
            "permissions": asdict(self.permissions),
            "mcs_pair": self.mcs_pair,
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes, *, allow_retired_pending: bool = False) -> "WorkerProjectReturn":
        from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs
        from the_hive.fleet_worker_project_permissions import require_worker_return_binding

        try:
            data = json.loads(raw.decode("utf-8"))
            bound = data["bound"]
            request = cls(
                _decode_lease(data["prepared"].encode("utf-8")),
                None if bound is None else _decode_lease(bound.encode("utf-8"), bound=True),
                WorkerPermissionReceipt(**data["permissions"]), data["mcs_pair"],
            )
            if request.bound is None:
                if not allow_retired_pending:
                    raise ValueError
                agent_unit_name_for_mcs(request.mcs_pair)
            else:
                require_worker_return_binding(request.prepared, request.bound, request.mcs_pair)
            if request.permissions.size > MAX_HIVE_STATE_BYTES or request.encode() != raw:
                raise ValueError
            return request
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise WorkerProjectHandoffError("worker_project_return_unverified") from error

    def completion(self) -> bytes:
        return b"F" + WorktreeLifecycleStore._worker_return_digest(self.lease).encode("ascii")


def _finalize_worker_write_scope(
    store: "HeadlessWriteScopeStore", lease: UseLease, *, retry_quarantined: bool = False,
) -> None:
    from the_hive.worktree_lifecycle import WorktreeBinding

    matches = [
        (path, scope) for path, scope in store._load_records_unlocked()
        if scope.agent_id == lease.principal_id and scope.assignment_id == lease.assignment_id
        and scope.worktree_path == lease.binding.canonical_source_path
    ]
    if len(matches) != 1:
        raise WorkerProjectHandoffError("worker_project_attribution_unverified")
    path, scope = matches[0]
    if WorktreeBinding.from_creation_attestation(scope) != lease.binding:
        raise WorkerProjectHandoffError("worker_project_attribution_unverified")
    if scope.lifecycle == "consumed":
        if store._read_record_path(path).get("terminal_code") == "ok":
            return
        if retry_quarantined and store.recheck_quarantined_worker_scope(store._bound_scope(scope)).ok:
            return
    elif scope.lifecycle == "bound":
        if store.finalize(store._bound_scope(scope), allow_tracking_append=True).ok:
            return
    raise WorkerProjectHandoffError("worker_project_attribution_unverified")


def _finish_worker_project_return(
    runtime: "HiveRuntime", request: WorkerProjectReturn, owner_fd: int, restore: Callable[[int, bytes], bool],
    *, retry_quarantined: bool,
) -> None:
    from the_hive.fleet_worker_project_permissions import (
        _decode_worker_permission_plan, _read_receipt, _receipt_location, finish_worker_project_use,
    )
    from the_hive.headless_write_scope import HeadlessWriteScopeStore
    from the_hive.server import STATE_ROOT

    lease = request.lease
    lifecycle = WorktreeLifecycleStore(runtime.state)
    repositories = [
        row for row in runtime.repositories._bindings.values()
        if row.common_git_identity is not None
        and row.common_git_identity.path == lease.binding.git_common_directory
    ]
    if len(repositories) != 1:
        raise WorkerProjectHandoffError("worker_project_return_unverified")
    repository = repositories[0]
    scopes = HeadlessWriteScopeStore(
        STATE_ROOT / "headless-write-scope", storage_registry=runtime.repositories,
        allow_unrelated_tracking_appends=True,
    )

    def restore_and_finalize(source: int, raw: bytes) -> bool:
        if not restore(source, raw):
            return False
        _finalize_worker_write_scope(scopes, lease, retry_quarantined=retry_quarantined)
        return True

    with scopes._locked(repo_id=repository.repo_id):
        completion = lifecycle.completed_worker_use(lease, retired_pending=request.bound is None)
        already_returned = completion is not None
        if request.bound is None or not already_returned:
            run_id = _worker_artifact_run_id(request.prepared)
            with runtime.repositories.storage_access(
                repository.repo_id, common_git_identity=repository.common_git_identity.key,
                expected_generation=runtime.repositories.storage_generation,
            ) as access:
                location = access.location("artifacts", object_id=run_id)
                if request.bound is None:
                    # Verify the original slot even on a retry after the project return committed.
                    raw = _read_receipt(_receipt_location(location, lease), request.permissions)
                    _decode_worker_permission_plan(raw, lease, request.mcs_pair)
                    if not already_returned:
                        completion = lifecycle.finish_retired_pending_worker_use(
                            lease, owner_pidfd=owner_fd, now=int(time()),
                            restore=lambda source: restore_and_finalize(source, raw),
                        )
                else:
                    completion = finish_worker_project_use(
                        lifecycle, request.prepared, request.bound, location, request.permissions,
                        mcs_pair=request.mcs_pair, restore_project=restore_and_finalize, now=int(time()),
                    )
        if already_returned:
            _finalize_worker_write_scope(scopes, lease, retry_quarantined=retry_quarantined)
        if completion is None or not completion.confirms(lease):
            raise WorkerProjectHandoffError("worker_project_return_unverified")


def serve_project_return_child() -> int:
    if os.geteuid() == 0 or not sys.flags.isolated or len(sys.argv) != 5 or sys.argv[4] not in {"0", "1"}:
        raise WorkerProjectHandoffError("worker_project_return_unverified")
    channel_fd, owner_fd, deadline = map(int, sys.argv[1:4])
    retry_quarantined = sys.argv[4] == "1"
    os.set_inheritable(channel_fd, False)
    os.set_inheritable(owner_fd, False)
    request = WorkerProjectReturn.decode(sys.stdin.buffer.read(8193), allow_retired_pending=retry_quarantined)
    lease = request.lease
    with socket.socket(fileno=channel_fd) as channel, _hold_socket_peer_pidfd(channel) as supervisor_pidfd:
        credentials = _CREDENTIALS.unpack(channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size))
        if channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET or credentials[1:] != (0, 0):
            raise WorkerProjectHandoffError("worker_project_return_unverified")
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        WorktreeLifecycleStore._require_worker_source_owner(lease, owner_fd)

        def restore(source: int, raw: bytes) -> bool:
            _wait(channel, supervisor_pidfd, select.POLLOUT, deadline)
            if channel.sendmsg([b"R"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=i", source))],
                               socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != 1:
                return False
            send_worker_permission_bytes(channel, supervisor_pidfd, raw, deadline_ns=deadline)
            return _receive_peer_packet(channel, credentials, supervisor_pidfd, deadline, limit=2) == b"OK"

        with _worker_project_runtime() as runtime:
            _finish_worker_project_return(runtime, request, owner_fd, restore, retry_quarantined=retry_quarantined)
        _send(channel, supervisor_pidfd, request.completion(), deadline)
        _wait(channel, supervisor_pidfd, select.POLLIN, deadline)
        if channel.recv(1, socket.MSG_DONTWAIT):
            raise WorkerProjectHandoffError("worker_project_return_unverified")
    return 0


def return_operator_worker_project(
    request: WorkerProjectReturn, broker_pidfd: int, deadline_ns: int,
    restore: Callable[[int, bytes], None], *, image: Path, uid: int, gid: int, home: str, user: str,
    retry_quarantined: bool = False,
) -> bytes:
    if os.geteuid() != 0 or not sys.flags.isolated or not image.is_absolute() or uid <= 0 or gid <= 0:
        raise WorkerProjectHandoffError("worker_project_return_unverified")
    payload = request.encode()
    if len(payload) > 8192:
        raise WorkerProjectHandoffError("worker_project_return_unverified")
    with ExitStack() as held:
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        held.enter_context(parent)
        held.enter_context(child)
        parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        child_fds = (child.fileno(), broker_pidfd)
        worker = run_worker_host_mount_operation(partial(
            subprocess.Popen,
            [sys.executable, "-I", "-B", "-c", _PROJECT_RETURN_CHILD, str(image / "src"),
             *(str(fd) for fd in child_fds), str(deadline_ns), "1" if retry_quarantined else "0"],
            pass_fds=child_fds,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **_vault_observer_process_options(uid=uid, gid=gid, home=home, user=user),
        ))
        held.callback(_stop_worker, worker)
        child.close()
        pidfd = os.pidfd_open(worker.pid)
        held.callback(os.close, pidfd)
        credentials = (worker.pid, uid, gid)
        with worker.stdin as stream:
            stream.write(payload)
        _wait(parent, pidfd, select.POLLIN, deadline_ns)
        if parent.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b"R":
            with lease_project_peer_fd(parent, pidfd, credentials, limit=1, deadline_ns=deadline_ns) as (frame, source):
                if frame != b"R":
                    raise WorkerProjectHandoffError("worker_project_return_unverified")
                raw = _read_worker_project_permissions(parent, pidfd, credentials, request.permissions, deadline_ns=deadline_ns)
                restore(source, raw)
            _send(parent, pidfd, b"OK", deadline_ns)
        result = _receive_peer_packet(parent, credentials, pidfd, deadline_ns, limit=len(request.completion()))
        if result != request.completion():
            raise WorkerProjectHandoffError("worker_project_return_unverified")
        parent.shutdown(socket.SHUT_WR)
        if worker.wait(timeout=max(0, deadline_ns - monotonic_ns()) / 1e9) != 0:
            raise WorkerProjectHandoffError("worker_project_return_unverified")
        return result


def serve_child() -> int:
    """Run as the registered Lifecycle owner and keep the read transaction held."""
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
        with _worker_project_runtime() as runtime:
            lifecycle = WorktreeLifecycleStore(runtime.state)
            with lifecycle.hold_owner_inputs():
                lease = request.resolve(lifecycle, request.principal_id)
                source = lifecycle.lease_worker_source(lease, owner_pidfd=owner_pidfd)
                with source as descriptor:
                    body = _encode_lease(lease)
                    rights = [
                        (socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=i", descriptor)),
                    ]
                    if len(body) > _LEASE_BYTES or channel.sendmsg(
                        [body], rights,
                    ) != len(body):
                        raise WorkerProjectHandoffError(
                            "native_worker_project_lease_unverified",
                        )
                    if channel.recv(1):
                        raise WorkerProjectHandoffError(
                            "native_worker_project_lease_unverified",
                        )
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
        worker = run_worker_host_mount_operation(partial(
            subprocess.Popen,
            [sys.executable, "-I", "-B", "-c", _CHILD, str(image / "src"),
             str(child.fileno()), str(owner_pidfd), request.encode().hex(), str(deadline_ns)],
            pass_fds=(child.fileno(), owner_pidfd),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **_vault_observer_process_options(uid=uid, gid=gid, home=home, user=user),
        ))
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
