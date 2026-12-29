"""Root service boundary for the protected MCP and native witness listeners."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Future
from contextlib import AbstractContextManager, contextmanager, ExitStack, nullcontext
import ctypes
from dataclasses import dataclass, replace
import errno
import fcntl
from functools import partial
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import stat
import sys
from time import monotonic_ns
from typing import ClassVar, TYPE_CHECKING

from the_hive.native_mcp_bootstrap import attest_supervised_mcp_release, verify_protected_mcp_view
from the_hive.native_mcp_child_launcher import prepare_protected_mcp_launcher
from the_hive.native_codex_payload import (
    hold_root_native_codex,
    verify_root_code_mode_host,
)
from the_hive.native_mcp_relay import ROOT_MCP_SOCKET
from the_hive.fleet_worker_project_handoff import ROOT_WORKER_PROJECT_SOCKET
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import (
    DelegatedNativeG5Slice, _G5_CONTROLLERS, _open_witness_cgroup, _read_kernel_membership,
    require_native_mcp_peer_pidfd,
)
from the_hive.native_witness_supervisor import NativeWitnessSupervisor

if TYPE_CHECKING:
    from the_hive.fleet_v1_boot_owner import WorkerExecutorBinding
    from the_hive.fleet_worker_project_handoff import WorkerRuntimeUse
    from the_hive.worktree_lifecycle import UseLease

ROOT_WITNESS_SOCKET = ROOT_MCP_SOCKET.with_name("native-admission-witness.sock")
_SERVICE_CONFIG_CREDENTIAL = "native-mcp-generation"
_WORKER_RETURN_CREDENTIAL = "native-mcp-worker-return"
_SERVICE_CONFIG_MAX_BYTES = 16 * 1024


def _managed_g5_slice(uid: int) -> str:
    if type(uid) is not int or not 0 < uid < 2**32 - 1:
        raise NativeBindingError("native_mcp_service_uid")
    return f"/user.slice/user-{uid}.slice/user@{uid}.service/the.slice/the-hive.slice"


@contextmanager
def _hold_native_listener_owner(directory: Path) -> Iterator[None]:
    # Startup is single-threaded here. Publish the traversable directory in one
    # syscall, then restore the private service mask before opening the lock.
    previous_umask = os.umask(0o022)
    try:
        directory.mkdir(mode=0o755, exist_ok=True)
    except OSError as exc:
        raise NativeBindingError("native_mcp_service_socket_directory") from exc
    finally:
        os.umask(previous_umask)
    try:
        directory_fd = os.open(
            directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except OSError as exc:
        raise NativeBindingError("native_mcp_service_socket_directory") from exc
    try:
        base = os.fstat(directory_fd)
        if base.st_uid != 0 or base.st_mode & 0o022 or not base.st_mode & stat.S_IXOTH:
            raise NativeBindingError("native_mcp_service_socket_directory")
        descriptor = os.open(
            ".native-mcp-owner.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            0o600,
            dir_fd=directory_fd,
        )
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise NativeBindingError("native_mcp_service_socket_lock")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise NativeBindingError("native_mcp_service_socket_busy") from exc
            yield
        finally:
            os.close(descriptor)
    finally:
        os.close(directory_fd)


def _reclaim_stale_native_listener(path: Path, *, socket_type: int = socket.SOCK_STREAM) -> None:
    try:
        original = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(original.st_mode) or original.st_uid != 0:
        raise NativeBindingError("native_mcp_service_socket_occupied")
    with socket.socket(socket.AF_UNIX, socket_type | socket.SOCK_NONBLOCK) as probe:
        if probe.connect_ex(str(path)) != errno.ECONNREFUSED:
            raise NativeBindingError("native_mcp_service_socket_occupied")
    if not os.path.samestat(original, path.lstat()):
        raise NativeBindingError("native_mcp_service_socket_changed")
    path.unlink()


@contextmanager
def _root_service_listener(
    path: Path, *, gid: int, witness: bool, socket_type: int = socket.SOCK_STREAM, mode: int = 0o660,
) -> Iterator[socket.socket]:
    _reclaim_stale_native_listener(path, socket_type=socket_type)
    project = path == ROOT_WORKER_PROJECT_SOCKET
    labels = nullcontext()
    if project:
        from the_hive.fleet_worker_project_handoff import require_worker_project_socket_file, worker_project_socket_labels

        labels = worker_project_socket_labels()

    def unlink_owned(original: os.stat_result) -> None:
        try:
            observed = path.lstat()
        except FileNotFoundError:
            return
        if os.path.samestat(original, observed):
            path.unlink()

    with ExitStack() as held:
        with labels:
            listener = held.enter_context(socket.socket(socket.AF_UNIX, socket_type))
            if witness:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            listener.bind(str(path))
            held.callback(unlink_owned, path.lstat())
        if project:
            require_worker_project_socket_file(path)
        os.chown(path, 0, gid, follow_symlinks=False)
        path.chmod(mode)
        listener.listen(32)
        yield listener


def _notify_manager(payload: bytes, *, required: bool = False) -> bool:
    address = os.environ.get("NOTIFY_SOCKET")
    if address is None:
        if required:
            raise NativeBindingError("native_mcp_service_notify_address")
        return False
    if address.startswith("@"):
        address = "\0" + address[1:]
    elif not address.startswith("/"):
        raise NativeBindingError("native_mcp_service_notify_address")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(1)
        channel.sendto(payload, address)
    return True


def _notify_ready(*, managed: bool = False) -> None:
    if not _notify_manager(b"READY=1", required=managed):
        return
    barrier = ctypes.CDLL("libsystemd.so.0").sd_notify_barrier
    barrier.argtypes = [ctypes.c_int, ctypes.c_uint64]
    barrier.restype = ctypes.c_int
    if barrier(0, 5_000_000) <= 0:
        raise NativeBindingError("native_mcp_service_notify_unacknowledged")


def _pool_status_refresh() -> Callable[[], None]:
    from the_hive.native_pool_status import (
        UNAVAILABLE_STATUS, pool_source_stamp, read_native_pool_status,
    )

    next_check_ns = 0
    confirmed_source = None
    last_sent = None

    def refresh() -> None:
        nonlocal next_check_ns, confirmed_source, last_sent
        now = monotonic_ns()
        if now < next_check_ns:
            return
        next_check_ns = now + 1_000_000_000
        try:
            stamp = pool_source_stamp()
            if stamp == confirmed_source:
                return
            status = read_native_pool_status()
            confirmed_source = stamp
        except (OSError, ValueError, KeyError, TypeError):
            confirmed_source = None
            status = UNAVAILABLE_STATUS
        if status != last_sent:
            try:
                _notify_manager(f"STATUS={status}".encode("ascii"), required=True)
            except (OSError, NativeBindingError):
                confirmed_source = None
            else:
                last_sent = status

    return refresh


@contextmanager
def _lease_bound_worker_executor(
    listener: socket.socket, broker_pid: int, observed: WorkerRuntimeUse, worker_fd: int, group_fd: int,
    proof: WorkerExecutorBinding, bound: UseLease, source: int, producer: int, permission_bytes: bytes,
) -> Iterator[Future[None]]:
    from the_hive import fleet_root_system_bus as root
    from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
    from the_hive.fleet_home_broker_protocol import DirectoryIdentity
    from the_hive.fleet_v1_admission_mount import (
        lease_executor_runtime, lease_executor_scratch_mount, lease_worker_project_mount,
        run_worker_executor_mount_operation,
    )
    from the_hive.fleet_v1_boot_owner import admit_worker_executor
    from the_hive.fleet_worker_executor import lease_executor_scratch, lease_worker_executor, return_executor_scratch
    from the_hive.fleet_worker_executor_bridge import lease_worker_executor_consumer
    from the_hive.fleet_worker_executor_endpoint import require_worker_executor_listener_scope
    from the_hive.fleet_worker_project_permissions import _decode_worker_permission_plan
    from the_hive.runtime_process import worker_service_unit_snapshot

    require_worker_executor_listener_scope(listener, broker_pid, proof.mcs_pair)
    pending = replace(
        bound, revision=observed.project.revision, fence=observed.project.fence,
        runtime_scope=None, runtime_process=None,
    )
    plan = _decode_worker_permission_plan(permission_bytes, pending, proof.mcs_pair)
    workspace = NativeWorkerWorkspace.from_project_view(pending, plan, proof.mcs_pair, source)
    post = observed.process
    identity = post.agent_uid, post.agent_gid
    group = f"/system.slice/{post.unit_name}"
    label = f"system_u:system_r:the_hive_agent_t:s0:{proof.mcs_pair}".encode("ascii")
    project_gid = os.fstat(proof.runtime_fd).st_gid
    if not 1 <= project_gid < 2**32 - 1:
        raise NativeBindingError("native_worker_executor_scope_unverified")
    project_groups = tuple(sorted({post.agent_gid, project_gid}))
    project_info = os.fstat(source)
    project_identity = DirectoryIdentity(project_info.st_dev, project_info.st_ino, project_info.st_mode)
    process = root._NativePid1ProcessOperations()
    with ExitStack() as held:
        def duplicate(descriptor: int) -> int:
            retained = os.dup(descriptor)
            held.callback(os.close, retained)
            return retained

        worker = duplicate(worker_fd)
        cgroup = duplicate(group_fd)
        runtime = duplicate(proof.runtime_fd)
        scratch_root = duplicate(producer)
        executable = duplicate(proof.executable_fd)
        endpoint = held.enter_context(listener.dup())
        proc_root = held.enter_context(process.lease_proc_root())
        main_proc = held.enter_context(process.lease_proc_pid(proc_root, post.main_process.pid))

        def require_worker() -> None:
            root._require_control2_pidfd(worker, post.main_process.pid)
            if (
                root.pidfs_identity(worker) != observed.pidfs
                or process.read_pid1_start_proc(main_proc) != root._Pid1StartProcObservation(
                    post.main_process.start_time, *identity, group,
                )
                or process.read_proc_label(main_proc) != label
                or process.read_proc_groups(main_proc) != project_groups
                or process.cgroup_identity(cgroup) != (post.cgroup_dev, post.cgroup_ino)
                or worker_service_unit_snapshot(post.unit_name) != (group, post.invocation_id, "loaded")
            ):
                raise NativeBindingError("native_worker_executor_scope_unverified")

        def authorize(credentials: tuple[int, int, int], peer_pidfd: int) -> None:
            peer, uid, gid = credentials
            if (uid, gid) != identity or peer == post.main_process.pid:
                raise NativeBindingError("native_worker_executor_peer_unverified")
            try:
                with process.lease_proc_pid(proc_root, peer) as peer_proc:
                    info = process.read_pid1_start_proc(peer_proc)
                    if (
                        (info.effective_uid, info.effective_gid, info.cgroup_path) != (*identity, group)
                        or process.read_proc_label(peer_proc) != label
                    ):
                        raise NativeBindingError("native_worker_executor_peer_unverified")
                    root._require_control2_pidfd(peer_pidfd, peer)
            except (OSError, root.RootSystemBusError) as error:
                raise NativeBindingError("native_worker_executor_peer_unverified") from error
            require_worker()

        @contextmanager
        def open_executor() -> Iterator[socket.socket]:
            side, child = socket.socketpair()
            with side, child, ExitStack() as running:
                broker = running.enter_context(lease_executor_runtime(runtime))
                project = running.enter_context(
                    lease_worker_project_mount(broker, proof.mcs_pair, project_identity, writable=True)
                )
                disk = running.enter_context(lease_executor_scratch(scratch_root, identity))
                scratch = running.enter_context(lease_executor_scratch_mount(broker, disk, project_gid))
                running.enter_context(lease_worker_executor(
                    workspace, project, executable, scratch, identity=identity, transport=child,
                    project_gid=project_gid, return_scratch=partial(return_executor_scratch, scratch_root, disk, identity),
                    admit=partial(admit_worker_executor, worker=post, group_fd=cgroup,
                                  project_gid=project_gid, require_current=require_worker),
                ))
                child.close()
                yield side

        require_worker()
        with lease_worker_executor_consumer(
            endpoint, worker, Path(workspace.path), authorize=authorize, open_executor=open_executor,
            run_in_mount_namespace=run_worker_executor_mount_operation,
        ) as completion:
            retained_inputs = held.pop_all()
            completion.add_done_callback(lambda _: retained_inputs.close())
            yield completion


def _managed_worker_project_owner(
    image: Path, account: pwd.struct_passwd, *, manifest_digest: str,
) -> Callable[[socket.socket], None] | None:
    from the_hive.fleet_worker_project_handoff import (
        WORKER_AUTHORIZATION_FRAME,
        WORKER_BIND_EXECUTOR_FRAME,
        WORKER_BIND_PROJECT_FRAME,
        WORKER_CAPACITY_FRAME,
        WORKER_CAPACITY_READY,
        WORKER_CAPACITY_RELEASE,
        WORKER_CAPACITY_RELEASED,
        WORKER_CAPACITY_REQUEST,
        WORKER_GEMINI_CREDENTIAL_FRAME,
        WORKER_HOME_CLEANUP_FRAME,
        WORKER_HOME_COMMIT_FRAME,
        WORKER_PLAN_PROJECT_FRAME,
        WORKER_RETURN_PROJECT_FRAME,
        TEAMLEAD_RUNNER_PREPARE_FRAME,
        _NativeEnforcement,
        _OWNER_REQUEST_FRAMES,
        lease_received_worker_executor_listener,
        lease_worker_owner_peer,
        receive_worker_owner_request,
        send_worker_authorization,
        send_worker_project_prepared,
        worker_project_socket_policy_loaded,
    )

    if not worker_project_socket_policy_loaded():
        return None
    from the_hive.fleet_home_broker_install_selinux_v2 import _lease_system_site_paths
    from the_hive.fleet_home_broker_install_stage_v2 import _open_at

    with _open_at(None, "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC) as root, _lease_system_site_paths(root):
        from the_hive.fleet_v1_boot_owner import (
            _WorkerProjectPlanOrder,
            bind_worker_project_once, cleanup_worker_home_once, commit_worker_home_once, plan_worker_project_once,
            prepare_teamlead_runner_once, prepare_worker_project_handoff_once, qualify_worker_credentials,
            read_running_gemini_credential_once,
            return_worker_project_once,
        )
        from the_hive.fleet_root_system_bus import RootSystemBusError, _report_control2_failure

    from the_hive.dynamic_teamlead_gateway_socket import _REGULAR_REQUEST_BUDGET_NS, _receive_peer_packet, _require_live
    from the_hive.fleet_control_release_v2 import decode_control_release_v2
    from the_hive.fleet_worker_order_ingress import WORKER_ORDER_BUDGET_NS
    from the_hive.native_worker_project_owner import (
        bind_operator_worker_runtime, borrow_operator_worktree, hold_operator_worker_capacity, read_operator_worker_assignment,
        lease_worker_operator_image, plan_operator_worker_project, return_operator_worker_project,
    )

    @contextmanager
    def host_operator():
        with lease_worker_operator_image(
            image, uid=account.pw_uid, gid=account.pw_gid, manifest_digest=manifest_digest,
        ) as view:
            yield dict(image=view, uid=account.pw_uid, gid=account.pw_gid, home=account.pw_dir, user=account.pw_name)

    @contextmanager
    def borrow(request, owner_pidfd, deadline):
        with host_operator() as operator, borrow_operator_worktree(request, owner_pidfd, deadline, **operator) as source:
            yield source

    preparation_handlers = {
        WORKER_HOME_COMMIT_FRAME: partial(
            commit_worker_home_once, operator_home=Path(account.pw_dir), operator_uid=account.pw_uid,
            operator_gid=account.pw_gid,
        ),
        WORKER_HOME_CLEANUP_FRAME: cleanup_worker_home_once,
        TEAMLEAD_RUNNER_PREPARE_FRAME: prepare_teamlead_runner_once,
    }

    def serve_executor_binding(
        connection: socket.socket, order: bytes, broker_pidfd: int,
        credentials: tuple[int, int, int], deadline: int,
    ) -> None:
        prepared: Future[None] | None = None

        def bind_executor(
            observed: WorkerRuntimeUse, worker_fd: int, group_fd: int,
            workspace_fd: int, proof: WorkerExecutorBinding,
        ) -> bytes:
            def prepare(bound: UseLease, source: int, producer: int, permission_bytes: bytes) -> None:
                nonlocal prepared
                if prepared is not None:
                    raise NativeBindingError("native_worker_executor_already_prepared")
                prepared = staged.enter_context(_lease_bound_worker_executor(
                    listener, credentials[0], observed, worker_fd, group_fd, proof, bound, source, producer, permission_bytes,
                ))

            with host_operator() as operator:
                return bind_operator_worker_runtime(
                    observed, (broker_pidfd, worker_fd, group_fd, workspace_fd), deadline,
                    prepare_executor=prepare, permissions=proof.permissions, mcs_pair=proof.mcs_pair, **operator,
                )

        with (
            ExitStack() as staged,
            lease_received_worker_executor_listener(
                connection, broker_pidfd, credentials, deadline_ns=deadline,
            ) as listener,
        ):
            reply = bind_worker_project_once(
                order, bind_executor=bind_executor, require_broker=partial(_require_live, broker_pidfd),
                deadline_ns=deadline,
            )
            if prepared is None or prepared.done():
                raise NativeBindingError("native_worker_executor_preparation_unavailable")
            send_worker_authorization(connection, broker_pidfd, reply, deadline_ns=deadline)
            lifetime = staged.pop_all()

        def finished(result: Future[None]) -> None:
            try:
                result.result()
            except Exception as error:
                _report_control2_failure(error)
            finally:
                lifetime.close()

        prepared.add_done_callback(finished)

    def serve_capacity(
        connection: socket.socket, order: bytes, broker_pidfd: int,
        credentials: tuple[int, int, int], deadline: int,
    ) -> bytes:
        request, separator, manifest = order.partition(b"\n")
        if request != WORKER_CAPACITY_REQUEST or (separator and not manifest):
            raise NativeBindingError("native_worker_capacity_request_invalid")
        ready = WORKER_CAPACITY_READY
        if separator:
            release = decode_control_release_v2(manifest, json.loads(manifest)["payload_version"])
            try:
                bindings = qualify_worker_credentials(
                    release, operator_home=Path(account.pw_dir), operator_uid=account.pw_uid,
                    operator_gid=account.pw_gid, require_broker=partial(_require_live, broker_pidfd), deadline_ns=deadline,
                )
            except (ImportError, KeyError, OSError, RootSystemBusError, RuntimeError, ValueError):
                _require_live(broker_pidfd)
                bindings = {}
            ready += b"\n" + json.dumps(bindings, sort_keys=True, separators=(",", ":")).encode("ascii")
        with host_operator() as operator, hold_operator_worker_capacity(deadline, **operator) as require_operator:
            require_operator()
            if separator:
                send_worker_authorization(connection, broker_pidfd, ready, deadline_ns=deadline)
            else:
                send_worker_project_prepared(connection, ready, deadline_ns=deadline)
            if _receive_peer_packet(
                connection, credentials, broker_pidfd, deadline, limit=len(WORKER_CAPACITY_RELEASE),
            ) != WORKER_CAPACITY_RELEASE:
                raise NativeBindingError("native_worker_capacity_release_invalid")
            require_operator()
        return WORKER_CAPACITY_RELEASED

    def serve_operation(connection: socket.socket) -> None:
        received_at = monotonic_ns()
        deadline = received_at + _REGULAR_REQUEST_BUDGET_NS
        with lease_worker_owner_peer(connection, _NativeEnforcement(), deadline_ns=deadline) as (
            broker_pidfd, credentials, operation,
        ):
            if operation not in _OWNER_REQUEST_FRAMES:
                prepare_worker_project_handoff_once(connection, borrow, deadline_ns=deadline)
                return
            order = receive_worker_owner_request(connection, broker_pidfd, credentials, operation, deadline_ns=deadline)
            require_broker = partial(_require_live, broker_pidfd)
            if operation == WORKER_CAPACITY_FRAME:
                reply = serve_capacity(connection, order, broker_pidfd, credentials, deadline)
            elif operation == WORKER_GEMINI_CREDENTIAL_FRAME:
                reply = read_running_gemini_credential_once(
                    order, require_broker=require_broker, deadline_ns=deadline,
                )
                send_worker_authorization(connection, broker_pidfd, reply, deadline_ns=deadline)
                return
            elif operation == WORKER_AUTHORIZATION_FRAME:
                with host_operator() as operator:
                    reply = read_operator_worker_assignment(order, deadline, **operator)
                send_worker_authorization(connection, broker_pidfd, reply, deadline_ns=deadline)
                return
            elif operation == WORKER_PLAN_PROJECT_FRAME:
                deadline = _WorkerProjectPlanOrder.decode(order).bounded_deadline(
                    deadline, received_at + WORKER_ORDER_BUDGET_NS,
                )

                def plan(query: bytes, projection: tuple[int, int, str]) -> bytes:
                    with host_operator() as operator:
                        return plan_operator_worker_project(
                            query, credentials[0], broker_pidfd, deadline, projection=projection, **operator,
                        )

                reply = plan_worker_project_once(order, plan=plan, require_broker=require_broker, deadline_ns=deadline)
                send_worker_authorization(connection, broker_pidfd, reply, deadline_ns=deadline)
                return
            elif operation == WORKER_BIND_EXECUTOR_FRAME:
                serve_executor_binding(connection, order, broker_pidfd, credentials, deadline)
                return
            elif operation == WORKER_BIND_PROJECT_FRAME:
                def bind(observed, worker_fd: int, group_fd: int, workspace_fd: int) -> bytes:
                    with host_operator() as operator:
                        return bind_operator_worker_runtime(
                            observed, (broker_pidfd, worker_fd, group_fd, workspace_fd), deadline, **operator,
                        )

                reply = bind_worker_project_once(order, bind=bind, require_broker=require_broker, deadline_ns=deadline)
                send_worker_authorization(connection, broker_pidfd, reply, deadline_ns=deadline)
                return
            elif operation == WORKER_RETURN_PROJECT_FRAME:
                def finish(request, restore) -> bytes:
                    with host_operator() as operator:
                        return return_operator_worker_project(request, broker_pidfd, deadline, restore, **operator)

                reply = return_worker_project_once(order, finish=finish, require_broker=require_broker, deadline_ns=deadline)
                send_worker_authorization(connection, broker_pidfd, reply, deadline_ns=deadline)
                return
            else:
                reply = preparation_handlers[operation](order, require_broker=require_broker, deadline_ns=deadline)
            send_worker_project_prepared(connection, reply, deadline_ns=deadline)

    def serve(connection: socket.socket) -> None:
        try:
            serve_operation(connection)
        except (OSError, RootSystemBusError, ValueError, RuntimeError) as error:
            _report_control2_failure(error)
            raise

    return serve


def _managed_worker_order_publisher(
    image: Path, account: pwd.struct_passwd, *, manifest_digest: str,
) -> Callable[[bytes, str, str, Callable[[], None], int], bytes]:
    def publish(payload, queen_id, repo_id, require_current, deadline_ns):
        from the_hive.native_worker_project_owner import lease_worker_operator_image, publish_operator_worker_order

        with lease_worker_operator_image(
            image, uid=account.pw_uid, gid=account.pw_gid, manifest_digest=manifest_digest,
        ) as view:
            return publish_operator_worker_order(
                payload, queen_id, repo_id, require_current, deadline_ns,
                image=view, uid=account.pw_uid, gid=account.pw_gid,
                home=account.pw_dir, user=account.pw_name,
            )

    return publish


def serve_native_mcp_supervisor(
    *, image: Path, private_origin: Path, manifest_digest: str, uid: int,
    native_codex: tuple[Path, str] | None = None,
    hold_release: Callable[[], AbstractContextManager[object]] | None = None,
    worker_project_owner: Callable[[socket.socket], None] | None = None,
) -> int:
    """Serve the fixed Linux endpoints for one root-approved existing owner."""
    if os.geteuid() != 0 or not sys.flags.isolated:
        raise NativeBindingError("native_mcp_service_root")
    if worker_project_owner is not None and (hold_release is None or not callable(worker_project_owner)):
        raise NativeBindingError("native_worker_project_owner_unverified")
    scope = _managed_g5_slice(uid)
    require_native_mcp_peer_pidfd()
    account = pwd.getpwuid(uid)
    if account.pw_uid != uid or account.pw_gid <= 0 or not Path(account.pw_dir).is_absolute():
        raise NativeBindingError("native_mcp_service_account")
    with ExitStack() as held, ExitStack() as startup:
        if hold_release is not None:
            startup.enter_context(hold_release())
        payload = (held.enter_context(hold_root_native_codex(*native_codex))
                   if native_codex is not None else None)
        descriptor = held.enter_context(_open_witness_cgroup(scope))
        _controllers = set(_read_kernel_membership(descriptor, "cgroup.controllers", 4096).split())
        if not _G5_CONTROLLERS <= _controllers:
            raise NativeBindingError("native_mcp_service_g5_controllers")
        launch = held.enter_context(prepare_protected_mcp_launcher(
            image=image, private_origin=private_origin, manifest_digest=manifest_digest,
            native_codex=payload,
            uid=uid, gid=account.pw_gid, groups=(), environment={
                "HOME": account.pw_dir, "USER": account.pw_name, "LOGNAME": account.pw_name,
                "XDG_RUNTIME_DIR": f"/run/user/{uid}",
            },
        ))
        held.enter_context(_hold_native_listener_owner(ROOT_MCP_SOCKET.parent))
        witness = held.enter_context(_root_service_listener(ROOT_WITNESS_SOCKET, gid=account.pw_gid,
                                                            witness=True))
        ingress = held.enter_context(_root_service_listener(ROOT_MCP_SOCKET, gid=account.pw_gid,
                                                            witness=False))
        supervisor = held.enter_context(NativeWitnessSupervisor(witness))
        supervisor.add_mcp_listener(ingress, authority=DelegatedNativeG5Slice(uid, scope, descriptor),
                                    launch=launch)
        publish_worker_order = None
        if worker_project_owner is None and hold_release is not None:
            worker_project_owner = _managed_worker_project_owner(image, account, manifest_digest=manifest_digest)
            publish_worker_order = _managed_worker_order_publisher(image, account, manifest_digest=manifest_digest)
        if worker_project_owner is not None:
            from the_hive.fleet_worker_project_handoff import require_worker_project_broker

            projects = held.enter_context(_root_service_listener(
                ROOT_WORKER_PROJECT_SOCKET, gid=0, witness=True, socket_type=socket.SOCK_SEQPACKET, mode=0o600,
            ))
            supervisor.add_worker_project_listener(
                projects, authorize=require_worker_project_broker, serve=worker_project_owner,
                publish=publish_worker_order,
            )
        stop = False

        def request_stop(*_) -> None:
            nonlocal stop
            stop = True

        for event in (signal.SIGTERM, signal.SIGINT):
            previous = signal.signal(event, request_stop)
            held.callback(signal.signal, event, previous)
        _notify_ready(managed=hold_release is not None)
        startup.close()
        refresh_pool = _pool_status_refresh() if hold_release is not None else None
        while not stop:
            if refresh_pool is not None:
                refresh_pool()
            supervisor.step(1)
    return 0


def _unique_service_config_pairs(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise NativeBindingError("native_mcp_service_config_duplicate")
        values[key] = value
    return values


@dataclass(frozen=True)
class NativeServiceGeneration:
    image: Path
    private_origin: Path
    manifest_digest: str
    uid: int
    native_codex: tuple[Path, str]
    code_mode_host_sha256: str | None = None
    # Keep the stage readback compatible while making the launch guard mandatory.
    queen_hivescreen: ClassVar[bool] = True


def _service_config_invalid() -> NativeBindingError:
    return NativeBindingError("native_mcp_service_config_invalid")


def _service_config_path(value: object) -> Path:
    if type(value) is not str or len(value) > 4096 or not value.isprintable():
        raise _service_config_invalid()
    path = Path(value)
    if not path.is_absolute() or path.as_posix() != value or ".." in path.parts or path == Path("/"):
        raise _service_config_invalid()
    return path


def _service_config_digest(value: object) -> str:
    if type(value) is not str or len(value) != 64 or any(bit not in "0123456789abcdef" for bit in value):
        raise _service_config_invalid()
    return value


def _decode_service_config(raw: bytes) -> dict:
    if not 0 < len(raw) <= _SERVICE_CONFIG_MAX_BYTES:
        raise _service_config_invalid()
    try:
        config = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_service_config_pairs)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise _service_config_invalid() from error
    if (
        type(config) is not dict
        or set(config) - {"queen_hivescreen"} != {
            "version", "uid", "image", "private_origin", "manifest_digest", "native_codex",
        }
        or type(config["version"]) is not int
        or config["version"] != 1
        or ("queen_hivescreen" in config and config["queen_hivescreen"] is not True)
    ):
        raise _service_config_invalid()
    return config


def _parse_service_config(raw: bytes) -> NativeServiceGeneration:
    config = _decode_service_config(raw)
    manifest = config["manifest_digest"]
    if type(manifest) is not str or not manifest.startswith("sha256:"):
        raise _service_config_invalid()
    _service_config_digest(manifest[len("sha256:"):])
    payload = config["native_codex"]
    if (
        type(payload) is not dict
        or set(payload) - {"code_mode_host_sha256"} != {"path", "sha256"}
    ):
        raise _service_config_invalid()
    uid = config["uid"]
    _managed_g5_slice(uid)
    image = _service_config_path(config["image"])
    origin = _service_config_path(config["private_origin"])
    if image == origin or image in origin.parents or origin in image.parents:
        raise _service_config_invalid()
    return NativeServiceGeneration(
        image=image,
        private_origin=origin,
        manifest_digest=manifest,
        uid=uid,
        native_codex=(_service_config_path(payload["path"]), _service_config_digest(payload["sha256"])),
        code_mode_host_sha256=(
            _service_config_digest(payload["code_mode_host_sha256"])
            if "code_mode_host_sha256" in payload else None
        ),
    )


def _read_service_credential(directory: Path, name: str = _SERVICE_CONFIG_CREDENTIAL) -> bytes:
    def private(info: os.stat_result) -> bool:
        return info.st_uid == 0 and not info.st_mode & 0o022

    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        if not private(os.fstat(dfd)):
            raise NativeBindingError("native_mcp_service_config_directory")
        fd = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=dfd,
        )
        with os.fdopen(fd, "rb") as credential:
            before = os.fstat(credential.fileno())
            if not (private(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and 0 < before.st_size <= _SERVICE_CONFIG_MAX_BYTES):
                raise NativeBindingError("native_mcp_service_config_file")
            raw = credential.read(_SERVICE_CONFIG_MAX_BYTES + 1)
            after = os.fstat(credential.fileno())
            if (len(raw) != before.st_size or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_ctime_ns != after.st_ctime_ns):
                raise NativeBindingError("native_mcp_service_config_changed")
            return raw
    finally:
        os.close(dfd)


def _current_release_guard(
    generation: NativeServiceGeneration,
) -> Callable[[], AbstractContextManager[object]]:
    stage = Path(sys.prefix).parent
    revision = generation.image.name
    if stage.name != revision or generation.image != stage / "view" / "generations" / revision:
        raise NativeBindingError("native_mcp_service_stage_pin")
    if generation.native_codex[0] != stage / "payload" / "codex":
        raise NativeBindingError("native_mcp_service_stage_pin")
    loader = stage / "loader"
    if not Path(__file__).resolve().is_relative_to(loader / "src"):
        raise NativeBindingError("native_mcp_service_stage_pin")
    layout = attest_supervised_mcp_release(loader, generation.manifest_digest)
    member = "bin/install-the-hive-resource-scope-gate"
    installer: dict = {"__name__": "_hive_native_release_owner"}
    exec(compile(layout.read_attested_file(member), str(loader / member), "exec"), installer)
    hold_gate = installer["_hold_current_native_gate"]
    return lambda: hold_gate(generation.uid, revision, generation.manifest_digest.removeprefix("sha256:"))


def _recover_worker_project(generation: NativeServiceGeneration, raw: bytes, *, ended: bool = False) -> None:
    """Return one ended or quarantined Worker through the original broker and installed Native image."""
    from the_hive.dynamic_teamlead_gateway_socket import _REGULAR_REQUEST_BUDGET_NS
    from the_hive.fleet_home_broker_install_selinux_v2 import _lease_system_site_paths
    from the_hive.fleet_home_broker_install_stage_v2 import _open_at
    from the_hive.native_worker_project_owner import lease_worker_operator_image, return_operator_worker_project
    from the_hive.worktree_lifecycle import WorktreeLifecycleStore

    deadline = monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS
    account = pwd.getpwuid(generation.uid)
    if account.pw_uid != generation.uid or account.pw_gid <= 0 or not Path(account.pw_dir).is_absolute():
        raise NativeBindingError("native_mcp_service_account")
    verify_protected_mcp_view(generation.image, generation.private_origin, generation.uid, generation.manifest_digest)
    with _open_at(None, "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC) as filesystem, _lease_system_site_paths(filesystem):
        from the_hive import fleet_root_system_bus as root, fleet_v1_boot_owner as boot

        _, request = boot._decode_worker_return_order(raw, allow_retired_pending=not ended)
        with root._RootAgentStartAttempt._lease_native_system_bus() as bus:
            sender = bus.call_blocking(
                root._DBUS_NAME, root._DBUS_PATH, root._DBUS_INTERFACE, "GetNameOwner", "s", (root._SYSTEMD_NAME,),
                timeout=(deadline - root._pid1_now(deadline)) / 1e9,
            )
            observer = root._Pid1StartObserver(bus, str(sender), None, None)
            observer._check_owner(deadline)
            unit = "the-hive-home-broker.service"
            service = observer._service(unit, deadline)
            if (
                service.main_pid != request.lease.owner_process.pid
                or service.control_group != f"/system.slice/{unit}"
                or observer._process.read_enforcing() is not True
            ):
                raise NativeBindingError("native_worker_return_owner_unverified")

            def verify_label(proc_fd: int) -> None:
                if observer._process.read_proc_label(proc_fd) != b"system_u:system_r:the_hive_home_broker_t:s0":
                    raise NativeBindingError("native_worker_return_owner_unverified")

            borrow = partial(root._borrow_pid1_fd, deadline, set())
            with borrow(observer._process.lease_pidfd(service.main_pid)) as broker_pidfd:
                def require_broker() -> None:
                    observer._check_owner(deadline)
                    observer._checked_main_process(
                        unit, service, broker_pidfd, deadline, borrow, check_proc=verify_label, root_identity=True,
                    )
                    WorktreeLifecycleStore._require_worker_source_owner(request.lease, broker_pidfd)

                require_broker()
                with lease_worker_operator_image(
                    generation.image, uid=account.pw_uid, gid=account.pw_gid,
                    manifest_digest=generation.manifest_digest,
                ) as image:
                    def finish(checked_request, restore):
                        if checked_request != request:
                            raise NativeBindingError("native_worker_return_owner_unverified")
                        return return_operator_worker_project(
                            request, broker_pidfd, deadline, restore, image=image,
                            uid=account.pw_uid, gid=account.pw_gid, home=account.pw_dir, user=account.pw_name,
                            retry_quarantined=not ended,
                        )

                    boot.return_worker_project_once(
                        raw, finish=finish, require_broker=require_broker, deadline_ns=deadline,
                        retire_quarantine=not ended, retire_ended=ended,
                    )


def main() -> int:
    # ExecStart must use the root-owned installed interpreter and its isolated
    # module search, not a user-provided Python source or a CLI override.
    arguments = sys.argv[1:]
    recovery_actions = (["--recover-worker-project"], ["--recover-ended-worker-project"])
    supported = ([], ["--check-release"], ["--managed-start"], *recovery_actions)
    if arguments not in supported or os.geteuid() != 0 or not sys.flags.isolated:
        raise NativeBindingError("native_mcp_service_root")
    directory = Path(os.environ.get("CREDENTIALS_DIRECTORY", ""))
    if not directory.is_absolute() or ".." in directory.parts:
        raise NativeBindingError("native_mcp_service_config_directory")
    generation = _parse_service_config(_read_service_credential(directory))
    if os.environ.get("THE_HIVE_NATIVE_OWNER_UID") != str(generation.uid):
        raise NativeBindingError("native_mcp_service_config_owner_mismatch")
    if generation.code_mode_host_sha256 is not None:
        verify_root_code_mode_host(
            generation.native_codex[0], generation.code_mode_host_sha256,
        )
    guard = _current_release_guard(generation) if arguments else None
    if arguments == ["--check-release"] and guard is not None:
        with guard():
            pass
        return 0
    if arguments in recovery_actions and guard is not None:
        ended = arguments == ["--recover-ended-worker-project"]
        with guard():
            _recover_worker_project(
                generation, _read_service_credential(directory, _WORKER_RETURN_CREDENTIAL), ended=ended,
            )
        status = "ended_worker_project_returned" if ended else "quarantined_worker_project_returned"
        print(json.dumps({"status": status}, separators=(",", ":")))
        return 0
    return serve_native_mcp_supervisor(
        image=generation.image,
        private_origin=generation.private_origin,
        manifest_digest=generation.manifest_digest,
        uid=generation.uid,
        native_codex=generation.native_codex,
        **({"hold_release": guard} if guard is not None else {}),
    )


if __name__ == "__main__":
    raise SystemExit(main())
