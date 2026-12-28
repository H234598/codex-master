"""Transfer a registered Worker project lease to the privileged preparation owner."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import socket
import stat
from struct import Struct, iter_unpack

from the_hive.dynamic_teamlead_gateway_socket import _CREDENTIALS, _receive_peer_packet, _require_live, _send, _wait
from the_hive.dynamic_teamlead_pending_start import Pid1PostStart
from the_hive.fleet_agent_launch_service_v2 import pidfs_identity
from the_hive.fleet_home_broker_linux import PidfdIdentity
from the_hive.fleet_home_broker_seqpacket import _ConnectedSeqpacketSocketOptions, _SeqpacketEnforcementOperations
from the_hive.hive.state import MAX_HIVE_STATE_BYTES
from the_hive.native_owner_witness import _hold_socket_peer_pidfd
from the_hive.worker_spawn_ledger import WorkerPermissionReceipt
from the_hive.worktree_lifecycle import UseLease, WorktreeLifecycleStore, _required_text


_FD = Struct("=i")
_MAX_REQUEST_BYTES = 4096
_MAX_HOME_BYTES = 8192
_HOME_FRAME = b"H"
WORKER_HOME_COMMIT_FRAME = b"C"
WORKER_HOME_CLEANUP_FRAME = b"D"
TEAMLEAD_RUNNER_PREPARE_FRAME = b"L"
WORKER_AUTHORIZATION_FRAME = b"A"
WORKER_PLAN_PROJECT_FRAME = b"W"
WORKER_PROJECT_DISK_RESERVE_UNAVAILABLE = b"worktree_disk_reserve_unavailable"
WORKER_PROJECT_PLAN_FAILED_EXIT = 78
WORKER_BIND_PROJECT_FRAME = b"B"
WORKER_BIND_EXECUTOR_FRAME = b"E"
WORKER_RETURN_PROJECT_FRAME = b"T"
WORKER_CAPACITY_FRAME = b"K"
WORKER_GEMINI_CREDENTIAL_FRAME = b"G"
WORKER_CAPACITY_REQUEST = b"worker-capacity"
WORKER_CAPACITY_RELEASE = b"release-capacity"
WORKER_CAPACITY_RELEASED = b"capacity-released"
WORKER_CAPACITY_READY = b"capacity-ready"
WORKER_CAPACITY_UNAVAILABLE = b"capacity-unavailable"
_OWNER_REQUEST_FRAMES = (
    WORKER_HOME_COMMIT_FRAME, WORKER_HOME_CLEANUP_FRAME, WORKER_AUTHORIZATION_FRAME,
    WORKER_PLAN_PROJECT_FRAME, WORKER_BIND_PROJECT_FRAME, WORKER_BIND_EXECUTOR_FRAME,
    WORKER_RETURN_PROJECT_FRAME, WORKER_CAPACITY_FRAME,
    TEAMLEAD_RUNNER_PREPARE_FRAME, WORKER_GEMINI_CREDENTIAL_FRAME,
)
_AUTHORIZATION_SIZE = Struct("!I")
_PERMISSION_CHUNK_BYTES = 32768
_PERMISSION_FRAME = b"P"
_EXECUTOR_LISTENER_FRAME = b"E"
ROOT_WORKER_PROJECT_SOCKET = Path("/run/the-hive/worker-project-owner.sock")
_BROKER_CONTEXT = b"system_u:system_r:the_hive_home_broker_t:s0"
_OWNER_FILE_CONTEXT = b"system_u:object_r:the_hive_worker_owner_socket_t:s0"
_OWNER_PEER_CONTEXT = b"system_u:object_r:the_hive_worker_owner_peer_t:s0"
_PEERSEC_LIMIT = 255


class WorkerProjectHandoffError(ValueError):
    """The privileged owner could not verify the project handoff."""


WORKER_PROJECT_DIAGNOSTIC_CODES = frozenset({
    "native_worker_project_lease_unverified",
    "worker_assignment_changed",
    "worker_assignment_owner_deadline",
    "worker_assignment_owner_unverified",
    "worker_authorization_invalid",
    "worker_project_handoff_invalid",
    "worker_project_origin_unverified",
    "worker_project_owner_deadline",
    "worker_project_owner_unverified",
    "worker_project_permission_receipt_changed",
    "worker_project_plan_io_failure",
    "worker_project_receipt_location_unverified",
    "worker_project_receipt_scope_unverified",
    "worker_project_receipt_unverified",
    "worker_project_reservation_unverified",
    "worker_project_runtime_unverified",
    "worker_project_scope_changed",
})


def worker_project_diagnostic_code(error: Exception) -> str | None:
    if len(error.args) == 1:
        detail = error.args[0]
        if type(detail) is str and detail in WORKER_PROJECT_DIAGNOSTIC_CODES:
            return detail
    return None


class WorkerProjectDiskReserveUnavailable(WorkerProjectHandoffError):
    """The project owner refused to create the requested worktree."""



def worker_project_socket_policy_loaded() -> bool:
    api = ctypes.CDLL("libselinux.so.1", use_errno=True)
    if api.security_getenforce() != 1:
        return False
    api.security_check_context_raw.argtypes = (ctypes.c_char_p,)
    api.security_check_context_raw.restype = ctypes.c_int
    return all(api.security_check_context_raw(label) == 0 for label in (_OWNER_PEER_CONTEXT, _OWNER_FILE_CONTEXT))


@contextmanager
def worker_project_socket_labels() -> Iterator[None]:
    """Apply the two endpoint labels only during socket creation and bind."""
    api = ctypes.CDLL("libselinux.so.1", use_errno=True)
    if api.security_getenforce() != 1:
        raise WorkerProjectHandoffError("worker_project_socket_label_unverified")
    api.freecon.argtypes = (ctypes.c_void_p,)
    api.freecon.restype = None

    def restore(set_context, previous: ctypes.c_void_p) -> None:
        try:
            if set_context(ctypes.cast(previous, ctypes.c_char_p)) != 0:
                raise WorkerProjectHandoffError("worker_project_socket_label_restore_failed")
        finally:
            if previous.value is not None:
                api.freecon(previous)

    with ExitStack() as held:
        for kind, label in (("sock", _OWNER_PEER_CONTEXT), ("fs", _OWNER_FILE_CONTEXT)):
            get_context = getattr(api, f"get{kind}createcon_raw")
            get_context.argtypes = (ctypes.POINTER(ctypes.c_void_p),)
            get_context.restype = ctypes.c_int
            set_context = getattr(api, f"set{kind}createcon_raw")
            set_context.argtypes = (ctypes.c_char_p,)
            set_context.restype = ctypes.c_int
            previous = ctypes.c_void_p()
            if get_context(ctypes.byref(previous)) != 0:
                raise WorkerProjectHandoffError("worker_project_socket_label_unverified")
            held.callback(restore, set_context, previous)
            if set_context(label) != 0:
                raise WorkerProjectHandoffError("worker_project_socket_label_unverified")
        yield


@dataclass(frozen=True, slots=True)
class WorkerProjectHandoff:
    lease_id: str
    revision: int
    fence: int
    principal_id: str
    assignment_id: str

    @classmethod
    def from_lease(cls, lease: UseLease) -> "WorkerProjectHandoff":
        return cls(lease.lease_id, lease.revision, lease.fence, lease.principal_id, lease.assignment_id)

    def encode(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "WorkerProjectHandoff":
        try:
            if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_REQUEST_BYTES:
                raise ValueError
            request = cls(**json.loads(raw.decode("utf-8")))
            if (
                not _required_text(request.lease_id, maximum=128)
                or not _required_text(request.principal_id)
                or not _required_text(request.assignment_id)
                or any(type(value) is not int or not 1 <= value < 2**63 for value in (request.revision, request.fence))
                or request.encode() != raw
            ):
                raise ValueError
            return request
        except (ValueError, TypeError, RecursionError) as exc:
            raise WorkerProjectHandoffError("worker_project_handoff_invalid") from exc

    def resolve(self, lifecycle: WorktreeLifecycleStore, principal_id: str) -> UseLease:
        if self.principal_id != principal_id:
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        leases = [
            lease for lease in lifecycle.snapshot().active_uses
            if self == self.from_lease(lease)
        ]
        if len(leases) != 1:
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        return leases[0]


@dataclass(frozen=True, slots=True, repr=False)
class WorkerRuntimeUse:
    project: WorkerProjectHandoff
    process: Pid1PostStart
    pidfs: tuple[int, int]

    def encode(self) -> bytes:
        return json.dumps({
            "project": self.project.encode().decode("utf-8"),
            "process": asdict(self.process),
            "pidfs": self.pidfs,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def decode(cls, raw: bytes) -> "WorkerRuntimeUse":
        try:
            data = json.loads(raw.decode("utf-8"))
            fields = data["process"].copy()
            fields["main_process"] = PidfdIdentity(**fields["main_process"])
            request = cls(
                WorkerProjectHandoff.decode(data["project"].encode("utf-8")),
                Pid1PostStart(**fields), tuple(data["pidfs"]),
            )
            post = request.process
            if (
                len(request.pidfs) != 2 or not _required_text(post.unit_name, maximum=128)
                or not _required_text(post.invocation_id, maximum=32)
                or len(post.invocation_id) != 32
                or post.invocation_id == "0" * 32
                or any(c not in "0123456789abcdef" for c in post.invocation_id)
                or any(type(n) is not int or not 1 <= n < 2**64 for n in (
                    post.main_process.pid, post.main_process.start_time, post.cgroup_dev,
                    post.cgroup_ino, post.unit_generation, post.started_at_ns, post.agent_uid,
                    post.agent_gid, request.pidfs[1],
                ))
                or type(request.pidfs[0]) is not int or request.pidfs[0] < 0
                or request.encode() != raw
            ):
                raise ValueError
            return request
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as error:
            raise WorkerProjectHandoffError("worker_project_runtime_unverified") from error


def send_worker_project_handoff(
    connection: socket.socket, lease: UseLease, owner_pidfd: int, receiver_pidfd: int,
    home_bytes: bytes, permission_bytes: bytes, *, deadline_ns: int,
) -> None:
    """Send the lease reference, original owner descriptor and the approved plan bytes."""
    WorktreeLifecycleStore._require_worker_source_owner(lease, owner_pidfd)
    request = WorkerProjectHandoff.from_lease(lease).encode()
    if (
        len(request) > _MAX_REQUEST_BYTES
        or type(home_bytes) is not bytes
        or not 1 <= len(home_bytes) <= _MAX_HOME_BYTES
        or type(permission_bytes) is not bytes
        or not permission_bytes
        or connection.family != socket.AF_UNIX
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
    ):
        raise WorkerProjectHandoffError("worker_project_handoff_invalid")
    connection.getpeername()
    _require_project_owner_peer(connection)
    with _hold_socket_peer_pidfd(connection) as peer_pidfd:
        if pidfs_identity(peer_pidfd) != pidfs_identity(receiver_pidfd):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")
        _wait(connection, peer_pidfd, select.POLLOUT, deadline_ns)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD.pack(owner_pidfd))]
        if connection.sendmsg([request], rights, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != len(request):
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        _send(connection, peer_pidfd, _HOME_FRAME + home_bytes, deadline_ns)
        send_worker_permission_bytes(connection, peer_pidfd, permission_bytes, deadline_ns=deadline_ns)


def send_worker_permission_bytes(
    connection: socket.socket, peer_pidfd: int, permission_bytes: bytes, *, deadline_ns: int,
) -> None:
    for offset in range(0, len(permission_bytes), _PERMISSION_CHUNK_BYTES):
        _send(
            connection, peer_pidfd,
            _PERMISSION_FRAME + permission_bytes[offset:offset + _PERMISSION_CHUNK_BYTES], deadline_ns,
        )


def _require_project_owner_peer(connection: socket.socket) -> None:
    context = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERSEC, _PEERSEC_LIMIT)
    if context.rstrip(b"\0") != _OWNER_PEER_CONTEXT:
        raise WorkerProjectHandoffError("worker_project_owner_unverified")


def send_worker_project_prepared(connection: socket.socket, payload: bytes, *, deadline_ns: int) -> None:
    if not 1 <= len(payload) <= _MAX_REQUEST_BYTES:
        raise WorkerProjectHandoffError("worker_project_handoff_invalid")
    with _hold_socket_peer_pidfd(connection) as broker_pidfd:
        _send(connection, broker_pidfd, payload, deadline_ns)


def receive_worker_project_prepared(
    connection: socket.socket, receiver_pidfd: int, *, deadline_ns: int,
) -> bytes:
    _require_project_owner_peer(connection)
    with _hold_socket_peer_pidfd(connection) as owner_pidfd:
        if pidfs_identity(owner_pidfd) != pidfs_identity(receiver_pidfd):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")
        _wait(connection, owner_pidfd, select.POLLIN, deadline_ns)
        raw, controls, flags, _ = connection.recvmsg(_MAX_REQUEST_BYTES, 0, socket.MSG_DONTWAIT)
        if not raw or controls or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        _require_live(owner_pidfd)
        return raw


def require_worker_project_socket_file(path: Path) -> None:
    if os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\0") != _OWNER_FILE_CONTEXT:
        raise WorkerProjectHandoffError("worker_project_socket_label_unverified")


@contextmanager
def lease_worker_owner_peer(
    connection: socket.socket, enforcement: _SeqpacketEnforcementOperations, *, deadline_ns: int,
) -> Iterator[tuple[int, tuple[int, int, int], bytes]]:
    options = _ConnectedSeqpacketSocketOptions(connection, enforcement)
    credentials = _require_worker_project_broker(connection, options)
    with options.acquire_peer_pidfd() as broker_pidfd:
        _wait(connection, broker_pidfd, select.POLLIN, deadline_ns)
        # Inspect only the operation byte. The handler consumes and authenticates
        # the complete packet, including its credentials and descriptor count.
        operation = connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        if not operation:
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        yield broker_pidfd, credentials, operation


def receive_worker_owner_request(
    connection: socket.socket, broker_pidfd: int, credentials: tuple[int, int, int], operation: bytes, *,
    deadline_ns: int,
) -> bytes:
    raw = _receive_peer_packet(connection, credentials, broker_pidfd, deadline_ns, limit=_MAX_HOME_BYTES + 1)
    if operation not in _OWNER_REQUEST_FRAMES or not raw.startswith(operation):
        raise WorkerProjectHandoffError("worker_project_handoff_invalid")
    return raw[1:]


def send_worker_owner_request(
    connection: socket.socket, receiver_pidfd: int, operation: bytes, payload: bytes, *, deadline_ns: int,
) -> None:
    if operation not in _OWNER_REQUEST_FRAMES or not 1 <= len(payload) <= _MAX_HOME_BYTES:
        raise WorkerProjectHandoffError("worker_project_handoff_invalid")
    _require_project_owner_peer(connection)
    with _hold_socket_peer_pidfd(connection) as owner_pidfd:
        if pidfs_identity(owner_pidfd) != pidfs_identity(receiver_pidfd):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")
        _send(connection, owner_pidfd, operation + payload, deadline_ns)


def send_worker_authorization(
    connection: socket.socket, broker_pidfd: int, payload: bytes, *, deadline_ns: int,
) -> None:
    if not 1 <= len(payload) <= MAX_HIVE_STATE_BYTES:
        raise WorkerProjectHandoffError("worker_authorization_size_invalid")
    _send(connection, broker_pidfd, _AUTHORIZATION_SIZE.pack(len(payload)), deadline_ns)
    for offset in range(0, len(payload), _PERMISSION_CHUNK_BYTES):
        _send(connection, broker_pidfd, payload[offset:offset + _PERMISSION_CHUNK_BYTES], deadline_ns)


def receive_worker_authorization(connection: socket.socket, receiver_pidfd: int, *, deadline_ns: int) -> bytes:
    _require_project_owner_peer(connection)
    with _hold_socket_peer_pidfd(connection) as owner_pidfd:
        if pidfs_identity(owner_pidfd) != pidfs_identity(receiver_pidfd):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")

        def receive(size: int) -> bytes:
            _wait(connection, owner_pidfd, select.POLLIN, deadline_ns)
            raw, controls, flags, _ = connection.recvmsg(size, 0, socket.MSG_DONTWAIT)
            if len(raw) != size or controls or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise WorkerProjectHandoffError("worker_authorization_invalid")
            return raw

        (size,) = _AUTHORIZATION_SIZE.unpack(receive(_AUTHORIZATION_SIZE.size))
        if not 1 <= size <= MAX_HIVE_STATE_BYTES:
            raise WorkerProjectHandoffError("worker_authorization_size_invalid")
        raw = bytearray()
        while len(raw) < size:
            raw.extend(receive(min(size - len(raw), _PERMISSION_CHUNK_BYTES)))
        _require_live(owner_pidfd)
        return bytes(raw)

@contextmanager
def _lease_project_packet(
    connection: socket.socket, broker_pidfd: int, credentials: tuple[int, int, int], *, deadline_ns: int,
) -> Iterator[tuple[WorkerProjectHandoff, int]]:
    with lease_project_peer_fd(
        connection, broker_pidfd, credentials, limit=_MAX_REQUEST_BYTES, deadline_ns=deadline_ns,
    ) as (raw, owner_pidfd):
        yield WorkerProjectHandoff.decode(raw), owner_pidfd


@contextmanager
def lease_project_peer_fd(
    connection: socket.socket, peer_pidfd: int, credentials: tuple[int, int, int], *, limit: int, deadline_ns: int,
) -> Iterator[tuple[bytes, int]]:
    _wait(connection, peer_pidfd, select.POLLIN, deadline_ns)
    raw, messages, flags, _ = connection.recvmsg(
        limit,
        socket.CMSG_SPACE(_CREDENTIALS.size) + socket.CMSG_SPACE(_FD.size),
        socket.MSG_CMSG_CLOEXEC | socket.MSG_DONTWAIT,
    )
    with ExitStack() as descriptors:
        received_fds = []
        packet_creds = []
        for level, kind, value in messages:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                for (fd,) in iter_unpack(_FD.format, value):
                    descriptors.callback(os.close, fd)
                    received_fds.append(fd)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                packet_creds.append(value)
        if (
            flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or len(messages) != 2
            or len(received_fds) != 1
            or packet_creds != [_CREDENTIALS.pack(*credentials)]
        ):
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        _require_live(peer_pidfd)
        yield raw, received_fds[0]


def _require_worker_executor_listener(listener: socket.socket) -> None:
    if (
        listener.family != socket.AF_UNIX
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
    ):
        raise WorkerProjectHandoffError("worker_project_executor_listener_unverified")


def send_worker_executor_listener(
    connection: socket.socket, owner_pidfd: int, listener: socket.socket, *, deadline_ns: int,
) -> None:
    """Pass the already installed listener over the authenticated owner channel."""
    _require_project_owner_peer(connection)
    _require_worker_executor_listener(listener)
    with _hold_socket_peer_pidfd(connection) as peer_pidfd:
        if pidfs_identity(peer_pidfd) != pidfs_identity(owner_pidfd):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")
        _wait(connection, peer_pidfd, select.POLLOUT, deadline_ns)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD.pack(listener.fileno()))]
        if connection.sendmsg([_EXECUTOR_LISTENER_FRAME], rights,
                              socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != 1:
            raise WorkerProjectHandoffError("worker_project_executor_listener_unverified")


@contextmanager
def lease_received_worker_executor_listener(
    connection: socket.socket, broker_pidfd: int, credentials: tuple[int, int, int], *, deadline_ns: int,
) -> Iterator[socket.socket]:
    """Receive one listening socket from the already authenticated broker."""
    with lease_project_peer_fd(
        connection, broker_pidfd, credentials, limit=1, deadline_ns=deadline_ns,
    ) as (raw, descriptor):
        if raw != _EXECUTOR_LISTENER_FRAME or not stat.S_ISSOCK(os.fstat(descriptor).st_mode):
            raise WorkerProjectHandoffError("worker_project_executor_listener_unverified")
        with socket.socket(fileno=os.dup(descriptor)) as listener:
            _require_worker_executor_listener(listener)
            yield listener


def _read_worker_project_permissions(
    connection: socket.socket, broker_pidfd: int, credentials: tuple[int, int, int],
    receipt: WorkerPermissionReceipt, *, deadline_ns: int,
) -> bytes:
    if type(receipt) is not WorkerPermissionReceipt:
        raise WorkerProjectHandoffError("worker_project_handoff_invalid")
    raw = bytearray()
    while len(raw) < receipt.size:
        expected = min(_PERMISSION_CHUNK_BYTES, receipt.size - len(raw))
        frame = _receive_peer_packet(connection, credentials, broker_pidfd, deadline_ns, limit=expected + 1)
        if len(frame) != expected + 1 or not frame.startswith(_PERMISSION_FRAME):
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")
        raw.extend(frame[1:])
    if sha256(raw).hexdigest() != receipt.sha256:
        raise WorkerProjectHandoffError("worker_project_permission_receipt_changed")
    return bytes(raw)


@contextmanager
def lease_worker_project_handoff(
    connection: socket.socket, enforcement: _SeqpacketEnforcementOperations, *, deadline_ns: int,
) -> Iterator[tuple[WorkerProjectHandoff, int, bytes, Callable[[WorkerPermissionReceipt], bytes]]]:
    """Accept an order from the confined Root broker over its original connection."""
    options = _ConnectedSeqpacketSocketOptions(connection, enforcement)
    credentials = _require_worker_project_broker(connection, options)
    with options.acquire_peer_pidfd() as broker_pidfd:
        with _lease_project_packet(connection, broker_pidfd, credentials, deadline_ns=deadline_ns) as (request, owner_pidfd):
            home = _receive_peer_packet(connection, credentials, broker_pidfd, deadline_ns, limit=_MAX_HOME_BYTES + 1)
            if not home.startswith(_HOME_FRAME):
                raise WorkerProjectHandoffError("worker_project_handoff_invalid")

            def read_permissions(receipt: WorkerPermissionReceipt) -> bytes:
                return _read_worker_project_permissions(
                    connection, broker_pidfd, credentials, receipt, deadline_ns=deadline_ns,
                )

            yield request, owner_pidfd, home[1:], read_permissions


class _NativeEnforcement:
    def selinux_enforcing(self) -> bool:
        return Path("/sys/fs/selinux/enforce").read_bytes() == b"1"


def require_worker_project_broker(connection: socket.socket) -> None:
    _require_worker_project_broker(connection, _ConnectedSeqpacketSocketOptions(connection, _NativeEnforcement()))


def _require_worker_project_broker(
    connection: socket.socket, options: _ConnectedSeqpacketSocketOptions,
) -> tuple[int, int, int]:
    if (
        options.socket_family() != socket.AF_UNIX
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
        or not options.selinux_enforcing()
        or options.peer_security_context().rstrip(b"\0") != _BROKER_CONTEXT
    ):
        raise WorkerProjectHandoffError("worker_project_broker_unverified")
    credentials = options.peer_credentials()
    if credentials[0] <= 0 or credentials[1:] != (0, 0):
        raise WorkerProjectHandoffError("worker_project_broker_unverified")
    return credentials
