"""Transfer a registered Worker project lease to the privileged preparation owner."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import select
import socket
from struct import Struct, iter_unpack

from the_hive.dynamic_teamlead_gateway_socket import _CREDENTIALS, _require_live, _wait
from the_hive.fleet_agent_launch_service_v2 import pidfs_identity
from the_hive.fleet_home_broker_seqpacket import _ConnectedSeqpacketSocketOptions, _SeqpacketEnforcementOperations
from the_hive.native_owner_witness import _hold_socket_peer_pidfd
from the_hive.worktree_lifecycle import UseLease, WorktreeLifecycleStore, _required_text


_FD = Struct("=i")
_MAX_REQUEST_BYTES = 4096
_BROKER_CONTEXT = b"system_u:system_r:the_hive_home_broker_t:s0"


class WorkerProjectHandoffError(ValueError):
    """The privileged owner could not verify the project handoff."""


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


def send_worker_project_handoff(
    connection: socket.socket, lease: UseLease, owner_pidfd: int, receiver_pidfd: int, *, deadline_ns: int,
) -> None:
    """Send only the lease reference and the original lifecycle owner's PID descriptor."""
    WorktreeLifecycleStore._require_worker_source_owner(lease, owner_pidfd)
    request = WorkerProjectHandoff.from_lease(lease).encode()
    if (
        len(request) > _MAX_REQUEST_BYTES
        or connection.family != socket.AF_UNIX
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
    ):
        raise WorkerProjectHandoffError("worker_project_handoff_invalid")
    connection.getpeername()
    with _hold_socket_peer_pidfd(connection) as peer_pidfd:
        if pidfs_identity(peer_pidfd) != pidfs_identity(receiver_pidfd):
            raise WorkerProjectHandoffError("worker_project_owner_unverified")
        _wait(connection, peer_pidfd, select.POLLOUT, deadline_ns)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, _FD.pack(owner_pidfd))]
        if connection.sendmsg([request], rights, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != len(request):
            raise WorkerProjectHandoffError("worker_project_handoff_invalid")


@contextmanager
def _lease_project_packet(
    connection: socket.socket, broker_pidfd: int, credentials: tuple[int, int, int], *, deadline_ns: int,
) -> Iterator[tuple[WorkerProjectHandoff, int]]:
    _wait(connection, broker_pidfd, select.POLLIN, deadline_ns)
    raw, messages, flags, _ = connection.recvmsg(
        _MAX_REQUEST_BYTES,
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
        _require_live(broker_pidfd)
        yield WorkerProjectHandoff.decode(raw), received_fds[0]


@contextmanager
def lease_worker_project_handoff(
    connection: socket.socket, enforcement: _SeqpacketEnforcementOperations, *, deadline_ns: int,
) -> Iterator[tuple[WorkerProjectHandoff, int]]:
    """Accept an order from the confined Root broker over its original connection."""
    options = _ConnectedSeqpacketSocketOptions(connection, enforcement)
    credentials = _require_worker_project_broker(connection, options)
    with options.acquire_peer_pidfd() as broker_pidfd:
        with _lease_project_packet(connection, broker_pidfd, credentials, deadline_ns=deadline_ns) as packet:
            yield packet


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
