"""Borrow a Worker worktree from the registered operator's Lifecycle owner."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import socket
from struct import pack
import subprocess
import sys
from time import monotonic_ns

from the_hive.dynamic_teamlead_gateway_socket import _CREDENTIALS, _require_live
from the_hive.fleet_worker_project_handoff import (
    WorkerProjectHandoff, WorkerProjectHandoffError, lease_project_peer_fd,
)
from the_hive.native_mcp_child_launcher import _stop_worker
from the_hive.worktree_lifecycle import (
    UseLease, WorktreeLifecycleStore, _binding_from_payload, _binding_payload, _lease_from_payload, _lease_payload,
)


_LEASE_BYTES = 16_384
_CHILD = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); "
    "from the_hive.native_worker_project_owner import serve_child; raise SystemExit(serve_child())"
)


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
    channel_fd, owner_pidfd, request_hex, deadline = sys.argv[1:]
    request = WorkerProjectHandoff.decode(bytes.fromhex(request_hex))
    with socket.socket(fileno=int(channel_fd)) as channel:
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
        if _CREDENTIALS.unpack(credentials)[1:] != (0, 0):
            raise WorkerProjectHandoffError("native_worker_project_lease_unverified")
        channel.settimeout(max(0, int(deadline) - monotonic_ns()) / 1e9)
        with build_current_hive_runtime(repository_roots=None, materialize_principals=False) as runtime:
            lifecycle = WorktreeLifecycleStore(runtime.state)
            lease = request.resolve(lifecycle, request.principal_id)
            with lifecycle.lease_worker_source(lease, owner_pidfd=int(owner_pidfd)) as descriptor:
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
