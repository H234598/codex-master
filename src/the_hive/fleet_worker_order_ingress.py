"""Transport one assigned Worker order on the managed Teamleiterin's connection."""

import os
from pathlib import Path
import re
import select
import socket
import sys
from time import monotonic_ns

from the_hive.dynamic_teamlead_gateway_socket import _CREDENTIALS, _REGULAR_REQUEST_BUDGET_NS, _require_live, _send, _wait
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import _hold_socket_peer_pidfd
from the_hive.worker_spawn_ledger import SpawnDenied, TeamleadWorkerOrder


WORKER_ORDER_SOCKET = Path("/run/the-hive-home-broker/worker-order.sock")
WORKER_ORDER_REQUEST_ID = re.compile(r"[0-9a-f]{32}")
_BROKER_CONTEXT = b"system_u:system_r:the_hive_home_broker_t:s0"
WORKER_ORDER_SOCKET_CONTEXT = b"system_u:object_r:the_hive_home_broker_stdio_t:s0"
_RESULTS = frozenset({b"started", b"denied", b"not_started", b"quarantined", b"quarantine_unconfirmed"})
_MAX_RESULT = max(map(len, _RESULTS))


def send_worker_order_result(connection: socket.socket, pidfd: int, status: str, *, deadline_ns: int) -> None:
    if type(status) is not str or status.encode("ascii") not in _RESULTS:
        raise ValueError("invalid Worker order result")
    _send(connection, pidfd, status.encode("ascii"), deadline_ns)


def _require_worker_order_broker(connection: socket.socket) -> None:
    pid, uid, gid = _CREDENTIALS.unpack(
        connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size),
    )
    context = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERSEC, 255)
    if pid <= 0 or (uid, gid) != (0, 0) or context.rstrip(b"\0") != _BROKER_CONTEXT:
        raise ValueError("Worker order broker unverified")


def submit_worker_order(order: TeamleadWorkerOrder, *, deadline_ns: int) -> str:
    """Return a confirmed result, or raise if the original submission cannot be confirmed."""
    if type(order) is not TeamleadWorkerOrder or WORKER_ORDER_REQUEST_ID.fullmatch(order.request_id) is None:
        raise SpawnDenied("invalid Worker order")
    payload = order.encode()
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise TimeoutError("Worker order deadline expired")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
        connection.settimeout(remaining / 1e9)
        if os.getxattr(WORKER_ORDER_SOCKET, "security.selinux", follow_symlinks=False).rstrip(b"\0") != WORKER_ORDER_SOCKET_CONTEXT:
            raise ValueError("Worker order endpoint unverified")
        connection.connect(str(WORKER_ORDER_SOCKET))
        _require_worker_order_broker(connection)
        connection.setblocking(False)
        with _hold_socket_peer_pidfd(connection) as broker_pidfd:
            _send(connection, broker_pidfd, payload, deadline_ns)
            _wait(connection, broker_pidfd, select.POLLIN, deadline_ns)
            reply, controls, flags, _ = connection.recvmsg(_MAX_RESULT, 0, socket.MSG_DONTWAIT)
            if controls or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or reply not in _RESULTS:
                raise ValueError("Worker order result unconfirmed")
            _require_live(broker_pidfd)
            return reply.decode("ascii")


def worker_order_cli(arguments: list[str]) -> int:
    request, repo, package, version = arguments
    if not version.isascii() or not version.isdecimal() or len(version) > 19:
        sys.stderr.write("Invalid Worker order.\n")
        return 64
    try:
        order = TeamleadWorkerOrder(request, repo, package, int(version))
        result = submit_worker_order(order, deadline_ns=monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS)
    except SpawnDenied:
        sys.stderr.write("Invalid Worker order.\n")
        return 64
    except (NativeBindingError, OSError, ValueError):
        sys.stderr.write("The Hive could not confirm the Worker order.\n")
        return 75
    print(result)
    return 0 if result == "started" else 1
