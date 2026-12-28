"""Transport one assigned Worker order on the managed Teamleiterin's connection."""

import json
import os
from pathlib import Path
import re
import select
import socket
import sys
from struct import Struct
from time import monotonic_ns

from the_hive.dynamic_teamlead_gateway_socket import (
    _CREDENTIALS, _REGULAR_REQUEST_BUDGET_NS, _require_live, _send, _wait,
)
from the_hive.fleet_home_broker_protocol import _mcs
from the_hive.mcp_runtime_surface import (
    MCPFrameError, _error, _initialize, _result, _unknown_method, _valid_id,
    read_mcp_message, write_mcp_message,
)
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import _hold_socket_peer_pidfd
from the_hive.worker_spawn_ledger import (
    TEAMLEAD_WORKER_ORDER_MAX_BYTES, WORKER_ANSWER_MAX_BYTES, SpawnDenied, TeamleadWorkerOrder,
)


WORKER_ORDER_SOCKET = Path("/run/the-hive-home-broker/worker-order.sock")
WORKER_ORDER_REQUEST_ID = re.compile(r"[0-9a-f]{32}")
# Worker orders include the durable project reservation and the native launch.
WORKER_ORDER_TIMEOUT_SECONDS = 900
WORKER_ORDER_REPLY_RESERVE_SECONDS = 10
WORKER_ORDER_BUDGET_NS = WORKER_ORDER_TIMEOUT_SECONDS * 10**9
_DEADLINE_MARKER = b"W1"
_ANSWER_REQUEST_MARKER = b"R1"
_DEADLINE_HEADER = Struct("!2sQ")
WORKER_ORDER_PACKET_MAX_BYTES = _DEADLINE_HEADER.size + TEAMLEAD_WORKER_ORDER_MAX_BYTES
_BROKER_CONTEXT = b"system_u:system_r:the_hive_home_broker_t:s0"
_BROKER_SOCKET_CONTEXTS = frozenset(
    {_BROKER_CONTEXT, _BROKER_CONTEXT + b"-s0:c0.c1023"}
)
_CALLER_CONTEXT = Path("/proc/self/attr/current")
_CALLER_CONTEXT_PREFIX = b"system_u:system_r:the_hive_agent_t:s0:"
WORKER_ORDER_SOCKET_CONTEXT = b"system_u:object_r:the_hive_home_broker_stdio_t:s0"
_RESULTS = frozenset({b"started", b"denied", b"not_started", b"quarantined", b"quarantine_unconfirmed"})
_MAX_RESULT = max(map(len, _RESULTS))
_ANSWER_PREFIX = b"answer\n"
_ANSWER_UNAVAILABLE = b"answer_unavailable"
_ANSWER_BUDGET_NS = 120 * 10**9
WORKER_ORDER_MCP_NAME = "the_hive_worker_order"
WORKER_ORDER_MCP_TOOL = "submit_worker_order"
WORKER_ANSWER_MCP_TOOL = "read_worker_answer"
_WORKER_ORDER_TOOL = {
    "name": WORKER_ORDER_MCP_TOOL,
    "description": "Submit the published WorkPackage assigned to this Teamleiterin.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "request_id": {"type": "string", "pattern": WORKER_ORDER_REQUEST_ID.pattern},
            "repo_id": {"type": "string"},
            "work_package_id": {"type": "string"},
            "expected_version": {"type": "integer", "minimum": 1},
        },
        "required": ["request_id", "repo_id", "work_package_id", "expected_version"],
        "additionalProperties": False,
    },
}
_WORKER_ANSWER_TOOL = {
    **_WORKER_ORDER_TOOL,
    "name": WORKER_ANSWER_MCP_TOOL,
    "description": "Retrieve the final answer for this Teamleiterin's completed Worker order.",
}


def send_worker_order_result(connection: socket.socket, pidfd: int, status: str, *, deadline_ns: int) -> None:
    if type(status) is not str or status.encode("ascii") not in _RESULTS:
        raise ValueError("invalid Worker order result")
    _send(connection, pidfd, status.encode("ascii"), deadline_ns)


def send_worker_answer(connection: socket.socket, pidfd: int, answer: str | None, *, deadline_ns: int) -> None:
    payload = _ANSWER_UNAVAILABLE
    if answer is not None:
        raw = answer.encode("utf-8")
        if not answer.strip() or len(raw) > WORKER_ANSWER_MAX_BYTES:
            raise ValueError("invalid Worker answer")
        payload = _ANSWER_PREFIX + raw
    _send(connection, pidfd, payload, deadline_ns)


def _require_worker_order_broker(connection: socket.socket) -> None:
    pid, uid, gid = _CREDENTIALS.unpack(
        connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size),
    )
    context = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERSEC, 255)
    context = context.rstrip(b"\0")
    if pid <= 0 or (uid, gid) != (0, 0):
        raise ValueError("Worker order broker unverified")
    if context in _BROKER_SOCKET_CONTEXTS:
        return
    if not context.startswith(_BROKER_CONTEXT + b":"):
        raise ValueError("Worker order broker unverified")

    # SELinux copies the connecting socket's categories to the accepted socket.
    caller = _CALLER_CONTEXT.read_bytes().rstrip(b"\0\n")
    if not caller.startswith(_CALLER_CONTEXT_PREFIX):
        raise ValueError("Worker order broker unverified")
    try:
        mcs_pair = _mcs(caller.removeprefix(_CALLER_CONTEXT_PREFIX).decode("ascii"))
    except ValueError as exc:
        raise ValueError("Worker order broker unverified") from exc
    if context != _BROKER_CONTEXT + b":" + mcs_pair.encode("ascii"):
        raise ValueError("Worker order broker unverified")


def read_worker_order_request(
    payload: bytes, *, now_ns: int, maximum_deadline_ns: int,
) -> tuple[TeamleadWorkerOrder, int, bool]:
    read_answer = payload.startswith(_ANSWER_REQUEST_MARKER)
    if read_answer or payload.startswith(_DEADLINE_MARKER):
        if len(payload) <= _DEADLINE_HEADER.size:
            raise ValueError("Worker order deadline missing")
        _, requested = _DEADLINE_HEADER.unpack_from(payload)
        deadline = min(requested, maximum_deadline_ns)
        if read_answer:
            deadline = min(deadline, now_ns + _ANSWER_BUDGET_NS)
        payload = payload[_DEADLINE_HEADER.size:]
    else:
        # Older Teamleiterin processes still use the original order-only packet.
        deadline = min(now_ns + _REGULAR_REQUEST_BUDGET_NS, maximum_deadline_ns)
    if deadline <= now_ns:
        raise ValueError("Worker order deadline expired")
    return TeamleadWorkerOrder.decode(payload), deadline, read_answer


def submit_worker_order(order: TeamleadWorkerOrder, *, deadline_ns: int) -> str:
    """Return a confirmed result, or raise if the original submission cannot be confirmed."""
    reply = _exchange_worker_order(order, _DEADLINE_MARKER, deadline_ns, max_reply=_MAX_RESULT)
    if reply not in _RESULTS:
        raise ValueError("Worker order result unconfirmed")
    return reply.decode("ascii")


def read_worker_answer(order: TeamleadWorkerOrder, *, deadline_ns: int) -> str | None:
    reply = _exchange_worker_order(
        order, _ANSWER_REQUEST_MARKER, deadline_ns,
        max_reply=len(_ANSWER_PREFIX) + WORKER_ANSWER_MAX_BYTES,
    )
    if reply == _ANSWER_UNAVAILABLE:
        return None
    if not reply.startswith(_ANSWER_PREFIX):
        raise ValueError("Worker answer unconfirmed")
    answer = reply.removeprefix(_ANSWER_PREFIX).decode("utf-8")
    if not answer.strip():
        raise ValueError("Worker answer unconfirmed")
    return answer


def _exchange_worker_order(
    order: TeamleadWorkerOrder, marker: bytes, deadline_ns: int, *, max_reply: int,
) -> bytes:
    if type(order) is not TeamleadWorkerOrder or WORKER_ORDER_REQUEST_ID.fullmatch(order.request_id) is None:
        raise SpawnDenied("invalid Worker order")
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise TimeoutError("Worker order deadline expired")
    payload = _DEADLINE_HEADER.pack(marker, deadline_ns) + order.encode()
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
            reply, controls, flags, _ = connection.recvmsg(max_reply, 0, socket.MSG_DONTWAIT)
            if controls or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ValueError("Worker order result unconfirmed")
            _require_live(broker_pidfd)
            return reply


def worker_order_cli(arguments: list[str]) -> int:
    request, repo, package, version = arguments
    if not version.isascii() or not version.isdecimal() or len(version) > 19:
        sys.stderr.write("Invalid Worker order.\n")
        return 64
    try:
        order = TeamleadWorkerOrder(request, repo, package, int(version))
        result = submit_worker_order(
            order, deadline_ns=monotonic_ns() + WORKER_ORDER_BUDGET_NS,
        )
    except SpawnDenied:
        sys.stderr.write("Invalid Worker order.\n")
        return 64
    except (NativeBindingError, OSError, ValueError):
        sys.stderr.write("The Hive could not confirm the Worker order.\n")
        return 75
    print(result)
    return 0 if result == "started" else 1


def _call_worker_order(params: object) -> dict[str, object]:
    if not isinstance(params, dict) or params.get("name") not in (WORKER_ORDER_MCP_TOOL, WORKER_ANSWER_MCP_TOOL):
        return {"content": [{"type": "text", "text": "unknown_worker_order_tool"}], "isError": True}
    try:
        encoded = json.dumps(params["arguments"], separators=(",", ":"), ensure_ascii=False).encode()
        order = TeamleadWorkerOrder.decode(encoded)
        if params["name"] == WORKER_ANSWER_MCP_TOOL:
            answer = read_worker_answer(order, deadline_ns=monotonic_ns() + _ANSWER_BUDGET_NS)
            return {
                "content": [{"type": "text", "text": answer if answer is not None else "answer_unavailable"}],
                "structuredContent": {"status": "completed", "answer": answer} if answer is not None else {
                    "status": "answer_unavailable",
                },
                "isError": False,
            }
        status = submit_worker_order(
            order, deadline_ns=monotonic_ns() + WORKER_ORDER_BUDGET_NS,
        )
    except (KeyError, SpawnDenied, UnicodeError, RecursionError):
        status = "invalid_worker_order"
    except (NativeBindingError, OSError, ValueError):
        status = "worker_order_unconfirmed"
    return {"content": [{"type": "text", "text": status}], "isError": status != "started"}


def _worker_order_rpc(message: object) -> dict[str, object] | None:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, -32600, "Invalid Request")
    if "id" not in message:
        return None
    message_id = message["id"]
    if not _valid_id(message_id):
        return _error(None, -32600, "Invalid Request")
    match message.get("method"):
        case "initialize":
            response = _initialize(message_id, message.get("params"))
            if "result" in response:
                response["result"]["serverInfo"]["name"] = WORKER_ORDER_MCP_NAME
            return response
        case "tools/list":
            return _result(message_id, {"tools": [_WORKER_ORDER_TOOL, _WORKER_ANSWER_TOOL]})
        case "resources/list":
            return _result(message_id, {"resources": []})
        case "prompts/list":
            return _result(message_id, {"prompts": []})
        case "tools/call":
            return _result(message_id, _call_worker_order(message.get("params")))
        case _:
            return _unknown_method(message)


def serve_worker_order_stdio() -> int:
    """Expose the existing broker ingress to the native Teamleiterin."""
    while True:
        try:
            message = read_mcp_message(sys.stdin.buffer, max_bytes=2 * TEAMLEAD_WORKER_ORDER_MAX_BYTES)
            if message is None:
                return 0
            response = _worker_order_rpc(message)
            if response is not None:
                write_mcp_message(sys.stdout.buffer, response)
        except (MCPFrameError, OSError, UnicodeError, ValueError, RecursionError):
            return 65
