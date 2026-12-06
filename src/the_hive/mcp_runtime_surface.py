"""Bounded MCP framing and the fleet-independent runtime-status surface."""

from __future__ import annotations

import json
import math
import re
import sys
from typing import Any

from the_hive import __version__


SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2024-11-05")
MCP_SERVER_NAME = "the-hive-mcp"
MAX_RPC_MESSAGE_BYTES = 1024 * 1024


class MCPFrameError(RuntimeError):
    """Fixed-message errors for the shared stdio framing parser."""


def parse_content_length(line: bytes, max_bytes: int = MAX_RPC_MESSAGE_BYTES) -> int:
    try:
        length = int(line.decode("ascii").split(":", 1)[1].strip())
    except (IndexError, UnicodeDecodeError, ValueError) as exc:
        raise MCPFrameError("invalid Content-Length header") from exc
    if length <= 0:
        raise MCPFrameError("Content-Length must be positive")
    if length > max_bytes:
        raise MCPFrameError(f"Content-Length exceeds {max_bytes} bytes")
    return length


def mcp_header_name(line: str | bytes) -> str:
    if isinstance(line, bytes):
        try:
            line = line.decode("ascii")
        except UnicodeDecodeError:
            return ""
    name, separator, _ = line.partition(":")
    name = name.strip()
    if not separator or not re.fullmatch(r"[A-Za-z0-9-]+", name):
        return ""
    return name.lower()


def read_mcp_message(stream, *, max_bytes: int = MAX_RPC_MESSAGE_BYTES) -> Any:
    while True:
        first = stream.readline(max_bytes + 1)
        if len(first) > max_bytes:
            raise MCPFrameError(f"RPC message line exceeds {max_bytes} bytes")
        if not first:
            return None
        if first.strip():
            break
    if mcp_header_name(first):
        header_lines = [first]
        header_bytes = len(first)
        while True:
            line = stream.readline(max_bytes + 1)
            if len(line) > max_bytes:
                raise MCPFrameError(
                    f"RPC header line exceeds {max_bytes} bytes"
                )
            header_bytes += len(line)
            if header_bytes > max_bytes:
                raise MCPFrameError(
                    f"RPC header block exceeds {max_bytes} bytes"
                )
            if line in (b"\r\n", b"\n", b""):
                break
            header_lines.append(line)
        content_length_line = next(
            (
                line
                for line in header_lines
                if mcp_header_name(line) == "content-length"
            ),
            None,
        )
        if content_length_line is None:
            raise MCPFrameError("missing Content-Length header")
        length = parse_content_length(content_length_line, max_bytes)
        body = stream.read(length)
        if len(body) != length:
            raise MCPFrameError("incomplete RPC message body")
        message = json.loads(body.decode("utf-8"))
        if message is None:
            raise MCPFrameError("RPC message must be an object")
        return message
    stripped = first.strip()
    if stripped:
        message = json.loads(stripped.decode("utf-8"))
        if message is None:
            raise MCPFrameError("RPC message must be an object")
        return message
    return None


def write_mcp_message(stream, message: dict[str, Any]) -> None:
    stream.write(
        json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
    )
    stream.flush()


def runtime_status_tool() -> dict[str, Any]:
    return {
        "name": "runtime_status",
        "description": (
            "Return the autonomous runtime-image health contract without "
            "principal or client integration state."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    }


def _error(message_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) or (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and (not isinstance(value, float) or math.isfinite(value))
    )


def handle_runtime_rpc(message: Any, *, status_reader=None) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return _error(None, -32600, "Invalid Request")
    method = message.get("method")
    message_id = message.get("id")
    notification = "id" not in message
    if not notification and message_id is not None and not _valid_id(message_id):
        return _error(None, -32600, "Invalid Request")
    if method not in ("initialize", "notifications/initialized", "tools/list", "tools/call"):
        if notification:
            return None
        if _valid_id(message_id):
            return _error(message_id, -32000, "teamleader authorization required")
        if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return _error(message_id, -32600, "Invalid Request")
        if method in ("resources/list", "prompts/list"):
            key = "resources" if method == "resources/list" else "prompts"
            return {"jsonrpc": "2.0", "id": message_id, "result": {key: []}}
        if method == "notifications/cancelled":
            return None
        return _error(message_id, -32601, "method not found")
    if message.get("jsonrpc") != "2.0":
        return _error(message_id, -32600, "Invalid Request")
    if method == "notifications/initialized":
        return None

    params = message.get("params")
    if params is None:
        params = {}
    if method == "initialize":
        if not isinstance(params, dict):
            return None if notification else _error(
                message_id, -32602, "initialize params must be an object"
            )
        version = params.get("protocolVersion")
        if version not in SUPPORTED_PROTOCOL_VERSIONS:
            return None if notification else _error(
                message_id, -32602, "Unsupported protocol version"
            )
        result = {
            "protocolVersion": version,
            "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
            "serverInfo": {"name": MCP_SERVER_NAME, "version": __version__},
        }
    elif method == "tools/list":
        result = {"tools": [runtime_status_tool()]}
    else:
        error = None
        if not isinstance(params, dict):
            error = "tools/call params must be an object"
        elif not isinstance(params.get("name"), str):
            error = "tools/call requires a known tool name"
        elif params["name"] != "runtime_status":
            error = "teamleader authorization required"
        else:
            arguments = params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                error = "tools/call arguments must be an object"
            elif arguments:
                error = "unknown argument(s) for runtime_status"
        if error is None:
            try:
                if status_reader is None:
                    from the_hive.runtime_status import runtime_status

                    status_reader = runtime_status
                payload = status_reader()
            except Exception:
                error = "runtime status failed"
        if error is not None:
            payload = {"error": error}
        result = {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
            "isError": error is not None,
        }
    if notification:
        return None
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def serve_runtime_status() -> int:
    """Respond on the real autonomous surface without loading the fleet server."""

    from the_hive.native_owner_dispatch import native_owner_scope, owner_input

    with native_owner_scope():
        stream = owner_input(sys.stdin.buffer)
        while True:
            try:
                message = read_mcp_message(stream)
                if message is None:
                    return 0
                response = handle_runtime_rpc(message)
            except (UnicodeDecodeError, json.JSONDecodeError):
                response = _error(None, -32700, "Parse error")
            except MCPFrameError as exc:
                message = str(exc)
                response = (
                    _error(None, -32600, "Invalid Request")
                    if message == "RPC message must be an object"
                    else _error(None, -32000, message)
                )
            except Exception:
                response = _error(None, -32000, "runtime status failed")
            if response is not None:
                try:
                    write_mcp_message(sys.stdout.buffer, response)
                except (OSError, ValueError):
                    return 1
