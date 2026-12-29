"""Project file tools over the existing authenticated Worker executor."""

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
import json
from pathlib import PurePosixPath
import socket
import subprocess
from typing import BinaryIO

from .fleet_native_codex_readback import _invalid_constant, _object
from .fleet_worker_executor_endpoint import worker_executor_stdio_command
from .mcp_runtime_surface import MAX_RPC_MESSAGE_BYTES
from .native_original import NativeBindingError

_MAX_FILE_BYTES = 64 * 1024
_MAX_DIRECTORY_ENTRIES = 1024
_MISSING = -32004
_TOOL_DESCRIPTIONS = {
    "read_project_file": "Read a UTF-8 file from the assigned project.",
    "list_project_directory": "List entries in a directory of the assigned project.",
    "write_project_file": "Write a UTF-8 file in an authorized project path.",
}


class _ProjectFileError(ValueError):
    pass


class WorkerExecutorFiles:
    def __init__(
        self,
        connection: socket.socket,
        stream: BinaryIO,
        workspace: PurePosixPath,
        *,
        allow_writes: bool,
    ) -> None:
        if (
            not workspace.is_absolute()
            or len(workspace.parts) <= 1
            or ".." in workspace.parts
            or type(allow_writes) is not bool
        ):
            raise NativeBindingError("native_worker_executor_workspace_unverified")
        self._connection = connection
        self._stream = stream
        self._workspace = workspace
        self._allow_writes = allow_writes
        self._request_id = 0
        initialized = self._request("initialize", {"clientName": "the-hive-gemini"})
        environment = initialized.get("environmentInfo")
        if (
            not isinstance(environment, dict)
            or environment.get("cwd") != workspace.as_uri()
        ):
            raise NativeBindingError("native_worker_executor_workspace_unverified")
        self._send({"jsonrpc": "2.0", "method": "initialized", "params": {}})

    def _send(self, payload: dict[str, object]) -> None:
        wire = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()
        if len(wire) >= MAX_RPC_MESSAGE_BYTES:
            raise NativeBindingError("native_worker_executor_request_unverified")
        self._connection.sendall(wire + b"\n")

    def _request(
        self, method: str, params: dict[str, object], *, missing_ok: bool = False
    ) -> dict[str, object]:
        self._request_id += 1
        request_id = self._request_id
        self._send(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        frame = self._stream.readline(MAX_RPC_MESSAGE_BYTES + 1)
        if len(frame) > MAX_RPC_MESSAGE_BYTES or not frame.endswith(b"\n"):
            raise NativeBindingError("native_worker_executor_response_unverified")
        try:
            reply = json.loads(
                frame, object_pairs_hook=_object, parse_constant=_invalid_constant
            )
        except (ValueError, RecursionError):
            raise NativeBindingError(
                "native_worker_executor_response_unverified"
            ) from None
        if (
            not isinstance(reply, dict)
            or type(reply.get("id")) is not int
            or reply["id"] != request_id
        ):
            raise NativeBindingError("native_worker_executor_response_unverified")
        error = reply.get("error")
        if isinstance(error, dict) and "result" not in reply:
            if missing_ok and error.get("code") == _MISSING:
                return {}
            raise _ProjectFileError("project_path_unavailable")
        if "error" in reply or not isinstance(reply.get("result"), dict):
            raise NativeBindingError("native_worker_executor_response_unverified")
        return reply["result"]

    def declarations(self) -> tuple[dict[str, object], ...]:
        return tuple(
            {
                "name": name,
                "description": description,
                "parameters": {
                    "type": "OBJECT",
                    "properties": {key: {"type": "STRING"} for key in fields},
                    "required": list(fields),
                },
            }
            for name, description in _TOOL_DESCRIPTIONS.items()
            if (fields := self._fields(name)) is not None
        )

    def _fields(self, name: str) -> tuple[str, ...] | None:
        if name == "write_project_file":
            return ("path", "text") if self._allow_writes else None
        return ("path",) if name in _TOOL_DESCRIPTIONS else None

    def _project_path(self, path: str, *, root_ok: bool) -> PurePosixPath:
        if path == "." and root_ok:
            return self._workspace
        if any(part in {"", ".", ".."} for part in path.split("/")) or "\x00" in path:
            raise _ProjectFileError("project_path_denied")
        return self._workspace / path

    def _require_canonical(self, path: PurePosixPath) -> None:
        uri = path.as_uri()
        if self._request("fs/canonicalize", {"path": uri}).get("path") != uri:
            raise _ProjectFileError("project_path_denied")

    def execute(self, name: str, arguments: Mapping[str, object]) -> dict[str, object]:
        fields = self._fields(name)
        if (
            fields is None
            or set(arguments) != set(fields)
            or any(type(arguments[field]) is not str for field in fields)
        ):
            return {"error": "project_tool_arguments_denied"}
        try:
            path = self._project_path(
                arguments["path"], root_ok=name == "list_project_directory"
            )
            return self._execute_file_tool(name, path, arguments)
        except (UnicodeError, Base64Error):
            return {"error": "project_file_encoding_invalid"}
        except _ProjectFileError as error:
            return {"error": str(error)}

    def _execute_file_tool(
        self, name: str, path: PurePosixPath, arguments: Mapping[str, object]
    ) -> dict[str, object]:
        params = {"path": path.as_uri()}
        if name == "write_project_file":
            self._require_canonical(path.parent)
            metadata = self._request("fs/getMetadata", params, missing_ok=True)
            if metadata and (
                metadata.get("isSymlink") is not False
                or metadata.get("isFile") is not True
            ):
                raise _ProjectFileError("project_path_denied")
            data = arguments["text"].encode("utf-8")
            if len(data) > _MAX_FILE_BYTES:
                raise _ProjectFileError("project_file_too_large")
            self._request(
                "fs/writeFile",
                {**params, "dataBase64": b64encode(data).decode("ascii")},
            )
            return {"written": True}
        self._require_canonical(path)
        if name == "list_project_directory":
            entries = self._request("fs/readDirectory", params).get("entries")
            if not isinstance(entries, list):
                raise NativeBindingError("native_worker_executor_response_unverified")
            return {
                "entries": entries[:_MAX_DIRECTORY_ENTRIES],
                "truncated": len(entries) > _MAX_DIRECTORY_ENTRIES,
            }
        metadata = self._request("fs/getMetadata", params)
        size = metadata.get("size")
        if metadata.get("isFile") is not True or type(size) is not int or size < 0:
            raise _ProjectFileError("project_path_denied")
        if size > _MAX_FILE_BYTES:
            raise _ProjectFileError("project_file_too_large")
        data = self._request("fs/readFile", params).get("dataBase64")
        if not isinstance(data, str):
            raise NativeBindingError("native_worker_executor_response_unverified")
        decoded = b64decode(data, validate=True)
        if len(decoded) > _MAX_FILE_BYTES:
            raise _ProjectFileError("project_file_too_large")
        return {"text": decoded.decode("utf-8")}


@contextmanager
def lease_worker_executor_files(
    mcs_pair: str,
    workspace: PurePosixPath,
    *,
    allow_writes: bool,
    timeout_seconds: float,
) -> Iterator[WorkerExecutorFiles]:
    """Use the same child connector and peer checks as the native Codex Worker."""
    connection, child_socket = socket.socketpair()
    with connection, child_socket, subprocess.Popen(
        worker_executor_stdio_command(mcs_pair),
        stdin=child_socket, stdout=child_socket, stderr=subprocess.DEVNULL,
    ) as connector:
        child_socket.close()
        connection.settimeout(timeout_seconds)
        try:
            with connection.makefile("rb") as stream:
                yield WorkerExecutorFiles(
                    connection, stream, workspace, allow_writes=allow_writes
                )
        finally:
            with suppress(OSError):
                connection.shutdown(socket.SHUT_WR)
            try:
                connector.wait(timeout=2)
            except subprocess.TimeoutExpired:
                connector.kill()
