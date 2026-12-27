"""Relay one authenticated local Codex connection to its isolated executor."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack, suppress
import json
from pathlib import Path
import select
import socket
from struct import Struct
from threading import Thread

from the_hive.fleet_native_codex_readback import _invalid_constant, _object, receive_credentialed_bytes
from the_hive.fleet_worker_executor import WORKER_EXECUTOR_ENVIRONMENT
from the_hive.mcp_runtime_surface import MAX_RPC_MESSAGE_BYTES
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import _hold_socket_peer_pidfd, _live_identity


_CREDENTIALS = Struct("=iII")
_IO_TIMEOUT = 1.0
_REQUEST_METHODS = frozenset({
    "initialize", "initialized", "environment/info", "environment/status", "environmentConfig/read",
    "process/start", "process/read", "process/write", "process/signal", "process/terminate",
    "fs/readFile", "fs/open", "fs/readBlock", "fs/writeBlock", "fs/close", "fs/writeFile",
    "fs/createDirectory", "fs/getMetadata", "fs/getMetadataBatch", "fs/watchMissing",
    "fs/canonicalize", "fs/readDirectory", "fs/walk", "fs/remove", "fs/copy",
})


def _executor_request(frame: bytes, sandbox: dict[str, object]) -> bytes:
    request = json.loads(frame, object_pairs_hook=_object, parse_constant=_invalid_constant)
    if not isinstance(request, dict) or type(request.get("method")) is not str:
        raise NativeBindingError("native_worker_executor_request_unverified")
    method = request["method"]
    if method not in _REQUEST_METHODS:
        raise NativeBindingError("native_worker_executor_request_unverified")
    params = request.get("params", {})
    if params is None and method in {"initialized", "environment/info", "environment/status"}:
        params = {}
    if not isinstance(params, dict):
        raise NativeBindingError("native_worker_executor_request_unverified")
    if method == "process/start":
        if any(params.get(key) for key in ("networkProxy", "managedNetwork", "enforceManagedNetwork")):
            raise NativeBindingError("native_worker_executor_network_denied")
        # This process receives only the executor-local environment. Its kernel
        # mount and network namespaces were established outside this protocol.
        params["env"] = dict(WORKER_EXECUTOR_ENVIRONMENT)
        params["envPolicy"] = None
        params["sandbox"] = sandbox
    elif method.startswith("fs/") and params.get("sandbox") is not None:
        params["sandbox"] = sandbox
    result = json.dumps(request, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(result) > MAX_RPC_MESSAGE_BYTES:
        raise NativeBindingError("native_worker_executor_request_unverified")
    return result


def relay_worker_executor(
    connection: socket.socket, workspace: Path, *,
    authorize: Callable[[tuple[int, int, int], int], None],
    open_executor: Callable[[], AbstractContextManager[socket.socket]],
) -> None:
    """Relay one connection for which the owner can verify the exact peer pidfd.

    The caller owns the socket and the Worktree lease. The executor is entered
    only after the peer check and is closed on disconnect or protocol failure.
    """
    if (
        connection.family != socket.AF_UNIX
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
        or not workspace.is_absolute()
    ):
        raise NativeBindingError("native_worker_executor_peer_unverified")

    credentials = _CREDENTIALS.unpack(connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size))
    with _hold_socket_peer_pidfd(connection) as peer_pidfd:
        _live_identity(peer_pidfd, credentials[0])
        authorize(credentials, peer_pidfd)
        _live_identity(peer_pidfd, credentials[0])
        with ExitStack() as cleanup, open_executor() as executor:
            if executor.family != socket.AF_UNIX or executor.type != socket.SOCK_STREAM:
                raise NativeBindingError("native_worker_executor_transport_unavailable")
            _relay(connection, executor, credentials, peer_pidfd, workspace, cleanup)


def _relay(
    connection: socket.socket, executor: socket.socket, credentials: tuple[int, int, int],
    peer_pidfd: int, workspace: Path, cleanup: ExitStack,
) -> None:
    connection.settimeout(_IO_TIMEOUT)

    def replies() -> None:
        try:
            while chunk := executor.recv(65536):
                connection.sendall(chunk)
        except (OSError, ValueError):
            pass
        finally:
            with suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)

    sender = Thread(target=replies, name="hive-worker-executor-replies", daemon=True)
    sandbox = {
        "permissions": {"type": "external", "network": "restricted"},
        "cwd": workspace.as_uri(),
        "windowsSandboxLevel": "disabled",
    }
    peer = select.poll()
    peer.register(peer_pidfd, select.POLLIN)
    pipe = select.poll()
    pipe.register(peer_pidfd, select.POLLIN)
    transport_fd = executor.fileno()
    pipe.register(transport_fd, select.POLLOUT)
    buffer = bytearray()
    sender.start()
    cleanup.callback(sender.join, _IO_TIMEOUT)
    try:
        while not peer.poll(0):
            try:
                chunk = receive_credentialed_bytes(connection, credentials, 65536)
            except TimeoutError:
                continue
            if not chunk:
                break
            buffer.extend(chunk)
            while (newline := buffer.find(b"\n")) != -1:
                if newline >= MAX_RPC_MESSAGE_BYTES:
                    raise NativeBindingError("native_worker_executor_request_unverified")
                frame = _executor_request(bytes(buffer[:newline]), sandbox)
                del buffer[:newline + 1]
                remaining = memoryview(frame)
                while remaining:
                    ready = dict(pipe.poll(int(_IO_TIMEOUT * 1000)))
                    if peer_pidfd in ready or ready.get(transport_fd) != select.POLLOUT:
                        raise NativeBindingError("native_worker_executor_transport_unavailable")
                    try:
                        sent = executor.send(remaining, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
                    except BlockingIOError:
                        continue
                    if sent <= 0:
                        raise NativeBindingError("native_worker_executor_transport_unavailable")
                    remaining = remaining[sent:]
            if len(buffer) >= MAX_RPC_MESSAGE_BYTES:
                raise NativeBindingError("native_worker_executor_request_unverified")
    finally:
        with suppress(OSError):
            connection.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            executor.shutdown(socket.SHUT_RDWR)
