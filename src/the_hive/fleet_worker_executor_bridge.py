"""Relay one authenticated local Codex connection to its isolated executor."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import Future
from contextlib import AbstractContextManager, ExitStack, contextmanager, suppress
import json
from pathlib import Path
import select
import socket
from struct import Struct
from threading import current_thread, Event, Thread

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
    stop: Event | None = None,
    worker_pidfd: int | None = None,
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
        if stop is not None and stop.is_set():
            return
        with ExitStack() as cleanup, open_executor() as executor:
            if executor.family != socket.AF_UNIX or executor.type != socket.SOCK_STREAM:
                raise NativeBindingError("native_worker_executor_transport_unavailable")
            _relay(connection, executor, credentials, peer_pidfd, workspace, cleanup, stop, worker_pidfd)


@contextmanager
def lease_worker_executor_consumer(
    listener: socket.socket, worker_pidfd: int, workspace: Path, *,
    authorize: Callable[[tuple[int, int, int], int], None],
    open_executor: Callable[[], AbstractContextManager[socket.socket]],
    run_in_mount_namespace: Callable[[Callable[[], None]], None] | None = None,
) -> Iterator[Future[None]]:
    """Accept one authorized connector while the managed Worker remains alive."""
    if (
        listener.family != socket.AF_UNIX
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
        or type(worker_pidfd) is not int
        or worker_pidfd <= 2
    ):
        raise NativeBindingError("native_worker_executor_listener_unverified")
    stop = Event()
    result: Future[None] = Future()

    def relay_while_worker_is_live() -> None:
        poll = select.poll()
        poll.register(worker_pidfd, select.POLLIN)
        poll.register(listener.fileno(), select.POLLIN)
        authorized = False

        def verify(credentials: tuple[int, int, int], peer_pidfd: int) -> None:
            nonlocal authorized
            authorize(credentials, peer_pidfd)
            authorized = True

        while not stop.is_set():
            ready = dict(poll.poll(200))
            if worker_pidfd in ready or stop.is_set():
                return
            if listener.fileno() not in ready:
                continue
            if ready[listener.fileno()] != select.POLLIN:
                raise NativeBindingError("native_worker_executor_listener_unverified")
            with listener.accept()[0] as connection:
                try:
                    relay_worker_executor(
                        connection, workspace, authorize=verify,
                        open_executor=open_executor, stop=stop, worker_pidfd=worker_pidfd,
                    )
                except NativeBindingError:
                    if authorized:
                        raise
                    continue
                return

    def serve() -> None:
        try:
            if run_in_mount_namespace is None:
                relay_while_worker_is_live()
            else:
                run_in_mount_namespace(relay_while_worker_is_live)
        except Exception as error:
            result.set_exception(error)
        else:
            result.set_result(None)

    consumer = Thread(target=serve, name="hive-worker-executor-consumer", daemon=True)
    consumer.start()
    try:
        yield result
    finally:
        stop.set()
        # A completion callback can release the lease from the consumer itself.
        if consumer is not current_thread():
            consumer.join(3 * _IO_TIMEOUT)
            if consumer.is_alive():
                raise NativeBindingError("native_worker_executor_consumer_still_running")


def _send_executor_frame(
    executor: socket.socket, pipe: select.poll, frame: bytes, running: Callable[[], bool],
) -> None:
    remaining = memoryview(frame)
    while remaining and running():
        if dict(pipe.poll(int(_IO_TIMEOUT * 1000))) != {executor.fileno(): select.POLLOUT}:
            raise NativeBindingError("native_worker_executor_transport_unavailable")
        try:
            sent = executor.send(remaining, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except BlockingIOError:
            continue
        if sent <= 0:
            raise NativeBindingError("native_worker_executor_transport_unavailable")
        remaining = remaining[sent:]


def _relay(
    connection: socket.socket, executor: socket.socket, credentials: tuple[int, int, int],
    peer_pidfd: int, workspace: Path, cleanup: ExitStack, stop: Event | None, worker_pidfd: int | None,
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
    if worker_pidfd is not None:
        peer.register(worker_pidfd, select.POLLIN)
        pipe.register(worker_pidfd, select.POLLIN)
    transport_fd = executor.fileno()
    pipe.register(transport_fd, select.POLLOUT)
    buffer = bytearray()
    sender.start()
    cleanup.callback(sender.join, _IO_TIMEOUT)

    def running() -> bool:
        return (stop is None or not stop.is_set()) and not peer.poll(0)

    try:
        while running():
            try:
                chunk = receive_credentialed_bytes(connection, credentials, 65536)
            except TimeoutError:
                continue
            if not chunk:
                if buffer:
                    raise NativeBindingError("native_worker_executor_request_unverified")
                executor.shutdown(socket.SHUT_WR)
                while sender.is_alive() and running():
                    sender.join(_IO_TIMEOUT)
                break
            buffer.extend(chunk)
            while (newline := buffer.find(b"\n")) != -1:
                if newline >= MAX_RPC_MESSAGE_BYTES:
                    raise NativeBindingError("native_worker_executor_request_unverified")
                frame = _executor_request(bytes(buffer[:newline]), sandbox)
                del buffer[:newline + 1]
                _send_executor_frame(executor, pipe, frame, running)
            if len(buffer) >= MAX_RPC_MESSAGE_BYTES:
                raise NativeBindingError("native_worker_executor_request_unverified")
    finally:
        with suppress(OSError):
            connection.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            executor.shutdown(socket.SHUT_RDWR)
