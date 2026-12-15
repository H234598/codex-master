"""Bounded stdio transport for the root-protected Hive MCP service."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from pathlib import Path
import select
import socket
import stat
import struct
import sys
import time

from the_hive.native_original import NativeBindingError

ROOT_MCP_SOCKET = Path("/run/the-hive/native-mcp.sock")
_BUFFER_BYTES = 64 * 1024
_PEER = struct.Struct("=iII")


@contextmanager
def open_root_mcp_stream(path: Path = ROOT_MCP_SOCKET, *, timeout: float = 5) -> Iterator[socket.socket]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            parent = path.parent.lstat()
            endpoint = path.lstat()
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
                    or parent.st_mode & 0o022 or not stat.S_ISSOCK(endpoint.st_mode)
                    or endpoint.st_uid != 0):
                raise NativeBindingError("native_mcp_root_endpoint")
            connection.settimeout(timeout)
            connection.connect(str(path))
            pid, uid, _gid = _PEER.unpack(connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER.size))
            observed = path.lstat()
            if (pid <= 0 or uid != 0 or observed.st_uid != 0
                    or (observed.st_dev, observed.st_ino) != (endpoint.st_dev, endpoint.st_ino)):
                raise NativeBindingError("native_mcp_root_endpoint")
            connection.setblocking(True)
        except (OSError, struct.error) as exc:
            raise NativeBindingError("native_mcp_root_endpoint") from exc
        yield connection


@dataclass(slots=True)
class _RelayFlow:
    upstream: bytearray = field(default_factory=bytearray)
    downstream: bytearray = field(default_factory=bytearray)
    input_eof: bool = False
    write_closed: bool = False
    peer_eof: bool = False
    peer_failed: bool = False

    @property
    def finished(self) -> bool:
        return self.write_closed and self.peer_eof and not self.downstream

    def finish_input(self, connection: socket.socket) -> None:
        if self.input_eof and not self.upstream and not self.write_closed:
            try:
                connection.shutdown(socket.SHUT_WR)
            except (BrokenPipeError, ConnectionResetError):
                self.peer_failed = True
            self.write_closed = True

    def poll(self, in_fd: int, out_fd: int, channel: int) -> list[tuple[int, int]]:
        poll = select.poll()
        if not self.input_eof and len(self.upstream) < _BUFFER_BYTES:
            poll.register(in_fd, select.POLLIN)
        if self.downstream:
            poll.register(out_fd, select.POLLOUT)
        events = 0
        if not self.peer_eof and len(self.downstream) < _BUFFER_BYTES:
            events |= select.POLLIN
        if self.upstream:
            events |= select.POLLOUT
        # A half-open socket can still report a later full close.
        if events or not self.write_closed:
            poll.register(channel, events)
        return poll.poll()

    def _peer_closed(self, *, failed: bool) -> None:
        self.input_eof = self.write_closed = True
        self.upstream.clear()
        self.peer_failed |= failed

    def advance_peer(self, connection: socket.socket, status: int) -> None:
        terminal = status & (select.POLLHUP | select.POLLERR)
        if terminal:
            self._peer_closed(failed=bool(status & select.POLLERR))
        if (
            not self.peer_eof
            and len(self.downstream) < _BUFFER_BYTES
            and (status & select.POLLIN or terminal)
        ):
            try:
                block = connection.recv(_BUFFER_BYTES - len(self.downstream))
            except ConnectionResetError:
                self._peer_closed(failed=True)
                block = b""
            self.peer_eof = not block
            self.downstream.extend(block)
        if self.upstream and status & select.POLLOUT:
            try:
                del self.upstream[:connection.send(self.upstream)]
            except (BrokenPipeError, ConnectionResetError):
                self._peer_closed(failed=True)


def relay_mcp_stream(connection: socket.socket, *, in_fd: int = 0, out_fd: int = 1) -> None:
    """Forward bytes both ways, with bounded buffering and independent EOF."""
    channel = connection.fileno()
    if len({in_fd, out_fd, channel}) != 3:
        raise NativeBindingError("native_mcp_relay_descriptors")
    blocking = (os.get_blocking(in_fd), os.get_blocking(out_fd))
    timeout = connection.gettimeout()
    flow = _RelayFlow()
    try:
        os.set_blocking(in_fd, False)
        os.set_blocking(out_fd, False)
        connection.setblocking(False)
        while not flow.finished:
            for fd, status in flow.poll(in_fd, out_fd, channel):
                if status & select.POLLNVAL or (fd != channel and status & select.POLLERR):
                    raise NativeBindingError("native_mcp_relay_io")
                try:
                    if fd == in_fd:
                        if not flow.input_eof:
                            block = os.read(in_fd, _BUFFER_BYTES - len(flow.upstream))
                            flow.input_eof = not block
                            flow.upstream.extend(block)
                    elif fd == out_fd:
                        del flow.downstream[:os.write(out_fd, flow.downstream)]
                    else:
                        flow.advance_peer(connection, status)
                except BlockingIOError:
                    continue
            flow.finish_input(connection)
        if flow.peer_failed:
            raise NativeBindingError("native_mcp_relay_io")
    finally:
        connection.settimeout(timeout)
        os.set_blocking(in_fd, blocking[0])
        os.set_blocking(out_fd, blocking[1])


def _await_queen_role() -> bool:
    from the_hive.queen_role import has_queen_process_role
    from the_hive.queen_runtime import DEFAULT_QUEEN_HOME_ROOT

    raw = os.environ.get("CODEX_HOME")
    if not raw:
        return True
    home = Path(raw).resolve()
    if not home.is_relative_to(DEFAULT_QUEEN_HOME_ROOT.resolve()):
        return True
    parent = os.getppid()
    descriptor = os.pidfd_open(parent)
    try:
        poll = select.poll()
        poll.register(descriptor, select.POLLIN)
        deadline = time.monotonic() + 5.0
        while not has_queen_process_role(home, pid=parent):
            if os.getppid() != parent or time.monotonic() >= deadline or poll.poll(50):
                return False
        return os.getppid() == parent and not poll.poll(0)
    finally:
        os.close(descriptor)


def serve_supervised_mcp_stdio() -> int:
    """Use only the configured root endpoint, with no legacy fallback."""
    try:
        if not _await_queen_role():
            raise NativeBindingError("queen_process_role_unconfirmed")
        with open_root_mcp_stream() as connection:
            relay_mcp_stream(connection)
    except (NativeBindingError, OSError):
        print("native_mcp_supervisor_unavailable", file=sys.stderr)
        return 69
    return 0
