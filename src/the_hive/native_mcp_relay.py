"""Bounded stdio transport for the root-protected Hive MCP service."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import select
import socket
import stat
import struct
import sys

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


def relay_mcp_stream(connection: socket.socket, *, in_fd: int = 0, out_fd: int = 1) -> None:
    """Forward bytes both ways, with bounded buffering and independent EOF."""
    channel = connection.fileno()
    if len({in_fd, out_fd, channel}) != 3:
        raise NativeBindingError("native_mcp_relay_descriptors")
    blocking = (os.get_blocking(in_fd), os.get_blocking(out_fd))
    timeout = connection.gettimeout()
    upstream, downstream = bytearray(), bytearray()
    input_eof = write_closed = peer_eof = peer_failed = False
    try:
        os.set_blocking(in_fd, False)
        os.set_blocking(out_fd, False)
        connection.setblocking(False)
        while not (write_closed and peer_eof and not downstream):
            if input_eof and not upstream and not write_closed:
                try:
                    connection.shutdown(socket.SHUT_WR)
                except (BrokenPipeError, ConnectionResetError):
                    peer_failed = True
                write_closed = True
                if peer_eof and not downstream:
                    break
            poll = select.poll()
            if not input_eof and len(upstream) < _BUFFER_BYTES:
                poll.register(in_fd, select.POLLIN)
            if downstream:
                poll.register(out_fd, select.POLLOUT)
            events = 0
            if not peer_eof and len(downstream) < _BUFFER_BYTES:
                events |= select.POLLIN
            if upstream:
                events |= select.POLLOUT
            # Keep observing a write-half-open socket for a later full close.
            # Once closed, wait for downstream capacity before draining it again.
            if events or not write_closed:
                poll.register(channel, events)
            for fd, status in poll.poll():
                if status & select.POLLNVAL or (fd != channel and status & select.POLLERR):
                    raise NativeBindingError("native_mcp_relay_io")
                try:
                    if fd == in_fd:
                        if not input_eof:
                            block = os.read(in_fd, _BUFFER_BYTES - len(upstream))
                            input_eof = not block
                            upstream.extend(block)
                    elif fd == out_fd:
                        del downstream[:os.write(out_fd, downstream)]
                    else:
                        terminal = status & (select.POLLHUP | select.POLLERR)
                        if terminal:
                            input_eof = write_closed = True
                            upstream.clear()
                            peer_failed |= bool(status & select.POLLERR)
                        if (not peer_eof and len(downstream) < _BUFFER_BYTES
                                and (status & select.POLLIN or terminal)):
                            try:
                                block = connection.recv(_BUFFER_BYTES - len(downstream))
                            except ConnectionResetError:
                                block = b""
                                peer_failed = input_eof = write_closed = True
                                upstream.clear()
                            peer_eof = not block
                            downstream.extend(block)
                        if upstream and status & select.POLLOUT:
                            try:
                                del upstream[:connection.send(upstream)]
                            except (BrokenPipeError, ConnectionResetError):
                                peer_failed = input_eof = write_closed = True
                                upstream.clear()
                except BlockingIOError:
                    continue
        if peer_failed:
            raise NativeBindingError("native_mcp_relay_io")
    finally:
        connection.settimeout(timeout)
        os.set_blocking(in_fd, blocking[0])
        os.set_blocking(out_fd, blocking[1])


def serve_supervised_mcp_stdio() -> int:
    """Use only the configured root endpoint, with no legacy fallback."""
    try:
        with open_root_mcp_stream() as connection:
            relay_mcp_stream(connection)
    except (NativeBindingError, OSError):
        print("native_mcp_supervisor_unavailable", file=sys.stderr)
        return 69
    return 0
