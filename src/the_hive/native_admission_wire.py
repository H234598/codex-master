"""Bounded, unbound legacy ingress; every valid request is denied.

This v1 shape is not the Codex producer contract. Its claims, including
``resolved_target`` and ``effective_environment``, carry no authority. The
actual v2 producer transport is inherited through the held G5 launch socket;
the G5 owner transfers its PIDFD to ``NativeOriginal.receive`` and the
admission runtime adopts that bound original with its active worktree lease.
Only that path reaches the v2 hello, preflight, reserve, and commit handler.

Keep this unbound endpoint closed. SO_PEERCRED and wire fields alone cannot
create an original-process binding, context, reservation, completion receipt,
token, or process-family end proof.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath
import re
import socket
import struct
import sys
import time


MAX_FRAME_BYTES = 65536  # Includes the terminating LF.
REQUEST_SECONDS = 0.5
_FIELDS = frozenset({
    "version", "generation", "tool_use_id", "operation", "resolved_target",
    "effective_environment",
})


class NativeWireError(ValueError):
    """Invalid data; never carries request contents."""


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise NativeWireError("native_request_invalid")
        result[key] = value
    return result


def _constant(_value: str) -> object:
    raise NativeWireError("native_request_invalid")


def _validate(raw: bytes) -> None:
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                       parse_constant=_constant)
    if type(value) is not dict or set(value) != _FIELDS:
        raise NativeWireError("native_request_invalid")
    if type(value["version"]) is not int or value["version"] != 1:
        raise NativeWireError("native_request_invalid")
    generation = value["generation"]
    if type(generation) is not int or not 0 <= generation <= (1 << 64) - 1:
        raise NativeWireError("native_request_invalid")
    for key, pattern in (
        ("tool_use_id", r"[A-Za-z0-9_.:-]{1,128}"),
        ("operation", r"[a-z][a-z0-9_.-]{0,63}"),
    ):
        if type(value[key]) is not str or re.fullmatch(pattern, value[key]) is None:
            raise NativeWireError("native_request_invalid")
    target = value["resolved_target"]
    if (type(target) is not str or not 1 <= len(target) <= 4096
        or not target.startswith("/") or target.startswith("//")
        or any(ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF for char in target)
        or ".." in PurePosixPath(target).parts or str(PurePosixPath(target)) != target):
        raise NativeWireError("native_request_invalid")
    environment = value["effective_environment"]
    if type(environment) is not dict or len(environment) > 256:
        raise NativeWireError("native_request_invalid")
    for key, item in environment.items():
        if (not 1 <= len(key) <= 256 or "=" in key or "\0" in key
            or type(item) is not str or len(item) > 8192 or "\0" in item
            or any(0xD800 <= ord(char) <= 0xDFFF for char in key + item)):
            raise NativeWireError("native_request_invalid")


def _receive(connection: socket.socket, deadline: float) -> None:
    """Require one LF-terminated frame and EOF within the original deadline."""
    frame = bytearray()
    complete = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        # After LF, a single further byte is enough to disprove framing.
        # EOF is required: the Rust client closes its write side before reply.
        read_size = 1 if complete else min(4096, MAX_FRAME_BYTES - len(frame))
        if read_size == 0:
            raise NativeWireError("native_request_invalid")
        connection.settimeout(remaining)
        # No ancillary buffer: SCM_RIGHTS must not install descriptors in this
        # owner. MSG_CTRUNC rejects such a frame instead of trusting its data.
        data, ancillary, flags, _address = connection.recvmsg(read_size, 0)
        if ancillary or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC):
            raise NativeWireError("native_request_invalid")
        if not data:
            if not complete:
                raise NativeWireError("native_request_invalid")
            _validate(bytes(frame[:-1]))
            return
        if complete:
            raise NativeWireError("native_request_invalid")
        frame.extend(data)
        if b"\n" in data:
            if frame.count(b"\n") != 1 or frame[-1:] != b"\n":
                raise NativeWireError("native_request_invalid")
            complete = True


def deny_unbound_native_connection(connection: object) -> None:
    """Take ownership of one stream, emit at most one denial, close it.

    The existing admission owner is the sole caller. Peer credentials are
    freshly read from the actual socket; they are never read from JSON or
    used to open /proc, acquire foreign handles, or claim an original owner.
    """
    if type(connection) is not socket.socket:
        raise TypeError("native_socket_required")
    with connection:
        deadline = time.monotonic() + REQUEST_SECONDS
        reason = "native_peer_unavailable"
        try:
            if (sys.platform != "linux" or connection.family != socket.AF_UNIX
                or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM):
                raise NativeWireError("native_peer_unavailable")
            connection.getpeername()  # A listener or unconnected socket is insufficient.
            raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                        struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", raw)
            if pid <= 0 or uid < 0 or gid < 0:
                raise NativeWireError("native_peer_unavailable")
            reason = "native_request_invalid"
            _receive(connection, deadline)
            reason = "native_original_instance_unavailable"
        except NativeWireError as error:
            reason = str(error)
        except TimeoutError:
            reason = "native_request_timeout"
        except (OSError, ValueError, RecursionError, OverflowError):
            pass
        reply = json.dumps({"version": 1, "allowed": False, "reason_code": reason},
                           separators=(",", ":")).encode("ascii") + b"\n"
        try:
            # Bounded separately even after a read timeout. Failure grants nothing.
            connection.settimeout(REQUEST_SECONDS)
            connection.sendall(reply)
        except OSError:
            pass
