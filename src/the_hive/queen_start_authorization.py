"""Transfer a live Queen observation without opening her Home in the broker."""

from collections.abc import Iterator
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, replace
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import stat
from time import monotonic_ns
from uuid import UUID, uuid4

from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketPeer,
    _socket_lease,
    require_gateway_socket_peer,
)
from the_hive.native_original import NativeBindingError


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
_REQUEST_ID = re.compile(r"[a-f0-9]{32}", re.ASCII)
_MAX_BYTES = 1024
_LIFETIME_NS = 10_000_000_000
_GATEWAY_REQUEST = b"qgt1"
_GATEWAY_RESUME = b"qgr1"
_RESUME_THREAD = b"qrid"
_SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")
_GATEWAY_BINDING_LABEL = b"system_u:object_r:the_hive_control_gateway_binding_t:s0"
_SEALS = (
    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
)


@dataclass(frozen=True, slots=True, repr=False)
class QueenStartAuthorization:
    request_id: str
    principal_id: str
    repository_id: str
    worker: GatewaySocketPeer
    issued_ns: int
    resume_thread_id: str | None = None


def encode_queen_start_authorization(authorization: QueenStartAuthorization) -> bytes:
    peer = authorization.worker
    require_gateway_socket_peer(peer)
    if (
        type(authorization.request_id) is not str
        or _REQUEST_ID.fullmatch(authorization.request_id) is None
        or any(type(value) is not str or _IDENTIFIER.fullmatch(value) is None
               for value in (authorization.principal_id, authorization.repository_id))
        or type(authorization.issued_ns) is not int
        or not 1 <= authorization.issued_ns < 2**63
    ):
        raise NativeBindingError("queen_start_authorization_invalid")
    fields: list[object] = [
        1, authorization.request_id, authorization.principal_id,
        authorization.repository_id,
        [peer.pid, peer.uid, peer.gid, peer.pidfs_device, peer.pidfs_inode],
        authorization.issued_ns,
    ]
    if authorization.resume_thread_id is not None:
        thread = UUID(authorization.resume_thread_id)
        if str(thread) != authorization.resume_thread_id:
            raise NativeBindingError("queen_start_authorization_invalid")
        fields[0] = 2
        fields.append(str(thread))
    return json.dumps(fields, separators=(",", ":")).encode("ascii")


def decode_queen_start_authorization(raw: bytes) -> QueenStartAuthorization:
    """Decode the scope after the caller has authenticated its sender."""
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
            raise NativeBindingError("queen_start_authorization_invalid")
        version, request, principal, repository, peer, issued, *resume = json.loads(raw)
        if (version, len(resume)) not in {(1, 0), (2, 1)}:
            raise NativeBindingError("queen_start_authorization_invalid")
        authorization = QueenStartAuthorization(
            request, principal, repository, GatewaySocketPeer(*peer), issued,
            *resume,
        )
        if (
            encode_queen_start_authorization(authorization) != raw
            or not 0 <= monotonic_ns() - authorization.issued_ns < _LIFETIME_NS
        ):
            raise NativeBindingError("queen_start_authorization_invalid")
        return authorization
    except (AttributeError, ValueError, TypeError, RecursionError):
        raise NativeBindingError("queen_start_authorization_invalid") from None


def _require_gateway_binding_label(descriptor: int) -> None:
    if (
        _SELINUX_ENFORCE.exists()
        and os.getxattr(descriptor, "security.selinux").rstrip(b"\0")
        != _GATEWAY_BINDING_LABEL
    ):
        raise NativeBindingError("queen_start_authorization_invalid")


def seal_queen_start_authorization(
    principal_id: str, repository_id: str, worker: GatewaySocketPeer,
) -> int:
    """Return one sealed, read-only descriptor from the trusted native supervisor."""
    if os.geteuid() != 0:
        raise NativeBindingError("queen_start_authorization_invalid")
    raw = encode_queen_start_authorization(QueenStartAuthorization(
        uuid4().hex, principal_id, repository_id, worker, monotonic_ns(),
    ))
    descriptor = os.memfd_create(
        "the-hive-queen-start", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
    )
    try:
        if os.write(descriptor, raw) != len(raw):
            raise NativeBindingError("queen_start_authorization_invalid")
        if _SELINUX_ENFORCE.exists():
            os.setxattr(descriptor, "security.selinux", _GATEWAY_BINDING_LABEL + b"\0")
            _require_gateway_binding_label(descriptor)
        fcntl.fcntl(descriptor, fcntl.F_ADD_SEALS, _SEALS)
        # SELinux checks the transferred file's access mode even after sealing.
        return os.open(f"/proc/self/fd/{descriptor}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(descriptor)


def read_queen_start_authorization(
    descriptor: int, expected_worker: GatewaySocketPeer,
) -> QueenStartAuthorization:
    """Bind the witness to an independently identified, current socket peer."""
    try:
        require_gateway_socket_peer(expected_worker)
        if (
            os.get_inheritable(descriptor)
            or fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) & _SEALS != _SEALS
        ):
            raise NativeBindingError("queen_start_authorization_invalid")
        _require_gateway_binding_label(descriptor)
        info = os.fstat(descriptor)
        if (
            info.st_uid != 0 or info.st_nlink != 0 or not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= _MAX_BYTES
        ):
            raise NativeBindingError("queen_start_authorization_invalid")
        authorization = decode_queen_start_authorization(
            os.pread(descriptor, info.st_size + 1, 0),
        )
        if authorization.worker != expected_worker or authorization.resume_thread_id is not None:
            raise NativeBindingError("queen_start_authorization_invalid")
        return authorization
    except (OSError, ValueError, TypeError, RecursionError):
        raise NativeBindingError("queen_start_authorization_invalid") from None


def send_gateway_queen_start_authorization(
    channel: socket.socket, authorization: QueenStartAuthorization,
    descriptor: int, *, deadline_ns: int, resume_thread_id: str | None = None,
) -> None:
    """Send the observed role before requesting model admission."""
    from the_hive.native_owner_witness import _write_control

    thread = UUID(resume_thread_id) if resume_thread_id is not None else None
    if thread is not None and str(thread) != resume_thread_id:
        raise NativeBindingError("queen_start_authorization_invalid")
    with _socket_lease(channel, deadline_ns):
        _write_control(
            channel, _GATEWAY_REQUEST if thread is None else _GATEWAY_RESUME,
            bytes.fromhex(authorization.request_id),
            deadline=deadline_ns / 1e9, descriptor=descriptor,
        )
        if thread is not None:
            _write_control(channel, _RESUME_THREAD, thread.bytes, deadline=deadline_ns / 1e9)


@contextmanager
def lease_gateway_queen_start_authorization(
    channel: socket.socket, *, deadline_ns: int,
) -> Iterator[QueenStartAuthorization]:
    """Verify one sealed scope against the accepted Gateway socket's live peer."""
    from the_hive.native_owner_witness import (
        _live_identity, _read_control, _RECORD, pin_native_mcp_requester,
    )

    received: list[int] = []
    with _socket_lease(channel, deadline_ns), ExitStack() as held:
        _, uid, _ = _RECORD.unpack(channel.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, _RECORD.size,
        ))
        requester = held.enter_context(pin_native_mcp_requester(channel, uid=uid))
        process = requester.process
        identity = _live_identity(process.pidfd, process.pid)
        peer = GatewaySocketPeer(process.pid, process.uid, process.gid, *identity)
        try:
            phase, nonce = _read_control(
                channel, process, deadline=deadline_ns / 1e9, fd_count=1,
                received=received,
            )
            if phase not in {_GATEWAY_REQUEST, _GATEWAY_RESUME}:
                raise NativeBindingError("queen_start_authorization_invalid")
            authorization = read_queen_start_authorization(received[0], peer)
            if nonce != bytes.fromhex(authorization.request_id):
                raise NativeBindingError("queen_start_authorization_invalid")
            if phase == _GATEWAY_RESUME:
                # The optional selector comes from the same kernel-attested worker.
                for descriptor in received:
                    os.close(descriptor)
                received.clear()
                selector, thread_bytes = _read_control(
                    channel, process, deadline=deadline_ns / 1e9, fd_count=0,
                    received=received,
                )
                if selector != _RESUME_THREAD:
                    raise NativeBindingError("queen_start_authorization_invalid")
                authorization = replace(
                    authorization, resume_thread_id=str(UUID(bytes=thread_bytes)),
                )
        finally:
            for descriptor in received:
                os.close(descriptor)
        requester.revalidate(channel)
        yield authorization
        requester.revalidate(channel)
