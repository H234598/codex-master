"""Transfer a live Queen observation without opening her Home in the broker."""

from collections.abc import Iterator
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, replace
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
from the_hive.memfd_seals import IMMUTABLE_SEALS, read_seals, seal_immutable
from the_hive.native_original import NativeBindingError


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
_REQUEST_ID = re.compile(r"[a-f0-9]{32}", re.ASCII)
_MAX_BYTES = 1024
_LIFETIME_NS = 10_000_000_000
_GATEWAY_REQUEST = b"qgt1"
_GATEWAY_REQUEST_WITH_THREAD = b"qgt2"
_GATEWAY_RESUME = b"qgr1"
_RESUME_THREAD = b"qrid"
_GATEWAY_REVIEW = b"qgv1"
_REVIEW_ASSIGNMENT = b"qvid"
_GATEWAY_WORK = b"qgw1"
_GATEWAY_WORK_ANSWER = b"qga1"
_WORK_ORDER = b"qwid"
_WORK_TEAMLEAD = b"qwtl"
_SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")
_GATEWAY_BINDING_LABEL = b"system_u:object_r:the_hive_control_gateway_binding_t:s0"
_SEALS = IMMUTABLE_SEALS


@dataclass(frozen=True, slots=True, repr=False)
class QueenWorkerDelivery:
    request_id: str
    teamlead_id: str
    answer_only: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.request_id) is not str
            or _REQUEST_ID.fullmatch(self.request_id) is None
            or type(self.teamlead_id) is not str
            or not self.teamlead_id.startswith("tl-")
            or _REQUEST_ID.fullmatch(self.teamlead_id[3:]) is None
            or type(self.answer_only) is not bool
        ):
            raise NativeBindingError("queen_worker_delivery_invalid")


@dataclass(frozen=True, slots=True, repr=False)
class QueenStartAuthorization:
    request_id: str
    principal_id: str
    repository_id: str
    worker: GatewaySocketPeer
    issued_ns: int
    resume_thread_id: str | None = None
    review_assignment_id: str | None = None
    include_thread_id: bool = False
    worker_delivery: QueenWorkerDelivery | None = None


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
    if type(authorization.include_thread_id) is not bool or sum((
        authorization.resume_thread_id is not None,
        authorization.review_assignment_id is not None,
        authorization.include_thread_id,
        authorization.worker_delivery is not None,
    )) > 1:
        raise NativeBindingError("queen_start_authorization_invalid")
    if authorization.include_thread_id:
        fields[0] = 4
    if authorization.worker_delivery is not None:
        delivery = authorization.worker_delivery
        if type(delivery) is not QueenWorkerDelivery:
            raise NativeBindingError("queen_worker_delivery_invalid")
        fields[0] = 6 if delivery.answer_only else 5
        fields.extend((delivery.request_id, delivery.teamlead_id))
    for version, reference in (
        (2, authorization.resume_thread_id), (3, authorization.review_assignment_id),
    ):
        if reference is None:
            continue
        identifier = UUID(reference)
        if str(identifier) != reference:
            raise NativeBindingError("queen_start_authorization_invalid")
        fields[0] = version
        fields.append(reference)
    return json.dumps(fields, separators=(",", ":")).encode("ascii")


def decode_queen_start_authorization(raw: bytes) -> QueenStartAuthorization:
    """Decode the scope after the caller has authenticated its sender."""
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
            raise NativeBindingError("queen_start_authorization_invalid")
        version, request, principal, repository, peer, issued, *reference = json.loads(raw)
        if (version, len(reference)) not in {(1, 0), (2, 1), (3, 1), (4, 0), (5, 2), (6, 2)}:
            raise NativeBindingError("queen_start_authorization_invalid")
        authorization = QueenStartAuthorization(
            request, principal, repository, GatewaySocketPeer(*peer), issued,
            resume_thread_id=reference[0] if version == 2 else None,
            review_assignment_id=reference[0] if version == 3 else None,
            include_thread_id=version == 4,
            worker_delivery=QueenWorkerDelivery(*reference, answer_only=version == 6) if version in {5, 6} else None,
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
        seal_immutable(descriptor)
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
            or read_seals(descriptor) & _SEALS != _SEALS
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
        if (
            authorization.worker != expected_worker
            or authorization.resume_thread_id is not None
            or authorization.review_assignment_id is not None
            or authorization.include_thread_id
            or authorization.worker_delivery is not None
        ):
            raise NativeBindingError("queen_start_authorization_invalid")
        return authorization
    except (OSError, ValueError, TypeError, RecursionError):
        raise NativeBindingError("queen_start_authorization_invalid") from None


def send_gateway_queen_start_authorization(
    channel: socket.socket, authorization: QueenStartAuthorization,
    descriptor: int, *, deadline_ns: int, resume_thread_id: str | None = None,
    review_assignment_id: str | None = None,
    include_thread_id: bool = False,
    worker_delivery: QueenWorkerDelivery | None = None,
) -> None:
    """Send the observed role before requesting model admission."""
    from the_hive.native_owner_witness import _write_control

    if type(include_thread_id) is not bool or sum((
        resume_thread_id is not None, review_assignment_id is not None, include_thread_id,
        worker_delivery is not None,
    )) > 1:
        raise NativeBindingError("queen_start_authorization_invalid")
    phase, selector, reference = _GATEWAY_REQUEST, None, None
    if include_thread_id:
        phase = _GATEWAY_REQUEST_WITH_THREAD
    if resume_thread_id is not None:
        phase, selector, reference = _GATEWAY_RESUME, _RESUME_THREAD, resume_thread_id
    if review_assignment_id is not None:
        phase, selector, reference = _GATEWAY_REVIEW, _REVIEW_ASSIGNMENT, review_assignment_id
    if worker_delivery is not None:
        if type(worker_delivery) is not QueenWorkerDelivery:
            raise NativeBindingError("queen_worker_delivery_invalid")
        phase = _GATEWAY_WORK_ANSWER if worker_delivery.answer_only else _GATEWAY_WORK
    identifier = UUID(reference) if reference is not None else None
    if identifier is not None and str(identifier) != reference:
        raise NativeBindingError("queen_start_authorization_invalid")
    with _socket_lease(channel, deadline_ns):
        _write_control(
            channel, phase,
            bytes.fromhex(authorization.request_id),
            deadline=deadline_ns / 1e9, descriptor=descriptor,
        )
        if selector is not None and identifier is not None:
            _write_control(channel, selector, identifier.bytes, deadline=deadline_ns / 1e9)
        if worker_delivery is not None:
            _write_control(channel, _WORK_ORDER, bytes.fromhex(worker_delivery.request_id), deadline=deadline_ns / 1e9)
            _write_control(channel, _WORK_TEAMLEAD, bytes.fromhex(worker_delivery.teamlead_id[3:]), deadline=deadline_ns / 1e9)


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
            if phase not in {
                _GATEWAY_REQUEST, _GATEWAY_REQUEST_WITH_THREAD, _GATEWAY_RESUME, _GATEWAY_REVIEW,
                _GATEWAY_WORK, _GATEWAY_WORK_ANSWER,
            }:
                raise NativeBindingError("queen_start_authorization_invalid")
            authorization = read_queen_start_authorization(received[0], peer)
            if nonce != bytes.fromhex(authorization.request_id):
                raise NativeBindingError("queen_start_authorization_invalid")
            if phase == _GATEWAY_REQUEST_WITH_THREAD:
                authorization = replace(authorization, include_thread_id=True)
            elif phase in {_GATEWAY_RESUME, _GATEWAY_REVIEW, _GATEWAY_WORK, _GATEWAY_WORK_ANSWER}:
                for descriptor in received:
                    os.close(descriptor)
                received.clear()
                authorization = _read_gateway_selector(
                    channel, process, phase, authorization, deadline_ns=deadline_ns, received=received,
                )
        finally:
            for descriptor in received:
                os.close(descriptor)
        requester.revalidate(channel)
        yield authorization
        requester.revalidate(channel)


def _read_gateway_selector(
    channel: socket.socket, process, phase: bytes, authorization: QueenStartAuthorization,
    *, deadline_ns: int, received: list[int],
) -> QueenStartAuthorization:
    """Read the action from the same kernel-attested worker as the sealed scope."""
    from the_hive.native_owner_witness import _read_control

    selector, identifier = _read_control(
        channel, process, deadline=deadline_ns / 1e9, fd_count=0, received=received,
    )
    if phase in {_GATEWAY_WORK, _GATEWAY_WORK_ANSWER}:
        teamlead_frame, teamlead = _read_control(
            channel, process, deadline=deadline_ns / 1e9, fd_count=0, received=received,
        )
        if selector != _WORK_ORDER or teamlead_frame != _WORK_TEAMLEAD:
            raise NativeBindingError("queen_worker_delivery_invalid")
        delivery = QueenWorkerDelivery(identifier.hex(), "tl-" + teamlead.hex(), phase == _GATEWAY_WORK_ANSWER)
        return replace(authorization, worker_delivery=delivery)
    scope_field, expected_selector = (
        ("resume_thread_id", _RESUME_THREAD) if phase == _GATEWAY_RESUME
        else ("review_assignment_id", _REVIEW_ASSIGNMENT)
    )
    if selector != expected_selector:
        raise NativeBindingError("queen_start_authorization_invalid")
    return replace(authorization, **{scope_field: str(UUID(bytes=identifier))})
