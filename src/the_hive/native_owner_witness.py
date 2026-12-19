"""Wire boundary for an already supervised native launch, not admission policy."""

from __future__ import annotations

import array
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
from threading import Lock
from typing import TYPE_CHECKING
import time

from the_hive.dynamic_teamlead_gateway_socket import _REGULAR_REQUEST_BUDGET_NS
from the_hive.native_original import NativeBindingError

if TYPE_CHECKING:
    from the_hive.native_codex_payload import NativeCodexPayload
    from the_hive.queen_start_authorization import QueenStartAuthorization

_RECORD = struct.Struct("=iII")
_FD_BYTES = array.array("i").itemsize
_CONTROL_BYTES = socket.CMSG_SPACE(_RECORD.size) + socket.CMSG_SPACE(4 * _FD_BYTES)
_DEADLINE_SECONDS = 5.0
WORKER_PUBLICATION_BYTES = 1024 * 1024
WORKER_PUBLICATION_REPLY_BYTES = 4096
WORKER_PUBLICATION_SECONDS = _REGULAR_REQUEST_BUDGET_NS // 10**9
_WORKER_PUBLICATION_CHUNK = 64 * 1024


def send_worker_publication_request(
    channel: socket.socket, pidfd: int, payload: bytes, deadline_ns: int,
) -> None:
    from the_hive.dynamic_teamlead_gateway_socket import _send

    if type(payload) is not bytes or not 1 <= len(payload) <= WORKER_PUBLICATION_BYTES:
        raise NativeBindingError("native_worker_order_publication_invalid")
    _send(channel, pidfd, len(payload).to_bytes(4, "big"), deadline_ns)
    for offset in range(0, len(payload), _WORKER_PUBLICATION_CHUNK):
        _send(channel, pidfd, b"+" + payload[offset:offset + _WORKER_PUBLICATION_CHUNK], deadline_ns)


def receive_worker_publication_request(
    channel: socket.socket, credentials: tuple[int, int, int], pidfd: int, deadline_ns: int,
) -> bytes:
    from the_hive.dynamic_teamlead_gateway_socket import _receive_peer_packet

    header = _receive_peer_packet(channel, credentials, pidfd, deadline_ns, limit=4)
    length = int.from_bytes(header, "big")
    if len(header) != 4 or not 1 <= length <= WORKER_PUBLICATION_BYTES:
        raise NativeBindingError("native_worker_order_publication_invalid")
    parts = bytearray()
    while len(parts) < length:
        count = min(length - len(parts), _WORKER_PUBLICATION_CHUNK)
        frame = _receive_peer_packet(channel, credentials, pidfd, deadline_ns, limit=count + 1)
        if len(frame) != count + 1 or not frame.startswith(b"+"):
            raise NativeBindingError("native_worker_order_publication_invalid")
        parts.extend(frame[1:])
    return bytes(parts)


@dataclass(frozen=True)
class NativeWitnessProcess:
    """An original process handle held by the supervisor, never a request field."""

    pid: int
    uid: int
    gid: int
    pidfd: int

    @property
    def record(self) -> bytes:
        return _RECORD.pack(self.pid, self.uid, self.gid)


def _pidfd_process(pidfd: int) -> int:
    with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii") as info:
        pid = next((line[4:].strip() for line in info if line.startswith("Pid:")), "")
    if not pid.isascii() or not pid.isdecimal() or not 0 < int(pid) < 2**31:
        raise NativeBindingError("native_witness_pidfd")
    return int(pid)


def _live_identity(pidfd: int, expected_pid: int) -> tuple[int, int]:
    if expected_pid <= 0:
        raise NativeBindingError("native_witness_pidfd")
    descriptor_name = os.readlink(f"/proc/self/fd/{pidfd}")
    status = os.fstat(pidfd)
    # Linux 6.9 used the pidfs inode in the link name before restoring the
    # historical anon_inode spelling. Both still need matching pidfd metadata.
    if descriptor_name not in ("anon_inode:[pidfd]", f"pidfd:[{status.st_ino}]"):
        raise NativeBindingError("native_witness_pidfd")
    # Read pidfd metadata only, never inspect a caller-selected process path.
    if _pidfd_process(pidfd) != expected_pid:
        raise NativeBindingError("native_witness_pidfd")
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if poller.poll(0):
        raise NativeBindingError("native_witness_process_ended")
    return status.st_dev, status.st_ino


# Linux UAPI asm-generic/socket.h. Unlike pidfd_open(SO_PEERCRED.pid),
# SO_PEERPIDFD refers to the original peer even if its numeric PID is reused.
_SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)
_PEER_FD = struct.Struct("=i")


@contextmanager
def _hold_socket_peer_pidfd(connection: socket.socket) -> Iterator[int]:
    (pidfd,) = _PEER_FD.unpack(connection.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD, _PEER_FD.size))
    try:
        os.set_inheritable(pidfd, False)
        yield pidfd
    finally:
        os.close(pidfd)


def require_native_mcp_peer_pidfd() -> None:
    """Check the real kernel option before advertising the protected service."""
    try:
        first, second = socket.socketpair()
        with first, second, _hold_socket_peer_pidfd(first) as pidfd:
            _live_identity(pidfd, os.getpid())
    except (OSError, struct.error, NativeBindingError) as exc:
        raise NativeBindingError("native_mcp_peer_pidfd_unavailable") from exc


def _mcp_connection_identity(connection: socket.socket) -> tuple[int, int]:
    info = os.fstat(connection.fileno())
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class NativeMcpRequester:
    """Identity of one original MCP connection, never a Hive role grant."""

    process: NativeWitnessProcess
    connection_identity: tuple[int, int]

    def revalidate(self, connection: socket.socket) -> None:
        try:
            if (_mcp_connection_identity(connection) != self.connection_identity
                    or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _RECORD.size)
                    != self.process.record):
                raise NativeBindingError("native_mcp_requester_connection")
            _live_identity(self.process.pidfd, self.process.pid)
        except OSError as exc:
            raise NativeBindingError("native_mcp_requester_io") from exc


@contextmanager
def pin_native_mcp_requester(connection: socket.socket, *, uid: int) -> Iterator[NativeMcpRequester]:
    """Hold the kernel peer of an accepted MCP stream through the protected fork."""
    with ExitStack() as held:
        try:
            if (type(uid) is not int or uid <= 0 or connection.family != socket.AF_UNIX
                    or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                    not in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET)):
                raise NativeBindingError("native_mcp_requester_transport")
            connection.getpeername()  # A bound listener is not an accepted peer.
            pid, caller_uid, gid = _RECORD.unpack(connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _RECORD.size))
            if pid <= 0 or caller_uid != uid:
                raise NativeBindingError("native_mcp_requester_credentials")
            pidfd = held.enter_context(_hold_socket_peer_pidfd(connection))
            peer = NativeMcpRequester(NativeWitnessProcess(pid, caller_uid, gid, pidfd),
                                      _mcp_connection_identity(connection))
            peer.revalidate(connection)
        except (OSError, struct.error) as exc:
            raise NativeBindingError("native_mcp_requester_io") from exc
        yield peer


@dataclass
class _PinQuery:
    sender: bytes
    deadline: float
    size: int = _RECORD.size
    counts: tuple[int, ...] = (1,)
    payload: bytearray = field(default_factory=bytearray)
    received: list[int] = field(default_factory=list)

    def read(self, connection: socket.socket, *, wait: bool = False) -> bool:
        remaining = _control_remaining(self.deadline)
        if wait:
            connection.settimeout(remaining)
        options = socket.MSG_CMSG_CLOEXEC
        if not wait:
            connection.setblocking(False)
            options |= socket.MSG_DONTWAIT
        try:
            chunk, ancillary, flags, _ = connection.recvmsg(
                self.size + 1 - len(self.payload), _CONTROL_BYTES, options)
        except BlockingIOError:
            if wait:
                raise
            return False
        observed = []
        unexpected = False
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                rights = array.array("i")
                rights.frombytes(value[:len(value) - len(value) % _FD_BYTES])
                self.received.extend(rights)
                unexpected |= (bool(self.payload) or len(value) % _FD_BYTES != 0
                               or len(rights) not in self.counts)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                observed.append(value)
            else:
                unexpected = True
        if (not chunk or unexpected or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or observed != [self.sender] or len(self.received) not in self.counts):
            raise NativeBindingError("native_witness_request_binding")
        self.payload.extend(chunk)
        if len(self.payload) > self.size:
            raise NativeBindingError("native_witness_request_size")
        return len(self.payload) == self.size

    def close(self) -> None:
        while self.received:
            os.close(self.received.pop())


def _receive_pin_query(connection: socket.socket, requester: NativeWitnessProcess,
                       deadline: float, received: list[int], *,
                       record_size: int = _RECORD.size, descriptor_count: int = 1,
                       alternate_descriptor_count: int | None = None,
                       query: _PinQuery | None = None) -> bytes:
    counts = ((descriptor_count,) if alternate_descriptor_count is None
              else (descriptor_count, alternate_descriptor_count))
    if query is None:
        query = _PinQuery(requester.record, deadline, record_size, counts, received=received)
        while not query.read(connection, wait=True):
            pass
    else:
        if (query.sender != requester.record or len(query.payload) != record_size
                or len(query.received) not in counts):
            raise NativeBindingError("native_witness_request_binding")
        received.extend(query.received)
        query.received.clear()
    return bytes(query.payload)


def _send_pin_record(connection: socket.socket, process: NativeWitnessProcess,
                     deadline: float, *, held_group: bytes = b"",
                     scope_fd: int | None = None, executable_fd: int | None = None,
                     presentation_fd: int | None = None, wait: bool = True) -> None:
    remaining = _control_remaining(deadline)
    connection.settimeout(remaining if wait else 0)
    descriptors = [fd for fd in (process.pidfd, scope_fd, executable_fd, presentation_fd) if fd is not None]
    sent = connection.sendmsg([process.record, held_group], [
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors)),
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
         _RECORD.pack(os.getpid(), os.getuid(), os.getgid())),
    ], socket.MSG_NOSIGNAL)
    if sent != _RECORD.size + len(held_group):
        raise NativeBindingError("native_witness_response_size")


def reply_to_pin_request(connection: socket.socket, *, requester: NativeWitnessProcess,
                         owner: NativeWitnessProcess, query: _PinQuery | None = None) -> None:
    """Reply for one supervisor-held pair only and close the one-shot channel.

    The root listener must enable SO_PASSCRED before accepting connections.
    Registration, code integrity, and selection of the pair are the trusted
    supervisor's responsibility. The proposed PID and FD do not register it.
    """
    received: list[int] = []
    deadline = query.deadline if query is not None else time.monotonic() + _DEADLINE_SECONDS
    try:
        with connection:
            _live_identity(requester.pidfd, requester.pid)
            if (not connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
                    or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                             _RECORD.size) != requester.record):
                raise NativeBindingError("native_witness_requester")
            raw = _receive_pin_query(connection, requester, deadline, received, query=query)
            if (raw != owner.record
                    or _live_identity(received[0], owner.pid)
                    != _live_identity(owner.pidfd, owner.pid)):
                raise NativeBindingError("native_witness_owner")
            _live_identity(requester.pidfd, requester.pid)
            _send_pin_record(connection, owner, deadline, wait=query is None)
    except (OSError, ValueError, struct.error) as exc:
        raise NativeBindingError("native_witness_io") from exc
    finally:
        for fd in received:
            os.close(fd)


@dataclass
class _SupervisedPair:
    requester: NativeWitnessProcess
    owner: NativeWitnessProcess
    use: Lock = field(default_factory=Lock)
    live: bool = True


class NativeWitnessRegistry:
    """Hold only process pairs registered by the surrounding root supervisor.

    The socket has no registration operation. The supervisor must call
    supervise() with the originally held descriptors before releasing the
    managed client into exec, and keep the context for that launch's lifetime.
    """

    def __init__(self) -> None:
        self._pairs: dict[int, _SupervisedPair] = {}
        self._lock = Lock()

    @contextmanager
    def supervise(self, *, requester: NativeWitnessProcess,
                  owner: NativeWitnessProcess) -> Iterator[None]:
        with ExitStack() as descriptors:
            originals = []
            for process in (requester, owner):
                fd = os.dup(process.pidfd)
                descriptors.callback(os.close, fd)
                _live_identity(fd, process.pid)
                originals.append(replace(process, pidfd=fd))
            pair = _SupervisedPair(*originals)
            with self._lock:
                if requester.pid in self._pairs:
                    raise NativeBindingError("native_witness_already_registered")
                self._pairs[requester.pid] = pair
            try:
                yield
            finally:
                # A revocation waits for only this pair's bounded response.
                # Other registered launches are never blocked by its input.
                with pair.use:
                    pair.live = False
                    with self._lock:
                        del self._pairs[requester.pid]

    def _peer_pair(self, connection: socket.socket) -> _SupervisedPair:
        try:
            credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _RECORD.size)
            pid, _, _ = _RECORD.unpack(credentials)
        except (OSError, struct.error) as exc:
            raise NativeBindingError("native_witness_requester") from exc
        with self._lock:
            pair = self._pairs.get(pid)
        if pair is None or credentials != pair.requester.record:
            raise NativeBindingError("native_witness_unregistered")
        return pair

    def request_peer(self, connection: socket.socket) -> NativeWitnessProcess | None:
        """Cheap kernel-peer filter before admitting a socket to the poll set."""
        try:
            pair = self._peer_pair(connection)
            if not pair.use.acquire(blocking=False):
                return None
            try:
                if not pair.live:
                    return None
                _live_identity(pair.requester.pidfd, pair.requester.pid)
                return pair.requester
            finally:
                pair.use.release()
        except (OSError, NativeBindingError):
            return None

    def answer(self, connection: socket.socket, *, query: _PinQuery | None = None,
               requester: NativeWitnessProcess | None = None) -> None:
        """Select from kernel credentials only, then revalidate against the pin."""
        with connection:
            pair = self._peer_pair(connection)
            # Permit at most one outstanding connection for this process,
            # instead of queuing unbounded contenders behind its read deadline.
            if not pair.use.acquire(blocking=False):
                raise NativeBindingError("native_witness_pair_busy")
            try:
                if not pair.live or (requester is not None and pair.requester is not requester):
                    raise NativeBindingError("native_witness_unregistered")
                reply_to_pin_request(connection, requester=pair.requester, owner=pair.owner,
                                     query=query)
            finally:
                pair.use.release()

_CGROUP_ROOT = "/sys/fs/cgroup"
_DIRECTORY_FD_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _read_kernel_membership(directory: int | None, path: str, limit: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise NativeBindingError("native_witness_g5_membership_size")
    return data


@dataclass(frozen=True)
class HeldNativeG5Scope:
    """Original PID and cgroup handles obtained by the trusted launch supervisor."""

    requester: NativeWitnessProcess
    control_group: str
    scope: int
    executable: int | None = None
    presentation_pidfd: int | None = None

    def verify_presentation_scope(self, pane_pid: int) -> None:
        if self.presentation_pidfd is None or pane_pid == self.requester.pid:
            raise NativeBindingError("native_witness_presentation")
        self.verify(self.requester)
        expected = _live_identity(self.presentation_pidfd, pane_pid)
        group = _read_kernel_membership(None, f"/proc/{pane_pid}/cgroup", 4096)
        self.verify(self.requester)
        if (group != b"0::" + self.control_group.encode("ascii") + b"\n"
                or _live_identity(self.presentation_pidfd, pane_pid) != expected):
            raise NativeBindingError("native_witness_presentation_scope")

    def observes_presentation(self, expected: bytes) -> bool:
        if self.presentation_pidfd is None:
            return False
        pane_pid = _pidfd_process(self.presentation_pidfd)
        if _pane_observation_token(pane_pid, self._observed_codex_home()) != expected:
            return False
        self.verify_presentation_scope(pane_pid)
        return _pane_observation_token(pane_pid, self._observed_codex_home()) == expected

    def observes_codex_home(self, expected: bytes) -> bool:
        return _home_observation_token(self._observed_codex_home()) == expected

    def _observed_codex_home(self) -> Path:
        if self.executable is None:
            raise NativeBindingError("native_witness_original_executable")
        self.verify_executable(self.executable)
        environment = _read_kernel_membership(
            None, f"/proc/{self.requester.pid}/environ", 128 * 1024,
        ).split(b"\0")
        homes = [entry.removeprefix(b"CODEX_HOME=") for entry in environment
                 if entry.startswith(b"CODEX_HOME=")]
        markers = (b"CODEX_AGENT_MCP=1", b"THE_HIVE_MCP=1")
        if len(homes) != 1 or any(environment.count(marker) != 1 for marker in markers):
            raise NativeBindingError("native_witness_home_binding")
        home = Path(os.fsdecode(homes[0]))
        if not home.is_absolute() or home.resolve(strict=True) != home:
            raise NativeBindingError("native_witness_home_binding")
        self.verify_executable(self.executable)
        return home

    def verify_executable(self, executable: int) -> None:
        """Bind the held launcher file to the supervised process's current image."""
        self.verify(self.requester)
        try:
            expected = os.fstat(executable)
            actual = os.stat(f"/proc/{self.requester.pid}/exe")
            if (not stat.S_ISREG(expected.st_mode)
                    or (expected.st_dev, expected.st_ino) != (actual.st_dev, actual.st_ino)):
                raise NativeBindingError("native_witness_original_executable")
        except OSError as exc:
            raise NativeBindingError("native_witness_original_executable") from exc
        self.verify(self.requester)

    def verify(self, candidate: NativeWitnessProcess) -> bool:
        try:
            path = self.control_group
            parts = path.split("/")
            if len(parts) < 2 or parts[0] != "" or any(
                part in {"", ".", ".."} for part in parts[1:]
            ):
                raise NativeBindingError("native_witness_g5_scope_path")
            expected = _live_identity(self.requester.pidfd, self.requester.pid)
            if (candidate.record != self.requester.record
                    or _live_identity(candidate.pidfd, candidate.pid) != expected):
                raise NativeBindingError("native_witness_g5_original")
            held = os.fstat(self.scope)
            with ExitStack() as descriptors:
                directory = os.open(_CGROUP_ROOT, _DIRECTORY_FD_FLAGS)
                descriptors.callback(os.close, directory)
                for part in parts[1:]:
                    directory = os.open(part, _DIRECTORY_FD_FLAGS, dir_fd=directory)
                    descriptors.callback(os.close, directory)
                current = os.fstat(directory)
                if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
                    raise NativeBindingError("native_witness_g5_scope_identity")
                group = _read_kernel_membership(None, f"/proc/{candidate.pid}/cgroup", 4096)
                if group != b"0::" + path.encode("ascii") + b"\n":
                    raise NativeBindingError("native_witness_g5_process_scope")
                members = _read_kernel_membership(directory, "cgroup.procs", 65536)
                # The gate may have started its separately non-authoritative
                # terminal presentation by now. It does not replace the exact
                # pidfd, and it is not required that the cgroup be a singleton.
                if str(candidate.pid).encode("ascii") not in members.splitlines():
                    raise NativeBindingError("native_witness_g5_scope_members")
                if os.fstat(directory).st_nlink == 0:
                    raise NativeBindingError("native_witness_g5_scope_removed")
            if (_live_identity(self.requester.pidfd, self.requester.pid) != expected
                    or _live_identity(candidate.pidfd, candidate.pid) != expected):
                raise NativeBindingError("native_witness_g5_original")
        except (OSError, ValueError) as exc:
            raise NativeBindingError("native_witness_g5_scope_io") from exc
        return True



_G5_SCOPE_NAME = re.compile(r"the-hive-resource-[0-9a-f]{32}\.scope")
_G5_SCOPE_NAME_SIZE = len("the-hive-resource-" + "0" * 32 + ".scope")
_G5_CONTROLLERS = {b"cpu", b"cpuset", b"io", b"memory", b"pids"}


@contextmanager
def _open_witness_cgroup(path: str) -> Iterator[int]:
    parts = path.split("/")
    if len(parts) < 2 or parts[0] != "" or any(part in {"", ".", ".."} for part in parts[1:]):
        raise NativeBindingError("native_witness_g5_scope_path")
    with ExitStack() as descriptors:
        directory = os.open(_CGROUP_ROOT, _DIRECTORY_FD_FLAGS)
        descriptors.callback(os.close, directory)
        for part in parts[1:]:
            directory = os.open(part, _DIRECTORY_FD_FLAGS, dir_fd=directory)
            descriptors.callback(os.close, directory)
        yield directory


@dataclass(frozen=True)
class DelegatedNativeG5Slice:
    """Root-pinned directory of the existing delegated G5 slice for one UID."""

    uid: int
    control_group: str
    directory: int

    @property
    def registration_frame_size(self) -> int:
        return _RECORD.size + len(self.control_group.encode("ascii")) + 1 + _G5_SCOPE_NAME_SIZE

    def bind(self, owner: NativeWitnessProcess, requester: NativeWitnessProcess,
             path: str, scope: int) -> HeldNativeG5Scope:
        parent, _, name = path.rpartition("/")
        if (self.uid != owner.uid or self.uid != requester.uid or self.uid <= 0
                or parent != self.control_group or not _G5_SCOPE_NAME.fullmatch(name)):
            raise NativeBindingError("native_witness_g5_scope_slice")
        status = os.fstat(scope)
        if not stat.S_ISDIR(status.st_mode):
            raise NativeBindingError("native_witness_g5_scope_descriptor")
        with _open_witness_cgroup(self.control_group) as directory:
            if not os.path.samestat(os.fstat(self.directory), os.fstat(directory)):
                raise NativeBindingError("native_witness_g5_scope_slice_identity")
            # Verify the actual child through the already checked slice fd.
            child = os.open(name, _DIRECTORY_FD_FLAGS, dir_fd=directory)
            try:
                if not os.path.samestat(status, os.fstat(child)):
                    raise NativeBindingError("native_witness_g5_scope_identity")
                if not _G5_CONTROLLERS <= set(
                    _read_kernel_membership(child, "cgroup.controllers", 4096).split()
                ):
                    raise NativeBindingError("native_witness_g5_scope_controllers")
            finally:
                os.close(child)
        held = HeldNativeG5Scope(requester, path, scope)
        held.verify(requester)
        return held


@contextmanager
def register_transferred_g5_launch(
    connection: socket.socket, *, registry: NativeWitnessRegistry,
    owner: NativeWitnessProcess, authority: DelegatedNativeG5Slice,
    prepare: Callable[[HeldNativeG5Scope], Callable[[], None]],
    query: _PinQuery | None = None,
) -> Iterator[HeldNativeG5Scope]:
    """Bind the existing G5 launch handles from the protected MCP peer.

    Root supplies the approved slice independently. The public witness socket
    has no registration operation; only the private launch channel enters here.
    """
    received: list[int] = []
    deadline = query.deadline if query is not None else time.monotonic() + _DEADLINE_SECONDS
    try:
        with ExitStack() as launch:
            try:
                # The protected MCP uses this same private channel for the
                # original's subsequent executable checks. Nothing public can
                # select the registered PID, scope or executable descriptor.
                launch.enter_context(connection)
                if type(authority) is not DelegatedNativeG5Slice:
                    raise NativeBindingError("native_witness_g5_scope_unavailable")
                _live_identity(owner.pidfd, owner.pid)
                if not connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED):
                    raise NativeBindingError("native_witness_registration_credentials")
                if authority.registration_frame_size > 4096:
                    raise NativeBindingError("native_witness_g5_scope_path")
                raw = _receive_pin_query(
                    connection, owner, deadline, received,
                    record_size=authority.registration_frame_size, descriptor_count=3,
                    alternate_descriptor_count=4, query=query)
                requester = NativeWitnessProcess(*_RECORD.unpack_from(raw), received[0])
                group = raw[_RECORD.size:].decode("ascii")
                held = authority.bind(owner, requester, group, received[1])
                if not stat.S_ISREG(os.fstat(received[2]).st_mode):
                    raise NativeBindingError("native_witness_original_executable")
                held = replace(
                    held, executable=received[2],
                    presentation_pidfd=received[3] if len(received) == 4 else None,
                )
                if held.presentation_pidfd is not None:
                    held.verify_presentation_scope(_pidfd_process(held.presentation_pidfd))
                _live_identity(owner.pidfd, owner.pid)
                launch.enter_context(registry.supervise(requester=requester, owner=owner))
                launch.callback(prepare(held))
                _send_pin_record(connection, requester, deadline, wait=query is None)
            except (OSError, ValueError, struct.error) as exc:
                raise NativeBindingError("native_witness_registration_io") from exc
            yield held
    finally:
        for fd in received:
            os.close(fd)


_VERIFY_NONCE_SIZE = 16


def verify_registered_executable(connection: socket.socket, *, owner: NativeWitnessProcess,
                                 scope: HeldNativeG5Scope, query: _PinQuery | None = None) -> None:
    """Revalidate only this already registered launch and echo its fresh challenge."""
    received: list[int] = []
    deadline = query.deadline if query is not None else time.monotonic() + _DEADLINE_SECONDS
    try:
        nonce = _receive_pin_query(connection, owner, deadline, received,
                                   record_size=_VERIFY_NONCE_SIZE, descriptor_count=0, query=query)
        _live_identity(owner.pidfd, owner.pid)
        if scope.executable is None:
            raise NativeBindingError("native_witness_original_executable")
        scope.verify_executable(scope.executable)
        _live_identity(owner.pidfd, owner.pid)
        remaining = _control_remaining(deadline)
        if query is None:
            connection.settimeout(remaining)
            connection.sendall(nonce)
        elif connection.send(nonce, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != len(nonce):
            raise NativeBindingError("native_witness_response_size")
    except (OSError, ValueError, struct.error) as exc:
        raise NativeBindingError("native_witness_executable_verification") from exc
    finally:
        for fd in received:
            os.close(fd)


class NativeExecutableVerifier:
    """Private, exact peer-bound client. Failure never falls back to local inspection."""

    def __init__(self, connection: socket.socket, supervisor: NativeWitnessProcess) -> None:
        self._connection = connection
        self._supervisor = supervisor
        self._lock = Lock()

    def __call__(self) -> None:
        with self._lock:
            received: list[int] = []
            deadline = time.monotonic() + _DEADLINE_SECONDS
            try:
                _live_identity(self._supervisor.pidfd, self._supervisor.pid)
                nonce = os.urandom(_VERIFY_NONCE_SIZE)
                self._connection.settimeout(_control_remaining(deadline))
                self._connection.sendall(nonce)
                reply = _receive_pin_query(self._connection, self._supervisor, deadline,
                                           received, record_size=_VERIFY_NONCE_SIZE,
                                           descriptor_count=0)
                if reply != nonce:
                    raise NativeBindingError("native_witness_executable_reply")
                _live_identity(self._supervisor.pidfd, self._supervisor.pid)
            except (OSError, ValueError, struct.error) as exc:
                self.close()
                raise NativeBindingError("native_witness_executable_verification") from exc
            except NativeBindingError:
                self.close()
                raise
            finally:
                for fd in received:
                    os.close(fd)

    def close(self) -> None:
        self._connection.close()


def register_witnessed_launch(connection: socket.socket, *, registry: NativeWitnessRegistry,
                              owner: NativeWitnessProcess, held_scope: HeldNativeG5Scope,
                              ) -> AbstractContextManager[NativeWitnessProcess]:
    if type(held_scope) is not HeldNativeG5Scope:
        connection.close()
        raise NativeBindingError("native_witness_g5_scope_unavailable")
    return _register_witnessed_launch(
        connection, registry=registry, owner=owner, verify_held_requester=held_scope.verify)


@contextmanager
def _register_witnessed_launch(connection: socket.socket, *, registry: NativeWitnessRegistry,
                               owner: NativeWitnessProcess,
                               verify_held_requester: Callable[[NativeWitnessProcess], bool],
                               ) -> Iterator[NativeWitnessProcess]:
    """Accept from the root supervisor's dedicated control channel only.

    The owner already belongs to that supervisor. The mandatory verifier
    must independently confirm the requester's still-held G5 scope before
    an acknowledgement. The public witness socket never calls this path.
    """
    received: list[int] = []
    deadline = time.monotonic() + _DEADLINE_SECONDS
    try:
        with ExitStack() as launch:
            try:
                with connection:
                    _live_identity(owner.pidfd, owner.pid)
                    if not connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED):
                        raise NativeBindingError("native_witness_registration_credentials")
                    raw = _receive_pin_query(connection, owner, deadline, received)
                    requester = NativeWitnessProcess(*_RECORD.unpack(raw), received[0])
                    _live_identity(requester.pidfd, requester.pid)
                    if verify_held_requester(requester) is not True:
                        raise NativeBindingError("native_witness_registration_scope")
                    launch.enter_context(registry.supervise(requester=requester, owner=owner))
                    _send_pin_record(connection, requester, deadline)
            except (OSError, ValueError, struct.error) as exc:
                raise NativeBindingError("native_witness_registration_io") from exc
            yield requester
    finally:
        for fd in received:
            os.close(fd)


@dataclass(frozen=True)
class NativeLaunchRegistrar:
    """Root-supervised channel factory, never populated from user tool input."""

    supervisor: NativeWitnessProcess
    open_channel: Callable[[], socket.socket]
    codex_payload: NativeCodexPayload | None = None
    hook_manifest: str | None = None

    def observe_codex_home(self, pid: int, home: Path) -> bool | None:
        if type(self.open_channel) is not NativeRegistrationChannelFactory:
            return None
        return self.open_channel.observe_codex_home(pid, home)

    def observe_queen_binding(self, pid: int, token: bytes) -> bool:
        return (type(self.open_channel) is NativeRegistrationChannelFactory
                and self.open_channel.observe_queen_binding(pid, token))

    def lease_queen_start_authorization(
        self,
    ) -> AbstractContextManager[tuple[QueenStartAuthorization, int] | None]:
        if type(self.open_channel) is not NativeRegistrationChannelFactory:
            return nullcontext()
        return self.open_channel.lease_queen_start_authorization()

    def publish_worker_order(self, payload: bytes) -> bytes:
        if type(self.open_channel) is not NativeRegistrationChannelFactory:
            raise NativeBindingError("native_worker_order_publication_unavailable")
        return self.open_channel.publish_worker_order(payload)

    def observe_codex_pane(self, original_pid: int, pane_pid: int, home: Path) -> bool:
        return (type(self.open_channel) is NativeRegistrationChannelFactory
                and self.open_channel.observe_codex_pane(original_pid, pane_pid, home))

    def confirm(self, original: object) -> None:
        from the_hive.native_original import NativeOriginal

        if type(original) is not NativeOriginal or not original._claimed or original._closed:
            raise NativeBindingError("native_witness_original_unavailable")
        if self.supervisor.uid != 0:
            raise NativeBindingError("native_witness_not_root")
        if self.codex_payload is not None:
            if original.presentation_pidfd is None:
                raise NativeBindingError("native_witness_presentation")
            if not os.path.samestat(self.codex_payload.checked_stat(), os.fstat(original.executable)):
                raise NativeBindingError("native_witness_original_executable")
        received: list[int] = []
        deadline = time.monotonic() + _DEADLINE_SECONDS
        try:
            record = original.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                   _RECORD.size)
            requester = NativeWitnessProcess(*_RECORD.unpack(record), original.pidfd)
            if requester.pid != original.pid or requester.uid != os.getuid():
                raise NativeBindingError("native_witness_original_peer")
            expected = _live_identity(requester.pidfd, requester.pid)
            _live_identity(self.supervisor.pidfd, self.supervisor.pid)
            with ExitStack() as lifetime:
                connection = lifetime.enter_context(self.open_channel())
                if connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                         _RECORD.size) != self.supervisor.record:
                    raise NativeBindingError("native_witness_supervisor_peer")
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                group = original.control_group.encode("ascii")
                if not 0 < len(group) <= 4096 - _RECORD.size:
                    raise NativeBindingError("native_witness_g5_scope_path")
                _send_pin_record(connection, requester, deadline, held_group=group,
                                 scope_fd=original.scope, executable_fd=original.executable,
                                 presentation_fd=original.presentation_pidfd)
                receipt = _receive_pin_query(connection, self.supervisor, deadline, received)
                if (receipt != requester.record
                        or _live_identity(received[0], requester.pid) != expected
                        or _live_identity(requester.pidfd, requester.pid) != expected):
                    raise NativeBindingError("native_witness_registration_mismatch")
                _live_identity(self.supervisor.pidfd, self.supervisor.pid)
                verifier = NativeExecutableVerifier(connection, self.supervisor)
                original.bind_executable_verifier(verifier, verifier.close)
                lifetime.pop_all()
        except (OSError, ValueError, struct.error) as exc:
            raise NativeBindingError("native_witness_registration_io") from exc
        finally:
            for fd in received:
                os.close(fd)


_CONTROL_FRAME = struct.Struct("!4s16s")
_HOME_OBSERVATION = struct.Struct("!I12s")
_PANE_OBSERVATION = struct.Struct("!I12s")


def _home_observation_token(home: Path) -> bytes:
    return sha256(os.fsencode(home)).digest()[:12]


def _pane_observation_token(pane_pid: int, home: Path) -> bytes:
    return sha256(b"pane\0" + struct.pack("!I", pane_pid) + os.fsencode(home)).digest()[:12]


def open_registration_control_pair() -> tuple[socket.socket, socket.socket]:
    """The root supervisor creates this pair before handing one end to its child."""
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        for connection in (left, right):
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    except BaseException:
        left.close()
        right.close()
        raise
    return left, right


def _control_socket(connection: socket.socket) -> None:
    if (connection.family != socket.AF_UNIX
            or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or not connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)):
        raise NativeBindingError("native_witness_control_binding")


def _control_remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def _read_control(connection: socket.socket, sender: NativeWitnessProcess, *, deadline: float,
                  fd_count: int | tuple[int, ...], received: list[int],
                  wait: bool = True) -> tuple[bytes, bytes]:
    remaining = _control_remaining(deadline)
    connection.settimeout(remaining if wait else 0)
    packet, ancillary, flags, _ = connection.recvmsg(
        _CONTROL_FRAME.size + 1, _CONTROL_BYTES, socket.MSG_CMSG_CLOEXEC)
    observed = []
    rights_messages = 0
    unexpected = False
    for level, kind, value in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            rights = array.array("i")
            rights.frombytes(value[:len(value) - len(value) % _FD_BYTES])
            received.extend(rights)
            rights_messages += 1
            unexpected |= len(value) != _FD_BYTES
        elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
            observed.append(value)
        else:
            unexpected = True
    allowed_counts = (fd_count,) if isinstance(fd_count, int) else fd_count
    if (len(packet) != _CONTROL_FRAME.size or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or observed != [sender.record] or unexpected
            or len(received) not in allowed_counts
            or rights_messages != len(received)):
        raise NativeBindingError("native_witness_control_binding")
    _live_identity(sender.pidfd, sender.pid)
    return _CONTROL_FRAME.unpack(packet)


def _write_control(connection: socket.socket, phase: bytes, nonce: bytes, *, deadline: float,
                   descriptor: int | None = None, wait: bool = True) -> None:
    remaining = _control_remaining(deadline)
    connection.settimeout(remaining if wait else 0)
    control = [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                _RECORD.pack(os.getpid(), os.getuid(), os.getgid()))]
    if descriptor is not None:
        control.append((socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [descriptor])))
    if connection.sendmsg([_CONTROL_FRAME.pack(phase, nonce)], control,
                          socket.MSG_NOSIGNAL) != _CONTROL_FRAME.size:
        raise NativeBindingError("native_witness_control_binding")


def offer_registration_channel(
    control: socket.socket, *, owner: NativeWitnessProcess,
    observe_home: Callable[[int, bytes], bool | None] | None = None,
    observe_pane: Callable[[int, bytes], bool] | None = None,
    observe_queen: Callable[[int, bytes], bool] | None = None,
    authorize_queen_start: Callable[[], int | None] | None = None,
    prepare_worker_order: Callable[[socket.socket], bool] | None = None,
    prepare: Callable[[socket.socket], Callable[[], None]] | None = None,
    wait: bool = True,
) -> socket.socket | None:
    """Issue a fresh one-shot registration channel to the supervised owner.

    Issuance itself grants no registration. The returned supervisor endpoint
    still requires a HeldNativeG5Scope and the existing owner checks.
    """
    deadline = time.monotonic() + _DEADLINE_SECONDS
    received: list[int] = []
    try:
        _control_socket(control)
        phase, nonce = _read_control(control, owner, deadline=deadline, fd_count=0,
                                     received=received, wait=wait)
        if phase == b"obs2" and observe_home is not None:
            matched = observe_home(*_HOME_OBSERVATION.unpack(nonce))
            result = b"home" if matched is True else b"othr" if matched is False else b"none"
            _write_control(control, result, nonce, deadline=deadline, wait=wait)
            return None
        if phase == b"pan3" and observe_pane is not None:
            matched = observe_pane(*_PANE_OBSERVATION.unpack(nonce))
            _write_control(control, b"pane" if matched else b"none", nonce, deadline=deadline,
                           wait=wait)
            return None
        if phase == b"qen1":
            matched = observe_queen is not None and observe_queen(*_HOME_OBSERVATION.unpack(nonce))
            _write_control(control, b"qeen" if matched else b"none", nonce, deadline=deadline, wait=wait)
            return None
        if phase == b"qst1":
            descriptor = (
                authorize_queen_start() if authorize_queen_start is not None else None
            )
            try:
                _write_control(
                    control, b"qstr" if descriptor is not None else b"none", nonce,
                    deadline=deadline, descriptor=descriptor, wait=wait,
                )
            finally:
                if descriptor is not None:
                    os.close(descriptor)
            return None
        if phase == b"wop1":
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with child, ExitStack() as pending:
                pending.callback(parent.close)
                parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                child.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                accepted = prepare_worker_order is not None and prepare_worker_order(parent)
                if accepted:
                    pending.pop_all()
                _write_control(
                    control, b"wopr" if accepted else b"none", nonce, deadline=deadline,
                    descriptor=child.fileno() if accepted else None, wait=wait,
                )
            return None
        if phase != b"reg2":
            raise NativeBindingError("native_witness_control_binding")
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with ExitStack() as pending:
            pending.callback(parent.close)
            with child:
                parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                if prepare is not None:
                    pending.callback(prepare(parent))
                _write_control(control, b"ack2", nonce, deadline=deadline, descriptor=child.fileno(),
                               wait=wait)
            pending.pop_all()
        return parent
    except (OSError, ValueError, struct.error) as exc:
        control.close()
        raise NativeBindingError("native_witness_control_io") from exc
    except BaseException:
        control.close()
        raise
    finally:
        for descriptor in received:
            os.close(descriptor)


def _request_registration_channel(control: socket.socket, supervisor: NativeWitnessProcess,
                                  ) -> socket.socket:
    received: list[int] = []
    deadline = time.monotonic() + _DEADLINE_SECONDS
    try:
        _control_socket(control)
        _live_identity(supervisor.pidfd, supervisor.pid)
        if control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                               _RECORD.size) != supervisor.record:
            raise NativeBindingError("native_witness_control_supervisor")
        nonce = os.urandom(16)
        _write_control(control, b"reg2", nonce, deadline=deadline)
        if _read_control(control, supervisor, deadline=deadline, fd_count=1,
                         received=received) != (b"ack2", nonce):
            raise NativeBindingError("native_witness_control_binding")
        stream = socket.socket(fileno=received[0])
        received.clear()  # The socket now owns this descriptor.
        try:
            if (stream.family != socket.AF_UNIX
                    or stream.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                    or stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                         _RECORD.size) != supervisor.record):
                raise NativeBindingError("native_witness_control_supervisor")
        except BaseException:
            stream.close()
            raise
        return stream
    except (OSError, ValueError, struct.error) as exc:
        control.close()
        raise NativeBindingError("native_witness_control_io") from exc
    except BaseException:
        control.close()
        raise
    finally:
        for descriptor in received:
            os.close(descriptor)


class NativeRegistrationChannelFactory:
    """Use only the control endpoint inherited from the real root supervisor."""

    def __init__(self, control: socket.socket, *, supervisor: NativeWitnessProcess) -> None:
        try:
            _control_socket(control)
            _live_identity(supervisor.pidfd, supervisor.pid)
            if (supervisor.uid != 0
                    or control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                           _RECORD.size) != supervisor.record):
                raise NativeBindingError("native_witness_control_supervisor")
        except BaseException:
            control.close()
            raise
        self._control = control
        self._supervisor = supervisor
        self._lock = Lock()

    def __call__(self) -> socket.socket:
        with self._lock:
            return _request_registration_channel(self._control, self._supervisor)

    def publish_worker_order(self, payload: bytes) -> bytes:
        from the_hive.dynamic_teamlead_gateway_socket import _receive_peer_packet

        if type(payload) is not bytes or not 1 <= len(payload) <= WORKER_PUBLICATION_BYTES:
            raise NativeBindingError("native_worker_order_publication_invalid")
        received: list[int] = []
        try:
            with self._lock:
                nonce = os.urandom(16)
                deadline = time.monotonic() + _DEADLINE_SECONDS
                _write_control(self._control, b"wop1", nonce, deadline=deadline)
                phase, echoed = _read_control(
                    self._control, self._supervisor, deadline=deadline,
                    fd_count=(0, 1), received=received,
                )
                if echoed != nonce or (phase, len(received)) not in ((b"none", 0), (b"wopr", 1)):
                    self._control.close()
                    raise NativeBindingError("native_witness_control_binding")
                if not received:
                    raise NativeBindingError("native_worker_order_publication_unavailable")
            with socket.socket(fileno=received.pop()) as channel:
                channel.setblocking(False)
                deadline_ns = time.monotonic_ns() + WORKER_PUBLICATION_SECONDS * 10**9
                peer = self._supervisor
                send_worker_publication_request(channel, peer.pidfd, payload, deadline_ns)
                return _receive_peer_packet(
                    channel, (peer.pid, peer.uid, peer.gid), peer.pidfd,
                    deadline_ns, limit=WORKER_PUBLICATION_REPLY_BYTES,
                )
        finally:
            for descriptor in received:
                os.close(descriptor)

    def observe_codex_home(self, pid: int, home: Path) -> bool | None:
        if type(pid) is not int or not 0 < pid < 2**31 or not home.is_absolute():
            return None
        phase = self._observe_process(b"obs2", _HOME_OBSERVATION.pack(pid, _home_observation_token(home)), pid)
        return {b"home": True, b"othr": False}.get(phase)

    def observe_queen_binding(self, pid: int, token: bytes) -> bool:
        if type(pid) is not int or not 0 < pid < 2**31 or type(token) is not bytes or len(token) != 12:
            return False
        return self._observe_process(b"qen1", _HOME_OBSERVATION.pack(pid, token), pid) == b"qeen"

    @contextmanager
    def lease_queen_start_authorization(
        self,
    ) -> Iterator[tuple[QueenStartAuthorization, int] | None]:
        from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer
        from the_hive.queen_start_authorization import read_queen_start_authorization

        received: list[int] = []
        try:
            with self._lock:
                try:
                    nonce = os.urandom(16)
                    deadline = time.monotonic() + _DEADLINE_SECONDS
                    _write_control(self._control, b"qst1", nonce, deadline=deadline)
                    phase, echoed = _read_control(
                        self._control, self._supervisor, deadline=deadline,
                        fd_count=(0, 1), received=received,
                    )
                    if echoed != nonce or (phase, len(received)) not in (
                        (b"none", 0), (b"qstr", 1),
                    ):
                        raise NativeBindingError("native_witness_control_binding")
                except (NativeBindingError, OSError, ValueError):
                    self._control.close()
                    raise
            if not received:
                yield None
                return
            pid = os.getpid()
            pidfd = os.pidfd_open(pid)
            try:
                peer = GatewaySocketPeer(
                    pid, os.getuid(), os.getgid(), *_live_identity(pidfd, pid),
                )
                authorization = read_queen_start_authorization(received[0], peer)
            finally:
                os.close(pidfd)
            yield authorization, received[0]
        finally:
            for descriptor in received:
                os.close(descriptor)

    def observe_codex_pane(self, original_pid: int, pane_pid: int, home: Path) -> bool:
        if not home.is_absolute() or not all(
            type(pid) is int and 0 < pid < 2**31 for pid in (original_pid, pane_pid)
        ):
            return False
        try:
            with ExitStack() as held:
                original = os.pidfd_open(original_pid, 0)
                held.callback(os.close, original)
                identity = _live_identity(original, original_pid)
                request = _PANE_OBSERVATION.pack(original_pid, _pane_observation_token(pane_pid, home))
                return (self._observe_process(b"pan3", request, pane_pid) == b"pane"
                        and _live_identity(original, original_pid) == identity)
        except (NativeBindingError, OSError, ValueError):
            return False

    def _observe_process(self, operation: bytes, observation: bytes, pid: int) -> bytes | None:
        received: list[int] = []
        try:
            with ExitStack() as held:
                descriptor = os.pidfd_open(pid, 0)
                held.callback(os.close, descriptor)
                expected = _live_identity(descriptor, pid)
                with self._lock:
                    try:
                        deadline = time.monotonic() + _DEADLINE_SECONDS
                        _write_control(self._control, operation, observation, deadline=deadline)
                        phase, echoed = _read_control(
                            self._control, self._supervisor, deadline=deadline, fd_count=0,
                            received=received,
                        )
                        if echoed != observation:
                            raise NativeBindingError("native_witness_control_binding")
                    except (NativeBindingError, OSError, ValueError):
                        self._control.close()
                        return None
                if _live_identity(descriptor, pid) == expected:
                    return phase
        except (NativeBindingError, OSError, ValueError):
            pass
        finally:
            for descriptor in received:
                os.close(descriptor)
        return None
