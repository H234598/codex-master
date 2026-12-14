"""Wire boundary for an already supervised native launch, not admission policy."""

from __future__ import annotations

import array
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass, field, replace
import os
import re
import select
import socket
import stat
import struct
from threading import Lock
from typing import TYPE_CHECKING
import time

from the_hive.native_original import NativeBindingError

if TYPE_CHECKING:
    from the_hive.native_codex_payload import NativeCodexPayload

_RECORD = struct.Struct("=iII")
_FD_BYTES = array.array("i").itemsize
_CONTROL_BYTES = socket.CMSG_SPACE(_RECORD.size) + socket.CMSG_SPACE(3 * _FD_BYTES)
_DEADLINE_SECONDS = 5.0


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
    with open(f"/proc/self/fdinfo/{pidfd}", encoding="ascii") as info:
        pid = next((line[4:].strip() for line in info if line.startswith("Pid:")), None)
    if pid != str(expected_pid):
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


def _receive_pin_query(connection: socket.socket, requester: NativeWitnessProcess,
                       deadline: float, received: list[int], *,
                       record_size: int = _RECORD.size, descriptor_count: int = 1) -> bytes:
    payload = bytearray()
    while len(payload) < record_size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connection.settimeout(remaining)
        chunk, ancillary, flags, _ = connection.recvmsg(
            record_size + 1 - len(payload), _CONTROL_BYTES, socket.MSG_CMSG_CLOEXEC)
        observed = []
        unexpected = False
        for level, kind, value in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                rights = array.array("i")
                rights.frombytes(value[:len(value) - len(value) % _FD_BYTES])
                received.extend(rights)
                unexpected |= bool(payload) or len(value) != descriptor_count * _FD_BYTES
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                observed.append(value)
            else:
                unexpected = True
        if (not chunk or unexpected or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or observed != [requester.record] or len(received) != descriptor_count):
            raise NativeBindingError("native_witness_request_binding")
        payload.extend(chunk)
    if len(payload) != record_size:
        raise NativeBindingError("native_witness_request_size")
    return bytes(payload)


def _send_pin_record(connection: socket.socket, process: NativeWitnessProcess,
                     deadline: float, *, held_group: bytes = b"",
                     scope_fd: int | None = None, executable_fd: int | None = None) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    connection.settimeout(remaining)
    descriptors = [fd for fd in (process.pidfd, scope_fd, executable_fd) if fd is not None]
    sent = connection.sendmsg([process.record, held_group], [
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors)),
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
         _RECORD.pack(os.getpid(), os.getuid(), os.getgid())),
    ], socket.MSG_NOSIGNAL)
    if sent != _RECORD.size + len(held_group):
        raise NativeBindingError("native_witness_response_size")


def reply_to_pin_request(connection: socket.socket, *, requester: NativeWitnessProcess,
                         owner: NativeWitnessProcess) -> None:
    """Reply for one supervisor-held pair only and close the one-shot channel.

    The root listener must enable SO_PASSCRED before accepting connections.
    Registration, code integrity, and selection of the pair are the trusted
    supervisor's responsibility. The proposed PID and FD do not register it.
    """
    received: list[int] = []
    deadline = time.monotonic() + _DEADLINE_SECONDS
    try:
        with connection:
            _live_identity(requester.pidfd, requester.pid)
            if (not connection.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
                    or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                             _RECORD.size) != requester.record):
                raise NativeBindingError("native_witness_requester")
            raw = _receive_pin_query(connection, requester, deadline, received)
            if (raw != owner.record
                    or _live_identity(received[0], owner.pid)
                    != _live_identity(owner.pidfd, owner.pid)):
                raise NativeBindingError("native_witness_owner")
            _live_identity(requester.pidfd, requester.pid)
            _send_pin_record(connection, owner, deadline)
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

    def accepts_requester(self, connection: socket.socket) -> bool:
        """Cheap kernel-peer filter before admitting a socket to the poll set."""
        try:
            pair = self._peer_pair(connection)
            if not pair.use.acquire(blocking=False):
                return False
            try:
                if not pair.live:
                    return False
                _live_identity(pair.requester.pidfd, pair.requester.pid)
                return True
            finally:
                pair.use.release()
        except (OSError, NativeBindingError):
            return False

    def answer(self, connection: socket.socket) -> None:
        """Select from kernel credentials only, then revalidate against the pin."""
        with connection:
            pair = self._peer_pair(connection)
            # Permit at most one outstanding connection for this process,
            # instead of queuing unbounded contenders behind its read deadline.
            if not pair.use.acquire(blocking=False):
                raise NativeBindingError("native_witness_pair_busy")
            try:
                if not pair.live:
                    raise NativeBindingError("native_witness_unregistered")
                reply_to_pin_request(connection, requester=pair.requester, owner=pair.owner)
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
) -> Iterator[HeldNativeG5Scope]:
    """Bind the existing G5 launch handles from the protected MCP peer.

    Root supplies the approved slice independently. The public witness socket
    has no registration operation; only the private launch channel enters here.
    """
    received: list[int] = []
    deadline = time.monotonic() + _DEADLINE_SECONDS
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
                    record_size=authority.registration_frame_size, descriptor_count=3)
                requester = NativeWitnessProcess(*_RECORD.unpack_from(raw), received[0])
                group = raw[_RECORD.size:].decode("ascii")
                held = authority.bind(owner, requester, group, received[1])
                if not stat.S_ISREG(os.fstat(received[2]).st_mode):
                    raise NativeBindingError("native_witness_original_executable")
                held = replace(held, executable=received[2])
                _live_identity(owner.pidfd, owner.pid)
                launch.enter_context(registry.supervise(requester=requester, owner=owner))
                _send_pin_record(connection, requester, deadline)
            except (OSError, ValueError, struct.error) as exc:
                raise NativeBindingError("native_witness_registration_io") from exc
            yield held
    finally:
        for fd in received:
            os.close(fd)


_VERIFY_NONCE_SIZE = 16


def verify_registered_executable(connection: socket.socket, *, owner: NativeWitnessProcess,
                                 scope: HeldNativeG5Scope) -> None:
    """Revalidate only this already registered launch and echo its fresh challenge."""
    received: list[int] = []
    deadline = time.monotonic() + _DEADLINE_SECONDS
    try:
        nonce = _receive_pin_query(connection, owner, deadline, received,
                                   record_size=_VERIFY_NONCE_SIZE, descriptor_count=0)
        _live_identity(owner.pidfd, owner.pid)
        if scope.executable is None:
            raise NativeBindingError("native_witness_original_executable")
        scope.verify_executable(scope.executable)
        _live_identity(owner.pidfd, owner.pid)
        connection.settimeout(_control_remaining(deadline))
        connection.sendall(nonce)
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

    def confirm(self, original: object) -> None:
        from the_hive.native_original import NativeOriginal

        if type(original) is not NativeOriginal or not original._claimed or original._closed:
            raise NativeBindingError("native_witness_original_unavailable")
        if self.supervisor.uid != 0:
            raise NativeBindingError("native_witness_not_root")
        if (self.codex_payload is not None
                and not os.path.samestat(self.codex_payload.checked_stat(), os.fstat(original.executable))):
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
                                 scope_fd=original.scope, executable_fd=original.executable)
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
                  fd_count: int, received: list[int]) -> tuple[bytes, bytes]:
    connection.settimeout(_control_remaining(deadline))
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
    if (len(packet) != _CONTROL_FRAME.size or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or observed != [sender.record] or unexpected or len(received) != fd_count
            or rights_messages != fd_count):
        raise NativeBindingError("native_witness_control_binding")
    _live_identity(sender.pidfd, sender.pid)
    return _CONTROL_FRAME.unpack(packet)


def _write_control(connection: socket.socket, phase: bytes, nonce: bytes, *, deadline: float,
                   descriptor: int | None = None) -> None:
    connection.settimeout(_control_remaining(deadline))
    control = [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                _RECORD.pack(os.getpid(), os.getuid(), os.getgid()))]
    if descriptor is not None:
        control.append((socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [descriptor])))
    if connection.sendmsg([_CONTROL_FRAME.pack(phase, nonce)], control,
                          socket.MSG_NOSIGNAL) != _CONTROL_FRAME.size:
        raise NativeBindingError("native_witness_control_binding")


def offer_registration_channel(control: socket.socket, *, owner: NativeWitnessProcess,
                               ) -> socket.socket:
    """Issue a fresh one-shot registration channel to the supervised owner.

    Issuance itself grants no registration. The returned supervisor endpoint
    still requires a HeldNativeG5Scope and the existing owner checks.
    """
    deadline = time.monotonic() + _DEADLINE_SECONDS
    received: list[int] = []
    try:
        _control_socket(control)
        phase, nonce = _read_control(control, owner, deadline=deadline, fd_count=0,
                                     received=received)
        if phase != b"reg2":
            raise NativeBindingError("native_witness_control_binding")
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            with child:
                parent.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                _write_control(control, b"ack2", nonce, deadline=deadline, descriptor=child.fileno())
        except BaseException:
            parent.close()
            raise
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
