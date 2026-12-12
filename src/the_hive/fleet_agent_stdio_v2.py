"""One private native stdio stream for the Root owner's prepared v1 attempt."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
import os
import select
import socket
import stat
from threading import Event, current_thread
from time import monotonic_ns

from the_hive.dynamic_teamlead_pending_start import (
    PendingStartBinding,
    Pid1PostStart,
    _principal_for,
    _require_peer,
)
from the_hive.fleet_home_broker_client_seqpacket import _require_live_responder_pidfd
from the_hive.fleet_home_broker_linux import (
    AgentStartPeerObservation,
    LinuxOperations,
    _validate_pidfd_identity,
    observe_pre_envelope_agent_start_peer,
)
from the_hive.fleet_home_broker_protocol import (
    AgentStartEnvelope,
    AgentStartHomePreparation,
    MAX_CHPB_DEVICE,
    MAX_CHPB_INODE,
    DirectoryIdentity,
    validate_chpb_message,
)
from the_hive.fleet_home_broker_seqpacket import (
    SeqpacketAgentStartError,
    _ConnectedSeqpacketSocketOptions as _UnixPeerSocketOptions,
    _SeqpacketEnforcementOperations,
    _agent_start_security_context,
    _remaining_agent_start_ns,
    _require_agent_start_worker,
)


V1_STDIO_PATH = "/run/the-hive-home-broker/v1-stdio.sock"
_NODE_NAME = "v1-stdio.sock"
_DIRECTORY_MODE = stat.S_IFDIR | 0o750
_SOCKET_MODE = stat.S_IFSOCK | 0o660
_DEAD_SOCKET = select.POLLRDHUP | select.POLLERR | select.POLLHUP | select.POLLNVAL


class StdioBoundaryError(ValueError):
    """The owner could not publish or authenticate one scoped stdio stream."""


@contextmanager
def _path_fd(path: str, flags: int, *, dir_fd: int | None = None) -> Iterator[int]:
    fd = None
    try:
        fd = os.open(
            path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC | flags, dir_fd=dir_fd
        )
        yield fd
    finally:
        if fd is not None:
            os.close(fd)


def _identity(info: os.stat_result) -> DirectoryIdentity:
    return DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)


def _require_directory(
    path: str, fd: int, pin: DirectoryIdentity, owner_uid: int, group_id: int
) -> None:
    for info in (os.fstat(fd), os.stat(path, follow_symlinks=False)):
        if (
            _identity(info) != pin
            or info.st_mode != _DIRECTORY_MODE
            or (info.st_uid, info.st_gid) != (owner_uid, group_id)
        ):
            raise StdioBoundaryError("stdio_directory_invalid")


def _require_budget(deadline_ns: int, cancelled: Event) -> int:
    if cancelled.is_set():
        raise StdioBoundaryError("stdio_cancelled")
    try:
        return _remaining_agent_start_ns(deadline_ns)
    except SeqpacketAgentStartError:
        raise StdioBoundaryError("stdio_expired") from None


def _require_open_peer(connection: socket.socket) -> None:
    poller = select.poll()
    poller.register(connection, _DEAD_SOCKET)
    if poller.poll(0):
        raise StdioBoundaryError("stdio_connection_closed")


class _AcceptedV1Stdio:
    def __init__(self, owner: _V1StdioListener, connection: socket.socket) -> None:
        self._owner = owner
        self._connection = connection
        self._used = False

    def _authenticate(
        self,
        envelope: AgentStartEnvelope,
        post: Pid1PostStart,
        expected_pidfd: int,
        linux_operations: LinuxOperations | None,
        native_peer: Callable[[socket.socket], AgentStartPeerObservation] | None = None,
    ) -> None:
        owner = self._owner
        owner._check_budget()
        if (
            type(envelope) is not AgentStartEnvelope
            or type(post) is not Pid1PostStart
            or type(post.agent_uid) is not int
            or type(post.agent_gid) is not int
            or not 1 <= post.agent_uid < 2**32 - 1
            or not 1 <= post.agent_gid < 2**32 - 1
            or type(post.started_at_ns) is not int
            or not 1 <= post.started_at_ns <= monotonic_ns()
            or type(expected_pidfd) is not int
            or expected_pidfd < 0
            or os.get_inheritable(expected_pidfd)
        ):
            raise StdioBoundaryError("stdio_peer_invalid")
        validate_chpb_message(envelope)
        _validate_pidfd_identity(post.main_process)
        binding = owner._binding
        principal = _principal_for(binding, post)
        if (
            envelope.release is not binding.release
            or envelope.identity != binding.identity
            or envelope.snapshot_generation != binding.snapshot_generation
            or envelope.unit_name != post.unit_name
            or envelope.principal != principal
            or envelope.executable != binding.executable
            or envelope.codex_selection != binding.codex_selection
            or envelope.home_preparation
            != AgentStartHomePreparation(binding.home, binding.preparation_ref)
        ):
            raise StdioBoundaryError("stdio_peer_binding_changed")

        connection = self._connection
        if (
            connection.family != socket.AF_UNIX
            or connection.type != socket.SOCK_STREAM
            or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            != socket.SOCK_STREAM
            or connection.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            or os.get_inheritable(connection.fileno())
        ):
            raise StdioBoundaryError("stdio_peer_invalid")
        _require_open_peer(connection)
        if native_peer is not None:
            if linux_operations is not None:
                raise StdioBoundaryError("stdio_peer_verifier_ambiguous")
            _require_peer(native_peer(connection), post, principal)
            _require_open_peer(connection)
            owner._check_budget()
            return
        if linux_operations is None:
            raise StdioBoundaryError("stdio_peer_verifier_unavailable")
        options = _UnixPeerSocketOptions(connection, owner._enforcement)
        pid, uid, gid = options.peer_credentials()
        if (pid, uid, gid) != (post.main_process.pid, post.agent_uid, post.agent_gid):
            raise StdioBoundaryError("stdio_peer_invalid")
        if options.selinux_enforcing() is not True:
            raise StdioBoundaryError("stdio_peer_invalid")
        raw_label = options.peer_security_context()
        # Linux permits SO_PEERSEC with or without one terminal NUL.
        if not raw_label.endswith(b"\0"):
            raw_label += b"\0"
        label = _agent_start_security_context(raw_label, principal.mcs_pair)
        _require_live_responder_pidfd(expected_pidfd, pid)
        with options.acquire_peer_pidfd() as peer_pidfd:
            if peer_pidfd == expected_pidfd or not os.path.samestat(
                os.fstat(expected_pidfd), os.fstat(peer_pidfd)
            ):
                raise StdioBoundaryError("stdio_peer_pidfd_changed")
            _require_live_responder_pidfd(peer_pidfd, pid)
            observed = observe_pre_envelope_agent_start_peer(
                linux_operations,
                pid,
                uid,
                gid,
                principal.mcs_pair,
                post.main_process,
                label,
                peer_pidfd=peer_pidfd,
            )
            _require_peer(observed, post, principal)
            _require_live_responder_pidfd(peer_pidfd, pid)
            _require_live_responder_pidfd(expected_pidfd, pid)
        _require_open_peer(connection)
        owner._check_budget()

    @contextmanager
    def lease_authenticated(
        self,
        envelope: AgentStartEnvelope,
        post: Pid1PostStart,
        expected_pidfd: int,
        linux_operations: LinuxOperations | None,
        *,
        native_peer: Callable[[socket.socket], AgentStartPeerObservation] | None = None,
    ) -> Iterator[socket.socket]:
        """Borrow the stream after the same owner's AgentStart and PID1 proof.

        The outer owner retains the live expected PIDFD and enforces the
        absolute deadline throughout application I/O on the borrowed stream.
        """
        self._owner._require_thread()
        if self._used:
            raise StdioBoundaryError("stdio_connection_used")
        self._used = True
        with self._connection:
            try:
                self._authenticate(
                    envelope, post, expected_pidfd, linux_operations, native_peer
                )
                self._connection.settimeout(self._owner._check_budget() / 1e9)
            except Exception:
                raise StdioBoundaryError("stdio_peer_unverified") from None
            yield self._connection


@dataclass(slots=True, repr=False, eq=False)
class _V1StdioListener:
    _listener: socket.socket
    _directory_path: str
    _directory_fd: int
    _directory_pin: DirectoryIdentity
    _owner_uid: int
    _group_id: int
    _binding: PendingStartBinding
    _enforcement: _SeqpacketEnforcementOperations
    _deadline_ns: int
    _cancelled: Event
    _thread: object = field(init=False, default_factory=current_thread)
    _node: tuple[int, int] | None = field(init=False, default=None)
    _used: bool = field(init=False, default=False)

    def _require_thread(self) -> None:
        if current_thread() is not self._thread:
            raise StdioBoundaryError("stdio_worker_changed")

    def _check_budget(self) -> int:
        return _require_budget(self._deadline_ns, self._cancelled)

    def _check_directory(self) -> None:
        _require_directory(
            self._directory_path,
            self._directory_fd,
            self._directory_pin,
            self._owner_uid,
            self._group_id,
        )

    def _node_info(self) -> os.stat_result:
        return os.stat(_NODE_NAME, dir_fd=self._directory_fd, follow_symlinks=False)

    def _describe_node(
        self, info: os.stat_result, *, qualified: bool = True
    ) -> tuple[int, int]:
        if (
            not stat.S_ISSOCK(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != self._owner_uid
            or (
                qualified
                and (info.st_mode != _SOCKET_MODE or info.st_gid != self._group_id)
            )
        ):
            raise StdioBoundaryError("stdio_node_changed")
        return info.st_dev, info.st_ino

    def _check_node(self, info: os.stat_result, *, qualified: bool = True) -> None:
        if self._describe_node(info, qualified=qualified) != self._node:
            raise StdioBoundaryError("stdio_node_changed")

    def _close_listener(self) -> None:
        try:
            try:
                # A successful bind may be interrupted before the first inode
                # capture. Recover only from the same, still-current directory.
                if (
                    self._node is None
                    and self._listener.fileno() >= 0
                    and self._listener.getsockname()
                    == os.path.join(self._directory_path, _NODE_NAME)
                ):
                    self._check_directory()
                    self._node = self._describe_node(self._node_info(), qualified=False)
            finally:
                self._listener.close()
            if self._node is not None:
                # The root-controlled directory and exclusive owner serialize
                # writers. An unrelated inode must be left alone.
                self._check_node(self._node_info(), qualified=False)
                os.unlink(_NODE_NAME, dir_fd=self._directory_fd)
        except (OSError, StdioBoundaryError):
            raise StdioBoundaryError("stdio_node_cleanup_unconfirmed") from None
        finally:
            self._node = None

    @contextmanager
    def accept_once(self) -> Iterator[_AcceptedV1Stdio]:
        """Hold an accepted candidate privately until independent PID1 proof."""
        self._require_thread()
        if self._used or self._listener.fileno() < 0:
            raise StdioBoundaryError("stdio_listener_used")
        self._used = True
        accepted = None
        try:
            try:
                poller = select.poll()
                poller.register(self._listener, select.POLLIN)
                while True:
                    remaining = self._check_budget()
                    ready = poller.poll(min(50, (remaining + 999_999) // 1_000_000))
                    self._check_budget()
                    if ready:
                        break
                self._check_directory()
                self._check_node(self._node_info())
                accepted, _ = self._listener.accept()
                accepted.setblocking(False)
            except OSError:
                raise StdioBoundaryError("stdio_accept_failed") from None
            finally:
                self._close_listener()
            self._check_budget()
            yield _AcceptedV1Stdio(self, accepted)
        finally:
            if accepted is not None and accepted.fileno() >= 0:
                accepted.close()


@contextmanager
def _lease_v1_stdio_listener(
    absolute_path: str,
    directory_pin: DirectoryIdentity,
    owner_uid: int,
    group_id: int,
    binding: PendingStartBinding,
    enforcement: _SeqpacketEnforcementOperations,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> Iterator[_V1StdioListener]:
    published = False
    try:
        _require_agent_start_worker()
        if (
            type(directory_pin) is not DirectoryIdentity
            or type(directory_pin.dev) is not int
            or not 0 <= directory_pin.dev <= MAX_CHPB_DEVICE
            or type(directory_pin.ino) is not int
            or not 1 <= directory_pin.ino <= MAX_CHPB_INODE
            or type(directory_pin.mode) is not int
            or directory_pin.mode != _DIRECTORY_MODE
            or type(cancelled) is not Event
            or type(binding) is not PendingStartBinding
            or type(owner_uid) is not int
            or owner_uid != os.geteuid()
            or type(group_id) is not int
            or not 1 <= group_id < 2**32 - 1
            or type(absolute_path) is not str
            or not absolute_path.startswith("/")
            or any(part in {"", ".", ".."} for part in absolute_path[1:].split("/"))
            or len(os.fsencode(absolute_path)) >= 108
        ):
            raise StdioBoundaryError("stdio_listener_invalid")
        directory, name = os.path.split(absolute_path)
        if name != _NODE_NAME:
            raise StdioBoundaryError("stdio_listener_invalid")
        if absolute_path == V1_STDIO_PATH:
            run = os.stat("/run", follow_symlinks=False)
            if not stat.S_ISDIR(run.st_mode) or run.st_uid != 0 or run.st_mode & 0o022:
                raise StdioBoundaryError("stdio_directory_invalid")
        _require_budget(deadline_ns, cancelled)
        with (
            _path_fd(directory, os.O_DIRECTORY) as directory_fd,
            socket.socket(
                socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK
            ) as listener,
        ):
            owner = _V1StdioListener(
                listener,
                directory,
                directory_fd,
                directory_pin,
                owner_uid,
                group_id,
                binding,
                enforcement,
                deadline_ns,
                cancelled,
            )
            owner._check_directory()
            try:
                owner._node_info()
            except FileNotFoundError:
                pass
            else:
                raise StdioBoundaryError("stdio_listener_in_use")
            try:
                listener.bind(absolute_path)
                with _path_fd(_NODE_NAME, 0, dir_fd=directory_fd) as node_fd:
                    owner._check_directory()
                    owner._node = owner._describe_node(
                        os.fstat(node_fd), qualified=False
                    )
                    owner._check_node(owner._node_info(), qualified=False)
                    alias = f"/proc/self/fd/{node_fd}"
                    os.chown(alias, -1, group_id)
                    os.chmod(alias, 0o660)
                    owner._check_node(os.fstat(node_fd))
                    owner._check_node(owner._node_info())
                    owner._check_directory()
                    owner._check_budget()
                    listener.listen(1)
                    published = True
                    yield owner
            finally:
                owner._close_listener()
    except (OSError, SeqpacketAgentStartError):
        if published:
            raise
        raise StdioBoundaryError("stdio_listener_unavailable") from None


def lease_v1_stdio_listener(
    directory_pin: DirectoryIdentity,
    group_id: int,
    binding: PendingStartBinding,
    enforcement: _SeqpacketEnforcementOperations,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> AbstractContextManager[_V1StdioListener]:
    """Borrow the prepared Root runtime directory for one v1 invocation."""
    return _lease_v1_stdio_listener(
        V1_STDIO_PATH,
        directory_pin,
        0,
        group_id,
        binding,
        enforcement,
        deadline_ns=deadline_ns,
        cancelled=cancelled,
    )
