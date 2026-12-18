"""Event-driven lifetime owner for the protected MCP and native witness."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import AbstractContextManager, ExitStack
from dataclasses import dataclass, replace
import errno
import json
import os
import selectors
import socket
import time

from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import (
    DelegatedNativeG5Slice, HeldNativeG5Scope, NativeMcpRequester, NativeWitnessProcess,
    NativeWitnessRegistry, WORKER_PUBLICATION_BYTES, WORKER_PUBLICATION_SECONDS,
    _PinQuery, _VERIFY_NONCE_SIZE,
    _live_identity, offer_registration_channel, pin_native_mcp_requester,
    register_transferred_g5_launch, verify_registered_executable,
)

_WINDOW_SECONDS = 5.0
_WITNESS_BACKLOG = 32


@dataclass
class _Owner:
    process: NativeWitnessProcess
    authority: DelegatedNativeG5Slice
    control: socket.socket
    held: ExitStack
    pending: socket.socket | None = None
    query: _PinQuery | None = None
    requester: tuple[NativeMcpRequester, socket.socket] | None = None


@dataclass
class _Registration:
    owner: _Owner
    scope: HeldNativeG5Scope
    connection: socket.socket
    held: ExitStack
    query: _PinQuery | None = None


@dataclass
class _Witness:
    requester: NativeWitnessProcess
    query: _PinQuery


McpOwnerLauncher = Callable[
    [socket.socket, NativeMcpRequester],
    AbstractContextManager[tuple[socket.socket, NativeWitnessProcess]],
]


@dataclass
class _McpIngress:
    listener: socket.socket
    authority: DelegatedNativeG5Slice
    launch: McpOwnerLauncher
    held: ExitStack


@dataclass
class _WorkerProjectIngress:
    listener: socket.socket
    authorize: Callable[[socket.socket], None]
    serve: Callable[[socket.socket], None]
    executor: ThreadPoolExecutor
    ready_fd: int
    active: Future[None] | None = None
    publish: Callable[[bytes, str, str, Callable[[], None], int], bytes] | None = None
    publication: Future[None] | None = None


class NativeWitnessSupervisor:
    """Serve witness and registrar channels until the original owners finish.

    Owner attachment is a supervisor operation, not a socket RPC. The
    caller starts the protected MCP and passes its original pidfd and the
    independently approved G5 slice. No event-loop branch retires a G5
    resource lease; it merely removes the authentication entry.
    """

    def __init__(self, listener: socket.socket) -> None:
        self._listener = listener
        listener.setblocking(False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(listener, selectors.EVENT_READ, ("listen", None))
        self._registry = NativeWitnessRegistry()
        self._owners: dict[int, _Owner] = {}
        self._registrations: dict[int, _Registration] = {}
        self._witnesses: dict[socket.socket, _Witness] = {}
        self._mcp_ingress: _McpIngress | None = None
        self._worker_projects: _WorkerProjectIngress | None = None

    def __enter__(self) -> NativeWitnessSupervisor:
        return self

    def __exit__(self, *_exc: object) -> None:
        for owner in tuple(self._owners.values()):
            self._remove_owner(owner)
        for connection in tuple(self._witnesses):
            self._close_witness(connection)
        try:
            if self._mcp_ingress is not None:
                self._mcp_ingress.held.close()
                self._mcp_ingress = None
        finally:
            if self._worker_projects is not None:
                self._worker_projects.listener.close()
                try:
                    self._worker_projects.executor.shutdown()
                finally:
                    os.close(self._worker_projects.ready_fd)
                self._worker_projects = None
            self._selector.close()
            self._listener.close()

    @property
    def registration_count(self) -> int:
        return len(self._registrations)

    def add_owner(self, control: socket.socket, *, owner: NativeWitnessProcess,
                  authority: DelegatedNativeG5Slice,
                  requester: tuple[NativeMcpRequester, socket.socket] | None = None) -> None:
        if owner.pid in self._owners or owner.uid != authority.uid:
            control.close()
            raise NativeBindingError("native_witness_supervisor_owner")
        with ExitStack() as held:
            held.callback(control.close)
            pidfd = os.dup(owner.pidfd)
            held.callback(os.close, pidfd)
            _live_identity(pidfd, owner.pid)
            directory = os.dup(authority.directory)
            held.callback(os.close, directory)
            entry = _Owner(replace(owner, pidfd=pidfd), replace(authority, directory=directory),
                           control, ExitStack(), requester=requester)
            self._selector.register(pidfd, selectors.EVENT_READ, ("owner_end", entry))
            held.callback(self._selector.unregister, pidfd)
            self._selector.register(control, selectors.EVENT_READ, ("control", entry))
            entry.held = held.pop_all()
            self._owners[owner.pid] = entry

    def add_mcp_listener(self, listener: socket.socket, *, authority: DelegatedNativeG5Slice,
                         launch: McpOwnerLauncher) -> None:
        """Attach the root launcher's stream listener to the same event loop.

        The launcher receives a live, kernel-pinned client and must return the
        original child handle without reading a client-selected launch request.
        This method takes ownership of the listener once validation succeeds.
        """
        if (self._mcp_ingress is not None or authority.uid <= 0
                or listener.family != socket.AF_UNIX
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise NativeBindingError("native_mcp_supervisor_ingress")
        with ExitStack() as held:
            directory = os.dup(authority.directory)
            held.callback(os.close, directory)
            listener.setblocking(False)
            self._selector.register(listener, selectors.EVENT_READ, ("mcp_ingress", None))
            held.callback(listener.close)
            held.callback(self._selector.unregister, listener)
            self._mcp_ingress = _McpIngress(listener, replace(authority, directory=directory),
                                             launch, held.pop_all())

    def add_worker_project_listener(
        self, listener: socket.socket, *, authorize: Callable[[socket.socket], None],
        serve: Callable[[socket.socket], None],
        publish: Callable[[bytes, str, str, Callable[[], None], int], bytes] | None = None,
    ) -> None:
        """Serve privileged Worker preparation off the Native witness event loop."""
        if (
            self._worker_projects is not None
            or listener.family != socket.AF_UNIX
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
            or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            or not callable(authorize)
            or not callable(serve)
            or (publish is not None and not callable(publish))
        ):
            raise NativeBindingError("native_worker_project_ingress")
        listener.setblocking(False)
        with ExitStack() as held:
            ready = os.eventfd(0, os.EFD_CLOEXEC | os.EFD_NONBLOCK)
            held.callback(os.close, ready)
            worker = held.enter_context(ThreadPoolExecutor(max_workers=1, thread_name_prefix="hive-worker-project"))
            self._selector.register(ready, selectors.EVENT_READ, ("worker_project_ready", None))
            held.callback(self._selector.unregister, ready)
            self._selector.register(listener, selectors.EVENT_READ, ("worker_project", None))
            self._worker_projects = _WorkerProjectIngress(listener, authorize, serve, worker, ready, publish=publish)
            held.pop_all()

    def _accept_worker_order_publication(self, owner: _Owner, channel: socket.socket) -> bool:
        from the_hive.dynamic_teamlead_gateway_socket import _receive_peer_packet, _send
        from the_hive.queen_role import observe_supervised_queen

        ingress = self._worker_projects
        if (
            ingress is None or ingress.publish is None or owner.requester is None
            or (ingress.publication is not None and not ingress.publication.done())
        ):
            return False
        publish = ingress.publish
        with ExitStack() as held:
            peer_channel = held.enter_context(owner.requester[1].dup())
            requester = held.enter_context(pin_native_mcp_requester(peer_channel, uid=owner.process.uid))
            initial = observe_supervised_queen(requester, peer_channel)
            if initial is None:
                return False
            _, binding = initial
            pidfd = os.dup(owner.process.pidfd)
            held.callback(os.close, pidfd)
            record = (owner.process.pid, owner.process.uid, owner.process.gid)
            deadline_ns = time.monotonic_ns() + WORKER_PUBLICATION_SECONDS * 10**9
            channel.setblocking(False)

            def require_current() -> None:
                _live_identity(pidfd, record[0])
                observed = observe_supervised_queen(requester, peer_channel)
                if observed is None or observed[1] != binding:
                    raise NativeBindingError("native_worker_order_publication_unavailable")

            lifetime = held.pop_all()

            def serve_once() -> None:
                with lifetime, channel:
                    try:
                        args = _receive_peer_packet(channel, record, pidfd, deadline_ns, limit=WORKER_PUBLICATION_BYTES)
                        require_current()
                        reply = publish(args, binding.principal_id, binding.repository_id, require_current, deadline_ns)
                    except (OSError, ValueError, RuntimeError):
                        reply = json.dumps({"error": "native_worker_order_publication_unavailable"}).encode()
                    try:
                        _send(channel, pidfd, reply, deadline_ns)
                    except (OSError, ValueError):
                        pass

            try:
                ingress.publication = ingress.executor.submit(serve_once)
            except BaseException:
                lifetime.close()
                raise
        return True

    def _accept_worker_project(self, ingress: _WorkerProjectIngress) -> None:
        connection = self._accept(ingress.listener)
        if connection is None:
            return
        with ExitStack() as held:
            held.callback(connection.close)
            try:
                ingress.authorize(connection)
            except (OSError, ValueError):
                return

            def serve_once() -> None:
                with connection:
                    ingress.serve(connection)

            ingress.active = ingress.executor.submit(serve_once)
            self._selector.unregister(ingress.listener)
            ingress.active.add_done_callback(lambda _: os.eventfd_write(ingress.ready_fd, 1))
            held.pop_all()

    @staticmethod
    def _accept(listener: socket.socket) -> socket.socket | None:
        try:
            connection, _ = listener.accept()
            return connection
        except BlockingIOError:
            return None
        except OSError as exc:
            if exc.errno not in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}:
                raise
            time.sleep(0.05)
            return None

    def _accept_mcp(self, ingress: _McpIngress) -> None:
        connection = self._accept(ingress.listener)
        if connection is None:
            return
        try:
            with connection, ExitStack() as lifetime:
                original = lifetime.enter_context(connection.dup())
                peer = lifetime.enter_context(pin_native_mcp_requester(original, uid=ingress.authority.uid))
                control, owner = lifetime.enter_context(ingress.launch(connection, peer))
                peer.revalidate(original)
                self.add_owner(control, owner=owner, authority=ingress.authority, requester=(peer, original))
                self._owners[owner.pid].held.callback(lifetime.pop_all().close)
        except (NativeBindingError, OSError, ValueError, KeyError):
            pass  # Rejection or resource exhaustion affects only this new connection.

    def _retire(self, item: _Registration) -> None:
        if self._registrations.get(item.scope.requester.pid) is item:
            del self._registrations[item.scope.requester.pid]
            for connection, witness in tuple(self._witnesses.items()):
                if witness.requester.pid == item.scope.requester.pid:
                    self._close_witness(connection)
            if item.query is not None:
                item.query.close()
            item.held.close()

    def _discard_pending(self, owner: _Owner) -> None:
        if owner.pending is not None:
            self._selector.unregister(owner.pending)
            owner.pending.close()
            owner.pending = None
        if owner.query is not None:
            owner.query.close()
            owner.query = None

    def _close_control(self, owner: _Owner) -> None:
        self._discard_pending(owner)
        if owner.control.fileno() >= 0:
            self._selector.unregister(owner.control)
            owner.control.close()

    def _remove_owner(self, owner: _Owner) -> None:
        if self._owners.get(owner.process.pid) is not owner:
            return
        del self._owners[owner.process.pid]
        self._close_control(owner)
        for item in tuple(self._registrations.values()):
            if item.owner is owner:
                self._retire(item)
        owner.held.close()

    def _observe_codex_home(self, uid: int, pid: int, expected: bytes) -> bool | None:
        item = self._registrations.get(pid)
        if item is None or item.scope.requester.uid != uid:
            return None
        try:
            return item.scope.observes_codex_home(expected)
        except (NativeBindingError, OSError, ValueError, RuntimeError):
            return None

    def _observe_codex_pane(self, uid: int, original_pid: int, expected: bytes) -> bool:
        item = self._registrations.get(original_pid)
        if item is None or item.scope.requester.uid != uid:
            return False
        try:
            return item.scope.observes_presentation(expected)
        except (NativeBindingError, OSError, ValueError, RuntimeError):
            return False

    @staticmethod
    def _observe_queen(owner: _Owner, pid: int, expected: bytes) -> bool:
        from the_hive.queen_role import observe_supervised_queen, queen_binding_token

        if owner.requester is None or owner.requester[0].process.pid != pid:
            return False
        scope = observe_supervised_queen(*owner.requester)
        return scope is not None and queen_binding_token(*scope) == expected

    @staticmethod
    def _authorize_queen_start(owner: _Owner) -> int | None:
        from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer
        from the_hive.queen_role import observe_supervised_queen
        from the_hive.queen_start_authorization import seal_queen_start_authorization

        if owner.requester is None:
            return None
        scope = observe_supervised_queen(*owner.requester)
        if scope is None:
            return None
        _, binding = scope
        worker = owner.process
        try:
            identity = _live_identity(worker.pidfd, worker.pid)
            peer = GatewaySocketPeer(worker.pid, worker.uid, worker.gid, *identity)
            return seal_queen_start_authorization(
                binding.principal_id, binding.repository_id, peer,
            )
        except (NativeBindingError, OSError, ValueError):
            return None

    def _offer(self, owner: _Owner, descriptor: int) -> None:
        if owner.query is not None and owner.query.deadline <= time.monotonic():
            self._discard_pending(owner)
        try:
            def prepare(connection: socket.socket) -> Callable[[], None]:
                if owner.pending is not None:
                    raise NativeBindingError("native_witness_registration_pending")
                stream_fd = connection.fileno()
                self._selector.register(connection, selectors.EVENT_READ, ("register", owner))
                return lambda: self._selector.unregister(stream_fd)

            def prepare_worker_order(connection: socket.socket) -> bool:
                try:
                    return self._accept_worker_order_publication(owner, connection)
                except (OSError, ValueError, RuntimeError):
                    return False

            fresh = offer_registration_channel(
                owner.control, owner=owner.process,
                observe_home=lambda pid, home: self._observe_codex_home(owner.process.uid, pid, home),
                observe_pane=lambda original, expected: self._observe_codex_pane(
                    owner.process.uid, original, expected,
                ),
                observe_queen=lambda pid, home: self._observe_queen(owner, pid, home),
                authorize_queen_start=lambda: self._authorize_queen_start(owner),
                prepare_worker_order=prepare_worker_order,
                prepare=prepare, wait=False,
            )
            if fresh is not None:
                owner.pending = fresh
                owner.query = _PinQuery(owner.process.record, time.monotonic() + _WINDOW_SECONDS,
                                        owner.authority.registration_frame_size, (3, 4))
        except (NativeBindingError, OSError, ValueError, KeyError):
            # offer_registration_channel already closed its end. epoll still
            # has the old selector key even after the underlying fd is closed.
            self._discard_pending(owner)
            self._selector.unregister(descriptor)

    def _activate(self, owner: _Owner, connection: socket.socket) -> None:
        query = owner.query
        if owner.pending is not connection or query is None:
            return
        try:
            if query.size > 4096:
                raise NativeBindingError("native_witness_g5_scope_path")
            if not query.read(connection):
                return
        except (NativeBindingError, OSError):
            self._discard_pending(owner)
            return
        self._selector.unregister(connection)
        owner.pending = None
        owner.query = None
        try:
            with ExitStack() as launch:
                def prepare(scope: HeldNativeG5Scope) -> Callable[[], None]:
                    item = _Registration(owner, scope, connection, launch)
                    with ExitStack() as watches:
                        pidfd = scope.requester.pidfd
                        self._selector.register(pidfd, selectors.EVENT_READ, ("end", item))
                        watches.callback(self._selector.unregister, pidfd)
                        descriptor = connection.fileno()
                        self._selector.register(descriptor, selectors.EVENT_READ, ("verify", item))
                        watches.callback(self._selector.unregister, descriptor)
                        return watches.pop_all().close

                scope = launch.enter_context(register_transferred_g5_launch(
                    connection, registry=self._registry, owner=owner.process,
                    authority=owner.authority, prepare=prepare, query=query))
                item = self._selector.get_key(scope.requester.pidfd).data[1]
                item.held = launch.pop_all()
                self._registrations[scope.requester.pid] = item
        except (NativeBindingError, OSError, ValueError, KeyError):
            connection.close()
        finally:
            query.close()

    def _accept_witness(self) -> None:
        connection = self._accept(self._listener)
        if connection is None:
            return
        if len(self._witnesses) >= _WITNESS_BACKLOG:
            connection.close()
            return
        requester = self._registry.request_peer(connection)
        if (requester is None
                or any(witness.requester is requester for witness in self._witnesses.values())):
            connection.close()
            return
        try:
            self._selector.register(connection, selectors.EVENT_READ, ("witness", connection))
        except (OSError, ValueError, KeyError):
            connection.close()
            return
        self._witnesses[connection] = _Witness(
            requester, _PinQuery(requester.record, time.monotonic() + _WINDOW_SECONDS))

    def _close_witness(self, connection: socket.socket) -> None:
        witness = self._witnesses.pop(connection, None)
        if witness is not None:
            self._selector.unregister(connection)
            connection.close()
            witness.query.close()

    def _answer_witness(self, connection: socket.socket) -> None:
        witness = self._witnesses[connection]
        query = witness.query
        try:
            if not query.read(connection):
                return
        except (NativeBindingError, OSError):
            self._close_witness(connection)
            return
        self._selector.unregister(connection)
        del self._witnesses[connection]
        try:
            self._registry.answer(connection, query=query, requester=witness.requester)
        except NativeBindingError:
            pass
        finally:
            query.close()

    def _verify(self, item: _Registration) -> None:
        query = item.query
        if query is None:
            query = _PinQuery(item.owner.process.record, time.monotonic() + _WINDOW_SECONDS,
                              _VERIFY_NONCE_SIZE, (0,))
            item.query = query
        try:
            if query.read(item.connection):
                verify_registered_executable(
                    item.connection, owner=item.owner.process, scope=item.scope, query=query,
                )
                item.query = None
        except (NativeBindingError, OSError):
            self._retire(item)

    def _query_timeout(self, timeout: float | None) -> float | None:
        now = time.monotonic()
        deadlines = []
        for owner in self._owners.values():
            if owner.query is not None:
                if owner.query.deadline <= now:
                    self._discard_pending(owner)
                else:
                    deadlines.append(owner.query.deadline)
        for item in tuple(self._registrations.values()):
            if item.query is not None:
                if item.query.deadline <= now:
                    self._retire(item)
                else:
                    deadlines.append(item.query.deadline)
        for connection, witness in tuple(self._witnesses.items()):
            query = witness.query
            if query.deadline <= now:
                self._close_witness(connection)
            else:
                deadlines.append(query.deadline)
        if deadlines:
            bound = max(0.0, min(deadlines) - now)
            return bound if timeout is None else min(timeout, bound)
        return timeout

    def step(self, timeout: float | None = None) -> None:
        events = self._selector.select(self._query_timeout(timeout))
        # Withdraw already-ended processes before servicing queued requests.
        for key, _ in events:
            kind, target = key.data
            if kind == "owner_end":
                self._remove_owner(target)
            elif kind == "end":
                self._retire(target)
        for key, _ in events:
            self._service_ready_connection(key)

    def _service_ready_connection(self, key: selectors.SelectorKey) -> None:
        kind, target = key.data
        if kind == "listen":
            self._accept_witness()
        elif kind == "mcp_ingress" and self._mcp_ingress is not None:
            self._accept_mcp(self._mcp_ingress)
        elif kind == "worker_project" and self._worker_projects is not None:
            self._accept_worker_project(self._worker_projects)
        elif kind == "worker_project_ready" and self._worker_projects is not None:
            os.eventfd_read(self._worker_projects.ready_fd)
            self._selector.register(self._worker_projects.listener, selectors.EVENT_READ, ("worker_project", None))
        elif kind == "verify" and self._registrations.get(target.scope.requester.pid) is target:
            self._verify(target)
        elif kind == "witness" and target in self._witnesses:
            self._answer_witness(target)
        elif kind in {"control", "register"} and self._owners.get(target.process.pid) is target:
            if kind == "control" and target.control.fileno() >= 0:
                self._offer(target, key.fd)
            elif kind == "register":
                self._activate(target, key.fileobj)

    def run(self) -> None:
        while self._owners or self._mcp_ingress is not None:
            self.step()
