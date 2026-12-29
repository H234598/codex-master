"""Bounded native Codex initialization and readback on the attested stream."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
import json
from itertools import chain
import os
from pathlib import Path, PurePosixPath
from secrets import token_hex
import select
import socket
import stat
import struct
from threading import Event
from time import monotonic_ns
from typing import NoReturn

from the_hive.fleet_home_broker_protocol import (
    AgentStartCodexSelection,
    DirectoryIdentity,
    REVIEW_WORKSPACE_PATH,
    WORKER_EXECUTOR_ENVIRONMENT_ID,
    WORKER_WORKSPACE_PATH,
    _DYNAMIC_WORKER_PRINCIPAL_ID_RE,
    agent_start_home_path_for_mcs,
    validate_agent_start_codex_selection,
)
from the_hive.dynamic_worker_coordinator import DynamicWorkerPreStartPortV1, PreStartReceiptV1
from the_hive.headless_write_scope import HeadlessWriteScopeStore, ScopeBinding
from the_hive.fleet_worker_project_permissions import (
    WorkerPermissionReceipt,
    WorkerProjectPermission,
    apply_worker_permission_receipt,
    existing_worker_permission_receipt, persist_worker_permission_plan,
    plan_worker_project_permissions,
)
from the_hive.hive.repositories import StorageLocation
from the_hive.native_original import (
    NATIVE_WRITE_PERMISSION_BASE,
    NATIVE_WRITE_PERMISSION_PROFILE,
    NativeBindingError,
    lease_native_write_roots,
    native_write_filesystem,
    resolve_native_write_roots,
    worker_project_write_labels,
)
from the_hive.worktree_lifecycle import UseLease, WorktreeLifecycleStore

_CREDENTIALS = struct.Struct("=iII")
_MAX_FRAME_BYTES = 64 * 1024
_MAX_THREAD_ID_CHARS = 128
_MAX_NOTIFICATIONS = 32
_MAX_CANARY_EVENTS = 512


class NativeCodexReadbackError(ValueError):
    """The claimed agent did not complete its bounded native readiness probe."""

    def __init__(
        self, message: str, *, stage: str | None = None, thread: "NativeCodexManagedThread | None" = None,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.thread = thread


@dataclass(frozen=True, slots=True)
class NativeCodexReadback:
    model: str
    reasoning: str
    ephemeral: bool


@dataclass(frozen=True, slots=True, repr=False)
class NativeCodexManagedThread:
    thread_id: str
    selection: AgentStartCodexSelection
    notifications: tuple[dict[str, object], ...]
    buffered: bytes
    review_workspace: bool = False
    teamlead_worker_orders: bool = False
    pending_worker_tool_status: str | None = None
    worker_executor_workspace: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class NativeCodexReviewTurn:
    turn_id: str
    notifications: tuple[dict[str, object], ...]
    buffered: bytes


@dataclass(frozen=True, slots=True)
class NativeCodexCanaryProof:
    model: str
    reasoning: str
    catalog_visible: bool
    meter_visible: bool
    thread_id: str = field(repr=False)
    catalog_observed_at: datetime


def _readback_error() -> NoReturn:
    raise NativeCodexReadbackError("native_codex_readback_unconfirmed")


def _authorized_frame(
    message: dict[str, object], *, max_frame_bytes: int = _MAX_FRAME_BYTES,
) -> bytes:
    data = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
    if len(data) > max_frame_bytes:
        _readback_error()
    return data


def _turn_request(
    request_id: str, thread_id: str, selection: AgentStartCodexSelection, text: str,
    *, worker_executor_workspace: str | None = None,
) -> dict[str, object]:
    if type(text) is not str or not text.strip():
        _readback_error()
    params: dict[str, object] = {
        "threadId": thread_id,
        "model": selection.model,
        "effort": selection.reasoning,
        "input": [{"type": "text", "text": text, "text_elements": []}],
    }
    if worker_executor_workspace is not None:
        params["environments"] = [{
            "environmentId": WORKER_EXECUTOR_ENVIRONMENT_ID,
            "cwd": worker_executor_workspace,
            "runtimeWorkspaceRoots": [worker_executor_workspace],
        }]
    return {"id": request_id, "method": "turn/start", "params": params}


def require_native_review_input_fits(selection: AgentStartCodexSelection, text: str) -> None:
    """Reserve room for the longest JSON-encoded thread ID the runner accepts."""
    _authorized_frame(_turn_request("0" * 32, "\0" * _MAX_THREAD_ID_CHARS, selection, text))


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _readback_error()
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    _readback_error()


def receive_credentialed_bytes(
    channel: socket.socket, credentials: tuple[int, int, int], limit: int, *, flags: int = 0,
) -> bytes:
    data, ancillary, received_flags, _ = channel.recvmsg(
        limit, socket.CMSG_SPACE(_CREDENTIALS.size), flags | socket.MSG_CMSG_CLOEXEC,
    )
    # Close any unexpected descriptors even when the kernel truncated ancillary data.
    for level, kind, value in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            for (fd,) in struct.iter_unpack("=i", value):
                os.close(fd)
    if received_flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        _readback_error()
    # Linux can attach a zero-PID credential record at stream EOF. Only
    # nonempty application data must carry the authenticated sender.
    if data and ancillary != [
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, _CREDENTIALS.pack(*credentials)),
    ]:
        _readback_error()
    return data


class _NativeReadbackExchange:
    def __init__(
        self,
        channel: socket.socket,
        credentials: tuple[int, int, int],
        deadline_ns: int | None,
        cancelled: Event,
        agent_pidfd: int | None = None,
        *,
        max_frame_bytes: int = _MAX_FRAME_BYTES,
    ) -> None:
        self._channel = channel
        self._credentials = credentials
        self._deadline_ns = deadline_ns
        self._cancelled = cancelled
        self._agent_pidfd = agent_pidfd
        self._max_frame_bytes = max_frame_bytes
        self._buffer = bytearray()

    def _remaining(self) -> int:
        if self._deadline_ns is None:
            if self._cancelled.is_set():
                _readback_error()
            return 50
        remaining_ns = self._deadline_ns - monotonic_ns()
        if self._cancelled.is_set():
            _readback_error()
        if remaining_ns <= 0:
            raise NativeCodexReadbackError("native_codex_readback_unconfirmed", stage="native_codex_readback_deadline")
        return min(50, (remaining_ns + 999_999) // 1_000_000)

    def _wait(self, event: int) -> None:
        poller = select.poll()
        poller.register(self._channel, event)
        if self._agent_pidfd is not None:
            poller.register(self._agent_pidfd, select.POLLIN)
        while True:
            ready = dict(poller.poll(self._remaining()))
            self._remaining()
            if ready:
                flags = ready.get(self._channel.fileno(), 0)
                if self._agent_pidfd in ready or not flags & event or flags & (select.POLLERR | select.POLLNVAL):
                    _readback_error()
                return

    def send(self, message: dict[str, object]) -> None:
        self.send_bytes(json.dumps(message, separators=(",", ":")).encode() + b"\n")

    def send_authorized(
        self,
        message: dict[str, object],
        authorize: Callable[[], AbstractContextManager[None]],
    ) -> None:
        data = _authorized_frame(message, max_frame_bytes=self._max_frame_bytes)
        self._wait(select.POLLOUT)
        with authorize():
            try:
                self._remaining()
            except NativeCodexReadbackError:
                raise NativeCodexReadbackError(
                    "native_codex_readback_unconfirmed", stage="native_codex_authorized_send_not_attempted",
                ) from None
            sent = self._channel.send(data, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
            if sent != len(data):
                _readback_error()

    def send_bytes(
        self, data: bytes, *,
        authorize: Callable[[], AbstractContextManager[None]] = nullcontext,
    ) -> None:
        pending = memoryview(data)
        while pending:
            self._wait(select.POLLOUT)
            with authorize():
                self._remaining()
                try:
                    count = self._channel.send(
                        pending, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
                    )
                except BlockingIOError:
                    continue
            if count <= 0:
                _readback_error()
            pending = pending[count:]

    def receive(self, limit: int) -> bytes:
        while True:
            self._wait(select.POLLIN)
            try:
                data = receive_credentialed_bytes(
                    self._channel, self._credentials, limit, flags=socket.MSG_DONTWAIT,
                )
            except BlockingIOError:
                continue
            if not data:
                _readback_error()
            return data

    def _line(self) -> bytes:
        while True:
            self._remaining()
            split = self._buffer.find(10)
            if split >= 0:
                line = bytes(self._buffer[:split])
                del self._buffer[: split + 1]
                return line
            if len(self._buffer) >= self._max_frame_bytes:
                _readback_error()
            self._buffer.extend(
                self.receive(min(16384, self._max_frame_bytes - len(self._buffer)))
            )

    def message(self) -> dict[str, object]:
        message = json.loads(
            self._line(), object_pairs_hook=_object, parse_constant=_invalid_constant
        )
        if type(message) is not dict or message.get("jsonrpc", "2.0") != "2.0":
            _readback_error()
        return message

    def response(
        self, request_id: str, *, pending: list[dict[str, object]] | None = None,
        check_deadline_after: bool = True,
    ) -> dict[str, object]:
        for _ in range(_MAX_NOTIFICATIONS + 1):
            message = self.message()
            if "id" not in message and type(message.get("method")) is str:
                if pending is not None:
                    if len(pending) >= _MAX_NOTIFICATIONS:
                        _readback_error()
                    pending.append(message)
                continue
            if (
                type(message.get("id")) is not str
                or message["id"] != request_id
                or "error" in message
                or "method" in message
                or type(message.get("result")) is not dict
            ):
                _readback_error()
            if check_deadline_after:
                self._remaining()
            return message["result"]
        _readback_error()

    def start_turn(
        self,
        thread_id: str,
        selection: AgentStartCodexSelection,
        text: str,
        authorize: Callable[[], AbstractContextManager[None]],
        *,
        worker_executor_workspace: str | None = None,
    ) -> str:
        request_id = token_hex(16)
        self.send_authorized(
            _turn_request(request_id, thread_id, selection, text, worker_executor_workspace=worker_executor_workspace),
            authorize,
        )
        return request_id


@contextmanager
def _lease_exchange(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    deadline_ns: int | None,
    cancelled: Event,
    *,
    agent_pidfd: int | None = None,
) -> Iterator[_NativeReadbackExchange]:
    if (
        type(channel) is not socket.socket
        or channel.family != socket.AF_UNIX
        or channel.type != socket.SOCK_STREAM
        or channel.get_inheritable()
        or type(credentials) is not tuple
        or len(credentials) != 3
        or type(credentials[0]) is not int
        or not 1 <= credentials[0] < 2**31
        or any(
            type(value) is not int or not 1 <= value < 2**32 - 1
            for value in credentials[1:]
        )
        or (deadline_ns is not None and type(deadline_ns) is not int)
        or type(cancelled) is not Event
        or channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size)
        != _CREDENTIALS.pack(*credentials)
    ):
        _readback_error()
    exchange = _NativeReadbackExchange(channel, credentials, deadline_ns, cancelled, agent_pidfd)
    previous = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
    previous_timeout = channel.gettimeout()
    try:
        # A positive Python socket timeout adds a userspace poll even when
        # send() has MSG_DONTWAIT. The exclusive lease owns polling here.
        channel.setblocking(False)
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        yield exchange
    finally:
        try:
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, previous)
        finally:
            channel.settimeout(previous_timeout)


def _initialize(
    exchange: _NativeReadbackExchange, *, experimental: bool = False
) -> None:
    request_id = token_hex(16)
    params = {"clientInfo": {"name": "the-hive", "version": "2"}}
    if experimental:
        params["capabilities"] = {"experimentalApi": True}
    exchange.send({"id": request_id, "method": "initialize", "params": params})
    exchange.response(request_id)
    exchange.send({"method": "initialized"})


def proof_readback(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
    principal_id: str | None = None,
) -> NativeCodexReadback:
    """Check one ephemeral thread without issuing a model turn.

    The Root owner retains its live AgentStart PIDFD and authenticated socket
    lease throughout the exchange. This function never owns the stream.
    """
    try:
        selection = validate_agent_start_codex_selection(selected, principal_id=principal_id)
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            _initialize(exchange)
            request_id = token_hex(16)
            exchange.send(
                {
                    "id": request_id,
                    "method": "thread/start",
                    "params": {"cwd": workspace, "ephemeral": True},
                }
            )
            response = exchange.response(request_id)
            thread = response.get("thread")
            if (
                response.get("model") != selection.model
                or response.get("reasoningEffort") != selection.reasoning
                or type(thread) is not dict
                or thread.get("ephemeral") is not True
            ):
                _readback_error()
            return NativeCodexReadback(selection.model, selection.reasoning, True)
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError("native_codex_readback_unconfirmed") from None


def _require_visible_model(exchange: _NativeReadbackExchange, model: str) -> None:
    params: dict[str, object] = {
        "limit": 20,
        "includeHidden": False,
        "modelProvider": "openai",
    }
    seen_cursors = set()
    for _page in range(3):
        request_id = token_hex(16)
        exchange.send({"id": request_id, "method": "model/list", "params": params})
        listed = exchange.response(request_id)
        data = listed.get("data")
        if type(data) is not list:
            _readback_error()
        if any(
            type(item) is dict
            and item.get("model") == model
            and item.get("hidden") is False
            for item in data
        ):
            return
        cursor = listed.get("nextCursor")
        if (
            type(cursor) is not str
            or not 1 <= len(cursor) <= 1024
            or cursor in seen_cursors
        ):
            break
        seen_cursors.add(cursor)
        params["cursor"] = cursor
    _readback_error()


def _canary_thread_parameters(
    selection: AgentStartCodexSelection, workspace: str
) -> dict[str, object]:
    return {
        "cwd": workspace,
        "model": selection.model,
        "modelProvider": "openai",
        "approvalPolicy": "never",
        "sandbox": "read-only",
        "config": {
            "features.apps": False,
            "features.hooks": False,
            "features.plugins": False,
            "features.shell_tool": False,
            "mcp_servers": {},
            "web_search": "disabled",
        },
    }


def _persistent_thread_id(
    response: dict[str, object], selection: AgentStartCodexSelection, workspace: str,
) -> str:
    thread = response.get("thread")
    thread_id = thread.get("id") if type(thread) is dict else None
    if (
        type(thread_id) is not str
        or not 1 <= len(thread_id) <= _MAX_THREAD_ID_CHARS
        or thread.get("ephemeral") is not False
        or response.get("model") != selection.model
        or response.get("modelProvider") != "openai"
        or response.get("reasoningEffort") != selection.reasoning
        or response.get("cwd") != workspace
    ):
        _readback_error()
    return thread_id


@dataclass(frozen=True, slots=True)
class NativeWorkerWorkspace:
    """Worktree and write roots already pinned by the assignment owner."""

    path: str
    write_roots: tuple[tuple[str, int, int, str], ...]
    source: Path
    source_identity: tuple[int, int]
    source_fd: int | None = None
    write_root_fds: tuple[int, ...] | None = None

    @contextmanager
    def lease_writable_roots(self, descriptor: int) -> Iterator[tuple[int, ...]]:
        """Pin the approved nodes from the verified writable side of the project mount."""
        if type(descriptor) is not int or descriptor <= 2:
            _readback_error()
        with _lease_worker_workspace_roots(self, descriptor) as observed:
            yield tuple(fd for _root, fd in observed)

    @classmethod
    def from_project_view(
        cls, lease: UseLease, plan: tuple[WorkerProjectPermission, ...], mcs_pair: str, descriptor: int,
    ) -> "NativeWorkerWorkspace":
        """Recover the approved write roots from the applied plan and the mounted inodes."""
        label, file_label = worker_project_write_labels(mcs_pair)
        writable = {entry.path: entry.identity for entry in plan if entry.label in (label, file_label)}
        roots = tuple(
            path.as_posix() for path in writable if not any(parent in writable for parent in path.parents)
        )
        if "." in roots:
            raise NativeBindingError("native_worker_project_assignment_unbound")
        source = lease.binding.canonical_source_path
        project = (lease.binding.device, lease.binding.inode)
        opened = resolve_native_write_roots(
            source, roots, project_fd=descriptor, project_identity=project, require_same_mount=True,
            expected_label=label, expected_file_label=file_label,
        )
        write_roots = []
        workspace = Path(WORKER_WORKSPACE_PATH)
        for path, device, inode, kind in opened:
            relative = Path(path).relative_to(source)
            if writable.get(relative) != (device, inode):
                raise NativeBindingError("native_worker_project_assignment_unbound")
            write_roots.append((str(workspace / relative), device, inode, kind))
        result = cls(str(workspace), tuple(write_roots), source, project)
        _worker_thread_permissions(result, lease.principal_id)
        return result

    def permission_plan(self, broker_gid: int, mcs_pair: str) -> tuple[WorkerProjectPermission, ...]:
        """Snapshot metadata on the borrowed project before any owner mutation."""
        descriptor = self.source_fd
        if type(descriptor) is not int or descriptor <= 2:
            raise NativeBindingError("native_worker_project_assignment_unbound")
        _require_worker_workspace_identity(self)
        project = Path(self.path)
        relative = tuple(
            (Path(path).relative_to(project).as_posix(), device, inode, kind)
            for path, device, inode, kind in self.write_roots
        )
        return plan_worker_project_permissions(descriptor, relative, broker_gid, mcs_pair)

    def persist_permissions(
        self, location: StorageLocation, lease: UseLease, broker_gid: int, mcs_pair: str,
    ) -> WorkerPermissionReceipt:
        if (
            lease.binding.canonical_source_path != self.source
            or self.source_identity != (lease.binding.device, lease.binding.inode)
        ):
            raise NativeBindingError("native_worker_project_assignment_unbound")
        original = existing_worker_permission_receipt(location, lease, mcs_pair, broker_gid)
        if original is not None:
            return original
        return persist_worker_permission_plan(location, lease, mcs_pair, self.permission_plan(broker_gid, mcs_pair))

    @classmethod
    @contextmanager
    def lease_granted_project_view(
        cls, lifecycle: WorktreeLifecycleStore, lease: UseLease,
        scope_store: HeadlessWriteScopeStore, scope: ScopeBinding, *,
        coordinator: DynamicWorkerPreStartPortV1, start: PreStartReceiptV1,
        location: StorageLocation, mcs_pair: str,
    ) -> Iterator[tuple[DirectoryIdentity, "NativeWorkerWorkspace", bytes]]:
        """Apply the durable permissions only while the registry grants this Worker start."""
        if (
            type(coordinator) is not DynamicWorkerPreStartPortV1
            or type(lease) is not UseLease
            or coordinator.principal_id != lease.principal_id
        ):
            raise NativeBindingError("native_worker_project_assignment_unbound")
        with cls.lease_project_view(lifecycle, lease, scope_store, scope) as (identity, workspace):
            receipt = coordinator.granted_project_permissions(start)
            if type(receipt) is not WorkerPermissionReceipt or workspace.source_fd is None:
                raise NativeBindingError("native_worker_project_assignment_unbound")
            raw = apply_worker_permission_receipt(location, lease, mcs_pair, receipt, workspace.source_fd)
            if coordinator.granted_project_permissions(start) != receipt:
                raise NativeBindingError("native_worker_project_assignment_unbound")
            yield identity, workspace, raw

    @classmethod
    @contextmanager
    def lease_project_view(
        cls, lifecycle: WorktreeLifecycleStore, lease: UseLease,
        scope_store: HeadlessWriteScopeStore, scope: ScopeBinding, *, owner_pidfd: int | None = None,
    ) -> Iterator[tuple[DirectoryIdentity, "NativeWorkerWorkspace"]]:
        """Join the two existing project owners while preparing a single Worker bind."""
        if (
            type(lease) is not UseLease
            or type(scope) is not ScopeBinding
            or _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(lease.principal_id) is None
            or scope.agent_id != lease.principal_id
            or scope.assignment_id != lease.assignment_id
            or scope.worktree_path != lease.binding.canonical_source_path
            or (scope.worktree_device, scope.worktree_inode) != (lease.binding.device, lease.binding.inode)
            or scope.common_git_dir != lease.binding.git_common_directory
        ):
            raise NativeBindingError("native_worker_project_assignment_unbound")
        source = lease.binding.canonical_source_path
        project_identity = (lease.binding.device, lease.binding.inode)
        paths = tuple(name for name, _ in scope.declared_write_paths)
        workspace = Path(WORKER_WORKSPACE_PATH)
        with scope_store.producer_guard(scope), lifecycle.lease_worker_source(lease, owner_pidfd=owner_pidfd) as descriptor:
            roots = resolve_native_write_roots(
                source, paths, project_fd=descriptor, project_identity=project_identity, require_same_mount=True,
            )
            kinds = tuple(kind for _, _, _, kind in roots)
            if kinds != tuple("directory" if directory else "file" for _, directory in scope.declared_write_paths):
                raise NativeBindingError("native_worker_project_write_type_changed")
            write_roots = tuple(
                (str(workspace / Path(path).relative_to(source)), device, inode, kind)
                for path, device, inode, kind in roots
            )
            worker = cls(str(workspace), write_roots, source, project_identity, source_fd=descriptor)
            _worker_thread_permissions(worker, lease.principal_id)
            info = os.fstat(descriptor)
            yield DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode), worker


def _worker_thread_permissions(
    workspace: NativeWorkerWorkspace, agent_id: str,
) -> dict[str, object]:
    if (
        type(workspace) is not NativeWorkerWorkspace
        or type(agent_id) is not str
        or not _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(agent_id)
        or type(workspace.path) is not str
        or not 1 < len(workspace.path) <= 4096
        or not workspace.path.isprintable()
    ):
        _readback_error()
    project = PurePosixPath(workspace.path)
    if (
        not project.is_absolute() or workspace.path.startswith("//")
        or ".." in project.parts or project.as_posix() != workspace.path
    ):
        _readback_error()
    filesystem = native_write_filesystem(workspace.write_roots)
    if any(
        not PurePosixPath(root).is_relative_to(project) or any(char in root for char in "*?[]")
        for root in filesystem
    ):
        _readback_error()
    return {
        "approvalPolicy": "never",
        "permissions": NATIVE_WRITE_PERMISSION_PROFILE,
        "runtimeWorkspaceRoots": [workspace.path],
        "config": {
            # Codex rebuilds the retained config for ChatGPT workspace routing.
            # That rebuild does not carry the thread/start permission selector.
            "default_permissions": NATIVE_WRITE_PERMISSION_BASE,
            "features.use_legacy_landlock": False,
            "permissions": {
                NATIVE_WRITE_PERMISSION_PROFILE: {
                    "extends": NATIVE_WRITE_PERMISSION_BASE,
                    "filesystem": filesystem,
                },
            },
        },
    }


def _require_worker_thread_permissions(
    response: dict[str, object], workspace: NativeWorkerWorkspace,
    *, defer_worker_executor: bool = False,
) -> None:
    profile = response.get("activePermissionProfile")
    sandbox = response.get("sandbox")
    if (
        profile != {"id": NATIVE_WRITE_PERMISSION_PROFILE, "extends": NATIVE_WRITE_PERMISSION_BASE}
        or response.get("approvalPolicy") != "never"
        or response.get("runtimeWorkspaceRoots") != ([] if defer_worker_executor else [workspace.path])
        or type(sandbox) is not dict
        or sandbox.get("type") != "workspaceWrite"
        or sandbox.get("networkAccess") is not False
        or sandbox.get("excludeSlashTmp") is not True
        or sandbox.get("excludeTmpdirEnvVar") is not True
    ):
        _readback_error()
    reported = sandbox.get("writableRoots")
    expected = [entry[0] for entry in workspace.write_roots]
    if (
        type(reported) is not list
        or any(type(root) is not str for root in reported)
        or sorted(reported) != sorted(expected)
    ):
        _readback_error()


@contextmanager
def _lease_worker_workspace_roots(
    workspace: NativeWorkerWorkspace, descriptor: int | None,
) -> Iterator[tuple[tuple[tuple[str, int, int, str], int], ...]]:
    project = PurePosixPath(workspace.path)
    if (
        not isinstance(workspace.source, Path)
        or not workspace.source.is_absolute()
        or type(workspace.source_identity) is not tuple
        or len(workspace.source_identity) != 2
        or any(type(value) is not int for value in workspace.source_identity)
        or workspace.source_identity[0] < 0
        or workspace.source_identity[1] <= 0
        or (descriptor is not None and (type(descriptor) is not int or descriptor <= 2))
    ):
        _readback_error()
    relative_paths = tuple(
        PurePosixPath(path).relative_to(project).as_posix()
        for path, _device, _inode, _kind in workspace.write_roots
    )
    with lease_native_write_roots(
        workspace.source, relative_paths, project_identity=workspace.source_identity,
        project_fd=descriptor, require_same_mount=True,
    ) as observed:
        if tuple(root[1:] for root, _fd in observed) != tuple(entry[1:] for entry in workspace.write_roots):
            _readback_error()
        yield observed


def _require_worker_workspace_identity(workspace: NativeWorkerWorkspace) -> None:
    with _lease_worker_workspace_roots(workspace, workspace.source_fd):
        if workspace.write_root_fds is None:
            return
        if len(workspace.write_root_fds) != len(workspace.write_roots):
            _readback_error()
        for descriptor, (_path, device, inode, kind) in zip(
            workspace.write_root_fds, workspace.write_roots, strict=True,
        ):
            expected_type = stat.S_IFDIR if kind == "directory" else stat.S_IFREG
            info = os.fstat(descriptor)
            if (
                (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)) != (device, inode, expected_type)
                or (kind == "file" and info.st_nlink != 1)
            ):
                _readback_error()


def _managed_role_parameters(
    selection: AgentStartCodexSelection,
    workspace: str,
    *,
    review_workspace: bool,
    worker_workspace: NativeWorkerWorkspace | None,
    resume_thread_id: str | None,
    teamlead_worker_orders: bool,
) -> dict[str, object]:
    if review_workspace:
        if resume_thread_id is not None or worker_workspace is not None or teamlead_worker_orders:
            _readback_error()
        return _canary_thread_parameters(selection, workspace)
    if teamlead_worker_orders:
        if worker_workspace is not None:
            _readback_error()
        from the_hive.fleet_worker_order_ingress import (
            WORKER_ANSWER_MCP_TOOL,
            WORKER_ORDER_MCP_NAME,
            WORKER_ORDER_MCP_TOOL,
            WORKER_ORDER_REPLY_RESERVE_SECONDS,
            WORKER_ORDER_TIMEOUT_SECONDS,
        )

        timeout = WORKER_ORDER_TIMEOUT_SECONDS + WORKER_ORDER_REPLY_RESERVE_SECONDS
        return {"config": {
            f"mcp_servers.{WORKER_ORDER_MCP_NAME}": {
                "command": "/usr/libexec/the-hive-agent-launcher",
                "args": ["worker-order-mcp"],
                "tool_timeout_sec": timeout,
                "tools": {
                    WORKER_ORDER_MCP_TOOL: {"approval_mode": "approve"},
                    WORKER_ANSWER_MCP_TOOL: {"approval_mode": "approve"},
                },
            },
        }}
    return {}


def start_managed_thread(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    agent_id: str,
    resume_thread_id: str | None = None,
    review_workspace: bool = False,
    worker_workspace: NativeWorkerWorkspace | None = None,
    teamlead_worker_orders: bool = False,
    defer_worker_executor: bool = False,
    deadline_ns: int,
    cancelled: Event,
    authorize: Callable[[], AbstractContextManager[None]],
) -> NativeCodexManagedThread:
    """Create the declared persistent thread and leave its transport live."""
    try:
        if defer_worker_executor and (worker_workspace is None or resume_thread_id is not None):
            _readback_error()
        selection = validate_agent_start_codex_selection(
            selected, principal_id=None if review_workspace else agent_id,
        )
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        if review_workspace:
            workspace = REVIEW_WORKSPACE_PATH
        role_parameters = _managed_role_parameters(
            selection, workspace, review_workspace=review_workspace, worker_workspace=worker_workspace,
            resume_thread_id=resume_thread_id, teamlead_worker_orders=teamlead_worker_orders,
        )
        worker_permissions = {}
        authorize_send = authorize
        if worker_workspace is not None:
            worker_permissions = _worker_thread_permissions(worker_workspace, agent_id)
            if defer_worker_executor:
                # The Worker thread can be registered before the Worktree
                # runtime bind. No local or remote executor is selected yet.
                worker_permissions["environments"] = []
            _require_worker_workspace_identity(worker_workspace)
            workspace = worker_workspace.path

            @contextmanager
            def authorize_worker():
                with authorize():
                    _require_worker_workspace_identity(worker_workspace)
                    yield

            authorize_send = authorize_worker
        if teamlead_worker_orders:
            # App Server notifications can arrive between thread creation and the first order.
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            _initialize(exchange, experimental=True)
            ticket = token_hex(16)
            parameters: dict[str, object] = {
                "cwd": workspace,
                "model": selection.model,
                "modelProvider": "openai",
                **role_parameters,
                **worker_permissions,
            }
            if resume_thread_id is None:
                method = "thread/start"
                parameters.update({"ephemeral": False, "allowProviderModelFallback": False})
            else:
                with authorize_send():
                    _require_visible_model(exchange, selection.model)
                method = "thread/resume"
                parameters.update({"threadId": resume_thread_id, "excludeTurns": True})
            exchange.send_authorized(
                {"id": ticket, "method": method, "params": parameters},
                authorize_send,
            )
            notifications: list[dict[str, object]] = []
            response = exchange.response(ticket, pending=notifications)
            thread_id = _persistent_thread_id(response, selection, workspace)
            if worker_workspace is not None:
                _require_worker_thread_permissions(
                    response, worker_workspace, defer_worker_executor=defer_worker_executor,
                )
            if resume_thread_id is None:
                # Naming materializes the deferred rollout without a model turn.
                name_ticket = token_hex(16)
                exchange.send_authorized(
                    {
                        "id": name_ticket,
                        "method": "thread/name/set",
                        "params": {"threadId": thread_id, "name": f"Hive {agent_id}"},
                    },
                    authorize_send,
                )
                exchange.response(name_ticket, pending=notifications)
            elif thread_id != resume_thread_id:
                _readback_error()
            return NativeCodexManagedThread(
                thread_id, selection, tuple(notifications), bytes(exchange._buffer), review_workspace,
                teamlead_worker_orders,
                worker_executor_workspace=workspace if defer_worker_executor else None,
            )
    except (OSError, ValueError, NativeBindingError, RecursionError, struct.error):
        raise NativeCodexReadbackError("native_codex_managed_thread_unconfirmed") from None


def _require_teamlead_worker_order_tool(
    exchange: _NativeReadbackExchange, thread: NativeCodexManagedThread, notifications: list[dict[str, object]],
    tool: str,
) -> NativeCodexManagedThread:
    from the_hive.fleet_worker_order_ingress import WORKER_ORDER_MCP_NAME

    ticket = thread.pending_worker_tool_status
    sent = ticket is not None
    try:
        if ticket is None:
            ticket = token_hex(16)
            exchange.send_authorized({
                "id": ticket, "method": "mcpServerStatus/list",
                "params": {"threadId": thread.thread_id, "serverName": WORKER_ORDER_MCP_NAME, "limit": 1},
            }, nullcontext)
            sent = True
        data = exchange.response(ticket, pending=notifications, check_deadline_after=False).get("data")
    except (OSError, ValueError, RecursionError, struct.error) as error:
        stage = error.stage if isinstance(error, NativeCodexReadbackError) else None
        if stage == "native_codex_readback_deadline" and sent:
            retained = replace(
                thread, pending_worker_tool_status=ticket,
                notifications=tuple(notifications), buffered=bytes(exchange._buffer),
            )
            raise NativeCodexReadbackError(
                "native_codex_worker_tool_status_pending", stage="native_codex_worker_tool_status_pending", thread=retained,
            ) from None
        if not sent and stage in {"native_codex_readback_deadline", "native_codex_authorized_send_not_attempted"}:
            raise NativeCodexReadbackError(
                "native_codex_worker_tool_status_not_sent", stage="native_codex_worker_tool_status_not_sent", thread=thread,
            ) from None
        raise NativeCodexReadbackError(
            "native_codex_worker_tool_stream_unconfirmed", stage="native_codex_worker_tool_stream_unconfirmed",
        ) from None
    retained = replace(
        thread, pending_worker_tool_status=None,
        notifications=tuple(notifications), buffered=bytes(exchange._buffer),
    )
    if type(data) is list and len(data) == 1 and type(data[0]) is dict:
        server = data[0]
        tools = server.get("tools")
        if (
            server.get("name") == WORKER_ORDER_MCP_NAME
            and server.get("toolsError") is None
            and type(tools) is dict
            and tool in tools
        ):
            return retained
    raise NativeCodexReadbackError(
        "native_codex_worker_tool_unavailable", stage="native_codex_worker_tool_unavailable", thread=retained,
    )


def _submit_managed_turn(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    thread: NativeCodexManagedThread,
    task: str,
    *,
    deadline_ns: int,
    cancelled: Event,
    authorize: Callable[[], AbstractContextManager[None]],
    agent_pidfd: int | None = None,
    worker_order_tool: str | None = None,
    worker_executor_workspace: str | None = None,
) -> NativeCodexReviewTurn:
    """Submit one turn to the confirmed review thread on its retained channel."""
    ready_thread = None
    authorized = False

    @contextmanager
    def authorize_send():
        nonlocal authorized
        with authorize():
            authorized = True
            yield

    try:
        # Preserve peer credentials on bytes arriving between the submit and collect leases.
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled, agent_pidfd=agent_pidfd) as exchange:
            exchange._buffer.extend(thread.buffered)
            notifications = list(thread.notifications) if worker_order_tool is not None else []
            if worker_order_tool is not None:
                ready_thread = _require_teamlead_worker_order_tool(exchange, thread, notifications, worker_order_tool)
            if worker_executor_workspace is not None:
                probe = token_hex(16)
                exchange.send_authorized(
                    {"id": probe, "method": "environment/info", "params": {
                        "environmentId": WORKER_EXECUTOR_ENVIRONMENT_ID,
                    }},
                    authorize,
                )
                bound = exchange.response(probe, pending=notifications)
                if bound.get("cwd") != Path(worker_executor_workspace).as_uri():
                    _readback_error()
            ticket = exchange.start_turn(
                thread.thread_id, thread.selection, task, authorize_send,
                worker_executor_workspace=worker_executor_workspace,
            )
            turn = exchange.response(ticket, pending=notifications).get("turn")
            turn_id = turn.get("id") if type(turn) is dict else None
            if (
                type(turn_id) is not str
                or not 1 <= len(turn_id) <= 128
                or turn.get("status") not in {"inProgress", "completed"}
            ):
                _readback_error()
            return NativeCodexReviewTurn(turn_id, tuple(notifications), bytes(exchange._buffer))
    except (OSError, ValueError, RecursionError, struct.error) as error:
        stage = error.stage if isinstance(error, NativeCodexReadbackError) else None
        retained = error.thread if isinstance(error, NativeCodexReadbackError) else None
        if ready_thread is not None and (not authorized or stage == "native_codex_authorized_send_not_attempted"):
            retained = ready_thread
        raise NativeCodexReadbackError(
            "native_codex_turn_submission_unconfirmed", stage=stage, thread=retained,
        ) from None


def submit_managed_review_turn(channel, credentials, thread, task, *, deadline_ns, cancelled, authorize):
    if type(thread) is not NativeCodexManagedThread or thread.review_workspace is not True:
        raise NativeCodexReadbackError("native_codex_review_submission_unconfirmed")
    try:
        return _submit_managed_turn(
            channel, credentials, thread, task, deadline_ns=deadline_ns, cancelled=cancelled, authorize=authorize,
        )
    except NativeCodexReadbackError as error:
        raise NativeCodexReadbackError("native_codex_review_submission_unconfirmed", stage=error.stage) from None


def submit_managed_worker_turn(channel, credentials, thread, task, *, deadline_ns, cancelled, authorize):
    if type(thread) is not NativeCodexManagedThread or thread.review_workspace:
        _readback_error()
    return _submit_managed_turn(
        channel, credentials, thread, task, deadline_ns=deadline_ns, cancelled=cancelled, authorize=authorize,
        worker_executor_workspace=thread.worker_executor_workspace,
    )


def submit_managed_teamlead_order(
    channel, credentials, thread, order, *, deadline_ns, cancelled, authorize, agent_pidfd=None, answer_only=False,
):
    """Deliver one existing WorkPackage without accepting free-form instructions."""
    from the_hive.fleet_worker_order_ingress import WORKER_ANSWER_MCP_TOOL, WORKER_ORDER_MCP_TOOL
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder

    if type(thread) is not NativeCodexManagedThread or not thread.teamlead_worker_orders or type(order) is not TeamleadWorkerOrder:
        _readback_error()
    task = (
        "Übernimm dieses zugewiesene WorkPackage. "
        "Die Bestätigung meldet den Start. Frage das Ergebnis bei Bedarf nach Abschluss "
        "mit mcp__the_hive_worker_order.read_worker_answer und denselben Feldern ab. "
        "Rufe das direkte Werkzeug mcp__the_hive_worker_order.submit_worker_order mit diesen Feldern auf: "
    )
    if answer_only:
        task = (
            "Lies ausschließlich das Ergebnis dieses abgeschlossenen WorkPackages "
            "mit mcp__the_hive_worker_order.read_worker_answer und diesen Feldern. "
            "Melde das Ergebnis. Starte keinen Worker und reiche den Auftrag nicht erneut ein: "
        )
    task += order.encode().decode("utf-8")
    return _submit_managed_turn(
        channel, credentials, thread, task, deadline_ns=deadline_ns, cancelled=cancelled,
        authorize=authorize, agent_pidfd=agent_pidfd,
        worker_order_tool=WORKER_ANSWER_MCP_TOOL if answer_only else WORKER_ORDER_MCP_TOOL,
    )


@dataclass(slots=True, repr=False)
class _WorkerAnswerCapture:
    final: str | None = None
    unclassified: str | None = None
    ambiguous: bool = False

    def observe(self, item: object) -> None:
        if type(item) is not dict or item.get("type") != "agentMessage":
            return
        phase, answer = item.get("phase"), item.get("text")
        if type(answer) is not str or not answer.strip():
            return
        if phase == "final_answer":
            self.ambiguous |= self.final is not None
            self.final = answer
        elif phase is None:
            self.unclassified = answer

    def publish(self, status: str, receiver: Callable[[str], None]) -> None:
        answer = self.final if self.final is not None else self.unclassified
        if status == "completed" and not self.ambiguous and answer is not None:
            receiver(answer)


def wait_managed_worker_turn(
    channel, credentials, thread_id, accepted, *, cancelled, agent_pidfd=None,
    on_completed_answer: Callable[[str], None] | None = None,
):
    """Wait for this turn's terminal event while the broker still owns the channel."""
    with _lease_exchange(channel, credentials, None, cancelled, agent_pidfd=agent_pidfd) as exchange:
        exchange._buffer.extend(accepted.buffered)
        pending = iter(accepted.notifications)
        answer = _WorkerAnswerCapture()
        while True:
            event = next(pending, None)
            if event is None:
                event = exchange.message()
            method, params = event.get("method"), event.get("params")
            if "id" in event or type(method) is not str or type(params) is not dict:
                _readback_error()
            if params.get("threadId") != thread_id:
                continue
            if method == "model/rerouted":
                _readback_error()
            if method == "turn/completed":
                turn = params.get("turn")
                if type(turn) is not dict or turn.get("id") != accepted.turn_id:
                    _readback_error()
                if turn.get("status") not in {"completed", "failed", "interrupted"}:
                    _readback_error()
                if on_completed_answer is not None:
                    answer.publish(turn["status"], on_completed_answer)
                return tuple(pending), bytes(exchange._buffer)
            if on_completed_answer is not None and method == "item/completed" and params.get("turnId") == accepted.turn_id:
                answer.observe(params.get("item"))


def read_managed_review_result(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    thread_id: str,
    accepted: NativeCodexReviewTurn,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> str:
    """Collect the correlated terminal text within the owner's runtime limit."""
    try:
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            exchange._buffer.extend(accepted.buffered)
            final = None
            last_unclassified = None
            pending = iter(accepted.notifications)
            while True:
                event = next(pending, None)
                if event is None:
                    event = exchange.message()
                kind, params = event.get("method"), event.get("params")
                if "id" in event or type(kind) is not str or type(params) is not dict:
                    _readback_error()
                if params.get("threadId") != thread_id:
                    continue
                if kind in {"error", "model/rerouted"}:
                    _readback_error()
                if kind == "turn/completed":
                    turn = params.get("turn")
                    text = final if final is not None else last_unclassified
                    if (
                        type(turn) is not dict
                        or turn.get("id") != accepted.turn_id
                        or turn.get("status") != "completed"
                        or text is None
                    ):
                        _readback_error()
                    return text
                if kind != "item/completed" or params.get("turnId") != accepted.turn_id:
                    continue
                item = params.get("item")
                if type(item) is not dict or item.get("type") not in {"userMessage", "agentMessage", "reasoning", "plan"}:
                    _readback_error()
                if item["type"] != "agentMessage":
                    continue
                phase, text = item.get("phase"), item.get("text")
                if type(text) is not str or not text.strip():
                    _readback_error()
                if phase == "final_answer":
                    if final is not None:
                        _readback_error()
                    final = text
                elif phase is None:
                    last_unclassified = text
    except (OSError, ValueError, RecursionError, struct.error):
        stage = (
            "native_codex_review_result_deadline_reached"
            if not cancelled.is_set() and monotonic_ns() >= deadline_ns
            else None
        )
        raise NativeCodexReadbackError(
            "native_codex_review_result_unconfirmed", stage=stage,
        ) from None


def _run_fixed_canary_turn(
    exchange: _NativeReadbackExchange,
    thread_id: str,
    selected: AgentStartCodexSelection,
    authorize_turn: Callable[[], AbstractContextManager[None]],
) -> None:
    challenge = "HIVE_READY_" + token_hex(8)
    try:
        request_id = exchange.start_turn(
            thread_id, selected, f"Reply with exactly {challenge}. Do not use any tools.",
            authorize_turn,
        )
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError(
            "native_codex_canary_turn_unconfirmed", stage="canary_turn_submit"
        ) from None
    try:
        pending: list[dict[str, object]] = []
        reply = exchange.response(request_id, pending=pending).get("turn")
        turn_id = reply.get("id") if type(reply) is dict else None
        if type(turn_id) is not str or not 1 <= len(turn_id) <= 128:
            _readback_error()
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError(
            "native_codex_canary_turn_unconfirmed", stage="canary_turn_reply"
        ) from None
    started = matched = meter_visible = False
    for event in chain(
        pending, (exchange.message() for _ in range(_MAX_CANARY_EVENTS))
    ):
        method, params = event.get("method"), event.get("params")
        if "id" in event or type(method) is not str or type(params) is not dict:
            _readback_error()
        if method == "account/rateLimits/updated" and started:
            limits = params.get("rateLimits")
            if type(limits) is dict and limits.get("limitId") == "codex":
                if limits.get("rateLimitReachedType") not in (None, False):
                    _readback_error()
                for name in ("primary", "secondary"):
                    window = limits.get(name)
                    percent = (
                        window.get("usedPercent") if type(window) is dict else None
                    )
                    if type(percent) in (float, int) and 0 <= percent <= 100:
                        if percent == 100:
                            _readback_error()
                        meter_visible = True
        if params.get("threadId") != thread_id:
            continue
        if method in {"turn/started", "turn/completed"}:
            turn = params.get("turn")
            if type(turn) is not dict or turn.get("id") != turn_id:
                _readback_error()
            if method == "turn/started":
                if started:
                    _readback_error()
                started = True
                continue
            if (
                started
                and matched
                and meter_visible
                and turn.get("status") == "completed"
            ):
                exchange._remaining()
                return
            _readback_error()
        if params.get("turnId") != turn_id:
            continue
        if method in {"model/rerouted", "error"}:
            _readback_error()
        if method in {"item/started", "item/completed"}:
            item = params.get("item")
            if type(item) is not dict or item.get("type") not in {
                "userMessage",
                "agentMessage",
                "reasoning",
                "plan",
            }:
                _readback_error()
            if method == "item/completed" and item["type"] == "agentMessage":
                if not started or matched or item.get("text") != challenge:
                    _readback_error()
                matched = True
    _readback_error()


def proof_canary_model_turn(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    selected: AgentStartCodexSelection,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
    authorize_turn: Callable[[], AbstractContextManager[None]],
) -> NativeCodexCanaryProof:
    """Use once on the privately authorized v1 agent after systemd readiness."""
    stage = "canary_prepare"
    try:
        selection = validate_agent_start_codex_selection(selected)
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        if selection.reasoning != "low":
            _readback_error()
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            stage = "canary_initialize"
            _initialize(exchange, experimental=True)
            stage = "canary_model_list"
            catalog_observed_at = datetime.now(UTC)
            _require_visible_model(exchange, selection.model)
            stage = "canary_thread_start"
            ticket = token_hex(16)
            exchange.send(
                {
                    "id": ticket,
                    "method": "thread/start",
                    "params": {
                        **_canary_thread_parameters(selection, workspace),
                        "ephemeral": False,
                        "allowProviderModelFallback": False,
                    },
                }
            )
            thread_id = _persistent_thread_id(exchange.response(ticket), selection, workspace)
            stage = "canary_turn"
            _run_fixed_canary_turn(exchange, thread_id, selection, authorize_turn)
            return NativeCodexCanaryProof(
                selection.model,
                selection.reasoning,
                True,
                True,
                thread_id,
                catalog_observed_at,
            )
    except (OSError, ValueError, RecursionError, struct.error) as error:
        if type(error) is NativeCodexReadbackError and error.stage is not None:
            stage = error.stage
        raise NativeCodexReadbackError(
            "native_codex_canary_turn_unconfirmed", stage=stage
        ) from None


def verify_canary_resume(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    proof: NativeCodexCanaryProof,
    mcs_pair: str,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> None:
    """Reopen only the measured thread on the new authenticated Agent stream."""
    try:
        if (
            type(proof) is not NativeCodexCanaryProof
            or proof.catalog_visible is not True
            or proof.meter_visible is not True
            or proof.reasoning != "low"
            or type(proof.thread_id) is not str
            or not 1 <= len(proof.thread_id) <= 128
        ):
            _readback_error()
        selection = validate_agent_start_codex_selection(
            AgentStartCodexSelection(proof.model, proof.reasoning)
        )
        workspace = agent_start_home_path_for_mcs(mcs_pair)
        with _lease_exchange(channel, credentials, deadline_ns, cancelled) as exchange:
            _initialize(exchange, experimental=True)
            ticket = token_hex(16)
            exchange.send(
                {
                    "id": ticket,
                    "method": "thread/resume",
                    "params": {
                        **_canary_thread_parameters(selection, workspace),
                        "threadId": proof.thread_id,
                        "excludeTurns": True,
                    },
                }
            )
            response = exchange.response(ticket)
            if _persistent_thread_id(response, selection, workspace) != proof.thread_id:
                _readback_error()
    except (OSError, ValueError, RecursionError, struct.error):
        raise NativeCodexReadbackError(
            "native_codex_canary_resume_unconfirmed"
        ) from None
