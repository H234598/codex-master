"""Connect the Queen's MCP process to the current protected Gateway."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import partial
import json
import os
from pathlib import Path
import re
import socket
import stat
from subprocess import SubprocessError
from time import monotonic_ns

from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketError,
    GatewaySocketPeer,
    _REGULAR_REQUEST_BUDGET_NS,
    lease_gateway_socket_start_control,
    require_gateway_socket_peer,
)
from the_hive.dynamic_teamlead_model_evidence import (
    LEGACY_START_SOL_MODEL,
    BOOT_START_EVIDENCE_SOL_MODELS,
    prepare_start_model_evidence,
)
from the_hive.dynamic_teamlead_root_ipc import RegularModelChallenge, SystemBusDynamicTeamleadStartControl
from the_hive.fleet_agent_launch_service_v2 import pidfs_identity
from the_hive.native_owner_dispatch import current_native_owner
from the_hive.queen_start_authorization import QueenWorkerDelivery, send_gateway_queen_start_authorization

_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)
_PROBE_REQUEST_ID = re.compile(r"(?!0{32})[0-9a-f]{32}", re.ASCII)
_ACCOUNT_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_RUNTIME_PARENT = "the-hive-home-broker"
_CLIENT_BINDING = "v1-control-client.json"
_GATEWAY_SOCKET = "control-gateway.sock"
_LIMIT = 1024
_DIR_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


@dataclass(frozen=True, slots=True, repr=False)
class GatewayMCPBinding:
    boot_id: str
    gateway: GatewaySocketPeer
    mcp: GatewaySocketPeer
    deadline_ns: int
    probe_request_id: str | None = None
    probe_model_id: str | None = None
    probe_backend_account_sha256: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class RegularGatewayMCPBinding:
    boot_id: str
    gateway: GatewaySocketPeer
    deadline_ns: int


def _peer_fields(peer: GatewaySocketPeer) -> list[int]:
    require_gateway_socket_peer(peer)
    return [peer.pid, peer.uid, peer.gid, peer.pidfs_device, peer.pidfs_inode]


def encode_gateway_mcp_binding(binding: GatewayMCPBinding | RegularGatewayMCPBinding) -> bytes:
    if (
        type(binding) not in (GatewayMCPBinding, RegularGatewayMCPBinding)
        or type(binding.boot_id) is not str
        or _BOOT_ID.fullmatch(binding.boot_id) is None
        or type(binding.deadline_ns) is not int
        or not 1 <= binding.deadline_ns < 2**63
    ):
        raise GatewaySocketError("gateway_client_binding_invalid")
    document = {
        "schema_version": 1,
        "boot_id": binding.boot_id,
        "gateway": _peer_fields(binding.gateway),
        "deadline_ns": binding.deadline_ns,
    }
    if type(binding) is RegularGatewayMCPBinding:
        document["schema_version"] = 4
        return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "ascii"
        )
    document["mcp"] = _peer_fields(binding.mcp)
    if binding.probe_request_id is not None:
        if (
            type(binding.probe_request_id) is not str
            or _PROBE_REQUEST_ID.fullmatch(binding.probe_request_id) is None
        ):
            raise GatewaySocketError("gateway_client_binding_invalid")
        document["schema_version"] = 2
        document["probe_request_id"] = binding.probe_request_id
    if binding.probe_model_id is not None or binding.probe_backend_account_sha256 is not None:
        if (
            binding.probe_request_id is None
            or type(binding.probe_model_id) is not str
            or binding.probe_model_id not in BOOT_START_EVIDENCE_SOL_MODELS
            or type(binding.probe_backend_account_sha256) is not str
            or _ACCOUNT_SHA256.fullmatch(binding.probe_backend_account_sha256) is None
        ):
            raise GatewaySocketError("gateway_client_binding_invalid")
        document["schema_version"] = 3
        document["probe_model_id"] = binding.probe_model_id
        document["probe_backend_account_sha256"] = binding.probe_backend_account_sha256
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def _decode_gateway_mcp_binding(raw: bytes) -> GatewayMCPBinding | RegularGatewayMCPBinding:
    try:
        document = json.loads(raw.decode("ascii"))
        boot = document["boot_id"]
        gateway = GatewaySocketPeer(*document["gateway"])
        deadline = document["deadline_ns"]
        if document["schema_version"] == 4:
            binding = RegularGatewayMCPBinding(boot, gateway, deadline)
        else:
            binding = GatewayMCPBinding(
                boot, gateway, GatewaySocketPeer(*document["mcp"]), deadline,
                document.get("probe_request_id"),
                document.get("probe_model_id"),
                document.get("probe_backend_account_sha256"),
            )
        if raw == encode_gateway_mcp_binding(binding):
            return binding
    except (ValueError, KeyError, TypeError, RecursionError):
        pass
    raise GatewaySocketError("gateway_client_binding_invalid")


def _open_root_dir(lease: ExitStack, part: str, parent: int | None = None) -> int:
    descriptor = os.open(part, _DIR_FLAGS, dir_fd=parent)
    lease.callback(os.close, descriptor)
    info = os.fstat(descriptor)
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise GatewaySocketError("gateway_client_binding_invalid")
    return descriptor


def _read_client_binding(runtime: int) -> GatewayMCPBinding | RegularGatewayMCPBinding:
    descriptor = os.open(_CLIENT_BINDING, _FILE_FLAGS, dir_fd=runtime)
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != 0
            or stat.S_IMODE(before.st_mode) != 0o444
            or before.st_nlink != 1
            or not 0 < before.st_size <= _LIMIT
        ):
            raise GatewaySocketError("gateway_client_binding_invalid")
        raw = os.pread(descriptor, _LIMIT + 1, 0)
        current = os.stat(_CLIENT_BINDING, dir_fd=runtime, follow_symlinks=False)
        if len(raw) != before.st_size or (
            current.st_dev,
            current.st_ino,
            current.st_ctime_ns,
        ) != (before.st_dev, before.st_ino, before.st_ctime_ns):
            raise GatewaySocketError("gateway_client_binding_invalid")
        return _decode_gateway_mcp_binding(raw)
    finally:
        os.close(descriptor)


def _require_current_mcp(binding: GatewayMCPBinding | RegularGatewayMCPBinding) -> None:
    if (
        _BOOT_ID_PATH.read_text(encoding="ascii") != binding.boot_id + "\n"
        or monotonic_ns() >= binding.deadline_ns
    ):
        raise GatewaySocketError("gateway_client_binding_invalid")
    if type(binding) is RegularGatewayMCPBinding:
        return
    mcp = binding.mcp
    if (os.getpid(), os.geteuid(), os.getegid()) != (mcp.pid, mcp.uid, mcp.gid):
        raise GatewaySocketError("gateway_client_binding_invalid")
    pidfd = os.pidfd_open(mcp.pid)
    try:
        if pidfs_identity(pidfd) != (mcp.pidfs_device, mcp.pidfs_inode):
            raise GatewaySocketError("gateway_client_binding_invalid")
    finally:
        os.close(pidfd)


def _connect_gateway(runtime: int, endpoint: socket.socket, deadline_ns: int) -> None:
    before = os.stat(_GATEWAY_SOCKET, dir_fd=runtime, follow_symlinks=False)
    remaining = deadline_ns - monotonic_ns()
    if (
        not stat.S_ISSOCK(before.st_mode)
        or before.st_uid != 0
        or stat.S_IMODE(before.st_mode) != 0o660
        or before.st_nlink != 1
        or remaining <= 0
    ):
        raise GatewaySocketError("gateway_client_binding_invalid")
    endpoint.settimeout(remaining / 10**9)
    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    endpoint.connect(f"/proc/self/fd/{runtime}/{_GATEWAY_SOCKET}")
    after = os.stat(_GATEWAY_SOCKET, dir_fd=runtime, follow_symlinks=False)
    if (before.st_dev, before.st_ino, before.st_ctime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_ctime_ns,
    ) or monotonic_ns() >= deadline_ns:
        raise GatewaySocketError("gateway_client_binding_invalid")


def _send_regular_authorization(
    endpoint: socket.socket, deadline_ns: int, *, resume_thread_id: str | None = None,
    review_assignment_id: str | None = None,
    include_thread_id: bool = False,
    worker_delivery: QueenWorkerDelivery | None = None,
) -> str:
    registrar = current_native_owner().registrar
    if registrar is None:
        raise GatewaySocketError("gateway_client_authorization_unavailable")
    with registrar.lease_queen_start_authorization() as witness:
        if witness is None:
            raise GatewaySocketError("gateway_client_authorization_unavailable")
        authorization, descriptor = witness
        send_gateway_queen_start_authorization(
            endpoint, authorization, descriptor, deadline_ns=deadline_ns,
            resume_thread_id=resume_thread_id,
            review_assignment_id=review_assignment_id,
            include_thread_id=include_thread_id,
            worker_delivery=worker_delivery,
        )
        return authorization.request_id


def _prepare_regular_model(
    challenge: RegularModelChallenge, deadline_ns: int, *, resuming: bool = False,
) -> None:
    if resuming and not challenge.verify_only:
        raise GatewaySocketError("start_model_evidence_unavailable")
    resume_check = {"check_resume_account": True} if resuming else {}
    try:
        prepare_start_model_evidence(
            challenge.request_id, deadline_ns, model_id=challenge.model_id,
            backend_account_sha256=challenge.account_sha256,
            verify_only=challenge.verify_only,
            **resume_check,
        )
    except SubprocessError:
        raise GatewaySocketError("start_model_evidence_unavailable") from None


@contextmanager
def lease_installed_gateway_start_control(
    *, resume_thread_id: str | None = None, review_assignment_id: str | None = None,
    include_thread_id: bool = False,
    worker_delivery: QueenWorkerDelivery | None = None,
) -> Iterator[
    SystemBusDynamicTeamleadStartControl | None
]:
    """Lease the live Gateway if this process has the owner's current binding."""
    with ExitStack() as lease:
        try:
            root = _open_root_dir(lease, "/")
            run = _open_root_dir(lease, "run", root)
            runtime = _open_root_dir(lease, _RUNTIME_PARENT, run)
            binding = _read_client_binding(runtime)
            _require_current_mcp(binding)
            if (
                (resume_thread_id is not None or review_assignment_id is not None
                 or include_thread_id or worker_delivery is not None)
                and type(binding) is not RegularGatewayMCPBinding
            ):
                raise GatewaySocketError("gateway_client_binding_invalid")
            deadline_ns = binding.deadline_ns
            if type(binding) is RegularGatewayMCPBinding:
                deadline_ns = min(deadline_ns, monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS)
            endpoint = lease.enter_context(
                socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            )
            _connect_gateway(runtime, endpoint, deadline_ns)
            prepare = None
            prepare_regular = None
            send_authorization = None
            if type(binding) is RegularGatewayMCPBinding:
                send_authorization = partial(
                    _send_regular_authorization, endpoint, resume_thread_id=resume_thread_id,
                    review_assignment_id=review_assignment_id,
                    include_thread_id=include_thread_id,
                    worker_delivery=worker_delivery,
                )
                if worker_delivery is None:
                    prepare_regular = partial(
                        _prepare_regular_model, resuming=resume_thread_id is not None,
                    )
            elif binding.probe_request_id is not None:
                prepare = partial(
                    prepare_start_model_evidence,
                    binding.probe_request_id,
                    model_id=binding.probe_model_id or LEGACY_START_SOL_MODEL,
                    backend_account_sha256=binding.probe_backend_account_sha256,
                )
            control = lease.enter_context(
                lease_gateway_socket_start_control(
                    endpoint, binding.gateway, deadline_ns=deadline_ns,
                    prepare=prepare, send_authorization=send_authorization,
                    prepare_regular=prepare_regular,
                    include_thread_id=include_thread_id,
                )
            )
        except (OSError, ValueError):
            control = None
        yield control
