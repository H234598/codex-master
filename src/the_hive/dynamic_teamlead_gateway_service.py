"""Systemd Gateway between the supervised Queen and the Root Control2 service."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import json
import os
import re
import select
import socket
import sys
from time import monotonic_ns
from typing import TYPE_CHECKING, NoReturn
from uuid import UUID

if TYPE_CHECKING:
    import dbus

from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketError,
    GatewaySocketPeer,
    _ACKNOWLEDGED,
    _CREDENTIALS,
    _MODEL_READY,
    _MODEL_REQUEST,
    _REGULAR_REQUEST_BUDGET_NS,
    _STARTED,
    _STARTED_WITH_THREAD,
    _UNAVAILABLE,
    _peer_lease,
    _receive,
    _send,
    require_gateway_socket_peer,
    serve_gateway_socket_start_once,
)
from the_hive.dynamic_teamlead_root_ipc import (
    RegularModelChallenge,
    confirmed_thread_id,
    lease_system_bus_start_control,
    request_regular_teamlead_start,
)
from the_hive.fleet_home_broker_seqpacket import _lease_systemd_activated_socket
from the_hive.fleet_openai_canary_relay_service import (
    _BOOT_ID,
    _BOOT_ID_PATH,
    _manager_status,
    _notify_manager,
    _read_systemd_binding,
    _SHA256,
)
from the_hive.native_original import NativeBindingError
from the_hive.queen_start_authorization import lease_gateway_queen_start_authorization

_UNIT = "the-hive-control-gateway.service"
_SOCKET_UNIT = "the-hive-control-gateway.socket"
_CREDENTIAL = "v1-control-gateway"
_SOCKET = "/run/the-hive-home-broker/control-gateway.sock"
_BUS_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_UNIQUE = re.compile(r":[0-9]{1,16}\.[0-9]{1,16}", re.ASCII)
_AUTHORIZATION_FRAME_NS = 5_000_000_000


@dataclass(frozen=True, slots=True, repr=False)
class GatewayBootBinding:
    """One approved MCP process and its Root owner on the current system bus."""

    activation_id: str
    boot_id: str
    release_sha256: str
    bus_id: str
    root_owner: str
    mcp_peer: GatewaySocketPeer
    deadline_ns: int


@dataclass(frozen=True, slots=True, repr=False)
class GatewayRegularBinding:
    boot_id: str
    release_sha256: str


def _fail() -> NoReturn:
    raise GatewaySocketError("gateway_boot_unavailable") from None


def encode_gateway_boot_binding(binding: GatewayBootBinding) -> bytes:
    if (
        type(binding) is not GatewayBootBinding
        or type(binding.mcp_peer) is not GatewaySocketPeer
    ):
        _fail()
    for value, pattern in (
        (binding.activation_id, _BUS_ID),
        (binding.boot_id, _BOOT_ID),
        (binding.release_sha256, _SHA256),
        (binding.bus_id, _BUS_ID),
        (binding.root_owner, _UNIQUE),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            _fail()
    peer = binding.mcp_peer
    require_gateway_socket_peer(peer)
    if type(binding.deadline_ns) is not int or not 1 <= binding.deadline_ns < 2**63:
        _fail()
    document = {
        "schema_version": 1,
        "activation_id": binding.activation_id,
        "boot_id": binding.boot_id,
        "release_sha256": binding.release_sha256,
        "bus_id": binding.bus_id,
        "root_owner": binding.root_owner,
        "mcp_peer": [peer.pid, peer.uid, peer.gid, peer.pidfs_device, peer.pidfs_inode],
        "deadline_ns": binding.deadline_ns,
    }
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def _decode_gateway_boot_binding(raw: bytes, release_sha256: str) -> GatewayBootBinding:
    try:
        document = json.loads(raw.decode("ascii"))
        binding = GatewayBootBinding(
            document["activation_id"],
            document["boot_id"],
            document["release_sha256"],
            document["bus_id"],
            document["root_owner"],
            GatewaySocketPeer(*document["mcp_peer"]),
            document["deadline_ns"],
        )
        if raw != encode_gateway_boot_binding(binding):
            _fail()
    except (ValueError, KeyError, TypeError, RecursionError):
        _fail()
    if (
        binding.release_sha256 != release_sha256
        or binding.boot_id + "\n" != _BOOT_ID_PATH.read_text(encoding="ascii")
        or binding.deadline_ns <= monotonic_ns()
    ):
        _fail()
    return binding


def encode_gateway_regular_binding(binding: GatewayRegularBinding) -> bytes:
    if type(binding) is not GatewayRegularBinding or any(
        type(value) is not str or pattern.fullmatch(value) is None
        for value, pattern in (
            (binding.boot_id, _BOOT_ID),
            (binding.release_sha256, _SHA256),
        )
    ):
        _fail()
    document = {
        "schema_version": 2,
        "boot_id": binding.boot_id,
        "release_sha256": binding.release_sha256,
    }
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def _decode_installed_gateway_binding(
    raw: bytes,
    release_sha256: str,
) -> GatewayBootBinding | GatewayRegularBinding:
    try:
        document = json.loads(raw.decode("ascii"))
        schema = document["schema_version"]
        if type(schema) is not int:
            _fail()
        if schema == 2:
            binding = GatewayRegularBinding(
                document["boot_id"],
                document["release_sha256"],
            )
            if (
                raw == encode_gateway_regular_binding(binding)
                and binding.release_sha256 == release_sha256
                and binding.boot_id + "\n" == _BOOT_ID_PATH.read_text(encoding="ascii")
            ):
                return binding
            _fail()
    except (ValueError, KeyError, TypeError, RecursionError):
        _fail()
    return _decode_gateway_boot_binding(raw, release_sha256)


def _validate_listener(listener: socket.socket) -> None:
    if (
        listener.family != socket.AF_UNIX
        or listener.type != socket.SOCK_SEQPACKET
        or listener.getsockname() != _SOCKET
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1
    ):
        _fail()
    listener.setblocking(False)


def _accept(listener: socket.socket, deadline_ns: int) -> socket.socket:
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0 or not select.select([listener], [], [], remaining / 10**9)[0]:
        _fail()
    if monotonic_ns() >= deadline_ns:
        _fail()
    channel, _ = listener.accept()
    return channel


def _serve_regular_start(
    channel: socket.socket,
    bus: dbus.bus.BusConnection,
    *,
    deadline_ns: int,
) -> None:
    import dbus

    authorization_deadline = min(deadline_ns, monotonic_ns() + _AUTHORIZATION_FRAME_NS)
    with (
        lease_gateway_queen_start_authorization(
            channel,
            deadline_ns=authorization_deadline,
        ) as authorization,
        _peer_lease(authorization.worker) as pidfd,
    ):

        def request_model(challenge: RegularModelChallenge) -> bool:
            try:
                _send(channel, pidfd, _MODEL_REQUEST + challenge.encode(), deadline_ns)
                answer = _receive(channel, authorization.worker, pidfd, deadline_ns)
            except (OSError, GatewaySocketError):
                return False
            return answer == _MODEL_READY

        try:
            reply = request_regular_teamlead_start(
                bus,
                authorization,
                deadline_ns=deadline_ns,
                on_challenge=request_model
                if authorization.worker_delivery is None
                else None,
            )
        except (dbus.DBusException, ValueError, OSError, NativeBindingError):
            reply = None
        response = _UNAVAILABLE
        if reply == {
            "schema_version": 2,
            "status": "started",
            "reason_code": "none",
        }:
            response = _STARTED
        elif authorization.include_thread_id and type(reply) is dict:
            thread_id = reply.get("thread_id")
            if confirmed_thread_id(thread_id) and reply == {
                "schema_version": 3,
                "status": "started",
                "reason_code": "none",
                "thread_id": thread_id,
            }:
                response = _STARTED_WITH_THREAD + UUID(thread_id).bytes
        _send(channel, pidfd, response, deadline_ns)
        if _receive(channel, authorization.worker, pidfd, deadline_ns) != _ACKNOWLEDGED:
            _fail()
        if response == _UNAVAILABLE:
            if reply is None:
                stage = "root_exchange_failed"
            elif reply == {
                "schema_version": 2,
                "status": "unavailable",
                "reason_code": "dynamic_teamlead_runtime_unavailable",
            }:
                stage = "root_reply_unavailable"
            else:
                stage = "root_reply_invalid"
            try:
                print(
                    f"HIVE_CONTROL2_GATEWAY_REFUSAL {stage}",
                    file=sys.stderr,
                    flush=True,
                )
            except OSError:
                pass


def _serve_regular_listener(
    listener: socket.socket,
    bus: dbus.bus.BusConnection,
) -> None:
    while select.select([listener], [], [])[0]:
        try:
            channel, _ = listener.accept()
            with channel:
                _serve_regular_start(
                    channel,
                    bus,
                    deadline_ns=monotonic_ns() + _REGULAR_REQUEST_BUDGET_NS,
                )
        except (NativeBindingError, ValueError, OSError):
            continue


def run_gateway(release_sha256: str) -> None:
    """Run the entry point named by the existing root-owned Systemd credential."""
    import dbus

    if (
        os.geteuid() == 0
        or os.getegid() == 0
        or "DBUS_SYSTEM_BUS_ADDRESS" in os.environ
    ):
        _fail()
    binding = _decode_installed_gateway_binding(
        _read_systemd_binding(unit=_UNIT, name=_CREDENTIAL), release_sha256
    )
    with (
        _lease_systemd_activated_socket(_SOCKET_UNIT) as listener,
        closing(dbus.SystemBus(private=True)) as bus,
    ):
        _validate_listener(listener)
        gateway_owner = bus.get_unique_name()
        if type(gateway_owner) is not str or _UNIQUE.fullmatch(gateway_owner) is None:
            _fail()
        if type(binding) is GatewayRegularBinding:
            _notify_manager(
                b"READY=1\n" + _manager_status("HIVE_CONTROL2_GATEWAY", gateway_owner)
            )
            _serve_regular_listener(listener, bus)
            return
        with lease_system_bus_start_control(
            bus,
            bus_id=binding.bus_id,
            gateway_owner=gateway_owner,
            root_owner=binding.root_owner,
            deadline_ns=binding.deadline_ns,
        ) as control:
            control._exchange._verify_owners()
            _notify_manager(
                b"READY=1\n" + _manager_status("HIVE_CONTROL2_GATEWAY", gateway_owner)
            )
            peer = binding.mcp_peer
            expected = _CREDENTIALS.pack(peer.pid, peer.uid, peer.gid)
            while True:
                with _accept(listener, binding.deadline_ns) as channel:
                    if (
                        channel.getsockopt(
                            socket.SOL_SOCKET, socket.SO_PEERCRED, len(expected)
                        )
                        != expected
                    ):
                        continue
                    serve_gateway_socket_start_once(
                        channel, peer, control, deadline_ns=binding.deadline_ns
                    )
                    return
