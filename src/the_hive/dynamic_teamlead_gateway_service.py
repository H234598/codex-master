"""Systemd Gateway for one approved MCP to Root Control2 exchange."""

from contextlib import closing
from dataclasses import dataclass
import json
import os
import re
import select
import socket
from time import monotonic_ns
from typing import NoReturn

from the_hive.dynamic_teamlead_gateway_socket import (
    GatewaySocketError,
    GatewaySocketPeer,
    _CREDENTIALS,
    require_gateway_socket_peer,
    serve_gateway_socket_start_once,
)
from the_hive.dynamic_teamlead_root_ipc import lease_system_bus_start_control
from the_hive.fleet_home_broker_seqpacket import _lease_systemd_activated_socket
from the_hive.fleet_openai_canary_relay_service import (
    _BOOT_ID,
    _BOOT_ID_PATH,
    _manager_status,
    _notify_manager,
    _read_systemd_binding,
    _SHA256,
)

_UNIT = "the-hive-control-gateway.service"
_SOCKET_UNIT = "the-hive-control-gateway.socket"
_CREDENTIAL = "v1-control-gateway"
_SOCKET = "/run/the-hive-home-broker/control-gateway.sock"
_BUS_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_UNIQUE = re.compile(r":[0-9]{1,16}\.[0-9]{1,16}", re.ASCII)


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


def run_gateway(release_sha256: str) -> None:
    """Forward only from the prequalified MCP process, once per Boot credential."""
    import dbus

    if (
        os.geteuid() == 0
        or os.getegid() == 0
        or "DBUS_SYSTEM_BUS_ADDRESS" in os.environ
    ):
        _fail()
    binding = _decode_gateway_boot_binding(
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
