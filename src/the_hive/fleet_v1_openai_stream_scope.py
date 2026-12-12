"""The v1 launcher receives proxy permission over its verified Root stream."""

import socket
import struct
from threading import Event

from the_hive.fleet_native_codex_readback import _NativeReadbackExchange
from the_hive.fleet_openai_canary_proxy import (
    OPENAI_CANARY_LISTEN_ADDRESS,
    _read_exact,
    _send,
    _socket_network_namespace_cookie,
)

_RELAY_SCOPE = struct.Struct("!8sQ")
_REQUEST_SCOPE = b"THV2RQ\0\0"
_OFFER = b"THV2NET\0"
_ALLOWED = b"THV2OK\0\0"


class V1OpenAIStreamScopeError(ValueError):
    """The existing v1 start did not receive its prepared network scope."""


def receive_v1_proxy_permission(channel: socket.socket, deadline_ns: int) -> str:
    """Use only the current agent namespace and the already qualified Root peer."""
    cancelled = Event()
    previous_timeout = channel.gettimeout()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as local:
            cookie = _socket_network_namespace_cookie(local)
        if not 1 <= cookie < 2**64:
            raise V1OpenAIStreamScopeError
        channel.setblocking(False)
        if (
            _read_exact(channel, len(_REQUEST_SCOPE), deadline_ns, cancelled)
            != _REQUEST_SCOPE
        ):
            raise V1OpenAIStreamScopeError
        _send(channel, _RELAY_SCOPE.pack(_OFFER, cookie), deadline_ns, cancelled)
        reply = _read_exact(channel, _RELAY_SCOPE.size, deadline_ns, cancelled)
        if reply != _RELAY_SCOPE.pack(_ALLOWED, cookie):
            raise V1OpenAIStreamScopeError
    except (OSError, ValueError, struct.error):
        raise V1OpenAIStreamScopeError("v1_openai_stream_scope_unconfirmed") from None
    finally:
        channel.settimeout(previous_timeout)
    return "http://{}:{}".format(*OPENAI_CANARY_LISTEN_ADDRESS)


def allow_prequalified_v1_proxy(
    channel: socket.socket,
    credentials: tuple[int, int, int],
    prepared_namespace_cookie: int,
    *,
    deadline_ns: int,
    cancelled: Event,
) -> None:
    """Confirm the same already prepared and live relay scope for the exact peer."""
    try:
        if (
            type(prepared_namespace_cookie) is not int
            or not 1 <= prepared_namespace_cookie < 2**64
        ):
            raise V1OpenAIStreamScopeError
        peer = _NativeReadbackExchange(channel, credentials, deadline_ns, cancelled)
        previous = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED)
        try:
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.send_bytes(_REQUEST_SCOPE)
            received = bytearray()
            while len(received) < _RELAY_SCOPE.size:
                received.extend(peer.receive(_RELAY_SCOPE.size - len(received)))
            if received != _RELAY_SCOPE.pack(_OFFER, prepared_namespace_cookie):
                raise V1OpenAIStreamScopeError
            peer.send_bytes(_RELAY_SCOPE.pack(_ALLOWED, prepared_namespace_cookie))
        finally:
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, previous)
    except (OSError, ValueError, struct.error):
        raise V1OpenAIStreamScopeError("v1_openai_stream_scope_unconfirmed") from None
