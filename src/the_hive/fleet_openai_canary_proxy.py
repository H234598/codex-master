"""Attempt-scoped CONNECT tunnels for qualified worker and canary relays."""

from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass
import errno
from enum import Enum
import ipaddress
import json
import select
import socket
import ssl
import struct
import sys
from threading import Event
from time import monotonic_ns
from typing import Final, Literal

from the_hive.fleet_home_broker_client_seqpacket import _linux_socket_number
from the_hive.fleet_home_broker_seqpacket import _lease_systemd_activated_socket

OPENAI_CANARY_LISTEN_ADDRESS: Final[tuple[Literal["127.0.0.1"], Literal[39777]]] = (
    "127.0.0.1",
    39777,
)
OPENAI_CANARY_ACTIVATION_NAME: Final = "the-hive-v1-openai-relay.socket"
_NETNS_COOKIE = struct.Struct("=Q")

# The agent can hold a ChatGPT WSS tunnel open while refreshing auth.
_RELAY_WORKERS = 2
class RelayUpstream(str, Enum):
    OPENAI = "openai"
    GEMINI = "gemini"


_HOSTS = {
    RelayUpstream.OPENAI: {
        b"chatgpt.com:443": "chatgpt.com",
        b"auth.openai.com:443": "auth.openai.com",
    },
    RelayUpstream.GEMINI: {
        b"generativelanguage.googleapis.com:443": "generativelanguage.googleapis.com",
    },
}
_CONNECTED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
_HEADER_LIMIT = 4096
_HELLO_LIMIT = 65536
_COPY_SIZE = 16384
_POLL_MS = 50
_SETUP_NS = 5_000_000_000
# A silent tunnel must eventually return its worker to the shared listener.
_TUNNEL_IDLE_NS = 15 * 60 * 1_000_000_000
_MAX_DNS_ANSWERS = 16
_RESOLVER_PATH = "/run/systemd/resolve/io.systemd.Resolve"
# The manager created the listener in systemd-resolved-varlink.socket.
_RESOLVER_PEER = (1, 0, 0)
_PEER_CREDENTIALS = struct.Struct("=iII")
_DNS_REPLY_LIMIT = 8192
_DNS_PROTOCOL = 1
# Unicast DNS, no search suffixes, synthetic answers, local zones, trust-anchor
# answers, or stale data. Live DNS answers and ordinary unexpired cache remain.
_DNS_QUERY_FLAGS = (
    _DNS_PROTOCOL | (1 << 8) | (1 << 11) | (1 << 13) | (1 << 14) | (1 << 24)
)
_DNS_ALLOWED_ORIGIN = (1 << 20) | (1 << 23)
_DNS_OTHER_ORIGIN = (1 << 19) | (1 << 21) | (1 << 22) | (1 << 27)
_ENCRYPTED_SNI_EXTENSIONS = {0xFE0D, 0xFFCE}
_V4_SPECIAL = tuple(
    ipaddress.IPv4Network(prefix) for prefix in ("192.0.0.0/24", "192.88.99.0/24")
)
_V6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
_V6_TUNNEL_PREFIXES = tuple(
    ipaddress.IPv6Network(prefix) for prefix in ("2001::/32", "2002::/16")
)

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address
_Resolver = Callable[[str, int, Event], tuple[str, ...]]


class CanaryProxyError(ValueError):
    """The one accepted connection closed without authorizing further traffic."""


def _remaining_ms(deadline_ns: int, cancelled: Event) -> int:
    if type(deadline_ns) is not int or cancelled.is_set():
        raise CanaryProxyError("closed")
    remaining_ns = deadline_ns - monotonic_ns()
    if remaining_ns <= 0:
        raise CanaryProxyError("closed")
    return min(_POLL_MS, (remaining_ns + 999_999) // 1_000_000)


def _events(poller: select.poll, deadline_ns: int, cancelled: Event) -> dict[int, int]:
    while True:
        ready = poller.poll(_remaining_ms(deadline_ns, cancelled))
        _remaining_ms(deadline_ns, cancelled)
        if ready:
            return dict(ready)


def _require_client_open(client: socket.socket) -> None:
    closed = select.POLLRDHUP | select.POLLHUP | select.POLLERR | select.POLLNVAL
    poller = select.poll()
    poller.register(client, closed)
    if any(events & closed for _, events in poller.poll(0)):
        raise CanaryProxyError("closed")


def _receive(
    client: socket.socket, limit: int, deadline_ns: int, cancelled: Event
) -> bytes:
    poller = select.poll()
    poller.register(client, select.POLLIN)
    while True:
        _events(poller, deadline_ns, cancelled)
        try:
            return client.recv(limit)
        except BlockingIOError:
            continue


def _send(
    connection: socket.socket, data: bytes, deadline_ns: int, cancelled: Event
) -> None:
    poller = select.poll()
    poller.register(connection, select.POLLOUT)
    view = memoryview(data)
    while view:
        _events(poller, deadline_ns, cancelled)
        try:
            sent = connection.send(view)
        except BlockingIOError:
            continue
        if not sent:
            raise CanaryProxyError("transport_unavailable")
        view = view[sent:]


def _read_connect(
    client: socket.socket, deadline_ns: int, cancelled: Event, upstream: RelayUpstream
) -> str:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) >= _HEADER_LIMIT:
            raise CanaryProxyError("connect_invalid")
        block = _receive(client, _HEADER_LIMIT - len(data), deadline_ns, cancelled)
        if not block:
            raise CanaryProxyError("connect_invalid")
        data.extend(block)

    header, _, extra = data.partition(b"\r\n\r\n")
    first, *lines = bytes(header).split(b"\r\n")
    parts = first.split(b" ")
    if extra or len(parts) != 3 or parts[0] != b"CONNECT" or parts[2] != b"HTTP/1.1":
        raise CanaryProxyError("connect_invalid")
    authority = parts[1]
    hosts = _HOSTS[upstream]
    if authority not in hosts:
        raise CanaryProxyError("connect_invalid")

    headers: dict[bytes, bytes] = {}
    for line in lines:
        name, separator, value = line.partition(b":")
        name = name.lower()
        value = value.strip(b" ")
        if (
            not separator
            or name not in {b"host", b"user-agent", b"connection", b"proxy-connection"}
            or name in headers
            or not value
            or any(not 32 <= byte <= 126 for byte in value)
            or (
                name in {b"connection", b"proxy-connection"}
                and value.lower() != b"keep-alive"
            )
        ):
            raise CanaryProxyError("connect_invalid")
        headers[name] = value
    if headers.get(b"host") != authority:
        raise CanaryProxyError("connect_invalid")
    return hosts[authority]


def _read_exact(
    client: socket.socket, size: int, deadline_ns: int, cancelled: Event
) -> bytes:
    data = bytearray()
    while len(data) < size:
        block = _receive(client, size - len(data), deadline_ns, cancelled)
        if not block:
            raise CanaryProxyError("client_hello_invalid")
        data.extend(block)
    return bytes(data)


def _read_client_hello(
    client: socket.socket, deadline_ns: int, cancelled: Event
) -> tuple[bytes, bytes]:
    wire = bytearray()
    handshake = bytearray()
    message_size = None
    while message_size is None or len(handshake) < message_size:
        header = _read_exact(client, 5, deadline_ns, cancelled)
        record_size = int.from_bytes(header[3:], "big")
        if (
            header[:2] != b"\x16\x03"
            or header[2] not in (1, 2, 3)
            or not 1 <= record_size <= _COPY_SIZE
            or len(wire) + 5 + record_size > _HELLO_LIMIT
        ):
            raise CanaryProxyError("client_hello_invalid")
        contents = _read_exact(client, record_size, deadline_ns, cancelled)
        wire.extend(header)
        wire.extend(contents)
        handshake.extend(contents)
        if message_size is None and len(handshake) >= 4:
            message_size = 4 + int.from_bytes(handshake[1:4], "big")
            if handshake[0] != 1 or not 4 < message_size <= _HELLO_LIMIT:
                raise CanaryProxyError("client_hello_invalid")
    if len(handshake) != message_size:
        raise CanaryProxyError("client_hello_invalid")
    return bytes(wire), bytes(handshake[4:])


def _require_visible_sni(hello: bytes, expected: str) -> None:
    # Parse only the length-delimited ClientHello structure to inventory extensions.
    # OpenSSL does the protocol and server-name parsing separately.
    def vector(start: int, width: int) -> tuple[int, int]:
        begin = start + width
        if begin > len(hello):
            raise CanaryProxyError("client_hello_invalid")
        end = begin + int.from_bytes(hello[start:begin], "big")
        if end > len(hello):
            raise CanaryProxyError("client_hello_invalid")
        return begin, end

    # Skip legacy version and random, then session ID, ciphers and compression.
    _, offset = vector(34, 1)
    _, offset = vector(offset, 2)
    _, offset = vector(offset, 1)
    offset, extensions_end = vector(offset, 2)
    if extensions_end != len(hello):
        raise CanaryProxyError("client_hello_invalid")
    seen: set[int] = set()
    while offset < extensions_end:
        if offset + 4 > extensions_end:
            raise CanaryProxyError("client_hello_invalid")
        extension = int.from_bytes(hello[offset : offset + 2], "big")
        if extension in seen or extension in _ENCRYPTED_SNI_EXTENSIONS:
            raise CanaryProxyError("client_hello_invalid")
        seen.add(extension)
        value, offset = vector(offset + 2, 2)
        if extension == 0:
            hostname = expected.encode("ascii")
            entry = b"\x00" + len(hostname).to_bytes(2, "big") + hostname
            if hello[value:offset] != len(entry).to_bytes(2, "big") + entry:
                raise CanaryProxyError("client_hello_invalid")
    if 0 not in seen:
        raise CanaryProxyError("client_hello_invalid")


def _verify_sni(wire: bytes, hello: bytes, expected: str) -> None:
    _require_visible_sni(hello, expected)
    observed = None

    def inspect_name(_connection, name, _context):
        nonlocal observed
        observed = name
        return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.sni_callback = inspect_name
    incoming = ssl.MemoryBIO()
    connection = context.wrap_bio(incoming, ssl.MemoryBIO(), server_side=True)
    incoming.write(wire)
    try:
        connection.do_handshake()
    except ssl.SSLError:
        if observed == expected:
            return
    raise CanaryProxyError("client_hello_invalid")


def _qualified_address(
    resolve: _Resolver, host: str, deadline_ns: int, cancelled: Event
) -> _Address:
    _remaining_ms(deadline_ns, cancelled)
    try:
        answers = resolve(host, deadline_ns, cancelled)
    except Exception:
        raise CanaryProxyError("upstream_unavailable") from None
    _remaining_ms(deadline_ns, cancelled)
    if type(answers) is not tuple or not 1 <= len(answers) <= _MAX_DNS_ANSWERS:
        raise CanaryProxyError("upstream_unavailable")
    qualified = []
    for value in answers:
        try:
            if type(value) is not str or len(value) > 39 or "%" in value:
                raise ValueError
            address = ipaddress.ip_address(value)
        except ValueError:
            raise CanaryProxyError("upstream_unavailable") from None
        if (
            not address.is_global
            or address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or (
                isinstance(address, ipaddress.IPv4Address)
                and any(address in network for network in _V4_SPECIAL)
            )
            or (
                isinstance(address, ipaddress.IPv6Address)
                and (
                    address not in _V6_GLOBAL_UNICAST
                    or any(address in network for network in _V6_TUNNEL_PREFIXES)
                )
            )
        ):
            raise CanaryProxyError("upstream_unavailable")
        qualified.append(address)
    return qualified[0]


def _connect(
    outlet: socket.socket,
    destination: str | tuple[str, int],
    deadline_ns: int,
    cancelled: Event,
) -> None:
    _remaining_ms(deadline_ns, cancelled)
    status = outlet.connect_ex(destination)
    if status in {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR}:
        poller = select.poll()
        poller.register(outlet, select.POLLOUT)
        _events(poller, deadline_ns, cancelled)
        status = outlet.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if status:
        raise CanaryProxyError("upstream_unavailable")
    _remaining_ms(deadline_ns, cancelled)


def _dns_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise CanaryProxyError("resolver_unavailable")
        result[key] = value
    return result


def _resolve_ipv4_reply(raw: bytes) -> tuple[str, ...]:
    response = json.loads(raw, object_pairs_hook=_dns_object)
    if type(response) is not dict or set(response) != {"parameters"}:
        raise CanaryProxyError("resolver_unavailable")
    parameters = response["parameters"]
    if type(parameters) is not dict or set(parameters) != {
        "addresses",
        "name",
        "flags",
    }:
        raise CanaryProxyError("resolver_unavailable")
    flags = parameters["flags"]
    addresses = parameters["addresses"]
    # A CNAME's canonical reply name may differ. Only the attached numeric
    # addresses are used. The original CONNECT host and SNI stay unchanged.
    if (
        type(parameters["name"]) is not str
        or not 1 <= len(parameters["name"]) <= 255
        or type(flags) is not int
        or not 0 <= flags < 2**64
        or flags & 0x1F != _DNS_PROTOCOL
        or not flags & _DNS_ALLOWED_ORIGIN
        or flags & _DNS_OTHER_ORIGIN
        or type(addresses) is not list
        or not 1 <= len(addresses) <= _MAX_DNS_ANSWERS
    ):
        raise CanaryProxyError("resolver_unavailable")
    result = []
    for answer in addresses:
        if type(answer) is not dict or set(answer) - {"ifindex"} != {
            "family",
            "address",
        }:
            raise CanaryProxyError("resolver_unavailable")
        ifindex = answer.get("ifindex")
        if (
            type(answer["family"]) is not int
            or answer["family"] != socket.AF_INET
            or (
                ifindex is not None
                and (type(ifindex) is not int or not 0 <= ifindex < 2**31)
            )
            or type(answer["address"]) is not list
            or len(answer["address"]) != 4
            or any(
                type(octet) is not int or not 0 <= octet <= 255
                for octet in answer["address"]
            )
        ):
            raise CanaryProxyError("resolver_unavailable")
        result.append(str(ipaddress.IPv4Address(bytes(answer["address"]))))
    return tuple(result)


def resolve_openai_canary_ipv4(
    host: str, deadline_ns: int, cancelled: Event
) -> tuple[str, ...]:
    """Resolve one fixed hostname through the system manager's local resolver."""
    return _resolve_relay_ipv4(host, deadline_ns, cancelled, RelayUpstream.OPENAI)


def _resolve_gemini_worker_ipv4(
    host: str, deadline_ns: int, cancelled: Event
) -> tuple[str, ...]:
    return _resolve_relay_ipv4(host, deadline_ns, cancelled, RelayUpstream.GEMINI)


def _resolve_relay_ipv4(
    host: str, deadline_ns: int, cancelled: Event, upstream: RelayUpstream
) -> tuple[str, ...]:
    if type(host) is not str or host not in _HOSTS[upstream].values():
        raise CanaryProxyError("resolver_unavailable")
    request = (
        json.dumps(
            {
                "method": "io.systemd.Resolve.ResolveHostname",
                "parameters": {
                    "name": host + ".",
                    "family": socket.AF_INET,
                    "flags": _DNS_QUERY_FLAGS,
                },
            },
            separators=(",", ":"),
        ).encode("ascii")
        + b"\0"
    )
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as resolver:
            resolver.setblocking(False)
            _connect(resolver, _RESOLVER_PATH, deadline_ns, cancelled)
            credentials = resolver.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size
            )
            if _PEER_CREDENTIALS.unpack(credentials) != _RESOLVER_PEER:
                raise CanaryProxyError("resolver_unavailable")
            _send(resolver, request, deadline_ns, cancelled)
            reply = bytearray()
            while len(reply) < _DNS_REPLY_LIMIT:
                block = _receive(
                    resolver, _DNS_REPLY_LIMIT - len(reply), deadline_ns, cancelled
                )
                if not block:
                    break
                reply.extend(block)
                terminator = reply.find(0)
                if terminator >= 0:
                    if terminator == len(reply) - 1:
                        _remaining_ms(deadline_ns, cancelled)
                        result = _resolve_ipv4_reply(bytes(reply[:-1]))
                        _remaining_ms(deadline_ns, cancelled)
                        return result
                    break
    except (OSError, ValueError, RecursionError, struct.error):
        raise CanaryProxyError("resolver_unavailable") from None
    raise CanaryProxyError("resolver_unavailable")


@contextmanager
def _dial(
    address: _Address, deadline_ns: int, cancelled: Event
) -> Iterator[socket.socket]:
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_STREAM) as outlet:
        outlet.setblocking(False)
        _connect(outlet, (str(address), 443), deadline_ns, cancelled)
        yield outlet


@dataclass
class _Direction:
    source: socket.socket
    destination: socket.socket
    pending: bytes = b""
    eof: bool = False

    def register(self, interest: dict[int, int]) -> None:
        if self.eof:
            return
        if self.pending:
            descriptor = self.destination.fileno()
            event = select.POLLOUT
        else:
            descriptor = self.source.fileno()
            event = select.POLLIN
        interest[descriptor] = interest.get(descriptor, 0) | event

    def advance(self, ready: dict[int, int]) -> bool:
        if self.eof:
            return False
        try:
            if self.pending and self.destination.fileno() in ready:
                sent = self.destination.send(self.pending)
                if not sent:
                    raise CanaryProxyError("transport_unavailable")
                self.pending = self.pending[sent:]
                return True
            elif not self.pending and self.source.fileno() in ready:
                self.pending = self.source.recv(_COPY_SIZE)
                if not self.pending:
                    self.eof = True
                    self.destination.shutdown(socket.SHUT_WR)
        except BlockingIOError:
            pass
        return False


def _forward(
    client: socket.socket, outlet: socket.socket, deadline_ns: int, cancelled: Event
) -> None:
    directions = (_Direction(client, outlet), _Direction(outlet, client))
    idle_deadline = monotonic_ns() + _TUNNEL_IDLE_NS
    while not all(direction.eof for direction in directions):
        interest: dict[int, int] = {}
        for direction in directions:
            direction.register(interest)
        poller = select.poll()
        for descriptor, events in interest.items():
            poller.register(descriptor, events)
        ready = _events(poller, min(deadline_ns, idle_deadline), cancelled)
        for direction in directions:
            _remaining_ms(min(deadline_ns, idle_deadline), cancelled)
            if direction.advance(ready):
                idle_deadline = monotonic_ns() + _TUNNEL_IDLE_NS


def relay_openai_canary_connection(
    client: socket.socket,
    *,
    deadline_ns: int,
    cancelled: Event,
    resolve: _Resolver,
    upstream: RelayUpstream = RelayUpstream.OPENAI,
) -> None:
    """Consume one TCP socket accepted by the owner's qualified v1 listener.

    The owner bounds concurrent handlers, keeps the invocation and listener
    qualified, and supplies a resolver that honors the passed deadline and
    cancellation. The resolver returns numeric addresses for the given fixed
    hostname, ordered by preference. This function owns both connection ends.
    """
    if type(client) is not socket.socket:
        raise CanaryProxyError("socket_invalid")
    try:
        with client:
            if type(upstream) is not RelayUpstream:
                raise CanaryProxyError("activation_scope_invalid")
            _remaining_ms(deadline_ns, cancelled)
            if (
                client.family != socket.AF_INET
                or client.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                != socket.SOCK_STREAM
                or client.get_inheritable()
                or client.getsockname()[0] != "127.0.0.1"
                or client.getpeername()[0] != "127.0.0.1"
            ):
                raise CanaryProxyError("socket_invalid")
            client.setblocking(False)
            setup_deadline = min(deadline_ns, monotonic_ns() + _SETUP_NS)
            host = _read_connect(client, setup_deadline, cancelled, upstream)
            # CONNECT clients wait for this status before sending the TLS hello.
            _send(client, _CONNECTED, setup_deadline, cancelled)
            wire, hello = _read_client_hello(client, setup_deadline, cancelled)
            _verify_sni(wire, hello, host)
            _require_client_open(client)
            address = _qualified_address(resolve, host, setup_deadline, cancelled)
            _require_client_open(client)
            with _dial(address, setup_deadline, cancelled) as outlet:
                _require_client_open(client)
                _send(outlet, wire, setup_deadline, cancelled)
                _forward(client, outlet, deadline_ns, cancelled)
    except OSError:
        raise CanaryProxyError("transport_unavailable") from None


def _run_relay_worker(
    listener: socket.socket,
    poller: select.poll,
    deadline_ns: int,
    cancelled: Event,
    upstream: RelayUpstream,
) -> None:
    reported = False
    resolve = (
        resolve_openai_canary_ipv4
        if upstream is RelayUpstream.OPENAI
        else _resolve_gemini_worker_ipv4
    )
    try:
        while True:
            try:
                ready = _events(poller, deadline_ns, cancelled)
            except CanaryProxyError:
                return
            if ready.get(listener.fileno()) != select.POLLIN:
                raise CanaryProxyError("listener_unavailable")
            try:
                client, _ = listener.accept()
            except BlockingIOError:
                # The other worker can take the pending connection first.
                continue
            try:
                relay_openai_canary_connection(
                    client,
                    deadline_ns=deadline_ns,
                    cancelled=cancelled,
                    resolve=resolve,
                    upstream=upstream,
                )
            except CanaryProxyError as error:
                # Record one bounded result per worker without exposing request data.
                if not reported:
                    reported = True
                    reason = str(error)
                    if reason not in {
                        "closed",
                        "client_hello_invalid",
                        "connect_invalid",
                        "transport_unavailable",
                        "upstream_unavailable",
                    }:
                        reason = "connection_rejected"
                    try:
                        print(
                            f"HIVE_V1_RELAY_CONNECTION {reason}",
                            file=sys.stderr,
                            flush=True,
                        )
                    except OSError:
                        pass
    finally:
        cancelled.set()


def serve_openai_canary_attempt(
    listener: socket.socket,
    *,
    deadline_ns: int,
    cancelled: Event,
    ready: Callable[[], None] | None = None,
    stopping: Callable[[], bool] | None = None,
    upstream: RelayUpstream = RelayUpstream.OPENAI,
) -> None:
    """Consume one exclusively transferred activation listener for one attempt.

    The caller must independently qualify the listener's v1/GPT1 activation,
    boot and lifetime. Use a fresh attempt-local cancellation event and set it
    on revocation. This function also sets it on worker or owner shutdown. The
    socket checks qualify the local endpoint, which alone cannot attest its
    namespace or activation origin. No new listener, lookup source or upstream
    retry is created. The two workers poll cooperatively and own every accepted
    connection through completion. Return after cancellation or expiry and
    after both workers have stopped and the listener has closed. A service
    readiness callback runs only after the listener and lifetime are valid.
    """
    if type(listener) is not socket.socket:
        raise CanaryProxyError("listener_invalid")
    with listener:
        if type(deadline_ns) is not int or type(cancelled) is not Event or type(upstream) is not RelayUpstream:
            raise CanaryProxyError("lifetime_invalid")
        try:
            if (
                listener.get_inheritable()
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN)
                != socket.AF_INET
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
                != socket.SOCK_STREAM
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL)
                != socket.IPPROTO_TCP
                or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
                or listener.getsockname() != OPENAI_CANARY_LISTEN_ADDRESS
            ):
                raise CanaryProxyError("listener_invalid")
            listener.setblocking(False)
        except OSError:
            raise CanaryProxyError("listener_invalid") from None
        try:
            _remaining_ms(deadline_ns, cancelled)
        except CanaryProxyError:
            return

        launch = Event()

        def relay(poller: select.poll) -> None:
            launch.wait()
            if not cancelled.is_set():
                _run_relay_worker(listener, poller, deadline_ns, cancelled, upstream)

        with ThreadPoolExecutor(max_workers=_RELAY_WORKERS) as workers:
            try:
                running = set()
                for _ in range(_RELAY_WORKERS):
                    poller = select.poll()
                    poller.register(listener, select.POLLIN)
                    running.add(workers.submit(relay, poller))
                if stopping is not None and stopping():
                    return
                try:
                    _remaining_ms(deadline_ns, cancelled)
                except CanaryProxyError:
                    return
                if ready is not None:
                    ready()
                launch.set()
                while running:
                    if stopping is not None and stopping():
                        break
                    done, running = wait(
                        running, timeout=_POLL_MS / 1000, return_when=FIRST_COMPLETED
                    )
                    for worker in done:
                        worker.result()
            finally:
                cancelled.set()
                launch.set()


def _socket_network_namespace_cookie(connection: socket.socket) -> int:
    option = _linux_socket_number("SO_NETNS_COOKIE", 71)
    return _NETNS_COOKIE.unpack(
        connection.getsockopt(socket.SOL_SOCKET, option, _NETNS_COOKIE.size)
    )[0]


def serve_activated_openai_canary_attempt(
    *,
    expected_agent_namespace_cookie: int,
    deadline_ns: int | None,
    cancelled: Event,
    ready: Callable[[], None] | None = None,
    stopping: Callable[[], bool] | None = None,
    upstream: RelayUpstream = RelayUpstream.OPENAI,
) -> None:
    """Claim the live socket for the qualified v1/GPT1 owner."""
    if (
        type(expected_agent_namespace_cookie) is not int
        or not 1 <= expected_agent_namespace_cookie < 2**64
        or (deadline_ns is not None and type(deadline_ns) is not int)
        or type(cancelled) is not Event
        or type(upstream) is not RelayUpstream
        or (upstream is RelayUpstream.GEMINI and deadline_ns is None)
    ):
        raise CanaryProxyError("activation_scope_invalid")
    # A managed listener is stopped by its Root session owner and systemd.
    # Network setup and cooperative per-connection polling remain bounded.
    lifetime = (2**63 - 1) if deadline_ns is None else deadline_ns
    try:
        _remaining_ms(lifetime, cancelled)
        with _lease_systemd_activated_socket(OPENAI_CANARY_ACTIVATION_NAME) as listener:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as host:
                # The relay keeps the host namespace for the bounded upstream.
                # The inherited listener belongs to the independently bound agent.
                if (
                    _socket_network_namespace_cookie(host)
                    == expected_agent_namespace_cookie
                    or _socket_network_namespace_cookie(listener)
                    != expected_agent_namespace_cookie
                ):
                    raise CanaryProxyError("activation_scope_invalid")
            serve_openai_canary_attempt(
                listener,
                deadline_ns=lifetime,
                cancelled=cancelled,
                ready=ready,
                stopping=stopping,
                upstream=upstream,
            )
    except (ValueError, OSError, struct.error):
        raise CanaryProxyError("activation_unavailable") from None
