from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from functools import partial
import ipaddress
import json
import os
import socket
import ssl
import subprocess
from threading import Event
from time import monotonic_ns

import pytest

from the_hive import fleet_openai_canary_proxy as proxy
from the_hive.fleet_gemini_worker import open_gemini_worker_relay
from the_hive.fleet_runners import generate_gemini_worker_content


def _request(authority=b"chatgpt.com:443", headers=b""):
    return (
        b"CONNECT "
        + authority
        + b" HTTP/1.1\r\nHost: "
        + authority
        + b"\r\n"
        + headers
        + b"\r\n"
    )


def _hello(host):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    output = ssl.MemoryBIO()
    connection = context.wrap_bio(ssl.MemoryBIO(), output, server_hostname=host)
    with pytest.raises(ssl.SSLWantReadError):
        connection.do_handshake()
    return output.read()


def _status(connection):
    received = bytearray()
    while not received.endswith(b"\r\n\r\n"):
        block = connection.recv(1)
        assert block
        received.extend(block)
    assert received == b"HTTP/1.1 200 Connection Established\r\n\r\n"


def _assert_closed(connection):
    try:
        assert connection.recv(4096) == b""
    except ConnectionResetError:
        pass


def _no_upstream(*_args):
    pytest.fail("the relay reached the upstream boundary")


@contextmanager
def _private_resolver(monkeypatch, tmp_path, *, authenticate=True):
    endpoint = str(tmp_path / "resolve")
    # Unix socket paths have a 108-byte kernel limit. Use an abstract endpoint
    # if pytest's bound workspace path would exceed it.
    if len(os.fsencode(endpoint)) >= 108:
        endpoint = f"\0hive-resolve-{os.getpid()}-{monotonic_ns()}"
    monkeypatch.setattr(proxy, "_RESOLVER_PATH", endpoint)
    if authenticate:
        monkeypatch.setattr(
            proxy, "_RESOLVER_PEER", (os.getpid(), os.getuid(), os.getgid())
        )
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(1) as pool:
        listener.bind(endpoint)
        listener.listen(1)
        listener.settimeout(2)
        yield listener, pool


def _read_dns_query(connection):
    query = bytearray()
    while not query.endswith(b"\0"):
        block = connection.recv(4096)
        assert block and len(query) < 4096
        query.extend(block)
    return json.loads(query[:-1])


def test_native_resolver_exact_query_and_fragmented_reply(monkeypatch, tmp_path):
    with _private_resolver(monkeypatch, tmp_path) as (listener, pool):
        response = pool.submit(
            proxy.resolve_openai_canary_ipv4,
            "auth.openai.com",
            monotonic_ns() + 2_000_000_000,
            Event(),
        )
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(2)
            assert _read_dns_query(peer) == {
                "method": "io.systemd.Resolve.ResolveHostname",
                "parameters": {
                    "name": "auth.openai.com.",
                    "family": socket.AF_INET,
                    "flags": 16804097,
                },
            }
            peer.sendall(b'{"parameters":{"name":"canonical.example","flags":8388609,')
            peer.sendall(
                b'"addresses":[{"family":2,"ifindex":3,"address":[1,1,1,1]},'
                b'{"family":2,"address":[8,8,8,8]}]}}\0'
            )
        assert response.result(2) == ("1.1.1.1", "8.8.8.8")


def test_native_resolver_rejects_wrong_kernel_peer_before_sending(
    monkeypatch, tmp_path
):
    with _private_resolver(monkeypatch, tmp_path, authenticate=False) as (
        listener,
        pool,
    ):
        response = pool.submit(
            proxy.resolve_openai_canary_ipv4,
            "chatgpt.com",
            monotonic_ns() + 2_000_000_000,
            Event(),
        )
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(2)
            assert peer.recv(4096) == b""
        with pytest.raises(proxy.CanaryProxyError, match="resolver_unavailable"):
            response.result(2)


@pytest.mark.parametrize("stop", ("cancel", "deadline"))
def test_native_resolver_closes_stalled_connection(monkeypatch, tmp_path, stop):
    with _private_resolver(monkeypatch, tmp_path) as (listener, pool):
        cancelled = Event()
        timeout_ns = 100_000_000 if stop == "deadline" else 2_000_000_000
        response = pool.submit(
            proxy.resolve_openai_canary_ipv4,
            "chatgpt.com",
            monotonic_ns() + timeout_ns,
            cancelled,
        )
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(2)
            _read_dns_query(peer)
            if stop == "cancel":
                cancelled.set()
            with pytest.raises(proxy.CanaryProxyError, match="resolver_unavailable"):
                response.result(2)
            assert peer.recv(4096) == b""


@pytest.mark.parametrize(
    "reply",
    (
        b'{"error":"io.systemd.Resolve.DNSError"}\0',
        b'{"parameters":{},"parameters":{}}\0',
        b"{}\0{}\0",
        b"x" * 8192,
        b'{"parameters":{"name":"example","flags":8912897,"addresses":'
        b'[{"family":2,"ifindex":3,"address":[8,8,8,8]}]}}\0',
        b'{"parameters":{"name":"example","flags":8388611,"addresses":'
        b'[{"family":2,"ifindex":3,"address":[8,8,8,8]}]}}\0',
        b'{"parameters":{"name":"example","flags":8388609,"addresses":'
        b'[{"family":2,"ifindex":3,"address":[true,1,1,1]}]}}\0',
        b'{"parameters":{"name":"example","flags":8388609,"addresses":'
        b'[{"family":10,"ifindex":3,"address":[8,8,8,8]}]}}\0',
    ),
)
def test_native_resolver_denies_invalid_reply(monkeypatch, tmp_path, reply):
    with _private_resolver(monkeypatch, tmp_path) as (listener, pool):
        response = pool.submit(
            proxy.resolve_openai_canary_ipv4,
            "chatgpt.com",
            monotonic_ns() + 2_000_000_000,
            Event(),
        )
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(2)
            _read_dns_query(peer)
            peer.sendall(reply)
        with pytest.raises(proxy.CanaryProxyError, match="resolver_unavailable"):
            response.result(2)


def test_native_resolver_rechecks_cancellation_after_parsing(monkeypatch, tmp_path):
    cancelled = Event()
    parse = proxy._resolve_ipv4_reply

    def cancel_after_parse(reply):
        parsed = parse(reply)
        cancelled.set()
        return parsed

    monkeypatch.setattr(proxy, "_resolve_ipv4_reply", cancel_after_parse)
    with _private_resolver(monkeypatch, tmp_path) as (listener, pool):
        response = pool.submit(
            proxy.resolve_openai_canary_ipv4,
            "chatgpt.com",
            monotonic_ns() + 2_000_000_000,
            cancelled,
        )
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(2)
            _read_dns_query(peer)
            peer.sendall(
                b'{"parameters":{"name":"chatgpt.com","flags":8388609,'
                b'"addresses":[{"family":2,"address":[8,8,8,8]}]}}\0'
            )
        with pytest.raises(proxy.CanaryProxyError, match="resolver_unavailable"):
            response.result(2)


@pytest.mark.parametrize(
    "scope", ("same_kernel_namespace", "different_bound", "wrong_bound")
)
def test_activation_binds_the_independent_agent_namespace(monkeypatch, scope):
    seen = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        kernel_cookie = proxy._socket_network_namespace_cookie(listener)
        listener_cookie = kernel_cookie + 1
        expected = {
            "same_kernel_namespace": kernel_cookie,
            "different_bound": listener_cookie,
            "wrong_bound": kernel_cookie + 2,
        }[scope]
        actual_cookie = proxy._socket_network_namespace_cookie

        @contextmanager
        def claim(name):
            assert name == "the-hive-v1-openai-relay.socket"
            seen.append("activation")
            yield listener

        def observe(sock):
            if sock is listener and scope != "same_kernel_namespace":
                return listener_cookie
            return actual_cookie(sock)

        def serve(supplied, *, deadline_ns, cancelled, ready, stopping, upstream):
            assert supplied is listener
            assert deadline_ns > monotonic_ns()
            assert not cancelled.is_set()
            assert ready is None
            assert stopping is None
            assert upstream is proxy.RelayUpstream.OPENAI
            seen.append("serve")

        monkeypatch.setattr(proxy, "_lease_systemd_activated_socket", claim)
        monkeypatch.setattr(proxy, "_socket_network_namespace_cookie", observe)
        monkeypatch.setattr(proxy, "serve_openai_canary_attempt", serve)
        if scope == "different_bound":
            proxy.serve_activated_openai_canary_attempt(
                expected_agent_namespace_cookie=expected,
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
            assert seen == ["activation", "serve"]
        else:
            with pytest.raises(proxy.CanaryProxyError, match="activation_unavailable"):
                proxy.serve_activated_openai_canary_attempt(
                    expected_agent_namespace_cookie=expected,
                    deadline_ns=monotonic_ns() + 2_000_000_000,
                    cancelled=Event(),
                )
            assert seen == ["activation"]


@contextmanager
def _relay(
    monkeypatch, *, resolve=_no_upstream, dial=_no_upstream, seconds=2,
    upstream=proxy.RelayUpstream.OPENAI,
):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=2)
        owner_socket, _ = listener.accept()
    with owner_socket, client, ThreadPoolExecutor(1) as workers:
        client.settimeout(2)
        cancelled = Event()
        monkeypatch.setattr(proxy, "_dial", dial)
        result = workers.submit(
            proxy.relay_openai_canary_connection,
            owner_socket,
            deadline_ns=monotonic_ns() + int(seconds * 1e9),
            cancelled=cancelled,
            resolve=resolve,
            upstream=upstream,
        )
        try:
            yield client, result, cancelled
        finally:
            cancelled.set()
    assert owner_socket.fileno() == -1


@pytest.mark.parametrize(
    "wire_request",
    [
        _request(b"other.example:443"),
        _request(b"chatgpt.com:444"),
        _request(b"1.1.1.1:443"),
        _request(b"[2606:4700::1111]:443"),
        _request(b"chatgpt.com.:443"),
        _request(b"chatgpt.com:0443"),
        _request(headers=b"Proxy-Authorization: Basic REDACTED\r\n"),
        _request(headers=b"Authorization: Bearer REDACTED\r\n"),
        _request(headers=b"Content-Length: 1\r\n") + b"x",
        _request(headers=b"Transfer-Encoding: chunked\r\n"),
        _request(headers=b"Host: chatgpt.com:443\r\n"),
        _request(headers=b" User-Agent: folded\r\n"),
        _request(headers=b"User-Agent: " + b"a" * 4096 + b"\r\n"),
        _request().replace(b"CONNECT", b"GET"),
        _request().replace(b"Host: chatgpt.com:443", b"Host: auth.openai.com:443"),
    ],
)
def test_connect_denial_never_resolves_or_opens_upstream(monkeypatch, wire_request):
    with _relay(monkeypatch) as (client, result, _):
        client.sendall(wire_request)
        with pytest.raises(proxy.CanaryProxyError, match="connect_invalid"):
            result.result(2)
        _assert_closed(client)


@pytest.mark.parametrize("host", [None, "auth.openai.com", "other.example"])
def test_missing_or_different_sni_closes_without_sending_local_tls_alert(
    monkeypatch, host
):
    with _relay(monkeypatch) as (client, result, _):
        client.sendall(_request())
        _status(client)
        client.sendall(_hello(host))
        with pytest.raises(proxy.CanaryProxyError, match="client_hello_invalid"):
            result.result(2)
        _assert_closed(client)


def _hello_with_extension(extension, value):
    original = _hello("chatgpt.com")
    body = original[9:]
    cursor = 35 + body[34]
    cursor += 2 + int.from_bytes(body[cursor : cursor + 2], "big")
    cursor += 1 + body[cursor]
    extensions = body[cursor + 2 :]
    assert len(extensions) == int.from_bytes(body[cursor : cursor + 2], "big")
    extensions += extension.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value
    body = body[:cursor] + len(extensions).to_bytes(2, "big") + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"".join(
        original[:3] + len(part).to_bytes(2, "big") + part
        for part in (handshake[:-2], handshake[-2:])
    )


@pytest.mark.parametrize("extension", [0xFE0D, 0xFFCE])
def test_encrypted_sni_extension_after_visible_name_denied_across_records(
    monkeypatch, extension
):
    with _relay(monkeypatch) as (client, result, _):
        client.sendall(_request())
        _status(client)
        client.sendall(_hello_with_extension(extension, b"opaque"))
        with pytest.raises(proxy.CanaryProxyError, match="client_hello_invalid"):
            result.result(2)
        _assert_closed(client)


def test_owner_cancel_during_resolution_prevents_numeric_connect(monkeypatch):
    resolver_entered = Event()

    def resolve(host, _deadline, cancelled):
        assert host == "chatgpt.com"
        resolver_entered.set()
        assert cancelled.wait(1)
        return ("8.8.8.8",)

    with _relay(monkeypatch, resolve=resolve) as (client, result, cancelled):
        client.sendall(_request())
        _status(client)
        client.sendall(_hello("chatgpt.com"))
        assert resolver_entered.wait(1)
        cancelled.set()
        with pytest.raises(proxy.CanaryProxyError, match="closed"):
            result.result(2)
        _assert_closed(client)


def test_client_close_during_resolution_prevents_numeric_connect(monkeypatch):
    resolver_entered = Event()
    continue_resolution = Event()

    def resolve(host, _deadline, _cancelled):
        assert host == "chatgpt.com"
        resolver_entered.set()
        assert continue_resolution.wait(1)
        return ("8.8.8.8",)

    with _relay(monkeypatch, resolve=resolve) as (client, result, _):
        client.sendall(_request())
        _status(client)
        client.sendall(_hello("chatgpt.com"))
        assert resolver_entered.wait(1)
        client.shutdown(socket.SHUT_RDWR)
        client.close()
        continue_resolution.set()
        with pytest.raises(proxy.CanaryProxyError, match="closed"):
            result.result(2)


@pytest.mark.parametrize(
    "addresses",
    [
        (),
        ("8.8.8.8", "127.0.0.1"),
        ("10.0.0.1",),
        ("169.254.1.1",),
        ("224.0.0.1",),
        ("0.0.0.0",),
        ("240.0.0.1",),
        ("100.64.1.1",),
        ("::ffff:8.8.8.8",),
        ("64:ff9b::a00:1",),
        ("fe80::1%lo",),
        ("::",),
        ("ff02::1",),
        ("fd00::1",),
        ("2001:db8::1",),
    ],
)
def test_every_dns_address_is_qualified_before_any_outbound_connection(
    monkeypatch, addresses
):
    def resolve(host, _deadline, _cancelled):
        assert host == "chatgpt.com"
        return addresses

    with _relay(monkeypatch, resolve=resolve) as (client, result, _):
        client.sendall(_request())
        _status(client)
        client.sendall(_hello("chatgpt.com"))
        with pytest.raises(proxy.CanaryProxyError, match="upstream_unavailable"):
            result.result(2)
        _assert_closed(client)


def test_transient_resolution_failure_has_no_dial_or_retry(monkeypatch):
    attempted = []

    def resolve(host, _deadline, _cancelled):
        attempted.append(host)
        raise socket.gaierror(socket.EAI_AGAIN)

    with _relay(monkeypatch, resolve=resolve) as (client, result, _):
        client.sendall(_request(b"auth.openai.com:443"))
        _status(client)
        client.sendall(_hello("auth.openai.com"))
        with pytest.raises(proxy.CanaryProxyError, match="upstream_unavailable"):
            result.result(2)
        _assert_closed(client)
    assert attempted == ["auth.openai.com"]


def test_partial_client_hello_is_bounded_by_owner_deadline(monkeypatch):
    with _relay(monkeypatch, seconds=0.25) as (client, result, _):
        client.sendall(_request())
        _status(client)
        client.sendall(_hello("chatgpt.com")[:13])
        with pytest.raises(proxy.CanaryProxyError, match="closed"):
            result.result(2)
        _assert_closed(client)


@pytest.mark.parametrize("owner_deadline", [145, 900])
def test_tunnel_idle_deadline_moves_only_after_forwarding_bytes(monkeypatch, owner_deadline):
    client, caller = socket.socketpair()
    outlet, remote = socket.socketpair()
    clock = 10
    expected_deadlines = []

    def events(_poller, deadline, cancelled):
        nonlocal clock
        expected_deadlines.append(deadline)
        if len(expected_deadlines) == 1:
            clock = 30
            caller.sendall(b"request")
            return {client.fileno(): proxy.select.POLLIN}
        if len(expected_deadlines) == 2:
            clock = 80
            return {outlet.fileno(): proxy.select.POLLOUT}
        if len(expected_deadlines) == 3:
            clock = 90
            remote.sendall(b"response")
            return {outlet.fileno(): proxy.select.POLLIN}
        if len(expected_deadlines) == 4:
            clock = 120
            return {client.fileno(): proxy.select.POLLOUT}
        clock = deadline
        proxy._remaining_ms(deadline, cancelled)
        pytest.fail("the tunnel must stop at its effective deadline")

    monkeypatch.setattr(proxy, "monotonic_ns", lambda: clock)
    monkeypatch.setattr(proxy, "_TUNNEL_IDLE_NS", 100)
    monkeypatch.setattr(proxy, "_events", events)
    with client, caller, outlet, remote:
        client.setblocking(False)
        outlet.setblocking(False)
        caller.settimeout(1)
        remote.settimeout(1)
        with pytest.raises(proxy.CanaryProxyError, match="closed"):
            proxy._forward(client, outlet, owner_deadline, Event())
        assert remote.recv(32) == b"request"
        assert caller.recv(32) == b"response"
    assert expected_deadlines == [min(owner_deadline, limit) for limit in (110, 110, 180, 180, 220)]


def test_fragmented_tls_records_relay_original_bytes_and_owner_closes(monkeypatch):
    client_hello = _hello("chatgpt.com")
    assert len(client_hello) == 5 + int.from_bytes(client_hello[3:5], "big")
    payload = client_hello[5:]
    fragments = (payload[:11], payload[11:45], payload[45:])
    original = b"".join(
        client_hello[:3] + len(fragment).to_bytes(2, "big") + fragment
        for fragment in fragments
    )
    upstream, remote = socket.socketpair()
    with upstream, remote:
        remote.settimeout(2)

        def dial(address, _deadline, _cancelled):
            assert address == ipaddress.ip_address("8.8.8.8")
            upstream.setblocking(False)
            return upstream

        with _relay(monkeypatch, resolve=lambda *_: ("8.8.8.8",), dial=dial) as (
            client,
            result,
            cancelled,
        ):
            client.sendall(_request(headers=b"Proxy-Connection: Keep-Alive\r\n"))
            _status(client)
            for fragment in (original[:1], original[1:12], original[12:]):
                client.sendall(fragment)
            received = bytearray()
            while len(received) < len(original):
                data = remote.recv(len(original) - len(received))
                assert data
                received.extend(data)
            assert received == original
            remote.sendall(b"opaque-response")
            assert client.recv(4096) == b"opaque-response"
            cancelled.set()
            with pytest.raises(proxy.CanaryProxyError, match="closed"):
                result.result(2)
            assert remote.recv(4096) == client.recv(4096) == b""
            assert upstream.fileno() == -1


@pytest.mark.parametrize(
    ("scope", "hostname"),
    (
        (proxy.RelayUpstream.OPENAI, "chatgpt.com"),
        (proxy.RelayUpstream.GEMINI, "generativelanguage.googleapis.com"),
    ),
)
def test_real_tls_round_trip_keeps_certificate_and_data_end_to_end(
    monkeypatch, tmp_path, scope, hostname
):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            f"/CN={hostname}",
            "-addext",
            f"subjectAltName=DNS:{hostname}",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
        timeout=5,
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client_context = ssl.create_default_context(cafile=str(cert))
    client_context.minimum_version = ssl.TLSVersion.TLSv1_2
    upstream, remote = socket.socketpair()

    def dial(address, _deadline, _cancelled):
        assert address == ipaddress.ip_address("2606:4700::1111")
        upstream.setblocking(False)
        return upstream

    def serve_tls():
        with server.wrap_socket(remote, server_side=True) as peer:
            if scope is proxy.RelayUpstream.GEMINI:
                with peer.makefile("rb") as stream:
                    assert (
                        stream.readline()
                        == b"POST /v1beta/models/gemini-3-flash:generateContent HTTP/1.1\r\n"
                    )
                    headers = {}
                    while (line := stream.readline()) != b"\r\n":
                        assert line
                        name, _, value = line.partition(b":")
                        headers[name.lower()] = value.strip()
                    assert headers[b"host"] == hostname.encode()
                    assert headers[b"x-goog-api-key"] == b"fixture-key"
                    assert json.loads(stream.read(int(headers[b"content-length"]))) == {
                        "contents": []
                    }
                peer.sendall(
                    b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{"ok":true}'
                )
                return
            assert peer.recv(4096) == b"synthetic request"
            peer.sendall(b"synthetic response")
            peer.unwrap().close()

    with upstream, remote, ThreadPoolExecutor(1) as worker:
        remote.settimeout(2)
        remote_result = worker.submit(serve_tls)
        with _relay(
            monkeypatch,
            resolve=lambda *_: ("2606:4700::1111",),
            dial=dial,
            upstream=scope,
        ) as (client, result, _):
            if scope is proxy.RelayUpstream.GEMINI:
                monkeypatch.setenv("NO_PROXY", "*")
                monkeypatch.setenv("HTTPS_PROXY", "http://unused.invalid:1")

                def connect(address, _timeout, _source_address):
                    assert address == proxy.OPENAI_CANARY_LISTEN_ADDRESS
                    return client

                monkeypatch.setattr(socket, "create_connection", connect)
                response = generate_gemini_worker_content(
                    {"contents": []},
                    model="gemini-3-flash",
                    secret="fixture-key",
                    opener=partial(
                        open_gemini_worker_relay, tls_context=client_context
                    ),
                    timeout_seconds=2,
                )
                assert response == {"ok": True}
            else:
                client.sendall(_request(f"{hostname}:443".encode("ascii")))
                _status(client)
                with client_context.wrap_socket(
                    client, server_hostname=hostname
                ) as tls:
                    assert tls.getpeercert()["subjectAltName"] == (("DNS", hostname),)
                    tls.sendall(b"synthetic request")
                    assert tls.recv(4096) == b"synthetic response"
                    tls.unwrap().close()
            remote_result.result(2)
            assert result.result(2) is None


@pytest.mark.parametrize(
    ("scope", "unauthorized"),
    (
        (proxy.RelayUpstream.OPENAI, b"generativelanguage.googleapis.com:443"),
        (proxy.RelayUpstream.GEMINI, b"chatgpt.com:443"),
        (proxy.RelayUpstream.GEMINI, b"aiplatform.googleapis.com:443"),
    ),
)
def test_provider_scope_rejects_other_destinations_before_resolution(
    monkeypatch, scope, unauthorized
):
    with _relay(monkeypatch, upstream=scope) as (client, result, _):
        client.sendall(_request(unauthorized))
        with pytest.raises(proxy.CanaryProxyError, match="connect_invalid"):
            result.result(2)
        _assert_closed(client)


def test_native_dial_uses_validated_numeric_address_and_fixed_https_port(monkeypatch):
    make_socket = socket.socket
    observed = []

    with make_socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)

        class LocalDial:
            def __init__(self, family, kind):
                observed.append((family, kind))
                self.raw = make_socket(socket.AF_INET, socket.SOCK_STREAM)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.raw.close()

            def setblocking(self, value):
                self.raw.setblocking(value)

            def connect_ex(self, endpoint):
                observed.append(endpoint)
                return self.raw.connect_ex(listener.getsockname())

            def getsockopt(self, *args):
                return self.raw.getsockopt(*args)

            def fileno(self):
                return self.raw.fileno()

        monkeypatch.setattr(socket, "socket", LocalDial)
        with proxy._dial(
            ipaddress.ip_address("2606:4700::1111"),
            monotonic_ns() + 2_000_000_000,
            Event(),
        ) as outlet:
            # accept() constructs its own socket using the global constructor.
            monkeypatch.setattr(socket, "socket", make_socket)
            connection, _ = listener.accept()
            with connection:
                assert outlet.raw.getpeername() == listener.getsockname()
                assert observed == [
                    (socket.AF_INET6, socket.SOCK_STREAM),
                    ("2606:4700::1111", 443),
                ]
        assert outlet.raw.fileno() == -1


@contextmanager
def _attempt_listener(*, address=("127.0.0.1", 39777), listening=True):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(address)
        if listening:
            listener.listen(4)
        yield listener


def test_readiness_waits_for_both_workers_and_partial_launch_closes(monkeypatch):
    events = []

    class FailStartingSecondWorker(ThreadPoolExecutor):
        def submit(self, worker, *args):
            if events:
                raise RuntimeError("could not start second worker")
            events.append("submitted")
            return super().submit(worker, *args)

    monkeypatch.setattr(proxy, "ThreadPoolExecutor", FailStartingSecondWorker)
    monkeypatch.setattr(
        proxy, "_run_relay_worker", lambda *args: events.append("worker")
    )
    cancelled = Event()
    with _attempt_listener() as listener:
        with pytest.raises(RuntimeError, match="second worker"):
            proxy.serve_openai_canary_attempt(
                listener,
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=cancelled,
                ready=lambda: events.append("ready"),
            )
        assert listener.fileno() == -1
    assert events == ["submitted"]
    assert cancelled.is_set()


def test_attempt_bridges_main_thread_stop_after_readiness():
    ready = Event()
    stopping = Event()
    cancelled = Event()
    with _attempt_listener() as listener, ThreadPoolExecutor(1) as owner:
        result = owner.submit(
            proxy.serve_openai_canary_attempt,
            listener,
            deadline_ns=monotonic_ns() + 10_000_000_000,
            cancelled=cancelled,
            ready=ready.set,
            stopping=stopping.is_set,
        )
        assert ready.wait(2)
        stopping.set()
        result.result(2)
        assert cancelled.is_set()
        assert listener.fileno() == -1


@contextmanager
def _attempt(monkeypatch, *, seconds=2, already_cancelled=False, dial=_no_upstream):
    monkeypatch.setattr(proxy, "_dial", dial)
    with _attempt_listener() as listener, ThreadPoolExecutor(1) as owner:
        cancelled = Event()
        if already_cancelled:
            cancelled.set()
        result = owner.submit(
            proxy.serve_openai_canary_attempt,
            listener,
            deadline_ns=monotonic_ns() + int(seconds * 1e9),
            cancelled=cancelled,
        )
        try:
            yield listener, cancelled, result
        finally:
            cancelled.set()
    assert listener.fileno() == -1


@pytest.mark.parametrize("stop", ("cancel", "expiry"))
def test_canary_attempt_stops_and_drains_a_stalled_native_dns_connection(
    monkeypatch, tmp_path, stop
):
    with _private_resolver(monkeypatch, tmp_path) as (resolver, _):
        with _attempt(monkeypatch, seconds=0.75 if stop == "expiry" else 3) as (
            listener,
            cancelled,
            result,
        ):
            with socket.create_connection(("127.0.0.1", 39777), timeout=1) as client:
                client.sendall(_request())
                _status(client)
                client.sendall(_hello("chatgpt.com"))
                peer, _ = resolver.accept()
                with peer:
                    peer.settimeout(1)
                    assert _read_dns_query(peer)["parameters"]["name"] == "chatgpt.com."
                    if stop == "cancel":
                        cancelled.set()
                    assert result.result(1) is None
                    assert listener.fileno() == -1
                    _assert_closed(peer)
                    _assert_closed(client)


@pytest.mark.parametrize("stop", ("idle_cancel", "expired", "already_cancelled"))
def test_canary_attempt_releases_listener_without_traffic(monkeypatch, stop):
    with _attempt(
        monkeypatch,
        seconds=-1 if stop == "expired" else 3,
        already_cancelled=stop == "already_cancelled",
    ) as (listener, cancelled, result):
        if stop == "idle_cancel":
            cancelled.set()
        assert result.result(1) is None
        assert listener.fileno() == -1


def test_canary_attempt_allows_two_fixed_hosts_and_keeps_third_outside_relay(
    monkeypatch, tmp_path
):
    with _private_resolver(monkeypatch, tmp_path) as (resolver, _):
        with _attempt(monkeypatch, seconds=4) as (_, cancelled, result):
            address = ("127.0.0.1", 39777)
            with (
                socket.create_connection(address, timeout=1) as chat,
                socket.create_connection(address, timeout=1) as auth,
                socket.create_connection(address, timeout=1) as waiting,
            ):
                chat.sendall(_request())
                auth.sendall(_request(b"auth.openai.com:443"))
                _status(chat)
                _status(auth)
                chat.sendall(_hello("chatgpt.com"))
                auth.sendall(_hello("auth.openai.com"))
                first, _ = resolver.accept()
                second, _ = resolver.accept()
                with first, second:
                    first.settimeout(1)
                    second.settimeout(1)
                    assert {
                        _read_dns_query(peer)["parameters"]["name"]
                        for peer in (first, second)
                    } == {"chatgpt.com.", "auth.openai.com."}
                    waiting.sendall(_request())
                    waiting.settimeout(0.1)
                    with pytest.raises(TimeoutError):
                        waiting.recv(1)
                    # A failed connection releases one slot without retrying its DNS.
                    first.close()
                    _status(waiting)
                    cancelled.set()
                    assert result.result(1) is None
                    _assert_closed(second)
                    for client in (chat, auth, waiting):
                        _assert_closed(client)


def test_silent_established_tunnels_free_both_relay_workers(monkeypatch):
    monkeypatch.setattr(proxy, "_TUNNEL_IDLE_NS", 1_000_000_000)
    monkeypatch.setattr(proxy, "resolve_openai_canary_ipv4", lambda *_: ("8.8.8.8",))
    with ExitStack() as stack:
        upstream = []
        remote = []
        for _ in range(2):
            outlet, peer = socket.socketpair()
            upstream.append(stack.enter_context(outlet))
            remote.append(stack.enter_context(peer))
            outlet.setblocking(False)
            peer.settimeout(3)

        sockets = iter(upstream)
        _, cancelled, result = stack.enter_context(_attempt(monkeypatch, seconds=4, dial=lambda *_: next(sockets)))
        address = ("127.0.0.1", 39777)
        hello = _hello("chatgpt.com")
        clients = [stack.enter_context(socket.create_connection(address, timeout=3)) for _ in remote]
        for client in clients:
            client.sendall(_request())
            _status(client)
            client.sendall(hello)
        for peer in remote:
            received = bytearray()
            while len(received) < len(hello):
                chunk = peer.recv(len(hello) - len(received))
                assert chunk
                received.extend(chunk)
            assert received == hello

        waiting = stack.enter_context(socket.create_connection(address, timeout=3))
        waiting.sendall(_request())
        waiting.settimeout(0.1)
        with pytest.raises(TimeoutError):
            waiting.recv(1)
        waiting.settimeout(3)
        _status(waiting)
        assert not result.done() and not cancelled.is_set()
        for peer in remote:
            _assert_closed(peer)
        cancelled.set()
        assert result.result(1) is None


@pytest.mark.parametrize(
    ("address", "listening", "inherit"),
    [
        (("127.0.0.1", 0), True, False),
        (("0.0.0.0", 39777), True, False),
        (("127.0.0.1", 39777), False, False),
        (("127.0.0.1", 39777), True, True),
    ],
)
def test_canary_attempt_closes_invalid_activation(address, listening, inherit):
    with _attempt_listener(address=address, listening=listening) as listener:
        listener.set_inheritable(inherit)
        with pytest.raises(proxy.CanaryProxyError, match="listener_invalid"):
            proxy.serve_openai_canary_attempt(
                listener, deadline_ns=monotonic_ns() + 1_000_000_000, cancelled=Event()
            )
        assert listener.fileno() == -1


def test_canary_attempt_closes_udp_activation():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 39777))
        with pytest.raises(proxy.CanaryProxyError, match="listener_invalid"):
            proxy.serve_openai_canary_attempt(
                listener, deadline_ns=monotonic_ns() + 1_000_000_000, cancelled=Event()
            )
        assert listener.fileno() == -1


def test_canary_attempt_closes_invalid_lifetime():
    with _attempt_listener() as listener:
        with pytest.raises(proxy.CanaryProxyError, match="lifetime_invalid"):
            proxy.serve_openai_canary_attempt(
                listener, deadline_ns=True, cancelled=Event()
            )
        assert listener.fileno() == -1
