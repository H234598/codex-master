from concurrent.futures import ThreadPoolExecutor
import os
import socket
from threading import Event
from time import monotonic_ns

import pytest

from the_hive.fleet_openai_canary_proxy import _socket_network_namespace_cookie
from the_hive.fleet_v1_openai_stream_scope import (
    V1OpenAIStreamScopeError,
    allow_prequalified_v1_proxy,
    receive_v1_proxy_permission,
)


@pytest.mark.parametrize("matches", (True, False))
def test_v1_proxy_permission_binds_the_actual_agent_to_the_prepared_namespace(matches):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as local:
        cookie = _socket_network_namespace_cookie(local)
    root, agent = socket.socketpair()
    deadline = monotonic_ns() + 2_000_000_000
    with agent, ThreadPoolExecutor(1) as pool:
        granted = pool.submit(receive_v1_proxy_permission, agent, deadline)
        with root:
            if matches:
                # The agent stays silent until the Root peer enables credentials.
                root.setblocking(False)
                with pytest.raises(BlockingIOError):
                    root.recv(1)
                root.setblocking(True)
                allow_prequalified_v1_proxy(
                    root,
                    (os.getpid(), os.getuid(), os.getgid()),
                    cookie,
                    deadline_ns=deadline,
                    cancelled=Event(),
                )
                assert granted.result(3) == "http://127.0.0.1:39777"
                assert root.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 0
                assert agent.getblocking()
            else:
                with pytest.raises(V1OpenAIStreamScopeError):
                    allow_prequalified_v1_proxy(
                        root,
                        (os.getpid(), os.getuid(), os.getgid()),
                        cookie + 1,
                        deadline_ns=deadline,
                        cancelled=Event(),
                    )
        if not matches:
            with pytest.raises(V1OpenAIStreamScopeError):
                granted.result(3)


def test_v1_proxy_permission_rejects_an_unqualified_root_scope_reply():
    root, agent = socket.socketpair()
    with root, agent, ThreadPoolExecutor(1) as pool:
        root.settimeout(2)
        root.sendall(b"THV2RQ\0\0")
        observed = pool.submit(
            receive_v1_proxy_permission, agent, monotonic_ns() + 2_000_000_000
        )
        with root.makefile("rb") as offer:
            message = offer.read(16)
        assert message.startswith(b"THV2NET\0")
        root.sendall(message)
        with pytest.raises(V1OpenAIStreamScopeError):
            observed.result(3)
