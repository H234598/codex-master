"""Replace the prepared V2 launcher with an attested native app-server."""

from contextlib import AbstractContextManager, ExitStack, contextmanager
import os
import socket
import struct
from typing import Iterator, NoReturn

from the_hive.fleet_agent_launcher import (
    LauncherError,
    _AgentStartLocalPins,
    _prepare_agent_start_launch,
)
from the_hive.fleet_home_broker_client import AgentStartExpectation, AttestedAgentStart
from the_hive.fleet_home_broker_client_seqpacket import (
    AgentStartResponderIdentity,
    AgentStartResponderVerifier,
    _require_live_responder_pidfd,
    _validate_responder,
)
from the_hive.fleet_home_broker_seqpacket import _remaining_agent_start_ns

V1_STDIO_PATH = "/run/the-hive-home-broker/v1-stdio.sock"
_CREDENTIALS = struct.Struct("=iII")
_MAX_PEER_CONTEXT = 1024  # Python's bytes-form getsockopt bound.


@contextmanager
def _lease_root_stdio(
    responder: AgentStartResponderIdentity,
    verify_responder: AgentStartResponderVerifier,
    deadline_ns: int,
) -> Iterator[socket.socket]:
    _validate_responder(responder)
    if responder.uid != 0:
        raise LauncherError("agent start stdio peer is unavailable")
    _remaining_agent_start_ns(deadline_ns)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        pidfd = os.pidfd_open(responder.pid, 0)
        try:
            if os.get_inheritable(pidfd):
                raise LauncherError("agent start stdio peer is unavailable")
            _require_live_responder_pidfd(pidfd, responder.pid)
            channel.settimeout(min(_remaining_agent_start_ns(deadline_ns) / 1e9, 60))
            channel.connect(V1_STDIO_PATH)
            channel.setblocking(True)
            credential = channel.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size
            )
            label = channel.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERSEC, _MAX_PEER_CONTEXT
            )
            if (
                channel.get_inheritable()
                or channel.getpeername() != V1_STDIO_PATH
                or _CREDENTIALS.unpack(credential)
                != (responder.pid, responder.uid, responder.gid)
                or label
                not in (responder.security_label, responder.security_label[:-1])
                or verify_responder(responder, pidfd, deadline_ns=deadline_ns)
                is not True
            ):
                raise LauncherError("agent start stdio peer is unavailable")
            _require_live_responder_pidfd(pidfd, responder.pid)
            _remaining_agent_start_ns(deadline_ns)
        finally:
            os.close(pidfd)
        yield channel


@contextmanager
def _replace_stdio(channel: socket.socket) -> Iterator[None]:
    # A launcher failure must restore the original streams before control
    # returns to its owner. The originals are close-on-exec on the success path.
    with ExitStack() as restore:
        for standard in (0, 1):
            inheritable = os.get_inheritable(standard)
            backup = os.dup(standard)
            restore.callback(os.close, backup)
            restore.callback(os.dup2, backup, standard, inheritable=inheritable)
            os.dup2(channel.fileno(), standard, inheritable=True)
        yield


def exec_attested_agent_start(
    expected: AgentStartExpectation,
    attested_start: AbstractContextManager[AttestedAgentStart],
    *,
    pins: _AgentStartLocalPins,
    responder: AgentStartResponderIdentity,
    verify_responder: AgentStartResponderVerifier,
    deadline_ns: int,
) -> NoReturn:
    """Consume the independently prepared launcher inputs and replace this process.

    Invoke in the dedicated agent bootstrap process using a fresh CHPB Claim
    lease and the same confirmed broker identity as in that exchange.
    """
    executable = None
    try:
        with attested_start as attested:
            with _prepare_agent_start_launch(expected, attested, pins=pins) as plan:
                executable = os.dup(plan.executable_fd)
                argv = plan.argv
                environment = dict(plan.environment)
        if executable is None or executable <= 2 or os.get_inheritable(executable):
            raise LauncherError("agent start program is unavailable")
        with _lease_root_stdio(responder, verify_responder, deadline_ns) as channel:
            if channel.fileno() <= 2:
                raise LauncherError("agent start stdio is unavailable")
            with _replace_stdio(channel):
                _remaining_agent_start_ns(deadline_ns)
                os.execve(executable, argv, environment)
    except Exception:
        raise LauncherError("agent start native exec failed") from None
    finally:
        if executable is not None:
            os.close(executable)
    raise LauncherError("agent start native exec did not replace the bootstrap")
