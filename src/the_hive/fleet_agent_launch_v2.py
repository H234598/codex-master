"""Replace the prepared V2 launcher with an attested native app-server."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
import os
import socket
import struct
from typing import NoReturn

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
) -> Iterator[tuple[socket.socket, Callable[[], None]]]:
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

            def finish_verification() -> None:
                nonlocal pidfd
                if pidfd is None:
                    raise LauncherError("agent start stdio proof already consumed")
                _require_live_responder_pidfd(pidfd, responder.pid)
                _remaining_agent_start_ns(deadline_ns)
                verified_pidfd, pidfd = pidfd, None
                os.close(verified_pidfd)

            yield channel, finish_verification
        finally:
            if pidfd is not None:
                os.close(pidfd)


@contextmanager
def _replace_standard_fd(standard: int, channel_fd: int) -> Iterator[None]:
    inheritable = os.get_inheritable(standard)
    backup = None
    try:
        backup = os.dup(standard)
        os.dup2(channel_fd, standard, inheritable=True)
        yield
    finally:
        if backup is not None:
            try:
                os.dup2(backup, standard, inheritable=inheritable)
            finally:
                os.close(backup)


@contextmanager
def _replace_stdio(channel: socket.socket) -> Iterator[None]:
    # A launcher failure restores the original streams. Both backups stay
    # close-on-exec on the success path.
    with (
        _replace_standard_fd(0, channel.fileno()),
        _replace_standard_fd(1, channel.fileno()),
    ):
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
        _remaining_agent_start_ns(deadline_ns)
        with attested_start as attested:
            with _prepare_agent_start_launch(expected, attested, pins=pins) as plan:
                executable = os.dup(plan.executable_fd)
                argv = plan.argv
                environment = dict(plan.environment)
        if executable is None or executable <= 2 or os.get_inheritable(executable):
            raise LauncherError("agent start program is unavailable")
        with _lease_root_stdio(responder, verify_responder, deadline_ns) as (
            channel,
            finish_verification,
        ):
            if channel.fileno() <= 2:
                raise LauncherError("agent start stdio is unavailable")
            with _replace_stdio(channel):
                finish_verification()
                os.execve(executable, argv, environment)
    except Exception:
        raise LauncherError("agent start native exec failed") from None
    finally:
        if executable is not None:
            os.close(executable)
    raise LauncherError("agent start native exec did not replace the bootstrap")
