"""Start a native provider from an independently attested V2 launcher."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, contextmanager
import os
from secrets import token_hex
import socket
import ssl
import stat
import struct
from typing import NoReturn

from the_hive.fleet_agent_launcher import (
    LauncherError,
    _AgentStartLocalPins,
    _check_v2_home,
    _check_v2_python_interpreter,
    _check_v2_staged_auth,
    _lease_v2_path,
    _prepare_agent_start_launch,
    _validate_v2_launch_inputs,
)
from the_hive.fleet_home_broker_client import (
    AgentStartExpectation,
    AttestedAgentStart,
    receive_attested_agent_start,
)
from the_hive.fleet_home_broker_client_seqpacket import (
    AgentStartResponderIdentity,
    AgentStartResponderVerifier,
    SeqpacketAgentStartClientOperations,
    _require_live_responder_pidfd,
    _validate_responder,
)
from the_hive.fleet_home_broker_protocol import (
    AgentStartClaim,
    ChpbMessageKind,
    _DYNAMIC_WORKER_PRINCIPAL_ID_RE,
    agent_start_home_path_for_mcs,
)
from the_hive.fleet_home_broker_seqpacket import _remaining_agent_start_ns
from the_hive.fleet_home_broker_system import SOCKET_PATH
from the_hive.fleet_openai_canary_proxy import OPENAI_CANARY_LISTEN_ADDRESS
from the_hive.fleet_openai_canary_relay_service import _restrict_tcp_connect_only
from the_hive.fleet_v1_openai_stream_scope import receive_v1_proxy_permission
from the_hive.hive_policy import MAX_COMMON_POLICY_BYTES

_SYSTEMD_ACTIVATION_CREDENTIALS = (1, 0, 0)
V1_STDIO_PATH = "/run/the-hive-home-broker/v1-stdio.sock"
V1_CA_BUNDLE_CREDENTIAL = "the-hive-v1-ca-bundle.pem"
_CREDENTIALS = struct.Struct("=iII")
_MAX_PEER_CONTEXT = 1024  # Python's bytes-form getsockopt bound.


@contextmanager
def _lease_broker_claim(
    expected: AgentStartExpectation,
    responder: AgentStartResponderIdentity,
    verify_responder: AgentStartResponderVerifier,
    deadline_ns: int,
) -> Iterator[AttestedAgentStart]:
    _remaining_agent_start_ns(deadline_ns)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
        connection.settimeout(min(_remaining_agent_start_ns(deadline_ns) / 1e9, 60))
        connection.connect(SOCKET_PATH)
        connection.setblocking(True)
        credentials = connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, _CREDENTIALS.size
        )
        if (
            connection.get_inheritable()
            or connection.getpeername() != SOCKET_PATH
            or _CREDENTIALS.unpack(credentials) != _SYSTEMD_ACTIVATION_CREDENTIALS
        ):
            raise LauncherError("agent start activation socket is unavailable")
        _remaining_agent_start_ns(deadline_ns)
        transport = SeqpacketAgentStartClientOperations(
            connection,
            responder=responder,
            verify_responder=verify_responder,
            deadline_ns=deadline_ns,
        )
        claim = AgentStartClaim(
            expected.release.broker_protocol,
            ChpbMessageKind.AGENT_START_CLAIM,
            token_hex(16),
        )
        with receive_attested_agent_start(claim, expected, transport) as attested:
            yield attested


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
    require_openai_relay: bool = False,
) -> NoReturn:
    """Consume the independently prepared launcher inputs and replace this process.

    Invoke in the dedicated agent bootstrap process using a fresh CHPB Claim
    lease and the same confirmed broker identity as in that exchange.
    """
    executable = None
    try:
        _remaining_agent_start_ns(deadline_ns)
        if type(require_openai_relay) is not bool:
            raise LauncherError("agent start relay requirement is invalid")
        with attested_start as attested:
            with _prepare_agent_start_launch(expected, attested, pins=pins) as plan:
                executable = os.dup(plan.executable_fd)
                argv = plan.argv
                environment = dict(plan.environment)
                # SQLite needs writable scratch inside the verified agent Home.
                environment["SQLITE_TMPDIR"] = environment["HOME"]
                if expected.principal_id and _DYNAMIC_WORKER_PRINCIPAL_ID_RE.fullmatch(
                    expected.principal_id
                ):
                    # The sandbox builder keeps its mount registry in TMPDIR.
                    # The Worker permission profile excludes TMPDIR as a write grant.
                    environment["TMPDIR"] = environment["HOME"]
        if executable is None or executable <= 2 or os.get_inheritable(executable):
            raise LauncherError("agent start program is unavailable")
        with _lease_root_stdio(responder, verify_responder, deadline_ns) as (
            channel,
            finish_verification,
        ):
            if channel.fileno() <= 2:
                raise LauncherError("agent start stdio is unavailable")
            if require_openai_relay:
                environment["HTTPS_PROXY"] = receive_v1_proxy_permission(
                    channel, deadline_ns
                )
                _restrict_tcp_connect_only(OPENAI_CANARY_LISTEN_ADDRESS[1])
                environment["SSL_CERT_FILE"] = (
                    f"/run/credentials/{expected.unit_name}/{V1_CA_BUNDLE_CREDENTIAL}"
                )
                with _lease_v2_path(
                    agent_start_home_path_for_mcs(expected.mcs_pair),
                    {executable},
                    program=False,
                ) as home:
                    _check_v2_home(home, home, expected.home_directory, pins)
                    _check_v2_staged_auth(home, pins, expected.mcs_pair)
            with _replace_stdio(channel):
                finish_verification()
                os.execve(executable, argv, environment)
    except Exception:
        raise LauncherError("agent start native exec failed") from None
    finally:
        if executable is not None:
            os.close(executable)
    raise LauncherError("agent start native exec did not replace the bootstrap")


def launch_prepared_v1(
    expected: AgentStartExpectation,
    *,
    pins: _AgentStartLocalPins,
    responder: AgentStartResponderIdentity,
    verify_responder: AgentStartResponderVerifier,
    deadline_ns: int,
    require_openai_relay: bool = False,
) -> NoReturn:
    """Run the prepared Claim and native exec in the dedicated agent bootstrap."""
    try:
        _remaining_agent_start_ns(deadline_ns)
        _validate_responder(responder)
        if responder.uid != 0 or not callable(verify_responder):
            raise LauncherError("agent start responder is unavailable")
        with ThreadPoolExecutor(max_workers=1) as threads:
            threads.submit(
                exec_attested_agent_start,
                expected,
                _lease_broker_claim(expected, responder, verify_responder, deadline_ns),
                pins=pins,
                responder=responder,
                verify_responder=verify_responder,
                deadline_ns=deadline_ns,
                require_openai_relay=require_openai_relay,
            ).result()
    except Exception:
        raise LauncherError("agent start native execution unavailable") from None
    raise LauncherError("agent start native child returned")


def _read_staged_gemini_policy(home_fd: int, pins: _AgentStartLocalPins) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open("AGENTS.md", flags, dir_fd=home_fd), "rb") as policy:
        info = os.fstat(policy.fileno())
        if (
            info.st_mode != (stat.S_IFREG | 0o600)
            or (info.st_uid, info.st_gid) != (pins.uid, pins.gid)
            or info.st_nlink != 1
            or not 1 <= info.st_size <= MAX_COMMON_POLICY_BYTES
        ):
            raise LauncherError("agent start Gemini policy unavailable")
        data = policy.read(MAX_COMMON_POLICY_BYTES + 1)
        current = os.fstat(policy.fileno())
        if len(data) != info.st_size or current.st_ctime_ns != info.st_ctime_ns:
            raise LauncherError("agent start Gemini policy unavailable")
    return data.decode("utf-8")


def launch_prepared_gemini(
    expected: AgentStartExpectation,
    *,
    pins: _AgentStartLocalPins,
    responder: AgentStartResponderIdentity,
    verify_responder: AgentStartResponderVerifier,
    deadline_ns: int,
    allow_writes: bool,
) -> None:
    """Run the Gemini stream in the verified launcher interpreter."""
    from the_hive.fleet_gemini_worker_stream import (
        serve_gemini_worker_stream,
        signal_gemini_worker_ready,
    )

    def verify_home() -> None:
        with _lease_broker_claim(expected, responder, verify_responder, deadline_ns) as attested:
            _validate_v2_launch_inputs(expected, attested, pins)
            with _lease_v2_path(
                agent_start_home_path_for_mcs(expected.mcs_pair), {attested.fd}, program=False,
            ) as home:
                _check_v2_home(attested.fd, home, expected.home_directory, pins)
                # The separate executable pin is consumed by the project executor owner.
                _check_v2_python_interpreter(os.stat("/proc/self/exe"), os.stat("/usr/bin/python3"))

    selection = expected.gemini_selection
    try:
        _remaining_agent_start_ns(deadline_ns)
        _validate_responder(responder)
        if (
            selection is None
            or pins.staged_auth_sha256 is not None
            or responder.uid != 0
            or not callable(verify_responder)
            or type(allow_writes) is not bool
        ):
            raise LauncherError("agent start Gemini preparation is invalid")
        # The Claim transport requires a cooperative I/O thread. Join it before
        # restricting the launcher's own thread and entering the provider stream.
        with ThreadPoolExecutor(max_workers=1) as threads:
            threads.submit(verify_home).result()

        tls = ssl.create_default_context(
            cafile=f"/run/credentials/{expected.unit_name}/{V1_CA_BUNDLE_CREDENTIAL}"
        )
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        with _lease_root_stdio(responder, verify_responder, deadline_ns) as (
            channel,
            finish_verification,
        ):
            if channel.fileno() <= 2:
                raise LauncherError("agent start stdio is unavailable")
            # Enable credential capture before Root can transition to the worker protocol.
            channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            receive_v1_proxy_permission(channel, deadline_ns)
            _restrict_tcp_connect_only(OPENAI_CANARY_LISTEN_ADDRESS[1])
            with _lease_v2_path(
                agent_start_home_path_for_mcs(expected.mcs_pair), set(), program=False
            ) as home:
                _check_v2_home(home, home, expected.home_directory, pins)
                instructions = _read_staged_gemini_policy(home, pins)
            finish_verification()
            credentials = (responder.pid, responder.uid, responder.gid)
            signal_gemini_worker_ready(channel, credentials, deadline_ns=deadline_ns)
            serve_gemini_worker_stream(
                channel, credentials, selection,
                mcs_pair=expected.mcs_pair, tls_context=tls, allow_writes=allow_writes, instructions=instructions,
            )
    except Exception:
        raise LauncherError("agent start Gemini execution unavailable") from None
