from contextlib import contextmanager, nullcontext
from hashlib import sha256
import os
import socket
import subprocess
import sys
from threading import current_thread, main_thread
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from the_hive import fleet_agent_launch_v2 as native
from the_hive.fleet_agent_launcher import LauncherError, _AgentStartLocalPins
from the_hive.fleet_home_broker_client_seqpacket import AgentStartResponderIdentity
from the_hive.fleet_home_broker_protocol import (
    ChpbMessageKind,
    DirectoryIdentity,
    validate_chpb_message,
)
from the_hive.fleet_home_broker_system import SOCKET_PATH


_LABEL = b"system_u:system_r:the_hive_home_broker_t:s0\0"
_RESPONDER = AgentStartResponderIdentity(os.getpid(), 0, 0, _LABEL)


@pytest.mark.parametrize("qualified", (False, True))
def test_prepared_launch_checks_activation_owner_before_single_claim(
    monkeypatch, qualified
):
    seen = []
    responses = []
    expected = SimpleNamespace(release=SimpleNamespace(broker_protocol="CHPB/2"))

    class SocketFixture:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            seen.append("closed")

        def settimeout(self, seconds):
            assert 0 < seconds <= 2

        def connect(self, target):
            assert target == SOCKET_PATH == "/run/the-hive-home-broker/broker.sock"
            seen.append("connected")

        def setblocking(self, flag):
            assert flag is True

        def get_inheritable(self):
            return False

        def getpeername(self):
            return SOCKET_PATH

        def getsockopt(self, level, option, _length):
            assert (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED)
            return native._CREDENTIALS.pack(1 if qualified else os.getpid(), 0, 0)

    def factory(domain, kind):
        assert (domain, kind) == (socket.AF_UNIX, socket.SOCK_SEQPACKET)
        assert current_thread() is not main_thread()
        return SocketFixture()

    def verifier(*_args, **_kwargs):
        return True

    def operations(connection, *, responder, verify_responder, deadline_ns):
        assert responder is _RESPONDER and verify_responder is verifier
        assert deadline_ns > monotonic_ns()
        assert isinstance(connection, SocketFixture)
        seen.append("transport")
        return connection

    @contextmanager
    def receive(claim, incoming, transport):
        assert current_thread() is not main_thread()
        assert incoming is expected and isinstance(transport, SocketFixture)
        assert claim.kind is ChpbMessageKind.AGENT_START_CLAIM
        validate_chpb_message(claim)
        seen.append("claim")
        yield "attested"

    def before_exec(incoming, lease, **_kwargs):
        assert incoming is expected
        with lease as attested:
            responses.append(attested)
        seen.append("kernel_exec")
        raise OSError("test boundary")

    monkeypatch.setattr(native.socket, "socket", factory)
    monkeypatch.setattr(native, "SeqpacketAgentStartClientOperations", operations)
    monkeypatch.setattr(native, "receive_attested_agent_start", receive)
    monkeypatch.setattr(native, "exec_attested_agent_start", before_exec)
    with pytest.raises(LauncherError, match="native execution unavailable"):
        native.launch_prepared_v1(
            expected,
            pins=None,
            responder=_RESPONDER,
            verify_responder=verifier,
            deadline_ns=monotonic_ns() + 2_000_000_000,
        )
    if qualified:
        assert seen == ["connected", "transport", "claim", "closed", "kernel_exec"]
        assert responses == ["attested"]
    else:
        assert seen == ["connected", "closed"]
        assert not responses


@pytest.mark.parametrize(
    "error", ("wrong_pid", "wrong_label", "refused_verifier", "exited_peer", None)
)
def test_stdio_checks_exact_peer_and_closes_pidfd_before_application(
    error, monkeypatch
):
    observed_pidfds = []
    connection_events = []

    class SocketFixture:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            connection_events.append("closed")

        def settimeout(self, delay):
            assert 0 < delay <= 2

        def connect(self, address):
            assert address == native.V1_STDIO_PATH
            connection_events.append("connected")

        def setblocking(self, flag):
            assert flag is True

        def get_inheritable(self):
            return False

        def getpeername(self):
            return native.V1_STDIO_PATH

        def getsockopt(self, level, option, _length):
            assert level == socket.SOL_SOCKET
            if option == socket.SO_PEERCRED:
                pid = responder.pid + 1 if error == "wrong_pid" else responder.pid
                return native._CREDENTIALS.pack(pid, 0, 0)
            assert option == socket.SO_PEERSEC
            return b"other\0" if error == "wrong_label" else _LABEL[:-1]

    def verify(identity, pidfd, *, deadline_ns):
        assert identity == responder
        assert deadline_ns > monotonic_ns()
        observed_pidfds.append(pidfd)
        assert not os.get_inheritable(pidfd)
        return error != "refused_verifier"

    monkeypatch.setattr(native.socket, "socket", lambda *_args: SocketFixture())
    deadline = monotonic_ns() + 2_000_000_000
    process = (
        subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
        )
        if error == "exited_peer"
        else None
    )
    responder = (
        AgentStartResponderIdentity(process.pid, 0, 0, _LABEL)
        if process is not None
        else _RESPONDER
    )
    expected_error = (
        nullcontext()
        if error is None
        else pytest.raises(LauncherError, match="stdio peer")
    )
    if process is not None:
        expected_error = pytest.raises(ValueError, match="responder is not live")
    try:
        with expected_error:
            with native._lease_root_stdio(responder, verify, deadline) as (_, finish):
                os.fstat(observed_pidfds[0])
                if process is not None:
                    process.terminate()
                    process.wait(timeout=2)
                finish()
                with pytest.raises(OSError):
                    os.fstat(observed_pidfds[0])
                with pytest.raises(LauncherError, match="proof already consumed"):
                    finish()
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=2)

    assert connection_events == ["connected", "closed"]
    assert len(observed_pidfds) == int(
        error in ("refused_verifier", "exited_peer", None)
    )
    for pidfd in observed_pidfds:
        with pytest.raises(OSError):
            os.fstat(pidfd)


@pytest.mark.parametrize(
    "relay, scope_available, auth_matches, auth_is_protected, principal_id",
    [
        (False, True, True, True, None),
        (True, True, True, True, "tl-" + "7" * 32),
        (True, True, True, True, "dw-" + "7" * 32),
        (True, False, True, True, None),
        (True, True, False, True, None),
        (True, True, True, False, None),
    ],
)
def test_exec_releases_attested_home_and_execs_the_retained_fd_once(
    monkeypatch, tmp_path, relay, scope_available, auth_matches, auth_is_protected, principal_id
):
    owner_fds = []
    executable_fds = []
    observed_environments = []
    argv = ("/unused/path", "--no-daemon")
    environment = (("HOME", "/bound/home"),)
    home = tmp_path / "agent"
    home.mkdir(mode=0o700)
    home_stat = home.stat()
    expected = SimpleNamespace(
        unit_name=r"the-hive-agent@c1\x2cc9.service",
        mcs_pair="c1,c9",
        principal_id=principal_id,
        home_directory=DirectoryIdentity(
            home_stat.st_dev, home_stat.st_ino, home_stat.st_mode
        ),
    )
    credential = home / "auth.json"
    credential.write_bytes(b"bounded fixture access")
    credential.chmod(0o400)
    pins = _AgentStartLocalPins(
        os.getuid(), os.getgid(), 0o755, sha256(credential.read_bytes()).hexdigest()
    )
    proxy = "http://127.0.0.1:39777"
    env_for_exec = {"HOME": "/bound/home", "SQLITE_TMPDIR": "/bound/home"}
    if principal_id == "dw-" + "7" * 32:
        env_for_exec["TMPDIR"] = "/bound/home"
    if relay:
        env_for_exec.update(
            HTTPS_PROXY=proxy,
            SSL_CERT_FILE=(
                f"/run/credentials/{expected.unit_name}/{native.V1_CA_BUNDLE_CREDENTIAL}"
            ),
        )
    held = []
    checked = []
    scoped_ports = []

    def restrict_port(port):
        scoped_ports.append(port)
        if not scope_available:
            raise ValueError("unavailable")

    @contextmanager
    def attested():
        home_fd = os.open(".", os.O_PATH | os.O_DIRECTORY)
        held.append(home_fd)
        try:
            yield home_fd
        finally:
            os.close(home_fd)

    @contextmanager
    def prepare(_expected, home_fd, *, pins):
        proof_fd = os.dup(home_fd)
        file_fd = os.open(__file__, os.O_RDONLY)
        file_stat = os.fstat(file_fd)
        held.extend((proof_fd, file_fd))
        try:
            yield SimpleNamespace(
                executable_fd=file_fd, argv=argv, environment=environment
            )
        finally:
            os.close(proof_fd)
            os.close(file_fd)
        executable_fds.append(file_stat)

    @contextmanager
    def stdio(responder, verify, deadline):
        assert responder is _RESPONDER
        assert deadline > monotonic_ns()
        for descriptor in held:
            with pytest.raises(OSError):
                os.fstat(descriptor)
        left, right = socket.socketpair()
        with left, right:
            yield left, lambda: checked.append(True)

    @contextmanager
    def launch_home(path, _reserved, *, program):
        assert path.endswith("the-hive-agent-c1,c9") and not program
        fd = os.open(home, os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            if not auth_matches:
                credential.chmod(0o600)
                credential.write_bytes(b"changing the staged access denies exec")
                credential.chmod(0o400)
            yield fd
        finally:
            os.close(fd)

    def execve(fd, passed_argv, passed_environment):
        assert checked == [True]
        owner_fds.append(fd)
        assert os.path.samestat(os.fstat(fd), executable_fds[0])
        assert not os.get_inheritable(fd)
        assert passed_argv == argv
        observed_environments.append(dict(passed_environment))
        raise OSError("private failure")

    monkeypatch.setattr(native, "_prepare_agent_start_launch", prepare)
    monkeypatch.setattr(native, "_lease_v2_path", launch_home)
    monkeypatch.setattr(native, "_lease_root_stdio", stdio)
    monkeypatch.setattr(native, "_replace_stdio", lambda _: nullcontext())
    monkeypatch.setattr(native, "receive_v1_proxy_permission", lambda *_: proxy)
    monkeypatch.setattr(native, "_restrict_tcp_connect_only", restrict_port)
    monkeypatch.setattr(native.os, "execve", execve)

    def auth_context(fd, key):
        assert key == "security.selinux"
        assert os.path.samestat(os.fstat(fd), credential.stat())
        kind = (
            "the_hive_v1_gpt1_auth_t" if auth_is_protected else "the_hive_agent_home_t"
        )
        return f"system_u:object_r:{kind}:s0:c1,c9\0".encode()

    monkeypatch.setattr(native.os, "getxattr", auth_context)
    with pytest.raises(
        LauncherError, match="^agent start native exec failed$"
    ) as caught:
        native.exec_attested_agent_start(
            expected,
            attested(),
            pins=pins,
            responder=_RESPONDER,
            verify_responder=lambda *_args, **_kwargs: True,
            deadline_ns=monotonic_ns() + 2_000_000_000,
            require_openai_relay=relay,
        )
    assert caught.value.__suppress_context__
    assert scoped_ports == ([39777] if relay else [])
    reaches_exec = scope_available and auth_matches and auth_is_protected
    assert len(owner_fds) == int(reaches_exec)
    assert observed_environments == ([env_for_exec] if reaches_exec else [])
    if reaches_exec:
        with pytest.raises(OSError):
            os.fstat(owner_fds[0])


def test_expired_exec_attempt_does_not_enter_the_claim_lease():
    @contextmanager
    def claim():
        pytest.fail("an expired request entered the CHPB Claim lease")
        yield

    with pytest.raises(LauncherError, match="native exec failed"):
        native.exec_attested_agent_start(
            None,
            claim(),
            pins=None,
            responder=_RESPONDER,
            verify_responder=lambda *_args, **_kwargs: True,
            deadline_ns=monotonic_ns() - 1,
        )


@pytest.mark.parametrize("failure_point", ("application", "stdout_replacement"))
def test_stdio_replacement_is_duplex_and_restores_failing_bootstrap(failure_point):
    left, right = socket.socketpair()
    with left, right:
        bootstrap = subprocess.Popen(
            [
                sys.executable,
                "-c",
                """
import os
import socket
import sys
from the_hive.fleet_agent_launch_v2 import _replace_stdio

before = (os.fstat(0), os.fstat(1))
with socket.socket(fileno=int(sys.argv[1])) as channel:
    original_dup2 = os.dup2
    if sys.argv[2] == 'stdout_replacement':
        def fail_stdout(source, target, *, inheritable=True):
            if source == channel.fileno() and target == 1:
                raise MemoryError
            return original_dup2(source, target, inheritable=inheritable)
        os.dup2 = fail_stdout
    descriptors = set(os.listdir('/proc/self/fd'))
    try:
        with _replace_stdio(channel):
            assert sys.argv[2] == 'application'
            assert os.path.samestat(os.fstat(0), os.fstat(1))
            assert os.read(0, 4) == b'ping'
            os.write(1, b'pong')
            raise RuntimeError
    except (RuntimeError, MemoryError):
        assert all(os.path.samestat(before[index], os.fstat(index)) for index in (0, 1))
        assert set(os.listdir('/proc/self/fd')) == descriptors
        os.write(1, b'restored')
""",
                str(right.fileno()),
                failure_point,
            ],
            pass_fds=(right.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
        )
        with bootstrap:
            right.close()
            left.settimeout(3)
            if failure_point == "application":
                left.sendall(b"ping")
                assert left.recv(4) == b"pong"
            assert bootstrap.communicate(timeout=3)[0] == b"restored"
            assert bootstrap.returncode == 0
