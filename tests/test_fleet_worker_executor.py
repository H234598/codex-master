from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
from threading import Event
from time import monotonic_ns
import tomllib

import pytest

from the_hive import fleet_worker_executor
from the_hive import fleet_worker_executor_endpoint as endpoint
from the_hive import fleet_worker_project_handoff as handoff
from the_hive.fleet_native_codex_readback import (
    NativeCodexReadbackError, NativeWorkerWorkspace, receive_credentialed_bytes,
)
from the_hive.fleet_worker_executor_bridge import (
    _executor_request, lease_worker_executor_consumer, relay_worker_executor,
)
from the_hive.native_original import NativeBindingError


def test_worker_executor_accepts_only_the_staged_environment_file(tmp_path, monkeypatch):
    pair = "c1,c9"
    expected = endpoint.worker_executor_config(pair)
    parsed = tomllib.loads(expected.decode())
    assert parsed == {
        "default": "hive-worker",
        "include_local": False,
        "environments": [{
            "id": "hive-worker",
            "program": "/usr/libexec/the-hive-agent-launcher",
            "args": ["worker-executor-stdio", pair],
            "cwd": "/",
        }],
    }
    config = tmp_path / endpoint.WORKER_EXECUTOR_CONFIG
    config.write_bytes(expected)
    config.chmod(0o600)
    monkeypatch.setattr(endpoint.os, "getxattr", lambda *_: b"system_u:object_r:the_hive_agent_home_t:s0:c1,c9\0")
    home = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        endpoint.require_worker_executor_config(home, pair, os.geteuid(), os.getegid())
        config.write_bytes(expected.replace(b"false", b" true"))
        with pytest.raises(NativeBindingError, match="native_worker_executor_config_unverified"):
            endpoint.require_worker_executor_config(home, pair, os.geteuid(), os.getegid())
    finally:
        os.close(home)


def test_worker_executor_socket_has_a_protected_directory_and_exclusive_lifetime(tmp_path, monkeypatch):
    monkeypatch.setattr(endpoint, "_RUNTIME", tmp_path)
    tmp_path.chmod(0o750)
    runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    pair = "c1,c9"
    path = endpoint.worker_executor_socket(pair)
    try:
        with endpoint.lease_worker_executor_listener(runtime, pair, os.getegid()) as listener:
            assert path.parent.stat().st_mode == (stat.S_IFDIR | 0o750)
            assert path.stat().st_mode == (stat.S_IFSOCK | 0o660)
            endpoint.require_worker_executor_listener_scope(listener, os.getpid(), pair)
            with pytest.raises(NativeBindingError, match="native_worker_executor_listener_unverified"):
                endpoint.require_worker_executor_listener_scope(listener, os.getpid(), "c1,c10")
            with pytest.raises(FileExistsError), endpoint.lease_worker_executor_listener(runtime, pair, os.getegid()):
                pytest.fail("the active Worker socket was replaced")
            with listener.accept()[0] as probe:
                assert probe.recv(1) == b""
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
                peer.connect(f"/proc/self/fd/{runtime}/{path.parent.name}/{path.name}")
                with listener.accept()[0] as channel:
                    assert channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                    peer.sendall(b"fixture")
                    assert receive_credentialed_bytes(
                        channel, (os.getpid(), os.getuid(), os.getgid()), 16,
                    ) == b"fixture"
        assert not path.parent.exists()
    finally:
        os.close(runtime)


@pytest.mark.parametrize("foreign_node", [False, True])
def test_worker_executor_retires_only_a_verified_stale_socket(tmp_path, monkeypatch, foreign_node):
    monkeypatch.setattr(endpoint, "_RUNTIME", tmp_path)
    tmp_path.chmod(0o750)
    runtime = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    pair = "c1,c9"
    path = endpoint.worker_executor_socket(pair)
    path.parent.mkdir(mode=0o750)
    try:
        if foreign_node:
            path.write_bytes(b"fixture")
            with pytest.raises(NativeBindingError, match="native_worker_executor_socket_unverified"):
                with endpoint.lease_worker_executor_listener(runtime, pair, os.getegid()):
                    pytest.fail("the foreign entry was replaced")
            assert path.read_bytes() == b"fixture"
        else:
            with socket.socket(socket.AF_UNIX) as abandoned:
                abandoned.bind(f"/proc/self/fd/{runtime}/{path.parent.name}/{path.name}")
                path.chmod(0o660)
            with endpoint.lease_worker_executor_listener(runtime, pair, os.getegid()) as listener:
                assert listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
            assert not path.parent.exists()
    finally:
        os.close(runtime)


def test_executor_scratch_is_a_private_child_of_the_held_producer(tmp_path):
    root = tmp_path / "producer"
    root.mkdir(mode=0o700)
    if os.geteuid() == 0:
        identity = (1234, 1235)
        os.chown(root, *identity)
    else:
        identity = (os.geteuid(), os.getegid())
    producer = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with fleet_worker_executor.lease_executor_scratch(producer, identity) as scratch:
            [path] = root.iterdir()
            info = os.fstat(scratch)
            assert os.path.samestat(info, path.stat())
            assert (info.st_uid, info.st_gid, info.st_mode & 0o777) == (*identity, 0o700)
        assert path.is_dir()
        with pytest.raises(OSError):
            os.fstat(scratch)
    finally:
        os.close(producer)


def test_executor_returns_scratch_through_held_inodes(tmp_path):
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    nested = scratch / "nested"
    nested.mkdir(mode=0o700)
    data = nested / "data"
    data.write_bytes(b"worker result")
    external = tmp_path / "external"
    external.write_bytes(b"external")
    (scratch / "link").symlink_to(external)
    descriptor = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
    owner = os.geteuid(), os.getegid()
    mount = fleet_worker_executor.LocalFleetHomeV2Filesystem.mount_id(descriptor)
    try:
        fleet_worker_executor._return_scratch_directory(descriptor, mount, owner, owner)
        assert data.read_bytes() == b"worker result"
        assert (scratch / "link").is_symlink()
        assert external.read_bytes() == b"external"
        (scratch / "unexpected-hardlink").hardlink_to(external)
        with pytest.raises(NativeBindingError, match="native_worker_executor_scratch_return_unverified"):
            fleet_worker_executor._return_scratch_directory(descriptor, mount, owner, owner)
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("exit_status", [0, -9, None])
def test_executor_returns_scratch_only_after_a_normal_exit(exit_status):
    events = []

    class Process:
        stdin = stdout = None

        def wait(self, *, timeout):
            events.append("wait")
            if exit_status is None and events == ["wait"]:
                raise subprocess.TimeoutExpired("executor", timeout)
            return exit_status

        def kill(self):
            events.append("kill")

    fleet_worker_executor._reap_worker_executor(Process(), lambda: events.append("return"))
    assert events == {
        0: ["wait", "return"], -9: ["wait"], None: ["wait", "kill", "wait"],
    }[exit_status]


@pytest.mark.parametrize("effective_uid, identity, scratch_uid", [
    (1000, None, 1000),
    (0, (1234, 1235), 1234),
    (0, None, 1000),
    (0, (0, 1235), 1234),
    (0, (1234, 1235), 1000),
    (1000, (1234, 1235), 1234),
])
def test_worker_executor_uses_verified_mount_fds_and_reaps_a_stuck_process(
    tmp_path, monkeypatch, effective_uid, identity, scratch_uid,
):
    source = tmp_path / "source"
    source.mkdir()
    target = source / "task.txt"
    target.touch()
    executable = tmp_path / "codex"
    executable.touch(mode=0o700)
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    project = source.stat()
    granted = target.stat()
    workspace = NativeWorkerWorkspace(
        "/run/the-hive-worker-project",
        (("/run/the-hive-worker-project/task.txt", granted.st_dev, granted.st_ino, "file"),),
        source, (project.st_dev, project.st_ino),
    )
    process_calls = []
    events = []

    class Process:
        pid = 123
        stdin = io.BytesIO()
        stdout = io.BytesIO()

        def wait(self, *, timeout):
            events.append("wait")
            if events == ["wait"]:
                raise subprocess.TimeoutExpired("executor", timeout)

        def kill(self):
            events.append("kill")

    def popen(args, *, pass_fds, **kwargs):
        project_fd, executable_fd, scratch_fd, write_fd, *gate_fds = pass_fds
        assert bool(gate_fds) == (identity is not None)
        if gate_fds:
            assert args[:4] == ["/usr/bin/python3", "-ISB", "-c", fleet_worker_executor._WAIT_FOR_WORKER_SCOPE]
            assert args[4] == str(gate_fds[0])
        process_calls.append((args, project_fd, executable_fd, scratch_fd, write_fd))
        assert os.path.samestat(os.fstat(write_fd), granted)
        assert kwargs["env"] == {}
        expected = {} if identity is None else {"user": 1234, "group": 1235, "extra_groups": ()}
        assert {key: kwargs[key] for key in ("user", "group", "extra_groups") if key in kwargs} == expected
        return Process()

    monkeypatch.setattr(fleet_worker_executor.os, "geteuid", lambda: effective_uid)
    monkeypatch.setattr(fleet_worker_executor.os, "getegid", lambda: 1000)
    monkeypatch.setattr(fleet_worker_executor.os, "getgroups", lambda: [effective_uid])
    monkeypatch.setattr(fleet_worker_executor.subprocess, "Popen", popen)
    project_fd = os.open(source, os.O_PATH | os.O_DIRECTORY)
    executable_fd = os.open(executable, os.O_PATH)
    scratch_fd = os.open(scratch, os.O_PATH | os.O_DIRECTORY)
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        if fd == scratch_fd:
            scratch_gid = 1000 if identity is None else identity[1]
            return os.stat_result((*info[:4], scratch_uid, scratch_gid, *info[6:]))
        return info

    monkeypatch.setattr(fleet_worker_executor.os, "fstat", fstat)
    try:
        admitted = []
        lease = fleet_worker_executor.lease_worker_executor(
            workspace, project_fd, executable_fd, scratch_fd, identity=identity,
            admit=admitted.append if identity is not None else None,
        )
        permitted = (effective_uid, identity, scratch_uid) in {(1000, None, 1000), (0, (1234, 1235), 1234)}
        if not permitted:
            with pytest.raises(NativeBindingError, match="native_worker_executor_inputs_unverified"), lease:
                pytest.fail("the executor ran as root")
            assert process_calls == []
            return
        with lease as process:
            assert admitted == ([] if identity is None else [process.pid])
            [(argv, used_project, used_executable, used_scratch, write_fd)] = process_calls
            assert (used_project, used_executable, used_scratch) == (project_fd, executable_fd, scratch_fd)
            assert {"--unshare-pid", "--unshare-net", "--disable-userns", "--die-with-parent"} <= set(argv)
            writable = [argv[index + 1:index + 3] for index, value in enumerate(argv) if value == "--bind-fd"]
            assert writable == [
                [str(scratch_fd), fleet_worker_executor._EXECUTOR_SCRATCH],
                [str(write_fd), "/run/the-hive-worker-project/task.txt"],
            ]
            readonly = [argv[index + 1:index + 3] for index, value in enumerate(argv) if value == "--ro-bind-fd"]
            assert readonly == [
                [str(project_fd), "/run/the-hive-worker-project"],
                [str(executable_fd), "/run/the-hive-executor/codex"],
            ]
            with pytest.raises(OSError):
                os.fstat(write_fd)
        assert events == ["wait", "kill", "wait"]
        assert process.stdin.closed and process.stdout.closed
    finally:
        os.close(project_fd)
        os.close(executable_fd)
        os.close(scratch_fd)


def test_worker_executor_replaces_host_environment_and_caller_sandbox():
    sandbox = {
        "permissions": {"type": "external", "network": "restricted"},
        "cwd": "file:///run/the-hive-worker-project",
        "windowsSandboxLevel": "disabled",
    }
    request = {
        "id": 7,
        "method": "process/start",
        "params": {
            "argv": ["head", "task.txt"],
            "env": {"FIXTURE_PRIVATE_VALUE": "must not pass through"},
            "envPolicy": {"inherit": "all"},
            "sandbox": {"permissions": {"type": "disabled"}},
        },
    }
    relayed = json.loads(_executor_request(json.dumps(request).encode(), sandbox))
    assert relayed["id"] == 7
    assert relayed["params"] == {
        "argv": ["head", "task.txt"],
        "env": dict(fleet_worker_executor.WORKER_EXECUTOR_ENVIRONMENT),
        "envPolicy": None,
        "sandbox": sandbox,
    }


@pytest.mark.parametrize("method, params", [
    ("process/start", {"enforceManagedNetwork": True}),
    ("process/start", {"networkProxy": {"fixture": True}}),
    ("process/start", {"managedNetwork": {"fixture": True}}),
    ("http/request", {}),
])
def test_worker_executor_blocks_rpc_network_routes(method, params):
    frame = json.dumps({"id": 1, "method": method, "params": params}).encode()
    with pytest.raises(NativeBindingError, match="native_worker_executor_"):
        _executor_request(frame, {})


def test_worker_executor_requires_message_credentials_before_opening_executor():
    channel, peer = socket.socketpair()
    with channel, peer:
        with pytest.raises(NativeBindingError, match="native_worker_executor_peer_unverified"):
            relay_worker_executor(
                channel, Path("/run/the-hive-worker-project"),
                authorize=lambda *_: pytest.fail("unqualified socket was authorized"),
                open_executor=lambda: pytest.fail("unqualified socket opened an executor"),
            )


def test_worker_executor_does_not_open_after_cancellation_during_authorization():
    stop = Event()
    connection, peer = socket.socketpair()
    with connection, peer:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)

        def unexpected_executor():
            pytest.fail("the cancelled relay tried to start an executor")

        relay_worker_executor(
            connection, Path("/run/the-hive-worker-project"),
            authorize=lambda *_: stop.set(), open_executor=unexpected_executor, stop=stop,
        )
    assert stop.is_set()


def test_worker_executor_consumer_serves_only_the_authorized_connector(monkeypatch):
    executor, service = socket.socketpair()
    broker, owner = socket.socketpair(type=socket.SOCK_SEQPACKET)
    worker = os.pidfd_open(os.getpid())
    starts = []
    credentials = (os.getpid(), os.getuid(), os.getgid())
    deadline = monotonic_ns() + 10_000_000_000
    monkeypatch.setattr(handoff, "_require_project_owner_peer", lambda _: None)

    def authorize(peer_credentials, _pidfd):
        if peer_credentials != credentials:
            raise NativeBindingError("fixture_peer_unverified")

    @contextmanager
    def open_executor():
        starts.append("executor")
        try:
            yield executor
        finally:
            starts.append("executor closed")

    def run_in_mount_namespace(operation):
        starts.append("namespace")
        operation()
        starts.append("namespace closed")

    with executor, service, broker, owner, socket.socket(socket.AF_UNIX) as listener:
        try:
            owner.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            listener.bind(b"")
            listener.listen(1)
            service.settimeout(3)
            address = listener.getsockname()
            handoff.send_worker_executor_listener(broker, worker, listener, deadline_ns=deadline)
            with (
                handoff.lease_received_worker_executor_listener(
                    owner, worker, credentials, deadline_ns=deadline,
                ) as received,
                lease_worker_executor_consumer(
                    received, worker, Path("/run/the-hive-worker-project"),
                    authorize=authorize, open_executor=open_executor,
                    run_in_mount_namespace=run_in_mount_namespace,
                ) as result,
            ):
                subprocess.run(
                    [sys.executable, "-c",
                     "import socket, sys; "
                     "s=socket.socket(socket.AF_UNIX); s.settimeout(3); "
                     "s.connect(bytes.fromhex(sys.argv[1])); assert s.recv(1)==b''",
                     address.hex()],
                    check=True, timeout=5,
                )
                assert starts == ["namespace"]
                with socket.socket(socket.AF_UNIX) as peer:
                    peer.settimeout(3)
                    peer.connect(address)
                    frame = b'{"id":1,"method":"environment/info"}\n'
                    peer.sendall(frame)
                    peer.shutdown(socket.SHUT_WR)
                    with service.makefile("rb") as request:
                        assert request.readline() == frame
                        assert request.read() == b""
                    reply = b'{"id":1,"result":{}}\n'
                    service.sendall(reply)
                    service.shutdown(socket.SHUT_WR)
                    with peer.makefile("rb") as response:
                        assert response.readline() == reply
                result.result(timeout=3)
            assert starts == ["namespace", "executor", "executor closed", "namespace closed"]
        finally:
            os.close(worker)


def test_worker_executor_rejects_data_from_a_different_sender_on_the_connected_socket():
    channel, peer = socket.socketpair()
    with channel, peer:
        channel.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        expected = (os.getpid(), os.getuid(), os.getgid())
        peer.sendall(b"expected sender\n")
        assert receive_credentialed_bytes(channel, expected, 128) == b"expected sender\n"
        subprocess.run(
            [sys.executable, "-c", "import os, sys; os.write(int(sys.argv[1]), b'other sender\\n')",
             str(peer.fileno())],
            pass_fds=(peer.fileno(),), check=True, timeout=5,
        )
        with pytest.raises(NativeCodexReadbackError):
            receive_credentialed_bytes(channel, expected, 128)
        peer.shutdown(socket.SHUT_WR)
        assert receive_credentialed_bytes(channel, expected, 128) == b""
