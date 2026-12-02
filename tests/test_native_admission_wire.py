"""Exercise the real ingress, without starting Hive jobs or user sessions.

Linux peers below are newly created Python children. None impersonates a
verified Codex owner; successful parsing must still deny every request.
The receive_mock cases use scripted recvmsg results and provide no kernel
transport or peer evidence; they do not rerun the blocked socket tests.
"""

import array
import fcntl
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import threading
from unittest.mock import Mock

import pytest

from the_hive.admission_runtime import ADMISSION_RUNTIME_GATES, ServerAdmissionRuntime
from the_hive import native_admission_wire as wire


pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux peer contract")


def request(**changes):
    return {
        "version": 1,
        "generation": 7,
        "tool_use_id": "call_1",
        "operation": "write",
        "resolved_target": "/unopened-project/target",
        "effective_environment": {"TMPDIR": "/project-tmp", "MARKER": "private-value"},
        **changes,
    }


def frame(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


@pytest.fixture
def owner():
    gate = Mock(side_effect=AssertionError("native claims must not reach gates"))
    executor = Mock(side_effect=AssertionError("native claims must not cause effects"))
    journal = Mock()
    runtime = ServerAdmissionRuntime(
        dict.fromkeys(ADMISSION_RUNTIME_GATES, gate), execute=executor,
        completion_journal=journal, pool_authority_reader=gate,
    )
    # Existing unresolved references must survive every native failure/replay.
    runtime._revalidated["unresolved-existing-admission"] = 9
    yield runtime
    gate.assert_not_called()
    executor.assert_not_called()
    assert journal.mock_calls == []
    assert runtime._revalidated == {"unresolved-existing-admission": 9}


def exchange(owner, payload):
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        owner.serve_native_admission(server)
        assert server.fileno() == -1
        client.settimeout(1)
        reply = client.recv(4096)
        assert reply.endswith(b"\n") and reply.count(b"\n") == 1
        result = json.loads(reply)
        assert set(result) == {"version", "allowed", "reason_code"}
        assert result["version"] == 1 and result["allowed"] is False
        assert b"private-value" not in reply
        return result["reason_code"]
    finally:
        server.close()
        client.close()


@pytest.mark.parametrize("changes", [
    {}, {"generation": 0}, {"generation": (1 << 64) - 1},
    {"generation": 8}, {"resolved_target": "/different-project/target"},
    {"effective_environment": {"HOME": "/different-home"}},
    {"operation": "spawn"}, {"operation": "complete"},
    {"operation": "turn_end"}, {"operation": "release"},
])
def test_well_formed_claims_never_issue_context_or_release(owner, changes):
    assert exchange(owner, frame(request(**changes))) == "native_original_instance_unavailable"


@pytest.mark.parametrize("changes", [
    {"version": True}, {"version": 2}, {"generation": True},
    {"generation": -1}, {"generation": 1 << 64}, {"generation": "7"},
    {"generation": 7.0}, {"tool_use_id": ""}, {"tool_use_id": "x" * 129},
    {"operation": "Write"}, {"operation": "a\nwrite"},
    {"resolved_target": "relative"}, {"resolved_target": "/a/../b"},
    {"resolved_target": "/a/./b"}, {"resolved_target": "//host/path"},
    {"resolved_target": "/a\0b"}, {"resolved_target": "/a/"},
    {"resolved_target": "/\ud800"}, {"resolved_target": 4},
    {"effective_environment": []}, {"effective_environment": {"A": 1}},
    {"effective_environment": {"A=B": "c"}},
    {"effective_environment": {"A": "\ud800"}},
    {"effective_environment": {"A": "v" * 8193}},
    {"effective_environment": {str(i): "v" for i in range(257)}},
    {"ready": True}, {"pid": os.getpid()}, {"uid": os.getuid()},
    {"context": "caller-token"}, {"lease_fd": 3},
])
def test_malformed_or_self_asserted_authority_is_denied(owner, changes):
    assert exchange(owner, frame(request(**changes))) == "native_request_invalid"


@pytest.mark.parametrize("payload", [
    b"", b"{}", b"{}\n", b"[]\n", b"null\n", b"\xff\n",
    b'{"version":1,"version":1}\n', b'{"generation":NaN}\n',
    b"[" * 1100 + b"]" * 1100 + b"\n",
    b" " * wire.MAX_FRAME_BYTES, b" " * wire.MAX_FRAME_BYTES + b"\n",
])
def test_invalid_truncated_oversized_and_deep_frames(owner, payload):
    assert exchange(owner, payload) == "native_request_invalid"


def test_duplicate_environment_keys_and_pipelined_lines(owner):
    raw = frame(request()).replace(b'"TMPDIR":"/project-tmp"', b'"A":"x","A":"y"')
    assert exchange(owner, raw) == "native_request_invalid"
    assert exchange(owner, frame(request()) * 2) == "native_request_invalid"


def test_replay_does_not_acquire_reservation_or_resolve_old_references(owner):
    for _ in range(3):
        assert exchange(owner, frame(request())) == "native_original_instance_unavailable"


def test_frame_at_byte_limit_and_fragmented_delivery(owner):
    raw = frame(request())
    raw = raw[:-1] + b" " * (wire.MAX_FRAME_BYTES - len(raw)) + b"\n"
    assert len(raw) == wire.MAX_FRAME_BYTES
    assert exchange(owner, raw) == "native_original_instance_unavailable"
    server, client = socket.socketpair()
    thread = threading.Thread(target=owner.serve_native_admission, args=(server,))
    thread.start()
    try:
        for byte in frame(request()):
            client.sendall(bytes([byte]))
        client.shutdown(socket.SHUT_WR)
        client.settimeout(2)
        assert json.loads(client.recv(4096))["allowed"] is False
    finally:
        client.close()
        thread.join(2)
        assert not thread.is_alive() and server.fileno() == -1


def test_deadline_and_disconnected_peer_close_owned_connection(owner, monkeypatch):
    monkeypatch.setattr(wire, "REQUEST_SECONDS", 0.02)
    server, client = socket.socketpair()
    try:
        owner.serve_native_admission(server)
        assert json.loads(client.recv(4096))["reason_code"] == "native_request_timeout"
        assert server.fileno() == -1
    finally:
        client.close()
    server, client = socket.socketpair()
    client.close()
    owner.serve_native_admission(server)
    assert server.fileno() == -1


def test_ancillary_rights_are_rejected_without_installing_fds(owner):
    server, client = socket.socketpair()
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    before = len(os.listdir("/proc/self/fd"))
    try:
        client.sendmsg([frame(request())], [
            (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [read_fd]))
        ])
        owner.serve_native_admission(server)
        assert json.loads(client.recv(4096))["reason_code"] == "native_request_invalid"
        assert len(os.listdir("/proc/self/fd")) == before - 1  # Consumed server socket.
    finally:
        server.close()
        client.close()
        os.close(read_fd)
        os.close(write_fd)


def test_repeated_connections_do_not_leak_own_descriptors(owner):
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(40):
        exchange(owner, frame(request()))
        exchange(owner, b"bad\n")
    assert len(os.listdir("/proc/self/fd")) == before


_CHILD = """
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(bytes.fromhex(sys.argv[1]))
s.sendall(bytes.fromhex(sys.argv[2]))
s.shutdown(socket.SHUT_WR)
if sys.argv[3] == 'wait':
    print(s.recv(4096).decode(), end='', flush=True)
s.close()
"""


@pytest.mark.parametrize("disappear", [False, True])
def test_real_new_kernel_peer_and_lost_lifetime_cannot_mint_authority(owner, disappear):
    address = b"\0hive-native-test-" + secrets.token_hex(12).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(address)
        listener.listen(1)
        listener.settimeout(3)
        child = subprocess.Popen(
            [sys.executable, "-c", _CHILD, address.hex(), frame(request()).hex(),
             "exit" if disappear else "wait"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        server = None
        try:
            server, _ = listener.accept()
            peer_pid, peer_uid, peer_gid = struct.unpack("3i", server.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            assert (peer_pid, peer_uid, peer_gid) == (child.pid, os.getuid(), os.getgid())
            if disappear:
                assert child.wait(timeout=3) == 0
            owner.serve_native_admission(server)
            assert server.fileno() == -1
            stdout, stderr = child.communicate(timeout=3)
            assert child.returncode == 0 and stderr == b""
            if not disappear:
                assert json.loads(stdout)["reason_code"] == "native_original_instance_unavailable"
        finally:
            if server is not None:
                server.close()
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=3)


def test_unconnected_socket_has_no_peer_and_is_closed(owner):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    owner.serve_native_admission(connection)
    assert connection.fileno() == -1


def test_non_socket_object_is_not_an_authority_factory(owner):
    with pytest.raises(TypeError, match="native_socket_required"):
        owner.serve_native_admission({"ready": True, "pid": os.getpid()})


@pytest.mark.parametrize("changes", [
    {}, {"generation": 0}, {"generation": (1 << 64) - 1},
    {"generation": 8}, {"resolved_target": "/different-project/target"},
    {"effective_environment": {}}, {"operation": "release"},
])
def test_decoder_accepts_only_claims_without_issuing_authority(changes):
    assert wire._validate(frame(request(**changes))[:-1]) is None


@pytest.mark.parametrize("changes", [
    {"version": True}, {"version": 2}, {"generation": True},
    {"generation": -1}, {"generation": 1 << 64}, {"generation": "7"},
    {"generation": 7.0}, {"tool_use_id": ""}, {"operation": "a\nwrite"},
    {"resolved_target": "relative"}, {"resolved_target": "/a/../b"},
    {"resolved_target": "/a/./b"}, {"resolved_target": "//host/path"},
    {"resolved_target": "/a\0b"}, {"resolved_target": "/a/"},
    {"resolved_target": "/\ud800"}, {"resolved_target": 4},
    {"effective_environment": []}, {"effective_environment": {"A": 1}},
    {"effective_environment": {"A=B": "c"}},
    {"effective_environment": {"A": "\ud800"}},
    {"effective_environment": {"A": "v" * 8193}},
    {"effective_environment": {str(i): "v" for i in range(257)}},
    {"ready": True}, {"pid": os.getpid()}, {"uid": os.getuid()},
    {"context": "caller-token"}, {"lease_fd": 3},
])
def test_decoder_rejects_invalid_claims_and_origin_fields(changes):
    with pytest.raises(wire.NativeWireError, match="native_request_invalid"):
        wire._validate(frame(request(**changes))[:-1])


@pytest.mark.parametrize("raw", [
    b'{"version":1,"version":1}', b'{"generation":NaN}',
    b'{"generation":Infinity}',
    frame(request()).replace(b'"TMPDIR":"/project-tmp"', b'"A":"x","A":"y"')[:-1],
    b"null", b"[]", b"{}",
])
def test_decoder_rejects_duplicate_keys_nonfinite_and_nonrequest_objects(raw):
    with pytest.raises(wire.NativeWireError, match="native_request_invalid"):
        wire._validate(raw)


def test_own_new_process_handles_outlive_process_but_cannot_become_context(owner, tmp_path):
    """Use only this test's own child; ELF and lease survival is not liveness."""
    child = subprocess.Popen(
        [sys.executable, "-c", "import sys; print('test-child', flush=True); sys.stdin.read()"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    descriptors = []
    try:
        assert child.stdout.readline() == b"test-child\n"
        pidfd = os.pidfd_open(child.pid)
        descriptors.append(pidfd)
        executable = os.open(f"/proc/{child.pid}/exe", os.O_RDONLY | os.O_CLOEXEC)
        descriptors.append(executable)
        project = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.append(project)
        lease = os.open(tmp_path / "own-test.lease", os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600)
        descriptors.append(lease)
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert os.pread(executable, 4, 0) == b"\x7fELF"
        held = os.fstat(executable)
        running = os.stat(f"/proc/{child.pid}/exe")
        assert (held.st_dev, held.st_ino) == (running.st_dev, running.st_ino)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        assert poller.poll(0) == []
        with pytest.raises(TypeError, match="native_socket_required"):
            owner.serve_native_admission({"pidfd": pidfd, "executable_fd": executable,
                                          "project_fd": project, "lease_fd": lease})
        stdout, stderr = child.communicate(timeout=3)
        assert child.returncode == 0 and stdout == stderr == b""
        events = poller.poll(1000)
        assert len(events) == 1 and events[0][0] == pidfd
        assert events[0][1] & select.POLLIN
        # Held ELF, project and lease descriptors remain valid after exit.
        assert os.fstat(executable) == held
        assert all(os.fstat(fd).st_ino > 0 for fd in (project, lease))
        with pytest.raises(TypeError, match="native_socket_required"):
            owner.serve_native_admission({"pidfd": pidfd, "ready": True})
    finally:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=3)
        for descriptor in descriptors:
            os.close(descriptor)


@pytest.mark.parametrize("extra", [b"x", b"\n", b" "], ids=["data", "second-line", "space"])
def test_receive_mock_rejects_later_packet_after_lf(extra):
    """Scripted separate recvmsg calls; this is not a kernel socket test."""
    transport = Mock()
    transport.recvmsg.side_effect = [
        (frame(request()), [], 0, None), (extra, [], 0, None), (b"", [], 0, None),
    ]
    with pytest.raises(wire.NativeWireError, match="native_request_invalid"):
        wire._receive(transport, wire.time.monotonic() + 1)
    assert transport.recvmsg.call_count == 2
    assert transport.recvmsg.call_args.args == (1, 0)


def test_receive_mock_requires_write_eof_after_fragmented_frame(monkeypatch):
    """Only the production receiver and decoder execute; transport is mocked."""
    raw = frame(request())
    transport = Mock()
    transport.recvmsg.side_effect = [
        (raw[:11], [], 0, None), (raw[11:-1], [], 0, None),
        (b"\n", [], 0, None), (b"", [], 0, None),
    ]
    validate = Mock(wraps=wire._validate)
    monkeypatch.setattr(wire, "_validate", validate)
    assert wire._receive(transport, wire.time.monotonic() + 1) is None
    assert transport.recvmsg.call_count == 4
    assert transport.recvmsg.call_args.args == (1, 0)
    validate.assert_called_once_with(raw[:-1])


@pytest.mark.parametrize("payload", [b"", frame(request())[:-1]], ids=["empty", "missing-lf"])
def test_receive_mock_rejects_write_eof_without_complete_frame(payload):
    transport = Mock()
    transport.recvmsg.side_effect = [(payload, [], 0, None), (b"", [], 0, None)]
    with pytest.raises(wire.NativeWireError, match="native_request_invalid"):
        wire._receive(transport, wire.time.monotonic() + 1)


def test_receive_mock_propagates_timeout_waiting_for_write_eof():
    transport = Mock()
    transport.recvmsg.side_effect = [(frame(request()), [], 0, None), TimeoutError]
    with pytest.raises(TimeoutError):
        wire._receive(transport, wire.time.monotonic() + 1)
    assert transport.recvmsg.call_args.args == (1, 0)


def test_receive_mock_deadline_expires_after_lf_without_another_read(monkeypatch):
    transport = Mock()
    transport.recvmsg.return_value = (frame(request()), [], 0, None)
    monkeypatch.setattr(wire, "time", Mock(monotonic=Mock(side_effect=[10.0, 10.5])))
    with pytest.raises(TimeoutError):
        wire._receive(transport, 10.5)
    transport.recvmsg.assert_called_once_with(4096, 0)
    transport.settimeout.assert_called_once_with(0.5)


def test_receive_mock_write_eof_uses_original_deadline(monkeypatch):
    transport = Mock()
    transport.recvmsg.side_effect = [(frame(request()), [], 0, None), (b"", [], 0, None)]
    monkeypatch.setattr(wire, "time", Mock(monotonic=Mock(side_effect=[10.0, 10.4])))
    assert wire._receive(transport, 10.5) is None
    assert [item.args[0] for item in transport.settimeout.call_args_list] == pytest.approx([0.5, 0.1])
    assert transport.recvmsg.call_args.args == (1, 0)


def test_receive_mock_exact_frame_limit_still_requires_write_eof():
    raw = frame(request())
    raw = raw[:-1] + b" " * (wire.MAX_FRAME_BYTES - len(raw)) + b"\n"
    packets = [raw[index:index + 4096] for index in range(0, len(raw), 4096)]
    transport = Mock()
    transport.recvmsg.side_effect = [(data, [], 0, None) for data in packets + [b""]]
    assert wire._receive(transport, wire.time.monotonic() + 1) is None
    assert transport.recvmsg.call_count == len(packets) + 1
    assert transport.recvmsg.call_args.args == (1, 0)


def test_receive_mock_frame_limit_without_lf_is_rejected_without_reading_more():
    transport = Mock()
    transport.recvmsg.side_effect = [(b" " * 4096, [], 0, None)] * (wire.MAX_FRAME_BYTES // 4096)
    with pytest.raises(wire.NativeWireError, match="native_request_invalid"):
        wire._receive(transport, wire.time.monotonic() + 1)
    assert transport.recvmsg.call_count == wire.MAX_FRAME_BYTES // 4096


@pytest.mark.parametrize("flags", [socket.MSG_CTRUNC, socket.MSG_TRUNC])
def test_receive_mock_rejects_truncated_ancillary_at_write_eof(flags):
    transport = Mock()
    transport.recvmsg.side_effect = [(frame(request()), [], 0, None), (b"", [], flags, None)]
    with pytest.raises(wire.NativeWireError, match="native_request_invalid"):
        wire._receive(transport, wire.time.monotonic() + 1)
