from contextlib import ExitStack, contextmanager
import os
import socket
import subprocess
import sys
import threading

from the_hive import native_witness_supervisor as supervised
from the_hive.native_owner_witness import (
    DelegatedNativeG5Slice, HeldNativeG5Scope, NativeWitnessProcess,
    _request_registration_channel, open_registration_control_pair,
)


def test_supervisor_retires_each_registration_on_its_original_pidfd(tmp_path, monkeypatch):
    with ExitStack() as cleanup:
        listener = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        # Bind relative to avoid the Unix socket path limit under .hive scratch.
        path = tmp_path / "witness"
        previous = os.getcwd()
        try:
            os.chdir(tmp_path)
            listener.bind("witness")
        finally:
            os.chdir(previous)
        listener.listen()
        parent, child = open_registration_control_pair()
        cleanup.enter_context(parent)
        cleanup.enter_context(child)
        owner_fd = os.pidfd_open(os.getpid())
        cleanup.callback(os.close, owner_fd)
        owner = NativeWitnessProcess(os.getpid(), os.getuid(), os.getgid(), owner_fd)
        requester = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
        cleanup.callback(requester.wait)
        cleanup.callback(requester.terminate)
        requester_fd = os.pidfd_open(requester.pid)
        cleanup.callback(os.close, requester_fd)
        pinned = NativeWitnessProcess(requester.pid, os.getuid(), os.getgid(), requester_fd)
        held = HeldNativeG5Scope(pinned, "/fixture-only", -1)
        retired = []

        @contextmanager
        def register(connection, *, registry, owner, authority):
            with connection:
                assert connection.recv(1) == b"R"
                with registry.supervise(owner=owner, requester=pinned):
                    yield held
            retired.append(pinned.pid)

        monkeypatch.setattr(supervised, "register_transferred_g5_launch", register)
        supervisor = cleanup.enter_context(supervised.NativeWitnessSupervisor(listener))
        scope_fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, scope_fd)
        supervisor.add_owner(parent, owner=owner, authority=DelegatedNativeG5Slice(
            owner.uid, "/fixture-only", scope_fd))
        def request_channel():
            with _request_registration_channel(child, owner) as channel:
                channel.sendall(b"R")
        work = threading.Thread(target=request_channel)
        work.start()
        supervisor.step(3)
        supervisor.step(3)
        work.join(timeout=3)
        assert not work.is_alive()
        assert supervisor.registration_count == 1
        requester.terminate()
        requester.wait(timeout=3)
        supervisor.step(3)
        assert supervisor.registration_count == 0
        assert retired == [pinned.pid]
        assert path.is_socket()


def test_unregistered_connect_does_not_consume_a_witness_slot(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind("witness")
        listener.listen()
        with supervised.NativeWitnessSupervisor(listener) as supervisor:
            stranger = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with stranger:
                stranger.settimeout(.2)
                stranger.connect("witness")
                supervisor.step(2)
                assert stranger.recv(1) == b""
