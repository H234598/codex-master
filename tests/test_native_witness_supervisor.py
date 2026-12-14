from contextlib import ExitStack, contextmanager
import os
import socket
import subprocess
import sys
import threading

import pytest

from the_hive import native_witness_supervisor as supervised
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import (
    DelegatedNativeG5Slice, HeldNativeG5Scope, NativeWitnessProcess,
    _request_registration_channel, open_registration_control_pair,
)


@pytest.mark.parametrize("watch_failure", [False, True])
def test_supervisor_installs_both_watches_before_ack(tmp_path, monkeypatch, watch_failure):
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
        acknowledged = []

        @contextmanager
        def register(connection, *, registry, owner, authority, prepare):
            with connection:
                assert connection.recv(1) == b"R"
                with registry.supervise(owner=owner, requester=pinned):
                    with ExitStack() as watchers:
                        watchers.callback(prepare(held))
                        assert supervisor._selector.get_key(pinned.pidfd).data[0] == "end"
                        assert supervisor._selector.get_key(connection).data[0] == "verify"
                        connection.sendall(b"A")
                        yield held
            retired.append(pinned.pid)

        monkeypatch.setattr(supervised, "register_transferred_g5_launch", register)
        supervisor = cleanup.enter_context(supervised.NativeWitnessSupervisor(listener))
        scope_fd = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, scope_fd)
        supervisor.add_owner(parent, owner=owner, authority=DelegatedNativeG5Slice(
            owner.uid, "/fixture-only", scope_fd))
        original_register = supervisor._selector.register

        reject_offer = False

        def register_watch(fileobj, events, data=None):
            if watch_failure and data[0] == "verify":
                raise OSError("injected verify watch failure")
            if reject_offer and data[0] == "register":
                raise OSError("injected registration channel watch failure")
            return original_register(fileobj, events, data)

        monkeypatch.setattr(supervisor._selector, "register", register_watch)

        def request_channel():
            try:
                channel = cleanup.enter_context(_request_registration_channel(child, owner))
                channel.sendall(b"R")
                acknowledged.append(channel.recv(1))
            except NativeBindingError:
                acknowledged.append(None)

        work = threading.Thread(target=request_channel)
        work.start()
        supervisor.step(3)
        supervisor.step(3)
        work.join(timeout=3)
        assert not work.is_alive()
        if watch_failure:
            assert acknowledged == [b""]
            assert supervisor.registration_count == 0
            with pytest.raises(KeyError):
                supervisor._selector.get_key(pinned.pidfd)
            watch_failure = False
            work = threading.Thread(target=request_channel)
            work.start()
            supervisor.step(3)
            supervisor.step(3)
            work.join(timeout=3)
            assert not work.is_alive()
        assert acknowledged[-1:] == [b"A"]
        assert supervisor.registration_count == 1
        reject_offer = True
        work = threading.Thread(target=request_channel)
        work.start()
        supervisor.step(3)
        work.join(timeout=3)
        assert not work.is_alive()
        assert acknowledged[-1:] == [None]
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
