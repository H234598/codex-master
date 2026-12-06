from contextlib import contextmanager
import os
import socket
import subprocess
import sys
import unittest

from the_hive.native_owner_witness import DelegatedNativeG5Slice, NativeWitnessProcess
from the_hive.native_witness_supervisor import NativeWitnessSupervisor


@unittest.skipIf(os.geteuid() == 0, "needs a real nonprivileged MCP requester")
class NativeMcpSupervisorIngressTests(unittest.TestCase):
    def test_ingress_pins_requester_and_attaches_owner_until_its_real_exit(self):
        witness = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ingress = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with witness, ingress, client:
            for listener in (witness, ingress):
                listener.bind(b"")
                listener.listen(1)
            client.connect(ingress.getsockname())
            client.sendall(b"unchanged-mcp-request\n")
            scope = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
            retired = []
            workers = []

            @contextmanager
            def launch(connection, proof):
                proof.revalidate(connection)
                self.assertEqual(proof.process.pid, os.getpid())
                self.assertEqual(connection.recv(64, socket.MSG_PEEK), b"unchanged-mcp-request\n")
                with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
                                      stdin=subprocess.PIPE) as worker:
                    workers.append(worker)
                    pidfd = os.pidfd_open(worker.pid)
                    control, other = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    with control, other:
                        try:
                            yield control, NativeWitnessProcess(worker.pid, os.getuid(), os.getgid(), pidfd)
                        finally:
                            if worker.poll() is None:
                                worker.terminate()
                                worker.wait(timeout=4)
                            os.close(pidfd)
                            retired.append(worker.pid)

            try:
                with NativeWitnessSupervisor(witness) as supervisor:
                    authority = DelegatedNativeG5Slice(os.getuid(), "/fixture-only", scope)
                    supervisor.add_mcp_listener(ingress, authority=authority, launch=launch)
                    supervisor.step(2)
                    self.assertEqual(len(workers), 1)
                    self.assertEqual(retired, [])
                    workers[0].stdin.close()
                    self.assertEqual(workers[0].wait(timeout=4), 0)
                    supervisor.step(2)
                    self.assertEqual(retired, [workers[0].pid])
            finally:
                os.close(scope)

    def test_peer_death_during_launch_releases_pending_owner(self):
        witness = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ingress = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with witness, ingress:
            for listener in (witness, ingress):
                listener.bind(b"")
                listener.listen(1)
            code = (
                "import socket, sys; "
                "s=socket.socket(socket.AF_UNIX); s.connect(bytes.fromhex(sys.argv[1])); "
                "sys.stdin.buffer.read()"
            )
            with subprocess.Popen([sys.executable, "-c", code, ingress.getsockname().hex()],
                                  stdin=subprocess.PIPE) as peer:
                released = []
                scope = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
                pidfd = os.pidfd_open(os.getpid())

                @contextmanager
                def launch(connection, proof):
                    proof.revalidate(connection)
                    self.assertEqual(proof.process.pid, peer.pid)
                    control, other = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    with control, other:
                        peer.stdin.close()
                        peer.wait(timeout=4)
                        try:
                            yield control, NativeWitnessProcess(os.getpid(), os.getuid(), os.getgid(), pidfd)
                        finally:
                            released.append(True)

                try:
                    with NativeWitnessSupervisor(witness) as supervisor:
                        authority = DelegatedNativeG5Slice(os.getuid(), "/fixture-only", scope)
                        supervisor.add_mcp_listener(ingress, authority=authority, launch=launch)
                        supervisor.step(3)
                        self.assertEqual(released, [True])
                finally:
                    if peer.poll() is None:
                        peer.terminate()
                        peer.wait(timeout=4)
                    os.close(pidfd)
                    os.close(scope)

    def test_spawn_oserror_closes_only_that_request_and_accepts_the_next(self):
        import errno

        witness = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ingress = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with witness, ingress:
            for listener in (witness, ingress):
                listener.bind(b"")
                listener.listen(1)
            attempts = []

            @contextmanager
            def launch(connection, proof):
                proof.revalidate(connection)
                attempts.append(proof.process.pid)
                raise OSError(errno.EAGAIN, "test spawn resource limit")
                yield  # pragma: no cover

            scope = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
            try:
                with NativeWitnessSupervisor(witness) as supervisor:
                    supervisor.add_mcp_listener(
                        ingress,
                        authority=DelegatedNativeG5Slice(os.getuid(), "/fixture-only", scope),
                        launch=launch,
                    )
                    for expected in (1, 2):
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                            client.settimeout(3)
                            client.connect(ingress.getsockname())
                            supervisor.step(2)
                            self.assertEqual(client.recv(1), b"")
                        self.assertEqual(len(attempts), expected)
            finally:
                os.close(scope)

    def test_wrong_uid_is_closed_before_launch(self):
        witness = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ingress = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with witness, ingress:
            for listener in (witness, ingress):
                listener.bind(b"")
                listener.listen(1)
            with NativeWitnessSupervisor(witness) as supervisor:
                scope = os.open("/sys/fs/cgroup", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    authority = DelegatedNativeG5Slice(os.getuid() + 1, "/fixture-only", scope)

                    def launch(*_):
                        self.fail("wrong requester UID reached the launch callback")

                    supervisor.add_mcp_listener(ingress, authority=authority, launch=launch)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.settimeout(3)
                        client.connect(ingress.getsockname())
                        supervisor.step(2)
                        self.assertEqual(client.recv(1), b"")
                finally:
                    os.close(scope)
