import os
import socket
import unittest

from the_hive import native_owner_witness as witness
from the_hive.native_original import NativeBindingError


@unittest.skipIf(os.geteuid() == 0, "needs a real nonprivileged MCP requester")
class NativeMcpRequesterTests(unittest.TestCase):
    def test_listener_holds_the_actual_live_requester_across_fork(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(b"")
            listener.listen(1)
            listener.settimeout(4)
            endpoint = listener.getsockname()
            read_end, write_end = os.pipe()
            child = os.fork()
            if child == 0:
                listener.close()
                os.close(write_end)
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
                    peer.connect(endpoint)
                    verdict = os.read(read_end, 1)
                os._exit(0 if verdict == b"q" else 1)
            os.close(read_end)
            try:
                with listener.accept()[0] as connection:
                    with witness.pin_native_mcp_requester(connection, uid=os.geteuid()) as proof:
                        self.assertEqual((proof.process.pid, proof.process.uid, proof.process.gid),
                                         (child, os.geteuid(), os.getegid()))
                        self.assertFalse(os.get_inheritable(proof.process.pidfd))
                        inspected = os.fork()
                        if inspected == 0:
                            try:
                                proof.revalidate(connection)
                                os._exit(0)
                            except BaseException:
                                os._exit(2)
                        self.assertEqual(os.waitpid(inspected, 0), (inspected, 0))
                        different, other = socket.socketpair(type=socket.SOCK_SEQPACKET)
                        with different, other, self.assertRaises(NativeBindingError):
                            proof.revalidate(different)
                        os.write(write_end, b"q")
                        self.assertEqual(os.waitpid(child, 0), (child, 0))
                        child = None
                        with self.assertRaises(NativeBindingError):
                            proof.revalidate(connection)
                    with self.assertRaises(OSError):
                        os.fstat(proof.process.pidfd)
            finally:
                os.close(write_end)
                if child is not None:
                    os.waitpid(child, 0)

    def test_stream_keeps_the_kernel_peer_for_buffered_mcp_stdio(self):
        first, second = socket.socketpair(type=socket.SOCK_STREAM)
        with first, second:
            with witness.pin_native_mcp_requester(first, uid=os.geteuid()) as proof:
                proof.revalidate(first)
                self.assertEqual(proof.process.pid, os.getpid())
                payload = b"x" * (32 * 1024) + b"\n"
                second.sendall(payload)
                with first.makefile("rb", buffering=8192) as mcp_stdin:
                    self.assertEqual(mcp_stdin.readline(), payload)
                proof.revalidate(first)

    def test_same_process_cannot_replace_the_socket(self):
        first, second = socket.socketpair(type=socket.SOCK_SEQPACKET)
        different, other = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with first, second, different, other:
            with witness.pin_native_mcp_requester(first, uid=os.geteuid()) as proof:
                with first.dup() as inherited:
                    proof.revalidate(inherited)
                with self.assertRaisesRegex(NativeBindingError, "native_mcp_requester_connection"):
                    proof.revalidate(different)

    def test_wrong_user_and_wrong_transport_are_rejected(self):
        first, second = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with first, second:
            with self.assertRaises(NativeBindingError):
                with witness.pin_native_mcp_requester(first, uid=os.geteuid() + 1):
                    self.fail("wrong UID was accepted")
        first, second = socket.socketpair(type=socket.SOCK_DGRAM)
        with first, second:
            with self.assertRaises(NativeBindingError):
                with witness.pin_native_mcp_requester(first, uid=os.geteuid()):
                    self.fail("datagram socket was accepted")


    def test_linux_6_9_pidfs_name_is_bound_to_the_actual_inode_and_pid(self):
        from unittest.mock import patch

        pid = os.getpid()
        descriptor = os.pidfd_open(pid)
        try:
            fs = os.fstat(descriptor)
            with patch.object(witness.os, "readlink", return_value=f"pidfd:[{fs.st_ino}]"):
                self.assertEqual(witness._live_identity(descriptor, pid), (fs.st_dev, fs.st_ino))
                with self.assertRaisesRegex(NativeBindingError, "native_witness_pidfd"):
                    witness._live_identity(descriptor, pid + 1)
            with patch.object(witness.os, "readlink", return_value=f"pidfd:[{fs.st_ino + 1}]"):
                with self.assertRaisesRegex(NativeBindingError, "native_witness_pidfd"):
                    witness._live_identity(descriptor, pid)
        finally:
            os.close(descriptor)
