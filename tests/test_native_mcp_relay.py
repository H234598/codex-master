import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path


class NativeMcpRelayTests(unittest.TestCase):
    def test_bidirectional_stream_keeps_large_backpressured_frames_and_half_close(self):
        from the_hive.native_mcp_relay import relay_mcp_stream

        length = 512 * 1024
        request, response = b"ab" * (length // 2), b"cd" * (length // 2)
        broker, relay = socket.socketpair()
        client, stdio = socket.socketpair()
        with broker, relay, client, stdio:
            for endpoint in (broker, relay, client, stdio):
                endpoint.settimeout(4)
                endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            in_fd, out_fd = os.dup(stdio.fileno()), os.dup(stdio.fileno())
            errors = []
            received = bytearray()

            def invoke():
                try:
                    relay_mcp_stream(relay, in_fd=in_fd, out_fd=out_fd)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    os.close(in_fd)
                    os.close(out_fd)
                    stdio.shutdown(socket.SHUT_WR)

            def request_input():
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)

            def echo_output():
                broker.sendall(response)
                while block := broker.recv(32768):
                    received.extend(block)
                broker.shutdown(socket.SHUT_WR)

            workers = [threading.Thread(target=target, daemon=True)
                       for target in (invoke, request_input, echo_output)]
            for worker in workers:
                worker.start()
            output = bytearray()
            while block := client.recv(32768):
                output.extend(block)
            for worker in workers:
                worker.join(4)
                self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(received, request)
            self.assertEqual(output, response)

    @unittest.skipIf(os.geteuid() == 0, "needs a nonroot supervisor impostor")
    def test_unprivileged_local_listener_cannot_be_used_as_supervisor(self):
        from the_hive.native_mcp_relay import open_root_mcp_stream
        from the_hive.native_original import NativeBindingError

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mcp.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    listener.bind(f"/proc/self/fd/{directory_fd}/{path.name}")
                finally:
                    os.close(directory_fd)
                listener.listen(1)
                with self.assertRaisesRegex(NativeBindingError, "native_mcp_root_endpoint"):
                    with open_root_mcp_stream(path):
                        self.fail("unprivileged peer was returned as the supervisor")

    def test_explicit_supervised_route_does_not_fall_back_on_endpoint_failure(self):
        import contextlib
        import io
        from unittest.mock import patch

        from the_hive import native_mcp_relay
        from the_hive.native_original import NativeBindingError

        stderr = io.StringIO()
        with (
            patch.object(native_mcp_relay, "open_root_mcp_stream",
                         side_effect=NativeBindingError("native_mcp_root_endpoint")),
            patch.object(native_mcp_relay, "relay_mcp_stream") as relay,
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(native_mcp_relay.serve_supervised_mcp_stdio(), 69)
        relay.assert_not_called()
        self.assertEqual(stderr.getvalue(), "native_mcp_supervisor_unavailable\n")
