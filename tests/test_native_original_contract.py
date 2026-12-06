"""Pure production-method tests. These are NOT kernel/transport evidence."""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

SOURCE = Path(__file__).parents[1] / "src/the_hive/native_original.py"
spec = importlib.util.spec_from_file_location("native_original_under_test", SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class Fragments:
    def __init__(self, raw, *, pid=42, uid=1000):
        self.raw = iter(raw)
        self.credentials = struct.pack("3i", pid, uid, uid)
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def recvmsg(self, *_):
        return (bytes([next(self.raw)]),
                [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, self.credentials)], 0, None)


class NativeOriginalContract(unittest.TestCase):
    def original(self, raw, **kwargs):
        channel = Fragments(raw, **kwargs)
        original = module.NativeOriginal(channel, 10, 11, 12, 13, 42, "/owned-test")
        original.verify_running = Mock()  # Explicitly no kernel assertion.
        return original

    @patch.object(module.os, "getuid", return_value=1000)
    def test_fragmented_line_reaches_real_parser_and_verification(self, _):
        message = {"version": 2, "phase": "preflight", "view": {"generation": 7}}
        original = self.original(json.dumps(message).encode() + b"\n")
        self.assertEqual(original.read(), message)
        original.verify_running.assert_called_once()
        self.assertIsNone(original.connection.timeouts[0])
        self.assertTrue(all(0 < value <= .5 for value in original.connection.timeouts[1:]))

    @patch.object(module.os, "getuid", return_value=1000)
    def test_hook_child_credentials_cannot_submit_a_frame(self, _):
        original = self.original(b"{}\n", pid=43)
        with self.assertRaisesRegex(module.NativeBindingError, "native_sender_changed"):
            original.read()
        original.verify_running.assert_not_called()

    @patch.object(module.os, "getuid", return_value=1000)
    def test_duplicate_keys_and_invalid_json_are_rejected_at_every_depth(self, _):
        for raw in (b'{"version":2,"version":2}\n',
                    b'{"view":{"generation":1,"generation":2}}\n',
                    b'{"n":NaN}\n', b'[]\n', b'{"s":"\xff"}\n'):
            with self.subTest(raw=raw), self.assertRaises((module.NativeBindingError,
                    ValueError, UnicodeError)):
                self.original(raw).read()

    def test_live_root_never_proves_family_end_or_reads_scope_files(self):
        original = self.original(b"")
        with patch.object(module.select, "select", return_value=([], [], [])), \
                patch.object(module.os, "open") as opened:
            self.assertFalse(original.family_ended())
            opened.assert_not_called()

    def test_root_exit_requires_original_scope_to_be_empty(self):
        original = self.original(b"")
        with patch.object(module.select, "select", return_value=([10], [], [])), \
                patch.object(module.os, "open", return_value=99) as opened, \
                patch.object(module.os, "close") as closed:
            for raw, expected in ((b"populated 1\nfrozen 0\n", False),
                                  (b"frozen 0\n", False),
                                  (b"populated 0\nfrozen 0\n", True)):
                with patch.object(module.os, "read", return_value=raw):
                    self.assertEqual(original.family_ended(), expected)
            self.assertEqual(opened.call_args.kwargs["dir_fd"], original.scope)
            self.assertEqual(closed.call_count, 3)

    def test_dead_original_requires_positive_removal_of_the_held_scope(self):
        with tempfile.TemporaryDirectory() as work:
            scope = Path(work) / "scope"
            scope.mkdir()
            scope_fd = os.open(scope, os.O_RDONLY | os.O_DIRECTORY)
            reader, writer = os.pipe()
            try:
                original = module.NativeOriginal(Mock(), reader, -1, -1, scope_fd, 42, "scope")
                os.write(writer, b"end")
                self.assertFalse(original.family_ended())
                scope.rmdir()
                self.assertEqual(os.fstat(scope_fd).st_nlink, 0)
                self.assertTrue(original.family_ended())
                original.wait_family_end()
            finally:
                for descriptor in (writer, reader, scope_fd):
                    os.close(descriptor)

    def test_acknowledged_systemd_scope_retirement_is_end_evidence(self):
        original = self.original(b"")
        with patch.object(module.select, "select", return_value=([10], [], [])):
            original._mark_systemd_retired()
            self.assertTrue(original.family_ended())

    def test_unproven_end_cannot_close_original_handles(self):
        original = self.original(b"")
        original.family_ended = Mock(return_value=False)
        with patch.object(module.os, "close") as closed:
            with self.assertRaisesRegex(module.NativeBindingError, "native_family_end_unproven"):
                original.close_after_end()
            closed.assert_not_called()

    def test_verifier_close_error_does_not_leak_original_descriptors(self):
        original = self.original(b"")
        original.connection = Mock()
        original.family_ended = Mock(return_value=True)
        original.claim_by_admission_owner()
        close_verifier = Mock(side_effect=OSError("test verifier close failure"))
        original.bind_executable_verifier(Mock(), close_verifier)

        with patch.object(module.os, "close") as closed:
            with self.assertRaisesRegex(OSError, "test verifier close failure"):
                original.close_after_end(admission_owner=True)
            original.close_after_end(admission_owner=True)
        original.connection.close.assert_called_once_with()
        close_verifier.assert_called_once_with()
        self.assertEqual([call.args for call in closed.call_args_list], [(10,), (11,), (12,), (13,)])

    def test_collector_snapshot_cannot_close_original_after_concurrent_claim(self):
        original = self.original(b"")
        entered = threading.Event()
        resume = threading.Event()
        calls = 0

        def ended():
            nonlocal calls
            calls += 1
            if calls == 1:
                entered.set()
                if not resume.wait(2):
                    raise AssertionError("collector was not released")
            return True

        original.family_ended = ended
        with module._UNCLAIMED_LOCK:
            module._UNCLAIMED.add(original)
        collector = threading.Thread(target=module.collect_unclaimed_originals)
        collector.start()
        self.assertTrue(entered.wait(2), "collector did not take its snapshot")
        original.claim_by_admission_owner()
        resume.set()
        collector.join(timeout=2)
        self.assertFalse(collector.is_alive(), "collector/claim deadlocked")
        self.assertTrue(original._claimed)
        self.assertFalse(original._closed)
        self.assertEqual(calls, 1)


if __name__ == "__main__":
    unittest.main()
