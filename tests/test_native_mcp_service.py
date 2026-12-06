import os
import unittest
from pathlib import Path


class NativeMcpServiceTests(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "needs a nonroot service candidate")
    def test_service_rejects_an_unprivileged_start_before_binding_an_endpoint(self):
        from the_hive.native_mcp_service import serve_native_mcp_supervisor
        from the_hive.native_original import NativeBindingError

        with self.assertRaisesRegex(NativeBindingError, "native_mcp_service_root"):
            serve_native_mcp_supervisor(
                image=Path("/must-not-be-accessed"), private_origin=Path("/must-not-be-accessed"),
                manifest_digest="sha256:" + "0" * 64, uid=os.geteuid(),
            )

    def test_g5_slice_is_derived_from_the_managed_systemd_identity(self):
        from the_hive.native_mcp_service import _managed_g5_slice
        from the_hive.native_original import NativeBindingError

        self.assertEqual(_managed_g5_slice(1000),
                         "/user.slice/user-1000.slice/user@1000.service/the.slice/the-hive.slice")
        for invalid in (0, -1, True, "1000", 2**32):
            with self.subTest(invalid=invalid), self.assertRaises(NativeBindingError):
                _managed_g5_slice(invalid)


class NativeServiceGenerationTest(unittest.TestCase):
    def test_exact_native_generation_read_and_lexical_denials(self):
        import json
        from the_hive.native_mcp_service import _parse_service_config
        from the_hive.native_original import NativeBindingError

        full = {
            "version": 1,
            "uid": 1000,
            "image": "/run/the-hive/fixture-image",
            "private_origin": "/var/lib/the-hive/fixture-source",
            "manifest_digest": "sha256:" + "a" * 64,
            "native_codex": {"path": "/usr/local/libexec/fixture-codex", "sha256": "b" * 64},
        }
        def encoded(value):
            return json.dumps(value, separators=(",", ":")).encode()

        accepted = _parse_service_config(encoded(full))
        self.assertEqual(accepted.uid, 1000)
        self.assertEqual(accepted.image, Path(full["image"]))
        self.assertEqual(accepted.native_codex,
                         (Path("/usr/local/libexec/fixture-codex"), "b" * 64))

        for changes in (
            {"version": True}, {"uid": 0}, {"uid": True},
            {"unknown_field": False}, {"image": "fixture/relative"},
            {"image": "/run/the-hive/../fixture-image"},
            {"private_origin": full["image"] + "/alias"},
            {"manifest_digest": "sha256:" + "F" * 64},
            {"native_codex": {"path": "/valid", "sha256": "b" * 63}},
        ):
            with self.subTest(changes=changes), self.assertRaises(NativeBindingError):
                _parse_service_config(encoded(full | changes))
        with self.assertRaisesRegex(NativeBindingError, "duplicate"):
            _parse_service_config(encoded(full)[:-1] + b',"uid":1000}')
        with self.assertRaises(NativeBindingError):
            _parse_service_config(b" " * (16 * 1024 + 1))
