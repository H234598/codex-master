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
