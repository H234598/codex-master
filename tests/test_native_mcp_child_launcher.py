import os
import unittest
from pathlib import Path


@unittest.skipIf(os.geteuid() == 0, "needs a nonroot supervisor candidate")
class NativeMcpChildLauncherTests(unittest.TestCase):
    def test_worker_factory_requires_root_even_before_image_access(self):
        from the_hive.native_mcp_child_launcher import prepare_protected_mcp_launcher
        from the_hive.native_original import NativeBindingError

        with self.assertRaisesRegex(NativeBindingError, "native_mcp_worker_supervisor"):
            with prepare_protected_mcp_launcher(
                image=Path("/must-not-be-accessed"), private_origin=Path("/must-not-be-accessed"),
                manifest_digest="sha256:" + "0" * 64, uid=os.geteuid(), gid=os.getegid(),
                groups=(), environment={},
            ):
                self.fail("nonroot factory was returned")
