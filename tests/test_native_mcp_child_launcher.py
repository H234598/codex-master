import os
import unittest
from pathlib import Path

import pytest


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


@pytest.mark.parametrize("queen_home", [None, Path("/home/approved/queen/codex-home")])
def test_worker_uses_the_root_supervisor_interpreter(tmp_path, queen_home, capsys):
    import hashlib
    import json
    import socket
    from types import SimpleNamespace
    from unittest.mock import Mock, patch

    from the_hive import native_mcp_child_launcher as launcher

    pinned_python = "/root-owned/native-runtime/bin/python3"
    raw = b"# trusted sealed bootstrap fixture"
    member = tmp_path / "src/the_hive/native_mcp_bootstrap.py"
    member.parent.mkdir(parents=True)
    member.write_bytes(raw)
    manifest = json.dumps({
        "files": {"src/the_hive/native_mcp_bootstrap.py": {
            "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        }},
    }).encode()
    (tmp_path / ".the-hive-runtime-manifest.json").write_bytes(manifest)
    worker = Mock(pid=os.getpid())
    worker.poll.return_value = 0
    requester = Mock()
    requester.process.uid = 1000
    requester.process.pid = os.getpid()
    runtime = SimpleNamespace(executable=pinned_python, flags=SimpleNamespace(isolated=True))
    connection, peer = socket.socketpair()
    from contextlib import ExitStack
    with (
        connection, peer, ExitStack() as cleanup,
        patch.object(launcher.os, "geteuid", return_value=0),
        patch.object(launcher, "sys", runtime),
        patch.object(launcher, "verify_protected_mcp_view"),
        patch.object(launcher, "observe_supervised_queen", return_value=(queen_home, object()) if queen_home else None),
        patch.object(launcher.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=965)),
        patch.object(launcher.subprocess, "Popen", return_value=worker) as spawn,
    ):
        requester.process.pidfd = os.pidfd_open(os.getpid())
        cleanup.callback(os.close, requester.process.pidfd)
        with launcher.prepare_protected_mcp_launcher(
            image=tmp_path, private_origin=tmp_path / "private",
            manifest_digest="sha256:" + hashlib.sha256(manifest).hexdigest(),
            uid=1000, gid=1000, groups=(), environment={},
        ) as launch, launch(connection, requester):
            command = spawn.call_args.args[0]
            assert command[:4] == [pinned_python, "-I", "-B", "-c"]
            assert json.loads(command[-1])["groups"] == ([965] if queen_home is not None else [])
            record = capsys.readouterr().out
            if queen_home is not None:
                marker, raw_record = record.split(" ", 1)
                assert marker == "HIVE_NATIVE_QUEEN_MCP"
                observed = json.loads(raw_record)
                assert observed["worker_pid"] == worker.pid
                assert observed["relay_pid"] == requester.process.pid
                assert observed["relay_pidfs"] == observed["worker_pidfs"]
            else:
                assert not record
