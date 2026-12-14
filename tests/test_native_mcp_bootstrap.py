import os
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from the_hive import native_mcp_bootstrap as bootstrap


@pytest.mark.parametrize("uid,gid,groups", [(0, 1000, (1000,)), (1000, 0, (1000,)),
                                             (1000, 1000, (0,)), (1000, 1000, (-5,))])
def test_root_bootstrap_rejects_a_privileged_or_invalid_target_before_mutation(
    monkeypatch, uid, gid, groups,
):
    ops = Mock()
    monkeypatch.setattr(bootstrap.os, "setgroups", ops)
    with pytest.raises(bootstrap.NativeMcpBootstrapError, match="native_mcp_unprivileged_target"):
        bootstrap.drop_supervised_owner(uid, gid, groups)
    ops.assert_not_called()


@pytest.mark.parametrize("kernel_value", ["1\n", "garbage\n"])
def test_root_bootstrap_refuses_kernel_dumpability_window_before_uid_drop(monkeypatch, kernel_value):
    monkeypatch.setattr(bootstrap.os, "geteuid", lambda: 0)
    monkeypatch.setattr(Path, "read_text", lambda *_args, **_kwargs: kernel_value)
    ops = Mock()
    monkeypatch.setattr(bootstrap.os, "setgroups", ops)
    with pytest.raises(bootstrap.NativeMcpBootstrapError, match="native_mcp_dumpability_policy"):
        bootstrap.drop_supervised_owner(1000, 1000, (1000,))
    ops.assert_not_called()


def test_root_bootstrap_drops_all_identity_slots_before_serving_without_exec(monkeypatch):
    ops = Mock()
    monkeypatch.setattr(bootstrap.os, "geteuid", lambda: 0)
    monkeypatch.setattr(Path, "read_text", lambda *_args, **_kwargs: "2\n")
    for name in ("setgroups", "setresgid", "setresuid"):
        monkeypatch.setattr(bootstrap.os, name, getattr(ops, name))
    monkeypatch.setattr(bootstrap.os, "getresuid", lambda: (1000,) * 3)
    monkeypatch.setattr(bootstrap.os, "getresgid", lambda: (1001,) * 3)
    monkeypatch.setattr(bootstrap.os, "getgroups", lambda: [1003, 1004])
    ops.get_dumpable.side_effect = [2, 0]
    monkeypatch.setattr(bootstrap, "_get_dumpable", ops.get_dumpable)
    monkeypatch.setattr(bootstrap, "_set_nondumpable", ops.nondumpable)
    bootstrap.drop_supervised_owner(1000, 1001, (1003, 1004))
    assert ops.mock_calls == [
        call.setgroups((1003, 1004)), call.setresgid(1001, 1001, 1001),
        call.setresuid(1000, 1000, 1000), call.get_dumpable(),
        call.nondumpable(), call.get_dumpable(),
    ]


def test_protected_runtime_path_rejects_a_user_writable_or_symlink_ancestor(tmp_path):
    symlink = tmp_path / "linked"
    symlink.symlink_to("/")
    for target in (tmp_path, symlink):
        with pytest.raises(bootstrap.NativeMcpBootstrapError, match="native_mcp_runtime_tree"):
            bootstrap.require_protected_runtime_tree(target)


@pytest.mark.parametrize("bad", [None, "writable", "injected_source", "tampered_source"])
def test_protected_view_rejects_writable_or_unattested_runtime_image(tmp_path, monkeypatch, bad):
    import hashlib
    import json
    from types import SimpleNamespace

    source = tmp_path / "private" / "release"
    image = tmp_path / "view" / "release"
    image.mkdir(parents=True)
    package = image / "src" / "the_hive"
    package.mkdir(parents=True)
    code = package / "server.py"
    code.write_bytes(b"pinned")
    expected = {"src/the_hive/server.py": {
        "size": 6, "mode": code.stat().st_mode & 0o777, "sha256": hashlib.sha256(b"pinned").hexdigest(),
    }}
    directories = {}
    for directory in (image, package.parent, package):
        observed = directory.stat()
        directories[directory.relative_to(image).as_posix()] = {
            "mode": observed.st_mode & 0o777, "nlink": observed.st_nlink,
        }
    payload = json.dumps({"files": expected, "directories": directories, "generation": "release"}).encode()
    (image / ".the-hive-runtime-manifest.json").write_bytes(payload)
    monkeypatch.setattr(bootstrap, "_validate_private_view_origin", Mock())
    if bad == "injected_source":
        (package / "injected.py").write_text("unattested")
    if bad == "tampered_source":
        code.write_bytes(b"forged")
    monkeypatch.setattr(bootstrap.os, "statvfs", lambda _path: SimpleNamespace(
        f_flag=0 if bad == "writable" else os.ST_RDONLY))
    pin = "sha256:" + hashlib.sha256(payload).hexdigest()
    if bad is None:
        bootstrap.verify_protected_mcp_view(image, source, os.getuid(), pin)
    else:
        reason = "readonly" if bad == "writable" else "content"
        with pytest.raises(bootstrap.NativeMcpBootstrapError, match="native_mcp_image_" + reason):
            bootstrap.verify_protected_mcp_view(image, source, os.getuid(), pin)


@pytest.mark.skipif(os.geteuid() == 0, reason="needs a real nonprivileged MCP requester")
def test_bootstrap_uses_home_fallback_of_the_bound_requester(tmp_path, monkeypatch):
    import socket
    from types import SimpleNamespace
    from unittest.mock import patch

    from the_hive import server
    from the_hive.native_owner_witness import open_registration_control_pair
    from the_hive.runtime_layout import RuntimeLayout

    uid, gid = os.getuid(), os.getgid()
    manifest = "sha256:" + "a" * 64
    flags = SimpleNamespace(isolated=True)
    child_sys = SimpleNamespace(flags=flags, path=[], modules={}, dont_write_bytecode=False)
    monkeypatch.setattr(bootstrap, "sys", child_sys)
    monkeypatch.setattr(bootstrap, "verify_protected_mcp_view", Mock())
    monkeypatch.setattr(bootstrap, "_close_unrelated_fds", Mock())
    root_view = Mock(return_value=0)
    monkeypatch.setattr(bootstrap.os, "geteuid", root_view)
    monkeypatch.setattr(bootstrap, "drop_supervised_owner",
                        Mock(side_effect=lambda *_: setattr(root_view, "return_value", uid)))
    first, second = socket.socketpair()
    control, control_peer = open_registration_control_pair()
    supervisor = os.pidfd_open(os.getpid())
    profile = tmp_path / "requester-home"
    try:
        with (
            first, second, control, control_peer,
            patch.dict(os.environ, {}, clear=True),
            patch.object(RuntimeLayout, "from_runtime_root",
                         return_value=SimpleNamespace(manifest_digest=manifest)),
            patch("the_hive.native_owner_witness.NativeRegistrationChannelFactory"),
        patch.object(server, "read_proc_environ", return_value={"HOME": str(profile)}),
            patch.object(server, "serve_mcp", side_effect=lambda **_: os.environ.get("CODEX_HOME")),
        ):
            selected = bootstrap.serve_protected_mcp_child(
                image=tmp_path, private_origin=tmp_path / "hidden", manifest_digest=manifest,
                uid=uid, gid=gid, groups=(), supervisor_credentials=(os.getpid(), 0, 0),
                supervisor_pidfd=supervisor, registration_control_fd=control.detach(),
                requester_connection_fd=first.detach(),
            )
            assert selected == str(profile / ".codex")
    finally:
        os.close(supervisor)
