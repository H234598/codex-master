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
