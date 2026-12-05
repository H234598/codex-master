from types import SimpleNamespace

import pytest


@pytest.mark.parametrize(
    ("command", "correct_manifest", "input_data", "expected_networkless"),
    (
        ("status", True, b"", True),
        ("doctor", True, b"", True),
        ("status", False, b"", False),
        ("spawn", True, b"", False),
        ("doctor", True, b"unbound input", False),
    ),
)
def test_only_bound_read_only_hive_diagnostics_preserve_host_owner_ids(
    tmp_path, monkeypatch, command, correct_manifest, input_data, expected_networkless
):
    from the_hive import runtime_process

    root = tmp_path / "the-hive-runtime" / "generations" / ("a" * 40)
    layout = SimpleNamespace(
        root=root,
        mcp_entrypoint=root / "bin" / "the-hive-mcp",
        manifest_digest="sha256:" + "1" * 64,
    )
    manifest = layout.manifest_digest if correct_manifest else "sha256:" + "2" * 64
    invocation = (
        str(layout.mcp_entrypoint),
        str(root.parent.parent),
        root.name,
        manifest,
        "hive",
        command,
    )
    launched = []

    def capture(argv, **kwargs):
        launched.append(argv)
        raise runtime_process.BoundedProcessError("command_group_unavailable")

    monkeypatch.setattr(runtime_process, "_spawn_with_pidfd", capture)
    monkeypatch.setattr(runtime_process, "_verify_runner_capability", lambda **kwargs: None)
    monkeypatch.setattr(runtime_process, "_load_runtime_spawn_helper", lambda value: object())
    monkeypatch.setattr(runtime_process, "_runtime_directory", lambda **kwargs: tmp_path)
    with pytest.raises(runtime_process.BoundedProcessError):
        runtime_process.run_bounded(
            invocation, cwd=tmp_path, home=tmp_path, timeout_seconds=5,
            runtime_layout=layout, input_data=input_data
        )

    [argv] = launched
    assert ("--property=SystemCallFilter=~@network-io io_uring_setup io_uring_enter io_uring_register pidfd_getfd" in argv) == expected_networkless
    assert any(arg.startswith("--property=InaccessiblePaths=") for arg in argv) != expected_networkless
    if expected_networkless:
        assert "--property=NoNewPrivileges=yes" in argv
        assert "--property=SystemCallArchitectures=native" in argv
        assert "--property=SystemCallErrorNumber=EPERM" in argv
    assert argv[-len(invocation):] == invocation
