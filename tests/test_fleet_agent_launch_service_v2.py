from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic_ns

import pytest

from the_hive import fleet_agent_launch_service_v2 as launcher
from the_hive.fleet_control_release_v2 import encode_control_release_v2
from the_hive.fleet_home_broker_protocol import AgentStartExecutablePin

from test_fleet_control_release_v2 import SPEC


@pytest.fixture
def prepared():
    return launcher.AgentLauncherPreparationV2(
        activation_id="a" * 32,
        boot_id="00000000-0000-0000-0000-000000000001",
        release_sha256=sha256(encode_control_release_v2(SPEC)).hexdigest(),
        mcs_pair="c1,c9",
        broker_pid=13,
        broker_pidfd_device=7,
        broker_pidfd_inode=9,
        executable=AgentStartExecutablePin("/usr/local/bin/codex-native", "b" * 64),
        executable_mode=0o755,
        deadline_ns=monotonic_ns() + 10_000_000_000,
        staged_auth_sha256="e" * 64,
    )


@pytest.mark.parametrize(
    "changes",
    (
        {"profile": "GPT1_API"},
        {"mcs_pair": "c3,c1"},
        {"agent": "v2"},
        {"broker_pid": True},
        {"executable_path": "/proc/self/fd/3"},
        {"raw_home_path": "/var/tmp"},
        {"staged_auth_sha256": "unapproved"},
    ),
)
def test_launcher_preparation_closes_unapproved_scope(prepared, changes):
    canonical = launcher.encode_agent_launcher_preparation(prepared)
    assert launcher.decode_agent_launcher_preparation(canonical) == prepared
    document = {**json.loads(canonical), **changes}
    altered = (
        json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("ascii")
    with pytest.raises(launcher.LauncherError, match="preparation invalid"):
        launcher.decode_agent_launcher_preparation(altered)


def test_real_pidfs_identity_is_stable_and_distinct_for_another_process():
    with (
        subprocess.Popen(
            [sys.executable, "-ISB", "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
        ) as child,
        ExitStack() as descriptors,
    ):
        first = os.pidfd_open(os.getpid())
        descriptors.callback(os.close, first)
        second = os.pidfd_open(os.getpid())
        descriptors.callback(os.close, second)
        other = os.pidfd_open(child.pid)
        descriptors.callback(os.close, other)
        try:
            identity = launcher.pidfs_identity(first)
        except launcher.LauncherError:
            pytest.skip("pidfs is required for this process identity test")
        assert identity == launcher.pidfs_identity(second)
        assert identity != launcher.pidfs_identity(other)
        with pytest.raises(launcher.LauncherError, match="pidfs identity unavailable"):
            launcher.pidfs_identity(0)


@pytest.mark.parametrize("drift", (None, "boot", "release", "mcs", "deadline"))
def test_installed_entry_uses_only_bound_process_and_preparation(
    monkeypatch, tmp_path, prepared, drift
):
    uid, gid = os.geteuid(), os.getegid()
    if uid == 0 or gid == 0:
        pytest.skip("dynamic-user evidence in this fixture uses a non-root identity")
    manifest = encode_control_release_v2(SPEC)
    actual_release = sha256(manifest).hexdigest()
    boot = tmp_path / "boot"
    boot.write_text(prepared.boot_id + "\n")
    home = tmp_path / "agent-home"
    home.mkdir(mode=0o700)
    original_read = Path.read_bytes
    own_label = b"system_u:system_r:the_hive_agent_t:s0:c1,c9\0"

    def read_label(path):
        if path == Path("/proc/self/attr/current"):
            return own_label
        return original_read(path)

    @contextmanager
    def home_path(path, unused, *, program):
        assert path == "/var/lib/private/the-hive-agent-c1,c9" and not program
        fd = os.open(home, os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            yield fd
        finally:
            os.close(fd)

    calls = []

    def launch(expected, **options):
        assert expected.unit_name == r"the-hive-agent@c1\x2cc9.service"
        assert expected.invocation_id == "c" * 32
        assert expected.executable == prepared.executable
        assert expected.home_directory.ino == home.stat().st_ino
        assert options["pins"].uid == uid and options["pins"].gid == gid
        assert options["pins"].staged_auth_sha256 == prepared.staged_auth_sha256
        assert options["responder"].pid == prepared.broker_pid
        assert options["responder"].security_label == (
            b"system_u:system_r:the_hive_home_broker_t:s0:c1,c9\0"
        )
        assert options["require_openai_relay"] is True
        calls.append(expected)
        raise launcher.LauncherError("fixture stopped before exec")

    changes = {
        "boot": {"boot_id": "00000000-0000-0000-0000-000000000002"},
        "release": {"release_sha256": "d" * 64},
        "mcs": {"mcs_pair": "c1,c8"},
        "deadline": {"deadline_ns": 1},
    }
    monkeypatch.setenv("INVOCATION_ID", "c" * 32)
    monkeypatch.setattr(launcher, "_BOOT_ID_PATH", boot)
    monkeypatch.setattr(Path, "read_bytes", read_label)
    monkeypatch.setattr(launcher, "_lease_v2_path", home_path)
    monkeypatch.setattr(launcher, "_process_cgroup", lambda *_: (3, 5))
    monkeypatch.setattr(launcher, "launch_prepared_v1", launch)
    monkeypatch.setattr(
        launcher,
        "_read_launcher_preparation",
        lambda _unit: replace(prepared, **changes.get(drift, {})),
    )
    assert launcher.main("c1,c9", manifest, actual_release) == 78
    assert len(calls) == (1 if drift is None else 0)
