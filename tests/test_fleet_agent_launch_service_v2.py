from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from threading import current_thread, main_thread
from time import monotonic_ns
from types import SimpleNamespace

import pytest

from the_hive import fleet_agent_launch_service_v2 as launcher, fleet_agent_launch_v2
from the_hive.fleet_control_release_v2 import encode_control_release_v2
from the_hive.fleet_home_broker_protocol import (
    AgentStartExecutablePin, AgentStartGeminiSelection, DirectoryIdentity, ManagedTeamleadSlot,
)
from the_hive.fleet_home_broker_seqpacket import _require_agent_start_worker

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


def test_teamlead_launcher_binds_the_same_principal_profile_and_slot(prepared):
    slot = ManagedTeamleadSlot("tl-" + "8" * 32, "BW_Work", prepared.mcs_pair)
    candidate = replace(prepared, teamlead_slot=slot)
    raw = launcher.encode_agent_launcher_preparation(candidate)
    assert json.loads(raw)["schema_version"] == 4
    assert launcher.decode_agent_launcher_preparation(raw) == candidate

    with pytest.raises(launcher.LauncherError, match="preparation invalid"):
        launcher.encode_agent_launcher_preparation(replace(candidate, mcs_pair="c1,c10"))
    with pytest.raises(launcher.LauncherError, match="preparation invalid"):
        launcher.encode_agent_launcher_preparation(replace(
            candidate, worker_view=DirectoryIdentity(7, 9, stat.S_IFDIR | 0o700),
            worker_principal_id="dw-" + "7" * 32,
        ))


@pytest.mark.parametrize(
    "drift", [None, "missing", "inode", "label", "write_inode", "write_label", "readonly", "unsolicited"],
)
@pytest.mark.parametrize("kind", ["directory", "file"])
def test_worker_workspace_requires_the_prepared_mount(prepared, tmp_path, monkeypatch, drift, kind):
    workspace = tmp_path / "worker-project"
    monkeypatch.setattr(launcher, "WORKER_WORKSPACE_PATH", str(workspace))
    if drift != "missing":
        workspace.mkdir()
        if kind == "file":
            (workspace / "editable").touch()
        else:
            (workspace / "editable").mkdir()
    observed = workspace.stat() if workspace.exists() else tmp_path.stat()
    identity = DirectoryIdentity(observed.st_dev, observed.st_ino + (drift == "inode"), observed.st_mode)
    if drift != "unsolicited":
        leaf = (workspace / "editable").stat() if workspace.exists() else observed
        prepared = replace(
            prepared, worker_view=identity, worker_principal_id="dw-" + "7" * 32,
            worker_write_roots=((str(workspace / "editable"), leaf.st_dev, leaf.st_ino + (drift == "write_inode"), kind),),
        )
        raw = launcher.encode_agent_launcher_preparation(prepared)
        assert json.loads(raw)["schema_version"] == 3
        assert launcher.decode_agent_launcher_preparation(raw) == prepared

    monkeypatch.setattr(
        launcher, "_mount_id", lambda fd: 2 if os.readlink(f"/proc/self/fd/{fd}") == str(workspace) else 1,
    )
    categories = "c1,c5" if drift == "label" else prepared.mcs_pair
    def label(target, _name):
        object_type = "the_hive_review_project_t"
        if type(target) is str:
            if kind == "file":
                object_type = "the_hive_agent_home_t" if drift == "write_label" else "the_hive_worker_project_file_t"
            elif drift != "write_label":
                object_type = "the_hive_agent_home_t"
        return f"system_u:object_r:{object_type}:s0:{categories}".encode()

    monkeypatch.setattr(launcher.os, "getxattr", label)
    monkeypatch.setattr(
        launcher.os, "fstatvfs", lambda _fd: SimpleNamespace(f_flag=os.ST_RDONLY if drift == "readonly" else 0),
    )
    if drift:
        with pytest.raises(launcher.LauncherError, match="agent (worker|project)"):
            launcher._check_launcher_worker_view(prepared)
    else:
        launcher._check_launcher_worker_view(prepared)


def test_gemini_launcher_preparation_has_a_separate_pinned_selection(prepared):
    selected = AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3-flash", "low",
    )
    worker = replace(
        prepared,
        staged_auth_sha256=None,
        worker_view=DirectoryIdentity(8, 41, stat.S_IFDIR | 0o775),
        worker_principal_id="dw-" + "7" * 32,
        worker_write_roots=((f"{launcher.WORKER_WORKSPACE_PATH}/editable", 8, 42, "directory"),),
        gemini_selection=selected,
    )
    raw = launcher.encode_agent_launcher_preparation(worker)
    assert launcher.decode_agent_launcher_preparation(raw) == worker
    fields = json.loads(raw)
    assert fields["schema_version"] == 5
    assert fields["gemini_selection"]["credential_binding_id"] == selected.credential_binding_id
    assert fields["staged_auth_sha256"] is None
    for changed in (
        replace(worker, staged_auth_sha256="e" * 64),
        replace(worker, worker_view=None),
        replace(worker, worker_principal_id="v1"),
        replace(prepared, gemini_selection=selected, staged_auth_sha256=None),
    ):
        with pytest.raises(launcher.LauncherError, match="agent launch preparation invalid"):
            launcher.encode_agent_launcher_preparation(changed)


def test_worker_credential_rejects_review_view_and_unbound_principal(prepared):
    worker = replace(
        prepared, worker_view=DirectoryIdentity(8, 41, stat.S_IFDIR | 0o775),
        worker_principal_id="dw-" + "7" * 32,
        worker_write_roots=((f"{launcher.WORKER_WORKSPACE_PATH}/editable", 8, 42, "directory"),),
    )
    for changed in (
        replace(worker, review_view=DirectoryIdentity(8, 42, stat.S_IFDIR | 0o555), review_manifest_sha256="b" * 64),
        replace(worker, worker_principal_id="v1"),
        replace(worker, worker_view=None),
        replace(worker, worker_write_roots=()),
        replace(worker, worker_write_roots=(("/outside/worker", 8, 42, "directory"),)),
    ):
        with pytest.raises(launcher.LauncherError, match="agent launch preparation invalid"):
            launcher.encode_agent_launcher_preparation(changed)


@pytest.mark.parametrize(
    "drift", [None, "missing", "extra", "mount_mode", "no_mount", "nested_manifest", "digest", "label", "inode"],
)
def test_review_workspace_requires_the_prepared_readonly_mount(
    prepared, tmp_path, monkeypatch, drift, restore_fixture_directory_mode,
):
    workspace = tmp_path / "view"
    monkeypatch.setattr(launcher, "REVIEW_WORKSPACE_PATH", str(workspace))
    data = b'{"review":"fixture"}\n'
    if drift != "missing":
        workspace.mkdir()
        restore_fixture_directory_mode(workspace)
        (workspace / "manifest.json").write_bytes(data)
        workspace.chmod(0o555)
    if drift == "extra":
        with pytest.raises(launcher.LauncherError, match="unexpected agent review workspace"):
            launcher._check_launcher_review_view(prepared)
        return
    identity = workspace.stat() if workspace.exists() else tmp_path.stat()
    view = DirectoryIdentity(identity.st_dev, identity.st_ino + (drift == "inode"), stat.S_IFDIR | 0o555)
    digest = ("1" * 64) if drift == "digest" else sha256(data).hexdigest()
    bound = replace(prepared, review_view=view, review_manifest_sha256=digest)
    raw = launcher.encode_agent_launcher_preparation(bound)
    assert json.loads(raw)["schema_version"] == 2
    assert launcher.decode_agent_launcher_preparation(raw) == bound
    real_fstat = os.fstat

    def as_root_opened_file(fd):
        found = real_fstat(fd)
        return SimpleNamespace(
            st_dev=found.st_dev, st_ino=found.st_ino, st_mode=found.st_mode,
            st_uid=0, st_gid=0, st_nlink=found.st_nlink, st_size=found.st_size,
        )

    monkeypatch.setattr(launcher.os, "fstat", as_root_opened_file)

    def mount_id(fd):
        opened = os.readlink(f"/proc/self/fd/{fd}")
        if drift == "no_mount" or opened == str(workspace.parent):
            return 1
        if drift == "nested_manifest" and opened.endswith("/manifest.json"):
            return 3
        return 2

    monkeypatch.setattr(launcher, "_mount_id", mount_id)
    monkeypatch.setattr(
        launcher.os, "fstatvfs", lambda _fd: SimpleNamespace(f_flag=0 if drift == "mount_mode" else os.ST_RDONLY),
    )
    categories = "c1,c5" if drift == "label" else prepared.mcs_pair
    monkeypatch.setattr(
        launcher.os, "getxattr",
        lambda *_: f"system_u:object_r:the_hive_review_project_t:s0:{categories}".encode(),
    )
    if drift:
        with pytest.raises(launcher.LauncherError, match="agent (review|project)"):
            launcher._check_launcher_review_view(bound)
    else:
        launcher._check_launcher_review_view(bound)


@pytest.mark.parametrize(
    "placeholder",
    ["empty", "unsearchable", "unlistable", "mounted", "nonempty", "writable", "not_owned_by_root"],
)
def test_ordinary_start_after_review_accepts_only_the_empty_bind_destination(
    tmp_path, monkeypatch, prepared, placeholder,
):
    workspace = tmp_path / "review-project"
    workspace.mkdir()
    workspace.chmod(0o777 if placeholder == "writable" else 0o755)
    if placeholder == "nonempty":
        (workspace / "review.diff").write_text("unexpected review data")
    monkeypatch.setattr(launcher, "REVIEW_WORKSPACE_PATH", str(workspace))

    original_fstat = os.fstat

    def observe_owner(fd):
        values = list(original_fstat(fd))
        values[stat.ST_UID] = 1000 if placeholder == "not_owned_by_root" else 0
        values[stat.ST_GID] = 0
        return os.stat_result(values)

    monkeypatch.setattr(launcher.os, "fstat", observe_owner)
    if placeholder == "mounted":
        monkeypatch.setattr(launcher, "_mount_id", lambda fd: fd)
    if placeholder in {"unsearchable", "unlistable"}:
        original_open = launcher._open

        def restrict_workspace(path, flags, parent=None):
            if path == "." and (placeholder == "unsearchable" or not flags & os.O_PATH):
                raise PermissionError
            return original_open(path, flags, parent)

        monkeypatch.setattr(launcher, "_open", restrict_workspace)

    if placeholder in {"empty", "unsearchable"}:
        launcher._check_launcher_review_view(prepared)
    elif placeholder == "unlistable":
        with pytest.raises(PermissionError):
            launcher._check_launcher_review_view(prepared)
    else:
        with pytest.raises(launcher.LauncherError, match="unexpected agent review workspace"):
            launcher._check_launcher_review_view(prepared)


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
@pytest.mark.parametrize("gemini", (False, True))
def test_installed_entry_uses_only_bound_process_and_preparation(
    monkeypatch, tmp_path, prepared, drift, gemini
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
    if gemini:
        prepared = replace(
            prepared,
            staged_auth_sha256=None,
            worker_view=DirectoryIdentity(8, 41, stat.S_IFDIR | 0o775),
            worker_principal_id="dw-" + "7" * 32,
            worker_write_roots=(
                (f"{launcher.WORKER_WORKSPACE_PATH}/editable", 8, 42, "directory"),
            ),
            gemini_selection=AgentStartGeminiSelection(
                "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3-flash", "low",
            ),
        )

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
        assert expected.gemini_selection == prepared.gemini_selection
        assert expected.home_directory.ino == home.stat().st_ino
        assert options["pins"].uid == uid and options["pins"].gid == gid
        assert options["pins"].staged_auth_sha256 == prepared.staged_auth_sha256
        assert options["responder"].pid == prepared.broker_pid
        assert options["responder"].security_label == (
            b"system_u:system_r:the_hive_home_broker_t:s0:c1,c9\0"
        )
        if gemini:
            assert options["allow_writes"] is True
            calls.append(expected)
            return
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
    if gemini:
        monkeypatch.setattr(launcher, "_check_launcher_worker_view", lambda _: None)
        monkeypatch.setattr(
            "the_hive.fleet_worker_executor_endpoint.require_worker_executor_config",
            lambda *_: None,
        )
    monkeypatch.setattr(
        launcher, "launch_prepared_gemini" if gemini else "launch_prepared_v1", launch,
    )
    monkeypatch.setattr(
        launcher,
        "_read_launcher_preparation",
        lambda _unit: replace(prepared, **changes.get(drift, {})),
    )
    assert launcher.main("c1,c9", manifest, actual_release) == (
        0 if gemini and drift is None else 78
    )
    assert len(calls) == (1 if drift is None else 0)


def test_gemini_joins_its_broker_claim_thread_before_tls(monkeypatch, prepared):
    selection = AgentStartGeminiSelection(
        "gemini-project", "hmac-sha256:" + "a" * 64, "gemini-3-flash", "low",
    )
    expected = SimpleNamespace(
        gemini_selection=selection, mcs_pair=prepared.mcs_pair,
        unit_name=r"the-hive-agent@c1\x2cc9.service",
        home_directory=DirectoryIdentity(8, 41, stat.S_IFDIR | 0o700),
    )
    claim_threads = []
    checked_tls = []

    @contextmanager
    def claim(*_):
        _require_agent_start_worker()
        claim_threads.append(current_thread())
        yield SimpleNamespace(fd=9)

    @contextmanager
    def home(*_, **__):
        yield 10

    def stop_before_tls(**_):
        checked_tls.append(
            current_thread() is main_thread() and len(claim_threads) == 1
            and not claim_threads[0].is_alive()
        )
        raise OSError("test stops before network setup")

    monkeypatch.setattr(fleet_agent_launch_v2, "_lease_broker_claim", claim)
    monkeypatch.setattr(fleet_agent_launch_v2, "_lease_v2_path", home)
    monkeypatch.setattr(fleet_agent_launch_v2, "_validate_v2_launch_inputs", lambda *_: None)
    monkeypatch.setattr(fleet_agent_launch_v2, "_check_v2_home", lambda *_: None)
    monkeypatch.setattr(fleet_agent_launch_v2, "_check_v2_python_interpreter", lambda *_: None)
    monkeypatch.setattr(fleet_agent_launch_v2.ssl, "create_default_context", stop_before_tls)

    with pytest.raises(launcher.LauncherError, match="Gemini execution unavailable"):
        fleet_agent_launch_v2.launch_prepared_gemini(
            expected,
            pins=launcher._AgentStartLocalPins(1000, 1000, 0o755, None),
            responder=launcher.AgentStartResponderIdentity(
                13, 0, 0, b"system_u:system_r:the_hive_home_broker_t:s0:c1,c9\0",
            ),
            verify_responder=lambda *_args, **_kwargs: True,
            deadline_ns=prepared.deadline_ns,
            allow_writes=False,
        )

    assert checked_tls == [True]
