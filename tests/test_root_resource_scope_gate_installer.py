from __future__ import annotations

import hashlib
import fcntl
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "install-the-hive-resource-scope-gate"


def _consumer() -> dict[str, object]:
    namespace = runpy.run_path(str(SCRIPT))
    return namespace["main"].__globals__


def _write(path: Path, raw: bytes, mode: int) -> None:
    path.write_bytes(raw)
    path.chmod(mode)


def _fixture(tmp_path: Path) -> dict[str, object]:
    consumer = _consumer()
    uid = os.getuid()
    home = tmp_path / "home"
    release_root = home / ".local" / "lib" / "the-hive-runtime"
    generation = "a" * 40
    generation_root = release_root / "generations" / generation
    bin_root = generation_root / "bin"
    for directory in (
        home,
        home / ".local",
        home / ".local" / "lib",
        release_root,
        release_root / "generations",
        generation_root,
        bin_root,
    ):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)

    gate = (ROOT / "bin" / "the-hive-resource-scope-gate").read_bytes()
    gate_digest = hashlib.sha256(gate).hexdigest()
    manifest = {
        "schema_version": 2,
        "generation": generation,
        "commit": generation,
        "directories": {".": {"mode": 0o700}, "bin": {"mode": 0o700}},
        "files": {
            "bin/the-hive-resource-scope-gate": {
                "mode": 0o755,
                "nlink": 1,
                "size": len(gate),
                "sha256": gate_digest,
            }
        },
    }
    manifest_raw = consumer["_canonical_json"](manifest)
    manifest_digest = hashlib.sha256(manifest_raw).hexdigest()
    pointer = {
        "schema_version": 1,
        "current": {
            "generation": generation,
            "manifest_digest": f"sha256:{manifest_digest}",
        },
        "previous": None,
    }
    _write(
        release_root / ".the-hive-release-pointers.json",
        consumer["_canonical_json"](pointer),
        0o644,
    )
    _write(release_root / ".the-hive-release-publish.lock", b"", 0o600)
    _write(generation_root / ".the-hive-runtime-manifest.json", manifest_raw, 0o644)
    _write(bin_root / "the-hive-resource-scope-gate", gate, 0o755)
    return {
        "consumer": consumer,
        "uid": uid,
        "home": home,
        "release_root": release_root,
        "generation_root": generation_root,
        "bin_root": bin_root,
        "generation": generation,
        "manifest_digest": manifest_digest,
        "manifest": manifest,
        "gate": gate,
        "gate_digest": gate_digest,
    }


def _read_fixture_gate(fixture: dict[str, object], **overrides: object) -> bytes:
    consumer = fixture["consumer"]
    release_root = fixture["release_root"]
    release_fd, release_info, lock_fd = consumer["_open_release_read_lease"](
        release_root, uid=fixture["uid"]
    )
    pins = {
        "uid": fixture["uid"],
        "generation": fixture["generation"],
        "manifest_sha256": fixture["manifest_digest"],
    }
    pins.update(overrides)
    try:
        return consumer["_read_pinned_gate"](
            release_root,
            **pins,
            release_fd=release_fd,
            release_info=release_info,
            lock_fd=lock_fd,
        )
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
        os.close(release_fd)


def _prepare_private_root_install(
    consumer: dict[str, object],
    fixture: dict[str, object],
    monkeypatch: pytest.MonkeyPatch,
) -> list[bytes]:
    class _RootOS:
        def __getattr__(self, name: str) -> object:
            return getattr(os, name)

        @staticmethod
        def geteuid() -> int:
            return 0

    monkeypatch.setitem(consumer, "os", _RootOS())
    monkeypatch.setitem(
        consumer,
        "pwd",
        SimpleNamespace(
            getpwuid=lambda _uid: SimpleNamespace(pw_dir=str(fixture["home"]))
        ),
    )
    published: list[bytes] = []

    def publish(_fd: int, raw: bytes, _digest: str, *, verify_source=None) -> str:
        if verify_source is not None:
            verify_source()
        published.append(raw)
        return "installed"

    monkeypatch.setitem(consumer, "_publish_gate", publish)
    return published


def _install_private_fixture(
    consumer: dict[str, object], fixture: dict[str, object]
) -> str:
    return consumer["_install_for_uid"](
        fixture["uid"], fixture["generation"], fixture["manifest_digest"]
    )


def test_root_consumer_rejects_release_root_rebind_after_lock_before_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _fixture(tmp_path)
    consumer = fixture["consumer"]
    published = _prepare_private_root_install(consumer, fixture, monkeypatch)
    original = consumer["_open_release_read_lease"]
    release_root = fixture["release_root"]
    displaced_root = release_root.with_name("the-hive-runtime-locked")

    def lock_then_rebind(root: Path, *, uid: int):
        lease = original(root, uid=uid)
        root.rename(displaced_root)
        shutil.copytree(displaced_root, root, copy_function=shutil.copy2)
        return lease

    monkeypatch.setitem(consumer, "_open_release_read_lease", lock_then_rebind)
    with pytest.raises(consumer["GateInstallError"], match="release_source_changed"):
        _install_private_fixture(consumer, fixture)
    assert published == []


def test_root_consumer_rejects_release_lock_rebind_after_lock_before_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _fixture(tmp_path)
    consumer = fixture["consumer"]
    published = _prepare_private_root_install(consumer, fixture, monkeypatch)
    original = consumer["_open_release_read_lease"]
    release_root = fixture["release_root"]
    lock_path = release_root / ".the-hive-release-publish.lock"

    def lock_then_replace_name(root: Path, *, uid: int):
        lease = original(root, uid=uid)
        lock_path.unlink()
        _write(lock_path, b"", 0o600)
        return lease

    monkeypatch.setitem(consumer, "_open_release_read_lease", lock_then_replace_name)
    with pytest.raises(
        consumer["GateInstallError"], match="release_publish_lock_changed"
    ):
        _install_private_fixture(consumer, fixture)
    assert published == []


def test_root_publisher_revalidates_release_lease_before_target_mutation(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    consumer = fixture["consumer"]
    release_root = fixture["release_root"]
    release_fd, root_info, lock_fd = consumer["_open_release_read_lease"](
        release_root, uid=fixture["uid"]
    )
    target_dir = tmp_path / "usr" / "libexec"
    target_dir.mkdir(parents=True, mode=0o755)
    target_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    lock_path = release_root / ".the-hive-release-publish.lock"
    try:
        raw = consumer["_read_pinned_gate"](
            release_root,
            uid=fixture["uid"],
            generation=fixture["generation"],
            manifest_sha256=fixture["manifest_digest"],
            release_fd=release_fd,
            release_info=root_info,
            lock_fd=lock_fd,
        )
        lock_path.unlink()
        _write(lock_path, b"", 0o600)
        with pytest.raises(
            consumer["GateInstallError"], match="release_publish_lock_changed"
        ):
            consumer["_publish_gate"](
                target_fd,
                raw,
                hashlib.sha256(raw).hexdigest(),
                verify_source=lambda: consumer["_assert_release_lease"](
                    release_root,
                    release_fd=release_fd,
                    release_info=root_info,
                    lock_fd=lock_fd,
                    uid=fixture["uid"],
                ),
            )
        assert list(target_dir.iterdir()) == []
    finally:
        os.close(target_fd)
        os.close(release_fd)
        os.close(lock_fd)


def test_root_consumer_reads_only_operator_pinned_current_gate(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    assert _read_fixture_gate(fixture) == fixture["gate"]


@pytest.mark.parametrize("pin", ("uid", "generation", "manifest_digest"))
def test_root_consumer_rejects_wrong_operator_pin(tmp_path: Path, pin: str) -> None:
    fixture = _fixture(tmp_path)
    arguments = {
        "uid": fixture["uid"],
        "generation": fixture["generation"],
        "manifest_sha256": fixture["manifest_digest"],
    }
    arguments[
        {
            "uid": "uid",
            "generation": "generation",
            "manifest_digest": "manifest_sha256",
        }[pin]
    ] = {
        "uid": fixture["uid"] + 1,
        "generation": "b" * 40,
        "manifest_digest": "0" * 64,
    }[pin]
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture, **arguments)


def test_root_consumer_rejects_wrong_current_pointer_without_touching_gate(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    pointer_path = fixture["release_root"] / ".the-hive-release-pointers.json"
    pointer = json.loads(pointer_path.read_bytes())
    pointer["current"]["generation"] = "b" * 40
    _write(pointer_path, fixture["consumer"]["_canonical_json"](pointer), 0o644)

    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)
    assert (
        fixture["bin_root"] / "the-hive-resource-scope-gate"
    ).read_bytes() == fixture["gate"]


def test_root_consumer_rejects_changed_gate_bytes_and_wrong_mode(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    gate_path = fixture["bin_root"] / "the-hive-resource-scope-gate"
    _write(gate_path, fixture["gate"] + b"changed", 0o755)
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)

    _write(gate_path, fixture["gate"], 0o700)
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)

    target = fixture["bin_root"] / "gate-target"
    target.write_bytes(fixture["gate"])
    gate_path.unlink()
    gate_path.symlink_to(target)
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)


def test_root_consumer_rejects_hardlinked_gate_member(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    gate_path = fixture["bin_root"] / "the-hive-resource-scope-gate"
    os.link(gate_path, fixture["bin_root"] / "gate-alias")
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)


def test_root_consumer_rejects_untrusted_release_publish_lock(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    lock = fixture["release_root"] / ".the-hive-release-publish.lock"
    _write(lock, b"", 0o644)
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        fixture["consumer"]["_open_release_read_lease"](
            fixture["release_root"], uid=fixture["uid"]
        )


def test_root_consumer_rejects_manifest_digest_and_manifest_metadata_changes(
    tmp_path: Path,
) -> None:
    fixture = _fixture(tmp_path)
    manifest_path = fixture["generation_root"] / ".the-hive-runtime-manifest.json"
    raw = manifest_path.read_bytes()
    _write(manifest_path, raw + b" ", 0o644)
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)

    _write(manifest_path, raw, 0o600)
    with pytest.raises(fixture["consumer"]["GateInstallError"]):
        _read_fixture_gate(fixture)


def test_root_consumer_rejects_pointer_swap_after_initial_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _fixture(tmp_path)
    consumer = fixture["consumer"]
    original = consumer["_read_regular_at"]
    pointer_path = fixture["release_root"] / ".the-hive-release-pointers.json"
    calls = 0

    def swap_pointer(*args: object, **kwargs: object):
        nonlocal calls
        result = original(*args, **kwargs)
        if args[1] == ".the-hive-release-pointers.json":
            calls += 1
            if calls == 1:
                pointer = json.loads(pointer_path.read_bytes())
                pointer["current"]["generation"] = "b" * 40
                _write(pointer_path, consumer["_canonical_json"](pointer), 0o644)
        return result

    monkeypatch.setitem(consumer, "_read_regular_at", swap_pointer)
    with pytest.raises(consumer["GateInstallError"]):
        _read_fixture_gate(fixture)


def test_root_consumer_rejects_gate_path_rebind_after_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _fixture(tmp_path)
    consumer = fixture["consumer"]
    original = consumer["_read_regular_at"]
    gate_path = fixture["bin_root"] / "the-hive-resource-scope-gate"
    calls = 0

    def swap_gate(*args: object, **kwargs: object):
        nonlocal calls
        result = original(*args, **kwargs)
        if args[1] == "the-hive-resource-scope-gate":
            calls += 1
            if calls == 1:
                gate_path.rename(fixture["bin_root"] / "gate-old")
                _write(gate_path, fixture["gate"], 0o755)
        return result

    monkeypatch.setitem(consumer, "_read_regular_at", swap_gate)
    with pytest.raises(consumer["GateInstallError"], match="release_source_changed"):
        _read_fixture_gate(fixture)


def _publish(
    consumer: dict[str, object], directory: Path, gate: bytes, **options: object,
) -> str:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        return consumer["_publish_gate"](
            descriptor, gate, hashlib.sha256(gate).hexdigest(), **options
        )
    finally:
        os.close(descriptor)


def test_root_publisher_is_atomic_and_idempotent_on_private_fixture(
    tmp_path: Path,
) -> None:
    consumer = _consumer()
    target_dir = tmp_path / "usr" / "libexec"
    target_dir.mkdir(parents=True, mode=0o755)
    gate = b"private fixture executable\n"

    assert _publish(consumer, target_dir, gate) == "installed"
    target = target_dir / "the-hive-resource-scope-gate"
    assert target.read_bytes() == gate
    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert target.stat().st_nlink == 1
    assert _publish(consumer, target_dir, gate) == "already_installed"


def test_native_unit_manager_does_not_open_password_prompts(monkeypatch):
    consumer = _consumer()

    def run(arguments, **_options):
        assert arguments == (
            consumer["_SYSTEMCTL"],
            "--no-pager",
            "--no-ask-password",
            "restart",
            "the-hive-native-mcp.service",
        )
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(subprocess, "run", run)
    assert consumer["_systemctl"]("restart", "the-hive-native-mcp.service") == ""


@pytest.mark.parametrize("case", (
    "success", "wrong_unit_pin", "wrong_credential", "missing_payload", "wrong_gate",
    "code_mode_host", "invalid_code_mode_host", "null_code_mode_host", "unknown_payload_pin",
    "queen_hivescreen", "invalid_queen_hivescreen",
    "existing_foreign_unit", "drop_in", "fedora_timeout", "changed_fedora_timeout",
    "extra_fedora_drop_in", "wrong_timeout_mode", "enable_failure_retry",
    "native_unit_upgrade", "native_unit_wrong_predecessor", "native_unit_restart_failure",
    "native_unit_retention_retry", "native_unit_write_retry", "native_unit_same_launch", "native_unit_quoted_launch",
    "native_unit_unpinned_old_process",
))
def test_native_unit_install_is_bound_and_recoverable(tmp_path, monkeypatch, case):
    fixture = _fixture(tmp_path)
    consumer = fixture["consumer"]
    _prepare_private_root_install(consumer, fixture, monkeypatch)
    generation, manifest, uid = (fixture[key] for key in ("generation", "manifest_digest", "uid"))
    stage_base = tmp_path / "native"
    stage = stage_base / generation
    gate_dir = tmp_path / "installed-gate"
    systemd = tmp_path / "systemd"
    credential = stage / "credentials" / "native-mcp-generation"
    for path in (gate_dir, systemd, credential.parent):
        path.mkdir(parents=True)
    gate = fixture["gate"] if case != "wrong_gate" else b"wrong gate\n"
    _write(gate_dir / consumer["_GATE_NAME"], gate, 0o755)
    unit_name = consumer["_NATIVE_UNIT"]
    raw = (
        "Type=notify\n"
        "NotifyAccess=main\n"
        f"LoadCredential={credential.name}:{credential}\n"
        f"ExecCondition={stage}/venv/bin/python3 -I -B -m the_hive.native_mcp_service --check-release\n"
        f"ExecStart={stage}/venv/bin/python3 -I -B -m the_hive.native_mcp_service --managed-start\n"
        f"Environment=THE_HIVE_NATIVE_OWNER_UID={uid}\n"
    ).encode()
    _write(stage / unit_name, raw, 0o644)
    config = {
        "version": 1, "uid": uid,
        "manifest_digest": f"sha256:{'0' * 64 if case == 'wrong_credential' else manifest}",
        "image": str(stage / "view" / "generations" / generation),
        "private_origin": str(stage / "private" / "generations" / generation),
    }
    if case in {"queen_hivescreen", "invalid_queen_hivescreen"}:
        config["queen_hivescreen"] = case == "queen_hivescreen"
    if case != "missing_payload":
        config["native_codex"] = {"path": str(stage / "payload" / "codex"), "sha256": "b" * 64}
        code_mode_host_pins = {
            "code_mode_host": "c" * 64,
            "native_unit_upgrade": "c" * 64,
            "invalid_code_mode_host": "C" * 64,
            "null_code_mode_host": None,
        }
        if case in code_mode_host_pins:
            config["native_codex"]["code_mode_host_sha256"] = code_mode_host_pins[case]
        if case == "unknown_payload_pin":
            config["native_codex"]["unexpected_sha256"] = "c" * 64
    _write(credential, json.dumps(config).encode(), 0o400)
    target = systemd / unit_name
    if case == "existing_foreign_unit":
        _write(target, b"foreign unit\n", 0o644)
    prior_stage = stage_base / ("1" * 40)
    previous = f"ExecStart={prior_stage}/venv/bin/python3 -I -B -m the_hive.native_mcp_service --managed-start\n".encode()
    if case == "native_unit_same_launch":
        previous = raw + b"Environment=OLD_ONLY=yes\n"
    if case == "native_unit_quoted_launch":
        previous = raw.replace(b" -I -B ", b' "-I" -B ')
    previous_pin = None
    unpinned_old_process = case == "native_unit_unpinned_old_process"
    if case.startswith("native_unit_") and not unpinned_old_process:
        _write(target, previous, 0o644)
        previous_pin = "0" * 64 if case == "native_unit_wrong_predecessor" else hashlib.sha256(previous).hexdigest()
    fedora_cases = {"fedora_timeout", "changed_fedora_timeout", "extra_fedora_drop_in", "wrong_timeout_mode"}
    vendor_directory = tmp_path / "vendor"
    vendor_directory.mkdir()
    vendor_timeout = vendor_directory / "10-timeout-abort.conf"
    expected_timeout = b"[Service]\nTimeoutStopFailureMode=abort\n"
    _write(vendor_timeout, expected_timeout + (b"ExecStart=/bin/false\n" if case == "changed_fedora_timeout" else b""), 0o644)
    for name, value in {
        "_TARGET_DIRECTORY": gate_dir, "_NATIVE_UNIT_DIRECTORY": systemd,
        "_NATIVE_STAGE_DIRECTORY": stage_base,
        "_FEDORA_SERVICE_TIMEOUT": vendor_timeout,
        "_FEDORA_SERVICE_TIMEOUT_SHA256": hashlib.sha256(expected_timeout).hexdigest(),
    }.items():
        monkeypatch.setitem(consumer, name, value)
    real_open_directory = consumer["_open_directory_chain"]

    def open_private_directory(path, *, root_protected=False):
        if root_protected:
            assert path in {gate_dir, systemd, stage, credential.parent, vendor_directory}
        return real_open_directory(path)

    monkeypatch.setitem(consumer, "_open_directory_chain", open_private_directory)
    real_read = consumer["_read_regular_at"]
    monkeypatch.setitem(consumer, "_read_regular_at", lambda fd, name, **options:
                        real_read(fd, name, **(options | {"uid": os.getuid()})))
    if case == "native_unit_retention_retry":
        original_rename = consumer["_rename_noreplace"]
        stage_interruptions = []

        def interrupt_retention(directory, source, destination):
            if destination.startswith(".native-mcp-retained.") and not stage_interruptions:
                stage_interruptions.append(destination)
                raise consumer["GateInstallError"]("injected retention failure")
            original_rename(directory, source, destination)

        monkeypatch.setitem(consumer, "_rename_noreplace", interrupt_retention)
    if case == "native_unit_write_retry":
        original_write = consumer["_write_all"]
        failures = []

        def interrupt_write(fd, value):
            if not failures:
                os.write(fd, value[:4])
                failures.append(True)
                raise consumer["GateInstallError"]("injected partial write")
            original_write(fd, value)

        monkeypatch.setitem(consumer, "_write_all", interrupt_write)
    calls = []
    if unpinned_old_process:
        _write(target, raw, 0o644)
    loaded = previous_pin is not None or unpinned_old_process
    running_candidate = False

    def manager(*arguments):
        nonlocal loaded, running_candidate
        calls.append(arguments)
        if arguments[0] == "show":
            load = "loaded" if loaded else "not-found"
            path = str(target) if loaded else ""
            drop_in = "/etc/foo.conf" if case == "drop_in" else ""
            timeout_mode = "terminate"
            if loaded and case in fedora_cases:
                drop_in = str(vendor_timeout)
                timeout_mode = "terminate" if case == "wrong_timeout_mode" else "abort"
                if case == "extra_fedora_drop_in":
                    drop_in += " /etc/foo.conf"
            return (
                f"LoadState={load}\nFragmentPath={path}\nDropInPaths={drop_in}\n"
                f"Type=notify\nNotifyAccess=main\nTimeoutStopFailureMode={timeout_mode}\n"
            )
        if arguments[0] == "daemon-reload":
            assert calls[-2] == ("restorecon", str(target))
            assert target.read_bytes() == raw
            loaded = True
        if arguments[0] == "enable":
            assert target.read_bytes() == raw
            assert loaded
            if case == "enable_failure_retry" and calls.count(arguments) == 1:
                raise consumer["GateInstallError"]("injected manager failure")
        if arguments[0] == "restart":
            if case == "native_unit_restart_failure" and calls.count(arguments) == 1:
                raise consumer["GateInstallError"]("injected restart failure")
            running_candidate = True
        if arguments[0] == "start" and not unpinned_old_process:
            running_candidate = True
        if arguments[0] == "is-active":
            return "active\n"
        return ""

    monkeypatch.setitem(consumer, "_systemctl", manager)
    monkeypatch.setitem(consumer, "_restore_native_unit_context",
                        lambda path: calls.append(("restorecon", path)))
    monkeypatch.setitem(consumer, "_native_unit_running_candidate", lambda candidate: candidate == raw and running_candidate)
    unit_pin = hashlib.sha256(raw).hexdigest() if case != "wrong_unit_pin" else "0" * 64

    def enable():
        return consumer["_enable_pinned_native_unit"](uid, generation, manifest, unit_pin, previous_sha256=previous_pin)

    if case == "native_unit_upgrade":
        args = ["--uid", str(uid), "--generation", generation, "--manifest-sha256", manifest,
                "--enable-native-mcp-unit-sha256", unit_pin, "--expected-native-unit-sha256", previous_pin]
        assert consumer["main"](args) == 0

    expected_error = {
        "wrong_unit_pin": "native_unit_stage_pin_mismatch",
        "wrong_credential": "native_unit_credential_mismatch",
        "missing_payload": "native_unit_credential_mismatch",
        "invalid_code_mode_host": "native_unit_credential_mismatch",
        "null_code_mode_host": "native_unit_credential_mismatch",
        "unknown_payload_pin": "native_unit_credential_mismatch",
        "invalid_queen_hivescreen": "native_unit_credential_mismatch",
        "wrong_gate": "native_unit_gate_mismatch",
        "existing_foreign_unit": "native_unit_installed_mismatch",
        "drop_in": "native_unit_systemd_untrusted",
        "changed_fedora_timeout": "native_unit_systemd_untrusted",
        "extra_fedora_drop_in": "native_unit_systemd_untrusted",
        "wrong_timeout_mode": "native_unit_systemd_untrusted",
        "enable_failure_retry": "injected manager failure",
        "native_unit_wrong_predecessor": "native_unit_predecessor_unverified",
        "native_unit_restart_failure": "injected restart failure",
        "native_unit_retention_retry": "injected retention failure",
        "native_unit_write_retry": "injected partial write",
        "native_unit_same_launch": "native_unit_predecessor_launch_unchanged",
        "native_unit_quoted_launch": "native_unit_start_unverified",
        "native_unit_unpinned_old_process": "native_unit_start_unverified",
    }.get(case)
    if expected_error:
        with pytest.raises(consumer["GateInstallError"], match=expected_error):
            enable()
        if not unpinned_old_process:
            assert ("start", unit_name) not in calls
        if unpinned_old_process:
            assert ("start", unit_name) in calls
            assert ("restart", unit_name) not in calls
            assert target.read_bytes() == raw
        elif case == "existing_foreign_unit":
            assert target.read_bytes() == b"foreign unit\n"
        elif case in ("native_unit_wrong_predecessor", "native_unit_same_launch", "native_unit_quoted_launch"):
            assert target.read_bytes() == previous
            assert ("restart", unit_name) not in calls
        elif case in ("enable_failure_retry", "native_unit_restart_failure", "native_unit_retention_retry",
                      "native_unit_write_retry"):
            if case == "native_unit_write_retry":
                assert not list(systemd.glob(".native-mcp-pending.*"))
            assert enable() == "native_unit_enabled_and_active"
        elif case in fedora_cases:
            assert target.read_bytes() == raw
            assert ("enable", "--no-reload", unit_name) not in calls
        else:
            assert not target.exists()
    else:
        assert enable() == "native_unit_enabled_and_active"
        assert enable() == "native_unit_enabled_and_active"
        assert target.read_bytes() == raw
        assert not list(systemd.glob(".native-mcp-install-*"))
        if case == "native_unit_upgrade":
            assert calls.count(("restart", unit_name)) == 1
    if case in ("native_unit_upgrade", "native_unit_restart_failure", "native_unit_retention_retry", "native_unit_write_retry"):
        assert not list(systemd.glob(".native-mcp-pending.*"))
        retained = systemd / f".native-mcp-retained.{previous_pin}"
        assert retained.read_bytes() == previous


def test_root_publisher_preserves_racing_foreign_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    consumer = _consumer()
    target_dir = tmp_path / "usr" / "libexec"
    target_dir.mkdir(parents=True, mode=0o755)
    gate = b"private fixture executable\n"
    foreign = b"foreign target\n"
    original = consumer["_rename_noreplace"]
    target = target_dir / "the-hive-resource-scope-gate"

    def race(directory_fd: int, source: str, destination: str) -> None:
        fd = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o755,
            dir_fd=directory_fd,
        )
        try:
            os.write(fd, foreign)
            os.fchmod(fd, 0o755)
        finally:
            os.close(fd)
        original(directory_fd, source, destination)

    monkeypatch.setitem(consumer, "_rename_noreplace", race)
    with pytest.raises(consumer["GateInstallError"], match="gate_target_untrusted"):
        _publish(consumer, target_dir, gate)
    assert target.read_bytes() == foreign
    assert stat.S_IMODE(target.stat().st_mode) == 0o755


@pytest.mark.parametrize("target_kind", ("foreign", "symlink", "hardlink"))
def test_root_publisher_refuses_existing_untrusted_target(
    tmp_path: Path, target_kind: str
) -> None:
    consumer = _consumer()
    target_dir = tmp_path / "usr" / "libexec"
    target_dir.mkdir(parents=True, mode=0o755)
    target = target_dir / "the-hive-resource-scope-gate"
    foreign = b"foreign target\n"
    if target_kind == "symlink":
        outside = tmp_path / "outside"
        outside.write_bytes(foreign)
        target.symlink_to(outside)
    else:
        target.write_bytes(foreign)
        target.chmod(0o755)
        if target_kind == "hardlink":
            os.link(target, target_dir / "outside-link")

    with pytest.raises(consumer["GateInstallError"]):
        _publish(consumer, target_dir, b"approved gate\n")
    if target_kind == "symlink":
        assert target.is_symlink()
        assert target.resolve().read_bytes() == foreign
    else:
        assert target.read_bytes() == foreign


def test_root_publisher_resumes_a_complete_stage_after_publish_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    consumer = _consumer()
    target_dir = tmp_path / "usr" / "libexec"
    target_dir.mkdir(parents=True, mode=0o755)
    gate = b"private fixture executable\n"

    def fail_publish(*_args: object) -> None:
        raise consumer["GateInstallError"]("atomic_noreplace_unavailable")

    monkeypatch.setitem(consumer, "_rename_noreplace", fail_publish)
    with pytest.raises(
        consumer["GateInstallError"], match="atomic_noreplace_unavailable"
    ):
        _publish(consumer, target_dir, gate)
    assert list(target_dir.glob(".the-hive-resource-scope-gate.*.stage"))

    monkeypatch.setitem(consumer, "_rename_noreplace", _consumer()["_rename_noreplace"])
    assert _publish(consumer, target_dir, gate) == "installed"
    assert (target_dir / "the-hive-resource-scope-gate").read_bytes() == gate


def test_root_consumer_cli_requires_root_and_has_no_target_option(
    capsys: pytest.CaptureFixture[str],
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root_cli_test_would_mutate_the_fixed_target")
    consumer = _consumer()
    result = consumer["main"](
        ["--uid", "1000", "--generation", "a" * 40, "--manifest-sha256", "0" * 64]
    )
    assert result == 1
    assert json.loads(capsys.readouterr().out) == {"error": "root_required"}
    with pytest.raises(SystemExit) as failure:
        consumer["main"](
            [
                "--uid",
                "1000",
                "--generation",
                "a" * 40,
                "--manifest-sha256",
                "0" * 64,
                "--target",
                "/tmp/gate",
            ]
        )
    assert failure.value.code == 2


def test_isolated_root_script_does_not_import_user_pythonpath_before_denial(
    tmp_path: Path,
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root_cli_test_would_mutate_the_fixed_target")
    shadow = tmp_path / "shadow"
    package = shadow / "the_hive"
    package.mkdir(parents=True)
    marker = tmp_path / "user_imported"
    (package / "__init__.py").write_text(
        f"from pathlib import Path; Path({str(marker)!r}).write_text('loaded')\n",
        encoding="utf-8",
    )
    environment = {
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(shadow),
        "HOME": str(tmp_path),
    }

    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(SCRIPT),
            "--uid",
            str(os.getuid()),
            "--generation",
            "a" * 40,
            "--manifest-sha256",
            "0" * 64,
        ],
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    assert json.loads(result.stdout) == {"error": "root_required"}
    assert result.stderr == ""
    assert not marker.exists()


def test_root_publisher_replaces_only_the_explicitly_pinned_installed_gate(
    tmp_path: Path,
) -> None:
    consumer = _consumer()
    directory = tmp_path / "libexec"
    directory.mkdir(mode=0o755)
    name = "the-hive-resource-scope-gate"
    target = directory / name
    old = b"previously approved gate\n"
    new = b"next approved gate\n"
    old_digest = hashlib.sha256(old).hexdigest()
    assert _publish(consumer, directory, old) == "installed"
    old_inode = target.stat().st_ino
    with pytest.raises(consumer["GateInstallError"], match="gate_target_untrusted"):
        _publish(consumer, directory, new)
    assert target.read_bytes() == old
    assert target.stat().st_ino == old_inode

    with pytest.raises(consumer["GateInstallError"], match="gate_predecessor_mismatch"):
        _publish(consumer, directory, new, expected_installed_sha256="b" * 64)
    assert list(directory.iterdir()) == [target]
    assert target.read_bytes() == old

    assert _publish(
        consumer, directory, new, expected_installed_sha256=old_digest
    ) == "upgraded"
    rollback = directory / f".{name}.retained.{old_digest}"
    assert rollback.read_bytes() == old
    assert rollback.stat().st_ino == old_inode
    assert target.read_bytes() == new
    assert all(not path.is_symlink() and path.stat().st_nlink == 1
               for path in (target, rollback))
    assert _publish(
        consumer, directory, new, expected_installed_sha256=old_digest
    ) == "already_installed"


def test_pinned_replacement_recovers_after_exchange_before_retention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    consumer = _consumer()
    directory = tmp_path / "libexec"
    directory.mkdir(mode=0o755)
    name = "the-hive-resource-scope-gate"
    target = directory / name
    old, new = b"old gate\n", b"new gate\n"
    pin = hashlib.sha256(old).hexdigest()
    assert _publish(consumer, directory, old) == "installed"
    old_inode = target.stat().st_ino
    stage = directory / f".{name}.{hashlib.sha256(new).hexdigest()}.stage"
    retained = directory / f".{name}.retained.{pin}"

    def fail_archive(*args: object) -> None:
        raise OSError("injected archive failure")

    with monkeypatch.context() as patch:
        patch.setitem(consumer, "_rename_noreplace", fail_archive)
        with pytest.raises(consumer["GateInstallError"], match="gate_publish_failed"):
            _publish(consumer, directory, new, expected_installed_sha256=pin)
    assert target.read_bytes() == new
    assert stage.read_bytes() == old
    assert stage.stat().st_ino == old_inode
    assert not retained.exists()
    assert _publish(consumer, directory, new, expected_installed_sha256=pin) == "already_installed"
    assert not stage.exists()
    assert retained.stat().st_ino == old_inode


def test_identical_gate_bytes_in_new_release_need_no_exchange(tmp_path: Path) -> None:
    consumer = _consumer()
    directory = tmp_path / "libexec"
    directory.mkdir(mode=0o755)
    target = directory / "the-hive-resource-scope-gate"
    gate = b"unchanged gate\n"
    pin = hashlib.sha256(gate).hexdigest()

    with pytest.raises(consumer["GateInstallError"], match="gate_predecessor_mismatch"):
        _publish(consumer, directory, gate, expected_installed_sha256=pin)
    assert _publish(consumer, directory, gate) == "installed"
    old_inode = target.stat().st_ino
    assert _publish(consumer, directory, gate, expected_installed_sha256=pin) == "already_installed"
    assert target.stat().st_ino == old_inode
    assert list(directory.iterdir()) == [target]


def test_pinned_replacement_refuses_untrusted_retention_before_exchange(tmp_path: Path) -> None:
    consumer = _consumer()
    directory = tmp_path / "libexec"
    directory.mkdir(mode=0o755)
    name = "the-hive-resource-scope-gate"
    target = directory / name
    old, new = b"old gate\n", b"new gate\n"
    pin = hashlib.sha256(old).hexdigest()
    assert _publish(consumer, directory, old) == "installed"
    old_inode = target.stat().st_ino
    retained = directory / f".{name}.retained.{pin}"
    retained.symlink_to(target)
    with pytest.raises(consumer["GateInstallError"], match="gate_retained_untrusted"):
        _publish(consumer, directory, new, expected_installed_sha256=pin)
    assert target.read_bytes() == old
    assert target.stat().st_ino == old_inode
    assert retained.is_symlink()
    assert set(directory.iterdir()) == {target, retained}


def test_pinned_replacement_restores_entry_that_raced_exchange(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    consumer = _consumer()
    directory = tmp_path / "libexec"
    directory.mkdir(mode=0o755)
    name = "the-hive-resource-scope-gate"
    target = directory / name
    old, new, foreign = b"old gate\n", b"new gate\n", b"foreign gate\n"
    pin = hashlib.sha256(old).hexdigest()
    assert _publish(consumer, directory, old) == "installed"
    displaced = directory / "foreign-writer-original"
    original_exchange = consumer["_rename_exchange"]
    foreign_inode = None

    def race_once(directory_fd: int, source: str, dest: str) -> None:
        nonlocal foreign_inode
        if foreign_inode is None:
            target.rename(displaced)
            target.write_bytes(foreign)
            target.chmod(0o755)
            foreign_inode = target.stat().st_ino
        original_exchange(directory_fd, source, dest)

    monkeypatch.setitem(consumer, "_rename_exchange", race_once)
    with pytest.raises(consumer["GateInstallError"], match="gate_upgrade_race"):
        _publish(consumer, directory, new, expected_installed_sha256=pin)
    assert target.read_bytes() == foreign
    assert target.stat().st_ino == foreign_inode
    assert displaced.read_bytes() == old
    assert not (directory / f".{name}.retained.{pin}").exists()
