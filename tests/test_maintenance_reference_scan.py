import os
from pathlib import Path
import shutil
import socket

import pytest

from the_hive import maintenance_reference_scan as scan
from the_hive.maintenance_reference_scan import (
    UNKNOWN,
    _process_references,
    inspect_remotely,
)


def test_kernel_reference_changes_when_file_is_closed(tmp_path: Path) -> None:
    payload = tmp_path / "payload"
    payload.write_bytes(b"test reference\n")
    info = payload.stat()
    identities = {(info.st_dev, info.st_ino)}
    inodes = {info.st_ino}
    path = Path("/proc/self")

    with payload.open("rb"):
        assert _process_references(path, identities, inodes)

    assert not _process_references(path, identities, inodes)


@pytest.mark.parametrize(
    ("reported_inode", "expected_stat"),
    [(123, False), (456, True), (None, True)],
)
def test_unrelated_fd_inode_avoids_target_stat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    reported_inode: int | None, expected_stat: bool,
) -> None:
    process = tmp_path / "process"
    (process / "fd").mkdir(parents=True)
    (process / "fdinfo").mkdir()
    descriptor = process / "fd" / "7"
    descriptor.touch()
    (process / "maps").touch()
    if reported_inode is not None:
        (process / "fdinfo" / "7").write_bytes(f"ino:\t{reported_inode}\n".encode())
    observed: list[Path] = []

    def stat_target(path: Path, _identities: set[tuple[int, int]]) -> bool:
        if path == descriptor:
            observed.append(path)
        return path == descriptor

    monkeypatch.setattr(scan, "_reference_matches", stat_target)
    assert _process_references(process, {(1, 456)}, {456}) is expected_stat
    assert observed == ([descriptor] if expected_stat else [])


@pytest.mark.parametrize(
    ("mapped_identity", "active"),
    [("same_file", True), ("other_device", False), ("unavailable", True), ("replaced", True)],
)
def test_mapping_requires_the_same_device_and_inode(
    tmp_path: Path, mapped_identity: str, active: bool
) -> None:
    payload = tmp_path / "payload"
    payload.write_bytes(b"fixture")
    info = payload.stat()
    process = tmp_path / "task"
    (process / "fd").mkdir(parents=True)
    (process / "map_files").mkdir()
    address = "00400000-00401000"
    (process / "maps").write_text(f"{address} r--p 00000000 00:00 {info.st_ino} /data\n")
    if mapped_identity != "unavailable":
        mapped = payload
        if mapped_identity == "replaced":
            mapped = tmp_path / "other"
            mapped.write_bytes(b"another fixture")
        (process / "map_files" / address).symlink_to(mapped)
    watched_device = info.st_dev + (mapped_identity == "other_device")

    assert _process_references(process, {(watched_device, info.st_ino)}, {info.st_ino}) is active


def test_client_rejects_user_owned_listener(tmp_path: Path, monkeypatch) -> None:
    if os.geteuid() == 0:
        return
    monkeypatch.chdir(tmp_path)
    path = Path("observer.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()

        assert inspect_remotely(path, {(1, 2)}) == UNKNOWN


def test_missing_observer_cannot_clear_references(tmp_path: Path) -> None:
    assert inspect_remotely(tmp_path / "missing.sock", {(1, 2)}) == UNKNOWN


def test_producer_scan_distinguishes_keeper_from_foreign_namespace(tmp_path: Path) -> None:
    own_ns = Path("/proc/self/ns/mnt")
    info = own_ns.stat()
    namespace = (info.st_dev, info.st_ino)
    for pid in (101, 102):
        task = tmp_path / str(pid) / "task" / str(pid)
        (task / "ns").mkdir(parents=True)
        (task / "ns/mnt").symlink_to(own_ns)
        (task / "fd").mkdir()
        (task / "status").write_text("State:\tS (sleeping)\nKthread:\t0\n")

    assert scan._scan_producer_refs(namespace, 0, 101, proc_root=tmp_path) == scan.ACTIVE
    (tmp_path / "102/task/102/ns/mnt").unlink()
    assert scan._scan_producer_refs(namespace, 0, 101, proc_root=tmp_path) == UNKNOWN
    shutil.rmtree(tmp_path / "102")
    assert scan._scan_producer_refs(namespace, 0, 101, proc_root=tmp_path) == scan.CLEAR
    (tmp_path / "101/task/101/fd/23").symlink_to(own_ns)
    assert scan._scan_producer_refs(namespace, 0, 101, proc_root=tmp_path) == scan.ACTIVE


@pytest.mark.parametrize("reference", ["cwd", "root", "maps"])
def test_producer_scan_finds_ram_references_without_open_fds(tmp_path: Path, reference: str) -> None:
    task = tmp_path / "101/task/101"
    (task / "ns").mkdir(parents=True)
    (task / "ns/mnt").symlink_to("/proc/self/ns/mnt")
    (task / "fd").mkdir()
    (task / "status").write_text("State:\tS (sleeping)\nKthread:\t0\n")
    (task / "mountinfo").write_text("19 11 0:15 / / rw - proc proc rw\n")
    ram_device = tmp_path.stat().st_dev
    (task / "cwd").symlink_to(tmp_path if reference == "cwd" else "/proc")
    (task / "root").symlink_to(tmp_path if reference == "root" else "/proc")
    map_device = f"{os.major(ram_device):x}:{os.minor(ram_device):x}" if reference == "maps" else "00:00"
    (task / "maps").write_text(f"00-ff r--p 00000000 {map_device} 1 /pin\n")
    assert scan._scan_producer_refs((7, 81), ram_device, 0, proc_root=tmp_path) == scan.ACTIVE


def test_producer_protocol_rejects_unbound_post_end_query() -> None:
    assert scan._inspect_producer_request(
        os.getpid(), 1000, pid=0, start=0, device=7, inode=81, ram=3,
    ) == UNKNOWN


@pytest.mark.parametrize("exit_observed", [False, True])
def test_producer_protocol_observes_only_one_bound_post_exit_scan(monkeypatch, exit_observed):
    ready = False
    calls = []

    class PidPoll:
        def register(self, *_args):
            pass

        def poll(self, _wait):
            return [object()] if ready else []

    class Stream:
        def sendall(self, data):
            assert data == scan.CLEAR

        def recv(self, _size):
            nonlocal ready
            assert not ready
            ready = exit_observed
            return b"E"

    def identity(path):
        parts = str(path).split("/")
        pid, kind = parts[-3], parts[-1]
        return (7, {("101", "mnt"): 81, ("101", "pid"): 99, ("101", "user"): 67}.get(
            (pid, kind), {"mnt": 1, "pid": 2, "user": 3}[kind],
        ))

    monkeypatch.setattr(scan, "_identity", identity)
    monkeypatch.setattr(scan, "_process_parent_and_start", lambda _path: (100, 42))
    monkeypatch.setattr(scan, "_process_uids", lambda _path: {1000})
    monkeypatch.setattr(scan.os, "pidfd_open", lambda _pid: os.open("/dev/null", os.O_RDONLY))
    monkeypatch.setattr(scan.select, "poll", PidPoll)

    def observe(namespace, ram, keeper):
        calls.append((namespace, ram, keeper))
        return scan.CLEAR

    monkeypatch.setattr(scan, "_scan_producer_refs", observe)
    result = scan._inspect_producer_request(
        100, 1000, pid=101, start=42, device=7, inode=81, ram=0, teardown=Stream(),
    )
    assert result == (scan.CLEAR if exit_observed else UNKNOWN)
    assert calls == ([((7, 81), 0, 101), ((7, 81), 0, 0)] if exit_observed else [((7, 81), 0, 101)])


def test_producer_scan_holds_when_visible_process_has_no_task_inventory(tmp_path: Path) -> None:
    process = tmp_path / "101"
    process.mkdir()
    assert scan._scan_producer_refs((7, 81), 0, 0, proc_root=tmp_path) == UNKNOWN
    (process / "task").mkdir()
    assert scan._scan_producer_refs((7, 81), 0, 0, proc_root=tmp_path) == UNKNOWN


def test_producer_scan_uses_kernel_metadata_when_link_stat_is_denied(tmp_path: Path, monkeypatch) -> None:
    task = tmp_path / "101/task/101"
    (task / "ns").mkdir(parents=True)
    (task / "ns/mnt").symlink_to("/proc/self/ns/mnt")
    (task / "fd").mkdir()
    (task / "fdinfo").mkdir()
    descriptor = task / "fd/23"
    descriptor.touch()
    metadata = task / "fdinfo/23"
    metadata.write_text("mnt_id:\t17\nino:\t81\n")
    original = scan._identity

    def inspect(path):
        if path == descriptor:
            raise PermissionError
        return original(path)

    monkeypatch.setattr(scan, "_identity", inspect)
    assert scan._scan_producer_refs((7, 81), 0, 0, proc_root=tmp_path) == scan.ACTIVE
    metadata.write_text("mnt_id:\t17\nino:\t82\n")
    assert scan._scan_producer_refs((7, 81), 0, 0, proc_root=tmp_path) == scan.CLEAR


def test_producer_preflight_needs_a_full_view_of_a_chrooted_namespace(
    tmp_path: Path, monkeypatch,
) -> None:
    def unavailable(*_args):
        raise PermissionError

    monkeypatch.setattr(scan, "_kernel_mount_devices", unavailable)
    for pid in (101, 102):
        task = tmp_path / str(pid) / "task" / str(pid)
        (task / "ns").mkdir(parents=True)
        (task / "ns/mnt").symlink_to("/proc/self/ns/mnt")
        (task / "fd").mkdir()
        (task / "status").write_text("State:\tS (sleeping)\nKthread:\t0\n")
        (task / "root").symlink_to(tmp_path if pid == 101 else "/")
        mount_rows = "" if pid == 101 else "19 11 0:15 / / rw - proc proc rw\n"
        (task / "mountinfo").write_text(mount_rows)

    assert scan._scan_producer_refs(None, 0, 0, require_mount_view=True, proc_root=tmp_path) == scan.CLEAR
    shutil.rmtree(tmp_path / "102")
    assert scan._scan_producer_refs(None, 0, 0, require_mount_view=True, proc_root=tmp_path) == UNKNOWN
    assert scan._scan_producer_refs(None, 0, 0, proc_root=tmp_path) == scan.CLEAR
    monkeypatch.setattr(scan, "_kernel_mount_devices", lambda *_args: {19: b"0:15"})
    assert scan._scan_producer_refs(None, 0, 0, require_mount_view=True, proc_root=tmp_path) == scan.CLEAR


def test_producer_client_rejects_user_owned_listener(tmp_path: Path, monkeypatch) -> None:
    if os.geteuid() == 0:
        return
    monkeypatch.chdir(tmp_path)
    path = Path("observer.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()
        assert scan.inspect_producer_remotely(path, (7, 81), 0) == UNKNOWN
