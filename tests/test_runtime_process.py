from __future__ import annotations

import contextlib
import array
import errno
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
import stat
import struct
import subprocess
import threading
import time
from types import SimpleNamespace
from dataclasses import asdict, replace
import hashlib

import pytest


pytestmark = pytest.mark.usefixtures("runtime_spawn_helper")
requires_user_systemd = pytest.mark.skipif(
    os.environ.get("THE_HIVE_SYSTEMD_USER_IT") != "1",
    reason="systemd_user_it_disabled",
)


def test_producer_prepare_checks_disk_before_recording_run(tmp_path, monkeypatch):
    from the_hive import resource_cgroup, runtime_process
    from the_hive.hive.principals import PrincipalRegistry
    from the_hive.hive.repositories import RepositoryRegistry, StorageAccess
    from the_hive.worktree_lifecycle import WorktreeLifecycleStore

    state = SimpleNamespace(physical_identity=(1, 2))
    store = object.__new__(WorktreeLifecycleStore)
    store._state = state
    principals = object.__new__(PrincipalRegistry)
    principals._state = state
    registry = object.__new__(RepositoryRegistry)
    access = object.__new__(StorageAccess)
    owner = object.__new__(resource_cgroup.SystemdDirectChildScopeOwner)
    owner._adapter = owner._profile = None

    monkeypatch.setattr(
        runtime_process, "_producer_native_entry", lambda _: (None, None)
    )
    monkeypatch.setattr(resource_cgroup, "require_cgroup_preflight", lambda *_: None)
    monkeypatch.setattr(
        runtime_process, "_producer_reference_visibility", lambda **_: None
    )
    monkeypatch.setattr(StorageAccess, "revalidate", lambda _: None)

    with contextlib.ExitStack() as cleanup:
        fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, fd)

        def locate(self, storage_class, *, object_id):
            assert self is access
            assert (storage_class, object_id) == ("tmp/disk", "run-id")
            return SimpleNamespace(dir_fd=fd)

        def reject_disk(directory_fd, amount):
            assert (directory_fd, amount) == (fd, 0)
            raise runtime_process.BoundedProcessError(
                "producer_disk_reserve_unavailable"
            )

        def unexpected_write(*args, **kwargs):
            pytest.fail("disk pressure must reject preparation before any run writes")

        monkeypatch.setattr(StorageAccess, "location", locate)
        monkeypatch.setattr(runtime_process, "_producer_disk_budget", reject_disk)
        monkeypatch.setattr(
            WorktreeLifecycleStore, "prepare_producer_run", unexpected_write
        )
        monkeypatch.setattr(runtime_process, "_producer_directory", unexpected_write)

        with pytest.raises(
            runtime_process.BoundedProcessError,
            match="producer_disk_reserve_unavailable",
        ):
            runtime_process.ProjectProducer.prepare(
                store,
                registry,
                access,
                principals,
                scope_owner=owner,
                runtime_layout=None,
                project_id="codex-master",
                principal_id="principal",
                assignment_id="assignment",
                session_id="session",
                run_id="run-id",
            )

    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("fail_after_recording", [False, True])
def test_quality_prepare_checks_disk_before_recording_run(
    tmp_path,
    monkeypatch,
    fail_after_recording,
):
    from the_hive import resource_cgroup, runtime_process

    home = tmp_path / "home"
    for path in ("cache/repos", "logs", "tmp"):
        (home / ".qlty" / path).mkdir(parents=True, mode=0o700)
    disk = tmp_path / "disk"
    disk.mkdir()
    directory_fds = []
    authority_closes = []
    runs = []
    open_directory = runtime_process._open_scratch_directory

    def observe_directory(root_fd, path):
        fd = open_directory(root_fd, path)
        directory_fds.append(fd)
        return fd

    def unexpected_write(*args, **kwargs):
        pytest.fail(
            "disk pressure must reject quality preparation before any run writes"
        )

    def record_run(producer, *, now):
        run = SimpleNamespace(quality_id="quality-run")
        runs.append(run)
        return run

    def make_directory(producer, kind):
        directory = SimpleNamespace(dir_fd=fd, close=lambda: None)
        directory.child = lambda name: directory
        return directory

    def late_disk_failure(directory, amount):
        assert runs
        assert (directory.dir_fd, amount) == (fd, 0)
        raise runtime_process.BoundedProcessError("producer_disk_reserve_unavailable")

    with contextlib.ExitStack() as cleanup:
        fd = os.open(disk, os.O_RDONLY | os.O_DIRECTORY)
        cleanup.callback(os.close, fd)

        def reject_disk(directory_fd, amount=0):
            assert (directory_fd, amount) == (fd, 0)
            assert os.path.samestat(os.fstat(directory_fd), disk.stat())
            if not fail_after_recording:
                raise runtime_process.BoundedProcessError(
                    "producer_disk_reserve_unavailable"
                )

        authority = SimpleNamespace(
            source=tmp_path / "source",
            locations={"tmp/disk": (disk, ("quality-run",), fd)},
            close=lambda: authority_closes.append(True),
        )
        store = SimpleNamespace(
            prepare_source_quality_run=record_run
            if fail_after_recording
            else unexpected_write,
        )
        owner = SimpleNamespace(_adapter=None, _profile=None)
        monkeypatch.setattr(
            runtime_process, "_producer_native_entry", lambda _: (None, None)
        )
        monkeypatch.setattr(
            resource_cgroup, "require_cgroup_preflight", lambda *_: None
        )
        monkeypatch.setattr(runtime_process, "_QualityAuthority", lambda *_: authority)
        monkeypatch.setattr(
            runtime_process.pwd, "getpwuid", lambda _: SimpleNamespace(pw_dir=home)
        )
        monkeypatch.setattr(
            runtime_process, "_open_scratch_directory", observe_directory
        )
        monkeypatch.setattr(runtime_process, "_producer_disk_budget", reject_disk)
        monkeypatch.setattr(
            runtime_process, "_producer_resource_gate", late_disk_failure
        )
        monkeypatch.setattr(
            runtime_process.SourceQualityProducer,
            "_directory",
            make_directory if fail_after_recording else unexpected_write,
        )

        producer = object.__new__(runtime_process.SourceQualityProducer)
        error = (
            "quality_prepare_incomplete"
            if fail_after_recording
            else "producer_disk_reserve_unavailable"
        )
        with pytest.raises(runtime_process.BoundedProcessError, match=error) as exc:
            producer._initialize(
                context=object(),
                store=store,
                scope_owner=owner,
                runtime_layout=None,
                registry=None,
                access=None,
            )

        if fail_after_recording:
            assert isinstance(exc.value, runtime_process.ProducerHold)
            assert exc.value.owner is producer
            assert runs == [producer.run]
            assert not authority_closes
            producer._close_prepared_handles()
        else:
            assert not runs
        assert authority_closes == [True]
        assert len(directory_fds) == 3
        for directory_fd in directory_fds:
            with pytest.raises(OSError) as exc:
                os.fstat(directory_fd)
            assert exc.value.errno == errno.EBADF
        assert not list(disk.iterdir())


def test_producer_disk_budget_applies_data_reserve_separately_from_metadata(
    tmp_path, monkeypatch
):
    from the_hive import runtime_process

    gib = 1 << 30
    stats = SimpleNamespace(
        f_blocks=1024, f_frsize=gib, f_bavail=105, f_files=0, f_favail=0
    )
    monkeypatch.setattr(runtime_process.os, "fstatvfs", lambda _fd: stats)
    monkeypatch.setattr(runtime_process, "_producer_unique_mount_id", lambda _fd: 1)
    monkeypatch.setattr(
        runtime_process, "_producer_require_disk", lambda _fd: 0x9123683E
    )
    monkeypatch.setattr(
        runtime_process,
        "_producer_btrfs_space",
        lambda _fd: [
            {"flags": 1, "total_bytes": 1000, "used_bytes": 500},
            {"flags": 2, "total_bytes": 1000, "used_bytes": 500},
            {"flags": 4, "total_bytes": 1000, "used_bytes": 945},
            {"flags": 1 << 49, "total_bytes": 50, "used_bytes": 0},
        ],
    )

    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        observed = runtime_process._producer_disk_budget(fd, amount=gib)
        assert observed["remaining_disk_bytes"] == 104 * gib - (1024 * gib + 9) // 10
        assert observed["inode_mode"] == "btrfs_dynamic"
        assert observed["capacity_reserved"] is False
        with pytest.raises(
            runtime_process.BoundedProcessError, match="producer_disk_reserve_unavailable"
        ):
            runtime_process._producer_disk_budget(fd, amount=3 * gib)
    finally:
        os.close(fd)


@pytest.mark.parametrize("failure", [None, "missing", "duplicate", "wrong_phase"])
def test_producer_mount_packet_binds_only_exact_keeper_descriptors(failure):
    from the_hive.runtime_layout import RUNTIME_PRODUCER_ABI
    from the_hive.runtime_process import ProducerHold, ProjectProducer

    owner = ProjectProducer()
    owner._fds = {}
    control, keeper = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    owner._control = control
    with control, keeper, contextlib.ExitStack() as resources:
        names = ("mnt", "user", "pid", "net", "ipc", "uts")
        paths = ("/", "/proc/self/mountinfo", *(f"/proc/self/ns/{n}" for n in names))
        original = []
        for path in paths:
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            original.append(fd)
            resources.callback(os.close, fd)
        descriptors = original[:]
        if failure == "missing":
            descriptors.pop()
        elif failure == "duplicate":
            descriptors[-1] = descriptors[-2]
        before = set(os.listdir("/proc/self/fd"))
        phase = 1 if failure == "wrong_phase" else 2
        keeper.sendmsg(
            [struct.pack("=IIii", RUNTIME_PRODUCER_ABI, phase, 0, 0)],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors))],
        )
        deadline = time.monotonic_ns() + 1_000_000_000
        if failure is not None:
            with pytest.raises(ProducerHold):
                owner._packet(phase, deadline)
            assert owner._fds == {}
            assert set(os.listdir("/proc/self/fd")) == before
            return
        try:
            assert owner._packet(phase, deadline) == 0
            root, mountinfo = owner._mounted_descriptors()
            assert os.fstat(root).st_ino == os.fstat(original[0]).st_ino
            assert not os.get_inheritable(root) and not os.get_inheritable(mountinfo)
            assert len(set(os.listdir("/proc/self/fd")) - before) == 2
            assert owner._mounted_rows() == owner._mounted_rows()
            for name, fd in zip(names, original[2:], strict=True):
                info = os.fstat(fd)
                assert owner._mounted_namespaces[name] == (info.st_dev, info.st_ino)
        finally:
            owner._close_mount_observation()
        assert set(os.listdir("/proc/self/fd")) == before


@pytest.mark.parametrize("verdict", [b"A", b"U", b"", b"C"])
def test_producer_releases_ram_only_after_bound_post_exit_reference_proof(monkeypatch, verdict):
    from dataclasses import dataclass
    from the_hive import runtime_process as runtime

    @dataclass(frozen=True)
    class Claim:
        claim_id: str
        fence: int

    class ReadyAfterTeardown:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def register(self, _fd, _event):
            pass

        def select(self, _timeout):
            assert commands == [b"T"]
            return [object()]

    root, connected = socket.socketpair()
    owner = runtime.ProjectProducer()
    owner.run = SimpleNamespace(medium="ram")
    owner.pid, owner.pidfd, owner.ticket = 101, -1, object()
    owner.phase, owner._deadline = "results_durable", time.monotonic_ns() + 5_000_000_000
    owner._ram_token = reservation = object()
    owner._runtime = {"holder_pid": 101}
    owner._mount = {"root_device": 219, "mount_id": 42}
    owner._results, owner._end = {"manifest_digest": "result", "persistence_receipt": "fsync"}, "end"
    owner._teardown = None
    owner.artifacts = SimpleNamespace(canonical_path=Path("/"))
    claim = Claim("test", 7)
    commands, observed, finished = [], [], []

    def post_exit(connection):
        assert connection is root and commands == [b"T"] and observed == ["wait", "scope"]
        observed.append("post-exit")
        return verdict

    def waitid(*_args):
        observed.append("wait")
        return SimpleNamespace(si_pid=101, si_code=os.CLD_EXITED, si_status=0)

    def scope_empty(_ticket):
        observed.append("scope")
        return True

    def finish_ram(token, current_claim, evidence, **_kwargs):
        assert token is reservation and current_claim is claim and evidence.claim_fence == claim.fence
        evidence._revalidate()
        finished.append("ram")
        return "released"

    def finish_producer(_run, current_claim, issuer):
        assert current_claim is claim
        assert issuer.revalidate_teardown(owner._runtime, owner._results) == owner._teardown
        finished.append("producer")

    owner.scope_owner = SimpleNamespace(observe_empty=scope_empty, close_empty=lambda _ticket: None)
    owner.store = SimpleNamespace(
        claim_producer_end=lambda *_args, **_kwargs: claim,
        record_ram_runtime_end=lambda token, *_args, **_kwargs: token,
        claim_ram_teardown=lambda token, *_args, **_kwargs: (token, claim),
        finish_ram_teardown=finish_ram,
        finish_producer=finish_producer,
    )
    from the_hive import maintenance_reference_scan

    monkeypatch.setattr(maintenance_reference_scan, "begin_producer_teardown", lambda *_args, **_kwargs: root)
    monkeypatch.setattr(maintenance_reference_scan, "inspect_after_producer_exit", post_exit)
    monkeypatch.setattr(runtime.os, "waitid", waitid)
    monkeypatch.setattr(runtime.selectors, "DefaultSelector", ReadyAfterTeardown)
    monkeypatch.setattr(owner, "_command", commands.append)
    monkeypatch.setattr(owner, "_packet", lambda phase, _deadline: 0 if phase == 4 else pytest.fail("unexpected phase"))
    monkeypatch.setattr(owner, "_ram_identity", lambda: SimpleNamespace())
    monkeypatch.setattr(owner, "_ram_mounted", lambda: SimpleNamespace())
    monkeypatch.setattr(owner, "_producer_reference_target", lambda: ((7, 81), 219, 42))
    monkeypatch.setattr(owner, "revalidate_completed", lambda _identity: None)
    monkeypatch.setattr(owner, "_verify_results", lambda: None)
    monkeypatch.setattr(owner, "_close_mount_observation", lambda: None)
    monkeypatch.setattr(owner, "_close_handles", lambda: None)

    with root, connected, contextlib.ExitStack() as resources:
        if verdict == b"C":
            owner._finish(resources)
            assert owner._teardown and finished == ["ram", "producer"]
            assert owner._ram_token == "released" and owner.phase == "ended"
        else:
            with pytest.raises(runtime.ProducerHold, match="producer_foreign_holder"):
                owner._finish(resources)
            assert owner._teardown is None and finished == []
            assert owner._ram_token is reservation and owner.phase == "teardown_claimed"
        assert observed.count("post-exit") == 1


@pytest.mark.parametrize("outcome", ["timeout", "interrupt", "cancel", "released"])
def test_project_producer_orders_exec_against_start_abandonment(
    monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    from the_hive.producer_handle import ProducerHandle
    from the_hive.runtime_process import BoundedProcessResult, ProducerHold, ProjectProducer

    owner = ProjectProducer()
    owner.phase = "bound"
    owner.pid = -1
    owner.run = SimpleNamespace(producer_id="held-start")
    owner.artifacts = SimpleNamespace(canonical_path=Path("/"))
    handle = ProducerHandle(owner, transport="pipes", rows=24, columns=80)
    owner.process_handle = handle
    allow_exec_check = threading.Event()
    allow_family_end = threading.Event()
    commands: list[bytes] = []
    lifecycle: list[str] = []

    def run(*_args, **_kwargs):
        allow_exec_check.wait()
        owner._release_user_exec_locked()
        assert allow_family_end.wait(5)
        owner.phase = "family_ended"
        lifecycle.append("family_ended")
        return BoundedProcessResult(0, "", "")

    def persist():
        lifecycle.append("results_durable")

    def finish():
        lifecycle.append("ended")
        owner.phase = "ended"

    monkeypatch.setattr(owner, "run_process", run)
    monkeypatch.setattr(owner, "_check_ram_mount", lambda: None)
    monkeypatch.setattr(owner, "_verify_executable", lambda: None)
    monkeypatch.setattr(owner, "_command", commands.append)
    monkeypatch.setattr(owner, "persist_results", persist)
    monkeypatch.setattr(owner, "finish", finish)
    owner._output_complete = True
    if outcome == "interrupt":
        def interrupt(*_args, **_kwargs):
            raise KeyboardInterrupt

        monkeypatch.setattr(handle._condition, "wait_for", interrupt)
    elif outcome == "cancel":
        def cancel(predicate, **_kwargs):
            handle.cancel()
            return predicate()

        monkeypatch.setattr(handle._condition, "wait_for", cancel)
    elif outcome == "released":
        allow_exec_check.set()

    def start():
        return handle._start(
            ("/usr/bin/true",), {}, stdin=b"", timeout_seconds=10,
            stdout_limit=1024, stderr_limit=1024,
            startup_timeout_seconds=5 if outcome == "released" else 0,
        )

    try:
        if outcome == "released":
            assert start() is handle
            handle.cancel()
            handle.cancel(force=True)
            assert handle._take()[2] == (b"G", b"C")
            assert handle.wait(0) is None
            assert not handle.status().complete
        else:
            error = KeyboardInterrupt if outcome == "interrupt" else ProducerHold
            with pytest.raises(error):
                start()
    finally:
        allow_exec_check.set()
        allow_family_end.set()
        assert handle._thread is not None
        handle._thread.join(timeout=5)
        assert not handle._thread.is_alive()
    if outcome == "released":
        assert commands == [b"X"]
        assert handle.wait(0).returncode == 0
        assert handle.status().complete
        assert lifecycle == ["family_ended", "results_durable", "ended"]
        return
    assert commands == []
    assert lifecycle == []
    assert owner.phase == "bound"
    assert isinstance(handle._error, ProducerHold)


def _owned_test_child():
    from the_hive import runtime_process as runtime
    from the_hive.resource_cgroup import (
        CgroupProfileV1, SystemdDirectChildScopeOwner, SystemdUserCgroupAdapter,
    )

    gib = 1024**3
    scope = SystemdDirectChildScopeOwner(
        SystemdUserCgroupAdapter(),
        CgroupProfileV1(tuple(range(4, 12)), 750, 50, 9 * gib, 12 * gib, 8 * gib, 50),
    )
    now = time.monotonic_ns()
    spec = runtime.OwnedChildSpec(
        "leadership", -1, "a" * 64, -1,
        ("codex", "--hive-owned-entry", "exec"), {},
        now + 10_000_000_000, now + 20_000_000_000, now + 30_000_000_000,
    )
    ports = runtime.OwnedJournalPorts(*(lambda *_args: None for _ in range(5)))
    return runtime, runtime.OwnedDirectChild(spec, scope, ports)


@pytest.mark.parametrize("interleaving", ("waiting_for_stdin_lock", "between_chunks"))
def test_owned_child_cancel_fences_each_write_on_the_same_child(
    monkeypatch: pytest.MonkeyPatch, interleaving: str
) -> None:
    runtime, child = _owned_test_child()
    child._settled.set()
    child.process.pidfd = 123
    child._fds["stdin"] = 456
    writes: list[bytes] = []
    signals: list[tuple[int, int]] = []
    blocked = threading.Event()
    resume = threading.Event()
    errors: list[Exception] = []

    class Writable:
        calls = 0

        def __enter__(self): return self
        def __exit__(self, *_args): return None
        def register(self, *_args): return None

        def select(self, _timeout):
            self.calls += 1
            if self.calls == 2:
                blocked.set()
                assert resume.wait(2)
            return [(None, None)]

    monkeypatch.setattr(runtime.selectors, "DefaultSelector", Writable)
    monkeypatch.setattr(runtime.os, "dup", lambda _descriptor: 789)
    monkeypatch.setattr(runtime.os, "close", lambda _descriptor: None)
    monkeypatch.setattr(runtime.os, "write", lambda _descriptor, data: writes.append(bytes(data[:1])) or 1)
    monkeypatch.setattr(runtime.signal, "pidfd_send_signal", lambda fd, sig: signals.append((fd, sig)))

    def write():
        try:
            child.write(b"ab", time.monotonic_ns() + 5_000_000_000)
        except Exception as exc:
            errors.append(exc)

    if interleaving == "waiting_for_stdin_lock":
        child._stdin_lock.acquire()
    writer = threading.Thread(target=write)
    writer.start()
    try:
        if interleaving == "between_chunks":
            assert blocked.wait(2)
            assert writes == [b"a"]
        child.interrupt()
        child.cancel()
        after_cancel = list(writes)
    finally:
        if interleaving == "waiting_for_stdin_lock":
            child._stdin_lock.release()
        resume.set()
        writer.join(2)
    assert not writer.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], runtime.OwnedChildHold)
    assert errors[0].code == "owned_child_write_denied"
    assert errors[0].child is child
    assert writes == after_cancel == ([] if interleaving == "waiting_for_stdin_lock" else [b"a"])
    assert signals == [(123, signal.SIGINT), (123, signal.SIGKILL)]
    assert child.failure_code == "owned_child_cancelled"


def test_owned_child_helpers_keep_observation_identity_and_bounded_replay() -> None:
    runtime, child = _owned_test_child()
    observation = runtime._owned_observation("output", {"chunk": b"abc", "nested": (b"x",)})
    assert json.loads(observation.canonical_bytes) == {
        "kind": "output", "body": {"chunk": {"bytes_hex": "616263"}, "nested": [{"bytes_hex": "78"}]}
    }
    assert observation.sha256 == hashlib.sha256(observation.canonical_bytes).hexdigest()
    assert runtime._owned_hash_valid(observation.sha256)
    assert not runtime._owned_hash_valid("sha256:" + observation.sha256)
    with pytest.raises(runtime.BoundedProcessError, match="owned_child_deadline"):
        runtime._owned_deadline(time.monotonic_ns() - 1)
    for _ in range(1025):
        child._emit("stdout", b"x", observation)
    with pytest.raises(runtime.OwnedChildHold, match="owned_child_replay_lost"):
        child.events_after(0, child.spec.start_deadline_ns)
    with pytest.raises(runtime.OwnedChildHold, match="owned_child_read_invalid"):
        child.events_after(True, child.spec.start_deadline_ns)
    events = child.events_after(1024, child.spec.start_deadline_ns)
    assert len(events) == 1 and events[0].seq == 1025 and events[0].observation is observation
    with pytest.raises(runtime.OwnedChildHold, match="owned_child_channel_unavailable"):
        child.leadership_channels()
    with pytest.raises(runtime.OwnedChildHold, match="owned_child_signal_denied"):
        child.interrupt()
    read_fd, write_fd = os.pipe()
    try:
        child._own_fd("stdin", write_fd)
        child.close_stdin()
        assert "stdin" not in child._fds and child.process.stdin_fd == -1
        with pytest.raises(OSError):
            os.fstat(write_fd)
    finally:
        os.close(read_fd)
    child._finished.set()
    with pytest.raises(runtime.OwnedChildHold, match="owned_child_completion_unverified"):
        child.wait_completion(child.spec.cleanup_deadline_ns)


@pytest.mark.parametrize("changes", ({"kind": "other"}, {"arguments": ("codex",)}, {"d17_target_fd": 7}))
def test_owned_child_spec_denies_invalid_contract_before_effects(changes) -> None:
    runtime, child = _owned_test_child()
    with pytest.raises(runtime.BoundedProcessError, match="owned_child_spec_invalid"):
        runtime.start_owned_child(replace(child.spec, **changes), runtime_layout=object(),
            scope_owner=child.scope_owner, ports=child.ports)
    with pytest.raises(runtime.BoundedProcessError, match="owned_child_owner_unavailable"):
        runtime.OwnedDirectChild(child.spec, object(), child.ports)


@pytest.mark.parametrize("fault,reason", (
    ("digest", "owned_child_input_changed"), ("mode", "owned_child_input_unavailable"),
    ("environment", "owned_child_environment_invalid"),
))
def test_owned_child_pins_inputs_before_any_scope_or_journal_effect(tmp_path, fault, reason):
    runtime, child = _owned_test_child()
    executable = tmp_path / "private-elf"
    payload = b"\x7fELFcontrolled input"
    executable.write_bytes(payload)
    executable.chmod(0o777 if fault == "mode" else 0o755)
    executable_fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC)
    cwd_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    child.spec = replace(child.spec, executable_fd=executable_fd, cwd_fd=cwd_fd,
        executable_sha256="0" * 64 if fault == "digest" else hashlib.sha256(payload).hexdigest(),
        environment={"bad\0name": "value"} if fault == "environment" else {})
    try:
        with pytest.raises(runtime.OwnedChildHold, match=f"^{reason}$"):
            child._pin_inputs()
        assert child.scope_owner._owned == {} and child.reservation is None
    finally:
        child._close_owned()
        assert os.fstat(executable_fd).st_ino == executable.stat().st_ino
        os.close(executable_fd)
        os.close(cwd_fd)


@pytest.mark.parametrize("kind", ("leadership", "mcp"))
def test_owned_child_start_and_completion_keep_real_types_fds_and_journal_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime_spawn_helper, kind: str
) -> None:
    import ctypes
    import socket
    from the_hive.resource_cgroup import DirectChildScopeTicket

    runtime, child = _owned_test_child()
    _library, actual_entry = runtime._owned_native_entry(runtime_spawn_helper)
    assert actual_entry.restype is ctypes.c_int
    assert actual_entry.argtypes == (ctypes.POINTER(runtime._OwnedNativeResult), ctypes.POINTER(runtime._OwnedNativeArgs))
    assert actual_entry(None, None) == errno.EINVAL
    executable = tmp_path / "pinned-elf"
    executable.write_bytes(b"\x7fELFprivate test input")
    executable.chmod(0o755)
    executable_fd = os.open(executable, os.O_RDONLY | os.O_CLOEXEC)
    cwd_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    group = tmp_path / "group"
    group.mkdir()
    info = group.stat()
    unit = "the-hive-resource-" + "a" * 32 + ".scope"
    identity = runtime.G5ScopeIdentity(
        unit, f"/user.slice/the-hive.slice/{unit}", "b" * 32, info.st_dev, info.st_ino
    )
    child.spec = replace(
        child.spec, kind=kind, executable_fd=executable_fd, cwd_fd=cwd_fd,
        executable_sha256=hashlib.sha256(executable.read_bytes()).hexdigest(),
        arguments=("codex", "--hive-owned-entry", "exec") if kind == "leadership" else ("codex", "mcp-server"),
        d17_target_fd=None if kind == "leadership" else 17,
    )
    order: list[str] = []
    peers: list[socket.socket] = []
    child_descriptors: list[int] = []
    reservation = runtime.OwnedStartReservation("c" * 64, "prepare-one", object())

    def reserve(spec, _deadline):
        assert spec is child.spec
        order.append("reserved")
        return reservation

    def persist(actual, observed, _deadline):
        assert actual is reservation and observed is child.identity
        order.append("persisted")
        return runtime.OwnedExecutionBinding(reservation, observed, "execution-one", "d" * 64, "prepare-one")

    def publish(binding, observed, _deadline):
        assert binding is child.binding and observed is child.started
        order.append("d17")
        payload = {"principal_id": "principal-one", "class_id": "spezialistin", "repo_id": "repo-one",
            "principal_version": 1, "config_digest": "sha256:" + "e" * 64,
            "execution_binding_id": binding.execution_binding_id,
            "issued_at_utc": "2026-10-29T00:00:00Z", "expires_at_utc": "2026-10-29T00:01:00Z"}
        return runtime.OwnedD17Publication(binding, observed.sha256,
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())

    def complete(binding, evidence, _deadline):
        assert binding is child.binding and evidence.child is child.identity
        assert evidence.exit_code == 0 and evidence.failure_code is None
        assert evidence.stdout_eof.kind == "stdout_eof" and evidence.stderr_eof.kind == "stderr_eof"
        assert evidence.kernel_quiescence.kind == "kernel_quiescence"
        order.append("completed")
        canonical = json.dumps({"kind": "completion_evidence", "body": asdict(evidence)},
            default=lambda value: {"bytes_hex": value.hex()}, sort_keys=True,
            separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
        expected_digest = hashlib.sha256(canonical).hexdigest()
        assert runtime.owned_completion_evidence_sha256(evidence) == expected_digest
        return runtime.OwnedCompletion(binding, expected_digest, "f" * 64)

    child.ports = runtime.OwnedJournalPorts(reserve, lambda *_args: pytest.fail("not an unstarted child"), persist, publish, complete)
    monkeypatch.setattr(child.scope_owner, "prepare", lambda: DirectChildScopeTicket(unit, "ticket"))
    monkeypatch.setattr(child.scope_owner, "take_cgroup_fd_once", lambda _ticket: os.open(group, os.O_RDONLY | os.O_DIRECTORY))
    monkeypatch.setattr(child.scope_owner, "release_after_attach", lambda _ticket, pid: order.append(f"attached:{pid}"))
    monkeypatch.setattr(child.scope_owner, "close_empty", lambda _ticket: order.append("scope_closed"))
    monkeypatch.setattr(runtime, "_g5_unit_snapshot", lambda _unit: (identity.control_group, identity.invocation_id, "loaded"))
    monkeypatch.setattr(runtime, "bind_g5_scope", lambda *_args: identity)
    monkeypatch.setattr(runtime, "g5_scope_is_empty", lambda actual: actual is identity)
    monkeypatch.setattr(runtime.os, "waitid", lambda *_args: None)
    monkeypatch.setattr(runtime.signal, "pidfd_send_signal", lambda *_args: None)
    original_stat = runtime.os.stat

    def stat_exec(path, *args, **kwargs):
        if path == "/proc/4242/exe":
            return os.fstat(executable_fd)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(runtime.os, "stat", stat_exec)

    def native(result, arguments):
        assert order == ["reserved"]
        args = arguments._obj
        assert args.kind == (1 if kind == "leadership" else 2)
        result._obj.pid = 4242
        result._obj.pidfd = os.dup(executable_fd)
        child_descriptors.append(os.dup(args.release_fd))
        os.write(args.stdout_fd, b"out")
        os.write(args.stderr_fd, b"err")
        for descriptor in (args.control_fd, args.events_fd, args.d17_fd):
            if descriptor >= 0:
                peers.append(socket.socket(fileno=os.dup(descriptor)))
        order.append("native")
        return 0

    class DeferredThread:
        def __init__(self, **kwargs): self.target = kwargs["target"]
        def start(self): order.append("pump_armed")

    monkeypatch.setattr(runtime, "_owned_native_entry", lambda layout: (object(), native))
    monkeypatch.setattr(runtime.threading, "Thread", DeferredThread)
    try:
        assert child._start(runtime_spawn_helper) is child
        assert os.read(child_descriptors[0], 2) == b"\x01"
        assert os.read(child_descriptors[0], 1) == b""
        assert child.identity.parent_pid == os.getpid() and child.identity.pid == 4242
        assert child.binding.reservation is reservation and child.binding.child is child.identity
        peers[0].settimeout(1)
        frame = peers[0].recv(4096)
        length = runtime.struct.unpack("!I", frame[:4])[0]
        payload = json.loads(frame[4:])
        assert length == len(frame) - 4
        if kind == "leadership":
            assert payload["child_pid"] == child.identity.pid
            assert payload["prepared_request_ref"] == "prepare-one"
            assert child.leadership_channels() == (child._sockets["control"], child._sockets["events"])
        else:
            assert payload["execution_binding_id"] == child.binding.execution_binding_id
            assert "d17" not in child._sockets
        assert order == ["reserved", "native", "pump_armed", "attached:4242", "persisted"] + (["d17"] if kind == "mcp" else [])

        class PumpSelector:
            def __init__(self): self.keys = {}
            def __enter__(self): return self
            def __exit__(self, *_args): return None
            def register(self, descriptor, _events, name):
                self.keys[descriptor] = SimpleNamespace(fd=descriptor, data=name)
            def unregister(self, descriptor): del self.keys[descriptor]
            def select(self, _timeout): return [(key, None) for key in list(self.keys.values())]

        def waited(process, _timeout):
            process.returncode = 0
            return 0

        monkeypatch.setattr(runtime.selectors, "DefaultSelector", PumpSelector)
        monkeypatch.setattr(runtime, "_wait_for_process", waited)
        child._pump()
        completion = child.wait_completion(child.spec.cleanup_deadline_ns)
        assert completion.binding is child.binding
        assert order[-2:] == ["completed", "scope_closed"]
        events = child.events_after(0, child.spec.cleanup_deadline_ns)
        assert {event.kind for event in events} == {"stdout", "stderr", "exited", "closed"}
        assert b"".join(event.data for event in events if event.kind == "stdout") == b"out"
        assert b"".join(event.data for event in events if event.kind == "stderr") == b"err"
        assert child._fds == {} and child._sockets == {} and child.process.pidfd == -1
    finally:
        child._close_owned()
        os.close(executable_fd)
        os.close(cwd_fd)
        for peer in peers:
            peer.close()
        for descriptor in child_descriptors:
            os.close(descriptor)


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/python3\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _test_unit_cgroup(
    runtime_process: object,
    unit: str,
    *,
    environment: dict[str, str],
    deadline: float,
) -> Path | None:
    try:
        output = runtime_process._systemctl(
            ("show", "--value", "--property=ControlGroup", unit),
            environment=environment,
            deadline=deadline,
        )
    except runtime_process.BoundedProcessError:
        return None
    return runtime_process._cgroup_path(output) if output.strip() else None


def _cleanup_exact_test_unit(
    runtime_process: object,
    unit: str,
    *,
    environment: dict[str, str],
    systemctl: object,
) -> None:
    """Bounded test-only cleanup for the one random unit this test created."""

    deadline = time.monotonic() + 1
    cgroup = _test_unit_cgroup(
        runtime_process, unit, environment=environment, deadline=deadline
    )
    with contextlib.suppress(runtime_process.BoundedProcessError):
        systemctl(("stop", unit), environment=environment, deadline=deadline)
    if cgroup is not None:
        descriptor = -1
        try:
            descriptor = os.open(
                cgroup / "cgroup.kill", os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW
            )
            assert os.write(descriptor, b"1") == 1
        except FileNotFoundError:
            pass
        finally:
            if descriptor >= 0:
                os.close(descriptor)
    with contextlib.suppress(runtime_process.BoundedProcessError):
        systemctl(("reset-failed", unit), environment=environment, deadline=deadline)


def _read_fifo_event(path: Path, *, deadline: float) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                ready = selector.select(deadline - time.monotonic())
                if not ready:
                    break
                event = os.read(descriptor, 5)
                if event:
                    return event
    finally:
        os.close(descriptor)
    pytest.fail("runtime test child did not emit its readiness event")


def _read_fifo_message(
    descriptor: int, selector: selectors.BaseSelector, *, deadline: float
) -> bytes:
    while time.monotonic() < deadline:
        ready = selector.select(deadline - time.monotonic())
        if not ready:
            break
        message = os.read(descriptor, 16)
        if message:
            return message
    pytest.fail("runtime test child did not emit its liveness event")


def _wait_for_fifo_eof(
    descriptor: int, selector: selectors.BaseSelector, *, deadline: float
) -> None:
    while time.monotonic() < deadline:
        ready = selector.select(deadline - time.monotonic())
        if not ready:
            break
        if not os.read(descriptor, 16):
            return
    pytest.fail("manager lifetime did not close the live child event")


@pytest.mark.parametrize(
    "slice_path", ("/the-hive.slice", "/user.slice/the-hive.slice")
)
def test_g5_scope_reference_requires_same_invocation_and_empty_bound_cgroup(
    slice_path: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import the_hive.runtime_process as runtime_process

    unit = "the-hive-resource-0123456789abcdef0123456789abcdef.scope"
    cgroup = tmp_path.joinpath(*slice_path.strip("/").split("/"), unit)
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("123\n", encoding="ascii")
    invocation = "a" * 32
    snapshot = {
        "ControlGroup": f"{slice_path}/{unit}",
        "InvocationID": invocation,
        "LoadState": "loaded",
    }

    def fake_systemctl(args, *, environment, deadline):
        del environment, deadline
        assert args[-1] == unit
        return "".join(f"{key}={value}\n" for key, value in snapshot.items()).encode()

    monkeypatch.setattr(runtime_process, "_CGROUP_ROOT", tmp_path)
    monkeypatch.setattr(runtime_process, "_systemctl", fake_systemctl)

    identity = runtime_process.bind_g5_scope(unit, f"{slice_path}/{unit}")
    assert identity.control_group == f"{slice_path}/{unit}"

    (cgroup / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("", encoding="ascii")
    assert runtime_process.g5_scope_is_empty(identity)

    (cgroup / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("321\n", encoding="ascii")
    assert not runtime_process.g5_scope_is_empty(identity)

    snapshot["InvocationID"] = "b" * 32
    assert not runtime_process.g5_scope_is_empty(identity)

    wrong_inode = runtime_process.G5ScopeIdentity(
        unit_name=identity.unit_name,
        control_group=identity.control_group,
        invocation_id=invocation,
        device=identity.device,
        inode=identity.inode + 1,
    )
    snapshot["InvocationID"] = invocation
    (cgroup / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("", encoding="ascii")
    assert not runtime_process.g5_scope_is_empty(wrong_inode)

    (cgroup / "cgroup.events").unlink()
    (cgroup / "cgroup.procs").unlink()
    cgroup.rmdir()
    snapshots = 0

    def unloading(args, *, environment, deadline):
        nonlocal snapshots
        snapshots += 1
        response = fake_systemctl(args, environment=environment, deadline=deadline)
        snapshot.update({"ControlGroup": "", "InvocationID": "", "LoadState": "not-found"})
        return response

    monkeypatch.setattr(runtime_process, "_systemctl", unloading)
    assert runtime_process.g5_scope_is_empty(identity)
    assert snapshots == 2
    monkeypatch.setattr(runtime_process, "_systemctl", fake_systemctl)
    snapshot.update({"ControlGroup": "", "InvocationID": "", "LoadState": "not-found"})
    assert runtime_process.g5_scope_is_empty(identity)


def test_worker_service_scope_reconciles_only_the_idle_system_unit(monkeypatch, tmp_path: Path) -> None:
    import the_hive.runtime_process as runtime
    from the_hive.fleet_home_broker_protocol import agent_unit_name_for_mcs

    unit = agent_unit_name_for_mcs("c1,c9")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    scope = runtime.WorkerServiceScopeIdentity(
        unit, f"/system.slice/{unit}", "a" * 32, 1, 2, boot,
    )
    props = dict(
        LoadState="loaded", ActiveState="inactive", ControlGroup="",
        InvocationID="", MainPID="0", Job="",
    )

    def fake_systemctl(args, *, system, **_kwargs):
        assert system is True and args[-1] == unit
        return "".join(f"{key}={value}\n" for key, value in props.items()).encode()

    monkeypatch.setattr(runtime, "_systemctl", fake_systemctl)
    monkeypatch.setattr(runtime, "_CGROUP_ROOT", tmp_path)
    assert runtime.worker_service_scope_is_empty(scope)
    props.update(ActiveState="failed", InvocationID=scope.invocation_id)
    assert runtime.worker_service_unit_snapshot(unit) == ("", scope.invocation_id, "retired")
    assert runtime.worker_service_scope_is_empty(scope)
    props["InvocationID"] = "b" * 32
    assert not runtime.worker_service_scope_is_empty(scope)
    props["InvocationID"] = scope.invocation_id
    props["Job"] = "29"
    assert not runtime.worker_service_scope_is_empty(scope)
    props["Job"] = ""
    (tmp_path / scope.control_group.lstrip("/")).mkdir(parents=True)
    assert not runtime.worker_service_scope_is_empty(scope)


def test_g5_scope_identity_rejects_unbound_parent_and_noncanonical_components() -> None:
    import the_hive.runtime_process as runtime_process

    unit = "the-hive-resource-0123456789abcdef0123456789abcdef.scope"
    for control_group in (
        f"/user.slice/other.slice/{unit}",
        f"/user.slice/the-hive.slice/../{unit}",
        f"/user.slice//the-hive.slice/{unit}",
    ):
        with pytest.raises(runtime_process.BoundedProcessError):
            runtime_process.G5ScopeIdentity(
                unit_name=unit,
                control_group=control_group,
                invocation_id="a" * 32,
                device=1,
                inode=1,
            )


def _test_unit_properties(
    runtime_process: object,
    unit: str,
    *,
    environment: dict[str, str],
    deadline: float,
) -> dict[str, str]:
    output = runtime_process._systemctl(
        (
            "show",
            "--property=RuntimeMaxUSec",
            "--property=TimeoutStopUSec",
            "--property=KillMode",
            "--property=SendSIGKILL",
            "--property=CollectMode",
            "--property=ExitType",
            unit,
        ),
        environment=environment,
        deadline=deadline,
    )
    properties: dict[str, str] = {}
    for line in output.decode("utf-8").splitlines():
        name, separator, value = line.partition("=")
        assert separator and name not in properties
        properties[name] = value
    return properties


def _assert_process_gone(process_id: int) -> None:
    with pytest.raises(OSError) as error:
        os.kill(process_id, 0)
    assert error.value.errno == errno.ESRCH


def _wait_for_test_unit_resolved(
    runtime_process: object,
    unit: str,
    *,
    environment: dict[str, str],
    deadline: float,
) -> None:
    while time.monotonic() < deadline:
        if (
            runtime_process._systemctl(
                ("show", "--value", "--property=LoadState", unit),
                environment=environment,
                deadline=deadline,
            ).strip()
            == b"not-found"
        ):
            return
    pytest.fail("manager lifetime did not resolve the exact test unit")


def _close_test_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=1)


@requires_user_systemd
def test_bounded_runner_never_kills_a_reused_cgroup_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale bound cgroup must not affect a new unit with the same path."""

    import the_hive.runtime_process as runtime_process

    from the_hive.runtime_process import BoundedProcessError, run_bounded

    unit = f"codex-master-runtime-inode-swap-{secrets.token_hex(16)}.service"
    foreign_ready = tmp_path / "foreign.ready"
    foreign_hold = tmp_path / "foreign.hold"
    foreign_pid = tmp_path / "foreign.pid"
    foreign_cgroup = tmp_path / "foreign.cgroup"
    os.mkfifo(foreign_ready, 0o600)
    os.mkfifo(foreign_hold, 0o600)
    foreign = (
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(foreign_pid)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "cgroup = next(\n"
        "    line.split('::', 1)[1].strip()\n"
        "    for line in open('/proc/self/cgroup', encoding='utf-8')\n"
        "    if line.startswith('0::')\n"
        ")\n"
        f"Path({str(foreign_cgroup)!r}).write_text(cgroup, encoding='utf-8')\n"
        f"ready = os.open({str(foreign_ready)!r}, os.O_WRONLY)\n"
        "os.write(ready, b'ready')\n"
        "os.close(ready)\n"
        f"os.read(os.open({str(foreign_hold)!r}, os.O_RDONLY), 1)\n"
    )
    child = _script(tmp_path / "old-generation.py", "import time\ntime.sleep(60)\n")
    environment = runtime_process.minimal_environment(home=tmp_path)
    real_bind = runtime_process._bind_cgroup
    real_systemctl = runtime_process._systemctl
    observed: dict[str, object] = {}
    descriptors_before = len(list(Path("/proc/self/fd").iterdir()))

    def bind_then_replace(
        process: object, *, environment: dict[str, str], deadline: float
    ) -> None:
        real_bind(process, environment=environment, deadline=deadline)
        assert process.cgroup is not None
        observed["old_cgroup"] = process.cgroup
        observed["old_inode"] = os.stat(process.cgroup).st_ino
        observed["old_fd_inode"] = os.fstat(process.cgroup_fd).st_ino
        real_systemctl(
            ("stop", process.unit), environment=environment, deadline=deadline
        )
        assert (
            real_systemctl(
                ("show", "--value", "--property=LoadState", process.unit),
                environment=environment,
                deadline=deadline,
            ).strip()
            == b"not-found"
        )
        started = subprocess.run(
            [
                "/usr/bin/systemd-run",
                "--user",
                "--no-block",
                "--collect",
                f"--unit={process.unit}",
                "/usr/bin/python3",
                "-c",
                foreign,
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=environment,
            timeout=deadline - time.monotonic(),
        )
        assert started.returncode == 0
        assert _read_fifo_event(foreign_ready, deadline=deadline) == b"ready"
        observed["foreign_cgroup"] = Path("/sys/fs/cgroup") / foreign_cgroup.read_text(
            encoding="utf-8"
        ).strip().lstrip("/")
        observed["foreign_inode"] = os.stat(observed["foreign_cgroup"]).st_ino
        raise BoundedProcessError("command_group_unavailable")

    monkeypatch.setattr(runtime_process, "_bind_cgroup", bind_then_replace)
    monkeypatch.setattr(runtime_process, "_unit_name", lambda: unit)

    try:
        with pytest.raises(BoundedProcessError):
            run_bounded([str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=2)

        assert observed["old_cgroup"] == observed["foreign_cgroup"]
        assert observed["old_fd_inode"] == observed["old_inode"]
        assert observed["old_inode"] != observed["foreign_inode"]
        assert foreign_pid.exists()
        os.kill(int(foreign_pid.read_text(encoding="utf-8")), 0)
        assert Path(observed["foreign_cgroup"]).exists()
        assert (
            real_systemctl(
                ("show", "--value", "--property=LoadState", unit),
                environment=environment,
                deadline=time.monotonic() + 1,
            ).strip()
            != b"not-found"
        )
    finally:
        _cleanup_exact_test_unit(
            runtime_process,
            unit,
            environment=environment,
            systemctl=real_systemctl,
        )

    assert len(list(Path("/proc/self/fd").iterdir())) == descriptors_before


@requires_user_systemd
def test_bounded_runner_never_stops_a_reused_unit_after_a_valid_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A late same-name replacement must survive the old cgroup cleanup."""

    import the_hive.runtime_process as runtime_process

    from the_hive.runtime_process import BoundedProcessError, run_bounded

    unit = f"codex-master-runtime-late-swap-{secrets.token_hex(16)}.service"
    foreign_ready = tmp_path / "foreign.ready"
    foreign_hold = tmp_path / "foreign.hold"
    foreign_pid = tmp_path / "foreign.pid"
    foreign_cgroup = tmp_path / "foreign.cgroup"
    os.mkfifo(foreign_ready, 0o600)
    os.mkfifo(foreign_hold, 0o600)
    foreign = (
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(foreign_pid)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "cgroup = next(\n"
        "    line.split('::', 1)[1].strip()\n"
        "    for line in open('/proc/self/cgroup', encoding='utf-8')\n"
        "    if line.startswith('0::')\n"
        ")\n"
        f"Path({str(foreign_cgroup)!r}).write_text(cgroup, encoding='utf-8')\n"
        f"ready = os.open({str(foreign_ready)!r}, os.O_WRONLY)\n"
        "os.write(ready, b'ready')\n"
        "os.close(ready)\n"
        f"os.read(os.open({str(foreign_hold)!r}, os.O_RDONLY), 1)\n"
    )
    child = _script(tmp_path / "old-generation.py", "import time\ntime.sleep(60)\n")
    environment = runtime_process.minimal_environment(home=tmp_path)
    real_bind = runtime_process._bind_cgroup
    real_snapshot = runtime_process._unit_snapshot
    real_systemctl = runtime_process._systemctl
    bound: dict[str, object] = {}
    armed = False
    descriptors_before = len(list(Path("/proc/self/fd").iterdir()))

    def bind_then_arm(
        process: object, *, environment: dict[str, str], deadline: float
    ) -> None:
        nonlocal armed
        real_bind(process, environment=environment, deadline=deadline)
        assert process.cgroup is not None
        assert process.invocation_id is not None
        bound["snapshot"] = runtime_process._UnitSnapshot(
            process.cgroup, process.invocation_id
        )
        bound["old_inode"] = os.fstat(process.cgroup_fd).st_ino
        armed = True
        raise BoundedProcessError("command_group_unavailable")

    def snapshot_then_replace(
        observed_unit: str, *, environment: dict[str, str], deadline: float
    ) -> object:
        nonlocal armed
        snapshot = real_snapshot(
            observed_unit, environment=environment, deadline=deadline
        )
        if observed_unit != unit or not armed:
            return snapshot
        assert snapshot in {
            bound["snapshot"],
            runtime_process._UnitSnapshot(None, None),
        }
        armed = False
        with contextlib.suppress(BoundedProcessError):
            real_systemctl(("stop", unit), environment=environment, deadline=deadline)
        _wait_for_test_unit_resolved(
            runtime_process,
            unit,
            environment=environment,
            deadline=deadline,
        )
        started = subprocess.run(
            [
                "/usr/bin/systemd-run",
                "--user",
                "--no-block",
                "--collect",
                f"--unit={unit}",
                "/usr/bin/python3",
                "-c",
                foreign,
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=environment,
            timeout=deadline - time.monotonic(),
        )
        assert started.returncode == 0
        assert _read_fifo_event(foreign_ready, deadline=deadline) == b"ready"
        foreign_path = Path("/sys/fs/cgroup") / foreign_cgroup.read_text(
            encoding="utf-8"
        ).strip().lstrip("/")
        bound["foreign_cgroup"] = foreign_path
        bound["foreign_inode"] = foreign_path.stat().st_ino
        return bound["snapshot"]

    monkeypatch.setattr(runtime_process, "_bind_cgroup", bind_then_arm)
    monkeypatch.setattr(runtime_process, "_unit_snapshot", snapshot_then_replace)
    monkeypatch.setattr(runtime_process, "_unit_name", lambda: unit)

    try:
        with pytest.raises(BoundedProcessError):
            run_bounded([str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=2)

        assert foreign_pid.exists()
        foreign_process = int(foreign_pid.read_text(encoding="utf-8"))
        os.kill(foreign_process, 0)
        assert bound["foreign_cgroup"] == bound["snapshot"].control_group
        assert bound["old_inode"] != bound["foreign_inode"]
        assert Path(bound["foreign_cgroup"]).exists()
        assert (
            real_systemctl(
                ("show", "--value", "--property=LoadState", unit),
                environment=environment,
                deadline=time.monotonic() + 1,
            ).strip()
            != b"not-found"
        )
    finally:
        _cleanup_exact_test_unit(
            runtime_process,
            unit,
            environment=environment,
            systemctl=real_systemctl,
        )

    assert len(list(Path("/proc/self/fd").iterdir())) == descriptors_before


@requires_user_systemd
def test_bounded_runner_manager_lifetime_ends_a_unit_after_runner_sigkill(
    tmp_path: Path, runtime_image
) -> None:
    """The manager, not the runner, bounds a child after runner death."""

    import the_hive.runtime_process as runtime_process

    unit = f"codex-master-runtime-runner-death-{secrets.token_hex(16)}.service"
    ready = tmp_path / "runner-death.ready"
    hold = tmp_path / "runner-death.hold"
    child_pid = tmp_path / "runner-death.pid"
    child_cgroup = tmp_path / "runner-death.cgroup"
    os.mkfifo(ready, 0o600)
    os.mkfifo(hold, 0o600)
    child = _script(
        tmp_path / "runner-death-child.py",
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(child_pid)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "cgroup = next(\n"
        "    line.split('::', 1)[1].strip()\n"
        "    for line in open('/proc/self/cgroup', encoding='utf-8')\n"
        "    if line.startswith('0::')\n"
        ")\n"
        f"Path({str(child_cgroup)!r}).write_text(cgroup, encoding='utf-8')\n"
        f"ready = os.open({str(ready)!r}, os.O_WRONLY)\n"
        "os.write(ready, b'ready')\n"
        f"os.read(os.open({str(hold)!r}, os.O_RDONLY), 1)\n",
    )
    supervisor = _script(
        tmp_path / "runner-death-supervisor.py",
        "import os\n"
        "from pathlib import Path\n"
        "import the_hive.runtime_process as runtime_process\n"
        "runtime_process._unit_name = lambda: os.environ['RUNTIME_TEST_UNIT']\n"
        "try:\n"
        "    runtime_process.run_bounded(\n"
        "        [os.environ['RUNTIME_TEST_CHILD']],\n"
        "        cwd=Path(os.environ['RUNTIME_TEST_CWD']),\n"
        "        home=Path(os.environ['RUNTIME_TEST_HOME']),\n"
        "        timeout_seconds=float(os.environ['RUNTIME_TEST_TIMEOUT']),\n"
        "    )\n"
        "except runtime_process.BoundedProcessError:\n"
        "    pass\n",
    )
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    environment = runtime_process.minimal_environment(home=home)
    supervisor_environment = {
        **os.environ,
        "PYTHONPATH": os.fspath(runtime_image.root / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "RUNTIME_TEST_UNIT": unit,
        "RUNTIME_TEST_CHILD": os.fspath(child),
        "RUNTIME_TEST_CWD": os.fspath(tmp_path),
        "RUNTIME_TEST_HOME": os.fspath(home),
        "RUNTIME_TEST_TIMEOUT": "0.75",
    }
    descriptor = os.open(ready, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    process = subprocess.Popen(
        ["/usr/bin/python3", os.fspath(supervisor)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=supervisor_environment,
    )
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_READ)
            assert (
                _read_fifo_message(descriptor, selector, deadline=time.monotonic() + 2)
                == b"ready"
            )
            properties = _test_unit_properties(
                runtime_process,
                unit,
                environment=environment,
                deadline=time.monotonic() + 1,
            )
            os.kill(process.pid, signal.SIGKILL)
            process.wait(timeout=1)
            _wait_for_fifo_eof(descriptor, selector, deadline=time.monotonic() + 1.5)

        assert properties["RuntimeMaxUSec"] != "infinity"
        assert properties["TimeoutStopUSec"] == "0"
        assert properties["KillMode"] == "control-group"
        assert properties["SendSIGKILL"] == "yes"
        assert properties["CollectMode"] == "inactive-or-failed"
        assert properties["ExitType"] == "main"
        cgroup = Path("/sys/fs/cgroup") / child_cgroup.read_text(
            encoding="utf-8"
        ).strip().lstrip("/")
        _wait_for_test_unit_resolved(
            runtime_process,
            unit,
            environment=environment,
            deadline=time.monotonic() + 1,
        )
        assert not cgroup.exists()
        _assert_process_gone(int(child_pid.read_text(encoding="utf-8")))
    finally:
        _close_test_process(process)
        os.close(descriptor)
        _cleanup_exact_test_unit(
            runtime_process,
            unit,
            environment=environment,
            systemctl=runtime_process._systemctl,
        )


@requires_user_systemd
def test_bounded_runner_reports_a_bounded_manager_lifetime_when_cleanup_loses_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dual immediate-cleanup failure reports a manager-bounded lifetime."""

    import the_hive.runtime_process as runtime_process

    from the_hive.runtime_process import BoundedProcessError, run_bounded

    unit = f"codex-master-runtime-cleanup-loss-{secrets.token_hex(16)}.service"
    ready = tmp_path / "cleanup-loss.ready"
    live = tmp_path / "cleanup-loss.live"
    hold = tmp_path / "cleanup-loss.hold"
    child_pid = tmp_path / "cleanup-loss.pid"
    child_cgroup = tmp_path / "cleanup-loss.cgroup"
    os.mkfifo(ready, 0o600)
    os.mkfifo(live, 0o600)
    os.mkfifo(hold, 0o600)
    child = _script(
        tmp_path / "cleanup-loss-child.py",
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(child_pid)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "cgroup = next(\n"
        "    line.split('::', 1)[1].strip()\n"
        "    for line in open('/proc/self/cgroup', encoding='utf-8')\n"
        "    if line.startswith('0::')\n"
        ")\n"
        f"Path({str(child_cgroup)!r}).write_text(cgroup, encoding='utf-8')\n"
        f"live = os.open({str(live)!r}, os.O_WRONLY)\n"
        "os.write(live, b'live')\n"
        f"ready = os.open({str(ready)!r}, os.O_WRONLY)\n"
        "os.write(ready, b'ready')\n"
        "os.close(ready)\n"
        f"os.read(os.open({str(hold)!r}, os.O_RDONLY), 1)\n",
    )
    environment = runtime_process.minimal_environment(home=tmp_path)
    real_bind = runtime_process._bind_cgroup
    real_systemctl = runtime_process._systemctl
    bound: dict[str, object] = {}
    descriptor = os.open(live, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)

    def bind_then_fail(
        process: object, *, environment: dict[str, str], deadline: float
    ) -> None:
        real_bind(process, environment=environment, deadline=deadline)
        bound["cgroup"] = process.cgroup
        assert _read_fifo_event(ready, deadline=deadline) == b"ready"
        raise BoundedProcessError("command_group_unavailable")

    def fail_bound_cgroup_kill(*_args: object, **_kwargs: object) -> None:
        raise BoundedProcessError("command_group_unavailable")

    monkeypatch.setattr(runtime_process, "_bind_cgroup", bind_then_fail)
    monkeypatch.setattr(runtime_process, "_kill_bound_cgroup", fail_bound_cgroup_kill)
    monkeypatch.setattr(runtime_process, "_unit_name", lambda: unit)

    try:
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_READ)
            with pytest.raises(BoundedProcessError) as error:
                run_bounded(
                    [str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=0.75
                )
            assert error.value.code == "command_cleanup_bounded"
            assert (
                _read_fifo_message(descriptor, selector, deadline=time.monotonic() + 1)
                == b"live"
            )
            os.kill(int(child_pid.read_text(encoding="utf-8")), 0)
            assert bound["cgroup"] is not None
            assert Path(bound["cgroup"]).exists()
            _wait_for_fifo_eof(descriptor, selector, deadline=time.monotonic() + 1.5)

        cgroup = Path("/sys/fs/cgroup") / child_cgroup.read_text(
            encoding="utf-8"
        ).strip().lstrip("/")
        _wait_for_test_unit_resolved(
            runtime_process,
            unit,
            environment=environment,
            deadline=time.monotonic() + 1,
        )
        assert not cgroup.exists()
        _assert_process_gone(int(child_pid.read_text(encoding="utf-8")))
    finally:
        os.close(descriptor)
        _cleanup_exact_test_unit(
            runtime_process,
            unit,
            environment=environment,
            systemctl=real_systemctl,
        )


@requires_user_systemd
def test_bounded_runner_denies_a_user_manager_escape_from_the_runtime_unit(
    tmp_path: Path,
) -> None:
    """A target cannot create a second same-UID user unit outside its cgroup."""

    import the_hive.runtime_process as runtime_process

    from the_hive.runtime_process import run_bounded

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    unit = f"codex-master-runtime-escape-{secrets.token_hex(16)}.service"
    ready = tmp_path / "escape.ready"
    hold = tmp_path / "escape.hold"
    escaped_pid = tmp_path / "escape.pid"
    os.mkfifo(ready, 0o600)
    os.mkfifo(hold, 0o600)
    inner = (
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(escaped_pid)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        f"ready = os.open({str(ready)!r}, os.O_WRONLY)\n"
        "os.write(ready, b'ready')\n"
        "os.close(ready)\n"
        f"os.read(os.open({str(hold)!r}, os.O_RDONLY), 1)\n"
    )
    parent = _script(
        tmp_path / "user-manager-escape.py",
        "import os, selectors, subprocess, sys, time\n"
        f"ready = {str(ready)!r}\n"
        "manager = f'/run/user/{os.geteuid()}'\n"
        "environment = {**os.environ, 'XDG_RUNTIME_DIR': manager, "
        "'DBUS_SESSION_BUS_ADDRESS': f'unix:path={manager}/bus'}\n"
        "completed = subprocess.run(\n"
        "    ['/usr/bin/systemd-run', '--user', '--no-block', '--collect', "
        f"'--unit={unit}', '/usr/bin/python3', '-c', {inner!r}],\n"
        "    check=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
        "stderr=subprocess.DEVNULL, env=environment,\n"
        ")\n"
        "if completed.returncode:\n"
        "    print('blocked')\n"
        "else:\n"
        "    descriptor = os.open(ready, os.O_RDONLY | os.O_NONBLOCK)\n"
        "    try:\n"
        "        with selectors.DefaultSelector() as selector:\n"
        "            selector.register(descriptor, selectors.EVENT_READ)\n"
        "            deadline = time.monotonic() + 0.5\n"
        "            escaped = False\n"
        "            while time.monotonic() < deadline:\n"
        "                if not selector.select(deadline - time.monotonic()):\n"
        "                    break\n"
        "                if os.read(descriptor, 5) == b'ready':\n"
        "                    escaped = True\n"
        "                    break\n"
        "    finally:\n"
        "        os.close(descriptor)\n"
        "    print('escaped' if escaped else 'blocked')\n",
    )
    environment = runtime_process.minimal_environment(home=home)
    real_systemctl = runtime_process._systemctl

    try:
        result = run_bounded([str(parent)], cwd=tmp_path, home=home, timeout_seconds=2)

        assert result.returncode == 0
        assert result.stdout == "blocked\n"
        assert not escaped_pid.exists()
        assert (
            real_systemctl(
                ("show", "--value", "--property=LoadState", unit),
                environment=environment,
                deadline=time.monotonic() + 1,
            ).strip()
            == b"not-found"
        )
    finally:
        _cleanup_exact_test_unit(
            runtime_process,
            unit,
            environment=environment,
            systemctl=real_systemctl,
        )


@requires_user_systemd
def test_bounded_runner_terminates_its_bound_cgroup_without_a_manager_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The FD-bound kill terminates a known child without a named manager stop."""

    import the_hive.runtime_process as runtime_process

    from the_hive.runtime_process import BoundedProcessError, run_bounded

    ready = tmp_path / "stop-failure.ready"
    hold = tmp_path / "stop-failure.hold"
    child_pid = tmp_path / "stop-failure.pid"
    child_cgroup = tmp_path / "stop-failure.cgroup"
    os.mkfifo(ready, 0o600)
    os.mkfifo(hold, 0o600)
    child = _script(
        tmp_path / "stop-failure-child.py",
        "import os\n"
        "from pathlib import Path\n"
        f"Path({str(child_pid)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "cgroup = next(\n"
        "    line.split('::', 1)[1].strip()\n"
        "    for line in open('/proc/self/cgroup', encoding='utf-8')\n"
        "    if line.startswith('0::')\n"
        ")\n"
        f"Path({str(child_cgroup)!r}).write_text(cgroup, encoding='utf-8')\n"
        f"ready = os.open({str(ready)!r}, os.O_WRONLY)\n"
        "os.write(ready, b'ready')\n"
        "os.close(ready)\n"
        f"os.read(os.open({str(hold)!r}, os.O_RDONLY), 1)\n",
    )
    environment = runtime_process.minimal_environment(home=tmp_path)
    real_bind = runtime_process._bind_cgroup
    real_systemctl = runtime_process._systemctl
    unit = f"codex-master-runtime-stop-failure-{secrets.token_hex(16)}.service"
    bound: dict[str, object] = {}
    calls: list[tuple[str, ...]] = []

    def bind_then_wait(
        process: object, *, environment: dict[str, str], deadline: float
    ) -> None:
        real_bind(process, environment=environment, deadline=deadline)
        bound["unit"] = process.unit
        bound["cgroup"] = process.cgroup
        assert _read_fifo_event(ready, deadline=deadline) == b"ready"

    def record_manager_call(
        arguments: tuple[str, ...],
        *,
        environment: dict[str, str],
        deadline: float,
    ) -> bytes:
        calls.append(arguments)
        return real_systemctl(arguments, environment=environment, deadline=deadline)

    monkeypatch.setattr(runtime_process, "_bind_cgroup", bind_then_wait)
    monkeypatch.setattr(runtime_process, "_systemctl", record_manager_call)
    monkeypatch.setattr(runtime_process, "_unit_name", lambda: unit)

    try:
        with pytest.raises(BoundedProcessError, match="command_timeout"):
            run_bounded([str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=0.5)

        assert ("stop", unit) not in calls
        assert bound["cgroup"] is not None
        cgroup = Path(bound["cgroup"])
        assert cgroup == Path("/sys/fs/cgroup") / child_cgroup.read_text(
            encoding="utf-8"
        ).strip().lstrip("/")
        assert not cgroup.exists()
        assert (
            real_systemctl(
                ("show", "--value", "--property=LoadState", unit),
                environment=environment,
                deadline=time.monotonic() + 1,
            ).strip()
            == b"not-found"
        )
        process_id = int(child_pid.read_text(encoding="utf-8"))
        with pytest.raises(OSError) as error:
            os.kill(process_id, 0)
        assert error.value.errno == errno.ESRCH
    finally:
        _cleanup_exact_test_unit(
            runtime_process,
            unit,
            environment=environment,
            systemctl=real_systemctl,
        )


def test_runtime_spawn_helper_has_a_compiled_glibc_header_contract() -> None:
    from inspect import getsource

    import the_hive.runtime_process as runtime_process

    helper = Path(runtime_process.__file__).with_name("runtime_spawn_helper.c")
    helper_source = helper.read_text(encoding="utf-8")
    runner_source = Path(runtime_process.__file__).read_text(encoding="utf-8")

    assert "#include <spawn.h>" in helper_source
    assert "__GLIBC_PREREQ(2, 39)" in helper_source
    assert "POSIX_SPAWN_SETSID" in helper_source
    assert "pidfd_spawnp" in helper_source
    assert "_SPAWN_BUFFER_BYTES" not in runner_source
    for spawn_path in (
        runtime_process._NativeSpawnHelper,
        runtime_process._load_runtime_spawn_helper,
        runtime_process._spawn_with_pidfd,
        runtime_process._owned_native_entry,
        runtime_process._producer_native_entry,
    ):
        assert "create_string_buffer" not in getsource(spawn_path)


def test_default_runtime_image_loads_its_manifest_bound_native_helper(
    runtime_image,
) -> None:
    import the_hive.runtime_process as runtime_process

    helper = runtime_process._load_runtime_spawn_helper(runtime_image)

    assert callable(helper.spawn)
    assert runtime_image.spawn_helper.name == "_runtime_spawn_helper.so"
    assert len(runtime_image.spawn_helper_digest) == 64


@requires_user_systemd
def test_bounded_runner_uses_an_explicit_minimal_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from the_hive.runtime_process import run_bounded

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    child = _script(
        tmp_path / "environment.py",
        "import json, os\n"
        "print(json.dumps({'codex': any(key.startswith('CODEX_') for key in os.environ), "
        "'pythonpath': 'PYTHONPATH' in os.environ, 'path': os.environ.get('PATH'), 'home': os.environ.get('HOME')}))\n",
    )
    monkeypatch.setenv("PATH", "/attacker/path")
    monkeypatch.setenv("PYTHONPATH", "/attacker/python")
    monkeypatch.setenv("CODEX_HOME", "/attacker/codex")
    monkeypatch.setenv("CODEX_MASTER_MCP_STATE", "/attacker/state")

    result = run_bounded([str(child)], cwd=tmp_path, home=home, timeout_seconds=1)

    assert result.returncode == 0
    assert json.loads(result.stdout) == {
        "codex": False,
        "pythonpath": False,
        "path": "/usr/bin:/bin",
        "home": str(home),
    }


def test_runtime_directory_contrasts_interactive_and_hardened_contexts_without_live_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An isolated visible runtime directory differs from a masked one."""

    import the_hive.runtime_process as runtime_process

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    synthetic_runtime_root = tmp_path / "run-user"
    synthetic_runtime_root.mkdir(mode=0o700)
    interactive_runtime_directory = synthetic_runtime_root / str(os.geteuid())
    interactive_runtime_directory.mkdir(mode=0o700)
    assert interactive_runtime_directory.stat().st_uid == os.geteuid()
    assert stat.S_IMODE(interactive_runtime_directory.stat().st_mode) == 0o700
    monkeypatch.setattr(
        runtime_process, "_RUNTIME_DIRECTORY_ROOT", synthetic_runtime_root
    )

    interactive_environment = runtime_process.minimal_environment(home=home)

    assert interactive_environment["XDG_RUNTIME_DIR"] == str(
        interactive_runtime_directory
    )

    interactive_runtime_directory.rmdir()

    with pytest.raises(runtime_process.BoundedProcessError) as hardened_error:
        runtime_process.minimal_environment(home=home)

    assert hardened_error.value.code == "command_group_unavailable"


def test_protected_home_runtime_directory_is_fixed_validated_and_not_environment_controlled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the fixed Hourly bind target can replace the canonical runtime path."""

    import the_hive.runtime_process as runtime_process

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    bound_runtime = tmp_path / "hourly-runtime"
    bound_runtime.mkdir(mode=0o700)
    foreign_runtime = tmp_path / "foreign-runtime"
    foreign_runtime.mkdir(mode=0o700)
    monkeypatch.setattr(
        runtime_process, "_PROTECTED_HOME_RUNTIME_DIRECTORY", bound_runtime
    )
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(foreign_runtime))

    environment = runtime_process.minimal_environment(
        home=home, bound_runtime_directory=bound_runtime
    )

    assert environment["XDG_RUNTIME_DIR"] == str(bound_runtime)
    with pytest.raises(runtime_process.BoundedProcessError) as arbitrary:
        runtime_process.minimal_environment(
            home=home, bound_runtime_directory=foreign_runtime
        )
    assert arbitrary.value.code == "command_group_unavailable"

    bound_runtime.rmdir()
    bound_runtime.symlink_to(foreign_runtime)
    with pytest.raises(runtime_process.BoundedProcessError) as unsafe:
        runtime_process.minimal_environment(
            home=home, bound_runtime_directory=bound_runtime
        )
    assert unsafe.value.code == "command_group_unavailable"


def test_protected_home_runtime_directory_is_the_managed_user_runtime_destination() -> (
    None
):
    """Protected probes use only the canonical UID runtime root."""

    import the_hive.runtime_process as runtime_process

    assert runtime_process._PROTECTED_HOME_RUNTIME_DIRECTORY == (
        runtime_process._RUNTIME_DIRECTORY_ROOT / str(os.geteuid())
    )
    assert str(runtime_process._PROTECTED_HOME_RUNTIME_DIRECTORY).startswith(
        "/run/user/"
    )


def test_bounded_runner_forwards_only_the_fixed_protected_home_runtime_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Hourly caller reaches the minimal environment through run_bounded."""

    import the_hive.runtime_process as runtime_process

    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    bound_runtime = tmp_path / "hourly-runtime"
    bound_runtime.mkdir(mode=0o700)
    monkeypatch.setattr(
        runtime_process, "_PROTECTED_HOME_RUNTIME_DIRECTORY", bound_runtime
    )
    captured: dict[str, object] = {}
    real_minimal_environment = runtime_process.minimal_environment

    def observe_minimal_environment(**kwargs: object) -> dict[str, str]:
        captured.update(kwargs)
        return real_minimal_environment(**kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(
        runtime_process, "minimal_environment", observe_minimal_environment
    )
    monkeypatch.setattr(
        runtime_process,
        "_load_runtime_spawn_helper",
        lambda _layout: (_ for _ in ()).throw(
            runtime_process.BoundedProcessError("command_group_unavailable")
        ),
    )

    with pytest.raises(runtime_process.BoundedProcessError):
        runtime_process.run_bounded(
            ["/bin/true"],
            cwd=tmp_path,
            home=home,
            timeout_seconds=1,
            runtime_layout=object(),  # type: ignore[arg-type]
            bound_runtime_directory=bound_runtime,
        )

    assert captured == {
        "home": home,
        "bound_runtime_directory": bound_runtime,
    }


def test_bounded_runner_names_the_fixed_runtime_directory_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The hardened-path preflight reports a code, never an exception detail."""

    import the_hive.runtime_process as runtime_process

    def unavailable(**_kwargs: object) -> dict[str, str]:
        raise runtime_process.BoundedProcessError("command_group_unavailable")

    monkeypatch.setattr(runtime_process, "minimal_environment", unavailable)

    with pytest.raises(runtime_process.BoundedProcessError) as failure:
        runtime_process.run_bounded(
            ["/bin/true"],
            cwd=tmp_path,
            home=tmp_path,
            timeout_seconds=1,
            runtime_layout=object(),  # type: ignore[arg-type]
        )

    assert failure.value.code == "command_runtime_directory_unavailable"

    with pytest.raises(runtime_process.BoundedProcessError) as invalid_stage:
        with runtime_process._preexec_stage("untrusted-stage-detail"):
            pass
    assert invalid_stage.value.code == "command_group_unavailable"


@pytest.mark.parametrize("stream", ("stdout", "stderr"))
@requires_user_systemd
def test_bounded_runner_rejects_each_output_overflow(
    tmp_path: Path, stream: str
) -> None:
    from the_hive.runtime_process import BoundedProcessError, run_bounded

    child = _script(
        tmp_path / f"overflow-{stream}.py",
        f"import sys\nsys.{stream}.write('x' * 4096)\nsys.{stream}.flush()\n",
    )

    with pytest.raises(BoundedProcessError, match=f"command_{stream}_limit"):
        run_bounded(
            [str(child)],
            cwd=tmp_path,
            home=tmp_path,
            timeout_seconds=2,
            stdout_limit=128,
            stderr_limit=128,
        )


@requires_user_systemd
def test_bounded_runner_times_out_and_terminates_the_whole_cgroup(
    tmp_path: Path,
) -> None:
    from the_hive.runtime_process import BoundedProcessError, run_bounded

    child_pid = tmp_path / "child.pid"
    child = _script(
        tmp_path / "timeout.py",
        "import subprocess, sys, time\n"
        "child = subprocess.Popen(['/usr/bin/python3', '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(child_pid)!r}, 'w', encoding='utf-8').write(str(child.pid))\n"
        "time.sleep(60)\n",
    )

    with pytest.raises(BoundedProcessError, match="command_timeout"):
        run_bounded([str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=1)

    deadline = time.monotonic() + 2
    while not child_pid.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert child_pid.exists()
    process_id = int(child_pid.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            os.kill(process_id, 0)
        except OSError as exc:
            assert exc.errno == errno.ESRCH
            break
        time.sleep(0.02)
    else:
        pytest.fail("descendant process survived bounded-runner termination")


@requires_user_systemd
def test_bounded_runner_terminates_a_setsid_descendant_after_leader_exit(
    tmp_path: Path,
) -> None:
    from the_hive.runtime_process import run_bounded

    descendant_pid = tmp_path / "setsid-descendant.pid"
    ready = tmp_path / "setsid-descendant.ready"
    cgroup_marker = tmp_path / "setsid-descendant.cgroup"
    descendant = (
        "import os, time\n"
        "os.setsid()\n"
        f"open({str(descendant_pid)!r}, 'w', encoding='utf-8').write(str(os.getpid()))\n"
        "cgroup = next(line.split('::', 1)[1].strip() for line in open('/proc/self/cgroup', encoding='utf-8') if line.startswith('0::'))\n"
        f"open({str(cgroup_marker)!r}, 'w', encoding='utf-8').write(cgroup)\n"
        f"open({str(ready)!r}, 'wb').write(b'ready')\n"
        "os.write(int(os.environ['READY_FD']), b'ready')\n"
        "time.sleep(60)\n"
    )
    parent = _script(
        tmp_path / "setsid-leader-exit.py",
        "import os, subprocess, sys\n"
        + "reader, writer = os.pipe()\n"
        + f"subprocess.Popen(['/usr/bin/python3', '-c', {descendant!r}], pass_fds=(writer,), env={{**os.environ, 'READY_FD': str(writer)}})\n"
        + "os.close(writer)\n"
        + "assert os.read(reader, 5) == b'ready'\n"
        + "sys.exit(0)\n",
    )

    try:
        result = run_bounded(
            [str(parent)], cwd=tmp_path, home=tmp_path, timeout_seconds=0.5
        )
        assert result.returncode in {0, 1}
        assert ready.read_bytes() == b"ready"
        _wait_until_process_is_not_live(int(descendant_pid.read_text(encoding="utf-8")))
        relative = cgroup_marker.read_text(encoding="utf-8").strip().lstrip("/")
        assert not (Path("/sys/fs/cgroup") / relative).exists()
    finally:
        if descendant_pid.exists():
            with contextlib.suppress(OSError):
                os.kill(int(descendant_pid.read_text(encoding="utf-8")), signal.SIGKILL)


@pytest.mark.parametrize(
    ("mode", "failure_code"),
    (
        ("success", None),
        ("timeout", "command_timeout"),
        ("stdout", "command_stdout_limit"),
        ("stderr", "command_stderr_limit"),
    ),
)
@requires_user_systemd
def test_bounded_runner_removes_the_actual_cgroup_after_every_outcome(
    tmp_path: Path, mode: str, failure_code: str | None
) -> None:
    import the_hive.runtime_process as runtime_process
    from the_hive.runtime_process import BoundedProcessError, run_bounded

    cgroup_marker = tmp_path / f"{mode}.cgroup"
    body = (
        "from pathlib import Path\n"
        "import sys, time\n"
        "cgroup = next(line.split('::', 1)[1].strip() for line in open('/proc/self/cgroup', encoding='utf-8') if line.startswith('0::'))\n"
        f"Path({str(cgroup_marker)!r}).write_text(cgroup, encoding='utf-8')\n"
    )
    if mode == "success":
        body += "print('ok')\n"
    elif mode == "timeout":
        body += "time.sleep(60)\n"
    else:
        body += f"sys.{mode}.write('x' * 4096)\nsys.{mode}.flush()\ntime.sleep(60)\n"
    child = _script(tmp_path / f"cgroup-{mode}.py", body)

    if failure_code is None:
        result = run_bounded(
            [str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=1
        )
        assert result.returncode == 0
    else:
        with pytest.raises(BoundedProcessError, match=failure_code):
            run_bounded(
                [str(child)],
                cwd=tmp_path,
                home=tmp_path,
                timeout_seconds=0.5,
                stdout_limit=128,
                stderr_limit=128,
            )

    relative = cgroup_marker.read_text(encoding="utf-8").strip().lstrip("/")
    assert not (Path("/sys/fs/cgroup") / relative).exists()
    unit = Path(relative).name
    assert (
        runtime_process._systemctl(
            ("show", "--value", "--property=LoadState", unit),
            environment=runtime_process.minimal_environment(home=tmp_path),
            deadline=time.monotonic() + 1,
        ).strip()
        == b"not-found"
    )


@requires_user_systemd
def test_bounded_runner_times_out_while_a_child_does_not_read_64k_stdin(
    tmp_path: Path,
) -> None:
    from the_hive.runtime_process import BoundedProcessError, run_bounded

    child = _script(
        tmp_path / "does-not-read-stdin.py",
        "import time\ntime.sleep(3)\n",
    )
    started = time.monotonic()

    with pytest.raises(BoundedProcessError, match="command_timeout"):
        run_bounded(
            [str(child)],
            cwd=tmp_path,
            home=tmp_path,
            timeout_seconds=0.1,
            input_data=b"x" * (64 * 1024),
        )

    assert time.monotonic() - started < 1


def test_bounded_runner_rejects_a_nul_cwd_without_starting_a_child(
    tmp_path: Path,
) -> None:
    from the_hive.runtime_process import BoundedProcessError, run_bounded

    marker = tmp_path / "started"
    child = _script(
        tmp_path / "must-not-run-with-nul-cwd.py",
        f"open({str(marker)!r}, 'w', encoding='utf-8').write('started')\n",
    )
    nul_cwd = Path(os.fspath(tmp_path) + "\x00suffix")

    with pytest.raises(BoundedProcessError, match="command_arguments_invalid"):
        run_bounded([str(child)], cwd=nul_cwd, home=tmp_path, timeout_seconds=1)

    assert not marker.exists()


def test_bounded_runner_fails_before_opening_fds_when_native_spawn_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import the_hive.runtime_process as runtime_process

    marker = tmp_path / "started"
    child = _script(
        tmp_path / "must-not-run-without-native-spawn.py",
        f"open({str(marker)!r}, 'w', encoding='utf-8').write('started')\n",
    )
    descriptors_before = len(list(Path("/proc/self/fd").iterdir()))

    def unavailable(*_args: object, **_kwargs: object) -> object:
        raise runtime_process.BoundedProcessError("command_group_unavailable")

    monkeypatch.setattr(
        runtime_process, "_load_runtime_spawn_helper", unavailable, raising=False
    )

    with pytest.raises(runtime_process.BoundedProcessError) as failure:
        runtime_process.run_bounded(
            [str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=1
        )

    assert failure.value.code == "command_spawn_helper_unavailable"
    assert not marker.exists()
    assert len(list(Path("/proc/self/fd").iterdir())) == descriptors_before


def test_bounded_runner_names_native_spawn_and_cgroup_bind_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime_image
) -> None:
    """Pre-exec failures retain only their fixed stage classification."""

    import the_hive.runtime_process as runtime_process

    monkeypatch.setattr(
        runtime_process, "_verify_runner_capability", lambda **_kwargs: None
    )

    def unavailable(*_args: object, **_kwargs: object) -> object:
        raise runtime_process.BoundedProcessError("command_group_unavailable")

    def spawn_unavailable(arguments, **_kwargs):
        assert arguments[:3] == ("/usr/bin/systemd-run", "--user", "--no-ask-password")
        return unavailable()

    monkeypatch.setattr(runtime_process, "_spawn_with_pidfd", spawn_unavailable)
    with pytest.raises(runtime_process.BoundedProcessError) as native_failure:
        runtime_process.run_bounded(
            ["/bin/true"],
            cwd=tmp_path,
            home=tmp_path,
            timeout_seconds=1,
            runtime_layout=runtime_image,
        )
    assert native_failure.value.code == "command_native_spawn_unavailable"

    process = runtime_process._SpawnedProcess("fixed.service", -1, -1, -1, -1)
    monkeypatch.setattr(
        runtime_process,
        "_spawn_with_pidfd",
        lambda *_args, **_kwargs: process,
    )
    monkeypatch.setattr(runtime_process, "_bind_cgroup", unavailable)
    monkeypatch.setattr(runtime_process, "_reap_process", lambda *_args: None)
    with pytest.raises(runtime_process.BoundedProcessError) as cgroup_failure:
        runtime_process.run_bounded(
            ["/bin/true"],
            cwd=tmp_path,
            home=tmp_path,
            timeout_seconds=1,
            runtime_layout=runtime_image,
        )
    assert cgroup_failure.value.code == "command_cgroup_bind_unavailable"

    def arguments_invalid(*_args: object, **_kwargs: object) -> object:
        raise runtime_process.BoundedProcessError("command_arguments_invalid")

    monkeypatch.setattr(runtime_process, "_spawn_with_pidfd", arguments_invalid)
    with pytest.raises(runtime_process.BoundedProcessError) as preserved_failure:
        runtime_process.run_bounded(
            ["/bin/true"],
            cwd=tmp_path,
            home=tmp_path,
            timeout_seconds=1,
            runtime_layout=runtime_image,
        )
    assert preserved_failure.value.code == "command_arguments_invalid"


@requires_user_systemd
def test_bounded_runner_handles_partial_stdin_and_epipe(
    tmp_path: Path,
) -> None:
    from the_hive.runtime_process import run_bounded

    child = _script(
        tmp_path / "read-one-byte.py",
        "import os\nos.read(0, 1)\nprint('read-one-byte')\n",
    )

    result = run_bounded(
        [str(child)],
        cwd=tmp_path,
        home=tmp_path,
        timeout_seconds=1,
        input_data=b"x" * (64 * 1024),
    )

    assert result.returncode == 0
    assert result.stdout == "read-one-byte\n"


@requires_user_systemd
def test_bounded_runner_delivers_all_64k_stdin_within_the_shared_deadline(
    tmp_path: Path,
) -> None:
    from the_hive.runtime_process import run_bounded

    child = _script(
        tmp_path / "read-all-stdin.py",
        "import sys\ndata = sys.stdin.buffer.read()\nprint(len(data))\n",
    )

    result = run_bounded(
        [str(child)],
        cwd=tmp_path,
        home=tmp_path,
        timeout_seconds=1,
        input_data=b"x" * (64 * 1024),
    )

    assert result.returncode == 0
    assert result.stdout == "65536\n"


def _wait_until_process_is_not_live(process_id: int) -> None:
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            os.kill(process_id, 0)
        except OSError as exc:
            assert exc.errno == errno.ESRCH
            return
        try:
            state = (
                (Path("/proc") / str(process_id) / "stat")
                .read_text(encoding="utf-8")
                .split(") ", 1)[1][0]
            )
        except (FileNotFoundError, IndexError):
            return
        if state == "Z":
            pytest.fail(
                "descendant process remained as a zombie after bounded-runner return"
            )
        time.sleep(0.02)
    pytest.fail("descendant process survived bounded-runner termination")


@pytest.mark.parametrize("attempt", range(3))
@requires_user_systemd
def test_bounded_runner_repeatedly_reaps_descendants_after_leader_exit(
    tmp_path: Path, attempt: int
) -> None:
    from the_hive.runtime_process import run_bounded

    descendant_pid = tmp_path / f"repeated-descendant-{attempt}.pid"
    descendant = (
        "import os, time\n"
        f"open({str(descendant_pid)!r}, 'w', encoding='utf-8').write(str(os.getpid()))\n"
        "os.write(int(os.environ['READY_FD']), b'ready')\n"
        "time.sleep(60)\n"
    )
    parent = _script(
        tmp_path / f"leader-exit-{attempt}.py",
        "import os, subprocess, sys\n"
        "reader, writer = os.pipe()\n"
        + f"subprocess.Popen(['/usr/bin/python3', '-c', {descendant!r}], pass_fds=(writer,), env={{**os.environ, 'READY_FD': str(writer)}})\n"
        + "os.close(writer)\n"
        + "assert os.read(reader, 5) == b'ready'\n"
        "sys.exit(0)\n",
    )

    try:
        result = run_bounded(
            [str(parent)], cwd=tmp_path, home=tmp_path, timeout_seconds=1
        )
        assert result.returncode in {0, 1}
        _wait_until_process_is_not_live(int(descendant_pid.read_text(encoding="utf-8")))
    finally:
        if descendant_pid.exists():
            with contextlib.suppress(OSError):
                os.kill(int(descendant_pid.read_text(encoding="utf-8")), signal.SIGKILL)


def test_bounded_runner_fails_before_execution_when_cgroup_capability_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import the_hive.runtime_process as runtime_process

    marker = tmp_path / "started"
    child = _script(
        tmp_path / "must-not-run.py",
        f"open({str(marker)!r}, 'w', encoding='utf-8').write('started')\n",
    )
    descriptors_before = len(list(Path("/proc/self/fd").iterdir()))

    def unavailable(*_args: object, **_kwargs: object) -> bytes:
        raise runtime_process.BoundedProcessError("command_group_unavailable")

    monkeypatch.setattr(runtime_process, "_systemctl", unavailable)

    with pytest.raises(runtime_process.BoundedProcessError) as failure:
        runtime_process.run_bounded(
            [str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=1
        )

    assert failure.value.code == "command_manager_preflight_unavailable"
    assert not marker.exists()
    assert len(list(Path("/proc/self/fd").iterdir())) == descriptors_before


def test_bounded_runner_fails_before_execution_when_pidfd_primitive_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import the_hive.runtime_process as runtime_process

    marker = tmp_path / "started"
    child = _script(
        tmp_path / "must-not-run-without-pidfd.py",
        f"open({str(marker)!r}, 'w', encoding='utf-8').write('started')\n",
    )

    monkeypatch.delattr(runtime_process.os, "P_PIDFD", raising=False)

    with pytest.raises(runtime_process.BoundedProcessError) as failure:
        runtime_process.run_bounded(
            [str(child)], cwd=tmp_path, home=tmp_path, timeout_seconds=1
        )

    assert failure.value.code == "command_cgroup_preflight_unavailable"
    assert not marker.exists()


def test_bound_helper_path_swap_never_loads_the_replacement_constructor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runtime_image
) -> None:
    import shutil
    import subprocess

    import the_hive.runtime_process as runtime_process
    from the_hive.runtime_layout import RuntimeLayout

    image = tmp_path / "swappable-image"
    shutil.copytree(runtime_image.root, image)
    layout = RuntimeLayout.from_runtime_root(image)
    sentinel = tmp_path / "helper-constructor-ran"
    replacement_source = tmp_path / "replacement.c"
    replacement = tmp_path / "replacement.so"
    replacement_source.write_text(
        "#include <fcntl.h>\n"
        "#include <unistd.h>\n"
        "__attribute__((constructor)) static void mark(void) {\n"
        f"  int fd = open({json.dumps(str(sentinel))}, O_WRONLY | O_CREAT, 0600);\n"
        "  if (fd >= 0) close(fd);\n"
        "}\n",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [
            "/usr/bin/cc",
            "-shared",
            "-fPIC",
            "-o",
            str(replacement),
            str(replacement_source),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    validate = runtime_process.validate_runtime_metadata

    def validate_then_swap(value: RuntimeLayout) -> None:
        validate(value)
        os.replace(replacement, value.spawn_helper)

    monkeypatch.setattr(
        runtime_process, "validate_runtime_metadata", validate_then_swap
    )

    with pytest.raises(
        runtime_process.BoundedProcessError, match="command_group_unavailable"
    ):
        runtime_process._load_runtime_spawn_helper(layout)

    assert not sentinel.exists()


def test_bounded_runner_never_treats_a_lost_child_status_as_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import the_hive.runtime_process as runtime_process

    process = SimpleNamespace(returncode=None, pidfd=17)

    def child_already_reaped(*_args: object, **_kwargs: object) -> None:
        raise ChildProcessError

    monkeypatch.setattr(runtime_process.os, "waitid", child_already_reaped)

    with pytest.raises(
        runtime_process.BoundedProcessError, match="command_unavailable"
    ):
        runtime_process._wait_for_process(process, 0)


def test_reap_process_suppresses_a_lost_child_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import the_hive.runtime_process as runtime_process

    process = SimpleNamespace(pidfd=17)
    waits = 0
    signals: list[tuple[int, signal.Signals]] = []

    def child_already_reaped(*_args: object, **_kwargs: object) -> None:
        nonlocal waits
        waits += 1
        raise runtime_process.BoundedProcessError("command_unavailable")

    def record_signal(pidfd: int, sig: signal.Signals) -> None:
        signals.append((pidfd, sig))

    monkeypatch.setattr(runtime_process, "_wait_for_process", child_already_reaped)
    monkeypatch.setattr(runtime_process.signal, "pidfd_send_signal", record_signal)

    runtime_process._reap_process(process, time.monotonic() + 0.1)

    assert waits == 2
    assert signals == [(17, signal.SIGKILL)]
