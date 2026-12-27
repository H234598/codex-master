import io
import os
import subprocess

import pytest

from the_hive import fleet_worker_executor
from the_hive.fleet_native_codex_readback import NativeWorkerWorkspace
from the_hive.native_original import NativeBindingError


@pytest.mark.parametrize("effective_uid", [1000, 0])
def test_worker_executor_uses_verified_mount_fds_and_reaps_a_stuck_process(
    tmp_path, monkeypatch, effective_uid,
):
    source = tmp_path / "source"
    source.mkdir()
    target = source / "task.txt"
    target.touch()
    executable = tmp_path / "codex"
    executable.touch(mode=0o700)
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    project = source.stat()
    granted = target.stat()
    workspace = NativeWorkerWorkspace(
        "/run/the-hive-worker-project",
        (("/run/the-hive-worker-project/task.txt", granted.st_dev, granted.st_ino, "file"),),
        source, (project.st_dev, project.st_ino),
    )
    process_calls = []
    events = []

    class Process:
        stdin = io.BytesIO()
        stdout = io.BytesIO()

        def wait(self, *, timeout):
            events.append("wait")
            if events == ["wait"]:
                raise subprocess.TimeoutExpired("executor", timeout)

        def kill(self):
            events.append("kill")

    def popen(args, *, pass_fds, **kwargs):
        project_fd, executable_fd, scratch_fd, write_fd = pass_fds
        process_calls.append((args, project_fd, executable_fd, scratch_fd, write_fd))
        assert os.path.samestat(os.fstat(write_fd), granted)
        assert kwargs["env"] == {}
        return Process()

    monkeypatch.setattr(fleet_worker_executor.os, "geteuid", lambda: effective_uid)
    monkeypatch.setattr(fleet_worker_executor.os, "getegid", lambda: 1000)
    monkeypatch.setattr(fleet_worker_executor.os, "getgroups", lambda: [1000])
    monkeypatch.setattr(fleet_worker_executor.subprocess, "Popen", popen)
    project_fd = os.open(source, os.O_PATH | os.O_DIRECTORY)
    executable_fd = os.open(executable, os.O_PATH)
    scratch_fd = os.open(scratch, os.O_PATH | os.O_DIRECTORY)
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        if fd == scratch_fd:
            return os.stat_result((*info[:4], effective_uid, *info[5:]))
        return info

    monkeypatch.setattr(fleet_worker_executor.os, "fstat", fstat)
    try:
        lease = fleet_worker_executor.lease_worker_executor(workspace, project_fd, executable_fd, scratch_fd)
        if effective_uid == 0:
            with pytest.raises(NativeBindingError, match="native_worker_executor_inputs_unverified"), lease:
                pytest.fail("the executor ran as root")
            assert process_calls == []
            return
        with lease as process:
            [(argv, used_project, used_executable, used_scratch, write_fd)] = process_calls
            assert (used_project, used_executable, used_scratch) == (project_fd, executable_fd, scratch_fd)
            assert {"--unshare-pid", "--unshare-net", "--disable-userns", "--die-with-parent"} <= set(argv)
            writable = [argv[index + 1:index + 3] for index, value in enumerate(argv) if value == "--bind"]
            assert writable == [
                [f"/proc/self/fd/{scratch_fd}", "/tmp"],
                [f"/proc/self/fd/{write_fd}", "/run/the-hive-worker-project/task.txt"],
            ]
            with pytest.raises(OSError):
                os.fstat(write_fd)
        assert events == ["wait", "kill", "wait"]
        assert process.stdin.closed and process.stdout.closed
    finally:
        os.close(project_fd)
        os.close(executable_fd)
        os.close(scratch_fd)
