"""Live transports for ProjectProducer; no independent admission or state.

The non-daemon thread owns the existing native lifecycle until positive end or
an explicit retained HOLD. A wait timeout never means process completion.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import math
import os
from pathlib import Path
import stat
import struct
import termios
import threading
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.headless_write_scope import ScopeResult
    from the_hive.hive.repositories import StorageAccess, StorageLocation
    from the_hive.runtime_process import ProjectProducer, BoundedProcessResult


class ProducerDirectory:
    """Owned child of an original registry StorageLocation, never a root selector."""
    def __init__(self, anchor: StorageLocation, path: Path, fd: int) -> None:
        from the_hive.runtime_process import _producer_unique_mount_id, _producer_require_disk
        self.anchor, self.canonical_path, self._fd = anchor, path, fd
        self.identity = (os.fstat(fd).st_dev, os.fstat(fd).st_ino)
        self.mount = _producer_unique_mount_id(fd)
        _producer_require_disk(fd)
        self.revalidate()

    @classmethod
    def from_location(cls, location: StorageLocation) -> ProducerDirectory:
        if location.relative_parts:
            raise ValueError("producer directory must already exist")
        fd = os.dup(location.dir_fd)
        try:
            return cls(location, location.canonical_path, fd)
        except BaseException:
            os.close(fd)
            raise

    @classmethod
    def cache(cls, access: StorageAccess, producer_id: str) -> ProducerDirectory:
        location = access.location("cache")
        fd = os.dup(location.dir_fd)
        try:
            for part in location.relative_parts:
                access.revalidate()
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = child
            anchor = access.location("cache")
            root = cls.from_location(anchor)
            try:
                return root.child("producer-" + producer_id)
            finally:
                root.close()
        finally:
            os.close(fd)

    @property
    def dir_fd(self) -> int:
        self.revalidate()
        return self._fd

    def revalidate(self) -> None:
        from the_hive.runtime_process import _producer_unique_mount_id, _producer_require_disk, BoundedProcessError
        self.anchor.revalidate()
        if self._fd < 0:
            raise BoundedProcessError("producer_directory_closed")
        held, named = os.fstat(self._fd), self.canonical_path.lstat()
        if ((held.st_dev, held.st_ino) != self.identity or (named.st_dev, named.st_ino) != self.identity
            or not stat.S_ISDIR(held.st_mode) or held.st_uid != os.geteuid() or stat.S_IMODE(held.st_mode) != 0o700
            or _producer_unique_mount_id(self._fd) != self.mount):
            raise BoundedProcessError("producer_directory_changed")
        _producer_require_disk(self._fd)

    def child(self, name: str) -> ProducerDirectory:
        import re
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,95}", name) is None:
            raise ValueError("invalid producer child name")
        self.revalidate()
        os.mkdir(name, 0o700, dir_fd=self._fd)
        os.fsync(self._fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._fd)
        try:
            return ProducerDirectory(self.anchor, self.canonical_path / name, fd)
        except BaseException:
            os.close(fd)
            raise

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


@dataclass(frozen=True)
class ProducerStatus:
    producer_id: str
    phase: str
    holder_pid: int | None
    transport: str
    returncode: int | None
    complete: bool
    failure: str | None
    artifacts: Path


class ProducerHandle:
    """One real native family. Never reconstruct this from a PID or a marker."""
    def __init__(self, owner: ProjectProducer, *, transport: str, rows: int, columns: int) -> None:
        if transport not in {"pipes", "pty"} or any(type(v) is not int or not 1 <= v <= 65535 for v in (rows, columns)):
            raise ValueError("invalid producer transport")
        self.owner, self.transport, self.rows, self.columns = owner, transport, rows, columns
        self._pid = os.getpid()
        self._condition = threading.Condition()
        self._wake_read, self._wake_write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self._input = bytearray()
        self._input_closed = False
        self._commands: list[bytes] = []
        self._streams = {"stdout": bytearray(), "stderr": bytearray()}
        self._started = self._done = False
        self._start_abandoned = False
        self._error: BaseException | None = None
        self._result: BoundedProcessResult | None = None
        self._thread: threading.Thread | None = None
        self._cancel_requested = False
        self._input_hash = hashlib.sha256()
        self._input_count = 0
        self._outstanding = 0
        self._execution_borrow = None

    def _check(self) -> None:
        if os.getpid() != self._pid:
            raise RuntimeError("producer handle cannot be inherited across fork")

    def _wake(self) -> None:
        if self._wake_write >= 0:
            try:
                os.write(self._wake_write, b"w")
            except BlockingIOError:
                pass

    def write(self, data: bytes) -> int:
        self._check()
        if type(data) is not bytes:
            raise TypeError("producer input must be bytes")
        with self._condition:
            if self._done or self._input_closed:
                raise BrokenPipeError("producer input closed")
            if self._outstanding + len(data) > 1024 * 1024:
                raise BlockingIOError(errno.EAGAIN, "producer input backpressure")
            self._input.extend(data)
            self._outstanding += len(data)
            self._wake()
            return len(data)

    def close_stdin(self) -> None:
        """Pipe EOF; PTY sends the terminal's canonical VEOF, not an end proof."""
        self._check()
        with self._condition:
            if not self._input_closed and not self._done:
                if self.transport == "pty":
                    master = self.owner._fds.get("pty_master")
                    if master is None:
                        raise RuntimeError("PTY is not ready")
                    attributes = termios.tcgetattr(master)
                    if not attributes[3] & termios.ICANON:
                        raise RuntimeError("raw PTY has no stdin EOF; cancel or use application protocol")
                    self._input.extend(attributes[6][termios.VEOF])
                    self._outstanding += len(attributes[6][termios.VEOF])
                self._input_closed = True
                self._wake()

    def cancel(self, *, force: bool = False) -> None:
        """Signal only the native keeper's own PID-namespace family; wait is separate."""
        self._check()
        if type(force) is not bool:
            raise TypeError("force must be bool")
        with self._condition:
            self._cancel_locked(force=force)

    def _cancel_locked(self, *, force: bool) -> None:
        if self._done:
            return
        self._cancel_requested = True
        if not self._started:
            self._start_abandoned = True
            self._condition.notify_all()
            return
        command = b"C" if force else b"G"
        if command not in self._commands:
            self._commands.append(command)
        self._wake()

    def interrupt(self) -> None:
        if self.transport != "pty":
            raise RuntimeError("interrupt requires PTY")
        self.write(b"\x03")  # Actual line discipline; raw-mode applications consume the byte themselves.

    def resize(self, rows: int, columns: int) -> None:
        self._check()
        if any(type(v) is not int or not 1 <= v <= 65535 for v in (rows, columns)):
            raise ValueError("invalid terminal size")
        with self._condition:
            if self._done or self.transport != "pty" or "pty_master" not in self.owner._fds:
                raise RuntimeError("PTY is not active")
            fcntl.ioctl(self.owner._fds["pty_master"], termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
            self.rows, self.columns = rows, columns

    def read_output(self, channel: str = "stdout", *, offset: int = 0, limit: int = 65536) -> bytes:
        self._check()
        if channel not in self._streams or type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 1024 * 1024:
            raise ValueError("invalid output request")
        with self._condition:
            return bytes(self._streams[channel][offset:offset + limit])

    def _collect_execution(self) -> None:
        """Collect original-thread resources only after the worker left its loan."""
        with self._condition:
            loan = self._execution_borrow
            done = self._done
        if loan is None or not done or loan.collected:
            return
        if loan.thread != threading.get_ident() or loan.owner_thread is not threading.current_thread():
            raise RuntimeError("producer completion must be collected by original owner thread")
        # Do not hold the transport mutex while closing Registry/Vault/source.
        try:
            loan.collect()
        except BaseException as error:
            with self._condition:
                if self._error is None:
                    self._error = error
                elif error is not self._error:
                    self._error.add_note("producer_execution_release_failed: " + str(error))
            raise

    def status(self) -> ProducerStatus:
        self._check()
        self._collect_execution()
        with self._condition:
            return ProducerStatus(self.owner.run.producer_id, "held" if self._error else self.owner.phase,
                self.owner.pid if self.owner.pid > 0 else None, self.transport,
                self._result.returncode if self._result is not None else None,
                self._done and self._error is None and self.owner.phase == "ended",
                getattr(self._error, "code", type(self._error).__name__) if self._error else self.owner._process_failure,
                self.owner.artifacts.canonical_path)

    def wait(self, timeout_seconds: float | None = None) -> BoundedProcessResult | None:
        """None is wait-timeout only, never an exit/teardown observation."""
        self._check()
        if timeout_seconds is not None and (isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds) or timeout_seconds < 0):
            raise ValueError("invalid wait timeout")
        with self._condition:
            if not self._condition.wait_for(lambda: self._done, timeout=timeout_seconds):
                return None
        try:
            self._collect_execution()
        except BaseException:
            if self._error is None:
                raise
        with self._condition:
            if self._error is not None:
                from the_hive.runtime_process import ProducerHold
                raise ProducerHold("producer_async_held", self.owner) from self._error
            return self._result

    def write_scope_result(self) -> ScopeResult | None:
        """Original immutable attribution, only after persisted complete end.

        None means this producer never had a HeadlessWriteScope. A timeout,
        HOLD, failed persistence or missing result cannot become zero counts.
        The caller must never call the scope owner's finalize a second time.
        """
        self._check()
        self._collect_execution()
        with self._condition:
            from the_hive.runtime_process import ProducerHold
            if not self._done or self._error is not None or self.owner.phase != "ended":
                raise ProducerHold("producer_scope_result_not_complete", self.owner)
            if self.owner._write_scope is None:
                return None
            result = self.owner._scope_result
            if result is None:
                raise ProducerHold("producer_scope_result_missing", self.owner)
            return result

    def _start(self, argv: tuple[str, ...], environment: dict[str, str], *, stdin: bytes,
               timeout_seconds: float | None, stdout_limit: int, stderr_limit: int,
               startup_timeout_seconds: float) -> ProducerHandle:
        with self._condition:
            if type(stdin) is not bytes or len(stdin) + self._outstanding > 1024 * 1024:
                raise ValueError("producer initial input exceeds bounded queue")
            self._outstanding += len(stdin)
        def run() -> None:
            result = None
            error = None
            from contextlib import nullcontext
            try:
                loan = self._execution_borrow
                with (loan.run() if loan is not None else nullcontext()):
                    result = self.owner.run_process(argv, environment, stdin=stdin,
                        timeout_seconds=timeout_seconds, stdout_limit=stdout_limit, stderr_limit=stderr_limit)
                    self.owner.persist_results()
                    if not self.owner._output_complete:
                        from the_hive.runtime_process import ProducerHold
                        raise ProducerHold("producer_output_incomplete_retained", self.owner)
                    self.owner.finish()
            except BaseException as exc:
                error = exc
            finally:
                with self._condition:
                    # Detach first: close failure must not retry a reused descriptor.
                    fds = (self._wake_read, self._wake_write)
                    self._wake_read = self._wake_write = -1
                    for fd in fds:
                        if fd >= 0:
                            try:
                                os.close(fd)
                            except BaseException as close_error:
                                if error is None:
                                    error = close_error
                                else:
                                    error.add_note("producer_wake_close_failed: " + str(close_error))
                    self._result, self._error, self._done = result, error, True
                    self._condition.notify_all()
        self._thread = threading.Thread(target=run, name="producer-" + self.owner.run.producer_id, daemon=False)
        try:
            if self._execution_borrow is not None:
                self._execution_borrow.bind_worker(self._thread)
            self._thread.start()
            with self._condition:
                try:
                    ready = self._condition.wait_for(
                        lambda: self._started or self._done or self._start_abandoned,
                        timeout=startup_timeout_seconds,
                    )
                    if not ready:
                        from the_hive.runtime_process import ProducerHold
                        raise ProducerHold("producer_start_still_held", self.owner)
                except BaseException:
                    self._cancel_locked(force=True)
                    raise
            if self._done:
                try:
                    self._collect_execution()
                except BaseException:
                    if self._error is None:
                        raise
            if self._error is not None:
                from the_hive.runtime_process import ProducerHold
                raise ProducerHold("producer_async_held", self.owner) from self._error
            if self._start_abandoned:
                from the_hive.runtime_process import ProducerHold
                raise ProducerHold("producer_start_abandoned", self.owner)
            return self
        except BaseException:
            with self._condition:
                self._cancel_locked(force=True)
            if self._thread.ident is None:
                # No worker took the lease. The original owner may release it.
                try:
                    if self._execution_borrow is not None:
                        self._execution_borrow.collect()
                except BaseException:
                    pass
            raise

    def _release_exec(self, release: Callable[[], None]) -> None:
        """Commit User-Exec under the same lock as startup abandonment."""
        with self._condition:
            if self._start_abandoned or self._started or self._done:
                from the_hive.runtime_process import ProducerHold
                raise ProducerHold("producer_start_release_unavailable", self.owner)
            release()
            self._started = True
            self._condition.notify_all()

    def _take(self) -> tuple[bytes, bool, tuple[bytes, ...]]:
        with self._condition:
            data = bytes(self._input)
            self._input.clear()
            commands = tuple(self._commands)
            self._commands.clear()
            return data, self._input_closed, commands

    def _observed(self, channel: str, chunk: bytes, limit: int) -> None:
        with self._condition:
            remaining = max(0, limit - len(self._streams[channel]))
            self._streams[channel].extend(chunk[:remaining])
            self._condition.notify_all()

    def _written(self, count: int) -> None:
        with self._condition:
            self._outstanding -= count

    def _input_gone(self) -> None:
        with self._condition:
            self._input_closed = True
            self._outstanding = 0
            self._input.clear()


def consume_live(owner: ProjectProducer, stdin: bytes, deadline: int,
                 stdout_limit: int, stderr_limit: int) -> BoundedProcessResult:
    """Drain real pipes/PTY concurrently with input and cancellation requests."""
    import selectors
    from dataclasses import asdict
    from the_hive.runtime_process import ProducerHold, BoundedProcessResult, _owned_observation
    from the_hive.worktree_lifecycle import ProducerRun
    handle = owner.process_handle
    if handle is None or owner._control is None:
        raise ProducerHold("producer_async_transport_missing", owner)
    buffers = {"stdout": bytearray(), "stderr": bytearray(), "exec": bytearray()}
    limits = {"stdout": stdout_limit, "stderr": stderr_limit, "exec": 4}
    digests = {name: hashlib.sha256() for name in buffers}
    counts = dict.fromkeys(buffers, 0)
    pending = bytearray(stdin)
    input_closed = False
    status = None
    force_sent = False
    grace_deadline: int | None = None

    def force(code: str) -> None:
        nonlocal force_sent, grace_deadline
        if not force_sent:
            owner._process_failure = code
            owner._command(b"C")
            force_sent = True
            grace_deadline = time.monotonic_ns() + 120_000_000_000

    with selectors.DefaultSelector() as selector:
        for name in ("stdin", "stdout", "stderr", "exec"):
            os.set_blocking(owner._fds[name], False)
            if name != "stdin":
                selector.register(owner._fds[name], selectors.EVENT_READ, name)
        selector.register(owner._control, selectors.EVENT_READ, "control")
        selector.register(handle._wake_read, selectors.EVENT_READ, "wake")
        eof: set[str] = set()
        while status is None or len(eof) != 3:
            incoming, closed, commands = handle._take()
            pending.extend(incoming)
            input_closed |= closed
            for command in commands:
                if status is None:
                    owner._command(command)
                    owner._process_failure = "producer_cancelled"
                    if command == b"C":
                        force_sent = True
                        grace_deadline = time.monotonic_ns() + 120_000_000_000
            now = time.monotonic_ns()
            if status is None and not force_sent:
                if now >= deadline:
                    force("producer_timeout")
                else:
                    try:
                        owner._revalidate_access()
                        if not isinstance(owner.run, ProducerRun) or owner.ticket is None:
                            raise ProducerHold("producer_live_run_missing", owner)
                        owner.store.producer_use_lease(owner.run)
                        if owner._write_scope is not None:
                            assert owner._write_scope_store is not None
                            owner._write_scope_store.revalidate_running(owner._write_scope,
                                owner._write_scope.repository_root,
                                provider_generation=owner._write_scope.provider_generation)
                        scope = owner.scope_owner.revalidate_present_holder(owner.ticket, owner.pid)
                        if owner._runtime is None or asdict(scope) != owner._runtime["scope"]:
                            raise ProducerHold("producer_live_scope_changed", owner)
                        if owner._production_mounts:
                            transport = owner._runtime.get("transport")
                            if not isinstance(transport, dict) or transport.get("mounts") != owner._observe_production_mounts():
                                raise ProducerHold("producer_live_mount_changed", owner)
                    except Exception:
                        force("producer_live_authority_changed")
            if grace_deadline is not None and now >= grace_deadline:
                raise ProducerHold("producer_cancel_end_unknown", owner)
            input_fd = owner._fds.get("stdin")
            if input_fd is not None:
                registered = input_fd in selector.get_map()
                if pending and not registered:
                    selector.register(input_fd, selectors.EVENT_WRITE, "stdin")
                elif not pending and registered:
                    selector.unregister(input_fd)
                if not pending and input_closed and handle.transport == "pipes":
                    os.close(owner._fds.pop("stdin"))
            for key, _events in selector.select(0.5):
                name = key.data
                if name == "wake":
                    try:
                        while os.read(key.fd, 65536):
                            pass
                    except BlockingIOError:
                        pass
                    continue
                if name == "control":
                    status = owner._packet(3, time.monotonic_ns() + 30_000_000_000)
                    selector.unregister(key.fileobj)
                    continue
                if name == "stdin":
                    try:
                        count = os.write(key.fd, pending[:65536])
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError) as exc:
                        if isinstance(exc, OSError) and exc.errno not in {errno.EPIPE, errno.EIO}:
                            raise
                        selector.unregister(key.fd)
                        os.close(owner._fds.pop("stdin"))
                        pending.clear()
                        handle._input_gone()
                        continue
                    handle._input_hash.update(pending[:count])
                    handle._input_count += count
                    handle._written(count)
                    del pending[:count]
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    if name != "stdout" or handle.transport != "pty" or exc.errno != errno.EIO:
                        raise
                    chunk = b""  # Actual PTY slave hangup; family wait is still required.
                if chunk:
                    digests[name].update(chunk)
                    counts[name] += len(chunk)
                    available = max(0, limits[name] - len(buffers[name]))
                    buffers[name].extend(chunk[:available])
                    if name != "exec":
                        handle._observed(name, chunk, limits[name])
                    if counts[name] > limits[name]:
                        owner._output_complete = False
                        force("producer_output_limit")
                    continue
                selector.unregister(key.fd)
                os.close(owner._fds.pop(name))
                eof.add(name)
        if "stdin" in owner._fds:
            os.close(owner._fds.pop("stdin"))
    owner._sole_holder()
    if owner._mount != owner._observe_mount():
        raise ProducerHold("producer_end_mount_changed", owner)
    if buffers["exec"]:
        owner._process_failure = "producer_exec_failed"
    owner._output = {name: bytes(value) for name, value in buffers.items()}
    owner._stream_observations = {name: {"bytes": counts[name], "sha256": digests[name].hexdigest(),
        "saved_bytes": len(buffers[name])} for name in buffers}
    owner._end = _owned_observation("producer_family_wait_and_eof", {
        "runtime": owner._runtime, "wait_status": status, "streams": owner._stream_observations,
        "transport": handle.transport, "input_bytes": handle._input_count,
        "input_sha256": handle._input_hash.hexdigest(),
        "kernel_protocol": "pid_namespace_init_wait4_ECHILD", "scope": asdict(owner._sole_holder()),
    }).sha256
    owner.phase = "family_ended"
    return BoundedProcessResult(os.waitstatus_to_exitcode(status),
        owner._output["stdout"].decode("utf-8", errors="replace"),
        owner._output["stderr"].decode("utf-8", errors="replace"))
