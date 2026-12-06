"""Return native execution inputs through the synchronous server dispatcher.

The wake pipe only carries completion notifications. It issues no context and
cannot transfer ownership: callbacks execute on the thread that registered them.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import os
from queue import Empty, SimpleQueue
import select
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from the_hive.native_owner_witness import NativeLaunchRegistrar


_OWNER = ContextVar("native-owner-dispatch", default=None)


class NativeOwnerDispatch:
    def __init__(self, *, registrar: NativeLaunchRegistrar | None = None):
        if registrar is not None:
            from the_hive.native_owner_witness import NativeLaunchRegistrar

            if type(registrar) is not NativeLaunchRegistrar:
                raise RuntimeError("native_witness_registration_invalid")
        self.registrar = registrar
        self.pid = os.getpid()
        self.thread = threading.current_thread()
        self.reader, self.writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._wake_lock = threading.Lock()
        self._wake_closed = False
        self.pending = {}
        self.completed = SimpleQueue()
        self.failures = []
        self.inputs = {}

    def check_owner(self):
        if self.pid != os.getpid() or self.thread is not threading.current_thread():
            raise RuntimeError("native_return_dispatch_owner_mismatch")

    def confirm_native_launch(self, original: object) -> None:
        self.check_owner()
        if self.registrar is None:
            raise RuntimeError("native_witness_registration_unavailable")
        self.registrar.confirm(original)

    def register(self, callback):
        self.check_owner()
        key = object()
        self.pending[key] = callback
        notification_guard = threading.Lock()
        notified = False

        def finished():
            nonlocal notified
            with notification_guard:
                if notified:
                    return
                notified = True
                with self._wake_lock:
                    if self._wake_closed:
                        raise RuntimeError("native_return_dispatch_closed")
                    self.completed.put(key)
                    try:
                        os.write(self.writer, b"\0")
                    except BlockingIOError:
                        pass  # Already-readable pipe; the queue is authoritative.

        return finished

    def drain(self):
        self.check_owner()
        while True:
            try:
                if not os.read(self.reader, 4096):
                    break
            except BlockingIOError:
                break
        while True:
            try:
                key = self.completed.get_nowait()
            except Empty:
                break
            callback = self.pending.pop(key, None)
            if callback is not None:
                try:
                    callback()
                except BaseException as error:
                    # Keep the callback and its held inputs as failure evidence.
                    self.failures.append((callback, error))

    def wait(self, descriptor=None):
        self.check_owner()
        while True:
            self.drain()
            if descriptor is None and not self.pending:
                return
            ready, _, _ = select.select(
                [self.reader] if descriptor is None else [self.reader, descriptor], [], [])
            if self.reader in ready:
                self.drain()
            if descriptor is not None and descriptor in ready:
                return

    def input(self, stream):
        self.check_owner()
        self.drain()
        try:
            descriptor = stream.fileno()
        except (AttributeError, OSError, ValueError):
            return stream  # In-memory protocol fixtures have no blocking FD.
        if descriptor not in self.inputs:
            self.inputs[descriptor] = _OwnerInput(self, descriptor)
        return self.inputs[descriptor]

    def close(self):
        self.check_owner()
        # EOF, errors and cancellation do not abandon the original owner. A
        # second interruption also cannot turn a live family into an ended one.
        interruption = None
        try:
            while self.pending:
                try:
                    self.wait()
                except (KeyboardInterrupt, SystemExit) as error:
                    interruption = error
            self.drain()
        finally:
            # drain() may already have consumed the queue entry before the
            # worker's wake write. Retire both descriptors only after it ends.
            with self._wake_lock:
                self._wake_closed = True
                os.close(self.reader)
                os.close(self.writer)
        if self.failures:
            raise RuntimeError("native_owner_return_failed") from self.failures[0][1]
        if interruption is not None:
            raise interruption


class _OwnerInput:
    """Bounded buffering so partial RPC frames still service owner returns."""
    def __init__(self, owner, descriptor):
        self.owner, self.descriptor = owner, descriptor
        self.buffer = bytearray()
        self.eof = False

    def _fill(self, size):
        self.owner.wait(self.descriptor)
        chunk = os.read(self.descriptor, min(size, 65536))
        self.buffer.extend(chunk)
        self.eof = not chunk

    def readline(self, limit):
        while not self.eof and len(self.buffer) < limit and b"\n" not in self.buffer:
            self._fill(limit - len(self.buffer))
        newline = self.buffer.find(b"\n")
        size = min(limit, len(self.buffer) if newline < 0 else newline + 1)
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result

    def read(self, size):
        while not self.eof and len(self.buffer) < size:
            self._fill(size - len(self.buffer))
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result


def current_native_owner():
    owner = _OWNER.get()
    if owner is None:
        raise RuntimeError("native_return_dispatch_unavailable")
    owner.check_owner()
    return owner


def owner_input(stream):
    owner = _OWNER.get()
    return stream if owner is None else owner.input(stream)


@contextmanager
def native_owner_scope(*, registrar: NativeLaunchRegistrar | None = None):
    owner = _OWNER.get()
    if owner is not None:
        owner.check_owner()
        if registrar is not None and registrar is not owner.registrar:
            raise RuntimeError("native_witness_registration_rebound")
        yield owner
        return
    owner = NativeOwnerDispatch(registrar=registrar)
    token = _OWNER.set(owner)
    try:
        yield owner
    finally:
        try:
            owner.close()
        finally:
            _OWNER.reset(token)
