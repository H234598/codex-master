"""Read-only process observations for local Hive consumers on protected MCP ingress."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
import json
from pathlib import Path
import time
from typing import TYPE_CHECKING, Any

from the_hive.native_mcp_relay import open_root_mcp_stream
from the_hive.native_original import NativeBindingError

if TYPE_CHECKING:
    from the_hive.native_owner_witness import NativeLaunchRegistrar


NATIVE_OBSERVATION_METHOD = "hive/native-observe"
_MAX_HOME_BYTES = 4096
_MAX_RESPONSE_BYTES = 512
_REQUEST_TIMEOUT = 5


def _pid(value: object) -> bool:
    return type(value) is int and 0 < value < 2**31


def _observe(params: object, registrar: NativeLaunchRegistrar) -> bool | None:
    if not isinstance(params, dict) or set(params) not in (
        {"pid", "home"}, {"pid", "home", "pane_pid"},
    ):
        raise ValueError
    pid, raw_home = params["pid"], params["home"]
    if (not _pid(pid) or type(raw_home) is not str or len(raw_home) > _MAX_HOME_BYTES
            or not raw_home.isprintable()):
        raise ValueError
    home = Path(raw_home)
    if not home.is_absolute() or home.as_posix() != raw_home or ".." in home.parts:
        raise ValueError
    if "pane_pid" not in params:
        return registrar.observe_codex_home(pid, home)
    if not _pid(params["pane_pid"]):
        raise ValueError
    return registrar.observe_codex_pane(pid, params["pane_pid"], home)


def serve_observation_stream(
    first: dict[str, Any], *, registrar: NativeLaunchRegistrar,
    revalidate: Callable[[], None], read: Callable[[], dict[str, Any] | None],
    write: Callable[[dict[str, Any]], None],
) -> int:
    """Keep the original pinned caller on one read-only connection."""
    message = first
    while message is not None:
        if (not isinstance(message, dict) or set(message) != {"jsonrpc", "id", "method", "params"}
                or message["jsonrpc"] != "2.0" or type(message["id"]) is not int
                or message["id"] != 1 or message["method"] != NATIVE_OBSERVATION_METHOD):
            return 1
        try:
            revalidate()
            result = _observe(message["params"], registrar)
            revalidate()
            write({"jsonrpc": "2.0", "id": 1, "result": result})
            message = read()
        except (RuntimeError, OSError, ValueError):
            return 1
    return 0


class LocalNativeObserver:
    def __init__(self, resources: ExitStack, timeout: float) -> None:
        self._resources = resources
        self._deadline = time.monotonic() + timeout
        self._connection = None
        self._unavailable = False

    def observe_codex_home(self, pid: int, home: Path) -> bool | None:
        return self._request({"pid": pid, "home": str(home)})

    def observe_codex_pane(self, original_pid: int, pane_pid: int, home: Path) -> bool:
        return self._request({"pid": original_pid, "home": str(home), "pane_pid": pane_pid}) is True

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        return min(remaining, _REQUEST_TIMEOUT)

    def _read_response(self, connection) -> object:
        frame = bytearray()
        while not frame.endswith(b"\n"):
            connection.settimeout(self._remaining())
            chunk = connection.recv(_MAX_RESPONSE_BYTES + 1 - len(frame))
            if not chunk or len(frame) + len(chunk) > _MAX_RESPONSE_BYTES:
                raise ValueError
            frame.extend(chunk)
        self._remaining()
        return json.loads(frame)

    def _request(self, params: dict[str, Any]) -> bool | None:
        if self._unavailable:
            return None
        try:
            if self._connection is None:
                self._connection = self._resources.enter_context(open_root_mcp_stream(timeout=self._remaining()))
            request = {
                "jsonrpc": "2.0", "id": 1, "method": NATIVE_OBSERVATION_METHOD, "params": params,
            }
            self._connection.settimeout(self._remaining())
            self._connection.sendall(json.dumps(request, separators=(",", ":")).encode("ascii") + b"\n")
            response = self._read_response(self._connection)
            if (not isinstance(response, dict) or set(response) != {"jsonrpc", "id", "result"}
                    or response["jsonrpc"] != "2.0" or type(response["id"]) is not int
                    or response["id"] != 1):
                raise ValueError
            result = response["result"]
            if result is not None and type(result) is not bool:
                raise ValueError
            return result
        except (NativeBindingError, OSError, ValueError):
            self._unavailable = True
            self._resources.close()
            return None


_LOCAL_OBSERVER: ContextVar[LocalNativeObserver | None] = ContextVar("hive-local-native-observer", default=None)


def current_local_native_observer() -> LocalNativeObserver | None:
    return _LOCAL_OBSERVER.get()


@contextmanager
def local_native_observation(timeout: float = _REQUEST_TIMEOUT) -> Iterator[None]:
    with ExitStack() as resources:
        token = _LOCAL_OBSERVER.set(LocalNativeObserver(resources, timeout))
        try:
            yield
        finally:
            _LOCAL_OBSERVER.reset(token)
