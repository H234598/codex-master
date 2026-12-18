from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
import re
from threading import current_thread
from time import monotonic_ns
from typing import TYPE_CHECKING, Protocol
from uuid import UUID

from the_hive.fleet_control_release_v2 import _SYSTEM_BUS_INTERFACE, _SYSTEM_BUS_METHOD
from the_hive.fleet_registry import _MAX_RUNTIME_PRINCIPAL_MODEL_LENGTH, is_dynamic_teamlead_sol_model

if TYPE_CHECKING:
    import dbus
    from dbus.lowlevel import MethodCallMessage
    from the_hive.queen_start_authorization import QueenStartAuthorization

_BUS_NAME = "org.the_hive.HomeBrokerControl"
_BUS_PATH = "/org/the_hive/HomeBrokerControl"
_DBUS_NAME = "org.freedesktop.DBus"
_DBUS_PATH = "/org/freedesktop/DBus"
_BUS_ID = re.compile(r"[0-9a-f]{32}")
_UNIQUE_NAME = re.compile(r":[0-9]+\.[0-9]+")
_MODEL_CHALLENGE = "model_evidence_required"
_MODEL_ACK_PREFIX = b"\x04"
_MODEL_CHALLENGE_LIMIT = 32 + 64 + _MAX_RUNTIME_PRINCIPAL_MODEL_LENGTH + 2 + len(" verify")
_REQUEST_ID = re.compile(r"(?!0{32})[0-9a-f]{32}")
_ACCOUNT_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class RegularModelChallenge:
    request_id: str
    model_id: str
    account_sha256: str
    verify_only: bool = False

    def encode(self) -> bytes:
        if (
            not _REQUEST_ID.fullmatch(self.request_id)
            or not is_dynamic_teamlead_sol_model(self.model_id)
            or not _ACCOUNT_DIGEST.fullmatch(self.account_sha256)
            or type(self.verify_only) is not bool
        ):
            raise ValueError("regular model challenge invalid")
        suffix = " verify" if self.verify_only else ""
        return f"{self.request_id} {self.model_id} {self.account_sha256}{suffix}".encode("ascii")

    @classmethod
    def decode(cls, raw: bytes) -> RegularModelChallenge:
        if not 0 < len(raw) <= _MODEL_CHALLENGE_LIMIT:
            raise ValueError("regular model challenge invalid")
        request, model, account, *mode = raw.decode("ascii").split(" ")
        if mode not in ([], ["verify"]):
            raise ValueError("regular model challenge invalid")
        result = cls(request, model, account, verify_only=bool(mode))
        result.encode()
        return result

    def answer(self, ready: bool) -> bytes:
        return _MODEL_ACK_PREFIX + self.request_id.encode("ascii") + bytes((ready is True,))


class RootControlExchangeOperations(Protocol):
    def call_start_dynamic_teamlead(self) -> tuple[object, ...]: ...


def _invalid_result() -> dict[str, int | str]:
    return {
        "schema_version": 2,
        "status": "unavailable",
        "reason_code": "dynamic_teamlead_root_control_invalid",
    }


def confirmed_thread_id(value: object) -> bool:
    if type(value) is not str or len(value) != 36:
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _decode_reply(result: object, *, include_thread_id: bool = False) -> dict[str, int | str]:
    if type(result) is not tuple or len(result) != 3:
        return _invalid_result()

    schema_version, status, reason_code = result
    if (
        type(schema_version) is not int
        or type(status) is not str
        or type(reason_code) is not str
    ):
        return _invalid_result()

    if include_thread_id and (schema_version, status) == (3, "started") and confirmed_thread_id(reason_code):
        return {
            "schema_version": 3,
            "status": "started",
            "reason_code": "none",
            "thread_id": reason_code,
        }
    if (schema_version, status, reason_code) == (2, "started", "none"):
        return {
            "schema_version": 2,
            "status": "started",
            "reason_code": "none",
        }
    if (
        schema_version,
        status,
        reason_code,
    ) == (2, "unavailable", "dynamic_teamlead_runtime_unavailable"):
        return {
            "schema_version": 2,
            "status": "unavailable",
            "reason_code": "dynamic_teamlead_runtime_unavailable",
        }
    return _invalid_result()


@dataclass(frozen=True, slots=True, init=False, eq=False, repr=False)
class SystemBusDynamicTeamleadStartControl:
    _exchange: RootControlExchangeOperations = field(
        init=False, repr=False, compare=False
    )
    _include_thread_id: bool = field(init=False, repr=False, compare=False)

    def __init__(self, exchange: RootControlExchangeOperations, *, include_thread_id: bool = False) -> None:
        object.__setattr__(self, "_exchange", exchange)
        object.__setattr__(self, "_include_thread_id", include_thread_id)

    def start_dynamic_teamlead(self) -> dict[str, int | str]:
        try:
            operation = getattr(self._exchange, "call_start_dynamic_teamlead")
            if not callable(operation):
                return _invalid_result()
            return _decode_reply(operation(), include_thread_id=self._include_thread_id)
        except BaseException:
            return _invalid_result()

    def __copy__(self) -> object:
        raise TypeError("control cannot be copied")

    def __deepcopy__(self, _memo: dict[int, object]) -> object:
        raise TypeError("control cannot be deep-copied")

    def __reduce__(self) -> object:
        raise TypeError("control cannot be serialized")

    def __reduce_ex__(self, _protocol: int) -> object:
        raise TypeError("control cannot be serialized")

    def __init_subclass__(cls, **kwargs: object) -> None:
        raise TypeError("control cannot be subclassed")

    def __repr__(self) -> str:
        return "SystemBusDynamicTeamleadStartControl(<redacted>)"

    def __str__(self) -> str:
        return "SystemBusDynamicTeamleadStartControl(<redacted>)"


class _StartControlBusExchange:
    """One bounded attempt on the gateway owner's exclusive connection."""

    def __init__(
        self,
        connection: dbus.bus.BusConnection,
        bus_id: str,
        gateway_owner: str,
        root_owner: str,
        deadline_ns: int,
    ) -> None:
        self._connection = connection
        self._bus_id = bus_id
        self._gateway_owner = gateway_owner
        self._root_owner = root_owner
        self._deadline_ns = deadline_ns
        self._thread = current_thread()
        self._used = False

    def _timeout(self) -> float:
        remaining_ns = self._deadline_ns - monotonic_ns()
        if remaining_ns <= 0:
            raise TimeoutError
        return min(remaining_ns / 1e9, 2_147_483)

    def _reply(
        self, request: MethodCallMessage, sender: str, signature: str
    ) -> tuple[object, ...]:
        from dbus.lowlevel import MESSAGE_TYPE_METHOD_RETURN

        reply = self._connection.send_message_with_reply_and_block(
            request, self._timeout()
        )
        self._timeout()
        if (
            reply.get_sender() != sender
            or reply.get_type() != MESSAGE_TYPE_METHOD_RETURN
            or reply.get_signature() != signature
            or reply.get_destination() != self._gateway_owner
            or reply.get_reply_serial() != request.get_serial()
            or request.get_serial() == 0
        ):
            raise ValueError
        args = reply.get_args_list(byte_arrays=True)
        if type(args) is not list:
            raise ValueError
        return tuple(args)

    def _verify_owners(self) -> None:
        import dbus
        from dbus.lowlevel import MethodCallMessage

        if (
            not self._connection.get_is_connected()
            or self._connection.get_unique_name() != self._gateway_owner
        ):
            raise ValueError
        for method, argument, expected in (
            ("GetId", None, self._bus_id),
            ("GetNameOwner", self._gateway_owner, self._gateway_owner),
            ("GetNameOwner", _BUS_NAME, self._root_owner),
        ):
            query = MethodCallMessage(
                destination=_DBUS_NAME,
                path=_DBUS_PATH,
                interface=_DBUS_NAME,
                method=method,
            )
            if argument is not None:
                query.append(argument, signature="s")
            values = self._reply(query, _DBUS_NAME, "s")
            if (
                len(values) != 1
                or type(values[0]) is not dbus.String
                or values[0] != expected
            ):
                raise ValueError

    def call_start_dynamic_teamlead(self) -> tuple[object, ...]:
        return self._call_start(None)

    def _call_start(
        self, scope: bytes | None, *,
        on_challenge: Callable[[RegularModelChallenge], bool] | None = None,
        request_id: str | None = None,
    ) -> tuple[object, ...]:
        import dbus

        if current_thread() is not self._thread or self._used:
            return ()
        # Consume eligibility before any daemon query. A failed or ambiguous
        # handoff cannot be retried on this gateway lease.
        self._used = True
        if (
            type(self._connection) not in (dbus.bus.BusConnection, dbus.SystemBus)
            or type(self._bus_id) is not str
            or _BUS_ID.fullmatch(self._bus_id) is None
            or type(self._deadline_ns) is not int
            or any(
                type(name) is not str
                or len(name) > 255
                or _UNIQUE_NAME.fullmatch(name) is None
                for name in (self._gateway_owner, self._root_owner)
            )
            or self._gateway_owner == self._root_owner
        ):
            return ()
        result = self._call_start_message(scope)
        if on_challenge is not None and result[:2] == (2, _MODEL_CHALLENGE):
            challenge = RegularModelChallenge.decode(result[2].encode("ascii"))
            if challenge.request_id != request_id:
                return ()
            ready = on_challenge(challenge)
            return self._call_start_message(challenge.answer(ready))
        return result

    def _call_start_message(self, scope: bytes | None) -> tuple[int, str, str] | tuple[()]:
        import dbus
        from dbus.lowlevel import MethodCallMessage

        self._verify_owners()
        request = MethodCallMessage(
            destination=self._root_owner,
            path=_BUS_PATH,
            interface=_SYSTEM_BUS_INTERFACE,
            method=_SYSTEM_BUS_METHOD,
        )
        request.set_auto_start(False)
        if scope is not None:
            request.append(dbus.ByteArray(scope), signature="ay")
        reply = self._reply(request, self._root_owner, "uss")
        if (
            len(reply) != 3
            or type(reply[0]) is not dbus.UInt32
            or type(reply[1]) is not dbus.String
            or type(reply[2]) is not dbus.String
        ):
            return ()
        self._verify_owners()
        self._timeout()
        return int(reply[0]), str(reply[1]), str(reply[2])


def request_regular_teamlead_start(
    connection: dbus.bus.BusConnection,
    authorization: QueenStartAuthorization,
    *,
    deadline_ns: int,
    on_challenge: Callable[[RegularModelChallenge], bool] | None = None,
) -> dict[str, int | str]:
    """Forward a verified regular Gateway request, pinned to this bus owner."""
    from the_hive.queen_start_authorization import encode_queen_start_authorization

    remaining = (deadline_ns - monotonic_ns()) / 1e9
    if remaining <= 0:
        return _invalid_result()
    gateway_owner = connection.get_unique_name()
    bus_id = connection.call_blocking(
        _DBUS_NAME, _DBUS_PATH, _DBUS_NAME, "GetId", "", (), timeout=remaining,
    )
    remaining = (deadline_ns - monotonic_ns()) / 1e9
    if remaining <= 0:
        return _invalid_result()
    root_owner = connection.call_blocking(
        _DBUS_NAME, _DBUS_PATH, _DBUS_NAME, "GetNameOwner", "s", (_BUS_NAME,),
        timeout=remaining,
    )
    exchange = _StartControlBusExchange(
        connection, str(bus_id), gateway_owner, str(root_owner), deadline_ns,
    )
    return _decode_reply(exchange._call_start(
        encode_queen_start_authorization(authorization),
        on_challenge=on_challenge, request_id=authorization.request_id,
    ), include_thread_id=authorization.include_thread_id)


@contextmanager
def lease_system_bus_start_control(
    connection: dbus.bus.BusConnection,
    *,
    bus_id: str,
    gateway_owner: str,
    root_owner: str,
    deadline_ns: int,
) -> Iterator[SystemBusDynamicTeamleadStartControl]:
    """Borrow the already authorized gateway bus for one start on this thread.

    The caller holds the exclusive connection lease throughout this context and
    closes it through its existing owner. The three bus pins come from that
    owner independently of the start request and of any wire response.
    """
    exchange = _StartControlBusExchange(
        connection, bus_id, gateway_owner, root_owner, deadline_ns
    )
    try:
        yield SystemBusDynamicTeamleadStartControl(exchange)
    finally:
        exchange._used = True


__all__ = (
    "RootControlExchangeOperations",
    "SystemBusDynamicTeamleadStartControl",
    "lease_system_bus_start_control",
    "request_regular_teamlead_start",
)
