from __future__ import annotations

import ast
import copy
import dataclasses
import inspect
import pickle
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from the_hive.dynamic_teamlead_root_ipc import (
    RegularModelChallenge,
    RootControlExchangeOperations,
    SystemBusDynamicTeamleadStartControl,
)


STARTED = {
    "schema_version": 2,
    "status": "started",
    "reason_code": "none",
}
RUNTIME_UNAVAILABLE = {
    "schema_version": 2,
    "status": "unavailable",
    "reason_code": "dynamic_teamlead_runtime_unavailable",
}
INVALID = {
    "schema_version": 2,
    "status": "unavailable",
    "reason_code": "dynamic_teamlead_root_control_invalid",
}


@pytest.mark.parametrize("verify_only", [False, True])
def test_regular_model_challenge_round_trips_the_verification_mode(verify_only):
    challenge = RegularModelChallenge("1" * 32, "gpt-6.20-sol", "a" * 64, verify_only=verify_only)
    encoded = challenge.encode()
    assert RegularModelChallenge.decode(encoded) == challenge
    with pytest.raises(ValueError):
        RegularModelChallenge.decode(encoded + b" unexpected")


class RecordingExchange:
    def __init__(self, responses: list[object]):
        self.responses = list(responses)
        self.calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def call_start_dynamic_teamlead(self, *args: object, **kwargs: object) -> object:
        self.calls.append((args, kwargs))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class TupleSubclass(tuple):
    pass


@pytest.mark.parametrize(
    ("response", "expected"),
    (
        ((2, "started", "none"), STARTED),
        (
            (2, "unavailable", "dynamic_teamlead_runtime_unavailable"),
            RUNTIME_UNAVAILABLE,
        ),
    ),
)
def test_control_decodes_valid_root_reply_with_zero_arguments(
    response: tuple[object, ...], expected: dict[str, int | str]
) -> None:
    exchange = RecordingExchange([response, response])
    control = SystemBusDynamicTeamleadStartControl(exchange)

    first = control.start_dynamic_teamlead()
    second = control.start_dynamic_teamlead()

    assert type(first) is dict
    assert type(second) is dict
    assert first == expected
    assert second == expected
    assert first is not second
    assert first is not expected
    assert second is not expected
    assert exchange.calls == [((), {}), ((), {})]


def test_control_remains_reusable_after_exchange_error() -> None:
    exchange = RecordingExchange(
        [RuntimeError("private exchange detail"), (2, "started", "none")]
    )
    control = SystemBusDynamicTeamleadStartControl(exchange)

    first = control.start_dynamic_teamlead()
    second = control.start_dynamic_teamlead()

    assert first == INVALID
    assert second == STARTED
    assert first is not second
    assert exchange.calls == [((), {}), ((), {})]


@pytest.mark.parametrize("include_thread_id", [False, True])
@pytest.mark.parametrize("thread_id", ["019de489-f2de-7e78-9aef-9753d389f710", "not-a-thread"])
def test_control_releases_only_requested_canonical_thread_ids(include_thread_id, thread_id):
    control = SystemBusDynamicTeamleadStartControl(
        RecordingExchange([(3, "started", thread_id)]), include_thread_id=include_thread_id,
    )
    result = control.start_dynamic_teamlead()
    if include_thread_id and thread_id != "not-a-thread":
        assert result == {
            "schema_version": 3, "status": "started", "reason_code": "none", "thread_id": thread_id,
        }
    else:
        assert result == INVALID


@pytest.mark.parametrize(
    "response",
    (
        [2, "started", "none"],
        TupleSubclass((2, "started", "none")),
        (),
        (2, "started"),
        (2, "started", "none", "secret extra"),
        (True, "started", "none"),
        (1, "started", "none"),
        (3, "started", "none"),
        ("2", "started", "none"),
        (2, True, "none"),
        (2, "started", None),
        (2, "unknown", "none"),
        (2, "started", "unknown"),
        (2, "started", "dynamic_teamlead_runtime_unavailable"),
        (2, "unavailable", "none"),
    ),
)
def test_control_rejects_every_noncanonical_reply_without_detail(
    response: object,
) -> None:
    exchange = RecordingExchange([response, response])
    control = SystemBusDynamicTeamleadStartControl(exchange)

    first = control.start_dynamic_teamlead()
    second = control.start_dynamic_teamlead()

    assert first == INVALID
    assert second == INVALID
    assert first is not second
    assert "secret extra" not in repr(first)
    assert exchange.calls == [((), {}), ((), {})]


class NonCallableExchange:
    call_start_dynamic_teamlead = None


class MissingExchange:
    pass


class RaisingAttributeExchange:
    @property
    def call_start_dynamic_teamlead(self) -> object:
        raise RuntimeError("private attribute detail")


@pytest.mark.parametrize(
    "exchange_factory",
    (
        lambda: RecordingExchange([RuntimeError("private exception detail")]),
        NonCallableExchange,
        MissingExchange,
        RaisingAttributeExchange,
    ),
)
def test_control_redacts_exchange_failure_and_noncallable_operation(
    exchange_factory,
) -> None:
    exchange = exchange_factory()
    control = SystemBusDynamicTeamleadStartControl(exchange)

    result = control.start_dynamic_teamlead()

    assert result == INVALID
    assert "private" not in repr(result)
    assert "private" not in str(result)


@pytest.mark.parametrize(
    "clone",
    (
        copy.copy,
        copy.deepcopy,
        lambda value: pickle.loads(pickle.dumps(value)),
        dataclasses.replace,
    ),
)
def test_control_cannot_be_copied_serialized_or_replaced(clone) -> None:
    control = SystemBusDynamicTeamleadStartControl(RecordingExchange([]))

    with pytest.raises(Exception):
        clone(control)

    with pytest.raises(TypeError, match="control cannot be serialized"):
        control.__reduce__()


def test_control_rejects_regular_mutation_and_subclassing() -> None:
    control = SystemBusDynamicTeamleadStartControl(RecordingExchange([]))

    with pytest.raises(FrozenInstanceError):
        control._exchange = RecordingExchange([])  # type: ignore[misc]

    with pytest.raises(TypeError):

        class ChildControl(SystemBusDynamicTeamleadStartControl):
            pass


def test_control_has_only_start_method_and_constant_redacted_identity() -> None:
    first = SystemBusDynamicTeamleadStartControl(RecordingExchange([]))
    second = SystemBusDynamicTeamleadStartControl(RecordingExchange([]))

    assert not hasattr(first, "__dict__")
    assert not hasattr(first, "exchange")
    assert {name for name in dir(first) if not name.startswith("_")} == {
        "start_dynamic_teamlead"
    }
    assert repr(first) == repr(second)
    assert str(first) == repr(first)
    assert "RecordingExchange" not in repr(first)


def test_exchange_protocol_exposes_only_zero_argument_operation() -> None:
    assert tuple(
        name
        for name in RootControlExchangeOperations.__dict__
        if not name.startswith("_")
    ) == ("call_start_dynamic_teamlead",)
    assert list(
        inspect.signature(
            RootControlExchangeOperations.call_start_dynamic_teamlead
        ).parameters
    ) == ["self"]


def test_root_control_module_never_constructs_transport_or_imports_root_service() -> (
    None
):
    path = Path(__file__).resolve().parents[1] / (
        "src/the_hive/dynamic_teamlead_root_ipc.py"
    )
    tree = ast.parse(path.read_text(encoding="utf-8"))
    forbidden = {
        "gi",
        "socket",
        "subprocess",
        "os",
        "pathlib",
        "server",
        "fleet_root_system_bus",
        "rootservice",
        "launcher",
        "ContextVar",
        "cache",
        "singleton",
        "factory",
        "callback",
        "SystemBus",
        "SessionBus",
        "BusConnection",
    }

    imported_names = []
    called_names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported_names.append(node.module or "")
            imported_names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                called_names.append(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                called_names.append(node.func.attr)

    assert not forbidden.intersection(imported_names)
    assert not forbidden.intersection(called_names)


@pytest.fixture
def wire_control2(request, tmp_path):
    import dbus
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib
    from queue import SimpleQueue
    import subprocess
    from threading import Event, Thread

    configuration_args = ["--session"]
    if getattr(request, "param", False):
        import grp
        import os
        import pwd
        from uuid import uuid4
        from xml.etree import ElementTree as xml

        source = (
            Path(__file__).parents[1]
            / "systemd/v2/dbus-1/system.d/org.the_hive.HomeBrokerControl.conf"
        )
        deployment = xml.parse(source).getroot()
        owner = deployment.find("./policy[@user='root']")
        allowed = deployment.find("./policy[@group='the-hive-broker']")
        assert owner is not None and allowed is not None
        # Test the production rules on a private daemon with the fixture's
        # existing local user and primary group.
        owner.set("user", pwd.getpwuid(os.getuid()).pw_name)
        allowed.set("group", grp.getgrgid(os.getgid()).gr_name)
        fixture = xml.Element("busconfig")
        xml.SubElement(fixture, "type").text = "session"
        xml.SubElement(fixture, "listen").text = f"unix:abstract=hive-acl-{uuid4().hex}"
        baseline = xml.SubElement(fixture, "policy", context="default")
        xml.SubElement(baseline, "allow", send_destination="*")
        xml.SubElement(baseline, "allow", receive_sender="*")
        xml.SubElement(baseline, "deny", own="*")
        fixture.extend(deployment)
        config_path = tmp_path / "bus.conf"
        xml.ElementTree(fixture).write(config_path)
        configuration_args = [f"--config-file={config_path}"]

    daemon = subprocess.Popen(
        ["dbus-daemon", *configuration_args, "--nofork", "--print-address=1"],
        stdout=subprocess.PIPE,
        text=True,
    )
    connections = []
    try:
        assert daemon.stdout is not None
        address = daemon.stdout.readline().strip()
        assert address
        loop = GLib.MainLoop()
        root = dbus.bus.BusConnection(address, mainloop=DBusGMainLoop())
        connections.append(root)
        gateway = dbus.bus.BusConnection(address)
        connections.append(gateway)
        foreign = dbus.bus.BusConnection(address, mainloop=DBusGMainLoop())
        connections.append(foreign)
        service_name = "org.the_hive.HomeBrokerControl"
        assert (
            root.request_name(service_name) == dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER
        )
        replies = SimpleQueue()
        requests = []
        bus_id = gateway.call_blocking(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetId",
            "",
            (),
        )

        def respond(_connection, message):
            if message.get_member() != "StartDynamicTeamlead":
                return dbus.lowlevel.HANDLER_RESULT_NOT_YET_HANDLED
            requests.append(
                (
                    message.get_destination(),
                    message.get_sender(),
                    message.get_path(),
                    message.get_interface(),
                    message.get_signature(),
                    not message.get_auto_start(),
                    message.get_args_list(),
                )
            )
            signature, values, action = replies.get_nowait()
            if action == "drop-owner":
                root.release_name(service_name)
                foreign.request_name(service_name)
            if action not in {"abort", "foreign-reply"}:
                reply = dbus.lowlevel.MethodReturnMessage(message)
                reply.append(*values, signature=signature)
                root.send_message(reply)
            elif action == "foreign-reply":
                reply = dbus.lowlevel.MethodReturnMessage(message)
                reply.append(*values, signature=signature)
                foreign.send_message(reply)
            return dbus.lowlevel.HANDLER_RESULT_HANDLED

        def record_replacement(_connection, message):
            if message.get_member() != "StartDynamicTeamlead":
                return dbus.lowlevel.HANDLER_RESULT_NOT_YET_HANDLED
            requests.append(("replacement",))
            return dbus.lowlevel.HANDLER_RESULT_HANDLED

        root.add_message_filter(respond)
        foreign.add_message_filter(record_replacement)
        loop_running = Event()
        GLib.idle_add(loop_running.set)
        thread = Thread(target=loop.run, daemon=True)
        thread.start()
        assert loop_running.wait(2)
        try:
            yield root, gateway, foreign, str(bus_id), replies, requests
        finally:
            loop.quit()
            thread.join(2)
            assert not thread.is_alive()
    finally:
        for connection in reversed(connections):
            connection.close()
        daemon.terminate()
        daemon.wait(3)


@pytest.mark.parametrize(
    ("case", "expected", "received"),
    (
        ("started", STARTED, 1),
        ("runtime-unavailable", RUNTIME_UNAVAILABLE, 1),
        ("foreign-root", INVALID, 0),
        ("foreign-gateway", INVALID, 0),
        ("foreign-bus", INVALID, 0),
        ("expired", INVALID, 0),
        ("wrong-signature", INVALID, 1),
        ("unknown-result", INVALID, 1),
        ("foreign-reply", INVALID, 1),
        ("drop-owner", INVALID, 1),
        ("abort", INVALID, 1),
    ),
)
def test_outgoing_control2_private_bus_one_attempt(
    wire_control2, case, expected, received
):
    from time import monotonic_ns
    from the_hive.dynamic_teamlead_root_ipc import lease_system_bus_start_control

    root, gateway, foreign, bus_id, replies, requests = wire_control2
    mode = case if case in {"drop-owner", "abort", "foreign-reply"} else "reply"
    if case == "runtime-unavailable":
        reply = ("uss", (2, "unavailable", "dynamic_teamlead_runtime_unavailable"))
    elif case == "wrong-signature":
        reply = ("iss", (2, "started", "none"))
    elif case == "unknown-result":
        reply = ("uss", (2, "started", "sensitive-private-reply"))
    else:
        reply = ("uss", (2, "started", "none"))
    replies.put((*reply, mode))

    gateway_owner = foreign if case == "foreign-gateway" else gateway
    root_owner = foreign if case == "foreign-root" else root
    with lease_system_bus_start_control(
        gateway,
        bus_id=("0" * 32 if case == "foreign-bus" else bus_id),
        gateway_owner=gateway_owner.get_unique_name(),
        root_owner=root_owner.get_unique_name(),
        deadline_ns=(
            1
            if case == "expired"
            else monotonic_ns()
            + (300_000_000 if case in {"abort", "foreign-reply"} else 2_000_000_000)
        ),
    ) as control:
        assert control.start_dynamic_teamlead() == expected
        assert control.start_dynamic_teamlead() == INVALID
    assert control.start_dynamic_teamlead() == INVALID
    assert gateway.get_is_connected()
    assert (
        requests
        == [
            (
                root.get_unique_name(),
                gateway.get_unique_name(),
                "/org/the_hive/HomeBrokerControl",
                "org.the_hive.HomeBrokerControl2",
                "",
                True,
                [],
            )
        ]
        * received
    )


@pytest.mark.parametrize("reply_mode", ("reply", "drop-owner", "foreign-reply"))
def test_regular_start_forwards_only_the_verified_scope_to_the_pinned_root(
    wire_control2, reply_mode,
):
    import dbus
    from time import monotonic_ns
    from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer
    from the_hive.dynamic_teamlead_root_ipc import request_regular_teamlead_start
    from the_hive.queen_start_authorization import (
        QueenStartAuthorization, decode_queen_start_authorization,
    )

    root, gateway, _, _, replies, requests = wire_control2
    proof = QueenStartAuthorization(
        "5" * 32, "queen", "repository",
        GatewaySocketPeer(123, 1000, 1000, 1, 456),
        monotonic_ns(),
    )
    replies.put(("uss", (2, "started", "none"), reply_mode))
    deadline = monotonic_ns() + 1_000_000_000
    if reply_mode == "reply":
        assert request_regular_teamlead_start(
            gateway, proof, deadline_ns=deadline,
        ) == STARTED
    else:
        with pytest.raises((ValueError, dbus.DBusException)):
            request_regular_teamlead_start(gateway, proof, deadline_ns=deadline)
    (request,) = requests
    assert request[:6] == (
        root.get_unique_name(), gateway.get_unique_name(),
        "/org/the_hive/HomeBrokerControl", "org.the_hive.HomeBrokerControl2",
        "ay", True,
    )
    (payload,) = request[6]
    assert decode_queen_start_authorization(bytes(payload)) == proof


def test_unused_connection_lease_cannot_be_used_after_exit(wire_control2):
    from time import monotonic_ns
    from the_hive.dynamic_teamlead_root_ipc import lease_system_bus_start_control

    root, gateway, _, bus_id, _, requests = wire_control2
    with lease_system_bus_start_control(
        gateway,
        bus_id=bus_id,
        gateway_owner=gateway.get_unique_name(),
        root_owner=root.get_unique_name(),
        deadline_ns=monotonic_ns() + 2_000_000_000,
    ) as control:
        pass
    assert gateway.get_is_connected()
    assert control.start_dynamic_teamlead() == INVALID
    assert requests == []


@pytest.mark.parametrize("wire_control2", [True], indirect=True)
def test_v2_bus_policy_allows_exact_control2_to_unique_owner_only(wire_control2):
    import os
    import dbus
    from dbus.lowlevel import MethodCallMessage
    from time import monotonic_ns
    from the_hive.dynamic_teamlead_root_ipc import lease_system_bus_start_control

    root, gateway, _foreign, bus_id, replies, requests = wire_control2
    destination = root.get_unique_name()
    path = "/org/the_hive/HomeBrokerControl"
    interface = "org.the_hive.HomeBrokerControl2"
    for rejected in (
        MethodCallMessage(destination, path, interface, "Introspect"),
        MethodCallMessage(
            destination, path, "org.the_hive.HomeBrokerControl", "StartDynamicTeamlead"
        ),
        MethodCallMessage(
            destination, path + "/Other", interface, "StartDynamicTeamlead"
        ),
    ):
        with pytest.raises(dbus.DBusException) as error:
            gateway.send_message_with_reply_and_block(rejected, 2)
        assert error.value.get_dbus_name() == "org.freedesktop.DBus.Error.AccessDenied"
    with open(os.devnull, "rb") as descriptor:
        rejected = MethodCallMessage(
            destination, path, interface, "StartDynamicTeamlead"
        )
        rejected.append(descriptor.fileno(), signature="h")
        with pytest.raises(dbus.DBusException) as error:
            gateway.send_message_with_reply_and_block(rejected, 2)
        assert error.value.get_dbus_name() == "org.freedesktop.DBus.Error.AccessDenied"
    assert requests == []

    replies.put(("uss", (dbus.UInt32(2), "started", "none"), "reply"))
    with lease_system_bus_start_control(
        gateway,
        bus_id=bus_id,
        gateway_owner=gateway.get_unique_name(),
        root_owner=destination,
        deadline_ns=monotonic_ns() + 2_000_000_000,
    ) as control:
        assert control.start_dynamic_teamlead() == STARTED
    assert len(requests) == 1 and requests[0][0] == destination


def test_replacement_after_preflight_never_receives_start(wire_control2, monkeypatch):
    from time import monotonic_ns
    from the_hive import dynamic_teamlead_root_ipc as ipc

    root, gateway, replacement, bus_id, replies, requests = wire_control2
    replies.put(("uss", (2, "started", "none"), "reply"))
    verify = ipc._StartControlBusExchange._verify_owners
    changed = False

    def replace_before_send(exchange):
        nonlocal changed
        verify(exchange)
        if not changed:
            changed = True
            name = "org.the_hive.HomeBrokerControl"
            root.release_name(name)
            replacement.request_name(name)

    monkeypatch.setattr(
        ipc._StartControlBusExchange, "_verify_owners", replace_before_send
    )
    with ipc.lease_system_bus_start_control(
        gateway,
        bus_id=bus_id,
        gateway_owner=gateway.get_unique_name(),
        root_owner=root.get_unique_name(),
        deadline_ns=monotonic_ns() + 2_000_000_000,
    ) as control:
        assert control.start_dynamic_teamlead() == INVALID
        assert control.start_dynamic_teamlead() == INVALID
    assert changed
    assert len(requests) == 1
    assert requests[0][0] == root.get_unique_name()
