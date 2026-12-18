from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from the_hive import dynamic_teamlead_gateway_mcp
import the_hive.server as server_module
from the_hive.masterjet_runtime import MasterjetRuntime


MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "src/the_hive/dynamic_teamlead_start.py"
)


def _start_module():
    assert MODULE_PATH.is_file(), "dynamic_teamlead_start module is missing"
    spec = importlib.util.spec_from_file_location(
        "dynamic_teamlead_start_under_test", MODULE_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_missing_a3_port_returns_unavailable_before_coordination(monkeypatch) -> None:
    module = _start_module()

    def coordinate(*_args: object) -> object:
        raise AssertionError("coordination must not run without A3")

    monkeypatch.setattr(module, "coordinate_dynamic_teamlead", coordinate)

    assert module.dynamic_teamlead_start() == {
        "schema_version": 1,
        "status": "unavailable",
        "reason": "dynamic_teamlead_runtime_unavailable",
        "raw_output": "not_returned",
    }


def test_a3_port_coordinates_prepares_then_executes_once(monkeypatch) -> None:
    module = _start_module()
    events: list[tuple[str, object]] = []
    launch = object()
    runner = object()

    def coordinate(
        request: object, registry_operations: object, broker_operations: object
    ) -> object:
        events.append(("coordinate", (request, registry_operations, broker_operations)))
        return launch

    def prepare(value: object) -> object:
        events.append(("prepare", value))
        return runner

    class A3Port:
        request = object()
        registry_operations = object()
        broker_operations = object()

        def execute_dynamic_teamlead_runner(self, value: object) -> None:
            events.append(("execute", value))

    monkeypatch.setattr(module, "coordinate_dynamic_teamlead", coordinate)
    monkeypatch.setattr(module, "prepare_dynamic_teamlead_runner", prepare)

    assert module.dynamic_teamlead_start(A3Port()) == {
        "schema_version": 1,
        "status": "started",
        "raw_output": "not_returned",
    }
    assert events == [
        (
            "coordinate",
            (A3Port.request, A3Port.registry_operations, A3Port.broker_operations),
        ),
        ("prepare", launch),
        ("execute", runner),
    ]


@pytest.mark.parametrize("options", [{}, {"include_thread_id": False}])
def test_call_tool_dispatches_dynamic_teamlead_through_injected_runtime(options) -> None:
    class Control:
        calls = 0

        def start_dynamic_teamlead(self) -> dict[str, int | str]:
            self.calls += 1
            return {
                "schema_version": 1,
                "status": "started",
                "raw_output": "not_returned",
            }

    control = Control()
    with patch.object(
        server_module,
        "dynamic_teamlead_start",
        side_effect=AssertionError("explicit runtime must use wrapper"),
        create=True,
    ):
        result = server_module.call_tool(
            "dynamic_teamlead_start",
            options,
            runtime=MasterjetRuntime(control),
        )

    assert result == {
        "schema_version": 1,
        "status": "started",
        "raw_output": "not_returned",
    }
    assert control.calls == 1


def test_call_tool_dynamic_teamlead_absent_or_invalid_runtime_is_unavailable() -> None:
    class InvalidRuntime:
        calls = 0

        def start_dynamic_teamlead(self) -> dict[str, int | str]:
            self.calls += 1
            raise AssertionError("invalid runtime must not be called")

    expected = {
        "schema_version": 1,
        "status": "unavailable",
        "reason": "dynamic_teamlead_runtime_unavailable",
        "raw_output": "not_returned",
    }
    invalid = InvalidRuntime()

    with patch.object(
        server_module,
        "dynamic_teamlead_start",
        side_effect=AssertionError("unavailable path must not call old consumer"),
        create=True,
    ):
        absent = server_module.call_tool("dynamic_teamlead_start", {})
        rejected = server_module.call_tool(
            "dynamic_teamlead_start", {}, runtime=invalid
        )

    assert absent == expected
    assert rejected == expected
    assert absent is not rejected
    assert invalid.calls == 0


def test_call_tool_ignores_runtime_for_other_tools() -> None:
    class Control:
        calls = 0

        def start_dynamic_teamlead(self) -> dict[str, int | str]:
            self.calls += 1
            raise AssertionError("non-dynamic tool must ignore runtime")

    control = Control()
    with patch.object(
        server_module,
        "agent_spawn_offers",
        return_value={"status": "ok"},
    ):
        result = server_module.call_tool(
            "agent_spawn_offers",
            {},
            runtime=MasterjetRuntime(control),
        )

    assert result == {"status": "ok"}
    assert control.calls == 0


def test_call_tool_dynamic_teamlead_runtime_exception_stays_sparse() -> None:
    class Control:
        def start_dynamic_teamlead(self) -> dict[str, int | str]:
            raise RuntimeError("private control detail")

    result = server_module.call_tool(
        "dynamic_teamlead_start",
        {},
        runtime=MasterjetRuntime(Control()),
    )

    assert result == {
        "schema_version": 1,
        "status": "unavailable",
        "reason": "dynamic_teamlead_runtime_unavailable",
        "raw_output": "not_returned",
    }
    assert "private control detail" not in str(result)


@pytest.mark.parametrize(
    ("installed", "selector"),
    (
        (False, {}),
        (True, {}),
        (True, {"resume_thread_id": "019de489-f2de-7e78-9aef-9753d389f710"}),
        (True, {"review_assignment_id": "019de489-f2de-7e78-9aef-9753d389f710"}),
        (True, {"include_thread_id": True}),
    ),
)
def test_serve_mcp_borrows_v2_control_for_queen_requests_only(
    monkeypatch, installed, selector,
) -> None:
    events = []
    responses = []
    role = None
    result = {"schema_version": 2, "status": "started", "reason_code": "none"}
    if selector.get("include_thread_id"):
        result.update(schema_version=3, thread_id="019de489-f2de-7e78-9aef-9753d389f710")

    def request(name, identifier=None, arguments=None):
        body = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
        if identifier is not None:
            body["id"] = identifier
        return body

    def messages():
        nonlocal role
        yield request("dynamic_teamlead_start", 1)
        role = "teamleiterin"
        yield request("dynamic_teamlead_start", 2)
        role = "koenigin"
        yield request("dynamic_teamlead_start")
        yield request("dynamic_teamlead_start", 3, {"target": "v1"})
        yield request("agent_spawn_offers", 4)
        yield request(
            "dynamic_teamlead_start", 5,
            selector,
        )
        yield None

    sequence = messages()
    received_parse_error = False

    def read_message():
        nonlocal received_parse_error
        if not received_parse_error:
            received_parse_error = True
            raise json.JSONDecodeError("invalid frame", "", 0)
        return next(sequence)

    def status():
        return {"authorized": role is not None, "principal_class": role}

    class Control:
        def start_dynamic_teamlead(self):
            events.append("start")
            return result

    @contextmanager
    def lease(**options):
        assert options == selector
        events.append("open")
        try:
            yield Control()
        finally:
            events.append("close")

    monkeypatch.setattr(server_module, "master_tool_access_status", status)
    monkeypatch.setattr(server_module, "read_message", read_message)
    monkeypatch.setattr(server_module, "write_message", responses.append)
    monkeypatch.setattr(server_module, "_connect_masterjet_admin_socket", lambda: False)
    monkeypatch.setattr(server_module, "ensure_state", lambda: None)
    monkeypatch.setattr(
        server_module, "_fleet_initialize_recovery_startup_state", lambda: None
    )
    monkeypatch.setattr(server_module, "_publish_startup_fleet_inventory", lambda: None)
    monkeypatch.setattr(
        server_module, "agent_spawn_offers", lambda _: {"ordinary": True}
    )

    if installed:
        monkeypatch.setattr(
            dynamic_teamlead_gateway_mcp, "lease_installed_gateway_start_control", lease
        )
        assert server_module.serve_mcp() == 0
    else:
        assert server_module.serve_mcp(dynamic_teamlead_control_lease=lease()) == 0
    assert events == ["open", "start", "close"]
    assert [out["id"] for out in responses] == [None, 1, 2, 3, 4, 5]
    assert responses[0]["error"]["code"] == -32700
    assert all(responses[index]["result"]["isError"] for index in (1, 2, 3))
    assert json.loads(responses[4]["result"]["content"][0]["text"]) == {
        "ordinary": True
    }
    assert json.loads(responses[5]["result"]["content"][0]["text"]) == result


def test_queen_status_reports_role_only_for_a_verified_mcp_caller(monkeypatch) -> None:
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "queen_status", "arguments": {}},
    }

    def payload(response):
        return json.loads(response["result"]["content"][0]["text"])

    role = server_module._master_role_status("koenigin")
    monkeypatch.setattr(server_module, "master_tool_access_status", lambda: role)
    assert payload(server_module.handle_rpc(request)) == {
        "state": "requires_context",
        "raw_output": "not_returned",
    }
    response = server_module.handle_rpc(request, enforce_master_role=True)
    assert payload(response) == {"state": "authorized", **role}

    role = server_module._master_role_status(None)
    response = server_module.handle_rpc(request, enforce_master_role=True)
    assert response["result"]["isError"]


@pytest.mark.parametrize("role, supervised, calls", [
    ("koenigin", True, 1),
    ("koenigin", False, 0),
    ("teamleiterin", True, 0),
])
def test_worker_order_delivery_requires_the_supervised_queen(monkeypatch, role, supervised, calls):
    from the_hive.queen_start_authorization import QueenWorkerDelivery

    delivery = QueenWorkerDelivery("a" * 32, "tl-" + "b" * 32)
    observed = []
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "worker_order_deliver", "arguments": {
            "request_id": delivery.request_id, "teamlead_id": delivery.teamlead_id,
        }},
    }

    @contextmanager
    def lease(*, worker_delivery):
        observed.append(worker_delivery)
        yield SimpleNamespace(start_dynamic_teamlead=lambda: {"status": "started"})

    monkeypatch.setattr(server_module, "master_tool_access_status", lambda: server_module._master_role_status(role))
    monkeypatch.setattr(server_module, "_is_isolated_queen_home", lambda _: True)
    monkeypatch.setattr(server_module, "_queen_process_role_for_mcp", lambda *_: object())
    monkeypatch.setattr(dynamic_teamlead_gateway_mcp, "lease_installed_gateway_start_control", lease)
    token = server_module._SUPERVISED_MCP_REQUESTER.set(object() if supervised else None)
    try:
        response = server_module.handle_rpc(request, enforce_master_role=True)
    finally:
        server_module._SUPERVISED_MCP_REQUESTER.reset(token)
    assert response["result"]["isError"] is (calls == 0)
    assert observed == [delivery] * calls
    if calls:
        payload = json.loads(response["result"]["content"][0]["text"])
        assert payload["status"] == "accepted"


def test_serve_mcp_releases_prepared_control_after_io_failure(monkeypatch) -> None:
    closed = []

    def fail_read():
        raise OSError("read failed")

    def fail_write(_response):
        raise OSError("write failed")

    @contextmanager
    def lease():
        try:
            yield None
        finally:
            closed.append(True)

    monkeypatch.setattr(server_module, "read_message", fail_read)
    monkeypatch.setattr(server_module, "write_message", fail_write)
    monkeypatch.setattr(server_module, "_connect_masterjet_admin_socket", lambda: False)

    assert server_module.serve_mcp(dynamic_teamlead_control_lease=lease()) == 1
    assert closed == [True]
