from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import dbus
import pytest

from the_hive import dynamic_teamlead_gateway_service as gateway


_BOOT = "00000000-0000-0000-0000-000000000001"
_RELEASE = "a" * 64


def test_root_regular_credential_selects_the_gateway_listener(monkeypatch, tmp_path):
    boot = tmp_path / "boot-id"
    boot.write_text(_BOOT + "\n")
    binding = gateway.GatewayRegularBinding(_BOOT, _RELEASE)
    credential = gateway.encode_gateway_regular_binding(binding)
    monkeypatch.setenv("INVOCATION_ID", "5" * 32)
    monkeypatch.setattr(gateway, "_BOOT_ID_PATH", boot)
    monkeypatch.setattr(
        gateway,
        "os",
        SimpleNamespace(
            geteuid=lambda: 1000,
            getegid=lambda: 1000,
            environ={},
        ),
    )
    seen = []
    listener = object()
    bus = SimpleNamespace(
        get_unique_name=lambda: ":1.31",
        close=lambda: seen.append("connection closed"),
    )
    monkeypatch.setattr(gateway, "_read_systemd_binding", lambda **_: credential)
    monkeypatch.setattr(
        gateway,
        "_lease_systemd_activated_socket",
        lambda _: nullcontext(listener),
    )
    monkeypatch.setattr(dbus, "SystemBus", lambda **_: bus)
    monkeypatch.setattr(gateway, "_validate_listener", lambda item: seen.append(item))
    monkeypatch.setattr(gateway, "_notify_manager", seen.append)
    monkeypatch.setattr(
        gateway,
        "_serve_regular_listener",
        lambda *args: seen.append(args),
    )
    gateway.run_gateway(_RELEASE)
    assert seen == [
        listener,
        b"READY=1\n" + gateway._manager_status("HIVE_CONTROL2_GATEWAY", ":1.31"),
        (listener, bus),
        "connection closed",
    ]
    with pytest.raises(gateway.GatewaySocketError, match="gateway_boot_unavailable"):
        gateway.run_gateway("b" * 64)
    assert len(seen) == 4


def test_boot_credential_remains_bound_to_one_process(monkeypatch, tmp_path):
    boot = tmp_path / "boot-id"
    boot.write_text(_BOOT + "\n")
    monkeypatch.setattr(gateway, "_BOOT_ID_PATH", boot)
    binding = gateway.GatewayBootBinding(
        "5" * 32,
        _BOOT,
        _RELEASE,
        "b" * 32,
        ":1.19",
        gateway.GatewaySocketPeer(123, 1000, 1000, 1, 456),
        gateway.monotonic_ns() + 5_000_000_000,
    )
    raw = gateway.encode_gateway_boot_binding(binding)
    assert gateway._decode_installed_gateway_binding(raw, _RELEASE) == binding
    with pytest.raises(gateway.GatewaySocketError, match="gateway_boot_unavailable"):
        gateway._decode_installed_gateway_binding(
            raw.replace(b'"schema_version":1', b'"schema_version":2'),
            _RELEASE,
        )


@pytest.mark.parametrize("authorized", (True, False))
@pytest.mark.parametrize(
    "root_outcome", ("started", "unavailable", "invalid", "exception")
)
def test_regular_start_only_forwards_a_live_verified_queen_scope(
    monkeypatch,
    capsys,
    authorized,
    root_outcome,
):
    channel, bus = object(), object()
    proof = SimpleNamespace(
        worker=object(), include_thread_id=False, worker_delivery=None
    )
    triggered_at = 100
    deadline = triggered_at + gateway._REGULAR_REQUEST_BUDGET_NS
    monkeypatch.setattr(gateway, "monotonic_ns", lambda: triggered_at)
    seen = []

    @contextmanager
    def authorize(connection, *, deadline_ns):
        assert connection is channel
        assert deadline_ns == triggered_at + gateway._AUTHORIZATION_FRAME_NS
        if not authorized:
            raise gateway.NativeBindingError("queen_start_authorization_invalid")
        seen.append("authorization held")
        yield proof
        seen.append("authorization released")

    def request(connection, authorization, *, deadline_ns, on_challenge):
        assert (connection, authorization, deadline_ns) == (bus, proof, deadline)
        assert callable(on_challenge)
        assert seen == ["authorization held"]
        seen.append("Root request")
        if root_outcome == "exception":
            raise dbus.DBusException("private Root exchange detail")
        if root_outcome == "unavailable":
            return {
                "schema_version": 2,
                "status": "unavailable",
                "reason_code": "dynamic_teamlead_runtime_unavailable",
            }
        if root_outcome == "invalid":
            return {"schema_version": 2, "reason_code": "private Root reply detail"}
        return {"schema_version": 2, "status": "started", "reason_code": "none"}

    monkeypatch.setattr(gateway, "lease_gateway_queen_start_authorization", authorize)
    monkeypatch.setattr(gateway, "_peer_lease", lambda _: nullcontext(5))
    monkeypatch.setattr(gateway, "request_regular_teamlead_start", request)
    monkeypatch.setattr(gateway, "_send", lambda *args: seen.append(args))
    monkeypatch.setattr(gateway, "_receive", lambda *_: gateway._ACKNOWLEDGED)
    if not authorized:
        with pytest.raises(gateway.NativeBindingError):
            gateway._serve_regular_start(channel, bus, deadline_ns=deadline)
        assert seen == []
        assert capsys.readouterr().err == ""
        return
    gateway._serve_regular_start(channel, bus, deadline_ns=deadline)
    assert seen == [
        "authorization held",
        "Root request",
        (
            channel,
            5,
            gateway._STARTED if root_outcome == "started" else gateway._UNAVAILABLE,
            deadline,
        ),
        "authorization released",
    ]
    stages = {
        "exception": "root_exchange_failed",
        "invalid": "root_reply_invalid",
        "unavailable": "root_reply_unavailable",
    }
    expected = (
        f"HIVE_CONTROL2_GATEWAY_REFUSAL {stages[root_outcome]}\n"
        if root_outcome in stages
        else ""
    )
    assert capsys.readouterr().err == expected
