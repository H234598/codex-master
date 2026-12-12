import os
from time import monotonic_ns

import pytest

from the_hive import fleet_openai_canary_boot as boot


INVOCATION_ID = "b" * 32


@pytest.mark.parametrize(
    "status",
    (
        f"HIVE_V1_AGENT_NAMESPACE={'8' * 32}:17",
        f"HIVE_V1_AGENT_NAMESPACE={INVOCATION_ID}:0",
        f"HIVE_V1_AGENT_NAMESPACE={INVOCATION_ID}:{2**64}",
        f"HIVE_V1_AGENT_NAMESPACE={INVOCATION_ID}:17\nsecond line",
        "",
    ),
)
def test_namespace_witness_must_match_the_fresh_manager_invocation(status):
    valid = boot._BootUnitState(
        "active",
        "exited",
        INVOCATION_ID,
        False,
        f"HIVE_V1_AGENT_NAMESPACE={INVOCATION_ID}:17",
    )
    assert boot._namespace_cookie(valid) == 17
    with pytest.raises(boot.CanaryProxyError, match="relay_boot_witness_invalid"):
        boot._namespace_cookie(
            boot._BootUnitState("active", "exited", INVOCATION_ID, False, status)
        )


@pytest.mark.parametrize(
    "drift", (None, "vendor", "missing_asset", "drop_in", "active")
)
def test_boot_binds_only_the_attested_inactive_relay_units(monkeypatch, drift):
    names = (boot._SOCKET_UNIT, boot._NAMESPACE_UNIT, boot._RELAY_UNIT)
    pins = tuple(
        boot._ControlReleaseHostAssetPin(
            "/usr/lib/systemd/system/" + name, (13, index), 0o644, "a" * 64
        )
        for index, name in enumerate(names, 1)
    )
    manager_calls = []

    def show(_deadline, action, _properties, separator, name):
        assert action == "show" and separator == "--"
        manager_calls.append(name)
        reported_drop_in = ""
        if drift == "drop_in":
            reported_drop_in = "/etc/systemd/system/foreign.conf"
        elif drift == "vendor" and name.endswith(".service"):
            reported_drop_in = boot._FEDORA_SERVICE_DROP_IN
        status_text = "StatusText=\n" if name == boot._NAMESPACE_UNIT else ""
        return (
            f"Id={name}\n"
            "LoadState=loaded\n"
            f"ActiveState={'active' if drift == 'active' else 'inactive'}\n"
            f"SubState={'running' if drift == 'active' else 'dead'}\n"
            "InvocationID=\n"
            f"FragmentPath=/usr/lib/systemd/system/{name}\n"
            f"DropInPaths={reported_drop_in}\n"
            "Job=\n"
            f"{status_text}"
        ).encode("ascii")

    monkeypatch.setattr(boot.os, "geteuid", lambda: 0)
    monkeypatch.setattr(boot, "_systemctl", show)
    deadline = monotonic_ns() + 10**9
    if drift in (None, "vendor"):
        vendor = (
            boot._ControlReleaseHostAssetPin(
                boot._FEDORA_SERVICE_DROP_IN, (13, 4), 0o644, "b" * 64
            )
            if drift == "vendor"
            else None
        )
        units = boot.qualify_openai_canary_boot_units(
            pins, service_drop_in=vendor, deadline_ns=deadline
        )
        assert tuple(unit.name for unit in units) == names == tuple(manager_calls)
    else:
        with pytest.raises(boot.CanaryProxyError, match="relay_boot_unit_"):
            boot.qualify_openai_canary_boot_units(
                pins[1:] if drift == "missing_asset" else pins, deadline_ns=deadline
            )
        assert manager_calls == ([] if drift == "missing_asset" else [names[0]])


def test_gateway_owner_must_match_the_fresh_manager_invocation():
    current = f"HIVE_CONTROL2_GATEWAY={INVOCATION_ID}::1.42"
    assert (
        boot._gateway_owner(
            boot._BootUnitState("active", "running", INVOCATION_ID, False, current)
        )
        == ":1.42"
    )
    for status in (
        current + "\n" + current,
        f"HIVE_CONTROL2_GATEWAY={'8' * 32}::1.42",
        "",
    ):
        with pytest.raises(boot.CanaryProxyError, match="gateway_boot_witness_invalid"):
            boot._gateway_owner(
                boot._BootUnitState("active", "running", INVOCATION_ID, False, status)
            )


def test_cleanup_targets_the_owned_inode_after_rename_or_collision(tmp_path):
    staged = tmp_path / ".prepared"
    destination = tmp_path / "v1-openai-relay.json"
    staged.write_text("binding\n")
    destination.write_text("foreign\n")
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        with staged.open("rb") as descriptor:
            boot._remove_credential(parent, staged.name, descriptor.fileno())
        assert destination.read_text() == "foreign\n"
        assert not staged.exists()

        destination.unlink()
        staged.write_text("binding\n")
        with staged.open("rb") as descriptor:
            staged.rename(destination)
            boot._remove_credential(parent, staged.name, descriptor.fileno())
        assert not destination.exists()
    finally:
        os.close(parent)


@pytest.mark.parametrize("job_present", (False, True))
def test_timed_out_unit_submission_stops_the_pending_job(monkeypatch, job_present):
    unit = boot.OpenAICanaryInstalledUnit("relay.service", "/unit", ())
    idle = boot._BootUnitState("inactive", "dead", "", False)
    pending = boot._BootUnitState("inactive", "dead", "", job_present)
    states = iter((idle, pending, idle))
    observed = []

    def command(_deadline, action, separator, unit_name):
        assert separator == "--" and unit_name == unit.name
        observed.append(action)
        if action == "start":
            raise boot.CanaryProxyError("relay_boot_systemd_unavailable")

    monkeypatch.setattr(boot, "_unit_state", lambda *_: next(states))
    monkeypatch.setattr(boot, "_systemctl", command)
    with pytest.raises(
        boot.CanaryProxyError, match="relay_boot_unit_start_unconfirmed"
    ):
        with boot._lease_invocation(unit, "running", monotonic_ns() + 10**9):
            pytest.fail("a timed-out StartUnit was handed to the canary")
    assert observed == ["start", "stop"]


def test_cleanup_does_not_stop_a_replacement_invocation(monkeypatch):
    unit = boot.OpenAICanaryInstalledUnit("relay.service", "/unit", ())
    own = boot._BootUnitState("active", "running", "a" * 32, False)
    replacement = boot._BootUnitState("active", "running", "b" * 32, False)
    states = iter(
        (boot._BootUnitState("inactive", "dead", "", False), own, replacement)
    )
    observed = []
    monkeypatch.setattr(boot, "_unit_state", lambda *_: next(states))
    monkeypatch.setattr(
        boot, "_systemctl", lambda _deadline, action, *_: observed.append(action)
    )
    with pytest.raises(boot.CanaryProxyError, match="relay_boot_unit_changed"):
        with boot._lease_invocation(unit, "running", monotonic_ns() + 10**9) as started:
            assert started is own
    assert observed == ["start"]
