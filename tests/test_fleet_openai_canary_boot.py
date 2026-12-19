from contextlib import contextmanager, nullcontext
import os
from time import monotonic_ns

import pytest

from the_hive import fleet_openai_canary_boot as boot
from the_hive.fleet_home_broker_protocol import worker_openai_relay_unit_names


INVOCATION_ID = "b" * 32


def test_regular_gateway_uses_current_boot_and_holds_qualified_units(tmp_path, monkeypatch):
    boot_id = "220dd9f6-d3bb-430d-82ca-c4cde9e41239"
    boot_file = tmp_path / "boot_id"
    boot_file.write_text(boot_id + "\n", encoding="ascii")
    monkeypatch.setattr(boot, "_BOOT_ID_PATH", boot_file)
    monkeypatch.setattr(boot.os, "geteuid", lambda: 0)
    units = tuple(
        boot.OpenAICanaryInstalledUnit(name, "/usr/lib/systemd/system/" + name, ())
        for name in (boot._GATEWAY_SOCKET_UNIT, boot._GATEWAY_UNIT)
    )
    binding = boot.GatewayRegularBinding(boot_id, "a" * 64)
    directory = boot.DirectoryIdentity(13, 17, 0o750)
    deadline = monotonic_ns() + 10**9
    held = []

    @contextmanager
    def invocation(unit, substate, expires, *, manager, preparation=None, recover_failed=False):
        assert expires == deadline and manager is marker
        assert recover_failed is (unit.name == boot._GATEWAY_UNIT)
        with nullcontext() if preparation is None else preparation:
            held.append(unit.name)
        try:
            yield boot._BootUnitState(
                "active", substate, INVOCATION_ID, False,
                f"HIVE_CONTROL2_GATEWAY={INVOCATION_ID}::1.42",
            )
        finally:
            assert held.pop() == unit.name

    def credential(name, raw, request, expires, target, group):
        assert name == boot._GATEWAY_CREDENTIAL_SOURCE
        assert raw == boot.encode_gateway_regular_binding(binding)
        assert (request, expires, target, group) == ("request", deadline, directory, 23)
        return nullcontext()

    marker = object()
    monkeypatch.setattr(boot, "_lease_invocation", invocation)
    monkeypatch.setattr(boot, "_lease_boot_credential", credential)
    with boot.lease_regular_gateway(
        binding, "request", units, directory, 23, deadline_ns=deadline, manager=marker,
    ) as sender:
        assert sender == ":1.42"
        assert held == [unit.name for unit in units]
    assert held == []

    boot_file.write_text("5539719a-eee8-42a6-8198-b90df6cd928a\n", encoding="ascii")
    with pytest.raises(boot.CanaryProxyError, match="gateway_regular_attempt_unverified"):
        with boot.lease_regular_gateway(
            binding, "request", units, directory, 23, deadline_ns=deadline, manager=marker,
        ):
            pytest.fail("a regular gateway must belong to this boot")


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


def test_worker_relays_are_bound_to_disjoint_units_and_credentials(monkeypatch, tmp_path):
    monkeypatch.setattr(boot.os, "geteuid", lambda: 0)
    boot_id = "220dd9f6-d3bb-430d-82ca-c4cde9e41239"
    boot_file = tmp_path / "boot_id"
    boot_file.write_text(boot_id + "\n", encoding="ascii")
    monkeypatch.setattr(boot, "_BOOT_ID_PATH", boot_file)
    deadline = monotonic_ns() + 10**9
    pair, foreign_pair = "c1,c9", "c1,c10"
    names = worker_openai_relay_unit_names(pair)
    fragments = tuple(
        f"/usr/lib/systemd/system/{name.partition('@')[0]}@.{name.rsplit('.', 1)[1]}"
        for name in names
    )
    pins = tuple(
        boot._ControlReleaseHostAssetPin(path, (13, index), 0o644, "a" * 64)
        for index, path in enumerate(fragments, 1)
    )
    active = {}
    credentials = []

    def observe(unit, _deadline):
        return active.get(unit.name, boot._BootUnitState("inactive", "dead", "", False))

    @contextmanager
    def invocation(unit, substate, _expires, *, manager, preparation=None):
        assert unit.name not in active
        with nullcontext() if preparation is None else preparation:
            active[unit.name] = boot._BootUnitState(
                "active", substate, INVOCATION_ID, False,
                f"HIVE_V1_AGENT_NAMESPACE={INVOCATION_ID}:17",
            )
        try:
            yield active[unit.name]
        finally:
            del active[unit.name]

    def credential(name, raw, request, expires, target, group, *, label_source):
        credentials.append((name, label_source, raw))
        return nullcontext()

    monkeypatch.setattr(boot, "_unit_state", observe)
    monkeypatch.setattr(boot, "_lease_invocation", invocation)
    monkeypatch.setattr(boot, "_lease_boot_credential", credential)
    units = boot.qualify_worker_openai_boot_units(pair, pins, deadline_ns=deadline)
    assert tuple(unit.name for unit in units) == names
    assert tuple(unit.fragment for unit in units) == fragments
    other_units = boot.qualify_worker_openai_boot_units(foreign_pair, pins, deadline_ns=deadline)
    assert not set(unit.name for unit in units).intersection(unit.name for unit in other_units)

    directory = boot.DirectoryIdentity(13, 17, 0o750)
    params = {"deadline_ns": deadline, "manager": None, "managed": True,
              "worker_principal_id": "dw-" + "7" * 32, "worker_mcs_pair": pair}
    with pytest.raises(boot.CanaryProxyError, match="relay_boot_attempt_unverified"):
        with boot._lease_openai_relay("a" * 32, boot_id, "b" * 64, other_units, directory, 23, **params):
            pytest.fail("the relay must belong to the selected Worker")
    assert credentials == []
    with boot._lease_openai_relay("a" * 32, boot_id, "b" * 64, units, directory, 23, **params) as binding:
        assert binding.worker_mcs_pair == pair
        assert set(active) == {names[0], names[2]}
        teamlead = boot.ManagedTeamleadSlot("tl-" + "8" * 32, "BW_Work", foreign_pair)
        with boot._lease_openai_relay(
            "c" * 32, boot_id, "b" * 64, other_units, directory, 23,
            deadline_ns=deadline, manager=None, managed=True, teamlead_slot=teamlead,
        ) as teamlead_binding:
            assert teamlead_binding.teamlead_slot == teamlead
            assert teamlead_binding.worker_principal_id is None
            assert set(active) == {names[0], names[2], other_units[0].name, other_units[2].name}
        assert set(active) == {names[0], names[2]}
    assert active == {}
    assert credentials == [
        ("worker-openai-relay-c1,c9.json", boot._CREDENTIAL_SOURCE,
         boot.encode_openai_canary_relay_binding(binding)),
        ("worker-openai-relay-c1,c10.json", boot._CREDENTIAL_SOURCE,
         boot.encode_openai_canary_relay_binding(teamlead_binding)),
    ]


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


def test_regular_gateway_replaces_a_failed_invocation_without_resetting_it(monkeypatch):
    unit = boot.OpenAICanaryInstalledUnit(boot._GATEWAY_UNIT, "/unit", ())
    original = boot._BootUnitState("failed", "failed", "a" * 32, False)
    replacement = boot._BootUnitState("active", "running", "b" * 32, False)
    exited = boot._BootUnitState("failed", "failed", replacement.invocation, False)
    states = iter((original, original, replacement, exited))
    actions = []
    monkeypatch.setattr(boot, "_unit_state", lambda *_: next(states))
    monkeypatch.setattr(boot, "_systemctl", lambda _deadline, action, *_: actions.append(action))
    with pytest.raises(boot.CanaryProxyError, match="relay_boot_unit_occupied"):
        with boot._lease_invocation(unit, "running", monotonic_ns() + 10**9):
            pytest.fail("the one-shot Boot path accepted a failed predecessor")
    with boot._lease_invocation(unit, "running", monotonic_ns() + 10**9, recover_failed=True) as started:
        assert started is replacement
    assert actions == ["start"]


@pytest.mark.parametrize(
    ("recover_failed", "same_invocation", "job_present", "confirmed", "accepted"),
    (
        (True, True, False, True, True),
        (False, True, False, True, False),
        (True, False, False, True, False),
        (True, True, True, True, False),
        (True, True, False, False, False),
    ),
)
def test_gateway_cleanup_when_failure_is_recorded_during_stop(
    monkeypatch, recover_failed, same_invocation, job_present, confirmed, accepted,
):
    unit = boot.OpenAICanaryInstalledUnit(boot._GATEWAY_UNIT, "/unit", ())
    started = boot._BootUnitState("active", "running", "a" * 32, False)
    stopped = boot._BootUnitState(
        "failed", "failed", ("a" if same_invocation else "b") * 32, job_present,
    )
    states = iter((started, stopped))
    actions = []
    monkeypatch.setattr(boot, "_unit_state", lambda *_: next(states))
    monkeypatch.setattr(boot, "_systemctl", lambda _deadline, action, *_: actions.append(action))
    if accepted:
        boot._stop_invocation(unit, started, not confirmed, recover_failed=recover_failed)
    else:
        with pytest.raises(boot.CanaryProxyError, match="relay_boot_unit_cleanup_unconfirmed"):
            boot._stop_invocation(unit, started, not confirmed, recover_failed=recover_failed)
    assert actions == ["stop"]
