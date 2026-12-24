from pathlib import Path
import tomllib


REPO_ROOT = Path(__file__).parents[1]
BROKER_UNIT = REPO_ROOT / "systemd/system/the-hive-home-broker.service"
SOCKET_UNIT = REPO_ROOT / "systemd/system/the-hive-home-broker.socket"
AGENT_UNIT = REPO_ROOT / "systemd/system/the-hive-agent@.service"


def _parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    sections: dict[str, dict[str, list[str]]] = {}
    section = None
    for line_number, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), 1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            sections.setdefault(section, {})
            continue
        key, separator, value = line.partition("=")
        assert section is not None, f"directive outside section at line {line_number}"
        assert separator, f"invalid directive at line {line_number}"
        sections[section].setdefault(key, []).append(value)
    return sections


def test_worker_relay_templates_keep_the_network_and_credentials_per_slot():
    root = REPO_ROOT / "systemd/v2"
    listener = "the-hive-worker-openai-relay@%i.socket"
    relay = "the-hive-worker-openai-relay@%i.service"
    socket_unit = _parse_unit(root / "system/the-hive-worker-openai-relay@.socket")
    namespace = _parse_unit(root / "system/the-hive-worker-openai-namespace@.service")
    relay_unit = _parse_unit(root / "system/the-hive-worker-openai-relay@.service")
    agent = _parse_unit(root / "openai-worker/agent.conf")

    assert socket_unit["Socket"]["ListenStream"] == ["127.0.0.1:39777"]
    assert socket_unit["Socket"]["Service"] == [relay]
    assert socket_unit["Socket"]["PrivateNetwork"] == ["yes"]
    assert namespace["Unit"]["JoinsNamespaceOf"] == [listener]
    assert relay_unit["Service"]["Sockets"] == [listener]
    assert relay_unit["Service"]["LoadCredential"] == [
        "v1-openai-binding:/run/the-hive-home-broker/worker-openai-relay-%I.json",
    ]
    assert relay_unit["Service"]["ExecStart"] == [
        "/usr/libexec/the-hive-v1-openai-relay --worker-slot %I",
    ]
    assert agent["Unit"]["JoinsNamespaceOf"] == [listener]
    assert agent["Unit"] == {"After": [listener], "JoinsNamespaceOf": [listener]}
    assert agent["Service"]["LoadCredential"][0] == (
        "v1-agent-start:/run/the-hive-home-broker/worker-agent-start-%I.json"
    )
    assert agent["Service"]["IPAddressDeny"] == ["any"]
    assert agent["Service"]["IPAddressAllow"] == ["127.0.0.1/32"]


def test_project_worker_requirements_allow_the_scoped_write_profile():
    root = REPO_ROOT / "systemd/v2"
    project = _parse_unit(root / "openai-worker/project-agent.conf")
    shared = _parse_unit(root / "openai-worker/agent.conf")
    assert project["Service"].pop("BindReadOnlyPaths") == [
        "/etc/the-hive/home-broker/openai-worker-requirements.toml:/etc/codex/requirements.toml",
    ]
    assert shared["Service"].pop("BindReadOnlyPaths") == [
        "/etc/the-hive/home-broker/openai-gpt1-requirements.toml:/etc/codex/requirements.toml",
    ]
    assert project == shared
    with (root / "openai-canary/openai-gpt1-requirements.toml").open("rb") as source:
        shared_requirements = tomllib.load(source)
    with (root / "openai-worker/openai-worker-requirements.toml").open("rb") as source:
        project_requirements = tomllib.load(source)
    assert shared_requirements.pop("allowed_sandbox_modes") == ["read-only"]
    assert project_requirements.pop("allowed_sandbox_modes") == ["read-only", "workspace-write"]
    assert project_requirements == shared_requirements


def test_broker_socket_unit_has_the_bound_release_contract():
    unit = _parse_unit(SOCKET_UNIT)

    assert set(unit) == {"Unit", "Socket"}
    assert unit["Unit"] == {"Description": ["The Hive home broker socket"]}
    assert unit["Socket"] == {
        "ListenSequentialPacket": ["/run/the-hive-home-broker.sock"],
        "SocketMode": ["0600"],
        "Service": ["the-hive-home-broker.service"],
        "RemoveOnStop": ["yes"],
    }
    assert "Install" not in unit


def test_broker_unit_has_static_root_verifier_contract():
    unit = _parse_unit(BROKER_UNIT)

    assert set(unit) == {"Unit", "Service"}
    assert set(unit["Unit"]) == {"Description"}
    service = unit["Service"]
    assert set(service) == {
        "Type",
        "User",
        "Group",
        "WorkingDirectory",
        "Environment",
        "StateDirectory",
        "StateDirectoryMode",
        "ExecStart",
        "NoNewPrivileges",
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "RestrictAddressFamilies",
        "CapabilityBoundingSet",
        "AmbientCapabilities",
        "SystemCallFilter",
    }
    assert service["Type"] == ["exec"]
    assert service["User"] == ["root"]
    assert service["Group"] == ["root"]
    assert service["WorkingDirectory"] == ["/var/empty"]
    assert service["Environment"] == ["PATH=/usr/sbin:/usr/bin"]
    assert service["StateDirectory"] == ["codex-master-home-broker"]
    assert service["StateDirectoryMode"] == ["0700"]
    assert service["ExecStart"] == ["/usr/libexec/the-hive-home-broker"]
    assert service["NoNewPrivileges"] == ["yes"]
    assert service["ProtectSystem"] == ["strict"]
    assert service["ProtectHome"] == ["yes"]
    assert service["PrivateTmp"] == ["yes"]
    assert service["PrivateDevices"] == ["yes"]
    assert service["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert service["CapabilityBoundingSet"] == [""]
    assert service["AmbientCapabilities"] == [""]
    assert service["SystemCallFilter"] == ["~@mount @module @keyring bpf"]
    assert "@bpf" not in service["SystemCallFilter"][0]

    forbidden = {
        "ReadWritePaths",
        "DynamicUser",
        "BindPaths",
        "SELinuxContext",
        "RuntimeDirectory",
        "WantedBy",
        "IPAddressAllow",
        "IPAddressDeny",
        "DeviceAllow",
        "RestrictNamespaces",
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
        "Requires",
        "Wants",
        "Requisite",
        "BindsTo",
        "PartOf",
        "After",
        "Before",
        "Sockets",
    }
    assert not forbidden.intersection(service)
    assert "Install" not in unit
    assert not forbidden.intersection(
        {key for section in unit.values() for key in section}
    )
    broker_unit_text = "\n".join(
        f"{key}={value}"
        for section in unit.values()
        for key, values in section.items()
        for value in values
    ).lower()
    assert not any(
        token in broker_unit_text
        for token in ("@bpf", "bindpaths", "uid", "mcs", "policy", "slot", "fallback")
    )


def test_agent_template_has_dynamic_user_launcher_contract_without_activation_edge():
    unit = _parse_unit(AGENT_UNIT)

    assert set(unit) == {"Unit", "Service"}
    assert set(unit["Unit"]) == {"Description"}
    service = unit["Service"]
    assert set(service) == {
        "Type",
        "DynamicUser",
        "PrivateUsers",
        "PrivateMounts",
        "ExecStart",
        "NoNewPrivileges",
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "RestrictAddressFamilies",
        "CapabilityBoundingSet",
        "AmbientCapabilities",
        "SystemCallFilter",
    }
    assert service["Type"] == ["exec"]
    assert service["DynamicUser"] == ["yes"]
    assert service["PrivateUsers"] == ["yes"]
    assert service["PrivateMounts"] == ["yes"]
    assert "User" not in service
    assert "Group" not in service
    assert service["ExecStart"] == ["/usr/libexec/the-hive-agent-launcher"]
    assert service["NoNewPrivileges"] == ["yes"]
    assert service["ProtectSystem"] == ["strict"]
    assert service["ProtectHome"] == ["yes"]
    assert service["PrivateTmp"] == ["yes"]
    assert service["PrivateDevices"] == ["yes"]
    assert service["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert service["CapabilityBoundingSet"] == [""]
    assert service["AmbientCapabilities"] == [""]
    assert service["SystemCallFilter"] == ["~@mount @module @keyring bpf"]
    assert "@bpf" not in service["SystemCallFilter"][0]

    forbidden = {
        "StateDirectory",
        "RuntimeDirectory",
        "ReadWritePaths",
        "SELinuxContext",
        "BindPaths",
        "WantedBy",
        "Requires",
        "Wants",
        "Requisite",
        "BindsTo",
        "PartOf",
        "After",
        "Before",
        "Sockets",
        "IPAddressAllow",
        "IPAddressDeny",
        "DeviceAllow",
        "RestrictNamespaces",
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
    }
    assert not forbidden.intersection(service)
    assert "Install" not in unit
    assert not forbidden.intersection(
        {key for section in unit.values() for key in section}
    )
    unit_text = "\n".join(
        f"{key}={value}"
        for section in unit.values()
        for key, values in section.items()
        for value in values
    ).lower()
    assert not any(
        token in unit_text for token in ("slot", "mcs", "uid", "policy", "fallback")
    )


V2_UNITS = REPO_ROOT / "systemd/v2/system"


def test_v2_socket_holds_only_the_prepared_broker_listener():
    from the_hive.fleet_home_broker_system import (
        BROKER_GROUP,
        DIRECTORY_PATH,
        SOCKET_PATH,
    )

    unit = _parse_unit(V2_UNITS / SOCKET_UNIT.name)

    assert set(unit) == {"Unit", "Socket"}
    assert unit["Unit"]["AssertPathIsDirectory"] == [DIRECTORY_PATH]
    assert unit["Unit"]["AssertPathIsSymbolicLink"] == [f"!{DIRECTORY_PATH}"]
    assert unit["Socket"] == {
        "ListenSequentialPacket": [SOCKET_PATH],
        "SocketUser": ["root"],
        "SocketGroup": [BROKER_GROUP],
        "SocketMode": ["0660"],
        "DirectoryMode": ["0750"],
        "FileDescriptorName": [SOCKET_UNIT.name],
        "Service": [BROKER_UNIT.name],
        "Accept": ["no"],
        "RemoveOnStop": ["yes"],
    }


def test_v2_broker_inherits_the_socket_and_can_use_only_the_prepared_runtime_path():
    from the_hive.fleet_home_broker_system import BROKER_GROUP, DIRECTORY_PATH

    unit = _parse_unit(V2_UNITS / BROKER_UNIT.name)

    assert set(unit) == {"Unit", "Service"}
    assert set(unit["Unit"]) == {"Description", "Requires"}
    assert unit["Unit"]["Requires"] == [SOCKET_UNIT.name]
    assert unit["Service"] == _parse_unit(BROKER_UNIT)["Service"] | {
        "Sockets": [SOCKET_UNIT.name],
        "SupplementaryGroups": [BROKER_GROUP],
        "ReadWritePaths": [DIRECTORY_PATH],
        "StandardOutput": ["journal"],
        "OpenFile": [f"{DIRECTORY_PATH}/legacy-admission.lock:legacy-admission:read-only,graceful"],
    }


def test_v2_dynamic_agent_uses_mcs_bound_home_and_has_no_network_or_activation_grant():
    from the_hive.fleet_home_broker_system import BROKER_GROUP

    unit = _parse_unit(V2_UNITS / AGENT_UNIT.name)

    assert set(unit) == {"Unit", "Service"}
    assert set(unit["Unit"]) == {"Description"}
    assert unit["Service"] == _parse_unit(AGENT_UNIT)["Service"] | {
        "ExecStart": ["/usr/libexec/the-hive-agent-launcher %I"],
        "Slice": ["system.slice"],
        "SupplementaryGroups": [BROKER_GROUP],
        "StateDirectory": ["the-hive-agent-%I"],
        "StateDirectoryMode": ["0700"],
        "SELinuxContext": ["system_u:system_r:the_hive_agent_t:s0:%I"],
        "BindReadOnlyPaths": [
            "-/run/the-hive-home-broker/review-view-%I:/run/the-hive-review-project:norbind",
        ],
        "BindPaths": [
            "-/run/the-hive-home-broker/worker-view-%I:/run/the-hive-worker-project:norbind",
        ],
    }


def test_v2_offline_systemd_loads_one_listener_and_expands_the_agent_mcs(tmp_path):
    import os
    import shutil
    import subprocess

    import pytest

    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        pytest.skip("systemd-analyze is needed for the offline loader probe")

    version = subprocess.run(
        [analyze, "--version"], check=True, capture_output=True, text=True, timeout=5
    )
    if "+SELINUX" not in version.stdout.split():
        pytest.skip(
            "systemd must be built with SELinux support to test context expansion"
        )

    units = tmp_path / "etc/systemd/system"
    units.mkdir(parents=True)
    worker_templates = (
        "the-hive-worker-openai-relay@.socket",
        "the-hive-worker-openai-relay@.service",
        "the-hive-worker-openai-namespace@.service",
    )
    for name in (SOCKET_UNIT.name, BROKER_UNIT.name, AGENT_UNIT.name, *worker_templates):
        shutil.copyfile(V2_UNITS / name, units / name)
    worker = r"the-hive-agent@c2\x2cc10.service"
    worker_overlays = units / f"{worker}.d"
    worker_overlays.mkdir()
    shutil.copyfile(
        REPO_ROOT / "systemd/v2/openai-worker/agent.conf",
        worker_overlays / "50-the-hive-worker-openai.conf",
    )
    for unit in (
        "sysinit.target",
        "basic.target",
        "shutdown.target",
        "sockets.target",
        "local-fs.target",
        "system.slice",
        "-.slice",
    ):
        (units / unit).write_text("[Unit]\nDescription=Offline fixture dependency\n")

    (tmp_path / "run/the-hive-home-broker").mkdir(parents=True, mode=0o750)
    libexec = tmp_path / "usr/libexec"
    libexec.mkdir(parents=True)
    # verify only checks that the fixed paths are executable in this fixture.
    for executable in ("the-hive-home-broker", "the-hive-agent-launcher", "the-hive-v1-openai-relay"):
        path = libexec / executable
        path.touch()
        path.chmod(0o755)

    result = subprocess.run(
        [
            analyze,
            "verify",
            f"--root={tmp_path}",
            "--generators=no",
            "--man=no",
            "--recursive-errors=no",
            str(units / SOCKET_UNIT.name),
            str(units / BROKER_UNIT.name),
            str(units / r"the-hive-agent@c1\x2cc9.service"),
            str(units / worker),
            *(str(units / unit.replace("@.", r"@c2\x2cc10.")) for unit in worker_templates),
        ],
        env={
            **os.environ,
            "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/dev/null",
            "LC_ALL": "C",
            "SYSTEMD_LOG_LEVEL": "debug",
            "SYSTEMD_LOG_TARGET": "console",
            "SYSTEMD_UNIT_PATH": "/etc/systemd/system",
            "TMPDIR": str(tmp_path),
        },
        check=True,
        text=True,
        capture_output=True,
        timeout=15,
    )
    loaded = [line.strip() for line in (result.stdout + result.stderr).splitlines()]
    assert [line for line in loaded if line.startswith("ListenSequentialPacket:")] == [
        "ListenSequentialPacket: /run/the-hive-home-broker/broker.sock"
    ]
    assert {
        line for line in loaded if line.startswith("FileDescriptorName:")
    } == {
        "FileDescriptorName: the-hive-home-broker.socket",
        "FileDescriptorName: the-hive-v1-openai-relay.socket",
    }
    assert any(
        line.startswith("AssertPathIsDirectory: /run/the-hive-home-broker ")
        for line in loaded
    )
    assert any(
        line.startswith("AssertPathIsSymbolicLink: !/run/the-hive-home-broker ")
        for line in loaded
    )
    assert {
        "ReadWritePaths: /run/the-hive-home-broker",
        "StateDirectory: the-hive-agent-c1,c9",
        "SELinuxContext: system_u:system_r:the_hive_agent_t:s0:c1,c9",
        "StateDirectory: the-hive-agent-c2,c10",
        "SELinuxContext: system_u:system_r:the_hive_agent_t:s0:c2,c10",
    }.issubset(loaded)
    assert any(
        line.startswith("DropIn Path: ")
        and line.endswith("/50-the-hive-worker-openai.conf")
        for line in loaded
    )
    assert {
        "Command Line: /usr/libexec/the-hive-v1-openai-relay --worker-slot c2,c10",
        "IPAddressAllow: 127.0.0.1/32",
    }.issubset(loaded)


def test_v2_openai_network_overlay_matches_the_scoped_relay():
    import tomllib

    from the_hive.fleet_openai_canary_proxy import (
        OPENAI_CANARY_ACTIVATION_NAME,
        OPENAI_CANARY_LISTEN_ADDRESS,
    )

    profiles = REPO_ROOT / "systemd/v2/openai-canary"
    drop_in = _parse_unit(profiles / "agent.conf")
    listener = _parse_unit(profiles / OPENAI_CANARY_ACTIVATION_NAME)
    service_name, _, _ = OPENAI_CANARY_ACTIVATION_NAME.rpartition(".")
    relay = _parse_unit(profiles / (service_name + ".service"))
    assert drop_in["Unit"] == {
        "BindsTo": [OPENAI_CANARY_ACTIVATION_NAME],
        "After": [OPENAI_CANARY_ACTIVATION_NAME],
        "JoinsNamespaceOf": [OPENAI_CANARY_ACTIVATION_NAME],
    }
    assert drop_in["Service"] == {
        "PrivateNetwork": ["yes"],
        "LoadCredential": [
            "v1-agent-start:/run/the-hive-home-broker/v1-agent-start.json",
            "the-hive-v1-ca-bundle.pem:/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        ],
        "RestrictAddressFamilies": ["", "AF_UNIX AF_INET"],
        "SocketBindDeny": ["any"],
        "IPAddressDeny": ["any"],
        "IPAddressAllow": ["127.0.0.1/32"],
        "BindReadOnlyPaths": [
            "/etc/the-hive/home-broker/openai-gpt1-requirements.toml:"
            "/etc/codex/requirements.toml"
        ],
    }
    assert listener["Socket"] == {
        "ListenStream": ["{}:{}".format(*OPENAI_CANARY_LISTEN_ADDRESS)],
        "PrivateNetwork": ["yes"],
        "Backlog": ["2"],
        "FileDescriptorName": [OPENAI_CANARY_ACTIVATION_NAME],
        "Service": [service_name + ".service"],
        "Accept": ["no"],
    }
    assert "Install" not in listener and "Install" not in relay
    assert relay["Unit"]["BindsTo"] == [OPENAI_CANARY_ACTIVATION_NAME]
    assert relay["Service"]["Sockets"] == [OPENAI_CANARY_ACTIVATION_NAME]
    assert relay["Service"]["ExecStart"] == ["/usr/libexec/" + service_name]
    assert relay["Service"]["DynamicUser"] == ["yes"]
    assert relay["Service"]["CapabilityBoundingSet"] == [""]
    assert relay["Service"]["AmbientCapabilities"] == [""]
    assert relay["Service"]["RestrictAddressFamilies"] == ["AF_UNIX AF_INET"]
    assert "PrivateNetwork" not in relay["Service"]
    with (profiles / "openai-gpt1-requirements.toml").open("rb") as policy:
        assert tomllib.load(policy) == {
            "allowed_approval_policies": ["never"],
            "allowed_sandbox_modes": ["read-only"],
            "application": {
                "network": {
                    "enabled": True,
                    "domains": {"chatgpt.com": "allow", "auth.openai.com": "allow"},
                }
            },
        }
