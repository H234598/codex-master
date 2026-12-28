from pathlib import Path
import re
import shutil
import subprocess

import pytest


ROOT = Path(__file__).parents[1]
POLICY = ROOT / "systemd/v2/selinux/the_hive_home_broker"
AGENT = "the_hive_agent_t"
BROKER = "the_hive_home_broker_t"
RELAY = "the_hive_v1_openai_relay_t"
RUNTIME = "the_hive_home_broker_runtime_t"
CHPB = "the_hive_home_broker_socket_t"
STDIO = "the_hive_home_broker_stdio_t"
HOME = "the_hive_agent_home_t"
RELAY_BINDING = "the_hive_v1_openai_binding_t"


def _rules() -> set[tuple[str, str, str, str]]:
    policy = POLICY.with_suffix(".te").read_text()
    rules = set()
    for statement in re.findall(r"^allow [^;]+;", policy, re.MULTILINE):
        match = re.fullmatch(r"allow (\w+) (\w+|\{[^}]+\}):(\w+) ([^;]+);", statement)
        assert match is not None, statement
        origin, targets, kind, permissions = match.groups()
        rules.update(
            (origin, target, kind, permission)
            for target in targets.strip("{} ").split()
            for permission in permissions.strip("{} ").split()
        )
    return rules


def test_v2_socket_boundaries() -> None:
    rules = _rules()
    policy = POLICY.with_suffix(".te").read_text()
    assert f'type_transition init_t {RUNTIME}:sock_file {CHPB} "broker.sock";' in policy
    assert (
        f'type_transition {BROKER} {RUNTIME}:sock_file {STDIO} "v1-stdio.sock";'
        in policy
    )
    assert {rule for rule in rules if rule[0] == AGENT and rule[2] == "sock_file"} == {
        (AGENT, CHPB, "sock_file", "write"),
        (AGENT, STDIO, "sock_file", "getattr"),
        (AGENT, STDIO, "sock_file", "write"),
    }
    assert {rule for rule in rules if rule[0] == AGENT and rule[3] == "connectto"} == {
        (AGENT, BROKER, "unix_stream_socket", "connectto"),
    }
    assert {
        rule for rule in rules if rule[:3] == ("init_t", BROKER, "unix_stream_socket")
    } == {
        ("init_t", BROKER, "unix_stream_socket", permission)
        for permission in ("bind", "create", "listen", "setopt")
    }
    assert (BROKER, "self", "unix_stream_socket", "accept") in rules
    assert (BROKER, "init_t", "fd", "use") in rules
    assert (AGENT, BROKER, "fd", "use") in rules


def test_v2_worker_order_uses_the_verified_launcher(monkeypatch, capsys) -> None:
    import runpy
    import sys
    from types import SimpleNamespace

    from the_hive import fleet_worker_order_ingress as ingress

    path = POLICY.parents[1] / "libexec" / "the-hive-agent-launcher"
    launch = runpy.run_path(str(path))["main"]
    verified = []

    def verify():
        verified.append(True)
        return SimpleNamespace(import_root=str(POLICY))

    def submit(order, *, deadline_ns):
        assert verified == [True]
        assert (order.request_id, order.repo_id, order.work_package_id, order.expected_version) == (
            "1" * 32, "codex-master", "work-one", 1,
        )
        assert deadline_ns > ingress.monotonic_ns()
        return "started"

    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(runpy, "run_path", lambda name: {"verify_active_generation": verify})
    monkeypatch.setattr(ingress, "submit_worker_order", submit)
    monkeypatch.setattr(
        sys, "argv", [str(path), "worker-order", "1" * 32, "codex-master", "work-one", "1"],
    )
    assert launch() == 0
    assert capsys.readouterr().out == "started\n"
    sys.argv[-1] = "-1"
    assert launch() == 64
    assert capsys.readouterr().out == ""


def test_v2_worker_order_mcp_can_set_its_own_process_group() -> None:
    assert {
        rule for rule in _rules() if rule[0] == AGENT and rule[2] == "process"
    } == {(AGENT, "self", "process", "setpgid")}


def test_v2_worker_order_mcp_uses_the_verified_launcher(monkeypatch, capsys) -> None:
    import io
    import json
    import runpy
    import sys
    from types import SimpleNamespace

    from the_hive import fleet_worker_order_ingress as ingress

    path = POLICY.parents[1] / "libexec" / "the-hive-agent-launcher"
    launch = runpy.run_path(str(path))["main"]
    submitted = []
    answers_read = []
    order = {"request_id": "1" * 32, "repo_id": "codex-master", "work_package_id": "work-one", "expected_version": 1}

    def submit(request, *, deadline_ns):
        assert deadline_ns > ingress.monotonic_ns()
        submitted.append(json.loads(request.encode()))
        return "started"

    def read_answer(request, *, deadline_ns):
        assert deadline_ns > ingress.monotonic_ns()
        answers_read.append(json.loads(request.encode()))
        return "Worker answer"

    requests = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"id": 2, "method": "tools/list"},
        {"id": 3, "method": "tools/call", "params": {"name": "submit_worker_order", "arguments": order}},
        {"id": 4, "method": "tools/call", "params": {"name": "submit_worker_order", "arguments": order | {"expected_version": True}}},
        {"id": 5, "method": "resources/list"},
        {"id": 6, "method": "prompts/list"},
        {"id": 7, "method": "tools/call", "params": {"name": "read_worker_answer", "arguments": order}},
    ]
    frames = b"".join(json.dumps({"jsonrpc": "2.0", **request}).encode() + b"\n" for request in requests)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(runpy, "run_path", lambda name: {"verify_active_generation": lambda: SimpleNamespace(import_root=str(POLICY))})
    monkeypatch.setattr(ingress, "submit_worker_order", submit)
    monkeypatch.setattr(ingress, "read_worker_answer", read_answer)
    monkeypatch.setattr(sys, "argv", [str(path), "worker-order-mcp"])
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(frames)))
    assert launch() == 0
    initialized, listed, accepted, rejected, resources, prompts, answer = map(
        json.loads, capsys.readouterr().out.splitlines(),
    )
    assert initialized["result"]["serverInfo"]["name"] == ingress.WORKER_ORDER_MCP_NAME
    assert [tool["name"] for tool in listed["result"]["tools"]] == ["submit_worker_order", "read_worker_answer"]
    assert accepted["result"] == {"content": [{"type": "text", "text": "started"}], "isError": False}
    assert rejected["result"] == {"content": [{"type": "text", "text": "invalid_worker_order"}], "isError": True}
    assert resources["result"] == {"resources": []}
    assert prompts["result"] == {"prompts": []}
    assert submitted == [order]
    assert answer["result"]["structuredContent"] == {"status": "completed", "answer": "Worker answer"}
    assert answer["result"]["isError"] is False
    assert answers_read == [order]


@pytest.mark.parametrize(
    ("peer_domain", "peer_suffix", "caller_domain", "caller_suffix", "uid", "expected"),
    [
        (BROKER, "", AGENT, "", 0, True),
        (BROKER, "-s0:c0.c1023", AGENT, "", 0, True),
        (BROKER, "-s0:c0.c1022", AGENT, "", 0, False),
        (AGENT, "-s0:c0.c1023", AGENT, "", 0, False),
        (BROKER, "-s0:c0.c1023", AGENT, "", 1000, False),
        (BROKER, ":c109,c497", AGENT, ":c109,c497", 0, True),
        (BROKER, ":c12,c703", AGENT, ":c12,c703", 0, True),
        (BROKER, ":c109,c498", AGENT, ":c109,c497", 0, False),
        (BROKER, ":c109,c497", BROKER, ":c109,c497", 0, False),
        (BROKER, ":c497,c109", AGENT, ":c497,c109", 0, False),
        (BROKER, ":c109,c1024", AGENT, ":c109,c1024", 0, False),
        (BROKER, ":c109,c497", AGENT, ":c109,c497", 1000, False),
    ],
)
def test_v2_worker_order_pins_the_root_broker_socket_range(
    tmp_path, monkeypatch, peer_domain, peer_suffix, caller_domain, caller_suffix,
    uid, expected,
) -> None:
    import socket
    import struct
    from unittest.mock import call, create_autospec

    from the_hive import fleet_worker_order_ingress as ingress

    caller_context = tmp_path / "current"
    caller_context.write_bytes(
        f"system_u:system_r:{caller_domain}:s0{caller_suffix}\0".encode("ascii")
    )
    monkeypatch.setattr(ingress, "_CALLER_CONTEXT", caller_context)
    peer = create_autospec(socket.socket, instance=True, spec_set=True)
    peer.getsockopt.side_effect = [
        struct.pack("=iii", 10, uid, 0),
        f"system_u:system_r:{peer_domain}:s0{peer_suffix}\0".encode("ascii"),
    ]
    if expected:
        ingress._require_worker_order_broker(peer)
    else:
        with pytest.raises(ValueError, match="Worker order broker unverified"):
            ingress._require_worker_order_broker(peer)
    peer.getsockopt.assert_has_calls([
        call(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        call(socket.SOL_SOCKET, socket.SO_PEERSEC, 255),
    ])


def test_v2_home_boundaries() -> None:
    rules = _rules()
    policy = POLICY.with_suffix(".te").read_text()
    assert f"typeattribute {AGENT} mcs_constrained_type;" in policy
    assert f"typeattribute {BROKER} mcs_constrained_type;" not in policy
    assert {rule for rule in rules if rule[:2] == (BROKER, HOME)} == {
        (BROKER, HOME, "dir", "getattr"),
        (BROKER, HOME, "dir", "search"),
    }
    assert (AGENT, HOME, "file", "write") in rules
    assert (AGENT, HOME, "dir", "ioctl") in rules
    assert f"allowxperm {AGENT} {HOME}:dir ioctl 0x0000;" in policy
    assert not {
        rule
        for rule in rules
        if rule[:2] == (AGENT, BROKER)
        and rule[2] in {"dir", "file", "lnk_file", "process"}
    }


def test_v2_broker_only_observes_cgroup_directory_identity() -> None:
    assert {rule for rule in _rules() if rule[:2] == (BROKER, "cgroup_t")} == {
        (BROKER, "cgroup_t", "dir", "getattr"),
        (BROKER, "cgroup_t", "dir", "search"),
    }


def test_v2_review_projection_is_a_read_only_agent_type() -> None:
    project = "the_hive_review_project_t"
    rules = {rule for rule in _rules() if rule[1] == project}
    assert rules == {
        *((AGENT, project, "dir", permission) for permission in ("getattr", "open", "read", "search")),
        *((AGENT, project, "file", permission) for permission in ("getattr", "map", "open", "read")),
        *((BROKER, project, "dir", permission) for permission in ("getattr", "open", "read", "rename", "search", "setattr")),
        *((BROKER, project, "file", permission) for permission in ("getattr", "open", "read")),
    }
    assert project not in POLICY.with_suffix(".fc").read_text()


def test_v2_broker_only_observes_metadata_of_directly_granted_worker_files() -> None:
    project_file = "the_hive_worker_project_file_t"
    rules = {rule for rule in _rules() if rule[1] == project_file}
    assert rules == {
        (BROKER, project_file, "file", "getattr"),
        *((AGENT, project_file, "file", permission)
          for permission in ("append", "getattr", "lock", "map", "open", "read", "setattr", "write")),
    }
    assert project_file not in POLICY.with_suffix(".fc").read_text()


def test_v2_broker_rechecks_installed_unit_files_and_gateway_without_execution() -> (
    None
):
    gateway = "the_hive_control_gateway_exec_t"
    units = "systemd_unit_file_t"
    assert {
        rule for rule in _rules() if rule[0] == BROKER and rule[1] in (gateway, units)
    } == {
        (BROKER, units, "dir", "search"),
        *(
            (BROKER, label, "file", perm)
            for label in (gateway, units)
            for perm in ("getattr", "open", "read")
        ),
    }


def test_v2_relay_reads_only_its_typed_runtime_credential() -> None:
    rules = _rules()
    policy = POLICY.with_suffix(".te").read_text()
    assert (
        f'type_transition init_t var_run_t:file {RELAY_BINDING} "v1-openai-binding";'
        in policy
    )
    assert {rule for rule in rules if rule[:3] == (RELAY, RELAY_BINDING, "file")} == {
        (RELAY, RELAY_BINDING, "file", permission)
        for permission in ("getattr", "open", "read")
    }
    assert not {rule for rule in rules if rule[:3] == (RELAY, "init_var_run_t", "file")}
    assert (RELAY, "kernel_t", "unix_dgram_socket", "sendto") in rules
    assert (RELAY, "bin_t", "file", "execute_no_trans") not in rules
    ca_bundle = "the_hive_v1_ca_bundle_t"
    assert (
        f'type_transition init_t var_run_t:file {ca_bundle} "the-hive-v1-ca-bundle.pem";'
        in policy
    )
    assert {
        rule for rule in rules if rule[0] == AGENT and rule[1] in (ca_bundle, "cert_t")
    } == {
        (AGENT, ca_bundle, "file", permission)
        for permission in ("getattr", "open", "read")
    }


def test_v2_relay_inherits_a_separate_tcp_listener() -> None:
    rules = _rules()
    assert {rule for rule in rules if rule[:3] == ("init_t", RELAY, "tcp_socket")} == {
        ("init_t", RELAY, "tcp_socket", permission)
        for permission in ("bind", "create", "listen", "read", "setopt", "write")
    }
    assert (RELAY, "self", "tcp_socket", "accept") in rules
    assert (RELAY, "self", "tcp_socket", "bind") not in rules
    assert (RELAY, "self", "tcp_socket", "connect") in rules
    assert (RELAY, "self", "tcp_socket", "shutdown") in rules
    assert {rule for rule in rules if rule[2:] == ("tcp_socket", "name_connect")} == {
        (RELAY, "http_port_t", "tcp_socket", "name_connect"),
        (AGENT, "ephemeral_port_t", "tcp_socket", "name_connect"),
    }
    assert not {rule for rule in rules if rule[2] == "capability"}
    assert {rule for rule in rules if rule[0] == AGENT and rule[2] == "tcp_socket"} == {
        (AGENT, "ephemeral_port_t", "tcp_socket", "name_connect"),
        *(
            (AGENT, "self", "tcp_socket", permission)
            for permission in (
                "connect",
                "create",
                "getattr",
                "getopt",
                "read",
                "setopt",
                "shutdown",
                "write",
            )
        ),
    }


def test_v2_exact_file_contexts() -> None:
    contexts = POLICY.with_suffix(".fc").read_text()
    assert r"/run/the-hive-home-broker/broker\.sock -s " in contexts
    assert r"/run/the-hive-home-broker/v1-stdio\.sock -s " in contexts
    assert "/run/the-hive-home-broker -d " in contexts
    assert r"/run/the-hive-v1-regular-[0-9a-f]{64}\.json -- system_u:object_r:the_hive_home_broker_config_t:s0" in contexts
    assert [line for line in contexts.splitlines() if "the-hive-pool-usage" in line] == [
        "/run/the-hive-pool-usage -d system_u:object_r:the_hive_home_broker_config_t:s0",
        r"/run/the-hive-pool-usage/pool-start-usage\.json -- "
        "system_u:object_r:the_hive_home_broker_config_t:s0",
    ]
    assert "/usr/libexec/the-hive-v1-openai-relay -- " in contexts
    assert (
        r"/run/credentials/the-hive-v1-openai-relay\.service/v1-openai-binding -- "
        f"system_u:object_r:{RELAY_BINDING}:s0" in contexts
    )
    assert "the-hive-home-broker\\.sock" not in contexts
    assert "/run/the-hive-agent/home" not in contexts

    (home_rule,) = (
        line.split()[0] for line in contexts.splitlines() if f":{HOME}:" in line
    )
    for allowed in ("c0,c1", "c9,c1023/config.toml", "c100,c1000/sessions/item"):
        assert re.fullmatch(home_rule, f"/var/lib/private/the-hive-agent-{allowed}")
    for denied in ("c00,c1", "c2,c1024", "c2,c3.extra", "c2,c3x/sessions/item"):
        assert not re.fullmatch(home_rule, f"/var/lib/private/the-hive-agent-{denied}")


def test_v2_module_and_file_contexts_package(tmp_path: Path) -> None:
    checkmodule = shutil.which("checkmodule")
    package = shutil.which("semodule_package")
    if checkmodule is None or package is None:
        pytest.skip("Fedora SELinux module compiler tools are unavailable")

    mod = tmp_path / POLICY.with_suffix(".mod").name
    pp = tmp_path / POLICY.with_suffix(".pp").name
    subprocess.run(
        [checkmodule, "-M", "-m", "-o", mod, POLICY.with_suffix(".te")], check=True
    )
    subprocess.run(
        [package, "-o", pp, "-m", mod, "-f", POLICY.with_suffix(".fc")], check=True
    )
    assert pp.stat().st_size > mod.stat().st_size
