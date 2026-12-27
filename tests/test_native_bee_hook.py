import json
import importlib.util
import io
import os
import runpy
import subprocess
import sys
import time
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK = REPO_ROOT / "hooks" / "native_bee_event.py"
SPAWN_HOOK = REPO_ROOT / "hooks" / "native_spawn_admission.py"
HOOKS_MANIFEST = REPO_ROOT / "hooks" / "hooks.json"
PLUGIN_MANIFEST = REPO_ROOT / ".codex-plugin" / "plugin.json"
APP_MANIFEST = REPO_ROOT / ".app.json"
HOOK_ABI_V1_LAUNCHER = "/usr/local/libexec/the-hive/hook-abi/v1/launcher"
NATIVE_BEE_EVENT_COMMAND = f"{HOOK_ABI_V1_LAUNCHER} native_bee_event"
NATIVE_BEE_PRE_TOOL_USE_COMMAND = f"{HOOK_ABI_V1_LAUNCHER} native_bee_event_pre_tool_use"
NATIVE_SPAWN_ADMISSION_COMMAND = f"{HOOK_ABI_V1_LAUNCHER} native_spawn_admission"


def test_native_registry_write_recovers_only_a_newer_held_session_end(
    tmp_path, monkeypatch, private_pin_host
):
    from the_hive import native_registry
    from the_hive.hook_session_pin_store import HookSessionPinStoreV1

    pins = HookSessionPinStoreV1.create_at(tmp_path / "pins")
    monkeypatch.setattr(HookSessionPinStoreV1, "open_at", classmethod(lambda cls, root: pins))
    digest = "sha256:" + "a" * 64
    release = {
        "generation": "one",
        "runtime_manifest_digest": digest,
        "hooks": {"native_bee_event": digest, "native_spawn_admission": digest},
    }
    for session in ("interrupted", "resumed", "newer-registry", "future"):
        pins.bind_session(session_id=session, now_unix_ns=1_000_000_000, **release)
        end_ns = 9_000_000_000 if session == "future" else 3_000_000_000
        pins.end_session(session_id=session, now_unix_ns=end_ns)
    pins.resume_session(session_id="resumed", now_unix_ns=4_000_000_000, **release)

    sessions = [
        {"session_id": session, "activity_state": "active", "updated_at": timestamp}
        for session, timestamp in [
            ("interrupted", 2), ("resumed", 2), ("newer-registry", 4),
            ("future", 2), ("missing-pin", 2),
        ]
    ]
    agents = [
        {"session_id": "interrupted", "agent_id": agent, "agent_type": "worker",
         "activity_state": activity, "updated_at": timestamp}
        for agent, activity, timestamp in [
            ("unfinished", "active", 2), ("completed", "completed", 2),
            ("newer-child", "active", 4),
        ]
    ]
    document = {"schema_version": 2, "sessions": sessions, "agents": agents, "reservations": []}
    with native_registry.held_registry_encoding(document, now=5) as encoded:
        assert native_registry.current_encoding_pin_guard().session_ids() == frozenset(
            {"interrupted", "resumed", "newer-registry", "future"}
        )
    recovered = json.loads(encoded)
    expected_sessions = [{**sessions[0], "activity_state": "ended", "updated_at": 3.0}, *sessions[1:]]
    expected_agents = [{**agents[0], "activity_state": "unconfirmed", "updated_at": 3.0}, *agents[1:]]
    assert recovered["sessions"] == expected_sessions
    assert recovered["agents"] == expected_agents
    assert document["sessions"][0]["activity_state"] == "active"
    with native_registry.held_registry_encoding(recovered, now=5) as retried:
        assert retried == encoded


def test_standalone_native_events_use_the_bound_registry_owner(
    tmp_path, monkeypatch, capsys, private_pin_host
):
    from the_hive import native_registry, server
    from the_hive.hook_session_pin_store import HookSessionPinStoreV1
    from lifecycle_owner_fixture import create_owner_fixture

    fixture_root = tmp_path / "lifecycle"
    fixture_root.mkdir(mode=0o700)
    fixture = create_owner_fixture(fixture_root)
    state = tmp_path / "native"
    state.mkdir(mode=0o700)
    path = state / "native-agents.json"
    pin_store = HookSessionPinStoreV1.create_at(tmp_path / "pins")
    monkeypatch.setattr(native_registry.HookSessionPinStoreV1, "open_at",
                        classmethod(lambda cls, root: pin_store))
    monkeypatch.setattr(server, "STATE_ROOT", state)
    monkeypatch.setattr(server, "LOCK_DIR", state / "locks")
    monkeypatch.setattr(server, "NATIVE_AGENT_REGISTRY_FILE", path)
    monkeypatch.setattr(server, "NATIVE_AGENT_REGISTRY_LOCK_FILE",
                        state / "locks" / "native-agents.lock")
    hook = runpy.run_path(str(HOOK))
    handler = hook["_record_native_event"]
    try:
        # Without the existing owner, a well-formed event cannot create a
        # registry or fall back to another writer.
        monkeypatch.setattr(server, "_compose_resource_gate_runtime", lambda **kwargs: None)
        handler({"hook_event_name": "SessionStart", "session_id": "unbound"})
        assert capsys.readouterr().err == "error_code=native_lifecycle_protection_unavailable\n"
        assert not path.exists()

        compositions = []
        expired = {
            "reservation_id": "expired",
            "kind": "native_spawn",
            "created_at": 1,
            "parent_session_id": "bound",
        }
        reservations = [
            {**expired, "reservation_id": f"live-{index}", "created_at": time.time()}
            for index in range(2)
        ]
        path.write_text(json.dumps({
            "schema_version": 2, "agents": [], "sessions": [],
            "reservations": [expired, *reservations],
        }), encoding="utf-8")
        path.chmod(0o600)
        reserved_before_write = []
        reserve = server.WorktreeLifecycleStore.reserve_native_reference

        def observe_reservation(store, *, reference_id, now):
            reserve(store, reference_id=reference_id, now=now)
            if not reserved_before_write:
                assert reference_id == "native-registry-cleanup"
                assert json.loads(path.read_bytes())["reservations"] == [expired, *reservations]
            reserved_before_write.append(reference_id)

        monkeypatch.setattr(server.WorktreeLifecycleStore, "reserve_native_reference",
                            observe_reservation)

        def compose(*, repository_roots, probe_cgroup):
            assert repository_roots is None and probe_cgroup is False
            compositions.append(True)
            return server.ResourceGateRuntime(
                state=fixture.runtime.state,
                expected_boot_id="private-test",
                now_utc=lambda: None,
                monotonic_ns=lambda: 0,
                cgroup_profile=None,
                cgroup_adapter=None,
            )

        monkeypatch.setattr(server, "_compose_resource_gate_runtime", compose)
        handler({"hook_event_name": "SessionStart", "session_id": []})
        assert compositions == []
        with fixture.bindings():
            handler({"hook_event_name": "SessionStart", "session_id": "bound"})
            assert capsys.readouterr().err == ""
            initialized = json.loads(path.read_bytes())
            assert initialized["sessions"][0]["activity_state"] == "active"
            assert initialized["reservations"] == reservations
            assert reserved_before_write == ["native-registry-cleanup"]
            original_inode = path.stat().st_ino
            for event in ("UserPromptSubmit", "Stop"):
                handler({"hook_event_name": event, "session_id": "bound"})
                assert capsys.readouterr().err == ""
                assert path.stat().st_ino == original_inode
                assert reserved_before_write == ["native-registry-cleanup"]
            handler({
                "hook_event_name": "SubagentStart", "session_id": "bound",
                "agent_id": "bound-child", "agent_type": "worker",
            })
            assert capsys.readouterr().err == ""
            with_child = json.loads(path.read_bytes())
            assert with_child["reservations"] == reservations[1:]
            assert with_child["agents"][0]["activity_state"] == "active"
            handler({"hook_event_name": "SessionEnd", "session_id": "bound"})
            assert capsys.readouterr().err == ""
            updated = json.loads(path.read_bytes())
            assert [(row["session_id"], row["activity_state"]) for row in updated["sessions"]] == [
                ("bound", "ended"),
            ]

            assert updated["agents"][0]["activity_state"] == "unconfirmed"
            before = path.read_bytes()
            monkeypatch.setattr(server, "MAX_NATIVE_AGENT_REGISTRY_BYTES", len(before))
            handler({"hook_event_name": "SessionStart", "session_id": "x" * 128})
            assert capsys.readouterr().err == "error_code=native_registry_byte_budget_exceeded\n"
            assert path.read_bytes() == before
        assert len(compositions) == 6
    finally:
        fixture.close()


def test_hook_configuration_drift_is_rejected_before_native_owner(tmp_path, monkeypatch):
    from the_hive.hive.lifecycle_owner import HostLifecycleSource
    from the_hive.hive.state import HiveStateError, HiveStateStore

    host = HiveStateStore(tmp_path / "host")
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    config, classes = (tmp_path / name for name in ("codex-hive.json", "codex-agent-classes.json"))
    config.write_bytes(b'{"changed": true}')
    classes.write_bytes(b"{}")
    native = tmp_path / "native-agents.json"
    monkeypatch.setattr(HiveStateStore, "canonical_host", classmethod(lambda cls: host))
    source = HostLifecycleSource(
        config_path=config,
        classes_path=classes,
        state_root=state,
        native_registry_path=native,
        runtime_inputs={config: b"{}", classes: b"{}"},
    )

    with pytest.raises(HiveStateError, match="^lifecycle_runtime_configuration_changed$"):
        with source.hold():
            pytest.fail("changed configuration reached the Native owner")
    assert not native.exists()


@contextmanager
def _bound_native_registry(
    state_root: Path, *, codex_home: Path | None = None, lock_dir: Path | None = None
):
    """Provide an enrolled private owner for native registry integration tests."""
    from lifecycle_owner_fixture import create_owner_fixture
    from the_hive import server
    from the_hive.hive.state import HiveStateStore
    from the_hive.hook_session_pin_store import HookSessionPinStoreV1

    with tempfile.TemporaryDirectory(prefix="native-owner-", dir=state_root.parent) as tmp:
        work = Path(tmp)
        lock_dir = lock_dir or work / "registry-locks"
        host = HiveStateStore(work / "pin-host")
        with patch.object(HiveStateStore, "canonical_host", classmethod(lambda cls: host)):
            fixture = create_owner_fixture(work)
            try:
                pins = HookSessionPinStoreV1.create_at(work / "pins")
                runtime = server.ResourceGateRuntime(
                    state=fixture.runtime.state,
                    expected_boot_id="private-test",
                    now_utc=lambda: None,
                    monotonic_ns=lambda: 0,
                    cgroup_profile=None,
                    cgroup_adapter=None,
                )
                with (
                    fixture.bindings(),
                    patch.dict(
                        os.environ,
                        {
                            "PLUGIN_ROOT": str(REPO_ROOT),
                            "CODEX_MASTER_MCP_STATE": str(state_root),
                            "CODEX_HOME": str(codex_home or work / "codex-home"),
                        },
                    ),
                    patch.object(sys, "path", list(sys.path)),
                    patch.object(
                        server, "_trusted_managed_tmux_session_for_home", return_value=None
                    ),
                    patch.multiple(
                        server,
                        STATE_ROOT=state_root,
                        LOCK_DIR=lock_dir,
                        NATIVE_AGENT_REGISTRY_FILE=state_root / "native-agents.json",
                        NATIVE_AGENT_REGISTRY_LOCK_FILE=lock_dir / "native-agents.lock",
                    ),
                    patch.object(
                        HookSessionPinStoreV1, "open_at", classmethod(lambda cls, root: pins)
                    ),
                    server._resource_gate_runtime_scope(runtime),
                ):
                    yield pins
            finally:
                fixture.close()


def _run_registry_lock_contender(state_root: Path, lock_dir: Path, ready: Path) -> int:
    import fcntl

    from the_hive import server

    with _bound_native_registry(state_root, lock_dir=lock_dir):
        real_lock = server.native_agent_registry_lock
        first = True

        @contextmanager
        def observed_lock():
            nonlocal first
            if first:
                first = False
                # Demonstrate contention on the exact file before waiting.
                with server.NATIVE_AGENT_REGISTRY_LOCK_FILE.open("r+") as lock_file:
                    try:
                        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        ready.touch(exist_ok=False)
                    else:
                        raise AssertionError("server did not hold the native registry lock")
            # Exercise the real blocking lock without the runtime's short
            # operational timeout affecting this test's scheduling.
            with real_lock(timeout_seconds=0):
                yield

        with patch.object(server, "native_agent_registry_lock", observed_lock):
            return runpy.run_path(str(HOOK))["main"]()


class NativeBeeHookTest(unittest.TestCase):
    def run_hook(
        self,
        payload: str,
        *,
        state_root: Path | None = None,
        codex_home: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PLUGIN_ROOT"] = str(REPO_ROOT)
        if state_root is not None:
            env["CODEX_MASTER_MCP_STATE"] = str(state_root)
        if codex_home is not None:
            env["CODEX_HOME"] = str(codex_home)
        return subprocess.run(
            [sys.executable, str(HOOK)],
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
            check=False,
        )

    @contextmanager
    def bound_event_hook(self, state_root: Path, *, codex_home: Path | None = None):
        with _bound_native_registry(state_root, codex_home=codex_home):
            hook = runpy.run_path(str(HOOK))["main"]

            def run(payload: str) -> subprocess.CompletedProcess[str]:
                stdin = SimpleNamespace(buffer=io.BytesIO(payload.encode("utf-8")))
                stdout, stderr = io.StringIO(), io.StringIO()
                with (
                    patch.object(sys, "stdin", stdin),
                    patch.object(sys, "stdout", stdout),
                    patch.object(sys, "stderr", stderr),
                ):
                    code = hook()
                return subprocess.CompletedProcess(
                    [str(HOOK)], code, stdout.getvalue(), stderr.getvalue()
                )

            yield run

    def run_spawn_hook(
        self, payload: str, *, state_root: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PLUGIN_ROOT"] = str(REPO_ROOT)
        if state_root is not None:
            env["CODEX_MASTER_MCP_STATE"] = str(state_root)
        return subprocess.run(
            [sys.executable, str(SPAWN_HOOK)],
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
            check=False,
        )

    def test_hooks_manifest_uses_official_event_group_schema(self) -> None:
        payload = json.loads(HOOKS_MANIFEST.read_text(encoding="utf-8"))
        hooks = payload["hooks"]
        events = [
            "PreToolUse",
            "PostToolUse",
            "SessionStart",
            "UserPromptSubmit",
            "SubagentStart",
            "SubagentStop",
            "Stop",
            "SessionEnd",
        ]

        self.assertEqual(list(hooks), events)
        expected_by_event = {
            "PreToolUse": [
                {
                    "matcher": (
                        "spawn_agent|multi_agent_v1__spawn_agent|"
                        "collaborationspawn_agent|collaboration__spawn_agent"
                    ),
                    "hooks": [
                        {
                            "type": "command",
                            "command": NATIVE_SPAWN_ADMISSION_COMMAND,
                            "timeout": 10,
                        }
                    ],
                },
                {
                    "matcher": (
                        "send_input|multi_agent_v1__send_input|resume_agent|"
                        "multi_agent_v1__resume_agent|send_message|followup_task|"
                        "collaborationsend_message|collaboration__send_message|"
                        "collaborationfollowup_task|collaboration__followup_task"
                    ),
                    "hooks": [
                        {
                            "type": "command",
                            "command": NATIVE_BEE_PRE_TOOL_USE_COMMAND,
                            "timeout": 10,
                        }
                    ],
                },
            ],
            "PostToolUse": [
                {
                    "matcher": "wait_agent|multi_agent_v1__wait_agent|close_agent|multi_agent_v1__close_agent",
                    "hooks": [
                        {
                            "type": "command",
                            "command": NATIVE_BEE_EVENT_COMMAND,
                            "timeout": 60,
                        }
                    ],
                }
            ],
            "SessionStart": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": NATIVE_BEE_EVENT_COMMAND,
                            "timeout": 120,
                        }
                    ],
                }
            ],
            "SessionEnd": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": NATIVE_BEE_EVENT_COMMAND,
                            "timeout": 3,
                        }
                    ],
                }
            ],
        }
        default = {
            "hooks": [
                {
                    "type": "command",
                    "command": NATIVE_BEE_EVENT_COMMAND,
                    "timeout": 60,
                }
            ]
        }
        for event in events:
            with self.subTest(event=event):
                self.assertEqual(hooks[event], expected_by_event.get(event, [default]))

    def test_hooks_manifest_uses_only_the_immutable_abi_v1_launcher_and_allowlisted_hook_names(
        self,
    ) -> None:
        payload = json.loads(HOOKS_MANIFEST.read_text(encoding="utf-8"))
        commands = [
            hook["command"]
            for event_hooks in payload["hooks"].values()
            for registration in event_hooks
            for hook in registration["hooks"]
        ]

        self.assertEqual(
            set(commands),
            {
                NATIVE_BEE_EVENT_COMMAND,
                NATIVE_BEE_PRE_TOOL_USE_COMMAND,
                NATIVE_SPAWN_ADMISSION_COMMAND,
            },
        )
        for command in commands:
            with self.subTest(command=command):
                self.assertNotIn("${", command)
                self.assertNotIn("python", command.casefold())
                self.assertNotIn("cache", command.casefold())
                self.assertNotIn("hooks/", command)

    def test_spawn_hook_rejects_invalid_json_with_structured_deny(self) -> None:
        completed = self.run_spawn_hook("{")
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, "")
        output = json.loads(completed.stdout)
        specific = output["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "PreToolUse")
        self.assertEqual(specific["permissionDecision"], "deny")
        self.assertIn("error_code=", specific["permissionDecisionReason"])

    def test_spawn_hook_rejects_oversized_input_without_echoing_secrets(self) -> None:
        sentinel = "SECRET_SPAWN_INPUT"
        completed = self.run_spawn_hook(
            json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "spawn_agent",
                    "session_id": "parent",
                    "secret": sentinel,
                }
            )
            + "x" * 70000
        )
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stderr, "")
        specific = json.loads(completed.stdout)["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "PreToolUse")
        self.assertEqual(specific["permissionDecision"], "deny")
        self.assertNotIn(sentinel, completed.stdout)

    def test_spawn_hook_rejects_disallowed_gpt_before_loading_server(self) -> None:
        hook = runpy.run_path(str(SPAWN_HOOK))
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_input": {"model": "gpt-6.2-terra"},
            "session_id": "019fc541-a1e2-7a63-a4bf-b307fcb78457",
            "cwd": str(REPO_ROOT),
        }
        for tool in (
            "spawn_agent",
            "collaborationspawn_agent",
            "collaboration__spawn_agent",
        ):
            request = json.dumps({**payload, "tool_name": tool}).encode()
            stdin = SimpleNamespace(buffer=io.BytesIO(request))
            with (
                self.subTest(tool=tool),
                patch.dict(sys.modules, {"the_hive.server": None}),
                patch.object(sys, "stdin", stdin),
                patch.object(sys, "stdout", new_callable=io.StringIO) as stdout,
            ):
                self.assertEqual(hook["main"](), 0)
                specific = json.loads(stdout.getvalue())["hookSpecificOutput"]
                self.assertEqual(specific["permissionDecision"], "deny")
                self.assertIn(
                    "error_code=retired_model_unavailable",
                    specific["permissionDecisionReason"],
                )

    def test_spawn_without_reasoning_evidence_denies_before_loading_server(self) -> None:
        hook = runpy.run_path(str(SPAWN_HOOK))
        for tool, model in (
            ("spawn_agent", None),
            ("multi_agent_v1__spawn_agent", "gpt-6-sol"),
            ("collaborationspawn_agent", "gpt-6-luna"),
            ("collaboration__spawn_agent", "gpt-6-astra"),
        ):
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": {"model": model, "reasoning_effort": "low"},
                "session_id": "test_parent",
                "cwd": str(REPO_ROOT),
            }
            stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode()))
            with (
                self.subTest(tool=tool, model=model),
                patch.dict(sys.modules, {"the_hive.server": None}),
                patch.object(sys, "stdin", stdin),
                patch.object(sys, "stdout", new_callable=io.StringIO) as stdout,
            ):
                self.assertEqual(hook["main"](), 0)
                specific = json.loads(stdout.getvalue())["hookSpecificOutput"]
                self.assertEqual(specific["permissionDecision"], "deny")
                self.assertIn(
                    "error_code=native_reasoning_unattested",
                    specific["permissionDecisionReason"],
                )

    def test_v2_agent_load_hooks_reject_unbound_targets_before_loading_server(self) -> None:
        for tool in (
            "collaborationsend_message",
            "collaboration__send_message",
            "collaborationfollowup_task",
            "collaboration__followup_task",
        ):
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "session_id": "test_parent",
                "tool_input": {"target": "/root/child"},
            }
            stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode()))
            with (
                self.subTest(tool=tool),
                patch.dict(
                    sys.modules,
                    {"the_hive.server": None, "the_hive.worktree_lifecycle": None},
                ),
                patch.object(sys, "stdin", stdin),
                patch.object(sys, "stdout", new_callable=io.StringIO) as stdout,
            ):
                hook = runpy.run_path(str(HOOK))
                self.assertEqual(hook["main"](), 0)
                specific = json.loads(stdout.getvalue())["hookSpecificOutput"]
                self.assertEqual(specific["permissionDecision"], "deny")
                self.assertIn(
                    "native_resume_target_unbound",
                    specific["permissionDecisionReason"],
                )

    def test_spawn_hook_allows_valid_payload_without_output(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "native_spawn_admission_test", SPAWN_HOOK
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader if spec is not None else None)
        module = importlib.util.module_from_spec(spec)
        self.assertIsNotNone(spec.loader if spec is not None else None)
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "spawn_agent",
            "tool_input": {"task": "inspect", "scope": []},
            "session_id": "019fc541-a1e2-7a63-a4bf-b307fcb78457",
            "cwd": str(REPO_ROOT),
        }
        stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode("utf-8")))
        with (
            patch.object(sys, "stdin", stdin),
            patch.object(sys, "stdout", new_callable=io.StringIO) as stdout,
            patch.object(sys, "stderr", new_callable=io.StringIO) as stderr,
            patch(
                "the_hive.selection.model_policy.native_reasoning_evidence_available",
                return_value=True,
            ),
            patch(
                "the_hive.server.reserve_native_agent_spawn",
                return_value={"allowed": True, "reservation_id": "res-token"},
            ) as reserve,
        ):
            assert spec is not None and spec.loader is not None
            spec.loader.exec_module(module)
            result = module.main()

        self.assertEqual(result, 0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        reserve.assert_called_once_with(payload)

    def test_plugin_and_app_manifests_bind_only_the_canonical_the_hive_identity(
        self,
    ) -> None:
        payload = json.loads(PLUGIN_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(payload["name"], "the-hive")
        self.assertEqual(payload["homepage"], "https://github.com/H234598/the-hive")
        self.assertEqual(payload["repository"], "https://github.com/H234598/the-hive")
        self.assertIn("the-hive-mcp", payload["description"])
        self.assertNotIn("codex-master-mcp", payload["description"])
        self.assertNotIn("compatibility alias", payload["description"].casefold())
        self.assertNotIn(
            "compatibility alias", payload["interface"]["longDescription"].casefold()
        )
        self.assertEqual(payload["hooks"], "./hooks/hooks.json")
        self.assertEqual(
            json.loads(APP_MANIFEST.read_text(encoding="utf-8"))["apps"],
            {"the-hive": {"id": "connector_26697a678b7ec999dc005131eb5c087c"}},
        )

    def test_hooks_import_only_the_canonical_python_server_package(self) -> None:
        for hook in (HOOK, SPAWN_HOOK):
            source = hook.read_text(encoding="utf-8")
            self.assertIn("from the_hive.server import", source)
            self.assertNotIn("from codex_master.server import", source)

    def test_pretooluse_spawn_hook_denies_when_state_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            completed = self.run_spawn_hook(
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "spawn_agent",
                        "tool_input": {"task": "work"},
                        "session_id": "thr_parent",
                        "cwd": str(Path(tmpdir)),
                    }
                ),
                state_root=Path(tmpdir) / "state",
            )

        self.assertEqual(completed.returncode, 0)
        output = json.loads(completed.stdout)
        hook_output = output["hookSpecificOutput"]
        self.assertEqual(hook_output["hookEventName"], "PreToolUse")
        self.assertEqual(hook_output["permissionDecision"], "deny")
        self.assertIn("error_code=", hook_output["permissionDecisionReason"])

    def test_hooks_manifest_registers_blocking_spawn_pretooluse_matcher(self) -> None:
        payload = json.loads(HOOKS_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(
            payload["hooks"]["PreToolUse"][0]["matcher"],
            "spawn_agent|multi_agent_v1__spawn_agent|"
            "collaborationspawn_agent|collaboration__spawn_agent",
        )

    def test_session_start_initializes_empty_registry(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            completed = run_hook(
                json.dumps(
                    {"hook_event_name": "SessionStart", "session_id": "thr_parent"}
                ),
            )

            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(completed.stderr, "")
            state = json.loads(
                (state_root / "native-agents.json").read_text(encoding="utf-8")
            )
            self.assertEqual(state["schema_version"], 2)
            self.assertEqual(state["agents"], [])
            self.assertEqual(len(state["sessions"]), 1)
            self.assertEqual(
                {
                    key: value
                    for key, value in state["sessions"][0].items()
                    if key != "updated_at"
                },
                {"session_id": "thr_parent", "activity_state": "active"},
            )

    def test_registry_retains_all_managed_referenced_history_on_hook_server_roundtrip(
        self,
    ) -> None:
        from the_hive import server as server_module

        self.assertEqual(server_module.MAX_NATIVE_AGENT_RECORDS, 1024)
        self.assertEqual(server_module.MAX_NATIVE_SESSION_RECORDS, 1024)
        for original_count in (64, 1023, 1024):
            with (
                self.subTest(original_count=original_count),
                tempfile.TemporaryDirectory() as tmpdir,
            ):
                state_root = Path(tmpdir) / "state"
                state_root.mkdir(mode=0o700)
                registry_path = state_root / "native-agents.json"
                rows = range(original_count)
                seed = {
                    "schema_version": 2,
                    "agents": [
                        {
                            "session_id": f"parent_{i}",
                            "agent_id": f"agent_{i}",
                            "agent_type": "worker",
                            "activity_state": "completed",
                            "updated_at": 1.0,
                        }
                        for i in rows
                    ],
                    "sessions": [
                        {
                            "session_id": f"parent_{i}",
                            "managed_session": f"managed_{i}",
                            "activity_state": "ended",
                            "updated_at": 1.0,
                        }
                        for i in rows
                    ],
                    "reservations": [],
                }
                with self.bound_event_hook(state_root) as run_hook:
                    server_module._write_native_agent_registry(seed)
                    completed = run_hook(
                        json.dumps(
                            {
                                "hook_event_name": "SubagentStart",
                                "session_id": "new_parent",
                                "agent_id": "new_agent",
                                "agent_type": "worker",
                            }
                        ),
                    )
                    self.assertEqual(completed.returncode, 0)
                    self.assertEqual(completed.stderr, "")
                    stored = json.loads(registry_path.read_text(encoding="utf-8"))
                    normalized, read_state = (
                        server_module._read_native_agent_registry_read_only()
                    )
                    if original_count == 1024:
                        overfull = {
                            **seed,
                            "agents": [*seed["agents"], stored["agents"][-1]],
                            "sessions": [*seed["sessions"], stored["sessions"][-1]],
                        }
                        server_module._write_native_agent_registry(overfull)
                        server_trimmed = json.loads(
                            registry_path.read_text(encoding="utf-8")
                        )
                        self.assertEqual(
                            server_trimmed["agents"][0]["agent_id"], "agent_0"
                        )
                        self.assertEqual(
                            server_trimmed["sessions"][0]["managed_session"],
                            "managed_0",
                        )
                self.assertEqual(read_state, "ready")
                self.assertEqual(normalized, stored)
                self.assertEqual(len(stored["agents"]), original_count + 1)
                self.assertEqual(len(stored["sessions"]), original_count + 1)
                first_retained = 0
                self.assertEqual(
                    stored["agents"][0]["agent_id"], f"agent_{first_retained}"
                )
                self.assertEqual(
                    stored["sessions"][0]["managed_session"],
                    f"managed_{first_retained}",
                )
                self.assertEqual(stored["agents"][-1]["agent_id"], "new_agent")
                self.assertEqual(stored["sessions"][-1]["session_id"], "new_parent")

        maximal = {
            "schema_version": 2,
            "agents": [
                {
                    "session_id": f"{index:04x}" + "s" * 124,
                    "agent_id": f"{index:04x}" + "a" * 124,
                    "agent_type": "t" * 64,
                    "activity_state": "unconfirmed",
                    "updated_at": -1.7976931348623157e308,
                }
                for index in range(1024)
            ],
            "sessions": [
                {
                    "session_id": f"{index:04x}" + "s" * 124,
                    "managed_session": "m" * 128,
                    "activity_state": "active",
                    "updated_at": -1.7976931348623157e308,
                }
                for index in range(1024)
            ],
            "reservations": [
                {
                    "reservation_id": f"{index:04x}" + "r" * 124,
                    "kind": "headless_inflight",
                    "created_at": -1.7976931348623157e308,
                    "agent": "a" * 128,
                    "assignment_id": "i" * 128,
                }
                for index in range(64)
            ],
        }
        self.assertEqual(
            len(server_module._native_agent_normalize_registry(maximal)["sessions"]),
            1024,
        )
        self.assertLessEqual(
            len((json.dumps(maximal, sort_keys=True) + "\n").encode()), 1024 * 1024
        )

    def test_session_start_preserves_parallel_parent_state(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            first = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "SubagentStart",
                        "session_id": "parent-one",
                        "agent_id": "worker-one",
                        "agent_type": "worker",
                    }
                ),
            )
            second = run_hook(
                json.dumps(
                    {"hook_event_name": "SessionStart", "session_id": "parent-two"}
                ),
            )

            self.assertEqual(first.returncode, 0)
            self.assertEqual(second.returncode, 0)
            state = json.loads(
                (state_root / "native-agents.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                {
                    (record["session_id"], record["agent_id"])
                    for record in state["agents"]
                },
                {("parent-one", "worker-one")},
            )
            self.assertEqual(
                {record["session_id"] for record in state["sessions"]},
                {"parent-one", "parent-two"},
            )

    def test_subagent_start_stores_only_allowlisted_state(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            transcript_marker = "/tmp/SECRET_TRANSCRIPT_PATH.jsonl"
            message_marker = "SECRET_LAST_ASSISTANT_MESSAGE"
            completed = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "SubagentStart",
                        "session_id": "thr_parent",
                        "agent_id": "agent_1",
                        "agent_type": "worker",
                        "agent_transcript_path": transcript_marker,
                        "last_assistant_message": message_marker,
                    }
                ),
            )

            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(completed.stderr, "")
            state_text = (state_root / "native-agents.json").read_text(encoding="utf-8")
            state = json.loads(state_text)
            self.assertEqual(state["schema_version"], 2)
            self.assertEqual(len(state["agents"]), 1)
            row = state["agents"][0]
            self.assertEqual(
                {key: value for key, value in row.items() if key != "updated_at"},
                {
                    "session_id": "thr_parent",
                    "agent_id": "agent_1",
                    "agent_type": "worker",
                    "activity_state": "active",
                },
            )
            self.assertIsInstance(row["updated_at"], (int, float))
            self.assertNotIn("agent_transcript_path", row)
            self.assertNotIn("last_assistant_message", row)
            self.assertNotIn('"agent_transcript_path"', state_text)
            self.assertNotIn('"last_assistant_message"', state_text)
            self.assertNotIn(transcript_marker, state_text)
            self.assertNotIn(message_marker, state_text)

    def test_subagent_stop_returns_json_object_line(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            completed = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "SubagentStop",
                        "session_id": "thr_parent",
                        "agent_id": "agent_1",
                    }
                ),
            )

            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "{}\n")
            self.assertEqual(completed.stderr, "")

    def test_completed_subagent_is_counted_only_while_a_resumed_turn_runs(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            for payload in (
                {
                    "hook_event_name": "SubagentStart",
                    "session_id": "thr_parent",
                    "agent_id": "agent_1",
                    "agent_type": "explorer",
                },
                {
                    "hook_event_name": "SubagentStop",
                    "session_id": "thr_parent",
                    "agent_id": "agent_1",
                },
            ):
                completed = run_hook(json.dumps(payload))
                self.assertEqual(completed.returncode, 0)

            state_path = state_root / "native-agents.json"
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state["agents"][0]["activity_state"], "completed")

            resumed = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "UserPromptSubmit",
                        "session_id": "agent_1",
                    }
                ),
            )
            self.assertEqual(resumed.returncode, 0)
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state["agents"][0]["activity_state"], "active")

            stopped = run_hook(
                json.dumps({"hook_event_name": "Stop", "session_id": "agent_1"}),
            )
            self.assertEqual(stopped.returncode, 0)
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state["agents"][0]["activity_state"], "completed")

    def test_parent_tool_hooks_count_a_resumed_subagent_turn(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(
                Path(tmpdir) / "state", codex_home=Path(tmpdir) / "codex-home"
            ) as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            codex_home = Path(tmpdir) / "codex-home"
            child = "01994352-5800-7000-8000-000000000001"
            transcript = (
                codex_home / "sessions/2025/09/12" / f"rollout-test-{child}.jsonl"
            )
            transcript.parent.mkdir(parents=True)
            records = [
                {
                    "type": "session_meta",
                    "payload": {
                        "id": child,
                        "source": {
                            "subagent": {
                                "thread_spawn": {"parent_thread_id": "thr_parent"}
                            }
                        },
                    },
                },
                {"type": "turn_context", "payload": {"model": "gpt-6-sol"}},
                {
                    "type": "response_item",
                    "payload": {"output": "x" * (2 * 1024 * 1024)},
                },
            ]
            transcript.write_text(
                "".join(json.dumps(record) + "\n" for record in records),
                encoding="utf-8",
            )
            for payload in (
                {
                    "hook_event_name": "SubagentStart",
                    "session_id": "thr_parent",
                    "agent_id": child,
                    "agent_type": "explorer",
                },
                {
                    "hook_event_name": "SubagentStop",
                    "session_id": "thr_parent",
                    "agent_id": child,
                },
            ):
                self.assertEqual(
                    run_hook(
                        json.dumps(payload)
                    ).returncode,
                    0,
                )

            resume = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "thr_parent",
                    "tool_name": "multi_agent_v1__send_input",
                    "tool_input": {
                        "target": child,
                        "message": "SECRET_RESUME_PROMPT",
                    },
                }
            )
            state_path = state_root / "native-agents.json"
            before = state_path.read_bytes()
            unqualified = run_hook(resume)
            self.assertEqual(unqualified.returncode, 0)
            self.assertEqual(unqualified.stderr, "")
            decision = json.loads(unqualified.stdout)["hookSpecificOutput"]
            self.assertEqual(decision["permissionDecision"], "deny")
            self.assertIn("error_code=native_reasoning_unattested", decision["permissionDecisionReason"])
            self.assertEqual(state_path.read_bytes(), before)

            with (
                patch(
                    "the_hive.selection.model_policy.native_reasoning_evidence_available",
                    return_value=True,
                ),
                patch("the_hive.server._native_reasoning_evidence_available", return_value=True),
                patch(
                    "the_hive.server.spawn_admission_decision", return_value={"allowed": True}
                ) as capacity,
            ):
                resumed = run_hook(resume)
            capacity.assert_called_once_with(enforce_pressure=False)
            state_text = state_path.read_text(encoding="utf-8")
            self.assertEqual(resumed.returncode, 0)
            self.assertEqual(resumed.stdout, "")
            self.assertEqual(
                json.loads(state_text)["agents"][0]["activity_state"], "active"
            )
            self.assertNotIn("SECRET", state_text)

            completed = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "PostToolUse",
                        "session_id": "thr_parent",
                        "tool_name": "multi_agent_v1__wait_agent",
                        "tool_input": {"ids": [child]},
                        "tool_response": {
                            "status": {child: {"completed": "SECRET_AGENT_OUTPUT"}},
                            "timed_out": False,
                        },
                    }
                ),
            )
            state_text = state_path.read_text(encoding="utf-8")
            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(
                json.loads(state_text)["agents"][0]["activity_state"], "completed"
            )
            self.assertNotIn("SECRET", state_text)

    def test_parent_session_lifecycle_keeps_completed_subagent_noncounting(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            for payload in (
                {
                    "hook_event_name": "SubagentStart",
                    "session_id": "thr_parent",
                    "agent_id": "agent_1",
                    "agent_type": "explorer",
                },
                {
                    "hook_event_name": "SubagentStop",
                    "session_id": "thr_parent",
                    "agent_id": "agent_1",
                },
                {"hook_event_name": "SessionEnd", "session_id": "thr_parent"},
                {"hook_event_name": "SessionStart", "session_id": "thr_parent"},
            ):
                completed = run_hook(json.dumps(payload))
                self.assertEqual(completed.returncode, 0)
                self.assertEqual(completed.stderr, "")
                state = json.loads(
                    (state_root / "native-agents.json").read_text(encoding="utf-8")
                )
                if payload["hook_event_name"] == "SessionEnd":
                    self.assertEqual(state["sessions"][0]["activity_state"], "ended")
                if payload["hook_event_name"] == "SessionStart":
                    self.assertEqual(state["sessions"][0]["activity_state"], "active")

            self.assertEqual(state["agents"][0]["activity_state"], "completed")

    @staticmethod
    def seed_completed_native_agent(state_root: Path, parent: str) -> Path:
        state_root.mkdir(mode=0o700)
        registry = state_root / "native-agents.json"
        registry.write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "agents": [
                        {
                            "session_id": parent,
                            "agent_id": "agent_1",
                            "agent_type": "explorer",
                            "activity_state": "completed",
                            "updated_at": time.time(),
                        }
                    ],
                    "sessions": [],
                    "reservations": [],
                }
            ),
            encoding="utf-8",
        )
        registry.chmod(0o600)
        return registry

    def test_resume_hook_rejects_unknown_missing_and_foreign_targets_without_leaking_payload(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            state_root = Path(tmpdir) / "state"
            registry = self.seed_completed_native_agent(state_root, "parent_a")
            before = registry.read_bytes()

            for payload in (
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "parent_a",
                    "tool_name": "send_input",
                    "tool_input": {"target": "unknown", "message": "SECRET_UNKNOWN"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "parent_a",
                    "tool_name": "send_input",
                    "tool_input": {"message": "SECRET_MISSING"},
                },
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "parent_b",
                    "tool_name": "send_input",
                    "tool_input": {"target": "agent_1", "message": "SECRET_FOREIGN"},
                },
            ):
                with self.subTest(payload=payload):
                    completed = self.run_hook(
                        json.dumps(payload), state_root=state_root
                    )
                    output = json.loads(completed.stdout)["hookSpecificOutput"]
                    self.assertEqual(completed.returncode, 0)
                    self.assertEqual(output["hookEventName"], "PreToolUse")
                    self.assertEqual(output["permissionDecision"], "deny")
                    self.assertEqual(
                        output["permissionDecisionReason"],
                        "error_code=spawn_capacity_unavailable reason_codes=session_metrics_unavailable",
                    )
                    self.assertNotIn("SECRET", completed.stdout)
                    self.assertEqual(registry.read_bytes(), before)
                    state_text = registry.read_text(encoding="utf-8")
                    self.assertEqual(
                        json.loads(state_text)["agents"][0]["activity_state"],
                        "completed",
                    )
                    self.assertNotIn("SECRET", state_text)

    def test_managed_v1_recipient_hook_is_only_a_precise_denial(self) -> None:
        caller = "00000000-0000-4000-8000-000000000001"
        recipient = "00000000-0000-4000-8000-000000000002"
        payload = {
            "hook_event_name": "PreToolUse",
            "session_id": caller,
            "tool_name": "multi_agent_v1__send_input",
            "hive_managed_recipient_review": "v1",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            state = Path(tmpdir) / "state"
            registry = self.seed_completed_native_agent(state, "existing")
            before = registry.read_bytes()
            for args, reason in (
                ({"target": recipient, "message": "SECRET", "interrupt": True},
                 "native_delivery_target_unbound"),
                ({"target": recipient, "items": [{"type": "text", "text": "SECRET"}]},
                 "native_delivery_target_unbound"),
                ({"target": recipient, "message": "SECRET", "interrupt": "true"},
                 "invalid_pretooluse_input"),
                ({"target": caller, "message": "SECRET"}, "invalid_pretooluse_input"),
                ({"target": "invalid", "message": "SECRET"}, "invalid_pretooluse_input"),
                ({"target": recipient, "message": ""}, "invalid_pretooluse_input"),
                ({"target": recipient, "message": "SECRET", "items": [{}]}, "invalid_pretooluse_input"),
            ):
                with self.subTest(reason=reason, args=args):
                    result = self.run_hook(json.dumps(payload | {"tool_input": args}), state_root=state)
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(result.stderr, "")
                    decision = json.loads(result.stdout)["hookSpecificOutput"]
                    self.assertEqual(decision["permissionDecision"], "deny")
                    self.assertEqual(decision["permissionDecisionReason"].split()[0],
                                     f"error_code={reason}")
                    self.assertNotIn("SECRET", result.stdout)
                    self.assertEqual(registry.read_bytes(), before)

    def test_legacy_agent_loads_reject_unbound_effective_targets(self) -> None:
        cases = (
            ("resume_agent", {"id": "agent_1"}),
            ("multi_agent_v1__resume_agent", {"id": "agent_1"}),
            ("followup_task", {"target": "/root/child", "message": "PRIVATE"}),
            ("send_message", {"target": "child", "message": "PRIVATE"}),
        )
        for tool, args in cases:
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as tmpdir:
                state_root = Path(tmpdir) / "state"
                payload = {
                    "hook_event_name": "PreToolUse",
                    "session_id": "test_parent",
                    "tool_name": tool,
                    "tool_input": args,
                }
                rejected = self.run_hook(
                    json.dumps({**payload, "tool_input": {}}), state_root=state_root
                )
                decision = json.loads(rejected.stdout)["hookSpecificOutput"]
                self.assertEqual(decision["permissionDecision"], "deny")
                ledger = state_root / "hive" / "worktree-lifecycle-v1.json"
                self.assertFalse(ledger.exists())

                unbound = self.run_hook(json.dumps(payload), state_root=state_root)
                self.assertEqual(unbound.returncode, 0, unbound.stderr)
                decision = json.loads(unbound.stdout)["hookSpecificOutput"]
                self.assertEqual(decision["permissionDecision"], "deny")
                self.assertIn("native_resume_target_unbound", decision["permissionDecisionReason"])
                self.assertNotIn("PRIVATE", unbound.stdout)
                self.assertFalse(ledger.exists())

    def test_resume_hook_rejects_oversized_valid_json_before_state_mutation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            state_root = Path(tmpdir) / "state"
            registry = self.seed_completed_native_agent(state_root, "thr_parent")
            before = registry.read_bytes()

            payload = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "thr_parent",
                    "tool_name": "send_input",
                    "tool_input": {"target": "agent_1", "message": "SECRET_OVERSIZED"},
                }
            )

            completed = self.run_hook(payload + " " * 70_000, state_root=state_root)

            self.assertEqual(registry.read_bytes(), before)
            state_text = registry.read_text(encoding="utf-8")
            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(
                json.loads(state_text)["agents"][0]["activity_state"], "completed"
            )
            self.assertNotIn("SECRET", state_text)

    def test_post_tool_close_completes_only_the_calling_parents_agent(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            for parent in ("parent_a", "parent_b"):
                self.assertEqual(
                    run_hook(
                        json.dumps(
                            {
                                "hook_event_name": "SubagentStart",
                                "session_id": parent,
                                "agent_id": "agent_1",
                                "agent_type": "explorer",
                            }
                        ),
                    ).returncode,
                    0,
                )

            completed = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "PostToolUse",
                        "session_id": "parent_a",
                        "tool_name": "close_agent",
                        "tool_input": {"id": "agent_1"},
                        "tool_response": {
                            "previous_status": {"completed": "SECRET_OUTPUT"}
                        },
                    }
                ),
            )

            state_text = (state_root / "native-agents.json").read_text(encoding="utf-8")
            states = {
                row["session_id"]: row["activity_state"]
                for row in json.loads(state_text)["agents"]
            }
            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(states, {"parent_a": "completed", "parent_b": "active"})
            self.assertNotIn("SECRET", state_text)

    def test_resumed_legacy_subagent_recovers_parent_from_its_bounded_transcript_header(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state", codex_home=Path(tmpdir) / "codex-home") as run_hook,
        ):
            root = Path(tmpdir)
            state_root = root / "state"
            codex_home = root / "codex-home"
            transcript = codex_home / "sessions" / "2026" / "08" / "14" / "child.jsonl"
            transcript.parent.mkdir(parents=True)
            transcript.write_text(
                json.dumps(
                    {
                        "type": "session_meta",
                        "payload": {
                            "id": "agent_legacy",
                            "source": {
                                "subagent": {
                                    "thread_spawn": {
                                        "parent_thread_id": "thr_parent",
                                        "depth": 1,
                                    }
                                }
                            },
                        },
                    }
                )
                + "\nSECRET_TRANSCRIPT_BODY_MUST_NOT_BE_READ\n",
                encoding="utf-8",
            )

            completed = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "UserPromptSubmit",
                        "session_id": "agent_legacy",
                        "transcript_path": str(transcript),
                        "prompt": "SECRET_PROMPT_MUST_NOT_BE_STORED",
                    }
                ),
            )

            self.assertEqual(completed.returncode, 0)
            state_text = (state_root / "native-agents.json").read_text(encoding="utf-8")
            state = json.loads(state_text)
            self.assertEqual(
                {
                    key: value
                    for key, value in state["agents"][0].items()
                    if key != "updated_at"
                },
                {
                    "session_id": "thr_parent",
                    "agent_id": "agent_legacy",
                    "agent_type": "subagent",
                    "activity_state": "active",
                },
            )
            self.assertNotIn("SECRET", state_text)

    def test_session_end_marks_seeded_agent_unconfirmed_silently(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "state") as run_hook,
        ):
            state_root = Path(tmpdir) / "state"
            started = run_hook(
                json.dumps(
                    {
                        "hook_event_name": "SubagentStart",
                        "session_id": "thr_parent",
                        "agent_id": "agent_1",
                        "agent_type": "worker",
                    }
                ),
            )
            completed = run_hook(
                json.dumps(
                    {"hook_event_name": "SessionEnd", "session_id": "thr_parent"}
                ),
            )

            self.assertEqual(started.returncode, 0)
            self.assertEqual(started.stdout, "")
            self.assertEqual(started.stderr, "")
            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(completed.stderr, "")
            state = json.loads(
                (state_root / "native-agents.json").read_text(encoding="utf-8")
            )
            self.assertEqual(len(state["agents"]), 1)
            self.assertEqual(state["agents"][0]["activity_state"], "unconfirmed")

    def test_invalid_and_oversized_json_are_silent(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            state_root = Path(tmpdir) / "state-root"
            state_root.write_text("nope", encoding="utf-8")

            invalid = self.run_hook("{", state_root=state_root)
            self.assertEqual(invalid.returncode, 0)
            self.assertEqual(invalid.stdout, "")
            self.assertEqual(invalid.stderr, "")

            oversized_payload = {
                "hook_event_name": "SubagentStart",
                "session_id": "thr_parent",
                "agent_id": "agent_1",
                "agent_type": "worker",
                "padding": "",
            }
            prefix = json.dumps(oversized_payload, separators=(",", ":"))
            oversized_payload["padding"] = "x" * (65537 - len(prefix))
            oversized = (
                json.dumps(oversized_payload, separators=(",", ":"))
                + "SECRET_TRAILING_BYTES"
            )

            completed = self.run_hook(oversized, state_root=Path(tmpdir) / "state")
            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(completed.stderr, "")

    def test_invalid_state_is_preserved_and_reports_only_bounded_reason(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmpdir,
            self.bound_event_hook(Path(tmpdir) / "blocked-state") as run_hook,
        ):
            blocked_state = Path(tmpdir) / "blocked-state"
            blocked_state.write_text("not a directory", encoding="utf-8")
            completed = run_hook(
                json.dumps(
                    {"hook_event_name": "SessionStart", "session_id": "thr_parent"}
                ),
            )

            self.assertEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(
                completed.stderr, "error_code=native_lifecycle_protection_unavailable\n"
            )
            self.assertEqual(blocked_state.read_bytes(), b"not a directory")


class NativeRegistryCleanupTest(unittest.TestCase):
    def setUp(self):
        from the_hive import server

        self.server = server
        spec = importlib.util.spec_from_file_location("cleanup_hook", HOOK)
        self.hook = importlib.util.module_from_spec(spec)
        with (
            patch.dict(os.environ, {"PLUGIN_ROOT": str(REPO_ROOT)}),
            patch.object(sys, "path", list(sys.path)),
        ):
            spec.loader.exec_module(self.hook)

    @staticmethod
    def registry(agents=(), sessions=(), reservations=()):
        return {
            "schema_version": 2,
            "agents": list(agents),
            "sessions": list(sessions),
            "reservations": list(reservations),
        }

    @staticmethod
    def agent(index, state="completed", parent="ended"):
        return {
            "session_id": parent,
            "agent_id": f"child-{index}",
            "agent_type": "worker",
            "activity_state": state,
            "updated_at": float(index),
        }

    @staticmethod
    def session(index, state="ended", **extra):
        return {
            "session_id": f"session-{index}",
            "activity_state": state,
            "updated_at": float(index),
            **extra,
        }

    def cleanup(self, document, **kwargs):
        from the_hive.native_registry import cleanup_registry

        return cleanup_registry(
            document, now=2000, retained_session_ids=frozenset(), **kwargs
        )

    def test_normalizers_never_slice_protected_population(self):
        from the_hive.native_registry import normalize_registry

        document = self.registry(
            [self.agent(i, "active") for i in range(1100)],
            [self.session(i, "active") for i in range(1100)],
        )
        for normalizer in (
            normalize_registry,
            self.server._native_agent_normalize_registry,
        ):
            normalized = normalizer(document)
            self.assertEqual(len(normalized["agents"]), 1100)
            self.assertEqual(len(normalized["sessions"]), 1100)

    def test_mixed_overflow_preserves_active_and_uncertain_and_trims_oldest_history(
        self,
    ):
        protected = [self.agent(-2, "active"), self.agent(-1, "unconfirmed")]
        result = self.cleanup(
            self.registry(protected + [self.agent(i) for i in range(1100)])
        )
        self.assertEqual(result["agents"][:2], protected)
        self.assertEqual(len(result["agents"]), 1026)
        self.assertEqual(result["agents"][2]["agent_id"], "child-76")

    def test_terminal_parent_child_pin_and_reservation_references_are_protected(self):
        from the_hive.native_registry import cleanup_registry

        rows = [self.agent(i, parent="session-1") for i in range(1050)]
        for sessions, reservations, pins in (
            ([self.session(1, "active")], [], frozenset()),
            ([self.session(1, managed_session="managed")], [], frozenset()),
            (
                [],
                [
                    {
                        "reservation_id": "r",
                        "kind": "native_spawn",
                        "created_at": 2000,
                        "parent_session_id": "session-1",
                    }
                ],
                frozenset(),
            ),
            ([], [], frozenset({"session-1"})),
        ):
            result = cleanup_registry(
                self.registry(rows, sessions, reservations),
                now=2000,
                retained_session_ids=pins,
            )
            self.assertEqual(result["agents"], rows)
        child_rows = [self.agent(i) for i in range(1050)]
        sessions = [
            {
                "session_id": row["agent_id"],
                "activity_state": "active",
                "updated_at": 2000,
            }
            for row in child_rows
        ]
        self.assertEqual(
            self.cleanup(self.registry(child_rows, sessions))["agents"], child_rows
        )

    def test_unknown_orphan_survives_managed_shutdown_without_individual_proof(self):
        rows = [self.agent(i, "unconfirmed", parent="session-1") for i in range(1050)]
        document = self.registry(rows, [self.session(1, managed_session="managed")])
        result = self.cleanup(document, stopped_managed_sessions=frozenset({"managed"}))
        self.assertEqual(result["agents"], rows)
        self.assertEqual(len(result["sessions"]), 1)

    def test_fresh_terminal_child_event_releases_history_but_reopen_protects(self):
        rows = [self.agent(i, "unconfirmed") for i in range(1050)]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "native-agents.json"
            path.write_text(json.dumps(self.registry(rows)))
            path.chmod(0o600)
            with _bound_native_registry(root):
                ids = [row["agent_id"] for row in rows]
                self.server.record_native_agent_event(
                    {
                        "hook_event_name": "PostToolUse",
                        "session_id": "ended",
                        "tool_name": "wait_agent",
                        "tool_input": {"ids": ids},
                        "tool_response": {
                            "status": {child: {"completed": "done"} for child in ids}
                        },
                    },
                    now=2000,
                )
                stored = json.loads(path.read_text())
                self.assertEqual(len(stored["agents"]), 1024)
                self.server.record_native_agent_event(
                    {
                        "hook_event_name": "UserPromptSubmit",
                        "session_id": stored["agents"][0]["agent_id"],
                    },
                    now=2001,
                )
                self.assertEqual(
                    json.loads(path.read_text())["agents"][0]["activity_state"],
                    "active",
                )

    def test_ttl_is_only_for_native_and_replacement_reservations(self):
        reservations = [
            {
                "reservation_id": "native",
                "kind": "native_spawn",
                "created_at": 1969,
                "parent_session_id": "parent",
            },
            {
                "reservation_id": "replacement",
                "kind": "managed_replacement",
                "created_at": 1969,
                "managed_session": "managed",
            },
            {
                "reservation_id": "headless",
                "kind": "headless_inflight",
                "created_at": 1,
                "agent": "agent",
                "assignment_id": "assignment",
            },
        ]
        self.assertEqual(
            self.cleanup(self.registry(reservations=reservations))["reservations"],
            reservations[2:],
        )
        self.assertEqual(
            self.server._native_agent_normalize_registry(
                self.registry(reservations=reservations)
            )["reservations"],
            reservations,
        )

    def test_atomic_byte_rejection_preserves_file_and_protected_reservations(self):
        rows = [
            self.agent(i, "active", parent="p" * 128)
            | {"agent_id": f"{i:06d}" + "a" * 122, "agent_type": "t" * 64}
            for i in range(3000)
        ]
        document = self.registry(rows)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "native-agents.json"
            path.write_text(json.dumps(self.registry()))
            path.chmod(0o600)
            before = path.read_bytes()
            with _bound_native_registry(root):
                with self.assertRaisesRegex(self.server.AgentError, "byte budget"):
                    self.server._write_native_agent_registry(document)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(root.iterdir()), [path])

    def test_uncertain_pin_store_protects_terminal_history(self):
        from the_hive.native_registry import cleanup_registry

        document = self.registry([self.agent(i) for i in range(1100)])
        self.assertEqual(
            cleanup_registry(document, now=2000, retained_session_ids=None), document
        )

    def test_event_rejects_existing_invalid_or_oversized_registry_atomically(self):
        for raw in (b'{"broken":true}', b"x" * (1024 * 1024 + 1)):
            with self.subTest(size=len(raw)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "native-agents.json"
                path.write_bytes(raw)
                path.chmod(0o600)
                inode = path.stat().st_ino
                with _bound_native_registry(root):
                    with self.assertRaisesRegex(
                        self.server.AgentError, "event update rejected"
                    ):
                        self.server.record_native_agent_event(
                            {"hook_event_name": "SessionStart", "session_id": "new"},
                            now=2000,
                        )
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(path.stat().st_ino, inode)

    def test_managed_association_survives_hook_and_server_end_and_reopen(self):
        document = self.registry(
            [self.agent(1, "unconfirmed", parent="session-1")],
            [self.session(1, "active", managed_session="managed")],
        )
        for module in (self.hook, self.server):
            with (
                self.subTest(module=module.__name__),
                tempfile.TemporaryDirectory() as tmp,
            ):
                root = Path(tmp)
                path = root / "native-agents.json"
                path.write_text(json.dumps(document))
                path.chmod(0o600)
                with _bound_native_registry(root):
                    for event, activity in (
                        ("SessionEnd", "ended"),
                        ("SessionStart", "active"),
                    ):
                        payload = {"hook_event_name": event, "session_id": "session-1"}
                        if module is self.hook:
                            with patch.object(sys, "stderr", new_callable=io.StringIO) as errors:
                                module._record_native_event(payload)
                            self.assertEqual(errors.getvalue(), "")
                        else:
                            module.record_native_agent_event(payload, now=2000)
                        stored = json.loads(path.read_text())["sessions"][0]
                        self.assertEqual(stored["managed_session"], "managed")
                        self.assertEqual(stored["activity_state"], activity)

    def test_hook_and_server_writers_produce_identical_cleanup_and_one_reservation_consumption(
        self,
    ):
        document = self.registry(
            [self.agent(i) for i in range(1100)],
            reservations=[
                {
                    "reservation_id": f"r-{i}",
                    "kind": "native_spawn",
                    "created_at": 1999,
                    "parent_session_id": "new-parent",
                }
                for i in range(2)
            ],
        )
        stored = []
        for module in (self.hook, self.server):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "native-agents.json"
                path.write_text(json.dumps(document))
                path.chmod(0o600)
                with (
                    _bound_native_registry(root),
                    patch.object(self.server.time, "time", return_value=2000),
                ):
                    payload = {
                        "hook_event_name": "SubagentStart",
                        "session_id": "new-parent",
                        "agent_id": "new-child",
                        "agent_type": "worker",
                    }
                    if module is self.hook:
                        module._record_native_event(payload)
                    else:
                        module.record_native_agent_event(payload, now=2000)
                    stored.append(path.read_bytes())
        self.assertEqual(stored[0], stored[1])
        self.assertEqual(len(json.loads(stored[0])["reservations"]), 1)

    def test_hook_event_overflow_reports_bounded_reason_without_overwriting(self):
        document = self.registry([self.agent(i, "active") for i in range(4)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "native-agents.json"
            path.write_text(json.dumps(document))
            path.chmod(0o600)
            before = path.read_bytes()
            errors = io.StringIO()
            with (
                _bound_native_registry(root),
                patch.object(
                    self.server, "MAX_NATIVE_AGENT_REGISTRY_BYTES", len(before) + 1
                ),
                patch.object(self.hook.sys, "stderr", errors),
            ):
                self.hook._record_native_event(
                    {
                        "hook_event_name": "SubagentStart",
                        "session_id": "new-parent",
                        "agent_id": "new-child",
                        "agent_type": "worker",
                    }
                )
            self.assertEqual(
                errors.getvalue(), "error_code=native_registry_byte_budget_exceeded\n"
            )
            self.assertEqual(path.read_bytes(), before)

    def test_server_and_hook_share_lock_and_do_not_lose_updates(self):
        import signal

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_root, lock_dir = root / "state", root / "locks"
            state_root.mkdir(mode=0o700)
            path = state_root / "native-agents.json"
            path.write_text(json.dumps(self.registry()), encoding="utf-8")
            path.chmod(0o600)
            ready = root / "contender-ready"
            payload_path = root / "hook-input.json"
            payload_path.write_text(
                json.dumps({"hook_event_name": "SessionStart", "session_id": "hook-parent"}),
                encoding="utf-8",
            )
            child_code = (
                "from pathlib import Path\n"
                "import sys\n"
                "repo, state, lock, ready = map(Path, sys.argv[1:])\n"
                "sys.path[:0] = [str(repo / 'tests'), str(repo / 'src')]\n"
                "from test_native_bee_hook import _run_registry_lock_contender\n"
                "raise SystemExit(_run_registry_lock_contender(state, lock, ready))\n"
            )
            child = None
            try:
                with (
                    _bound_native_registry(state_root, lock_dir=lock_dir),
                    self.server._hold_server_lifecycle_inputs(),
                    self.server.native_agent_registry_lock(),
                    payload_path.open(encoding="utf-8") as hook_input,
                ):
                    child = subprocess.Popen(
                        [
                            sys.executable, "-I", "-B", "-c", child_code,
                            str(REPO_ROOT), str(state_root), str(lock_dir), str(ready),
                        ],
                        stdin=hook_input,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        start_new_session=True,
                    )
                    deadline = time.monotonic() + 180
                    while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    if child.poll() is not None:
                        _, error = child.communicate()
                        self.fail(f"hook exited before waiting for the registry lock: {error}")
                    self.assertTrue(ready.is_file(), "hook did not reach the contended registry lock")
                    self.assertEqual(json.loads(path.read_bytes()), self.registry())
                    self.server.record_native_agent_event(
                        {"hook_event_name": "SessionStart", "session_id": "server-parent"},
                        now=2000,
                    )
                    self.assertEqual(
                        [row["session_id"] for row in json.loads(path.read_bytes())["sessions"]],
                        ["server-parent"],
                    )

                output, error = child.communicate(timeout=180)
                self.assertEqual(child.returncode, 0, error)
                self.assertEqual(output, "")
                self.assertEqual(error, "")
                self.assertEqual(
                    {row["session_id"] for row in json.loads(path.read_bytes())["sessions"]},
                    {"hook-parent", "server-parent"},
                )
            finally:
                if child is not None and child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.communicate()

    @pytest.mark.usefixtures("private_pin_host")
    def test_canonical_pin_collection_retains_ended_grace_and_resume_and_fails_closed(
        self,
    ):
        from the_hive.hook_session_pin_store import HookSessionPinStoreV1
        from the_hive.native_registry import retained_pin_session_ids

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            root = home / ".local" / "state" / "the-hive" / "hook-session-pins-v1"
            store = HookSessionPinStoreV1.create_at(root)
            digest = "sha256:" + "a" * 64
            store.bind_session(
                session_id="pin-parent",
                generation="one",
                runtime_manifest_digest=digest,
                hooks={"native_bee_event": digest, "native_spawn_admission": digest},
                now_unix_ns=1_000_000_000,
            )
            store.end_session(session_id="pin-parent", now_unix_ns=2_000_000_000)
            with patch(
                "the_hive.native_registry.pwd.getpwuid",
                return_value=SimpleNamespace(pw_dir=str(home)),
            ):
                self.assertEqual(retained_pin_session_ids(3), frozenset({"pin-parent"}))
                self.assertEqual(
                    retained_pin_session_ids(86402), frozenset({"pin-parent"})
                )
                store.resume_session(
                    session_id="pin-parent",
                    generation="one",
                    runtime_manifest_digest=digest,
                    hooks={
                        "native_bee_event": digest,
                        "native_spawn_admission": digest,
                    },
                    now_unix_ns=86403_000_000_000,
                )
                self.assertEqual(
                    retained_pin_session_ids(86404), frozenset({"pin-parent"})
                )
                (root / "untrusted").write_text("bad")
                self.assertIsNone(retained_pin_session_ids(86405))
            with patch(
                "the_hive.native_registry.pwd.getpwuid",
                return_value=SimpleNamespace(pw_dir=str(home / "missing")),
            ):
                self.assertIsNone(retained_pin_session_ids(86405))

    def test_actual_managed_stop_releases_only_unreferenced_ended_parent_history(self):
        import contextlib

        sessions = [self.session(i, managed_session="managed") for i in range(1100)]
        sessions[1]["activity_state"] = "active"
        document = self.registry(
            [self.agent(0, "unconfirmed", parent="session-0")], sessions
        )
        for process_count, lease_state, expected in (
            (None, "unclaimed", None),
            (0, "held", 1100),
            (0, "unclaimed", 1027),
        ):
            with (
                self.subTest(process_count=process_count, lease_state=lease_state),
                tempfile.TemporaryDirectory() as tmp,
            ):
                root = Path(tmp)
                path = root / "native-agents.json"
                path.write_text(json.dumps(document))
                path.chmod(0o600)
                with _bound_native_registry(root) as pins, contextlib.ExitStack() as stack:
                    digest = "sha256:" + "a" * 64
                    pins.bind_session(
                        session_id="session-2",
                        generation="one",
                        runtime_manifest_digest=digest,
                        hooks={
                            "native_bee_event": digest,
                            "native_spawn_admission": digest,
                        },
                        now_unix_ns=time.time_ns(),
                    )
                    for name, value in (
                        ("canonical_agent_id", "agent"),
                        ("_headless_descriptor", None),
                        ("agent_config", {"session": "managed"}),
                        ("tmux_alive", True),
                        ("require_managed_tmux_session", None),
                        ("ensure_agent_lease_available", None),
                        ("_tmux_args_for_session", []),
                        ("run_tmux", SimpleNamespace(returncode=0)),
                        (
                            "agent_home_process_summary",
                            {"process_count": process_count},
                        ),
                        ("release_agent", {"lease": {"state": lease_state}}),
                        ("close_runner_execution_fd", None),
                    ):
                        stack.enter_context(
                            patch.object(self.server, name, return_value=value)
                        )
                    lifecycle = stack.enter_context(
                        patch.object(
                            self.server,
                            "agent_lifecycle_lock",
                            return_value=contextlib.nullcontext(),
                        )
                    )
                    if expected is None:
                        with self.assertRaises(self.server.AgentError):
                            self.server.stop_agent("agent")
                        self.assertEqual(json.loads(path.read_text()), document)
                    else:
                        self.server.stop_agent("agent")
                        stored = json.loads(path.read_text())
                        self.assertEqual(len(stored["sessions"]), expected)
                        self.assertEqual(stored["agents"], document["agents"])
                        self.assertTrue(
                            {"session-0", "session-1", "session-2"}
                            <= {row["session_id"] for row in stored["sessions"]}
                        )
                    lifecycle.assert_called_once()

    def test_terminal_session_history_and_persistent_reservations_have_separate_limits(
        self,
    ):
        from the_hive.native_registry import cleanup_registry

        reservations = [
            {
                "reservation_id": f"r-{i}",
                "kind": "headless_inflight",
                "created_at": 1.0,
                "agent": f"child-{i}",
                "assignment_id": f"session-{i}",
            }
            for i in range(1100)
        ]
        rows = [self.agent(i) for i in range(1100)]
        sessions = [self.session(i) for i in range(1100)]
        result = self.cleanup(self.registry(rows, sessions, reservations))
        self.assertEqual(result["reservations"], reservations)
        self.assertEqual(result["agents"], rows)
        self.assertEqual(result["sessions"], sessions)
        history = self.cleanup(self.registry(sessions=sessions))
        self.assertEqual(len(history["sessions"]), 1024)
        self.assertEqual(history["sessions"][0]["session_id"], "session-76")
        replacement = {
            "reservation_id": "replacement",
            "kind": "managed_replacement",
            "created_at": 2000.0,
            "managed_session": "managed",
        }
        managed = [self.session(i, managed_session="managed") for i in range(1100)]
        kept = cleanup_registry(
            self.registry(sessions=managed, reservations=[replacement]),
            now=2000,
            retained_session_ids=frozenset(),
            stopped_managed_sessions=frozenset({"managed"}),
        )
        self.assertEqual(kept["sessions"], managed)

    def test_mixed_byte_pressure_trims_eligible_history_before_rejecting(self):
        protected = [
            self.agent(i, "active", parent="p" * 128)
            | {"agent_id": f"{i:06d}" + "a" * 122, "agent_type": "t" * 64}
            for i in range(2200)
        ]
        protected_document = self.registry(protected)
        protected_size = len(
            (json.dumps(protected_document, sort_keys=True) + "\n").encode()
        )
        budget = protected_size + 2048
        self.assertLess(budget, 1024 * 1024)
        history = [self.agent(i + 10000) for i in range(100)]
        ended = [self.session(i) for i in range(100)]
        document = self.registry(protected + history, ended)
        self.assertGreater(
            len((json.dumps(document, sort_keys=True) + "\n").encode()), budget
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "native-agents.json"
            path.write_text(json.dumps(self.registry()))
            path.chmod(0o600)
            with (
                _bound_native_registry(root),
                patch.object(self.server, "MAX_NATIVE_AGENT_REGISTRY_BYTES", budget),
            ):
                self.server._write_native_agent_registry(document, now=2000)
            stored = json.loads(path.read_bytes())
            self.assertLessEqual(path.stat().st_size, budget)
            self.assertEqual(stored["agents"][: len(protected)], protected)
            remaining = stored["agents"][len(protected) :]
            self.assertGreater(len(remaining), 0)
            self.assertLess(len(remaining), len(history))
            self.assertEqual(remaining, history[-len(remaining) :])
            self.assertEqual(stored["sessions"], [])


BRIDGE = REPO_ROOT / "com.github.copilot" / "hooks" / "copilot_bridge.py"


def _load_bridge():
    spec = importlib.util.spec_from_file_location("copilot_bridge", BRIDGE)
    if spec is None or spec.loader is None:
        raise ImportError(str(BRIDGE))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CopilotBridgeTest(unittest.TestCase):
    def test_native_lifecycle_events_have_a_separate_bounded_deadline(self) -> None:
        bridge = _load_bridge()
        for event, expected_timeout, expected_error in (
            ({"hook_event_name": "PreToolUse", "tool_name": "task"}, 5, ""),
            (
                {"hook_event_name": "SessionStart", "session_id": "test-session"},
                55,
                "error_code=native_lifecycle_protection_unavailable\n",
            ),
        ):
            stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(event).encode()))
            child = SimpleNamespace(
                returncode=0,
                stdout=b"",
                stderr=b"error_code=native_lifecycle_protection_unavailable\nprivate detail\n",
            )
            with (
                self.subTest(event=event["hook_event_name"]),
                patch.object(bridge.sys, "stdin", stdin),
                patch.object(bridge.sys, "stderr", new_callable=io.StringIO) as stderr,
                patch.object(bridge.subprocess, "run", return_value=child) as run,
            ):
                self.assertEqual(bridge.main(), 0)
                self.assertEqual(run.call_args.kwargs["timeout"], expected_timeout)
                self.assertEqual(stderr.getvalue(), expected_error)

    def test_maps_copilot_subagent_tools_to_codex_contract(self) -> None:
        bridge = _load_bridge()
        self.assertEqual(
            bridge.route_for({"hook_event_name": "PreToolUse", "tool_name": "task"}),
            ("native_spawn_admission.py", "spawn_agent"),
        )
        self.assertEqual(
            bridge.route_for(
                {"hook_event_name": "PreToolUse", "tool_name": "write_agent"}
            ),
            ("native_bee_event.py", "send_input"),
        )
        self.assertEqual(
            bridge.route_for(
                {"hook_event_name": "PostToolUse", "tool_name": "read_agent"}
            ),
            ("native_bee_event.py", "wait_agent"),
        )

    def test_ignores_unrelated_tools(self) -> None:
        bridge = _load_bridge()
        self.assertIsNone(
            bridge.route_for({"hook_event_name": "PreToolUse", "tool_name": "bash"})
        )

    def test_copilot_model_evidence_does_not_bypass_native_reasoning_gate(self) -> None:
        from the_hive import server

        parent = "46d1a26d-79ca-48b4-9a65-e4125eec4366"
        child = "448b742e-457e-4684-adca-6e86a2faa36b"
        foreign = "2eb84dc8-a16d-4846-b2e1-805f22e81966"
        for model in ("claude-sonnet-4", "gpt-6.2-terra", None):
            with self.subTest(model=model), tempfile.TemporaryDirectory() as tmpdir:
                home = Path(tmpdir)
                state = home / "state"
                state.mkdir()
                (state / "native-agents.json").write_text(
                    json.dumps(
                        {
                            "schema_version": 2,
                            "agents": [
                                {
                                    "session_id": parent,
                                    "agent_id": child,
                                    "agent_type": "worker",
                                    "activity_state": "active",
                                    "updated_at": 1.0,
                                }
                            ],
                            "sessions": [],
                            "reservations": [],
                        }
                    ),
                    encoding="utf-8",
                )
                events = home / ".copilot/session-state" / parent / "events.jsonl"
                events.parent.mkdir(parents=True)
                records = [
                    {"type": "session.start", "data": {"sessionId": parent}},
                    {
                        "type": "subagent.configured",
                        "agentId": child,
                        "data": {"model": model},
                    },
                    {
                        "type": "subagent.configured",
                        "agentId": foreign,
                        "data": {"model": "gpt-6-sol"},
                    },
                ]
                if model == "claude-sonnet-4":
                    records.append(
                        {
                            "type": "tool.execution_complete",
                            "data": {"output": "x" * (9 * 1024 * 1024)},
                        }
                    )
                events.write_text(
                    "".join(json.dumps(record) + "\n" for record in records),
                    encoding="utf-8",
                )
                with patch.object(server.Path, "home", return_value=home):
                    self.assertEqual(
                        server._native_copilot_child_model(parent, child), model
                    )
                env = os.environ | {
                    "HOME": str(home),
                    "PLUGIN_ROOT": str(REPO_ROOT),
                    "CODEX_MASTER_MCP_STATE": str(state),
                }
                result = subprocess.run(
                    [sys.executable, str(BRIDGE)],
                    input=json.dumps(
                        {
                            "hook_event_name": "PreToolUse",
                            "tool_name": "write_agent",
                            "session_id": parent,
                            "tool_input": {"target": child},
                        }
                    ),
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=False,
                    env=env,
                )
                self.assertEqual(result.returncode, 0)
                specific = json.loads(result.stdout)["hookSpecificOutput"]
                self.assertEqual(specific["permissionDecision"], "deny")
                self.assertIn(
                    "native_reasoning_unattested", specific["permissionDecisionReason"]
                )

    def test_denies_spawn_when_admission_cannot_run(self) -> None:
        bridge = _load_bridge()
        payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "task"})
        stdout = io.StringIO()
        with (
            patch.object(bridge.subprocess, "run", side_effect=OSError("boom")),
            patch.object(
                bridge.sys,
                "stdin",
                SimpleNamespace(buffer=io.BytesIO(payload.encode("utf-8"))),
            ),
            patch.object(bridge.sys, "stdout", stdout),
        ):
            self.assertEqual(bridge.main(), 0)
        specific = json.loads(stdout.getvalue())["hookSpecificOutput"]
        self.assertEqual(specific["permissionDecision"], "deny")
