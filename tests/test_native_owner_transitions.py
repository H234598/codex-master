"""Execute the new production owner transitions with explicit policy/kernel mocks.

Only the named new definitions are compiled from Source. This does not load a
server, access an installed launcher, or qualify a Root/context/kernel origin.
Real IPC/origin integration remains a separately gated test.
"""
from __future__ import annotations

import ast
import array
import contextlib
import contextvars
import hashlib
import copy
import dataclasses
import datetime
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
import types
import unittest
import uuid
from unittest.mock import Mock, patch

import pytest

from the_hive import native_registry
from the_hive.admission import (AdmissionPriority, AdmissionRecord, AdmissionState,
    LeaseBinding, ResourceBinding, ScopeBinding, create_admission)

from the_hive.selection.model_policy import gpt_model_family

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("native_original_transition_fixture",
                                            ROOT / "src/the_hive/native_original.py")
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


def definitions(file, names, namespace):
    tree = ast.parse((ROOT / file).read_bytes())
    selected = [node for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))
                and node.name in names]
    assert {node.name for node in selected} == set(names)
    code = ast.Module(body=[ast.ImportFrom(module="__future__",
                names=[ast.alias(name="annotations")], level=0), *selected], type_ignores=[])
    exec(compile(ast.fix_missing_locations(code), str(ROOT / file), "exec"), namespace)


@dataclasses.dataclass(frozen=True)
class FixtureLease:
    lease_id: str = "owned-lease"
    session_id: str = "00000000-0000-4000-8000-000000000001"


class FixtureCgroupAdapter:
    def __init__(self):
        self.retire_native_original = Mock()


class FixtureResourceRuntime:
    def __init__(self):
        self.cgroup_adapter = FixtureCgroupAdapter()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class OwnerTransitions(unittest.TestCase):
    @pytest.fixture(autouse=True)
    def _bind_private_scratch(self, tmp_path):
        self._scratch = tmp_path

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=self._scratch)
        self.addCleanup(self.directory.cleanup)
        self.project = os.open(self.directory.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.project)
        self.lease = FixtureLease()
        self.registry = {"schema_version": 2, "agents": [], "sessions": [], "reservations": []}
        self.active = [self.lease]
        self.writes = []
        self.lifecycle = types.SimpleNamespace(
            snapshot=lambda: types.SimpleNamespace(active_uses=tuple(self.active)),
            end_use=lambda *_args, **_kwargs: self.active.clear())
        @contextlib.contextmanager
        def lifecycle_inputs():
            yield self.lifecycle
        self.capacity = Mock(return_value={"allowed": True})
        self.policy = Mock()
        self.resume_producer = Mock()
        self.resources = FixtureResourceRuntime()
        self.server = types.ModuleType("the_hive.server")
        self.server.__dict__.update({
            "UseLease": FixtureLease, "AgentError": RuntimeError,
            "ResourceGateRuntime": FixtureResourceRuntime,
            "SystemdUserCgroupAdapter": FixtureCgroupAdapter,
            "os": os, "time": __import__("time"), "uuid": uuid, "secrets": secrets,
            "json": __import__("json"), "hashlib": hashlib,
            "NATIVE_SPAWN_TOOL_NAMES": native_registry.NATIVE_SPAWN_TOOL_NAMES,
            "NATIVE_AGENT_LOAD_TARGET_FIELDS": native_registry.NATIVE_AGENT_LOAD_TARGET_FIELDS,
            "agent_base_args": self.policy, "gpt_model_family": gpt_model_family, "require_resource_capacity_preflight": Mock(),
            "_hold_server_lifecycle_inputs": lifecycle_inputs,
            "spawn_admission_lock": contextlib.nullcontext,
            "native_agent_registry_lock": contextlib.nullcontext,
            "hive_capacity_probe_guard": lambda *_: contextlib.nullcontext(),
            "spawn_admission_decision": self.capacity,
            "_read_native_agent_registry": lambda: (self.registry, "ready"),
            "_write_native_agent_registry": lambda value: self.writes.append(copy.deepcopy(value)),
            "_RESOURCE_GATE_RUNTIME": contextvars.ContextVar("fixture-resources", default=None),
        })
        definitions("src/the_hive/server.py", ["_verify_original_native_project", "_reserve_original_native_effect",
            "_commit_original_native_effect", "_end_original_native_family", "_native_effect_target_binding",
            "_native_tool_name_matches", "_validate_original_native_effect_environment",
            "_native_early_effect_is_load", "_committed_original_effect_child",
            "_native_early_effect_requests_checkpoint", "_validate_native_early_effect_checkpoint",
            "_native_early_effect_delivery_matches", "_validate_native_early_effect_recipient",
            "_validate_original_early_effect_target",
            "_authorize_original_early_effect"], self.server.__dict__)
        lifecycle_module = types.ModuleType("the_hive.worktree_lifecycle")
        lifecycle_module.RuntimeEndEvidence = types.SimpleNamespace(observe=Mock(return_value=object()))
        self.addCleanup(patch.stopall)
        package = types.ModuleType("the_hive")
        package.__path__ = []
        patch.dict(sys.modules, {"the_hive": package, "the_hive.server": self.server,
            "the_hive.native_original": native,
            "the_hive.native_registry": native_registry,
            "the_hive.worktree_lifecycle": lifecycle_module}).start()
        self.namespace = {"dataclass": dataclasses.dataclass, "RLock": threading.RLock,
            "AdmissionRecord": AdmissionRecord, "AdmissionState": AdmissionState,
            "Mapping": __import__("collections.abc", fromlist=["Mapping"]).Mapping,
            "datetime": datetime.datetime, "timezone": datetime.timezone,
            "ADMISSION_RUNTIME_GATES": ("authority", "repository", "scope", "account",
                "model", "usage", "lease", "process", "auth", "config"),
            "MAX_REASON_LENGTH": 96, "secrets": secrets}
        definitions("src/the_hive/admission_runtime.py", ["_has_exact_native_hook_trace",
            "AdmissionRuntimeError", "RuntimeGateDecision", "ServerAdmissionRuntime"], self.namespace)
        cls = self.namespace["ServerAdmissionRuntime"]
        self.owner = cls.__new__(cls)
        self.owner._lock = threading.RLock()
        self.owner._native_targets = {}
        self.owner._native_sources = {}
        self.now = datetime.datetime(2026, 11, 13, tzinfo=datetime.timezone.utc)
        self.owner._now = lambda: self.now
        decision = self.namespace["RuntimeGateDecision"]
        self.gates = []
        self.owner._gates = {name: (lambda _admission, name=name:
            (self.gates.append(name), decision(True, "fixture_verified"))[1])
            for name in self.namespace["ADMISSION_RUNTIME_GATES"]}
        self.owner._revalidate_pool_authority = Mock(return_value=True)
        self.admission = create_admission(admission_id="owned-admission", request_id="request",
            dispatch_id="dispatch", workpackage_id="work", assignment_intent_id="intent",
            repo_id="owned-repository", principal_id="principal", parent_principal_id="parent",
            grant_id="grant", grant_digest="digest", work_item_version=1,
            scope=ScopeBinding("write", ("src",), "scope-digest"),
            resource=ResourceBinding("agent", "account", "budget", "fixture-model", 0),
            lease_context=LeaseBinding("claimed", self.lease.lease_id),
            priority=AdmissionPriority("DP1", "fixture"), now=self.now)
        for state in (AdmissionState.RESERVED, AdmissionState.REVALIDATING,
                      AdmissionState.ADMITTED, AdmissionState.EXECUTING):
            self.admission = self.admission.advance(state, now=self.now)
        self.original = native.NativeOriginal(Mock(), 10, 11, self.project, 13, 42, "/fixture")
        self.original.verify_running = Mock()  # No kernel proof is asserted.
        self.original.family_ended = Mock(return_value=True)
        self.original.close_after_end = Mock(
            side_effect=lambda *, admission_owner: setattr(self.original, "_closed", admission_owner)
        )
        self.replies = []
        self.original.write = lambda value: self.replies.append(copy.deepcopy(value))
        self.view = {"model": "fixture-model", "executor": "local", "project": self.directory.name,
            "provider_id": "openai", "provider_base_url": None,
            "executor_view": {"local": {"cwd": self.directory.name,
                                           "shell": {"shell_path": "/bin/sh", "shell_type": "Sh"}}},
            "original_tool": "spawn_agent", "original_input": {"message": "original"},
            "reasoning_effort": "medium", "routes": {},
            "hook_runs": ["pre-tool-use:1:/fixture/the-hive/hooks/hooks.json:original-call"],
            "delegated_hook_runs": ["pre-tool-use:1:/fixture/the-hive/hooks/hooks.json:original-call"]}
        executors, environment = native.native_loaded_view_fingerprints(self.view)
        self.view.update(loaded_executors_sha256=executors, session_environment_sha256=environment)
        self.target = {"operation": "spawn", "thread_id": str(uuid.uuid4()), "agent_path": None,
            "executor_view": {"local": {"cwd": self.directory.name,
                                           "shell": {"shell_path": "/bin/sh", "shell_type": "Sh"}}},
            "effective_environment": {"model": "fixture-model", "reasoning_effort": "medium",
                "provider_id": "openai", "provider_base_url": None,
                "project": self.directory.name, "executor": "local",
                "routes": {"local": self.directory.name}}}

    def message(self, sequence, phase, *, call="original-call", target=None, reservation=None):
        view = copy.deepcopy(self.view)
        for key in ("hook_runs", "delegated_hook_runs"):
            view[key] = [run.removesuffix(":original-call") + ":" + call for run in view[key]]
        return {"version": 2, "sequence": sequence, "instance": "c" * 64, "phase": phase,
            "generation": 7, "tool_use_id": call, "thread_id": "00000000-0000-4000-8000-000000000001", "turn_id": "turn",
            "view": view, "target": copy.deepcopy(target), "reservation": reservation}

    def root_bind(self):
        return {"version": 2, "sequence": 1, "instance": "c" * 64, "phase": "bind_root",
                "thread_id": self.message(1, "preflight")["thread_id"]}

    def run_owner(self, next_message, *, collect=True, raw_wire=False):
        def established_messages():
            yield self.root_bind()
            while True:
                try:
                    value = next_message()
                except StopIteration:
                    return
                yield value | {"sequence": value["sequence"] + 1}

        writer = self.original.write
        if raw_wire:
            self.original.read = next_message
        else:
            source = established_messages()
            self.original.read = lambda: next(source)
            self.original.write = lambda value: writer(value) if value["phase"] != "bind_root" else None
        try:
            self.owner._serve_native_original(self.original, self.admission, self.lease,
                                              self.resources, "c" * 64, self.resume_producer)
        finally:
            self.original.write = writer
        self.resources.cgroup_adapter.retire_native_original.assert_not_called()
        if collect:
            context = self.server._RESOURCE_GATE_RUNTIME
            token = context.set(self.resources)
            try:
                self.server._end_original_native_family(self.original, self.lease, "c" * 64)
                self.original.close_after_end(admission_owner=True)
            finally:
                context.reset(token)
            self.resources.cgroup_adapter.retire_native_original.assert_called_once_with(self.original)
            self.resources.cgroup_adapter.retire_native_original.reset_mock()

    def test_positive_preflight_reservation_commit_and_kernel_end_calls(self):
        def messages():
            if not self.replies:
                return self.message(1, "preflight")
            if len(self.replies) == 1:
                return self.message(2, "reserve", target=self.target)
            if len(self.replies) == 2:
                return self.message(3, "commit", target=self.target,
                                    reservation=self.replies[-1]["reservation"])
            raise EOFError
        self.run_owner(messages)
        self.assertEqual([reply["phase"] for reply in self.replies], ["preflight", "reserve", "commit"])
        self.assertEqual(self.replies[1]["reservation"], self.replies[2]["reservation"])
        self.assertEqual([write["reservations"][0]["phase"] for write in self.writes[:2]],
                         ["reserved", "committed"])
        self.assertEqual(self.registry["reservations"], [])
        self.assertEqual(self.active, [])
        self.assertNotIn("process", self.gates)  # Replaced by the mocked original check, not pane PID.
        self.policy.assert_called_once_with("fixture-model", "medium")

    def test_hook_trace_gaps_are_rejected_before_root_admission(self):
        for mutation in ("absent", "unobserved", "duplicate", "other_call", "other_hook", "traversal"):
            with self.subTest(mutation=mutation):
                self.setUp()
                value = self.message(1, "preflight")
                view = value["view"]
                run = view["hook_runs"][0]
                if mutation == "absent":
                    view["delegated_hook_runs"] = []
                elif mutation == "unobserved":
                    view["hook_runs"] = ["pre-tool-use:2:/fixture/other/hooks/hooks.json:original-call"]
                elif mutation == "duplicate":
                    view["hook_runs"].append(run)
                else:
                    wrong = {
                        "other_call": run.replace("original-call", "foreign-call"),
                        "other_hook": run.replace("hooks.json", "other.json"),
                        "traversal": run.replace("/the-hive/", "/../the-hive/"),
                    }[mutation]
                    view["hook_runs"] = [wrong]
                    view["delegated_hook_runs"] = [wrong]
                self.run_owner(lambda: value, collect=False)
                self.assertEqual(self.replies, [])
                self.assertEqual(self.gates, [])
                self.assertEqual(self.writes, [])

    def test_altered_view_fingerprints_are_rejected_before_root_admission(self):
        def message():
            value = self.message(1, "preflight")
            value["view"]["loaded_executors_sha256"] = "0" * 64
            return value

        self.run_owner(message, collect=False)
        self.assertEqual(self.replies, [])
        self.assertEqual(self.gates, [])
        self.assertEqual(self.writes, [])

    def test_primary_spawn_cannot_create_the_caller_or_use_an_unrelated_tool(self):
        for tool, target in (
            ("resume_agent", self.target),
            ("spawn_agent", self.target | {"thread_id": self.lease.session_id}),
        ):
            with self.subTest(tool=tool, target=target):
                self.view["original_tool"] = tool
                self.replies.clear()
                messages = iter([
                    self.message(1, "preflight"),
                    self.message(2, "reserve", target=target),
                ])
                self.run_owner(lambda: next(messages), collect=False)
                self.assertEqual([reply["phase"] for reply in self.replies], ["preflight"])
                self.assertEqual(self.registry["reservations"], [])
                self.assertEqual(self.owner._native_targets, {})
                self.assertEqual(self.writes, [])
                self.capacity.assert_not_called()

    def test_native_root_binding_leaves_the_named_lifecycle_session_intact(self):
        root = self.lease.session_id
        self.lease = dataclasses.replace(self.lease, session_id="existing-managed-tmux-name")
        self.active[:] = [self.lease]
        self.view["original_input"]["fork_context"] = True
        checkpoint = self.target | {"operation": "checkpoint", "thread_id": root, "agent_path": "/root"}
        bind = {"version": 2, "sequence": 1, "instance": "c" * 64, "phase": "bind_root",
                "thread_id": root}

        def messages():
            count = len(self.replies)
            if count == 0:
                return bind
            if count == 1:
                return self.message(2, "preflight")
            if count == 2:
                return self.message(3, "reserve", target=checkpoint)
            if count == 3:
                return self.message(4, "commit", target=checkpoint,
                                    reservation=self.replies[-1]["reservation"])
            return bind | {"sequence": 5, "thread_id": self.target["thread_id"]}

        self.run_owner(messages, collect=False, raw_wire=True)
        self.assertEqual([reply["phase"] for reply in self.replies],
                         ["bind_root", "preflight", "reserve", "commit"])
        self.assertEqual(self.replies[0]["request"], bind)
        self.assertEqual(self.active, [self.lease])
        self.assertEqual(self.lease.session_id, "existing-managed-tmux-name")
        self.assertEqual(self.writes, [])
        self.assertEqual(self.owner._native_targets, {})
        self.capacity.assert_not_called()

    def test_native_admission_does_not_infer_the_root_from_preflight_or_the_lease(self):
        for request in (
            self.message(1, "preflight"),
            self.root_bind() | {"thread_id": "managed-tmux-name"},
            self.root_bind() | {"thread_id": self.target["thread_id"].upper()},
            self.root_bind() | {"reservation": None},
        ):
            with self.subTest(phase=request["phase"], thread=request["thread_id"]):
                self.run_owner(lambda: request, collect=False, raw_wire=True)
                self.assertEqual(self.replies, [])
                self.assertEqual(self.writes, [])
                self.assertEqual(self.gates, [])

    def test_checkpoint_and_eviction_use_exact_v2_acks_without_spending_an_agent_slot(self):
        self.view["original_input"]["fork_context"] = True
        checkpoint = self.target | {"operation": "checkpoint", "thread_id": self.lease.session_id,
                                    "agent_path": "/root"}
        evicted = self.target | {"operation": "evict", "agent_path": "/root/worker"}
        self.registry["reservations"].append({
            "kind": "native_original", "thread_id": evicted["thread_id"], "instance": "c" * 64,
            "parent_session_id": self.lease.session_id, "phase": "committed",
            "target_binding": self.server._native_effect_target_binding(evicted),
        })
        initial_registry = copy.deepcopy(self.registry)

        def messages():
            count = len(self.replies)
            if count == 0:
                return self.message(1, "preflight")
            if count in (1, 3):
                return self.message(count + 1, "reserve", target=checkpoint if count == 1 else evicted)
            if count in (2, 4):
                return self.message(count + 1, "commit", target=checkpoint if count == 2 else evicted,
                                    reservation=self.replies[-1]["reservation"])
            raise EOFError

        self.run_owner(messages, collect=False)
        self.assertEqual([reply["phase"] for reply in self.replies],
                         ["preflight", "reserve", "commit", "reserve", "commit"])
        self.assertEqual(self.registry, initial_registry)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.owner._native_targets, {})
        self.capacity.assert_not_called()

    def test_interrupt_and_delivery_are_distinct_effects_on_the_same_thread(self):
        interrupt = self.target | {"operation": "interrupt", "agent_path": "/root/worker"}
        deliver = interrupt | {"operation": "deliver"}
        self.view.update(original_tool="multi_agent_v1__send_input",
                         original_input={"target": deliver["thread_id"], "interrupt": True})
        self.registry["reservations"].append({
            "kind": "native_original", "thread_id": deliver["thread_id"], "instance": "c" * 64,
            "parent_session_id": self.lease.session_id, "phase": "committed",
            "target_binding": self.server._native_effect_target_binding(deliver),
        })
        initial_registry = copy.deepcopy(self.registry)

        def messages():
            count = len(self.replies)
            if count == 0:
                return self.message(1, "preflight")
            if count in (1, 3, 5):
                return self.message(count + 1, "reserve", target=interrupt if count == 1 else deliver)
            return self.message(count + 1, "commit", target=interrupt if count == 2 else deliver,
                                reservation=self.replies[-1]["reservation"])

        self.run_owner(messages, collect=False)
        self.assertEqual([reply["phase"] for reply in self.replies],
                         ["preflight", "reserve", "commit", "reserve", "commit"])
        self.assertEqual(self.resume_producer.call_count, 4)
        self.assertEqual(self.registry, initial_registry)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.owner._native_targets, {})
        self.capacity.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open")
                         and hasattr(socket, "SO_PASSCRED"),
                         "requires Linux pidfd and Unix credential support")
    def test_codex_v2_socket_exchange_reaches_bound_owner_and_commits(self):
        """Exercise v2 framing after the real original PIDFD handoff.

        The test process supplies its live PIDFD, executable and project handles,
        and the owner verifies kernel credentials and process identity on every
        frame. Cgroup family-end evidence remains mocked because this process is
        still alive.
        """
        server_socket, producer_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server_socket.close)
        self.addCleanup(producer_socket.close)
        try:
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        except PermissionError as error:
            self.skipTest(f"kernel credential passing is unavailable: {error}")
        # NativeOriginal.receive enables credentials after accepting the pidfd.
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)

        cgroup = next((line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines()
                       if line.startswith("0::")), None)
        if cgroup is None:
            self.skipTest("requires a unified cgroup v2 membership")
        control_group = "/" + cgroup.lstrip("/")
        executable = os.open("/proc/self/exe", os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, executable)
        pidfd = os.pidfd_open(os.getpid())
        self.addCleanup(os.close, pidfd)

        try:
            scope_probe = os.open("/sys/fs/cgroup" + control_group,
                                  os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as error:
            self.skipTest(f"requires readable cgroup v2 scope: {error}")
        os.close(scope_probe)
        transferred = producer_socket.sendmsg(
            [b"original\n"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [pidfd]))],
        )
        if transferred < len(b"original\n"):
            producer_socket.sendall(b"original\n"[transferred:])
        self.assertGreater(transferred, 0)
        original = native.NativeOriginal.receive(
            server_socket, executable=executable, project=self.project,
            control_group=control_group,
        )
        def cleanup_original():
            if not original._closed:
                original.connection.close()
                for descriptor in (original.pidfd, original.executable,
                                   original.project, original.scope):
                    os.close(descriptor)
        self.addCleanup(cleanup_original)
        original.verify_running = native.NativeOriginal.verify_running.__get__(original)
        original.family_ended = Mock(return_value=True)  # This is not a family-end proof.
        original._instance = "c" * 64
        original.claim_by_admission_owner()

        # Codex 0.172's inherited v2 source starts with this hello and accepts
        # only an exact instance-bound acknowledgement.
        original.release_exec()
        self.assertEqual(producer_socket.recv(len(b"exec\n")), b"exec\n")
        producer_socket.sendall(b'{"version":2,"sequence":0,"phase":"hello"}\n')
        self.assertEqual(original.read(initial_timeout=5.0),
                         {"version": 2, "sequence": 0, "phase": "hello"})
        original.write({"version": 2, "sequence": 0, "instance": original._instance,
                        "allowed": True, "phase": "hello"})
        hello = bytearray()
        while not hello.endswith(b"\n"):
            hello.extend(producer_socket.recv(1))
        self.assertEqual(json.loads(hello), {"version": 2, "sequence": 0,
            "instance": original._instance, "allowed": True, "phase": "hello"})

        replies = []
        sent = []
        failures = []
        resume_target = self.target | {"operation": "resume"}

        def exchange(request):
            sent.append(request)
            producer_socket.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
            frame = bytearray()
            while not frame.endswith(b"\n"):
                part = producer_socket.recv(1)
                if not part:
                    raise EOFError("owner closed before a bound v2 reply")
                frame.extend(part)
            reply = json.loads(frame)
            replies.append(reply)
            return reply

        def producer_exchange():
            try:
                exchange(self.root_bind())
                exchange(self.message(2, "preflight"))
                spawn = exchange(self.message(3, "reserve", target=self.target))["reservation"]
                exchange(self.message(4, "commit", target=self.target, reservation=spawn))

                preflight = self.message(5, "preflight", call="resume-call")
                preflight["view"].update(original_tool="multi_agent_v1__resume_agent",
                                         original_input={"id": resume_target["thread_id"]})
                exchange(preflight)
                reserve = preflight | {"sequence": 6, "phase": "reserve", "target": resume_target}
                resumed = exchange(reserve)["reservation"]
                exchange(reserve | {"sequence": 7, "phase": "commit", "reservation": resumed})
                producer_socket.shutdown(socket.SHUT_WR)
            except BaseException as error:
                failures.append(error)

        producer = threading.Thread(target=producer_exchange, name="codex-v2-wire-fixture")
        producer.start()
        self.original = original
        read_native = original.read
        read_failures = []

        def observe_native_read():
            try:
                return read_native()
            except native.NativeBindingError as error:
                read_failures.append(str(error))
                raise

        self.run_owner(observe_native_read, raw_wire=True)
        producer.join(timeout=5)
        self.assertFalse(producer.is_alive(), "v2 producer fixture did not finish")
        self.assertEqual(failures, [], (read_failures, [reply["phase"] for reply in replies]))
        self.assertEqual([reply["phase"] for reply in replies],
                         ["bind_root", "preflight", "reserve", "commit",
                          "preflight", "reserve", "commit"])
        self.assertTrue(all(reply["allowed"] is True for reply in replies))
        self.assertEqual([reply["request"] for reply in replies], sent)
        self.assertEqual(replies[2]["reservation"], replies[3]["reservation"])
        self.assertEqual(replies[5]["reservation"], replies[6]["reservation"])
        self.assertNotEqual(replies[2]["reservation"], replies[5]["reservation"])
        self.resume_producer.assert_called_once_with()
        self.assertEqual([write["reservations"][0]["phase"] for write in self.writes[:4]],
                         ["reserved", "committed", "reserved", "committed"])
        self.assertEqual(self.registry["reservations"], [])
        self.assertEqual(self.active, [])

    def test_replay_generation_target_and_reservation_changes_never_get_an_ack(self):
        for mutation in ("replay", "generation", "target", "reservation"):
            with self.subTest(mutation=mutation):
                self.setUp()
                def messages():
                    if not self.replies:
                        return self.message(1, "preflight")
                    if len(self.replies) == 1:
                        message = self.message(2, "reserve", target=self.target)
                        if mutation == "replay":
                            message["sequence"] = 1
                        if mutation == "generation":
                            message["generation"] = 8
                        return message
                    message = self.message(3, "commit", target=self.target,
                                           reservation=self.replies[-1]["reservation"])
                    if mutation == "target":
                        message["target"]["thread_id"] = str(uuid.uuid4())
                    if mutation == "reservation":
                        message["reservation"] = "d" * 64
                    return message
                self.run_owner(messages)
                self.assertEqual(len(self.replies), 1 if mutation in {"replay", "generation"} else 2)

    def test_later_tool_spawn_and_commit_outlive_consumed_start_reservation(self):
        def messages():
            count = len(self.replies)
            if count == 0:
                return self.message(1, "preflight")
            if count == 1:
                self.now += datetime.timedelta(seconds=121)
                self.assertTrue(self.admission.is_expired(self.now))
                return self.message(2, "preflight", call="later-call")
            if count == 2:
                return self.message(3, "reserve", call="later-call", target=self.target)
            if count == 3:
                self.now += datetime.timedelta(seconds=121)
                return self.message(4, "commit", call="later-call", target=self.target,
                                    reservation=self.replies[-1]["reservation"])
            raise EOFError
        self.run_owner(messages)
        self.assertEqual([reply["phase"] for reply in self.replies],
                         ["preflight", "preflight", "reserve", "commit"])
        self.assertEqual(self.gates.count("authority"), 4)

    def test_current_authority_expiry_revocation_and_lease_fence_deny_later_phases(self):
        for gate in ("authority", "lease"):
            for denied_phase in ("preflight", "reserve", "commit"):
                with self.subTest(gate=gate, phase=denied_phase):
                    self.setUp()
                    decision = self.namespace["RuntimeGateDecision"]
                    expiry = self.now + datetime.timedelta(seconds=300)
                    revoked = False
                    self.owner._gates[gate] = lambda _: decision(
                        self.now < expiry and not revoked, "current_authority")
                    def messages():
                        count = len(self.replies)
                        phases = ("preflight", "reserve", "commit")
                        phase = phases[count]
                        if phase == denied_phase:
                            self.now = expiry
                        return self.message(count + 1, phase,
                            target=None if phase == "preflight" else self.target,
                            reservation=self.replies[-1]["reservation"] if phase == "commit" else None)
                    self.run_owner(messages)
                    self.assertEqual(len(self.replies), ("preflight", "reserve", "commit").index(denied_phase))
                    self.setUp()
                    self.owner._gates[gate] = lambda _: decision(not revoked, "current_authority")
                    revoked = True
                    self.run_owner(lambda: self.message(1, "preflight"))
                    self.assertEqual(self.replies, [])

    def test_fenced_lease_or_capacity_denial_stops_before_persisting_a_reservation(self):
        for reason in ("lease", "capacity"):
            with self.subTest(reason=reason):
                self.setUp()
                if reason == "lease":
                    self.active.clear()
                else:
                    self.capacity.return_value = {"allowed": False}
                iterator = iter([self.message(1, "preflight"), self.message(2, "reserve", target=self.target)])
                self.run_owner(lambda: next(iterator))
                self.assertEqual(len(self.replies), 1)
                self.assertFalse(any(write["reservations"] for write in self.writes))

    def test_native_target_with_astra_requires_a_task_exception(self):
        target = copy.deepcopy(self.target)
        target["effective_environment"]["model"] = "gpt-6-astra"
        view = self.view | {"model": "gpt-6-astra"}
        with self.assertRaisesRegex(RuntimeError, "astra_exception_unattested"):
            self.server._reserve_original_native_effect(
                self.original, self.lease, target, view, "c" * 64
            )
        self.assertEqual(self.writes, [])

    def test_confirmed_target_can_reload_but_cannot_be_redirected(self):
        reserve = self.server._reserve_original_native_effect
        commit = self.server._commit_original_native_effect
        first = reserve(self.original, self.lease, self.target, self.view, "c" * 64)
        commit(self.original, self.lease, self.target, "c" * 64, first)
        reloaded = copy.deepcopy(self.target)
        reloaded["operation"] = "reload"
        root = self.root_bind()["thread_id"]
        routing = {"root_thread": root, "invoking_thread": root}
        view = self.view | {"original_tool": "collaboration__followup_task",
                            "original_input": {"target": reloaded["thread_id"]}}
        second = reserve(self.original, self.lease, reloaded, view, "c" * 64,
                         self.resume_producer, **routing)
        self.assertNotEqual(first, second)
        with self.assertRaisesRegex(RuntimeError, "native_original_commit_replay"):
            commit(self.original, self.lease, reloaded, "c" * 64, first)
        commit(self.original, self.lease, reloaded, "c" * 64, second)
        reloaded["agent_path"] = "/root/redirected"
        with self.assertRaisesRegex(RuntimeError, "native_early_effect_target_unbound"):
            reserve(self.original, self.lease, reloaded, view, "c" * 64,
                    self.resume_producer, **routing)

        reloaded["agent_path"] = self.target["agent_path"]
        wrong_ref = view | {"original_input": {"target": str(uuid.uuid4())}}
        count = len(self.writes)
        with self.assertRaisesRegex(RuntimeError, "native_early_effect_recipient_unbound"):
            reserve(self.original, self.lease, reloaded, wrong_ref, "c" * 64,
                    self.resume_producer, **routing)
        with self.assertRaisesRegex(RuntimeError, "native_reload_original_unbound"):
            reserve(self.original, self.lease, reloaded, self.view, "c" * 64,
                    self.resume_producer, **routing)
        self.assertEqual(len(self.writes), count)

    def test_v1_sender_can_reload_only_its_exact_registered_recipient(self):
        reserve = self.server._reserve_original_native_effect
        commit = self.server._commit_original_native_effect
        instance = "c" * 64
        first = reserve(self.original, self.lease, self.target, self.view, instance)
        commit(self.original, self.lease, self.target, instance, first)
        target = self.target | {"operation": "reload"}
        root = self.root_bind()["thread_id"]
        routing = {"root_thread": root, "invoking_thread": root}
        view = self.view | {"original_tool": "multi_agent_v1__send_input",
                            "original_input": {"target": target["thread_id"], "message": "fixture"}}
        ticket = reserve(self.original, self.lease, target, view, instance, self.resume_producer,
                         **routing)
        commit(self.original, self.lease, target, instance, ticket)
        writes = len(self.writes)
        for args in ({"target": str(uuid.uuid4())}, {"id": target["thread_id"]}):
            with self.subTest(args=args), self.assertRaisesRegex(
                RuntimeError, "native_early_effect_recipient_unbound"
            ):
                reserve(self.original, self.lease, target, view | {"original_input": args},
                        instance, self.resume_producer, **routing)
        self.assertEqual(len(self.writes), writes)
        self.assertEqual(self.registry["reservations"][0]["phase"], "committed")

    def test_resume_commit_rejects_replaced_worktree(self):
        reserve = self.server._reserve_original_native_effect
        commit = self.server._commit_original_native_effect
        instance = "c" * 64
        first = reserve(self.original, self.lease, self.target, self.view, instance)
        commit(self.original, self.lease, self.target, instance, first)
        resume = {**self.target, "operation": "reload"}
        root = self.root_bind()["thread_id"]
        view = self.view | {"original_tool": "collaboration__send_message",
                            "original_input": {"target": resume["thread_id"]}}
        reservation = reserve(self.original, self.lease, resume, view, instance,
                              self.resume_producer, root_thread=root, invoking_thread=root)

        project = Path(self.directory.name)
        moved = project.with_name(f"{project.name}-original")
        project.rename(moved)
        project.mkdir()
        try:
            with self.assertRaisesRegex(RuntimeError, "native_effect_project_changed"):
                commit(self.original, self.lease, resume, instance, reservation)
            self.assertEqual(self.registry["reservations"][0]["phase"], "reserved")
            self.assertEqual(self.active, [self.lease])
        finally:
            project.rmdir()
            moved.rename(project)

    def test_native_resume_cannot_use_another_committed_child_or_tool(self):
        instance = "c" * 64
        different = self.target | {"thread_id": str(uuid.uuid4())}
        for child in (self.target, different):
            ticket = self.server._reserve_original_native_effect(
                self.original, self.lease, child, self.view, instance
            )
            self.server._commit_original_native_effect(
                self.original, self.lease, child, instance, ticket
            )
        before = copy.deepcopy(self.registry)
        for tool, target, args in (
            ("resume_agent", different, {"id": self.target["thread_id"]}),
            ("spawn_agent", self.target, {"id": self.target["thread_id"]}),
            ("resume_agent", self.target, {"target": self.target["thread_id"]}),
        ):
            with self.subTest(tool=tool, args=args):
                self.view.update(original_tool=tool, original_input=args)
                self.replies.clear()
                wires = iter([
                    self.message(1, "preflight"),
                    self.message(2, "reserve", target=target | {"operation": "resume"}),
                ])
                self.run_owner(lambda: next(wires), collect=False)
                self.assertEqual([reply["phase"] for reply in self.replies], ["preflight"])
                self.assertEqual(self.registry, before)
                self.assertEqual(self.owner._native_targets, {})
                self.resume_producer.assert_not_called()

    def test_native_resume_with_changed_producer_is_denied_before_reservation(self):
        first = self.server._reserve_original_native_effect(
            self.original, self.lease, self.target, self.view, "c" * 64
        )
        self.server._commit_original_native_effect(
            self.original, self.lease, self.target, "c" * 64, first
        )
        target = {**self.target, "operation": "resume"}
        self.view.update(original_tool="multi_agent_v1__resume_agent",
                         original_input={"id": target["thread_id"]})
        self.resume_producer.side_effect = RuntimeError("fixture producer changed")
        messages = iter([
            self.message(1, "preflight"),
            self.message(2, "reserve", target=target),
        ])
        self.run_owner(lambda: next(messages), collect=False)
        self.resume_producer.assert_called_once_with()
        self.assertEqual(len(self.replies), 1)
        self.assertEqual(self.registry["reservations"], self.writes[-1]["reservations"])
        self.assertEqual(self.registry["reservations"][0]["phase"], "committed")
        self.assertEqual(self.active, [self.lease])

    def test_native_resume_without_target_in_original_run_is_denied(self):
        target = {**self.target, "operation": "resume"}
        with self.assertRaisesRegex(RuntimeError, "native_resume_target_unbound"):
            self.server._reserve_original_native_effect(
                self.original, self.lease, target, self.view, "c" * 64,
                self.resume_producer,
            )
        self.assertEqual(self.registry["reservations"], [])
        self.assertEqual(self.writes, [])

    def test_source_persistent_reservation_has_no_ttl_and_retains_both_threads(self):
        namespace = {"re": __import__("re"), "math": __import__("math"),
            "ID_RE": __import__("re").compile(r"^[A-Za-z0-9_-]{1,128}$"),
            "TYPE_RE": __import__("re").compile(r"^[A-Za-z0-9_.-]{1,64}$"),
            "RESERVATION_TTL_SECONDS": 30}
        definitions("src/the_hive/native_registry.py", ["_identifier", "_timestamp",
            "normalize_registry", "reservation_is_live"], namespace)
        self.server._reserve_original_native_effect(self.original, self.lease, self.target,
                                                   self.view, "c" * 64)
        normalized = namespace["normalize_registry"](self.registry)
        self.assertEqual(normalized["reservations"], self.registry["reservations"])
        self.assertTrue(namespace["reservation_is_live"](normalized["reservations"][0], 10**15))

    def test_failed_original_owner_collection_is_held_and_never_retried(self):
        self.server.__dict__.update({"dataclass_field": dataclasses.field, "dataclass": dataclasses.dataclass,
            "threading": threading})
        definitions("src/the_hive/server.py", ["ResourceGateRuntime"], self.server.__dict__)
        runtime = self.server.ResourceGateRuntime(state=None, expected_boot_id="fixture",
            now_utc=lambda: None, monotonic_ns=lambda: 0, cgroup_profile=None,
            cgroup_adapter=None, hive_runtime=Mock())
        loan = types.SimpleNamespace(finished=True, started=True,
                                     collect=Mock(side_effect=RuntimeError("original_return_failed")))
        runtime.retain_native()
        runtime._native_loans.append(loan)
        runtime._native_originals[id(loan)] = types.SimpleNamespace(_closed=True)
        with self.assertRaisesRegex(RuntimeError, "original_return_failed"):
            runtime.collect_native_finished()
        with self.assertRaisesRegex(RuntimeError, "native_original_collection_held"):
            runtime.collect_native_finished()
        loan.collect.assert_called_once()
        self.assertEqual(runtime._native_holds, [1])
        self.assertIn(loan, runtime._native_loans)


if __name__ == "__main__":
    unittest.main()
