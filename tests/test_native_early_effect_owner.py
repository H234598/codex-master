import unittest

from the_hive import server


class NativeEarlyEffectOwnerTests(unittest.TestCase):
    root = "01904000-0000-7000-8000-000000000001"
    child = "01904000-0000-7000-8000-000000000002"
    other = "01904000-0000-7000-8000-000000000003"

    def check(self, operation, *, invocation, target, path, tool="spawn_agent", arguments=None,
              rows=()):
        server._validate_original_early_effect_target(
            {"operation": operation, "thread_id": target, "agent_path": path},
            {"original_tool": tool, "original_input": arguments or {}},
            root_thread=self.root, lease_session=self.root, invoking_thread=invocation,
            instance="held-family", rows=rows,
        )

    def test_checkpoint_only_touches_the_parent_of_an_actual_fork(self):
        self.check("checkpoint", invocation=self.root, target=self.root, path="/root",
                   arguments={"fork_context": True})
        self.check("checkpoint", invocation=self.root, target=self.root, path="/root",
                   tool="collaboration__spawn_agent")  # v2 defaults to a full fork.
        for target, path, tool, args in (
            (self.child, "/root/victim", "spawn_agent", {"fork_context": True}),
            (self.root, "/root/victim", "spawn_agent", {"fork_context": True}),
            (self.root, "/root", "spawn_agent", {"fork_context": False}),
            (self.root, "/root", "collaboration__spawn_agent", {"fork_turns": "none"}),
            (self.root, "/root", "resume_agent", {"fork_context": True}),
        ):
            with self.subTest(target=target, path=path, tool=tool, args=args), self.assertRaises(server.AgentError):
                self.check("checkpoint", invocation=self.root, target=target, path=path, tool=tool, arguments=args)

    def test_live_delivery_and_interrupt_require_the_named_registered_recipient(self):
        target = {"thread_id": self.child, "agent_path": "/root/worker"}
        row = {"kind": "native_original", "thread_id": self.child, "instance": "held-family",
               "parent_session_id": self.root, "phase": "committed",
               "target_binding": server._native_effect_target_binding(target)}
        for operation, tool, args in (
            ("deliver", "multi_agent_v1__send_input", {"target": self.child}),
            ("deliver", "collaboration__followup_task", {"target": "/root/worker"}),
            ("deliver", "collaboration__send_message", {"target": "worker"}),
            ("interrupt", "multi_agent_v1__send_input", {"target": self.child, "interrupt": True}),
        ):
            with self.subTest(operation=operation, tool=tool):
                self.check(operation, invocation=self.root, target=self.child, path="/root/worker",
                           tool=tool, arguments=args, rows=[row])
        for operation, tool, args in (
            ("deliver", "multi_agent_v1__send_input", {"target": self.other}),
            ("deliver", "collaboration__send_message", {"target": "/root/different"}),
            ("deliver", "collaboration__send_message", {"target": "different"}),
            ("deliver", "collaboration__send_message", {"target": self.other}),
            ("deliver", "resume_agent", {"target": self.child}),
            ("interrupt", "multi_agent_v1__send_input", {"target": self.child}),
            ("interrupt", "collaboration__followup_task", {"target": "/root/worker", "interrupt": True}),
        ):
            with self.subTest(operation=operation, tool=tool), self.assertRaises(server.AgentError):
                self.check(operation, invocation=self.root, target=self.child, path="/root/worker",
                           tool=tool, arguments=args, rows=[row])
        descendant = {"thread_id": self.other, "agent_path": "/root/worker/peer"}
        peer = {**row, "thread_id": self.other,
                "target_binding": server._native_effect_target_binding(descendant)}
        self.check("deliver", invocation=self.child, target=self.other, path="/root/worker/peer",
                   tool="followup_task", arguments={"target": "peer"}, rows=[row, peer])
        with self.assertRaises(server.AgentError):
            self.check("deliver", invocation=self.child, target=self.other, path="/root/worker/peer",
                       tool="followup_task", arguments={"target": "worker/peer"}, rows=[row, peer])
        self.check("deliver", invocation=self.child, target=self.root, path="/root",
                   tool="send_message", arguments={"target": "/root"}, rows=[row])
        with self.assertRaises(server.AgentError):
            self.check("deliver", invocation=self.child, target=self.root, path="/root",
                       tool="followup_task", arguments={"target": "/root"}, rows=[row])

    def test_eviction_must_target_an_exact_committed_child_of_this_family(self):
        target = {"thread_id": self.child, "agent_path": "/root/worker"}
        row = {"kind": "native_original", "thread_id": self.child, "instance": "held-family",
               "parent_session_id": self.root, "phase": "committed",
               "target_binding": server._native_effect_target_binding(target)}
        self.check("evict", invocation=self.root, target=self.child, path="/root/worker", rows=[row])
        self.check("checkpoint", invocation=self.child, target=self.child, path="/root/worker",
                   arguments={"fork_context": True}, rows=[row])
        for invocation, path, rows, tool in (
            (self.root, "/root/worker", [], "spawn_agent"),
            (self.other, "/root/worker", [row], "spawn_agent"),
            (self.child, "/root/worker", [row], "spawn_agent"),
            (self.root, "/root/wrong", [row], "spawn_agent"),
            (self.root, "/root/worker", [row], "wait_agent"),
            (self.root, "/root/worker", [{**row, "instance": "different"}], "spawn_agent"),
            (self.root, "/root/worker", [row, {**row, "instance": "different"}], "spawn_agent"),
            (self.root, "/root/worker", [{**row, "phase": "reserved"}], "spawn_agent"),
        ):
            with self.subTest(invocation=invocation, path=path, tool=tool), self.assertRaises(server.AgentError):
                self.check("evict", invocation=invocation, target=self.child, path=path, rows=rows, tool=tool)
