import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from the_hive import server


class TeamleaderAuthorizationTest(unittest.TestCase):
    def _paths(self, root: Path):
        return (
            patch.object(server, "STATE_ROOT", root / "state"),
            patch.object(server, "LOCK_DIR", root / "state" / "locks"),
            patch.object(
                server, "TEAMLEADER_REGISTRY_FILE", root / "state" / "teamleaders.json"
            ),
        )

    def test_install_enrollment_authorizes_main_home_without_storing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            codex_home = home / ".codex"
            codex_home.mkdir(parents=True)
            state_patch, lock_patch, registry_patch = self._paths(root)
            with (
                state_patch,
                lock_patch,
                registry_patch,
                patch.dict(os.environ, {"HOME": str(home)}, clear=False),
                patch.object(
                    server, "managed_home_in_process_ancestry", return_value=False
                ),
            ):
                os.environ.pop("CODEX_HOME", None)
                enrolled = server.enroll_current_teamleader()
                status = server.master_tool_access_status()

                self.assertTrue(enrolled["authorized"])
                self.assertTrue(status["authorized"])
                self.assertEqual(enrolled["role"], "koenigin")
                self.assertEqual(status["principal_class"], "koenigin")
                registry = server.TEAMLEADER_REGISTRY_FILE
                self.assertEqual(stat.S_IMODE(registry.stat().st_mode), 0o600)
                stored = registry.read_text(encoding="utf-8")
                self.assertNotIn(str(codex_home), stored)
                self.assertNotIn(str(home), stored)

    def test_root_supervised_mcp_without_requester_binding_cannot_inherit_a_role(self) -> None:
        from unittest.mock import Mock

        from the_hive.native_owner_witness import NativeLaunchRegistrar, NativeWitnessProcess

        registrar = NativeLaunchRegistrar(
            NativeWitnessProcess(101, 0, 0, -1), Mock(side_effect=AssertionError("not a launch"))
        )
        home = Path.home() / ".codex"
        digest = server.teamleader_principal_digest(home)
        for home_context, record in (
            ({"home_kind": "main_home"}, {"class": "koenigin", "agent_id": None}),
            (
                {"home_kind": "managed_agent_home", "matched_agent": "q1"},
                {"class": "teamleiterin", "agent_id": "q1"},
            ),
        ):
            def check_surface(*, autonomous_runtime_surface, begin_regular):
                self.assertFalse(autonomous_runtime_surface)
                self.assertIsNone(begin_regular)
                status = server.master_tool_access_status()
                self.assertFalse(status["authorized"])
                self.assertIsNone(status["principal_class"])
                self.assertEqual(status["visible_tool_count"], 0)
                listed = server.handle_rpc(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    enforce_master_role=True,
                )
                self.assertEqual([tool["name"] for tool in listed["result"]["tools"]],
                                 ["runtime_status"])
                return 0

            with (
                self.subTest(role=record["class"]),
                patch.dict(os.environ, {"CODEX_HOME": str(home)}, clear=False),
                patch.object(server, "codex_home_context", return_value=home_context),
                patch.object(server, "managed_home_in_process_ancestry", return_value=False),
                patch.object(server, "read_hive_principals", return_value={digest: record}),
                patch.object(server, "_connect_masterjet_admin_socket", return_value=False) as admin,
                patch.object(server, "_serve_mcp_impl", side_effect=check_surface),
            ):
                self.assertTrue(server.master_tool_access_status()["authorized"])
                self.assertEqual(server.serve_mcp(native_registrar=registrar), 0)
                admin.assert_not_called()
                self.assertTrue(server.master_tool_access_status()["authorized"])

    @unittest.skipIf(os.geteuid() == 0, "needs a real nonprivileged MCP requester")
    def test_supervised_mcp_uses_the_bound_peer_home_and_ancestry(self) -> None:
        import socket
        from unittest.mock import Mock

        from the_hive.native_owner_witness import (
            NativeLaunchRegistrar,
            NativeWitnessProcess,
            pin_native_mcp_requester,
        )

        home = Path.home() / ".codex"
        digest = server.teamleader_principal_digest(home)
        registrar = NativeLaunchRegistrar(
            NativeWitnessProcess(101, 0, 0, -1), Mock(side_effect=AssertionError("not a launch"))
        )
        inventory = server.current_agent_inventory()
        first, second = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with first, second, pin_native_mcp_requester(first, uid=os.geteuid()) as proof:
            for peer_env, managed, allowed in (
                ({"CODEX_HOME": str(home)}, False, True),
                ({"CODEX_HOME": str(home)}, True, False),
                ({"CODEX_HOME": str(home)}, None, False),
                ({"CODEX_HOME": str(home / "different")}, False, False),
                (None, False, False),
            ):
                def check_regular_surface(*, begin_regular, **_):
                    begin_regular()
                    return server.master_tool_access_status()

                with (
                    self.subTest(peer_env_matches=peer_env == {"CODEX_HOME": str(home)}, managed=managed),
                    patch.dict(os.environ, {"CODEX_HOME": str(home)}, clear=False),
                    patch.object(server, "codex_home_context", return_value={"home_kind": "main_home"}),
                    patch.object(server, "effective_observation_inventory", return_value=(inventory, True)),
                    patch.object(server, "read_hive_principals", return_value={
                        digest: {"class": "koenigin", "agent_id": None},
                    }),
                    patch.object(server, "read_proc_environ", return_value=peer_env) as read_env,
                    patch.object(server, "managed_home_in_process_ancestry", return_value=managed) as ancestry,
                    patch.object(server, "_connect_masterjet_admin_socket", return_value=False) as admin,
                    patch.object(server, "_serve_mcp_impl", side_effect=check_regular_surface),
                ):
                    status = server.serve_mcp(native_registrar=registrar, native_requester=(proof, first))
                    self.assertIs(status["authorized"], allowed)
                    read_env.assert_called_with(Path("/proc") / str(proof.process.pid))
                    if allowed:
                        ancestry.assert_called_with(start_pid=proof.process.pid, inventory=inventory)
                        admin.assert_called_once()
                    else:
                        admin.assert_not_called()

    @unittest.skipIf(os.geteuid() == 0, "needs a real nonprivileged MCP requester")
    def test_isolated_queen_role_uses_the_original_relay_on_the_root_control(self) -> None:
        import socket
        from types import SimpleNamespace

        from the_hive import native_owner_dispatch, queen_role
        from the_hive.native_owner_witness import pin_native_mcp_requester

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Queens"
            home = root / "Queen1" / "codex-home"
            home.mkdir(parents=True)
            first, second = socket.socketpair()
            with first, second, pin_native_mcp_requester(first, uid=os.geteuid()) as proof:
                context = server._SUPERVISED_MCP_REQUESTER.set((proof, first))
                registrar = SimpleNamespace(observe_queen_binding=Mock(return_value=True))
                binding = queen_role.QueenProcessBinding("queen", "repo", "GPT1", "lease", "session")
                try:
                    with (
                        patch.dict(os.environ, {"CODEX_HOME": str(home)}, clear=False),
                        patch("the_hive.queen_runtime.DEFAULT_QUEEN_HOME_ROOT", root),
                        patch.object(server, "effective_observation_inventory",
                                     side_effect=AssertionError("unrelated inventory for an isolated Queen")),
                        patch.object(server, "read_proc_status", return_value={"PPid": "4321"}),
                        patch.object(queen_role, "read_published_queen_binding", return_value=binding),
                        patch.object(server, "read_proc_environ", return_value={"CODEX_HOME": str(home)}),
                        patch.object(server, "managed_home_in_process_ancestry", return_value=False),
                        patch.object(server, "read_hive_principals", side_effect=AssertionError("unscoped registry")),
                        patch.object(native_owner_dispatch, "current_native_owner",
                                     return_value=SimpleNamespace(registrar=registrar)),
                        patch("the_hive.queen_role.read_queen_process_role",
                              side_effect=AssertionError("protected parent must be read by Root")),
                    ):
                        self.assertEqual(server.master_tool_access_status()["principal_class"], "koenigin")
                        registrar.observe_queen_binding.assert_called_once_with(
                            proof.process.pid, queen_role.queen_binding_token(home, binding))
                        self.assertIs(server._queen_process_role_for_mcp(home, (proof, first)), binding)
                        registrar.observe_queen_binding.return_value = False
                        self.assertFalse(server.master_tool_access_status()["authorized"])
                finally:
                    server._SUPERVISED_MCP_REQUESTER.reset(context)

    @unittest.skipIf(os.geteuid() == 0, "needs a real nonprivileged MCP requester")
    def test_cold_supervised_fleet_teamlead_uses_read_only_inventory(self) -> None:
        import socket
        from types import SimpleNamespace
        from the_hive.native_owner_witness import pin_native_mcp_requester

        home = server.active_codex_home_path()
        digest = server.teamleader_principal_digest(home)
        inventory = SimpleNamespace(agent_ids=("q1",))
        first, second = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with first, second, pin_native_mcp_requester(first, uid=os.geteuid()) as proof:
            token = server._SUPERVISED_MCP_REQUESTER.set((proof, first))
            try:
                with (
                    patch.object(server, "effective_observation_inventory", return_value=(inventory, True)) as observe,
                    patch.object(server, "current_agent_inventory",
                                 side_effect=AssertionError("unscoped inventory read")),
                    patch.object(server, "agent_config", return_value={"home": home}) as lookup,
                    patch.object(server, "read_proc_environ", return_value={"CODEX_HOME": str(home)}),
                    patch.object(server, "read_proc_status",
                                 return_value={"Uid": str(os.geteuid()), "PPid": "1"}),
                    patch.object(server, "read_hive_principals", return_value={
                        digest: {"class": "teamleiterin", "agent_id": "q1"},
                    }),
                ):
                    self.assertEqual(server.master_tool_access_status()["principal_class"], "teamleiterin")
                    self.assertEqual(lookup.call_count, 2)
                    lookup.assert_called_with("q1", inventory)
                    observe.return_value = (None, False)
                    self.assertFalse(server.master_tool_access_status()["authorized"])
            finally:
                server._SUPERVISED_MCP_REQUESTER.reset(token)

    def test_legacy_registry_migration_keeps_only_current_default_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            codex_home = home / ".codex"
            codex_home.mkdir(parents=True)
            current = server.teamleader_principal_digest(codex_home)
            foreign = "f" * 64
            state_patch, lock_patch, registry_patch = self._paths(root)
            with (
                state_patch,
                lock_patch,
                registry_patch,
                patch.dict(os.environ, {"HOME": str(home)}, clear=False),
            ):
                os.environ.pop("CODEX_HOME", None)
                server.ensure_private_dir(server.STATE_ROOT)
                server.TEAMLEADER_REGISTRY_FILE.write_text(
                    json.dumps({"schema_version": 1, "principals": [current, foreign]}),
                    encoding="utf-8",
                )
                server.TEAMLEADER_REGISTRY_FILE.chmod(0o600)

                server.enroll_current_teamleader()
                payload = json.loads(
                    server.TEAMLEADER_REGISTRY_FILE.read_text(encoding="utf-8")
                )

        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(
            payload["principals"],
            [{"agent_id": None, "class": "koenigin", "digest": current}],
        )

    def test_usage_profile_home_only_selects_account_even_with_legacy_queen_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            primary = profiles / "GPT1" / "codex-home"
            primary.mkdir(parents=True)
            isolated = root / "Queens" / "Queen1" / "codex-home"
            isolated.mkdir(parents=True)
            outside_alias = root / "outside-alias"
            outside_alias.symlink_to(primary)
            foreign = profiles / "Other" / "codex-home"
            foreign.parent.mkdir()
            foreign.symlink_to(isolated)
            records = {
                server.teamleader_principal_digest(home): {"class": "koenigin", "agent_id": None}
                for home in (primary, isolated)
            }
            with (
                patch.object(server, "CODEX_USAGE_PROFILES_ROOT", profiles),
                patch("the_hive.queen_runtime.DEFAULT_QUEEN_HOME_ROOT", isolated.parent.parent),
                patch.object(server, "managed_home_in_process_ancestry", return_value=False),
                patch.object(server, "read_hive_principals", return_value=records),
            ):
                for candidate in (primary, outside_alias, foreign):
                    with self.subTest(candidate=candidate.name), patch.dict(
                        os.environ, {"CODEX_HOME": str(candidate)}, clear=False,
                    ):
                        self.assertFalse(server.master_tool_access_status()["authorized"])
                        with self.assertRaisesRegex(server.AgentError, "queen_registration_requires_isolated_home"):
                            server.enroll_current_teamleader()
                with patch.dict(os.environ, {"CODEX_HOME": str(isolated)}, clear=False):
                    with patch("the_hive.queen_role.read_queen_process_role", return_value=None):
                        self.assertFalse(server.master_tool_access_status()["authorized"])
                        with self.assertRaisesRegex(server.AgentError, "queen_registration_requires_process_proof"):
                            server.enroll_current_teamleader()
                    with patch("the_hive.queen_role.read_queen_process_role", return_value=object()) as proof:
                        self.assertTrue(server.master_tool_access_status()["authorized"])
                        proof.assert_called_once_with(isolated)

    def test_managed_agent_home_is_denied_even_if_digest_is_registered(self) -> None:
        managed_home = server.AGENTS["a1"]["home"]
        with (
            patch.dict(os.environ, {"CODEX_HOME": str(managed_home)}, clear=False),
            patch(
                "the_hive.server.read_teamleader_principals",
                return_value={server.teamleader_principal_digest(managed_home)},
            ),
        ):
            status = server.master_tool_access_status()

        self.assertFalse(status["authorized"])
        self.assertEqual(status["role"], "non_teamleader")
        self.assertEqual(status["visible_tool_count"], 0)

    def test_class_bound_managed_teamleader_is_authorized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            managed_home = Path(tmp) / "q1"
            managed_home.mkdir()
            digest = server.teamleader_principal_digest(managed_home)
            record = {"class": "teamleiterin", "agent_id": "q1"}
            with (
                patch.dict(os.environ, {"CODEX_HOME": str(managed_home)}, clear=False),
                patch(
                    "the_hive.server.codex_home_context",
                    return_value={
                        "home_kind": "managed_agent_home",
                        "matched_agent": "q1",
                    },
                ),
                patch(
                    "the_hive.server.read_hive_principals",
                    return_value={digest: record},
                ),
                patch(
                    "the_hive.server.managed_home_in_process_ancestry",
                    return_value=True,
                ),
            ):
                status = server.master_tool_access_status()

        self.assertTrue(status["authorized"])
        self.assertEqual(status["role"], "teamleiterin")
        self.assertEqual(status["principal_class"], "teamleiterin")
        self.assertGreater(status["visible_tool_count"], 0)
        self.assertLess(status["visible_tool_count"], len(server.TOOLS))

    def test_queen_can_enroll_exact_managed_q_teamleader_without_storing_home(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            managed_home = root / "q1"
            managed_home.mkdir(mode=0o700)
            descriptor = SimpleNamespace(
                agent_id="q1",
                home=managed_home,
                series_prefix="q",
                skill_profile="teamleiterin",
            )
            state_patch, lock_patch, registry_patch = self._paths(root)
            with (
                state_patch,
                lock_patch,
                registry_patch,
                patch(
                    "the_hive.server.current_agent_inventory",
                    return_value=SimpleNamespace(agents={"q1": descriptor}),
                ),
            ):
                result = server.enroll_managed_principal("q1", "teamleiterin")
                stored = server.TEAMLEADER_REGISTRY_FILE.read_text(encoding="utf-8")

            self.assertTrue(result["authorized"])
            self.assertEqual(result["principal_class"], "teamleiterin")
            self.assertNotIn(str(managed_home), stored)
            self.assertIn('"class":"teamleiterin"', stored)
            self.assertIn('"agent_id":"q1"', stored)

    def test_managed_worker_cannot_reuse_teamleader_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            managed_home = Path(tmp) / "d1"
            managed_home.mkdir()
            digest = server.teamleader_principal_digest(managed_home)
            with (
                patch.dict(os.environ, {"CODEX_HOME": str(managed_home)}, clear=False),
                patch(
                    "the_hive.server.codex_home_context",
                    return_value={
                        "home_kind": "managed_agent_home",
                        "matched_agent": "d1",
                    },
                ),
                patch(
                    "the_hive.server.read_hive_principals",
                    return_value={digest: {"class": "teamleiterin", "agent_id": "q1"}},
                ),
                patch(
                    "the_hive.server.managed_home_in_process_ancestry",
                    return_value=True,
                ),
            ):
                status = server.master_tool_access_status()

        self.assertFalse(status["authorized"])

    def test_managed_ancestor_blocks_forged_main_home_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)

            def write_process(pid: int, ppid: int, codex_home: Path | None) -> None:
                node = proc / str(pid)
                node.mkdir()
                node.joinpath("status").write_text(
                    f"Name:\tpython\nState:\tS\nPPid:\t{ppid}\nUid:\t{os.geteuid()}\t{os.geteuid()}\n",
                    encoding="utf-8",
                )
                env = (
                    b""
                    if codex_home is None
                    else f"CODEX_HOME={codex_home}\0".encode("utf-8")
                )
                node.joinpath("environ").write_bytes(env)

            write_process(200, 100, None)
            write_process(100, 1, server.AGENTS["a1"]["home"])
            self.assertTrue(
                server.managed_home_in_process_ancestry(start_pid=200, proc_root=proc)
            )

    def test_rpc_hides_catalog_and_rejects_cached_call_before_dispatch(self) -> None:
        denied = {
            "authorized": False,
            "role": "non_teamleader",
            "visible_tool_count": 0,
        }
        with (
            patch("the_hive.server.master_tool_access_status", return_value=denied),
            patch("the_hive.server.call_tool") as dispatch,
        ):
            listed = server.handle_rpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                enforce_master_role=True,
            )
            called = server.handle_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "agent_status", "arguments": {"agent": "a1"}},
                },
                enforce_master_role=True,
            )

        self.assertEqual(
            [tool["name"] for tool in listed["result"]["tools"]],
            ["runtime_status"],
        )
        self.assertTrue(called["result"]["isError"])
        self.assertIn("teamleader", called["result"]["content"][0]["text"])
        dispatch.assert_not_called()

    def test_authorized_queen_rpc_sees_exact_runtime_catalog(self) -> None:
        visible_tools = server._masterjet_visible_tools(server.TOOLS)
        allowed = {
            "authorized": True,
            "role": "koenigin",
            "principal_class": "koenigin",
            "visible_tool_count": len(visible_tools),
        }
        with patch("the_hive.server.master_tool_access_status", return_value=allowed):
            listed = server.handle_rpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                enforce_master_role=True,
            )

        self.assertEqual(listed["result"]["tools"], visible_tools)

    def test_teamleader_rpc_catalog_hides_admin_and_credential_tools(self) -> None:
        allowed = {
            "authorized": True,
            "role": "teamleiterin",
            "principal_class": "teamleiterin",
            "visible_tool_count": 1,
        }
        with patch("the_hive.server.master_tool_access_status", return_value=allowed):
            listed = server.handle_rpc(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                enforce_master_role=True,
            )

        names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertIn("agent_assign_write", names)
        self.assertIn("agent_selection_options", names)
        self.assertNotIn("fleet_account_set_secret", names)
        self.assertNotIn("fleet_series_delete", names)
        self.assertNotIn("agent_pool_destroy_pool", names)

    def test_teamleader_cached_admin_call_is_rejected_before_dispatch(self) -> None:
        allowed = {
            "authorized": True,
            "role": "teamleiterin",
            "principal_class": "teamleiterin",
            "visible_tool_count": 1,
        }
        with (
            patch("the_hive.server.master_tool_access_status", return_value=allowed),
            patch("the_hive.server.call_tool") as dispatch,
        ):
            called = server.handle_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "fleet_account_delete",
                        "arguments": {"account_id": "x", "expected_generation": 1},
                    },
                },
                enforce_master_role=True,
            )

        self.assertTrue(called["result"]["isError"])
        self.assertIn("not allowed", called["result"]["content"][0]["text"])
        dispatch.assert_not_called()

    def test_internal_teamleader_dispatch_rechecks_role_before_validation(self) -> None:
        with (
            patch(
                "the_hive.server.require_teamleader_tool_access",
                side_effect=server.AgentError("denied"),
            ),
            patch("the_hive.server.call_validated_tool") as dispatch,
        ):
            with self.assertRaisesRegex(server.AgentError, "denied"):
                server.call_teamleader_tool("agent_status", {"agent": "a1"})
        dispatch.assert_not_called()

    def test_authorized_catalog_is_detached_from_runtime_definition(self) -> None:
        allowed = {
            "authorized": True,
            "role": "teamleiterin",
            "principal_class": "teamleiterin",
        }
        with patch(
            "the_hive.server.require_teamleader_tool_access", return_value=allowed
        ):
            catalog = server.teamleader_tool_catalog()
        catalog[0]["name"] = "changed"
        self.assertNotEqual(server.TOOLS[0]["name"], "changed")

    def test_cli_tools_rechecks_teamleader_role(self) -> None:
        with (
            patch(
                "the_hive.server.require_teamleader_tool_access",
                side_effect=server.AgentError("denied"),
            ),
            patch("the_hive.server.print_json") as output,
            patch("builtins.print"),
        ):
            self.assertEqual(server.main_cli(["tools"]), 1)
        output.assert_not_called()

    def test_malformed_or_insecure_registry_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            (home / ".codex").mkdir(parents=True)
            state_patch, lock_patch, registry_patch = self._paths(root)
            with (
                state_patch,
                lock_patch,
                registry_patch,
                patch.dict(os.environ, {"HOME": str(home)}, clear=False),
                patch.object(
                    server, "managed_home_in_process_ancestry", return_value=False
                ),
            ):
                os.environ.pop("CODEX_HOME", None)
                server.ensure_private_dir(server.STATE_ROOT)
                registry = server.TEAMLEADER_REGISTRY_FILE
                registry.write_text(
                    json.dumps({"schema_version": 1, "principals": ["x"]}),
                    encoding="utf-8",
                )
                registry.chmod(0o600)
                self.assertFalse(server.master_tool_access_status()["authorized"])

                registry.write_text(
                    json.dumps({"schema_version": 1, "principals": ["a" * 64]}),
                    encoding="utf-8",
                )
                registry.chmod(0o644)
                self.assertFalse(server.master_tool_access_status()["authorized"])

                registry.unlink()
                source = root / "source.json"
                source.write_text(
                    json.dumps({"schema_version": 1, "principals": ["a" * 64]}),
                    encoding="utf-8",
                )
                source.chmod(0o600)
                registry.symlink_to(source)
                self.assertFalse(server.master_tool_access_status()["authorized"])

                registry.unlink()
                os.link(source, registry)
                self.assertFalse(server.master_tool_access_status()["authorized"])

                registry.unlink()
                registry.write_bytes(b"x" * (server.MAX_TEAMLEADER_REGISTRY_BYTES + 1))
                registry.chmod(0o600)
                self.assertFalse(server.master_tool_access_status()["authorized"])

    def test_server_schema_validator_rejects_unknown_types(self) -> None:
        with self.assertRaisesRegex(server.AgentError, "unsupported schema"):
            server.validate_schema_value("payload", "value", {"type": "number"})

    def test_failed_preflight_rolls_back_new_teamleader_enrollment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wrapper = Path(tmp) / "wrapper"
            wrapper.write_text("#!/bin/sh\n", encoding="utf-8")
            wrapper.chmod(0o700)
            with (
                patch(
                    "the_hive.server.assert_install_context_allows_master_registration"
                ),
                patch("the_hive.server._runtime_mcp_entrypoint", return_value=wrapper),
                patch(
                    "the_hive.server.enroll_current_teamleader",
                    return_value={"changed": True},
                ),
                patch("the_hive.server.revoke_current_teamleader") as revoke,
                patch(
                    "the_hive.server.mcp_command_startup_self_test",
                    return_value={"ok": False},
                ),
            ):
                with self.assertRaisesRegex(server.AgentError, "startup self-test"):
                    server._install_unlocked(
                        register=True,
                        binding=SimpleNamespace(),
                    )
            revoke.assert_called_once_with()

    def test_failure_after_preflight_also_rolls_back_new_enrollment(self) -> None:
        with (
            patch("the_hive.server.assert_install_context_allows_master_registration"),
            patch(
                "the_hive.server.enroll_current_teamleader",
                return_value={"changed": True},
            ),
            patch(
                "the_hive.server._install_enrolled_unlocked",
                side_effect=server.AgentError("later failure"),
            ),
            patch("the_hive.server.revoke_current_teamleader") as revoke,
        ):
            with self.assertRaisesRegex(server.AgentError, "later failure"):
                server._install_unlocked(register=True, binding=SimpleNamespace())
        revoke.assert_called_once_with()

    def test_keyboard_interrupt_after_enrollment_still_revokes(self) -> None:
        with (
            patch("the_hive.server.assert_install_context_allows_master_registration"),
            patch(
                "the_hive.server.enroll_current_teamleader",
                return_value={"changed": True},
            ),
            patch(
                "the_hive.server._install_enrolled_unlocked",
                side_effect=KeyboardInterrupt,
            ),
            patch("the_hive.server.revoke_current_teamleader") as revoke,
        ):
            with self.assertRaises(KeyboardInterrupt):
                server._install_unlocked(register=True, binding=SimpleNamespace())
        revoke.assert_called_once_with()

    def test_successful_mcp_uninstall_revokes_current_teamleader(self) -> None:
        with (
            patch(
                "the_hive.server._runtime_mcp_entrypoint",
                return_value=Path("/runtime/bin/codex-master-mcp"),
            ),
            patch(
                "the_hive.server.check_mcp_registration",
                return_value={"registered": True, "command_matches": True},
            ),
            patch(
                "the_hive.server._run_bound_codex_mcp_command",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ),
            patch(
                "the_hive.server.revoke_current_teamleader",
                return_value={"changed": True},
            ) as revoke,
        ):
            result = server._uninstall_unlocked(
                unregister=True, binding=SimpleNamespace()
            )
        self.assertEqual(result["teamleader"], "removed")
        revoke.assert_called_once_with()

    def test_idempotent_uninstall_revokes_without_existing_mcp_registration(
        self,
    ) -> None:
        with (
            patch(
                "the_hive.server._runtime_mcp_entrypoint",
                return_value=Path("/runtime/bin/codex-master-mcp"),
            ),
            patch(
                "the_hive.server.check_mcp_registration",
                return_value={"registered": False, "lookup_status": "not_registered"},
            ),
            patch(
                "the_hive.server.revoke_current_teamleader",
                return_value={"changed": True},
            ) as revoke,
        ):
            result = server._uninstall_unlocked(
                unregister=True, binding=SimpleNamespace()
            )
        self.assertEqual(result["teamleader"], "removed")
        revoke.assert_called_once_with()

    def test_uninstall_revocation_failure_restores_mcp_registration(self) -> None:
        with (
            patch(
                "the_hive.server._runtime_mcp_entrypoint",
                return_value=Path("/runtime/bin/codex-master-mcp"),
            ),
            patch(
                "the_hive.server.check_mcp_registration",
                return_value={"registered": True, "command_matches": True},
            ),
            patch(
                "the_hive.server._run_bound_codex_mcp_command",
                side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "", ""),
                ],
            ) as command,
            patch(
                "the_hive.server.revoke_current_teamleader",
                side_effect=server.AgentError("registry failure"),
            ),
        ):
            with self.assertRaisesRegex(server.AgentError, "registry failure"):
                server._uninstall_unlocked(
                    unregister=True,
                    binding=SimpleNamespace(),
                )
        self.assertEqual(command.call_count, 2)


if __name__ == "__main__":
    unittest.main()
