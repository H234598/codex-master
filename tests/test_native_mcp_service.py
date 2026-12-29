import os
import unittest
from pathlib import Path


class NativeMcpServiceTests(unittest.TestCase):
    def test_worker_executor_bind_passes_listener_and_releases_it_when_the_worker_ends(self):
        from concurrent.futures import Future
        from contextlib import contextmanager, nullcontext
        import socket
        from time import monotonic_ns
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive import fleet_home_broker_install_selinux_v2, fleet_home_broker_install_stage_v2
        from the_hive import fleet_v1_boot_owner, fleet_worker_project_handoff as wire, native_mcp_service
        from the_hive import native_worker_project_owner as project_owner
        from the_hive.worker_spawn_ledger import WorkerPermissionReceipt

        account = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/home/operator", pw_name="operator")
        proof = fleet_v1_boot_owner.WorkerExecutorBinding(WorkerPermissionReceipt("a" * 64, 4), "c1,c9", 24, 25)
        finished: Future[None] = Future()
        events = []
        broker, native = socket.socketpair(type=socket.SOCK_SEQPACKET)
        listener = socket.socket(socket.AF_UNIX)
        pidfd = os.pidfd_open(os.getpid())

        def verify_bind(order, *, bind_executor, require_broker, **kwargs):
            self.assertEqual(order, b"order")
            require_broker()
            return bind_executor("observed", 21, 22, 23, proof)

        def bind_runtime(observed, descriptors, deadline, *, prepare_executor, permissions, mcs_pair, **kwargs):
            self.assertEqual((observed, descriptors[1:]), ("observed", (21, 22, 23)))
            self.assertEqual((permissions, mcs_pair), (proof.permissions, proof.mcs_pair))
            prepare_executor("bound", 25, 26, b"plan")
            return b"bound use"

        @contextmanager
        def executor(received, *args):
            self.assertTrue(os.path.samestat(os.fstat(received.fileno()), os.fstat(listener.fileno())))
            self.assertEqual(args, (os.getpid(), "observed", 21, 22, proof, "bound", 25, 26, b"plan"))
            events.append("owned")
            try:
                yield finished
            finally:
                events.append("closed")

        with (
            listener, broker, native,
            patch.object(wire, "worker_project_socket_policy_loaded", return_value=True),
            patch.object(wire, "_require_worker_project_broker", side_effect=lambda _, options: options.peer_credentials()),
            patch.object(wire, "_require_project_owner_peer"),
            patch.object(fleet_home_broker_install_stage_v2, "_open_at", return_value=nullcontext(7)),
            patch.object(fleet_home_broker_install_selinux_v2, "_lease_system_site_paths", return_value=nullcontext()),
            patch.object(fleet_v1_boot_owner, "bind_worker_project_once", side_effect=verify_bind),
            patch.object(project_owner, "lease_worker_operator_image", return_value=nullcontext(Path("/host-image"))),
            patch.object(project_owner, "bind_operator_worker_runtime", side_effect=bind_runtime),
            patch.object(native_mcp_service, "_lease_bound_worker_executor", side_effect=executor),
        ):
            try:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                listener.bind(b"")
                listener.listen(1)
                native.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                deadline = monotonic_ns() + 5_000_000_000
                wire.send_worker_owner_request(broker, pidfd, wire.WORKER_BIND_EXECUTOR_FRAME, b"order", deadline_ns=deadline)
                wire.send_worker_executor_listener(broker, pidfd, listener, deadline_ns=deadline)
                handler = native_mcp_service._managed_worker_project_owner(
                    Path("/approved-image"), account, manifest_digest="sha256:" + "a" * 64,
                )
                handler(native)
                self.assertEqual(wire.receive_worker_authorization(broker, pidfd, deadline_ns=deadline), b"bound use")
                self.assertEqual(events, ["owned"])
                finished.set_result(None)
                self.assertEqual(events, ["owned", "closed"])
            finally:
                os.close(pidfd)

    def test_worker_project_bind_reuses_owner_inputs_for_lookup_and_commit(self):
        self._exercise_worker_project_bind(scratch=False)

    def test_worker_project_bind_hands_off_source_and_scratch_before_closing_owner_inputs(self):
        self._exercise_worker_project_bind(scratch=True)

    def _exercise_worker_project_bind(self, *, scratch):
        from contextlib import contextmanager, nullcontext
        from io import BytesIO
        from socket import AF_UNIX, SOCK_SEQPACKET
        from types import SimpleNamespace
        from unittest.mock import Mock, call, patch

        from the_hive import native_worker_project_owner as owner

        request = SimpleNamespace(assignment_id="work-example", lease_id="lease-example", principal_id="dw-example")
        observed = SimpleNamespace(project=request, process=object())
        lease = object()
        lifecycle = Mock()
        operations = []

        @contextmanager
        def hold_inputs():
            operations.append("open")
            yield
            operations.append("close")

        def find_lease(*args, **kwargs):
            operations.append("lookup")
            return lease

        def bind_lease(*args, **kwargs):
            operations.append("bind")
            return lease

        @contextmanager
        def hold_scratch(runtime, store, bound, *, prepared, permissions, mcs_pair):
            self.assertIs(store, lifecycle)
            self.assertIs(bound, lease)
            self.assertIs(prepared, lease)
            self.assertEqual((permissions.sha256, permissions.size, mcs_pair), ("a" * 64, 4, "c1,c9"))
            operations.append("scratch")
            yield 8, b"plan"
            operations.append("scratch-closed")

        @contextmanager
        def hold_source(pending, *, owner_pidfd):
            self.assertIs(pending, lease)
            self.assertEqual(owner_pidfd, 4)
            operations.append("source")
            yield 10
            operations.append("source-released")

        def receive_ack(*args, **kwargs):
            operations.append("ack")
            return owner._EXECUTOR_SCRATCH_RECEIVED

        lifecycle.hold_owner_inputs.side_effect = hold_inputs
        lifecycle.active_use_for_assignment.side_effect = find_lease
        lifecycle.bind_worker_runtime.side_effect = bind_lease
        lifecycle.lease_worker_source.side_effect = hold_source
        channel = Mock(family=AF_UNIX, type=SOCK_SEQPACKET)
        channel.getsockopt.return_value = owner._CREDENTIALS.pack(42, 0, 0)
        channel.sendmsg.side_effect = lambda frames, *_: len(frames[0])
        output = BytesIO()
        arguments = ["bind", "3", "4", "5", "6", "7"]
        if scratch:
            arguments += ["--executor-scratch", "1234", "c1,c9", "a" * 64, "4"]
        process = SimpleNamespace(
            flags=SimpleNamespace(isolated=1), argv=arguments,
            stdin=SimpleNamespace(buffer=BytesIO(b"observed")), stdout=SimpleNamespace(buffer=output),
        )
        with (
            patch.object(owner, "sys", process),
            patch.object(owner.os, "geteuid", return_value=1000),
            patch.object(owner.os, "set_inheritable"),
            patch.object(owner.os, "dup", return_value=11) as duplicate,
            patch.object(owner.os, "close") as close,
            patch.object(owner.socket, "socket", return_value=nullcontext(channel)),
            patch.object(owner.WorkerRuntimeUse, "decode", return_value=observed),
            patch.object(owner.WorkerProjectHandoff, "from_lease", return_value=request),
            patch.object(owner, "_worker_project_runtime", return_value=nullcontext(SimpleNamespace(state=object()))),
            patch.object(owner, "WorktreeLifecycleStore", return_value=lifecycle),
            patch.object(owner, "_encode_lease", return_value=b"bound"),
            patch.object(owner, "_hold_socket_peer_pidfd", return_value=nullcontext(9)),
            patch.object(owner, "_lease_worker_executor_producer", side_effect=hold_scratch),
            patch.object(owner, "_receive_peer_packet", side_effect=receive_ack),
            patch.object(owner, "_live_identity"),
            patch.object(owner, "_wait"),
            patch.object(owner, "send_worker_permission_bytes") as permissions,
        ):
            self.assertEqual(owner.serve_project_bind_child(), 0)
        prefix = ["open", "lookup", "source", "source-released"] if scratch else ["open", "lookup"]
        tail = ["scratch", "ack", "scratch-closed", "close"] if scratch else ["close"]
        self.assertEqual(operations, [*prefix, "bind", *tail])
        self.assertEqual(output.getvalue(), b"" if scratch else b"bound")
        if scratch:
            rights = [(owner.socket.SOL_SOCKET, owner.socket.SCM_RIGHTS, owner.pack("=i", 8))]
            source_rights = [(owner.socket.SOL_SOCKET, owner.socket.SCM_RIGHTS, owner.pack("=i", 11))]
            self.assertEqual(channel.sendmsg.call_args_list, [
                call([b"bound"], rights, owner.socket.MSG_DONTWAIT),
                call([owner._EXECUTOR_PROJECT_SOURCE], source_rights, owner.socket.MSG_DONTWAIT),
            ])
            duplicate.assert_called_once_with(10)
            close.assert_called_once_with(11)
            permissions.assert_called_once_with(channel, 9, b"plan", deadline_ns=1234)

    def test_worker_project_plan_child_reports_only_classified_failures(self):
        from io import BytesIO
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive import native_worker_project_owner as owner
        from the_hive.headless_write_scope import HeadlessWriteScopeFailure

        for error, expected in (
            (owner.WorkerProjectHandoffError("worker_project_scope_changed"), b"worker_project_scope_changed"),
            (HeadlessWriteScopeFailure("headless_worktree_dirty", "private detail", "private action"),
             b"worker_project_scope_changed"),
            (OSError("private filesystem detail"), b"worker_project_plan_io_failure"),
        ):
            output = BytesIO()
            with (
                self.subTest(expected=expected),
                patch.object(owner.sys, "stdout", SimpleNamespace(buffer=output)),
                patch.object(owner, "_serve_project_plan_child", side_effect=error),
            ):
                self.assertEqual(owner.serve_project_plan_child(), owner.WORKER_PROJECT_PLAN_FAILED_EXIT)
                self.assertEqual(output.getvalue(), expected)

        output = BytesIO()
        with patch.object(owner.sys, "stdout", SimpleNamespace(buffer=output)):
            with patch.object(
                owner, "_serve_project_plan_child",
                side_effect=owner.WorkerProjectHandoffError("private input"),
            ), self.assertRaises(owner.WorkerProjectHandoffError):
                owner.serve_project_plan_child()
            self.assertEqual(output.getvalue(), b"")

    def test_worker_project_parent_distinguishes_plan_errors_from_protocol_failures(self):
        from subprocess import CompletedProcess, TimeoutExpired
        from time import monotonic_ns
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive import native_worker_project_owner as owner

        body = b"worker_project_scope_changed"
        for result, expected in (
            (CompletedProcess([], owner.WORKER_PROJECT_PLAN_FAILED_EXIT, body), body.decode()),
            (CompletedProcess([], owner.WORKER_PROJECT_PLAN_FAILED_EXIT, b"private input"),
             "worker_project_reservation_unverified"),
            (CompletedProcess([], 0, body), "worker_project_reservation_unverified"),
            (TimeoutExpired([], 1), "worker_project_owner_deadline"),
        ):
            with (
                self.subTest(expected=expected, result=result),
                patch.object(owner.os, "geteuid", return_value=0),
                patch.object(owner, "sys", SimpleNamespace(executable="python3", flags=SimpleNamespace(isolated=1))),
                patch.object(owner.WorkerProjectReservationQuery, "decode", return_value=SimpleNamespace(assignment=None)),
                patch.object(owner, "_vault_observer_process_options", return_value={}),
                patch.object(
                    owner, "run_worker_host_mount_operation",
                    side_effect=(result if isinstance(result, Exception) else None),
                    return_value=result,
                ),
                self.assertRaisesRegex(owner.WorkerProjectHandoffError, f"^{expected}$"),
            ):
                owner.plan_operator_worker_project(
                    b"request", 100, 4, monotonic_ns() + 10**9,
                    image=Path("/image"), uid=1000, gid=1000, home="/home/operator",
                    user="operator", projection=(1000, 1, "c1,c2"),
                )

    def test_worker_project_runtime_respects_inherited_descriptor_limits(self):
        import resource
        from unittest.mock import patch

        from the_hive import native_worker_project_owner

        for soft, hard, expected in (
            (1024, 524288, (4096, 524288)),
            (1024, 2048, (2048, 2048)),
            (1024, resource.RLIM_INFINITY, (4096, resource.RLIM_INFINITY)),
            (8192, 524288, None),
            (resource.RLIM_INFINITY, resource.RLIM_INFINITY, None),
        ):
            with (
                self.subTest(soft=soft, hard=hard),
                patch.object(resource, "getrlimit", return_value=(soft, hard)) as read_limit,
                patch.object(resource, "setrlimit") as set_limit,
                patch("the_hive.server.build_current_hive_runtime") as build_runtime,
            ):
                def verify_limit(**_):
                    if expected is None:
                        set_limit.assert_not_called()
                    else:
                        set_limit.assert_called_once_with(resource.RLIMIT_NOFILE, expected)
                    return self

                build_runtime.side_effect = verify_limit
                self.assertIs(native_worker_project_owner._worker_project_runtime(), self)
                build_runtime.assert_called_once_with(repository_roots=None, materialize_principals=False)
                read_limit.assert_called_once_with(resource.RLIMIT_NOFILE)

    def test_worker_capacity_accepts_only_green_resources_or_the_separate_model_check(self):
        from the_hive.native_worker_project_owner import _worker_capacity_ready

        for allowed, reason, expected in (
            (True, "probe_ready", True),
            (False, "probe_model_evidence_required", True),
            (False, "probe_worker_usage_checked_by_broker", True),
            (False, "probe_stale", False),
            (False, "probe_red", False),
            (True, "probe_model_evidence_required", False),
        ):
            self.assertEqual(_worker_capacity_ready({
                "allowed": allowed, "reason_code": reason, "raw_output": "not_returned",
            }), expected)

    def test_worker_capacity_refreshes_once_before_holding_the_admission_lock(self):
        import socket
        from contextlib import contextmanager
        from pathlib import Path
        from time import monotonic_ns
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive import dynamic_teamlead_model_evidence as evidence
        from the_hive import native_worker_project_owner as owner
        from the_hive.hive import hourly_probe

        for initial, final, refresh_expected in (
            ("probe_ready", "probe_ready", False),
            ("probe_red", "probe_model_evidence_required", True),
            ("probe_stale", "probe_red", True),
        ):
            with self.subTest(initial=initial, final=final):
                trace = []

                @contextmanager
                def guard(*, worker_capacity):
                    self.assertTrue(worker_capacity)
                    trace.append("lock")
                    yield {
                        "allowed": final == "probe_ready",
                        "reason_code": final,
                        "raw_output": "not_returned",
                    }

                deadline = monotonic_ns() + 60 * 10**9
                peer, child = socket.socketpair()
                with peer, child:
                    peer.shutdown(socket.SHUT_WR)
                    descriptor = child.detach()
                    with (
                        patch.object(owner.os, "geteuid", return_value=1000),
                        patch.object(owner.sys, "flags", SimpleNamespace(isolated=1)),
                        patch.object(owner.sys, "argv", ["worker-capacity-test", str(descriptor), str(deadline)]),
                        patch.object(hourly_probe, "read_probe_gate", return_value={"reason_code": initial}) as read_gate,
                        patch.object(hourly_probe, "probe_capacity_guard", side_effect=guard),
                        patch.object(evidence, "refresh_hourly_probe", side_effect=lambda *_: trace.append("refresh")) as refresh,
                    ):
                        self.assertEqual(owner.serve_capacity_child(), 0)
                    self.assertEqual(peer.recv(100), (
                        owner.WORKER_CAPACITY_UNAVAILABLE if final == "probe_red" else owner.WORKER_CAPACITY_READY
                    ))
                read_gate.assert_called_once_with(worker_capacity=True)
                if refresh_expected:
                    refresh.assert_called_once_with(Path.home(), deadline)
                    self.assertEqual(trace, ["refresh", "lock"])
                else:
                    refresh.assert_not_called()
                    self.assertEqual(trace, ["lock"])

    def test_worker_capacity_guard_stays_held_until_the_broker_acknowledges(self):
        bindings = {"GPT1": "hmac-sha256:" + "e" * 64, "Worker_Profile": "hmac-sha256:" + "f" * 64}
        for result in (None, bindings, {}):
            with self.subTest(bindings=result):
                self._check_worker_capacity_guard(result)
        self._check_worker_capacity_guard({}, qualification_error=ImportError("signing module missing"))

    def _check_worker_capacity_guard(self, result, *, qualification_error=None):
        import socket
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import contextmanager, nullcontext
        from time import monotonic_ns
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive import fleet_home_broker_install_selinux_v2, fleet_home_broker_install_stage_v2
        from the_hive import fleet_root_system_bus as broker, fleet_worker_project_handoff as wire
        from the_hive import fleet_v1_boot_owner, native_mcp_service, native_worker_project_owner
        from test_fleet_control_release_v2 import SPEC

        account = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/home/operator", pw_name="operator")
        observed = []
        requests = []

        def qualify(release, *, operator_home, operator_uid, operator_gid, require_broker, deadline_ns):
            self.assertEqual((release, operator_home, operator_uid, operator_gid), (SPEC, Path("/home/operator"), 1000, 1000))
            self.assertGreater(deadline_ns, monotonic_ns())
            require_broker()
            requests.append(release)
            if qualification_error is not None:
                raise qualification_error
            return result

        @contextmanager
        def hold(deadline, **_operator):
            self.assertGreater(deadline, monotonic_ns())
            observed.append("locked")
            yield lambda: self.assertEqual(observed, ["locked"])
            observed.append("released")

        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        pidfd = os.pidfd_open(os.getpid())
        try:
            with (
                sender, receiver, ThreadPoolExecutor(max_workers=1) as pool,
                patch.object(wire, "worker_project_socket_policy_loaded", return_value=True),
                patch.object(wire, "_require_worker_project_broker", side_effect=lambda _, options: options.peer_credentials()),
                patch.object(wire, "_require_project_owner_peer"),
                patch.object(fleet_home_broker_install_stage_v2, "_open_at", return_value=nullcontext(7)),
                patch.object(fleet_home_broker_install_selinux_v2, "_lease_system_site_paths", return_value=nullcontext()),
                patch.object(fleet_v1_boot_owner, "qualify_worker_credentials", side_effect=qualify),
                patch.object(native_worker_project_owner, "hold_operator_worker_capacity", side_effect=hold),
                patch.object(native_worker_project_owner, "lease_worker_operator_image",
                             return_value=nullcontext(Path("/host-image"))),
                patch.object(broker, "_lease_worker_project_receiver", return_value=nullcontext((sender, pidfd))),
            ):
                receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                handler = native_mcp_service._managed_worker_project_owner(
                    Path("/approved-image"), account, manifest_digest="sha256:" + "a" * 64,
                )
                pending = pool.submit(handler, receiver)
                provider = object.__new__(broker._RootWorkerUsageProvider)
                provider._release = None if result is None else SPEC
                provider._profiles = (("native-c", broker.ProfileBinding("GPT1", "hmac-sha256:" + "a" * 64)),)
                with provider._lease_worker_capacity(monotonic_ns() + 2_000_000_000) as binding:
                    self.assertEqual(binding, result)
                    self.assertEqual(observed, ["locked"])
                pending.result(timeout=2)
                self.assertEqual(observed, ["locked", "released"])
                self.assertEqual(requests, [] if result is None else [SPEC])
        finally:
            os.close(pidfd)

    def test_managed_worker_project_owner_binds_the_configured_operator(self):
        from contextlib import nullcontext, redirect_stderr
        from io import StringIO
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from the_hive import fleet_v1_boot_owner, fleet_worker_project_handoff, native_mcp_service
        from the_hive import native_worker_project_owner, fleet_home_broker_install_selinux_v2
        from the_hive import fleet_home_broker_install_stage_v2
        from the_hive.fleet_root_system_bus import RootSystemBusError

        image = Path("/approved-image")
        host_image = Path("/host-image")
        manifest_digest = "sha256:" + "a" * 64
        account = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/home/operator", pw_name="operator")
        channel = object()
        for enabled in (False, True):
            with (
                patch.object(fleet_worker_project_handoff, "worker_project_socket_policy_loaded", return_value=enabled),
                patch.object(fleet_home_broker_install_stage_v2, "_open_at", return_value=nullcontext(7)),
                patch.object(fleet_home_broker_install_selinux_v2, "_lease_system_site_paths", return_value=nullcontext()),
                patch.object(fleet_v1_boot_owner, "prepare_worker_project_handoff_once") as prepare,
                patch.object(native_worker_project_owner, "borrow_operator_worktree",
                             Mock(return_value=nullcontext("source"))) as borrow,
                patch.object(native_worker_project_owner, "lease_worker_operator_image",
                             return_value=nullcontext(host_image)) as mount,
                patch.object(fleet_worker_project_handoff, "lease_worker_owner_peer",
                             return_value=nullcontext((18, (7, 0, 0), b"{"))),
            ):
                owner = native_mcp_service._managed_worker_project_owner(
                    image, account, manifest_digest=manifest_digest,
                )
                if not enabled:
                    self.assertIsNone(owner)
                    prepare.assert_not_called()
                    continue
                owner(channel)
                original_channel, borrow_under_operator = prepare.call_args.args
                self.assertIs(original_channel, channel)
                with borrow_under_operator("request", 18, 123) as source:
                    self.assertEqual(source, "source")
                mount.assert_called_once_with(image, uid=1000, gid=1000, manifest_digest=manifest_digest)
                borrow.assert_called_once_with(
                    "request", 18, 123, image=host_image, uid=1000, gid=1000, home="/home/operator", user="operator",
                )

                for error_type, code in (
                    (fleet_worker_project_handoff.WorkerProjectHandoffError, "worker_project_owner_deadline"),
                    (RootSystemBusError, "root_worker_project_start_unverified"),
                ):
                    with self.subTest(error=error_type.__name__):
                        error = error_type(code)
                        prepare.side_effect = error
                        with redirect_stderr(StringIO()) as stderr, self.assertRaises(error_type) as raised:
                            owner(channel)
                        self.assertIs(raised.exception, error)
                        self.assertEqual(stderr.getvalue(), f"HIVE_CONTROL2_FAILURE {code}\n")

    def test_managed_worker_owner_serves_home_operations_on_its_existing_socket(self):
        import socket
        from contextlib import nullcontext, redirect_stderr
        from dataclasses import replace
        from io import StringIO
        from itertools import product
        from struct import pack
        from time import monotonic_ns
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive import fleet_home_broker_install_selinux_v2, fleet_home_broker_install_stage_v2
        from the_hive import fleet_v1_boot_owner, fleet_worker_project_handoff as wire, native_mcp_service
        from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketError, _REGULAR_REQUEST_BUDGET_NS
        from the_hive.fleet_worker_assignment_handoff import WorkerAssignmentQuery, WorkerProjectReservationQuery
        from the_hive.fleet_worker_order_ingress import WORKER_ORDER_BUDGET_NS
        from the_hive.worker_spawn_ledger import TeamleadWorkerOrder
        from test_fleet_control_release_v2 import SPEC

        account = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/home/operator", pw_name="operator")
        received_at = monotonic_ns()
        regular_deadline = received_at + _REGULAR_REQUEST_BUDGET_NS
        requested_deadline = received_at + 700 * 10**9
        maximum_deadline = received_at + WORKER_ORDER_BUDGET_NS
        query = WorkerProjectReservationQuery(
            WorkerAssignmentQuery(
                TeamleadWorkerOrder("plan-request", "codex-master", "work-package", 1),
                "tl-" + "7" * 32, "queen-codex-master",
            ), "sha256:" + "a" * 64, "sha256:" + "b" * 64, "dw-" + "8" * 32,
        )
        order = fleet_v1_boot_owner._WorkerProjectPlanOrder(SPEC, query, 1, 1)
        ordinary = (
            wire.WORKER_HOME_COMMIT_FRAME, wire.WORKER_HOME_CLEANUP_FRAME,
            wire.WORKER_AUTHORIZATION_FRAME, wire.WORKER_BIND_PROJECT_FRAME, wire.WORKER_RETURN_PROJECT_FRAME,
        )
        requests = [(frame, b"order", regular_deadline) for frame in ordinary] + [
            (wire.WORKER_PLAN_PROJECT_FRAME, candidate.encode(), deadline)
            for candidate, deadline in (
                (order, regular_deadline),
                (replace(order, cancel=True), regular_deadline),
                (replace(order, deadline_ns=requested_deadline), requested_deadline),
                (replace(order, deadline_ns=maximum_deadline + 1), maximum_deadline),
            )
        ]

        def verify_failed_authorization(handler, sender, receiver, frame, authorize):
            authorize.side_effect = wire.WorkerProjectHandoffError("worker_assignment_owner_unverified")
            sender.send(frame)
            with redirect_stderr(StringIO()) as stderr, self.assertRaises(wire.WorkerProjectHandoffError):
                handler(receiver)
            self.assertEqual(stderr.getvalue(), "HIVE_CONTROL2_FAILURE worker_assignment_owner_unverified\n")
            with self.assertRaises(BlockingIOError):
                sender.recv(32, socket.MSG_DONTWAIT)

        for (operation, payload, expected_deadline), with_descriptor in product(requests, (False, True)):
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with (
                sender, receiver,
                patch.object(native_mcp_service, "monotonic_ns", return_value=received_at),
                patch.object(wire, "send_worker_authorization", wraps=wire.send_worker_authorization) as send,
                patch.object(wire, "worker_project_socket_policy_loaded", return_value=True),
                patch.object(wire, "_require_worker_project_broker", side_effect=lambda _, options: options.peer_credentials()),
                patch.object(fleet_home_broker_install_stage_v2, "_open_at", return_value=nullcontext(7)),
                patch.object(fleet_home_broker_install_selinux_v2, "_lease_system_site_paths", return_value=nullcontext()),
                patch.object(fleet_v1_boot_owner, "commit_worker_home_once", return_value=b"committed") as commit,
                patch.object(fleet_v1_boot_owner, "cleanup_worker_home_once", return_value=b"discarded") as cleanup,
                patch.object(fleet_v1_boot_owner, "prepare_worker_project_handoff_once") as project,
                patch.object(fleet_v1_boot_owner, "plan_worker_project_once",
                             side_effect=lambda order, *, plan, **_: plan(order, (42, 3, "c1,c9"))) as plan_once,
                patch.object(fleet_v1_boot_owner, "bind_worker_project_once",
                             side_effect=lambda order, *, bind, **_: bind(order, 21, 22, 23)),
                patch.object(fleet_v1_boot_owner, "return_worker_project_once",
                             side_effect=lambda order, *, finish, **_: finish(order, lambda *_: None)),
                patch("the_hive.native_worker_project_owner.read_operator_worker_assignment",
                      return_value=b"authorized") as authorize,
                patch("the_hive.native_worker_project_owner.plan_operator_worker_project",
                      return_value=b"reserved") as reserve,
                patch("the_hive.native_worker_project_owner.bind_operator_worker_runtime",
                      return_value=b"bound") as bind,
                patch("the_hive.native_worker_project_owner.return_operator_worker_project",
                      return_value=b"returned") as finish,
                patch("the_hive.native_worker_project_owner.lease_worker_operator_image",
                      return_value=nullcontext(Path("/host-image"))) as mount,
            ):
                receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                handler = native_mcp_service._managed_worker_project_owner(
                    Path("/approved-image"), account, manifest_digest="sha256:" + "a" * 64,
                )
                frame = operation + payload
                if with_descriptor:
                    sender.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, pack("=i", sender.fileno()))])
                    with self.assertRaises(GatewaySocketError):
                        handler(receiver)
                    commit.assert_not_called()
                    cleanup.assert_not_called()
                    authorize.assert_not_called()
                    reserve.assert_not_called()
                    bind.assert_not_called()
                    finish.assert_not_called()
                    mount.assert_not_called()
                else:
                    sender.send(frame)
                    handler(receiver)
                    if operation == wire.WORKER_HOME_COMMIT_FRAME:
                        self.assertEqual(sender.recv(32), b"committed")
                        self.assertEqual(commit.call_args.args, (b"order",))
                        self.assertEqual(commit.call_args.kwargs["operator_home"], Path(account.pw_dir))
                        self.assertEqual(commit.call_args.kwargs["operator_uid"], account.pw_uid)
                        cleanup.assert_not_called()
                    elif operation == wire.WORKER_HOME_CLEANUP_FRAME:
                        self.assertEqual(sender.recv(32), b"discarded")
                        self.assertEqual(cleanup.call_args.args, (b"order",))
                        commit.assert_not_called()
                    elif operation == wire.WORKER_AUTHORIZATION_FRAME:
                        self.assertEqual(sender.recv(4), wire._AUTHORIZATION_SIZE.pack(10))
                        self.assertEqual(sender.recv(32), b"authorized")
                        self.assertEqual(authorize.call_args.args[0], b"order")
                        self.assertEqual(authorize.call_args.kwargs["uid"], account.pw_uid)
                        self.assertEqual(authorize.call_args.kwargs["image"], Path("/host-image"))
                        commit.assert_not_called()
                        cleanup.assert_not_called()
                        verify_failed_authorization(handler, sender, receiver, frame, authorize)
                    elif operation == wire.WORKER_PLAN_PROJECT_FRAME:
                        self.assertEqual(sender.recv(4), wire._AUTHORIZATION_SIZE.pack(8))
                        self.assertEqual(sender.recv(32), b"reserved")
                        self.assertEqual(reserve.call_args.args[:2], (payload, os.getpid()))
                        self.assertEqual(reserve.call_args.args[3], expected_deadline)
                        self.assertEqual(plan_once.call_args.kwargs["deadline_ns"], expected_deadline)
                        self.assertEqual(send.call_args.kwargs["deadline_ns"], expected_deadline)
                        self.assertEqual(reserve.call_args.kwargs["uid"], account.pw_uid)
                        self.assertEqual(reserve.call_args.kwargs["image"], Path("/host-image"))
                        self.assertEqual(reserve.call_args.kwargs["projection"], (42, 3, "c1,c9"))
                        authorize.assert_not_called()
                        commit.assert_not_called()
                        cleanup.assert_not_called()
                    elif operation == wire.WORKER_BIND_PROJECT_FRAME:
                        self.assertEqual(sender.recv(4), wire._AUTHORIZATION_SIZE.pack(5))
                        self.assertEqual(sender.recv(32), b"bound")
                        self.assertEqual(bind.call_args.args[0], b"order")
                        self.assertEqual(bind.call_args.args[1][1:], (21, 22, 23))
                        self.assertEqual(bind.call_args.kwargs["image"], Path("/host-image"))
                        authorize.assert_not_called()
                        commit.assert_not_called()
                        cleanup.assert_not_called()
                    else:
                        self.assertEqual(sender.recv(4), wire._AUTHORIZATION_SIZE.pack(8))
                        self.assertEqual(sender.recv(32), b"returned")
                        self.assertEqual(finish.call_args.args[0], b"order")
                        self.assertEqual(finish.call_args.kwargs["image"], Path("/host-image"))
                        authorize.assert_not_called()
                        bind.assert_not_called()
                project.assert_not_called()

    def test_worker_owner_socket_labels_are_restored_even_when_binding_fails(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from the_hive import fleet_worker_project_handoff as handoff

        calls = []

        def remember(kind):
            return Mock(side_effect=lambda label: calls.append((kind, getattr(label, "value", label))) or 0)

        api = SimpleNamespace(
            security_getenforce=Mock(return_value=1), freecon=Mock(),
            getsockcreatecon_raw=Mock(return_value=0), getfscreatecon_raw=Mock(return_value=0),
            setsockcreatecon_raw=remember("peer"), setfscreatecon_raw=remember("file"),
        )
        with patch.object(handoff.ctypes, "CDLL", return_value=api):
            with self.assertRaisesRegex(RuntimeError, "bind failed"), handoff.worker_project_socket_labels():
                self.assertEqual(calls, [
                    ("peer", handoff._OWNER_PEER_CONTEXT), ("file", handoff._OWNER_FILE_CONTEXT),
                ])
                raise RuntimeError("bind failed")
        self.assertEqual(calls, [
            ("peer", handoff._OWNER_PEER_CONTEXT), ("file", handoff._OWNER_FILE_CONTEXT),
            ("file", None), ("peer", None),
        ])

    def test_native_worker_owner_socket_checks_label_before_listening(self):
        import socket
        from contextlib import contextmanager
        from unittest.mock import MagicMock, patch

        from the_hive import fleet_worker_project_handoff as handoff
        from the_hive import native_mcp_service as service

        calls = []
        endpoint = service.ROOT_WORKER_PROJECT_SOCKET
        listener = MagicMock()
        listener.__enter__.return_value = listener
        listener.bind.side_effect = lambda _: calls.append("bind")

        @contextmanager
        def socket_labels():
            calls.append("set")
            yield
            calls.append("restore")

        with (
            patch.object(service, "_reclaim_stale_native_listener"),
            patch.object(service.socket, "socket", return_value=listener) as create,
            patch.object(Path, "lstat", side_effect=FileNotFoundError) as lstat,
            patch.object(handoff, "worker_project_socket_labels", socket_labels),
            patch.object(handoff, "require_worker_project_socket_file") as verify,
        ):
            lstat.side_effect = [os.stat("."), FileNotFoundError]
            verify.side_effect = lambda _: calls.append("verify")
            listener.listen.side_effect = lambda _: calls.append("listen")
            with patch.object(service.os, "chown"), patch.object(Path, "chmod"):
                with service._root_service_listener(
                    endpoint, gid=0, witness=True, socket_type=socket.SOCK_SEQPACKET, mode=0o600,
                ) as bound:
                    self.assertIs(bound, listener)
            create.assert_called_once_with(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.assertEqual(calls, ["set", "bind", "restore", "verify", "listen"])

    def test_listener_owner_creates_missing_runtime_directory(self):
        import stat
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive.native_mcp_service import _hold_native_listener_owner
        from the_hive.native_original import NativeBindingError

        fstat = os.fstat

        def as_root(descriptor):
            node = fstat(descriptor)
            return SimpleNamespace(st_uid=0, st_mode=node.st_mode, st_nlink=node.st_nlink)

        with tempfile.TemporaryDirectory() as temporary, patch.object(os, "fstat", as_root):
            directory = Path(temporary) / "the-hive"
            lock = directory / ".native-mcp-owner.lock"
            previous_umask = os.umask(0o077)
            try:
                with _hold_native_listener_owner(directory):
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
                    self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
                    self.assertEqual(os.umask(0o077), 0o077)
                    with self.assertRaisesRegex(NativeBindingError, "socket_busy"):
                        with _hold_native_listener_owner(directory):
                            self.fail("second owner acquired the lock")
            finally:
                os.umask(previous_umask)

            alias = Path(temporary) / "alias"
            alias.symlink_to(directory, target_is_directory=True)
            with self.assertRaisesRegex(NativeBindingError, "socket_directory"):
                with _hold_native_listener_owner(alias):
                    self.fail("owner opened a symlinked directory")
            inaccessible = Path(temporary) / "inaccessible"
            inaccessible.mkdir(mode=0o700)
            with self.assertRaisesRegex(NativeBindingError, "socket_directory"):
                with _hold_native_listener_owner(inaccessible):
                    self.fail("owner accepted a directory that clients cannot traverse")
            self.assertEqual(stat.S_IMODE(inaccessible.stat().st_mode), 0o700)

    def test_pins_release_until_configured_listeners_are_ready(self):
        from contextlib import contextmanager, nullcontext
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from the_hive import native_mcp_service as service

        calls = []

        @contextmanager
        def release():
            calls.append("release_held")
            yield
            calls.append("release_closed")

        supervisor = Mock()
        supervisor.add_mcp_listener.side_effect = lambda *_, **__: calls.append("ingress_watched")
        supervisor.add_worker_project_listener.side_effect = lambda *_, **__: calls.append("project_owner_watched")
        handlers = {}

        def step(_timeout):
            calls.append("serve")
            handlers[service.signal.SIGTERM]()

        supervisor.step.side_effect = step

        def listen(path, *, gid, witness, **options):
            if path == service.ROOT_WORKER_PROJECT_SOCKET:
                self.assertEqual((gid, witness, options), (
                    0, True, {"socket_type": service.socket.SOCK_SEQPACKET, "mode": 0o600},
                ))
                calls.append("project_owner_bound")
            else:
                calls.append("witness_bound" if witness else "ingress_bound")
            return nullcontext(Mock())

        with (
            patch.object(service.os, "geteuid", return_value=0),
            patch.object(service, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True))),
            patch.object(service, "require_native_mcp_peer_pidfd"),
            patch.object(service.pwd, "getpwuid", return_value=SimpleNamespace(
                pw_uid=1000, pw_gid=1000, pw_dir="/home/operator", pw_name="operator",
            )),
            patch.object(service, "_open_witness_cgroup", return_value=nullcontext(13)),
            patch.object(service, "_read_kernel_membership", return_value=b" ".join(service._G5_CONTROLLERS)),
            patch.object(service, "prepare_protected_mcp_launcher", return_value=nullcontext(Mock())),
            patch.object(service, "_hold_native_listener_owner", return_value=nullcontext()),
            patch.object(service, "_managed_worker_project_owner", return_value=None),
            patch.object(service, "_root_service_listener", side_effect=listen),
            patch.object(service, "NativeWitnessSupervisor", return_value=nullcontext(supervisor)),
            patch.object(service.signal, "signal", side_effect=lambda signum, callback: handlers.update({
                signum: callback,
            })),
            patch.object(service, "_notify_ready", side_effect=lambda *, managed: (
                calls.append("ready" if managed else "unmanaged_ready")
            )),
        ):
            for worker_project_owner in (None, Mock()):
                calls.clear()
                self.assertEqual(service.serve_native_mcp_supervisor(
                    image=Path("/fixture-image"), private_origin=Path("/fixture-origin"),
                    manifest_digest="sha256:" + "a" * 64, uid=1000, hold_release=release,
                    worker_project_owner=worker_project_owner,
                ), 0)
                expected = ["release_held", "witness_bound", "ingress_bound", "ingress_watched"]
                if worker_project_owner is not None:
                    expected.extend(("project_owner_bound", "project_owner_watched"))
                    self.assertIs(supervisor.add_worker_project_listener.call_args.kwargs["serve"], worker_project_owner)
                self.assertEqual(calls, [*expected, "ready", "release_closed", "serve"])

    @unittest.skipIf(os.geteuid() == 0, "needs a nonroot service candidate")
    def test_service_rejects_an_unprivileged_start_before_binding_an_endpoint(self):
        from the_hive.native_mcp_service import serve_native_mcp_supervisor
        from the_hive.native_original import NativeBindingError

        with self.assertRaisesRegex(NativeBindingError, "native_mcp_service_root"):
            serve_native_mcp_supervisor(
                image=Path("/must-not-be-accessed"), private_origin=Path("/must-not-be-accessed"),
                manifest_digest="sha256:" + "0" * 64, uid=os.geteuid(),
            )

    def test_missing_peer_pidfd_stops_service_before_opening_endpoints(self):
        import errno
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch

        from the_hive import native_mcp_service
        from the_hive.native_original import NativeBindingError

        left, right = MagicMock(), MagicMock()
        left.__enter__.return_value = left
        right.__enter__.return_value = right
        left.getsockopt.side_effect = OSError(errno.ENOPROTOOPT, "missing socket option")
        with (
            patch.object(native_mcp_service.os, "geteuid", return_value=0),
            patch.object(native_mcp_service, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True))),
            patch.object(native_mcp_service.socket, "socketpair", return_value=(left, right)),
            patch.object(native_mcp_service.pwd, "getpwuid",
                         return_value=SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/home/operator")),
            patch.object(native_mcp_service, "_open_witness_cgroup",
                         side_effect=AssertionError("service reached cgroup setup")) as cgroup,
            patch.object(native_mcp_service, "_root_service_listener") as listener,
        ):
            with self.assertRaisesRegex(NativeBindingError, "native_mcp_peer_pidfd_unavailable"):
                native_mcp_service.serve_native_mcp_supervisor(
                    image=Path("/not-used"), private_origin=Path("/not-used"),
                    manifest_digest="sha256:" + "0" * 64, uid=1000,
                )
            cgroup.assert_not_called()
            listener.assert_not_called()

    def test_reclaim_unlinks_only_a_disconnected_root_socket(self):
        import socket
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch

        from the_hive.native_mcp_service import _reclaim_stale_native_listener
        from the_hive.native_original import NativeBindingError

        with tempfile.TemporaryDirectory() as directory:
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, directory_fd)
            endpoint = Path(f"/proc/self/fd/{directory_fd}/native.sock")
            lstat = Path.lstat

            def root_socket(path):
                node = lstat(path)
                return SimpleNamespace(
                    st_uid=0, st_mode=node.st_mode, st_ino=node.st_ino, st_dev=node.st_dev,
                )

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(endpoint))
                listener.listen(1)
                with patch.object(Path, "lstat", root_socket):
                    with self.assertRaisesRegex(NativeBindingError, "socket_occupied"):
                        _reclaim_stale_native_listener(endpoint)
            with patch.object(Path, "lstat", root_socket):
                _reclaim_stale_native_listener(endpoint)
            self.assertFalse(endpoint.exists())

            endpoint.write_text("foreign file")
            with patch.object(Path, "lstat", root_socket):
                with self.assertRaisesRegex(NativeBindingError, "socket_occupied"):
                    _reclaim_stale_native_listener(endpoint)
            self.assertEqual(endpoint.read_text(), "foreign file")

    def test_g5_slice_is_derived_from_the_managed_systemd_identity(self):
        from the_hive.native_mcp_service import _managed_g5_slice
        from the_hive.native_original import NativeBindingError

        self.assertEqual(_managed_g5_slice(1000),
                         "/user.slice/user-1000.slice/user@1000.service/the.slice/the-hive.slice")
        for invalid in (0, -1, True, "1000", 2**32):
            with self.subTest(invalid=invalid), self.assertRaises(NativeBindingError):
                _managed_g5_slice(invalid)


class NativeServiceGenerationTest(unittest.TestCase):
    def test_exact_native_generation_read_and_lexical_denials(self):
        import json
        from the_hive.native_mcp_service import _parse_service_config
        from the_hive.native_original import NativeBindingError

        full = {
            "version": 1,
            "uid": 1000,
            "image": "/run/the-hive/fixture-image",
            "private_origin": "/var/lib/the-hive/fixture-source",
            "manifest_digest": "sha256:" + "a" * 64,
            "native_codex": {"path": "/usr/local/libexec/fixture-codex", "sha256": "b" * 64},
        }
        def encoded(value):
            return json.dumps(value, separators=(",", ":")).encode()

        accepted = _parse_service_config(encoded(full))
        self.assertEqual(accepted.uid, 1000)
        self.assertTrue(accepted.queen_hivescreen)
        self.assertTrue(_parse_service_config(encoded(full | {"queen_hivescreen": True})).queen_hivescreen)
        self.assertEqual(accepted.image, Path(full["image"]))
        self.assertEqual(accepted.native_codex,
                         (Path("/usr/local/libexec/fixture-codex"), "b" * 64))
        with_host = full | {
            "native_codex": full["native_codex"] | {"code_mode_host_sha256": "c" * 64},
        }
        self.assertEqual(
            _parse_service_config(encoded(with_host)).code_mode_host_sha256, "c" * 64,
        )

        for changes in (
            {"version": True}, {"uid": 0}, {"uid": True},
            {"queen_hivescreen": False}, {"queen_hivescreen": "hive"},
            {"unknown_field": False}, {"image": "fixture/relative"},
            {"image": "/run/the-hive/../fixture-image"},
            {"private_origin": full["image"] + "/alias"},
            {"manifest_digest": "sha256:" + "F" * 64},
            {"native_codex": {"path": "/valid", "sha256": "b" * 63}},
            {"native_codex": full["native_codex"] | {"code_mode_host_sha256": None}},
            {
                "native_codex": full["native_codex"] | {
                    "code_mode_host_path": "/untrusted",
                },
            },
        ):
            with self.subTest(changes=changes), self.assertRaises(NativeBindingError):
                _parse_service_config(encoded(full | changes))
        with self.assertRaisesRegex(NativeBindingError, "duplicate"):
            _parse_service_config(encoded(full)[:-1] + b',"uid":1000}')
        with self.assertRaises(NativeBindingError):
            _parse_service_config(b" " * (16 * 1024 + 1))


    def test_service_credential_must_match_the_rendered_user_unit(self):
        import json
        from types import SimpleNamespace
        from unittest.mock import patch
        from the_hive import native_mcp_service
        from the_hive.native_original import NativeBindingError

        raw = json.dumps({
            "version": 1,
            "uid": 1000,
            "image": "/run/the-hive/fixture-image",
            "private_origin": "/var/lib/the-hive/fixture-source",
            "manifest_digest": "sha256:" + "a" * 64,
            "native_codex": {
                "path": "/usr/local/libexec/fixture-codex", "sha256": "b" * 64,
                "code_mode_host_sha256": "c" * 64,
            },
        }).encode()
        interpreter = SimpleNamespace(argv=["fixture"], flags=SimpleNamespace(isolated=True))
        with (
            patch.object(native_mcp_service, "sys", interpreter),
            patch.object(native_mcp_service.os, "geteuid", return_value=0),
            patch.object(native_mcp_service, "_read_service_credential", return_value=raw) as read,
            patch.object(native_mcp_service, "serve_native_mcp_supervisor", return_value=0) as serve,
            patch.object(
                native_mcp_service, "verify_root_code_mode_host",
            ) as verify_host,
            patch.dict(native_mcp_service.os.environ, {
                "CREDENTIALS_DIRECTORY": "/run/credentials/fixture",
                "THE_HIVE_NATIVE_OWNER_UID": "1001",
            }),
        ):
            with self.assertRaisesRegex(NativeBindingError, "native_mcp_service_config_owner_mismatch"):
                native_mcp_service.main()
            serve.assert_not_called()
            native_mcp_service.os.environ["THE_HIVE_NATIVE_OWNER_UID"] = "1000"
            companion_error = "native_codex_code_mode_host_binding"
            verify_host.side_effect = NativeBindingError(companion_error)
            with self.assertRaisesRegex(NativeBindingError, companion_error):
                native_mcp_service.main()
            serve.assert_not_called()
            verify_host.side_effect = None
            self.assertEqual(native_mcp_service.main(), 0)
            verify_host.assert_called_with(
                Path("/usr/local/libexec/fixture-codex"), "c" * 64,
            )
            read.assert_called_with(Path("/run/credentials/fixture"))
            serve.assert_called_once_with(
                image=Path("/run/the-hive/fixture-image"),
                private_origin=Path("/var/lib/the-hive/fixture-source"),
                manifest_digest="sha256:" + "a" * 64,
                uid=1000,
                native_codex=(Path("/usr/local/libexec/fixture-codex"), "b" * 64),
            )
            interpreter.argv.append("--check-release")
            with patch.object(native_mcp_service, "_current_release_guard") as verify:
                self.assertEqual(native_mcp_service.main(), 0)
                verify.assert_called_once_with(native_mcp_service._parse_service_config(raw))
                verify.return_value.return_value.__enter__.assert_called_once()
            self.assertEqual(serve.call_count, 1)
            interpreter.argv[1:] = ["--managed-start"]
            with patch.object(native_mcp_service, "_current_release_guard") as verify:
                self.assertEqual(native_mcp_service.main(), 0)
                self.assertIs(serve.call_args.kwargs["hold_release"], verify.return_value)
            interpreter.argv[1:] = ["--recover-worker-project"]
            with (
                patch.object(native_mcp_service, "_current_release_guard") as verify,
                patch.object(native_mcp_service, "_recover_worker_project") as recover,
                patch("builtins.print"),
            ):
                read.side_effect = [raw, b"bound recovery request"]
                self.assertEqual(native_mcp_service.main(), 0)
                verify.return_value.return_value.__enter__.assert_called_once()
                read.assert_called_with(Path("/run/credentials/fixture"), "native-mcp-worker-return")
                recover.assert_called_once_with(
                    native_mcp_service._parse_service_config(raw), b"bound recovery request", ended=False,
                )
                recover.reset_mock()
                interpreter.argv[1:] = ["--recover-ended-worker-project"]
                read.side_effect = [raw, b"bound recovery request"]
                self.assertEqual(native_mcp_service.main(), 0)
                recover.assert_called_once_with(
                    native_mcp_service._parse_service_config(raw), b"bound recovery request", ended=True,
                )
                self.assertEqual(serve.call_count, 2)

    def test_operator_recovery_requires_the_original_broker_and_its_label(self) -> None:
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import Mock, patch

        from the_hive import fleet_root_system_bus as broker, fleet_v1_boot_owner as boot, native_mcp_service as service
        from the_hive import fleet_home_broker_install_selinux_v2 as selinux, fleet_home_broker_install_stage_v2 as stage
        from the_hive import native_worker_project_owner as project
        from the_hive.native_original import NativeBindingError
        from the_hive.worktree_lifecycle import WorktreeLifecycleStore

        generation = service.NativeServiceGeneration(Path("/image"), Path("/origin"), "sha256:" + "a" * 64, 1000,
                                                     (Path("/codex"), "b" * 64))
        account = SimpleNamespace(pw_uid=1000, pw_gid=1000, pw_dir="/home/operator", pw_name="operator")
        request = SimpleNamespace(lease=SimpleNamespace(owner_process=SimpleNamespace(pid=42)))
        unit = "the-hive-home-broker.service"

        for case in ("original", "changed_pid", "wrong_label"):
            process = Mock()
            process.read_enforcing.return_value = True
            process.read_proc_label.return_value = (
                b"system_u:system_r:the_hive_home_broker_t:s0" if case != "wrong_label" else b"other"
            )
            process.lease_pidfd.return_value = nullcontext(30)
            observer = Mock(_process=process)
            observer._service.return_value = SimpleNamespace(
                main_pid=42 if case != "changed_pid" else 43, control_group=f"/system.slice/{unit}",
            )
            observer._checked_main_process.side_effect = lambda *a, check_proc, **kw: check_proc(31)
            with (
                self.subTest(case=case),
                patch.object(service.pwd, "getpwuid", return_value=account),
                patch.object(service, "verify_protected_mcp_view"),
                patch.object(selinux, "_lease_system_site_paths", return_value=nullcontext()),
                patch.object(stage, "_open_at", return_value=nullcontext(20)),
                patch.object(broker._RootAgentStartAttempt, "_lease_native_system_bus", return_value=nullcontext(Mock())),
                patch.object(broker, "_Pid1StartObserver", return_value=observer),
                patch.object(broker, "_borrow_pid1_fd", side_effect=lambda *args: args[-1]),
                patch.object(WorktreeLifecycleStore, "_require_worker_source_owner") as owner_check,
                patch.object(boot, "_decode_worker_return_order", return_value=(object(), request)) as decode,
                patch.object(boot, "return_worker_project_once") as return_once,
                patch.object(project, "lease_worker_operator_image", return_value=nullcontext(Path("/verified-image"))),
            ):
                if case == "original":
                    service._recover_worker_project(generation, b"request")
                    decode.assert_called_once_with(b"request", allow_retired_pending=True)
                    owner_check.assert_called_once_with(request.lease, 30)
                    self.assertTrue(return_once.call_args.kwargs["retire_quarantine"])
                    self.assertFalse(return_once.call_args.kwargs["retire_ended"])
                else:
                    with self.assertRaisesRegex(NativeBindingError, "native_worker_return_owner_unverified"):
                        service._recover_worker_project(generation, b"request")
                    return_once.assert_not_called()

    def test_release_precheck_uses_the_attested_root_installer(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        from the_hive import native_mcp_service

        revision = "a" * 40
        stage = Path("/var/lib/the-hive-native-runtime") / revision
        pin = "b" * 64
        generation = native_mcp_service.NativeServiceGeneration(
            stage / "view" / "generations" / revision,
            stage / "private" / "generations" / revision,
            "sha256:" + pin,
            1000,
            (stage / "payload/codex", "c" * 64),
        )
        with (
            patch.object(native_mcp_service, "sys", SimpleNamespace(prefix=str(stage / "venv"))),
            patch.object(native_mcp_service, "__file__", str(stage / "loader/src/the_hive/native_mcp_service.py")),
            patch.object(native_mcp_service, "attest_supervised_mcp_release") as attest,
        ):
            attest.return_value.read_attested_file.return_value = b"def _hold_current_native_gate(*pins): return pins"
            guard = native_mcp_service._current_release_guard(generation)
            attest.assert_called_once_with(stage / "loader", "sha256:" + pin)
            attest.return_value.read_attested_file.assert_called_once_with(
                "bin/install-the-hive-resource-scope-gate"
            )
            self.assertEqual(guard(), (1000, revision, pin))

    def test_notifies_systemd_using_the_expected_datagram(self) -> None:
        import socket
        from unittest.mock import patch
        from uuid import uuid4
        from the_hive import native_mcp_service

        name = f"the-hive-notify-test-{uuid4().hex}"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            receiver.bind("\0" + name)
            receiver.settimeout(1)
            with (
                patch.dict(os.environ, {"NOTIFY_SOCKET": "@" + name}),
                patch.object(native_mcp_service.ctypes, "CDLL") as library,
            ):
                library.return_value.sd_notify_barrier.return_value = 1
                native_mcp_service._notify_ready()
                library.return_value.sd_notify_barrier.assert_called_once_with(0, 5_000_000)
            self.assertEqual(receiver.recv(32), b"READY=1")

    def test_managed_notification_requires_a_systemd_address(self) -> None:
        from unittest.mock import patch
        from the_hive import native_mcp_service
        from the_hive.native_original import NativeBindingError

        with patch.dict(os.environ):
            os.environ.pop("NOTIFY_SOCKET", None)
            with self.assertRaisesRegex(NativeBindingError, "native_mcp_service_notify_address"):
                native_mcp_service._notify_ready(managed=True)

    def test_pool_status_refreshes_only_after_the_registry_changes(self) -> None:
        from unittest.mock import call, patch
        from the_hive import native_mcp_service, native_pool_status

        one_second = 1_000_000_000
        with (
            patch.object(native_mcp_service, "monotonic_ns", side_effect=(
                0, one_second // 2, one_second, 2 * one_second,
            )),
            patch.object(native_pool_status, "pool_source_stamp", side_effect=(
                ((1,),), ((1,),), ((2,),),
            )),
            patch.object(native_pool_status, "read_native_pool_status", side_effect=(
                "Hive pool v2 461 32 30 2 1", "Hive pool v2 462 32 30 3 2",
            )) as read,
            patch.object(native_mcp_service, "_notify_manager") as notify,
        ):
            refresh = native_mcp_service._pool_status_refresh()
            for _ in range(4):
                refresh()

        self.assertEqual(read.call_count, 2)
        self.assertEqual(notify.call_args_list, [
            call(b"STATUS=Hive pool v2 461 32 30 2 1", required=True),
            call(b"STATUS=Hive pool v2 462 32 30 3 2", required=True),
        ])

    def test_pool_status_withdraws_stale_counts_and_rechecks_after_a_read_error(self) -> None:
        from unittest.mock import call, patch
        from the_hive import native_mcp_service, native_pool_status

        one_second = 1_000_000_000
        with (
            patch.object(native_mcp_service, "monotonic_ns", side_effect=(
                0, one_second, 2 * one_second,
            )),
            patch.object(native_pool_status, "pool_source_stamp", side_effect=(
                ((1,),), ((2,),), ((2,),),
            )),
            patch.object(native_pool_status, "read_native_pool_status", side_effect=(
                "Hive pool v2 461 32 30 2 1", OSError(), "Hive pool v2 462 32 30 3 2",
            )),
            patch.object(native_mcp_service, "_notify_manager") as notify,
        ):
            refresh = native_mcp_service._pool_status_refresh()
            for _ in range(3):
                refresh()

        self.assertEqual(notify.call_args_list, [
            call(b"STATUS=Hive pool v2 461 32 30 2 1", required=True),
            call(b"STATUS=Hive pool v2 unavailable", required=True),
            call(b"STATUS=Hive pool v2 462 32 30 3 2", required=True),
        ])
