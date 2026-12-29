from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import socket
from threading import Event
from time import monotonic_ns

import pytest

from the_hive.fleet_home_broker_protocol import AgentStartCodexSelection
from the_hive.fleet_native_codex_readback import (
    NativeCodexCanaryProof,
    NativeCodexReadback,
    NativeCodexReadbackError,
    NativeCodexReviewTurn,
    NativeWorkerWorkspace,
    _lease_exchange,
    _require_worker_workspace_identity,
    proof_canary_model_turn,
    proof_readback,
    read_managed_review_result,
    require_native_review_input_fits,
    start_managed_thread,
    submit_managed_review_turn,
    verify_canary_resume,
)
from the_hive.native_original import NativeBindingError


_SELECTION = AgentStartCodexSelection("gpt-6-sol", "low")


@pytest.mark.parametrize(("outcome", "task"), [
    ("completed", "Review fixture"),
    ("completed", "é" * 19_000),
    ("rerouted", "Review fixture"),
    ("missing_message", "Review fixture"),
], ids=["completed", "unicode", "rerouted", "missing_message"])
def test_native_review_turn_carries_the_bound_thread_and_uses_authorization(kernel_credentials, outcome, task):
    from the_hive.fleet_native_codex_readback import NativeCodexManagedThread

    channel, peer = socket.socketpair()
    peer.settimeout(3)
    thread = NativeCodexManagedThread("review-thread", _SELECTION, (), b"", review_workspace=True)
    calls = []

    @contextmanager
    def authorize():
        calls.append("authorized")
        yield

    def server():
        with peer.makefile("rb") as native:
            request = json.loads(native.readline())
            assert calls == ["authorized"]
            assert request["method"] == "turn/start"
            assert request["params"] == {
                "threadId": thread.thread_id,
                "model": _SELECTION.model,
                "effort": _SELECTION.reasoning,
                "input": [{"type": "text", "text": task, "text_elements": []}],
            }
            def event(method, thread_id, **params):
                return {"method": method, "params": {"threadId": thread_id, **params}}

            def message(thread_id, text):
                return event(
                    "item/completed", thread_id, turnId="review-turn",
                    item={"type": "agentMessage", "phase": "final_answer", "text": text},
                )

            frames = [
                message("other-thread", "unrelated output"),
                {"id": request["id"], "result": {"turn": {"id": "review-turn", "status": "inProgress"}}},
            ]
            if outcome == "rerouted":
                frames.append(event("model/rerouted", thread.thread_id, turnId="review-turn"))
            if outcome != "missing_message":
                frames.append(message(thread.thread_id, "Fixture result"))
            frames.append(event(
                "turn/completed", thread.thread_id, turn={"id": "review-turn", "status": "completed"},
            ))
            peer.sendall(b"".join(json.dumps(frame).encode() + b"\n" for frame in frames))

    with channel, peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(server)
        accepted = submit_managed_review_turn(
            channel, kernel_credentials, thread, task,
            deadline_ns=monotonic_ns() + 2_000_000_000, cancelled=Event(), authorize=authorize,
        )
        assert accepted.turn_id == "review-turn"
        if outcome == "completed":
            assert read_managed_review_result(
                channel, kernel_credentials, thread.thread_id, accepted,
                deadline_ns=monotonic_ns() + 1_000_000_000, cancelled=Event(),
            ) == "Fixture result"
        else:
            with pytest.raises(NativeCodexReadbackError, match="native_codex_review_result_unconfirmed"):
                read_managed_review_result(
                    channel, kernel_credentials, thread.thread_id, accepted,
                    deadline_ns=monotonic_ns() + 1_000_000_000, cancelled=Event(),
                )
        future.result(2)


@pytest.mark.parametrize("role", [
    "worker", "worker_executor", "worker_executor_wrong_scope", "teamlead", "teamlead_without_tool",
])
def test_native_worker_submits_workpackage_and_waits_for_its_terminal_turn(kernel_credentials, role):
    from the_hive.fleet_native_codex_readback import (
        NativeCodexManagedThread, submit_managed_teamlead_order, submit_managed_worker_turn, wait_managed_worker_turn,
    )
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder

    teamlead = role.startswith("teamlead")
    workspace = "/run/hive-project" if role.startswith("worker_executor") else None
    channel, peer = socket.socketpair()
    peer.settimeout(3)
    thread = NativeCodexManagedThread(
        "worker-thread", _SELECTION, (), b"", teamlead_worker_orders=teamlead, worker_executor_workspace=workspace,
    )
    task = "Implement the authorized WorkPackage"
    order = TeamleadWorkerOrder("a" * 32, "repository", "work-" + "a" * 32, 1)
    authorized = Event()

    @contextmanager
    def authorize():
        authorized.set()
        yield

    def server():
        with peer.makefile("rb") as native:
            if teamlead:
                status = json.loads(native.readline())
                assert status["method"] == "mcpServerStatus/list"
                assert status["params"] == {"threadId": thread.thread_id, "serverName": "the_hive_worker_order", "limit": 1}
                tools = {"submit_worker_order": {}} if role == "teamlead" else {}
                info = {"name": "the_hive_worker_order", "tools": tools}
                peer.sendall(json.dumps({"id": status["id"], "result": {"data": [info]}}).encode() + b"\n")
                if role == "teamlead_without_tool":
                    assert native.readline() == b""
                    return
            if workspace is not None:
                probe = json.loads(native.readline())
                assert probe["method"] == "environment/info"
                assert probe["params"] == {"environmentId": "hive-worker"}
                cwd = "file:///run/foreign-project" if role == "worker_executor_wrong_scope" else Path(workspace).as_uri()
                peer.sendall(json.dumps({"id": probe["id"], "result": {"cwd": cwd}}).encode() + b"\n")
                if role == "worker_executor_wrong_scope":
                    assert native.readline() == b""
                    return
            request = json.loads(native.readline())
            assert authorized.is_set()
            assert request["method"] == "turn/start"
            assert request["params"]["threadId"] == thread.thread_id
            text = request["params"]["input"][0]["text"]
            if teamlead:
                assert text.startswith("Übernimm dieses zugewiesene WorkPackage.")
                assert "mcp__the_hive_worker_order.submit_worker_order" in text
                assert text.endswith(order.encode().decode())
            else:
                assert text == task
                if workspace is not None:
                    assert request["params"]["environments"] == [{
                        "environmentId": "hive-worker", "cwd": workspace, "runtimeWorkspaceRoots": [workspace],
                    }]
            frames = [
                {"id": request["id"], "result": {"turn": {"id": "worker-turn", "status": "inProgress"}}},
                {"method": "item/completed", "params": {"threadId": thread.thread_id, "item": {"type": "commandExecution"}}},
                {"method": "turn/completed", "params": {"threadId": "other", "turn": {"id": "other", "status": "completed"}}},
                {"method": "turn/completed", "params": {"threadId": thread.thread_id, "turn": {"id": "worker-turn", "status": "completed"}}},
            ]
            peer.sendall(b"".join(json.dumps(frame).encode() + b"\n" for frame in frames))

    with channel, peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(server)
        submit = submit_managed_teamlead_order if teamlead else submit_managed_worker_turn
        def submit_order():
            return submit(
                channel, kernel_credentials, thread, order if teamlead else task,
                deadline_ns=monotonic_ns() + 2_000_000_000, cancelled=Event(), authorize=authorize,
            )
        if role == "teamlead_without_tool":
            with pytest.raises(NativeCodexReadbackError) as error:
                submit_order()
            assert error.value.stage == "native_codex_worker_tool_unavailable"
            assert not authorized.is_set()
            channel.shutdown(socket.SHUT_WR)
            future.result(2)
            return
        if role == "worker_executor_wrong_scope":
            with pytest.raises(NativeCodexReadbackError, match="native_codex_turn_submission_unconfirmed"):
                submit_order()
            channel.shutdown(socket.SHUT_WR)
            future.result(2)
            return
        accepted = submit_order()
        assert accepted.turn_id == "worker-turn"
        wait_managed_worker_turn(channel, kernel_credentials, thread.thread_id, accepted, cancelled=Event())
        future.result(2)


def test_teamlead_worker_tool_timeout_before_first_write_leaves_the_stream_reusable(kernel_credentials):
    from contextlib import nullcontext
    from the_hive.fleet_native_codex_readback import NativeCodexManagedThread, submit_managed_teamlead_order
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder

    channel, peer = socket.socketpair()
    thread = NativeCodexManagedThread("teamlead", _SELECTION, (), b"", teamlead_worker_orders=True)
    order = TeamleadWorkerOrder("a" * 32, "repository", "work-" + "a" * 32, 1)
    with channel, peer:
        with pytest.raises(NativeCodexReadbackError) as error:
            submit_managed_teamlead_order(
                channel, kernel_credentials, thread, order,
                deadline_ns=monotonic_ns() - 1, cancelled=Event(), authorize=nullcontext,
            )
        assert error.value.stage == "native_codex_worker_tool_status_not_sent"
        assert error.value.thread == thread
        peer.setblocking(False)
        with pytest.raises(BlockingIOError):
            peer.recv(1)


def test_teamlead_turn_readback_preserves_only_notifications_after_completion(kernel_credentials):
    from the_hive.fleet_native_codex_readback import wait_managed_worker_turn

    prior = {"method": "turn/started", "params": {"threadId": "teamlead"}}
    complete = {"method": "turn/completed", "params": {
        "threadId": "teamlead", "turn": {"id": "delivery", "status": "completed"},
    }}
    later = {"method": "thread/status/changed", "params": {"threadId": "teamlead"}}
    accepted = NativeCodexReviewTurn("delivery", (prior, complete, later), b"")
    channel, peer = socket.socketpair()
    with channel, peer:
        remaining, buffered = wait_managed_worker_turn(
            channel, kernel_credentials, "teamlead", accepted, cancelled=Event(),
        )
    assert remaining == (later,)
    assert buffered == b""


@pytest.mark.parametrize(("status", "duplicate", "expected"), [
    ("completed", False, ["Final answer"]),
    ("completed", True, []),
    ("failed", False, []),
    ("interrupted", False, []),
])
def test_worker_answer_is_captured_only_from_its_completed_turn(kernel_credentials, status, duplicate, expected):
    from the_hive.fleet_native_codex_readback import wait_managed_worker_turn

    def message(text, *, turn="assigned", phase="final_answer"):
        return {"method": "item/completed", "params": {
            "threadId": "worker", "turnId": turn,
            "item": {"type": "agentMessage", "phase": phase, "text": text},
        }}

    notifications = [
        message("Foreign answer", turn="other"),
        message("Interim commentary", phase="commentary"),
        message("Final answer"),
    ]
    if duplicate:
        notifications.append(message("Conflicting final answer"))
    notifications.append({"method": "turn/completed", "params": {
        "threadId": "worker", "turn": {"id": "assigned", "status": status},
    }})
    channel, peer = socket.socketpair()
    captured = []
    with channel, peer:
        assert wait_managed_worker_turn(
            channel, kernel_credentials, "worker",
            NativeCodexReviewTurn("assigned", tuple(notifications), b""),
            cancelled=Event(), on_completed_answer=captured.append,
        ) == ((), b"")
    assert captured == expected


@pytest.mark.parametrize("answer_only", [False, True])
def test_teamlead_delivery_continues_the_outstanding_tool_status_after_timeout(kernel_credentials, answer_only):
    from contextlib import nullcontext
    from the_hive.fleet_native_codex_readback import NativeCodexManagedThread, submit_managed_teamlead_order
    from the_hive.worker_spawn_ledger import TeamleadWorkerOrder

    channel, peer = socket.socketpair()
    peer.settimeout(3)
    thread = NativeCodexManagedThread("teamlead", _SELECTION, (), b"", teamlead_worker_orders=True)
    order = TeamleadWorkerOrder("a" * 32, "repository", "work-" + "a" * 32, 1)
    continue_reply = Event()
    status_written = Event()
    notification = {"method": "thread/status/changed", "params": {"threadId": thread.thread_id}}
    tool = "read_worker_answer" if answer_only else "submit_worker_order"

    def app_server():
        with peer.makefile("rb") as native:
            status = json.loads(native.readline())
            assert status["method"] == "mcpServerStatus/list"
            data = [{"name": "the_hive_worker_order", "tools": {tool: {}}}]
            reply = json.dumps({"id": status["id"], "result": {"data": data}}).encode() + b"\n"
            peer.sendall(json.dumps(notification).encode() + b"\n" + reply[:10])
            status_written.set()
            assert continue_reply.wait(2)
            peer.sendall(reply[10:])
            turn = json.loads(native.readline())
            assert turn["method"] == "turn/start"
            prompt = turn["params"]["input"][0]["text"]
            assert f"mcp__the_hive_worker_order.{tool}" in prompt
            if answer_only:
                assert "submit_worker_order" not in prompt
            peer.sendall(json.dumps({
                "id": turn["id"], "result": {"turn": {"id": "delivery", "status": "inProgress"}},
            }).encode() + b"\n")

    with channel, peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(app_server)
        try:
            with pytest.raises(NativeCodexReadbackError) as error:
                submit_managed_teamlead_order(
                    channel, kernel_credentials, thread, order,
                    deadline_ns=monotonic_ns() + 400_000_000, cancelled=Event(), authorize=nullcontext,
                    answer_only=answer_only,
                )
            assert status_written.is_set()
            assert error.value.stage == "native_codex_worker_tool_status_pending"
            retained = error.value.thread
            assert retained.pending_worker_tool_status
            assert retained.notifications == (notification,)
            assert retained.buffered
        finally:
            continue_reply.set()
        resumed = submit_managed_teamlead_order(
            channel, kernel_credentials, retained, order,
            deadline_ns=monotonic_ns() + 2_000_000_000, cancelled=Event(), authorize=nullcontext,
            answer_only=answer_only,
        )
        assert resumed.turn_id == "delivery"
        assert resumed.notifications == (notification,)
        future.result(2)


def test_native_teamlead_turn_releases_its_watcher_when_the_runner_exits(kernel_credentials):
    import subprocess
    import sys

    from the_hive.fleet_native_codex_readback import wait_managed_worker_turn

    channel, peer = socket.socketpair()
    accepted = NativeCodexReviewTurn("teamlead-turn", (), b"")
    cancelled = Event()
    with channel, peer, ThreadPoolExecutor(1) as pool, subprocess.Popen(
        [sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
    ) as process:
        pidfd = os.pidfd_open(process.pid)
        try:
            waiting = pool.submit(
                wait_managed_worker_turn, channel, kernel_credentials, "teamlead", accepted,
                cancelled=cancelled, agent_pidfd=pidfd,
            )
            # Keep the fake App Server socket open across the runner's exit.
            process.stdin.close()
            assert process.wait(timeout=2) == 0
            with pytest.raises(NativeCodexReadbackError):
                waiting.result(timeout=2)
        finally:
            cancelled.set()
            os.close(pidfd)


def test_native_review_readback_bounds_a_silent_peer(kernel_credentials):
    channel, peer = socket.socketpair()
    with channel, peer, pytest.raises(NativeCodexReadbackError) as error:
        read_managed_review_result(
            channel, kernel_credentials, "thread", NativeCodexReviewTurn("turn", (), b""),
            deadline_ns=monotonic_ns() + 10_000_000, cancelled=Event(),
        )
    assert error.value.stage == "native_codex_review_result_deadline_reached"


def test_native_review_preflight_counts_json_escapes_in_the_wire_limit():
    require_native_review_input_fits(_SELECTION, "é" * 19_000)
    with pytest.raises(NativeCodexReadbackError):
        require_native_review_input_fits(_SELECTION, "\0" * 12_000)
    with pytest.raises(NativeCodexReadbackError):
        require_native_review_input_fits(_SELECTION, "a" * 65_000)


@pytest.mark.parametrize("text", ["  ", "☀" * 22_000])
def test_native_turn_rejects_invalid_input_before_authorization(kernel_credentials, text):
    channel, peer = socket.socketpair()

    @contextmanager
    def authorize():
        pytest.fail("invalid frame reached authorization")
        yield

    with channel, peer, _lease_exchange(
        channel, kernel_credentials, monotonic_ns() + 1_000_000_000, Event(),
    ) as exchange:
        with pytest.raises(NativeCodexReadbackError):
            exchange.start_turn("persistent-thread", _SELECTION, text, authorize)
        peer.setblocking(False)
        with pytest.raises(BlockingIOError):
            peer.recv(1)


def test_native_turn_marks_cancellation_after_authorization_as_unsent(kernel_credentials):
    channel, peer = socket.socketpair()
    cancelled = Event()

    @contextmanager
    def authorize():
        cancelled.set()
        yield

    with channel, peer, _lease_exchange(
        channel, kernel_credentials, monotonic_ns() + 1_000_000_000, cancelled,
    ) as exchange:
        with pytest.raises(NativeCodexReadbackError) as error:
            exchange.start_turn("persistent-thread", _SELECTION, "Review fixture", authorize)
        assert error.value.stage == "native_codex_authorized_send_not_attempted"
        peer.setblocking(False)
        with pytest.raises(BlockingIOError):
            peer.recv(1)


@pytest.mark.parametrize(
    "drift",
    [
        None, "effort", "model", "provider", "workspace", "missing-workspace", "review",
        "ephemeral", "denied", "persist-denied", "persist-error",
        "resume", "resume-mismatch", "resume-workspace", "resume-model-hidden",
        "teamlead", "teamlead-resume",
        "worker-luna", "worker-project", "worker-deferred-executor", "worker-extra-write-root",
        "worker-extra-workspace-root", "worker-source-drift",
        "worker-resume", "worker-resume-extra-write-root",
    ],
)
def test_managed_thread_attests_persistent_selection_without_a_turn(kernel_credentials, drift, tmp_path):
    teamlead = drift in {"teamlead", "teamlead-resume"}
    worker = drift in {
        "worker-luna", "worker-project", "worker-deferred-executor", "worker-extra-write-root",
        "worker-extra-workspace-root", "worker-source-drift",
        "worker-resume", "worker-resume-extra-write-root",
    }
    agent_id = "dw-" + "a" * 32 if worker else "v1"
    selected = AgentStartCodexSelection("gpt-6-luna", "low") if worker else _SELECTION
    worker_workspace = None
    source = tmp_path / "source"
    if worker and drift != "worker-luna":
        (source / "src").mkdir(parents=True)
        project = source.stat()
        editable = (source / "src").stat()
        worker_workspace = NativeWorkerWorkspace(
            "/run/hive-project",
            (("/run/hive-project/src", editable.st_dev, editable.st_ino, "directory"),),
            source, (project.st_dev, project.st_ino),
        )
    channel, peer = socket.socketpair()
    peer.settimeout(3)
    resumed_id = "019de489-f2de-7e78-9aef-9753d389f710" if drift in {
        "resume", "resume-mismatch", "resume-workspace", "resume-model-hidden", "teamlead-resume",
        "worker-resume", "worker-resume-extra-write-root",
    } else None

    def app_server():
        with peer, peer.makefile("rb") as native:
            init = json.loads(native.readline())
            assert init["method"] == "initialize"
            peer.sendall(json.dumps({"id": init["id"], "result": {}}).encode() + b"\n")
            assert json.loads(native.readline())["method"] == "initialized"
            raw = native.readline()
            if drift in {"denied", "worker-source-drift"}:
                assert raw == b""
                return
            if resumed_id:
                catalog = json.loads(raw)
                assert catalog["method"] == "model/list"
                assert catalog["params"]["modelProvider"] == "openai"
                entry = {"model": selected.model, "hidden": drift == "resume-model-hidden"}
                reply = {"id": catalog["id"], "result": {"data": [entry]}}
                peer.sendall(json.dumps(reply).encode() + b"\n")
                raw = native.readline()
                if drift == "resume-model-hidden":
                    assert raw == b""
                    return
            start = json.loads(raw)
            assert start["method"] == ("thread/resume" if resumed_id else "thread/start")
            model_params = {
                "cwd": "/run/the-hive-review-project" if drift == "review" else "/var/lib/private/the-hive-agent-c1,c9",
                "model": selected.model,
                "modelProvider": "openai",
            }
            if teamlead:
                model_params["config"] = {
                    "mcp_servers.the_hive_worker_order": {
                        "command": "/usr/libexec/the-hive-agent-launcher",
                        "args": ["worker-order-mcp"],
                        "tool_timeout_sec": 910,
                        "tools": {
                            "submit_worker_order": {"approval_mode": "approve"},
                            "read_worker_answer": {"approval_mode": "approve"},
                        },
                    },
                }
            if drift == "review":
                model_params.update({
                    "approvalPolicy": "never",
                    "sandbox": "read-only",
                    "config": {
                        "features.apps": False,
                        "features.hooks": False,
                        "features.plugins": False,
                        "features.shell_tool": False,
                        "mcp_servers": {},
                        "web_search": "disabled",
                    },
                })
            if worker_workspace is not None:
                model_params.update({
                    "cwd": "/run/hive-project",
                    "approvalPolicy": "never",
                    "permissions": "hive-assignment",
                    "runtimeWorkspaceRoots": ["/run/hive-project"],
                    "config": {
                        "default_permissions": ":read-only",
                        "features.use_legacy_landlock": False,
                        "permissions": {
                            "hive-assignment": {
                                "extends": ":read-only",
                                "filesystem": {"/run/hive-project/src": "write"},
                            },
                        },
                    },
                })
                if drift == "worker-deferred-executor":
                    model_params["environments"] = []
            assert start["params"] == model_params | (
                {"threadId": resumed_id, "excludeTurns": True} if resumed_id
                else {"ephemeral": False, "allowProviderModelFallback": False}
            )
            response = {
                "id": start["id"],
                "result": {
                    "model": "gpt-6.2-sol" if drift == "model" else selected.model,
                    "modelProvider": "foreign" if drift == "provider" else "openai",
                    "reasoningEffort": "high" if drift == "effort" else selected.reasoning,
                    "cwd": "/var/empty" if drift in {"workspace", "resume-workspace"} else model_params["cwd"],
                    "thread": {
                        "id": (resumed_id or "persistent-thread") if drift != "resume-mismatch"
                        else "other-thread",
                        "ephemeral": drift == "ephemeral",
                    },
                },
            }
            if drift == "missing-workspace":
                del response["result"]["cwd"]
            if worker_workspace is not None:
                roots = ["/run/hive-project/src"]
                workspaces = [] if drift == "worker-deferred-executor" else ["/run/hive-project"]
                if drift in {"worker-extra-write-root", "worker-resume-extra-write-root"}:
                    roots.append("/run/hive-project")
                if drift == "worker-extra-workspace-root":
                    workspaces.append("/run/other-project")
                response["result"].update({
                    "activePermissionProfile": {"id": "hive-assignment", "extends": ":read-only"},
                    "approvalPolicy": "never",
                    "runtimeWorkspaceRoots": workspaces,
                    "sandbox": {
                        "type": "workspaceWrite",
                        "networkAccess": False,
                        "excludeSlashTmp": True,
                        "excludeTmpdirEnvVar": True,
                        "writableRoots": roots,
                    },
                })
            peer.sendall(
                b'{"method":"thread/started","params":{}}\n'
                + json.dumps(response).encode() + b"\n"
            )
            if drift in (
                None, "review", "persist-error", "worker-luna", "worker-project", "worker-deferred-executor", "teamlead",
            ):
                name = json.loads(native.readline())
                assert name["method"] == "thread/name/set"
                assert name["params"] == {"threadId": "persistent-thread", "name": f"Hive {agent_id}"}
                reply = {"error": {"code": -32600}} if drift == "persist-error" else {"result": {}}
                peer.sendall(json.dumps({"id": name["id"], **reply}).encode() + b"\n")
            assert native.readline() == b""

    authorized = []

    @contextmanager
    def authorize():
        authorized.append(True)
        if drift == "denied" or (drift == "persist-denied" and len(authorized) == 2):
            raise NativeCodexReadbackError("scope revoked")
        if drift == "worker-source-drift":
            (source / "src").rename(source / "archived-src")
            (source / "src").mkdir()
        yield

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(app_server)
        with channel:
            def managed():
                return start_managed_thread(
                    channel, kernel_credentials, selected, "c1,c9",
                    agent_id=agent_id, resume_thread_id=resumed_id,
                    review_workspace=drift == "review",
                    worker_workspace=worker_workspace,
                    teamlead_worker_orders=teamlead,
                    defer_worker_executor=drift == "worker-deferred-executor",
                    deadline_ns=monotonic_ns() + 2_000_000_000,
                    cancelled=Event(), authorize=authorize,
                )

            if drift in (
                None, "resume", "review", "worker-luna", "worker-project", "worker-resume", "worker-deferred-executor",
            ) or teamlead:
                session = managed()
                assert session.thread_id == (resumed_id or "persistent-thread")
                assert session.selection == selected
                assert session.notifications == ({"method": "thread/started", "params": {}},)
                assert session.worker_executor_workspace == (
                    "/run/hive-project" if drift == "worker-deferred-executor" else None
                )
                assert channel.fileno() >= 0
                if teamlead:
                    # The App Server may send notifications while no turn owns the stream.
                    notification = b'{"method":"thread/status/changed","params":{}}\n'
                    peer.sendall(notification)
                    with _lease_exchange(
                        channel, kernel_credentials, monotonic_ns() + 1_000_000_000, Event(),
                    ) as exchange:
                        assert exchange.receive(len(notification)) == notification
            else:
                with pytest.raises(NativeCodexReadbackError, match="native_codex_managed_thread_unconfirmed"):
                    managed()
        future.result(3)
    assert authorized == [True] * (
        2 if drift in (
            None, "review", "persist-denied", "persist-error", "worker-luna", "worker-project",
            "resume", "resume-mismatch", "resume-workspace", "worker-deferred-executor",
            "worker-resume", "worker-resume-extra-write-root", "teamlead", "teamlead-resume",
        ) else 1
    )


def test_worker_thread_rejects_write_root_outside_its_project(kernel_credentials, tmp_path):
    channel, peer = socket.socketpair()
    project = tmp_path.stat()
    workspace = NativeWorkerWorkspace(
        "/run/hive-project", (("/run/other-project/src", 7, 42, "directory"),),
        tmp_path, (project.st_dev, project.st_ino),
    )

    @contextmanager
    def authorize():
        pytest.fail("foreign project reached authorization")
        yield

    with channel, peer:
        with pytest.raises(NativeCodexReadbackError, match="native_codex_managed_thread_unconfirmed"):
            start_managed_thread(
                channel, kernel_credentials, AgentStartCodexSelection("gpt-6-luna", "low"), "c1,c9",
                agent_id="dw-" + "a" * 32, worker_workspace=workspace,
                deadline_ns=monotonic_ns() + 1_000_000_000, cancelled=Event(), authorize=authorize,
            )
        peer.setblocking(False)
        with pytest.raises(BlockingIOError):
            peer.recv(1)


def test_worker_thread_rejects_write_root_on_nested_mount(kernel_credentials):
    source = Path("/")
    project = source.stat()
    nested_mount = (source / "proc").stat()
    workspace = NativeWorkerWorkspace(
        "/run/hive-project",
        (("/run/hive-project/proc", nested_mount.st_dev, nested_mount.st_ino, "directory"),),
        source, (project.st_dev, project.st_ino),
    )
    channel, peer = socket.socketpair()

    @contextmanager
    def authorize():
        pytest.fail("nested mount reached authorization")
        yield

    with channel, peer:
        with pytest.raises(NativeCodexReadbackError, match="native_codex_managed_thread_unconfirmed"):
            start_managed_thread(
                channel, kernel_credentials, AgentStartCodexSelection("gpt-6-luna", "low"), "c1,c9",
                agent_id="dw-" + "a" * 32, worker_workspace=workspace,
                deadline_ns=monotonic_ns() + 1_000_000_000, cancelled=Event(), authorize=authorize,
            )
        peer.setblocking(False)
        with pytest.raises(BlockingIOError):
            peer.recv(1)


def test_worker_readback_checks_the_borrowed_source_without_reopening_its_host_path(tmp_path):
    source = tmp_path / "source"
    editable = source / "editable"
    editable.mkdir(parents=True)
    project = source.stat()
    leaf = editable.stat()
    descriptor = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
    try:
        workspace = NativeWorkerWorkspace(
            "/run/hive-project",
            (("/run/hive-project/editable", leaf.st_dev, leaf.st_ino, "directory"),),
            tmp_path / "not-visible-from-broker", (project.st_dev, project.st_ino), source_fd=descriptor,
        )
        _require_worker_workspace_identity(workspace)
    finally:
        os.close(descriptor)
    with pytest.raises(NativeBindingError, match="native_assignment_filesystem_path_unavailable"):
        _require_worker_workspace_identity(workspace)


@pytest.mark.parametrize(
    "drift",
    (None, "revoked", "reroute", "missing_meter", "quota_reached", "wrong_reply"),
)
def test_native_canary_requires_one_correlated_metered_model_turn(
    kernel_credentials, drift
):
    channel, peer = socket.socketpair()
    channel.settimeout(0.75)
    authorization = []

    @contextmanager
    def authorize():
        assert channel.gettimeout() == 0.0
        authorization.append("checked")
        if drift == "revoked":
            raise NativeCodexReadbackError("owner revoked")
        yield

    def fake_native_peer():
        def send(**message):
            peer.sendall(json.dumps(message).encode() + b"\n")

        with peer.makefile("rb") as reader:
            peer.settimeout(3)
            initialize = json.loads(reader.readline())
            assert initialize["params"]["capabilities"] == {"experimentalApi": True}
            send(id=initialize["id"], result={})
            assert json.loads(reader.readline())["method"] == "initialized"
            catalog = json.loads(reader.readline())
            assert catalog["method"] == "model/list"
            send(
                id=catalog["id"],
                result={"data": [{"model": "gpt-6-sol", "hidden": False}]},
            )
            thread = json.loads(reader.readline())
            assert thread["method"] == "thread/start"
            assert thread["params"]["ephemeral"] is False
            assert thread["params"]["allowProviderModelFallback"] is False
            assert thread["params"]["config"]["features.shell_tool"] is False
            send(
                id=thread["id"],
                result={
                    "model": "gpt-6-sol",
                    "modelProvider": "openai",
                    "reasoningEffort": "low",
                    "cwd": thread["params"]["cwd"],
                    "thread": {"ephemeral": False, "id": "one-thread"},
                },
            )
            if drift == "revoked":
                assert reader.readline() == b""
                return
            turn = json.loads(reader.readline())
            assert turn["method"] == "turn/start"
            assert turn["params"]["threadId"] == "one-thread"
            question = turn["params"]["input"][0]["text"]
            challenge = question.split(".", 1)[0].split()[-1]
            send(
                method="turn/started",
                params={"threadId": "one-thread", "turn": {"id": "one-turn"}},
            )
            send(id=turn["id"], result={"turn": {"id": "one-turn"}})
            ids = {"threadId": "one-thread", "turnId": "one-turn"}
            if drift != "missing_meter":
                send(
                    method="account/rateLimits/updated",
                    params={
                        "rateLimits": {
                            "limitId": "codex",
                            "rateLimitReachedType": (
                                "primary" if drift == "quota_reached" else None
                            ),
                            "secondary": {"usedPercent": 21},
                        }
                    },
                )
            if drift == "reroute":
                send(method="model/rerouted", params=ids)
            else:
                send(
                    method="item/completed",
                    params={
                        **ids,
                        "item": {
                            "type": "agentMessage",
                            "text": "wrong" if drift == "wrong_reply" else challenge,
                        },
                    },
                )
                send(
                    method="turn/completed",
                    params={
                        "threadId": "one-thread",
                        "turn": {"id": "one-turn", "status": "completed"},
                    },
                )

    with channel, peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(fake_native_peer)
        options = dict(
            deadline_ns=monotonic_ns() + 2_000_000_000,
            cancelled=Event(),
            authorize_turn=authorize,
        )
        arguments = (channel, kernel_credentials, _SELECTION, "c1,c9")
        if drift is None:
            started_at = datetime.now(UTC)
            proof = proof_canary_model_turn(*arguments, **options)
            assert started_at <= proof.catalog_observed_at <= datetime.now(UTC)
            assert proof == NativeCodexCanaryProof(
                "gpt-6-sol", "low", True, True, "one-thread", proof.catalog_observed_at
            )
        else:
            with pytest.raises(
                NativeCodexReadbackError, match="native_codex_canary_turn_unconfirmed"
            ) as caught:
                proof_canary_model_turn(*arguments, **options)
            assert caught.value.stage == (
                "canary_turn_submit" if drift == "revoked" else "canary_turn"
            )
        if drift == "revoked":
            channel.shutdown(socket.SHUT_WR)
        future.result(3)
        assert authorization == ["checked"]
        assert channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 0
        assert channel.gettimeout() == 0.75


@pytest.mark.parametrize("reported_thread", ("one-thread", "wrong-thread"))
def test_native_canary_resume_has_no_second_turn(kernel_credentials, reported_thread):
    channel, peer = socket.socketpair()
    proof = NativeCodexCanaryProof(
        "gpt-6-sol", "low", True, True, "one-thread", datetime.now(UTC)
    )

    def app_server():
        with peer.makefile("rb") as reader:
            peer.settimeout(3)
            initialize = json.loads(reader.readline())
            peer.sendall(
                json.dumps({"id": initialize["id"], "result": {}}).encode() + b"\n"
            )
            assert json.loads(reader.readline())["method"] == "initialized"
            request = json.loads(reader.readline())
            assert request["method"] == "thread/resume"
            assert request["params"]["threadId"] == proof.thread_id
            assert request["params"]["excludeTurns"] is True
            result = {
                "model": proof.model,
                "modelProvider": "openai",
                "reasoningEffort": proof.reasoning,
                "cwd": request["params"]["cwd"],
                "thread": {"ephemeral": False, "id": reported_thread},
            }
            peer.sendall(
                json.dumps({"id": request["id"], "result": result}).encode() + b"\n"
            )
            assert reader.readline() == b""

    with peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(app_server)
        with channel:
            arguments = (channel, kernel_credentials, proof, "c1,c9")
            options = dict(
                deadline_ns=monotonic_ns() + 2_000_000_000, cancelled=Event()
            )
            if reported_thread == proof.thread_id:
                verify_canary_resume(*arguments, **options)
            else:
                with pytest.raises(
                    NativeCodexReadbackError, match="resume_unconfirmed"
                ):
                    verify_canary_resume(*arguments, **options)
            channel.shutdown(socket.SHUT_WR)
        future.result(3)


@pytest.fixture
def kernel_credentials():
    credentials = os.getpid(), os.getuid(), os.getgid()
    if not all(credentials):
        pytest.skip(
            "the test process must use a non-root identity like the DynamicUser"
        )
    return credentials


def _record_prepare(peer, thread_response):
    observed = []
    with peer, peer.makefile("rb") as reader:
        peer.settimeout(3)
        first = json.loads(reader.readline())
        observed.append(first)
        peer.sendall(json.dumps({"id": first["id"], "result": {}}).encode() + b"\n")
        observed.extend(json.loads(reader.readline()) for _ in range(2))
        peer.sendall(b'{"jsonrpc":"2.0","method":"thread/started","params":{}}\n')
        response = thread_response(observed[-1]["id"])
        peer.sendall(response[:8])
        peer.sendall(response[8:])
    return observed


@pytest.mark.parametrize(
    ("model", "effort", "ephemeral", "matches", "principal_id", "selected"),
    (
        ("gpt-6-sol", "low", True, True, None, _SELECTION),
        ("gpt-6-sol", "high", True, False, None, _SELECTION),
        ("gpt-6.2-sol", "low", True, False, None, _SELECTION),
        ("gpt-6-sol", "low", False, False, None, _SELECTION),
        ("gpt-6-luna", "low", True, True, "dw-" + "a" * 32,
         AgentStartCodexSelection("gpt-6-luna", "low")),
    ),
)
def test_native_readback_requires_exact_selection_and_never_asks_for_a_turn(
    kernel_credentials, model, effort, ephemeral, matches, principal_id, selected
):
    def thread_response(request_id):
        return (
            json.dumps(
                {
                    "id": request_id,
                    "result": {
                        "model": model,
                        "reasoningEffort": effort,
                        "thread": {"ephemeral": ephemeral, "id": "test-internal"},
                    },
                }
            ).encode()
            + b"\n"
        )

    channel, peer = socket.socketpair()
    with channel, ThreadPoolExecutor(1) as pool:
        result = pool.submit(_record_prepare, peer, thread_response)
        kwargs = {"deadline_ns": monotonic_ns() + 2_000_000_000, "cancelled": Event()}
        if matches:
            assert proof_readback(
                channel, kernel_credentials, selected, "c1,c9", principal_id=principal_id, **kwargs
            ) == NativeCodexReadback(selected.model, selected.reasoning, True)
        else:
            with pytest.raises(
                NativeCodexReadbackError, match="native_codex_readback_unconfirmed"
            ):
                proof_readback(
                    channel, kernel_credentials, selected, "c1,c9", principal_id=principal_id, **kwargs
                )
        calls = result.result(3)
        assert [call["method"] for call in calls] == [
            "initialize",
            "initialized",
            "thread/start",
        ]
        assert calls[-1]["params"] == {
            "cwd": "/var/lib/private/the-hive-agent-c1,c9",
            "ephemeral": True,
        }
        assert len(calls[0]["id"]) == len(calls[-1]["id"]) == 32
        assert calls[0]["id"] != calls[-1]["id"]
        assert channel.fileno() >= 0
        assert channel.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 0


@pytest.mark.parametrize(
    "bad_frame",
    (
        b'{"id":2,"id":2,"result":{}}\n',
        b'{"id":true,"result":{}}\n',
        b'{"id":2,"result":{"payload":NaN}}\n',
        b"X" * (64 * 1024),
    ),
)
def test_native_readback_rejects_malformed_or_oversize_response(
    kernel_credentials, bad_frame
):
    channel, peer = socket.socketpair()
    with channel, ThreadPoolExecutor(1) as pool:
        future = pool.submit(_record_prepare, peer, lambda _: bad_frame)
        with pytest.raises(NativeCodexReadbackError):
            proof_readback(
                channel,
                kernel_credentials,
                _SELECTION,
                "c1,c9",
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
        future.result(3)


def test_native_readback_does_not_consume_a_presupplied_thread_reply(
    kernel_credentials,
):
    channel, peer = socket.socketpair()

    def presend_reply():
        with peer.makefile("rb") as reader:
            peer.settimeout(3)
            first = json.loads(reader.readline())
            reply = {
                "id": 2,
                "result": {
                    "model": "gpt-6-sol",
                    "reasoningEffort": "low",
                    "thread": {"ephemeral": True},
                },
            }
            peer.sendall(
                json.dumps({"id": first["id"], "result": {}}).encode()
                + b"\n"
                + json.dumps(reply).encode()
                + b"\n"
            )
            json.loads(reader.readline())
            return json.loads(reader.readline())["id"]

    with channel, peer, ThreadPoolExecutor(1) as pool:
        future = pool.submit(presend_reply)
        with pytest.raises(NativeCodexReadbackError):
            proof_readback(
                channel,
                kernel_credentials,
                _SELECTION,
                "c1,c9",
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
        assert len(future.result(3)) == 32


def test_native_readback_rejects_method_and_reply_fields_together(kernel_credentials):
    def ambiguous_reply(request_id):
        return (
            json.dumps(
                {
                    "id": request_id,
                    "method": "unknown",
                    "result": {
                        "model": "gpt-6-sol",
                        "reasoningEffort": "low",
                        "thread": {"ephemeral": True},
                    },
                }
            ).encode()
            + b"\n"
        )

    channel, peer = socket.socketpair()
    with channel, ThreadPoolExecutor(1) as pool:
        future = pool.submit(_record_prepare, peer, ambiguous_reply)
        with pytest.raises(NativeCodexReadbackError):
            proof_readback(
                channel,
                kernel_credentials,
                _SELECTION,
                "c1,c9",
                deadline_ns=monotonic_ns() + 2_000_000_000,
                cancelled=Event(),
            )
        future.result(3)


def test_native_readback_rejects_messages_from_a_different_process(kernel_credentials):
    channel, peer = socket.socketpair()
    with channel, peer:
        child = os.fork()
        if child == 0:
            try:
                channel.close()
                peer.settimeout(2)
                with peer.makefile("rb") as reader:
                    first = json.loads(reader.readline())
                peer.sendall(
                    json.dumps({"id": first["id"], "result": {}}).encode() + b"\n"
                )
            finally:
                os._exit(0)
        try:
            with pytest.raises(NativeCodexReadbackError):
                proof_readback(
                    channel,
                    kernel_credentials,
                    _SELECTION,
                    "c1,c9",
                    deadline_ns=monotonic_ns() + 1_000_000_000,
                    cancelled=Event(),
                )
        finally:
            assert os.waitpid(child, 0) == (child, 0)
