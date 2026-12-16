#!/usr/bin/env python3

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from uuid import UUID


MAX_STDIN_BYTES = 65537
MAX_NATIVE_AGENT_REGISTRY_BYTES = 1024 * 1024
_NATIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_NATIVE_TYPE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_NATIVE_EVENT_NAMES = frozenset({
    "SessionStart", "UserPromptSubmit", "PostToolUse", "SubagentStart",
    "SubagentStop", "Stop", "SessionEnd",
})
PLUGIN_ROOT = Path(os.environ.get("PLUGIN_ROOT") or Path(__file__).resolve().parents[1])
SRC_ROOT = PLUGIN_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from the_hive.native_registry import (  # noqa: E402
    NATIVE_AGENT_LOAD_TARGET_FIELDS,
    RegistryByteBudgetError,
    native_agent_load_hook_denial,
)


def _read_payload() -> dict[str, object] | None:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    except Exception:
        return None
    if len(raw) > MAX_STDIN_BYTES:
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def _record_native_event(payload: dict[str, object]) -> None:
    event = payload.get("hook_event_name")
    session_id = payload.get("session_id")
    agent_id = payload.get("agent_id")
    agent_type = payload.get("agent_type")
    if not isinstance(event, str) or event not in _NATIVE_EVENT_NAMES:
        return
    if not isinstance(session_id, str) or _NATIVE_ID_RE.fullmatch(session_id) is None:
        return
    if event in {"SubagentStart", "SubagentStop"} and (
        not isinstance(agent_id, str) or _NATIVE_ID_RE.fullmatch(agent_id) is None
    ):
        return
    if event == "SubagentStart" and (
        not isinstance(agent_type, str) or _NATIVE_TYPE_RE.fullmatch(agent_type) is None
    ):
        return
    try:
        from the_hive.server import record_native_hook_event

        record_native_hook_event(payload)
    except Exception as exc:
        code = (
            "native_registry_byte_budget_exceeded"
            if isinstance(exc.__cause__, RegistryByteBudgetError)
            else "native_lifecycle_protection_unavailable"
        )
        sys.stderr.write(f"error_code={code}\n")


def _resume_association_is_known(payload: dict[str, object]) -> bool:
    """Reject malformed, unknown, and foreign resumes before importing server."""

    tool_input = payload.get("tool_input")
    session_id = payload.get("session_id")
    target = tool_input.get("target") if isinstance(tool_input, dict) else None
    tool_name = payload.get("tool_name")
    if (
        payload.get("hook_event_name") != "PreToolUse"
        or not isinstance(tool_name, str)
        or tool_name not in {"send_input", "multi_agent_v1__send_input"}
        or not isinstance(session_id, str)
        or _NATIVE_ID_RE.fullmatch(session_id) is None
        or not isinstance(target, str)
        or _NATIVE_ID_RE.fullmatch(target) is None
    ):
        return False
    state_root = Path(
        os.environ.get("CODEX_MASTER_MCP_STATE")
        or os.environ.get("CODEX_AGENT_MCP_STATE")
        or "~/.local/state/codex-master-mcp"
    ).expanduser()
    registry = state_root / "native-agents.json"
    try:
        info = registry.lstat()
        if (
            not registry.is_file()
            or registry.is_symlink()
            or info.st_size > MAX_NATIVE_AGENT_REGISTRY_BYTES
        ):
            return False
        document = json.loads(registry.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    agents = document.get("agents") if isinstance(document, dict) else None
    if not isinstance(agents, list):
        return False
    matches = [
        item
        for item in agents
        if isinstance(item, dict)
        and item.get("session_id") == session_id
        and item.get("agent_id") == target
    ]
    return len(matches) == 1


def _deny_pretool(result: dict[str, object]) -> None:
    code = result.get("error_code", "spawn_capacity_unavailable")
    reasons = result.get("reason_codes", ["session_metrics_unavailable"])
    reason = f"error_code={code} reason_codes={','.join(reasons)}"
    sys.stdout.write(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            },
            separators=(",", ":"),
        )
        + "\n"
    )


def _managed_v1_recipient_denial(payload: dict[str, object]) -> dict[str, object]:
    # The marker selects a refusal to hand back to the original runtime. It
    # never confers admission, even if a caller fabricates it.
    invalid = {"error_code": "invalid_pretooluse_input", "reason_codes": ["invalid_input"]}
    args = payload.get("tool_input")
    session = payload.get("session_id")
    if type(args) is not dict or type(session) is not str:
        return invalid
    target = args.get("target")
    try:
        if type(target) is not str or UUID(session) == UUID(target):
            return invalid
    except ValueError:
        return invalid
    if "interrupt" in args and type(args["interrupt"]) is not bool:
        return invalid
    message, items = args.get("message"), args.get("items")
    if not ((type(message) is str and message.strip() and items is None)
            or (message is None and type(items) is list and items
                and all(type(item) is dict for item in items))):
        return invalid
    return {
        "error_code": "native_delivery_target_unbound",
        "reason_codes": ["native_delivery_target_unbound"],
    }


def main() -> int:
    payload = _read_payload()
    if payload is None:
        return 0

    event_name = payload.get("hook_event_name")
    if event_name == "PreToolUse":
        tool = payload.get("tool_name")
        if isinstance(tool, str) and tool in NATIVE_AGENT_LOAD_TARGET_FIELDS:
            _deny_pretool(native_agent_load_hook_denial(payload))
            return 0
        if (tool in ("send_input", "multi_agent_v1__send_input")
                and payload.get("hive_managed_recipient_review") == "v1"):
            _deny_pretool(_managed_v1_recipient_denial(payload))
            return 0
        if not _resume_association_is_known(payload):
            _deny_pretool(
                {
                    "error_code": "spawn_capacity_unavailable",
                    "reason_codes": ["session_metrics_unavailable"],
                }
            )
            return 0
        try:
            from the_hive.selection.model_policy import native_reasoning_evidence_available

            if not native_reasoning_evidence_available():
                _deny_pretool(
                    {
                        "error_code": "native_reasoning_unattested",
                        "reason_codes": ["native_reasoning_unattested"],
                    }
                )
                return 0

            from the_hive.server import (
                activate_native_agent_resume,
                native_hook_source_context,
            )

            with native_hook_source_context():
                if sys.argv[1:] == ["--copilot"]:
                    result = activate_native_agent_resume(payload, copilot=True)
                else:
                    result = activate_native_agent_resume(payload)
        except Exception:
            result = {
                "allowed": False,
                "error_code": "reservation_unavailable",
                "reason_codes": ["hook_error"],
            }
        if result.get("allowed") is not True:
            _deny_pretool(result)
        return 0

    _record_native_event(payload)

    if event_name in ("SubagentStop", "Stop"):
        try:
            sys.stdout.write("{}\n")
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
