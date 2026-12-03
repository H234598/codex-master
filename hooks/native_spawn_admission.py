#!/usr/bin/env python3

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

MAX_STDIN_BYTES = 65537
PLUGIN_ROOT = Path(os.environ.get("PLUGIN_ROOT") or Path(__file__).resolve().parents[1])
SRC_ROOT = PLUGIN_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from the_hive.native_registry import ID_RE, NATIVE_SPAWN_TOOL_NAMES  # noqa: E402


def _deny(error_code: str, reason_codes: list[str]) -> int:
    reason = f"error_code={error_code} reason_codes={','.join(reason_codes)}"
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
    return 0


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        if len(raw) > MAX_STDIN_BYTES:
            return _deny("invalid_pretooluse_input", ["input_too_large"])
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            return _deny("invalid_pretooluse_input", ["invalid_input"])
        if (
            payload.get("hook_event_name") != "PreToolUse"
            or payload.get("tool_name") not in NATIVE_SPAWN_TOOL_NAMES
        ):
            return _deny("invalid_pretooluse_input", ["invalid_input"])
        session_id = payload.get("session_id")
        if not isinstance(session_id, str) or ID_RE.fullmatch(session_id) is None:
            return _deny("invalid_pretooluse_input", ["invalid_input"])
        if not isinstance(payload.get("tool_input"), dict) or not isinstance(
            payload.get("cwd"), str
        ):
            return _deny("invalid_pretooluse_input", ["invalid_input"])
        from the_hive.selection.model_policy import (
            is_disallowed_model,
            native_reasoning_evidence_available,
        )

        model = payload["tool_input"].get("model")
        if isinstance(model, str) and is_disallowed_model(model):
            return _deny("retired_model_unavailable", ["retired_model_unavailable"])
        if not native_reasoning_evidence_available():
            return _deny("native_reasoning_unattested", ["native_reasoning_unattested"])

        from the_hive.server import (
            native_hook_source_context,
            reserve_native_agent_spawn,
        )

        with native_hook_source_context():
            result = (
                reserve_native_agent_spawn(payload, copilot=True)
                if sys.argv[1:] == ["--copilot"]
                else reserve_native_agent_spawn(payload)
            )
        if not isinstance(result, dict) or result.get("allowed") is not True:
            code = (
                result.get("error_code", "spawn_capacity_unavailable")
                if isinstance(result, dict)
                else "reservation_unavailable"
            )
            reasons = (
                result.get("reason_codes", ["session_metrics_unavailable"])
                if isinstance(result, dict)
                else ["reservation_error"]
            )
            if not isinstance(code, str) or not code:
                code = "reservation_unavailable"
            if not isinstance(reasons, list) or not all(
                isinstance(item, str) for item in reasons
            ):
                reasons = ["reservation_error"]
            return _deny(code, reasons)
        return 0
    except Exception:
        return _deny("reservation_unavailable", ["hook_error"])


if __name__ == "__main__":
    raise SystemExit(main())
