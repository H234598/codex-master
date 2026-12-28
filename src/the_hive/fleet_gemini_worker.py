"""Stateless Gemini turns with tools supplied by the Worker project owner."""

from collections.abc import Callable, Mapping
import re

from .fleet_runners import FleetRunnerError
from .worker_spawn_ledger import WORKER_ANSWER_MAX_BYTES

_FUNCTION_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_MAX_REQUESTS = 8
_MAX_CALLS_PER_RESPONSE = 8


def _model_response(
    response: object,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    candidates = response.get("candidates") if isinstance(response, dict) else None
    if not isinstance(candidates, list) or len(candidates) != 1:
        raise FleetRunnerError("gemini_worker_completion_unverified")
    candidate = candidates[0]
    if not isinstance(candidate, dict) or candidate.get("finishReason") != "STOP":
        raise FleetRunnerError("gemini_worker_completion_unverified")
    content = candidate.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if (
        not isinstance(parts, list)
        or not parts
        or content.get("role") != "model"
        or any(not isinstance(part, dict) for part in parts)
    ):
        raise FleetRunnerError("gemini_worker_completion_unverified")
    return content, parts


def run_gemini_worker_turn(
    prompt: str,
    *,
    declarations: tuple[dict[str, object], ...],
    generate: Callable[[dict[str, object]], object],
    execute: Callable[[str, Mapping[str, object]], dict[str, object]],
) -> str:
    """Run one bounded turn over the owner's reserved transport and tools."""

    names = [declaration.get("name") for declaration in declarations]
    if any(
        type(name) is not str or _FUNCTION_NAME.fullmatch(name) is None
        for name in names
    ) or len(set(names)) != len(names):
        raise FleetRunnerError("gemini_worker_tools_invalid")
    history = [{"role": "user", "parts": [{"text": prompt}]}]
    tools = [{"functionDeclarations": list(declarations)}] if declarations else []
    for request_index in range(_MAX_REQUESTS):
        body = {"contents": history.copy(), "tools": tools}
        content, parts = _model_response(generate(body))
        calls = [part["functionCall"] for part in parts if "functionCall" in part]
        if not calls:
            answer = "".join(
                part["text"]
                for part in parts
                if part.get("thought") is not True and isinstance(part.get("text"), str)
            )
            if (
                not answer.strip()
                or len(answer.encode("utf-8")) > WORKER_ANSWER_MAX_BYTES
            ):
                raise FleetRunnerError("gemini_worker_completion_unverified")
            return answer
        if len(calls) > _MAX_CALLS_PER_RESPONSE or request_index + 1 == _MAX_REQUESTS:
            raise FleetRunnerError("gemini_worker_tool_budget_exhausted")
        # Validate the entire batch before performing the first call.
        if any(
            not isinstance(call, dict)
            or type(call.get("name")) is not str
            or call["name"] not in names
            or not isinstance(call.get("args", {}), dict)
            or ("id" in call and (type(call["id"]) is not str or not call["id"]))
            for call in calls
        ):
            raise FleetRunnerError("gemini_worker_tool_call_denied")
        results = []
        for call in calls:
            output = execute(call["name"], call.get("args", {}))
            if not isinstance(output, dict):
                raise FleetRunnerError("gemini_worker_tool_result_invalid")
            result = {"name": call["name"], "response": output}
            if "id" in call:
                result["id"] = call["id"]
            results.append({"functionResponse": result})
        # Return the original model parts, including opaque thought signatures.
        history.extend((content, {"role": "user", "parts": results}))
    raise FleetRunnerError("gemini_worker_tool_budget_exhausted")
