"""Shared, conservative native-registry validation and write-time retention.

Thread IDs are not process identities. Only individual terminal hook/tool
observations make a child history row eligible; parent shutdown, age, and a
missing PID never do. Readers validate without discarding valid history.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import pwd
import re

from collections.abc import Mapping
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar

from the_hive.hook_session_pin_store import (
    HookSessionPinStoreV1,
    HookSessionPinStoreError,
)

ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
TYPE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
HISTORY_LIMIT = 1024
BYTE_LIMIT = 1024 * 1024
RESERVATION_TTL_SECONDS = 30
# The attested hook dispatcher can return after committing the end Pin.
SESSION_END_PIN_REPLAY_V1 = True

# Codex reports the default V2 namespace as a flat hook name. Also accept
# the delimited spelling used at its function-call boundary.
NATIVE_SPAWN_TOOL_NAMES = frozenset(
    {
        "spawn_agent",
        "multi_agent_v1__spawn_agent",
        "collaborationspawn_agent",
        "collaboration__spawn_agent",
    }
)

# These Codex control tools can reload a thread as part of handling the call.
# spawn_agent and send_input already have dedicated admission handlers.
NATIVE_AGENT_LOAD_TARGET_FIELDS = {
    "resume_agent": "id",
    "multi_agent_v1__resume_agent": "id",
    "send_message": "target",
    "followup_task": "target",
    "collaborationsend_message": "target",
    "collaboration__send_message": "target",
    "collaborationfollowup_task": "target",
    "collaboration__followup_task": "target",
}


NATIVE_EARLY_EFFECT_OPERATIONS = frozenset({"checkpoint", "evict", "deliver", "interrupt"})


def native_agent_load_hook_denial(payload: Mapping[str, object]) -> dict[str, object]:
    """Reject hook-only loads before the runtime resolves their effective target."""
    tool = payload.get("tool_name")
    field = NATIVE_AGENT_LOAD_TARGET_FIELDS.get(tool) if isinstance(tool, str) else None
    args = payload.get("tool_input")
    target = args.get(field) if field and isinstance(args, dict) else None
    if (
        payload.get("hook_event_name") != "PreToolUse"
        or not _identifier(payload.get("session_id"))
        or not isinstance(target, str)
        or not target.strip()
        or not target.isprintable()
        or (field == "id" and not _identifier(target))
    ):
        return {
            "allowed": False,
            "error_code": "invalid_pretooluse_input",
            "reason_codes": ["invalid_input"],
        }
    # Alias resolution and input rewriting can still change the loaded thread.
    # The original-runtime gate owns the effective target binding.
    return {
        "allowed": False,
        "error_code": "native_resume_target_unbound",
        "reason_codes": ["native_resume_target_unbound"],
    }


_ENCODING_PIN_GUARD = ContextVar("native_registry_encoding_pin_guard", default=None)


def current_encoding_pin_guard():
    """Return only the actual Pin owner's currently held writer-scope lease."""
    from the_hive.hook_session_pin_store import HookSessionPinReadGuardV1

    guard = _ENCODING_PIN_GUARD.get()
    if type(guard) is not HookSessionPinReadGuardV1:
        raise ValueError("native_pin_writer_context_required")
    guard.revalidate()
    return guard


class RegistryByteBudgetError(ValueError):
    """Protected registry data exceeds the atomic document byte budget."""


def empty_registry():
    return {"schema_version": 2, "agents": [], "sessions": [], "reservations": []}


def _identifier(value, pattern=ID_RE):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        result = float(value)
    except (ValueError, OverflowError):
        return None
    return result if math.isfinite(result) else None


def normalize_registry(value):
    """Validate all rows, with no population cap or clock-dependent cleanup."""
    if (
        not isinstance(value, dict)
        or value.get("schema_version") not in (1, 2)
        or not isinstance(value.get("agents"), list)
    ):
        return None
    agents = []
    for row in value["agents"]:
        if not isinstance(row, dict):
            continue
        timestamp = _timestamp(row.get("updated_at"))
        if (
            not (
                _identifier(row.get("session_id"))
                and _identifier(row.get("agent_id"))
                and _identifier(row.get("agent_type"), TYPE_RE)
            )
            or row.get("activity_state") not in {"active", "unconfirmed", "completed"}
            or timestamp is None
        ):
            continue
        agents.append(
            {
                key: row[key]
                for key in ("session_id", "agent_id", "agent_type", "activity_state")
            }
            | {"updated_at": timestamp}
        )
    raw_sessions = (
        value.get("sessions")
        if value["schema_version"] == 2
        else [
            {
                "session_id": row["session_id"],
                "activity_state": "active",
                "updated_at": row["updated_at"],
            }
            for row in agents
        ]
    )
    if not isinstance(raw_sessions, list):
        return None
    sessions = {}
    for row in raw_sessions:
        if not isinstance(row, dict):
            continue
        timestamp = _timestamp(row.get("updated_at"))
        session_id = row.get("session_id")
        if (
            not _identifier(session_id)
            or row.get("activity_state") not in {"active", "ended"}
            or timestamp is None
        ):
            continue
        normalized = {
            "session_id": session_id,
            "activity_state": row["activity_state"],
            "updated_at": timestamp,
        }
        if _identifier(row.get("managed_session")):
            normalized["managed_session"] = row["managed_session"]
        if (
            session_id not in sessions
            or timestamp >= sessions[session_id]["updated_at"]
        ):
            sessions[session_id] = normalized
    reservations = []
    raw_reservations = (
        value.get("reservations", []) if value["schema_version"] == 2 else []
    )
    if isinstance(raw_reservations, list):
        for row in raw_reservations:
            if not isinstance(row, dict):
                continue
            fields = {
                "native_spawn": ("parent_session_id",),
                "native_original": ("parent_session_id", "instance", "thread_id", "operation", "phase", "target_binding"),
                "managed_replacement": ("managed_session",),
                "headless_inflight": ("agent", "assignment_id"),
            }.get(row.get("kind"))
            timestamp = _timestamp(row.get("created_at"))
            if (
                fields is None
                or not _identifier(row.get("reservation_id"))
                or timestamp is None
                or not all(_identifier(row.get(key)) for key in fields)
            ):
                continue
            reservations.append(
                {
                    "reservation_id": row["reservation_id"],
                    "kind": row["kind"],
                    "created_at": timestamp,
                    **{key: row[key] for key in fields},
                }
            )
    return {
        "schema_version": 2,
        "agents": agents,
        "sessions": list(sessions.values()),
        "reservations": reservations,
    }


def retained_pin_session_ids(now):
    """Read every persisted ABI session reference, never repair the store.

    Missing or invalid pin evidence is unknown, protecting all history. Ended
    bindings remain resumable after the generation-retention grace expires.
    Use the account database, like the launcher, rather than HOME/PLUGIN_ROOT.
    """
    try:
        account_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        if not account_home.is_absolute():
            return None
        store = HookSessionPinStoreV1.open_at(
            account_home / ".local" / "state" / "the-hive" / "hook-session-pins-v1"
        )
        return frozenset(store.bindings())
    except (HookSessionPinStoreError, OSError, ValueError, OverflowError, KeyError):
        return None


@contextmanager
def hold_retained_pin_bindings():
    """Borrow the canonical Pin owner after Native and before local state.

    Missing or unreadable authority is unknown. Exceptions in the caller body
    propagate; they must never turn into a second yield with missing evidence.
    """
    with ExitStack() as stack:
        guard = None
        try:
            account_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
            if not account_home.is_absolute():
                raise ValueError("invalid account home")
            store = HookSessionPinStoreV1.open_at(
                account_home / ".local" / "state" / "the-hive" / "hook-session-pins-v1"
            )
            guard = stack.enter_context(store.hold_bindings())
            guard.session_ids()
        except (HookSessionPinStoreError, OSError, ValueError, OverflowError, KeyError):
            guard = None
        yield guard


@contextmanager
def held_registry_encoding(
    document, *, now, stopped_managed_sessions=frozenset(), max_bytes=BYTE_LIMIT
):
    """Keep Pin references locked until the existing Native writer returns."""
    with hold_retained_pin_bindings() as guard:
        bindings = guard.session_bindings() if guard is not None else None
        ended_pins = {
            session: ended / 1_000_000_000
            for session, binding in (bindings or {}).items()
            if (ended := binding["ended_at_unix_ns"]) is not None
        }
        encoded = _encode_registry_for_write(
            document,
            now=now,
            stopped_managed_sessions=stopped_managed_sessions,
            max_bytes=max_bytes,
            retained_ids=frozenset(bindings) if bindings is not None else None,
            ended_pins=ended_pins,
        )
        if guard is not None:
            guard.revalidate()
        token = _ENCODING_PIN_GUARD.set(guard)
        try:
            yield encoded
        finally:
            _ENCODING_PIN_GUARD.reset(token)


def reservation_is_live(row, now):
    return (
        row["kind"] in {"headless_inflight", "native_original"}
        or now - row["created_at"] <= RESERVATION_TTL_SECONDS
    )


def _eligible_history(document, retained_session_ids, stopped_managed_sessions):
    """The one eligibility policy used for count and byte retention."""
    result = document
    if retained_session_ids is None:
        return {"agents": [], "sessions": []}
    roots = set(retained_session_ids)
    managed_reservations = {
        row["managed_session"]
        for row in result["reservations"]
        if row["kind"] == "managed_replacement"
    }
    for row in result["reservations"]:
        roots.update(
            row[key]
            for key in ("parent_session_id", "agent", "assignment_id", "thread_id")
            if key in row
        )
    for row in result["sessions"]:
        if row["activity_state"] == "active" or (
            "managed_session" in row
            and (
                row["managed_session"] not in stopped_managed_sessions
                or row["managed_session"] in managed_reservations
            )
        ):
            roots.add(row["session_id"])
    # Every child association is a reference to its parent thread. In particular,
    # a completed subagent that itself owns descendants must remain resumable.
    referenced_parents = {row["session_id"] for row in result["agents"]}

    remaining_references = roots | {
        value
        for row in result["agents"]
        for value in (row["session_id"], row["agent_id"])
    }
    return {
        "agents": [
            index
            for index, row in enumerate(result["agents"])
            if row["activity_state"] == "completed"
            and row["session_id"] not in roots
            and row["agent_id"] not in roots
            and row["agent_id"] not in referenced_parents
        ],
        "sessions": [
            index
            for index, row in enumerate(result["sessions"])
            if row["activity_state"] == "ended"
            and row["session_id"] not in remaining_references
        ],
    }


def cleanup_registry(
    document,
    *,
    now,
    retained_session_ids,
    stopped_managed_sessions=frozenset(),
    history_limit=HISTORY_LIMIT,
    ended_pins=None,
):
    """Retain protected rows and the newest eligible terminal history.

    Call under the registry writer lock. ``stopped_managed_sessions`` is only
    supplied by an existing lifecycle-locked stop after full home-process and
    lease confirmation; it releases ended parent history, never child proof.
    The pin snapshot is acquired after the registry lock. ABI dispatch releases
    its pin-store lock before executing a hook, so this introduces no lock cycle.
    """
    result = normalize_registry(document)
    if result is None:
        raise ValueError("invalid native registry")
    if ended_pins:
        _recover_session_end_rows(result, ended_pins, now)
    result["reservations"] = [
        row for row in result["reservations"] if reservation_is_live(row, now)
    ]
    for collection in ("agents", "sessions"):
        candidates = _eligible_history(
            result, retained_session_ids, stopped_managed_sessions
        )[collection]
        candidates.sort(
            key=lambda index: (result[collection][index]["updated_at"], index)
        )
        removed = set(candidates[: max(0, len(candidates) - history_limit)])
        result[collection] = [
            row for index, row in enumerate(result[collection]) if index not in removed
        ]
    return result


def _recover_session_end_rows(document, ended_pins, now):
    """Replay only the registry effects of a durably received SessionEnd."""
    recovered = {}
    for session in document["sessions"]:
        session_id = session["session_id"]
        ended = ended_pins.get(session_id)
        if ended is None or not session["updated_at"] < ended <= now:
            continue
        if session["activity_state"] == "active":
            session.update(activity_state="ended", updated_at=ended)
            recovered[session_id] = ended
    for agent in document["agents"]:
        ended = recovered.get(agent["session_id"])
        if ended is not None and agent["updated_at"] < ended and agent["activity_state"] != "completed":
            agent.update(activity_state="unconfirmed", updated_at=ended)


def encode_registry_for_write(
    document, *, now, stopped_managed_sessions=frozenset(), max_bytes=BYTE_LIMIT
):
    return _encode_registry_for_write(
        document,
        now=now,
        stopped_managed_sessions=stopped_managed_sessions,
        max_bytes=max_bytes,
        retained_ids=retained_pin_session_ids(now),
    )


def _encode_registry_for_write(
    document, *, now, stopped_managed_sessions, max_bytes, retained_ids, ended_pins=None
):
    cleaned = cleanup_registry(
        document,
        now=now,
        retained_session_ids=retained_ids,
        stopped_managed_sessions=stopped_managed_sessions,
        ended_pins=ended_pins,
    )

    def json_bytes(value):
        return json.dumps(value, sort_keys=True, allow_nan=False).encode("utf-8")

    encoded = json_bytes(cleaned) + b"\n"
    size = len(encoded)
    while size > max_bytes:
        eligibility = _eligible_history(cleaned, retained_ids, stopped_managed_sessions)
        candidates = [
            (cleaned[collection][index]["updated_at"], collection, index)
            for collection, indices in eligibility.items()
            for index in indices
        ]
        if not candidates:
            raise RegistryByteBudgetError("native agent registry byte budget exceeded")
        candidates.sort()
        removed = {"agents": set(), "sessions": set()}
        counts = {collection: len(cleaned[collection]) for collection in removed}
        for _timestamp, collection, index in candidates:
            row_size = len(json_bytes(cleaned[collection][index]))
            # Default JSON list separators contribute two bytes except when
            # removing the sole remaining element. No document reserialization
            # is needed for each removal.
            size -= row_size + (2 if counts[collection] > 1 else 0)
            counts[collection] -= 1
            removed[collection].add(index)
            if size <= max_bytes:
                break
        for collection, indices in removed.items():
            cleaned[collection] = [
                row
                for index, row in enumerate(cleaned[collection])
                if index not in indices
            ]
        # Removing history can release previously referenced parent history.
        # Re-evaluate exactly the same policy before any further removal.
    if size != len(encoded):
        encoded = json_bytes(cleaned) + b"\n"
    if len(encoded) > max_bytes:
        raise RegistryByteBudgetError("native agent registry byte budget exceeded")
    return encoded
