"""Run the fixed, systemd-activated v1/GPT1 canary relay."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
from threading import Event
from time import monotonic_ns

from the_hive.fleet_openai_canary_proxy import (
    CanaryProxyError,
    serve_activated_openai_canary_attempt,
)

_CREDENTIALS = "/run/credentials/the-hive-v1-openai-relay.service"
_CREDENTIAL = "v1-openai-binding"
_LIMIT = 1024
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_ACTIVATION_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


@dataclass(frozen=True, slots=True)
class OpenAICanaryRelayBinding:
    """The relay inputs from one independently qualified Boot activation."""

    activation_id: str
    boot_id: str
    release_manifest_sha256: str
    agent_namespace_cookie: int
    deadline_ns: int


def encode_openai_canary_relay_binding(binding: OpenAICanaryRelayBinding) -> bytes:
    if type(binding) is not OpenAICanaryRelayBinding:
        raise CanaryProxyError("relay_binding_invalid")
    for value, pattern in (
        (binding.activation_id, _ACTIVATION_ID),
        (binding.boot_id, _BOOT_ID),
        (binding.release_manifest_sha256, _SHA256),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            raise CanaryProxyError("relay_binding_invalid")
    if (
        type(binding.agent_namespace_cookie) is not int
        or not 1 <= binding.agent_namespace_cookie < 2**64
        or type(binding.deadline_ns) is not int
        or not 1 <= binding.deadline_ns < 2**63
    ):
        raise CanaryProxyError("relay_binding_invalid")
    document = {
        "schema_version": 1,
        "agent": "v1",
        "profile": "GPT1",
        "activation_id": binding.activation_id,
        "boot_id": binding.boot_id,
        "release_manifest_sha256": binding.release_manifest_sha256,
        "agent_namespace_cookie": binding.agent_namespace_cookie,
        "deadline_ns": binding.deadline_ns,
    }
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def _read_systemd_binding() -> bytes:
    if os.environ.get("CREDENTIALS_DIRECTORY") != _CREDENTIALS:
        raise CanaryProxyError("relay_credential_unavailable")
    with ExitStack() as descriptors:
        parent = os.open("/", _DIRECTORY_FLAGS)
        descriptors.callback(os.close, parent)
        parts = Path(_CREDENTIALS).parts[1:]
        for component in parts[:-1]:
            parent = os.open(component, _DIRECTORY_FLAGS, dir_fd=parent)
            descriptors.callback(os.close, parent)
            info = os.fstat(parent)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise CanaryProxyError("relay_credential_unavailable")

        directory = os.open(parts[-1], _DIRECTORY_FLAGS, dir_fd=parent)
        descriptors.callback(os.close, directory)
        allowed_uids = {0, os.geteuid()}
        if (
            os.fstat(directory).st_uid not in allowed_uids
            or not os.fstatvfs(directory).f_flag & os.ST_RDONLY
        ):
            raise CanaryProxyError("relay_credential_unavailable")

        fd = os.open(_CREDENTIAL, _FILE_FLAGS, dir_fd=directory)
        with os.fdopen(fd, "rb") as credential:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid not in allowed_uids
                or stat.S_IMODE(info.st_mode) not in {0o400, 0o440}
                or info.st_nlink != 1
                or not 0 < info.st_size <= _LIMIT
                or not os.fstatvfs(fd).f_flag & os.ST_RDONLY
            ):
                raise CanaryProxyError("relay_credential_unavailable")
            raw = credential.read(_LIMIT + 1)
            if len(raw) != info.st_size:
                raise CanaryProxyError("relay_credential_unavailable")
            return raw


def _decode_binding(raw: bytes, release_sha256: str) -> OpenAICanaryRelayBinding:
    try:
        document = json.loads(raw.decode("ascii"))
        binding = OpenAICanaryRelayBinding(
            activation_id=document["activation_id"],
            boot_id=document["boot_id"],
            release_manifest_sha256=document["release_manifest_sha256"],
            agent_namespace_cookie=document["agent_namespace_cookie"],
            deadline_ns=document["deadline_ns"],
        )
        if raw != encode_openai_canary_relay_binding(binding):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise CanaryProxyError("relay_binding_invalid") from None
    if (
        binding.boot_id + "\n" != _BOOT_ID_PATH.read_text(encoding="ascii")
        or binding.release_manifest_sha256 != release_sha256
        or binding.deadline_ns <= monotonic_ns()
    ):
        raise CanaryProxyError("relay_binding_out_of_scope")
    return binding


def _notify_ready() -> None:
    notify = ctypes.CDLL("libsystemd.so.0").sd_notify
    notify.argtypes = (ctypes.c_int, ctypes.c_char_p)
    notify.restype = ctypes.c_int
    if notify(1, b"READY=1") <= 0:
        raise CanaryProxyError("relay_readiness_unavailable")


def main(release_sha256: str) -> int:
    """Enter only through the installed wrapper with its verified release."""
    cancelled = Event()

    def stop(_signal: int, _frame: object) -> None:
        cancelled.set()

    try:
        with ExitStack() as handlers:
            for signum in (signal.SIGTERM, signal.SIGINT):
                previous = signal.signal(signum, stop)
                handlers.callback(signal.signal, signum, previous)
            binding = _decode_binding(_read_systemd_binding(), release_sha256)
            serve_activated_openai_canary_attempt(
                expected_agent_namespace_cookie=binding.agent_namespace_cookie,
                deadline_ns=binding.deadline_ns,
                cancelled=cancelled,
                ready=_notify_ready,
            )
        return 0
    except (OSError, ValueError):
        sys.stderr.write("the-hive v1 OpenAI relay unavailable\n")
        return 78
