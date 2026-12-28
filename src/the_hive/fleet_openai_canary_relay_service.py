"""Run the fixed, systemd-activated v1/GPT1 canary relay."""

from collections.abc import Iterator
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import re
import signal
import socket
import stat
import sys
from threading import Event
from time import monotonic_ns

from the_hive.fleet_home_broker_protocol import ManagedTeamleadSlot, worker_openai_relay_unit_names
from the_hive.fleet_openai_canary_proxy import (
    CanaryProxyError,
    RelayUpstream,
    _socket_network_namespace_cookie,
    serve_activated_openai_canary_attempt,
)

_UNIT = "the-hive-v1-openai-relay.service"
_CREDENTIALS = f"/run/credentials/{_UNIT}"
_CREDENTIAL = "v1-openai-binding"
_LIMIT = 1024
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_ACTIVATION_ID = re.compile(r"[0-9a-f]{32}")
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_WORKER = re.compile(r"dw-[0-9a-f]{32}", re.ASCII)
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK

# Linux x86-64 UAPI. ABI 10 supports both TCP and UDP port restrictions.
_LANDLOCK_CREATE_RULESET = 444
_LANDLOCK_ADD_RULE = 445
_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RESTRICT_SELF_TSYNC = 1 << 3
_LANDLOCK_RULE_NET_PORT = 2
_LANDLOCK_BIND_TCP = 1 << 0
_LANDLOCK_CONNECT_TCP = 1 << 1
_LANDLOCK_BIND_UDP = 1 << 2
_LANDLOCK_CONNECT_SEND_UDP = 1 << 3
_PR_SET_NO_NEW_PRIVS = 38


class _NetworkRuleset(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class _NetworkPort(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def _restrict_tcp_connect_only(port: int) -> None:
    """Permit connections to one TCP port and forbid binds and UDP traffic."""
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise CanaryProxyError("relay_kernel_port_scope_unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = ctypes.c_long
    create = ctypes.c_long(_LANDLOCK_CREATE_RULESET)
    if call(create, None, ctypes.c_size_t(0), _LANDLOCK_CREATE_RULESET_VERSION) < 10:
        raise CanaryProxyError("relay_kernel_port_scope_unavailable")

    handled = (
        _LANDLOCK_BIND_TCP
        | _LANDLOCK_CONNECT_TCP
        | _LANDLOCK_BIND_UDP
        | _LANDLOCK_CONNECT_SEND_UDP
    )
    access = _NetworkRuleset(0, handled)
    allow = _NetworkPort(_LANDLOCK_CONNECT_TCP, port)
    fd = None
    try:
        fd = call(
            create, ctypes.byref(access), ctypes.c_size_t(ctypes.sizeof(access)), 0
        )
        if (
            fd < 0
            or call(
                ctypes.c_long(_LANDLOCK_ADD_RULE),
                fd,
                _LANDLOCK_RULE_NET_PORT,
                ctypes.byref(allow),
                0,
            )
            or libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
            or call(
                ctypes.c_long(_LANDLOCK_RESTRICT_SELF),
                fd,
                _LANDLOCK_RESTRICT_SELF_TSYNC,
            )
        ):
            raise CanaryProxyError("relay_kernel_port_scope_unavailable")
    finally:
        if fd is not None and fd >= 0:
            os.close(fd)


def restrict_relay_to_tls_port() -> None:
    """Apply the kernel port boundary to the relay before claiming its socket."""
    _restrict_tcp_connect_only(443)


@dataclass(frozen=True, slots=True)
class OpenAICanaryRelayBinding:
    """The OpenAI network scope published by the qualified Root launch owner."""

    activation_id: str
    boot_id: str
    release_manifest_sha256: str
    agent_namespace_cookie: int
    deadline_ns: int
    managed: bool = False
    worker_principal_id: str | None = None
    worker_mcs_pair: str | None = None
    teamlead_slot: ManagedTeamleadSlot | None = None
    upstream: RelayUpstream = RelayUpstream.OPENAI

    @property
    def slot_mcs_pair(self) -> str | None:
        if self.teamlead_slot is not None:
            return self.teamlead_slot.mcs_pair
        return self.worker_mcs_pair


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
        or type(binding.managed) is not bool
        or type(binding.upstream) is not RelayUpstream
        or (
            binding.upstream is RelayUpstream.GEMINI
            and (binding.worker_principal_id is None or binding.worker_mcs_pair is None)
        )
    ):
        raise CanaryProxyError("relay_binding_invalid")
    document = {
        "activation_id": binding.activation_id,
        "boot_id": binding.boot_id,
        "release_manifest_sha256": binding.release_manifest_sha256,
        "agent_namespace_cookie": binding.agent_namespace_cookie,
        "deadline_ns": binding.deadline_ns,
    }
    if binding.teamlead_slot is not None:
        slot = binding.teamlead_slot
        if (
            not binding.managed
            or type(slot) is not ManagedTeamleadSlot
            or binding.worker_mcs_pair is not None
            or binding.worker_principal_id is not None
        ):
            raise CanaryProxyError("relay_binding_invalid")
        document.update(
            schema_version=4, agent=slot.principal_id, profile=slot.profile_id,
            mcs_pair=slot.mcs_pair,
        )
    elif binding.worker_mcs_pair is None and binding.worker_principal_id is None:
        document.update(schema_version=2 if binding.managed else 1, agent="v1", profile="GPT1")
    else:
        if (
            not binding.managed
            or type(binding.worker_principal_id) is not str
            or _WORKER.fullmatch(binding.worker_principal_id) is None
            or type(binding.worker_mcs_pair) is not str
        ):
            raise CanaryProxyError("relay_binding_invalid")
        try:
            worker_openai_relay_unit_names(binding.worker_mcs_pair)
        except ValueError:
            raise CanaryProxyError("relay_binding_invalid") from None
        document.update(
            schema_version=5 if binding.upstream is RelayUpstream.GEMINI else 3,
            agent=binding.worker_principal_id, mcs_pair=binding.worker_mcs_pair,
        )
        if binding.upstream is RelayUpstream.GEMINI:
            document["upstream"] = binding.upstream.value
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


@contextmanager
def _open(path: str, flags: int, parent: int | None = None) -> Iterator[int]:
    descriptor = None
    try:
        descriptor = os.open(path, flags, dir_fd=parent)
        yield descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _require_root_directory(fd: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise CanaryProxyError("relay_credential_unavailable")


def _read_systemd_binding(*, unit: str = _UNIT, name: str = _CREDENTIAL) -> bytes:
    if os.environ.get("CREDENTIALS_DIRECTORY") != f"/run/credentials/{unit}":
        raise CanaryProxyError("relay_credential_unavailable")
    with (
        _open("/", _DIRECTORY_FLAGS) as root,
        _open("run", _DIRECTORY_FLAGS, root) as run,
        _open("credentials", _DIRECTORY_FLAGS, run) as credentials,
    ):
        for parent in (root, run, credentials):
            _require_root_directory(parent)
        allowed_uids = {0, os.geteuid()}
        with _open(unit, _DIRECTORY_FLAGS, credentials) as directory:
            if (
                os.fstat(directory).st_uid not in allowed_uids
                or not os.fstatvfs(directory).f_flag & os.ST_RDONLY
            ):
                raise CanaryProxyError("relay_credential_unavailable")
            with _open(name, _FILE_FLAGS, directory) as fd:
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
                raw = os.pread(fd, _LIMIT + 1, 0)
                if len(raw) != info.st_size:
                    raise CanaryProxyError("relay_credential_unavailable")
                return raw


def _decode_binding(
    raw: bytes, release_sha256: str, *, worker_mcs_pair: str | None = None,
) -> OpenAICanaryRelayBinding:
    try:
        document = json.loads(raw.decode("ascii"))
        schema = document["schema_version"]
        binding = OpenAICanaryRelayBinding(
            activation_id=document["activation_id"],
            boot_id=document["boot_id"],
            release_manifest_sha256=document["release_manifest_sha256"],
            agent_namespace_cookie=document["agent_namespace_cookie"],
            deadline_ns=document["deadline_ns"],
            managed=schema in (2, 3, 4, 5),
            worker_principal_id=document["agent"] if schema in (3, 5) else None,
            worker_mcs_pair=document["mcs_pair"] if schema in (3, 5) else None,
            teamlead_slot=(
                ManagedTeamleadSlot(document["agent"], document["profile"], document["mcs_pair"])
                if schema == 4 else None
            ),
            upstream=RelayUpstream.GEMINI if schema == 5 else RelayUpstream.OPENAI,
        )
        if raw != encode_openai_canary_relay_binding(binding):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise CanaryProxyError("relay_binding_invalid") from None
    if (
        binding.boot_id + "\n" != _BOOT_ID_PATH.read_text(encoding="ascii")
        or binding.release_manifest_sha256 != release_sha256
        or binding.slot_mcs_pair != worker_mcs_pair
        or binding.deadline_ns <= monotonic_ns()
    ):
        raise CanaryProxyError("relay_binding_out_of_scope")
    return binding


def _manager_status(name: str, value: str) -> bytes:
    invocation = os.environ.get("INVOCATION_ID", "")
    if _INVOCATION_ID.fullmatch(invocation) is None or invocation == "0" * 32:
        raise CanaryProxyError("relay_invocation_unavailable")
    return f"STATUS={name}={invocation}:{value}".encode("ascii")


def _notify_manager(payload: bytes) -> None:
    notify = ctypes.CDLL("libsystemd.so.0").sd_notify
    notify.argtypes = (ctypes.c_int, ctypes.c_char_p)
    notify.restype = ctypes.c_int
    if notify(1, payload) <= 0:
        raise CanaryProxyError("relay_readiness_unavailable")


def _notify_ready() -> None:
    _notify_manager(b"READY=1")


def report_namespace_cookie() -> int:
    """Report the kernel cookie in the separately joined Boot witness unit."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as witness:
        cookie = _socket_network_namespace_cookie(witness)
    if not 1 <= cookie < 2**64:
        raise CanaryProxyError("relay_namespace_unavailable")
    # PID1 tracks the main ExecStart process of the fixed NotifyAccess=main unit.
    _notify_manager(_manager_status("HIVE_V1_AGENT_NAMESPACE", str(cookie)))
    return 0


@contextmanager
def _stop_signal(signum: signal.Signals, handler) -> Iterator[None]:
    previous = signal.signal(signum, handler)
    try:
        yield
    finally:
        signal.signal(signum, previous)


def main(release_sha256: str, *, worker_mcs_pair: str | None = None) -> int:
    """Enter only through the installed wrapper with its verified release."""
    cancelled = Event()
    stop_requested = False

    def stop(_signal: int, _frame: object) -> None:
        # A Python signal may interrupt the main thread while it holds the
        # cancellation event's lock. Only latch here and let the owner cancel.
        nonlocal stop_requested
        stop_requested = True

    def stopping() -> bool:
        return stop_requested

    try:
        with _stop_signal(signal.SIGTERM, stop), _stop_signal(signal.SIGINT, stop):
            raw = (
                _read_systemd_binding() if worker_mcs_pair is None
                else _read_systemd_binding(unit=worker_openai_relay_unit_names(worker_mcs_pair)[2])
            )
            binding = _decode_binding(
                raw, release_sha256, worker_mcs_pair=worker_mcs_pair,
            )
            restrict_relay_to_tls_port()
            serve_activated_openai_canary_attempt(
                expected_agent_namespace_cookie=binding.agent_namespace_cookie,
                deadline_ns=(
                    None if binding.managed and binding.upstream is RelayUpstream.OPENAI
                    else binding.deadline_ns
                ),
                cancelled=cancelled,
                ready=_notify_ready,
                stopping=stopping,
                upstream=binding.upstream,
            )
        return 0
    except (OSError, RuntimeError, ValueError):
        role = "v1" if worker_mcs_pair is None else "Worker"
        sys.stderr.write(f"the-hive {role} OpenAI relay unavailable\n")
        return 78
