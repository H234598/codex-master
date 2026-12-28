"""Injected, FD-pinned agent launch preparation."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
import platform
import re
import stat
import struct
from typing import Protocol

from the_hive.codex_usage_credential_authority import (
    MAX_AUTH_BYTES,
    _has_v1_gpt1_auth_context,
)
from the_hive.fleet_home_broker_client import (
    AgentStartExpectation,
    AttestedAgentStart,
    AttestedHome,
    _validate_agent_start_expectation,
)
from the_hive.fleet_home_broker_identity import BrokerIdentity
from the_hive.fleet_home_broker_linux import FdStat
from the_hive.fleet_home_broker_protocol import (
    AgentStartEnvelope,
    BindingExpectation,
    BrokerReply,
    BrokerResultCode,
    CANONICAL_AGENT_HOME,
    ChpbMessageKind,
    DirectoryIdentity,
    HomeAttestation,
    PrincipalBinding,
    TransactionBinding,
    TransactionStatus,
    agent_start_home_path_for_mcs,
    AgentStartExecutablePin,
    validate_agent_start_codex_selection,
    validate_chpb_message,
    validate_principal_binding,
    validate_transaction_binding,
)


class LauncherError(ValueError):
    """Raised when an agent launch plan cannot be attested."""


@dataclass(frozen=True, slots=True)
class ExecutablePin:
    path: str
    fingerprint: str


@dataclass(frozen=True, slots=True)
class AgentLaunchPlan:
    executable: ExecutablePin
    environment: tuple[tuple[str, str], ...]
    home_fd: int


class LauncherOperations(Protocol):
    def open_agent_parent(self) -> int: ...

    def openat2(
        self, parent_fd: int, child_name: str, flags: int, resolve: int
    ) -> int: ...

    def fstat(self, fd: int) -> FdStat: ...

    def close(self, fd: int) -> None: ...

    def executable_fingerprint(self, path: str) -> str: ...


_OPENAT2_FLAGS = 0o10000000 | 0o200000 | 0o400000 | 0o2000000
_OPENAT2_RESOLVE = 0x08 | 0x04 | 0x02
_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


def _fail(message: str) -> None:
    raise LauncherError(message)


def _validate_expected(
    expected_principal: PrincipalBinding,
    expected: BindingExpectation,
    identity: BrokerIdentity,
) -> None:
    if type(expected_principal) is not PrincipalBinding:
        _fail("expected principal has wrong type")
    try:
        validate_principal_binding(expected_principal)
    except Exception as exc:
        raise LauncherError("expected principal is invalid") from exc

    if type(expected) is not BindingExpectation:
        _fail("binding expectation has wrong type")
    if type(identity) is not BrokerIdentity:
        _fail("broker identity has wrong type")
    if (
        type(expected.agent_id) is not str
        or type(expected.manifest_generation) is not int
        or type(expected.unit_generation) is not int
        or type(expected.policy_generation) is not int
        or type(expected.projection_digest) is not str
        or type(expected.fencing_epoch) is not int
        or expected.projection_digest != expected.projection_digest.lower()
        or _SHA256.fullmatch(expected.projection_digest) is None
        or expected.agent_id != expected_principal.agent_id
        or expected.manifest_generation != expected_principal.manifest_generation
        or expected.unit_generation != expected_principal.unit_generation
        or expected.policy_generation <= 0
        or expected.fencing_epoch != expected_principal.fencing_epoch
    ):
        _fail("binding expectation drifted")
    if (
        identity.agent_id != expected.agent_id
        or identity.manifest_generation != expected.manifest_generation
        or identity.mcs_pair != expected_principal.mcs_pair
        or identity.policy_generation != expected.policy_generation
        or identity.projection_digest != expected.projection_digest
        or identity.fencing_epoch != expected.fencing_epoch
    ):
        _fail("broker identity drifted")


def _validate_home(
    home: AttestedHome,
    expected_principal: PrincipalBinding,
    expected: BindingExpectation,
) -> None:
    if type(home) is not AttestedHome:
        _fail("attested home has wrong type")
    if type(home.fd) is not int or home.fd < 0:
        _fail("attested home fd is invalid")
    if type(home.reply) is not BrokerReply:
        _fail("attested home reply has wrong type")
    try:
        validate_chpb_message(home.reply)
    except Exception as exc:
        raise LauncherError("broker reply is invalid") from exc
    if (
        home.reply.kind is not ChpbMessageKind.REPLY
        or home.reply.result is not BrokerResultCode.OK
    ):
        _fail("attested home reply is not successful")
    if type(home.attestation) is not HomeAttestation:
        _fail("attestation has wrong type")
    if home.reply.attestation != home.attestation:
        _fail("reply and attestation differ")
    if type(home.reply.transaction) is not TransactionStatus:
        _fail("attested home transaction has wrong type")

    attestation = home.attestation
    binding = attestation.binding
    if type(binding) is not TransactionBinding:
        _fail("attestation binding has wrong type")
    if type(attestation.directory) is not DirectoryIdentity:
        _fail("attestation directory has wrong type")
    try:
        validate_transaction_binding(binding)
    except Exception as exc:
        raise LauncherError("attestation binding is invalid") from exc
    if home.reply.transaction.binding != binding:
        _fail("reply transaction and attestation differ")
    if attestation.canonical_path != CANONICAL_AGENT_HOME:
        _fail("home path is not canonical")
    if binding.principal != expected_principal:
        _fail("home principal drifted")
    if (
        binding.policy.policy_generation != expected.policy_generation
        or binding.policy.projection_digest != expected.projection_digest
    ):
        _fail("home policy drifted")
    if attestation.mcs_pair != expected_principal.mcs_pair:
        _fail("home MCS binding drifted")


def _validate_executable(executable: ExecutablePin, identity: BrokerIdentity) -> None:
    if type(executable) is not ExecutablePin:
        _fail("executable pin has wrong type")
    if (
        type(executable.path) is not str
        or not executable.path.startswith("/")
        or executable.path != executable.path.strip()
        or "//" in executable.path
        or executable.path.endswith("/")
        or "\x00" in executable.path
        or "\\" in executable.path
    ):
        _fail("executable path is not canonical")
    path_parts = executable.path.split("/")
    if (
        not path_parts
        or any(part in {"", ".", ".."} for part in path_parts[1:])
        or tuple(path_parts[-3:-1]) == ("self", "fd")
    ):
        _fail("executable path is not canonical")
    if (
        type(executable.fingerprint) is not str
        or _SHA256.fullmatch(executable.fingerprint) is None
        or executable.fingerprint != executable.fingerprint.lower()
        or executable.fingerprint != identity.executable_fingerprint
    ):
        _fail("executable fingerprint drifted")


def _copy_environment(environment: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    if not isinstance(environment, Mapping):
        _fail("environment has wrong type")
    try:
        copied = dict(environment)
    except Exception as exc:
        raise LauncherError("environment cannot be copied") from exc
    if any(
        type(key) is not str or type(value) is not str for key, value in copied.items()
    ):
        _fail("environment contains non-text values")
    copied["CODEX_HOME"] = CANONICAL_AGENT_HOME
    copied["HOME"] = CANONICAL_AGENT_HOME
    copied["GEMINI_CLI_HOME"] = CANONICAL_AGENT_HOME
    return tuple(sorted(copied.items()))


def _validate_operations(operations: LauncherOperations) -> None:
    required = (
        "open_agent_parent",
        "openat2",
        "fstat",
        "close",
        "executable_fingerprint",
    )
    if any(not callable(getattr(operations, name, None)) for name in required):
        _fail("launcher operations are incomplete")


def _same_stat(observed: FdStat, expected: object) -> bool:
    return (
        type(observed) is FdStat
        and observed.dev == expected.dev
        and observed.ino == expected.ino
        and observed.mode == expected.mode
    )


def _close_fds(
    operations: LauncherOperations, fds: tuple[int, ...]
) -> BaseException | None:
    first_error = None
    for fd in fds:
        try:
            operations.close(fd)
        except Exception as exc:
            if first_error is None:
                first_error = exc
    return first_error


def prepare_agent_launch(
    home: AttestedHome,
    expected_principal: PrincipalBinding,
    expected: BindingExpectation,
    identity: BrokerIdentity,
    executable: ExecutablePin,
    environment: Mapping[str, str],
    operations: LauncherOperations,
) -> AgentLaunchPlan:
    """Validate injected state and return a launch plan without starting anything."""

    scm_fd = (
        home.fd
        if type(home) is AttestedHome and type(home.fd) is int and home.fd >= 0
        else None
    )
    parent_fd = None
    path_fd = None
    failure = None
    plan = None
    try:
        _validate_operations(operations)
        _validate_expected(expected_principal, expected, identity)
        _validate_home(home, expected_principal, expected)
        _validate_executable(executable, identity)
        copied_environment = _copy_environment(environment)

        parent_fd = operations.open_agent_parent()
        if type(parent_fd) is not int or parent_fd < 0:
            _fail("agent parent fd is invalid")
        path_fd = operations.openat2(
            parent_fd,
            "home",
            _OPENAT2_FLAGS,
            _OPENAT2_RESOLVE,
        )
        if type(path_fd) is not int or path_fd < 0:
            _fail("home path fd is invalid")

        scm_stat = operations.fstat(home.fd)
        path_stat = operations.fstat(path_fd)
        expected_directory = home.attestation.directory
        if not _same_stat(scm_stat, expected_directory):
            _fail("SCM home fd identity drifted")
        if not _same_stat(path_stat, expected_directory):
            _fail("path home fd identity drifted")

        observed_fingerprint = operations.executable_fingerprint(executable.path)
        if observed_fingerprint != executable.fingerprint:
            _fail("observed executable fingerprint drifted")

        plan = AgentLaunchPlan(executable, copied_environment, path_fd)
    except LauncherError as exc:
        failure = exc
    except Exception as exc:
        failure = LauncherError("launch attestation failed")
        failure.__cause__ = exc

    cleanup = []
    if scm_fd is not None:
        cleanup.append(scm_fd)
    if failure is not None and path_fd is not None:
        cleanup.append(path_fd)
    if parent_fd is not None:
        cleanup.append(parent_fd)
    close_error = _close_fds(operations, tuple(cleanup))
    if close_error is not None:
        if path_fd is not None and failure is None:
            _close_fds(operations, (path_fd,))
        raise LauncherError("fd close failed") from close_error
    if failure is not None:
        raise failure
    return plan


@dataclass(frozen=True, slots=True, repr=False)
class _AgentStartLocalPins:
    """Independent ownership, package mode and staged credential pins."""

    uid: int
    gid: int
    executable_mode: int
    staged_auth_sha256: str | None = None

    def __repr__(self) -> str:
        return "<AgentStartLocalPins redacted>"


@dataclass(frozen=True, slots=True, repr=False)
class _AgentStartLaunchPlan:
    """Use these descriptors only inside their preparation context."""

    executable_fd: int
    home_fd: int
    argv: tuple[str, ...]
    environment: tuple[tuple[str, str], ...]

    def __repr__(self) -> str:
        return "<AgentStartLaunchPlan redacted>"


_ELF64 = struct.Struct("<16sHHIQQQIHHHHHH")
_ELF64_SEGMENT = struct.Struct("<IIQQQQQQ")
_ELF_MACHINE = {"x86_64": 62, "aarch64": 183}
_PROGRAM_READ_SIZE = 1024 * 1024


def _validate_v2_launch_inputs(
    expected: AgentStartExpectation,
    attested: AttestedAgentStart,
    pins: _AgentStartLocalPins,
) -> AgentStartEnvelope:
    _validate_agent_start_expectation(expected)
    if (
        type(attested) is not AttestedAgentStart
        or type(attested.fd) is not int
        or attested.fd < 0
        or type(attested.envelope) is not AgentStartEnvelope
    ):
        _fail("agent start attestation is invalid")
    envelope = attested.envelope
    validate_chpb_message(envelope)
    principal = envelope.principal
    observed = AgentStartExpectation(
        envelope.release,
        envelope.unit_name,
        principal.mcs_pair,
        principal.invocation_id,
        principal.cgroup_dev,
        principal.cgroup_ino,
        envelope.executable,
        envelope.home_preparation.directory,
        principal_id=principal.agent_id if expected.principal_id is not None else None,
        gemini_selection=envelope.gemini_selection,
    )
    if observed != expected:
        _fail("agent start launch binding drifted")
    if (
        type(pins) is not _AgentStartLocalPins
        or any(
            type(value) is not int or not 1 <= value < 2**32 - 1
            for value in (pins.uid, pins.gid)
        )
        or type(pins.executable_mode) is not int
        or not 0 <= pins.executable_mode <= 0o777
        or pins.executable_mode & 0o022
        or not pins.executable_mode & 0o001
    ):
        _fail("agent start local pins are invalid")
    if (
        os.getuid() != pins.uid
        or os.geteuid() != pins.uid
        or os.getgid() != pins.gid
        or os.getegid() != pins.gid
    ):
        _fail("agent start DynamicUser identity drifted")
    return envelope


@contextmanager
def _lease_v2_fd(
    path: str, flags: int, reserved: set[int], *, parent_fd: int | None = None
) -> Iterator[int]:
    fd = None
    owned = False
    failure = None
    try:
        fd = os.open(path, flags, dir_fd=parent_fd)
        if type(fd) is not int or fd < 0 or fd in reserved:
            _fail("agent start opened descriptor is invalid")
        owned = True
        reserved.add(fd)
        if os.get_inheritable(fd):
            _fail("agent start opened descriptor is inheritable")
        yield fd
    except BaseException as exc:
        failure = exc
        raise
    finally:
        if type(fd) is int and fd >= 0 and (owned or fd not in reserved):
            try:
                reserved.discard(fd)
            finally:
                try:
                    os.close(fd)
                except BaseException:
                    if failure is None:
                        raise
                    BaseException.add_note(
                        failure, "agent start descriptor cleanup failed"
                    )


def _require_v2_program_parent(fd: int) -> None:
    observed = os.fstat(fd)
    if (
        not stat.S_ISDIR(observed.st_mode)
        or (observed.st_uid, observed.st_gid) != (0, 0)
        or observed.st_mode & 0o022
    ):
        _fail("agent start executable parent is untrusted")


@contextmanager
def _lease_v2_path(path: str, reserved: set[int], *, program: bool) -> Iterator[int]:
    base_flags = os.O_CLOEXEC | os.O_NOFOLLOW
    directory_flags = base_flags | os.O_PATH | os.O_DIRECTORY
    parts = path.split("/")[1:]
    with ExitStack() as parents:
        parent_fd = parents.enter_context(_lease_v2_fd("/", directory_flags, reserved))
        for part in parts[:-1]:
            if program:
                _require_v2_program_parent(parent_fd)
            parent_fd = parents.enter_context(
                _lease_v2_fd(part, directory_flags, reserved, parent_fd=parent_fd)
            )
        if program:
            _require_v2_program_parent(parent_fd)
            flags = base_flags | os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
        else:
            flags = directory_flags
        with _lease_v2_fd(parts[-1], flags, reserved, parent_fd=parent_fd) as fd:
            parents.close()
            yield fd


def _check_v2_home(
    scm_fd: int, path_fd: int, expected: DirectoryIdentity, pins: _AgentStartLocalPins
) -> None:
    scm = os.fstat(scm_fd)
    local = os.fstat(path_fd)
    if (
        os.get_inheritable(scm_fd)
        or DirectoryIdentity(scm.st_dev, scm.st_ino, scm.st_mode) != expected
    ):
        _fail("agent start SCM Home identity drifted")
    if DirectoryIdentity(local.st_dev, local.st_ino, local.st_mode) != expected or (
        local.st_uid,
        local.st_gid,
    ) != (pins.uid, pins.gid):
        _fail("agent start projected Home identity drifted")


def _program_stat(observed: os.stat_result) -> tuple[int, ...]:
    return (
        observed.st_dev,
        observed.st_ino,
        observed.st_mode,
        observed.st_uid,
        observed.st_gid,
        observed.st_size,
        observed.st_mtime_ns,
        observed.st_ctime_ns,
        observed.st_nlink,
    )


def _check_v2_staged_auth(
    home_fd: int, pins: _AgentStartLocalPins, mcs_pair: str
) -> None:
    _check_v2_staged_auth_file(
        home_fd, pins.staged_auth_sha256, mcs_pair, owner=(pins.uid, pins.gid)
    )


def _check_v2_staged_auth_file(
    home_fd: int, digest: str | None, mcs_pair: str, *, owner: tuple[int, int]
) -> None:
    if type(digest) is not str or _SHA256.fullmatch(digest) is None:
        _fail("agent start staged auth pin is invalid")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    candidate = os.open("auth.json", flags, dir_fd=home_fd)
    try:
        status = os.fstat(candidate)
        if (
            status.st_mode != (stat.S_IFREG | 0o400)
            or (status.st_uid, status.st_gid) != owner
            or status.st_nlink != 1
            or not 1 <= status.st_size <= MAX_AUTH_BYTES
            or not _has_v1_gpt1_auth_context(candidate, mcs_pair)
        ):
            _fail("agent start staged auth is untrusted")
        data = os.pread(candidate, MAX_AUTH_BYTES + 1, 0)
        identity = _program_stat(status)
        if (
            len(data) != status.st_size
            or sha256(data).hexdigest() != digest
            or _program_stat(os.fstat(candidate)) != identity
        ):
            _fail("agent start staged auth pin drifted")
        current = os.open("auth.json", flags, dir_fd=home_fd)
        try:
            if _program_stat(os.fstat(current)) != identity:
                _fail("agent start staged auth pin drifted")
        finally:
            os.close(current)
    finally:
        os.close(candidate)


def _check_v2_python_interpreter(observed: os.stat_result, installed: os.stat_result) -> None:
    """Verify the running interpreter of the release launcher against its system shebang."""
    if (
        (observed.st_dev, observed.st_ino) != (installed.st_dev, installed.st_ino)
        or not stat.S_ISREG(installed.st_mode)
        or (installed.st_uid, installed.st_gid) != (0, 0)
        or stat.S_IMODE(installed.st_mode) not in (0o555, 0o755)
        or installed.st_nlink < 1
    ):
        _fail("agent start interpreter identity drifted")


def _check_v2_program(fd: int, executable: AgentStartExecutablePin, mode: int) -> None:
    before = os.fstat(fd)
    if (
        not stat.S_ISREG(before.st_mode)
        or (before.st_uid, before.st_gid) != (0, 0)
        or stat.S_IMODE(before.st_mode) != mode
        or before.st_nlink < 1
    ):
        _fail("agent start executable file is untrusted")
    header = os.pread(fd, _ELF64.size, 0)
    if len(header) != _ELF64.size:
        _fail("agent start executable is not a native ELF program")
    ident, kind, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum, *_ = (
        _ELF64.unpack(header)
    )
    if (
        ident[:7] != b"\x7fELF\x02\x01\x01"
        or kind not in (2, 3)
        or machine != _ELF_MACHINE.get(platform.machine())
        or version != 1
        or entry == 0
        or ehsize != _ELF64.size
        or phentsize != _ELF64_SEGMENT.size
        or not 1 <= phnum < 65535
        or phoff < _ELF64.size
        or phoff + phentsize * phnum > before.st_size
    ):
        _fail("agent start executable is not a native ELF program")

    segments = os.pread(fd, phentsize * phnum, phoff)
    if len(segments) != phentsize * phnum or not any(
        kind == 1
        and flags & 1
        and address <= entry < address + filesz
        and filesz <= memsz
        and offset + filesz <= before.st_size
        for kind, flags, offset, address, _, filesz, memsz, _ in _ELF64_SEGMENT.iter_unpack(
            segments
        )
    ):
        _fail("agent start executable has no native entry segment")

    digest = sha256(header)
    for offset in range(len(header), before.st_size, _PROGRAM_READ_SIZE):
        size = min(_PROGRAM_READ_SIZE, before.st_size - offset)
        data = os.pread(fd, size, offset)
        if len(data) != size:
            _fail("agent start executable changed during verification")
        digest.update(data)
    if (
        _program_stat(os.fstat(fd)) != _program_stat(before)
        or digest.hexdigest() != executable.fingerprint
    ):
        _fail("agent start executable pin drifted")


@contextmanager
def _prepare_agent_start_launch(
    expected: AgentStartExpectation,
    attested: AttestedAgentStart,
    *,
    pins: _AgentStartLocalPins,
) -> Iterator[_AgentStartLaunchPlan]:
    """Prepare a fixed V2 launch from verified local pins and the live reply lease.

    The caller retains the authenticated reply lease through this context.
    The installation and PID 1 evidence owners supply the independent pins.
    """
    entered = False
    try:
        envelope = _validate_v2_launch_inputs(expected, attested, pins)
        reserved = {attested.fd}
        home_path = agent_start_home_path_for_mcs(expected.mcs_pair)
        with _lease_v2_path(home_path, reserved, program=False) as home_fd:
            _check_v2_home(attested.fd, home_fd, expected.home_directory, pins)
            with _lease_v2_path(
                expected.executable.path, reserved, program=True
            ) as executable_fd:
                _check_v2_program(
                    executable_fd, expected.executable, pins.executable_mode
                )
                _check_v2_home(attested.fd, home_fd, expected.home_directory, pins)
                selection = validate_agent_start_codex_selection(
                    envelope.codex_selection, principal_id=envelope.principal.agent_id,
                )
                # The confined agent domain supports direct MCP tools without a JIT.
                argv = (
                    expected.executable.path,
                    "--no-daemon",
                    "-c",
                    f'model="{selection.model}"',
                    "-c",
                    f'model_reasoning_effort="{selection.reasoning}"',
                    "-c",
                    'cli_auth_credentials_store="file"',
                    "-c",
                    'features.code_mode={enabled=false,'
                    'direct_only_tool_namespaces=["functions","mcp__the_hive_worker_order"]}',
                    "-c",
                    "features.code_mode_only=false",
                    "app-server",
                    "--listen",
                    "stdio://",
                )
                plan = _AgentStartLaunchPlan(
                    executable_fd,
                    home_fd,
                    argv,
                    (*envelope.environment.values, ("PATH", "/usr/bin:/bin")),
                )
                entered = True
                yield plan
    except Exception as exc:
        if entered:
            raise
        if isinstance(exc, LauncherError):
            raise exc from None
        raise LauncherError("agent start launch attestation failed") from None


__all__ = [
    "AgentLaunchPlan",
    "ExecutablePin",
    "LauncherError",
    "LauncherOperations",
    "prepare_agent_launch",
]
