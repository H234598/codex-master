"""Boot-owner observations and the temporary credential for the v1 relay."""

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
import stat
import subprocess
from time import monotonic_ns

from the_hive import fleet_home_broker_install_journal_v2 as activation_journal
from the_hive.dynamic_teamlead_gateway_mcp import (
    GatewayMCPBinding,
    encode_gateway_mcp_binding,
)
from the_hive.dynamic_teamlead_gateway_service import (
    GatewayBootBinding,
    encode_gateway_boot_binding,
)
from the_hive.fleet_agent_launch_service_v2 import (
    AgentLauncherPreparationV2,
    encode_agent_launcher_preparation,
)
from the_hive.fleet_agent_stdio_v2 import _require_directory
from the_hive.fleet_control_release_v2 import encode_control_release_v2
from the_hive.fleet_home_broker_install_stage_v2 import _ControlReleaseHostAssetPin
from the_hive.fleet_home_broker_protocol import DirectoryIdentity
from the_hive.fleet_home_broker_system import DIRECTORY_PATH
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_openai_canary_proxy import CanaryProxyError
from the_hive.fleet_openai_canary_relay_service import (
    OpenAICanaryRelayBinding,
    _BOOT_ID,
    _BOOT_ID_PATH,
    encode_openai_canary_relay_binding,
)

_NAMESPACE_UNIT = "the-hive-v1-openai-namespace.service"
_SOCKET_UNIT = "the-hive-v1-openai-relay.socket"
_RELAY_UNIT = "the-hive-v1-openai-relay.service"
_CREDENTIAL_SOURCE = "v1-openai-relay.json"
_AGENT_CREDENTIAL_SOURCE = "v1-agent-start.json"
_GATEWAY_CREDENTIAL_SOURCE = "v1-control-gateway.json"
_GATEWAY_CLIENT_SOURCE = "v1-control-client.json"
_CREDENTIAL_SOURCE_TYPES = {
    _CREDENTIAL_SOURCE: "the_hive_v1_openai_binding_source_t",
    _AGENT_CREDENTIAL_SOURCE: "the_hive_v1_agent_binding_source_t",
    _GATEWAY_CREDENTIAL_SOURCE: "the_hive_control_gateway_binding_source_t",
    _GATEWAY_CLIENT_SOURCE: "the_hive_control_gateway_client_t",
}
_GATEWAY_UNIT = "the-hive-control-gateway.service"
_GATEWAY_SOCKET_UNIT = "the-hive-control-gateway.socket"
_FEDORA_SERVICE_DROP_IN = "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MESSAGE = re.compile(r"HIVE_V1_AGENT_NAMESPACE=([1-9][0-9]{0,19})", re.ASCII)
_GATEWAY_MESSAGE = re.compile(
    r"HIVE_CONTROL2_GATEWAY=(:[0-9]{1,16}\.[0-9]{1,16})", re.ASCII
)
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_OUTPUT_LIMIT = 8192
_UNIT_PROPERTIES = (
    "Id",
    "LoadState",
    "ActiveState",
    "SubState",
    "InvocationID",
    "FragmentPath",
    "DropInPaths",
    "Job",
)


@dataclass(frozen=True, slots=True)
class OpenAICanaryInstalledUnit:
    """The install owner's independently qualified PID1 unit-file view."""

    name: str
    fragment: str
    drop_ins: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _BootUnitState:
    active: str
    substate: str
    invocation: str
    job_present: bool


def _boot_command(deadline_ns: int, arguments: tuple[str, ...]) -> bytes:
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise CanaryProxyError("relay_boot_systemd_expired")
    try:
        result = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
            close_fds=True,
            check=True,
            timeout=remaining / 10**9,
        )
    except (OSError, subprocess.SubprocessError):
        raise CanaryProxyError("relay_boot_systemd_unavailable") from None
    if len(result.stdout) > _OUTPUT_LIMIT or deadline_ns <= monotonic_ns():
        raise CanaryProxyError("relay_boot_systemd_unavailable")
    return result.stdout


def _systemctl(deadline_ns: int, *arguments: str) -> bytes:
    return _boot_command(
        deadline_ns,
        (
            "/usr/bin/systemctl",
            "--system",
            "--no-pager",
            "--no-ask-password",
            *arguments,
        ),
    )


def _unit_state(unit: OpenAICanaryInstalledUnit, deadline_ns: int) -> _BootUnitState:
    properties = "--property=" + ",".join(_UNIT_PROPERTIES)
    raw = _systemctl(deadline_ns, "show", properties, "--", unit.name)
    try:
        fields = {}
        for line in raw.decode("ascii").splitlines():
            name, value = line.split("=", 1)
            if name in fields:
                raise ValueError
            fields[name] = value
        if (
            set(fields) != set(_UNIT_PROPERTIES)
            or fields["Id"] != unit.name
            or fields["LoadState"] != "loaded"
            or fields["FragmentPath"] != unit.fragment
            or tuple(fields["DropInPaths"].split()) != unit.drop_ins
        ):
            raise ValueError
        active, substate, invocation = (
            fields["ActiveState"],
            fields["SubState"],
            fields["InvocationID"],
        )
        if invocation and _INVOCATION_ID.fullmatch(invocation) is None:
            raise ValueError
        return _BootUnitState(active, substate, invocation, bool(fields["Job"]))
    except ValueError:
        raise CanaryProxyError("relay_boot_unit_unverified") from None


def qualify_openai_canary_boot_units(
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None = None,
    deadline_ns: int,
) -> tuple[OpenAICanaryInstalledUnit, ...]:
    """Bind the attested relay files to the manager's three inactive units."""
    return _qualify_boot_units(
        (_SOCKET_UNIT, _NAMESPACE_UNIT, _RELAY_UNIT),
        installed_assets,
        service_drop_in=service_drop_in,
        deadline_ns=deadline_ns,
    )


def qualify_v1_gateway_boot_units(
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None = None,
    deadline_ns: int,
) -> tuple[OpenAICanaryInstalledUnit, ...]:
    """Bind the approved Gateway and its socket to the manager's idle units."""
    return _qualify_boot_units(
        (_GATEWAY_SOCKET_UNIT, _GATEWAY_UNIT),
        installed_assets,
        service_drop_in=service_drop_in,
        deadline_ns=deadline_ns,
    )


def _qualify_boot_units(
    names: tuple[str, ...],
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None,
    deadline_ns: int,
) -> tuple[OpenAICanaryInstalledUnit, ...]:
    if (
        os.geteuid() != 0
        or type(installed_assets) is not tuple
        or any(
            type(asset) is not _ControlReleaseHostAssetPin for asset in installed_assets
        )
    ):
        raise CanaryProxyError("relay_boot_unit_unverified")
    drop_ins = ()
    if service_drop_in is not None:
        if (
            type(service_drop_in) is not _ControlReleaseHostAssetPin
            or service_drop_in.target != _FEDORA_SERVICE_DROP_IN
            or service_drop_in.mode != 0o644
            or type(service_drop_in.sha256) is not str
            or _SHA256.fullmatch(service_drop_in.sha256) is None
        ):
            raise CanaryProxyError("relay_boot_unit_unverified")
        drop_ins = (service_drop_in.target,)
    units = tuple(
        OpenAICanaryInstalledUnit(
            name,
            f"/usr/lib/systemd/system/{name}",
            drop_ins if name.endswith(".service") else (),
        )
        for name in names
    )
    expected = frozenset(unit.fragment for unit in units)
    retained = tuple(asset for asset in installed_assets if asset.target in expected)
    if (
        len(retained) != len(expected)
        or frozenset(asset.target for asset in retained) != expected
        or any(asset.mode != 0o644 for asset in retained)
    ):
        raise CanaryProxyError("relay_boot_unit_unverified")
    for unit in units:
        initial = _unit_state(unit, deadline_ns)
        if (initial.active, initial.substate) != (
            "inactive",
            "dead",
        ) or initial.job_present:
            raise CanaryProxyError("relay_boot_unit_not_inactive")
    return units


def _boot_stdout_message(
    output: bytes, unit: str, boot_id: str, invocation_id: str
) -> str:
    boot = boot_id.replace("-", "")
    try:
        (line,) = output.splitlines()
        fields = json.loads(line)
        message = fields["MESSAGE"]
        if (
            fields["_BOOT_ID"] != boot
            or fields["_SYSTEMD_INVOCATION_ID"] != invocation_id
            or fields["_SYSTEMD_UNIT"] != unit
            or fields["_TRANSPORT"] != "stdout"
            or type(message) is not str
        ):
            raise ValueError
        return message
    except (ValueError, KeyError, TypeError, RecursionError):
        raise CanaryProxyError("relay_boot_witness_invalid") from None


def _namespace_cookie(output: bytes, boot_id: str, invocation_id: str) -> int:
    message = _boot_stdout_message(output, _NAMESPACE_UNIT, boot_id, invocation_id)
    match = _MESSAGE.fullmatch(message)
    if match is None or int(match[1]) >= 2**64:
        raise CanaryProxyError("relay_boot_witness_invalid")
    return int(match[1])


def _read_boot_invocation_stdout(
    unit: str,
    *,
    boot_id: str,
    invocation_id: str,
    deadline_ns: int,
) -> bytes:
    if (
        os.geteuid() != 0
        or type(boot_id) is not str
        or _BOOT_ID.fullmatch(boot_id) is None
        or type(invocation_id) is not str
        or _INVOCATION_ID.fullmatch(invocation_id) is None
        or invocation_id == "0" * 32
        or type(deadline_ns) is not int
        or not 1 <= deadline_ns < 2**63
    ):
        raise CanaryProxyError("relay_boot_witness_invalid")
    remaining = deadline_ns - monotonic_ns()
    if remaining <= 0:
        raise CanaryProxyError("relay_boot_witness_expired")
    try:
        if _BOOT_ID_PATH.read_text(encoding="ascii") != boot_id + "\n":
            raise CanaryProxyError("relay_boot_witness_invalid")
        result = subprocess.run(
            (
                "/usr/bin/journalctl",
                "--system",
                "--quiet",
                "--no-pager",
                "--lines=2",
                "--output=json",
                "--output-fields=MESSAGE,_BOOT_ID,_SYSTEMD_INVOCATION_ID,_SYSTEMD_UNIT,_TRANSPORT",
                f"_BOOT_ID={boot_id.replace('-', '')}",
                f"_SYSTEMD_INVOCATION_ID={invocation_id}",
                f"_SYSTEMD_UNIT={unit}",
                "_TRANSPORT=stdout",
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
            close_fds=True,
            check=True,
            timeout=remaining / 10**9,
        )
    except (OSError, subprocess.SubprocessError):
        raise CanaryProxyError("relay_boot_witness_unavailable") from None
    if len(result.stdout) > _OUTPUT_LIMIT or deadline_ns <= monotonic_ns():
        raise CanaryProxyError("relay_boot_witness_unavailable")
    return result.stdout


def read_openai_canary_namespace_witness(
    *, boot_id: str, invocation_id: str, deadline_ns: int
) -> int:
    """Read the stdout record for precisely the PID1-attested Boot invocation."""
    output = _read_boot_invocation_stdout(
        _NAMESPACE_UNIT,
        boot_id=boot_id,
        invocation_id=invocation_id,
        deadline_ns=deadline_ns,
    )
    return _namespace_cookie(output, boot_id, invocation_id)


def read_v1_gateway_owner(*, boot_id: str, invocation_id: str, deadline_ns: int) -> str:
    """Recover the D-Bus name reported by the precise Gateway invocation."""
    try:
        output = _read_boot_invocation_stdout(
            _GATEWAY_UNIT,
            boot_id=boot_id,
            invocation_id=invocation_id,
            deadline_ns=deadline_ns,
        )
        message = _boot_stdout_message(output, _GATEWAY_UNIT, boot_id, invocation_id)
        match = _GATEWAY_MESSAGE.fullmatch(message)
        if match is None:
            raise ValueError
        return match[1]
    except ValueError:
        raise CanaryProxyError("gateway_boot_witness_invalid") from None


def _is_credential(parent: int, name: str, opened: os.stat_result) -> bool:
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino)


def _remove_credential(
    parent: int, staged: str, descriptor: int, source_name: str = _CREDENTIAL_SOURCE
) -> None:
    opened = os.fstat(descriptor)
    if opened.st_nlink != 1:
        raise CanaryProxyError("relay_boot_credential_changed")
    for name in (source_name, staged):
        if _is_credential(parent, name, opened):
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
            return
    raise CanaryProxyError("relay_boot_credential_changed")


def _label_boot_credential(descriptor: int, source_name: str) -> None:
    """Set the fixed SELinux role on the inode before making it visible."""
    try:
        kind = _CREDENTIAL_SOURCE_TYPES[source_name]
        context = f"system_u:object_r:{kind}:s0".encode("ascii")
        selinux = ctypes.CDLL("libselinux.so.1", use_errno=True)
        write_label = selinux.fsetfilecon
        write_label.argtypes = (ctypes.c_int, ctypes.c_char_p)
        write_label.restype = ctypes.c_int
        if write_label(descriptor, context) != 0:
            raise OSError
        actual = os.getxattr(descriptor, "security.selinux").rstrip(b"\0")
        if actual != context:
            raise OSError
    except (OSError, KeyError):
        raise CanaryProxyError("relay_boot_credential_label_unverified") from None


def lease_openai_canary_relay_credential(
    binding: OpenAICanaryRelayBinding, directory: DirectoryIdentity, group_id: int
) -> AbstractContextManager[None]:
    """Publish the Boot binding only until the authorized relay is ready.

    The existing Boot owner calls this after qualification, while it owns the
    activation scope and before starting the relay. Leaving the lease removes
    the source before the owner can start the agent. PID1 retains its read-only
    credential copy for that invocation.
    """
    return _lease_boot_credential(
        _CREDENTIAL_SOURCE,
        encode_openai_canary_relay_binding(binding),
        binding.activation_id,
        binding.deadline_ns,
        directory,
        group_id,
    )


def lease_v1_agent_launcher_credential(
    prepared: AgentLauncherPreparationV2, directory: DirectoryIdentity, group_id: int
) -> AbstractContextManager[None]:
    """Publish the v1 proof only while Root owns the initial systemd start."""
    return _lease_boot_credential(
        _AGENT_CREDENTIAL_SOURCE,
        encode_agent_launcher_preparation(prepared),
        prepared.activation_id,
        prepared.deadline_ns,
        directory,
        group_id,
    )


def lease_v1_gateway_credential(
    binding: GatewayBootBinding, directory: DirectoryIdentity, group_id: int
) -> AbstractContextManager[None]:
    """Keep the one Gateway credential source only until PID1 has loaded it."""
    return _lease_boot_credential(
        _GATEWAY_CREDENTIAL_SOURCE,
        encode_gateway_boot_binding(binding),
        binding.activation_id,
        binding.deadline_ns,
        directory,
        group_id,
    )


def lease_v1_gateway_client_binding(
    binding: GatewayMCPBinding,
    activation: activation_journal._V1ActivationBinding,
    directory: DirectoryIdentity,
    group_id: int,
) -> AbstractContextManager[None]:
    """Expose the current peer pin through the owner's private runtime directory."""
    if (
        type(activation) is not activation_journal._V1ActivationBinding
        or type(binding) is not GatewayMCPBinding
        or binding.boot_id != activation.boot_id
    ):
        raise CanaryProxyError("gateway_boot_client_binding_invalid")
    return _lease_boot_credential(
        _GATEWAY_CLIENT_SOURCE,
        encode_gateway_mcp_binding(binding),
        activation.activation_id,
        binding.deadline_ns,
        directory,
        group_id,
        mode=0o444,
    )


@contextmanager
def _lease_boot_credential(
    source_name: str,
    raw: bytes,
    activation_id: str,
    deadline_ns: int,
    directory: DirectoryIdentity,
    group_id: int,
    *,
    mode: int = 0o400,
) -> Iterator[None]:
    if (
        os.geteuid() != 0
        or type(directory) is not DirectoryIdentity
        or type(group_id) is not int
        or group_id <= 0
        or deadline_ns <= monotonic_ns()
    ):
        raise CanaryProxyError("relay_boot_credential_unavailable")
    staged = f".{source_name}.{activation_id}.prepare"
    parent = descriptor = None
    try:
        parent = os.open(
            DIRECTORY_PATH, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        _require_directory(DIRECTORY_PATH, parent, directory, 0, group_id)
        descriptor = os.open(
            staged,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
            dir_fd=parent,
        )
        os.fchmod(descriptor, mode)
        info = os.fstat(descriptor)
        if (
            info.st_uid != 0
            or info.st_nlink != 1
            or not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != mode
            or os.write(descriptor, raw) != len(raw)
        ):
            raise CanaryProxyError("relay_boot_credential_unavailable")
        os.fsync(descriptor)
        if os.pread(descriptor, len(raw) + 1, 0) != raw:
            raise CanaryProxyError("relay_boot_credential_unavailable")
        _label_boot_credential(descriptor, source_name)
        os.fsync(descriptor)
        _require_directory(DIRECTORY_PATH, parent, directory, 0, group_id)
        LocalFleetHomeV2Filesystem().rename_noreplace_at(parent, staged, source_name)
        os.fsync(parent)
        if not _is_credential(parent, source_name, info):
            raise CanaryProxyError("relay_boot_credential_changed")
        _require_directory(DIRECTORY_PATH, parent, directory, 0, group_id)
        if deadline_ns <= monotonic_ns():
            raise CanaryProxyError("relay_boot_credential_expired")
        yield
    finally:
        try:
            if descriptor is not None and parent is not None:
                _remove_credential(parent, staged, descriptor, source_name)
        finally:
            try:
                if descriptor is not None:
                    os.close(descriptor)
            finally:
                if parent is not None:
                    os.close(parent)


@contextmanager
def _lease_invocation(
    unit: OpenAICanaryInstalledUnit,
    substate: str,
    deadline_ns: int,
    *,
    preparation: AbstractContextManager[None] | None = None,
) -> Iterator[_BootUnitState]:
    state = _unit_state(unit, deadline_ns)
    if (state.active, state.substate) != ("inactive", "dead") or state.job_present:
        raise CanaryProxyError("relay_boot_unit_occupied")
    started = None
    submission_possible = False
    start_unconfirmed = False
    try:
        with nullcontext() if preparation is None else preparation:
            submission_possible = True
            try:
                _systemctl(deadline_ns, "start", "--", unit.name)
            except CanaryProxyError:
                start_unconfirmed = True
                # Another systemctl connection cannot confirm acceptance of
                # the original submission. The Boot approval stays spent.
                raise CanaryProxyError("relay_boot_unit_start_unconfirmed") from None
            except BaseException:
                start_unconfirmed = True
                raise
            observed = _unit_state(unit, deadline_ns)
            if (
                (observed.active, observed.substate) != ("active", substate)
                or not observed.invocation
                or observed.invocation in ("0" * 32, state.invocation)
                or observed.job_present
            ):
                raise CanaryProxyError("relay_boot_unit_not_ready")
            started = observed
        yield started
    finally:
        if submission_possible:
            _stop_invocation(unit, started, start_unconfirmed)


def _stop_invocation(
    unit: OpenAICanaryInstalledUnit,
    started: _BootUnitState | None,
    start_unconfirmed: bool,
) -> None:
    cleanup_deadline = monotonic_ns() + 10_000_000_000
    current = _unit_state(unit, cleanup_deadline)
    if (
        start_unconfirmed
        or (current.active, current.substate) != ("inactive", "dead")
        or current.job_present
    ):
        if started is not None and current.invocation != started.invocation:
            raise CanaryProxyError("relay_boot_unit_changed")
        _systemctl(cleanup_deadline, "stop", "--", unit.name)
        stopped = _unit_state(unit, cleanup_deadline)
        if (stopped.active, stopped.substate) != (
            "inactive",
            "dead",
        ) or stopped.job_present:
            raise CanaryProxyError("relay_boot_unit_cleanup_unconfirmed")


@contextmanager
def lease_openai_canary_boot_attempt(
    receipt: activation_journal._V1ActivationConsumption,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    directory: DirectoryIdentity,
    group_id: int,
    *,
    deadline_ns: int,
) -> Iterator[OpenAICanaryRelayBinding]:
    """Prepare one isolated relay under the existing exclusive Boot owner.

    The owner retains this context through the whole approved canary. It has
    independently qualified the exact unit files, v1 principal and GPT1
    selection. This function accepts only the current process's persisted
    approval and leaves the single Control2 claim to the Root service.
    """
    if (
        os.geteuid() != 0
        or type(units) is not tuple
        or any(type(unit) is not OpenAICanaryInstalledUnit for unit in units)
        or tuple(unit.name for unit in units)
        != (_SOCKET_UNIT, _NAMESPACE_UNIT, _RELAY_UNIT)
        or type(deadline_ns) is not int
        or not monotonic_ns() < deadline_ns < 2**63
    ):
        raise CanaryProxyError("relay_boot_attempt_unverified")
    try:
        approval = activation_journal._reserve_relay_preparation(receipt)
    except activation_journal._InstallActivationError:
        raise CanaryProxyError("relay_boot_attempt_unverified") from None
    if _BOOT_ID_PATH.read_text(encoding="ascii") != approval.boot_id + "\n":
        raise CanaryProxyError("relay_boot_attempt_unverified")
    manifest_sha256 = sha256(encode_control_release_v2(approval.release)).hexdigest()
    listener_unit, namespace_unit, relay_unit = units
    with _lease_invocation(listener_unit, "listening", deadline_ns) as listener:
        with _lease_invocation(namespace_unit, "exited", deadline_ns) as witness:
            # Flush stdout records before reading the exact manager invocation.
            _boot_command(deadline_ns, ("/usr/bin/journalctl", "--system", "--sync"))
            cookie = read_openai_canary_namespace_witness(
                boot_id=approval.boot_id,
                invocation_id=witness.invocation,
                deadline_ns=deadline_ns,
            )
        binding = OpenAICanaryRelayBinding(
            approval.activation_id,
            approval.boot_id,
            manifest_sha256,
            cookie,
            deadline_ns,
        )
        with _lease_invocation(
            relay_unit,
            "running",
            deadline_ns,
            preparation=lease_openai_canary_relay_credential(
                binding, directory, group_id
            ),
        ) as relay:
            socket_state = _unit_state(listener_unit, deadline_ns)
            if (
                socket_state.active != "active"
                or socket_state.substate not in ("listening", "running")
                or socket_state.invocation != listener.invocation
                or socket_state.job_present
                or _unit_state(relay_unit, deadline_ns) != relay
            ):
                raise CanaryProxyError("relay_boot_unit_changed")
            yield binding


@contextmanager
def lease_v1_gateway_boot_attempt(
    receipt: activation_journal._V1ActivationConsumption,
    binding: GatewayBootBinding,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    directory: DirectoryIdentity,
    group_id: int,
) -> Iterator[str]:
    """Keep the one Gateway invocation alive through the approved Root attempt."""
    if (
        os.geteuid() != 0
        or type(binding) is not GatewayBootBinding
        or type(units) is not tuple
        or any(type(unit) is not OpenAICanaryInstalledUnit for unit in units)
        or tuple(unit.name for unit in units) != (_GATEWAY_SOCKET_UNIT, _GATEWAY_UNIT)
    ):
        raise CanaryProxyError("gateway_boot_attempt_unverified")
    encode_gateway_boot_binding(binding)
    try:
        approval = activation_journal._reserve_gateway_preparation(receipt)
    except activation_journal._InstallActivationError:
        raise CanaryProxyError("gateway_boot_attempt_unverified") from None
    if (
        binding.activation_id != approval.activation_id
        or binding.boot_id != approval.boot_id
        or binding.boot_id + "\n" != _BOOT_ID_PATH.read_text(encoding="ascii")
        or binding.release_sha256
        != sha256(encode_control_release_v2(approval.release)).hexdigest()
        or binding.deadline_ns <= monotonic_ns()
    ):
        raise CanaryProxyError("gateway_boot_attempt_unverified")
    socket_unit, service = units
    with (
        _lease_invocation(socket_unit, "listening", binding.deadline_ns),
        _lease_invocation(
            service,
            "running",
            binding.deadline_ns,
            preparation=lease_v1_gateway_credential(binding, directory, group_id),
        ) as running,
    ):
        yield read_v1_gateway_owner(
            boot_id=binding.boot_id,
            invocation_id=running.invocation,
            deadline_ns=binding.deadline_ns,
        )
