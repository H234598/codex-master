"""Boot-owner observations and the temporary credential for the v1 relay."""

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import os
import re
import stat
from time import monotonic_ns
from typing import Protocol

from the_hive import fleet_home_broker_install_journal_v2 as activation_journal
from the_hive.dynamic_teamlead_gateway_mcp import (
    GatewayMCPBinding,
    RegularGatewayMCPBinding,
    encode_gateway_mcp_binding,
)
from the_hive.dynamic_teamlead_gateway_service import (
    GatewayBootBinding,
    GatewayRegularBinding,
    encode_gateway_boot_binding,
    encode_gateway_regular_binding,
)
from the_hive.fleet_agent_launch_service_v2 import (
    AgentLauncherPreparationV2,
    encode_agent_launcher_preparation,
)
from the_hive.fleet_agent_stdio_v2 import _require_directory
from the_hive.fleet_control_release_v2 import encode_control_release_v2
from the_hive.fleet_home_broker_install_stage_v2 import _ControlReleaseHostAssetPin
from the_hive.fleet_home_broker_protocol import (
    DirectoryIdentity, ManagedTeamleadSlot, worker_openai_relay_unit_names,
)
from the_hive.fleet_home_broker_system import DIRECTORY_PATH
from the_hive.fleet_home_v2_cutover import LocalFleetHomeV2Filesystem
from the_hive.fleet_openai_canary_proxy import CanaryProxyError
from the_hive.fleet_openai_canary_relay_service import (
    OpenAICanaryRelayBinding,
    RelayUpstream,
    _BOOT_ID_PATH,
    encode_openai_canary_relay_binding,
)
from the_hive.fleet_root_system_commands import (
    _run_system_command,
    _SystemCommandError,
    _systemctl_arguments,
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
_NAMESPACE_MESSAGE = re.compile(
    r"HIVE_V1_AGENT_NAMESPACE=([0-9a-f]{32}):([1-9][0-9]{0,19})", re.ASCII
)
_GATEWAY_MESSAGE = re.compile(
    r"HIVE_CONTROL2_GATEWAY=([0-9a-f]{32}):(:[0-9]{1,16}\.[0-9]{1,16})", re.ASCII
)
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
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
    status_text: str = ""


class _BootSystemdOperations(Protocol):
    def lease_unit(
        self, unit: OpenAICanaryInstalledUnit, deadline_ns: int
    ) -> AbstractContextManager[None]: ...

    def unit_state(
        self, unit: OpenAICanaryInstalledUnit, deadline_ns: int
    ) -> _BootUnitState: ...

    def change_unit(
        self, unit: OpenAICanaryInstalledUnit, start: bool, deadline_ns: int
    ) -> None: ...


class _BootStartNotSubmitted(CanaryProxyError):
    """The owner definitively rejected a start before a systemd submission."""


def _boot_command(deadline_ns: int, arguments: tuple[str, ...]) -> bytes:
    try:
        return _run_system_command(deadline_ns, arguments)
    except _SystemCommandError as exc:
        raise CanaryProxyError(f"relay_boot_systemd_{exc}") from None


def _systemctl(deadline_ns: int, *arguments: str) -> bytes:
    return _boot_command(deadline_ns, _systemctl_arguments(*arguments))


def _unit_state(unit: OpenAICanaryInstalledUnit, deadline_ns: int) -> _BootUnitState:
    keys = _UNIT_PROPERTIES
    if unit.name in (_NAMESPACE_UNIT, _GATEWAY_UNIT) or unit.name.startswith(
        "the-hive-worker-openai-namespace@"
    ):
        keys += ("StatusText",)
    properties = "--property=" + ",".join(keys)
    raw = _systemctl(deadline_ns, "show", properties, "--", unit.name)
    try:
        fields = {}
        for line in raw.decode("ascii").splitlines():
            name, value = line.split("=", 1)
            if name in fields:
                raise ValueError
            fields[name] = value
        if (
            set(fields) != set(keys)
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
        return _BootUnitState(
            active,
            substate,
            invocation,
            bool(fields["Job"]),
            fields.get("StatusText", ""),
        )
    except ValueError:
        raise CanaryProxyError("relay_boot_unit_unverified") from None


def _read_unit_state(
    unit: OpenAICanaryInstalledUnit,
    deadline_ns: int,
    manager: _BootSystemdOperations | None,
) -> _BootUnitState:
    if manager is not None:
        return manager.unit_state(unit, deadline_ns)
    return _unit_state(unit, deadline_ns)


def _change_unit(
    unit: OpenAICanaryInstalledUnit,
    start: bool,
    deadline_ns: int,
    manager: _BootSystemdOperations | None,
) -> None:
    if manager is not None:
        manager.change_unit(unit, start, deadline_ns)
    else:
        _systemctl(deadline_ns, "start" if start else "stop", "--", unit.name)


def qualify_openai_canary_boot_units(
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None = None,
    deadline_ns: int,
    manager: _BootSystemdOperations | None = None,
) -> tuple[OpenAICanaryInstalledUnit, ...]:
    """Bind the attested relay files to the manager's three inactive units."""
    return _qualify_boot_units(
        (_SOCKET_UNIT, _NAMESPACE_UNIT, _RELAY_UNIT),
        installed_assets,
        service_drop_in=service_drop_in,
        deadline_ns=deadline_ns,
        manager=manager,
    )


def qualify_worker_openai_boot_units(
    mcs_pair: str,
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None = None,
    deadline_ns: int,
    manager: _BootSystemdOperations | None = None,
) -> tuple[OpenAICanaryInstalledUnit, ...]:
    """Qualify the existing relay lifecycle for one isolated Worker instance."""
    return _qualify_boot_units(
        worker_openai_relay_unit_names(mcs_pair), installed_assets,
        service_drop_in=service_drop_in, deadline_ns=deadline_ns, manager=manager,
    )

def qualify_v1_gateway_boot_units(
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None = None,
    deadline_ns: int,
    manager: _BootSystemdOperations | None = None,
    regular: bool = False,
) -> tuple[OpenAICanaryInstalledUnit, ...]:
    """Bind the approved Gateway and its socket to the manager's idle units."""
    return _qualify_boot_units(
        (_GATEWAY_SOCKET_UNIT, _GATEWAY_UNIT),
        installed_assets,
        service_drop_in=service_drop_in,
        deadline_ns=deadline_ns,
        manager=manager,
        recoverable_service=_GATEWAY_UNIT if regular else None,
    )


def _qualify_boot_units(
    names: tuple[str, ...],
    installed_assets: tuple[_ControlReleaseHostAssetPin, ...],
    *,
    service_drop_in: _ControlReleaseHostAssetPin | None,
    deadline_ns: int,
    manager: _BootSystemdOperations | None = None,
    recoverable_service: str | None = None,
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
            "/usr/lib/systemd/system/" + re.sub(r"@[^.]+(?=\.)", "@", name),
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
        initial = _read_unit_state(unit, deadline_ns, manager)
        if not _unit_is_quiescent(initial, allow_failed=unit.name == recoverable_service):
            raise CanaryProxyError("relay_boot_unit_not_inactive")
    return units


def _namespace_cookie(witness: _BootUnitState) -> int:
    match = _NAMESPACE_MESSAGE.fullmatch(witness.status_text)
    if match is None or match[1] != witness.invocation or int(match[2]) >= 2**64:
        raise CanaryProxyError("relay_boot_witness_invalid")
    return int(match[2])


def _gateway_owner(gateway: _BootUnitState) -> str:
    match = _GATEWAY_MESSAGE.fullmatch(gateway.status_text)
    if match is None or match[1] != gateway.invocation:
        raise CanaryProxyError("gateway_boot_witness_invalid")
    return match[2]


def _unit_is_quiescent(state: _BootUnitState, *, allow_failed: bool = False) -> bool:
    observed = state.active, state.substate
    return not state.job_present and (
        observed == ("inactive", "dead") or (allow_failed and observed == ("failed", "failed"))
    )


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


def _worker_credential_source(mcs_pair: str, source_name: str) -> str:
    worker_openai_relay_unit_names(mcs_pair)
    if source_name not in (_CREDENTIAL_SOURCE, _AGENT_CREDENTIAL_SOURCE):
        raise CanaryProxyError("relay_boot_credential_unavailable")
    return f"worker-{source_name.removeprefix('v1-').removesuffix('.json')}-{mcs_pair}.json"


def lease_openai_canary_relay_credential(
    binding: OpenAICanaryRelayBinding, directory: DirectoryIdentity, group_id: int
) -> AbstractContextManager[None]:
    """Publish the Boot binding only until the authorized relay is ready.

    The existing Boot owner calls this after qualification, while it owns the
    activation scope and before starting the relay. Leaving the lease removes
    the source before the owner can start the agent. PID1 retains its read-only
    credential copy for that invocation.
    """
    pair = binding.slot_mcs_pair
    return _lease_boot_credential(
        _CREDENTIAL_SOURCE if pair is None else _worker_credential_source(
            pair, _CREDENTIAL_SOURCE,
        ),
        encode_openai_canary_relay_binding(binding),
        binding.activation_id,
        binding.deadline_ns,
        directory,
        group_id,
        label_source=_CREDENTIAL_SOURCE,
    )


def lease_v1_agent_launcher_credential(
    prepared: AgentLauncherPreparationV2, directory: DirectoryIdentity, group_id: int
) -> AbstractContextManager[None]:
    """Publish the v1 proof only while Root owns the initial systemd start."""
    isolated_slot = prepared.worker_principal_id is not None or prepared.teamlead_slot is not None
    return _lease_boot_credential(
        _worker_credential_source(prepared.mcs_pair, _AGENT_CREDENTIAL_SOURCE)
        if isolated_slot else _AGENT_CREDENTIAL_SOURCE,
        encode_agent_launcher_preparation(prepared),
        prepared.activation_id,
        prepared.deadline_ns,
        directory,
        group_id,
        label_source=_AGENT_CREDENTIAL_SOURCE,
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
        or binding.probe_request_id not in (None, activation.activation_id)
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


def lease_regular_gateway_client_binding(
    binding: RegularGatewayMCPBinding,
    request_id: str,
    directory: DirectoryIdentity,
    group_id: int,
) -> AbstractContextManager[None]:
    return _lease_boot_credential(
        _GATEWAY_CLIENT_SOURCE, encode_gateway_mcp_binding(binding), request_id,
        binding.deadline_ns, directory, group_id, mode=0o444,
    )


@contextmanager
def lease_regular_gateway(
    binding: GatewayRegularBinding,
    request_id: str,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    directory: DirectoryIdentity,
    group_id: int,
    *,
    deadline_ns: int,
    manager: _BootSystemdOperations,
) -> Iterator[str]:
    if (
        os.geteuid() != 0
        or type(binding) is not GatewayRegularBinding
        or binding.boot_id + "\n" != _BOOT_ID_PATH.read_text(encoding="ascii")
        or tuple(unit.name for unit in units) != (_GATEWAY_SOCKET_UNIT, _GATEWAY_UNIT)
    ):
        raise CanaryProxyError("gateway_regular_attempt_unverified")
    credential = encode_gateway_regular_binding(binding)
    socket_unit, service = units
    with (
        _lease_invocation(socket_unit, "listening", deadline_ns, manager=manager),
        _lease_invocation(
            service, "running", deadline_ns,
            preparation=_lease_boot_credential(
                _GATEWAY_CREDENTIAL_SOURCE, credential, request_id,
                deadline_ns, directory, group_id,
            ),
            manager=manager,
            recover_failed=True,
        ) as running,
    ):
        yield _gateway_owner(running)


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
    label_source: str | None = None,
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
        _label_boot_credential(descriptor, source_name if label_source is None else label_source)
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
    manager: _BootSystemdOperations | None = None,
    recover_failed: bool = False,
) -> Iterator[_BootUnitState]:
    with nullcontext() if manager is None else manager.lease_unit(unit, deadline_ns):
        state = _read_unit_state(unit, deadline_ns, manager)
        if not _unit_is_quiescent(state, allow_failed=recover_failed):
            raise CanaryProxyError("relay_boot_unit_occupied")
        started = None
        submission_possible = False
        start_unconfirmed = False
        try:
            with nullcontext() if preparation is None else preparation:
                submission_possible = True
                try:
                    _change_unit(unit, True, deadline_ns, manager)
                except _BootStartNotSubmitted:
                    submission_possible = False
                    raise
                except CanaryProxyError:
                    start_unconfirmed = True
                    # The Boot approval stays spent even if the request outcome is unknown.
                    raise CanaryProxyError(
                        "relay_boot_unit_start_unconfirmed"
                    ) from None
                except BaseException:
                    start_unconfirmed = True
                    raise
                observed = _read_unit_state(unit, deadline_ns, manager)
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
                _stop_invocation(
                    unit, started, start_unconfirmed, manager=manager, recover_failed=recover_failed,
                )


def _stop_invocation(
    unit: OpenAICanaryInstalledUnit,
    started: _BootUnitState | None,
    start_unconfirmed: bool,
    *,
    manager: _BootSystemdOperations | None = None,
    recover_failed: bool = False,
) -> None:
    cleanup_deadline = monotonic_ns() + 10_000_000_000
    current = _read_unit_state(unit, cleanup_deadline, manager)
    recoverable_invocation = (
        started.invocation if recover_failed and not start_unconfirmed and started is not None else None
    )
    if (
        current.invocation == recoverable_invocation
        and _unit_is_quiescent(current, allow_failed=True)
    ):
        return
    if (
        start_unconfirmed
        or (current.active, current.substate) != ("inactive", "dead")
        or current.job_present
    ):
        if started is not None and current.invocation != started.invocation:
            raise CanaryProxyError("relay_boot_unit_changed")
        _change_unit(unit, False, cleanup_deadline, manager)
        stopped = _read_unit_state(unit, cleanup_deadline, manager)
        if not _unit_is_quiescent(stopped, allow_failed=stopped.invocation == recoverable_invocation):
            raise CanaryProxyError("relay_boot_unit_cleanup_unconfirmed")


@contextmanager
def lease_openai_canary_boot_attempt(
    receipt: activation_journal._V1ActivationConsumption,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    directory: DirectoryIdentity,
    group_id: int,
    *,
    deadline_ns: int,
    manager: _BootSystemdOperations | None = None,
) -> Iterator[OpenAICanaryRelayBinding]:
    """Prepare one isolated relay under the existing exclusive Boot owner.

    The owner retains this context through the whole approved canary. It has
    independently qualified the exact unit files, v1 principal and GPT1
    selection. This function accepts only the current process's persisted
    approval and leaves the single Control2 claim to the Root service.
    """
    _require_relay_scope(units, deadline_ns)
    try:
        approval = activation_journal._reserve_relay_preparation(receipt)
    except activation_journal._InstallActivationError:
        raise CanaryProxyError("relay_boot_attempt_unverified") from None
    with _lease_openai_v1_relay(
        approval.activation_id, approval.boot_id,
        sha256(encode_control_release_v2(approval.release)).hexdigest(),
        units, directory, group_id, deadline_ns=deadline_ns, manager=manager,
    ) as binding:
        yield binding


def _require_relay_scope(
    units: tuple[OpenAICanaryInstalledUnit, ...], deadline_ns: int,
    *, worker_mcs_pair: str | None = None,
) -> None:
    names = (
        (_SOCKET_UNIT, _NAMESPACE_UNIT, _RELAY_UNIT)
        if worker_mcs_pair is None else worker_openai_relay_unit_names(worker_mcs_pair)
    )
    if (
        os.geteuid() != 0
        or type(units) is not tuple
        or any(type(unit) is not OpenAICanaryInstalledUnit for unit in units)
        or tuple(unit.name for unit in units) != names
        or type(deadline_ns) is not int
        or not monotonic_ns() < deadline_ns < 2**63
    ):
        raise CanaryProxyError("relay_boot_attempt_unverified")


def _lease_openai_v1_relay(
    request_id: str,
    boot_id: str,
    manifest_sha256: str,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    directory: DirectoryIdentity,
    group_id: int,
    *,
    deadline_ns: int,
    manager: _BootSystemdOperations | None,
    managed: bool = False,
) -> AbstractContextManager[OpenAICanaryRelayBinding]:
    return _lease_openai_relay(
        request_id, boot_id, manifest_sha256, units, directory, group_id,
        deadline_ns=deadline_ns, manager=manager, managed=managed,
    )


@contextmanager
def _lease_openai_relay(
    request_id: str,
    boot_id: str,
    manifest_sha256: str,
    units: tuple[OpenAICanaryInstalledUnit, ...],
    directory: DirectoryIdentity,
    group_id: int,
    *,
    deadline_ns: int,
    manager: _BootSystemdOperations | None,
    managed: bool = False,
    worker_principal_id: str | None = None,
    worker_mcs_pair: str | None = None,
    teamlead_slot: ManagedTeamleadSlot | None = None,
    upstream: RelayUpstream = RelayUpstream.OPENAI,
) -> Iterator[OpenAICanaryRelayBinding]:
    """Lease the authenticated socket and credential for one Root launch."""
    if (worker_principal_id is None) != (worker_mcs_pair is None):
        raise CanaryProxyError("relay_boot_attempt_unverified")
    if type(upstream) is not RelayUpstream or (
        upstream is RelayUpstream.GEMINI
        and (not managed or worker_mcs_pair is None or teamlead_slot is not None)
    ):
        raise CanaryProxyError("relay_boot_attempt_unverified")
    if teamlead_slot is not None and (
        type(teamlead_slot) is not ManagedTeamleadSlot or not managed or worker_mcs_pair is not None
    ):
        raise CanaryProxyError("relay_boot_attempt_unverified")
    pair = teamlead_slot.mcs_pair if teamlead_slot is not None else worker_mcs_pair
    _require_relay_scope(units, deadline_ns, worker_mcs_pair=pair)
    if _BOOT_ID_PATH.read_text(encoding="ascii") != boot_id + "\n":
        raise CanaryProxyError("relay_boot_attempt_unverified")
    listener_unit, namespace_unit, relay_unit = units
    with _lease_invocation(
        listener_unit, "listening", deadline_ns, manager=manager
    ) as listener:
        with _lease_invocation(
            namespace_unit, "exited", deadline_ns, manager=manager
        ) as witness:
            cookie = _namespace_cookie(witness)
        binding = OpenAICanaryRelayBinding(
            request_id,
            boot_id,
            manifest_sha256,
            cookie,
            deadline_ns,
            managed=managed,
            worker_principal_id=worker_principal_id,
            worker_mcs_pair=worker_mcs_pair,
            teamlead_slot=teamlead_slot,
            upstream=upstream,
        )
        with _lease_invocation(
            relay_unit,
            "running",
            deadline_ns,
            preparation=lease_openai_canary_relay_credential(
                binding, directory, group_id
            ),
            manager=manager,
        ) as relay:
            socket_state = _read_unit_state(listener_unit, deadline_ns, manager)
            if (
                socket_state.active != "active"
                or socket_state.substate not in ("listening", "running")
                or socket_state.invocation != listener.invocation
                or socket_state.job_present
                or _read_unit_state(relay_unit, deadline_ns, manager) != relay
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
    *,
    manager: _BootSystemdOperations | None = None,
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
        _lease_invocation(
            socket_unit, "listening", binding.deadline_ns, manager=manager
        ),
        _lease_invocation(
            service,
            "running",
            binding.deadline_ns,
            preparation=lease_v1_gateway_credential(binding, directory, group_id),
            manager=manager,
        ) as running,
    ):
        yield _gateway_owner(running)
