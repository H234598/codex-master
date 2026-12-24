"""Pure manifest codec and deterministic role archives for control V2."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
from zipfile import ZIP_STORED, ZipFile, ZipInfo


_SCHEMA_VERSION = 2
_BROKER_PROTOCOL = "CHPB/2"
_SYSTEM_BUS_INTERFACE = "org.the_hive.HomeBrokerControl2"
_SYSTEM_BUS_METHOD = "StartDynamicTeamlead"
_AGENT_UNIT_TEMPLATE = "the-hive-agent@.service"
_LAUNCHER_PATH = "/usr/libexec/the-hive-agent-launcher"
_PAYLOAD_ROLES = (
    "python_runtime",
    "root_helpers",
    "selinux_policy",
    "systemd_units",
)
_TOP_LEVEL_KEYS = (
    "schema_version",
    "payload_version",
    "payloads",
    "broker_protocol",
    "system_bus_interface",
    "system_bus_method",
    "agent_unit_template",
    "launcher_path",
)
_PAYLOAD_KEYS = ("role", "sha256")
_SHA256_HEX = frozenset("0123456789abcdef")
_SYSTEMD_UNIT_PATHS = (
    "systemd/system/the-hive-agent@.service",
    "systemd/system/the-hive-home-broker.service",
    "systemd/system/the-hive-home-broker.socket",
)
_SYSTEMD_UNIT_MODE = 0o644
_BROKER_SYSUSERS = "systemd/sysusers.d/the-hive-home-broker-v2.conf"
_BROKER_TMPFILES = "systemd/tmpfiles.d/the-hive-home-broker-v2.conf"
_SYSTEMD_PAYLOAD_LIMIT = 1024 * 1024
_ROLE_ARCHIVE_LIMIT = {
    "python_runtime": 32 * _SYSTEMD_PAYLOAD_LIMIT,
    "root_helpers": _SYSTEMD_PAYLOAD_LIMIT,
    "selinux_policy": _SYSTEMD_PAYLOAD_LIMIT,
    "systemd_units": _SYSTEMD_PAYLOAD_LIMIT,
}
_MAX_ROLE_MEMBERS = 1024
_MAX_PATH_BYTES = 4095
_MAX_PATH_COMPONENTS = 32
_PATH_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@"
)
_ROOT_HELPER_MODES = {
    "systemd/libexec/the-hive-agent-launcher": 0o755,
    "systemd/libexec/the-hive-broker-verify": 0o755,
    "systemd/libexec/the-hive-home-broker": 0o755,
    "systemd/libexec/the_hive_bootstrap.py": 0o644,
}
_CANARY_HELPER_MODES = {
    **_ROOT_HELPER_MODES,
    "systemd/libexec/the-hive-control-gateway": 0o755,
    "systemd/libexec/the-hive-v1-openai-relay": 0o755,
}
_SELINUX_POLICY_MODES = {
    f"systemd/selinux/the_hive_home_broker.{extension}": 0o644
    for extension in ("fc", "pp", "te")
}
_SYSTEMD_UNIT_MODES = dict.fromkeys(_SYSTEMD_UNIT_PATHS, _SYSTEMD_UNIT_MODE)
WORKER_OPENAI_AGENT_OVERLAY = "systemd/openai-worker/agent.conf"
WORKER_PROJECT_AGENT_OVERLAY = "systemd/openai-worker/project-agent.conf"
WORKER_PROJECT_REQUIREMENTS = "systemd/openai-worker/openai-worker-requirements.toml"
WORKER_PROJECT_REQUIREMENTS_TARGET = "/etc/the-hive/home-broker/openai-worker-requirements.toml"
WORKER_OPENAI_RELAY_UNITS = (
    "the-hive-worker-openai-relay@.socket",
    "the-hive-worker-openai-namespace@.service",
    "the-hive-worker-openai-relay@.service",
)
_CANARY_SYSTEMD_MODES = {
    **_SYSTEMD_UNIT_MODES,
    **dict.fromkeys(
        (
            "systemd/system/the-hive-control-gateway.service",
            "systemd/system/the-hive-control-gateway.socket",
            "systemd/system/the-hive-v1-openai-relay.socket",
            "systemd/system/the-hive-v1-openai-relay.service",
            "systemd/system/the-hive-v1-openai-namespace.service",
            "systemd/openai-canary/agent.conf",
            "systemd/openai-canary/openai-gpt1-requirements.toml",
            "systemd/dbus-1/system.d/org.the_hive.HomeBrokerControl.conf",
            _BROKER_SYSUSERS,
            _BROKER_TMPFILES,
        ),
        _SYSTEMD_UNIT_MODE,
    ),
}
_WORKER_SYSTEMD_MODES = {
    **_CANARY_SYSTEMD_MODES,
    **dict.fromkeys(
        (
            *("systemd/system/" + unit for unit in WORKER_OPENAI_RELAY_UNITS),
            WORKER_OPENAI_AGENT_OVERLAY,
        ),
        _SYSTEMD_UNIT_MODE,
    ),
}
_WORKER_PROJECT_SYSTEMD_MODES = {
    **_WORKER_SYSTEMD_MODES,
    WORKER_PROJECT_AGENT_OVERLAY: _SYSTEMD_UNIT_MODE,
    WORKER_PROJECT_REQUIREMENTS: _SYSTEMD_UNIT_MODE,
}
_OPENAI_SYSTEMD_LAYOUTS = (
    _CANARY_SYSTEMD_MODES,
    _WORKER_SYSTEMD_MODES,
    _WORKER_PROJECT_SYSTEMD_MODES,
)
_FIXED_ROLE_MODES = {
    "root_helpers": _CANARY_HELPER_MODES,
    "selinux_policy": _SELINUX_POLICY_MODES,
    "systemd_units": _WORKER_PROJECT_SYSTEMD_MODES,
}
_BASE_ROLE_MODES = {
    "root_helpers": _ROOT_HELPER_MODES,
    "systemd_units": _SYSTEMD_UNIT_MODES,
}
_REQUIRED_RUNTIME_PATHS = frozenset(
    {"bin/the-hive-home-broker", "src/the_hive/__init__.py"}
)
_RUNTIME_POLICY_PATHS = (
    "src/the_hive/markdown/common.md",
    "src/the_hive/markdown/runtime-migration-policy-v1.json",
)


class ControlReleaseV2Error(ValueError):
    """Raised when a V2 release value or byte representation is invalid."""

    __slots__ = ()


def _invalid() -> None:
    raise ControlReleaseV2Error("invalid_control_release_v2") from None


def _validate_utf8_text(value: object, *, nonempty: bool = True) -> str:
    if type(value) is not str or (nonempty and not value) or value != value.strip():
        _invalid()
    if any(ord(character) < 32 for character in value):
        _invalid()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        _invalid()
    return value


def _validate_role(value: object) -> str:
    if type(value) is not str or value not in _PAYLOAD_ROLES:
        _invalid()
    return value


def _validate_sha256(value: object) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in _SHA256_HEX for character in value)
    ):
        _invalid()
    return value


@dataclass(frozen=True, slots=True)
class ReleasePayloadDigestV2:
    role: str
    sha256: str

    def __post_init__(self) -> None:
        _validate_role(self.role)
        _validate_sha256(self.sha256)


def _validate_payloads(value: object) -> tuple[ReleasePayloadDigestV2, ...]:
    if type(value) is not tuple or len(value) != len(_PAYLOAD_ROLES):
        _invalid()
    if any(type(item) is not ReleasePayloadDigestV2 for item in value):
        _invalid()
    roles = tuple(item.role for item in value)
    if roles != _PAYLOAD_ROLES:
        _invalid()
    return value


def _validate_fixed_text(value: object, expected: str) -> str:
    if type(value) is not str or value != expected:
        _invalid()
    return value


@dataclass(frozen=True, slots=True)
class ControlReleaseSpecV2:
    schema_version: int
    payload_version: str
    payloads: tuple[ReleasePayloadDigestV2, ...]
    broker_protocol: str
    system_bus_interface: str
    system_bus_method: str
    agent_unit_template: str
    launcher_path: str

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != _SCHEMA_VERSION
        ):
            _invalid()
        _validate_utf8_text(self.payload_version)
        _validate_payloads(self.payloads)
        _validate_fixed_text(self.broker_protocol, _BROKER_PROTOCOL)
        _validate_fixed_text(self.system_bus_interface, _SYSTEM_BUS_INTERFACE)
        _validate_fixed_text(self.system_bus_method, _SYSTEM_BUS_METHOD)
        _validate_fixed_text(self.agent_unit_template, _AGENT_UNIT_TEMPLATE)
        _validate_fixed_text(self.launcher_path, _LAUNCHER_PATH)


def _canonical_document(spec: ControlReleaseSpecV2) -> dict[str, object]:
    if type(spec) is not ControlReleaseSpecV2:
        _invalid()
    return {
        "schema_version": spec.schema_version,
        "payload_version": spec.payload_version,
        "payloads": [
            {"role": payload.role, "sha256": payload.sha256}
            for payload in spec.payloads
        ],
        "broker_protocol": spec.broker_protocol,
        "system_bus_interface": spec.system_bus_interface,
        "system_bus_method": spec.system_bus_method,
        "agent_unit_template": spec.agent_unit_template,
        "launcher_path": spec.launcher_path,
    }


def encode_control_release_v2(spec: ControlReleaseSpecV2) -> bytes:
    """Encode one validated release spec into its canonical JSON bytes."""

    document = _canonical_document(spec)
    try:
        encoded = json.dumps(
            document,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        )
        return encoded.encode("utf-8") + b"\n"
    except ControlReleaseV2Error:
        raise
    except Exception:
        _invalid()


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            _invalid()
        document[key] = value
    return document


def _reject_constant(_: str) -> None:
    _invalid()


def decode_control_release_v2(
    raw: bytes, expected_payload_version: str
) -> ControlReleaseSpecV2:
    """Decode only canonical V2 JSON bytes for caller-provided version."""

    try:
        if type(raw) is not bytes:
            _invalid()
        _validate_utf8_text(expected_payload_version)
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_json_object,
            parse_constant=_reject_constant,
        )
        if type(document) is not dict or set(document) != set(_TOP_LEVEL_KEYS):
            _invalid()
        if document["payload_version"] != expected_payload_version:
            _invalid()
        raw_payloads = document["payloads"]
        if type(raw_payloads) is not list:
            _invalid()
        payloads = []
        for raw_payload in raw_payloads:
            if type(raw_payload) is not dict or set(raw_payload) != set(_PAYLOAD_KEYS):
                _invalid()
            payloads.append(
                ReleasePayloadDigestV2(raw_payload["role"], raw_payload["sha256"])
            )
        spec = ControlReleaseSpecV2(
            document["schema_version"],
            document["payload_version"],
            tuple(payloads),
            document["broker_protocol"],
            document["system_bus_interface"],
            document["system_bus_method"],
            document["agent_unit_template"],
            document["launcher_path"],
        )
        if encode_control_release_v2(spec) != raw:
            _invalid()
        return spec
    except ControlReleaseV2Error:
        raise
    except Exception:
        _invalid()


@dataclass(frozen=True, slots=True)
class SystemdUnitMemberV2:
    """One member verified against the exact systemd archive role."""

    relative_path: str
    sha256: str
    mode: int


@dataclass(frozen=True, slots=True)
class ReleasePayloadSourceV2:
    """One regular file already qualified and read by the install owner."""

    relative_path: str
    mode: int
    data: bytes


@dataclass(frozen=True, slots=True)
class ReleasePayloadMemberV2:
    """One member of an independently approved role closure."""

    relative_path: str
    sha256: str
    mode: int


@dataclass(frozen=True, slots=True)
class ReleaseRoleArchiveV2:
    role: str
    raw: bytes

    @property
    def filename(self) -> str:
        return f"codex-master-control-v2-{self.role.replace('_', '-')}.zip"


@dataclass(frozen=True, slots=True)
class BuiltControlReleaseV2:
    spec: ControlReleaseSpecV2
    manifest: bytes
    bundles: tuple[ReleaseRoleArchiveV2, ...]


def _validate_member_mode(role: str, path: object, mode: object) -> None:
    if (
        type(path) is not str
        or not 1 <= len(path) <= _MAX_PATH_BYTES
        or type(mode) is not int
    ):
        _invalid()
    parts = path.split("/")
    if len(parts) > _MAX_PATH_COMPONENTS or any(
        not 1 <= len(part) <= 255
        or part in {".", ".."}
        or any(character not in _PATH_CHARACTERS for character in part)
        for part in parts
    ):
        _invalid()
    expected_mode = (
        _runtime_member_mode(path, parts) if role == "python_runtime"
        else _FIXED_ROLE_MODES[role].get(path)
    )
    if expected_mode != mode:
        _invalid()


def _runtime_member_mode(path: str, parts: list[str]) -> int | None:
    if path in _RUNTIME_POLICY_PATHS:
        return 0o644
    parent, name = parts[0], parts[-1]
    if len(parts) > 2 and parts[:2] == ["src", "the_hive"]:
        return 0o644 if name.endswith(".py") and len(name) > 3 else None
    if len(parts) == 2 and parent == "bin":
        if name.startswith("the-hive-") and name != "the-hive-" and "." not in name:
            return 0o755
    return None


def _allow_empty_member(role: str, path: str) -> bool:
    return role == "python_runtime" and path.startswith("src/the_hive/") and path.endswith(".py")


def _path_key(path: str) -> bytes:
    return path.encode("ascii")


def _approved_role(
    role: str, approved_members: tuple[ReleasePayloadMemberV2, ...]
) -> dict[str, ReleasePayloadMemberV2]:
    if (
        type(approved_members) is not tuple
        or not 1 <= len(approved_members) <= _MAX_ROLE_MEMBERS
    ):
        _invalid()
    members = {}
    for member in approved_members:
        if type(member) is not ReleasePayloadMemberV2:
            _invalid()
        _validate_member_mode(role, member.relative_path, member.mode)
        _validate_sha256(member.sha256)
        if member.relative_path in members:
            _invalid()
        members[member.relative_path] = member
    if role in _FIXED_ROLE_MODES:
        if (
            members.keys() != _FIXED_ROLE_MODES[role].keys()
            and members.keys() != _BASE_ROLE_MODES.get(role, {}).keys()
            and not (
                role == "systemd_units"
                and any(members.keys() == layout.keys() for layout in _OPENAI_SYSTEMD_LAYOUTS)
            )
        ):
            _invalid()
    else:
        if not _REQUIRED_RUNTIME_PATHS.issubset(members):
            _invalid()
        for path in members:
            parent = path.rpartition("/")[0]
            while parent:
                if parent in members:
                    _invalid()
                parent = parent.rpartition("/")[0]
    return members


def _write_regular_member(
    archive: ZipFile, relative_path: str, mode: int, data: bytes
) -> None:
    entry = ZipInfo(relative_path, (1980, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = (0o100000 | mode) << 16
    archive.writestr(entry, data, compress_type=ZIP_STORED)


def _build_role_archive(
    role: str,
    sources: tuple[ReleasePayloadSourceV2, ...],
    approved: dict[str, ReleasePayloadMemberV2],
) -> bytes:
    if type(sources) is not tuple or len(sources) != len(approved):
        _invalid()
    by_path = {}
    total = 22  # End of central directory with no comment.
    for source in sources:
        if type(source) is not ReleasePayloadSourceV2 or type(source.data) is not bytes:
            _invalid()
        path, mode, data = source.relative_path, source.mode, source.data
        _validate_member_mode(role, path, mode)
        # Each stored member has a 30-byte local header, a 46-byte central
        # header and its filename in both headers.
        total += 76 + 2 * len(path) + len(data)
        expected = approved.get(path)
        if (
            total > _ROLE_ARCHIVE_LIMIT[role]
            or (not data and not _allow_empty_member(role, path))
            or path in by_path
            or expected is None
            or expected.mode != mode
            or expected.sha256 != sha256(data).hexdigest()
        ):
            _invalid()
        by_path[path] = source

    output = BytesIO()
    with ZipFile(output, "w", allowZip64=False) as archive:
        for path in sorted(by_path, key=_path_key):
            source = by_path[path]
            _write_regular_member(archive, path, source.mode, source.data)
    raw = output.getvalue()
    if len(raw) != total:
        _invalid()
    return raw


def _role_mapping(values: object) -> dict:
    if type(values) is not dict or len(values) != len(_PAYLOAD_ROLES):
        _invalid()
    copied = values.copy()
    if any(type(role) is not str for role in copied) or set(copied) != set(
        _PAYLOAD_ROLES
    ):
        _invalid()
    return copied


def build_control_release_v2(
    payload_version: str,
    sources: dict[str, tuple[ReleasePayloadSourceV2, ...]],
    approved_members: dict[str, tuple[ReleasePayloadMemberV2, ...]],
) -> BuiltControlReleaseV2:
    """Build the four ZIP roles from owner-provided files and independent pins.

    The install owner qualifies filesystem identity and the compiled SELinux
    policy's provenance before supplying the corresponding bytes.
    """
    _validate_utf8_text(payload_version)
    sources = _role_mapping(sources)
    approved_members = _role_mapping(approved_members)
    bundles = tuple(
        ReleaseRoleArchiveV2(
            role,
            _build_role_archive(
                role, sources[role], _approved_role(role, approved_members[role])
            ),
        )
        for role in _PAYLOAD_ROLES
    )
    spec = ControlReleaseSpecV2(
        _SCHEMA_VERSION,
        payload_version,
        tuple(
            ReleasePayloadDigestV2(bundle.role, sha256(bundle.raw).hexdigest())
            for bundle in bundles
        ),
        _BROKER_PROTOCOL,
        _SYSTEM_BUS_INTERFACE,
        _SYSTEM_BUS_METHOD,
        _AGENT_UNIT_TEMPLATE,
        _LAUNCHER_PATH,
    )
    return BuiltControlReleaseV2(spec, encode_control_release_v2(spec), bundles)


def _require_zip_directory_shape(raw: bytes, paths: tuple[str, ...]) -> None:
    # Bound zipfile's central-directory parsing by the independently expected
    # member count and path lengths, even with a matching archive digest.
    directory_size = sum(46 + len(path) for path in paths)
    directory_offset = len(raw) - 22 - directory_size
    if directory_offset < 0:
        _invalid()
    record_count = len(paths).to_bytes(2, "little")
    trailer = (
        b"PK\x05\x06"
        + b"\0" * 4  # Single disk.
        + record_count * 2
        + directory_size.to_bytes(4, "little")
        + directory_offset.to_bytes(4, "little")
        + b"\0" * 2  # No comment.
    )
    if raw[-22:] != trailer or raw[-42:-38] == b"PK\x06\x07":
        _invalid()


def _verify_archive(
    spec: ControlReleaseSpecV2,
    role: str,
    raw: bytes,
    modes: dict[str, int],
    approved: dict[str, ReleasePayloadMemberV2] | None = None,
) -> tuple[ReleasePayloadMemberV2, ...]:
    if type(spec) is not ControlReleaseSpecV2 or type(raw) is not bytes:
        _invalid()
    digest = _validate_payloads(spec.payloads)[_PAYLOAD_ROLES.index(role)].sha256
    if (
        not 0 < len(raw) <= _ROLE_ARCHIVE_LIMIT[role]
        or sha256(raw).hexdigest() != digest
    ):
        _invalid()
    paths = tuple(sorted(modes, key=_path_key))
    _require_zip_directory_shape(raw, paths)

    canonical = BytesIO()
    members = []
    total = 0
    try:
        with (
            ZipFile(BytesIO(raw), "r", allowZip64=False) as archive,
            ZipFile(canonical, "w", allowZip64=False) as rebuilt,
        ):
            entries = archive.infolist()
            if tuple(entry.filename for entry in entries) != paths:
                _invalid()
            for entry in entries:
                path = entry.filename
                mode = modes[path]
                total += entry.file_size
                minimum_size = 0 if _allow_empty_member(role, path) else 1
                if (
                    entry.compress_type != ZIP_STORED
                    or not minimum_size <= entry.file_size == entry.compress_size
                    or total > len(raw)
                ):
                    _invalid()
                data = archive.read(entry)
                member = ReleasePayloadMemberV2(path, sha256(data).hexdigest(), mode)
                if approved is not None and approved[path] != member:
                    _invalid()
                # Exact reconstruction also checks local headers and metadata
                # that zipfile's reader alone does not expose or compare.
                _write_regular_member(rebuilt, path, mode, data)
                members.append(member)
    except ControlReleaseV2Error:
        raise
    except Exception:
        _invalid()

    if canonical.getvalue() != raw:
        _invalid()
    return tuple(members)


def verify_control_release_payload_v2(
    spec: ControlReleaseSpecV2,
    role: str,
    raw: bytes,
    approved_members: tuple[ReleasePayloadMemberV2, ...],
) -> tuple[ReleasePayloadMemberV2, ...]:
    """Bind the raw ZIP to its manifest role and exact approved member pins."""
    _validate_role(role)
    approved = _approved_role(role, approved_members)
    return _verify_archive(
        spec,
        role,
        raw,
        {path: member.mode for path, member in approved.items()},
        approved,
    )


def verify_systemd_units_payload(
    spec: ControlReleaseSpecV2, raw: bytes, *, include_worker_overlay: bool = False,
) -> tuple[SystemdUnitMemberV2, ...]:
    """Verify the role and return broker units and optional Worker startup assets."""
    if type(raw) is not bytes:
        _invalid()
    # The canonical trailer's member count selects between the known
    # layouts. The verifier still checks every entry and both ZIP headers.
    count = int.from_bytes(raw[-12:-10], "little") if len(raw) >= 22 else 0
    modes = next(
        (layout for layout in (_SYSTEMD_UNIT_MODES, *_OPENAI_SYSTEMD_LAYOUTS)
         if len(layout) == count),
        None,
    )
    if modes is None:
        _invalid()
    return tuple(
        SystemdUnitMemberV2(member.relative_path, member.sha256, member.mode)
        for member in _verify_archive(spec, "systemd_units", raw, modes)
        if member.relative_path in _SYSTEMD_UNIT_MODES
        or (include_worker_overlay and member.relative_path in (
            WORKER_OPENAI_AGENT_OVERLAY, WORKER_PROJECT_AGENT_OVERLAY, WORKER_PROJECT_REQUIREMENTS,
        ))
    )


def verify_openai_canary_release_roles(
    spec: ControlReleaseSpecV2,
    root_helpers: bytes,
    systemd_units: bytes,
    approved_root_helpers: tuple[ReleasePayloadMemberV2, ...],
    approved_systemd_units: tuple[ReleasePayloadMemberV2, ...],
) -> None:
    """Require the complete network profile before preparing its activation."""
    helpers = _approved_role("root_helpers", approved_root_helpers)
    units = _approved_role("systemd_units", approved_systemd_units)
    modes = next((layout for layout in _OPENAI_SYSTEMD_LAYOUTS if units.keys() == layout.keys()), None)
    if helpers.keys() != _CANARY_HELPER_MODES.keys() or modes is None:
        _invalid()
    _verify_archive(spec, "root_helpers", root_helpers, _CANARY_HELPER_MODES, helpers)
    _verify_archive(spec, "systemd_units", systemd_units, modes, units)


__all__ = [
    "BuiltControlReleaseV2",
    "ControlReleaseSpecV2",
    "ControlReleaseV2Error",
    "ReleasePayloadDigestV2",
    "ReleasePayloadMemberV2",
    "ReleasePayloadSourceV2",
    "ReleaseRoleArchiveV2",
    "SystemdUnitMemberV2",
    "build_control_release_v2",
    "decode_control_release_v2",
    "encode_control_release_v2",
    "verify_control_release_payload_v2",
    "verify_openai_canary_release_roles",
    "verify_systemd_units_payload",
]
