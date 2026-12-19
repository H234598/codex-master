"""Read the install owner's protected v1 start preparations."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
import re
import stat

from the_hive.fleet_openai_canary_relay_service import _open
from the_hive.fleet_home_broker_protocol import ManagedTeamleadEnrollment, ManagedTeamleadSlot
from the_hive.fleet_registry import _RUNTIME_PRINCIPAL_ID_RE

_NAME = "v1-boot.json"
_SELINUX_CONTEXT = b"system_u:object_r:the_hive_home_broker_config_t:s0"
_MAX_BYTES = 16_384
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PREPARATION_ID = re.compile(r"[0-9a-f]{32}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


class V1BootPreparationError(ValueError):
    """The configured preparation could not be tied to the install owner."""


@dataclass(frozen=True, slots=True)
class RegularV1Preparation:
    preparation_id: str
    boot_id: str
    release_sha256: str
    principal_id: str
    registry_sha256: str
    inputs: dict
    teamlead_slots: tuple[ManagedTeamleadEnrollment, ...] = ()

    def encode(self) -> bytes:
        for value, pattern in (
            (self.preparation_id, _PREPARATION_ID), (self.boot_id, _BOOT_ID),
            (self.release_sha256, _SHA256), (self.principal_id, _RUNTIME_PRINCIPAL_ID_RE),
            (self.registry_sha256, _SHA256),
        ):
            if type(value) is not str or pattern.fullmatch(value) is None:
                raise V1BootPreparationError("v1_regular_preparation_invalid")
        if type(self.inputs) is not dict:
            raise V1BootPreparationError("v1_regular_preparation_invalid")
        document = {
            "preparation_id": self.preparation_id, "boot_id": self.boot_id,
            "release_sha256": self.release_sha256, "principal_id": self.principal_id,
            "registry_sha256": self.registry_sha256,
            "inputs": self.inputs,
        }
        if self.teamlead_slots:
            if (
                type(self.teamlead_slots) is not tuple
                or any(type(entry) is not ManagedTeamleadEnrollment for entry in self.teamlead_slots)
                or len({entry.slot.principal_id for entry in self.teamlead_slots}) != len(self.teamlead_slots)
                or len({entry.slot.mcs_pair for entry in self.teamlead_slots}) != len(self.teamlead_slots)
                or any(
                    entry.slot.principal_id == self.principal_id or entry.slot.mcs_pair == self.inputs["identity"]["mcs_pair"]
                    for entry in self.teamlead_slots
                )
            ):
                raise V1BootPreparationError("v1_regular_preparation_invalid")
            document["teamlead_slots"] = [asdict(entry) for entry in self.teamlead_slots]
        raw = _canonical(document)
        if len(raw) > _MAX_BYTES:
            raise V1BootPreparationError("v1_regular_preparation_invalid")
        return raw

    @classmethod
    def decode(cls, raw: bytes) -> "RegularV1Preparation":
        try:
            if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
                raise ValueError
            fields = json.loads(raw.decode("ascii"))
            slots = tuple(
                ManagedTeamleadEnrollment(
                    item["account_id"], ManagedTeamleadSlot(**item["slot"]), item["backend_account_sha256"],
                    item["usage_account_id"],
                )
                for item in fields.pop("teamlead_slots", ())
            )
            prepared = cls(**fields, teamlead_slots=slots)
            if prepared.encode() == raw:
                return prepared
        except (AttributeError, KeyError, ValueError, TypeError, RecursionError):
            pass
        raise V1BootPreparationError("v1_regular_preparation_invalid")


def regular_v1_preparation_name(release_sha256: str) -> str:
    if type(release_sha256) is not str or _SHA256.fullmatch(release_sha256) is None:
        raise V1BootPreparationError("v1_regular_preparation_invalid")
    return f"the-hive-v1-regular-{release_sha256}.json"


def legacy_admission_identity(inputs: dict) -> tuple[int, int, int, int]:
    """Read the selected legacy lock identity from the approved boot inputs."""
    raw = inputs.get("legacy_admission")
    if type(raw) is not list or len(raw) != 4 or any(type(value) is not int for value in raw):
        raise V1BootPreparationError("v1_boot_preparation_invalid")
    device, inode, uid, gid = raw
    if not (0 <= device < 2**64 and 0 < inode < 2**64 and 0 <= uid < 2**32 - 1
            and 0 <= gid < 2**32 - 1):
        raise V1BootPreparationError("v1_boot_preparation_invalid")
    return device, inode, uid, gid


def _canonical(document: object) -> bytes:
    return (
        json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False)
        + "\n"
    ).encode("ascii")


def encode_v1_boot_preparation(approved_journal_sha256: str, inputs: dict) -> bytes:
    """Encode the root-owned input file with its independent journal approval."""
    if (
        type(approved_journal_sha256) is not str
        or _SHA256.fullmatch(approved_journal_sha256) is None
        or type(inputs) is not dict
    ):
        raise V1BootPreparationError("v1_boot_preparation_invalid")
    raw = _canonical(
        {"approved_journal_sha256": approved_journal_sha256, "inputs": inputs}
    )
    if len(raw) > _MAX_BYTES:
        raise V1BootPreparationError("v1_boot_preparation_invalid")
    return raw


def v1_boot_inputs_sha256(inputs: dict) -> str:
    return sha256(_canonical(inputs)).hexdigest()


def _decode(raw: bytes) -> tuple[str, str, dict]:
    try:
        document = json.loads(raw.decode("ascii"))
        approved = document["approved_journal_sha256"]
        inputs = document["inputs"]
        if raw == encode_v1_boot_preparation(approved, inputs):
            return approved, v1_boot_inputs_sha256(inputs), inputs
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    raise V1BootPreparationError("v1_boot_preparation_invalid")


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def read_v1_boot_preparation(root_fd: int) -> tuple[str, str, dict] | None:
    """Read the fixed root-owned file, with absence leaving the endpoint closed."""
    raw = _read_preparation(root_fd, ("etc", "the-hive", "home-broker"), _NAME)
    return None if raw is None else _decode(raw)


def read_regular_v1_preparation(
    root_fd: int, *, boot_id: str, release_sha256: str,
) -> RegularV1Preparation | None:
    """Resolve only the active release's root-owned boot-local authorization."""
    raw = _read_preparation(root_fd, ("run",), regular_v1_preparation_name(release_sha256))
    if raw is None:
        return None
    prepared = RegularV1Preparation.decode(raw)
    if (prepared.boot_id, prepared.release_sha256) != (boot_id, release_sha256):
        raise V1BootPreparationError("v1_regular_preparation_invalid")
    return prepared


def _read_preparation(root_fd: int, parents: tuple[str, ...], name: str) -> bytes | None:
    from contextlib import ExitStack

    found = False
    try:
        with ExitStack() as held:
            directory = root_fd
            path = [(root_fd, ".", root_fd)]
            for component in parents:
                child = held.enter_context(_open(component, _DIRECTORY_FLAGS, directory))
                path.append((directory, component, child))
                directory = child
            fd = held.enter_context(_open(name, _FILE_FLAGS, directory))
            found = True
            for parent, component, child in path:
                info = os.fstat(child)
                observed = os.stat(component, dir_fd=parent, follow_symlinks=False)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or (info.st_uid, info.st_gid) != (0, 0)
                    or info.st_mode & 0o022
                    or (observed.st_dev, observed.st_ino) != (info.st_dev, info.st_ino)
                ):
                    raise V1BootPreparationError("v1_boot_preparation_untrusted")
            info = os.fstat(fd)
            if (
                info.st_mode != (stat.S_IFREG | 0o400)
                or (info.st_uid, info.st_gid) != (0, 0)
                or info.st_nlink != 1
                or not 0 < info.st_size <= _MAX_BYTES
                or os.getxattr(fd, "security.selinux").rstrip(b"\0") != _SELINUX_CONTEXT
            ):
                raise V1BootPreparationError("v1_boot_preparation_untrusted")
            raw = os.pread(fd, _MAX_BYTES + 1, 0)
            if (
                len(raw) != info.st_size
                or _stamp(os.fstat(fd)) != _stamp(info)
                or _stamp(os.stat(name, dir_fd=directory, follow_symlinks=False))
                != _stamp(info)
            ):
                raise V1BootPreparationError("v1_boot_preparation_untrusted")
            return raw
    except FileNotFoundError:
        if found:
            raise V1BootPreparationError("v1_boot_preparation_untrusted") from None
        return None
