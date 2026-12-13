"""Read the install owner's one approved v1 preparation from protected configuration."""

from hashlib import sha256
import json
import os
import re
import stat

from the_hive.fleet_openai_canary_relay_service import _open

_NAME = "v1-boot.json"
_LEGACY_ADMISSION_ALIAS = "legacy-admission.lock"
_SELINUX_CONTEXT = b"system_u:object_r:the_hive_home_broker_config_t:s0"
_MAX_BYTES = 16_384
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC


class V1BootPreparationError(ValueError):
    """The configured preparation could not be tied to the install owner."""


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
    found = False
    try:
        with (
            _open("etc", _DIRECTORY_FLAGS, root_fd) as etc,
            _open("the-hive", _DIRECTORY_FLAGS, etc) as hive,
            _open("home-broker", _DIRECTORY_FLAGS, hive) as directory,
            _open(_NAME, _FILE_FLAGS, directory) as fd,
        ):
            found = True
            for parent, name, child in (
                (root_fd, ".", root_fd),
                (root_fd, "etc", etc),
                (etc, "the-hive", hive),
                (hive, "home-broker", directory),
            ):
                info = os.fstat(child)
                observed = os.stat(name, dir_fd=parent, follow_symlinks=False)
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
                or _stamp(os.stat(_NAME, dir_fd=directory, follow_symlinks=False))
                != _stamp(info)
            ):
                raise V1BootPreparationError("v1_boot_preparation_untrusted")
            return _decode(raw)
    except FileNotFoundError:
        if found:
            raise V1BootPreparationError("v1_boot_preparation_untrusted") from None
        return None
