"""Bind the installed V2 launcher to its independently prepared Boot scope."""

import ctypes
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
from time import monotonic_ns

from the_hive.fleet_agent_launch_v2 import V1_CA_BUNDLE_CREDENTIAL, launch_prepared_v1
from the_hive.fleet_agent_launcher import (
    LauncherError,
    _AgentStartLocalPins,
    _lease_v2_path,
)
from the_hive.fleet_control_release_v2 import decode_control_release_v2
from the_hive.fleet_home_broker_client import AgentStartExpectation
from the_hive.fleet_home_broker_client_seqpacket import (
    AgentStartResponderIdentity,
    _require_live_responder_pidfd,
)
from the_hive.fleet_home_broker_protocol import (
    AgentStartExecutablePin,
    DirectoryIdentity,
    MAX_CHPB_GENERATION,
    _validate_executable_pin,
    agent_start_home_path_for_mcs,
    agent_unit_name_for_mcs,
)
from the_hive.fleet_openai_canary_relay_service import _open

_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)
_INVOCATION = re.compile(r"[0-9a-f]{32}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_PREPARATION_BYTES = 2048
_MAX_CA_BUNDLE_BYTES = 1 << 20
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_PID_FS_MAGIC = 0x50494446
_BROKER_SOCKET_CONTEXT = "system_u:system_r:the_hive_home_broker_t:s0"
_LAUNCH_CREDENTIAL = "v1-agent-start"
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


@dataclass(frozen=True, slots=True, repr=False)
class AgentLauncherPreparationV2:
    """The owner-qualified pins for the one v1 invocation before AgentStart."""

    activation_id: str
    boot_id: str
    release_sha256: str
    mcs_pair: str
    broker_pid: int
    broker_pidfd_device: int
    broker_pidfd_inode: int
    executable: AgentStartExecutablePin
    executable_mode: int
    deadline_ns: int
    staged_auth_sha256: str


def encode_agent_launcher_preparation(prepared: AgentLauncherPreparationV2) -> bytes:
    if type(prepared) is not AgentLauncherPreparationV2:
        raise LauncherError("agent launch preparation invalid")
    for value, pattern in (
        (prepared.activation_id, _INVOCATION),
        (prepared.boot_id, _BOOT_ID),
        (prepared.release_sha256, _DIGEST),
        (prepared.staged_auth_sha256, _DIGEST),
    ):
        if type(value) is not str or pattern.fullmatch(value) is None:
            raise LauncherError("agent launch preparation invalid")
    for value, minimum, maximum in (
        (prepared.broker_pid, 1, 2**31 - 1),
        (prepared.broker_pidfd_device, 0, 2**64 - 1),
        (prepared.broker_pidfd_inode, 1, 2**64 - 1),
        (prepared.deadline_ns, 1, MAX_CHPB_GENERATION),
    ):
        if type(value) is not int or not minimum <= value <= maximum:
            raise LauncherError("agent launch preparation invalid")
    if type(prepared.executable_mode) is not int or prepared.executable_mode not in (
        0o555,
        0o755,
    ):
        raise LauncherError("agent launch preparation invalid")
    try:
        agent_unit_name_for_mcs(prepared.mcs_pair)
        executable = _validate_executable_pin(prepared.executable)
    except ValueError:
        raise LauncherError("agent launch preparation invalid") from None
    document = {
        "schema_version": 1,
        "agent": "v1",
        "profile": "GPT1",
        "activation_id": prepared.activation_id,
        "boot_id": prepared.boot_id,
        "release_sha256": prepared.release_sha256,
        "mcs_pair": prepared.mcs_pair,
        "broker_pid": prepared.broker_pid,
        "broker_pidfd_device": prepared.broker_pidfd_device,
        "broker_pidfd_inode": prepared.broker_pidfd_inode,
        "executable_path": executable.path,
        "executable_sha256": executable.fingerprint,
        "executable_mode": prepared.executable_mode,
        "deadline_ns": prepared.deadline_ns,
        "staged_auth_sha256": prepared.staged_auth_sha256,
    }
    raw = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )
    if len(raw) > _MAX_PREPARATION_BYTES:
        raise LauncherError("agent launch preparation invalid")
    return raw


def decode_agent_launcher_preparation(raw: bytes) -> AgentLauncherPreparationV2:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_PREPARATION_BYTES:
        raise LauncherError("agent launch preparation invalid")
    try:
        fields = json.loads(raw.decode("ascii"))
        prepared = AgentLauncherPreparationV2(
            activation_id=fields["activation_id"],
            boot_id=fields["boot_id"],
            release_sha256=fields["release_sha256"],
            mcs_pair=fields["mcs_pair"],
            broker_pid=fields["broker_pid"],
            broker_pidfd_device=fields["broker_pidfd_device"],
            broker_pidfd_inode=fields["broker_pidfd_inode"],
            executable=AgentStartExecutablePin(
                fields["executable_path"], fields["executable_sha256"]
            ),
            executable_mode=fields["executable_mode"],
            deadline_ns=fields["deadline_ns"],
            staged_auth_sha256=fields["staged_auth_sha256"],
        )
        if raw == encode_agent_launcher_preparation(prepared):
            return prepared
    except (KeyError, ValueError, TypeError, RecursionError):
        pass
    raise LauncherError("agent launch preparation invalid")


def _credential_size(descriptor: int, owners: set[int], limit: int) -> int:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in owners
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) not in (0o400, 0o440)
        or not 0 < info.st_size <= limit
        or not os.fstatvfs(descriptor).f_flag & os.ST_RDONLY
    ):
        raise LauncherError("agent launch credential unavailable")
    return info.st_size


def _read_launcher_preparation(unit: str) -> AgentLauncherPreparationV2:
    if os.environ.get("CREDENTIALS_DIRECTORY") != f"/run/credentials/{unit}":
        raise LauncherError("agent launch credential unavailable")
    with (
        _open("/", _DIRECTORY_FLAGS) as root,
        _open("run", _DIRECTORY_FLAGS, root) as run,
        _open("credentials", _DIRECTORY_FLAGS, run) as credentials,
    ):
        for parent in (root, run, credentials):
            observed = os.fstat(parent)
            if observed.st_uid != 0 or observed.st_mode & 0o022:
                raise LauncherError("agent launch credential unavailable")
        owners = {0, os.geteuid()}
        with _open(unit, _DIRECTORY_FLAGS, credentials) as directory:
            if (
                os.fstat(directory).st_uid not in owners
                or not os.fstatvfs(directory).f_flag & os.ST_RDONLY
            ):
                raise LauncherError("agent launch credential unavailable")
            with _open(V1_CA_BUNDLE_CREDENTIAL, _FILE_FLAGS, directory) as certificate:
                _credential_size(certificate, owners, _MAX_CA_BUNDLE_BYTES)
            with _open(_LAUNCH_CREDENTIAL, _FILE_FLAGS, directory) as descriptor:
                size = _credential_size(descriptor, owners, _MAX_PREPARATION_BYTES)
                raw = os.pread(descriptor, _MAX_PREPARATION_BYTES + 1, 0)
                if len(raw) != size:
                    raise LauncherError("agent launch credential unavailable")
    return decode_agent_launcher_preparation(raw)


def _process_cgroup(path: Path, expected: str) -> tuple[int, int]:
    if (path / "cgroup").read_bytes() != f"0::{expected}\n".encode("ascii"):
        raise LauncherError("agent launch cgroup unconfirmed")
    with _lease_v2_path("/sys/fs/cgroup" + expected, set(), program=False) as fd:
        info = os.fstat(fd)
        return info.st_dev, info.st_ino


def pidfs_identity(pidfd: int) -> tuple[int, int]:
    # f_type is the leading native long in Linux LP64 struct statfs. The
    # buffer is larger than the native structure on both launcher architectures.
    if sys.platform != "linux" or ctypes.sizeof(ctypes.c_long) != 8:
        raise LauncherError("agent launch pidfs identity unavailable")
    filesystem = (ctypes.c_long * 32)()
    libc = ctypes.CDLL(None, use_errno=True)
    if (
        libc.fstatfs(pidfd, ctypes.byref(filesystem)) != 0
        or filesystem[0] != _PID_FS_MAGIC
    ):
        raise LauncherError("agent launch pidfs identity unavailable")
    info = os.fstat(pidfd)
    if info.st_ino <= 0:
        raise LauncherError("agent launch pidfs identity unavailable")
    return info.st_dev, info.st_ino


def main(mcs_pair: str, manifest: bytes, manifest_sha256: str) -> int:
    """Use only the systemd invocation and the verified active V2 package."""
    try:
        unit = agent_unit_name_for_mcs(mcs_pair)
        uid, gid = os.geteuid(), os.getegid()
        invocation = os.environ.get("INVOCATION_ID", "")
        if (
            uid <= 0
            or gid <= 0
            or (os.getuid(), os.getgid()) != (uid, gid)
            or _INVOCATION.fullmatch(invocation) is None
            or invocation == "0" * 32
        ):
            raise LauncherError("agent launch invocation unconfirmed")
        proc = Path("/proc/self")
        expected_label = f"system_u:system_r:the_hive_agent_t:s0:{mcs_pair}".encode(
            "ascii"
        )
        if (proc / "attr/current").read_bytes().rstrip(b"\0\n") != expected_label:
            raise LauncherError("agent launch invocation unconfirmed")
        prepared = _read_launcher_preparation(unit)
        if (
            prepared.mcs_pair != mcs_pair
            or prepared.release_sha256 != manifest_sha256
            or sha256(manifest).hexdigest() != manifest_sha256
            or _BOOT_ID_PATH.read_text(encoding="ascii") != prepared.boot_id + "\n"
            or prepared.deadline_ns <= monotonic_ns()
        ):
            raise LauncherError("agent launch preparation out of scope")
        release = decode_control_release_v2(
            manifest, json.loads(manifest)["payload_version"]
        )
        cgroup_dev, cgroup_ino = _process_cgroup(proc, f"/system.slice/{unit}")
        with _lease_v2_path(
            agent_start_home_path_for_mcs(mcs_pair), set(), program=False
        ) as home:
            info = os.fstat(home)
            if (info.st_uid, info.st_gid) != (uid, gid) or stat.S_IMODE(
                info.st_mode
            ) != 0o700:
                raise LauncherError("agent launch Home unconfirmed")
            directory = DirectoryIdentity(info.st_dev, info.st_ino, info.st_mode)
        expected = AgentStartExpectation(
            release,
            unit,
            mcs_pair,
            invocation,
            cgroup_dev,
            cgroup_ino,
            prepared.executable,
            directory,
        )
        responder = AgentStartResponderIdentity(
            prepared.broker_pid,
            0,
            0,
            f"{_BROKER_SOCKET_CONTEXT}:{mcs_pair}\0".encode("ascii"),
        )

        def verify_responder(
            identity: AgentStartResponderIdentity, pidfd: int, *, deadline_ns: int
        ) -> bool:
            if identity is not responder or deadline_ns != prepared.deadline_ns:
                return False
            _require_live_responder_pidfd(pidfd, responder.pid)
            if pidfs_identity(pidfd) != (
                prepared.broker_pidfd_device,
                prepared.broker_pidfd_inode,
            ):
                return False
            _require_live_responder_pidfd(pidfd, responder.pid)
            return monotonic_ns() < deadline_ns

        launch_prepared_v1(
            expected,
            pins=_AgentStartLocalPins(
                uid, gid, prepared.executable_mode, prepared.staged_auth_sha256
            ),
            responder=responder,
            verify_responder=verify_responder,
            deadline_ns=prepared.deadline_ns,
            require_openai_relay=True,
        )
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        sys.stderr.write("the-hive V2 agent launcher unavailable\n")
        return 78
