"""Root-owned proof of one running Queen, bound to the kernel and its Home."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import grp
import hashlib
import json
import os
from pathlib import Path
import select
import stat
from uuid import UUID

from the_hive.codex_usage_credential_authority import QueenAccessLease, _metadata
from the_hive.fleet_agent_launch_service_v2 import LauncherError, pidfs_identity
from the_hive.queen_runtime import QueenRuntimeError, QueenRuntimeHome


_PARENT = Path("/run/the-hive")
_DIRECTORY = "queen-roles"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_SEARCH_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_MAX_PROOF = 4096


@dataclass(frozen=True, slots=True)
class QueenProcessBinding:
    principal_id: str
    repository_id: str
    profile_id: str
    lease_id: str
    session_id: str


def _deny() -> None:
    raise QueenRuntimeError("queen_process_role_unconfirmed")


def _bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        value = handle.read(limit + 1)
    if len(value) > limit:
        _deny()
    return value


def _inode(info: os.stat_result) -> list[int]:
    return [info.st_dev, info.st_ino]


def _alive(pidfd: int) -> bool:
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    return not poll.poll(0)


def _initial_namespace() -> None:
    for kind in ("uid", "gid"):
        if _bounded(Path(f"/proc/self/{kind}_map"), 256).split() != [b"0", b"0", b"4294967295"]:
            _deny()


@contextmanager
def _proof_directory(*, create: bool) -> Iterator[int]:
    flags = _DIR_FLAGS if create else _SEARCH_FLAGS
    parent = os.open(_PARENT, flags)
    try:
        info = os.fstat(parent)
        if info.st_uid != 0 or info.st_mode & 0o022:
            _deny()
        created = False
        if create:
            try:
                os.mkdir(_DIRECTORY, 0o711, dir_fd=parent)
                created = True
            except FileExistsError:
                pass
        directory = os.open(_DIRECTORY, flags, dir_fd=parent)
        try:
            if created:
                os.fchmod(directory, 0o711)
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                _deny()
            yield directory
        finally:
            os.close(directory)
    finally:
        os.close(parent)


def _observe(pid: int, pidfd: int, home: Path, session_id: str, gid: int) -> dict[str, object]:
    if str(UUID(session_id)) != session_id or home.resolve(strict=True) != home:
        _deny()
    if not _alive(pidfd):
        _deny()
    proc = Path("/proc") / str(pid)
    status = dict(line.split(b":", 1) for line in _bounded(proc / "status", 32768).splitlines() if b":" in line)
    home_info = home.stat()
    uid = home_info.st_uid
    uids = status[b"Uid"].split()
    if (uid == 0 or not stat.S_ISDIR(home_info.st_mode) or stat.S_IMODE(home_info.st_mode) != 0o700
            or uids != [str(uid).encode()] * 4 or str(gid).encode() not in status[b"Groups"].split()):
        _deny()
    command = _bounded(proc / "cmdline", 65536)
    argv = command.split(b"\0")
    environment = _bounded(proc / "environ", 262144).split(b"\0")
    homes = [entry for entry in environment if entry.startswith(b"CODEX_HOME=")]
    if b"resume" not in argv[1:] or session_id.encode() not in argv[1:] or homes != [b"CODEX_HOME=" + os.fsencode(home)]:
        _deny()
    if any(entry.startswith((b"OPENAI_API_KEY=", b"CODEX_ACCESS_TOKEN=")) for entry in environment):
        _deny()
    auth = (home / "auth.json").lstat()
    if not stat.S_ISREG(auth.st_mode) or auth.st_uid != uid or auth.st_nlink != 1 or stat.S_IMODE(auth.st_mode) != 0o400:
        _deny()
    claim = {
        "pid": pid, "pidfs": list(pidfs_identity(pidfd)), "uid": uid,
        "boot": _bounded(Path("/proc/sys/kernel/random/boot_id"), 64).strip().decode("ascii"),
        "home": str(home), "home_inode": _inode(home_info), "argv_sha256": hashlib.sha256(command).hexdigest(),
        "executable": _inode((proc / "exe").stat()), "auth": list(_metadata(auth)), "session_id": session_id,
    }
    if not _alive(pidfd):
        _deny()
    return claim


def _proof_name(pid: int, pidfd: int) -> str:
    return f"queen-{pid}-{pidfs_identity(pidfd)[1]}.json"


@contextmanager
def grant_queen_process_role(
    runtime: QueenRuntimeHome, lease: QueenAccessLease, pid: int, executable: Path,
) -> Iterator[None]:
    """The Root launch owner keeps this open for the verified process lifetime."""
    _initial_namespace()
    if (os.geteuid() != 0 or not runtime.resume_source or runtime.profile_id != lease.profile.profile_id
            or os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")):
        _deny()
    gid = grp.getgrnam("the-hive-broker").gr_gid
    pidfd = os.pidfd_open(pid)
    try:
        subject = _observe(pid, pidfd, runtime.codex_home, runtime.resume_source.session_id, gid)
        if (subject["executable"] != _inode(executable.stat())
                or subject["home_inode"] != [lease.home.dev, lease.home.ino]
                or subject["auth"] != list(lease.auth_fingerprint)):
            _deny()
        issuer = os.getpid()
        issuer_fd = os.pidfd_open(issuer)
        try:
            binding = {
                "principal_id": runtime.principal_id, "repository_id": runtime.repository_id,
                "profile_id": runtime.profile_id, "lease_id": runtime.lease_id,
            }
            record = {"issuer": issuer, "issuer_pidfs": list(pidfs_identity(issuer_fd)),
                      "subject": subject, "binding": binding}
        finally:
            os.close(issuer_fd)
        with _proof_directory(create=True) as directory:
            name = _proof_name(pid, pidfd)
            data = (json.dumps(record, sort_keys=True) + "\n").encode()
            descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=directory)
            try:
                if len(data) > _MAX_PROOF or os.write(descriptor, data) != len(data):
                    _deny()
                os.fchown(descriptor, 0, gid)
                os.fchmod(descriptor, 0o440)
                os.fsync(descriptor)
                if _observe(pid, pidfd, runtime.codex_home, runtime.resume_source.session_id, gid) != subject:
                    _deny()
                yield
            finally:
                try:
                    if _inode(os.stat(name, dir_fd=directory, follow_symlinks=False)) != _inode(os.fstat(descriptor)):
                        _deny()
                    os.unlink(name, dir_fd=directory)
                finally:
                    os.close(descriptor)
    finally:
        os.close(pidfd)


def _read_role_for_uid(home: Path, pid: int, owner_uid: int) -> QueenProcessBinding | None:
    try:
        _initial_namespace()
        gid = grp.getgrnam("the-hive-broker").gr_gid
        pidfd = os.pidfd_open(pid)
        try:
            with _proof_directory(create=False) as directory:
                descriptor = os.open(_proof_name(pid, pidfd), _FILE_FLAGS, dir_fd=directory)
                with os.fdopen(descriptor, "rb") as handle:
                    info = os.fstat(handle.fileno())
                    if not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink) != (0, gid, 0o440, 1):
                        return None
                    data = handle.read(_MAX_PROOF + 1)
                    proof = json.loads(data) if len(data) <= _MAX_PROOF else None
            if not isinstance(proof, dict) or set(proof) != {"issuer", "issuer_pidfs", "subject", "binding"}:
                return None
            issuer_fd = os.pidfd_open(proof["issuer"])
            try:
                subject = proof["subject"]
                if (proof["issuer_pidfs"] != list(pidfs_identity(issuer_fd)) or not _alive(issuer_fd)
                        or subject != _observe(pid, pidfd, home, subject["session_id"], gid)
                        or subject["uid"] != owner_uid or not _alive(issuer_fd)):
                    return None
                binding = QueenProcessBinding(session_id=subject["session_id"], **proof["binding"])
                return binding if all(isinstance(value, str) and value for value in (
                    binding.principal_id, binding.repository_id, binding.profile_id, binding.lease_id,
                )) else None
            finally:
                os.close(issuer_fd)
        finally:
            os.close(pidfd)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, LauncherError, QueenRuntimeError):
        return None


def read_queen_process_role(home: Path, *, pid: int | None = None) -> QueenProcessBinding | None:
    """Return the binding attested for the current process and active Root lease."""
    return _read_role_for_uid(home, os.getppid() if pid is None else pid, os.geteuid())


def inspect_queen_process_role(home: Path, pid: int) -> QueenProcessBinding | None:
    """Read the same live binding from the trusted host operator namespace."""
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt"):
        _deny()
    return _read_role_for_uid(home, pid, home.stat().st_uid)


@contextmanager
def hold_queen_relay_role(
    home: Path, relay_pid: int,
) -> Iterator[tuple[QueenProcessBinding, Callable[[], None]]]:
    """Keep the relay and its Queen parent pinned across a Root owner operation."""
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt"):
        _deny()

    def relay_parent() -> int:
        proc = Path("/proc") / str(relay_pid)
        fields = dict(line.split(b":", 1) for line in _bounded(proc / "status", 32768).splitlines() if b":" in line)
        uid = home.stat().st_uid
        broker_gid = grp.getgrnam("the-hive-broker").gr_gid
        if (fields[b"Uid"].split() != [str(uid).encode()] * 4
                or str(broker_gid).encode() not in fields[b"Groups"].split()):
            _deny()
        parent = int(fields[b"PPid"])
        if parent <= 1:
            _deny()
        return parent

    relay_fd = os.pidfd_open(relay_pid)
    try:
        parent = relay_parent()
        parent_fd = os.pidfd_open(parent)
        try:
            binding = inspect_queen_process_role(home, parent)
            if binding is None:
                _deny()

            def revalidate() -> None:
                if (not _alive(relay_fd) or not _alive(parent_fd) or relay_parent() != parent
                        or inspect_queen_process_role(home, parent) != binding
                        or not _alive(relay_fd) or not _alive(parent_fd)):
                    _deny()

            revalidate()
            yield binding, revalidate
            revalidate()
        finally:
            os.close(parent_fd)
    finally:
        os.close(relay_fd)


def has_queen_process_role(home: Path, *, pid: int | None = None) -> bool:
    return read_queen_process_role(home, pid=pid) is not None
