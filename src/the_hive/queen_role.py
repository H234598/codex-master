"""Root-owned proof of one running Queen, bound to the kernel and its Home."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from typing import TYPE_CHECKING
from dataclasses import asdict, dataclass
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
from uuid import UUID

from the_hive.codex_usage_credential_authority import QueenAccessLease, _metadata
from the_hive.fleet_agent_launch_service_v2 import LauncherError, pidfs_identity
from the_hive.native_original import NativeBindingError
from the_hive.queen_runtime import (
    DEFAULT_QUEEN_HOME_ROOT,
    QueenRuntimeError,
    QueenRuntimeHome,
)

if TYPE_CHECKING:
    from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer
    from the_hive.native_owner_witness import NativeMcpRequester


_PARENT = Path("/run/the-hive")
_DIRECTORY = "queen-roles"
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_SEARCH_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_MAX_PROOF = 4096
_NATIVE_MCP_UNIT = "the-hive-native-mcp.service"
_NATIVE_MCP_PEER_PREFIX = "HIVE_NATIVE_QUEEN_MCP "
QUEEN_START_ENV = "THE_HIVE_QUEEN_START_ID"


@dataclass(frozen=True, slots=True)
class QueenProcessBinding:
    principal_id: str
    repository_id: str
    profile_id: str
    lease_id: str
    session_id: str | None
    start_id: str | None = None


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
        if _bounded(Path(f"/proc/self/{kind}_map"), 256).split() != [
            b"0",
            b"0",
            b"4294967295",
        ]:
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
                # The relay can look up a named proof without listing this directory.
                # Access to each proof is restricted to Root and the broker group.
                os.fchmod(directory, 0o711)  # nosec B103
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                _deny()
            yield directory
        finally:
            os.close(directory)
    finally:
        os.close(parent)


def _queen_command(
    proc: Path,
    home: Path,
    session_id: str | None,
    start_id: str | None,
) -> bytes:
    command = _bounded(proc / "cmdline", 65536)
    argv = command.split(b"\0")[1:]
    environment = _bounded(proc / "environ", 262144).split(b"\0")
    homes = [entry for entry in environment if entry.startswith(b"CODEX_HOME=")]
    if homes != [b"CODEX_HOME=" + os.fsencode(home)] or any(
        entry.startswith((b"OPENAI_API_KEY=", b"CODEX_ACCESS_TOKEN="))
        for entry in environment
    ):
        _deny()
    start_key = QUEEN_START_ENV.encode() + b"="
    starts = [entry for entry in environment if entry.startswith(start_key)]
    if start_id is None:
        assert session_id is not None
        if starts or b"resume" not in argv or session_id.encode() not in argv:
            _deny()
    elif (
        starts != [start_key + start_id.encode()]
        or argv[:1] != [b"--no-daemon"]
        or b"resume" in argv
    ):
        _deny()
    return command


def _observe(
    pid: int,
    pidfd: int,
    home: Path,
    session_id: str | None,
    gid: int,
    *,
    start_id: str | None = None,
) -> dict[str, object]:
    request_id = session_id if session_id is not None else start_id
    if (
        (session_id is None) == (start_id is None)
        or request_id is None
        or str(UUID(request_id)) != request_id
        or home.resolve(strict=True) != home
    ):
        _deny()
    if not _alive(pidfd):
        _deny()
    proc = Path("/proc") / str(pid)
    status = dict(
        line.split(b":", 1)
        for line in _bounded(proc / "status", 32768).splitlines()
        if b":" in line
    )
    home_info = home.stat()
    uid = home_info.st_uid
    uids = status[b"Uid"].split()
    if (
        uid == 0
        or not stat.S_ISDIR(home_info.st_mode)
        or stat.S_IMODE(home_info.st_mode) != 0o700
        or uids != [str(uid).encode()] * 4
        or str(gid).encode() not in status[b"Groups"].split()
    ):
        _deny()
    command = _queen_command(proc, home, session_id, start_id)
    auth = (home / "auth.json").lstat()
    if (
        not stat.S_ISREG(auth.st_mode)
        or auth.st_uid != uid
        or auth.st_nlink != 1
        or stat.S_IMODE(auth.st_mode) != 0o400
    ):
        _deny()
    claim = {
        "pid": pid,
        "pidfs": list(pidfs_identity(pidfd)),
        "uid": uid,
        "boot": _bounded(Path("/proc/sys/kernel/random/boot_id"), 64)
        .strip()
        .decode("ascii"),
        "home": str(home),
        "home_inode": _inode(home_info),
        "argv_sha256": hashlib.sha256(command).hexdigest(),
        "executable": _inode((proc / "exe").stat()),
        "auth": list(_metadata(auth)),
        "session_id": session_id,
    }
    if start_id is not None:
        claim["start_id"] = start_id
    if not _alive(pidfd):
        _deny()
    return claim


def _proof_name(pid: int, pidfd: int) -> str:
    return f"queen-{pid}-{pidfs_identity(pidfd)[1]}.json"


@contextmanager
def hold_queen_principal(principal_id: str) -> Iterator[None]:
    """Reserve one logical Queen before publishing credentials or starting Codex."""
    _initial_namespace()
    if os.geteuid() != 0:
        _deny()
    name = "principal-" + hashlib.sha256(principal_id.encode()).hexdigest() + ".lock"
    gid = grp.getgrnam("the-hive-broker").gr_gid
    with _proof_directory(create=True) as directory:
        descriptor = os.open(
            name,
            _FILE_FLAGS | os.O_RDWR | os.O_CREAT,
            0o600,
            dir_fd=directory,
        )
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or (
                info.st_uid,
                info.st_gid,
                info.st_nlink,
                stat.S_IMODE(info.st_mode),
            ) != (0, 0, 1, 0o600):
                _deny()
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise QueenRuntimeError(
                    "queen_launch_principal_already_active"
                ) from error
            # A Queen published by the predecessor may still be alive without this lock.
            for entry in os.listdir(directory):
                match = re.fullmatch(r"queen-([1-9][0-9]*)-[0-9]+\.json", entry)
                if match is None:
                    continue
                pid = int(match[1])
                try:
                    pidfd = os.pidfd_open(pid)
                except ProcessLookupError:
                    continue
                try:
                    if _proof_name(pid, pidfd) != entry:
                        continue
                    try:
                        proof = _read_process_proof(pid, pidfd, gid)
                    except FileNotFoundError:
                        continue
                    if (
                        proof is not None
                        and proof["binding"]["principal_id"] == principal_id
                        and _alive(pidfd)
                    ):
                        raise QueenRuntimeError("queen_launch_principal_already_active")
                finally:
                    os.close(pidfd)
            yield
        finally:
            os.close(descriptor)


@contextmanager
def grant_queen_process_role(
    runtime: QueenRuntimeHome,
    lease: QueenAccessLease,
    pid: int,
    executable: Path,
    *,
    owned_resume_session: str | None = None,
) -> Iterator[None]:
    """The Root launch owner keeps this open for the verified process lifetime."""
    _initial_namespace()
    if (
        os.geteuid() != 0
        or runtime.profile_id != lease.profile.profile_id
        or os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
    ):
        _deny()
    gid = grp.getgrnam("the-hive-broker").gr_gid
    session_id = (
        runtime.resume_source.session_id
        if runtime.resume_source
        else owned_resume_session
    )
    start_id = None
    if session_id is None:
        if not runtime.lease_id.startswith("start-"):
            _deny()
        start_id = runtime.lease_id.removeprefix("start-")
    pidfd = os.pidfd_open(pid)
    try:
        subject = _observe(
            pid, pidfd, runtime.codex_home, session_id, gid, start_id=start_id
        )
        if (
            subject["executable"] != _inode(executable.stat())
            or subject["home_inode"] != [lease.home.dev, lease.home.ino]
            or subject["auth"] != list(lease.auth_fingerprint)
        ):
            _deny()
        issuer = os.getpid()
        issuer_fd = os.pidfd_open(issuer)
        try:
            binding = {
                "principal_id": runtime.principal_id,
                "repository_id": runtime.repository_id,
                "profile_id": runtime.profile_id,
                "lease_id": runtime.lease_id,
            }
            record = {
                "issuer": issuer,
                "issuer_pidfs": list(pidfs_identity(issuer_fd)),
                "subject": subject,
                "binding": binding,
            }
        finally:
            os.close(issuer_fd)
        with _proof_directory(create=True) as directory:
            name = _proof_name(pid, pidfd)
            data = (json.dumps(record, sort_keys=True) + "\n").encode()
            descriptor = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=directory,
            )
            try:
                if len(data) > _MAX_PROOF or os.write(descriptor, data) != len(data):
                    _deny()
                os.fchown(descriptor, 0, gid)
                os.fchmod(descriptor, 0o440)
                os.fsync(descriptor)
                if (
                    _observe(
                        pid,
                        pidfd,
                        runtime.codex_home,
                        session_id,
                        gid,
                        start_id=start_id,
                    )
                    != subject
                ):
                    _deny()
                yield
            finally:
                try:
                    if _inode(
                        os.stat(name, dir_fd=directory, follow_symlinks=False)
                    ) != _inode(os.fstat(descriptor)):
                        _deny()
                    os.unlink(name, dir_fd=directory)
                finally:
                    os.close(descriptor)
    finally:
        os.close(pidfd)


def _read_process_proof(pid: int, pidfd: int, gid: int) -> dict | None:
    with _proof_directory(create=False) as directory:
        descriptor = os.open(_proof_name(pid, pidfd), _FILE_FLAGS, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or (
                info.st_uid,
                info.st_gid,
                stat.S_IMODE(info.st_mode),
                info.st_nlink,
            ) != (0, gid, 0o440, 1):
                return None
            data = handle.read(_MAX_PROOF + 1)
    proof = json.loads(data) if len(data) <= _MAX_PROOF else None
    if isinstance(proof, dict) and set(proof) == {
        "issuer",
        "issuer_pidfs",
        "subject",
        "binding",
    }:
        return proof
    return None


def _read_role_for_uid(
    home: Path, pid: int, owner_uid: int
) -> QueenProcessBinding | None:
    try:
        _initial_namespace()
        gid = grp.getgrnam("the-hive-broker").gr_gid
        pidfd = os.pidfd_open(pid)
        try:
            proof = _read_process_proof(pid, pidfd, gid)
            if proof is None:
                return None
            issuer_fd = os.pidfd_open(proof["issuer"])
            try:
                subject = proof["subject"]
                if (
                    proof["issuer_pidfs"] != list(pidfs_identity(issuer_fd))
                    or not _alive(issuer_fd)
                    or subject
                    != _observe(
                        pid,
                        pidfd,
                        home,
                        subject["session_id"],
                        gid,
                        start_id=subject.get("start_id"),
                    )
                    or subject["uid"] != owner_uid
                    or not _alive(issuer_fd)
                ):
                    return None
                binding = QueenProcessBinding(
                    session_id=subject["session_id"],
                    start_id=subject.get("start_id"),
                    **proof["binding"],
                )
                return (
                    binding
                    if all(
                        isinstance(value, str) and value
                        for value in (
                            binding.principal_id,
                            binding.repository_id,
                            binding.profile_id,
                            binding.lease_id,
                        )
                    )
                    else None
                )
            finally:
                os.close(issuer_fd)
        finally:
            os.close(pidfd)
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
        LauncherError,
        QueenRuntimeError,
    ):
        return None


def read_queen_process_role(
    home: Path, *, pid: int | None = None
) -> QueenProcessBinding | None:
    """Return the binding attested for the current process and active Root lease."""
    return _read_role_for_uid(home, os.getppid() if pid is None else pid, os.geteuid())


def inspect_queen_process_role(home: Path, pid: int) -> QueenProcessBinding | None:
    """Read the same live binding from the trusted host operator namespace."""
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/mnt") != os.readlink(
        "/proc/1/ns/mnt"
    ):
        _deny()
    return _read_role_for_uid(home, pid, home.stat().st_uid)


@contextmanager
def hold_queen_relay_role(
    home: Path,
    relay_pid: int,
) -> Iterator[tuple[QueenProcessBinding, Callable[[], None]]]:
    """Keep the relay and its Queen parent pinned across a Root owner operation."""
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/mnt") != os.readlink(
        "/proc/1/ns/mnt"
    ):
        _deny()

    def relay_parent() -> int:
        proc = Path("/proc") / str(relay_pid)
        fields = dict(
            line.split(b":", 1)
            for line in _bounded(proc / "status", 32768).splitlines()
            if b":" in line
        )
        uid = home.stat().st_uid
        broker_gid = grp.getgrnam("the-hive-broker").gr_gid
        if (
            fields[b"Uid"].split() != [str(uid).encode()] * 4
            or str(broker_gid).encode() not in fields[b"Groups"].split()
        ):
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
                if (
                    not _alive(relay_fd)
                    or not _alive(parent_fd)
                    or relay_parent() != parent
                    or inspect_queen_process_role(home, parent) != binding
                    or not _alive(relay_fd)
                    or not _alive(parent_fd)
                ):
                    _deny()

            revalidate()
            yield binding, revalidate
            revalidate()
        finally:
            os.close(parent_fd)
    finally:
        os.close(relay_fd)


def read_published_queen_binding(home: Path, *, pid: int) -> QueenProcessBinding | None:
    """Read the Root grant metadata. Tool access requires live supervisor confirmation."""
    try:
        _initial_namespace()
        gid = grp.getgrnam("the-hive-broker").gr_gid
        with ExitStack() as held:
            pidfd = os.pidfd_open(pid)
            held.callback(os.close, pidfd)
            proof = _read_process_proof(pid, pidfd, gid)
            if proof is None:
                return None
            subject = proof["subject"]
            issuer = os.pidfd_open(proof["issuer"])
            held.callback(os.close, issuer)
            if (
                subject["pid"] == pid
                and subject["pidfs"] == list(pidfs_identity(pidfd))
                and subject["uid"] == os.geteuid()
                and subject["home"] == str(home)
                and proof["issuer_pidfs"] == list(pidfs_identity(issuer))
                and _alive(issuer)
                and _alive(pidfd)
            ):
                return QueenProcessBinding(
                    session_id=subject["session_id"],
                    start_id=subject.get("start_id"),
                    **proof["binding"],
                )
    except (
        OSError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
        LauncherError,
        QueenRuntimeError,
    ):
        pass
    return None


def queen_role_published(home: Path, *, pid: int) -> bool:
    """Synchronize relay startup with the Root grant without reading protected proc data."""
    return read_published_queen_binding(home, pid=pid) is not None


def queen_binding_token(home: Path, binding: QueenProcessBinding) -> bytes:
    fields = asdict(binding)
    if binding.start_id is None:
        del fields["start_id"]
    payload = json.dumps([str(home), fields], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).digest()[:12]


def observe_supervised_queen(
    requester: NativeMcpRequester,
    connection: socket.socket,
) -> tuple[Path, QueenProcessBinding] | None:
    """Use the protected supervisor to inspect the live owner of this MCP stream."""
    if os.geteuid() != 0:
        return None
    relay = Path("/proc") / str(requester.process.pid)
    uid = requester.process.uid

    def parent() -> int:
        fields = dict(
            line.split(b":", 1)
            for line in _bounded(relay / "status", 32768).splitlines()
            if b":" in line
        )
        gid = grp.getgrnam("the-hive-broker").gr_gid
        if (
            fields[b"Uid"].split() != [str(uid).encode()] * 4
            or str(gid).encode() not in fields[b"Groups"].split()
        ):
            _deny()
        return int(fields[b"PPid"])

    try:
        requester.revalidate(connection)
        queen = parent()
        if queen <= 1:
            return None
        queen_fd = os.pidfd_open(queen)
        try:
            environment = _bounded(relay / "environ", 262144).split(b"\0")
            homes = [
                entry.removeprefix(b"CODEX_HOME=")
                for entry in environment
                if entry.startswith(b"CODEX_HOME=")
            ]
            if len(homes) != 1 or not homes[0].startswith(
                os.fsencode(DEFAULT_QUEEN_HOME_ROOT) + b"/"
            ):
                return None
            home = Path(os.fsdecode(homes[0]))
            if (
                home.name != "codex-home"
                or home.parent.parent != DEFAULT_QUEEN_HOME_ROOT
                or home.resolve(strict=True) != home
                or not _alive(queen_fd)
            ):
                return None
            binding = _read_role_for_uid(home, queen, uid)
            requester.revalidate(connection)
            if binding is not None and _alive(queen_fd) and parent() == queen:
                return home, binding
        finally:
            os.close(queen_fd)
    except (
        NativeBindingError,
        OSError,
        KeyError,
        TypeError,
        ValueError,
        QueenRuntimeError,
    ):
        pass
    return None


def _read_gateway_worker(
    supervisor: int, relay: int, relay_identity: tuple[int, int]
) -> tuple[int, tuple[int, int]]:
    journal = subprocess.run(
        [
            "/usr/bin/journalctl",
            "--boot",
            "--no-pager",
            "--quiet",
            "--output=cat",
            f"_SYSTEMD_UNIT={_NATIVE_MCP_UNIT}",
            "_UID=0",
            f"_PID={supervisor}",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
        timeout=5,
    )
    workers = set()
    for line in journal.stdout.splitlines():
        if line.startswith(_NATIVE_MCP_PEER_PREFIX):
            record = json.loads(line.removeprefix(_NATIVE_MCP_PEER_PREFIX))
            if record["relay_pid"] == relay and record["relay_pidfs"] == list(
                relay_identity
            ):
                workers.add((record["worker_pid"], tuple(record["worker_pidfs"])))
    live = []
    for pid, identity in workers:
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            continue
        try:
            if _alive(pidfd) and pidfs_identity(pidfd) == identity:
                live.append((pid, identity))
        finally:
            os.close(pidfd)
    if len(live) != 1:
        _deny()
    return live[0]


@contextmanager
def hold_queen_gateway_peer(
    home: Path,
    relay: int,
) -> Iterator[tuple[QueenProcessBinding, GatewaySocketPeer, Callable[[], None]]]:
    """Resolve the socket client from the current Root supervisor and live role."""
    from the_hive.dynamic_teamlead_gateway_socket import (
        GatewaySocketPeer,
        require_gateway_socket_peer,
    )

    def supervisor_pid() -> int:
        found = subprocess.run(
            [
                "/usr/bin/systemctl",
                "--system",
                "--no-ask-password",
                "show",
                "--property=MainPID",
                "--value",
                _NATIVE_MCP_UNIT,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=5,
        )
        return int(found.stdout)

    with (
        hold_queen_relay_role(home, relay) as (role, recheck_role),
        ExitStack() as held,
    ):
        try:
            supervisor = supervisor_pid()
            if supervisor <= 1:
                _deny()
            supervisor_fd = os.pidfd_open(supervisor)
            held.callback(os.close, supervisor_fd)
            relay_fd = os.pidfd_open(relay)
            held.callback(os.close, relay_fd)
            relay_identity = pidfs_identity(relay_fd)
            recheck_role()
            worker, worker_identity = _read_gateway_worker(
                supervisor, relay, relay_identity
            )
            worker_fd = os.pidfd_open(worker)
            held.callback(os.close, worker_fd)
            uid = home.stat().st_uid
            gid = os.stat(f"/proc/{relay}").st_gid
            broker = grp.getgrnam("the-hive-broker").gr_gid
            peer = GatewaySocketPeer(worker, uid, gid, *worker_identity)
            require_gateway_socket_peer(peer)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            subprocess.SubprocessError,
            LauncherError,
        ) as exc:
            raise QueenRuntimeError("queen_gateway_peer_unconfirmed") from exc

        def recheck() -> None:
            recheck_role()
            try:
                status = dict(
                    line.split(b":", 1)
                    for line in _bounded(
                        Path(f"/proc/{worker}/status"), 32768
                    ).splitlines()
                    if b":" in line
                )
                if (
                    supervisor_pid() != supervisor
                    or not _alive(supervisor_fd)
                    or not _alive(relay_fd)
                    or not _alive(worker_fd)
                    or pidfs_identity(worker_fd) != worker_identity
                    or int(status[b"PPid"]) != supervisor
                    or status[b"Uid"].split() != [str(uid).encode()] * 4
                    or status[b"Gid"].split() != [str(gid).encode()] * 4
                    or str(broker).encode() not in status[b"Groups"].split()
                ):
                    _deny()
            except (
                OSError,
                ValueError,
                KeyError,
                subprocess.SubprocessError,
                LauncherError,
            ) as exc:
                raise QueenRuntimeError("queen_gateway_peer_unconfirmed") from exc
            recheck_role()

        recheck()
        yield role, peer, recheck
        recheck()
