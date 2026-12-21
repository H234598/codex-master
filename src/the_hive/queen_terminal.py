"""Verify the GNU Screen terminal used by the local Queen launcher."""

import hashlib
import os
from pathlib import Path
import stat

from the_hive.queen_role import _alive
from the_hive.queen_runtime import QueenRuntimeError


def _unverified() -> QueenRuntimeError:
    return QueenRuntimeError("queen_operator_hivescreen_unverified")


def _terminal_parent(pid: int) -> tuple[int, int]:
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b") ", 1)[1].split()
    return int(fields[1]), int(fields[4])


def _sudo_terminal_relay(child: int, parent: int) -> bool:
    sudo = os.stat("/usr/bin/sudo")
    return all(
        os.stat(f"/proc/{pid}").st_uid == 0
        and os.path.samestat(os.stat(f"/proc/{pid}/exe"), sudo)
        for pid in (child, parent)
    )


def _screen_ancestor(pid: int, terminal_device: int) -> tuple[int, int, bool]:
    parent, tty = _terminal_parent(pid)
    if not tty or tty != terminal_device:
        raise _unverified()
    sudo_relay = False
    for _ in range(64):
        if parent <= 1:
            break
        next_parent, next_tty = _terminal_parent(parent)
        if not next_tty:
            return parent, tty, sudo_relay
        if next_tty != tty:
            if sudo_relay or not _sudo_terminal_relay(pid, parent):
                raise _unverified()
            tty, sudo_relay = next_tty, True
        pid, parent = parent, next_parent
    raise _unverified()


def _file_digest(path: Path) -> bytes:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def _screen_descriptors(process: Path, socket_path: Path, tty: int) -> bool:
    with (process / "net/unix").open(encoding="utf-8", errors="surrogateescape") as sockets:
        identities = {
            fields[6]
            for line in sockets
            if len(fields := line.split(maxsplit=7)) == 8
            and fields[3] == "00010000"
            and fields[7].rstrip("\n") == str(socket_path)
        }
    if len(identities) != 1:
        return False
    endpoint = f"socket:[{identities.pop()}]"
    master = b"tty-index:\t" + str(os.minor(tty)).encode()
    socket_held = master_held = False
    for descriptor in (process / "fd").iterdir():
        try:
            target = os.readlink(descriptor)
            if target == endpoint:
                socket_held = True
            elif target in {"/dev/ptmx", "/dev/pts/ptmx"}:
                info = (process / "fdinfo" / descriptor.name).read_bytes()
                master_held |= master in info.splitlines()
        except FileNotFoundError:
            continue
        if socket_held and master_held:
            return True
    return False


def _attest_screen_server(pid: int, tty: int, uid: int) -> None:
    process = Path(f"/proc/{pid}")
    screen = Path("/usr/bin/screen")
    install = screen.stat()
    area = Path(f"/run/user/{uid}/screen-user")
    endpoint = area / f"{pid}.hive"
    pidfd = os.pidfd_open(pid)
    try:
        directory, entry = area.lstat(), endpoint.lstat()
        if (
            process.stat().st_uid != uid
            or not os.path.samestat((process / "ns/mnt").stat(), Path("/proc/self/ns/mnt").stat())
            or not stat.S_ISREG(install.st_mode)
            or install.st_uid != 0
            or install.st_mode & 0o022
            or _file_digest(process / "exe") != _file_digest(screen)
            or not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != uid
            or directory.st_mode & 0o077
            or not stat.S_ISSOCK(entry.st_mode)
            or entry.st_uid != uid
            or entry.st_mode & 0o077
            or not _screen_descriptors(process, endpoint, tty)
            or not os.path.samestat(entry, endpoint.lstat())
            or not _alive(pidfd)
        ):
            raise _unverified()
    finally:
        os.close(pidfd)


def require_hivescreen_terminal(terminal: int, uid: int) -> None:
    """Require the foreground terminal to lead to the registered Screen socket."""
    try:
        info = os.fstat(terminal)
        pid, tty, sudo_relay = _screen_ancestor(os.getpid(), info.st_rdev)
        if info.st_uid != uid and (info.st_uid != 0 or not sudo_relay):
            raise _unverified()
        _attest_screen_server(pid, tty, uid)
    except (IndexError, OSError, ValueError) as error:
        raise _unverified() from error
