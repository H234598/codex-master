"""Read only kernel reference metadata for one authorized maintenance user."""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import os
from pathlib import Path
import select
import socket
import struct
import sys


_HEADER = struct.Struct("!4sI32s")
_IDENTITY = struct.Struct("!QQ")
_PEERCRED = struct.Struct("3i")
_MAGIC = b"HWR1"
_PRODUCER_MAGIC = b"HPR1"
_PRODUCER_REQUEST = struct.Struct("!IQQQQ")
_IMPLEMENTATION = hashlib.sha256(Path(__file__).read_bytes()).digest()
_MAX_IDENTITIES = 250_000
_SOCKET_TIMEOUT = 8.0
_PRODUCER_SOCKET_TIMEOUT = 30.0
_MOUNT_REQUEST = struct.Struct("=IIQQQ")
_MOUNT_STAT_PREFIX = struct.Struct("=IIQIIQIIQQII")

CLEAR = b"C"
ACTIVE = b"A"
UNKNOWN = b"U"
REFERENCE_OBSERVER_SOCKET = Path("/run/the-hive/worktree-references.sock")


def _peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    return _PEERCRED.unpack(
        connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size)
    )


def _receive(connection: socket.socket, size: int) -> bytearray:
    data = bytearray(size)
    view = memoryview(data)
    while view:
        received = connection.recv_into(view)
        if not received:
            raise EOFError("incomplete maintenance reference request")
        view = view[received:]
    return data


def inspect_remotely(socket_path: Path, identities: set[tuple[int, int]]) -> bytes:
    """Ask a root-owned local observer. A missing or invalid answer fails closed."""
    if not 0 < len(identities) <= _MAX_IDENTITIES:
        return UNKNOWN
    try:
        header = _HEADER.pack(_MAGIC, len(identities), _IMPLEMENTATION)
        payload = b"".join(_IDENTITY.pack(*entry) for entry in identities)
    except struct.error:
        return UNKNOWN
    return _request(socket_path, header, payload)


def inspect_producer_remotely(
    socket_path: Path,
    namespace: tuple[int, int] | None,
    ram_device: int,
    *,
    pid: int = 0,
    start_ticks: int = 0,
) -> bytes:
    """Qualify host visibility or scan one exact producer namespace."""
    try:
        device, inode = namespace or (0, 0)
        payload = _PRODUCER_REQUEST.pack(pid, start_ticks, device, inode, ram_device)
    except struct.error:
        return UNKNOWN
    return _request(
        socket_path, _HEADER.pack(_PRODUCER_MAGIC, 1, _IMPLEMENTATION), payload,
        timeout=_PRODUCER_SOCKET_TIMEOUT,
    )


def begin_producer_teardown(
    socket_path: Path, namespace: tuple[int, int], ram_device: int, *, pid: int, start_ticks: int,
) -> socket.socket | None:
    """Keep the authenticated keeper pin alive for post-exit observations."""
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ready = False
    try:
        connection.settimeout(_PRODUCER_SOCKET_TIMEOUT)
        connection.connect(str(socket_path))
        if _peer_credentials(connection)[1] != 0:
            return None
        connection.sendall(_HEADER.pack(_PRODUCER_MAGIC, 2, _IMPLEMENTATION))
        connection.sendall(_PRODUCER_REQUEST.pack(pid, start_ticks, *namespace, ram_device))
        ready = connection.recv(2) == CLEAR
        return connection if ready else None
    except (OSError, struct.error):
        return None
    finally:
        if not ready:
            connection.close()


def inspect_after_producer_exit(connection: socket.socket) -> bytes:
    try:
        connection.sendall(b"E")
        verdict = connection.recv(2)
        return verdict if verdict in (CLEAR, ACTIVE) else UNKNOWN
    except OSError:
        return UNKNOWN


def _request(
    socket_path: Path, header: bytes, payload: bytes, *, timeout: float = _SOCKET_TIMEOUT
) -> bytes:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(str(socket_path))
            if _peer_credentials(connection)[1] != 0:
                return UNKNOWN
            connection.sendall(header)
            connection.sendall(payload)
            connection.shutdown(socket.SHUT_WR)
            response = connection.recv(2)
            return response if response in (CLEAR, ACTIVE) else UNKNOWN
    except OSError:
        return UNKNOWN


def _process_uids(process: Path) -> set[int]:
    with (process / "status").open("rb") as status:
        for line in status:
            if line.startswith(b"Uid:"):
                fields = line.split()[1:]
                if len(fields) == 4:
                    return {int(field) for field in fields}
                break
    raise ValueError("process uid metadata unavailable")


def _descriptor_inode(process: Path, descriptor: str) -> int:
    with (process / "fdinfo" / descriptor).open("rb") as info:
        for line in info:
            if line.startswith(b"ino:"):
                inode = int(line.split()[1])
                if inode >= 0:
                    return inode
                break
    raise ValueError("descriptor inode metadata unavailable")


def _reference_matches(path: Path, identities: set[tuple[int, int]]) -> bool:
    try:
        target = path.stat()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return (target.st_dev, target.st_ino) in identities


def _process_references(
    process: Path, identities: set[tuple[int, int]], inodes: set[int]
) -> bool:
    with os.scandir(process / "fd") as descriptors:
        for descriptor in descriptors:
            try:
                inode = _descriptor_inode(process, descriptor.name)
            except (OSError, ValueError):
                inode = None
            if inode is not None and inode not in inodes:
                # Reading procfs fdinfo does not invoke getattr on the target.
                # An unrelated FUSE mount can block stat indefinitely.
                continue
            try:
                if _reference_matches(Path(descriptor.path), identities):
                    return True
            except PermissionError:
                # Matching or unavailable inode metadata still requires a
                # conservative result when the kernel denies the full identity.
                if inode is None:
                    inode = _descriptor_inode(process, descriptor.name)
                if inode in inodes:
                    return True
    if any(
        _reference_matches(process / entry, identities) for entry in ("cwd", "root")
    ):
        return True
    with (process / "maps").open("rb") as mappings:
        for line in mappings:
            fields = line.split(None, 5)
            inode = int(fields[4])
            if inode < 0:
                raise ValueError("invalid mapping inode")
            if inode not in inodes:
                continue
            # maps reports the backing device on Btrfs. The map_files link
            # identifies the actual inode in its own subvolume.
            try:
                mapped = (process / "map_files" / os.fsdecode(fields[0])).stat()
            except (PermissionError, FileNotFoundError, ProcessLookupError):
                return True
            if mapped.st_ino != inode or (mapped.st_dev, inode) in identities:
                return True
    return False


def inspect_processes(identities: set[tuple[int, int]], uid: int) -> bytes:
    """A complete scan is required. Unknown live state cannot clear maintenance."""
    if uid <= 0 or not identities or any(inode <= 0 for _, inode in identities):
        return UNKNOWN
    inodes = {inode for _, inode in identities}
    try:
        with os.scandir("/proc") as processes:
            for entry in processes:
                if not entry.name.isdecimal():
                    continue
                process = Path(entry.path)
                try:
                    if uid in _process_uids(process) and _process_references(
                        process, identities, inodes
                    ):
                        return ACTIVE
                except (FileNotFoundError, ProcessLookupError):
                    if process.exists():
                        return UNKNOWN
    except (OSError, ValueError, IndexError):
        return UNKNOWN
    return CLEAR


def _identity(path: Path) -> tuple[int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino


def _task_inactive(task: Path) -> bool:
    try:
        rows = (task / "status").read_bytes().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        return True
    return any(
        row.split()[:2] in ([b"State:", b"Z"], [b"State:", b"X"], [b"Kthread:", b"1"])
        for row in rows
    )


def _mapped_ram(task: Path, ram_mm: tuple[int, int], limit: int) -> bool:
    with (task / "maps").open("rb") as maps:
        raw = maps.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("process mapping inventory too large")
    return any(
        tuple(int(component, 16) for component in line.split()[3].split(b":")) == ram_mm
        for line in raw.splitlines()
    )


def _descriptor_kernel_metadata(task: Path, descriptor: Path) -> tuple[int, int]:
    with (task / "fdinfo" / descriptor.name).open("rb") as stream:
        fields = {}
        for line in stream.read(65536).splitlines():
            name, sep, value = line.partition(b":")
            if sep and name in {b"mnt_id", b"ino"}:
                fields[name] = int(value)
                if len(fields) == 2:
                    return fields[b"mnt_id"], fields[b"ino"]
    raise ValueError("descriptor identity incomplete")


def _task_mount_rows(
    task: Path, limit: int,
) -> dict[int, tuple[bytes, bytes, bytes, frozenset[bytes]]]:
    with (task / "mountinfo").open("rb") as mountinfo:
        raw = mountinfo.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("process mount inventory too large")
    rows = {}
    for line in raw.splitlines():
        fields = line.split()
        mount = int(fields[0])
        separator = fields.index(b"-")
        if separator < 6 or len(fields) < separator + 4 or mount in rows:
            raise ValueError("process mount inventory invalid")
        flags = set(fields[5].split(b","))
        if any(row.startswith((b"shared:", b"master:", b"propagate_from:"))
               for row in fields[6:separator]):
            flags.add(b"propagating")
        rows[mount] = (fields[2], fields[4], fields[separator + 1], frozenset(flags))
    return rows


def _kernel_mount_devices(
    task: Path, namespace: tuple[int, int],
) -> dict[int, bytes]:
    """Read a namespace's whole mount table without entering the namespace."""
    if os.uname().machine not in {"x86_64", "aarch64"}:
        raise OSError("mount syscall ABI unqualified")
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    fd = os.open(task / "ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != namespace:
            raise ValueError("mount namespace changed")
        mounts = (ctypes.c_uint64 * 256)()
        output = ctypes.create_string_buffer(4096)
        cursor = 0
        devices = {}
        while True:
            request = ctypes.create_string_buffer(
                _MOUNT_REQUEST.pack(_MOUNT_REQUEST.size, fd, (1 << 64) - 1, cursor, 0)
            )
            count = syscall(
                ctypes.c_long(458), request, mounts, ctypes.c_size_t(len(mounts)),
                ctypes.c_ulong(0),
            )
            if not 0 <= count <= len(mounts) or len(devices) + count > 65536:
                raise OSError("namespace mount listing unavailable")
            for mount in mounts[:count]:
                if mount <= cursor:
                    raise ValueError("namespace mount listing out of order")
                cursor = mount
                request = ctypes.create_string_buffer(
                    _MOUNT_REQUEST.pack(_MOUNT_REQUEST.size, fd, mount, 3, 0)
                )
                result = syscall(
                    ctypes.c_long(457), request, output, ctypes.c_size_t(len(output)),
                    ctypes.c_ulong(0),
                )
                if result != 0:
                    raise OSError("namespace mount status unavailable")
                size, _, mask, major, minor, _, _, _, unique, _, old, _ = (
                    _MOUNT_STAT_PREFIX.unpack_from(output)
                )
                if (not _MOUNT_STAT_PREFIX.size <= size <= len(output)
                    or mask & 3 != 3 or unique != mount or old <= 0 or old in devices):
                    raise ValueError("namespace mount status invalid")
                devices[old] = f"{major}:{minor}".encode()
            if count < len(mounts):
                if not devices:
                    raise ValueError("namespace has no observable mounts")
                return devices
    finally:
        os.close(fd)


def _scan_producer_refs(
    namespace: tuple[int, int] | None, ram_device: int, keeper: int,
    *, require_mount_view: bool = False, proc_root: Path = Path("/proc"),
) -> bytes:
    """Check every visible task and pinned descriptor in the initial PID view."""
    max_mountinfo = 4 * 1024 * 1024
    ram_pair = (os.major(ram_device), os.minor(ram_device)) if ram_device else None
    ram_mm = ("%d:%d" % ram_pair).encode() if ram_pair else None
    inspected = 0
    namespace_tasks: dict[tuple[int, int], Path] = {}
    complete_namespaces: dict[tuple[int, int], dict[int, bytes]] = {}
    unresolved_mounts = set()
    try:
        for process in proc_root.iterdir():
            if not process.name.isdecimal():
                continue
            is_keeper = int(process.name) == keeper
            try:
                tasks = tuple((process / "task").iterdir())
            except (FileNotFoundError, ProcessLookupError):
                tasks = ()
            if not tasks:
                try:
                    process.stat()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                return UNKNOWN
            for task in tasks:
                try:
                    task_namespace = _identity(task / "ns/mnt")
                    if task_namespace == namespace and not is_keeper:
                        return ACTIVE
                    mounts = None
                    if require_mount_view or (ram_mm and not is_keeper):
                        try:
                            mounts = _task_mount_rows(task, max_mountinfo)
                        except ValueError:
                            mounts = {}
                        if ram_mm and any(row[0] == ram_mm for row in mounts.values()):
                            return ACTIVE
                        if not mounts and _task_inactive(task):
                            continue
                        namespace_tasks[task_namespace] = task
                        # A chroot may hide mounts (even all mountinfo rows).
                        # Only a peer rooted at / may supply its missing view.
                        if (any(row[1] == b"/" for row in mounts.values())
                            and os.readlink(task / "root") == "/"
                            and _identity(task / "ns/mnt") == task_namespace):
                            complete_namespaces[task_namespace] = {
                                mount: row[0] for mount, row in mounts.items()
                            }
                    for descriptor in (task / "fd").iterdir():
                        inspected += 1
                        if inspected > 262144:
                            return UNKNOWN
                        try:
                            device, inode = _identity(descriptor)
                        except (FileNotFoundError, ProcessLookupError, PermissionError):
                            # Some filesystems reject stat even for the observer.
                            # A mount and inode from the kernel can still bind it.
                            try:
                                mount, inode = _descriptor_kernel_metadata(task, descriptor)
                            except (FileNotFoundError, ProcessLookupError):
                                continue
                            if namespace is not None and inode == namespace[1]:
                                return ACTIVE
                            if ram_mm and not is_keeper:
                                if mounts is None or mount not in mounts:
                                    unresolved_mounts.add((task_namespace, mount))
                                elif mounts[mount][0] == ram_mm:
                                    return ACTIVE
                            continue
                        if (device, inode) == namespace or (device == ram_device and ram_mm and not is_keeper):
                            return ACTIVE
                    if ram_pair and not is_keeper:
                        if any(_identity(task / name)[0] == ram_device for name in ("cwd", "root")):
                            return ACTIVE
                        if _mapped_ram(task, ram_pair, max_mountinfo):
                            return ACTIVE
                except (FileNotFoundError, ProcessLookupError):
                    if not _task_inactive(task):
                        return UNKNOWN
    except (OSError, ValueError, IndexError, OverflowError):
        return UNKNOWN
    try:
        for task_namespace in namespace_tasks.keys() - complete_namespaces.keys():
            devices = _kernel_mount_devices(namespace_tasks[task_namespace], task_namespace)
            if ram_mm and ram_mm in devices.values():
                return ACTIVE
            complete_namespaces[task_namespace] = devices
    except (OSError, ValueError, struct.error):
        return UNKNOWN
    for task_namespace, mount in unresolved_mounts:
        row = complete_namespaces.get(task_namespace, {}).get(mount)
        if row is None:
            return UNKNOWN
        if row == ram_mm:
            return ACTIVE
    return CLEAR


def _process_parent_and_start(process: Path) -> tuple[int, int]:
    _, sep, fields = (process / "stat").read_bytes().rpartition(b") ")
    if not sep:
        raise ValueError("process stat unavailable")
    columns = fields.split()
    return int(columns[1]), int(columns[19])


def _keeper_has_private_ram(process: Path, device: int) -> bool:
    descriptor = os.open(process / "root/tmp", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if os.fstat(descriptor).st_dev != device:
            return False
        mount, _ = _descriptor_kernel_metadata(Path("/proc/self"), Path(str(descriptor)))
        entry = _task_mount_rows(process, 4 * 1024 * 1024).get(mount)
        dev = f"{os.major(device)}:{os.minor(device)}".encode()
        return (entry is not None and entry[:3] == (dev, b"/tmp", b"tmpfs")
                and {b"nodev", b"nosuid", b"noexec"}.issubset(entry[3])
                and b"propagating" not in entry[3])
    finally:
        os.close(descriptor)


def _inspect_producer_request(
    peer_pid: int, uid: int, *, pid: int, start: int, device: int, inode: int, ram: int,
    teardown: socket.socket | None = None,
) -> bytes | None:
    if (peer_pid <= 0 or uid <= 0 or pid <= 0 or start <= 0
        or bool(device) != bool(inode)
        or (not inode and (ram not in (0, 1) or teardown is not None))):
        return UNKNOWN
    namespace = (device, inode) if inode else None
    initial = _identity(Path("/proc/1/ns/pid"))
    if _identity(Path(f"/proc/{peer_pid}/ns/pid")) != initial:
        return UNKNOWN
    process = Path(f"/proc/{pid}")
    peer = Path(f"/proc/{peer_pid}")
    with contextlib.ExitStack() as cleanup:
        pidfd = os.pidfd_open(pid)
        cleanup.callback(os.close, pidfd)
        poll = select.poll()
        poll.register(pidfd, select.POLLIN)
        parent, live_start = _process_parent_and_start(process)
        if poll.poll(0) or live_start != start or uid not in _process_uids(process):
            return UNKNOWN
        if namespace is None:
            if _identity(process / "ns/pid") != initial:
                return UNKNOWN
            verdict = _scan_producer_refs(None, 0, 0, require_mount_view=bool(ram))
        else:
            if (parent != peer_pid or _identity(process / "ns/mnt") != namespace
                or _identity(peer / "ns/mnt") == namespace
                or _identity(process / "ns/pid") == initial
                or _identity(process / "ns/user") == _identity(peer / "ns/user")):
                return UNKNOWN
            if ram and not _keeper_has_private_ram(process, ram):
                return UNKNOWN
            verdict = _scan_producer_refs(namespace, ram, pid)
        if poll.poll(0):
            return UNKNOWN
        if teardown is None or verdict != CLEAR:
            return verdict
        teardown.sendall(CLEAR)
        if teardown.recv(1) != b"E" or not poll.poll(0):
            return UNKNOWN
        return _scan_producer_refs(namespace, ram, 0)


def serve(connection: socket.socket, authorized_uid: int) -> None:
    """Serve one authenticated connection. No paths or process data cross it."""
    connection.settimeout(_SOCKET_TIMEOUT)
    try:
        peer_pid, peer_uid, _ = _peer_credentials(connection)
        if (
            os.geteuid() != 0
            or authorized_uid <= 0
            or peer_uid != authorized_uid
        ):
            connection.sendall(UNKNOWN)
            return
        header = _receive(connection, _HEADER.size)
        magic, count, implementation = _HEADER.unpack(header)
        if implementation != _IMPLEMENTATION:
            connection.sendall(UNKNOWN)
            return
        if magic == _PRODUCER_MAGIC and count in (1, 2):
            connection.settimeout(_PRODUCER_SOCKET_TIMEOUT)
            pid, start, device, inode, ram = _PRODUCER_REQUEST.unpack(
                _receive(connection, _PRODUCER_REQUEST.size)
            )
            if count == 1 and connection.recv(1):
                connection.sendall(UNKNOWN)
                return
            verdict = _inspect_producer_request(
                peer_pid, peer_uid, pid=pid, start=start, device=device, inode=inode, ram=ram,
                teardown=connection if count == 2 else None,
            )
            if verdict is not None:
                connection.sendall(verdict)
            return
        if magic != _MAGIC or not 0 < count <= _MAX_IDENTITIES:
            connection.sendall(UNKNOWN)
            return
        pairs = set(_IDENTITY.iter_unpack(_receive(connection, count * _IDENTITY.size)))
        if len(pairs) != count or connection.recv(1):
            connection.sendall(UNKNOWN)
            return
        connection.sendall(inspect_processes(pairs, authorized_uid))
    except (EOFError, OSError, ValueError, IndexError, OverflowError, struct.error):
        return


if __name__ == "__main__":
    # systemd socket activation passes the connected stream as stdin.
    if len(sys.argv) != 2 or not sys.argv[1].isdecimal():
        raise SystemExit(2)
    with socket.socket(fileno=sys.stdin.fileno()) as stream:
        serve(stream, int(sys.argv[1]))
