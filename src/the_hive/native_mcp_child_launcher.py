"""Start a pristine protected MCP child from a pinned, root-held release."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
import fcntl
import grp
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

from the_hive.fleet_agent_launch_service_v2 import pidfs_identity
from the_hive.native_mcp_bootstrap import verify_protected_mcp_view
from the_hive.native_codex_payload import NativeCodexPayload
from the_hive.native_original import NativeBindingError
from the_hive.native_owner_witness import (
    NativeMcpRequester, NativeWitnessProcess, open_registration_control_pair,
)
from the_hive.native_witness_supervisor import McpOwnerLauncher
from the_hive.queen_role import _NATIVE_MCP_PEER_PREFIX, observe_supervised_queen_home

_BOOTSTRAP = "src/the_hive/native_mcp_bootstrap.py"
_ENVIRONMENT_KEYS = frozenset({
    "HOME", "USER", "LOGNAME", "CODEX_HOME", "CODEX_MASTER_MCP_STATE", "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
})
_WORKER = """
import hashlib, json, os, sys, types
from pathlib import Path
config=json.loads(sys.argv[1])
fd=config.pop('bootstrap_fd')
size=config.pop('bootstrap_size')
raw=os.pread(fd,size+1,0)
os.close(fd)
if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=config.pop('bootstrap_sha256'):
    raise SystemExit(64)
module=types.ModuleType('protected_native_mcp_bootstrap')
sys.modules[module.__name__]=module
exec(compile(raw,'native_mcp_bootstrap.py','exec'),module.__dict__)
for key in ('image','private_origin'):
    config[key]=Path(config[key])
for key in ('groups','supervisor_credentials'):
    config[key]=tuple(config[key])
raise SystemExit(module.serve_protected_mcp_child(**config))
"""


def _stop_worker(worker: subprocess.Popen[bytes]) -> None:
    if worker.poll() is None:
        worker.terminate()
        try:
            worker.wait(timeout=2)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()


@contextmanager
def prepare_protected_mcp_launcher(
    *, image: Path, private_origin: Path, manifest_digest: str, uid: int, gid: int,
    groups: tuple[int, ...], environment: Mapping[str, str],
    native_codex: NativeCodexPayload | None = None,
) -> Iterator[McpOwnerLauncher]:
    """Prepare one trusted release and target identity, not caller launch arguments."""
    supervisor_python = sys.executable
    if os.geteuid() != 0 or not sys.flags.isolated or not os.path.isabs(supervisor_python):
        raise NativeBindingError("native_mcp_worker_supervisor")
    if (type(uid) is not int or uid <= 0 or type(gid) is not int or gid <= 0
            or any(type(group) is not int or group <= 0 for group in groups)
            or not environment.keys() <= _ENVIRONMENT_KEYS
            or any(not isinstance(value, str) or "\0" in value for value in environment.values())):
        raise NativeBindingError("native_mcp_worker_target")
    if native_codex is not None:
        # The worker must be able to reopen the same pinned path after UID/GID drop.
        native_codex.checked_stat(search_gids=frozenset((gid, *groups)))
    child_environment = {**environment, "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    verify_protected_mcp_view(image, private_origin, uid, manifest_digest)
    manifest_bytes = (image / ".the-hive-runtime-manifest.json").read_bytes()
    if "sha256:" + sha256(manifest_bytes).hexdigest() != manifest_digest:
        raise NativeBindingError("native_mcp_worker_manifest")
    expected = json.loads(manifest_bytes)["files"][_BOOTSTRAP]
    raw = (image / _BOOTSTRAP).read_bytes()
    if len(raw) != expected["size"] or sha256(raw).hexdigest() != expected["sha256"]:
        raise NativeBindingError("native_mcp_worker_bootstrap")
    with ExitStack() as held:
        bootstrap = os.memfd_create("hive-native-mcp-bootstrap", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        held.callback(os.close, bootstrap)
        if os.write(bootstrap, raw) != len(raw):
            raise NativeBindingError("native_mcp_worker_bootstrap")
        fcntl.fcntl(bootstrap, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                    | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        credentials = (os.getpid(), os.geteuid(), os.getegid())
        supervisor_pidfd = os.pidfd_open(credentials[0])
        held.callback(os.close, supervisor_pidfd)

        @contextmanager
        def launch(connection: socket.socket, requester: NativeMcpRequester):
            if requester.process.uid != uid or os.getpid() != credentials[0]:
                raise NativeBindingError("native_mcp_worker_target")
            requester.revalidate(connection)
            queen_home = observe_supervised_queen_home(requester, connection)
            worker_groups = groups
            if queen_home is not None:
                broker_group = grp.getgrnam("the-hive-broker").gr_gid
                worker_groups = tuple(dict.fromkeys((*groups, broker_group)))
            with ExitStack() as child_lifetime:
                control, child_control = open_registration_control_pair()
                child_lifetime.enter_context(control)
                child_lifetime.enter_context(child_control)
                spec = dict(image=str(image), private_origin=str(private_origin),
                            manifest_digest=manifest_digest, uid=uid, gid=gid, groups=worker_groups,
                            supervisor_credentials=credentials, supervisor_pidfd=supervisor_pidfd,
                            registration_control_fd=child_control.fileno(),
                            requester_connection_fd=connection.fileno(), bootstrap_fd=bootstrap,
                            bootstrap_size=len(raw), bootstrap_sha256=expected["sha256"])
                extra_fds = ()
                if native_codex is not None:
                    native_codex.checked_stat()
                    proof = native_codex.cache_proof
                    spec["native_codex"] = (str(native_codex.path), native_codex.reader,
                                            native_codex.sha256, native_codex.identity,
                                            proof.wire() if proof is not None else None)
                    extra_fds = (native_codex.reader,)
                worker = subprocess.Popen(
                    [supervisor_python, "-I", "-B", "-c", _WORKER, json.dumps(spec)],
                    stdin=connection, stdout=connection, cwd="/", env=child_environment,
                    pass_fds=(bootstrap, supervisor_pidfd, child_control.fileno(), connection.fileno(),
                              *extra_fds),
                )
                child_lifetime.callback(_stop_worker, worker)
                child_control.close()
                pidfd = os.pidfd_open(worker.pid)
                child_lifetime.callback(os.close, pidfd)
                if queen_home is not None:
                    if observe_supervised_queen_home(requester, connection) != queen_home:
                        raise NativeBindingError("native_mcp_queen_role_changed")
                    # The boot owner can reconcile the relay with the actual Gateway
                    # client. PID values alone cannot identify either process.
                    observation = {
                        "relay_pid": requester.process.pid,
                        "relay_pidfs": pidfs_identity(requester.process.pidfd),
                        "worker_pid": worker.pid,
                        "worker_pidfs": pidfs_identity(pidfd),
                    }
                    print(_NATIVE_MCP_PEER_PREFIX + json.dumps(observation, sort_keys=True), flush=True)
                yield control, NativeWitnessProcess(worker.pid, uid, gid, pidfd)

        yield launch
