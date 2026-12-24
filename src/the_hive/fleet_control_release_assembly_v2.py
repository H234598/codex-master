"""Assemble the four V2 roles from one approved Git tree and compiled policy."""

from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import tomllib

from the_hive.fleet_control_release_v2 import (
    BuiltControlReleaseV2,
    ControlReleaseV2Error,
    ReleasePayloadMemberV2,
    ReleasePayloadSourceV2,
    _CANARY_HELPER_MODES,
    _CANARY_SYSTEMD_MODES,
    _RUNTIME_POLICY_PATHS,
    _WORKER_SYSTEMD_MODES,
    _WORKER_PROJECT_SYSTEMD_MODES,
    build_control_release_v2,
)

_GIT_COMMIT = re.compile(r"[0-9a-f]{40}", re.ASCII)
_SOURCE_LIMIT = 48 * 1024 * 1024
_COMPILED_POLICY = "systemd/selinux/the_hive_home_broker.pp"
_ENTRYPOINT = "systemd/v2/libexec/the-hive-home-broker"


def _git(repo: Path, *arguments: str) -> bytes:
    try:
        result = subprocess.run(
            ("/usr/bin/git", "--no-replace-objects", "-C", os.fspath(repo), *arguments),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={
                "LC_ALL": "C",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
            close_fds=True,
            check=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        raise ControlReleaseV2Error("control_v2_source_unavailable") from None
    if len(result.stdout) > _SOURCE_LIMIT:
        raise ControlReleaseV2Error("control_v2_source_unavailable")
    return result.stdout


def _read_source_files(repo: Path, commit: str) -> dict[str, tuple[int, bytes]]:
    if _git(repo, "cat-file", "-t", commit) != b"commit\n":
        raise ControlReleaseV2Error("control_v2_source_unavailable")
    tree = _git(
        repo,
        "ls-tree",
        "-rz",
        "--full-tree",
        commit,
        "--",
        "pyproject.toml",
        "src/the_hive",
        "systemd/v2",
    )
    if not tree.endswith(b"\0"):
        raise ControlReleaseV2Error("control_v2_source_unavailable")
    files = {}
    source_bytes = 0
    try:
        for entry in tree.rstrip(b"\0").split(b"\0"):
            descriptor, path_bytes = entry.split(b"\t", 1)
            mode, kind, object_name = descriptor.decode("ascii").split(" ")
            path = path_bytes.decode("utf-8")
            if kind != "blob" or mode not in ("100644", "100755") or path in files:
                raise ValueError
            data = _git(repo, "cat-file", "blob", object_name)
            source_bytes += len(data)
            if source_bytes > _SOURCE_LIMIT:
                raise ValueError
            files[path] = (int(mode[-3:], 8), data)
    except ValueError:
        raise ControlReleaseV2Error("control_v2_source_unavailable") from None
    return files


def _unit_source(path: str) -> str:
    name = path.removeprefix("systemd/system/")
    if path.startswith("systemd/system/") and name.startswith("the-hive-v1-openai-"):
        return f"systemd/v2/openai-canary/{name}"
    return path.replace("systemd/", "systemd/v2/", 1)


def _select(
    files: dict[str, tuple[int, bytes]], source: str, target: str, mode: int
) -> ReleasePayloadSourceV2:
    try:
        actual_mode, raw = files[source]
    except KeyError:
        raise ControlReleaseV2Error("control_v2_source_incomplete") from None
    if actual_mode != mode:
        raise ControlReleaseV2Error("control_v2_source_mode_drift")
    return ReleasePayloadSourceV2(target, mode, raw)


def assemble_control_release_v2(
    repo: Path,
    commit: str,
    compiled_policy: bytes,
    *,
    approved_policy_sha256: str,
) -> BuiltControlReleaseV2:
    """Produce release bytes after the owner has qualified the exact source pins."""
    if (
        not repo.is_absolute()
        or type(commit) is not str
        or _GIT_COMMIT.fullmatch(commit) is None
        or type(compiled_policy) is not bytes
        or not compiled_policy
        or type(approved_policy_sha256) is not str
        or sha256(compiled_policy).hexdigest() != approved_policy_sha256
    ):
        raise ControlReleaseV2Error("control_v2_source_unavailable")
    files = _read_source_files(repo, commit)
    worker_paths = _WORKER_SYSTEMD_MODES.keys() - _CANARY_SYSTEMD_MODES.keys()
    worker_layout = any(_unit_source(path) in files for path in worker_paths)
    unit_modes = _WORKER_SYSTEMD_MODES if worker_layout else _CANARY_SYSTEMD_MODES
    project_paths = _WORKER_PROJECT_SYSTEMD_MODES.keys() - _WORKER_SYSTEMD_MODES.keys()
    if any(_unit_source(path) in files for path in project_paths):
        worker_layout = True
        unit_modes = _WORKER_PROJECT_SYSTEMD_MODES
    try:
        project = tomllib.loads(files["pyproject.toml"][1].decode("utf-8"))["project"]
        if project["name"] != "the-hive":
            raise ValueError
        version = project["version"]
    except (ValueError, KeyError, TypeError):
        raise ControlReleaseV2Error("control_v2_source_incomplete") from None

    runtime = (
        _select(files, _ENTRYPOINT, "bin/the-hive-home-broker", 0o755),
        *(
            _select(files, path, path, 0o644)
            for path in _RUNTIME_POLICY_PATHS if worker_layout or path in files
        ),
        *(
            _select(files, path, path, 0o644)
            for path in sorted(files)
            if path.startswith("src/the_hive/") and path.endswith(".py")
        ),
    )
    sources = {
        "python_runtime": runtime,
        "root_helpers": tuple(
            _select(files, path.replace("systemd/", "systemd/v2/", 1), path, mode)
            for path, mode in _CANARY_HELPER_MODES.items()
        ),
        "selinux_policy": (
            _select(
                files,
                "systemd/v2/selinux/the_hive_home_broker.te",
                "systemd/selinux/the_hive_home_broker.te",
                0o644,
            ),
            _select(
                files,
                "systemd/v2/selinux/the_hive_home_broker.fc",
                "systemd/selinux/the_hive_home_broker.fc",
                0o644,
            ),
            ReleasePayloadSourceV2(_COMPILED_POLICY, 0o644, compiled_policy),
        ),
        "systemd_units": tuple(
            _select(files, _unit_source(path), path, mode)
            for path, mode in unit_modes.items()
        ),
    }
    approved = {
        role: tuple(
            ReleasePayloadMemberV2(
                source.relative_path, sha256(source.data).hexdigest(), source.mode
            )
            for source in members
        )
        for role, members in sources.items()
    }
    return build_control_release_v2(version, sources, approved)
