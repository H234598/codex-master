from hashlib import sha256
from pathlib import Path
from io import BytesIO
import subprocess
from zipfile import ZipFile

import pytest

from the_hive import fleet_control_release_assembly_v2 as assembly
from the_hive.fleet_control_release_v2 import verify_systemd_units_payload


def _git(repo: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["/usr/bin/git", "-C", str(repo), *arguments],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _write(repo: Path, path: str, mode: int, data: bytes) -> None:
    file = repo / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data)
    file.chmod(mode)


@pytest.mark.parametrize(("missing", "worker_layout"), (
    (None, "absent"), ("helper", "absent"), (None, "complete"), (None, "partial"),
    ("policy", "complete"), ("legacy_policy", "absent"),
    (None, "project"), (None, "partial_project"),
))
def test_assembly_uses_the_pin_and_requires_the_v2_helper(tmp_path, missing, worker_layout):
    repo = tmp_path / "repository"
    repo.mkdir()
    _git(repo, "init", "--quiet", "--template=")
    _write(
        repo, "pyproject.toml", 0o644, b'[project]\nname="the-hive"\nversion="1.7.3"\n'
    )
    _write(repo, "src/the_hive/__init__.py", 0o644, b"# approved\n")
    policies = {
        "src/the_hive/markdown/common.md": b"# Approved common policy\n",
        "src/the_hive/markdown/runtime-migration-policy-v1.json": b'{"fixture":true}\n',
    }
    if missing == "legacy_policy":
        policies.clear()
    for path, data in policies.items():
        if missing != "policy" or not path.endswith(".json"):
            _write(repo, path, 0o644, data)
    _write(repo, "src/the_hive/markdown/extra.md", 0o644, b"# Omit unrelated data\n")
    for path, mode in assembly._CANARY_HELPER_MODES.items():
        source = path.replace("systemd/", "systemd/v2/", 1)
        if missing == "helper" and source == assembly._ENTRYPOINT:
            source = path
        _write(repo, source, mode, f"fixture {source}\n".encode())
    for path, mode in assembly._CANARY_SYSTEMD_MODES.items():
        source = assembly._unit_source(path)
        _write(repo, source, mode, f"fixture {source}\n".encode())
    worker_paths = sorted(assembly._WORKER_SYSTEMD_MODES.keys() - assembly._CANARY_SYSTEMD_MODES.keys())
    project_paths = sorted(assembly._WORKER_PROJECT_SYSTEMD_MODES.keys() - assembly._WORKER_SYSTEMD_MODES.keys())
    if worker_layout != "absent":
        paths = worker_paths[:1] if worker_layout == "partial" else worker_paths
        if worker_layout in {"project", "partial_project"}:
            paths += project_paths if worker_layout == "project" else project_paths[:1]
        for path in paths:
            source = assembly._unit_source(path)
            _write(repo, source, assembly._WORKER_PROJECT_SYSTEMD_MODES[path], f"fixture {source}\n".encode())
    for extension in ("te", "fc"):
        _write(
            repo,
            f"systemd/v2/selinux/the_hive_home_broker.{extension}",
            0o644,
            b"fixture\n",
        )
    _git(repo, "add", "--all")
    _git(
        repo,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "Fixture",
    )
    commit = _git(repo, "rev-parse", "HEAD")
    compiled = b"independently pinned policy fixture"
    policy_digest = sha256(compiled).hexdigest()
    assemble = assembly.assemble_control_release_v2
    if missing in {"helper", "policy"} or worker_layout in {"partial", "partial_project"}:
        with pytest.raises(
            assembly.ControlReleaseV2Error, match="control_v2_source_incomplete"
        ):
            assemble(repo, commit, compiled, approved_policy_sha256=policy_digest)
        return
    release = assemble(repo, commit, compiled, approved_policy_sha256=policy_digest)
    assert release.spec.payload_version == "1.7.3"
    runtime = next(bundle.raw for bundle in release.bundles if bundle.role == "python_runtime")
    with ZipFile(BytesIO(runtime)) as archive:
        assert {path: archive.read(path) for path in policies} == policies
        assert "src/the_hive/markdown/extra.md" not in archive.namelist()
    units = next(bundle.raw for bundle in release.bundles if bundle.role == "systemd_units")
    assert verify_systemd_units_payload(release.spec, units)
    with ZipFile(BytesIO(units)) as archive:
        assert set(archive.namelist()).intersection(worker_paths) == (
            set(worker_paths) if worker_layout in {"complete", "project"} else set()
        )
        assert set(archive.namelist()).intersection(project_paths) == (
            set(project_paths) if worker_layout == "project" else set()
        )
    _write(repo, "src/the_hive/__init__.py", 0o644, b"# dirty\n")
    _write(repo, "src/the_hive/untracked.py", 0o644, b"# untracked\n")
    assert (
        assemble(repo, commit, compiled, approved_policy_sha256=policy_digest)
        == release
    )
    with pytest.raises(
        assembly.ControlReleaseV2Error, match="control_v2_source_unavailable"
    ):
        assemble(
            repo, commit, compiled + b" changed", approved_policy_sha256=policy_digest
        )
