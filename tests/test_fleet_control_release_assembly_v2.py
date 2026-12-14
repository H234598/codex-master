from hashlib import sha256
from pathlib import Path
import subprocess

import pytest

from the_hive import fleet_control_release_assembly_v2 as assembly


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


@pytest.mark.parametrize("missing", (False, True))
def test_assembly_uses_the_pin_and_requires_the_v2_helper(tmp_path, missing):
    repo = tmp_path / "repository"
    repo.mkdir()
    _git(repo, "init", "--quiet", "--template=")
    _write(
        repo, "pyproject.toml", 0o644, b'[project]\nname="the-hive"\nversion="1.7.3"\n'
    )
    _write(repo, "src/the_hive/__init__.py", 0o644, b"# approved\n")
    for path, mode in assembly._CANARY_HELPER_MODES.items():
        source = path.replace("systemd/", "systemd/v2/", 1)
        if missing and source == assembly._ENTRYPOINT:
            source = path
        _write(repo, source, mode, f"fixture {source}\n".encode())
    for path, mode in assembly._CANARY_SYSTEMD_MODES.items():
        source = assembly._unit_source(path)
        _write(repo, source, mode, f"fixture {source}\n".encode())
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
    if missing:
        with pytest.raises(
            assembly.ControlReleaseV2Error, match="control_v2_source_incomplete"
        ):
            assemble(repo, commit, compiled, approved_policy_sha256=policy_digest)
        return
    release = assemble(repo, commit, compiled, approved_policy_sha256=policy_digest)
    assert release.spec.payload_version == "1.7.3"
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
