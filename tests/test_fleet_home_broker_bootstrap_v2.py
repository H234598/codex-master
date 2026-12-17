from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from zipfile import ZipFile

import pytest

from test_fleet_control_release_v2 import (
    _approved_members,
    _offline_build,
    _release_sources,
    _release_stage,
)


_BOOTSTRAP = (
    Path(__file__).parents[1] / "systemd" / "v2" / "libexec" / "the_hive_bootstrap.py"
)
_MANIFEST = "codex-master-control-release-v2.json"
_ARCHIVE = "codex-master-control-v2-python-runtime.zip"


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _write(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


@contextmanager
def _generation(tmp_path, runtime_members=()):
    base = tmp_path / "home-broker"
    entries = _release_sources()
    entries["python_runtime"] += runtime_members
    release = _offline_build(entries)
    digest = _digest(release.manifest)
    target = base / "generations" / digest
    _write(target / _MANIFEST, release.manifest)
    for bundle in release.bundles:
        _write(target / bundle.filename, bundle.raw)
    for role in entries.values():
        for path, mode, data in role:
            _write(target / path, data, mode)
    for directory in (base, *[path for path in base.rglob("*") if path.is_dir()]):
        directory.chmod(0o755)
    (base / "current-v2").symlink_to(f"generations/{digest}")
    descriptor = os.open(base, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        yield base, target, descriptor, release
    finally:
        os.close(descriptor)


def _verify(bootstrap, base, descriptor):
    return bootstrap["_verify_generation"](
        descriptor, os.fspath(base), owner=(os.geteuid(), os.getegid())
    )


@pytest.mark.parametrize(
    "fault", (None, "collision", "staged_source", "published_source")
)
def test_publish_ready_stage_can_be_read_by_v2_bootstrap(tmp_path, fault):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    candidate = private / "candidate"
    entries = _release_sources()
    approved = _approved_members(entries)
    release = _offline_build(entries, approved)
    owner = (os.geteuid(), os.getegid())
    with _release_stage(candidate) as (descriptor, identity):
        prepared = stage._prepare_generation(
            descriptor,
            identity,
            release.spec,
            release.bundles,
            approved,
            owner=owner,
            publish_ready=True,
        )
        assert prepared.publish_ready and prepared.directory_identity == identity
    base = tmp_path / "home-broker"
    generations = base / "generations"
    generations.mkdir(parents=True)
    for path in (base, generations):
        path.chmod(0o755)
    digest = _digest(release.manifest)
    target = generations / digest
    if fault == "collision":
        target.mkdir(mode=0o755)
        (target / "foreign").write_bytes(b"preserve")
    if fault == "staged_source":
        source = candidate / "src/the_hive/sub/package.py"
        source.write_bytes(b"x" * source.stat().st_size)
    parent_fd = os.open(private, os.O_DIRECTORY | os.O_CLOEXEC)
    generations_fd = os.open(generations, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        arguments = (
            prepared,
            parent_fd,
            stage._identity(os.fstat(parent_fd)),
            candidate.name,
            generations_fd,
            stage._identity(os.fstat(generations_fd)),
        )
        if fault == "collision":
            with pytest.raises(
                stage._InstallStageError, match="stage_publication_unconfirmed"
            ):
                stage._publish_prepared_generation(*arguments, owner=owner)
            assert (target / "foreign").read_bytes() == b"preserve"
            assert candidate.stat().st_ino == identity[1]
            return
        if fault == "staged_source":
            with pytest.raises(
                stage._InstallStageError, match="stage_readback_unconfirmed"
            ):
                stage._publish_prepared_generation(*arguments, owner=owner)
            assert not target.exists() and candidate.stat().st_ino == identity[1]
            return
        published = stage._publish_prepared_generation(*arguments, owner=owner)
        assert published == digest
        assert target.stat().st_ino == identity[1]
        assert not candidate.exists()
    finally:
        os.close(generations_fd)
        os.close(parent_fd)
    assert not (base / "current-v2").exists()
    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    descriptor = os.open(base, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        pointer_base = stage._identity(os.fstat(descriptor))
        if fault == "published_source":
            source = target / "src/the_hive/sub/package.py"
            source.write_bytes(b"x" * source.stat().st_size)
            with pytest.raises(
                stage._InstallStageError, match="stage_readback_unconfirmed"
            ):
                stage._switch_active_generation(
                    descriptor, pointer_base, None, digest, owner=owner
                )
            assert not (base / "current-v2").is_symlink()
            return
        stage._switch_active_generation(
            descriptor, pointer_base, None, digest, owner=owner
        )
        assert _verify(bootstrap, base, descriptor).manifest_sha256 == digest
        (target / _MANIFEST).unlink()
        stage._switch_active_generation(
            descriptor, pointer_base, digest, None, owner=owner
        )
        assert not (base / "current-v2").is_symlink()
        assert target.is_dir()
    finally:
        os.close(descriptor)


def test_current_pointer_compares_predecessor_and_rolls_back(tmp_path):
    from the_hive import fleet_home_broker_install_stage_v2 as stage

    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    owner = (os.geteuid(), os.getegid())
    with _generation(tmp_path) as (base, old, descriptor, _):
        entries = _release_sources()
        entries["python_runtime"] += (("src/the_hive/next.py", 0o644, b"# changed\n"),)
        next_release = _offline_build(entries)
        digest = _digest(next_release.manifest)
        next_dir = base / "generations" / digest
        _write(next_dir / _MANIFEST, next_release.manifest)
        for bundle in next_release.bundles:
            _write(next_dir / bundle.filename, bundle.raw)
        for role in entries.values():
            for path, mode, data in role:
                _write(next_dir / path, data, mode)
        for directory in (
            next_dir,
            *(path for path in next_dir.rglob("*") if path.is_dir()),
        ):
            directory.chmod(0o755)
        pin = stage._identity(os.fstat(descriptor))
        with pytest.raises(
            stage._InstallStageError, match="stage_pointer_precondition_failed"
        ):
            stage._switch_active_generation(descriptor, pin, None, digest, owner=owner)
        assert _verify(bootstrap, base, descriptor).manifest_sha256 == old.name
        stage._switch_active_generation(descriptor, pin, old.name, digest, owner=owner)
        assert _verify(bootstrap, base, descriptor).manifest_sha256 == digest
        (next_dir / _MANIFEST).unlink()
        stage._switch_active_generation(descriptor, pin, digest, old.name, owner=owner)
        assert _verify(bootstrap, base, descriptor).manifest_sha256 == old.name
        assert next_dir.is_dir() and old.is_dir()
        assert not list(base.glob("current-v2.next-*"))


@pytest.mark.parametrize("with_policy", (False, True))
def test_v2_bootstrap_verifies_approved_extracted_tree_without_importing_it(
    tmp_path, with_policy
):
    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    root = _BOOTSTRAP.parents[3]
    paths = (
        "src/the_hive/markdown/common.md",
        "src/the_hive/markdown/runtime-migration-policy-v1.json",
    )
    runtime_members = tuple(
        (path, 0o644, (root / path).read_bytes())
        for path in paths
        if with_policy
    )
    with _generation(tmp_path, runtime_members) as (base, target, descriptor, release):
        verified = _verify(bootstrap, base, descriptor)
        assert verified.import_root == os.fspath(target / "src")
        assert verified.manifest == release.manifest
        assert verified.manifest_sha256 == target.name
        assert verified.payload_version == release.spec.payload_version
        assert verified.python_archive_sha256 == release.spec.payloads[0].sha256
        assert os.fstat(descriptor).st_ino == base.stat().st_ino
        assert (base / "current-v2").is_symlink()
        for path, _, data in runtime_members:
            assert (target / path).read_bytes() == data


@pytest.mark.parametrize(
    "fault",
    (
        "python_bytes",
        "python_mode",
        "archive_bytes",
        "manifest_bytes",
        "python_symlink",
        "python_hardlink",
        "python_pyc",
        "extra_source",
        "unapproved_directory",
        "writable_directory",
        "private_stage",
        "private_generations",
        "generation_symlink",
        "absolute_pointer",
        "traversal_pointer",
    ),
)
def test_v2_bootstrap_rejects_unqualified_active_generation(tmp_path, fault):
    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    with _generation(tmp_path) as (base, target, descriptor, _):
        package = target / "src" / "the_hive"
        member = package / "sub" / "package.py"
        if fault == "python_bytes":
            member.write_bytes(b"unexpected module")
        elif fault == "python_mode":
            member.chmod(0o664)
        elif fault == "archive_bytes":
            with (target / _ARCHIVE).open("ab") as archive:
                archive.write(b"changed")
        elif fault == "manifest_bytes":
            manifest = target / _MANIFEST
            manifest.write_bytes(manifest.read_bytes() + b"\n")
        elif fault in {"python_symlink", "python_hardlink"}:
            elsewhere = tmp_path / "same-bytes.py"
            _write(elsewhere, member.read_bytes())
            member.unlink()
            if fault == "python_symlink":
                member.symlink_to(elsewhere)
            else:
                member.hardlink_to(elsewhere)
        elif fault == "python_pyc":
            _write(package / "__pycache__" / "unexpected.pyc", b"unapproved")
        elif fault == "extra_source":
            _write(target / "src" / "unapproved.py", b"unapproved")
        elif fault == "unapproved_directory":
            (package / "unapproved").mkdir()
        elif fault == "writable_directory":
            (package / "sub").chmod(0o775)
        elif fault == "private_stage":
            target.chmod(0o700)
        elif fault == "private_generations":
            target.parent.chmod(0o700)
        elif fault == "generation_symlink":
            elsewhere = target.with_name("elsewhere")
            target.rename(elsewhere)
            target.symlink_to(elsewhere.name)
        else:
            pointer = base / "current-v2"
            pointer.unlink()
            pointer.symlink_to(
                target
                if fault == "absolute_pointer"
                else f"generations/../generations/{target.name}"
            )
        with pytest.raises(bootstrap["BootstrapV2Error"], match="verification failed"):
            _verify(bootstrap, base, descriptor)


def test_v2_bootstrap_requires_canonical_manifest_even_at_its_own_digest(tmp_path):
    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    with _generation(tmp_path) as (base, target, descriptor, release):
        changed = json.dumps(json.loads(release.manifest), indent=1).encode() + b"\n"
        _write(target / _MANIFEST, changed)
        digest = _digest(changed)
        target.rename(target.with_name(digest))
        pointer = base / "current-v2"
        pointer.unlink()
        pointer.symlink_to(f"generations/{digest}")
        with pytest.raises(bootstrap["BootstrapV2Error"]):
            _verify(bootstrap, base, descriptor)


def test_v2_bootstrap_rejects_replaced_pointer_even_to_same_generation(
    monkeypatch, tmp_path
):
    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    original_readlink = os.readlink
    with _generation(tmp_path) as (base, target, descriptor, _):
        reads = []

        def replace_at_read(name, *args, **kwargs):
            result = original_readlink(name, *args, **kwargs)
            if name == "current-v2" and not reads:
                pointer = base / name
                replacement = base / "replacement"
                replacement.symlink_to(f"generations/{target.name}")
                replacement.replace(pointer)
            reads.append(name)
            return result

        monkeypatch.setattr(os, "readlink", replace_at_read)
        with pytest.raises(bootstrap["BootstrapV2Error"]):
            _verify(bootstrap, base, descriptor)
        assert reads == ["current-v2"]


def test_v2_bootstrap_rejects_noncanonical_archive_even_with_bound_manifest(tmp_path):
    bootstrap = runpy.run_path(str(_BOOTSTRAP))
    with _generation(tmp_path) as (base, target, descriptor, release):
        archive = target / _ARCHIVE
        with ZipFile(archive) as original:
            replacement = BytesIO()
            with ZipFile(replacement, "w") as rebuilt:
                for member in original.infolist():
                    data = original.read(member)
                    member.date_time = (1990, 1, 1, 0, 0, 0)
                    rebuilt.writestr(member, data)
        changed = replacement.getvalue()
        _write(archive, changed)
        manifest = json.loads(release.manifest)
        manifest["payloads"][0]["sha256"] = _digest(changed)
        manifest = json.dumps(manifest, separators=(",", ":")).encode() + b"\n"
        _write(target / _MANIFEST, manifest)
        digest = _digest(manifest)
        target.rename(target.with_name(digest))
        pointer = base / "current-v2"
        pointer.unlink()
        pointer.symlink_to(f"generations/{digest}")
        with pytest.raises(bootstrap["BootstrapV2Error"]):
            _verify(bootstrap, base, descriptor)


def test_v2_bootstrap_works_in_a_stdlib_only_interpreter(tmp_path):
    with _generation(tmp_path) as (base, target, _, release):
        proof = """
import os
import runpy
import sys
bootstrap, base, expected_root, expected_release = sys.argv[1:]
verify = runpy.run_path(bootstrap)["_verify_generation"]
fd = os.open(base, os.O_DIRECTORY | os.O_CLOEXEC)
try:
    result = verify(fd, base, owner=(os.geteuid(), os.getegid()))
    assert result.import_root == expected_root
    assert result.payload_version == expected_release
    assert not any(name == "the_hive" or name.startswith("the_hive.") for name in sys.modules)
finally:
    os.close(fd)
"""
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-c",
                proof,
                os.fspath(_BOOTSTRAP),
                os.fspath(base),
                os.fspath(target / "src"),
                release.spec.payload_version,
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
