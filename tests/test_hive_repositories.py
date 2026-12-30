import ctypes
from dataclasses import replace
import errno
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from the_hive.hive.repositories import (
    RepositoryBinding,
    RepositoryError,
    RepositoryRegistry,
)
import the_hive.hive.repositories as repositories
from lifecycle_owner_fixture import create_owner_fixture


def test_acl_identity_reuses_digest_and_reads_live_attributes(monkeypatch):
    access = "system.posix_acl_access"
    default = "system.posix_acl_default"
    values = iter((b"first", b"first", b"second", PermissionError(errno.EACCES, "")))
    observed = []

    def getxattr(fd, name):
        observed.append((fd, name))
        if name == default:
            raise OSError(errno.ENODATA, "")
        value = next(values)
        if isinstance(value, OSError):
            raise value
        return value

    monkeypatch.setattr(repositories.os, "getxattr", getxattr)
    repositories._acl_digest.cache_clear()
    first = repositories._acl_identity(42)
    assert repositories._acl_identity(42) == first
    assert repositories._acl_digest.cache_info().hits == 1
    assert repositories._acl_identity(42) != first
    with pytest.raises(RepositoryError, match="metadata_acl_unavailable"):
        repositories._acl_identity(42)
    assert observed == [(42, access), (42, default)] * 3 + [(42, access)]


def test_storage_generation_reuses_only_identical_bound_inputs(tmp_path):
    registry = RepositoryRegistry(())
    pin = SimpleNamespace(path=tmp_path, identity=("device", 1), mount=(4,))
    registry._root_pins["project"] = (pin,)
    generation = registry._storage_generation("owner-record")
    roots = (("project", ((tmp_path, pin.identity, pin.mount),)),)
    assert generation == repositories._metadata_digest((None, None, "owner-record", roots))
    assert registry._storage_generation("owner-record") == generation
    assert registry._storage_generation("new-owner-record") != generation
    pin.identity = ("device", 2)
    assert registry._storage_generation("owner-record") != generation

    directory = repositories._open_data_directory(tmp_path)
    try:
        identity = directory.identity
        mount = directory.mount
    finally:
        directory.close()
    witness = (
        (
            tmp_path,
            repositories._metadata_payload(identity),
            repositories._metadata_payload(mount),
        ),
    )
    registry._unavailable_witnessed_roots["project"] = ((tmp_path, identity, mount),)
    expected = repositories._metadata_digest(
        (None, None, "owner-record", (("project", witness),))
    )
    assert registry._storage_generation("owner-record") == expected
    hits = repositories._bound_storage_generation.cache_info().hits
    assert registry._storage_generation("owner-record") == expected
    assert repositories._bound_storage_generation.cache_info().hits == hits + 1
    registry._unavailable_witnessed_roots["project"] = (
        (tmp_path, replace(identity, inode=identity.inode + 1), mount),
    )
    assert registry._storage_generation("owner-record") != expected


def test_unique_mount_id_reuses_only_libc_binding(monkeypatch):
    observed = iter((901, 902, 0))
    lookups = []

    def statx(fd, path, flags, mask, buffer):
        assert (fd, path, flags, mask) == (42, b"", 0x1100, 0x4000)
        value = next(observed)
        buffer[0:4] = (0x4000 if value else 0).to_bytes(4, "little")
        buffer[144:152] = value.to_bytes(8, "little")
        return 0

    def load_libc(*args, **kwargs):
        lookups.append((args, kwargs))
        return type("Libc", (), {"statx": staticmethod(statx)})()

    repositories._statx_function.cache_clear()
    monkeypatch.setattr(ctypes, "CDLL", load_libc)
    try:
        assert repositories._unique_mount_id(42) == 901
        assert repositories._unique_mount_id(42) == 902
        with pytest.raises(RepositoryError, match="metadata_mount_generation_unavailable"):
            repositories._unique_mount_id(42)
        assert len(lookups) == 1
    finally:
        repositories._statx_function.cache_clear()


@pytest.mark.parametrize("changed", [1, 2])
def test_mount_observation_rechecks_the_mounts_used_in_a_validation(monkeypatch, changed):
    old = {1: ("project",), 2: ("other",)}
    new = {**old, changed: ("changed",)}
    reads = iter((old, new))
    monkeypatch.setattr(repositories, "_mount_table", lambda: next(reads))

    def check_project():
        with repositories._hold_mount_observation():
            assert repositories._mount_row(1) == old[1]
            with repositories._hold_mount_observation():
                assert repositories._mount_row(1) == old[1]

    if changed == 1:
        with pytest.raises(RepositoryError, match="metadata_directory_changed"):
            check_project()
    else:
        check_project()

    assert repositories._MOUNT_OBSERVATION.get() is None


def test_mount_identity_observes_generation_and_mount_row_before_reuse(
    tmp_path, monkeypatch,
):
    generations = iter((901, 901, 902, 902))
    monkeypatch.setattr(repositories, "_unique_mount_id", lambda fd: next(generations))
    row = ("1", "2", "0:1", "/", "/", ("rw",), "tmpfs", "tmpfs", ("rw",))
    rows = iter((row, row, row, (*row[:-1], ("ro",))))
    monkeypatch.setattr(repositories, "_mount_row", lambda mount_id: next(rows))
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        identity = repositories._mount_identity(descriptor)
        assert repositories._mount_identity(descriptor) is identity
        generation_changed = repositories._mount_identity(descriptor)
        assert generation_changed.unique_id != identity.unique_id
        options_changed = repositories._mount_identity(descriptor)
        assert options_changed.unique_id == generation_changed.unique_id
        assert options_changed.super_options == ("ro",)
    finally:
        os.close(descriptor)


def test_absent_historical_mount_retains_the_accepted_deny_boundary(tmp_path):
    fixture = create_owner_fixture(tmp_path, open_initial=False)
    metadata = fixture.config.vault_metadata
    original, = metadata.historical_protections
    external = tmp_path / "removable"
    physical_root = external / "retained-vault"
    physical_root.mkdir(parents=True)
    alias = tmp_path / "historical-alias"
    alias.symlink_to(physical_root)
    logical, logical_fds = repositories._observe_historical_boundary(alias, os.getuid(), alias_target=physical_root)
    physical, physical_fds = repositories._observe_historical_boundary(physical_root, os.getuid())
    repositories._close_historical_descriptors(logical_fds.values())
    repositories._close_historical_descriptors(physical_fds.values())
    retained = replace(
        original.origin.retained_vault, logical_root=alias, physical_root=physical_root, alias=logical.alias,
    )
    history = replace(original, origin=replace(original.origin, retained_vault=retained),
                      logical_boundary=logical, physical_boundary=physical)
    metadata = replace(metadata, historical_protections=(history,))
    parked = tmp_path / "disconnected"
    external.rename(parked)
    with pytest.raises(RepositoryError, match="historical_boundary_changed"):
        repositories._PinnedMetadata(metadata).open()
    pinned = repositories._PinnedMetadata(metadata, allow_absent_history=True).open()
    try:
        pinned.revalidate_held()
        assert pinned.metadata.historical_protections == (history,)
        external.mkdir()
        with pytest.raises(RepositoryError, match="historical_boundary_changed"):
            pinned.revalidate_held()
        with pytest.raises(RepositoryError, match="historical_boundary_changed"):
            repositories._PinnedMetadata(metadata, allow_absent_history=True).open()
    finally:
        pinned.close()


def make_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "-C", str(root), "init", "-q", "-b", "main"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "config",
            "remote.origin.url",
            "https://github.com/example/repo.git",
        ],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=Hive Test",
            "-c",
            "user.email=hive-test@example.invalid",
            "commit",
            "--allow-empty",
            "--no-gpg-sign",
            "-q",
            "-m",
            "initial main",
        ],
        check=True,
    )
    return root


def registry(root: Path) -> RepositoryRegistry:
    return RepositoryRegistry(
        [
            RepositoryBinding(
                "repo-one",
                "https://github.com/example/repo.git",
                root,
                "main",
                RepositoryRegistry.config_digest(b"config-v1"),
            )
        ]
    )


def test_validate_binds_git_root_and_remote_without_public_paths(
    tmp_path: Path,
) -> None:
    current = registry(make_repo(tmp_path)).validate("repo-one")
    assert current.allowed is True
    assert current.reason_code == "repository_verified"
    assert current.public()["root"] == "not_returned"
    assert current.public()["remote"] == "not_returned"


def test_public_status_uses_validated_redacted_projection(tmp_path: Path) -> None:
    status = registry(make_repo(tmp_path)).public_status("repo-one")
    assert status["allowed"] is True
    assert status["root"] == "not_returned"
    assert status["remote"] == "not_returned"


def test_remote_swap_fails_closed(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "config",
            "remote.origin.url",
            "https://github.com/other/repo.git",
        ],
        check=True,
    )
    result = registry(root).validate("repo-one")
    assert result.allowed is False
    assert result.reason_code == "repository_remote_mismatch"


def test_symlinked_root_and_parent_are_not_accepted(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    link = tmp_path / "repo-link"
    link.symlink_to(root, target_is_directory=True)
    binding = RepositoryBinding(
        "repo-one",
        "https://github.com/example/repo.git",
        link,
        "main",
        RepositoryRegistry.config_digest(b"x"),
    )
    result = RepositoryRegistry([binding]).validate("repo-one")
    assert result.allowed is False
    assert result.reason_code == "repository_root_untrusted"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can list search-only directories")
def test_storage_directory_allows_traversal_through_search_only_parent(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "search-only"
    directory = parent / "runtime"
    directory.mkdir(parents=True)
    (directory / "config.json").touch()
    parent.chmod(0o100)
    try:
        with pytest.raises(PermissionError):
            os.listdir(parent)
        opened = repositories._open_data_directory(directory)
        try:
            assert os.listdir(opened.fd) == ["config.json"]
            opened.revalidate()
        finally:
            opened.close()
    finally:
        parent.chmod(0o700)


def test_storage_directory_revalidation_checks_the_chain_once(tmp_path, monkeypatch):
    directory = tmp_path / "runtime"
    directory.mkdir()
    opened = repositories._open_data_directory(directory)
    original_check = repositories._check_storage_chain
    checks = []

    def observe(path, *, must_exist):
        checks.append((path, must_exist))
        original_check(path, must_exist=must_exist)

    monkeypatch.setattr(repositories, "_check_storage_chain", observe)
    try:
        opened.revalidate()
        assert checks == [(directory, True)]
        directory.rename(tmp_path / "old-runtime")
        directory.mkdir()
        with pytest.raises(RepositoryError, match="storage_directory_changed"):
            opened.revalidate()
    finally:
        opened.close()


@pytest.mark.parametrize(
    "value", ["../escape", "/absolute", "~/home", "src/../tests", "https://host/file"]
)
def test_path_escape_and_uri_values_are_rejected(tmp_path: Path, value: str) -> None:
    with pytest.raises(RepositoryError, match="repository_path_escape"):
        registry(make_repo(tmp_path)).resolve_path("repo-one", value)


def test_resolve_path_is_root_relative_and_follows_no_escape(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    repositories = registry(root)
    path = repositories.resolve_path("repo-one", "src/codex_master")
    assert path == root / "src/codex_master"
    assert repositories.scope_digest(
        "repo-one", "write", ("src",)
    ) != repositories.scope_digest("repo-one", "read", ("src",))
    assert repositories.scope_digest(
        "repo-one", "write", ("src", "tests")
    ) == repositories.scope_digest("repo-one", "write", ("tests", "src"))


def test_duplicate_repository_ids_are_rejected(tmp_path: Path) -> None:
    root = make_repo(tmp_path)
    binding = RepositoryBinding(
        "repo-one",
        "https://github.com/example/repo.git",
        root,
        "main",
        RepositoryRegistry.config_digest(b"x"),
    )
    with pytest.raises(RepositoryError, match="duplicate_repository_id"):
        RepositoryRegistry([binding, binding])


def test_git_rejects_oversized_output_before_process_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "finished"
    fake_git = tmp_path / "git"
    fake_git.write_text(
        "#!/bin/sh\n"
        f'{sys.executable} -c "import os, pathlib, sys, time; '
        f"sys.stdout.write('x' * {65536 + 1}); sys.stdout.flush(); "
        "time.sleep(0.3); pathlib.Path(os.environ['GIT_MARKER']).touch()\"\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    monkeypatch.setenv("GIT_MARKER", str(marker))
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(
        repositories, "_GIT_ENV", {**repositories._GIT_ENV, "PATH": str(tmp_path)}
    )

    assert RepositoryRegistry._git(tmp_path, "rev-parse", "--show-toplevel") is None
    assert not marker.exists()
