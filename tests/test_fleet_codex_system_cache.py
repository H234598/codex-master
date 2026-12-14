from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from the_hive import fleet_codex_system_cache as cache


@pytest.fixture
def home(tmp_path: Path) -> Path:
    skills = tmp_path / "skills"
    skills.mkdir(mode=0o700)
    root = skills / ".system"
    root.mkdir(mode=0o755)
    sample = root / "skill"
    sample.mkdir(mode=0o755)
    for path, content in (
        (sample / "SKILL.md", b"verified fixture"),
        (root / ".codex-system-skills.marker", b"test marker\n"),
    ):
        path.write_bytes(content)
        path.chmod(0o644)
    return tmp_path


def observe(home: Path) -> str | None:
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return cache.codex_system_cache_digest(fd)
    finally:
        os.close(fd)


def test_system_cache_digest_covers_tree_bytes_paths_and_modes(home: Path) -> None:
    entries = [
        (
            ".codex-system-skills.marker",
            "file",
            "0o644",
            hashlib.sha256(b"test marker\n").hexdigest(),
        ),
        ("skill", "directory", "0o755", None),
        (
            "skill/SKILL.md",
            "file",
            "0o644",
            hashlib.sha256(b"verified fixture").hexdigest(),
        ),
    ]
    expected = hashlib.sha256(
        json.dumps(entries, separators=(",", ":")).encode()
    ).hexdigest()
    assert observe(home) == expected
    skill = home / "skills/.system/skill/SKILL.md"
    skill.write_bytes(b"another fixture")
    assert observe(home) != expected
    skill.write_bytes(b"verified fixture")
    skill.chmod(0o755)
    assert observe(home) != expected
    skill.chmod(0o644)
    skill.rename(skill.with_name("OTHER.md"))
    assert observe(home) != expected


def test_absent_system_cache_is_distinct_from_untrusted_tree(tmp_path: Path) -> None:
    assert observe(tmp_path) is None
    (tmp_path / "skills").mkdir(mode=0o700)
    assert observe(tmp_path) is None
    (tmp_path / "skills/.system").symlink_to(tmp_path)
    with pytest.raises(
        cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
    ):
        observe(tmp_path)


@pytest.mark.parametrize("kind", ["hardlink", "symlink", "mode", "oversized"])
def test_system_cache_rejects_unmanaged_entries(home: Path, kind: str) -> None:
    skill = home / "skills/.system/skill/SKILL.md"
    if kind == "hardlink":
        os.link(skill, home / "outside-copy")
    elif kind == "symlink":
        skill.unlink()
        skill.symlink_to(home / "outside-copy")
    elif kind == "mode":
        skill.chmod(0o666)
    else:
        skill.write_bytes(b"a" * (1024 * 1024 + 1))
    with pytest.raises(
        cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
    ):
        observe(home)


def test_known_cache_requires_the_attested_native_payload() -> None:
    native = "3ad531ae35b6619a9a6545d8d337aefb6efe9a63c7595da813a2c1e837944c1f"
    current = "df36360d554f01e949d0f6934aec037ce609f37355fd3875d1eac1c7f51ebc0a"
    historic = "1b21bd2c4272569d19125c30345e6b63f90bf4a04fe00e1eece6d81fd7e8ef60"
    assert cache.codex_system_cache_state("q1", current, native) == "current"
    assert cache.codex_system_cache_state("q2", historic, native) == "vendor_refresh"
    assert cache.codex_system_cache_state("q2", None, None) == "absent"
    for digest, native_digest in (
        (current, "0" * 64),
        ("0" * 64, native),
        (historic, None),
    ):
        with pytest.raises(
            cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
        ):
            cache.codex_system_cache_state("q2", digest, native_digest)
    with pytest.raises(
        cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
    ):
        cache.codex_system_cache_state("v1", historic, native)


def test_root_approved_candidate_only_uses_the_cache_trees_it_actually_regenerated() -> None:
    native = "1" * 64
    current = cache._CURRENT_TREE
    historic = cache._TREE_0147
    current_proof = cache.CodexSystemCacheProof(native, current, frozenset())
    refresh_proof = cache.CodexSystemCacheProof(native, current, frozenset({historic}))
    assert cache.codex_system_cache_state("q2", current, native, proof=current_proof) == "current"
    assert cache.codex_system_cache_state("q2", historic, native, proof=refresh_proof) == "vendor_refresh"
    for home, tree, selected, proof in (
        ("q2", historic, native, current_proof),
        ("q1", historic, native, refresh_proof),
        ("q2", current, "2" * 64, current_proof),
        ("q2", current, native, cache.CodexSystemCacheProof(native, "3" * 64, frozenset())),
    ):
        with pytest.raises(cache.CodexSystemCacheError):
            cache.codex_system_cache_state(home, tree, selected, proof=proof)


def test_candidate_cache_proof_cannot_promote_a_library_only_or_foreign_executable_probe() -> None:
    native = "1" * 64
    valid = cache.CodexSystemCacheProof(native, cache._CURRENT_TREE, frozenset({cache._TREE_0147}))
    wire = valid.wire()
    assert cache.CodexSystemCacheProof.from_wire(wire, executable_sha256=native) == valid
    for changed in (
        {"app_server_skills_list": False},
        {"executable_sha256": "2" * 64},
        {"refreshed_trees": ["0" * 64]},
        {"refreshed_trees": [cache._TREE_0147, cache._TREE_0147]},
        {"schema_version": True},
    ):
        with pytest.raises(cache.CodexSystemCacheError):
            cache.CodexSystemCacheProof.from_wire(wire | changed, executable_sha256=native)


def test_protected_0177_client_requires_its_measured_tree_and_exact_binary() -> None:
    native = "797556eeb7316f59f86f2491954f4b8e3219b75b2d071d86edadff79348e2f65"
    current = "f441654060e0bf12765d35f4adfeea91be593317e008657224ac9c86f7cfda8d"
    historic = cache._TREE_0147
    receipt = cache.CodexSystemCacheProof(native, current, frozenset({historic})).wire()
    proof = cache.CodexSystemCacheProof.from_wire(receipt, executable_sha256=native)
    assert cache.codex_system_cache_state("q2", current, native, proof=proof) == "current"
    assert cache.codex_system_cache_state("q2", historic, native, proof=proof) == "vendor_refresh"
    with pytest.raises(cache.CodexSystemCacheError):
        cache.CodexSystemCacheProof.from_wire(
            receipt | {"system_skill_cache_sha256": cache._CURRENT_TREE},
            executable_sha256=native,
        )
    for tree, selected in ((current, "2" * 64), (cache._CURRENT_TREE, native)):
        with pytest.raises(cache.CodexSystemCacheError):
            cache.codex_system_cache_state("q2", tree, selected, proof=proof)


def test_system_cache_caps_walk_before_reading_all_directory_entries(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    system = home / "skills/.system"
    for ordinal in range(400):
        path = system / f"extra-{ordinal:03d}"
        path.write_bytes(b"")
        path.chmod(0o644)
    observed = 0
    scan = os.scandir
    from contextlib import contextmanager

    @contextmanager
    def counted(fd: int):
        def limited(entries):
            nonlocal observed
            for entry in entries:
                observed += 1
                assert observed <= 257
                yield entry

        with scan(fd) as iterator:
            yield limited(iterator)

    monkeypatch.setattr(cache.os, "scandir", counted)
    with pytest.raises(
        cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
    ):
        observe(home)
    assert observed == 257


def test_system_cache_revalidates_absent_skills_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = cache._lstat
    created = False

    def appears_after_first_observation(fd: int, name: str):
        nonlocal created
        try:
            return original(fd, name)
        except FileNotFoundError:
            if name == "skills" and not created:
                created = True
                (tmp_path / "skills").mkdir(mode=0o700)
            raise

    monkeypatch.setattr(cache, "_lstat", appears_after_first_observation)
    with pytest.raises(
        cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
    ):
        observe(tmp_path)


def test_system_cache_rejects_repeated_directory_entry(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager

    scan = os.scandir

    @contextmanager
    def repeated(fd: int):
        def duplicate_marker(entries):
            for entry in entries:
                yield entry
                if entry.name == ".codex-system-skills.marker":
                    yield entry

        with scan(fd) as iterator:
            yield duplicate_marker(iterator)

    monkeypatch.setattr(cache.os, "scandir", repeated)
    with pytest.raises(
        cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
    ):
        observe(home)


def test_attested_native_digest_is_bound_to_the_executable_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable = tmp_path / "codex"
    content = b"\x7fELFbenign-fixture"
    executable.write_bytes(content)
    executable.chmod(0o755)
    real_fstat = os.fstat
    fd = os.open(executable, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        from types import SimpleNamespace

        def root_fixture(observed_fd):
            stat = real_fstat(observed_fd)
            fields = (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_gid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
            return SimpleNamespace(
                **{key: getattr(stat, key) for key in fields}, st_uid=0
            )

        monkeypatch.setattr(cache.os, "fstat", root_fixture)
        os.lseek(fd, 2, os.SEEK_SET)
        assert (
            cache.native_codex_payload_digest(fd) == hashlib.sha256(content).hexdigest()
        )
        assert os.lseek(fd, 0, os.SEEK_CUR) == 2
        executable.chmod(0o777)
        with pytest.raises(
            cache.CodexSystemCacheError, match="fleet_codex_system_cache_invalid"
        ):
            cache.native_codex_payload_digest(fd)
    finally:
        os.close(fd)
