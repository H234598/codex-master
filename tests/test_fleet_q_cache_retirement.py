from pathlib import Path

import pytest

from the_hive import fleet_q_cache_retirement as retirement


TX = "a" * 32


def make_group(root: Path):
    archive = root / "archives"
    archive.mkdir(mode=0o700)
    homes = {}
    for id_ in ("q1", "q2", "q3"):
        h = root / id_
        h.mkdir(mode=0o700)
        (h / "skills").mkdir(mode=0o700)
        for leaf in ("plugins", "skills/.portable"):
            path = h / leaf
            path.mkdir(mode=0o700 if leaf.startswith("skills/") else 0o755)
            (path / "fixture").write_bytes(f"{id_}/{leaf}".encode())
        homes[id_] = h
    return archive, homes


@pytest.mark.parametrize("after_commit", (False, True))
def test_q_cache_partial_move_recovers_same_original_inodes(
    tmp_path: Path, after_commit: bool
):
    archive, homes = make_group(tmp_path)
    bound = retirement.bind_q_cache_retirement(archive, homes, TX)
    bound = retirement.prepare_q_archive(archive, bound)
    inodes = {
        (i, p): (h / p).stat().st_ino
        for i, h in homes.items()
        for p in ("plugins", "skills/.portable")
    }

    def stop_after_one(index):
        if index == 1:
            raise InterruptedError("interrupted after fsync")

    with pytest.raises(InterruptedError):
        retirement.reconcile_q_cache_retirement(
            archive,
            homes,
            bound,
            archived=True,
            verify_references=lambda *_: None,
            fault=stop_after_one,
        )
    retirement.reconcile_q_cache_retirement(
        archive, homes, bound, archived=after_commit, verify_references=lambda *_: None
    )
    for index, (id_, rel) in enumerate(inodes):
        active = homes[id_] / rel
        archived = archive / f"q-legacy-cache-{TX}" / f"cache-{index}"
        assert (archived if after_commit else active).stat().st_ino == inodes[id_, rel]
        assert not (active if after_commit else archived).exists()


def test_q_cache_retirement_does_not_overwrite_foreign_destination(tmp_path: Path):
    archive, homes = make_group(tmp_path)
    bound = retirement.bind_q_cache_retirement(archive, homes, TX)
    bound = retirement.prepare_q_archive(archive, bound)
    collision = archive / f"q-legacy-cache-{TX}" / "cache-5"
    collision.mkdir()
    initial = collision.stat().st_ino
    with pytest.raises(retirement.QCacheRetirementError):
        retirement.reconcile_q_cache_retirement(
            archive, homes, bound, archived=True, verify_references=lambda *_: None
        )
    assert collision.stat().st_ino == initial
    assert all((h / "plugins").is_dir() for h in homes.values())


def test_q_cache_rollback_refuses_replaced_skills_parent(tmp_path: Path):
    archive, homes = make_group(tmp_path)
    plan = retirement.prepare_q_archive(
        archive, retirement.bind_q_cache_retirement(archive, homes, TX)
    )
    kwargs = dict(verify_references=lambda *_: None)
    retirement.reconcile_q_cache_retirement(
        archive, homes, plan, archived=True, **kwargs
    )
    skills = homes["q3"] / "skills"
    skills.rename(skills.with_name("original-skills"))
    skills.mkdir(mode=0o700)
    with pytest.raises(retirement.QCacheRetirementError):
        retirement.reconcile_q_cache_retirement(
            archive, homes, plan, archived=False, **kwargs
        )
    assert not (skills / ".portable").exists()
    assert not (homes["q1"] / "plugins").exists()


def test_q_cache_retry_syncs_both_parents_after_rename_before_first_sync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    archive, homes = make_group(tmp_path)
    plan = retirement.prepare_q_archive(
        archive, retirement.bind_q_cache_retirement(archive, homes, TX)
    )
    kwargs = dict(verify_references=lambda *_: None)
    retirement.reconcile_q_cache_retirement(
        archive, homes, plan, archived=True, **kwargs
    )
    fsync = retirement.os.fsync
    synced = []
    first = True

    def stop_or_record(fd):
        nonlocal first
        if first:
            first = False
            raise InterruptedError("rename completed but no parent was synced")
        synced.append(retirement.os.fstat(fd).st_ino)
        fsync(fd)

    monkeypatch.setattr(retirement.os, "fsync", stop_or_record)
    with pytest.raises(InterruptedError):
        retirement.reconcile_q_cache_retirement(
            archive, homes, plan, archived=False, **kwargs
        )
    assert not synced
    assert (homes["q1"] / "plugins").is_dir()
    assert not (archive / f"q-legacy-cache-{TX}" / "cache-0").exists()
    retirement.reconcile_q_cache_retirement(
        archive, homes, plan, archived=False, **kwargs
    )
    assert homes["q1"].stat().st_ino in synced
    assert (archive / f"q-legacy-cache-{TX}").stat().st_ino in synced
