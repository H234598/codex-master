from pathlib import Path
import stat
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from the_hive.native_codex_payload import NativeCodexPayload, _payload_identity
from the_hive.native_original import NativeBindingError


@pytest.mark.parametrize(("directory_mode", "worker_gids", "allowed"), [
    (0o700, {1000}, False),
    (0o710, {1000}, True),
    (0o710, {1001}, False),
    (0o701, {1000}, False),
    (0o701, {1001}, True),
    (0o755, {1000}, True),
])
def test_root_payload_directories_are_searchable_by_the_actual_worker(
    directory_mode, worker_gids, allowed,
):
    path = Path("/approved/group/codex")
    directory = SimpleNamespace(st_mode=stat.S_IFDIR | directory_mode, st_gid=1000, st_uid=0)
    public = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_gid=0, st_uid=0)
    binary = SimpleNamespace(st_mode=stat.S_IFREG | 0o111, st_gid=0, st_uid=0, st_dev=1, st_ino=5,
                             st_nlink=1, st_size=123, st_mtime_ns=1, st_ctime_ns=2)
    payload = NativeCodexPayload(path, 42, "a" * 64, _payload_identity(binary))

    def lstat(candidate):
        if candidate == path:
            return binary
        return directory if candidate == path.parent else public

    with patch.object(Path, "lstat", lstat), patch("os.fstat", return_value=binary):
        if allowed:
            assert payload.checked_stat(search_gids=frozenset(worker_gids)) == binary
        else:
            with pytest.raises(NativeBindingError, match="native_codex_payload_directory"):
                payload.checked_stat(search_gids=frozenset(worker_gids))
