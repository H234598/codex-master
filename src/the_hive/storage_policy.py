"""Canonical storage classes and exact byte/second limits for Hive storage.

This module describes policy only. Reservations, mounts, activity protection and
destructive operations remain the responsibility of the existing owners.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
import json
import os


class StorageClass(str, Enum):
    """Project working data; documentation and managed Vault indices are separate."""

    REPO = "repo"
    WORKTREES = "worktrees"
    TMP_DISK = "tmp/disk"
    TMP_RAM = "tmp/ram"
    CACHE = "cache"
    ARTIFACTS = "artifacts"
    ARCHIVES = "archives"
    RESTORES = "restores"
    QUARANTINE = "quarantine"

    @property
    def requires_object_id(self) -> bool:
        return self not in {StorageClass.REPO, StorageClass.CACHE}


def _byte_count(value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid_byte_count")
    return value


@dataclass(frozen=True, slots=True)
class StoragePolicy:
    """Immutable values; canonical serialization binds consumers to this policy."""

    schema_version: int = 1
    hive_directory_name: str = ".hive"
    worktree_inactive_seconds: int = 432000
    large_worktree_inactive_seconds: int = 259200
    large_worktree_bytes: int = 10737418240
    light_check_interval_seconds: int = 7200
    full_check_interval_seconds: int = 86400
    tmpfs_default_bytes: int = 512000000
    tmpfs_max_bytes: int = 2147483648
    tmpfs_default_inodes: int = 65536
    tmpfs_mount_options: tuple[str, ...] = ("nodev", "nosuid", "noexec")
    host_tmpfs_ram_divisor: int = 2
    disk_reserve_percent: int = 10
    disk_reserve_min_bytes: int = 10737418240
    filesystem_metadata_reserve_percent: int = 5
    general_tmp_usage_percent: tuple[int, int, int] = (70, 80, 90)
    project_usage_percent: tuple[int, int, int] = (85, 90, 95)
    cache_budget_bytes: int = 5368709120
    artifact_archive_warning_bytes: int = 21474836480
    vault_index_warning_bytes: int = 1073741824
    initial_general_tmp_target_percent: int = 60
    archive_retention_seconds: None = None
    irreplaceable_artifact_retention_seconds: None = None

    def host_tmpfs_budget_bytes(self, physical_ram_bytes: int) -> int:
        """Host-wide reservation ceiling, without an absolute 10-GiB RAM cap."""
        return _byte_count(physical_ram_bytes) // self.host_tmpfs_ram_divisor

    def disk_reserve_bytes(self, filesystem_bytes: int) -> int:
        """Round the free data-space reserve upward."""
        percentage = (
            _byte_count(filesystem_bytes) * self.disk_reserve_percent + 99
        ) // 100
        return max(percentage, self.disk_reserve_min_bytes)

    def disk_headroom_bytes(
        self, filesystem: os.statvfs_result, *, requested_bytes: int = 0
    ) -> tuple[int, int]:
        """Return available data bytes and the headroom above the reserve."""
        requested = _byte_count(requested_bytes)
        if (
            filesystem.f_blocks <= 0
            or filesystem.f_frsize <= 0
            or not 0 <= filesystem.f_bavail <= filesystem.f_blocks
        ):
            raise ValueError("disk_evidence_invalid")
        free = filesystem.f_bavail * filesystem.f_frsize
        reserve = self.disk_reserve_bytes(filesystem.f_blocks * filesystem.f_frsize)
        return free, free - requested - reserve

    def canonical_bytes(self) -> bytes:
        payload = {
            **asdict(self),
            "storage_classes": [kind.value for kind in StorageClass],
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.canonical_bytes()).hexdigest()


STORAGE_POLICY = StoragePolicy()

__all__ = ["STORAGE_POLICY", "StorageClass", "StoragePolicy"]
