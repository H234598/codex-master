"""Fail-closed contracts for host lifecycle origin evidence.

These tests deliberately avoid opening the production Host state or creating
test doubles that could be mistaken for an authoritative origin producer.
"""

import pytest

from the_hive.hive.lifecycle_owner import (
    HostLifecycleSource,
    LifecycleOriginStatement,
)
from the_hive.hive.state import HiveStateError


@pytest.mark.parametrize("kind", ["ENROLL", "IMPORT", "REBIND"])
def test_host_lifecycle_origin_without_authoritative_history_stays_closed(kind):
    with pytest.raises(
        HiveStateError, match="lifecycle_complete_origin_unavailable"
    ):
        HostLifecycleSource.attest(
            None,
            kind,
            identity={"test": "identity"},
            original_bytes=None,
            proposed_digest="0" * 64,
        )


def test_partial_lifecycle_origin_sources_cannot_be_called_complete():
    with pytest.raises(
        HiveStateError, match="lifecycle_origin_coverage_incomplete"
    ):
        LifecycleOriginStatement(
            kind="ENROLL",
            identity_digest="0" * 64,
            original_digest=None,
            proposed_digest="1" * 64,
            covered_projects=("codex-master",),
            coverage_start="current-observation",
            coverage_end="current-observation",
            source_heads=(("registration", "current", "2" * 64),),
        )
