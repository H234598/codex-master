"""Compatibility package for the existing deterministic selection core.

The legacy core remains the sole implementation.  This package boundary lets
the plan add typed submodules without duplicating or silently changing the
public ``codex_master.selection`` API.
"""

from the_hive import _selection_legacy as _LEGACY


for _name in dir(_LEGACY):
    if not _name.startswith("_"):
        globals()[_name] = getattr(_LEGACY, _name)

__all__ = tuple(name for name in dir(_LEGACY) if not name.startswith("_"))
