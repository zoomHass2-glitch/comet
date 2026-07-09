"""State schema version migrations.

Phase 1: stub. Real migrations land in Phase 2 once the schemas stabilise.
The on-disk version lives at <state_dir>/SCHEMA_VERSION (plain int).
"""
from __future__ import annotations

import sys
from pathlib import Path

CURRENT_SCHEMA_VERSION = 1


def read_version(state_dir: Path) -> int:
    f = state_dir / "SCHEMA_VERSION"
    if not f.exists():
        return 0
    try:
        return int(f.read_text(encoding="utf-8").strip())
    except ValueError:
        return 0


def write_version(state_dir: Path, version: int) -> None:
    (state_dir / "SCHEMA_VERSION").write_text(str(version), encoding="utf-8")


def migrate(state_dir: Path) -> int:
    """Apply all pending migrations. Returns the new version."""
    v = read_version(state_dir)
    if v == CURRENT_SCHEMA_VERSION:
        return v
    if v > CURRENT_SCHEMA_VERSION:
        print(
            f"WARN: state {state_dir} has version {v} > current {CURRENT_SCHEMA_VERSION}",
            file=sys.stderr,
        )
        return v
    # v == 0 → 1: nothing to do (Phase 1 is the initial layout)
    write_version(state_dir, CURRENT_SCHEMA_VERSION)
    return CURRENT_SCHEMA_VERSION
