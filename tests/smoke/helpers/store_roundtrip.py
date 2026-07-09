"""Helper: write then read back a test state, assert roundtrip equality.

Usage: python store_roundtrip.py <tmpdir>

The tmpdir is used as the cwd root so state files land in a scratch area.
Exits 0 on success, 1 on failure (prints reason to stdout for the shell test).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Allow running from the plugin root without installation.
_here = Path(__file__).resolve()
_plugin_root = _here.parent.parent.parent.parent  # helpers/smoke/tests/<plugin>
sys.path.insert(0, str(_plugin_root))

import comet.state.store as _store

ENGAGEMENT = "smoke-roundtrip"
NAME = "testsecret"
DATA = {"key": "value", "num": 42, "nested": {"ok": True}}


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: store_roundtrip.py <tmpdir>", file=sys.stderr)
        return 2

    tmpdir = Path(sys.argv[1])
    tmpdir.mkdir(parents=True, exist_ok=True)

    # Monkey-patch _state_root so files land in the scratch tmpdir.
    orig_state_root = _store._state_root
    _store._state_root = lambda cwd=None: tmpdir / ".omc" / "state" / "comet"

    try:
        _store.write_state(ENGAGEMENT, NAME, DATA)
        read_back = _store.read_state(ENGAGEMENT, NAME)
    except Exception as exc:
        print(f"store operation failed: {exc}")
        return 1
    finally:
        _store._state_root = orig_state_root

    if read_back != DATA:
        print(f"roundtrip mismatch:\n  wrote:  {DATA!r}\n  read:   {read_back!r}")
        return 1

    print("roundtrip ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
