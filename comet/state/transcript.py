"""HMAC-chained engagement transcript.

Every agent action (tool call, finding write, PTT update) is appended to
a per-day JSONL file:

    <state_dir>/transcript/<YYYY-MM-DD>.jsonl

Each line is a JSON object:

    {
      "ts":        ISO-8601 UTC timestamp,
      "prev_hmac": hex HMAC of the previous line (empty string for first),
      "event":     arbitrary JSON-serializable dict,
      "hmac":      hex HMAC-SHA256 over (prev_hmac || ts || canonical(event))
    }

Cross-day chaining
------------------
A `chain_head` file in the transcript dir holds the HMAC of the last
record written across all days. On each append it is updated atomically
(tmp+rename). `_last_hmac()` checks today's file first; if empty/missing,
falls back to `chain_head` so the chain continues across midnight.

`verify_transcript()` walks all JSONL files in date-sorted order and
confirms the chain is contiguous across day boundaries, reporting the
first break with file + line number.

The HMAC key is `~/.claude/.comet.key` — same 32-byte secret used by the
state store. Chain verification re-computes every `hmac` and returns the
line number of the first break, or None if the chain is intact.

Atomicity: a sibling `<file>.lock` exists for the duration of an append
(O_CREAT|O_EXCL). We also fsync after each write.

CLI:
    python -m comet.state.transcript append <eid> < event.json
    python -m comet.state.transcript verify <eid> [--day YYYY-MM-DD]
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
import time
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any

from comet.state.store import _ensure_key, state_dir


def _canonical(obj: Any) -> bytes:
    """Stable JSON serialization for HMAC input (sorted keys, no spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      default=str).encode("utf-8")


def _hmac_hex(key: bytes, prev_hmac: str, ts: str, event: Any) -> str:
    mac = hmac.new(key, digestmod=sha256)
    mac.update(prev_hmac.encode("utf-8"))
    mac.update(ts.encode("utf-8"))
    mac.update(_canonical(event))
    return mac.hexdigest()


def _transcript_dir(eid: str) -> Path:
    p = state_dir(eid) / "transcript"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _today_path(eid: str, day: str | None = None) -> Path:
    if day is None:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return _transcript_dir(eid) / f"{day}.jsonl"


def _chain_head_path(eid: str) -> Path:
    return _transcript_dir(eid) / "chain_head"


def _acquire_lock(lock_path: Path, timeout: float = 5.0) -> int:
    """O_CREAT|O_EXCL lock with bounded retry. Returns the lock fd."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"could not acquire transcript lock: {lock_path}"
                ) from None
            time.sleep(0.05)


def _release_lock(fd: int, lock_path: Path) -> None:
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(lock_path)
    except OSError:
        pass


def _read_last_hmac_from_file(path: Path) -> str:
    """Return the hmac of the last line of `path`, or '' if the file is empty/missing."""
    if not path.exists() or path.stat().st_size == 0:
        return ""
    last = ""
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            last = rec.get("hmac", "")
    return last


def _last_hmac(eid: str, path: Path) -> str:
    """Return the HMAC to use as prev_hmac for the next append.

    Checks today's JSONL file first. If it is empty or missing, reads
    chain_head to continue the chain across day boundaries.
    """
    today_hmac = _read_last_hmac_from_file(path)
    if today_hmac:
        return today_hmac
    # Today's file is empty/missing — try the cross-day chain_head
    head = _chain_head_path(eid)
    if head.exists():
        try:
            return head.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    return ""


def _update_chain_head(eid: str, hmac_hex: str) -> None:
    """Atomically update the chain_head file with the latest HMAC."""
    head = _chain_head_path(eid)
    parent = head.parent
    parent.mkdir(parents=True, exist_ok=True)
    import tempfile
    fd, tmp_name = tempfile.mkstemp(prefix=".chain_head_tmp-", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(hmac_hex + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(head))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def append_transcript(eid: str, event: dict[str, Any],
                      day: str | None = None) -> dict[str, Any]:
    """Atomically append an event to the engagement transcript.

    Returns the record that was appended (with ts and hmac populated).
    Also updates chain_head atomically for cross-day continuity.
    """
    key = _ensure_key().read_bytes()
    path = _today_path(eid, day=day)
    lock = path.with_suffix(path.suffix + ".lock")

    fd = _acquire_lock(lock)
    try:
        prev = _last_hmac(eid, path)
        ts = datetime.now(timezone.utc).isoformat()
        h = _hmac_hex(key, prev, ts, event)
        rec = {"ts": ts, "prev_hmac": prev, "event": event, "hmac": h}
        line = json.dumps(rec, sort_keys=True, separators=(",", ":"),
                          default=str) + "\n"
        # Append + fsync.
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        # Update cross-day chain_head atomically.
        _update_chain_head(eid, h)
        return rec
    finally:
        _release_lock(fd, lock)


def verify_transcript(eid: str, day: str | None = None
                      ) -> tuple[bool, int | None, str]:
    """Re-compute the HMAC chain, supporting cross-day verification.

    If `day` is given, verifies only that day's file (but seeds prev_hmac
    from the previous day's chain_head if today's file starts empty).

    If `day` is None, walks ALL JSONL files in the transcript directory in
    date-sorted order and confirms the chain is contiguous across day
    boundaries. Reports the first break with file + line number.

    Returns (ok, first_broken_line_number, message). Line numbers are
    1-indexed. If ok is True, first_broken_line_number is None.
    """
    key = _ensure_key().read_bytes()
    tdir = _transcript_dir(eid)

    if day is not None:
        # Single-day verification
        path = _today_path(eid, day=day)
        if not path.exists():
            return True, None, f"no transcript file {path.name} (treated as empty)"
        return _verify_file(key, path, prev_seed="")

    # Multi-day verification — walk all .jsonl files sorted by name (== date order)
    jsonl_files = sorted(tdir.glob("*.jsonl"), key=lambda p: p.name)
    if not jsonl_files:
        return True, None, "no transcript files found (treated as empty)"

    prev = ""
    for jfile in jsonl_files:
        ok, lineno, msg = _verify_file(key, jfile, prev_seed=prev)
        if not ok:
            return False, lineno, f"{jfile.name}: {msg}"
        # Carry the last HMAC from this file into the next day
        last = _read_last_hmac_from_file(jfile)
        if last:
            prev = last

    return True, None, f"transcript chain intact ({len(jsonl_files)} day(s))"


def _verify_file(key: bytes, path: Path, prev_seed: str
                 ) -> tuple[bool, int | None, str]:
    """Verify a single JSONL file. `prev_seed` is the expected prev_hmac of
    the first record ('' for a fresh chain, or the last hmac of the prior day).
    """
    prev = prev_seed
    with path.open("r", encoding="utf-8") as fh:
        for i, line in enumerate(fh, start=1):
            line = line.rstrip("\n")
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, i, f"line {i}: malformed JSON"
            for k in ("ts", "prev_hmac", "event", "hmac"):
                if k not in rec:
                    return False, i, f"line {i}: missing field {k!r}"
            if rec["prev_hmac"] != prev:
                return False, i, f"line {i}: prev_hmac mismatch"
            expected = _hmac_hex(key, prev, rec["ts"], rec["event"])
            if not hmac.compare_digest(expected, rec["hmac"]):
                return False, i, f"line {i}: hmac mismatch (tampering detected)"
            prev = rec["hmac"]
    return True, None, f"transcript {path.name} intact"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-transcript",
                                description="HMAC-chained transcript")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("append", help="Append an event (JSON on stdin)")
    a.add_argument("engagement_id")
    a.add_argument("--day", default=None)

    v = sub.add_parser("verify", help="Verify the HMAC chain")
    v.add_argument("engagement_id")
    v.add_argument("--day", default=None)

    args = p.parse_args(argv)

    if args.cmd == "append":
        raw = sys.stdin.read()
        if not raw.strip():
            print("no event JSON on stdin", file=sys.stderr)
            return 2
        event = json.loads(raw)
        if not isinstance(event, dict):
            print("event must be a JSON object", file=sys.stderr)
            return 2
        rec = append_transcript(args.engagement_id, event, day=args.day)
        json.dump(rec, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return 0

    if args.cmd == "verify":
        ok, lineno, msg = verify_transcript(args.engagement_id, day=args.day)
        print(msg, file=sys.stderr)
        if ok:
            return 0
        print(f"first broken line: {lineno}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
