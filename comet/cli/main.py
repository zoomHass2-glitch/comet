"""Comet CLI entrypoint.

Thin adapter over `comet.*` core modules. Read-only or safe-ops only:
no implant generation, no engagement creation, no destructive actions.

Exit codes:
    0 ok
    2 bad usage
    3 permission denied
    4 not found
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

__version__ = "0.7.0"

_ENGAGEMENT_ID_RE = re.compile(r"^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$")


def _print_json(obj: Any) -> None:
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def _err(msg: str) -> None:
    print(f"comet: {msg}", file=sys.stderr)


# ---------- engagements ----------

def _cmd_engagements_list(_args: argparse.Namespace) -> int:
    from comet.state.store import list_engagements
    _print_json(list_engagements())
    return 0


def _cmd_engagements_show(args: argparse.Namespace) -> int:
    from comet.state.store import read_state
    eid = args.engagement_id
    out: dict[str, Any] = {"engagement_id": eid}
    for name in ("RoE", "OPPLAN"):
        try:
            out[name] = read_state(eid, name)
        except FileNotFoundError:
            out[name] = None
    _print_json(out)
    return 0


# ---------- findings ----------

def _cmd_findings_list(args: argparse.Namespace) -> int:
    from comet.state.store import state_dir
    sd = state_dir(args.engagement_id, create=False)
    findings_dir = sd / "findings"
    out: list[dict[str, Any]] = []
    if findings_dir.exists():
        for f in sorted(findings_dir.glob("*.json")):
            try:
                out.append(json.loads(f.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError) as e:
                _err(f"skip {f.name}: {e}")
    _print_json(out)
    return 0


# ---------- transcript ----------

def _cmd_transcript_verify(args: argparse.Namespace) -> int:
    from comet.state.transcript import verify_transcript
    ok, lineno, msg = verify_transcript(args.engagement_id)
    _print_json({"ok": ok, "first_broken_line": lineno, "message": msg})
    return 0 if ok else 1


# ---------- kg ----------

def _cmd_kg_stats(args: argparse.Namespace) -> int:
    from comet.kg.duckdb_fallback import stats
    from comet.state.store import state_dir
    db = state_dir(args.engagement_id, create=False) / "kg-snapshot.duckdb"
    if not db.exists():
        _err(f"no KG snapshot for {args.engagement_id}")
        return 4
    _print_json(stats(db_path=db))
    return 0


def _cmd_kg_path(args: argparse.Namespace) -> int:
    from comet.kg.attack_chain import build_attack_path
    from comet.kg.backend import get_backend
    # Respect per-engagement DB by setting env the backend reads.
    os.environ["COMET_ENGAGEMENT"] = args.engagement_id
    path = build_attack_path(args.src, args.dst, backend=get_backend())
    _print_json(path.model_dump(mode="json"))
    return 0 if path.reachable else 1


# ---------- cve ----------

def _cmd_cve_enrich(args: argparse.Namespace) -> int:
    from comet.kg.cve_enrich import enrich
    try:
        rec = enrich(args.cve_id)
    except ValueError as e:
        _err(str(e))
        return 2
    _print_json(json.loads(rec.model_dump_json()))
    return 0


# ---------- ui ----------

def _cmd_ui(_args: argparse.Namespace) -> int:
    plugin_root = Path(__file__).resolve().parents[2]
    ui_dir = plugin_root / "ui"
    if not ui_dir.exists():
        _err(f"ui directory not found: {ui_dir}")
        return 4
    try:
        proc = subprocess.run(
            ["npm", "run", "dev"],
            cwd=str(ui_dir),
            check=False,
        )
        return proc.returncode
    except FileNotFoundError:
        _err("npm not on PATH — install Node.js")
        return 3


# ---------- sliver kill ----------

def _cmd_sliver_kill(_args: argparse.Namespace) -> int:
    try:
        from comet.c2.sliver_client import main as sliver_main
    except ImportError as e:
        _err(f"sliver client unavailable: {e}")
        return 3
    try:
        return sliver_main(["kill"])
    except PermissionError as e:
        _err(str(e))
        return 3


# ---------- parser ----------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="comet",
        description="Comet standalone CLI (read-only / safe-ops)",
    )
    p.add_argument("--version", action="version", version=f"comet {__version__}")
    sub = p.add_subparsers(dest="cmd", required=False)

    # engagements
    eng = sub.add_parser("engagements", help="engagement queries")
    eng_sub = eng.add_subparsers(dest="sub", required=True)
    eng_sub.add_parser("list", help="list engagement IDs").set_defaults(
        func=_cmd_engagements_list)
    eng_show = eng_sub.add_parser("show", help="show engagement RoE + OPPLAN")
    eng_show.add_argument("engagement_id")
    eng_show.set_defaults(func=_cmd_engagements_show)

    # findings
    fnd = sub.add_parser("findings", help="findings queries")
    fnd_sub = fnd.add_subparsers(dest="sub", required=True)
    fnd_list = fnd_sub.add_parser("list", help="list findings for engagement")
    fnd_list.add_argument("engagement_id")
    fnd_list.set_defaults(func=_cmd_findings_list)

    # transcript
    tr = sub.add_parser("transcript", help="transcript ops")
    tr_sub = tr.add_subparsers(dest="sub", required=True)
    tr_v = tr_sub.add_parser("verify", help="verify HMAC chain")
    tr_v.add_argument("engagement_id")
    tr_v.set_defaults(func=_cmd_transcript_verify)

    # kg
    kg = sub.add_parser("kg", help="knowledge-graph queries")
    kg_sub = kg.add_subparsers(dest="sub", required=True)
    kg_s = kg_sub.add_parser("stats", help="node/edge counts")
    kg_s.add_argument("engagement_id")
    kg_s.set_defaults(func=_cmd_kg_stats)
    kg_p = kg_sub.add_parser("path", help="shortest attack path src -> dst")
    kg_p.add_argument("engagement_id")
    kg_p.add_argument("src")
    kg_p.add_argument("dst")
    kg_p.set_defaults(func=_cmd_kg_path)

    # cve
    cve = sub.add_parser("cve", help="CVE enrichment")
    cve_sub = cve.add_subparsers(dest="sub", required=True)
    cve_e = cve_sub.add_parser("enrich", help="NVD+EPSS+KEV+OSV lookup")
    cve_e.add_argument("cve_id")
    cve_e.set_defaults(func=_cmd_cve_enrich)

    # ui
    ui = sub.add_parser("ui", help="spawn the Next.js UI (npm run dev)")
    ui.set_defaults(func=_cmd_ui)

    # sliver kill (safe: stops teamserver)
    sliv = sub.add_parser("sliver", help="sliver C2 kill switch")
    sliv_sub = sliv.add_subparsers(dest="sub", required=True)
    sliv_kill = sliv_sub.add_parser(
        "kill", help="shutdown the Sliver teamserver (safe-op)")
    sliv_kill.set_defaults(func=_cmd_sliver_kill)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        # argparse returns 2 on bad usage already; preserve it.
        return int(e.code) if e.code is not None else 2
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 2
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 2
    try:
        return int(func(args))
    except PermissionError as e:
        _err(str(e))
        return 3
    except FileNotFoundError as e:
        _err(str(e))
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
