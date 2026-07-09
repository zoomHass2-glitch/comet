"""DuckDB knowledge-graph client (default backend).

Schema:
    nodes(id TEXT PRIMARY KEY, kind TEXT, props_json TEXT)
    edges(src TEXT, dst TEXT, kind TEXT, props_json TEXT, weight DOUBLE)

Indexes on (kind), (src, kind), (dst, kind).

The query DSL is intentionally minimal in Phase 1 — a stand-in for Cypher.
Form: "kind=Host props.os=linux"  ->  rows of nodes whose kind/json matches.

CLI:
    python -m comet.kg.duckdb_fallback add-node <id> <kind> '<json>'
    python -m comet.kg.duckdb_fallback add-edge <src> <dst> <kind> '<json>' [weight]
    python -m comet.kg.duckdb_fallback query 'kind=Host'
    python -m comet.kg.duckdb_fallback neighbors <id> [--kind RUNS]
    python -m comet.kg.duckdb_fallback stats
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import duckdb  # type: ignore

from comet.state.store import current_engagement, state_dir


def _db_path() -> Path:
    """Resolve the DuckDB file for the current engagement."""
    override = os.environ.get("COMET_KG_PATH")
    if override:
        return Path(override)
    eid = os.environ.get("COMET_ENGAGEMENT") or current_engagement()
    if eid is None:
        raise SystemExit("no current engagement; set COMET_ENGAGEMENT or COMET_KG_PATH")
    return state_dir(eid) / "kg-snapshot.duckdb"


def _connect(db_path: Path | None = None) -> duckdb.DuckDBPyConnection:
    p = db_path or _db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(p))
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS nodes (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            props_json TEXT NOT NULL DEFAULT '{}'
        );
        """
    )
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS edges (
            src TEXT NOT NULL,
            dst TEXT NOT NULL,
            kind TEXT NOT NULL,
            props_json TEXT NOT NULL DEFAULT '{}',
            weight DOUBLE NOT NULL DEFAULT 1.0
        );
        """
    )
    con.execute("CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);")
    con.execute("CREATE INDEX IF NOT EXISTS idx_edges_src_kind ON edges(src, kind);")
    con.execute("CREATE INDEX IF NOT EXISTS idx_edges_dst_kind ON edges(dst, kind);")
    return con


# ---------- public API ----------

def add_node(node_id: str, kind: str, props: dict[str, Any] | None = None,
             db_path: Path | None = None) -> None:
    con = _connect(db_path)
    try:
        con.execute(
            "INSERT OR REPLACE INTO nodes VALUES (?, ?, ?)",
            [node_id, kind, json.dumps(props or {}, sort_keys=True)],
        )
    finally:
        con.close()


def add_edge(src: str, dst: str, kind: str, props: dict[str, Any] | None = None,
             weight: float = 1.0, db_path: Path | None = None) -> None:
    con = _connect(db_path)
    try:
        con.execute(
            "INSERT INTO edges VALUES (?, ?, ?, ?, ?)",
            [src, dst, kind, json.dumps(props or {}, sort_keys=True), weight],
        )
    finally:
        con.close()


def query(dsl: str, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Tiny Cypher-like DSL.

    Form: 'kind=Foo [props.k=v ...]' — returns nodes matching all clauses.
    All filters are AND-ed; values are compared as strings.
    """
    clauses = [c for c in dsl.strip().split() if "=" in c]
    where: list[str] = []
    params: list[Any] = []
    for c in clauses:
        k, _, v = c.partition("=")
        if k == "kind":
            where.append("kind = ?")
            params.append(v)
        elif k.startswith("props."):
            json_key = k[len("props."):]
            where.append("json_extract_string(props_json, ?) = ?")
            params.append(f"$.{json_key}")
            params.append(v)
        else:
            raise ValueError(f"unsupported clause {c!r}")
    sql = "SELECT id, kind, props_json FROM nodes"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id"
    con = _connect(db_path)
    try:
        rows = con.execute(sql, params).fetchall()
    finally:
        con.close()
    return [
        {"id": r[0], "kind": r[1], "props": json.loads(r[2])}
        for r in rows
    ]


def neighbors(node_id: str, kind: str | None = None,
              db_path: Path | None = None) -> list[dict[str, Any]]:
    con = _connect(db_path)
    try:
        if kind is None:
            rows = con.execute(
                "SELECT src, dst, kind, props_json, weight "
                "FROM edges WHERE src = ? OR dst = ?",
                [node_id, node_id],
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT src, dst, kind, props_json, weight "
                "FROM edges WHERE (src = ? OR dst = ?) AND kind = ?",
                [node_id, node_id, kind],
            ).fetchall()
    finally:
        con.close()
    return [
        {"src": r[0], "dst": r[1], "kind": r[2],
         "props": json.loads(r[3]), "weight": r[4]}
        for r in rows
    ]


def stats(db_path: Path | None = None) -> dict[str, Any]:
    con = _connect(db_path)
    try:
        n = con.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
        e = con.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
        kinds = con.execute(
            "SELECT kind, COUNT(*) FROM nodes GROUP BY kind ORDER BY kind"
        ).fetchall()
    finally:
        con.close()
    return {
        "nodes": n,
        "edges": e,
        "node_kinds": {k: c for k, c in kinds},
    }


# ---------- CLI ----------

def _parse_json_arg(s: str) -> dict[str, Any]:
    if not s:
        return {}
    return json.loads(s)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-kg", description="DuckDB KG client")
    p.add_argument("--db", type=Path, default=None,
                   help="Override DuckDB path (default: per-engagement)")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("add-node")
    a.add_argument("id")
    a.add_argument("kind")
    a.add_argument("props", nargs="?", default="{}")

    e = sub.add_parser("add-edge")
    e.add_argument("src")
    e.add_argument("dst")
    e.add_argument("kind")
    e.add_argument("props", nargs="?", default="{}")
    e.add_argument("--weight", type=float, default=1.0)

    q = sub.add_parser("query")
    q.add_argument("dsl")

    nb = sub.add_parser("neighbors")
    nb.add_argument("id")
    nb.add_argument("--kind", default=None)

    sub.add_parser("stats")

    args = p.parse_args(argv)
    if args.cmd == "add-node":
        add_node(args.id, args.kind, _parse_json_arg(args.props), db_path=args.db)
    elif args.cmd == "add-edge":
        add_edge(args.src, args.dst, args.kind, _parse_json_arg(args.props),
                 weight=args.weight, db_path=args.db)
    elif args.cmd == "query":
        out = query(args.dsl, db_path=args.db)
        json.dump(out, sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.cmd == "neighbors":
        out = neighbors(args.id, args.kind, db_path=args.db)
        json.dump(out, sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.cmd == "stats":
        out = stats(db_path=args.db)
        json.dump(out, sys.stdout, indent=2)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
