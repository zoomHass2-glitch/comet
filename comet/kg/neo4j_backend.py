"""Optional Neo4j backend. Mirrors duckdb_fallback public API.

Enable by setting COMET_KG_BACKEND=neo4j plus:
    COMET_NEO4J_URI      e.g. bolt://localhost:7687
    COMET_NEO4J_USER     e.g. neo4j
    COMET_NEO4J_PASSWORD (mandatory; never defaulted)

Cypher is strictly parameterized; the DSL translator mirrors duckdb_fallback's
"kind=X props.k=v" grammar.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any


class Neo4jConfigError(RuntimeError):
    pass


def _driver():
    """Lazy import + connect. Fails loudly if password unset."""
    # Validate config BEFORE importing the driver so callers without neo4j
    # installed still get a clear config error when password is missing/default.
    uri = os.environ.get("COMET_NEO4J_URI")
    user = os.environ.get("COMET_NEO4J_USER")
    password = os.environ.get("COMET_NEO4J_PASSWORD")
    if not uri:
        raise Neo4jConfigError("COMET_NEO4J_URI is required")
    if not user:
        raise Neo4jConfigError("COMET_NEO4J_USER is required")
    if not password:
        raise Neo4jConfigError(
            "COMET_NEO4J_PASSWORD is required; refusing to use default credentials"
        )
    if user == "neo4j" and password == "neo4j":
        raise Neo4jConfigError(
            "refusing default neo4j/neo4j credentials; set a real password"
        )
    try:
        from neo4j import GraphDatabase  # type: ignore
    except ImportError as e:
        raise Neo4jConfigError(
            "neo4j driver not installed; pip install neo4j"
        ) from e
    return GraphDatabase.driver(uri, auth=(user, password))


def _engagement() -> str:
    eid = os.environ.get("COMET_ENGAGEMENT")
    if not eid:
        raise Neo4jConfigError(
            "COMET_ENGAGEMENT must be set for neo4j backend (engagement isolation)"
        )
    return eid


# ---------- public API ----------

def add_node(node_id: str, kind: str, props: dict[str, Any] | None = None) -> None:
    eid = _engagement()
    props = dict(props or {})
    props["_engagement"] = eid
    drv = _driver()
    try:
        with drv.session() as s:
            s.run(
                "MERGE (n:Node {id:$id, engagement:$eid}) "
                "SET n.kind=$kind, n.props=$props",
                id=node_id, eid=eid, kind=kind, props=json.dumps(props, sort_keys=True),
            )
    finally:
        drv.close()


def add_edge(src: str, dst: str, kind: str,
             props: dict[str, Any] | None = None,
             weight: float = 1.0) -> None:
    eid = _engagement()
    props = dict(props or {})
    props["_engagement"] = eid
    drv = _driver()
    try:
        with drv.session() as s:
            s.run(
                "MATCH (a:Node {id:$src, engagement:$eid}), "
                "(b:Node {id:$dst, engagement:$eid}) "
                "MERGE (a)-[r:EDGE {kind:$kind}]->(b) "
                "SET r.props=$props, r.weight=$weight",
                src=src, dst=dst, eid=eid, kind=kind,
                props=json.dumps(props, sort_keys=True), weight=weight,
            )
    finally:
        drv.close()


def _parse_dsl(dsl: str) -> tuple[str | None, dict[str, str]]:
    kind: str | None = None
    prop_filters: dict[str, str] = {}
    for clause in dsl.strip().split():
        if "=" not in clause:
            continue
        k, _, v = clause.partition("=")
        if k == "kind":
            kind = v
        elif k.startswith("props."):
            prop_filters[k[len("props."):]] = v
        else:
            raise ValueError(f"unsupported clause {clause!r}")
    return kind, prop_filters


def query(dsl: str) -> list[dict[str, Any]]:
    eid = _engagement()
    kind, prop_filters = _parse_dsl(dsl)
    drv = _driver()
    try:
        with drv.session() as s:
            params: dict[str, Any] = {"eid": eid}
            where = ["n.engagement = $eid"]
            if kind is not None:
                where.append("n.kind = $kind")
                params["kind"] = kind
            cy = "MATCH (n:Node) WHERE " + " AND ".join(where) + " RETURN n.id, n.kind, n.props"
            out = []
            for rec in s.run(cy, **params):
                props = json.loads(rec["n.props"] or "{}")
                # Apply prop filters client-side (JSON-stored props)
                if all(str(props.get(k)) == v for k, v in prop_filters.items()):
                    out.append({"id": rec["n.id"], "kind": rec["n.kind"], "props": props})
            out.sort(key=lambda r: r["id"])
            return out
    finally:
        drv.close()


def neighbors(node_id: str, kind: str | None = None) -> list[dict[str, Any]]:
    eid = _engagement()
    drv = _driver()
    try:
        with drv.session() as s:
            if kind is None:
                cy = (
                    "MATCH (a:Node {engagement:$eid})-[r:EDGE]-(b:Node {engagement:$eid}) "
                    "WHERE a.id = $id OR b.id = $id "
                    "RETURN startNode(r).id AS src, endNode(r).id AS dst, "
                    "r.kind AS kind, r.props AS props, r.weight AS weight"
                )
                recs = s.run(cy, eid=eid, id=node_id)
            else:
                cy = (
                    "MATCH (a:Node {engagement:$eid})-[r:EDGE {kind:$kind}]-(b:Node {engagement:$eid}) "
                    "WHERE a.id = $id OR b.id = $id "
                    "RETURN startNode(r).id AS src, endNode(r).id AS dst, "
                    "r.kind AS kind, r.props AS props, r.weight AS weight"
                )
                recs = s.run(cy, eid=eid, id=node_id, kind=kind)
            return [
                {"src": r["src"], "dst": r["dst"], "kind": r["kind"],
                 "props": json.loads(r["props"] or "{}"), "weight": r["weight"]}
                for r in recs
            ]
    finally:
        drv.close()


def stats() -> dict[str, Any]:
    eid = _engagement()
    drv = _driver()
    try:
        with drv.session() as s:
            n = s.run("MATCH (n:Node {engagement:$eid}) RETURN COUNT(n) AS c", eid=eid).single()["c"]
            e = s.run(
                "MATCH (a:Node {engagement:$eid})-[r:EDGE]->(b:Node {engagement:$eid}) "
                "RETURN COUNT(r) AS c", eid=eid).single()["c"]
            kinds_q = s.run(
                "MATCH (n:Node {engagement:$eid}) RETURN n.kind AS kind, COUNT(*) AS c "
                "ORDER BY kind", eid=eid)
            kinds = {r["kind"]: r["c"] for r in kinds_q}
            return {"nodes": n, "edges": e, "node_kinds": kinds}
    finally:
        drv.close()


# ---------- CLI ----------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-kg-neo4j", description="Neo4j KG client")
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
        add_node(args.id, args.kind, json.loads(args.props))
    elif args.cmd == "add-edge":
        add_edge(args.src, args.dst, args.kind, json.loads(args.props), weight=args.weight)
    elif args.cmd == "query":
        json.dump(query(args.dsl), sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.cmd == "neighbors":
        json.dump(neighbors(args.id, args.kind), sys.stdout, indent=2)
        sys.stdout.write("\n")
    elif args.cmd == "stats":
        json.dump(stats(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
