"""Dijkstra attack-chain planner over the KG.

Vertices are Host nodes (or any node reachable through edges whose `props.cost`
weight is used). Lower cost = cheaper technique. Negative weights are rejected.
"""
from __future__ import annotations

import argparse
import heapq
import json
import logging
import sys
from typing import Any

from comet.schemas.attack_path import AttackPath, PathStep

log = logging.getLogger("comet.kg.attack_chain")


def _edge_cost(edge: dict[str, Any]) -> float:
    """Extract cost: prefer props.cost, else edge weight, else 1.0."""
    props = edge.get("props") or {}
    if "cost" in props:
        c = float(props["cost"])
    else:
        c = float(edge.get("weight", 1.0))
    if c < 0:
        raise ValueError(f"negative edge weight/cost: {c}")
    return c


def shortest_path(src_host_id: str, dst_host_id: str,
                  backend: Any = None) -> list[PathStep]:
    """Return cheapest list of PathSteps from src to dst. Empty on unreachable."""
    if backend is None:
        from comet.kg.backend import get_backend
        backend = get_backend()

    if src_host_id == dst_host_id:
        return []

    # Dijkstra with lazy neighbor expansion.
    # heap entries: (cumulative_cost, counter, node_id, prev_node_id, prev_step_cost, technique)
    dist: dict[str, float] = {src_host_id: 0.0}
    prev: dict[str, tuple[str, float, str | None]] = {}  # node -> (prev, edge_cost, technique)
    visited: set[str] = set()
    heap: list[tuple[float, int, str]] = [(0.0, 0, src_host_id)]
    counter = 0

    while heap:
        cum, _, node = heapq.heappop(heap)
        if node in visited:
            continue
        visited.add(node)
        if node == dst_host_id:
            break
        try:
            edges = backend.neighbors(node)
        except Exception as e:
            log.warning("neighbors(%s) failed: %s", node, e)
            edges = []
        for edge in edges:
            # Treat edges as directed: src->dst.
            if edge.get("src") != node:
                continue
            nxt = edge.get("dst")
            if nxt is None or nxt in visited:
                continue
            cost = _edge_cost(edge)
            new_cum = cum + cost
            if new_cum < dist.get(nxt, float("inf")):
                dist[nxt] = new_cum
                tech = (edge.get("props") or {}).get("technique_id") or edge.get("kind")
                prev[nxt] = (node, cost, tech)
                counter += 1
                heapq.heappush(heap, (new_cum, counter, nxt))

    if dst_host_id not in dist:
        log.info("unreachable: %s -> %s", src_host_id, dst_host_id)
        return []

    # Reconstruct
    chain: list[tuple[str, str, float, str | None]] = []
    cur = dst_host_id
    while cur in prev:
        p, cost, tech = prev[cur]
        chain.append((p, cur, cost, tech))
        cur = p
    chain.reverse()

    steps: list[PathStep] = []
    running = 0.0
    for from_h, to_h, cost, tech in chain:
        running += cost
        steps.append(PathStep(
            from_host=from_h, to_host=to_h,
            technique_id=tech, cost=cost, cumulative_cost=running,
        ))
    return steps


def build_attack_path(src: str, dst: str, backend: Any = None) -> AttackPath:
    steps = shortest_path(src, dst, backend=backend)
    return AttackPath(
        src=src, dst=dst, steps=steps,
        total_cost=steps[-1].cumulative_cost if steps else 0.0,
        reachable=bool(steps) or src == dst,
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="comet-kg-attack-chain")
    p.add_argument("src")
    p.add_argument("dst")
    args = p.parse_args(argv)
    path = build_attack_path(args.src, args.dst)
    json.dump(path.model_dump(mode="json"), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0 if path.reachable else 1


if __name__ == "__main__":
    raise SystemExit(main())
