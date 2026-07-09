"""Unified KG backend selector.

`get_backend()` returns a module-like object exposing:
    add_node, add_edge, query, neighbors, stats

Selection via env var COMET_KG_BACKEND:
    "duckdb" (default)  -> comet.kg.duckdb_fallback
    "neo4j"             -> comet.kg.neo4j_backend
"""
from __future__ import annotations

import os
from types import SimpleNamespace
from typing import Any


def get_backend(name: str | None = None) -> Any:
    chosen = (name or os.environ.get("COMET_KG_BACKEND") or "duckdb").lower()
    if chosen == "duckdb":
        from comet.kg import duckdb_fallback as be
        return SimpleNamespace(
            name="duckdb",
            add_node=be.add_node,
            add_edge=be.add_edge,
            query=be.query,
            neighbors=be.neighbors,
            stats=be.stats,
        )
    if chosen == "neo4j":
        from comet.kg import neo4j_backend as be
        return SimpleNamespace(
            name="neo4j",
            add_node=be.add_node,
            add_edge=be.add_edge,
            query=be.query,
            neighbors=be.neighbors,
            stats=be.stats,
        )
    raise ValueError(f"unknown COMET_KG_BACKEND: {chosen!r}")
