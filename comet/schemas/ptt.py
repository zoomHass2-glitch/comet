"""Purple Team Tree schema."""
from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class NodeStatus(str, Enum):
    pending = "pending"
    running = "running"
    success = "success"
    failed = "failed"
    blocked = "blocked"


class PTTNode(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(..., min_length=1)
    technique_id: str = Field(..., description="MITRE ATT&CK technique e.g. T1046")
    parent_id: str | None = None
    prereqs: list[str] = Field(default_factory=list, description="IDs of predecessor PTTNodes")
    status: NodeStatus = NodeStatus.pending
    evidence_refs: list[str] = Field(default_factory=list, description="Finding IDs")
    notes: str = ""

    @field_validator("technique_id")
    @classmethod
    def _validate_technique_id(cls, v: str) -> str:
        # Lazy import to avoid circular: comet.mitre imports nothing from schemas.
        from comet.mitre.validate import validate_technique_id
        if not validate_technique_id(v):
            raise ValueError(
                f"unknown MITRE ATT&CK technique_id {v!r}; "
                "must match T####[.###] and be in comet.mitre.attack_map"
            )
        return v


class PTTEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src: str
    dst: str
    kind: str = "depends_on"


class PTT(BaseModel):
    """Purple Team Tree — the live execution DAG."""
    model_config = ConfigDict(extra="forbid")

    nodes: list[PTTNode] = Field(default_factory=list)
    edges: list[PTTEdge] = Field(default_factory=list)

    # ---------- internal helpers ----------
    def _node_index(self) -> dict[str, PTTNode]:
        return {n.id: n for n in self.nodes}

    def _adjacency(self) -> dict[str, list[str]]:
        """Forward adjacency: src -> [dst]."""
        adj: dict[str, list[str]] = {n.id: [] for n in self.nodes}
        for e in self.edges:
            adj.setdefault(e.src, []).append(e.dst)
        for n in self.nodes:
            for p in n.prereqs:
                adj.setdefault(p, []).append(n.id)
        return adj

    @model_validator(mode="after")
    def _validate_refs(self) -> PTT:
        ids = {n.id for n in self.nodes}
        for e in self.edges:
            if e.src not in ids or e.dst not in ids:
                raise ValueError(f"edge {e.src}->{e.dst} references unknown node")
        for n in self.nodes:
            for p in n.prereqs:
                if p not in ids:
                    raise ValueError(f"node {n.id} has unknown prereq {p}")
        # Cycle detection runs only on construction.
        self.detect_cycle()
        return self

    # ---------- public API ----------
    def detect_cycle(self) -> None:
        """Raise ValueError if the PTT graph (edges + prereqs) contains a cycle."""
        adj = self._adjacency()
        WHITE, GRAY, BLACK = 0, 1, 2
        color: dict[str, int] = {n.id: WHITE for n in self.nodes}

        def dfs(u: str) -> None:
            color[u] = GRAY
            for v in adj.get(u, []):
                if color[v] == GRAY:
                    raise ValueError(f"PTT contains a cycle through node {v!r}")
                if color[v] == WHITE:
                    dfs(v)
            color[u] = BLACK

        for n in self.nodes:
            if color[n.id] == WHITE:
                dfs(n.id)

    def topological_order(self) -> list[PTTNode]:
        """Return nodes in topological order. Raises if cyclic."""
        self.detect_cycle()
        adj = self._adjacency()
        indeg: dict[str, int] = {n.id: 0 for n in self.nodes}
        for srcs in adj.values():
            for v in srcs:
                indeg[v] = indeg.get(v, 0) + 1
        # Kahn — O(V+E) with deque.popleft() (list.pop(0) is O(V)).
        ready: deque[str] = deque(nid for nid, d in indeg.items() if d == 0)
        order: list[str] = []
        while ready:
            u = ready.popleft()
            order.append(u)
            for v in adj.get(u, []):
                indeg[v] -= 1
                if indeg[v] == 0:
                    ready.append(v)
        idx = self._node_index()
        return [idx[i] for i in order]

    def ready_nodes(self) -> list[PTTNode]:
        """Return pending nodes whose prereqs are all `success`."""
        idx = self._node_index()
        out: list[PTTNode] = []
        for n in self.nodes:
            if n.status != NodeStatus.pending:
                continue
            if all(idx[p].status == NodeStatus.success for p in n.prereqs if p in idx):
                out.append(n)
        return out

    def __iter__(self) -> Iterator[PTTNode]:  # type: ignore[override]
        return iter(self.nodes)
