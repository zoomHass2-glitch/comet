"""Comet MCP server (stdio transport).

Exposes read-only / safe-compute tools to MCP clients (Claude Desktop, Cursor).

Security constraints (enforced here, not optional):
    - Every engagement_id is validated against ENG-YYYY-MM-DD-<hex8>.
    - Every handler wraps core calls in try/except and returns a structured
      error (`{"error": "..."}`) — no Python tracebacks leak to MCP.
    - No tool generates implants, creates engagements, approves plans, or
      runs destructive actions. MCP is strictly read + safe-compute.
    - All tool outputs pass through `comet.c2.audit._redact_secrets()` before
      return — prevents fingerprint/cert leakage over the MCP channel.

The `mcp` package is imported lazily so tests can run without it installed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable
from typing import Any

from comet.c2.audit import _redact_secrets

_ENGAGEMENT_ID_RE = re.compile(r"^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$")

_INSTALL_HINT = (
    "Comet MCP requires the official Python MCP SDK.\n"
    "Install it with:  pip install mcp\n"
    "Then re-run:      python -m comet.mcp.server"
)


def _validate_engagement_id(eid: str) -> str:
    """Regex-guard engagement IDs. Raises ValueError on miss."""
    if not isinstance(eid, str) or not _ENGAGEMENT_ID_RE.match(eid):
        raise ValueError(f"invalid engagement_id: {eid!r}")
    return eid


def _safe(handler: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a handler: validate engagement_id (if present), redact output,
    convert exceptions into a structured `{"error": ...}` response.
    """
    def wrapped(**kwargs: Any) -> Any:
        try:
            if "engagement_id" in kwargs:
                _validate_engagement_id(kwargs["engagement_id"])
            result = handler(**kwargs)
            return _redact_secrets(result)
        except ValueError as e:
            return {"error": f"invalid input: {e}"}
        except FileNotFoundError as e:
            return {"error": f"not found: {e}"}
        except PermissionError as e:
            return {"error": f"permission denied: {e}"}
        except Exception as e:  # noqa: BLE001 — never leak traceback
            return {"error": f"internal error: {type(e).__name__}: {e}"}
    return wrapped


# ---------- tool handlers ----------

@_safe
def _h_list_engagements() -> list[str]:
    from comet.state.store import list_engagements
    return list_engagements()


@_safe
def _h_get_engagement(engagement_id: str) -> dict[str, Any]:
    from comet.state.store import read_state
    out: dict[str, Any] = {"engagement_id": engagement_id}
    for name in ("RoE", "OPPLAN"):
        try:
            out[name] = read_state(engagement_id, name)
        except FileNotFoundError:
            out[name] = None
    return out


@_safe
def _h_list_findings(engagement_id: str) -> list[dict[str, Any]]:
    from comet.state.store import state_dir
    sd = state_dir(engagement_id, create=False)
    findings_dir = sd / "findings"
    out: list[dict[str, Any]] = []
    if findings_dir.exists():
        for f in sorted(findings_dir.glob("*.json")):
            try:
                out.append(json.loads(f.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
    return out


@_safe
def _h_verify_transcript(engagement_id: str) -> dict[str, Any]:
    from comet.state.transcript import verify_transcript
    ok, lineno, msg = verify_transcript(engagement_id)
    return {"ok": ok, "first_broken_line": lineno, "message": msg}


@_safe
def _h_kg_stats(engagement_id: str) -> dict[str, Any]:
    from comet.kg.duckdb_fallback import stats
    from comet.state.store import state_dir
    db = state_dir(engagement_id, create=False) / "kg-snapshot.duckdb"
    if not db.exists():
        raise FileNotFoundError(f"no KG snapshot for {engagement_id}")
    return stats(db_path=db)


@_safe
def _h_kg_attack_path(engagement_id: str, src_host: str, dst_host: str
                      ) -> dict[str, Any]:
    import os

    from comet.kg.attack_chain import build_attack_path
    from comet.kg.backend import get_backend
    os.environ["COMET_ENGAGEMENT"] = engagement_id
    path = build_attack_path(src_host, dst_host, backend=get_backend())
    return path.model_dump(mode="json")


@_safe
def _h_cve_enrich(cve_id: str) -> dict[str, Any]:
    from comet.kg.cve_enrich import enrich
    rec = enrich(cve_id)
    return json.loads(rec.model_dump_json())


# ---------- tool registry ----------

TOOLS: list[dict[str, Any]] = [
    {
        "name": "comet_list_engagements",
        "description": "List all known engagement IDs.",
        "inputSchema": {"type": "object", "properties": {}, "required": []},
        "handler": _h_list_engagements,
    },
    {
        "name": "comet_get_engagement",
        "description": "Return RoE + OPPLAN for an engagement.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement_id": {"type": "string"}},
            "required": ["engagement_id"],
        },
        "handler": _h_get_engagement,
    },
    {
        "name": "comet_list_findings",
        "description": "List findings for an engagement.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement_id": {"type": "string"}},
            "required": ["engagement_id"],
        },
        "handler": _h_list_findings,
    },
    {
        "name": "comet_verify_transcript",
        "description": "Verify the HMAC-chained transcript for tampering.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement_id": {"type": "string"}},
            "required": ["engagement_id"],
        },
        "handler": _h_verify_transcript,
    },
    {
        "name": "comet_kg_stats",
        "description": "Return node/edge counts by kind for an engagement KG.",
        "inputSchema": {
            "type": "object",
            "properties": {"engagement_id": {"type": "string"}},
            "required": ["engagement_id"],
        },
        "handler": _h_kg_stats,
    },
    {
        "name": "comet_kg_attack_path",
        "description": "Dijkstra shortest attack path from src_host to dst_host.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "engagement_id": {"type": "string"},
                "src_host": {"type": "string"},
                "dst_host": {"type": "string"},
            },
            "required": ["engagement_id", "src_host", "dst_host"],
        },
        "handler": _h_kg_attack_path,
    },
    {
        "name": "comet_cve_enrich",
        "description": "Enrich a CVE ID with NVD + EPSS + KEV + OSV.",
        "inputSchema": {
            "type": "object",
            "properties": {"cve_id": {"type": "string"}},
            "required": ["cve_id"],
        },
        "handler": _h_cve_enrich,
    },
]


# ---------- server bootstrap ----------

async def _run_stdio_server() -> None:  # pragma: no cover — requires mcp pkg
    """Run the stdio MCP server. Imports mcp lazily so tests without mcp work."""
    from mcp import types  # type: ignore
    from mcp.server import Server  # type: ignore
    from mcp.server.stdio import stdio_server  # type: ignore

    server: Server = Server("comet")

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name=t["name"],
                description=t["description"],
                inputSchema=t["inputSchema"],
            )
            for t in TOOLS
        ]

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict[str, Any]
                         ) -> list[types.TextContent]:
        handler = next((t["handler"] for t in TOOLS if t["name"] == name), None)
        if handler is None:
            result: Any = {"error": f"unknown tool: {name}"}
        else:
            result = handler(**(arguments or {}))
        return [types.TextContent(
            type="text",
            text=json.dumps(result, indent=2, default=str),
        )]

    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="comet-mcp",
        description="Comet MCP server (stdio transport, read-only tools).",
    )
    parser.add_argument(
        "--list-tools", action="store_true",
        help="Print the tool registry as JSON and exit (does not need mcp pkg).",
    )
    args = parser.parse_args(argv)

    if args.list_tools:
        json.dump(
            [{"name": t["name"], "description": t["description"],
              "inputSchema": t["inputSchema"]} for t in TOOLS],
            sys.stdout, indent=2,
        )
        sys.stdout.write("\n")
        return 0

    try:
        import mcp  # noqa: F401
    except ImportError:
        print(_INSTALL_HINT, file=sys.stderr)
        return 2

    import asyncio
    try:
        asyncio.run(_run_stdio_server())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
