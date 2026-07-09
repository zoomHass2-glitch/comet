/**
 * GET /api/engagement/[id]/kg — knowledge-graph stats for an engagement.
 *
 * Delegates to the Comet KG CLI: spawns
 * `python -m comet.kg.duckdb_fallback stats --db <path>`. We never query the
 * DuckDB file directly from Node; the Python module owns schema knowledge.
 *
 * Read-only. Non-GET → 405. id validated against
 * /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/. path.resolve + startsWith guard
 * against COMET_STATE_ROOT.
 */
import { NextResponse } from "next/server";
import path from "node:path";
import { spawn } from "node:child_process";
import { stateRoot } from "@/app/api/_guard";

export const dynamic = "force-dynamic";

const ENGAGEMENT_ID_RE = /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/;

function safe(id: string, ...parts: string[]): string {
  const root = stateRoot();
  const full = path.resolve(root, id, ...parts);
  if (!(full === root || full.startsWith(root + path.sep))) {
    throw new Error("path traversal denied");
  }
  return full;
}

function runKgStats(dbPath: string): Promise<unknown> {
  return new Promise((resolve) => {
    const py = process.env.COMET_PYTHON ?? "python";
    const child = spawn(py, ["-m", "comet.kg.duckdb_fallback", "stats", "--db", dbPath], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (b) => { out += b.toString(); });
    child.on("close", () => {
      try {
        resolve(JSON.parse(out));
      } catch {
        resolve({ nodes_by_kind: {}, edges_by_kind: {}, raw: out.slice(0, 2000) });
      }
    });
    child.on("error", () => resolve({ nodes_by_kind: {}, edges_by_kind: {}, error: true }));
  });
}

export async function GET(_req: Request, ctx: { params: { id: string } }) {
  const id = ctx.params.id;
  if (!ENGAGEMENT_ID_RE.test(id)) {
    return new NextResponse("bad id", { status: 400 });
  }
  let dbPath: string;
  try {
    dbPath = safe(id, "kg-snapshot.duckdb");
  } catch {
    return new NextResponse("denied", { status: 400 });
  }
  const stats = await runKgStats(dbPath);
  return NextResponse.json(stats);
}

export async function POST() {
  return new NextResponse("method not allowed", { status: 405, headers: { allow: "GET" } });
}
export async function PUT() {
  return new NextResponse("method not allowed", { status: 405, headers: { allow: "GET" } });
}
export async function PATCH() {
  return new NextResponse("method not allowed", { status: 405, headers: { allow: "GET" } });
}
export async function DELETE() {
  return new NextResponse("method not allowed", { status: 405, headers: { allow: "GET" } });
}
