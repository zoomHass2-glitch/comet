/**
 * GET /api/engagement/[id] — engagement summary (roe + opplan + approval).
 *
 * Read-only. Rejects non-GET (405). Engagement id validated against
 * /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/. Path-traversal guard: path.resolve
 * under COMET_STATE_ROOT + startsWith check.
 */
import { NextResponse } from "next/server";
import fs from "node:fs/promises";
import path from "node:path";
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

async function readJson(p: string): Promise<unknown | null> {
  try {
    return JSON.parse(await fs.readFile(p, "utf8"));
  } catch {
    return null;
  }
}

export async function GET(_req: Request, ctx: { params: { id: string } }) {
  const id = ctx.params.id;
  if (!ENGAGEMENT_ID_RE.test(id)) {
    return new NextResponse("bad id", { status: 400 });
  }
  let roe: unknown = null;
  let opplan: unknown = null;
  let approved = false;
  try {
    roe = await readJson(safe(id, "roe.json"));
    opplan = await readJson(safe(id, "opplan.json"));
    try {
      await fs.stat(safe(id, "APPROVED"));
      approved = true;
    } catch {}
  } catch {
    return new NextResponse("denied", { status: 400 });
  }
  return NextResponse.json({ id, roe, opplan, approved });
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
