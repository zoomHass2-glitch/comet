/**
 * GET /api/engagement/[id]/findings — list of findings for an engagement.
 *
 * Read-only. Non-GET → 405. id must match
 * /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/. Resolves each path under
 * COMET_STATE_ROOT via path.resolve + startsWith guard.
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

export async function GET(_req: Request, ctx: { params: { id: string } }) {
  const id = ctx.params.id;
  if (!ENGAGEMENT_ID_RE.test(id)) {
    return new NextResponse("bad id", { status: 400 });
  }
  try {
    const dir = safe(id, "findings");
    let files: string[] = [];
    try {
      files = (await fs.readdir(dir)).filter((f) => f.endsWith(".json"));
    } catch {
      return NextResponse.json({ findings: [] });
    }
    const findings: unknown[] = [];
    for (const f of files) {
      // guard each file individually too
      const fp = safe(id, "findings", f);
      try {
        findings.push(JSON.parse(await fs.readFile(fp, "utf8")));
      } catch {}
    }
    return NextResponse.json({ findings });
  } catch {
    return new NextResponse("denied", { status: 400 });
  }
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
