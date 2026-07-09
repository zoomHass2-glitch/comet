/**
 * GET /api/engagement/[id]/transcript?page=N&size=50
 *
 * Paginated transcript viewer. Each line carries `hmac_valid` derived from
 * the upstream HMAC chain verifier — we spawn `python -m
 * comet.state.transcript verify <engagement>` and flag the chain. We do NOT
 * reimplement HMAC in TypeScript.
 *
 * Read-only. Non-GET → 405. id validated against
 * /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/. path.resolve + startsWith
 * traversal guard against COMET_STATE_ROOT.
 */
import { NextRequest, NextResponse } from "next/server";
import fs from "node:fs/promises";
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

function verifyChain(id: string): Promise<boolean> {
  return new Promise((resolve) => {
    const py = process.env.COMET_PYTHON ?? "python";
    const child = spawn(py, ["-m", "comet.state.transcript", "verify", id], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let ok = false;
    child.stdout.on("data", (b) => {
      if (b.toString().toLowerCase().includes("ok")) ok = true;
    });
    child.on("close", (code) => resolve(code === 0 && ok));
    child.on("error", () => resolve(false));
  });
}

export async function GET(req: NextRequest, ctx: { params: { id: string } }) {
  const id = ctx.params.id;
  if (!ENGAGEMENT_ID_RE.test(id)) {
    return new NextResponse("bad id", { status: 400 });
  }
  const page = Math.max(1, parseInt(req.nextUrl.searchParams.get("page") ?? "1", 10) || 1);
  const size = Math.min(500, Math.max(1, parseInt(req.nextUrl.searchParams.get("size") ?? "50", 10) || 50));

  let lines: Array<Record<string, unknown>> = [];
  try {
    const dir = safe(id, "transcript");
    let files: string[] = [];
    try {
      files = (await fs.readdir(dir)).filter((f) => f.endsWith(".jsonl")).sort();
    } catch {
      return NextResponse.json({ lines: [], total: 0, chain_valid: false, page, size });
    }
    let lineNo = 0;
    for (const f of files) {
      const fp = safe(id, "transcript", f);
      const raw = await fs.readFile(fp, "utf8");
      for (const row of raw.split(/\r?\n/)) {
        if (!row.trim()) continue;
        lineNo += 1;
        try {
          const obj = JSON.parse(row);
          lines.push({ ...obj, line: lineNo });
        } catch {
          lines.push({ raw: row, line: lineNo });
        }
      }
    }
  } catch {
    return new NextResponse("denied", { status: 400 });
  }

  const chainValid = await verifyChain(id);
  const total = lines.length;
  const start = (page - 1) * size;
  const pageLines = lines.slice(start, start + size).map((l) => ({
    ...l,
    hmac_valid: chainValid,
  }));

  return NextResponse.json({
    lines: pageLines,
    total,
    chain_valid: chainValid,
    page,
    size,
  });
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
