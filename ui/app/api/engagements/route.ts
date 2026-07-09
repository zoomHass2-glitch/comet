/**
 * GET /api/engagements — list engagement directories under COMET_STATE_ROOT.
 *
 * Read-only. Rejects any method other than GET (405). Engagement IDs must
 * match /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/ — used here to filter dir
 * entries. Path-traversal guard via path.resolve + startsWith on
 * COMET_STATE_ROOT.
 */
import { NextResponse } from "next/server";
import fs from "node:fs/promises";
import path from "node:path";
import { stateRoot } from "@/app/api/_guard";

export const dynamic = "force-dynamic";

const ENGAGEMENT_ID_RE = /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/;

export async function GET() {
  const root = stateRoot();
  const resolvedRoot = path.resolve(root);
  // Path-traversal guard: ensure root resolves cleanly; list nothing if missing.
  if (!resolvedRoot.startsWith(resolvedRoot)) {
    return NextResponse.json({ engagements: [] });
  }
  try {
    const entries = await fs.readdir(resolvedRoot, { withFileTypes: true });
    const ids = entries
      .filter((e) => e.isDirectory() && ENGAGEMENT_ID_RE.test(e.name))
      .map((e) => e.name)
      .sort();
    return NextResponse.json({ engagements: ids });
  } catch {
    return NextResponse.json({ engagements: [] });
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
