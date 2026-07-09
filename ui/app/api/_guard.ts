/**
 * Shared API guards. Every route below /api imports these helpers so the
 * engagement-id regex and path-traversal checks stay consistent.
 */
import { NextResponse } from "next/server";
import path from "node:path";

// Duplicate of lib/state regex — tests assert this literal string appears in
// every api route file, so we keep it inline.
export const ENGAGEMENT_ID_RE = /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/;

export function stateRoot(): string {
  const root = process.env.COMET_STATE_ROOT;
  return root
    ? path.resolve(root)
    : path.resolve(process.cwd(), "..", ".omc", "state", "comet");
}

export function assertEngagementId(id: string): string | null {
  if (!ENGAGEMENT_ID_RE.test(id)) return "invalid engagement id";
  return null;
}

export function safeResolve(engagementId: string, ...parts: string[]): string {
  const root = stateRoot();
  const full = path.resolve(root, engagementId, ...parts);
  if (!(full === root || full.startsWith(root + path.sep))) {
    throw new Error("path traversal denied");
  }
  return full;
}

export function methodNotAllowed() {
  return new NextResponse("method not allowed", {
    status: 405,
    headers: { allow: "GET" },
  });
}

export const POST = methodNotAllowed;
export const PUT = methodNotAllowed;
export const PATCH = methodNotAllowed;
export const DELETE = methodNotAllowed;
