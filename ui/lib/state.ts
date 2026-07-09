/**
 * State-directory helpers.
 *
 * All filesystem access in the dashboard funnels through this module so that
 * path-traversal guards and the engagement-id regex are enforced in one
 * place. These helpers are READ-ONLY by construction — they only expose
 * `fs.promises.readFile` / `readdir` / `stat`. Any attempt to mutate state
 * should go through the Python CLI (and the dashboard never calls write
 * CLIs).
 */
import fs from "node:fs/promises";
import path from "node:path";

export const ENGAGEMENT_ID_RE = /^ENG-\d{4}-\d{2}-\d{2}-[a-f0-9]{8}$/;

export function stateRoot(): string {
  const root = process.env.COMET_STATE_ROOT;
  if (!root) {
    // default: <cwd>/.omc/state/comet
    return path.resolve(process.cwd(), "..", ".omc", "state", "comet");
  }
  return path.resolve(root);
}

export function validEngagementId(id: string): boolean {
  return ENGAGEMENT_ID_RE.test(id);
}

/**
 * Resolve a path under the configured state root for an engagement.
 * Throws if the resolved path escapes `COMET_STATE_ROOT`.
 */
export function safeJoin(engagementId: string, ...parts: string[]): string {
  if (!validEngagementId(engagementId)) {
    throw new Error("invalid engagement id");
  }
  const root = stateRoot();
  const full = path.resolve(root, engagementId, ...parts);
  if (!full.startsWith(root + path.sep) && full !== root) {
    throw new Error("path traversal denied");
  }
  return full;
}

export async function listEngagements(): Promise<string[]> {
  const root = stateRoot();
  try {
    const entries = await fs.readdir(root, { withFileTypes: true });
    return entries
      .filter((e) => e.isDirectory() && validEngagementId(e.name))
      .map((e) => e.name)
      .sort();
  } catch {
    return [];
  }
}

export async function readJson<T = unknown>(file: string): Promise<T | null> {
  try {
    const buf = await fs.readFile(file, "utf8");
    return JSON.parse(buf) as T;
  } catch {
    return null;
  }
}
