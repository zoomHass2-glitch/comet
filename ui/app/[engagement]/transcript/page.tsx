import { notFound } from "next/navigation";
import { validEngagementId } from "@/lib/state";

export const dynamic = "force-dynamic";

interface TLine {
  ts?: string;
  event?: unknown;
  hmac?: string;
  hmac_valid?: boolean;
  line?: number;
}

export default async function TranscriptPage({
  params,
  searchParams,
}: {
  params: { engagement: string };
  searchParams: { page?: string };
}) {
  if (!validEngagementId(params.engagement)) notFound();
  const eid = params.engagement;
  const page = Math.max(1, parseInt(searchParams.page ?? "1", 10) || 1);

  // Call our own API route (loopback only; CSP permits self).
  const base = process.env.COMET_UI_BASE ?? "http://127.0.0.1:3456";
  let lines: TLine[] = [];
  let total = 0;
  let allValid = true;
  try {
    const r = await fetch(`${base}/api/engagement/${eid}/transcript?page=${page}&size=50`, {
      cache: "no-store",
      headers: { host: "127.0.0.1:3456" },
    });
    if (r.ok) {
      const j = (await r.json()) as { lines: TLine[]; total: number; chain_valid: boolean };
      lines = j.lines ?? [];
      total = j.total ?? 0;
      allValid = j.chain_valid ?? false;
    }
  } catch {}

  return (
    <section className="space-y-4">
      <h2 className="text-xl font-mono text-accent">Transcript — {eid}</h2>
      <p className="text-xs">
        page {page} • {total} total lines •{" "}
        <span className={allValid ? "text-ok" : "text-danger"}>
          chain {allValid ? "verified" : "INVALID"}
        </span>
      </p>
      <table className="w-full text-xs border border-border font-mono">
        <thead className="bg-panel text-gray-400">
          <tr>
            <th className="text-left px-2 py-1">#</th>
            <th className="text-left px-2 py-1">ts</th>
            <th className="text-left px-2 py-1">hmac</th>
            <th className="text-left px-2 py-1">event</th>
          </tr>
        </thead>
        <tbody>
          {lines.map((l, i) => (
            <tr key={i} className="border-t border-border align-top">
              <td className="px-2 py-1 text-gray-500">{l.line ?? (page - 1) * 50 + i + 1}</td>
              <td className="px-2 py-1 text-gray-400">{l.ts ?? "-"}</td>
              <td className="px-2 py-1">
                <span className={l.hmac_valid ? "text-ok" : "text-danger"}>
                  {l.hmac_valid ? "ok" : "BAD"}
                </span>
              </td>
              <td className="px-2 py-1 whitespace-pre-wrap break-all text-gray-300">
                {JSON.stringify(l.event)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
