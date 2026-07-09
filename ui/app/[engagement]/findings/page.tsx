import { notFound } from "next/navigation";
import fs from "node:fs/promises";
import path from "node:path";
import { validEngagementId, safeJoin, readJson } from "@/lib/state";

export const dynamic = "force-dynamic";

interface Finding {
  id?: string;
  technique_id?: string;
  severity?: string;
  title?: string;
  zfp?: { status?: string };
}

export default async function FindingsPage({
  params,
}: {
  params: { engagement: string };
}) {
  if (!validEngagementId(params.engagement)) notFound();
  const eid = params.engagement;
  const dir = safeJoin(eid, "findings");
  let files: string[] = [];
  try {
    files = (await fs.readdir(dir)).filter((f) => f.endsWith(".json"));
  } catch {}

  const findings: Finding[] = [];
  for (const f of files) {
    const j = await readJson<Finding>(path.join(dir, f));
    if (j) findings.push(j);
  }

  return (
    <section className="space-y-4">
      <h2 className="text-xl font-mono text-accent">Findings — {eid}</h2>
      {findings.length === 0 ? (
        <p className="text-gray-500 text-sm">no findings</p>
      ) : (
        <table className="w-full text-sm border border-border">
          <thead className="bg-panel text-gray-400">
            <tr>
              <th className="text-left px-3 py-2">id</th>
              <th className="text-left px-3 py-2">technique</th>
              <th className="text-left px-3 py-2">severity</th>
              <th className="text-left px-3 py-2">title</th>
              <th className="text-left px-3 py-2">zfp</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f, i) => (
              <tr key={f.id ?? i} className="border-t border-border">
                <td className="px-3 py-1 font-mono">{f.id ?? "-"}</td>
                <td className="px-3 py-1 font-mono">{f.technique_id ?? "-"}</td>
                <td className="px-3 py-1">
                  <SevBadge value={f.severity} />
                </td>
                <td className="px-3 py-1">{f.title ?? "-"}</td>
                <td className="px-3 py-1">{f.zfp?.status ?? "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

function SevBadge({ value }: { value?: string }) {
  const v = (value ?? "").toLowerCase();
  const color =
    v === "critical" || v === "high" ? "text-danger" : v === "medium" ? "text-warn" : "text-gray-300";
  return <span className={color}>{value ?? "-"}</span>;
}
