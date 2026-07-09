import { notFound } from "next/navigation";
import fs from "node:fs/promises";
import path from "node:path";
import { validEngagementId, safeJoin, readJson } from "@/lib/state";

export const dynamic = "force-dynamic";

interface VaccineResult {
  id?: string;
  technique_id?: string;
  before?: string;
  after?: string;
  defender_actions?: string[];
  outcome?: string;
}

export default async function VaccinePage({
  params,
}: {
  params: { engagement: string };
}) {
  if (!validEngagementId(params.engagement)) notFound();
  const eid = params.engagement;
  const dir = safeJoin(eid, "vaccine-results");
  let files: string[] = [];
  try {
    files = (await fs.readdir(dir)).filter((f) => f.endsWith(".json"));
  } catch {}

  const results: VaccineResult[] = [];
  for (const f of files) {
    const j = await readJson<VaccineResult>(path.join(dir, f));
    if (j) results.push(j);
  }

  return (
    <section className="space-y-4">
      <h2 className="text-xl font-mono text-accent">Vaccine — {eid}</h2>
      {results.length === 0 ? (
        <p className="text-gray-500 text-sm">no vaccine results</p>
      ) : (
        <div className="space-y-3">
          {results.map((r, i) => (
            <div key={r.id ?? i} className="rounded border border-border bg-panel p-4 text-sm">
              <div className="flex justify-between">
                <span className="font-mono text-accent">
                  {r.technique_id ?? "-"} {r.id ? `· ${r.id}` : ""}
                </span>
                <span
                  className={
                    r.outcome === "success"
                      ? "text-ok"
                      : r.outcome === "fail"
                      ? "text-danger"
                      : "text-warn"
                  }
                >
                  {r.outcome ?? "-"}
                </span>
              </div>
              <dl className="mt-2 space-y-1">
                <div className="grid grid-cols-[8rem_1fr] gap-2">
                  <dt className="text-gray-500">before</dt>
                  <dd className="font-mono text-gray-300">{r.before ?? "-"}</dd>
                </div>
                <div className="grid grid-cols-[8rem_1fr] gap-2">
                  <dt className="text-gray-500">after</dt>
                  <dd className="font-mono text-gray-300">{r.after ?? "-"}</dd>
                </div>
                <div className="grid grid-cols-[8rem_1fr] gap-2">
                  <dt className="text-gray-500">defender</dt>
                  <dd className="text-gray-300">{(r.defender_actions ?? []).join("; ")}</dd>
                </div>
              </dl>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
