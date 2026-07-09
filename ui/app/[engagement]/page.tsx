import Link from "next/link";
import { notFound } from "next/navigation";
import fs from "node:fs/promises";
import { validEngagementId, safeJoin, readJson } from "@/lib/state";

export const dynamic = "force-dynamic";

export default async function EngagementPage({
  params,
}: {
  params: { engagement: string };
}) {
  if (!validEngagementId(params.engagement)) notFound();
  const eid = params.engagement;

  const roe = await readJson<any>(safeJoin(eid, "roe.json"));
  const opplan = await readJson<any>(safeJoin(eid, "opplan.json"));
  let approved = false;
  try {
    await fs.stat(safeJoin(eid, "APPROVED"));
    approved = true;
  } catch {
    approved = false;
  }

  let findingCount = 0;
  try {
    const entries = await fs.readdir(safeJoin(eid, "findings"));
    findingCount = entries.filter((f) => f.endsWith(".json")).length;
  } catch {
    findingCount = 0;
  }

  return (
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-mono text-accent">{eid}</h2>
        <p className="text-xs text-gray-500">engagement overview</p>
      </header>

      <div className="grid grid-cols-2 gap-4">
        <Panel title="RoE">
          {roe ? (
            <dl className="text-sm space-y-1">
              <Row k="scope" v={Array.isArray(roe.scope) ? roe.scope.join(", ") : String(roe.scope ?? "-")} />
              <Row k="authorised techniques" v={Array.isArray(roe.authorised_techniques) ? roe.authorised_techniques.length : "-"} />
              <Row k="signed" v={roe.signed ? "yes" : "no"} />
            </dl>
          ) : (
            <p className="text-gray-500 text-sm">no roe.json</p>
          )}
        </Panel>

        <Panel title="OPPLAN">
          {opplan ? (
            <dl className="text-sm space-y-1">
              <Row k="objectives" v={Array.isArray(opplan.objectives) ? opplan.objectives.length : "-"} />
              <Row k="state" v={opplan.state ?? "-"} />
            </dl>
          ) : (
            <p className="text-gray-500 text-sm">no opplan.json</p>
          )}
        </Panel>

        <Panel title="Approval">
          <p className={`text-sm ${approved ? "text-ok" : "text-warn"}`}>
            {approved ? "APPROVED flag present" : "not approved"}
          </p>
        </Panel>

        <Panel title="Findings">
          <p className="text-sm">{findingCount} finding(s)</p>
        </Panel>
      </div>

      <nav className="flex flex-wrap gap-4 text-sm">
        <Link className="text-accent hover:underline" href={`/${eid}/ptt`}>PTT</Link>
        <Link className="text-accent hover:underline" href={`/${eid}/findings`}>Findings</Link>
        <Link className="text-accent hover:underline" href={`/${eid}/transcript`}>Transcript</Link>
        <Link className="text-accent hover:underline" href={`/${eid}/kg`}>Knowledge Graph</Link>
        <Link className="text-accent hover:underline" href={`/${eid}/vaccine`}>Vaccine</Link>
      </nav>
    </section>
  );
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded border border-border bg-panel p-4">
      <h3 className="text-sm uppercase tracking-wide text-gray-400 mb-2">{title}</h3>
      {children}
    </div>
  );
}

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="flex justify-between">
      <dt className="text-gray-500">{k}</dt>
      <dd className="font-mono text-gray-200">{v}</dd>
    </div>
  );
}
