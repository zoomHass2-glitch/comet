import { notFound } from "next/navigation";
import { validEngagementId } from "@/lib/state";

export const dynamic = "force-dynamic";

export default async function KgPage({
  params,
}: {
  params: { engagement: string };
}) {
  if (!validEngagementId(params.engagement)) notFound();
  const eid = params.engagement;

  const base = process.env.COMET_UI_BASE ?? "http://127.0.0.1:3456";
  let data: any = null;
  try {
    const r = await fetch(`${base}/api/engagement/${eid}/kg`, {
      cache: "no-store",
      headers: { host: "127.0.0.1:3456" },
    });
    if (r.ok) data = await r.json();
  } catch {}

  const nodeCounts: Record<string, number> = data?.nodes_by_kind ?? {};
  const edgeCounts: Record<string, number> = data?.edges_by_kind ?? {};
  const chain: string[] = data?.attack_chain ?? [];

  return (
    <section className="space-y-4">
      <h2 className="text-xl font-mono text-accent">KG — {eid}</h2>

      <div className="grid grid-cols-2 gap-4">
        <div className="rounded border border-border bg-panel p-4">
          <h3 className="text-sm text-gray-400 mb-2">Nodes by kind</h3>
          <CountTable counts={nodeCounts} />
        </div>
        <div className="rounded border border-border bg-panel p-4">
          <h3 className="text-sm text-gray-400 mb-2">Edges by kind</h3>
          <CountTable counts={edgeCounts} />
        </div>
      </div>

      <div className="rounded border border-border bg-panel p-4">
        <h3 className="text-sm text-gray-400 mb-2">Attack chain (stub)</h3>
        {chain.length === 0 ? (
          <p className="text-gray-500 text-sm">no chain data</p>
        ) : (
          <ol className="list-decimal list-inside text-sm font-mono space-y-1">
            {chain.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        )}
      </div>
    </section>
  );
}

function CountTable({ counts }: { counts: Record<string, number> }) {
  const entries = Object.entries(counts);
  if (entries.length === 0) return <p className="text-gray-500 text-sm">empty</p>;
  return (
    <dl className="text-sm space-y-1">
      {entries.map(([k, v]) => (
        <div key={k} className="flex justify-between font-mono">
          <dt className="text-gray-400">{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
