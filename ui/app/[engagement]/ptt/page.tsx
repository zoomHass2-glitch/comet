import { notFound } from "next/navigation";
import { validEngagementId, safeJoin, readJson } from "@/lib/state";

export const dynamic = "force-dynamic";

interface PttNode {
  technique_id: string;
  name?: string;
  depends_on?: string[];
  status?: string;
}

export default async function PttPage({
  params,
}: {
  params: { engagement: string };
}) {
  if (!validEngagementId(params.engagement)) notFound();
  const eid = params.engagement;
  const ptt = await readJson<any>(safeJoin(eid, "ptt.json"));
  const nodes: PttNode[] = Array.isArray(ptt?.nodes) ? ptt.nodes : [];

  // Topological ordering indicator: detect cycles by Kahn's algo
  const { order, hasCycle } = toposort(nodes);

  return (
    <section className="space-y-4">
      <h2 className="text-xl font-mono text-accent">PTT — {eid}</h2>
      <p className="text-xs">
        ordering:{" "}
        <span className={hasCycle ? "text-danger" : "text-ok"}>
          {hasCycle ? "cycle detected" : "topologically valid"}
        </span>
      </p>
      {nodes.length === 0 ? (
        <p className="text-gray-500 text-sm">no ptt.json</p>
      ) : (
        <table className="w-full text-sm border border-border">
          <thead className="bg-panel text-gray-400">
            <tr>
              <th className="text-left px-3 py-2">#</th>
              <th className="text-left px-3 py-2">technique</th>
              <th className="text-left px-3 py-2">name</th>
              <th className="text-left px-3 py-2">depends_on</th>
              <th className="text-left px-3 py-2">status</th>
            </tr>
          </thead>
          <tbody>
            {order.map((n, i) => (
              <tr key={n.technique_id} className="border-t border-border">
                <td className="px-3 py-1 text-gray-500">{i + 1}</td>
                <td className="px-3 py-1 font-mono">{n.technique_id}</td>
                <td className="px-3 py-1">{n.name ?? "-"}</td>
                <td className="px-3 py-1 text-gray-500 font-mono">
                  {(n.depends_on ?? []).join(", ") || "-"}
                </td>
                <td className="px-3 py-1">{n.status ?? "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

function toposort(nodes: PttNode[]): { order: PttNode[]; hasCycle: boolean } {
  const byId = new Map(nodes.map((n) => [n.technique_id, n]));
  const indeg = new Map<string, number>();
  for (const n of nodes) indeg.set(n.technique_id, 0);
  for (const n of nodes) {
    for (const d of n.depends_on ?? []) {
      if (byId.has(d)) indeg.set(n.technique_id, (indeg.get(n.technique_id) ?? 0) + 1);
    }
  }
  const queue: string[] = [];
  for (const [id, d] of indeg) if (d === 0) queue.push(id);
  const out: PttNode[] = [];
  while (queue.length) {
    const id = queue.shift()!;
    const n = byId.get(id);
    if (!n) continue;
    out.push(n);
    for (const m of nodes) {
      if ((m.depends_on ?? []).includes(id)) {
        const v = (indeg.get(m.technique_id) ?? 0) - 1;
        indeg.set(m.technique_id, v);
        if (v === 0) queue.push(m.technique_id);
      }
    }
  }
  return { order: out.length === nodes.length ? out : nodes, hasCycle: out.length !== nodes.length };
}
