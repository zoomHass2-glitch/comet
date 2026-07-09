import Link from "next/link";
import { listEngagements } from "@/lib/state";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const engagements = await listEngagements();
  return (
    <section>
      <h2 className="text-xl font-semibold mb-4">Engagements</h2>
      {engagements.length === 0 ? (
        <p className="text-gray-500 text-sm">
          No engagements found under COMET_STATE_ROOT.
        </p>
      ) : (
        <ul className="space-y-1">
          {engagements.map((id) => (
            <li key={id}>
              <Link
                href={`/${id}`}
                className="font-mono text-accent hover:underline"
              >
                {id}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
