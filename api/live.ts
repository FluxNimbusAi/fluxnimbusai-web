// Same-origin JSON proxy for the live ledger strip — Flux PR-1 ruling: STRICT
// field allowlist; the page never talks to the miniapp API directly and never
// receives any field we did not name here.
interface LiveResponse {
  status(code: number): LiveResponse;
  setHeader(name: string, value: string): void;
  send(body: unknown): void;
}

const UPSTREAM = "https://app.tandabill.world/api/live-status";
const ALLOW = ["indexed", "source", "chain_id", "bills_indexed", "bills_resolved", "blockNumber", "as_of"] as const;

export default async function handler(_req: unknown, res: LiveResponse): Promise<void> {
  try {
    const up = await fetch(UPSTREAM, { headers: { accept: "application/json" } });
    if (!up.ok) {
      throw new Error("upstream status " + up.status);
    }
    const raw = JSON.parse(await up.text()) as Record<string, unknown>;
    const safe: Record<string, unknown> = {};
    for (const k of ALLOW) if (raw[k] !== undefined) safe[k] = raw[k];
    if (safe.bills_indexed === undefined) throw new Error("allowlist empty");
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "s-maxage=60, stale-while-revalidate=300");
    res.status(200).send(safe);
  } catch {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "upstream" });
  }
}
