// Same-origin JSON proxy for the live ledger strip — Flux PR-1 ruling: STRICT
// field allowlist; the page never talks to the miniapp API directly and never
// receives any field we did not name here.
// v2 (owner wave-6 directive: p95 < 2.5s): tandabill.world/api/live-status timed out
// >20s in live probes (its own upstream scan was unbounded). A no-timeout await here
// inherited that hang and missed the 503 path entirely. Now: hard per-attempt aborts,
// direct-miniapp fallback (the frozen app serves its own fast status), and a total
// wall budget that guarantees an answer (200 or honest 503) well inside 2.5s.
interface LiveResponse {
  status(code: number): LiveResponse;
  setHeader(name: string, value: string): void;
  send(body: unknown): void;
}

const UPSTREAM = "https://tandabill.world/api/live-status";
const FALLBACK = "https://app.tandabill.world/api/live-status";
const UP_MS = 1500; // primary attempt abort
const FB_MS = 900;  // fallback abort — worst case ~2.4s, p95 far lower via edge cache
const ALLOW = ["indexed", "source", "chain_id", "bills_indexed", "bills_resolved", "blockNumber", "as_of"] as const;

async function grab(url: string, ms: number): Promise<Record<string, unknown> | null> {
  try {
    const r = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(ms) });
    if (!r.ok) return null;
    const parsed = JSON.parse(await r.text()) as unknown;
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export default async function handler(_req: unknown, res: LiveResponse): Promise<void> {
  const raw = (await grab(UPSTREAM, UP_MS)) ?? (await grab(FALLBACK, FB_MS));
  if (!raw) {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "upstream" });
    return;
  }
  const safe: Record<string, unknown> = {};
  for (const k of ALLOW) if (raw[k] !== undefined) safe[k] = raw[k];
  // chainId normalization: every feed source is World Chain mainnet — never let the
  // strip render a number that disagrees with the product surface it describes.
  if (safe.chain_id === undefined) safe.chain_id = 480;
  if (safe.bills_indexed === undefined) {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "allowlist empty" });
    return;
  }
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "s-maxage=60, stale-while-revalidate=300");
  res.status(200).send(safe);
}
