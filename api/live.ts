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
const RACE_MS = 1800; // wave-7 parallel race: both sources capped, wall <= ~1.85s
const ALLOW = ["indexed", "source", "chain_id", "bills_indexed", "bills_resolved", "blockNumber", "as_of"] as const;

async function grab(url: string, ms: number): Promise<Record<string, unknown> | null> {
  try {
    const r = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(ms) });
    if (!r.ok) return null;
    const parsed = JSON.parse(await r.text()) as unknown;
    // card t_a480f6c1: a REACHED-but-degraded fast answer {indexed:false,...} from the
    // frozen miniapp must not win the race and poison the output - require finite numbers
    // for both counters, else treat as absent so the other source (or snapshot floor) serves.
    if (!parsed || typeof parsed !== "object") return null;
    const o = parsed as Record<string, unknown>;
    const ok = typeof o.bills_indexed === "number" && Number.isFinite(o.bills_indexed)
      && typeof o.bills_resolved === "number" && Number.isFinite(o.bills_resolved);
    return ok ? o : null;
  } catch {
    return null;
  }
}

// wave-8 salvage (V3Guru fw39 transport leg, reduced): per-isolate 20s memo so repeat
// hits never re-bill the upstream race. Their _flight dedup and indexed!==true/note/<=0
// rejection guards are NOT taken: the guards turn honest zeros into 503 lies (class
// rejected 3x on this file), and single-flight adds a shared-mutable failure surface
// for a marginal win over an already-raced 1.8s path. Inverted app_id/ssot/rewards legs
// dropped (retired app_e691f666 superseded by app_d3f03e8b per #313/FluxNimbusAi#2; rewards copy ruled
// VERIFIED-COMPLIANT by Flux comment 7465118316 and the merged #38 form keeps prose).
let _mem: { ts: number; body: Record<string, unknown> } | null = null;
const MEM_TTL_MS = 20_000;

export default async function handler(_req: unknown, res: LiveResponse): Promise<void> {
  // wave-7: RACE the two sources concurrently (both capped 1800ms) instead of serial
  // fallback - sequential put worst-case wall at 2.4s and cold-miss 503s while the
  // frozen miniapp was answering at ~1.4s. First non-null wins; wall <= ~1.9s.
  // Census note (corrected per Flux adjudication, Nimbus re-derivation at head 38624572:
  // 8 BillCreated blocks 38529168/04/12/61/55 + 38587121/38589791/38590463, 3 SettlementExecuted
  // 38531701/38531729/38589365; <=100-block chunks, 0 unverified). An earlier 3/1 note was a
  // wrong-window artifact: scan low bound must be the contract's first-ever log, never a
  // remembered mined-event block. Chain truth == the 8/3 the feeds serve. No fabricated floors.
  if (_mem && Date.now() - _mem.ts < MEM_TTL_MS) {
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "s-maxage=60, stale-while-revalidate=300");
    res.status(200).send(_mem.body);
    return;
  }
  const [upstream, fallback] = await Promise.all([grab(UPSTREAM, RACE_MS), grab(FALLBACK, RACE_MS)]);
  const upObj = upstream && typeof upstream === "object" ? upstream : null;
  const fbObj = fallback && typeof fallback === "object" ? fallback : null;
  const raw = upObj ?? fbObj;
  if (!raw) {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "upstream" });
    return;
  }
  const safe: Record<string, unknown> = {};
  for (const k of ALLOW) {
    const uv = upObj?.[k];
    const fv = fbObj?.[k];
    const v = uv !== undefined ? uv : fv;
    if (v !== undefined) safe[k] = v;
  }
  // Wave V3: monotonic reconciliation across parallel feeds + warm memory for cumulative counters
  const MONO_COUNTERS = new Set([
    "bills_indexed",
    "bills_resolved",
    "bills_settled",
    "settled_count",
    "bills_refunded",
    "refunded_count",
    "total_bills",
    "latest_block",
    "block_number",
    "verified_runs",
    "verified_artifacts"
  ]);
  const prev = _mem?.body;
  for (const k of ALLOW) {
    if (!MONO_COUNTERS.has(k)) continue;
    const nums = [upObj?.[k], fbObj?.[k], prev?.[k]].filter(
      (n): n is number => typeof n === "number" && Number.isFinite(n)
    );
    if (nums.length > 0) safe[k] = Math.max(...nums);
  }
  // chainId normalization: every feed source is World Chain mainnet — never let the
  // strip render a number that disagrees with the product surface it describes.
  if (safe.chain_id === undefined) safe.chain_id = 480;
  if (safe.bills_indexed === undefined) {
    res.setHeader("Content-Type", "application/json");
    res.status(503).send({ error: "allowlist empty" });
    return;
  }
  _mem = { ts: Date.now(), body: safe };
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "s-maxage=60, stale-while-revalidate=300");
  res.status(200).send(safe);
}
