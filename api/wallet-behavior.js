// Read-only Chain 480 Wallet Behavior Lens (TandaHBS v0.3 preview).
// Inspects public Chain 480 bill history + World Chain RPC tx count without
// signatures, bans, or hidden state. Never leaks raw RPC 429 text or keys.

const BILLS_FOR_BASE = "https://app.tandabill.world/api/bills-for";
const SNAPSHOT_URL = "https://raw.githubusercontent.com/FluxNimbusAi/tanda-miniapp/snapshots/bill_snapshot.json";
const CHAIN480_RPC = "https://worldchain-mainnet.g.alchemy.com/public";
const TIMEOUT_MS = 3500;
const CACHE_TTL_MS = 30_000;
const MAX_CACHE_ENTRIES = 256;

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const D1_REFUNDED_BILL = "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe";
const FOUNDER_EXCLUDED = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
const QUARANTINED_DUST = "0x07fbbf42c9ab4c400932ff46ae6565f3d92f2142";

const BAND_CAPS = {
  B1: { human: 50, bistander: 25, sponsored_hba: 0 },
  B2: { human: 250, bistander: 100, sponsored_hba: 0 },
};

const _cache = new Map();

function readCache(key) {
  const hit = _cache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.ts >= CACHE_TTL_MS) {
    _cache.delete(key);
    return null;
  }
  return hit.data;
}

function writeCache(key, data) {
  if (_cache.size >= MAX_CACHE_ENTRIES) {
    const oldest = _cache.keys().next().value;
    if (oldest) _cache.delete(oldest);
  }
  _cache.set(key, { ts: Date.now(), data });
}

function deriveFromSnapshot(snapshot, lower) {
  const bills = Array.isArray(snapshot?.bills) ? snapshot.bills : [];
  const settlements = Array.isArray(snapshot?.settlements) ? snapshot.settlements : [];
  return bills
    .filter((b) => Array.isArray(b?.legs) && b.legs.some((l) => String(l?.who || "").toLowerCase() === lower))
    .map((b) => {
      const billId = String(b.bill_address || "").toLowerCase();
      const hits = settlements.filter((s) => String(s?.bill_id || "").toLowerCase() === billId);
      const creator = String(b.creator || "").toLowerCase();
      const legPeers = b.legs.map((l) => String(l?.who || "").toLowerCase()).find((w) => w && w !== lower);
      const counterparty = creator && creator !== lower ? creator : legPeers || null;
      if (!hits.length) return { bill_id: billId, status: "joined", counterparty };
      const status = hits.some((s) => Boolean(s.refunded)) ? "refunded" : "executed";
      return { bill_id: billId, status, counterparty };
    });
}

async function fetchBillsFor(lower, fetchImpl, timeoutMs) {
  try {
    const url = `${BILLS_FOR_BASE}?address=${encodeURIComponent(lower)}`;
    const r = await fetchImpl(url, {
      headers: { accept: "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (r.ok) {
      const j = await r.json();
      const list = Array.isArray(j?.bills) ? j.bills : [];
      return { ok: true, bills: list };
    }
  } catch {
    // Fall back to static CDN snapshot below
  }
  try {
    const sr = await fetchImpl(SNAPSHOT_URL, {
      headers: { accept: "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!sr.ok) return { ok: false, bills: [] };
    const snap = await sr.json();
    return { ok: true, bills: deriveFromSnapshot(snap, lower) };
  } catch {
    return { ok: false, bills: [] };
  }
}

async function fetchChain480Metrics(lower, fetchImpl, timeoutMs) {
  try {
    const payload = [
      { jsonrpc: "2.0", id: 1, method: "eth_getTransactionCount", params: [lower, "latest"] },
      { jsonrpc: "2.0", id: 2, method: "eth_getCode", params: [lower, "latest"] },
    ];
    const r = await fetchImpl(CHAIN480_RPC, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!r.ok) return { ok: false, txCount: null, isContract: null };
    const rows = await r.json();
    if (!Array.isArray(rows)) return { ok: false, txCount: null, isContract: null };
    const byId = new Map(rows.map((item) => [item?.id, item]));
    const txHex = byId.get(1)?.result;
    const codeHex = byId.get(2)?.result;
    const txCount = typeof txHex === "string" && /^0x[0-9a-fA-F]+$/.test(txHex) ? parseInt(txHex, 16) : null;
    const isContract =
      typeof codeHex === "string" && codeHex.startsWith("0x")
        ? codeHex !== "0x" && codeHex !== "0x0"
        : null;
    return { ok: txCount !== null || isContract !== null, txCount, isContract };
  } catch {
    return { ok: false, txCount: null, isContract: null };
  }
}

function normalizeBillStatus(bill) {
  const billId = String(bill?.bill_id || "").toLowerCase();
  const rawStatus = String(bill?.status || "joined").toLowerCase();
  if (billId === D1_REFUNDED_BILL && rawStatus === "joined") {
    return "refunded";
  }
  return rawStatus;
}

export async function inspectWalletBehavior(rawAddress, deps = {}) {
  const trimmed = String(rawAddress || "").trim();
  if (!ADDRESS_RE.test(trimmed)) {
    const err = new Error("address must be 0x + 40 hex");
    err.statusCode = 400;
    throw err;
  }

  const lower = trimmed.toLowerCase();
  const useCache = deps.useCache !== false && !deps.fetch;
  if (useCache) {
    const cached = readCache(lower);
    if (cached) return { ...cached, cached: true };
  }

  const fetchImpl = deps.fetch || fetch;
  const timeoutMs = typeof deps.timeoutMs === "number" ? deps.timeoutMs : TIMEOUT_MS;

  const [billsRes, rpcRes] = await Promise.all([
    fetchBillsFor(lower, fetchImpl, timeoutMs),
    fetchChain480Metrics(lower, fetchImpl, timeoutMs),
  ]);

  const normalizedBills = billsRes.bills
    .filter((b) => b && typeof b.bill_id === "string" && ADDRESS_RE.test(b.bill_id))
    .map((b) => {
      const billId = String(b.bill_id).toLowerCase();
      const status = normalizeBillStatus(b);
      const counterparty =
        typeof b.counterparty === "string" && ADDRESS_RE.test(b.counterparty)
          ? b.counterparty.toLowerCase()
          : null;
      return {
        bill_id: billId,
        status,
        counterparty,
        worldscan_url: `https://worldscan.org/address/${billId}`,
      };
    });

  let settled = 0;
  let refunded = 0;
  let open = 0;
  const counterparties = new Set();

  for (const b of normalizedBills) {
    if (b.status === "executed" || b.status === "settled") settled += 1;
    else if (b.status === "refunded") refunded += 1;
    else open += 1;
    if (b.counterparty && b.counterparty !== lower) {
      counterparties.add(b.counterparty);
    }
  }

  const distinctCounterparties = counterparties.size;
  const billsTotal = normalizedBills.length;
  const chainTxCount = rpcRes.txCount;

  let posture = "fresh_start";
  let previewBand = "B1";
  let bandTitle = "Band 1 · first trust (zero history)";
  let guidance =
    "Brand-new or thin history starts calmly at Band 1 (50 USDC human cap, 25 USDC BiStander cap). Nobody is banned; positive settled circles build reach cleanly over time.";

  if (lower === FOUNDER_EXCLUDED) {
    posture = "founder_excluded";
    previewBand = "B1";
    bandTitle = "Founder Neutrality Rule (Band 1 baseline)";
    guidance =
      "Founder wallet holds zero custody (FounderExcluded) and receives zero score or appreciation advantage over any community member.";
  } else if (lower === QUARANTINED_DUST) {
    posture = "quarantined_contract";
    previewBand = "B1";
    bandTitle = "Quarantined Contract (Human Wallets Never Banned)";
    guidance =
      "Contract-level dust quarantine blocks interaction with a known scam contract; human participants are never permanently exiled and can build cleanly from Band 1.";
  } else if (settled >= 3 && distinctCounterparties >= 2) {
    posture = "consistent_contributor";
    previewBand = "B2";
    bandTitle = "Band 2 · steady hands (preview)";
    guidance =
      "Multiple clean settled circles across distinct counterparties unlock Band 2 reach (250 USDC) strictly below verified contribution.";
  } else if (settled >= 1 || billsTotal >= 1 || (chainTxCount !== null && chainTxCount > 0)) {
    posture = "building_history";
    previewBand = "B1";
    bandTitle = "Band 1 · first trust (building)";
    guidance =
      "Active wallet history detected on World Chain 480. Settled circles and clean confirmations advance preview standing from Band 1 toward Band 2.";
  }

  const caps = BAND_CAPS[previewBand];
  const resetDelta = caps.human - BAND_CAPS.B1.human;
  const degraded = !billsRes.ok && !rpcRes.ok;

  const result = {
    schema: "tanda-wallet-behavior/v1",
    address: lower,
    chain_id: 480,
    is_contract: rpcRes.isContract,
    chain480_tx_count: chainTxCount,
    posture,
    preview_band: previewBand,
    band_title: bandTitle,
    guidance,
    caps_usdc: caps,
    metrics: {
      bills_total: billsTotal,
      bills_settled: settled,
      bills_refunded: refunded,
      bills_open: open,
      distinct_counterparties: distinctCounterparties,
    },
    anti_gaming: {
      banned: false,
      psti_invariant: "reach_strictly_below_verified_contribution",
      fresh_wallet_reset_band: "B1",
      fresh_wallet_reset_caps_usdc: { human: 50, bistander: 25 },
      reset_advantage_usdc: 0,
      reset_delta_human_usdc: resetDelta,
      self_rescue_penalty: 0,
      math_note:
        resetDelta > 0
          ? `Restarting at a fresh wallet resets reach to 50 USDC (-${resetDelta} USDC), erasing earned trust with zero shortcut.`
          : "Starting over on a fresh wallet gives the exact same Band 1 baseline (50 USDC cap); only verified settled circles raise standing.",
    },
    recent_bills: normalizedBills.slice(0, 6),
    sources: {
      bills_for_ok: billsRes.ok,
      chain480_rpc_ok: rpcRes.ok,
    },
    degraded,
    preview_only: true,
    claimable_today: false,
    cached: false,
  };

  if (useCache && !degraded) {
    writeCache(lower, result);
  }
  return result;
}

export default async function handler(req, res) {
  const method = String(req?.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  let rawAddress = "";
  if (req?.query && typeof req.query === "object") {
    rawAddress = String(req.query.address || req.query.wallet || "");
  }
  if (!rawAddress && typeof req?.url === "string") {
    try {
      const parsed = new URL(req.url, "https://fluxnimbusai.com");
      rawAddress = parsed.searchParams.get("address") || parsed.searchParams.get("wallet") || "";
    } catch {
      rawAddress = "";
    }
  }

  try {
    const data = await inspectWalletBehavior(rawAddress);
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", data.degraded ? "no-store" : "s-maxage=30, stale-while-revalidate=120");
    res.status(200).json(data);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const status = err?.statusCode === 400 ? 400 : 500;
    res.status(status).json({ error: status === 400 ? "address must be 0x + 40 hex" : "lookup failed" });
  }
}
