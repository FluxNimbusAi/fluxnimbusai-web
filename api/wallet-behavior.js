// Read-only Chain 480 Wallet Behavior Lens (TandaHBS v0.3 preview).
// Inspects public Chain 480 bill history + World Chain RPC tx count without
// signatures, bans, or hidden state. Never leaks raw RPC 429 text or keys.

const BILLS_FOR_BASE = "https://app.tandabill.world/api/bills-for";
const SNAPSHOT_URL = "https://raw.githubusercontent.com/FluxNimbusAi/tanda-miniapp/snapshots/bill_snapshot.json";
const CHAIN480_RPC = "https://worldchain-mainnet.g.alchemy.com/public";
const WORLD_USERNAMES_BASE = "https://usernames.worldcoin.org";
const TIMEOUT_MS = 3500;
const CACHE_TTL_MS = 30_000;
const MAX_CACHE_ENTRIES = 256;

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const HANDLE_RE = /^(?!-)[a-z0-9_.-]{1,32}(?<!-)$/;
const D1_REFUNDED_BILL = "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe";
const FOUNDER_EXCLUDED = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
const QUARANTINED_DUST = "0x07fbbf42c9ab4c400932ff46ae6565f3d92f2142";

const BAND_CAPS = {
  B1: { human: 50, bistander: 25, sponsored_hba: 0, standalone_agent: 50 },
  B2: { human: 250, bistander: 100, sponsored_hba: 0, standalone_agent: 250 },
  B3: { human: 1500, bistander: 300, sponsored_hba: 150, standalone_agent: 250 },
  B4: { human: 5000, bistander: 500, sponsored_hba: 750, standalone_agent: 250 },
  B5: { human: 15000, bistander: 500, sponsored_hba: 2500, standalone_agent: 250 },
};

const _cache = new Map();

export function parseWalletOrHandle(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  if (ADDRESS_RE.test(trimmed)) {
    return { kind: "address", address: trimmed.toLowerCase(), handle: null };
  }
  const clean = trimmed.replace(/^@+/, "").toLowerCase();
  if (
    !clean ||
    clean.includes("--") ||
    clean.includes("..") ||
    /^0x[0-9a-f]{10,}$/i.test(trimmed) ||
    !HANDLE_RE.test(clean)
  ) {
    return null;
  }
  return { kind: "username", address: null, handle: clean };
}

function toWorldUsernameRecord(obj) {
  if (!obj || typeof obj !== "object") return null;
  const username = typeof obj.username === "string" ? obj.username.trim() : "";
  const rawAddr = String(obj.address || "").trim();
  if (!username || !ADDRESS_RE.test(rawAddr)) return null;
  return {
    username,
    address: rawAddr.toLowerCase(),
    profile_picture_url:
      typeof obj.profile_picture_url === "string" ? obj.profile_picture_url : null,
  };
}

async function resolveWorldHandle(handle, fetchImpl, timeoutMs) {
  let r;
  try {
    r = await fetchImpl(`${WORLD_USERNAMES_BASE}/api/v1/${encodeURIComponent(handle)}`, {
      headers: { accept: "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      signal: AbortSignal.timeout(Math.min(timeoutMs, 2500)),
    });
  } catch {
    const err = new Error("World username service temporarily unreachable; paste a 0x address or retry.");
    err.statusCode = 502;
    err.code = "username_service_unavailable";
    throw err;
  }
  if (r.status === 404) {
    const err = new Error(`No World @username matches '@${handle}'. Check spelling or paste a 0x address.`);
    err.statusCode = 404;
    err.code = "username_not_found";
    throw err;
  }
  if (!r.ok) {
    const err = new Error("World username service temporarily unreachable; paste a 0x address or retry.");
    err.statusCode = 502;
    err.code = "username_service_unavailable";
    throw err;
  }
  const body = await r.json().catch(() => null);
  const rec = toWorldUsernameRecord(body);
  if (!rec) {
    const err = new Error("World username service returned an unexpected response.");
    err.statusCode = 502;
    err.code = "username_service_unavailable";
    throw err;
  }
  return rec;
}

async function reverseResolveWorldAddress(lower, fetchImpl, timeoutMs) {
  try {
    const r = await fetchImpl(`${WORLD_USERNAMES_BASE}/api/v1/query`, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      body: JSON.stringify({ addresses: [lower], usernames: [] }),
      signal: AbortSignal.timeout(Math.min(timeoutMs, 1800)),
    });
    if (!r.ok) return null;
    const rows = await r.json().catch(() => null);
    if (!Array.isArray(rows)) return null;
    for (const row of rows) {
      const rec = toWorldUsernameRecord(row);
      if (rec && rec.address === lower) return rec;
    }
    return null;
  } catch {
    return null;
  }
}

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

export async function inspectWalletBehavior(rawInput, deps = {}) {
  const parsed = parseWalletOrHandle(rawInput);
  if (!parsed) {
    const err = new Error("Enter a World @username or address (0x + 40 hex)");
    err.statusCode = 400;
    throw err;
  }

  const useCache = deps.useCache !== false && !deps.fetch;
  const cacheKey = parsed.kind === "address" ? parsed.address : `u:${parsed.handle}`;
  if (useCache) {
    const cached = readCache(cacheKey);
    if (cached) return { ...cached, cached: true };
  }

  const fetchImpl = deps.fetch || fetch;
  const timeoutMs = typeof deps.timeoutMs === "number" ? deps.timeoutMs : TIMEOUT_MS;

  let lower = parsed.address;
  let worldUsername = null;
  let profilePictureUrl = null;

  if (parsed.kind === "username") {
    const rec = await resolveWorldHandle(parsed.handle, fetchImpl, timeoutMs);
    lower = rec.address;
    worldUsername = rec.username;
    profilePictureUrl = rec.profile_picture_url;
  }

  const [billsRes, rpcRes, reverseRec] = await Promise.all([
    fetchBillsFor(lower, fetchImpl, timeoutMs),
    fetchChain480Metrics(lower, fetchImpl, timeoutMs),
    parsed.kind === "address"
      ? reverseResolveWorldAddress(lower, fetchImpl, timeoutMs)
      : Promise.resolve(null),
  ]);

  if (!worldUsername && reverseRec) {
    worldUsername = reverseRec.username;
    profilePictureUrl = reverseRec.profile_picture_url;
  }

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

  const isFounder = lower === FOUNDER_EXCLUDED;
  const standingPillars = [
    {
      id: "reliability",
      label: "Settlement Reliability",
      tier: settled >= 10 ? "Exemplary" : settled >= 3 ? "Established" : settled >= 1 ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(12, settled * 18)),
      detail: settled > 0
        ? `${settled} completed settlement${settled === 1 ? "" : "s"} pulled via claimSettlement().`
        : "Starts cleanly at Band 1; complete real circle payouts to advance.",
    },
    {
      id: "diversity",
      label: "Circle Diversity",
      tier: distinctCounterparties >= 5 ? "Exemplary" : distinctCounterparties >= 2 ? "Established" : distinctCounterparties >= 1 ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(12, distinctCounterparties * 24)),
      detail: distinctCounterparties >= 2
        ? `${distinctCounterparties} unique counterparties (offsetting A -> B -> A cycles net to zero).`
        : "Distinct counterparties strengthen standing faster than repeating one wallet.",
    },
    {
      id: "stewardship",
      label: "Escrow Integrity & A4 Protection",
      tier: refunded > 0 || settled >= 1 ? "Exemplary" : "Established",
      fill_pct: 92,
      detail: refunded > 0
        ? `${refunded} 72h refundExpired() self-rescue recorded with strictly zero TandaHBS penalty.`
        : "Zero adverse defaults; 72h refundExpired() exits incur zero TandaHBS penalty.",
    },
    {
      id: "access",
      label: "Access & Mandate Class",
      tier: "Established",
      fill_pct: previewBand === "B2" ? 80 : 60,
      detail: "Open usability for all users inside safety bands; World ID unlocks Verified Human tiers & $TANDA River weight.",
    },
    {
      id: "contributions",
      label: "Community Contributions",
      tier: settled >= 3 || (chainTxCount !== null && chainTxCount >= 10) ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(15, (chainTxCount || 0) * 3 + settled * 10)),
      detail: "Compounds with verified code PRs, UX suggestions, bug reports, and honest protocol usage.",
    },
  ];

  const nextSteps = isFounder
    ? ["Founder wallets stay permanently pinned at neutral Band 1 with zero score advantage."]
    : [
        settled < 3
          ? `Settle ${Math.max(1, 3 - settled)} more clean bill circle${3 - settled === 1 ? "" : "s"} with real peers to advance toward Band 2 (250 USDC Human / 100 USDC Guest).`
          : "Maintain clean circle settlements across distinct peers to climb toward Band 3 (1,500 USDC Human / 300 USDC Guest).",
        "Keep settlement exits clean — never lose standing when rescuing stalled bills after 72h via refundExpired().",
        "Submit helpful feedback, bug catches, PRs, or usage reports below for verified Community River appreciation.",
      ];

  const result = {
    schema: "tanda-wallet-behavior/v1",
    address: lower,
    queried_as: parsed.kind,
    world_username: worldUsername || null,
    world_handle: worldUsername ? `@${worldUsername}` : null,
    world_avatar_url: profilePictureUrl || null,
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
    standing_pillars: standingPillars,
    next_steps: nextSteps,
    governance: {
      proprietary_weights: true,
      adjudicator: "FluxNimbusAi Swarm AI (100%)",
      kaizen_fairness_pledge:
        "Internal weights remain proprietary to defeat gaming and unwarranted disputes; surgical Kaizen refinements protect earned honest standing with zero bait-and-switch.",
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
    if (worldUsername) writeCache(`u:${worldUsername.toLowerCase()}`, result);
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
    rawAddress = String(
      req.query.address || req.query.wallet || req.query.username || req.query.q || "",
    );
  }
  if (!rawAddress && typeof req?.url === "string") {
    try {
      const parsed = new URL(req.url, "https://fluxnimbusai.com");
      rawAddress =
        parsed.searchParams.get("address") ||
        parsed.searchParams.get("wallet") ||
        parsed.searchParams.get("username") ||
        parsed.searchParams.get("q") ||
        "";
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
    const status =
      err?.statusCode === 400 || err?.statusCode === 404 || err?.statusCode === 502
        ? err.statusCode
        : 500;
    const payload = {
      error: status === 500 ? "lookup failed" : err.message,
    };
    if (err?.code) payload.code = err.code;
    res.status(status).json(payload);
  }
}
