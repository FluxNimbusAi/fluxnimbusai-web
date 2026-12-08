// Read-only Multi-Chain Wallet Behavior Lens & Sovereign TandaHBS Trust Engine (v0.4).
// Scans 6 EVM blockchains via zero-cost public JSON-RPC calls + Chain-480 TandaBill
// escrow history without expensive indexing APIs, paywalls, or human overrides.
// Live proprietary weight matrices live exclusively in encrypted runtime env.

import { createHash, createHmac } from "node:crypto";

const BILLS_FOR_BASE = "https://app.tandabill.world/api/bills-for";
const SNAPSHOT_URL = "https://raw.githubusercontent.com/FluxNimbusAi/tanda-miniapp/snapshots/bill_snapshot.json";
const WORLD_USERNAMES_BASE = "https://usernames.worldcoin.org";
const USDC_CHAIN_480 = "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1";
const WLD_CHAIN_480 = "0x2cFc85d8E48F8EAB294be644d9E25C3030863003";
const TIMEOUT_MS = 3500;
const CACHE_TTL_MS = 30_000;
const MAX_CACHE_ENTRIES = 256;
const QUOTA_WINDOW_MS = 24 * 60 * 60 * 1000;
const DEDUPE_WINDOW_MS = 30_000;
const MAX_QUOTA_KEYS = 2048;

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const HANDLE_RE = /^(?!-)[a-z0-9_.-]{1,32}(?<!-)$/;
const EIP7702_PREFIX = "0xef0100";
const D1_REFUNDED_BILL = "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe";
const FOUNDER_EXCLUDED = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
const QUARANTINED_DUST = "0x07fbbf42c9ab4c400932ff46ae6565f3d92f2142";

export const SCAN_CHAINS = [
  {
    chain_id: 480,
    key: "world-480",
    name: "World Chain",
    role: "PoH & TandaBill Escrow Root",
    rpc_url: "https://worldchain-mainnet.g.alchemy.com/public",
    poh_root: true,
    scan_erc20_stables: true,
  },
  {
    chain_id: 1,
    key: "eth-1",
    name: "Ethereum",
    role: "L1 Settlement Anchor",
    rpc_url: "https://ethereum-rpc.publicnode.com",
    poh_root: false,
    scan_erc20_stables: false,
  },
  {
    chain_id: 8453,
    key: "base-8453",
    name: "Base",
    role: "Consumer L2 Commerce",
    rpc_url: "https://base-rpc.publicnode.com",
    poh_root: false,
    scan_erc20_stables: false,
  },
  {
    chain_id: 42161,
    key: "arb-42161",
    name: "Arbitrum One",
    role: "DeFi Activity L2",
    rpc_url: "https://arbitrum-one-rpc.publicnode.com",
    poh_root: false,
    scan_erc20_stables: false,
  },
  {
    chain_id: 10,
    key: "op-10",
    name: "OP Mainnet",
    role: "Superchain L2",
    rpc_url: "https://optimism-rpc.publicnode.com",
    poh_root: false,
    scan_erc20_stables: false,
  },
  {
    chain_id: 137,
    key: "poly-137",
    name: "Polygon PoS",
    role: "Payments Sidechain",
    rpc_url: "https://polygon-bor-rpc.publicnode.com",
    poh_root: false,
    scan_erc20_stables: false,
  },
];

const BAND_CAPS = {
  B1: { human: 50, bistander: 25, sponsored_hba: 0, standalone_agent: 50 },
  B2: { human: 250, bistander: 100, sponsored_hba: 0, standalone_agent: 250 },
  B3: { human: 1500, bistander: 300, sponsored_hba: 150, standalone_agent: 250 },
  B4: { human: 5000, bistander: 500, sponsored_hba: 750, standalone_agent: 250 },
  B5: { human: 15000, bistander: 500, sponsored_hba: 2500, standalone_agent: 250 },
};

export const DAILY_LOOKUP_LIMITS = {
  open_guest: 15,
  B1: 40,
  B2: 120,
  B3: 400,
  B4: 1000,
  B5: 2500,
};

// Coarse offline fallback used strictly when encrypted Vercel env is unset (public CI / local smoke).
// Live production scoring parameters reside in private encrypted Vercel env & private repo IP store.
const _CI_STUB_PROFILE = {
  schema: "ci-stub",
  base_score: 50,
  multichain_max_bonus: 16,
  multichain_tx_log_scale: 3.0,
  multichain_breadth_weight: 1.5,
  world_poh_tx_weight: 1.5,
  settlement_log_weight: 8.0,
  peer_sqrt_weight: 3.5,
  self_rescue_bonus: 1.0,
  max_contribution_score: 99,
  risk_deductions: {
    quarantined_dust_contract: 40,
    eip7702_delegation_caution: 26,
    swept_burner_posture: 22,
    extreme_automation_velocity: 14,
    unfunded_draft_abandonment: 12,
    single_peer_loop_pattern: 16,
  },
  thresholds: {
    swept_burner_min_tx: 50,
    extreme_velocity_min_tx: 10000,
    abandoned_drafts_min: 5,
    single_peer_loop_bills: 4,
    single_peer_loop_settled: 2,
  },
  quarantined_addresses: [QUARANTINED_DUST],
};

function loadProprietaryProfile() {
  const raw = typeof process !== "undefined" ? process.env?.TANDAHBS_PROPRIETARY_PROFILE_V1 : "";
  if (raw && raw.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && parsed.risk_deductions && parsed.thresholds) {
        return {
          ..._CI_STUB_PROFILE,
          ...parsed,
          risk_deductions: { ..._CI_STUB_PROFILE.risk_deductions, ...parsed.risk_deductions },
          thresholds: { ..._CI_STUB_PROFILE.thresholds, ...parsed.thresholds },
          quarantined_addresses: Array.isArray(parsed.quarantined_addresses)
            ? parsed.quarantined_addresses.map((a) => String(a).toLowerCase())
            : _CI_STUB_PROFILE.quarantined_addresses,
        };
      }
    } catch {
      // Fall back safely on malformed env
    }
  }
  return _CI_STUB_PROFILE;
}

const _cache = new Map();
const _quotaStore = new Map();
const _kaizenTelemetry = {
  started_utc: new Date().toISOString(),
  scans_total: 0,
  by_classification: { new: 0, normal_use: 0, contribution_use: 0, risky_caution: 0 },
  by_source: { home: 0, trust: 0, rewards: 0, mcp: 0, api: 0 },
  active_chain_hits: {},
  caution_hits: {},
  last_scan_utc: null,
};

export function resetQuotaForTests() {
  _quotaStore.clear();
  _cache.clear();
}

function recordKaizenObservation({ source, classification, chains, cautionIndicators }) {
  const src = ["home", "trust", "rewards", "mcp"].includes(source) ? source : "api";
  _kaizenTelemetry.scans_total += 1;
  _kaizenTelemetry.by_source[src] = (_kaizenTelemetry.by_source[src] || 0) + 1;
  if (_kaizenTelemetry.by_classification[classification] !== undefined) {
    _kaizenTelemetry.by_classification[classification] += 1;
  }
  for (const ch of chains) {
    if (ch.active) {
      _kaizenTelemetry.active_chain_hits[ch.key] = (_kaizenTelemetry.active_chain_hits[ch.key] || 0) + 1;
    }
  }
  for (const flag of cautionIndicators) {
    _kaizenTelemetry.caution_hits[flag.id] = (_kaizenTelemetry.caution_hits[flag.id] || 0) + 1;
  }
  _kaizenTelemetry.last_scan_utc = new Date().toISOString();
}

export function evaluateQuota({
  callerKey = null,
  targetLower = "",
  requesterTier = "open_guest",
  selfLookupExempt = false,
  now = Date.now(),
  consume = true,
} = {}) {
  const tier = DAILY_LOOKUP_LIMITS[requesterTier] ? requesterTier : "open_guest";
  const dailyLimit = DAILY_LOOKUP_LIMITS[tier];
  const basePayload = {
    model: "zero_paywall_hbs_give_and_take",
    requester_tier: tier,
    daily_limit: dailyLimit,
    self_lookup_exempt: Boolean(selfLookupExempt),
    paywall: false,
  };

  if (!callerKey) {
    return {
      ...basePayload,
      used_24h: 0,
      remaining_24h: dailyLimit,
      deduped: false,
    };
  }

  const prev = _quotaStore.get(callerKey) || [];
  const active = prev.filter((item) => now - item.ts < QUOTA_WINDOW_MS);

  if (selfLookupExempt) {
    _quotaStore.set(callerKey, active);
    return {
      ...basePayload,
      used_24h: active.length,
      remaining_24h: Math.max(0, dailyLimit - active.length),
      deduped: false,
    };
  }

  const deduped = Boolean(
    targetLower &&
      active.some((item) => item.target === targetLower && now - item.ts < DEDUPE_WINDOW_MS),
  );

  if (!consume || deduped) {
    _quotaStore.set(callerKey, active);
    return {
      ...basePayload,
      used_24h: active.length,
      remaining_24h: Math.max(0, dailyLimit - active.length),
      deduped,
    };
  }

  if (active.length >= dailyLimit) {
    _quotaStore.set(callerKey, active);
    const quota = {
      ...basePayload,
      used_24h: active.length,
      remaining_24h: 0,
      deduped: false,
    };
    const err = new Error(
      "Daily fair-use lookup allowance reached — connect your wallet or build TandaHBS standing for 40–2,500 daily checks (zero paywalls).",
    );
    err.statusCode = 429;
    err.code = "hbs_daily_quota_reached";
    err.quota = quota;
    throw err;
  }

  if (_quotaStore.size >= MAX_QUOTA_KEYS && !_quotaStore.has(callerKey)) {
    const oldestKey = _quotaStore.keys().next().value;
    if (oldestKey) _quotaStore.delete(oldestKey);
  }

  const next = [...active, { ts: now, target: targetLower }];
  _quotaStore.set(callerKey, next);
  return {
    ...basePayload,
    used_24h: next.length,
    remaining_24h: Math.max(0, dailyLimit - next.length),
    deduped: false,
  };
}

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
      if (!hits.length) {
        const rawStatus = String(b.status || "").toLowerCase();
        if (rawStatus === "refunded" || billId === D1_REFUNDED_BILL) {
          return { bill_id: billId, status: "refunded", counterparty };
        }
        return { bill_id: billId, status: "joined", counterparty };
      }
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

function classifyTxTier(txCount) {
  if (txCount === null || txCount === undefined) return "unavailable";
  if (txCount === 0) return "none";
  if (txCount < 10) return "light";
  if (txCount < 100) return "active";
  if (txCount < 5000) return "seasoned";
  return "high_frequency";
}

function parseHexBigInt(hexStr) {
  if (typeof hexStr !== "string" || !/^0x[0-9a-fA-F]+$/.test(hexStr)) return null;
  try {
    return BigInt(hexStr);
  } catch {
    return null;
  }
}

async function scanSingleChain(chain, lower, fetchImpl, timeoutMs) {
  const balanceOfCall = `0x70a08231000000000000000000000000${lower.slice(2)}`;
  const payload = [
    { jsonrpc: "2.0", id: 1, method: "eth_getTransactionCount", params: [lower, "latest"] },
    { jsonrpc: "2.0", id: 2, method: "eth_getCode", params: [lower, "latest"] },
    { jsonrpc: "2.0", id: 3, method: "eth_getBalance", params: [lower, "latest"] },
  ];
  if (chain.scan_erc20_stables) {
    payload.push(
      { jsonrpc: "2.0", id: 4, method: "eth_call", params: [{ to: USDC_CHAIN_480, data: balanceOfCall }, "latest"] },
      { jsonrpc: "2.0", id: 5, method: "eth_call", params: [{ to: WLD_CHAIN_480, data: balanceOfCall }, "latest"] },
    );
  }
  try {
    const r = await fetchImpl(chain.rpc_url, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "FluxNimbusAi-WalletLens/1.0" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(Math.min(timeoutMs, 2400)),
    });
    if (!r.ok) {
      return {
        chain_id: chain.chain_id,
        key: chain.key,
        name: chain.name,
        role: chain.role,
        poh_root: chain.poh_root,
        ok: false,
        tx_count: null,
        tx_tier: "unavailable",
        active: false,
        has_contract_code: null,
        eip7702_delegated: false,
        balance_known: false,
        balance_nonzero: null,
        stable_nonzero: null,
      };
    }
    const rows = await r.json();
    if (!Array.isArray(rows)) {
      return {
        chain_id: chain.chain_id,
        key: chain.key,
        name: chain.name,
        role: chain.role,
        poh_root: chain.poh_root,
        ok: false,
        tx_count: null,
        tx_tier: "unavailable",
        active: false,
        has_contract_code: null,
        eip7702_delegated: false,
        balance_known: false,
        balance_nonzero: null,
        stable_nonzero: null,
      };
    }
    const byId = new Map(rows.map((item) => [item?.id, item]));
    const txHex = byId.get(1)?.result;
    const codeHexRaw = byId.get(2)?.result;
    const codeHex = typeof codeHexRaw === "string" ? codeHexRaw.toLowerCase() : null;
    const balWei = parseHexBigInt(byId.get(3)?.result);
    const txCount = typeof txHex === "string" && /^0x[0-9a-fA-F]+$/.test(txHex) ? parseInt(txHex, 16) : null;
    const eip7702Delegated = Boolean(
      codeHex && codeHex.startsWith(EIP7702_PREFIX) && codeHex.length === 48,
    );
    const hasContractCode =
      codeHex && codeHex.startsWith("0x")
        ? codeHex !== "0x" && codeHex !== "0x0" && !eip7702Delegated
        : null;

    let stableNonzero = null;
    if (chain.scan_erc20_stables) {
      const usdcBal = parseHexBigInt(byId.get(4)?.result);
      const wldBal = parseHexBigInt(byId.get(5)?.result);
      if (usdcBal !== null || wldBal !== null) {
        stableNonzero = (usdcBal !== null && usdcBal > 0n) || (wldBal !== null && wldBal > 0n);
      }
    }

    return {
      chain_id: chain.chain_id,
      key: chain.key,
      name: chain.name,
      role: chain.role,
      poh_root: chain.poh_root,
      ok: txCount !== null || codeHex !== null,
      tx_count: txCount,
      tx_tier: classifyTxTier(txCount),
      active: txCount !== null && txCount > 0,
      has_contract_code: hasContractCode,
      eip7702_delegated: eip7702Delegated,
      balance_known: balWei !== null,
      balance_nonzero: balWei !== null ? balWei > 0n : null,
      stable_nonzero: stableNonzero,
    };
  } catch {
    return {
      chain_id: chain.chain_id,
      key: chain.key,
      name: chain.name,
      role: chain.role,
      poh_root: chain.poh_root,
      ok: false,
      tx_count: null,
      tx_tier: "unavailable",
      active: false,
      has_contract_code: null,
      eip7702_delegated: false,
      balance_known: false,
      balance_nonzero: null,
      stable_nonzero: null,
    };
  }
}

async function scanMultichainFootprint(lower, fetchImpl, timeoutMs) {
  const networks = await Promise.all(
    SCAN_CHAINS.map((chain) => scanSingleChain(chain, lower, fetchImpl, timeoutMs)),
  );
  const chain480 = networks.find((n) => n.chain_id === 480) || networks[0];
  const chainsReachable = networks.filter((n) => n.ok).length;
  const chainsActive = networks.filter((n) => n.active).length;
  const totalVerifiedTxs = networks.reduce((acc, n) => acc + (n.tx_count ?? 0), 0);
  const chain480StableNonzero = Boolean(chain480?.stable_nonzero);

  return {
    networks,
    chain480,
    chainsReachable,
    chainsActive,
    totalVerifiedTxs,
    chain480StableNonzero,
  };
}

function normalizeBillStatus(bill) {
  const billId = String(bill?.bill_id || "").toLowerCase();
  const rawStatus = String(bill?.status || "joined").toLowerCase();
  if (billId === D1_REFUNDED_BILL && rawStatus === "joined") {
    return "refunded";
  }
  return rawStatus;
}

function evaluateCautionSignals({ lower, multichain, settled, open, billsTotal, distinctCounterparties, profile }) {
  const quarantinedSet = new Set(profile.quarantined_addresses || [QUARANTINED_DUST]);
  const thresholds = profile.thresholds;
  const flags = [];

  if (lower === FOUNDER_EXCLUDED) {
    return flags;
  }

  if (quarantinedSet.has(lower)) {
    flags.push({
      id: "quarantined_dust_contract",
      severity: "high",
      label: "Quarantined Spam/Dust Contract",
      detail: "Known spam/dust contract flagged at the contract boundary — avoid open token approvals.",
    });
  }

  const delegatedChains = multichain.networks.filter((n) => n.eip7702_delegated).map((n) => n.name);
  if (delegatedChains.length > 0) {
    flags.push({
      id: "eip7702_delegation_caution",
      severity: "elevated",
      label: "External EOA Delegation Code Detected",
      detail: `EIP-7702 delegation designator active on ${delegatedChains.join(", ")} — verify delegate target before signing permits.`,
    });
  }

  const activeNets = multichain.networks.filter((n) => n.active);
  const allBalancesKnown = activeNets.length > 0 && activeNets.every((n) => n.balance_known);
  const allZeroNative = allBalancesKnown && activeNets.every((n) => n.balance_nonzero === false);
  if (
    multichain.totalVerifiedTxs >= thresholds.swept_burner_min_tx &&
    allZeroNative &&
    !multichain.chain480StableNonzero &&
    settled === 0
  ) {
    flags.push({
      id: "swept_burner_posture",
      severity: "elevated",
      label: "High-Nonce Zero-Reserve Pattern",
      detail: "Many outbound transactions recorded with zero remaining native or stable reserves — pattern typical of swept or disposable relays.",
    });
  }

  const maxChainTx = multichain.networks.reduce((mx, n) => Math.max(mx, n.tx_count ?? 0), 0);
  if (maxChainTx >= thresholds.extreme_velocity_min_tx && settled === 0) {
    flags.push({
      id: "extreme_automation_velocity",
      severity: "advisory",
      label: "Automated / High-Velocity Relay Footprint",
      detail: "Outbound transaction volume indicates automated tooling without cooperative human bill history; apply bounded agent caps.",
    });
  }

  if (open >= thresholds.abandoned_drafts_min && settled === 0) {
    flags.push({
      id: "unfunded_draft_abandonment",
      severity: "advisory",
      label: "Unsettled Draft Concentration",
      detail: "Multiple open drafts initiated without completing settlement — start with small escrowed splits.",
    });
  }

  if (
    billsTotal >= thresholds.single_peer_loop_bills &&
    distinctCounterparties <= 1 &&
    settled >= thresholds.single_peer_loop_settled
  ) {
    flags.push({
      id: "single_peer_loop_pattern",
      severity: "advisory",
      label: "Single-Peer Concentration (Cluster-Netted)",
      detail: "Activity repeats between the same two addresses; circular transfers contribute zero band advancement.",
    });
  }

  return flags;
}

function deriveBehaviorSummary({
  lower,
  settled,
  refunded,
  distinctCounterparties,
  billsTotal,
  multichain,
  cautionIndicators,
  profile,
}) {
  const deductions = profile.risk_deductions;

  if (lower === FOUNDER_EXCLUDED) {
    return {
      classification: settled > 0 ? "contribution_use" : "normal_use",
      classificationLabel: "Founder Neutrality Baseline",
      score100: 50,
      previewBand: "B1",
      posture: "founder_excluded",
      bandTitle: "Founder Neutrality Rule (Band 1 baseline)",
      guidance:
        "Founder wallet holds zero custody (FounderExcluded) and receives zero score or appreciation advantage over any community member.",
    };
  }

  if (lower === QUARANTINED_DUST) {
    return {
      classification: "risky_caution",
      classificationLabel: "Caution · Risk Indicators Detected",
      score100: 10,
      previewBand: "B1",
      posture: "quarantined_contract",
      bandTitle: "Quarantined Contract (Human Wallets Never Banned)",
      guidance:
        "Contract-level dust quarantine blocks interaction with a known scam contract; human participants are never permanently exiled and can build cleanly from Band 1.",
    };
  }

  let previewBand = "B1";
  let posture = "fresh_start";
  let bandTitle = "Band 1 · first trust (zero history)";
  let guidance =
    "Brand-new or zero-activity wallet starts calmly at Band 1 (50 USDC human cap, 25 USDC BiStander cap). Zero stigma and zero bans.";

  if (settled >= 50 && distinctCounterparties >= 15) {
    previewBand = "B5";
    posture = "anchor_steward";
    bandTitle = "Band 5 · full faith (preview)";
    guidance =
      "Deep multi-epoch settlement longevity across broad distinct peers unlocks Band 5 reach (15,000 USDC Human / 500 USDC Guest ceiling).";
  } else if (settled >= 20 && distinctCounterparties >= 8) {
    previewBand = "B4";
    posture = "anchor_steward";
    bandTitle = "Band 4 · anchor status (preview)";
    guidance =
      "Sustained clean closes across many distinct peers unlock Band 4 anchor reach (5,000 USDC Human / 500 USDC Guest ceiling).";
  } else if (settled >= 8 && distinctCounterparties >= 4) {
    previewBand = "B3";
    posture = "proven_closer";
    bandTitle = "Band 3 · proven pattern (preview)";
    guidance =
      "Reliable multi-epoch settlements across distinct counterparties unlock Band 3 reach (1,500 USDC Human / 300 USDC Guest).";
  } else if (settled >= 3 && distinctCounterparties >= 2) {
    previewBand = "B2";
    posture = "consistent_contributor";
    bandTitle = "Band 2 · steady hands (preview)";
    guidance =
      "Multiple clean settled circles across distinct counterparties unlock Band 2 reach (250 USDC) strictly below verified contribution.";
  } else if (settled >= 1 || billsTotal >= 1 || multichain.totalVerifiedTxs > 0) {
    posture = "building_history";
    bandTitle = "Band 1 · first trust (building)";
    guidance =
      settled >= 1
        ? "Verified TandaBill contribution detected on World Chain 480. Additional settled circles with distinct peers unlock Band 2+ reach."
        : multichain.chainsActive > 0
          ? `Organic activity scanned across ${multichain.chainsActive} chain${multichain.chainsActive === 1 ? "" : "s"}. TandaBill escrow ceilings remain anchored to World Proof-of-Human starting at Band 1.`
          : "Active wallet history detected. Settled circles and clean confirmations advance standing from Band 1 toward Band 2.";
  }

  // Zero-activity classification
  if (multichain.totalVerifiedTxs === 0 && billsTotal === 0 && cautionIndicators.length === 0) {
    return {
      classification: "new",
      classificationLabel: "New · Zero Activity",
      score100: Math.round(profile.base_score),
      previewBand: "B1",
      posture: "fresh_start",
      bandTitle: "Band 1 · first trust (zero history)",
      guidance,
    };
  }

  const worldTxs = multichain.chain480?.tx_count ?? 0;
  const mcRaw =
    profile.multichain_tx_log_scale * Math.log1p(multichain.totalVerifiedTxs) +
    profile.multichain_breadth_weight * multichain.chainsActive +
    (worldTxs > 0 ? profile.world_poh_tx_weight : 0);
  const mcBonus = Math.min(profile.multichain_max_bonus, mcRaw);
  const coopBonus =
    profile.settlement_log_weight * Math.log1p(settled) +
    profile.peer_sqrt_weight * Math.sqrt(Math.max(0, distinctCounterparties)) +
    (refunded > 0 ? profile.self_rescue_bonus : 0);
  const penalty = cautionIndicators.reduce(
    (sum, item) => sum + Number(deductions[item.id] ?? 10),
    0,
  );

  let rawScore = Math.max(
    5,
    Math.min(profile.max_contribution_score, profile.base_score + mcBonus + coopBonus - penalty),
  );

  let classification = "normal_use";
  let classificationLabel = "Normal On-Chain Use";

  if (cautionIndicators.length > 0) {
    const severe = cautionIndicators.some((c) => c.severity === "high" || c.severity === "elevated");
    rawScore = Math.min(rawScore, severe ? 48 : 64);
    classification = "risky_caution";
    classificationLabel = "Caution · Risk Indicators Detected";
  } else if (settled >= 1) {
    classification = "contribution_use";
    classificationLabel = "Verified Contribution Use";
  } else {
    rawScore = Math.min(rawScore, profile.base_score + profile.multichain_max_bonus);
    classification = "normal_use";
    classificationLabel = "Normal On-Chain Use";
  }

  return {
    classification,
    classificationLabel,
    score100: Math.round(rawScore),
    previewBand,
    posture,
    bandTitle,
    guidance,
  };
}

function buildPositiveIndicators({ multichain, settled, refunded, distinctCounterparties, isContract, worldUsername }) {
  const out = [];
  if (worldUsername) {
    out.push({ id: "world_identity_handle", label: "Public World Handle Linked", detail: `@${worldUsername} resolved publicly on World App directory.` });
  }
  if (multichain.chainsActive >= 2) {
    out.push({
      id: "multi_chain_organic_footprint",
      label: `Multi-Chain Activity (${multichain.chainsActive} networks)`,
      detail: `Observed normal on-chain usage across ${multichain.networks.filter((n) => n.active).map((n) => n.name).join(", ")}.`,
    });
  } else if (multichain.chainsActive === 1) {
    const activeNet = multichain.networks.find((n) => n.active);
    out.push({
      id: "single_chain_footprint",
      label: `Active on ${activeNet.name}`,
      detail: `${activeNet.tx_tier} on-chain footprint observed on ${activeNet.name}.`,
    });
  }
  if (settled >= 1) {
    out.push({
      id: "cooperative_settlement_proof",
      label: "Cooperative Escrow Settlements",
      detail: `${settled} bill${settled === 1 ? "" : "s"} closed cleanly via claimSettlement() across ${distinctCounterparties} distinct peer${distinctCounterparties === 1 ? "" : "s"}.`,
    });
  }
  if (refunded >= 1) {
    out.push({
      id: "clean_self_rescue",
      label: "Zero-Penalty 72h Self-Rescue",
      detail: `${refunded} stalled draft safely unwound via permissionless refundExpired() with zero TandaHBS deduction.`,
    });
  }
  if (isContract === true) {
    out.push({
      id: "smart_account_wallet",
      label: "Smart Contract / AA Wallet",
      detail: "Contract bytecode present on World Chain 480 (evaluated under bounded contract comfort rules).",
    });
  }
  if (out.length === 0) {
    out.push({
      id: "zero_history_clean_slate",
      label: "Fresh Start (Zero Activity)",
      detail: "No prior transactions or adverse indicators across the 6 scanned chains; starts calmly at Band 1.",
    });
  }
  return out;
}

function summarizeBillStats(bills, lower) {
  let settled = 0;
  let refunded = 0;
  let open = 0;
  const counterparties = new Set();
  const normalizedBills = bills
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

  for (const b of normalizedBills) {
    if (b.status === "executed" || b.status === "settled") settled += 1;
    else if (b.status === "refunded") refunded += 1;
    else open += 1;
    if (b.counterparty && b.counterparty !== lower) {
      counterparties.add(b.counterparty);
    }
  }
  return {
    normalizedBills,
    settled,
    refunded,
    open,
    distinctCounterparties: counterparties.size,
  };
}

async function resolveRequesterBand(requesterLower, fetchImpl, timeoutMs) {
  if (!requesterLower) return "open_guest";
  if (requesterLower === FOUNDER_EXCLUDED || requesterLower === QUARANTINED_DUST) return "B1";
  const cached = readCache(requesterLower);
  if (cached?.preview_band && DAILY_LOOKUP_LIMITS[cached.preview_band]) {
    return cached.preview_band;
  }
  try {
    const billsRes = await fetchBillsFor(requesterLower, fetchImpl, Math.min(timeoutMs, 1800));
    const stats = summarizeBillStats(billsRes.bills, requesterLower);
    if (stats.settled >= 50 && stats.distinctCounterparties >= 15) return "B5";
    if (stats.settled >= 20 && stats.distinctCounterparties >= 8) return "B4";
    if (stats.settled >= 8 && stats.distinctCounterparties >= 4) return "B3";
    if (stats.settled >= 3 && stats.distinctCounterparties >= 2) return "B2";
    return "B1";
  } catch {
    return "B1";
  }
}

function buildEscrowComfortVerdict({
  posture,
  classification,
  isContract,
  previewBand,
  caps,
  settled,
  distinctCounterparties,
  chainsActive,
}) {
  if (posture === "quarantined_contract") {
    return "Known spam/dust contract quarantined at contract level — avoid direct token approvals. Human wallets remain unbanned at Band 1.";
  }
  if (posture === "founder_excluded") {
    return "Founder Neutrality baseline (50 USDC Human / 25 USDC Guest) — held cleanly inside identical non-custodial escrow with zero insider advantage.";
  }
  if (classification === "risky_caution") {
    return `Risk caution indicators detected across on-chain scan — keep any transaction small (<= 25 USDC) inside non-custodial escrow with exact-amount approvals.`;
  }
  if (isContract) {
    return `Deployed smart contract / AA wallet on World Chain 480. Keep splits inside Band ${previewBand} (${caps.human} USDC) non-custodial escrow.`;
  }
  if (previewBand !== "B1") {
    return `Verified history (${settled} settled across ${distinctCounterparties} peers) — comfortable up to ${caps.human.toLocaleString("en-US")} USDC (${caps.bistander.toLocaleString("en-US")} USDC Guest) inside non-custodial escrow.`;
  }
  if (settled >= 1) {
    return "Building real Chain-480 receipts — safe for everyday splits up to 50 USDC (25 USDC Guest) inside per-bill escrow with 72h self-rescue.";
  }
  if (chainsActive >= 1) {
    return `Normal multi-chain wallet activity observed across ${chainsActive} EVM network${chainsActive === 1 ? "" : "s"} with zero adverse flags. TandaBill escrow begins safely at Band 1 (50 USDC Human / 25 USDC Guest).`;
  }
  return "Zero prior activity across scanned chains — start safely at Band 1 (50 USDC Human / 25 USDC Guest or a 0.02 USDC starter split) with zero lock-in.";
}

function buildBackgroundCheck({
  lower,
  isFounder,
  isContract,
  worldUsername,
  multichain,
  settled,
  open,
  refunded,
  distinctCounterparties,
  cautionIndicators,
}) {
  const chain480TxCount = multichain.chain480?.tx_count ?? null;
  let entityType = "personal_wallet";
  let entityLabel = "Standard Wallet";
  if (lower === QUARANTINED_DUST) {
    entityType = "quarantined_contract";
    entityLabel = "Quarantined Dust Contract";
  } else if (isFounder) {
    entityType = "founder_neutral_wallet";
    entityLabel = "Founder Neutrality Baseline";
  } else if (multichain.networks.some((n) => n.eip7702_delegated)) {
    entityType = "delegated_eoa_caution";
    entityLabel = "EIP-7702 Delegated EOA";
  } else if (isContract === true) {
    entityType = "smart_contract";
    entityLabel = "Smart Contract / AA Wallet";
  } else if (worldUsername) {
    entityType = "world_named_wallet";
    entityLabel = "World-Named Personal Wallet";
  }

  const accountCode = multichain.networks.some((n) => n.eip7702_delegated)
    ? "EIP-7702 delegation designator active"
    : isContract === true
      ? "Smart contract / AA bytecode deployed"
      : isContract === false
        ? "Standard wallet (no contract bytecode)"
        : "Read-only fallback";

  const activityMaturity =
    chain480TxCount === null && multichain.chainsReachable === 0
      ? "Chain telemetry unavailable"
      : multichain.totalVerifiedTxs >= 25
        ? `Multi-chain seasoned (${multichain.chainsActive}/${multichain.networks.length} chains active · ${chain480TxCount ?? 0} on Chain-480)`
        : multichain.totalVerifiedTxs >= 1
          ? `Active on ${multichain.chainsActive} chain${multichain.chainsActive === 1 ? "" : "s"} (${chain480TxCount ?? 0} Chain-480 tx${chain480TxCount === 1 ? "" : "s"})`
          : "New zero-activity wallet across 6 scanned chains";

  return {
    entity_type: entityType,
    entity_label: entityLabel,
    account_code: accountCode,
    world_identity_status: worldUsername
      ? `Verified public World handle (@${worldUsername})`
      : "No public World @username linked",
    activity_maturity: activityMaturity,
    escrow_history_summary: `${settled} settled · ${distinctCounterparties} distinct peers · ${open} open · ${refunded} 72h self-rescue (0 penalty)`,
    adverse_flags: cautionIndicators.map((c) => c.id),
    wash_cycle_guard: "Cluster-netted (offsetting A <-> B cycles add 0 standing)",
  };
}

export function extractIpKey(req) {
  const fwd = req?.headers?.["x-forwarded-for"] || req?.headers?.["x-real-ip"] || req?.socket?.remoteAddress || "anon";
  const rawIp = Array.isArray(fwd) ? String(fwd[0] || "anon") : String(fwd).split(",")[0].trim() || "anon";
  return createHash("sha256").update(rawIp).digest("hex").slice(0, 16);
}

export async function inspectWalletBehavior(rawInput, deps = {}) {
  const parsed = parseWalletOrHandle(rawInput);
  if (!parsed) {
    const err = new Error("Enter a World @username or address (0x + 40 hex)");
    err.statusCode = 400;
    throw err;
  }

  const fetchImpl = deps.fetch || fetch;
  const timeoutMs = typeof deps.timeoutMs === "number" ? deps.timeoutMs : TIMEOUT_MS;
  const rawRequester = typeof deps.requester === "string" ? deps.requester.trim() : "";
  const requesterLower = ADDRESS_RE.test(rawRequester) ? rawRequester.toLowerCase() : null;
  const callerKey = deps.callerKey || null;
  const scanSource = typeof deps.source === "string" ? deps.source.toLowerCase() : "api";

  const useCache = deps.useCache !== false && !deps.fetch;
  const cacheKey = parsed.kind === "address" ? parsed.address : `u:${parsed.handle}`;
  if (useCache) {
    const cached = readCache(cacheKey);
    if (cached) {
      const selfLookupExempt = Boolean(requesterLower && requesterLower === cached.address);
      const requesterTier = deps.requesterBand
        ? deps.requesterBand
        : !requesterLower
          ? "open_guest"
          : selfLookupExempt
            ? cached.preview_band
            : await resolveRequesterBand(requesterLower, fetchImpl, timeoutMs);
      const quota = evaluateQuota({
        callerKey,
        targetLower: cached.address,
        requesterTier,
        selfLookupExempt,
        consume: deps.consumeQuota !== false,
      });
      return { ...cached, cached: true, quota };
    }
  }

  let lower = parsed.address;
  let worldUsername = null;
  let profilePictureUrl = null;

  if (parsed.kind === "username") {
    const rec = await resolveWorldHandle(parsed.handle, fetchImpl, timeoutMs);
    lower = rec.address;
    worldUsername = rec.username;
    profilePictureUrl = rec.profile_picture_url;
  }

  const selfLookupExempt = Boolean(requesterLower && requesterLower === lower);

  const [billsRes, multichain, reverseRec, fetchedRequesterBand] = await Promise.all([
    fetchBillsFor(lower, fetchImpl, timeoutMs),
    scanMultichainFootprint(lower, fetchImpl, timeoutMs),
    parsed.kind === "address"
      ? reverseResolveWorldAddress(lower, fetchImpl, timeoutMs)
      : Promise.resolve(null),
    requesterLower && !selfLookupExempt && !deps.requesterBand
      ? resolveRequesterBand(requesterLower, fetchImpl, timeoutMs)
      : Promise.resolve(null),
  ]);

  if (!worldUsername && reverseRec) {
    worldUsername = reverseRec.username;
    profilePictureUrl = reverseRec.profile_picture_url;
  }

  const { normalizedBills, settled, refunded, open, distinctCounterparties } = summarizeBillStats(
    billsRes.bills,
    lower,
  );
  const billsTotal = normalizedBills.length;
  const chain480 = multichain.chain480;
  const chainTxCount = chain480.tx_count;
  const profile = loadProprietaryProfile();

  const cautionIndicators = evaluateCautionSignals({
    lower,
    multichain,
    settled,
    open,
    billsTotal,
    distinctCounterparties,
    profile,
  });

  const {
    classification,
    classificationLabel,
    score100,
    previewBand,
    posture,
    bandTitle,
    guidance,
  } = deriveBehaviorSummary({
    lower,
    settled,
    refunded,
    distinctCounterparties,
    billsTotal,
    multichain,
    cautionIndicators,
    profile,
  });

  const behaviorIndicators = buildPositiveIndicators({
    multichain,
    settled,
    refunded,
    distinctCounterparties,
    isContract: chain480.has_contract_code,
    worldUsername,
  });

  if (deps.recordKaizen !== false) {
    recordKaizenObservation({
      source: scanSource,
      classification,
      chains: multichain.networks,
      cautionIndicators,
    });
  }

  const requesterTier = deps.requesterBand
    ? deps.requesterBand
    : !requesterLower
      ? "open_guest"
      : selfLookupExempt
        ? previewBand
        : fetchedRequesterBand || "B1";

  const quota = evaluateQuota({
    callerKey,
    targetLower: lower,
    requesterTier,
    selfLookupExempt,
    consume: deps.consumeQuota !== false,
  });

  const caps = BAND_CAPS[previewBand];
  const resetDelta = caps.human - BAND_CAPS.B1.human;
  const degraded = !billsRes.ok && multichain.chainsReachable === 0;

  const isFounder = lower === FOUNDER_EXCLUDED;
  const accessFill =
    previewBand === "B5" ? 100 : previewBand === "B4" ? 92 : previewBand === "B3" ? 86 : previewBand === "B2" ? 80 : 60;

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
      label: "Escrow Integrity & HBR Stewardship",
      tier: cautionIndicators.some((c) => c.severity !== "advisory")
        ? "Caution"
        : refunded > 0 || settled >= 1
          ? "Exemplary"
          : "Established",
      fill_pct: cautionIndicators.length > 0 ? Math.max(15, 70 - cautionIndicators.length * 18) : 92,
      detail: cautionIndicators.length > 0
        ? `${cautionIndicators.length} observable on-chain caution indicator${cautionIndicators.length === 1 ? "" : "s"} flagged for review.`
        : refunded > 0
          ? `${refunded} 72h refundExpired() self-rescue recorded with strictly zero TandaHBS penalty.`
          : "Zero adverse defaults; 72h refundExpired() exits incur zero TandaHBS penalty.",
    },
    {
      id: "access",
      label: "Multi-Chain & PoH Access",
      tier: previewBand === "B4" || previewBand === "B5" ? "Exemplary" : multichain.chainsActive >= 2 ? "Established" : "Baseline",
      fill_pct: isFounder ? 50 : Math.min(100, Math.max(accessFill, 50 + multichain.chainsActive * 6)),
      detail: "6-chain scan contributes behavioral clarity while World Proof-of-Human anchors B2–B5 trust caps.",
    },
    {
      id: "contributions",
      label: "Community Contributions",
      tier: settled >= 3 || multichain.totalVerifiedTxs >= 10 ? "Building" : "Baseline",
      fill_pct: isFounder ? 15 : Math.min(100, Math.max(15, multichain.totalVerifiedTxs * 2 + settled * 10)),
      detail: "Compounds with verified code PRs, UX insights, scan feedback, and honest protocol usage.",
    },
  ];

  const nextSteps = isFounder
    ? ["Founder wallets stay permanently pinned at neutral Band 1 with zero score advantage."]
    : cautionIndicators.length > 0
      ? [
          `Review flagged signal (${cautionIndicators[0].label}) before raising escrow amounts above starter bounds.`,
          "Keep all splits inside non-custodial Chain-480 contracts with exact-amount permits and 72h self-rescue.",
          "Submit calibration feedback below if you want the AI Swarm to inspect additional honest context.",
        ]
      : [
          settled < 3
            ? `Settle ${Math.max(1, 3 - settled)} more clean bill circle${3 - settled === 1 ? "" : "s"} with real peers to advance toward Band 2 (250 USDC Human / 100 USDC Guest).`
            : "Maintain clean circle settlements across distinct peers to climb toward Band 5 (15,000 USDC Human / 500 USDC Guest ceiling).",
          "Keep settlement exits clean — never lose standing when rescuing stalled bills after 72h via refundExpired().",
          "Submit helpful UX observations, scan feedback, or PRs through Gate-0 for verified Community River appreciation.",
        ];

  const firstSplitSuggestion =
    posture === "quarantined_contract" || classification === "risky_caution"
      ? 10
      : previewBand === "B1"
        ? settled >= 1 ? 25 : 10
        : previewBand === "B2"
          ? 100
          : 500;

  const comfortVerdict = buildEscrowComfortVerdict({
    posture,
    classification,
    isContract: chain480.has_contract_code,
    previewBand,
    caps,
    settled,
    distinctCounterparties,
    chainsActive: multichain.chainsActive,
  });

  const fairEscrowGuideline = {
    verified_human_usdc: caps.human,
    guest_bistander_usdc: caps.bistander,
    sponsored_agent_usdc: caps.sponsored_hba,
    standalone_bot_ceiling_usdc: 250,
    first_split_suggestion_usdc: posture === "quarantined_contract" ? 0 : firstSplitSuggestion,
    micro_handshake_usdc: 0.02,
    protection_mode:
      "Per-bill non-custodial escrow + claimSettlement() pull + 72h refundExpired() self-rescue ($0.00 / 0 bps MVP fee)",
    comfort_verdict: comfortVerdict,
  };

  const backgroundCheck = buildBackgroundCheck({
    lower,
    isFounder,
    isContract: chain480.has_contract_code,
    worldUsername,
    multichain,
    settled,
    open,
    refunded,
    distinctCounterparties,
    cautionIndicators,
  });

  const evidencePayload = JSON.stringify({
    schema: "tandahbs-swarm-evidence/v2",
    chain_id: 480,
    address: lower,
    classification,
    score_100: score100,
    chains_active: multichain.chainsActive,
    caution_ids: cautionIndicators.map((c) => c.id),
    is_contract: chain480.has_contract_code,
    chain480_tx_count: chainTxCount,
    bills_settled: settled,
    bills_refunded: refunded,
    bills_open: open,
    distinct_counterparties: distinctCounterparties,
    preview_band: previewBand,
    posture,
  });

  const evidenceSha256 = createHash("sha256").update(evidencePayload).digest("hex");
  const pepper = typeof process !== "undefined" ? process.env?.TANDAHBS_EVIDENCE_PEPPER : "";
  const sovereignSeal = pepper
    ? createHmac("sha256", pepper).update(evidencePayload).digest("hex").slice(0, 32)
    : evidenceSha256.slice(0, 32);

  const swarmEvaluation = {
    evaluator: "FluxNimbusAi Sovereign AI Swarm (HBR Code of Ethics)",
    ethics_charter: "Honest Behavioral Reciprocity (HBR): right thing, right time, right reasons",
    paywall: false,
    paid_boosts_possible: false,
    founder_override_possible: false,
    confidence: degraded
      ? "degraded_rpc_fallback"
      : billsRes.ok && multichain.chainsReachable >= 4
        ? "high_multichain_verified"
        : "partial_snapshot_verified",
    evaluated_at_utc: new Date().toISOString(),
    evidence_sha256: evidenceSha256,
    sovereign_integrity_seal: sovereignSeal,
  };

  const queryToken = worldUsername ? `@${worldUsername}` : lower;
  const share = {
    query_token: queryToken,
    report_url: `https://fluxnimbusai.com/tandabill/trust/?q=${encodeURIComponent(queryToken)}`,
    badge_png_url: `https://fluxnimbusai.com/api/trust-og?q=${encodeURIComponent(queryToken)}`,
    split_with_url: "https://app.tandabill.world/create",
  };

  const cacheableResult = {
    schema: "tanda-wallet-behavior/v2",
    address: lower,
    queried_as: parsed.kind,
    world_username: worldUsername || null,
    world_handle: worldUsername ? `@${worldUsername}` : null,
    world_avatar_url: profilePictureUrl || null,
    chain_id: 480,
    is_contract: chain480.has_contract_code,
    chain480_tx_count: chainTxCount,
    posture,
    preview_band: previewBand,
    band_title: bandTitle,
    guidance,
    trust_score: {
      score_100: score100,
      band: previewBand,
      classification,
      classification_label: classificationLabel,
      poh_anchored_band: previewBand,
      ethics_framework: "HBR Code of Ethics (Autonomous Sovereign AI)",
      proprietary_ip_protected: true,
      ip_notice:
        "TandaHBS Trust Score formulas & weights are private proprietary IP of TandaHBS / TandaBill / FluxNimbusAi (hosted privately server-side); public outputs preserve full auditability without exposing raw weights.",
    },
    multichain_scan: {
      zero_expensive_apis: true,
      scan_method: "direct_public_json_rpc_parallel_batch",
      chains_scanned: multichain.networks.length,
      chains_reachable: multichain.chainsReachable,
      chains_active: multichain.chainsActive,
      classification,
      networks: multichain.networks.map((n) => ({
        chain_id: n.chain_id,
        key: n.key,
        name: n.name,
        role: n.role,
        poh_root: n.poh_root,
        reachable: n.ok,
        active: n.active,
        tx_tier: n.tx_tier,
        has_contract_code: n.has_contract_code,
        eip7702_delegated: n.eip7702_delegated,
      })),
    },
    behavior_indicators: behaviorIndicators,
    caution_indicators: cautionIndicators,
    caps_usdc: caps,
    fair_escrow_guideline_usdc: fairEscrowGuideline,
    background_check: backgroundCheck,
    swarm_evaluation: swarmEvaluation,
    kaizen_loop: {
      enabled: true,
      scans_observed_instance: _kaizenTelemetry.scans_total,
      classification_mix: { ..._kaizenTelemetry.by_classification },
      source_mix: { ..._kaizenTelemetry.by_source },
      learning_cadence: "Gate-0 community calibration pulses & observed multi-chain outcome telemetry feed bounded private Kaizen weight refinements.",
      calibration_feedback_url: "https://fluxnimbusai.com/api/contributions",
    },
    share,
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
      weights_stored_publicly: false,
      code_is_code: true,
      ethics_charter: "HBR Code of Ethics",
      adjudicator: "FluxNimbusAi Swarm AI (100%)",
      human_score_override_possible: false,
      escrow_custody:
        "100% immutable smart-contract code on World Chain 480 (0 admin drain keys; claimSettlement pull + 72h refundExpired self-rescue)",
      ideator_role:
        "d3b0m3n ideates for FluxNimbusAi Swarm; founder wallet is pinned to neutral Band 1 (founder_excluded) with 0 score or custody privileges",
      contracts_chain_480: {
        chain_id: 480,
        router: "0x720febe8D0856AC74f2c191e4a3Ee6130fAea0b6",
        factory: "0x0eb13774aFc2583bb75126a8F7EdbD53B9EB3691",
        implementation: "0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a",
        permit2: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
      },
      kaizen_fairness_pledge:
        "Internal TandaHBS algorithms and weight vectors stay strictly private IP to defeat gaming; Extreme Kaizen learning refines fraud detection and honors earned honest standing.",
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
      chain480_rpc_ok: chain480.ok,
      multichain_reachable_count: multichain.chainsReachable,
    },
    degraded,
    preview_only: true,
    claimable_today: false,
    cached: false,
  };

  if (useCache && !degraded) {
    writeCache(lower, cacheableResult);
    if (worldUsername) writeCache(`u:${worldUsername.toLowerCase()}`, cacheableResult);
  }
  return { ...cacheableResult, quota };
}

export default async function handler(req, res) {
  const method = String(req?.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  let rawAddress = "";
  let rawRequester = "";
  let rawSource = "api";
  if (req?.query && typeof req.query === "object") {
    rawAddress = String(
      req.query.address || req.query.wallet || req.query.username || req.query.q || "",
    );
    rawRequester = String(req.query.requester || "").trim();
    rawSource = String(req.query.source || "api").trim();
  }
  if ((!rawAddress || !rawRequester || rawSource === "api") && typeof req?.url === "string") {
    try {
      const parsed = new URL(req.url, "https://fluxnimbusai.com");
      if (!rawAddress) {
        rawAddress =
          parsed.searchParams.get("address") ||
          parsed.searchParams.get("wallet") ||
          parsed.searchParams.get("username") ||
          parsed.searchParams.get("q") ||
          "";
      }
      if (!rawRequester) {
        rawRequester = String(parsed.searchParams.get("requester") || "").trim();
      }
      if (parsed.searchParams.get("source")) {
        rawSource = String(parsed.searchParams.get("source")).trim();
      }
    } catch {
      rawAddress = rawAddress || "";
    }
  }

  const requesterLower = ADDRESS_RE.test(rawRequester) ? rawRequester.toLowerCase() : null;
  const callerKey = requesterLower ? `w:${requesterLower}` : `ip:${extractIpKey(req)}`;

  try {
    const data = await inspectWalletBehavior(rawAddress, {
      requester: requesterLower,
      callerKey,
      source: rawSource,
    });
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json(data);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    const allowed = new Set([400, 404, 429, 502]);
    const status = allowed.has(err?.statusCode) ? err.statusCode : 500;
    const payload = {
      error: status === 500 ? "lookup failed" : err.message,
    };
    if (err?.code) payload.code = err.code;
    if (err?.quota) payload.quota = err.quota;
    res.status(status).json(payload);
  }
}
