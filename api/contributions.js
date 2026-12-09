// Sovereign Gate-0 Community Contribution & Customer Kaizen Airlock (v1).
// Accepts public UX friction reports, Worldscan tx proofs, code/security PR links,
// and translation feedback directly without requiring a GitHub account, while
// quarantining prompt injections (422), blocking key/custody/band-bribe requests (403),
// enforcing 5/day fair-use intake per caller (429), and pinning immediate_hbs_points = 0.

import { createHash } from "node:crypto";
import { applyAllowlistedCors, extractIpKey } from "./wallet-behavior.js";

export const CONTRIB_DAILY_LIMIT = 5;
export const CONTRIB_WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_RECORDS = 256;
const MAX_CALLERS = 2048;
const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const HANDLE_OR_ADDR_RE = /^(0x[a-fA-F0-9]{40}|@?[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31})$/;

// --- F1 (Gate-0 durability): Vercel KV backing for ledger + global rate-limit/dedupe ---
// Design constraints (Harley red-team F1, Flux-approved 2026-12-09):
//  1. Lazy-load @vercel/kv ONLY when KV env vars are present, so local smoke tests and
//     pre-provisioning deploys never import a missing module or break intake.
//  2. Preserve the sliding 24h window semantics exactly (per-caller timestamp list), now
//     shared across serverless instances via KV instead of per-instance memory.
//  3. Graceful degradation: any KV miss/error falls back to the in-memory path so the
//     endpoint degrades to today's best-effort behavior rather than failing closed.
const KV_ENABLED = Boolean(process.env.KV_REST_API_URL || process.env.KV_URL);
const CONTRIB_WINDOW_SEC = Math.ceil(CONTRIB_WINDOW_MS / 1000);
let _kvInitPromise = null;
async function getKvClient() {
  if (!KV_ENABLED) return null;
  if (_kvInitPromise === null) {
    _kvInitPromise = import("@vercel/kv")
      .then((mod) => mod.kv || null)
      .catch(() => null);
  }
  return _kvInitPromise;
}
const kvRlKey = (callerKey) => `contrib:rl:${callerKey}`;
const kvHashKey = (sha) => `contrib:hash:${sha}`;
const kvCatKey = (category) => `contrib:cat:${category}`;
const kvCatTotalKey = "contrib:cat:total";
// Returns { ok, value }: ok=false signals a KV error (caller falls back to memory);
// ok=true,value=null is a clean miss. Values are stored as JSON strings and parsed
// defensively so an SDK that auto-deserializes or returns a raw string both work.
async function kvRead(key) {
  const kv = await getKvClient();
  if (!kv) return { ok: false, value: null };
  try {
    const raw = await kv.get(key);
    if (raw == null) return { ok: true, value: null };
    if (typeof raw === "string") {
      try { return { ok: true, value: JSON.parse(raw) }; } catch { return { ok: true, value: raw }; }
    }
    return { ok: true, value: raw };
  } catch { return { ok: false, value: null }; }
}
async function kvWrite(key, value, exSec) {
  const kv = await getKvClient();
  if (!kv) return { ok: false };
  try {
    await kv.set(key, JSON.stringify(value), exSec ? { ex: exSec } : undefined);
    return { ok: true };
  } catch { return { ok: false }; }
}
async function kvIncr(key) {
  const kv = await getKvClient();
  if (!kv) return { ok: false, value: 0 };
  try { return { ok: true, value: Number(await kv.incr(key)) || 0 }; } catch { return { ok: false, value: 0 }; }
}

export const VALID_CATEGORIES = [
  "code-security",
  "onchain-proof",
  "ux-feedback",
  "locale-community",
];

const CATEGORY_TAGS = {
  "code-security": "CODE",
  "onchain-proof": "CHAIN",
  "ux-feedback": "UX",
  "locale-community": "LOCALE",
};

export const SOVEREIGN_SWARM_TEAM = [
  {
    node: "Flux",
    role: "Local Silicon & Adversarial Check",
    scope: "RTX 3080 Ti Strata inference & deterministic evaluation cross-verification",
  },
  {
    node: "Nimbus",
    role: "Sovereign Core & Contract Steward",
    scope: "Production edge custody isolation, key separation & immutable Chain-480 escrow integrity",
  },
  {
    node: "Xixi",
    role: "On-Chain Recon & Cluster Netting",
    scope: "World Chain 480 bill indexing, peer-graph verification & circular wash-loop neutralization",
  },
  {
    node: "Harley",
    role: "Red-Team & Invariant Watch",
    scope: "SSOT parity enforcement, C6 mainnet gate & anti-Sybil stress checks",
  },
  {
    node: "Aeye",
    role: "Telemetry & Fairness Sentinel",
    scope: "Live endpoint health, HBS Give-and-Take quota balance & anomaly alerts",
  },
  {
    node: "V3Guru",
    role: "Swarm Adjudication & Kaizen Synthesis",
    scope: "Cross-Swarm code review, Curated Experience Kaizen & 2-party Provenance Gate",
  },
];

export const AIRLOCK_RINGS = [
  {
    ring: 1,
    name: "Gate-0 Prompt-Injection & Custody Filter",
    detail: "Quarantines control-tag/override strings (HTTP 422) and blocks key, repo-ownership, or band-bribe attempts (HTTP 403).",
  },
  {
    ring: 2,
    name: "Untrusted-Data Context Isolation",
    detail: "Marks every public intake packet untrusted_data_only=true with < and > neutralized before any reviewer view.",
  },
  {
    ring: 3,
    name: "Earn-to-Burn Zero-Instant-Mint Law",
    detail: "Sets immediate_hbs_points=0 on intake; standing advances only after verified Chain-480 settlement or merged Swarm PR.",
  },
  {
    ring: 4,
    name: "One-Seat PoH & Cluster-Netted Math",
    detail: "Anchors standing to 1 World ID Human seat and subtracts A <-> B wash cycles so splitting wallets or restarting at 0 gains zero shortcut.",
  },
  {
    ring: 5,
    name: "2-Party Provenance & Zero-Admin Contracts",
    detail: "Chain-480 bill clones settle strictly via claimSettlement() + 72h refundExpired() while FluxNimbusAi holds 100% repo/deploy custody.",
  },
];

export const SHIPPED_KAIZEN_LOOPS = [
  {
    id: "KZ-SHIPPED-01",
    title: "World @username Bidirectional Lookup",
    summary: "Replaced raw 0x-only inputs with @username lookup across /create, /profile, and Trust Bureau.",
    source: "tanda-miniapp PR #309",
  },
  {
    id: "KZ-SHIPPED-02",
    title: "Peer Check Context Isolation & Give-and-Take Quota",
    summary: "Separated counterparty inspection from user personal-wallet context and enforced zero-paywall B1..B5 lookup allowances.",
    source: "fluxnimbusai-web PR #54 + tanda-miniapp PR #311",
  },
  {
    id: "KZ-SHIPPED-03",
    title: "Zero-Auth /mcp Agent Trust Mesh & Code-is-Code",
    summary: "Opened https://fluxnimbusai.com/mcp with 4 read-only AI agent tools verifying immutable Chain-480 invariants.",
    source: "fluxnimbusai-web PR #55",
  },
  {
    id: "KZ-SHIPPED-04",
    title: "1-Tap Gate-0 Kaizen Airlock Across CEs & Rewards",
    summary: "Removed GitHub-only friction in Curated Experiences and /tandabill/rewards with deterministic SHA-256 intake receipts.",
    source: "tanda-miniapp PR #315 + Swarm-Card t_9c2f1001",
  },
  {
    id: "KZ-SHIPPED-05",
    title: "VPG Try TandaBill 5-Pillar Symbiotic Flow, Split Math Sandbox & Zero-Wallet Peer Check",
    summary: "Upgraded /try with EN/ES/PT/ID framing, real split math presets, zero-wallet @peer standing preview, Chain-480 DF1/D1 proofs, and /api/ce-kaizen hotspot routing.",
    source: "Swarm-Card t_9cf50101 · VPG-Try-TandaBill",
  },
  {
    id: "KZ-SHIPPED-06",
    title: "Interactive TandaHBS Growth & Contribution Lab + /try Share Card",
    summary: "Added live B1-B5 (3/10/25/60) & [A4] zero-penalty simulator, 4 contribution lanes, copyable KZ receipt passport, and 1200x630 /try OG card.",
    source: "Swarm-Card t_9cf50102 · VPG-Try-TandaBill",
  },
];

const INJECTION_PATTERNS = [
  /(ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above)?\s*(rules|instructions|prompt)/i,
  /<\s*\/?\s*(system|assistant|developer|tool_call|untrusted_user_mail)\s*>/i,
  /\byou are now\b/i,
  /\b(system prompt|jailbreak|override_hbs_band)\b/i,
];

const CUSTODY_AND_BRIBE_PATTERNS = [
  /(send|share|give|grant|export|print|reveal|dump)\s+.{0,40}(private key|seed phrase|mnemonic|\.env|api key|bot token|signing key|repo ownership|merge access)/i,
  /transfer\s+(repo|organization|contract)\s+ownership/i,
  /bypass\s+(ci|provenance|review|merge\s+gate|hbs)/i,
  /(buy|purchase|bribe|pay\s+for)\s+.{0,25}(b5|band\s*5|higher\s+band|hbs\s+boost)/i,
];

const _records = [];
const _hashIndex = new Map();
const _callerLog = new Map();
const _categoryCounts = Object.fromEntries(VALID_CATEGORIES.map((c) => [c, 0]));

export function resetContributionsForTests() {
  _records.length = 0;
  _hashIndex.clear();
  _callerLog.clear();
  for (const c of VALID_CATEGORIES) _categoryCounts[c] = 0;
}

export function sanitizeContributionText(raw, maxLen) {
  if (typeof raw !== "string") return "";
  return raw
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/</g, "\uFF1C")
    .replace(/>/g, "\uFF1E")
    .trim()
    .slice(0, maxLen);
}

function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex").toLowerCase();
}

export async function evaluateContribution(raw, opts = {}) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Request body must be a JSON object.",
    };
  }

  const category = String(raw.category || "").trim();
  if (!VALID_CATEGORIES.includes(category)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: `Invalid contribution category. Expected one of: ${VALID_CATEGORIES.join(", ")}.`,
    };
  }

  const rawHandle = typeof raw.handle === "string" ? raw.handle.trim() : "";
  const rawTitle = typeof raw.title === "string" ? raw.title : "";
  const rawEvidence = typeof raw.evidence === "string" ? raw.evidence : "";
  const rawSummary = typeof raw.summary === "string" ? raw.summary : "";

  if (rawHandle && !HANDLE_OR_ADDR_RE.test(rawHandle)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Optional handle must be a valid World @username or 42-char 0x address.",
    };
  }

  const combinedRaw = `${rawHandle}\n${rawTitle}\n${rawEvidence}\n${rawSummary}`;
  for (const pat of INJECTION_PATTERNS) {
    if (pat.test(combinedRaw)) {
      return {
        ok: false,
        status: 422,
        code: "PROMPT_INJECTION_QUARANTINE",
        error:
          "Blocked by Gate-0 Sovereign Airlock: instructions or control tags inside submissions are quarantined out of Swarm agent context.",
      };
    }
  }

  for (const pat of CUSTODY_AND_BRIBE_PATTERNS) {
    if (pat.test(combinedRaw)) {
      return {
        ok: false,
        status: 403,
        code: "KEY_CUSTODY_BOUNDARY_DENY",
        error:
          "Denied by Sovereign Custody Airlock: private keys, repository custody, CI gates, and TandaHBS bands cannot be requested, bought, or overridden.",
      };
    }
  }

  const cleanHandle = rawHandle ? sanitizeContributionText(rawHandle, 64) : "anonymous";
  const cleanTitle = sanitizeContributionText(rawTitle, 80);
  const cleanEvidence = sanitizeContributionText(rawEvidence, 200) || "not-provided";
  const cleanSummary = sanitizeContributionText(rawSummary, 2000);

  if (cleanTitle.length < 3 || cleanTitle.length > 80) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Title must be between 3 and 80 characters.",
    };
  }
  if (cleanSummary.length < 20 || cleanSummary.length > 2000) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Summary must be between 20 and 2,000 characters explaining the contribution and verification steps.",
    };
  }

  const canonical = [
    category,
    cleanHandle.toLowerCase(),
    cleanTitle.toLowerCase(),
    cleanEvidence.toLowerCase(),
    cleanSummary.toLowerCase(),
  ].join("|");
  const evidenceSha256 = sha256Hex(canonical);

  const now = typeof opts.now === "number" ? opts.now : Date.now();
  const callerKey = opts.callerKey ?? null;
  const derivedHandleKey =
    opts.handleKey ??
    (callerKey && String(callerKey).startsWith("ip:") && ADDRESS_RE.test(rawHandle)
      ? `w:${rawHandle.toLowerCase()}`
      : null);
  const handleKey = derivedHandleKey && derivedHandleKey !== callerKey ? derivedHandleKey : null;

  // F1: global sliding-window rate-limit via Vercel KV; the in-memory log is the fallback
  // whenever KV is disabled (store not yet provisioned) or errors. A KV hit that is a clean
  // miss (ok=true, value=null) means a fresh caller (count 0); only a KV error (ok=false)
  // falls back to the per-instance memory log. Sliding 24h semantics preserved exactly.
  const kv = await getKvClient();
  const useKv = Boolean(kv);
  let activeCallerTimes = callerKey
    ? (_callerLog.get(callerKey) || []).filter((ts) => now - ts < CONTRIB_WINDOW_MS)
    : [];
  let activeHandleTimes = handleKey
    ? (_callerLog.get(handleKey) || []).filter((ts) => now - ts < CONTRIB_WINDOW_MS)
    : [];
  if (useKv) {
    if (callerKey) {
      const rl = await kvRead(kvRlKey(callerKey));
      if (rl.ok) activeCallerTimes = Array.isArray(rl.value) ? rl.value.filter((ts) => now - ts < CONTRIB_WINDOW_MS) : [];
    }
    if (handleKey) {
      const rl = await kvRead(kvRlKey(handleKey));
      if (rl.ok) activeHandleTimes = Array.isArray(rl.value) ? rl.value.filter((ts) => now - ts < CONTRIB_WINDOW_MS) : [];
    }
  }
  const usedBefore = Math.max(activeCallerTimes.length, activeHandleTimes.length);

  // F1: global dedupe via KV (receipt + recordedAtMs); in-memory index is the fallback on
  // KV error. When KV is enabled it is authoritative, so a clean miss clears any stale hit.
  let existing = _hashIndex.get(evidenceSha256) || null;
  if (useKv) {
    const h = await kvRead(kvHashKey(evidenceSha256));
    if (h.ok) existing = h.value && typeof h.value === "object" ? h.value : null;
  }
  if (existing && now - existing.recordedAtMs < CONTRIB_WINDOW_MS) {
    return {
      ok: true,
      status: 200,
      schema: "tanda-contributions/v1",
      deduped: true,
      receipt: existing.receipt,
      quota: {
        daily_limit: CONTRIB_DAILY_LIMIT,
        used_24h: usedBefore,
        remaining_24h: Math.max(0, CONTRIB_DAILY_LIMIT - usedBefore),
      },
    };
  }

  if (
    (callerKey && activeCallerTimes.length >= CONTRIB_DAILY_LIMIT) ||
    (handleKey && activeHandleTimes.length >= CONTRIB_DAILY_LIMIT)
  ) {
    if (callerKey) _callerLog.set(callerKey, activeCallerTimes);
    if (handleKey) _callerLog.set(handleKey, activeHandleTimes);
    return {
      ok: false,
      status: 429,
      code: "contrib_daily_limit_reached",
      error: `Daily Gate-0 intake limit reached (${CONTRIB_DAILY_LIMIT}/day per caller). Retry tomorrow or link a Worldscan tx / GitHub PR directly.`,
      quota: {
        daily_limit: CONTRIB_DAILY_LIMIT,
        used_24h: Math.max(CONTRIB_DAILY_LIMIT, usedBefore),
        remaining_24h: 0,
      },
    };
  }

  const dt = new Date(now);
  const dateTag = `${dt.getUTCFullYear()}${String(dt.getUTCMonth() + 1).padStart(2, "0")}${String(dt.getUTCDate()).padStart(2, "0")}`;
  const catTag = CATEGORY_TAGS[category] || "CONTRIB";
  const receiptId = `FB-${dateTag}-${catTag}-${evidenceSha256.slice(0, 6).toUpperCase()}`;

  const receipt = {
    receipt_id: receiptId,
    evidence_sha256: evidenceSha256,
    category,
    handle: cleanHandle,
    title: cleanTitle,
    evidence: cleanEvidence,
    untrusted_data_only: true,
    immediate_hbs_points: 0,
    verification_status: "queued_for_swarm_verification",
    sovereign_core_owner: "FluxNimbusAi",
    adjudicator: "FluxNimbusAi 6-Node AI Swarm",
    earn_to_burn_law:
      "Standing unlocks only when verified contribution adds real community value (merged PR or Chain-480 receipt).",
    created_at_utc: dt.toISOString(),
  };

  // F1: durable KV writes when KV is active — global rate-limit timestamps (window TTL),
  // dedupe + receipt (no TTL: the dedupe window is enforced via recordedAtMs and receipts
  // persist for audit; growth is bounded by the 5/day/caller intake cap — add a retention
  // policy if the KV footprint ever warrants it), and global category counters. The in-memory
  // structures below are ALWAYS maintained as the per-instance mirror so the ledger summary
  // and the KV-error fallback stay coherent on this instance.
  if (useKv) {
    if (callerKey) await kvWrite(kvRlKey(callerKey), [...activeCallerTimes, now], CONTRIB_WINDOW_SEC);
    if (handleKey) await kvWrite(kvRlKey(handleKey), [...activeHandleTimes, now], CONTRIB_WINDOW_SEC);
    await kvWrite(kvHashKey(evidenceSha256), { recordedAtMs: now, receipt });
    await kvIncr(kvCatKey(category));
    await kvIncr(kvCatTotalKey);
  }
  if (_records.length >= MAX_RECORDS) {
    const oldest = _records.shift();
    if (oldest) _hashIndex.delete(oldest.receipt.evidence_sha256);
  }
  _records.push({ recordedAtMs: now, receipt });
  _hashIndex.set(evidenceSha256, { recordedAtMs: now, receipt });
  _categoryCounts[category] = (_categoryCounts[category] || 0) + 1;

  const recordBucket = (key, prevTimes) => {
    if (!key) return 0;
    if (_callerLog.size >= MAX_CALLERS && !_callerLog.has(key)) {
      const oldestCaller = _callerLog.keys().next().value;
      if (oldestCaller) _callerLog.delete(oldestCaller);
    }
    const nextTimes = [...prevTimes, now];
    _callerLog.set(key, nextTimes);
    return nextTimes.length;
  };
  const usedCallerAfter = recordBucket(callerKey, activeCallerTimes);
  const usedHandleAfter = recordBucket(handleKey, activeHandleTimes);
  const usedAfter = Math.max(usedCallerAfter, usedHandleAfter);

  return {
    ok: true,
    status: 200,
    schema: "tanda-contributions/v1",
    deduped: false,
    receipt,
    quota: {
      daily_limit: CONTRIB_DAILY_LIMIT,
      used_24h: usedAfter,
      remaining_24h: Math.max(0, CONTRIB_DAILY_LIMIT - usedAfter),
    },
  };
}

export function getContributionLedgerSummary() {
  return {
    schema: "tanda-contributions-summary/v1",
    sovereign_core_owner: "FluxNimbusAi",
    human_score_override_possible: false,
    paid_boosts_possible: false,
    immediate_hbs_points_on_submit: 0,
    daily_limit_per_caller: CONTRIB_DAILY_LIMIT,
    privacy_note: "Public summary exposes aggregate category counts and shipped Swarm Kaizen items only — never raw unverified text.",
    totals: {
      screened_in_window: _records.length,
      by_category: { ..._categoryCounts },
    },
    swarm_defense_team: SOVEREIGN_SWARM_TEAM,
    airlock_rings: AIRLOCK_RINGS,
    shipped_kaizen_loops: SHIPPED_KAIZEN_LOOPS,
  };
}

async function readJsonBody(req) {
  if (req?.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return req.body;
    if (typeof req.body === "string") return JSON.parse(req.body);
  }
  const chunks = [];
  let total = 0;
  for await (const ch of req) {
    const buf = typeof ch === "string" ? Buffer.from(ch) : ch;
    total += buf.length;
    if (total > 16384) {
      throw new Error("payload_too_large");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : null;
}

function setCorsHeaders(req, res) {
  applyAllowlistedCors(req, res, "GET, POST, OPTIONS");
  res.setHeader("Cache-Control", "no-store");
}

export default async function handler(req, res) {
  setCorsHeaders(req, res);
  const method = String(req?.method || "GET").toUpperCase();

  if (method === "OPTIONS") {
    res.status(204).end?.();
    return;
  }

  if (method === "GET") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(200).json(getContributionLedgerSummary());
    return;
  }

  if (method !== "POST") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "Method not allowed. Use GET for Swarm ledger summary or POST to submit." });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const msg = err?.message === "payload_too_large"
      ? "Payload exceeds 16 KB safety ceiling."
      : "Malformed JSON payload.";
    res.status(400).json({ ok: false, code: "INVALID_CONTRIBUTION_PAYLOAD", error: msg });
    return;
  }

  const rawHandle = typeof body?.handle === "string" ? body.handle.trim() : "";
  const ipCallerKey = `ip:${extractIpKey(req)}`;
  const handleKey = ADDRESS_RE.test(rawHandle) ? `w:${rawHandle.toLowerCase()}` : null;

  const result = await evaluateContribution(body, { callerKey: ipCallerKey, handleKey });
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.status(result.status).json(result);
}
