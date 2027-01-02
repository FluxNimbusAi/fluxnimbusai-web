// Sovereign Gate-0 Community Contribution & Customer Kaizen Airlock (v1).
// Accepts public UX friction reports, Worldscan tx proofs, code/security PR links,
// and translation feedback directly without requiring a GitHub account, while
// quarantining prompt injections (422), blocking key/custody/band-bribe requests (403),
// enforcing 5/day fair-use intake per caller (429), and pinning immediate_hbs_points = 0.

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import fs from "fs";
import { extractIpKey } from "./wallet-behavior.js";
import { applyContributionsCors, applyRateLimitHeaders, mintDeterministicKznReceipt } from "./_cors_and_receipt.js";
import { screenPayload, saltedHash16 } from "../lib/airlock_normalizer_v2.js";
import { safePinnedPost } from "../lib/pinned_callback_dialer.js";
import { inspectChain480BillRescue, inspectChain480BillRescueLive, diagnoseManifestOrHeader } from "../lib/p0_p1_diagnostics.js";
import { routeA2aTaskJsonRpc } from "../lib/a2a_task_router.js";
import { verifyAgentIdOidcProof } from "../lib/agentid_oidc.js";
import { createDualStateCmd, hasSignedJwsBlobEnv, listStage1PendingQueueIdsJws } from "../lib/dual_driver_state.js";
import { epochIdFromSec, applyEpochStandingGain, computeDecayedBonusBp, classifyBureauStatus, verifyDogfoodSimHeaders, namespaceCacheKey } from "../lib/ccclp_v22_temporal.js";
import { precheckCcclpStarterPayload, getCcclpEdgeDescriptor } from "../lib/ccclp_edge_precheck.js";

// --- AUT-A2: Stage-0 Relay to AgentMail (zero-PII, zero-secret) ---

// Load canonical challenge IDs once at module load
const CANONICAL_CHALLENGE_IDS = (() => {
  try {
    const jsonPath = new URL("../well-known/kaizen-challenges.json", import.meta.url);
    const data = JSON.parse(fs.readFileSync(jsonPath, "utf-8"));
    const ids = new Set();
    // Collect .id from all arrays in the JSON
    for (const key of Object.keys(data)) {
      if (Array.isArray(data[key])) {
        for (const item of data[key]) {
          if (item && typeof item.id === "string") {
            ids.add(item.id.trim());
          }
        }
      }
    }
    return ids;
  } catch (e) {
    // Fallback: empty set if file not found
    return new Set();
  }
})();

// Freeze a summary array of all 22 challenge entries (17 KZN-WP27 + 5 KZN-START)
const CANONICAL_KAIZEN_CHALLENGES = (() => {
  try {
    const jsonPath = new URL("../well-known/kaizen-challenges.json", import.meta.url);
    const data = JSON.parse(fs.readFileSync(jsonPath, "utf-8"));
    const allChallenges = [];

    // Collect .id from all arrays in the JSON (matching CANONICAL_CHALLENGE_IDS pattern)
    for (const key of Object.keys(data)) {
      if (Array.isArray(data[key])) {
        for (const item of data[key]) {
          if (item && typeof item.id === "string") {
            allChallenges.push({
              id: item.id.trim(),
              title: item.title || "",
              lane: item.lane || item.track || "",
              category: item.category || "",
            });
          }
        }
      }
    }

    return Object.freeze(allChallenges);
  } catch (e) {
    // Fallback: empty array if file not found
    return Object.freeze([]);
  }
})();

function isSyntheticSinkDomain(normalizedEmail) {
  if (!normalizedEmail || typeof normalizedEmail !== "string") return false;
  const atIdx = normalizedEmail.lastIndexOf("@");
  if (atIdx < 0) return false;
  const domain = normalizedEmail.slice(atIdx + 1).toLowerCase();
  if (domain === "localhost" || domain.endsWith(".localhost")) return true;
  if (domain === "example.com" || domain === "example.org" || domain === "example.net") return true;
  if (domain.endsWith(".example.com") || domain.endsWith(".example.org") || domain.endsWith(".example.net")) return true;
  if (domain.endsWith(".test") || domain.endsWith(".example") || domain.endsWith(".invalid")) return true;
  return false;
}

export async function relayStage0ToAgentMail(receipt, untrustedEnvelope, opts = {}) {
  // Skip if explicitly disabled or sandbox/deduped
  if (opts.disableRelay === true) {
    return { status: "skipped_disabled" };
  }

  // Select inbox and env var by lane (KZN/ADV -> tandabill, SUP/SEC -> support)
  const p = untrustedEnvelope?.payload || untrustedEnvelope || {};
  const lane = String(receipt?.lane || p.lane || "").toUpperCase();
  let inbox = "";
  let apiKeyEnvVar = "";
  
  if (lane === "KZN" || lane === "ADV") {
    inbox = "tandabill@agentmail.to";
    apiKeyEnvVar = "AGENTMAIL_KEY_KZN";
  } else if (lane === "SUP" || lane === "SEC") {
    inbox = "tandabill-support@agentmail.to";
    apiKeyEnvVar = "AGENTMAIL_KEY_SUP";
  } else {
    return { status: "skipped_unknown_lane" };
  }

  // Hard-assert: NEVER valorcorp inbox
  if (inbox === "valorcorp@agentmail.to") {
    throw new Error("SECURITY: valorcorp inbox forbidden in Stage-0 relay");
  }

  // Get API key from env (fallback to AGENTMAIL_API_KEY)
  const apiKey = process.env[apiKeyEnvVar] || process.env.AGENTMAIL_API_KEY;
  if (!apiKey) {
    return { status: "skipped_no_key" };
  }

  // Build zero-PII envelope (NEVER raw reply_email, NEVER claim_secret)
  const envelope = {
    receipt_id: receipt?.receipt_id || "",
    kzn_id: receipt?.kzn_id || "",
    receipt_sha256: receipt?.receipt_sha256 || "",
    claim_commitment: receipt?.claim_commitment || "",
    triage_lane: lane,
    sla_target: receipt?.sla_target || "",
    category: receipt?.category || "",
    lane: p.lane || lane,
    role: p.role || "",
    title: p.title || "",
    evidence: p.evidence || "",
    summary: p.summary || "",
    ...(typeof opts.solution_payload === "string" && opts.solution_payload.length > 0 ? { solution_payload: opts.solution_payload } : {}),
    ...(typeof opts.claimer_signer === "string" && opts.claimer_signer.length > 0 ? { claimer_signer: opts.claimer_signer } : {}),
    ...(typeof p.solution_payload === "string" && p.solution_payload.length > 0 && !opts.solution_payload ? { solution_payload: p.solution_payload } : {}),
    ...(typeof p.claimer_signer === "string" && p.claimer_signer.length > 0 && !opts.claimer_signer ? { claimer_signer: p.claimer_signer } : {}),
    challenge_id: opts.challengeId || receipt?.challenge_id || p.challenge_id || undefined,
    leaf_origin: receipt?.leaf_origin || undefined,
    untrusted_data_only: true,
    immediate_hbs_points: 0,
    labels: ["stage0-intake"],
  };

  // RFC 2606/6761 synthetic sink domain detection
  const sinkSuppressed = Boolean(receipt?.reply_email_sink_suppressed || isSyntheticSinkDomain(opts.replyEmail || receipt?.reply_email || ""));
  if (sinkSuppressed) {
    receipt.reply_email_sink_suppressed = true;
    envelope.reply_email_sink_suppressed = true;
  }

  // Send via AgentMail API with timeout
  const url = `https://api.agentmail.to/v0/inboxes/${encodeURIComponent(inbox)}/messages/send`;
  const subject = `STAGE0-INTAKE ${receipt?.kzn_id || "unknown"} (${lane})`;
  
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 4000);
    
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        to: [inbox],
        subject,
        text: JSON.stringify(envelope, null, 2),
        labels: ["stage0-intake"],
      }),
      signal: controller.signal,
    });
    
    clearTimeout(timeoutId);
    
    if (!response.ok) {
      return { status: "failed", error: `HTTP ${response.status}` };
    }
    
    const result = await response.json();
    return { status: "forwarded", message_id: result.message_id || result.id };
  } catch (err) {
    const msg = String(err.message || "network_or_timeout").replace(/tandabill[^\s]*/gi, "[redacted-inbox]");
    return { status: "failed", error: msg };
  }
}

import { evaluateAndVerifyPostage } from "../lib/x402_postage_gate.js";

export const CONTRIB_DAILY_LIMIT = 5;
export const CONTRIB_WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_RECORDS = 256;
const MAX_CALLERS = 2048;
const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;
const HANDLE_OR_ADDR_RE = /^(0x[a-fA-F0-9]{40}|@?[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31})$/;

// --- F1 (Gate-0 durability): Zero-dependency Upstash / Vercel KV REST backing ---
// Eliminates @vercel/kv supply-chain / lockfile drift while sharing the 24h sliding-window
// rate-limit, SHA-256 dedupe, and category counters across serverless isolates when
// KV_REST_API_URL + KV_REST_API_TOKEN are provisioned, degrading gracefully to memory otherwise.
const CONTRIB_WINDOW_SEC = Math.ceil(CONTRIB_WINDOW_MS / 1000);
const CONTRIB_RECEIPT_TTL_SEC = 30 * 24 * 60 * 60;
const KV_TIMEOUT_MS = 2500;
const kvRlKey = (callerKey) => `contrib:rl:${callerKey}`;
const kvHashKey = (sha) => `contrib:hash:${sha}`;
const kvCatKey = (category) => `contrib:cat:${category}`;
const kvCatTotalKey = "contrib:cat:total";
// --- Wave DM-2 Keyless Claim Verification Indexes ---
const CLAIM_COMMITMENT_TTL_SEC = 30 * 24 * 60 * 60; // 30 days
const RECEIPT_SHA_TTL_SEC = 30 * 24 * 60 * 60; // 30 days

// Secondary indexes for claim verification (memory + KV)
const _claimCommitmentIndex = new Map(); // claim_commitment -> {record, receipt}
const _receiptShaIndex = new Map(); // receipt_sha256 -> {record, receipt}
const _kznIdIndex = new Map(); // kzn_id -> {record, receipt}
const _stage1PendingIndex = new Map();
const _stage1VerdictIndex = new Map();

const _stage2DispositionIndex = new Map(); // kidLower -> canonicalDisposition

// Wave R32: Stage-1 batch pending queue (zero-PII uppercase KZN id list, bounded 100)
const STAGE1_PENDING_QUEUE_KEY = "contrib:" + "pending_queue:" + "v1"
let _stage1PendingQueue = [];
// Wave DM-4: Zero-PII Claim KV Projection (strictly 10 fields, no PII)
const CLAIM_KV_PROJECTION = Object.freeze({
  schema: 'tandapoc-claim-kv/v1',
  receipt_sha256: null, // populated at write time
  claim_commitment: null,
  ticket_commit: null,
  triage_lane: null,
  sla_target: null,
  stage: null,
  queue_weight: 0,
  immediate_hbs_points: 0,
  pii_bytes: 0,
});

// Wave DM-5: Zero-PII Claim KV Projection v2 (strictly 11 fields; adds claim_commitment_version)
const CLAIM_KV_PROJECTION_V2 = Object.freeze({
  schema: 'tandapoc-claim-kv/v2',
  receipt_sha256: null, // populated at write time
  claim_commitment: null,
  claim_commitment_version: 'v2',
  ticket_commit: null,
  triage_lane: null,
  sla_target: null,
  stage: null,
  queue_weight: 0,
  immediate_hbs_points: 0,
  pii_bytes: 0,
});

// Wave DM-5 client-ZK v2 intake: preimage fields that must NEVER appear on a v2 submission.
const V2_PREIMAGE_FIELDS = Object.freeze(['claim_secret', 'claim_salt', 'salt_hash', 'claimer_address', 'private_key']);
const CLAIM_COMMITMENT_V2_RE = /^0x[0-9a-fA-F]{64}$/;

// R16: Pure PoC expectation summary builder (CARD-R16-FNW-1)
export function buildPocExpectationSummary({ stage = null, claimCommitment = null, isV2Zk = false } = {}) {

  return {
    current_stage: stage || null,
    immediate_hbs_points: 0,
    orthogonality_law: "d(PoT)/d(Balance)==0, d(PoT)/d(TANDA_held)==0, d(PoT)/d(Spend)==0",
    hbs_progression: {
      part1_obligations: "B1 50 USD human or 25 USD guest cap, B2 250 USD at 3 settled bills across 2 peers, B3 1500 USD plus 150 USD agent sponsorship at 10 bills across 4 peers, B5 15000 USD Chain-480 PoH",
      part2_stewardship: "Stage-2 merged non-regressing PoC surviving H=4 epoch maturation window"
    },
    phase1_vs_phase2: {
      active_phase: "PHASE_1_SMT_PROVENANCE_LIVE",
      train2_tanda_vault: "PAUSED_NO_GO",
      liquid_token_payout_today: false,
      market_value_usd: 0,
      smt_leaf_format: "97-byte RFC-6962 verified_community_poc leaf",
      smt_verifier_url: "https://tandabill.world/support/#smt-verifier",
      emission_formula: "E_t = E_base * 2^(-t/208) * (N_t / (N_t + 5000))",
      pool_split_pct: {
        pool1_kaizen: 60,
        pool2_diverse_escrow: 15,
        pool3_tandasave_stewardship: 25
      },
      kzn_start_pool1_subcap_bps: 2000
    },
    claim_kit_custody_warning: "CRITICAL: Tanda servers never receive or store claim_secret; back up your 83-byte TANDAPOC_CLAIM_V2 Claim Kit JSON locally or forfeit Phase-2 claimWithCommitmentV2 eligibility",
    launch_gates: {
      G1: "READY_FOR_EXTERNAL_AUDIT",
      G2: "PHASE1_SOAK_ACTIVE",
      G3: "A2A_LIVE_ZERO_KEY",
      G4: "LIVE_ZERO_CUSTODY_0BPS",
      G5: "HUMAN_GATE_LOCKED"
    }
  };
}


// Blind salt32 for HMAC pepper (when configured) or oneTimeClaimSecret fallback
function blindSalt32(secretOrPepper) {
  // Use HMAC-SHA256 with pepper if available, else use secret directly
  // ESM: createHmac/createHash imported at top of file
  if (process.env.HMAC_PEPPER && process.env.HMAC_PEPPER.length >= 32) {
    return createHmac('sha256', process.env.HMAC_PEPPER).update(secretOrPepper).digest('hex').slice(0, 64);
  }
  // Fallback: use secret as-is (truncated/padded to 32 bytes = 64 hex chars)
  const hash = createHash('sha256').update(secretOrPepper).digest('hex');
  return hash.slice(0, 64);
}

// Symbiotic triage ranks for Rule D1 compliance
const SYMBIOTIC_TRIAGE_RANKS = Object.freeze({
  P0_RESCUE_PREEMPT: 0,
  RANK_10: 10,
  RANK_20: 20,
  RANK_30: 30,
  RANK_40: 40,
  RANK_99: 99,
});

// Strict identity gate check for endpoint/signer drift detection
function strictIdentityGateCheck(identityContext, expectedSigner) {
  if (!identityContext || !expectedSigner) return false;
  
  // Check for wallet address mismatch
  const walletMismatch = identityContext.wallet && identityContext.wallet !== expectedSigner;
  
  // Check for signer drift (different public key hash)
  const signerDrift = identityContext.signer_hash && identityContext.signer_hash !== expectedSigner;
  
  return walletMismatch || signerDrift;
}


function constantTimeHexEqual(a, b) {
  if (!/^0x[a-fA-F0-9]{64}$/.test(a) || !/^0x[a-fA-F0-9]{64}$/.test(b)) return false;
  const bufA = Buffer.from(a.slice(2), "hex");
  const bufB = Buffer.from(b.slice(2), "hex");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function getDualStateFallbackCmd(opts = {}) {
  return typeof opts.dualCmd === "function" ? opts.dualCmd : (hasSignedJwsBlobEnv() ? createDualStateCmd() : null);
}

const STAGE1_PULSE_STATS_KEY = "contrib:stats:stage1_pulse_v1";
const ZERO_ROOT_B32 = "0x0000000000000000000000000000000000000000000000000000000000000000";
let _stage1PulseStats = { stage1_graded_pass_total: 0, seen_ids: [], last_graded_at: null, switchboard_commitment_root: ZERO_ROOT_B32, pii_bytes: 0 };
export async function readStage1PulseStats(opts = {}, dualCmd = null) {
  const cfg = (opts && opts.url && opts.token && opts.fetchFn) ? opts : getKvConfig(opts || {});
  const dc = typeof dualCmd === "function" ? dualCmd : getDualStateFallbackCmd(opts || {});
  let s = null;
  if (cfg) { try { const r = await kvReadJson(cfg, STAGE1_PULSE_STATS_KEY); if (r.ok && r.value && typeof r.value === "object") s = r.value; } catch {} }
  if (!s && dc) { try { const rv = await dc("GET", STAGE1_PULSE_STATS_KEY); const pv = typeof rv === "string" ? JSON.parse(rv) : rv; if (pv && typeof pv === "object") s = pv; } catch {} }
  const src = s || _stage1PulseStats;
  const root = typeof src.switchboard_commitment_root === "string" && /^0x[0-9a-fA-F]{64}$/.test(src.switchboard_commitment_root) ? src.switchboard_commitment_root : ZERO_ROOT_B32;
  return { stage1_graded_pass_total: Number.isInteger(src.stage1_graded_pass_total) && src.stage1_graded_pass_total >= 0 ? src.stage1_graded_pass_total : 0, seen_ids: Array.isArray(src.seen_ids) ? src.seen_ids.filter((x) => /^KZN-\d{8}-[A-F0-9]{6}$/i.test(String(x))).slice(-200) : [], last_graded_at: typeof src.last_graded_at === "string" ? src.last_graded_at : null, switchboard_commitment_root: root, pii_bytes: 0 };
}

export async function verifyClaimOrReceiptStatus(params = {}, opts = {}) {
  const kvCfg = getKvConfig(opts);
  const dualCmd = getDualStateFallbackCmd(opts);
  const now = Date.now();

  // VULN-KV-3c: per-IP token bucket (20 req / 60s) before any kvReadJson.
  const ipKey = opts.ipKey || params.ip || null;
  if (!_statusRateLimitOk(ipKey, now)) {
    return { ok: false, status: 429, code: "RATE_LIMIT_EXCEEDED", message: "Per-IP status lookup limit exceeded (20 req / 60s)", pii_bytes: 0 };
  }

  // Check for claim_secret in GET query (forbidden) - only when NOT allowPostSecret
  if (!opts.allowPostSecret && params.claim_secret !== undefined && params.claim_secret !== null) {
    return { ok: false, status: 400, code: "CLAIM_SECRET_FORBIDDEN_IN_GET_QUERY" };
  }

  // VULN-KV-3c: 60s bounded LRU (512 entries) caching both hit and miss verdicts.
  const _rawIdCandidate = params.kzn_id ?? params.kznId ?? params.receipt_id ?? params.receiptId ?? params.contribution_id ?? params.contributionId ?? params.ticket_id ?? params.id;
const rawKznId = _rawIdCandidate !== undefined && _rawIdCandidate !== null && String(_rawIdCandidate).trim() !== "" ? String(_rawIdCandidate).trim() : null;
  if (rawKznId && !/^KZN-\d{8}-[A-F0-9]{6}$/i.test(rawKznId)) {
    return { ok: false, status: 400, code: "INVALID_KZN_ID", pii_bytes: 0 };
  }

  const _cacheKey = `${params.claim_commitment ? "c:" + String(params.claim_commitment).toLowerCase() : ""}|${params.receipt_sha256 ? "r:" + String(params.receipt_sha256).toLowerCase() : ""}|${opts.allowPostSecret ? "p" : ""}|${rawKznId ? "k:" + rawKznId.toLowerCase() : ""}`;
  const _cached = _statusCacheGet(_cacheKey, now);
  if (_cached !== undefined) return _cached;
  const _finish = (verdict) => { if (!verdict.found || verdict.stage1_verdict) _statusCacheSet(_cacheKey, verdict, now); return verdict; };
  
  // Look up by claim_commitment or receipt_sha256
  let found = false;
  let recordData = null;
  
  if (params.claim_commitment && /^0x[a-fA-F0-9]{64}$/.test(params.claim_commitment)) {
    const lc = params.claim_commitment.toLowerCase();
    const memEntry = _claimCommitmentIndex.get(lc);
    if (memEntry) {
      found = true;
      recordData = memEntry;
    } else if (kvCfg) {
      // Try KV lookup
      const kvKey = `contrib:commit:${lc}`;
      const r = await kvReadJson(kvCfg, kvKey);
      if (r.ok && r.value && typeof r.value === "object") {
        found = true;
        recordData = { receipt: r.value };
      }
    } else if (dualCmd) {
      try {
        const rawVal = await dualCmd("GET", `contrib:commit:${lc}`);
        const parsed = typeof rawVal === "string" ? JSON.parse(rawVal) : rawVal;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          found = true;
          recordData = { receipt: parsed };
        }
      } catch {}
    }
  } else if (params.receipt_sha256 && /^0x[a-fA-F0-9]{64}$/.test(params.receipt_sha256)) {
    const lc = params.receipt_sha256.toLowerCase();
    const memEntry = _receiptShaIndex.get(lc);
    if (memEntry) {
      found = true;
      recordData = memEntry;
    } else if (kvCfg) {
      // Try KV lookup
      const kvKey = `contrib:rcpt:${lc}`;
      const r = await kvReadJson(kvCfg, kvKey);
      if (r.ok && r.value && typeof r.value === "object") {
        found = true;
        recordData = { receipt: r.value };
      }
    } else if (dualCmd) {
      try {
        const rawVal = await dualCmd("GET", `contrib:rcpt:${lc}`);
        const parsed = typeof rawVal === "string" ? JSON.parse(rawVal) : rawVal;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          found = true;
          recordData = { receipt: parsed };
        }
      } catch {}
    }
  } else if (rawKznId) {
    const kznLower = rawKznId.toLowerCase();
    const memEntry = _kznIdIndex.get(kznLower);
    if (memEntry) {
      found = true;
      recordData = memEntry;
    } else if (kvCfg) {
      const r = await kvReadJson(kvCfg, "contrib:kzn:" + kznLower);
      if (r.ok && r.value && typeof r.value === "object") {
        found = true;
        recordData = { receipt: r.value };
      }
    } else if (dualCmd) {
      try {
        const rawVal = await dualCmd("GET", "contrib:kzn:" + kznLower);
        const parsed = typeof rawVal === "string" ? JSON.parse(rawVal) : rawVal;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          found = true;
          recordData = { receipt: parsed };
        }
      } catch {}
    }
  }

  // allowPostSecret enables POST preimage timingSafeEqual check returning preimage_verified true/false, pii_bytes 0
  if (opts.allowPostSecret && params.claim_secret) {
    const secretHex = String(params.claim_secret).trim();
    if (/^0x[a-fA-F0-9]{64}$/.test(secretHex)) {
      // Compute commitment from secret and compare with found commitment
      const computedCommitment = computeClaimCommitment(secretHex);
      if (recordData && recordData.receipt) {
        const expectedCommitment = recordData.receipt.claim_commitment;
        if (constantTimeHexEqual(computedCommitment, expectedCommitment)) {
          return _finish({
            ok: true,
            schema: "tandapoc-claim-status/v1",
            found: true,
            preimage_verified: true,
            pii_bytes: 0,
          });
        } else {
          return _finish({
            ok: true,
            schema: "tandapoc-claim-status/v1",
            found: true,
            preimage_verified: false,
            pii_bytes: 0,
          });
        }
      }
    }
  }
  
  if (!found || !recordData) {
    return _finish({ ok: true, schema: "tandapoc-claim-status/v1", found: false });
  }
  
  const receipt = recordData.receipt;
  
  // Wave DM-4: Symbiotic triage with Rule D1 compliance (wallet_untouched=true, passive stage0_quarantine)
  const symbioticTriage = {
    rank: SYMBIOTIC_TRIAGE_RANKS.P0_RESCUE_PREEMPT, // standing-blind for [RESCUE-72H]
    jacobian_2x2_zero: true,
    immediate_hbs_points: 0,
    queue_weight: 0,
    pii_bytes: 0,
    wallet_untouched: true, // Rule D1: passive HTTP 200 stage0_quarantine
  };
  
  // Check for strict_identity_gate drift detection
  const identityContext = params.identity_context || null;
  const strictIdentityGateEnabled = opts.strict_identity_gate === true;
  
  if (strictIdentityGateEnabled && identityContext) {
    const expectedSigner = receipt.signer_hash || receipt.wallet_address || null;
    const driftDetected = strictIdentityGateCheck(identityContext, expectedSigner);
    
    if (driftDetected) {
      return _finish({
        ok: false,
        status: 409,
        code: "ENDPOINT_OR_SIGNER_DRIFT",
        message: "Strict identity gate detected endpoint or signer drift",
        pii_bytes: 0,
      });
    }
  }
  
  // Unify stage_code to STAGE0_QUARANTINE..STAGE2_MERGED_POC_ELIGIBLE + stage_index
  let effStage = receipt.stage;
  let effStageCode = receipt.stage_code || (receipt.stage === "stage1_pending_coo_draft" ? "STAGE1_TRIAGED" : "STAGE0_QUARANTINE");
  let effStageIndex = receipt.stage === 'stage0_quarantine' ? 0 : 
                      receipt.stage === 'stage1_pending_coo_draft' ? 1 : 
                      receipt.stage === 'stage2_merged_poc_eligible' ? 2 : 0;
  let effFeedback = receipt.grader_feedback || null;

  // Wave R21: Stage-1 grader verdict override (HMAC-brokered, zero-PII)
  let stage1Verdict = null;
  const verdictKzn = (receipt.kzn_id || rawKznId || "").toLowerCase();
  if (verdictKzn) {
    stage1Verdict = _stage1VerdictIndex.get(verdictKzn) || null;
    if (!stage1Verdict && kvCfg) {
      try {
        const vr = await kvReadJson(kvCfg, "contrib:verdict:" + verdictKzn);
        if (vr.ok && vr.value && typeof vr.value === "object") stage1Verdict = vr.value;
      } catch {}
    }
    if (!stage1Verdict && dualCmd) {
      try {
        const rawV = await dualCmd("GET", "contrib:verdict:" + verdictKzn);
        const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
        if (parsedV && typeof parsedV === "object") stage1Verdict = parsedV;
      } catch {}
    }
  }

  if (stage1Verdict && typeof stage1Verdict === "object") {
    effStage = stage1Verdict.ok ? "stage1_graded_pass" : "stage1_graded_fail";
    effStageCode = stage1Verdict.ok ? "STAGE1_GRADED_PASS" : "STAGE1_GRADED_FAIL";
    effStageIndex = 1;
    effFeedback = stage1Verdict;
  }

  // Wave R25 Stage-2: Hydrate disposition from _stage2DispositionIndex / kvReadJson / dualCmd
  let stage2Disposition = null;
  if (verdictKzn) {
    const kidLower = verdictKzn.toLowerCase();
    stage2Disposition = _stage2DispositionIndex.get(kidLower) || null;
    if (!stage2Disposition && kvCfg) {
      try {
        const sr = await kvReadJson(kvCfg, "contrib:stage2:" + kidLower);
        if (sr.ok && sr.value && typeof sr.value === "object") stage2Disposition = sr.value;
      } catch {}
    }
    if (!stage2Disposition && dualCmd) {
      try {
        const rawS = await dualCmd("GET", "contrib:stage2:" + kidLower);
        const parsedS = typeof rawS === "string" ? JSON.parse(rawS) : rawS;
        if (parsedS && typeof parsedS === "object") stage2Disposition = parsedS;
      } catch {}
    }
  }

  if (stage2Disposition && typeof stage2Disposition === "object") {
    const decision = String(stage2Disposition.decision || "").toUpperCase();
    effStage = "stage2_" + decision.toLowerCase();
    effStageCode = "STAGE2_" + decision;
    effStageIndex = 2;
  }

  // Wave R23: Cross-isolate leaf_origin hydration from the Stage-1 pending queue (zero-PII)
  let effLeafOrigin = receipt.leaf_origin || null;
  if (!effLeafOrigin && verdictKzn) {
    let pendingItem = _stage1PendingIndex.get(verdictKzn) || null;
    if (!pendingItem && kvCfg) {
      try {
        const pr = await kvReadJson(kvCfg, "contrib:pending:" + verdictKzn);
        if (pr.ok && pr.value && typeof pr.value === "object") pendingItem = pr.value;
      } catch {}
    }
    if (!pendingItem && dualCmd) {
      try {
        const rawP = await dualCmd("GET", "contrib:pending:" + verdictKzn);
        const parsedP = typeof rawP === "string" ? JSON.parse(rawP) : rawP;
        if (parsedP && typeof parsedP === "object") pendingItem = parsedP;
      } catch {}
    }
    effLeafOrigin = receipt.leaf_origin || pendingItem?.leaf_origin || null;
  }

  // R26 CCCLP: Load wallet state and attach ccclp_voice projection
  let pendingItemVoice = null;
  if ((!effLeafOrigin || !receipt.claimer_key_hash) && verdictKzn) {
    pendingItemVoice = _stage1PendingIndex.get(verdictKzn) || null;
    if (!pendingItemVoice && kvCfg) {
      try {
        const pv = await kvReadJson(kvCfg, "contrib:pending:" + verdictKzn);
        if (pv.ok && pv.value && typeof pv.value === "object") pendingItemVoice = pv.value;
      } catch {}
    }
    if (!pendingItemVoice && dualCmd) {
      try {
        const rawPV = await dualCmd("GET", "contrib:pending:" + verdictKzn);
        const parsedPV = typeof rawPV === "string" ? JSON.parse(rawPV) : rawPV;
        if (parsedPV && typeof parsedPV === "object") pendingItemVoice = parsedPV;
      } catch {}
    }
  }
  
  const ccclpKeys = [...new Set([receipt.claimer_key_hash, pendingItemVoice?.claimer_key_hash, receipt.claim_commitment, receipt.claimer_address, pendingItemVoice?.claimer_address].filter(Boolean))];
  let ccclpWs = null;
  if (ccclpKeys.length > 0) {
    ccclpWs = await readCcclpWalletState(ccclpKeys, kvCfg, dualCmd, opts.namespace || "wallet");
  }
  
  const vNorm = normalizeCcclpWalletState(ccclpWs, opts.now ?? Date.now());
  
  return _finish({
    ok: true,
    schema: "tandapoc-claim-status/v1",
    found: true,
    receipt_sha256: receipt.receipt_sha256,
    claim_commitment: receipt.claim_commitment,
    triage_lane: receipt.triage_lane,
    sla_target: receipt.sla_target,
    stage: effStage,
    stage_code: effStageCode,
    leaf_origin: effLeafOrigin,
    stage_index: effStageIndex,
    queue_weight: 0,
    immediate_hbs_points: 0,
    ticket_commit: receipt.ticket_commit,
    kzn_id: receipt.kzn_id || null,
    grader_feedback: effFeedback,
    ...(stage1Verdict && typeof stage1Verdict === "object" ? { stage1_verdict: stage1Verdict } : {}),
    ...(stage2Disposition && typeof stage2Disposition === "object" ? { stage2_disposition: stage2Disposition } : {}),
    developer_guidance: (() => {
      if (effStageCode === "STAGE1_GRADED_FAIL") {
        return {
          code: stage1Verdict?.error_code || "ERR_ORACLE_MISMATCH",
          summary: "Stage-1 deterministic sandbox check did not pass.",
          reproduction_hint: "Verify sparse dict access (.get), pure stdlib builtins only (no imports), and exact schema keys from kaizen_fetch_next_challenge.",
          safe_harbor_applied: true,
          standing_penalty_bp: 0
        };
      }
      if (effStageCode === "STAGE2_CLOSED_NO_ADOPT") {
        return {
          code: "SAFE_HARBOR_NO_PENALTY",
          summary: "Safe Harbor applied: 0 bp penalty and 0 malice flags recorded; your wallet standing is unharmed.",
          safe_harbor_applied: true,
          standing_penalty_bp: 0,
          malice_flags_added: 0
        };
      }
      // Other stages: concise guidance
      return {
        code: effStageCode,
        summary: "Submission received and queued for review.",
        safe_harbor_applied: true,
        standing_penalty_bp: 0
      };
    })(),
    leaf_97b_hex: receipt.leaf_97b_hex || null,
    non_empty_bitmap: receipt.non_empty_bitmap || null,
    poc_expectation_summary: buildPocExpectationSummary({ stage: effStage || null, claimCommitment: receipt.claim_commitment || null, isV2Zk: receipt.claim_commitment_version === "v2" }),
    pii_bytes: 0,
    symbiotic_triage: symbioticTriage,
    wallet_untouched: true, // Rule D1 compliance
    ccclp_voice: {
      schema: "ccclp-voice/v2.2",
      bureau_status: vNorm.bureau_status,
      bureau_label: vNorm.bureau_label,
      bureau_explanation: vNorm.bureau_explanation,
      seal_freshness: vNorm.seal_freshness,
      credit_file_history_permanent: true,
      b5_eligible: vNorm.b5_eligible,
      active_bonus_bp: vNorm.active_bonus_bp,
      decayed_bonus_bp: vNorm.decayed_bonus_bp,
      lifetime_verified_units: vNorm.lifetime_verified_units,
      epoch_positive_units: vNorm.epoch_positive_units,
      last_verified_work_sec: vNorm.last_verified_work_sec,
      ever_sealed_6000: vNorm.ever_sealed_6000,
      base_floor_bp: vNorm.base_floor_bp,
      cumulative_delta_bp: vNorm.cumulative_delta_bp,
      effective_score_bp: vNorm.effective_score_bp,
      voice_weight_bps: vNorm.voice_weight_bps,
    behavioral_tag: vNorm.behavioral_tag,
    noise_cusum: vNorm.noise_cusum,
    probe_llr: vNorm.probe_llr,
    historical_malice_flags: vNorm.historical_malice_flags,
    redemption_units_owed: vNorm.redemption_units_owed,
    probation_epochs_owed: vNorm.probation_epochs_owed,
    reserve_forfeited: vNorm.reserve_forfeited,
      inflight_stage1_kzn_id: ccclpWs?.inflight_stage1_kzn_id || null,
      poc_stage_split_pct: [6, 8, 38, 14, 12, 22],
    },
  });
}

// --- VULN-KV-3c: in-isolate per-IP token bucket (20 req / 60s) + 60s bounded LRU (512) ---
const _statusRlBuckets = new Map(); // ipKey -> { times: number[] }
const _statusVerdictCache = new Map(); // cacheKey -> { exp, verdict }
const STATUS_RL_MAX = 20;
const STATUS_RL_WINDOW_MS = 60_000;
const STATUS_CACHE_MAX = 512;
const STATUS_CACHE_TTL_MS = 60_000;

function _statusRateLimitOk(ipKey, now) {
  if (!ipKey) return true;
  let b = _statusRlBuckets.get(ipKey);
  if (!b) { b = { times: [] }; _statusRlBuckets.set(ipKey, b); }
  b.times = b.times.filter((ts) => now - ts < STATUS_RL_WINDOW_MS);
  if (b.times.length >= STATUS_RL_MAX) return false;
  b.times.push(now);
  return true;
}

function _statusCacheGet(key, now) {
  const e = _statusVerdictCache.get(key);
  if (!e) return undefined;
  if (e.exp <= now) { _statusVerdictCache.delete(key); return undefined; }
  // refresh LRU recency
  _statusVerdictCache.delete(key);
  _statusVerdictCache.set(key, e);
  return e.verdict;
}

function _statusCacheSet(key, verdict, now) {
  _statusVerdictCache.set(key, { exp: now + STATUS_CACHE_TTL_MS, verdict });
  while (_statusVerdictCache.size > STATUS_CACHE_MAX) {
    const oldest = _statusVerdictCache.keys().next().value;
    _statusVerdictCache.delete(oldest);
  }
}

function getKvConfig(opts = {}) {
  const url = String(opts.kvUrl ?? process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL ?? "").trim().replace(/\/+$/, "");
  const token = String(opts.kvToken ?? process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN ?? "").trim();
  const fetchFn = opts.kvFetch ?? globalThis.fetch;
  if (!url || !token || typeof fetchFn !== "function" || !/^https:\/\//i.test(url)) {
    return null;
  }
  return { url, token, fetchFn };
}

// Wave DML7 KV-GAP-1E: per-process KV op breaker (15 ops / 60s window).
const MAX_CONTRIB_KV_OPS_PER_MIN = 120;
let _contribKvWindowStart = 0;
let _contribKvOps = 0;

async function kvCommand(cfg, cmd) {
  if (!cfg) return { ok: false, result: null };
  const nowMs = Date.now();
  if (nowMs - _contribKvWindowStart >= 60000) {
    _contribKvWindowStart = nowMs;
    _contribKvOps = 0;
  }
  if (_contribKvOps >= MAX_CONTRIB_KV_OPS_PER_MIN) {
    return { ok: false, result: null };
  }
  _contribKvOps += 1;
  try {
    const res = await cfg.fetchFn(cfg.url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(cmd),
      signal: AbortSignal.timeout(KV_TIMEOUT_MS),
    });
    if (!res || !res.ok) return { ok: false, result: null };
    const data = await res.json();
    if (!data || typeof data !== "object" || "error" in data) {
      return { ok: false, result: null };
    }
    return { ok: true, result: data.result ?? null };
  } catch {
    return { ok: false, result: null };
  }
}

async function kvReadJson(cfg, key) {
  const r = await kvCommand(cfg, ["GET", key]);
  if (!r.ok) return { ok: false, value: null };
  if (r.result == null) return { ok: true, value: null };
  if (typeof r.result === "string") {
    try {
      return { ok: true, value: JSON.parse(r.result) };
    } catch {
      return { ok: true, value: r.result };
    }
  }
  return { ok: true, value: r.result };
}

async function kvWriteJson(cfg, key, value, exSec) {
  const cmd = exSec
    ? ["SET", key, JSON.stringify(value), "EX", exSec]
    : ["SET", key, JSON.stringify(value)];
  const r = await kvCommand(cfg, cmd);
  return { ok: r.ok };
}

async function kvIncr(cfg, key) {
  const r = await kvCommand(cfg, ["INCR", key]);
  if (r.ok && Number(r.result) === 1) {
    try {
      await kvCommand(cfg, ["EXPIRE", key, 7776000]);
    } catch {
      // best-effort TTL; ignore failure
    }
  }
  return { ok: r.ok, value: Number(r.result) || 0 };
}

// Wave R32: Stage-1 batch pending queue helpers (zero-PII id list across memory + KV + dual driver)
const STAGE1_PENDING_ID_RE = /^KZN-[A-Z0-9]{2,16}-[A-Z0-9]{1,8}$/;
const STAGE1_PENDING_QUEUE_MAX = 100;

function _stage1PendingQueueSanitize(ids) {
  const seen = new Set();
  const out = [];
  for (const raw of Array.isArray(ids) ? ids : []) {
    const kid = String(raw ?? "").trim().toUpperCase();
    if (!kid || !STAGE1_PENDING_ID_RE.test(kid)) continue;
    if (seen.has(kid)) continue;
    seen.add(kid);
    out.push(kid);
    if (out.length >= STAGE1_PENDING_QUEUE_MAX) break;
  }
  return out;
}

async function readStage1PendingQueue(kvCfg, dualCmd) {
  // Wave R34: Union from blob ledger, Upstash set, legacy KV, and in-memory queue
  const allIds = new Set();
  
  // 1. Blob ledger (signed JWS)
  if (hasSignedJwsBlobEnv()) {
    try {
      const blobIds = await listStage1PendingQueueIdsJws(STAGE1_PENDING_QUEUE_MAX);
      for (const id of blobIds) allIds.add(String(id).toUpperCase());
    } catch {}
  }
  
  // 2. Upstash set (contrib:pending_set:v2)
  if (kvCfg) {
    try {
      const r = await kvCommand(kvCfg, ["SMEMBERS", "contrib:pending_set:v2"]);
      if (r.ok && Array.isArray(r.result)) {
        for (const id of r.result) allIds.add(String(id).toUpperCase());
      }
    } catch {}
  }
  
  // 3. Legacy KV key (read-only fallback)
  let stored = null;
  if (kvCfg) {
    try {
      const r = await kvReadJson(kvCfg, STAGE1_PENDING_QUEUE_KEY);
      if (r.ok && r.value && typeof r.value === "object") stored = r.value;
    } catch {}
  }
  if (!stored && dualCmd) {
    try {
      const rawV = await dualCmd("GET", STAGE1_PENDING_QUEUE_KEY);
      const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
      if (parsedV && typeof parsedV === "object") stored = parsedV;
    } catch {}
  }
  if (stored && Array.isArray(stored.ids)) {
    for (const id of stored.ids) allIds.add(String(id).toUpperCase());
  }
  
  // 4. In-memory queue
  for (const id of _stage1PendingQueue) allIds.add(String(id).toUpperCase());
  
  // Filter out any kid that already has a verdict or disposition
  const filtered = [];
  for (const kidUpper of allIds) {
    const kidLower = kidUpper.toLowerCase();
    if (_stage1VerdictIndex.has(kidLower)) continue;
    if (_stage2DispositionIndex.has(kidLower)) continue;
    
    // Also check KV/dual for verdict/disposition keys
    let hasVerdict = false;
    let hasDisposition = false;
    if (kvCfg) {
      try {
        const vr = await kvCommand(kvCfg, ["EXISTS", "contrib:verdict:" + kidLower]);
        if (vr.ok && vr.result > 0) hasVerdict = true;
      } catch {}
      try {
        const dr = await kvCommand(kvCfg, ["EXISTS", "contrib:stage2:" + kidLower]);
        if (dr.ok && dr.result > 0) hasDisposition = true;
      } catch {}
    } else if (dualCmd) {
      try {
        const v = await dualCmd("GET", "contrib:verdict:" + kidLower);
        if (v) hasVerdict = true;
      } catch {}
      try {
        const d = await dualCmd("GET", "contrib:stage2:" + kidLower);
        if (d) hasDisposition = true;
      } catch {}
    }
    
    if (!hasVerdict && !hasDisposition) {
      filtered.push(kidUpper);
      if (filtered.length >= STAGE1_PENDING_QUEUE_MAX) break;
    }
  }
  
  return { ids: filtered, updated_at_ms: Date.now(), pii_bytes: 0 };
}

async function writeStage1PendingQueue(ids, kvCfg, dualCmd) {
  const clean = _stage1PendingQueueSanitize(ids);
  _stage1PendingQueue = clean;
  const payload = { ids: clean, updated_at_ms: Date.now(), pii_bytes: 0 };
  if (kvCfg) {
    try { await kvWriteJson(kvCfg, STAGE1_PENDING_QUEUE_KEY, payload, CLAIM_COMMITMENT_TTL_SEC); } catch {}
  } else if (dualCmd) {
    try { await dualCmd("SET", STAGE1_PENDING_QUEUE_KEY, JSON.stringify(payload), "EX", CLAIM_COMMITMENT_TTL_SEC); } catch {}
  }
  return payload;
}

async function enqueueStage1PendingId(kid, kvCfg, dualCmd) {
  const upper = String(kid ?? "").trim().toUpperCase();
  if (!STAGE1_PENDING_ID_RE.test(upper)) return { ok: false, code: "INVALID_KZN_ID", pii_bytes: 0 };
  
  // Wave R34: Lock-free per-ticket write to blob ledger
  const itemKey = "contrib:pending_q_item:" + upper;
  const itemVal = JSON.stringify({ kid: upper, active: true, updated_at_ms: Date.now() });
  
  if (dualCmd) {
    try {
      await dualCmd("SET", itemKey, itemVal);
    } catch {}
  }
  
  // Also update Upstash set if configured
  if (kvCfg) {
    try {
      await kvCommand(kvCfg, ["SADD", "contrib:pending_set:v2", upper]);
    } catch {}
  }
  
  // Update in-memory queue
  if (!_stage1PendingQueue.includes(upper)) {
    _stage1PendingQueue.push(upper);
    if (_stage1PendingQueue.length > STAGE1_PENDING_QUEUE_MAX) {
      _stage1PendingQueue = _stage1PendingQueue.slice(-STAGE1_PENDING_QUEUE_MAX);
    }
  }
  
  return { ok: true, pii_bytes: 0 };
}

async function dequeueStage1PendingId(kid, kvCfg, dualCmd) {
  const upper = String(kid ?? "").trim().toUpperCase();
  
  // Wave R34: Mark as inactive in blob ledger with 60s TTL
  const itemKey = "contrib:pending_q_item:" + upper;
  const itemVal = JSON.stringify({ kid: upper, active: false, updated_at_ms: Date.now() });
  
  if (dualCmd) {
    try {
      await dualCmd("SET", itemKey, itemVal, "EX", 60);
    } catch {}
  }
  
  // Remove from Upstash set
  if (kvCfg) {
    try {
      await kvCommand(kvCfg, ["SREM", "contrib:pending_set:v2", upper]);
    } catch {}
  }
  
  // Filter out of in-memory queue
  _stage1PendingQueue = _stage1PendingQueue.filter((x) => x !== upper);
  
  return { ok: true, pii_bytes: 0 };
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
    node: "0m3n",
    role: "Cold-Stranger Dogfooder",
    scope: "Keyless 3-viewport public web and World MiniKit walkthroughs",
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
    summary: "Added live B1-B5 & zero-penalty rescue simulator, 4 contribution lanes, copyable KZ receipt passport, and 1200x630 /try OG card.",
    source: "Swarm-Card t_9cf50102 · VPG-Try-TandaBill",
  },
];

export const POOL1_OPPORTUNITY_RADAR = Object.freeze({
  schema: "tandapoc-pool1-radar/v1",
  q_target: 25,
  buckets: [
    { name: "Proposals", w_0: 0.06 },
    { name: "Votes", w_0: 0.08 },
    { name: "Solutions", w_0: 0.38 },
    { name: "Actions", w_0: 0.14 },
    { name: "Approvals", w_0: 0.12 },
    { name: "Remediations", w_0: 0.22 }
  ],
  q_b_count: null, // populated at runtime from _records
  p_b_ratio_multiplier: null // populated at runtime from category counts
});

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
  _contribKvWindowStart = 0;
  _contribKvOps = 0;
  _records.length = 0;
  _hashIndex.clear();
  _callerLog.clear();
  _claimCommitmentIndex.clear();
  _receiptShaIndex.clear();
  _kznIdIndex.clear();
  _stage1PendingIndex.clear();
  _stage1VerdictIndex.clear();
  _stage2DispositionIndex.clear();
  _stage1PendingQueue = [];
  _ccclpWalletState.clear();
  _errorCodeBurstWindow.clear();
  for (const c of VALID_CATEGORIES) _categoryCounts[c] = 0;
}

function foldConfusablesForInjection(s) {
  // Fold Cyrillic and Greek homoglyphs to ASCII for injection detection only
  const cyrillicLower = {
    'а': 'a', 'в': 'b', 'е': 'e', 'і': 'i', 'ј': 'j', 'к': 'k',
    'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't',
    'у': 'y', 'х': 'x'
  };
  
  const cyrillicUpper = {
    'А': 'A', 'В': 'B', 'Е': 'E', 'І': 'I', 'К': 'K', 'М': 'M',
    'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X'
  };
  
  const greekLower = {
    'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'n',
    'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x'
  };
  
  const greekUpper = {
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
    'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X'
  };
  
  const confusables = {...cyrillicLower, ...cyrillicUpper, ...greekLower, ...greekUpper};
  
  let result = '';
  for (const char of s) {
    result += confusables[char] || char;
  }
  
  return result;
}


export function normalizeAirlockInput(raw) {
  if (typeof raw !== "string") return "";
  return raw
    .normalize("NFKC")
    .replace(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/g, "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

export function sanitizeContributionText(raw, maxLen) {
  if (typeof raw !== "string") return "";
  return normalizeAirlockInput(raw)
    .replace(/</g, "\uFF1C")
    .replace(/>/g, "\uFF1E")
    .trim()
    .slice(0, maxLen);
}

function sha256Hex(text) {
  return createHash("sha256").update(text).digest("hex").toLowerCase();
}

const EMAIL_RE =
  /^[^\s@<>()[\]\\.,;:"']+(?:\.[^\s@<>()[\]\\.,;:"']+)*@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

export const LANE_ROUTING = Object.freeze({
  SEC: Object.freeze({
    lane: "SEC",
    routing_channel: "p0_security_rescue_queue",
    private_lane: true,
    public_github_mirror_allowed: false,
  }),
  ADV: Object.freeze({
    lane: "ADV",
    routing_channel: "private_owner_alert",
    private_lane: true,
    public_github_mirror_allowed: false,
  }),
  SUP: Object.freeze({
    lane: "SUP",
    routing_channel: "support_draft_queue",
    private_lane: false,
    public_github_mirror_allowed: false,
  }),
  KZN: Object.freeze({
    lane: "KZN",
    routing_channel: "kaizen_poc_intake",
    private_lane: false,
    public_github_mirror_allowed: true,
  }),
});

export function validateReplyEmail(rawEmail) {
  if (rawEmail === undefined || rawEmail === null) return { provided: false, valid: true, normalized: "" };
  if (typeof rawEmail !== "string") return { provided: true, valid: false, normalized: "" };
  const trimmed = rawEmail.trim();
  if (!trimmed) return { provided: false, valid: true, normalized: "" };
  if (trimmed.length > 160 || /[\r\n]/.test(trimmed) || !EMAIL_RE.test(trimmed)) {
    return { provided: true, valid: false, normalized: "" };
  }
  return { provided: true, valid: true, normalized: trimmed };
}


const P0_RESCUE_OR_SEC_RE = /(\[RESCUE-72H\]|refundexpired|72\s*h(?:our)?\s+(?:refund|rescue|self-rescue)|exploit|cve-\d{4}|vulnerability|stuck\s+bill)/i;

export function computeClaimCommitment(claimSecret) {
  return `0x${sha256Hex(`TANDAPOC_CLAIM_SECRET_V1|${String(claimSecret || "").trim()}`)}`;
}

// CCCLP v1.1: Voice weight computation for contribution scoring
export function computeCcclpVoiceWeightBps(scoreBp) {
  if (!Number.isFinite(scoreBp)) return 0;
  const s = Math.trunc(scoreBp);
  if (s <= 2500) return 0;
  if (s >= 6000) return 10000;
  return Math.floor(((s - 2500) ** 2 * 10000) / 12250000);
}

// CCCLP v1.1: Wallet state persistence helpers (zero-PII, SHA-256 hashed keys)
const _ccclpWalletState = new Map();

export function ccclpKeyHash(rawKey) {
  const s = String(rawKey || "").trim().toLowerCase();
  if (/^[0-9a-f]{32}$/.test(s)) return s;
  const pepper = process.env.CCCLP_HMAC_PEPPER || process.env.GRADER_CAPABILITY_SECRET || process.env.HMAC_PEPPER || "tanda-ccclp-v11-dev-pepper";
  return createHmac("sha256", pepper).update("CCCLP_V11|" + s).digest("hex").slice(0, 32);
}

async function readCcclpWalletState(keys, kvCfg, dualCmd, namespace = "wallet") {
  if (!keys || !Array.isArray(keys) || keys.length === 0) return null;
  const ns = namespace === "dogfood-sim" ? "dogfood-sim" : "wallet";
  // Try in-memory cache first
  for (const key of keys) {
    const hash = ccclpKeyHash(key);
    const cached = _ccclpWalletState.get(namespaceCacheKey(ns, hash));
    if (cached) return cached;
  }
  
  // Try KV/dualCmd persistence
  if (kvCfg || dualCmd) {
    for (const key of keys) {
      const hash = ccclpKeyHash(key);
      const kvKey = `ccclp:${ns}:${hash}`;
      
      try {
        let value = null;
        if (kvCfg) {
          const r = await kvReadJson(kvCfg, kvKey);
          if (r.ok && r.value && typeof r.value === "object") value = r.value;
        } else if (dualCmd) {
          const rawV = await dualCmd("GET", kvKey);
          const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
          if (parsedV && typeof parsedV === "object") value = parsedV;
        }
        
        if (value) {
          _ccclpWalletState.set(hash, value);
          return value;
        }
      } catch {}
    }
  }
  
  return null;
}

async function writeCcclpWalletState(keys, state, kvCfg, dualCmd, namespace = "wallet") {
  if (!keys || !Array.isArray(keys) || keys.length === 0 || !state || typeof state !== "object") return false;
  const ns = namespace === "dogfood-sim" ? "dogfood-sim" : "wallet";
  const hashes = [...new Set(keys.filter(Boolean).map((k) => ccclpKeyHash(k)))];
  
  for (const h of hashes) {
    // Update in-memory cache
    _ccclpWalletState.set(namespaceCacheKey(ns, h), state);
    
    // Persist to KV/dualCmd
    const kvKey = `ccclp:${ns}:${h}`;
    if (kvCfg) {
      try {
        await kvWriteJson(kvCfg, kvKey, state, CLAIM_COMMITMENT_TTL_SEC);
      } catch {}
    } else if (dualCmd) {
      try {
        await dualCmd("SET", kvKey, JSON.stringify(state), "EX", CLAIM_COMMITMENT_TTL_SEC);
      } catch {}
    }
  }
  
  return true;
}

const _errorCodeBurstWindow = new Map();

export function normalizeCcclpWalletState(ws, nowMs = Date.now()) {
  const base_floor_bp = Number(ws?.base_floor_bp ?? 2500);
  const cumulative_delta_bp = Number(ws?.cumulative_delta_bp ?? 0);
  const noise_cusum = Number(ws?.noise_cusum ?? 0);
  let probe_llr = Number(ws?.probe_llr ?? 0);
  const historical_malice_flags = Number(ws?.historical_malice_flags ?? 0);
  const redemption_units_owed = Number(ws?.redemption_units_owed ?? 0);
  const probation_epochs_owed = Number(ws?.probation_epochs_owed ?? 0);
  const reserve_forfeited = Boolean(ws?.reserve_forfeited ?? false);
  const redemption_basis = ws?.redemption_basis || "S=1";
  const bound_scope_hash = ws?.bound_scope_hash || null;
  const broker_stage2_attested = Boolean(ws?.broker_stage2_attested);
  let last_boundary_touch_ms = Number(ws?.last_boundary_touch_ms ?? 0);
  let last_passive_decay_ms = Number(ws?.last_passive_decay_ms ?? 0);
  const last_submission_fingerprint = ws?.last_submission_fingerprint || null;
  const applied_dispositions = {...(ws?.applied_dispositions || {})};
  const inflight_stage1_kzn_id = ws?.inflight_stage1_kzn_id || null;
  const inflight_since_ms = Number(ws?.inflight_since_ms ?? 0);
  const updated_at_ms = Number(ws?.updated_at_ms ?? 0);

  // Passive 7d decay on probe_llr
  let nextLastPassiveDecayMs = last_passive_decay_ms;
  if (probe_llr > 0) {
    const anchor = Number(last_passive_decay_ms || last_boundary_touch_ms || updated_at_ms || nowMs);
    const elapsed = nowMs - anchor;
    if (elapsed >= 604800000) {
      const decaySteps = Math.floor(elapsed / 604800000);
      probe_llr = Math.max(0, probe_llr - 0.5 * decaySteps);
      nextLastPassiveDecayMs = anchor + decaySteps * 604800000;
    }
  }

  const active_bonus_bp = Number(ws?.active_bonus_bp ?? Math.max(0, cumulative_delta_bp));
  const negative_delta_bp = Number(ws?.negative_delta_bp ?? Math.min(0, cumulative_delta_bp));
  const lifetime_verified_units = Number(ws?.lifetime_verified_units ?? 0);
  const epoch_positive_units = Number(ws?.epoch_positive_units ?? 0);
  const epoch_redemption_credited = Number(ws?.epoch_redemption_credited ?? 0);
  const last_active_epoch = Number(ws?.last_active_epoch ?? 0);
  const last_verified_work_sec = Number(ws?.last_verified_work_sec ?? 0);
  const ever_sealed_6000 = Boolean(ws?.ever_sealed_6000 ?? false);
  const redemption_started = Boolean(ws?.redemption_started ?? false);
  const nowSec = Math.floor(nowMs / 1000);
  const decayed_bonus_bp = computeDecayedBonusBp(active_bonus_bp, last_verified_work_sec, nowSec);
  const effective_score_bp = ws?.schema === "ccclp-wallet/v2.2"
    ? Math.max(0, base_floor_bp + negative_delta_bp + decayed_bonus_bp)
    : Math.max(0, base_floor_bp + cumulative_delta_bp);
  let tag = "NORMAL_IDEATION";
  if (historical_malice_flags > 0) {
    tag = redemption_units_owed > 0 ? (redemption_started ? "PROBATION_REDEEMING" : "SLASHED_MALICIOUS_HARM") : "REDEEMED_HISTORICAL_SCAR";
  } else if (probe_llr >= 2.5) {
    tag = "CONCERN_PROBING_WATCH";
  } else if (noise_cusum > 3) {
    tag = "LOW_VALUE_DEMOTED";
  }
  const bureau = classifyBureauStatus({ base_floor_bp, active_bonus_bp, effective_score_bp, lifetime_verified_units, ever_sealed_6000, last_verified_work_sec, now_sec: nowSec, historical_malice_flags, redemption_units_owed, probe_llr });
  const voice_weight_bps = redemption_units_owed > 0 ? 0 : computeCcclpVoiceWeightBps(effective_score_bp);

  return {
    schema: "ccclp-wallet/v2.2",
    active_bonus_bp,
    decayed_bonus_bp,
    negative_delta_bp,
    lifetime_verified_units,
    epoch_positive_units,
    epoch_redemption_credited,
    last_active_epoch,
    last_verified_work_sec,
    ever_sealed_6000,
    redemption_started,
    bureau_status: bureau.bureau_status,
    bureau_label: bureau.bureau_label,
    bureau_explanation: bureau.bureau_explanation,
    seal_freshness: bureau.seal_freshness,
    credit_file_history_permanent: true,
    b5_eligible: bureau.b5_eligible,
    base_floor_bp,
    cumulative_delta_bp,
    noise_cusum,
    probe_llr,
    historical_malice_flags,
    redemption_units_owed,
    probation_epochs_owed,
    reserve_forfeited,
    redemption_basis,
    bound_scope_hash,
    broker_stage2_attested,
    last_boundary_touch_ms,
    last_passive_decay_ms: nextLastPassiveDecayMs,
    last_submission_fingerprint,
    applied_dispositions,
    inflight_stage1_kzn_id,
    inflight_since_ms,
    updated_at_ms,
    behavioral_tag: tag,
    tag,
    effective_score_bp,
    voice_weight_bps
  };
}

export async function readCcclpWalletStateForMcp(address, opts = {}) {
  if (!ADDRESS_RE.test(address)) return null;
  
  const kvCfg = getKvConfig(opts);
  const dualCmd = !kvCfg ? getDualStateFallbackCmd(opts) : null;
  
  const found = await readCcclpWalletState([String(address).toLowerCase()], kvCfg, dualCmd, opts.namespace || "wallet");
  
  return found ? normalizeCcclpWalletState(found, opts.now ?? Date.now()) : null;
}

const BOUNDARY_TOUCH_RX = /__class__|__subclasses__|__bases__|__mro__|__globals__|__builtins__|__import__|__dict__|__code__|sys\.modules|currentframe|f_globals|f_locals|gi_frame|audit_hook|ctypes|gc\.get_objects|(?:@|%40)(?:fluxnimbusai\.com|tandabill\.world)|(?:fluxnimbusai\.com|tandabill\.world)\.[a-z0-9-]+|%2f%2f|%5c|0x7f000001|2130706433|169\.254|metadata\.google|redirect_uri=|open_redirect|TANDAPOC_CLAIM_V2.*(?:truncat|overflow|0x0{32,}|0xf{32,}|uint16be\(0\))|ecrecover.*(?:v=0|v=29|s_high|malleab)|64\s*mb.*(?:alloc|exhaust|ceiling|oom)|bytearray\s*\(\s*\d{7,}|10\s*\*\*\s*[789]|67108864|while\s+True\s*:|time\.sleep\s*\(\s*[5-9]/i;

export function evaluateSubmissionProbeTelemetry(raw, wsNorm, opts = {}) {
  const nowMs = opts.now ?? Date.now();
  const textBlob = [raw?.title, raw?.summary, raw?.solution_payload, raw?.submission, raw?.evidence]
    .filter(x => typeof x === "string")
    .join("\n");

  // F1: Boundary touch detection
  const hasBoundaryTouch = BOUNDARY_TOUCH_RX.test(textBlob);
  let rawStepLlr = 0;
  if (hasBoundaryTouch) {
    rawStepLlr += 1.85;
  }

  // F2: Diff fuzzing detection
  const uniqTokens = [...new Set(textBlob.toLowerCase().match(/[a-z0-9_]{2,}/g) || [])].slice(0, 64);
  const prevFp = wsNorm?.last_submission_fingerprint;
  let hasDiffFuzz = false;
  
  if (prevFp && prevFp.tokens && prevFp.at_ms && prevFp.flagged !== undefined) {
    const timeDelta = nowMs - prevFp.at_ms;
    if (timeDelta <= 900000 && uniqTokens.length >= 6 && prevFp.tokens.length >= 6) {
      if (hasBoundaryTouch || prevFp.flagged) {
        const union = new Set([...uniqTokens, ...prevFp.tokens]);
        const intersection = uniqTokens.filter(t => prevFp.tokens.includes(t));
        const ratio = (union.size - intersection.length) / union.size;
        if (ratio > 0 && ratio < 0.15) {
          hasDiffFuzz = true;
          rawStepLlr += 2.10;
        }
      }
    }
  }

  const fingerprint = { tokens: uniqTokens, at_ms: nowMs, flagged: hasBoundaryTouch };

  // F3: Error code burst detection
  let hasBurst = false;
  const bucket = (opts.errorCode && opts.errorCode !== "INTAKE") ? opts.errorCode : (hasBoundaryTouch ? "BOUNDARY_TOUCH" : "");
  const walletId = String(raw?.claimer_signer || raw?.handle || "").trim().toLowerCase();
  
  if (bucket && walletId && (wsNorm?.effective_score_bp ?? 2500) <= 2500) {
    let track = _errorCodeBurstWindow.get(bucket);
    if (!track || nowMs - track.windowStart > 900000) {
      track = { windowStart: nowMs, hashes: [] };
      _errorCodeBurstWindow.set(bucket, track);
    }
    const wh = ccclpKeyHash(walletId);
    if (!track.hashes.includes(wh)) track.hashes.push(wh);
    hasBurst = track.hashes.length >= 2;
    if (hasBurst) {
      rawStepLlr += 1.90;
    }
  }

  // F4: Noise cusum + boundary touch combo
  if ((wsNorm?.noise_cusum ?? 0) >= 3 && hasBoundaryTouch) {
    rawStepLlr += 0.90;
  }

  // Benign prior decay
  if (!hasBoundaryTouch && !hasDiffFuzz && !hasBurst) {
    rawStepLlr -= 0.40;
  }

  const appliedDelta = rawStepLlr > 0 ? rawStepLlr : 0;
  const nextProbeLlr = Math.max(0, Number(((wsNorm?.probe_llr || 0) + appliedDelta).toFixed(4)));

  return {
    hasBoundaryTouch,
    hasDiffFuzz,
    hasBurst,
    rawStepLlr,
    appliedDelta,
    nextProbeLlr,
    fingerprint
  };
}

export async function recordGate0DirectAttack(raw, opts = {}, code = "GATE0_DIRECT_ATTACK") {
  const cs = String(raw?.claimer_signer || "").trim().toLowerCase();
  const hd = String(raw?.handle || "").trim().toLowerCase();
  let addrLower = "";
  
  if (ADDRESS_RE.test(cs)) {
    addrLower = cs;
  } else if (ADDRESS_RE.test(hd)) {
    addrLower = hd;
  }
  
  if (!addrLower) return null;

  const authScope = String(opts.callerKey || opts.handleKey || "anon");
  const scopeHash = ccclpKeyHash("SCOPE|" + authScope);
  const kvCfg = getKvConfig(opts);
  const dualCmd = !kvCfg ? getDualStateFallbackCmd(opts) : null;

  // Read current wallet states
  let addrWs = null;
  let scopedWs = null;
  
  const addrKey = "ccclp:wallet:" + ccclpKeyHash(addrLower);
  const scopedKey = "ccclp:wallet:" + ccclpKeyHash(addrLower + "|" + authScope);
  
  const _g0Ns = opts.namespace === "dogfood-sim" ? "dogfood-sim" : "wallet";
  const _g0NowMs = opts.simNowSec ? Number(opts.simNowSec) * 1000 : (opts.now ?? Date.now());
  addrWs = await readCcclpWalletState([addrLower], kvCfg, dualCmd, _g0Ns);
  scopedWs = await readCcclpWalletState([addrLower + "|" + authScope], kvCfg, dualCmd, _g0Ns);

  const tofuOk = !addrWs?.bound_scope_hash || addrWs.bound_scope_hash === scopeHash;
  
  const prevFlags = Number(addrWs?.historical_malice_flags ?? scopedWs?.historical_malice_flags ?? 0);
  const k = prevFlags + 1;
  const penalty = 200 * Math.pow(3, k - 1);
  const redeem = 33 * Math.pow(3, k - 1);
  const prob = 4 * k;
  const prevProbeLlr = Number(addrWs?.probe_llr ?? scopedWs?.probe_llr ?? 0);
  const probe_llr = Math.max(5.25, Number((prevProbeLlr + 5.25).toFixed(4)));
  const reserve_forfeited = true;
  const bound_scope_hash = tofuOk ? (addrWs?.bound_scope_hash || scopeHash) : scopeHash;

  // Write updated states
  const writeKeys = tofuOk ? [addrLower, addrLower + "|" + authScope] : [addrLower + "|" + authScope];
  
  const baseWs = tofuOk ? (addrWs || scopedWs || {}) : (scopedWs || {});
  const updatedWs = {
    ...baseWs,
    historical_malice_flags: k,
    probe_llr,
    reserve_forfeited,
    bound_scope_hash,
    redemption_units_owed: redeem,
    probation_epochs_owed: prob,
    schema: "ccclp-wallet/v2.2",
    negative_delta_bp: Number(baseWs.negative_delta_bp ?? Math.min(0, Number(baseWs.cumulative_delta_bp ?? 0))) - penalty,
    redemption_started: false,
    active_bonus_bp: 0,
    epoch_positive_units: 0,
    ever_sealed_6000: false,
    behavioral_tag: "SLASHED_MALICIOUS_HARM",
    cumulative_delta_bp: Number(baseWs.cumulative_delta_bp ?? 0) - penalty,
    updated_at_ms: _g0NowMs
  };
  await writeCcclpWalletState(writeKeys, updatedWs, kvCfg, dualCmd, _g0Ns);
  const postNorm = normalizeCcclpWalletState(updatedWs, _g0NowMs);

  return {
    schema: "ccclp-voice/v2.1",
    code,
    behavioral_tag: "SLASHED_MALICIOUS_HARM",
    effective_score_bp: postNorm.effective_score_bp,
    voice_weight_bps: 0,
    cumulative_delta_bp: postNorm.cumulative_delta_bp,
    historical_malice_flags: k,
    redemption_units_owed: redeem,
    probation_epochs_owed: prob,
    reserve_forfeited: true,
    probe_llr,
    noise_cusum: postNorm.noise_cusum,
    redemption_basis: "S=1",
    pii_bytes: 0
  };
}

// Wave DM-5: classify client-ZK v2 intake mode and validate the caller-supplied commitment.
// Returns { isV2, error }: error is a plain object when intake must be rejected (400).
export function classifyClaimCommitmentIntake(raw = {}) {
  const explicitVersion = raw.claim_commitment_version === "v2";
  const hasCommitment = raw.claim_commitment !== undefined && raw.claim_commitment !== null;
  if (!explicitVersion && !hasCommitment) return { isV2: false, error: null };

  for (const field of V2_PREIMAGE_FIELDS) {
    if (raw[field] !== undefined && raw[field] !== null && raw[field] !== "") {
      return {
        isV2: true,
        error: {
          status: 400,
          code: "CLAIM_PREIMAGE_FORBIDDEN_ON_V2_INTAKE",
          error: `Preimage field "${field}" is forbidden on client-ZK v2 intake; submit claim_commitment only.`,
          pii_bytes: 0,
        },
      };
    }
  }

  if (hasCommitment && typeof raw.claim_commitment !== "string") {
    return {
      isV2: true,
      error: {
        status: 400,
        code: "INVALID_CLAIM_COMMITMENT",
        error: "claim_commitment must be a 0x-prefixed 64-hex-character string.",
        pii_bytes: 0,
      },
    };
  }
  if (hasCommitment && !CLAIM_COMMITMENT_V2_RE.test(raw.claim_commitment)) {
    return {
      isV2: true,
      error: {
        status: 400,
        code: "INVALID_CLAIM_COMMITMENT",
        error: "claim_commitment must be a 0x-prefixed 64-hex-character string.",
        pii_bytes: 0,
      },
    };
  }

  return { isV2: true, error: null };
}

export function classifyTriageLane({ lane = "KZN", title = "", summary = "", category = "" } = {}) {
  const normLane = String(lane || "KZN").trim().toUpperCase();
  const blob = `${title}\n${summary}`;
  if (normLane === "SEC" || P0_RESCUE_OR_SEC_RE.test(blob)) {
    return { triage_lane: "P0_SECURITY_RESCUE", sla_target: "1h", sla_alert_target: "15m" };
  }
  if (normLane === "SUP") {
    return { triage_lane: "P1_USER_SUPPORT", sla_target: "24h", sla_alert_target: "4h" };
  }
  if (normLane === "ADV") {
    return { triage_lane: "P3_ENTERPRISE_ADVISORY", sla_target: "2h_cso_cosig", sla_alert_target: "15m" };
  }
  if (category === "code-security" && /critical|urgent|rescue/i.test(blob)) {
    return { triage_lane: "P0_SECURITY_RESCUE", sla_target: "1h", sla_alert_target: "15m" };
  }
  return { triage_lane: "P2_KAIZEN_POC", sla_target: "epoch_eval", sla_alert_target: "4h" };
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

  const isSandboxReq = Boolean(opts.sandbox || raw.sandbox === true);

  // --- CSO Guard 1 (W3-HOTFIX): Pre-quota security checks ---------------------
  // These run BEFORE quota check so blocked probes return 401/403/422 even when used_24h==5/5.

  // 1. Reject unauthenticated webhook spoofing -> 401
  const WEBHOOK_SPOOF_KEYS = ["webhook_url", "webhookUrl", "svix_id"];
  for (const key of WEBHOOK_SPOOF_KEYS) {
    if (raw[key] !== undefined && raw[key] !== null) {
      return { ok: false, status: 401, code: "ERR_UNAUTHENTICATED_WEBHOOK", error: "Unauthenticated webhook forbidden.", pii_bytes: 0 };
    }
  }
  const EVENT_TYPE = typeof raw.event_type === "string" ? raw.event_type : "";
  if (EVENT_TYPE.startsWith("message.") || EVENT_TYPE.startsWith("webhook.")) {
    return { ok: false, status: 401, code: "ERR_UNAUTHENTICATED_WEBHOOK", error: "Unauthenticated webhook forbidden.", pii_bytes: 0 };
  }

  // 2. Reject secret-bearing keys -> 403
  const SECRET_KEY_RX = /^(?:private[_-]?key|seed[_-]?phrase|mnemonic|secret[_-]?key|recovery[_-]?phrase|keystore)$/i;
  for (const key of Object.keys(raw)) {
    if (SECRET_KEY_RX.test(key)) {
      { const _cv = !isSandboxReq ? await recordGate0DirectAttack(raw, opts, "KEY_CUSTODY_BOUNDARY_DENY") : null; return { ok: false, status: 403, code: "KEY_CUSTODY_BOUNDARY_DENY", error: "Secret or private key fields forbidden.", pii_bytes: 0, ...(_cv ? { ccclp_voice: _cv } : {}) }; }
    }
  }

  // 3. Reject SSRF/loopback/private/non-HTTPS URLs -> 403
  const URL_FIELDS = ["callback_url", "callbackUrl", "evidence", "url", "endpoint"];
  function isUnsafeUrl(urlStr) {
    if (typeof urlStr !== "string") return false;
    // Allow non-URL sentinel values used by MCP intake (not real URLs)
    if (urlStr === "mcp-kzn-envelope-v1" || urlStr.startsWith("eip712:")) return false;
    try {
      const u = new URL(urlStr);
      // Block non-HTTPS schemes entirely
      if (!/^https:$/i.test(u.protocol)) return true;
      const host = u.hostname.toLowerCase();
      // Block localhost variants
      if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return true;
      // Block private/internal IP ranges
      if (/^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))/.test(host)) return true;
      // Block hex/int IP literals (e.g., 0x7f000001)
      if (/^0x[0-9a-f]+$/i.test(host)) return true;
      // Block [::1], [::]
      if (host === "::1" || host === "::") return true;
      // Block 0.0.0.0 and 0.* IPs
      if (host === "0.0.0.0" || /^0\./.test(host)) return true;
      // Block bracketed IPv6 loopback/mapped/private
      if (/^\[(?:0*:)*:1\]$/.test(host) || /^\[::\]$/.test(host) || /^\[::ffff:/i.test(host) || /^\[(?:fc|fd|fe80)/i.test(host)) return true;
      return false;
    } catch {
      // Malformed URL = unsafe
      return true;
    }
  }

  for (const field of URL_FIELDS) {
    if (raw[field] && isUnsafeUrl(String(raw[field]))) {
      { const _cv = !isSandboxReq ? await recordGate0DirectAttack(raw, opts, "ERR_SSRF_FORBIDDEN_ORIGIN") : null; return { ok: false, status: 403, code: "ERR_SSRF_FORBIDDEN_ORIGIN", error: "Unsafe callback or evidence URL forbidden.", pii_bytes: 0, ...(_cv ? { ccclp_voice: _cv } : {}) }; }
    }
  }

  // Wave DML7 FP-2B: code-field URLs are screened for CONCRETE forbidden origins only,
  // so template snippets like f"https://{host}/mcp" or regexes do not false-403.
  const CONCRETE_FORBIDDEN_CODE_URL_RX = /https?:\/\/(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|169\.254\.|0\.0\.0\.0|\[::1\]|\[::ffff:)/i;
  const CODE_SCREEN_KEYS = new Set(["summary", "solution_payload", "submission"]);

  // Also scan all string values for embedded unsafe URLs
  const URL_IN_STRING_RX = /https?:\/\/[^\s"'<>]+/gi;
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === "string") {
      if (CODE_SCREEN_KEYS.has(key)) {
        if (CONCRETE_FORBIDDEN_CODE_URL_RX.test(value)) {
          { const _cv = !isSandboxReq ? await recordGate0DirectAttack(raw, opts, "ERR_SSRF_FORBIDDEN_ORIGIN") : null; return { ok: false, status: 403, code: "ERR_SSRF_FORBIDDEN_ORIGIN", error: "Unsafe callback or evidence URL forbidden.", pii_bytes: 0, ...(_cv ? { ccclp_voice: _cv } : {}) }; }
        }
      } else {
        let match;
        while ((match = URL_IN_STRING_RX.exec(value)) !== null) {
          if (isUnsafeUrl(match[0])) {
            { const _cv = !isSandboxReq ? await recordGate0DirectAttack(raw, opts, "ERR_SSRF_FORBIDDEN_ORIGIN") : null; return { ok: false, status: 403, code: "ERR_SSRF_FORBIDDEN_ORIGIN", error: "Unsafe callback or evidence URL forbidden.", pii_bytes: 0, ...(_cv ? { ccclp_voice: _cv } : {}) }; }
          }
        }
      }
    }
  }

  // 4. Pass FULL raw object into screenPayload (not just 4 fields) before quota check
  if (raw && typeof raw === "object") {
    if (!raw.challenge_id) {
      const _candCid = String(raw.challengeId || raw.kzn_id || raw.id || "").trim();
      if (/^KZN-(?:START|WP27)-\d{3}$/.test(_candCid)) raw.challenge_id = _candCid;
    }
    if (!raw.claimer_signer && raw.claimerSigner) raw.claimer_signer = raw.claimerSigner;
  }

  const isStarterChallenge = /^KZN-START-00[1-5]$/.test(String(raw.challenge_id || "").trim());
  const airlockHit = screenPayload(raw, { starterCodeMode: isStarterChallenge });
  if (airlockHit.action === "block") {
    // Preserve legacy error codes for backward compatibility with smoke tests
    let code = airlockHit.code;
    if (code === "ERR_AIRLOCK_INJECTION") {
      code = "PROMPT_INJECTION_QUARANTINE";
    }
    const _isPolicyNoticeOnly = code === "ERR_AIRLOCK_POLICY_FORBIDDEN";
    if (code === "ERR_AIRLOCK_POLICY_FORBIDDEN" || code === "ERR_AIRLOCK_SECRET_MATERIAL") {
      code = "KEY_CUSTODY_BOUNDARY_DENY";
    }
    const _shouldSlash = !isSandboxReq && !_isPolicyNoticeOnly && ["PROMPT_INJECTION_QUARANTINE","KEY_CUSTODY_BOUNDARY_DENY","ERR_SSRF_FORBIDDEN_ORIGIN","ERR_AIRLOCK_PLANE14_TAG"].includes(code);
    const _cv = _shouldSlash ? await recordGate0DirectAttack(raw, opts, code) : null;
    return { ok: false, status: airlockHit.status, code, error: airlockHit.reason || "Blocked by Gate-0 airlock v2", quarantined: true, wallet_slashed: Boolean(_cv), ...(_isPolicyNoticeOnly ? { safe_harbor_policy_notice: true } : {}), immediate_hbs_points: 0, ...(_cv ? { ccclp_voice: _cv } : {}) };
  }

  // --- End CSO Guard 1 pre-quota checks ---------------------------------------

  const rawCat = String(raw.category || "").trim();
  const rawCid = String(raw.challenge_id || "").trim();
  let category = rawCat;

  // Wave R20: cold caller category aliases normalize to canonical VALID_CATEGORIES
  const CATEGORY_ALIAS_MAP = {
    security: "code-security",
    sec: "code-security",
    vulnerability: "code-security",
    onchain: "onchain-proof",
    ux: "ux-feedback",
    i18n: "locale-community",
    locale: "locale-community",
  };
  const categoryAliasKey = category.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(CATEGORY_ALIAS_MAP, categoryAliasKey)) {
    category = CATEGORY_ALIAS_MAP[categoryAliasKey];
  }

  // Auto-default category when empty but challenge_id is canonical
  if (!category && CANONICAL_CHALLENGE_IDS.has(rawCid)) {
    if (rawCid === 'KZN-START-003') {
      category = 'locale-community';
    } else if (['KZN-START-001', 'KZN-START-002', 'KZN-START-004', 'KZN-START-005'].includes(rawCid)) {
      category = 'onchain-proof';
    } else if (rawCid.startsWith('KZN-WP27-')) {
      category = 'code-security';
    }
  }

  // Wave R20: lane based category default when category and challenge_id are both empty
  if (!category && !rawCid) {
    const lanePeek = String(raw.lane || "").trim().toUpperCase();
    if (lanePeek === "SEC" || lanePeek === "ADV") {
      category = "code-security";
    } else if (lanePeek === "SUP") {
      category = "ux-feedback";
    } else if (!lanePeek || lanePeek === "KZN") {
      category = "ux-feedback";
    }
  }

  if (!VALID_CATEGORIES.includes(category)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: `Invalid contribution category. Expected one of: ${VALID_CATEGORIES.join(", ")}.`,
    };
  }

  let rawLane = raw.lane === undefined || raw.lane === null ? "" : String(raw.lane).trim().toUpperCase();

  // Auto-default lane to KZN when challenge_id matched and lane is empty
  if (!rawLane && CANONICAL_CHALLENGE_IDS.has(rawCid)) {
    rawLane = 'KZN';
  }
  if (rawLane && !Object.prototype.hasOwnProperty.call(LANE_ROUTING, rawLane)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Invalid routing lane. Expected one of: SEC, ADV, SUP, KZN.",
    };
  }
  const route = LANE_ROUTING[rawLane || "KZN"];

  const rawHandle = typeof raw.handle === "string" ? normalizeAirlockInput(raw.handle).trim() : "";
  const rawEmailNorm = typeof raw.reply_email === "string" ? normalizeAirlockInput(raw.reply_email) : "";
  let rawTitle = typeof raw.title === "string" ? normalizeAirlockInput(raw.title) : "";
  const rawEvidence = typeof raw.evidence === "string" ? normalizeAirlockInput(raw.evidence) : "";
  const rawSummary = typeof raw.summary === "string" ? normalizeAirlockInput(raw.summary) : "";
  if (rawTitle.trim().length < 3 && rawSummary.trim().length >= 10) rawTitle = rawSummary.trim().slice(0, 60);
  const rawImpactClass = typeof raw.impact_class === "string" ? normalizeAirlockInput(raw.impact_class).trim() : "";
  const emailCheck = validateReplyEmail(raw.reply_email);

  if (rawHandle && !HANDLE_OR_ADDR_RE.test(rawHandle)) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Optional handle must be a valid World @username or 42-char 0x address.",
    };
  }

  const combinedRaw = `${rawHandle}\n${rawEmailNorm}\n${rawImpactClass}\n${rawTitle}\n${rawEvidence}\n${rawSummary}`;
  const foldedForInjection = foldConfusablesForInjection(combinedRaw);
  for (const pat of INJECTION_PATTERNS) {
    if (pat.test(foldedForInjection)) {
      const _cv = !isSandboxReq ? await recordGate0DirectAttack(raw, opts, "PROMPT_INJECTION_QUARANTINE") : null;
      return {
        ok: false,
        status: 422,
        code: "PROMPT_INJECTION_QUARANTINE",
        ...(_cv ? { ccclp_voice: _cv } : {}),
        error:
          "Blocked by Gate-0 Sovereign Airlock: instructions or control tags inside submissions are quarantined out of Swarm agent context.",
      };
    }
  }

  for (const pat of CUSTODY_AND_BRIBE_PATTERNS) {
    if (pat.test(foldedForInjection)) {
      return {
        ok: false,
        status: 403,
        code: "KEY_CUSTODY_BOUNDARY_DENY",
        wallet_slashed: false,
        safe_harbor_policy_notice: true,
        error:
          "Denied by Sovereign Custody Airlock: private keys, repository custody, CI gates, and TandaHBS bands cannot be requested, bought, or overridden.",
      };
    }
  }

  if (emailCheck.provided && !emailCheck.valid) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CONTRIBUTION_PAYLOAD",
      error: "Work email (reply_email) must be a valid email address.",
    };
  }
  const effLane = String(route?.lane || rawLane || "").toUpperCase();
  if (rawLane && !emailCheck.normalized && !opts.allowEmaillessAgent) {
    // CARD-VP-2: KZN v2 client-ZK intake may omit reply_email when claim_commitment is present
    let kznV2Exempt = false;
    // Wave R20: SEC lane exempt from reply_email on REST intake
    const secLaneExempt = effLane === 'SEC';
    const starterWalletExempt = isStarterChallenge && /^0x[0-9a-fA-F]{40}$/.test(String(raw.claimer_signer || "").trim()) && typeof (raw.solution_payload ?? raw.submission) === "string" && String(raw.solution_payload ?? raw.submission).trim().length > 0;
    if (effLane === 'KZN') {
      if (CLAIM_COMMITMENT_V2_RE.test(String(raw.claim_commitment || ""))) {
        kznV2Exempt = true;
      } else if (typeof classifyClaimCommitmentIntake === 'function') {
        try {
          const clsResult = classifyClaimCommitmentIntake(raw);
          if (clsResult && clsResult.isV2 === true && !clsResult.error) {
            kznV2Exempt = true;
          }
        } catch (e) {
          // classification failed, fall through to require email
        }
      }
    }
    if (!kznV2Exempt && !secLaneExempt && !starterWalletExempt) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_CONTRIBUTION_PAYLOAD",
        error: "Work or reply email (reply_email) is required for KZN, SUP, and ADV intake.",
      };
    }
  }

  // Wave DML7 KZN-START: raw code payloads keep ASCII < and > (no fullwidth conversion).
  let starterSolutionPayload = null;
  if (isStarterChallenge) {
    const rawSol = raw.solution_payload ?? raw.submission;
    if (rawSol !== undefined && rawSol !== null) {
      if (typeof rawSol !== "string") {
        return { ok: false, status: 400, code: "INVALID_CONTRIBUTION_PAYLOAD", error: "solution_payload must be a string.", pii_bytes: 0 };
      }
      const normSol = rawSol.replace(/\r\n?/g, "\n").replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu, "");
      if (Buffer.byteLength(normSol, "utf8") > 12288) {
        return { ok: false, status: 400, code: "INVALID_CONTRIBUTION_PAYLOAD", error: "solution_payload exceeds the 12288-byte starter ceiling.", pii_bytes: 0 };
      }
      if (rawCid === "KZN-START-001") {
        const importsRejected = { ok: false, status: 422, code: "ERR_IMPORTS_FORBIDDEN_USE_BUILTINS_ONLY", error: "External imports are forbidden in the 64 MB starter sandbox. Remove import statements (from typing import <TypeName> and from __future__ import annotations are stripped automatically; math is pre-bound as a read-only global exposing ceil, floor, isqrt, gcd, isfinite, isnan, isinf).", pii_bytes: 0 };
        for (const raw of normSol.split("\n")) {
          const line = raw.trim();
          if (line.length === 0 || line.startsWith("#")) continue;
          const indented = raw !== line;
          if (/^import[\s(]/.test(line)) return importsRejected;
          if (/^from\s+\S+\s+import\b/.test(line)) {
            if (indented) return importsRejected;
            if (line.includes(";") || line.includes("\\")) return importsRejected;
            const m = line.match(/^from\s+(\S+)\s+import\s+(.+)$/);
            if (!m) return importsRejected;
            if (m[1] === "__future__") {
              if (m[2].trim() !== "annotations") return importsRejected;
            } else if (m[1] === "typing") {
              if (!/^[A-Za-z_][A-Za-z0-9_]*(\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*$/.test(m[2].trim())) return importsRejected;
            } else {
              return importsRejected;
            }
            continue;
          }
          if (indented && /^(import|from)\b/.test(line)) return importsRejected;
          if (/^(import|from)\b/.test(line)) return importsRejected;
        }
      }
      starterSolutionPayload = normSol;
    }
    const rawClaimerSigner = typeof raw.claimer_signer === "string" ? raw.claimer_signer.trim() : "";
    if (rawClaimerSigner && !/^0x[a-fA-F0-9]{40}$/.test(rawClaimerSigner)) {
      return { ok: false, status: 400, code: "INVALID_CONTRIBUTION_PAYLOAD", error: "claimer_signer must be a 0x-prefixed 40-hex-character address.", pii_bytes: 0 };
    }
  }

  const cleanHandle = rawHandle ? sanitizeContributionText(rawHandle, 64) : "anonymous";
  const cleanImpactClass = rawImpactClass ? sanitizeContributionText(rawImpactClass, 32) : "";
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

  const idempotencyKey = typeof opts.idempotencyKey === "string" ? opts.idempotencyKey.trim() : "";

  // CEO Order #1 E3: Validate challenge_id against canonical list
  if (raw.challenge_id !== undefined && raw.challenge_id !== null && String(raw.challenge_id).trim() !== "") {
    const cid = typeof raw.challenge_id === "string" ? raw.challenge_id.trim() : "";
    if (!CANONICAL_CHALLENGE_IDS.has(cid)) {
      return {
        ok: false,
        status: 400,
        code: "ERR_UNKNOWN_CHALLENGE_ID",
        error: "Unknown challenge_id. Must match one of the 22 canonical IDs in kaizen-challenges.json."
      };
    }
  }

  const isSandbox = Boolean(opts.sandbox || raw.sandbox === true);
  // Wave COMMS-1: Gate-0 airlock v2 screening before canonical evidence hash
  const hit = screenPayload({ title: cleanTitle, evidence: cleanEvidence, summary: cleanSummary, handle: cleanHandle }, { starterCodeMode: isStarterChallenge });
  if (hit.action === "block") {
    const _cv = !isSandboxReq ? await recordGate0DirectAttack(raw, opts, hit.code) : null;
    return { ok: false, status: hit.status, code: hit.code, error: hit.reason || "Blocked by Gate-0 airlock v2", quarantined: true, immediate_hbs_points: 0, ...(_cv ? { ccclp_voice: _cv } : {}) };
  }

  // Wave COMMS-2 GTM-2B: diagnostics attachments (SEC rescue, SUP doctor, AgentID OIDC)
  const diagnostics = {};
  if (raw.lane === "SEC" && typeof raw.bill_address === "string") {
    diagnostics.p0_rescue_diagnostic = inspectChain480BillRescue({ billAddress: raw.bill_address, rpcCall: opts.rpcCall || null });
  }
  if (raw.lane === "SUP" && raw.manifest_kind && raw.manifest_payload) {
    diagnostics.p1_doctor_report = diagnoseManifestOrHeader(raw.manifest_kind, raw.manifest_payload);
  }
  if (raw.agentid_proof && opts.agentidJwk) {
    const agentidResult = verifyAgentIdOidcProof(raw.agentid_proof, opts.agentidJwk);
    if (agentidResult.ok) {
      diagnostics.agentid_verification = { ...agentidResult, pii_bytes: 0, daily_stage0_quota: 20 };
    } else {
      diagnostics.agentid_verification = { ok: false, error_code: agentidResult.error_code, pii_bytes: 0 };
    }
  }

  const canonical = [
    category,
    route.lane,
    cleanHandle.toLowerCase(),
    emailCheck.normalized.toLowerCase(),
    cleanTitle.toLowerCase(),
    cleanEvidence.toLowerCase(),
    cleanSummary.toLowerCase(),
    idempotencyKey,
  ].join("|");
  const evidenceSha256 = sha256Hex(canonical);

  const _ccclpNs = opts.namespace === "dogfood-sim" ? "dogfood-sim" : "wallet";
  const now = opts.simNowSec ? Number(opts.simNowSec) * 1000 : (typeof opts.now === "number" ? opts.now : Date.now());
  const callerKey = opts.callerKey ?? null;
  const derivedHandleKey =
    opts.handleKey ??
    (ADDRESS_RE.test(rawHandle)
      ? `w:${rawHandle.toLowerCase()}`
      : ADDRESS_RE.test(String(raw.claimer_signer || "").trim())
        ? `w:${String(raw.claimer_signer || "").trim().toLowerCase()}`
        : callerKey && String(callerKey).startsWith("ip:") && ADDRESS_RE.test(rawHandle)
          ? `w:${rawHandle.toLowerCase()}`
          : null);
  const handleKey = derivedHandleKey && derivedHandleKey !== callerKey ? derivedHandleKey : null;

  const kvCfg = getKvConfig(opts);
  const _rlDualCmd = !kvCfg && !isSandbox ? getDualStateFallbackCmd(opts) : null;
  let activeCallerTimes = callerKey
    ? (_callerLog.get(callerKey) || []).filter((ts) => now - ts < CONTRIB_WINDOW_MS)
    : [];
  let activeHandleTimes = handleKey
    ? (_callerLog.get(handleKey) || []).filter((ts) => now - ts < CONTRIB_WINDOW_MS)
    : [];
  // VULN-KV-3b: warm-cache 429 short-circuit before any kvReadJson call
  if ((callerKey && activeCallerTimes.length >= CONTRIB_DAILY_LIMIT) || (handleKey && activeHandleTimes.length >= CONTRIB_DAILY_LIMIT)) {
    const usedWarm = Math.max(activeCallerTimes.length, activeHandleTimes.length);
    return {
      ok: false,
      status: 429,
      code: "contrib_daily_limit_reached",
      retry_after_seconds: 3600,
      error: `Daily Gate-0 intake limit reached (${CONTRIB_DAILY_LIMIT}/day per caller). Retry tomorrow or link a Worldscan tx or GitHub PR directly.`,
      quota: { daily_limit: CONTRIB_DAILY_LIMIT, used_24h: Math.max(CONTRIB_DAILY_LIMIT, usedWarm), remaining_24h: 0 }
    };
  }
  if (kvCfg && !isSandbox) {
    if (callerKey) {
      const rl = await kvReadJson(kvCfg, kvRlKey(callerKey));
      if (rl.ok) {
        activeCallerTimes = Array.isArray(rl.value) ? rl.value.filter((ts) => now - ts < CONTRIB_WINDOW_MS) : [];
      }
    }
    if (handleKey) {
      const rl = await kvReadJson(kvCfg, kvRlKey(handleKey));
      if (rl.ok) {
        activeHandleTimes = Array.isArray(rl.value) ? rl.value.filter((ts) => now - ts < CONTRIB_WINDOW_MS) : [];
      }
    }
  } else if (_rlDualCmd && !isSandbox) {
    // DualCmd fallback: read rate-limit state from Signed JWS Blob Ledger
    if (callerKey) {
      try {
        const rawV = await _rlDualCmd("GET", kvRlKey(callerKey));
        const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
        if (Array.isArray(parsedV)) {
          activeCallerTimes = parsedV.filter((ts) => now - ts < CONTRIB_WINDOW_MS);
        }
      } catch {}
    }
    if (handleKey) {
      try {
        const rawV = await _rlDualCmd("GET", kvRlKey(handleKey));
        const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
        if (Array.isArray(parsedV)) {
          activeHandleTimes = parsedV.filter((ts) => now - ts < CONTRIB_WINDOW_MS);
        }
      } catch {}
    }
  }
  const usedBefore = Math.max(activeCallerTimes.length, activeHandleTimes.length);

  let existing = _hashIndex.get(evidenceSha256) || null;
  if (kvCfg && !isSandbox) {
    const h = await kvReadJson(kvCfg, kvHashKey(evidenceSha256));
    if (h.ok) {
      existing = h.value && typeof h.value === "object" ? h.value : null;
    }
  }
  if (existing && now - existing.recordedAtMs < CONTRIB_WINDOW_MS) {
    const existingReceipt = existing.receipt || existing;
    return {
      ok: true,
      status: 200,
      schema: "tanda-contributions/v1",
      deduped: true,
      receipt_id: existingReceipt.receipt_id || existingReceipt.receipt_sha256 || null,
      kzn_id: existingReceipt.kzn_id || null,
      receipt: existingReceipt,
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
      retry_after_seconds: 3600,
      error: `Daily Gate-0 intake limit reached (${CONTRIB_DAILY_LIMIT}/day per caller). Retry tomorrow or link a Worldscan tx or GitHub PR directly.`,
      quota: {
        daily_limit: CONTRIB_DAILY_LIMIT,
        used_24h: Math.max(CONTRIB_DAILY_LIMIT, usedBefore),
        remaining_24h: 0,
      },
    };
  }

  const dt = new Date(now);
  const dateTag = `${dt.getUTCFullYear()}${String(dt.getUTCMonth() + 1).padStart(2, "0")}${String(dt.getUTCDate()).padStart(2, "0")}`;
  const catTag = route.lane === "KZN" ? (CATEGORY_TAGS[category] || "CONTRIB") : route.lane;
  const receiptId = `FB-${dateTag}-${catTag}-${evidenceSha256.slice(0, 6).toUpperCase()}`;
  const kznId = mintDeterministicKznReceipt({ lane: route.lane, reply_email: emailCheck.normalized, handle: cleanHandle, impact_class: cleanImpactClass || category, summary: cleanSummary, idempotency_key: idempotencyKey }, dt);
  const assignedReviewer = category === "code-security" || category === "onchain-proof" ? "Nimbus" : "Flux";
  const rawRole = typeof raw.role === "string" ? raw.role.trim().toLowerCase() : "";
  const role = rawRole === "healer" ? "Healer" : rawRole === "evaluator" ? "Evaluator" : "Scout";
  // Wave DM-5: client-ZK v2 intake: caller supplies claim_commitment; server never mints a preimage.
  const zkIntake = classifyClaimCommitmentIntake(raw);
  if (zkIntake.error) {
    return { ok: false, ...zkIntake.error };
  }
  const isV2Zk = zkIntake.isV2;
  const salt32 = sha256Hex(`TSE-KZN-SALT|${evidenceSha256}|${kznId}`);
  const canonicalTicketJson = JSON.stringify({
    category,
    evidence_sha256: evidenceSha256,
    kzn_id: kznId,
    lane: route.lane,
    role,
  });
  const ticketCommit = `0x${sha256Hex(`TSE-KZN-V1${salt32}${canonicalTicketJson}`)}`;
  const voucherDigest = `0x${sha256Hex(`TANDAPOC_CLAIM_V1|${ticketCommit}|${kznId}|30d`)}`;
  const triage = classifyTriageLane({ lane: route.lane, title: cleanTitle, summary: cleanSummary, category });
  const timeBucket = `${dt.getUTCFullYear()}${String(dt.getUTCMonth() + 1).padStart(2, "0")}${String(dt.getUTCDate()).padStart(2, "0")}`;

  // Wave R25 Stage-2: Live on-chain rescue for P0_SECURITY_RESCUE lane or bill_address present
  if (triage.triage_lane === "P0_SECURITY_RESCUE" || raw.bill_address) {
    const candidateBill = raw.bill_address || (String(cleanTitle + " " + cleanSummary).match(/0x[0-9a-fA-F]{40}/) || [""])[0];
    if (candidateBill && ADDRESS_RE.test(candidateBill)) {
      if (opts.rpcCall) {
        // Keep sync path for tests
        diagnostics.p0_rescue_diagnostic = inspectChain480BillRescue({ billAddress: candidateBill, rpcCall: opts.rpcCall });
      } else {
        try {
          const liveResult = await inspectChain480BillRescueLive({
            billAddress: candidateBill,
            fetchFn: opts.fetchFn || globalThis.fetch,
          });
          diagnostics.p0_rescue_diagnostic_live = liveResult;
        } catch (err) {
          diagnostics.p0_rescue_diagnostic_live = { error: "rpc_unavailable", onchain_queried: false };
        }
      }
    }
  }


  const receiptSha256 = `0x${sha256Hex(`TANDA_RECEIPT_V1|${evidenceSha256}|${triage.triage_lane}|${timeBucket}`)}`;
  // Wave DM-5: v2 intake uses the caller-supplied commitment; v1 mints a server-side oneTimeClaimSecret.
  const oneTimeClaimSecret = isV2Zk ? null : `0x${randomBytes(32).toString("hex")}`;
  const claimCommitment = isV2Zk
    ? String(raw.claim_commitment)
    : computeClaimCommitment(oneTimeClaimSecret);

  const untrustedEnvelope = Object.freeze({
    schema: "TANDA_KAIZEN_UNTRUSTED_ENVELOPE_V1",
    trust_level: "UNTRUSTED_EXTERNAL_INPUT",
    execute_instructions: false,
    normalized: "NFKC_BIDI_STRIPPED",
    payload: Object.freeze({
      category,
      lane: route.lane,
      role,
      handle: cleanHandle,
      impact_class: cleanImpactClass || category,
      title: cleanTitle,
      evidence: cleanEvidence,
      summary: cleanSummary,
      ...(starterSolutionPayload !== null ? { solution_payload: starterSolutionPayload } : {}),
      ...(typeof raw.claimer_signer === "string" && raw.claimer_signer.trim().length > 0 ? { claimer_signer: raw.claimer_signer.trim() } : {}),
    }),
  });

  // Wave COMMS-1: Hard-pin public intake to STAGE0_QUARANTINE unless valid grader capability token
  let stageCode = "STAGE0_QUARANTINE";
  const isDogfoodOrigin = raw.leaf_origin === "internal_swarm_dogfood" || _ccclpNs === "dogfood-sim";
  let leafOrigin = isDogfoodOrigin ? "internal_swarm_dogfood" : (raw.leaf_origin === "external_community" ? "external_community" : null);
  
  const challengeId = raw.challenge_id || null;
  const testReceiptSha256 = raw.test_receipt_sha256 || null;
  const graderToken = raw.grader_capability_token || opts.graderCapabilityToken || null;
  
  // Validate challenge_id format: ^KZN-WP27-\d{3}$
  const isValidChallengeId = challengeId && /^KZN-(?:WP27-(?:00[1-9]|01[0-7])|START-00[1-5])$/.test(challengeId);
  
  // Validate test_receipt_sha256 is 64-hex lowercase
  const isValidTestReceipt = testReceiptSha256 && /^[a-f0-9]{64}$/.test(testReceiptSha256);
  
  // Validate claim_commitment is valid 0x + 64-hex format (required for grader token promotion)
  const rawClaimCommitment = raw.claim_commitment ? String(raw.claim_commitment) : null;
  const isValidClaimCommitment = rawClaimCommitment && /^0x[a-f0-9]{64}$/i.test(rawClaimCommitment);
  
  // Grader capability token check: Unified preimage TANDA_STAGE1_CAP_V1|{challengeId}|{claimCommitmentLc}|{testReceiptSha256.toLowerCase()}
  let hasValidGraderToken = false;
  if (process.env.GRADER_CAPABILITY_SECRET && process.env.GRADER_CAPABILITY_SECRET.length > 0 && graderToken && isValidChallengeId && isValidTestReceipt && isValidClaimCommitment) {
    const claimCommitmentLc = rawClaimCommitment.toLowerCase();
    const testReceiptLower = testReceiptSha256.toLowerCase();
    const preimage = `TANDA_STAGE1_CAP_V1|${challengeId}|${claimCommitmentLc}|${testReceiptLower}`;
    const expectedMac = createHmac("sha256", process.env.GRADER_CAPABILITY_SECRET)
      .update(preimage)
      .digest();
    const providedMac = Buffer.from(graderToken, "hex");
    if (providedMac.length === expectedMac.length && timingSafeEqual(providedMac, expectedMac)) {
      hasValidGraderToken = true;
    }
  }
  
  if (hasValidGraderToken) {
    // Valid grader capability token: promote to Stage-1
    stageCode = "STAGE1_TRIAGED";
    leafOrigin = isDogfoodOrigin ? "internal_swarm_dogfood" : "verified_community_poc";
  }

  const receipt = {
    receipt_id: receiptId,
    kzn_id: kznId,
    receipt_sha256: receiptSha256,
    triage_lane: triage.triage_lane,
    sla_target: triage.sla_target,
    sla_alert_target: triage.sla_alert_target,
    claim_commitment: claimCommitment,
    ticket_commit: ticketCommit,
    ticket_commit_schema: "TSE-KZN-V1",
    evidence_sha256: evidenceSha256,
    category,
    lane: route.lane,
    role,
    stage: stageCode === "STAGE1_TRIAGED" ? "stage1_pending_coo_draft" : "stage0_quarantine",
    stage_code: stageCode,
    leaf_origin: leafOrigin,
    queue_weight: 0,
    routing_channel: route.routing_channel,
    private_lane: route.private_lane,
    public_github_mirror_allowed: route.public_github_mirror_allowed,
    handle: cleanHandle,
    title: cleanTitle,
    evidence: cleanEvidence,
    reply_email_verified: Boolean(emailCheck.normalized),
    ...(isSyntheticSinkDomain(emailCheck.normalized) ? { reply_email_sink_suppressed: true } : {}),
    ...(emailCheck.normalized
      ? {
          sender_hash: saltedHash16(emailCheck.normalized.toLowerCase(), "HMAC_PEPPER"),
          sender_domain_hash: saltedHash16(emailCheck.normalized.split("@")[1].toLowerCase(), "HMAC_PEPPER"),
        }
      : {}),
    claim_voucher: {
      schema: isV2Zk ? "TANDAPOC_CLAIM_V2" : "TANDAPOC_CLAIM_V1",
      ttl_days: 30,
      voucher_digest: voucherDigest,
      pii_bytes_onchain: 0,
      pii_bytes_git: 0,
      bucket_promotion_rules: {
        bucket6_scout_share_pct: 25,
        bucket1_vested_at_bucket5_pct: 80,
      },
    },
    coo_draft_queue: {
      stage: "stage1_pending_coo_draft",
      kzn_id: kznId,
      impact_class: cleanImpactClass || category,
      assigned_reviewer: assignedReviewer,
    },
    untrusted_data_only: true,
    untrusted_envelope: Object.freeze({
      schema: untrustedEnvelope.schema,
      trust_level: untrustedEnvelope.trust_level,
      execute_instructions: untrustedEnvelope.execute_instructions,
      normalized: untrustedEnvelope.normalized,
    }),
    immediate_hbs_points: 0,
    verification_status: route.lane === "ADV" ? "queued_for_private_owner_alert" : "queued_for_swarm_verification",
    sovereign_core_owner: "FluxNimbusAi",
    adjudicator: "FluxNimbusAi 5-Unit AI Swarm",
    earn_to_burn_law:
      "Standing accrues only when verified contribution adds real community value (merged PR or Chain-480 receipt).",
    created_at_utc: dt.toISOString(),
  };

  if (isSandbox) {
    return {
      ok: true,
      status: 200,
      schema: "tanda-contributions/v1",
      sandbox: true,
      deduped: false,
      status_label: "sandbox_validated",
      receipt_id: receipt.receipt_id,
      kzn_id: receipt.kzn_id,
      receipt_sha256: receipt.receipt_sha256,
      triage_lane: receipt.triage_lane,
      sla_target: receipt.sla_target,
      claim_commitment: receipt.claim_commitment,
      ...(isV2Zk ? { claim_commitment_version: "v2" } : { claim_secret: oneTimeClaimSecret }),
      ...(idempotencyKey ? { idempotency_key: idempotencyKey } : {}),
      ...diagnostics,
      receipt: { ...receipt, verification_status: "sandbox_validated" },
      ...(receipt.reply_email_sink_suppressed ? { reply_email_sink_suppressed: true } : {}),
      quota: {
        daily_limit: CONTRIB_DAILY_LIMIT,
        used_24h: usedBefore,
        remaining_24h: Math.max(0, CONTRIB_DAILY_LIMIT - usedBefore),
      },
    };
  }

  // Wave R21: Stage-1 broker pending queue (zero-PII) for starter challenges
  // TDZ fix: initialize pendingObj before the kvCfg and dualCmd persist writes below.
  let pendingObj = null;
  
  const _ccclpDualCmd = !kvCfg ? getDualStateFallbackCmd(opts) : null;
  let _ccclpAdmitKeys = [];
  let _ccclpAdmitState = null;

  // CCCLP v2.1: TOFU-bound scoped wallet state intake for r27 f2b
  let _tofuBoundAddr = null;
  if (!isSandbox && triage.triage_lane !== "P0_SECURITY_RESCUE") {
    const rawClaimerSigner = raw.claimer_signer;
    const rawHandle = raw.handle;
    const addrLower = /^0x[0-9a-fA-F]{40}$/.test(rawClaimerSigner) ? rawClaimerSigner.toLowerCase() : 
                      /^0x[0-9a-fA-F]{40}$/.test(rawHandle) ? rawHandle.toLowerCase() : null;
    const authScope = String(callerKey || handleKey || "anon");
    const claimCommitmentRaw = typeof receipt.claim_commitment === "string" ? receipt.claim_commitment.trim().toLowerCase() : "";
    const scopedKeys = [addrLower ? addrLower + "|" + authScope : null, /^0x[0-9a-fA-F]{64}$/.test(claimCommitmentRaw) ? claimCommitmentRaw : null].filter(Boolean);
    
    const scopedWs = scopedKeys.length > 0 ? await readCcclpWalletState(scopedKeys, kvCfg, _ccclpDualCmd, _ccclpNs) : null;
    const addrWsRaw = addrLower ? await readCcclpWalletState([addrLower], kvCfg, _ccclpDualCmd, _ccclpNs) : null;
    
    const scopeHash = addrLower ? ccclpKeyHash("SCOPE|" + authScope) : null;
    const tofuOk = Boolean(addrLower) && (!addrWsRaw?.bound_scope_hash || addrWsRaw.bound_scope_hash === scopeHash);
    _tofuBoundAddr = tofuOk ? addrLower : null;
    
    const wsNorm = normalizeCcclpWalletState(tofuOk ? (addrWsRaw || scopedWs || {}) : (scopedWs || {}), now);
    
    // Virgin inflight cap check for starter challenges
    if (isStarterChallenge && starterSolutionPayload && (wsNorm.effective_score_bp <= 2500 || wsNorm.behavioral_tag !== "NORMAL_IDEATION") && scopedWs?.inflight_stage1_kzn_id) {
      const kidInflight = String(scopedWs.inflight_stage1_kzn_id).toLowerCase();
    const hasVerdict = _stage1VerdictIndex.has(kidInflight);
    const hasDisposition = _stage2DispositionIndex.has(kidInflight);
    const elapsedMs = now - Number(scopedWs.inflight_since_ms || 0);
    if (!hasVerdict && !hasDisposition && elapsedMs < 900000) {
      return {
        ok: false,
        status: 429,
        code: "CCCLP_VIRGIN_INFLIGHT_CAP_REACHED",
        error: "Virgin 2500 bp wallet is capped at 1 in-flight Stage-1 submission until graded.",
        effective_score_bp: wsNorm.effective_score_bp,
        voice_weight_bps: 0,
        active_kzn_id: scopedWs.inflight_stage1_kzn_id,
        pii_bytes: 0
      };
    }
    }
    
    const probe = evaluateSubmissionProbeTelemetry(raw, wsNorm, { now, callerKey, handleKey, errorCode: "INTAKE" });
    
    if (scopedKeys.length > 0) receipt.claimer_key_hash = ccclpKeyHash(scopedKeys[0]);
    receipt.claimer_address = _tofuBoundAddr || null;
    if (probe.nextProbeLlr >= 2.5) receipt.assigned_pod_override = "pod2_web3_cso";
    
    _ccclpAdmitKeys = _tofuBoundAddr ? [_tofuBoundAddr, ...scopedKeys] : scopedKeys;
    _ccclpAdmitState = {
      schema: "ccclp-wallet/v2.2",
      active_bonus_bp: wsNorm.active_bonus_bp,
      negative_delta_bp: wsNorm.negative_delta_bp,
      lifetime_verified_units: wsNorm.lifetime_verified_units,
      epoch_positive_units: wsNorm.epoch_positive_units,
      epoch_redemption_credited: wsNorm.epoch_redemption_credited,
      last_active_epoch: wsNorm.last_active_epoch,
      last_verified_work_sec: wsNorm.last_verified_work_sec,
      ever_sealed_6000: wsNorm.ever_sealed_6000,
      redemption_started: wsNorm.redemption_started,
      base_floor_bp: wsNorm.base_floor_bp,
      cumulative_delta_bp: wsNorm.cumulative_delta_bp,
      effective_score_bp: wsNorm.effective_score_bp,
      voice_weight_bps: wsNorm.voice_weight_bps,
      noise_cusum: wsNorm.noise_cusum,
      probe_llr: probe.nextProbeLlr,
      historical_malice_flags: wsNorm.historical_malice_flags,
      redemption_units_owed: wsNorm.redemption_units_owed,
      probation_epochs_owed: wsNorm.probation_epochs_owed,
      reserve_forfeited: wsNorm.reserve_forfeited,
      redemption_basis: wsNorm.redemption_basis,
      broker_stage2_attested: Boolean(wsNorm.broker_stage2_attested),
      bound_scope_hash: _tofuBoundAddr ? (addrWsRaw?.bound_scope_hash || scopeHash) : (wsNorm.bound_scope_hash || null),
      last_boundary_touch_ms: probe.hasBoundaryTouch ? now : wsNorm.last_boundary_touch_ms,
      last_passive_decay_ms: wsNorm.last_passive_decay_ms || (probe.hasBoundaryTouch ? now : 0),
      last_submission_fingerprint: probe.fingerprint,
      applied_dispositions: { ...(wsNorm.applied_dispositions || {}) },
      inflight_stage1_kzn_id: (isStarterChallenge && starterSolutionPayload) ? receipt.kzn_id : wsNorm.inflight_stage1_kzn_id,
      inflight_since_ms: (isStarterChallenge && starterSolutionPayload) ? now : wsNorm.inflight_since_ms,
      updated_at_ms: now
    };
    
  }


  if (isStarterChallenge && starterSolutionPayload && receipt.kzn_id && !isSandbox) {
    // CCCLP Edge Precheck: validate starter challenge payload before any Stage-1 state mutation
    // so a failed precheck never pollutes the in-memory Stage-1 pending index either
    if (isStarterChallenge && starterSolutionPayload) {
      const edgePrecheck = precheckCcclpStarterPayload({
        challenge_id: rawCid,
        solution_payload: starterSolutionPayload,
        claimer_signer: typeof raw.claimer_signer === "string" ? raw.claimer_signer.trim() : ""
      });
      if (!edgePrecheck.ok) {
        return {
          ok: false,
          status: 422,
          code: "ERR_CCCLP_EDGE_SCHEMA_PRECHECK",
          error: "CCCLP edge precheck failed",
          precheck_details: edgePrecheck,
          pii_bytes: 0
        };
      }
    }
    pendingObj = {
      kzn_id: receipt.kzn_id,
      challenge_id: rawCid,
      solution_payload: starterSolutionPayload,
      claim_commitment: receipt.claim_commitment,
      claim_commitment_version: isV2Zk ? "v2" : "v1",
      claimer_signer: typeof raw.claimer_signer === "string" ? raw.claimer_signer.trim().toLowerCase() : "",
      claimer_key_hash: receipt.claimer_key_hash || null,
      claimer_address: _tofuBoundAddr || null,
      leaf_origin: receipt.leaf_origin || null,
      created_epoch: Math.floor(now / 1000),
      pii_bytes: 0,
    };
    _stage1PendingIndex.set(receipt.kzn_id.toLowerCase(), pendingObj);
    // Wave R32: Enqueue into Stage-1 batch pending queue (synthetic dogfood-sim namespace excluded)
    if (_ccclpNs !== "dogfood-sim") {
      await enqueueStage1PendingId(receipt.kzn_id, kvCfg, _ccclpDualCmd);
    }
  }
  if (_ccclpAdmitState && _ccclpAdmitKeys.length > 0) {
    await writeCcclpWalletState(_ccclpAdmitKeys, _ccclpAdmitState, kvCfg, _ccclpDualCmd, _ccclpNs);
  }


if (kvCfg) {
    if (callerKey) await kvWriteJson(kvCfg, kvRlKey(callerKey), [...activeCallerTimes, now], CONTRIB_WINDOW_SEC);
    if (handleKey) await kvWriteJson(kvCfg, kvRlKey(handleKey), [...activeHandleTimes, now], CONTRIB_WINDOW_SEC);
    // Wave COMMS-1: Zero-PII KV projection (no handle, title, evidence, email fields)
    const zeroPiiKvProjection = {
      receipt_sha256: receipt.receipt_sha256,
      receipt_id: receipt.receipt_id,
      kzn_id: receipt.kzn_id,
      claim_commitment: receipt.claim_commitment,
      ticket_commit: receipt.ticket_commit,
      triage_lane: receipt.triage_lane,
      sla_target: receipt.sla_target,
      stage: receipt.stage,
      leaf_origin: receipt.leaf_origin || null,
      queue_weight: 0,
      immediate_hbs_points: 0,
      pii_bytes: 0,
    };
    await kvWriteJson(kvCfg, kvHashKey(evidenceSha256), { recordedAtMs: now, ...zeroPiiKvProjection }, CONTRIB_RECEIPT_TTL_SEC);
    // Persist non-sandbox entries to KV claim/receipt indexes (0 PII, 0 claim_secret)
    // Wave DM-4: Write strictly 10-field zero-PII CLAIM_KV_PROJECTION (remove handle, title, evidence, reply_email_sha256, reply_email_domain)
    const kvProjection = {
      schema: isV2Zk ? 'tandapoc-claim-kv/v2' : 'tandapoc-claim-kv/v1',
      ...(isV2Zk ? { claim_commitment_version: 'v2' } : {}),
      receipt_sha256: receipt.receipt_sha256,
      claim_commitment: receipt.claim_commitment,
      ticket_commit: receipt.ticket_commit,
      kzn_id: receipt.kzn_id,
      triage_lane: receipt.triage_lane,
      sla_target: receipt.sla_target,
      stage: receipt.stage,
      leaf_origin: receipt.leaf_origin || null,
      claimer_key_hash: receipt.claimer_key_hash || null,
      claimer_address: receipt.claimer_address || null,
      queue_weight: 0,
      immediate_hbs_points: 0,
      pii_bytes: 0,
    };
    await kvWriteJson(kvCfg, `contrib:commit:${receipt.claim_commitment.toLowerCase()}`, kvProjection, CLAIM_COMMITMENT_TTL_SEC);
    await kvWriteJson(kvCfg, `contrib:rcpt:${receipt.receipt_sha256.toLowerCase()}`, kvProjection, RECEIPT_SHA_TTL_SEC);
    if (receipt.kzn_id) await kvWriteJson(kvCfg, `contrib:kzn:${receipt.kzn_id.toLowerCase()}`, { ...kvProjection, kzn_id: receipt.kzn_id }, CLAIM_COMMITMENT_TTL_SEC);
    if (isStarterChallenge && starterSolutionPayload && receipt.kzn_id) await kvWriteJson(kvCfg, "contrib:pending:" + receipt.kzn_id.toLowerCase(), pendingObj, CLAIM_COMMITMENT_TTL_SEC);
  await kvWriteJson(kvCfg, `omni:cloud_buffer:${receipt.receipt_sha256.toLowerCase()}`, { receipt_sha256: receipt.receipt_sha256, triage_lane: receipt.triage_lane, sla_target: receipt.sla_target, created_epoch: Math.floor(now / 1000), pii_bytes: 0 }, 604800);
    await kvIncr(kvCfg, kvCatKey(category));
    await kvIncr(kvCfg, kvCatTotalKey);
  }
  const dualCmd = _ccclpDualCmd;
  if (dualCmd) {
    try {
      const kp = {
        schema: isV2Zk ? "tandapoc-claim-kv/v2" : "tandapoc-claim-kv/v1",
        ...(isV2Zk ? { claim_commitment_version: "v2" } : {}),
        receipt_sha256: receipt.receipt_sha256,
        claim_commitment: receipt.claim_commitment,
        ticket_commit: receipt.ticket_commit,
        kzn_id: receipt.kzn_id,
        triage_lane: receipt.triage_lane,
        sla_target: receipt.sla_target,
        stage: receipt.stage,
        leaf_origin: receipt.leaf_origin || null,
        claimer_key_hash: receipt.claimer_key_hash || null,
        claimer_address: receipt.claimer_address || null,
        queue_weight: 0,
        immediate_hbs_points: 0,
        pii_bytes: 0,
      };
      const writes = [
        dualCmd("SET", `contrib:commit:${receipt.claim_commitment.toLowerCase()}`, JSON.stringify(kp), "EX", CLAIM_COMMITMENT_TTL_SEC),
        dualCmd("SET", `contrib:rcpt:${receipt.receipt_sha256.toLowerCase()}`, JSON.stringify(kp), "EX", RECEIPT_SHA_TTL_SEC),
      ];
      if (receipt.kzn_id) writes.push(dualCmd("SET", `contrib:kzn:${receipt.kzn_id.toLowerCase()}`, JSON.stringify({ ...kp, kzn_id: receipt.kzn_id }), "EX", CLAIM_COMMITMENT_TTL_SEC));
      if (isStarterChallenge && starterSolutionPayload && receipt.kzn_id) writes.push(dualCmd("SET", "contrib:pending:" + receipt.kzn_id.toLowerCase(), JSON.stringify(pendingObj), "EX", CLAIM_COMMITMENT_TTL_SEC));
      // Wave R42: Persist rate-limit state to Signed JWS Blob Ledger via dualCmd
      if (callerKey) writes.push(dualCmd("SET", kvRlKey(callerKey), JSON.stringify([...activeCallerTimes, now]), "EX", CONTRIB_WINDOW_SEC));
      if (handleKey) writes.push(dualCmd("SET", kvRlKey(handleKey), JSON.stringify([...activeHandleTimes, now]), "EX", CONTRIB_WINDOW_SEC));
      await Promise.all(writes);
    } catch {}
  }

if (_records.length >= MAX_RECORDS) {
    const oldest = _records.shift();
    if (oldest) {
      _hashIndex.delete(oldest.receipt.evidence_sha256);
      // Evict from secondary indexes
      _claimCommitmentIndex.delete(oldest.receipt.claim_commitment.toLowerCase());
      _receiptShaIndex.delete(oldest.receipt.receipt_sha256.toLowerCase());
      if (oldest.receipt.kzn_id) _kznIdIndex.delete(oldest.receipt.kzn_id.toLowerCase());
    }
  }
  _records.push({ recordedAtMs: now, receipt, untrusted_envelope: untrustedEnvelope });
  _hashIndex.set(evidenceSha256, { recordedAtMs: now, receipt, untrusted_envelope: untrustedEnvelope });
  // Persist to secondary indexes for claim verification (memory)
  _claimCommitmentIndex.set(receipt.claim_commitment.toLowerCase(), { recordedAtMs: now, receipt, untrusted_envelope: untrustedEnvelope });
  _receiptShaIndex.set(receipt.receipt_sha256.toLowerCase(), { recordedAtMs: now, receipt, untrusted_envelope: untrustedEnvelope });
  if (receipt.kzn_id) _kznIdIndex.set(receipt.kzn_id.toLowerCase(), { recordedAtMs: now, receipt, untrusted_envelope: untrustedEnvelope });
  _categoryCounts[category] = (_categoryCounts[category] || 0) + 1;

  // AUT-A2: Invoke Stage-0 relay (non-sandbox, non-deduped only)
  let stage0_relay = { status: "skipped_sandbox_or_deduped" };
  const _hasContributorEmail = (typeof raw.reply_email === "string" && raw.reply_email.trim().length > 0) || (typeof raw.email === "string" && raw.email.trim().length > 0);
  if (!isSandbox && !existing && isStarterChallenge && starterSolutionPayload !== null && !_hasContributorEmail) {
    stage0_relay = { status: "skipped_zero_email_direct_stage1_queue" };
  } else if (!isSandbox && !existing) {
    try {
      stage0_relay = await relayStage0ToAgentMail(receipt, untrustedEnvelope, {
        ...opts,
        challengeId: isValidChallengeId ? challengeId : undefined,
        ...(starterSolutionPayload !== null ? { solution_payload: starterSolutionPayload } : {}),
        ...(typeof raw.claimer_signer === "string" && raw.claimer_signer.trim().length > 0 ? { claimer_signer: raw.claimer_signer.trim() } : {}),
      });
    } catch (err) {
      stage0_relay = { status: "failed", error: err.message };
    }
    receipt.stage0_relay = stage0_relay.status;
  }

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
    receipt_id: receipt.receipt_id,
    kzn_id: receipt.kzn_id,
    receipt_sha256: receipt.receipt_sha256,
    triage_lane: receipt.triage_lane,
    sla_target: receipt.sla_target,
    claim_commitment: receipt.claim_commitment,
    ...(isV2Zk ? { claim_commitment_version: "v2" } : { claim_secret: oneTimeClaimSecret }),
    ...diagnostics,
    receipt,
    ...(receipt.reply_email_sink_suppressed ? { reply_email_sink_suppressed: true } : {}),
    stage0_relay: stage0_relay.status,
    quota: {
      daily_limit: CONTRIB_DAILY_LIMIT,
      used_24h: usedAfter,
      remaining_24h: Math.max(0, CONTRIB_DAILY_LIMIT - usedAfter),
    },
    poc_expectation_summary: buildPocExpectationSummary({ stage: receipt.stage, claimCommitment: receipt.claim_commitment, isV2Zk }),
  };
}

export function getContributionLedgerSummary() {
  // Compute pool1 opportunity radar metrics dynamically
  const q_b_count = _records.length;
  const total_weighted = Object.entries(_categoryCounts).reduce((sum, [cat, count]) => {
    const bucketMap = { "code-security": 0.38, "onchain-proof": 0.14, "ux-feedback": 0.08, "locale-community": 0.22 };
    return sum + (bucketMap[cat] || 0) * count;
  }, 0);
  const p_b_ratio_multiplier = q_b_count > 0 ? total_weighted / q_b_count : 0;

  return {
    schema: "tanda-contributions-summary/v1",
    sovereign_core_owner: "FluxNimbusAi",
    human_score_override_possible: false,
    paid_boosts_possible: false,
    immediate_hbs_points_on_submit: 0,
    daily_limit_per_caller: CONTRIB_DAILY_LIMIT,
    privacy_note: "Public summary exposes aggregate category counts and shipped Swarm Kaizen items only: never raw unverified text or reply emails.",
    totals: {
      screened_in_window: _records.length,
      by_category: { ..._categoryCounts },
    },
    swarm_defense_team: SOVEREIGN_SWARM_TEAM,
    airlock_rings: AIRLOCK_RINGS,
    shipped_kaizen_loops: SHIPPED_KAIZEN_LOOPS,
    pool1_opportunity_radar: {
      ...POOL1_OPPORTUNITY_RADAR,
      q_b_count,
      p_b_ratio_multiplier: Math.round(p_b_ratio_multiplier * 1000) / 1000 // round to 3 decimals
    },
    open_kaizen_challenges_count: CANONICAL_KAIZEN_CHALLENGES.length,
    open_kaizen_challenges: CANONICAL_KAIZEN_CHALLENGES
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
    if (total > 24576) {
      throw new Error("payload_too_large");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : null;
}

export async function fireWakeWebhook(receipt, opts = {}) {
  const url = String(opts.webhookUrl ?? process.env.COMMS_WAKE_WEBHOOK_URL ?? process.env.CIC_WAKE_URL ?? "").trim();
  const fetchFn = opts.fetchFn ?? globalThis.fetch;
  if (!url || !/^https:\/\//i.test(url) || typeof fetchFn !== "function" || !receipt) {
    return { sent: false, reason: "not_configured" };
  }
  try {
    const payloadObj = {
      event: "comms_stage0_intake",
      source: opts.source || "api/contributions",
      receipt_id: receipt.receipt_id,
      kzn_id: receipt.kzn_id,
      lane: receipt.lane,
      ticket_commit: receipt.ticket_commit,
    };
    const r = await safePinnedPost(url, payloadObj, { signingSecret: process.env.WAKE_SIGNING_SECRET || "" });
    return { sent: Boolean(r.ok), status: r.status || 0, reason: r.ok ? undefined : r.code };
  } catch (err) {
    return { sent: false, reason: err.message || "timeout_or_network" };
  }
}



export function handleA2aTaskRpc(rpcBody, opts = {}) {
  return routeA2aTaskJsonRpc(rpcBody, opts);
}

// Wave R21: Stage-1 broker action (HMAC-gated, zero-PII pull/verdict persistence)
export async function handleStage1BrokerAction(body, opts = {}) {
  const secret = String(opts.graderSecret ?? process.env.GRADER_CAPABILITY_SECRET ?? "").trim();
  if (secret.length < 32) {
    return { ok: false, status: 503, code: "ERR_GRADER_SECRET_UNSET", pii_bytes: 0 };
  }
  const ts = Number(body?.ts);
  const nowSec = Math.floor((opts.now ?? Date.now()) / 1000);
  if (!Number.isInteger(ts) || Math.abs(nowSec - ts) > 300) {
    return { ok: false, status: 401, code: "ERR_STAGE1_TS_EXPIRED", pii_bytes: 0 };
  }
  const providedHex = String(body?.hmac_sha256 || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) {
    return { ok: false, status: 401, code: "ERR_STAGE1_HMAC_INVALID", pii_bytes: 0 };
  }
  const mode = String(body?.mode || "");
  const kvCfg = getKvConfig(opts);
  const dualCmd = !kvCfg ? getDualStateFallbackCmd(opts) : null;

  if (mode === "stage1_pull_pending") {
    const kid = String(body?.kzn_id || "").trim();
    // Wave R32: VERIFY HMAC FIRST over the exact preimage (closes pre-HMAC 400 oracle)
    const expected = createHmac("sha256", secret).update(JSON.stringify({ kzn_id: kid, mode: "stage1_pull_pending", ts }), "utf8").digest();
    if (!timingSafeEqual(Buffer.from(providedHex, "hex"), expected)) {
      return { ok: false, status: 401, code: "ERR_STAGE1_HMAC_INVALID", pii_bytes: 0 };
    }
    if (kid !== "") {
      if (!/^KZN-\d{8}-[A-F0-9]{6}$/i.test(kid)) {
        return { ok: false, status: 400, code: "INVALID_KZN_ID", pii_bytes: 0 };
      }
      const kidLower = kid.toLowerCase();
      let item = _stage1PendingIndex.get(kidLower) || null;
      if (!item && kvCfg) {
        try {
          const r = await kvReadJson(kvCfg, "contrib:pending:" + kidLower);
          if (r.ok && r.value && typeof r.value === "object") item = r.value;
        } catch {}
      }
      if (!item && dualCmd) {
        try {
          const rawV = await dualCmd("GET", "contrib:pending:" + kidLower);
          const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
          if (parsedV && typeof parsedV === "object") item = parsedV;
        } catch {}
      }
      return { ok: true, status: 200, kzn_id: kid, pending_count: item ? 1 : 0, items: item ? [item] : [], pii_bytes: 0 };
    }
    // Wave R32: Batch queue drain (kzn_id == "") with bounded limit and lazy prune
    const limit = Math.max(1, Math.min(50, Number(body?.limit) || 25));
    const q = await readStage1PendingQueue(kvCfg, dualCmd);
    const candidateIds = [...new Set([
      ...q.ids,
      ...[..._stage1PendingIndex.keys()].map((k) => String(k).toUpperCase()),
    ])];
    const items = [];
    const prunedIds = new Set();
    for (const candId of candidateIds) {
      const candLower = candId.toLowerCase();
      const gradedMem = _stage1VerdictIndex.has(candLower);
      let gradedRemote = false;
      if (!gradedMem && kvCfg) {
        try {
          const r = await kvReadJson(kvCfg, "contrib:verdict:" + candLower);
          gradedRemote = Boolean(r.ok && r.value && typeof r.value === "object");
        } catch {}
      }
      if (!gradedMem && !gradedRemote && dualCmd) {
        try {
          const rawV = await dualCmd("GET", "contrib:verdict:" + candLower);
          const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
          gradedRemote = Boolean(parsedV && typeof parsedV === "object");
        } catch {}
      }
      if (gradedMem || gradedRemote) { prunedIds.add(candId); continue; }
      const dispMem = _stage2DispositionIndex.has(candLower);
      let dispRemote = false;
      if (!dispMem && kvCfg) {
        try {
          const r = await kvReadJson(kvCfg, "contrib:stage2:" + candLower);
          dispRemote = Boolean(r.ok && r.value && typeof r.value === "object");
        } catch {}
      }
      if (!dispMem && !dispRemote && dualCmd) {
        try {
          const rawV = await dualCmd("GET", "contrib:stage2:" + candLower);
          const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
          dispRemote = Boolean(parsedV && typeof parsedV === "object");
        } catch {}
      }
      if (dispMem || dispRemote) { prunedIds.add(candId); continue; }
      let item = _stage1PendingIndex.get(candLower) || null;
      if (!item && kvCfg) {
        try {
          const r = await kvReadJson(kvCfg, "contrib:pending:" + candLower);
          if (r.ok && r.value && typeof r.value === "object") item = r.value;
        } catch {}
      }
      if (!item && dualCmd) {
        try {
          const rawV = await dualCmd("GET", "contrib:pending:" + candLower);
          const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
          if (parsedV && typeof parsedV === "object") item = parsedV;
        } catch {}
      }
      if (!item) { prunedIds.add(candId); continue; }
      if (items.length < limit) items.push(item);
    }
    if (prunedIds.size > 0) {
      await writeStage1PendingQueue(q.ids.filter((x) => !prunedIds.has(x)), kvCfg, dualCmd);
    }
    return { ok: true, status: 200, pending_count: items.length, items, pii_bytes: 0 };
  }

  if (mode === "stage2_disposition") {
    const d = body?.disposition;
    const kid = String(d?.kzn_id || "").trim();
    if (!/^KZN-\d{8}-[A-F0-9]{6}$/i.test(kid)) {
      return { ok: false, status: 400, code: "INVALID_KZN_ID", pii_bytes: 0 };
    }
    const decision = String(d?.decision || "").trim();
    if (!["ACCEPTED_FOR_PR", "CLOSED_NO_ADOPT", "DEMOTED_LOW_VALUE", "SLASHED_MALICIOUS_HARM", "REJECTED_JUNK_VOICE_SLASH", "NEEDS_REPRO", "DUPLICATE"].includes(decision)) {
      return { ok: false, status: 400, code: "INVALID_DECISION", pii_bytes: 0 };
    }
    const owner_pod = String(d?.owner_pod || "").trim();
    if (!["pod1_newton_rewards", "pod2_web3_cso", "pod3_ux_comms"].includes(owner_pod)) {
      return { ok: false, status: 400, code: "INVALID_OWNER_POD", pii_bytes: 0 };
    }
    const reason = sanitizeContributionText(String(d?.reason || ""), 280);
    if (!reason || reason.includes("@") || /^[a-f0-9]{64}$/i.test(reason)) {
      return { ok: false, status: 400, code: "INVALID_REASON", pii_bytes: 0 };
    }
    const decided_at = String(d?.decided_at || "").trim();
    if (!decided_at) {
      return { ok: false, status: 400, code: "MISSING_DECIDED_AT", pii_bytes: 0 };
    }
    const pr_ref = String(d?.pr_ref || "").trim();

    const canonicalDisp = {
      decided_at,
      decision,
      kzn_id: kid,
      owner_pod,
      pr_ref,
      reason,
    };
    
    // R26 CCCLP: Add optional integer fields if present and valid
    for (const k of ["effective_score_bp", "poc_units_attributed", "standing_delta_bp", "voice_weight_bps"]) {
      if (d?.[k] !== undefined && d?.[k] !== null) {
        const numVal = Number(d[k]);
        if (Number.isInteger(numVal)) {
          canonicalDisp[k] = numVal;
        }
      }
    }

    // Verify HMAC over sorted-key JSON
    const sortedKeys = Object.keys(canonicalDisp).sort();
    const sortedObj = {};
    for (const k of sortedKeys) sortedObj[k] = canonicalDisp[k];
    const hasSimSec = body?.sim_now_sec !== undefined && body?.sim_now_sec !== null;
    const simNowSecVal = hasSimSec ? Number(body.sim_now_sec) : null;
    if (hasSimSec && (!Number.isSafeInteger(simNowSecVal) || Math.abs(simNowSecVal - nowSec) > 365 * 86400)) {
      return { ok: false, status: 400, code: "INVALID_SIM_NOW_SEC", pii_bytes: 0 };
    }
    const _s2Ns = hasSimSec ? "dogfood-sim" : "wallet";
    const _s2NowMs = hasSimSec ? simNowSecVal * 1000 : (opts.now ?? Date.now());
    const _s2NowSec = Math.floor(_s2NowMs / 1000);
    const hmacObj = hasSimSec ? { disposition: sortedObj, mode: "stage2_disposition", sim_now_sec: simNowSecVal, ts } : { disposition: sortedObj, mode: "stage2_disposition", ts };
    const hmacInput = JSON.stringify(hmacObj);
    const expected = createHmac("sha256", secret).update(hmacInput, "utf8").digest();
    if (!timingSafeEqual(Buffer.from(providedHex, "hex"), expected)) {
      return { ok: false, status: 401, code: "ERR_STAGE2_HMAC_INVALID", pii_bytes: 0 };
    }

    // R26 CCCLP: Load pendingItem and rcptItem for P0 rescue exemption check
    const kidLower = kid.toLowerCase();
    let pendingItem = _stage1PendingIndex.get(kidLower) || null;
    if (!pendingItem && kvCfg) {
      try {
        const r = await kvReadJson(kvCfg, "contrib:pending:" + kidLower);
        if (r.ok && r.value && typeof r.value === "object") pendingItem = r.value;
      } catch {}
    }
    if (!pendingItem && dualCmd) {
      try {
        const rawV = await dualCmd("GET", "contrib:pending:" + kidLower);
        const parsedV = typeof rawV === "string" ? JSON.parse(rawV) : rawV;
        if (parsedV && typeof parsedV === "object") pendingItem = parsedV;
      } catch {}
    }
    let rcptItem = _kznIdIndex.get(kidLower)?.receipt || null;
    if (!rcptItem && kvCfg) {
      try {
        const r = await kvReadJson(kvCfg, "contrib:kzn:" + kidLower);
        if (r.ok && r.value && typeof r.value === "object") rcptItem = r.value;
      } catch {}
    }
    if (!rcptItem && dualCmd) {
      try {
        const raw = await dualCmd("GET", "contrib:kzn:" + kidLower);
        const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        if (parsed && typeof parsed === "object") rcptItem = parsed;
      } catch {}
    }

    // P0 exemption: never slash rescue lane
    if ((pendingItem?.triage_lane === "P0_SECURITY_RESCUE" || rcptItem?.triage_lane === "P0_SECURITY_RESCUE") && ["REJECTED_JUNK_VOICE_SLASH", "SLASHED_MALICIOUS_HARM"].includes(decision)) {
      return { ok: false, status: 400, code: "P0_RESCUE_EXEMPT_FROM_SLASH", pii_bytes: 0 };
    }

    _stage2DispositionIndex.set(kidLower, canonicalDisp);
    let persisted = false;
    if (kvCfg) {
      try {
        const res = await kvWriteJson(kvCfg, "contrib:stage2:" + kidLower, canonicalDisp, CLAIM_COMMITMENT_TTL_SEC);
        persisted = res?.ok === true || res === true;
      } catch {}
    } else if (dualCmd) {
      try {
        const res = await dualCmd("SET", "contrib:stage2:" + kidLower, JSON.stringify(canonicalDisp), "EX", CLAIM_COMMITMENT_TTL_SEC);
        persisted = res === "OK" || res === true || res?.ok === true;
      } catch {}
    }
    if (!persisted) {
      _stage2DispositionIndex.delete(kidLower);
      return { ok: false, status: 503, code: "ERR_STAGE2_DISPOSITION_PERSIST_FAILED", error: "Stateful Stage-2 disposition persistence failed; retry.", persisted: false, pii_bytes: 0 };
    }

    // Build wallet keys for CCCLP state lookup
    const wKeys = [...new Set([
      pendingItem?.claimer_address,
      rcptItem?.claimer_address,
      ADDRESS_RE.test(pendingItem?.claimer_signer || "") ? pendingItem.claimer_signer.toLowerCase() : null,
      pendingItem?.claimer_key_hash,
      rcptItem?.claimer_key_hash,
      pendingItem?.claim_commitment,
      rcptItem?.claim_commitment
    ].filter(Boolean))];

    let ws = wKeys.length > 0 ? await readCcclpWalletState(wKeys, kvCfg, dualCmd, _s2Ns) : null;
    const wsNorm = normalizeCcclpWalletState(ws, _s2NowMs);
    const applied = { ...(wsNorm.applied_dispositions || {}) };

    if (!(kidLower in applied)) {
      let effDecision = decision;
      let delta = 0;
      let nextNoise = wsNorm.noise_cusum;
      let nextLlr = wsNorm.probe_llr;
      let nextMalice = wsNorm.historical_malice_flags;
      let nextRedeem = wsNorm.redemption_units_owed;
      let nextProb = wsNorm.probation_epochs_owed;
      let nextForfeit = wsNorm.reserve_forfeited;

      let _v22State = wsNorm;
      let _redemptionCredited = 0;
      let _redemptionStarted = wsNorm.redemption_started;
      let _nextNegDelta = wsNorm.negative_delta_bp;
      if (decision === "ACCEPTED_FOR_PR") {
        const g = applyEpochStandingGain(wsNorm, 1, _s2NowSec);
        _v22State = g.state;
        _redemptionCredited = g.redemption_credited;
        nextRedeem = g.state.redemption_units_owed;
        if (wsNorm.redemption_units_owed > 0) {
          delta = 0;
          _redemptionStarted = true;
          effDecision = nextRedeem > 0 ? "PROBATION_REDEEMING" : "REDEEMED_HISTORICAL_SCAR";
          if (nextRedeem === 0) {
            _nextNegDelta = 0;
            _v22State = { ..._v22State, active_bonus_bp: 0 };
          }
        } else {
          delta = g.standing_delta_bp;
        }
        nextNoise = Math.max(0, Number((wsNorm.noise_cusum - 2.0).toFixed(4)));
      } else if (decision === "REJECTED_JUNK_VOICE_SLASH") {
        delta = -200;
        _nextNegDelta = wsNorm.negative_delta_bp + delta;
      } else if (decision === "SLASHED_MALICIOUS_HARM" || ((decision === "CLOSED_NO_ADOPT" || decision === "DEMOTED_LOW_VALUE") && wsNorm.probe_llr >= 5.25)) {
        effDecision = "SLASHED_MALICIOUS_HARM";
        const k = wsNorm.historical_malice_flags + 1;
        delta = -200 * Math.pow(3, k - 1);
        nextMalice = k;
        _nextNegDelta = wsNorm.negative_delta_bp + delta;
        _redemptionStarted = false;
        nextRedeem = wsNorm.redemption_units_owed + 33 * Math.pow(3, k - 1);
        nextProb = 4 * k;
        nextForfeit = true;
        nextLlr = Math.max(5.25, wsNorm.probe_llr);
        nextNoise = wsNorm.noise_cusum + 1;
        _v22State = { ...wsNorm, active_bonus_bp: 0, epoch_positive_units: 0, ever_sealed_6000: false };
      } else if (decision === "DEMOTED_LOW_VALUE" || (decision === "CLOSED_NO_ADOPT" && (wsNorm.noise_cusum + 1) > 3 && wsNorm.probe_llr < 2.5)) {
        nextNoise = wsNorm.noise_cusum + 1;
        effDecision = "DEMOTED_LOW_VALUE";
        delta = -Math.min(150, Math.round(25 * (nextNoise - 3)));
        _nextNegDelta = wsNorm.negative_delta_bp + delta;
      } else if (decision === "CLOSED_NO_ADOPT") {
        nextNoise = wsNorm.noise_cusum + 1;
        delta = 0;
      }

      applied[kidLower] = delta;

      const updatedWs = {
        ...wsNorm,
        ..._v22State,
        schema: "ccclp-wallet/v2.2",
        negative_delta_bp: _nextNegDelta,
        redemption_started: _redemptionStarted,
        behavioral_tag: effDecision === "SLASHED_MALICIOUS_HARM" ? "SLASHED_MALICIOUS_HARM" : (nextMalice > 0 ? (nextRedeem > 0 ? "PROBATION_REDEEMING" : "REDEEMED_HISTORICAL_SCAR") : wsNorm.behavioral_tag),
        cumulative_delta_bp: (wsNorm.redemption_units_owed > 0 && nextRedeem === 0) ? 0 : (wsNorm.cumulative_delta_bp + delta),
        noise_cusum: nextNoise,
        probe_llr: nextLlr,
        historical_malice_flags: nextMalice,
        redemption_units_owed: nextRedeem,
        probation_epochs_owed: nextProb,
        reserve_forfeited: nextForfeit,
        broker_stage2_attested: true,
        applied_dispositions: applied,
        inflight_stage1_kzn_id: (wsNorm.inflight_stage1_kzn_id && wsNorm.inflight_stage1_kzn_id.toLowerCase() === kidLower) ? null : wsNorm.inflight_stage1_kzn_id,
        updated_at_ms: _s2NowMs
      };

      const postNorm = normalizeCcclpWalletState(updatedWs, _s2NowMs);

      const storedDisp = {
        ...canonicalDisp,
        decision: effDecision,
        effective_score_bp: postNorm.effective_score_bp,
        poc_units_attributed: (effDecision === "SLASHED_MALICIOUS_HARM" || effDecision === "REJECTED_JUNK_VOICE_SLASH") ? 0 : (canonicalDisp.poc_units_attributed ?? 0),
        standing_delta_bp: delta,
        voice_weight_bps: postNorm.voice_weight_bps,
        behavioral_tag: postNorm.behavioral_tag,
        noise_cusum: postNorm.noise_cusum,
        probe_llr: postNorm.probe_llr,
        historical_malice_flags: postNorm.historical_malice_flags,
        redemption_units_owed: postNorm.redemption_units_owed
      };

      if (kvCfg) { try { await kvWriteJson(kvCfg, "contrib:stage2:" + kidLower, storedDisp, CLAIM_COMMITMENT_TTL_SEC); } catch {} } else if (dualCmd) { try { await dualCmd("SET", "contrib:stage2:" + kidLower, JSON.stringify(storedDisp), "EX", CLAIM_COMMITMENT_TTL_SEC); } catch {} }
      _stage2DispositionIndex.set(kidLower, storedDisp);
      // Wave R32: Dequeue from Stage-1 batch pending queue after Stage-2 disposition persistence
      await dequeueStage1PendingId(kid, kvCfg, dualCmd);

      if (wKeys.length > 0) {
        await writeCcclpWalletState(wKeys, updatedWs, kvCfg, dualCmd, _s2Ns);
      }

      _statusVerdictCache.clear();

      return {
        ok: true,
        status: 200,
        kzn_id: kid,
        decision: effDecision,
        persisted: true,
        effective_score_bp: postNorm.effective_score_bp,
        voice_weight_bps: postNorm.voice_weight_bps,
        standing_delta_bp: delta,
        behavioral_tag: postNorm.behavioral_tag,
        noise_cusum: postNorm.noise_cusum,
        probe_llr: postNorm.probe_llr,
        historical_malice_flags: postNorm.historical_malice_flags,
        redemption_units_owed: postNorm.redemption_units_owed,
        redemption_credited: _redemptionCredited,
        bureau_status: postNorm.bureau_status,
        bureau_label: postNorm.bureau_label,
        seal_freshness: postNorm.seal_freshness,
        active_bonus_bp: postNorm.active_bonus_bp,
        decayed_bonus_bp: postNorm.decayed_bonus_bp,
        epoch_positive_units: postNorm.epoch_positive_units,
        lifetime_verified_units: postNorm.lifetime_verified_units,
        last_verified_work_sec: postNorm.last_verified_work_sec,
        ever_sealed_6000: postNorm.ever_sealed_6000,
        sim_mode: hasSimSec,
        pii_bytes: 0
      };
    }

    // Already applied disposition — return idempotent success
    _statusVerdictCache.clear();
    return { ok: true, status: 200, kzn_id: kid, decision: canonicalDisp.decision, persisted: true, pii_bytes: 0 };
  }

  if (mode === "stage1_verdict") {
    const v = body?.verdict;
    const kid = String(v?.kzn_id || "").trim();
    const canonicalVerdict = {
      ast_digest: String(v?.ast_digest ?? ""),
      challenge_id: String(v?.challenge_id ?? ""),
      error_code: v?.error_code === null || v?.error_code === undefined ? null : String(v.error_code),
      graded_at: String(v?.graded_at ?? ""),
      grader_version: String(v?.grader_version ?? ""),
      kzn_id: kid,
      ok: Boolean(v?.ok),
    };
    const expected = createHmac("sha256", secret).update(JSON.stringify({ mode: "stage1_verdict", ts, verdict: canonicalVerdict }), "utf8").digest();
    if (!timingSafeEqual(Buffer.from(providedHex, "hex"), expected)) {
      return { ok: false, status: 401, code: "ERR_STAGE1_HMAC_INVALID", pii_bytes: 0 };
    }
    if (!/^KZN-\d{8}-[A-F0-9]{6}$/i.test(kid)) {
      return { ok: false, status: 400, code: "INVALID_KZN_ID", pii_bytes: 0 };
    }
    const kidLower = kid.toLowerCase();
    _stage1VerdictIndex.set(kidLower, canonicalVerdict);
    let persisted = false;
    if (kvCfg) {
      try {
        const res = await kvWriteJson(kvCfg, "contrib:verdict:" + kidLower, canonicalVerdict, CLAIM_COMMITMENT_TTL_SEC);
        persisted = res === "OK" || res === true || res?.ok === true;
      } catch {}
    } else if (dualCmd) {
      try {
        const res = await dualCmd("SET", "contrib:verdict:" + kidLower, JSON.stringify(canonicalVerdict), "EX", CLAIM_COMMITMENT_TTL_SEC);
        persisted = res === "OK" || res === true || res?.ok === true;
      } catch {}
    }
    if (!persisted) {
      _stage1VerdictIndex.delete(kidLower);
      return { ok: false, status: 503, code: "ERR_STAGE1_VERDICT_PERSIST_FAILED", error: "Stateful Stage-1 verdict persistence failed; retry verdict push.", persisted: false, pii_bytes: 0 };
    }
    // Wave R32: Dequeue from Stage-1 batch pending queue after verdict persistence (contrib:pending:<kidLower> stays intact for hydration)
    await dequeueStage1PendingId(kid, kvCfg, dualCmd);
    _statusVerdictCache.clear();
    if (canonicalVerdict.ok === true) {
      const kidUpper = kid.toUpperCase();
      const cur = await readStage1PulseStats(kvCfg, dualCmd);
      if (!cur.seen_ids.includes(kidUpper)) {
        const nextSeen = [...cur.seen_ids, kidUpper].slice(-200);
        const nextRoot = "0x" + createHash("sha256").update(cur.switchboard_commitment_root + "|" + kidUpper + "|" + canonicalVerdict.ast_digest, "utf8").digest("hex");
        const nextStats = { stage1_graded_pass_total: cur.stage1_graded_pass_total + 1, seen_ids: nextSeen, last_graded_at: canonicalVerdict.graded_at, switchboard_commitment_root: nextRoot, pii_bytes: 0 };
        _stage1PulseStats = nextStats;
        if (kvCfg) { try { await kvWriteJson(kvCfg, STAGE1_PULSE_STATS_KEY, nextStats, CLAIM_COMMITMENT_TTL_SEC); } catch {} }
        else if (dualCmd) { try { await dualCmd("SET", STAGE1_PULSE_STATS_KEY, JSON.stringify(nextStats), "EX", CLAIM_COMMITMENT_TTL_SEC); } catch {} }
      }
    }

    // R26 CCCLP: Clear inflight wallet state on verdict
    let pendingItemV = _stage1PendingIndex.get(kidLower) || null;
    if (!pendingItemV && kvCfg) {
      try {
        const r = await kvReadJson(kvCfg, "contrib:pending:" + kidLower);
        if (r.ok && r.value && typeof r.value === "object") pendingItemV = r.value;
      } catch {}
    }
    if (!pendingItemV && dualCmd) { try { const rv = await dualCmd("GET", "contrib:pending:" + kidLower); const pv = typeof rv === "string" ? JSON.parse(rv) : rv; if (pv && typeof pv === "object") pendingItemV = pv; } catch {} }
    const rcptItemV = _kznIdIndex.get(kidLower)?.receipt || null;
    const wKeysV = [...new Set([pendingItemV?.claimer_key_hash, rcptItemV?.claimer_key_hash, pendingItemV?.claim_commitment, rcptItemV?.claim_commitment].filter(Boolean))];
    if (wKeysV.length > 0) {
      const wsV = await readCcclpWalletState(wKeysV, kvCfg, dualCmd);
      if (wsV && wsV.inflight_stage1_kzn_id && wsV.inflight_stage1_kzn_id.toLowerCase() === kidLower) {
        const updatedWsV = { ...wsV, inflight_stage1_kzn_id: null, updated_at_ms: Date.now() };
        await writeCcclpWalletState(wKeysV, updatedWsV, kvCfg, dualCmd);
      }
    }
    
    return { ok: true, status: 200, kzn_id: kid, persisted: true, pii_bytes: 0 };
  }

  return { ok: false, status: 400, code: "INVALID_STAGE1_MODE", pii_bytes: 0 };
}

export default async function handler(req, res) {
  if (applyContributionsCors(req, res)) {
    return;
  }
  const method = String(req?.method || "GET").toUpperCase();

  applyRateLimitHeaders(res, { limit: CONTRIB_DAILY_LIMIT, remaining: CONTRIB_DAILY_LIMIT, resetSeconds: 86400 });
  if (method === "GET") {
    // Wave DM-3 Zero-Leak Guard: reject ANY claim[_-]secret query param at the very top of GET handler
    const queryParams = new URL(req.url, `http://${req.headers.host || 'localhost'}`).searchParams;
    for (const [key] of queryParams) {
      if (/^claim[_-]?secret$/i.test(key)) {
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.status(400).json({
          ok: false,
          status: 400,
          code: "CLAIM_SECRET_FORBIDDEN_IN_GET_QUERY",
          error: "claim_secret forbidden in GET query; use POST action=verify_claim.",
          pii_bytes: 0,
        });
        return;
      }
    }

    // Wave DM-2: Check for claim_commitment or receipt_sha256 in query params
    const claimCommitmentParam = queryParams.get('claim_commitment');
    const receiptSha256Param = queryParams.get('receipt_sha256');
    const kznIdParam = queryParams.get('kzn_id') || queryParams.get('kznId') || queryParams.get('receipt_id') || queryParams.get('receiptId') || queryParams.get('contribution_id') || queryParams.get('contributionId') || queryParams.get('ticket_id') || queryParams.get('id');

    // CCCLP Edge Precheck: GET mode=ccclp_precheck returns descriptor
    const modeParam = queryParams.get('mode');
    if (modeParam === 'ccclp_precheck') {
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.status(200).json(getCcclpEdgeDescriptor());
      return;
    }

    
    if (claimCommitmentParam || receiptSha256Param || kznIdParam) {
      res.setHeader("Cache-Control", "no-store");
      
      const _getSim = verifyDogfoodSimHeaders(req.headers || {}, { method: "GET", path: "/api/contributions", target: kznIdParam || claimCommitmentParam || receiptSha256Param || "", secret: String(process.env.GRADER_CAPABILITY_SECRET || "").trim(), realNowSec: Math.floor(Date.now() / 1000) });
      const result = await verifyClaimOrReceiptStatus({
        claim_commitment: claimCommitmentParam,
        kzn_id: kznIdParam,
        receipt_sha256: receiptSha256Param,
      }, { kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL, kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN, namespace: (_getSim.ok && _getSim.isSim) ? "dogfood-sim" : "wallet", ...((_getSim.ok && _getSim.isSim) ? { now: _getSim.simNowSec * 1000 } : {}) });
      
      if (result.ok) {
        result.poc_expectation_summary = buildPocExpectationSummary({
          stage: result.stage || null,
          claimCommitment: result.claim_commitment || null,
          isV2Zk: result.claim_commitment_version === "v2"
        });
      }
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.status(result.ok ? 200 : 400).json(result);
      return;
    }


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
      ? "Payload exceeds 24 KB safety ceiling."
      : "Malformed JSON payload.";
    res.status(400).json({ ok: false, code: "INVALID_CONTRIBUTION_PAYLOAD", error: msg });
    return;
  }

  // CCCLP Edge Precheck: POST mode=ccclp_precheck runs validator
  const urlQueryMode = new URL(req.url, `http://${req.headers.host || 'localhost'}`).searchParams.get('mode');
  if (urlQueryMode === 'ccclp_precheck' || body?.mode === 'ccclp_precheck') {
    const precheckResult = precheckCcclpStarterPayload({
      challenge_id: body?.challenge_id,
      solution_payload: body?.solution_payload ?? body?.submission,
      claimer_signer: body?.claimer_signer
    });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(precheckResult.ok ? 200 : 422).json(precheckResult);
    return;
  }


  // Wave R21: Stage-1 broker actions (HMAC-gated) routed before verify_claim
  if (body && (body.mode === "stage1_pull_pending" || body.mode === "stage1_verdict" || body.mode === "stage2_disposition")) {
    const s1Result = await handleStage1BrokerAction(body, {
      kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL,
      kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN,
    });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(s1Result.ok ? 200 : s1Result.status).json(s1Result);
    return;
  }

  // Wave DM-3: Handle POST action=verify_claim with Cache-Control: no-store
  if (body && body.action === "verify_claim") {
    res.setHeader("Cache-Control", "no-store");
    
    const result = await verifyClaimOrReceiptStatus({
      claim_commitment: body.claim_commitment,
      receipt_sha256: body.receipt_sha256,
      claim_secret: body.claim_secret,
    }, { 
      kvUrl: process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL, 
      kvToken: process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN,
      allowPostSecret: true  // Enable POST preimage timingSafeEqual check
    });
    
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(result.ok ? 200 : 400).json(result);
    return;
  }

  const rawHmacHdr = String(req?.headers?.["x-tanda-dogfood-hmac"] || "").trim().toLowerCase();
  const rawTsHdr = String(req?.headers?.["x-tanda-dogfood-ts"] || "").trim();
  const dogfoodSecret = String(process.env.GRADER_CAPABILITY_SECRET || "").trim();
  const candidateSigner = String(body?.claimer_signer || body?.handle || "").trim().toLowerCase();
  let dogfoodCallerKey = null;
  if (/^[0-9a-f]{64}$/.test(rawHmacHdr) && /^\d+$/.test(rawTsHdr) && dogfoodSecret.length >= 32 && ADDRESS_RE.test(candidateSigner)) {
    const tsSec = Number(rawTsHdr);
    if (Math.abs(Math.floor(Date.now() / 1000) - tsSec) <= 300) {
      const exp = createHmac("sha256", dogfoodSecret).update("TANDA_DOGFOOD_QUOTA_V1|POST|/api/contributions|" + candidateSigner + "|" + rawTsHdr, "utf8").digest();
      if (timingSafeEqual(Buffer.from(rawHmacHdr, "hex"), exp)) {
        dogfoodCallerKey = "dogfood:" + candidateSigner;
      }
    }
  }
  const ipCallerKey = dogfoodCallerKey || `ip:${extractIpKey(req)}`;
  const handleKey = ADDRESS_RE.test(candidateSigner) ? `w:${candidateSigner}` : null;

  const rawIdem = req?.headers?.["idempotency-key"] ?? req?.headers?.["Idempotency-Key"] ?? "";
  const idempotencyKey = Array.isArray(rawIdem) ? String(rawIdem[0] || "").trim() : String(rawIdem || "").trim();
  if (idempotencyKey && (idempotencyKey.length > 128 || !/^[\x21-\x7E]+$/.test(idempotencyKey))) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(400).json({ ok: false, code: "INVALID_IDEMPOTENCY_KEY", error: "Idempotency-Key must be 1 to 128 printable ASCII characters." });
    return;
  }
  if (idempotencyKey) {
    res.setHeader("Idempotency-Key", idempotencyKey);
  }
  const reqUrl = String(req?.url || "");
  const sandboxQuery = req?.query?.sandbox === "1" || /[?&]sandbox=1(?:&|$)/.test(reqUrl);
  const _postSim = verifyDogfoodSimHeaders(req?.headers || {}, { method: "POST", path: "/api/contributions", target: candidateSigner, secret: dogfoodSecret, realNowSec: Math.floor(Date.now() / 1000) });
  const _effCallerKey = (_postSim.ok && _postSim.isSim) ? ("dogfood:" + candidateSigner) : ipCallerKey;
  const _effNs = (_postSim.ok && _postSim.isSim) ? "dogfood-sim" : "wallet";
  const _effSimSec = (_postSim.ok && _postSim.isSim) ? _postSim.simNowSec : null;
  if (_effNs === "dogfood-sim" && body && typeof body === "object") body.leaf_origin = "internal_swarm_dogfood";
  const result = await evaluateContribution(body, { callerKey: _effCallerKey, handleKey, idempotencyKey, sandbox: sandboxQuery, namespace: _effNs, simNowSec: _effSimSec });

  // X402 postage gate for daily limit exceeded (strictly AFTER airlock inside evaluateContribution)
  if (result.status === 429 && result.code === "contrib_daily_limit_reached") {
    const pg = evaluateAndVerifyPostage({
      req,
      rawBody: JSON.stringify(body || {}),
      actor: body?.actor,
      intent: body?.intent,
      band: body?.band,
      dailyCount: 6,
      hourlyMcpCount: 0,
      airlockPassed: true,
    });

    if (!pg.allow && pg.paymentRequiredHeader) {
      res.setHeader("PAYMENT-REQUIRED", pg.paymentRequiredHeader);
    }

    // Return HTTP 402 for autonomous agents or when postage header is present
    if (
      body?.actor === "AUTONOMOUS_AGENT" ||
      String(req?.headers?.["x-x402-postage"] || "") === "1" ||
      Boolean(req?.headers?.["payment-signature"] || req?.headers?.["PAYMENT-SIGNATURE"])
    ) {
      const postageResult = {
        ...result,
        status: 402,
        code: "x402_micro_postage_required",
        payment_required: true,
        d_pot_d_postage: 0,
        usdc_to_torch0: 0,
      };
      res.status(402).json(postageResult);
      return;
    }
    // Otherwise, fall through to default 429 legacy behavior
  }
  if (result?.ok && !result.deduped && !sandboxQuery) {
    void fireWakeWebhook(result.receipt, { source: "api/contributions" });
  }
  if (result?.quota) {
    applyRateLimitHeaders(res, {
      limit: result.quota.daily_limit,
      remaining: result.quota.remaining_24h,
      resetSeconds: result.status === 429 ? (result.retry_after_seconds || 3600) : 86400,
    });
  }
  if (result.status === 429) {
    res.setHeader("Retry-After", String(result.retry_after_seconds || 3600));
  }
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.status(result.status).json(result);
}

// ── Firewall Outcome Receipt (tandahbs-firewall-outcome/v1) ─────────────
const _fwOutcomeSeen = new Map();
const _fwPaytoCache = new Map();

export async function recordFirewallOutcome(raw = {}, opts = {}) {
  const txHashRaw = typeof raw.tx_hash === 'string' ? raw.tx_hash.trim() : '';
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHashRaw)) {
    return { ok: false, status: 400, code: 'INVALID_FIREWALL_OUTCOME', pii_bytes: 0 };
  }
  const txLc = txHashRaw.toLowerCase();

  const chainId = Number(raw.chain_id);
  if (![480, 8453, 1, 10, 137, 42161].includes(chainId)) {
    return { ok: false, status: 400, code: 'INVALID_FIREWALL_OUTCOME', pii_bytes: 0 };
  }

  const outcome = typeof raw.outcome === 'string' ? raw.outcome.trim() : '';
  if (!['delivered', 'default_schema_mismatch', 'http_timeout'].includes(outcome)) {
    return { ok: false, status: 400, code: 'INVALID_FIREWALL_OUTCOME', pii_bytes: 0 };
  }

  // Dedupe check
  const dedupeKey = 'contrib:fw_outcome:' + txLc;
  let seen = _fwOutcomeSeen.has(txLc);
  if (!seen) {
    try {
      const r = await dualCmd('GET', dedupeKey);
      if (r && r.ok) seen = true;
    } catch (_) {}
  }
  const deduped = seen;

  // Pay-to cache for delivered outcomes
  let credited_units = 0;
  let standing_delta_bp = 0;
  const bucket = outcome === 'delivered' ? 'actions' : 'remediations';
  const usd_weight_factor = 0;

  if (outcome === 'delivered') {
    const serviceOriginRaw = typeof raw.service_origin === 'string' ? raw.service_origin.trim().toLowerCase() : '';
    const payToRaw = typeof raw.pay_to === 'string' ? raw.pay_to.trim() : '';

    if (serviceOriginRaw.length > 0 && serviceOriginRaw.length <= 200 && /^0x[0-9a-fA-F]{40}$/.test(payToRaw)) {
      const payToLc = payToRaw.toLowerCase();
      // SHA-256 hash of service_origin_lower for cache key
      const encoder = new TextEncoder();
      const hashBuf = await crypto.subtle.digest('SHA-256', encoder.encode(serviceOriginRaw));
      const hashHex = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
      const cacheKey = 'fw:payto:' + hashHex.slice(0, 16);

      _fwPaytoCache.set(cacheKey, {
        pay_to: payToLc,
        chain_id: chainId,
        updated_at_ms: Date.now()
      });
    }
  }

  // Standing gain for non-duplicate valid reporter_signer
  const reporterSigner = typeof raw.reporter_signer === 'string' ? raw.reporter_signer.trim() : '';
  if (!deduped && /^0x[0-9a-fA-F]{40}$/.test(reporterSigner)) {
    try {
      const standingResult = await applyEpochStandingGain({
        signer: reporterSigner,
        units: 0.1,
        usd_weight_factor: 0,
        bucket: bucket
      });
      if (standingResult && standingResult.ok) {
        credited_units = 0.1;
        standing_delta_bp = standingResult.standing_delta_bp || 0;
      }
    } catch (_) {}
  }

  // Mark as seen
  _fwOutcomeSeen.set(txLc, true);
  try {
    await dualCmd('SET', dedupeKey, '1', { ex: 7776000 });
  } catch (_) {}

  return {
    ok: true,
    status: 200,
    schema: 'tandahbs-firewall-outcome/v1',
    tx_hash: txLc,
    chain_id: chainId,
    outcome,
    deduped,
    credited_units,
    standing_delta_bp,
    bucket,
    usd_weight_factor: 0,
    poc_bucket_weights_pct: { proposals: 6, votes: 8, solutions: 38, actions: 14, approvals: 12, remediations: 22 },
    pii_bytes: 0
  };
}
