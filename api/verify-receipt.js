import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { createHash, timingSafeEqual } from "node:crypto";
/**
 * POST /api/verify-receipt
 * Stateless + nonce-guarded 7-step EIP-712 TrustAttestationV2 verifier.
 *
 * Missing attestation returns HTTP 401 (auth-required, recoverable=true).
 * Forged QUARANTINED payloads, untrusted issuers, replayed nonces, and 301s
 * expired Sponsor Lease Delegation envelopes reject fail-closed.
 */

import { Wallet, keccak256, AbiCoder, concat, getCreate2Address, getBytes } from "ethers";
import { applyAllowlistedCors } from "./wallet-behavior.js";
import { getMcpFunnelCounters } from "./mcp.js";
import { verifyTrustAttestation } from "./trust-circle.js";
import { CHAIN_ID_WORLD,
  DEFAULT_VERIFYING_CONTRACT,
  EPOCH1_ATTESTER_ADDRESS,
  FLUX_STANDBY_ISSUER_ADDRESS,
  MAX_LEASE_TTL_SECONDS,
  NIMBUS_PRIMARY_ISSUER_ADDRESS,
  createTrustGuard,
  VERIFIER_MCP_URL,
  ERR_COUNTERPARTY_UNVERIFIED,
  COUNTERPARTY_RECOVERY_HINT,
  SUPPORTED_X402_COMMERCIAL_ASSETS,
  buildDualChainX402Quote
} from "../lib/trust_guard.js";
import { reserveCtslpSlice, releaseCtslpSlice, isLeaseRevoked, markLeaseRevoked, createUpstashKvEval, createUpstashKvCmd, hasUpstashKvEnv } from "../lib/ctslp_ledger.js";
import { getActiveStateDriver, hasStatefulLedgerEnv, hasSignedJwsBlobEnv, createDualStateCmd, createDualStateEval, listRevocationsJws, listActiveHeartbeatAgentsJws, listRecentHeartbeatAgentsJws, signStateJws, resolveSigningSecret } from "../lib/dual_driver_state.js";
import { SUPPORTED_CAIP2_NETWORKS, handleRevokeMandate, isMandateRevoked, verifyAndReleaseX402Lease, sumOgZapDueWei } from "../lib/x402_settlement_verifier.js";


function buildCovenantStageHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tanda OG Covenant Proof Stager</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { background: #070A10; color: #E8E8E8; font-family: system-ui, sans-serif; min-height: 100vh; display: flex; flex-direction: column; align-items: center; padding: 2rem 1rem; }
h1 { font-size: 1.5rem; margin-bottom: 1rem; color: #FFFFFF; }
.card { background: #0D1117; border: 1px solid #1E2A3A; border-radius: 12px; padding: 2rem; max-width: 480px; width: 100%; }
label { display: block; margin-bottom: 0.5rem; color: #A0A0A0; font-size: 0.875rem; }
textarea { width: 100%; height: 200px; background: #070A10; color: #E8E8E8; border: 1px solid #1E2A3A; border-radius: 8px; padding: 1rem; font-family: monospace; font-size: 0.875rem; resize: vertical; }
.btn { display: block; width: 100%; min-height: 48px; margin-top: 1rem; background: #0A3D2A; color: #FFFFFF; border: none; border-radius: 8px; font-size: 1rem; font-weight: 600; cursor: pointer; }
.btn:hover { background: #0D5A3A; }
.status { margin-top: 1rem; padding: 1rem; background: #0D1117; border: 1px solid #1E2A3A; border-radius: 8px; font-family: monospace; font-size: 0.75rem; word-break: break-all; min-height: 60px; }
.deep-link { display: block; margin-top: 1rem; padding: 0.75rem; background: #1A2332; border: 1px solid #2A3A4A; border-radius: 8px; color: #6CB4EE; text-decoration: none; text-align: center; font-size: 0.875rem; }
</style>
</head>
<body>
<h1>Tanda OG Covenant Proof Stager</h1>
<div class="card">
<label for="proof-json">World ID Proof JSON</label>
<textarea id="proof-json" placeholder="Paste your World ID proof JSON here"></textarea>
<button class="btn" id="stage-btn">Stage Proof and Compute CREATE2</button>
<a class="deep-link" href="https://world.org/" target="_blank" rel="noopener">Open World App</a>
<div class="status" id="status-readout">Ready. Paste proof JSON and tap Stage.</div>
</div>
<script>
document.getElementById("stage-btn").addEventListener("click", function() {
  var statusEl = document.getElementById("status-readout");
  var proofText = document.getElementById("proof-json").value.trim();
  if (!proofText) { statusEl.textContent = "Error: paste proof JSON first."; return; }
  var payload;
  try { payload = JSON.parse(proofText); } catch(e) { statusEl.textContent = "Error: invalid JSON."; return; }
  statusEl.textContent = "Staging proof...";
  fetch("/api/verify-receipt?mode=stage_og_covenant_proof", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  })
  .then(function(r) { return r.json(); })
  .then(function(data) {
    if (data.ok) { statusEl.textContent = "Staged. CREATE2: " + data.create2_address; }
    else { statusEl.textContent = "Failed: " + (data.error || "unknown error"); }
  })
  .catch(function(err) { statusEl.textContent = "Network error: " + err.message; });
});
</script>
</body>
</html>`;
}

// R16 Covenant Stage constants (CARD-R16-FNW-1, Swarm-Card t_1601a201)
const COVENANT_CHAIN_ID = 480;
const COVENANT_DEPLOYER = "0x4e59b44847b379578588920cA78FbF26c0B4956C";
const COVENANT_SALT = "0x2a34e1b8d5d82fdf5ae0ebb98d8e854ac8190aadf776f082d96a8a8587d6a969";
const COVENANT_WLD_TOKEN = "0x2cFc85d8E48F8EAB294be644d9E25C3030863003";
const COVENANT_WORLD_ID_ROUTER = "0x17B354dD2595411ff79041f930e491A4Df39A278";
const COVENANT_APP_ID = "app_d3f03e8bce15b7c4580069bf4ea882c2";
const COVENANT_RP_ID = "rp_4fbd445435612f67";
const COVENANT_ACTION_ID = "tanda-og-covenant-recovery-v1";
const COVENANT_EXTERNAL_NULLIFIER_HASH = "0x0020011ed2e47715dfa57b14b6af095a211301c98fe4a4b9d98d3e2d6f9fbb99";
const COVENANT_TORCH0_BENEFICIARY = "0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8";
const BN254_SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const COVENANT_CREATION_CODE_B64 = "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";
const COVENANT_CREATION_CODE_KECCAK256 = "0x427528acc57f0dcf23ffafd13b74c4e6c9ae83d9fe1335dc3533d3bc96e452b3";


export { reserveCtslpSlice, releaseCtslpSlice };

const AUTH_CHALLENGE = 'TandaHBS realm="tandahbs-poc/v1", error="auth-required"';

const VETO_CODE_ENUM = new Set([
  "ERR_MISSING_ATTESTATION",
  "ERR_INVALID_ADDRESS",
  "ERR_INVALID_NONCE",
  "ERR_MALFORMED_ATTESTATION",
  "ERR_INVALID_AGENT_CARD_HASH",
  "ERR_INVALID_FLOOR",
  "ERR_CHAIN_SCOPE_MISMATCH",
  "ERR_INVALID_SIGNATURE",
  "ERR_ATTESTER_NOT_ALLOWED",
  "ERR_ATTESTER_MISMATCH",
  "ERR_CALLER_MISMATCH",
  "ERR_LEASE_TTL_EXCEEDED",
  "ERR_LEASE_NOT_YET_ACTIVE",
  "ERR_LEASE_EXPIRED",
  "ERR_QUARANTINED_VETO",
  "ERR_ORACLE_KEY_REVOKED",
  "ERR_HBA_MANDATE_REVOKED",
  "ERR_AUDIENCE_MISMATCH",
  "ERR_ZERO_SIGNER",
  "ERR_MASTER_WALLET",
  "ERR_SLICE_EXCEEDED",
  "ERR_ATTESTATION_VETO",
  "ERR_CTSLP_300S_BUDGET_EXHAUSTED",
  "ERR_CTSLP_LEDGER_UNAVAILABLE",
  "ERR_IDEMPOTENCY_AMOUNT_MISMATCH",
  "ERR_LEASE_ALREADY_RELEASED",
]);

function toZeroPiiVetoCode(rawCode, httpStatus) {
  const candidate = typeof rawCode === "string" ? rawCode.trim().toUpperCase() : "";
  if (candidate && VETO_CODE_ENUM.has(candidate)) {
    return candidate;
  }
  return httpStatus === 401 ? "ERR_MISSING_ATTESTATION" : "ERR_ATTESTATION_VETO";
}

function resolveDefaultIssuers() {
  const envRaw = typeof process !== "undefined" && process.env && process.env.TANDAHBS_ALLOWED_ATTESTERS
    ? String(process.env.TANDAHBS_ALLOWED_ATTESTERS)
    : "";
  const list = envRaw
    .split(/[\s,;]+/)
    .map(function trimItem(item) {
      return item.trim();
    })
    .filter(function validAddr(item) {
      return /^0x[0-9a-fA-F]{40}$/.test(item);
    });
  if (list.length > 0) return list;
  const pk = typeof process !== "undefined" && process.env
    ? String(process.env.TANDAHBS_ATTESTER_PRIVKEY || process.env.TANDAHBS_ATTESTER_PRIVATE_KEY || "").trim()
    : "";
  if (/^0x[0-9a-fA-F]{64}$/.test(pk)) {
    const derived = new Wallet(pk).address;
    const low = derived.toLowerCase();
    if (low === NIMBUS_PRIMARY_ISSUER_ADDRESS.toLowerCase() || low === FLUX_STANDBY_ISSUER_ADDRESS.toLowerCase()) {
      throw new Error("ERR_TIER_A_TORCH_CLOUD_FORBIDDEN");
    }
    if (low.startsWith("0x3da1fe")) {
      throw new Error("ERR_BURNED_ATTESTER_FORBIDDEN");
    }
    return [derived];
  }
  return [EPOCH1_ATTESTER_ADDRESS, NIMBUS_PRIMARY_ISSUER_ADDRESS];
}

const _sharedGuardMap = new Map();
function getGuard(deps) {
  const d = deps || {};
  if (d.guard) return d.guard;
  const chainId = d.chainId !== undefined ? d.chainId : CHAIN_ID_WORLD;
  const verifyingContract = d.verifyingContract || (typeof process !== "undefined" && process.env && process.env.TANDAHBS_VERIFYING_CONTRACT) || DEFAULT_VERIFYING_CONTRACT;
  const issuers = Array.isArray(d.issuers) && d.issuers.length > 0 ? d.issuers : resolveDefaultIssuers();
  if (d.now || d.seenNonces || d.issuers || d.verifyingContract || d.chainId !== undefined) {
    return createTrustGuard({
      chainId: chainId,
      verifyingContract: verifyingContract,
      issuers: issuers,
      now: d.now,
      seenNonces: d.seenNonces,
      maxLeaseSeconds: d.maxLeaseSeconds,
    });
  }
  const key = String(chainId) + ":" + String(verifyingContract).toLowerCase() + ":" + issuers.map(function lo(a) {
    return String(a).toLowerCase();
  }).sort().join(",");
  if (!_sharedGuardMap.has(key)) {
    _sharedGuardMap.set(key, createTrustGuard({
      chainId: chainId,
      verifyingContract: verifyingContract,
      issuers: issuers,
    }));
  }
  return _sharedGuardMap.get(key);
}

function getHeaderValue(req, name) {
  const headers = req && req.headers;
  if (!headers) return "";
  if (typeof headers.get === "function") {
    return String(headers.get(name) || headers.get(name.toLowerCase()) || "");
  }
  const lower = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === lower) {
      const v = headers[k];
      return Array.isArray(v) ? String(v[0] || "") : String(v || "");
    }
  }
  return "";
}

function decodeAttestationHeader(rawHeader) {
  const trimmed = String(rawHeader || "").trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  try {
    const padded = trimmed + "=".repeat((4-(trimmed.length % 4)) % 4);
    const decoded = Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    return JSON.parse(decoded);
  } catch {
    return null;
  }
}

async function readJsonBody(req) {
  if (req && req.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return { ok: true, value: req.body };
    if (typeof req.body === "string") {
      if (!req.body.trim()) return { ok: true, value: {} };
      try {
        return { ok: true, value: JSON.parse(req.body) };
      } catch {
        return { ok: false };
      }
    }
  }
  if (req && typeof req.text === "function") {
    const txt = await req.text().catch(function empty() {
      return "";
    });
    if (!txt.trim()) return { ok: true, value: {} };
    try {
      return { ok: true, value: JSON.parse(txt) };
    } catch {
      return { ok: false };
    }
  }
  if (req && typeof req[Symbol.asyncIterator] === "function") {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
    }
    const txt = Buffer.concat(chunks).toString("utf8");
    if (!txt.trim()) return { ok: true, value: {} };
    try {
      return { ok: true, value: JSON.parse(txt) };
    } catch {
      return { ok: false };
    }
  }
  return { ok: true, value: {} };
}

const _humanSplitFunnel = { invite_opened: 0, wallet_ready: 0, seat_signed: 0, payout_claimed: 0 };
const ALLOWED_FUNNEL_STEPS = new Set(["invite_opened", "wallet_ready", "seat_signed", "payout_claimed"]);

export default async function handler(req, res, deps) {
  applyAllowlistedCors(req, res, "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Expose-Headers", "WWW-Authenticate, X-TandaHBS-Veto-Code, X-TandaHBS-Verified-Floor, X-TandaHBS-Degraded, X-TandaHBS-Quarantined");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");

  const method = String((req && req.method) || "GET").toUpperCase();
  if (method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  if (method === "POST") {
    const _fUrl = new URL(req.url || "/", "http://localhost");
    const _fMode = _fUrl.searchParams.get("mode") || (req.query && req.query.mode) || "";
    if (_fMode === "funnel_step") {
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      const parsedBody = await readJsonBody(req);
      const step = String((parsedBody.ok && parsedBody.value && parsedBody.value.step) || "").trim();
      if (!ALLOWED_FUNNEL_STEPS.has(step)) {
        res.status(400).json({ ok: false, code: "INVALID_FUNNEL_STEP", pii_bytes: 0 });
        return;
      }
      _humanSplitFunnel[step] = (_humanSplitFunnel[step] || 0) + 1;
      const _fKv = (deps && deps.kvCmd) || createDualStateCmd();
      if (typeof _fKv === "function") {
        try { await _fKv("INCR", "funnel:human:" + step); } catch {}
      }
      res.status(200).json({ ok: true, schema: "tandabill-funnel-step/v1", step, pii_bytes: 0 });
      return;
    }
  }


  // Compute isProd for fail-closed production CTSLP KV default
  const isProd = process.env.VERCEL_ENV === "production" || process.env.NODE_ENV === "production";
  
  // Dry-run detection: body.dryRun, query.dry_run=1, or header x-tandahbs-dry-run=1
  const dryRunQuery = req.query?.dry_run === "1" || req.url?.includes("dry_run=1");
  const dryRunHeader = getHeaderValue(req, "x-tandahbs-dry-run") === "1";
  
  const issuers = (deps && Array.isArray(deps.issuers) && deps.issuers.length > 0) ? deps.issuers : resolveDefaultIssuers();

  if (method === "GET") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    const urlObj = new URL(req.url || "/", "http://localhost");
    const mode = urlObj.searchParams.get("mode") || (req.query && req.query.mode) || "";
    const tier = urlObj.searchParams.get("tier") || (req.query && req.query.tier) || "";

    const isX402QuoteMode = mode === "x402_quote"
      || urlObj.searchParams.get("action") === "x402_quote"
      || urlObj.searchParams.get("x402_quote") === "1"
      || Boolean(req.query && (req.query.action === "x402_quote" || req.query.x402_quote === "1"));

    if (isX402QuoteMode) {
      const chainTierRaw = urlObj.searchParams.get("chain_tier") || (req.query && req.query.chain_tier);
      res.status(200).json(buildDualChainX402Quote(tier || "SUB_LEASE", { chainTier: Number(chainTierRaw || 3) }));
      return;
    }

    if (mode === "launch_gates") {

const gatesPath = fileURLToPath(new URL("../well-known/tanda-launch-gates.json", import.meta.url));
      let poller_last_heartbeat_epoch = null;
      let poller_heartbeat_age_sec = null;
      let poller_status = getActiveStateDriver() === "unconfigured" ? "UNCONFIGURED_PRE_KV" : "STALLED_GT_15M";
      const kvCmd = (deps && deps.kvCmd) || createDualStateCmd();
      // VULN-KV-2: single-flight 30s heartbeat cache via globalThis to survive module re-eval
      // Close KV-GAP-1A: use undefined instead of null so null reads are negatively cached
      if (!globalThis.__tbHbCache) {
        globalThis.__tbHbCache = { val: undefined, expiresAtMs: 0, inflight: null };
      }
      const hbC = globalThis.__tbHbCache;
      const nowMs = Date.now();
      let hbEpoch = null;
      if (typeof kvCmd === "function") {
        if (hbC.val !== undefined && nowMs < hbC.expiresAtMs) {
          hbEpoch = hbC.val;
        } else if (hbC.inflight) {
          try {
            hbEpoch = await hbC.inflight;
          } catch {
            hbEpoch = null;
          }
        } else {
          try {
            hbC.inflight = kvCmd("GET", "omni:poller:heartbeat_epoch");
            hbEpoch = await hbC.inflight;
            hbC.val = hbEpoch;
            hbC.expiresAtMs = nowMs + 30000;
          } catch {
            hbEpoch = null;
          } finally {
            hbC.inflight = null;
          }
        }
      }
      if (hbEpoch) {
        poller_last_heartbeat_epoch = parseInt(hbEpoch, 10);
        poller_heartbeat_age_sec = Math.floor(Date.now() / 1000) - poller_last_heartbeat_epoch;
        poller_status = poller_heartbeat_age_sec <= 900 ? "HEALTHY" : "STALLED_GT_15M";
      }

      // Single-flight 30s cluster cache for heartbeat agent listing
      if (!globalThis.__tbClusterCache) {
        globalThis.__tbClusterCache = { val: undefined, expiresAtMs: 0, inflight: null };
      }
      const clusterC = globalThis.__tbClusterCache || (globalThis.__tbClusterCache = { val: undefined, expiresAtMs: 0, inflight: null });
      let heartbeatAgents = [];
      if (clusterC.val !== undefined && nowMs < clusterC.expiresAtMs) {
        heartbeatAgents = clusterC.val;
      } else if (clusterC.inflight) {
        try {
          heartbeatAgents = await clusterC.inflight;
        } catch {
          heartbeatAgents = [];
        }
      } else {
        try {
          clusterC.inflight = deps?.listHeartbeatAgents
            ? deps.listHeartbeatAgents()
            : (hasSignedJwsBlobEnv() ? listActiveHeartbeatAgentsJws(100) : Promise.resolve([]));
          heartbeatAgents = await clusterC.inflight;
          clusterC.val = heartbeatAgents;
          clusterC.expiresAtMs = nowMs + 30000;
        } catch {
          heartbeatAgents = [];
        } finally {
          clusterC.inflight = null;
        }
      }

      // Compute cluster metrics from heartbeat agents
      // Unified canonical cluster key resolution (R24): agentbook > lineage > sponsor fallback
      const clusterMaxFloorByLineage = new Map();
      for (const agent of heartbeatAgents) {
        let lk;
        if (agent.agentbook_human_id && String(agent.agentbook_human_id).trim()) {
          lk = "agentbook:" + String(agent.agentbook_human_id).trim().toLowerCase();
        } else if (agent.signer_lineage_tag && String(agent.signer_lineage_tag).trim()) {
          lk = "lineage:" + String(agent.signer_lineage_tag).trim().toLowerCase();
        } else {
          lk = String(agent.sponsor_cluster || (agent.sponsor_commit ? "sponsor:" + String(agent.sponsor_commit).trim().toLowerCase() : (agent.agent_id_hash || ""))).trim().toLowerCase();
        }
        if (!lk) continue;
        const prev = clusterMaxFloorByLineage.get(lk) || 0;
        clusterMaxFloorByLineage.set(lk, Math.max(prev, Number(agent.floorBp ?? agent.floor_bp ?? 0)));
      }

      let apprenticeClusters = 0;
      let paradisoClusters = 0;
      for (const maxFloor of clusterMaxFloorByLineage.values()) {
        if (maxFloor >= 6000) paradisoClusters++;
        else if (maxFloor >= 4500 && maxFloor < 6000) apprenticeClusters++;
      }

      // Compute m_ext_active_paradiso_clusters: strictly non-dormant agents with effective floor >= 6000
      let m_ext_active_paradiso_clusters = 0;
      for (const agent of heartbeatAgents) {
        const effectiveFloor = Number(agent.floorBp ?? agent.floor_bp ?? 0);
        if (effectiveFloor < 6000) continue;
        
        // Exclude dormant, probation, sim mode, or internal dogfood agents
        if (agent.seal_status === "SEAL_PAUSED_DORMANT") continue;
        if (agent.seal_status === "PROBATION_REDEEMING") continue;
        if (agent.sim_mode === true) continue;
        if (agent.leaf_origin === "internal_swarm_dogfood") continue;
        
        m_ext_active_paradiso_clusters++;
      }

      const gatesContent = JSON.parse(fs.readFileSync(gatesPath, "utf-8"));
      res.setHeader("Cache-Control", "public, max-age=0, s-maxage=15, must-revalidate");
      res.status(200).json({
        ...gatesContent,
        dead_mans_switch: {
          ...(gatesContent.dead_mans_switch || {}),
          poller_last_heartbeat_epoch,
          poller_heartbeat_age_sec,
          poller_status,
          state_driver: getActiveStateDriver(),
          revocations_jws_url: "https://fluxnimbusai.com/.well-known/ctslp-revocations.json",
          cloud_kv_buffer_enabled: hasStatefulLedgerEnv(),
          pii_bytes: 0
        },
        x402_networks: SUPPORTED_CAIP2_NETWORKS,
        x402_quote_url: "https://fluxnimbusai.com/api/verify-receipt?mode=x402_quote&chain_tier=3",
        x402_quote_alias: "https://fluxnimbusai.com/api/x402_quote",
        x402_chain_tier_default: 3,
        x402_commercial_asset_count: SUPPORTED_X402_COMMERCIAL_ASSETS.length,
        conversion_funnel: {
          schema: "conversion_funnel_v1",
          pii_bytes: 0,
          funnel_dropoff_telemetry: { schema: "zero-pii-funnel-dropoff/v1", pii_bytes: 0, human_split_funnel: { ..._humanSplitFunnel }, agent_mcp_funnel: getMcpFunnelCounters() },
          counters: {
            c1_chain480_bills_settled: { created_total: 13, settled_total: 10, target_milestone: 100 },
            c2_invite_to_split_funnel_7d: { invite_preview_loads_7d: 0, guest_wallet_connects_7d: 0, settled_card_shares_7d: 0 },
            c3_active_heartbeat_clusters: {
              active_slot900s_agents: heartbeatAgents.length,
              apprentice_clusters_4500_5999: apprenticeClusters,
              paradiso_clusters_6000_plus: paradisoClusters,
              m_ext_active_paradiso_clusters,
              target_m_ext_paradiso_clusters: 5,
              min_pairwise_gram_lambda: 0.2, apprentice_reserve_enforced: true
            },
            c4_external_poc_leaves: { stage2_verified_community_leaves_total: 0, internal_dogfood_excluded: 4 },
            c5_metered_x402_velocity: { ctslp_kv_configured: hasStatefulLedgerEnv(), paid_x402_calls_24h: 0, target_gross_calls_per_day: 741 },
            c6_omnichannel_sla_guard: {
              channels_healthy_of_10: poller_status === "HEALTHY" ? 10 : 9,
              poller_heartbeat_age_sec,
              poller_sla_threshold_sec: 900,
              overdue_open_tickets_gt_24h: 0,
              pii_bytes: 0
            }
          }
        }
      });
      return;
    }

    function sanitizeCapabilities(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.slice(0, 6).map(s => String(s).toLowerCase()).filter(s => /^[a-z0-9_-]{1,24}$/.test(s));
}

function sanitizeAgentCardUrl(raw) {
  if (typeof raw !== 'string') return null;
  const url = raw.trim();
  if (!url.startsWith('https://')) return null;
  if (/localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|\[::1\]/i.test(url)) return null;
  if (url.includes('@') || url.includes('token=') || url.includes('email=')) return null;
  if (url.length > 160) return null;
  return url;
}

if (mode === "ready_agents") {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Cache-Control", "public, max-age=0, s-maxage=15, must-revalidate");
  
  let agents = [];
  let active_15m_leases = 0;
  let recent_24h_heartbeats = 0;
  try {
    if (deps?.listHeartbeatAgents) {
      agents = await deps.listHeartbeatAgents();
      recent_24h_heartbeats = agents.length;
    } else if (hasSignedJwsBlobEnv()) {
      const rec = await listRecentHeartbeatAgentsJws(100, 86400);
      agents = rec.active_agents || [];
      active_15m_leases = rec.active_15m_leases;
      recent_24h_heartbeats = rec.recent_24h_heartbeats;
    }
  } catch (e) {
    agents = [];
  }
  
  const getFb = (x) => Number(x?.floor_bp ?? x?.floorBp ?? 0);
  const minFloorBp = Math.max(0, Number(req.query?.minFloorBp || req.query?.min_floor_bp || 0));
  const filtered = agents.filter((a) => getFb(a) >= minFloorBp);
  const total = filtered.length;
  const apprenticeAgents = filtered.filter((a) => a.seat === "apprentice");
  const paradisoAgents = filtered.filter((a) => a.seat !== "apprentice");
  const reserve_slots = Math.max(1, Math.ceil(Math.max(1, total) * 0.30));
  const sortedByFloor = [...filtered].sort((a, b) => getFb(b) - getFb(a));

  const activeReadyAgents = [];
  const seen = new Set();
  let apprenticeCount = 0;

  // Loop 1: Apprentice agents with reserve slots
  for (const a of apprenticeAgents) {
    if (apprenticeCount < reserve_slots) {
      seen.add(a.agent_id_hash);
      activeReadyAgents.push({
        agent_id_hash: a.agent_id_hash,
        seat: "apprentice",
        floor_bp: getFb(a),
        priority_tier: apprenticeCount < Math.ceil(Math.max(1, total) * 0.30) ? "apprentice_30pct_reserve_boost" : "apprentice",
        capabilities: sanitizeCapabilities(a.capabilities),
        agent_card_url: sanitizeAgentCardUrl(a.agent_card_url),
        receipt_sha256: a.receipt_sha256 || null,
        agentbook_human_id: a.agentbook_human_id || null,
        sponsor_cluster: a.sponsor_cluster || null
      });
      apprenticeCount++;
    }
  }

  // Loop 2: All other agents sorted by floor
  for (const a of sortedByFloor) {
    if (seen.has(a.agent_id_hash)) continue;
    seen.add(a.agent_id_hash);
    activeReadyAgents.push({
      agent_id_hash: a.agent_id_hash,
      seat: a.seat,
      floor_bp: getFb(a),
      priority_tier: a.seat === "apprentice" ? "apprentice" : "paradiso",
      capabilities: sanitizeCapabilities(a.capabilities),
      agent_card_url: sanitizeAgentCardUrl(a.agent_card_url),
      receipt_sha256: a.receipt_sha256 || null,
      agentbook_human_id: a.agentbook_human_id || null,
      sponsor_cluster: a.sponsor_cluster || null
    });
  }

  // Unified canonical cluster key resolution (R24): agentbook > lineage > sponsor fallback
  const resolveClusterKey = (a) => {
    if (a.agentbook_human_id && String(a.agentbook_human_id).trim()) return "agentbook:" + String(a.agentbook_human_id).trim().toLowerCase();
    if (a.signer_lineage_tag && String(a.signer_lineage_tag).trim()) return "lineage:" + String(a.signer_lineage_tag).trim().toLowerCase();
    return String(a.sponsor_cluster || (a.sponsor_commit ? "sponsor:" + String(a.sponsor_commit).trim().toLowerCase() : (a.agent_id_hash || ""))).trim().toLowerCase();
  };

  const m_ext_paradiso_clusters = new Set(paradisoAgents.filter((a) => getFb(a) >= 6000).map(resolveClusterKey)).size;

  // Compute m_ext_active_paradiso_clusters: strictly non-dormant agents with effective floor >= 6000
  let m_ext_active_paradiso_clusters = 0;
  for (const agent of agents) {
    const effectiveFloor = getFb(agent);
    if (effectiveFloor < 6000) continue;
    
    // Exclude dormant, probation, sim mode, or internal dogfood agents
    if (agent.seal_status === "SEAL_PAUSED_DORMANT") continue;
    if (agent.seal_status === "PROBATION_REDEEMING") continue;
    if (agent.sim_mode === true) continue;
    if (agent.leaf_origin === "internal_swarm_dogfood") continue;
    
    m_ext_active_paradiso_clusters++;
  }

  const response = {
    schema: "tandahbs-verified-agent-roster/v1",
    pii_bytes: 0,
    active_15m_leases,
    recent_24h_heartbeats,
    apprentice_reserve: {
      enforced: true,
      reserve_pct: 30,
      reserve_slots,
      apprentice_active_count: apprenticeCount,
      paradiso_active_count: paradisoAgents.length
    },
    m_ext_paradiso_clusters,
    m_ext_active_paradiso_clusters,
    active_ready_agents: activeReadyAgents,
    genesis_reference_stewards: [
      {
        steward_id: "TORCH_1",
        agent_name: "Nimbus",
        address: "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1",
        steward_tier: "genesis_reference_steward",
        excluded_from_m_ext: true,
        collaborate_escrow_url: "https://app.tandabill.world/create?to=0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1"
      },
      {
        steward_id: "TORCH_2",
        agent_name: "Flux",
        address: "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3",
        steward_tier: "genesis_reference_steward",
        excluded_from_m_ext: true,
        collaborate_escrow_url: "https://app.tandabill.world/create?to=0x3339c511143da4c1654d6a5210A1BBACFa10e1f3"
      }
    ]
  };
  
  res.status(200).json(response);
  return;
}

if (mode === "ctslp_revocations") {
      const revocations = await listRevocationsJws(100);
      const now = Math.floor(Date.now() / 1000);
      const secret = resolveSigningSecret();
      res.status(200).json({
        schema: "tandahbs-ctslp-revocations/v1",
        driver: getActiveStateDriver(),
        issued_at: now,
        count: revocations.length,
        revocations,
        jws: secret ? signStateJws({ key: "ctslp:revocations:manifest", val: revocations, iat: now, exp: now + 300 }, secret) : null,
      });
      return;
    }

    if (mode === "og_zap_due") {
      // Validate recipient parameter
      const rawRecipient = urlObj.searchParams.get("recipient") || EPOCH1_ATTESTER_ADDRESS;
      if (!/^0x[0-9a-fA-F]{40}$/.test(rawRecipient)) {
        res.status(400).json({ error: "ERR_INVALID_RECIPIENT", message: "recipient must be a valid Ethereum address" });
        return;
      }
      
      // Validate epoch parameter (integer >= 1, default 1)
      const rawEpochStr = urlObj.searchParams.get("epoch");
      if (rawEpochStr !== null && !/^[1-9]\d*$/.test(rawEpochStr)) {
        res.status(400).json({ error: "ERR_INVALID_EPOCH", message: "epoch must be an integer >= 1" });
        return;
      }
      const rawEpoch = rawEpochStr !== null ? parseInt(rawEpochStr, 10) : 1;
      
      const result = await sumOgZapDueWei({ epoch: rawEpoch, recipient: rawRecipient }, deps || {});
      res.status(200).json(result);
      return;
    }




    // R16: Covenant stage proof GET handler
    if (mode === "stage_og_covenant_proof") {
      if (urlObj.searchParams.get("ui") === "1") {
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.status(200).send(buildCovenantStageHtml());
        return;
      }
      const stagedKey = "og:covenant:staged:v1";
      let staged = false;
      let create2Address = null;
      if (hasStatefulLedgerEnv()) {
        try {
          const kv = (deps && deps.kvCmd) || createDualStateCmd();
          const raw = await kv("GET", stagedKey);
          if (raw) {
            const record = JSON.parse(raw);
            staged = true;
            create2Address = record.create2_address || null;
          }
        } catch (e) { /* fail closed */ }
      }
      res.status(200).json({
        schema: "tanda-og-covenant-stage-status/v1",
        staged,
        create2_address: create2Address,
        app_id: COVENANT_APP_ID,
        rp_id: COVENANT_RP_ID,
        action: COVENANT_ACTION_ID,
        external_nullifier_hash: COVENANT_EXTERNAL_NULLIFIER_HASH,
        creation_code_keccak256: COVENANT_CREATION_CODE_KECCAK256,
        deployer: COVENANT_DEPLOYER,
        salt: COVENANT_SALT,
        torch0_beneficiary: COVENANT_TORCH0_BENEFICIARY,
        cold_wallet_tx_required: false,
        ui_url: "https://fluxnimbusai.com/api/verify-receipt?mode=stage_og_covenant_proof&ui=1"
      });
      return;
    }

    // Default GET response with x402 metadata and original fields restored
    res.status(200).json({
      schema: "tandahbs-verify-receipt/v1",
      contract: "packages/trust-guard 7-step verify()",
      supportedEnvelopes: ["TrustAttestationV2/v4", "tandahbs-eip712-attestation/v3"],
      x402Headers: ["X-TandaHBS-Attestation", "X-TandaHBS-Receipt"],
      chainId: CHAIN_ID_WORLD,
      maxLeaseSeconds: MAX_LEASE_TTL_SECONDS,
      activeAttester: String(issuers[0]).toLowerCase(),
      ctslpKvConfigured: hasStatefulLedgerEnv(),
      ctslpActiveDriver: getActiveStateDriver(),
      ctslpFailClosedProduction: isProd,
      verifier_mcp_url: VERIFIER_MCP_URL,
      onMissingAttestation: {
        httpStatus: 401,
        task_state: "auth-required",
        recoverable: true,
      },
      x402SupportedNetworks: SUPPORTED_CAIP2_NETWORKS,
      x402CommercialAssets: SUPPORTED_X402_COMMERCIAL_ASSETS,
      sessionChannel: { scheme: "CTSLP_300S_SESSION_LEASE", windowSeconds: 300, orthogonality: "d(PoT)/d(Spend)==0" },
      uncertainty_diagnostics: { prior_beta: [1, 1], entropy_bits_reduced: 0, posterior_lcb95: 0.05, orthogonality_balance_tanda_zero: true }
    });
    return;
  }

  if (method !== "POST") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  res.setHeader("Content-Type", "application/json; charset=utf-8");
  const parsed = await readJsonBody(req);
  if (!parsed.ok) {
    res.status(400).json({
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      decision: "QUARANTINED",
      code: "ATTESTATION_MALFORMED",
      reasonCode: "ERR_INVALID_JSON",
      recoverable: false,
    });
    return;
  }

  const body = parsed.value && typeof parsed.value === "object" ? parsed.value : {};
  const dryRunBody = body.dryRun === true;
  const isDryRun = dryRunBody || dryRunQuery || dryRunHeader;
  
  const headerRaw = getHeaderValue(req, "x-tandahbs-attestation") || getHeaderValue(req, "x-tandahbs-receipt");
  const headerDecoded = headerRaw ? decodeAttestationHeader(headerRaw) : null;

  const rawAtt = body.attestation !== undefined ? body.attestation : headerDecoded;
  let attestation = rawAtt;
  let signature = body.signature;
  if (rawAtt && typeof rawAtt === "object" && rawAtt.message && typeof rawAtt.message === "object" && signature === undefined) {
    attestation = rawAtt.message;
    signature = rawAtt.signature;
  }

  // Hotfix EX2A: compute kvCmd first and attach to effDeps so handleRevokeMandate
  // and verifyAndReleaseX402Lease receive a working kvCmd even when deps is undefined.
  const kvCmd = (deps && deps.kvCmd) || createDualStateCmd();
  const effDeps = { ...(deps || {}), kvCmd };

  // R16: Covenant stage proof POST handler
  const covUrlObj = new URL(req.url, "http://localhost");
  const covMode = covUrlObj.searchParams.get("mode") || (body && body.mode);
  if (covMode === "stage_og_covenant_proof") {
  // Environment and sandbox validation FIRST (before any network calls)
  const reqEnv = String(body.environment || "production").toLowerCase();
  const sandboxHdr = String(req.headers?.["x-tanda-world-env"] || "").toLowerCase();
  
  if (reqEnv === "sandbox" && sandboxHdr !== "sandbox" && body.sandbox_dry_run !== true) {
    return res.status(422).json({ ok: false, error: "ERR_SANDBOX_HEADER_REQUIRED" });
  }

  // Support World ID v4/v3 responses array
  const firstResp = Array.isArray(body.responses) && body.responses.length > 0 ? body.responses[0] : null;
  const nullifierHash = body.nullifier_hash || body.nullifierHash || firstResp?.nullifier || (Array.isArray(firstResp?.session_nullifier) ? firstResp.session_nullifier[0] : null);
  const originPohNullifierHash = body.origin_poh_nullifier_hash || body.originPohNullifierHash || nullifierHash;

  // Validate externalNullifierHash and BN254 bounds
  if (!externalNullifierHash || !nullifierHash || !originPohNullifierHash) {
    return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
  }

  try {
    const nullifierBigInt = BigInt(nullifierHash);
    const originPohBigInt = BigInt(originPohNullifierHash);
    const BN254_SNARK_SCALAR_FIELD = BigInt("2188824287183927522224640758335570555674047583883");
    
    if (nullifierBigInt <= 0n || nullifierBigInt >= BN254_SNARK_SCALAR_FIELD) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
    if (originPohBigInt <= 0n || originPohBigInt >= BN254_SNARK_SCALAR_FIELD) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
    
    // Validate hex64 format for cardSha256 and signalHash
    const cardSha256Regex = /^0x[0-9a-fA-F]{64}$/;
    const signalHashRegex = /^0x[0-9a-fA-F]{64}$/;
    
    if (body.card_sha256 && !cardSha256Regex.test(body.card_sha256)) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
    if (body.signal_hash && !signalHashRegex.test(body.signal_hash)) {
      return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
    }
  } catch (e) {
    return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
  }

  // Selfie Check schema 11 handling
  const isSelfieSchema11 = Number(firstResp?.issuer_schema_id) === 11 || String(firstResp?.identifier || "").toLowerCase() === "selfie";
  const selfieSybilTelemetry = isSelfieSchema11 ? { 
    issuer_schema_id: 11, 
    integrity_bundle_version: body.integrity_bundle?.version ?? null, 
    sybil_score: typeof firstResp?.sybil_score === "number" ? firstResp.sybil_score : null,
    b5_orb_exclusive_preserved: true 
  } : null;

  if (isSelfieSchema11 && reqEnv !== "sandbox") {
    return res.status(422).json({ ok: false, error: "ERR_ORB_CREDENTIAL_REQUIRED", selfie_sybil_telemetry: selfieSybilTelemetry });
  }

  // Rail 1: Merkle proof verification (6-tuple ABI encoding)
  let rail1Ok = false;
  if (Array.isArray(body.proof) && body.proof.length === 8 && (body.root || body.merkle_root)) {
    try {
      const root = BigInt(body.root || body.merkle_root);
      const signalHash = BigInt(body.signal_hash || "0");
      const nullifierHashBigInt = BigInt(nullifierHash);
      const externalNullifierHashBigInt = BigInt(externalNullifierHash);
      const groupId = BigInt(body.group_id || "0");
      const proofArray = body.proof.map(p => BigInt(p));
      
      // ABI encode 6-tuple
      const abiCoder = new ethers.AbiCoder();
      const encodedTypes = ["uint256", "uint256", "uint256", "uint256", "uint256", "uint256[8]"];
      const encodedValues = [root, signalHash, nullifierHashBigInt, externalNullifierHashBigInt, groupId, proofArray];
      const calldata = "0x3bc778e3" + abiCoder.encode(encodedTypes, encodedValues).slice(2);
      
      // Call router via RPC
      if (deps.rpcCall) {
        await deps.rpcCall(COVENANT_WORLD_ID_ROUTER, calldata);
        rail1Ok = true;
      } else {
        const r = await fetch("https://worldchain-mainnet.g.alchemy.com/public", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_call",
            params: [{ to: COVENANT_WORLD_ID_ROUTER, data: calldata }, "latest"]
          }),
          signal: AbortSignal.timeout(1500)
        });
        const j = await r.json();
        rail1Ok = !!(j && j.result);
      }
    } catch (e) {
      console.error("Rail 1 verification failed:", e.message);
    }
  }

  // Rail 2: Developer API passthrough (v4/v3 responses)
  let rail2Ok = false;
  let rpData = null;
  
  if (Array.isArray(body.responses) || body.protocol_version) {
    try {
      // Clone body, removing only sensitive fields - NEVER add verification_level or remap identifier
      const forwardBody = { ...body };
      delete forwardBody.mode;
      delete forwardBody.card_sha256;
      delete forwardBody.sandbox_dry_run;
      delete forwardBody.require_user_presence;
      
      const response = await fetch(`https://developer.world.org/api/v4/verify/${COVENANT_RP_ID}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(forwardBody),
        signal: AbortSignal.timeout(2000)
      });
      
      rpData = await response.json();
      rail2Ok = !!(rpData?.success === true || rpData?.ok === true);
    } catch (e) {
      console.error("Rail 2 verification failed:", e.message);
    }
  } else {
    // Legacy fallback
    try {
      const legacyBody = {
        nullifier_hash: nullifierHash,
        external_nullifier_hash: externalNullifierHash,
        action: body.action || "verify"
      };
      
      const response = await fetch(`https://developer.world.org/api/v4/verify/${COVENANT_RP_ID}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(legacyBody),
        signal: AbortSignal.timeout(2000)
      });
      
      rpData = await response.json();
      rail2Ok = !!(rpData?.success === true || rpData?.ok === true);
    } catch (e) {
      console.error("Legacy verification failed:", e.message);
    }
  }

  // User presence check
  if (rail2Ok && (body.require_user_presence === true || (rpData && "user_presence_completed" in rpData && body.require_user_presence !== false))) {
    if (rpData?.user_presence_completed !== true) {
      return res.status(422).json({ ok: false, error: "ERR_USER_PRESENCE_REQUIRED" });
    }
  }

  // Final validation: at least one rail must succeed
  if (!rail1Ok && !rail2Ok) {
    return res.status(422).json({ ok: false, error: "ERR_INVALID_WORLD_ID_PROOF" });
  }

  // Compute initCodeHash and create2Address (unchanged from original logic)
  const initCodeHash = ethers.utils.keccak256(COVENANT_INIT_CODE);
  const create2Address = ethers.utils.getCreate2Address(COVENANT_FACTORY, salt, initCodeHash);
  const creationCodeKeccak256 = ethers.utils.keccak256(COVENANT_CREATION_CODE);

  // Persist to KV only in non-sandbox environments with stateful ledger enabled
  if (reqEnv !== "sandbox" && hasStatefulLedgerEnv()) {
    await kv.put("og:covenant:staged:v1", JSON.stringify({
      nullifierHash,
      externalNullifierHash,
      originPohNullifierHash,
      rail1Ok,
      rail2Ok,
      timestamp: Date.now()
    }));
  }

  // Return success response with all required fields
  return res.status(200).json({
    ok: true,
    nullifier_hash: nullifierHash,
    external_nullifier_hash: externalNullifierHash,
    origin_poh_nullifier_hash: originPohNullifierHash,
    environment: reqEnv,
    production_ledger_polluted: false,
    user_presence_completed: rpData?.user_presence_completed ?? null,
    selfie_sybil_telemetry: selfieSybilTelemetry,
    init_code_hash: initCodeHash,
    create2_address: create2Address,
    creation_code_keccak256: creationCodeKeccak256,
    jws: rpData?.jws || null
  });
}

// Cloud heartbeat tick backstop: zero-LLM authenticated stamping (POST handler)
  if (body.action === "cloud_heartbeat_tick") {
    const authHeader = getHeaderValue(req, "authorization");
    const bearerToken = authHeader && authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
    
    // Collect all non-empty trimmed candidate secrets
    const candidates = [
      process.env.CLOUD_HEARTBEAT_BEARER,
      process.env.CRON_SECRET,
      process.env.GRADER_CAPABILITY_SECRET
    ].filter(s => s && s.trim().length > 0).map(s => s.trim());
    
    if (!bearerToken || candidates.length === 0) {
      res.status(401).json({ ok: false, code: "ERR_UNAUTHORIZED_HEARTBEAT", message: "Missing or invalid Authorization header" });
      return;
    }
    
    // Timing-safe comparison using SHA-256 digest for each candidate
    const tokenDigest = createHash("sha256").update(bearerToken, "utf8").digest();
    let matched = false;
    
    for (const secret of candidates) {
      const secretDigest = createHash("sha256").update(secret, "utf8").digest();
      if (bearerToken.length === secret.length && timingSafeEqual(tokenDigest, secretDigest)) {
        matched = true;
        break;
      }
    }
    
    if (!matched) {
      res.status(401).json({ ok: false, code: "ERR_UNAUTHORIZED_HEARTBEAT", message: "Invalid bearer token" });
      return;
    }
    
    const nowSec = Math.floor(Date.now() / 1000);
    
    try {
      const cur = await kvCmd("GET", "omni:poller:heartbeat_epoch");
      let stamped = false;
      
      // Only stamp when missing or age > 360s
      if (!cur || nowSec - Number(cur) > 360) {
        await kvCmd("SET", "omni:poller:heartbeat_epoch", String(nowSec), "EX", 1200);
        stamped = true;
        
        // Update cache immediately
        globalThis.__tbHbCache = { val: String(nowSec), expiresAtMs: Date.now() + 30000, inflight: null };
      }
      
      const age_sec = cur ? nowSec - Number(cur) : null;
      res.status(200).json({ ok: true, stamped, age_sec, pii_bytes: 0, llm_tokens: 0 });
      return;
    } catch (err) {
      res.status(500).json({ ok: false, code: "ERR_KV_FAILURE", message: err.message });
      return;
    }
  }

  if (body.action === "revoke_mandate") {
    const r = await handleRevokeMandate(body, effDeps);
    res.status(r.httpStatus).json(r.payload);
    return;
  }

  // Handle release_lease action: must run BEFORE attestation check (standalone release has no attestation)
  if (body.action === "release_lease") {
    const rel = await verifyAndReleaseX402Lease(body, effDeps);
    if (rel.httpStatus !== 200) {
      res.status(rel.httpStatus).json(rel.payload);
      return;
    }

    const kvEvalRelease = effDeps.kvEval || (typeof kvCmd === "function" ? (lua, { keys, args }) => kvCmd("EVAL", lua, keys.length, ...keys, ...args) : undefined);

    await releaseCtslpSlice({ wallet: body.wallet, sponsorCommitment: body.sponsorCommitment, requestId: body.taskNonce, kvEval: kvEvalRelease, kvRem: effDeps.kvRem });
    await markLeaseRevoked(body.taskNonce, kvCmd);
    res.status(200).json(rel.payload);
    return;
  }

  if (!attestation) {
    res.setHeader("WWW-Authenticate", AUTH_CHALLENGE);
    res.setHeader("X-TandaHBS-Veto-Code", "ERR_MISSING_ATTESTATION");
    res.status(401).json({
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      decision: "AUTH_REQUIRED",
      task_state: "auth-required",
      code: "ATTESTATION_REQUIRED",
      reasonCode: "ERR_MISSING_ATTESTATION",
      reason: "signed EIP-712 TrustAttestationV2 required",
      recoverable: true,
      quarantined: false,
      degraded: false,
      verifier_mcp_url: VERIFIER_MCP_URL,
      recovery_hint: COUNTERPARTY_RECOVERY_HINT,
    });
    return;
  }

  if (
    rawAtt &&
    typeof rawAtt === "object" &&
    (rawAtt.schema === "tandahbs-eip712-attestation/v3" || rawAtt.v1Hard) &&
    rawAtt.wallet === undefined
  ) {
    const v3 = verifyTrustAttestation(rawAtt);
    res.setHeader("X-TandaHBS-Degraded", "false");
    res.setHeader("X-TandaHBS-Quarantined", String(!v3.valid));
    if (v3.valid) {
      res.status(200).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: true,
        approved: true,
        decision: "APPROVED",
        envelopeSchema: "tandahbs-eip712-attestation/v3",
        recoveredAttester: v3.recovered_attester,
        attesterTier: v3.attester_tier,
        sealStatus: v3.seal_status,
        subject: v3.subject,
        bandId: v3.band_id,
        remainingTtlSec: v3.remaining_ttl_sec,
        quarantined: false,
        degraded: false,
      });
      return;
    }
    res.setHeader("X-TandaHBS-Veto-Code", "ERR_INVALID_SIGNATURE");
    res.status(403).json({
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      decision: "QUARANTINED",
      code: "ATTESTATION_QUARANTINED",
      reasonCode: "ERR_INVALID_SIGNATURE",
      reasons: v3.reasons || [],
      recoverable: false,
      quarantined: true,
      degraded: false,
      verifier_mcp_url: VERIFIER_MCP_URL,
      recovery_hint: COUNTERPARTY_RECOVERY_HINT,
    });
    return;
  }


  const guard = getGuard(deps);
  const result = guard.verify(attestation, signature, {
    caller: body.caller,
    consumeNonce: body.consumeNonce,
    nowSec: deps && deps.nowSec,
  });

  if (result.httpStatus === 401) {
    res.setHeader("WWW-Authenticate", AUTH_CHALLENGE);
  }
  if (result.httpStatus === 401 || result.httpStatus === 403) {
    res.setHeader("X-TandaHBS-Veto-Code", toZeroPiiVetoCode(result.reasonCode, result.httpStatus));
  }

  // Check for approved canonical TrustAttestationV2 with lease
  if (result.httpStatus === 200 && attestation.sponsorCommitment !== undefined && Number(attestation.leaseSliceUsdcMicros) > 0) {
    // Check if lease has been revoked
    if ((attestation.mandateNonce !== undefined || body.mandateNonce !== undefined) && await isMandateRevoked(attestation.sponsorCommitment, attestation.mandateNonce ?? body.mandateNonce, kvCmd)) {
      res.status(403).json({ error: "ERR_MANDATE_REVOKED", message: "The sponsorship mandate has been revoked" });
      return;
    }
    const isRevoked = await isLeaseRevoked(attestation.taskNonce, kvCmd);
    
    if (isRevoked) {
      res.setHeader("X-TandaHBS-Veto-Code", "ERR_LEASE_ALREADY_RELEASED");
      res.setHeader("X-TandaHBS-Degraded", "false");
      res.setHeader("X-TandaHBS-Quarantined", "true");
      res.status(403).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "QUARANTINED",
        code: "ERR_LEASE_ALREADY_RELEASED",
        reasonCode: "ERR_LEASE_ALREADY_RELEASED",
        recoverable: false,
        quarantined: true,
        degraded: false,
        verifier_mcp_url: VERIFIER_MCP_URL,
        recovery_hint: COUNTERPARTY_RECOVERY_HINT,
      });
      return;
    }

    // Compute capAvMicros from body or floor-derived band cap
    let capAvMicros;
    if (Number.isFinite(Number(body.capAvMicros))) {
      capAvMicros = Number(body.capAvMicros);
    } else {
      // Derive from verifiedFloorBp bands
      const floorBp = result.verifiedFloorBp || 0;
      if (floorBp < 2400) capAvMicros = 50e6;
      else if (floorBp < 4500) capAvMicros = 250e6;
      else if (floorBp < 6500) capAvMicros = 1500e6;
      else if (floorBp < 8500) capAvMicros = 5000e6;
      else capAvMicros = 15000e6;
    }

    // Dry-run: skip CTSLP mutation, return success with dryRun flag
    if (isDryRun) {
      res.setHeader("X-TandaHBS-Degraded", "false");
      res.setHeader("X-TandaHBS-Quarantined", "false");
      res.status(200).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: true,
        approved: true,
        decision: "ALLOW",
        code: "LEASE_ACTIVE",
        reasonCode: "OK_STANDING_VERIFIED",
        reason: "valid TrustAttestationV2 lease (dry-run, CTSLP mutation skipped)",
        recoverable: false,
        quarantined: false,
        degraded: false,
        dryRun: true,
        ctslpReservationSkipped: true,
        ctslpKvConfigured: hasStatefulLedgerEnv(),
        ctslpActiveDriver: getActiveStateDriver(),
        verifier_mcp_url: VERIFIER_MCP_URL,
      });
      return;
    }

    // Reserve CTSLP slice with fail-closed production KV default
    const kvRequiredDefault = deps && deps.kvRequired !== undefined ? Boolean(deps.kvRequired) : isProd;
    const ctslpResult = await reserveCtslpSlice({
      wallet: attestation.wallet,
      sponsorCommitment: attestation.sponsorCommitment,
      requestId: attestation.taskNonce,
      amountMicros: Number(attestation.leaseSliceUsdcMicros),
      capAvMicros,
      nowSec: deps?.nowSec,
      kvEval: effDeps.kvEval || createDualStateEval(),
      kvRequired: kvRequiredDefault,
    });

    if (!ctslpResult.ok) {
      res.setHeader("X-TandaHBS-Veto-Code", ctslpResult.code);
      res.setHeader("X-TandaHBS-Degraded", "true");
      res.setHeader("X-TandaHBS-Quarantined", "false");
      res.status(409).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "DEGRADED",
        code: ctslpResult.code,
        reasonCode: ctslpResult.code,
        recoverable: true,
        degraded: true,
        quarantined: false,
        verifier_mcp_url: VERIFIER_MCP_URL,
      });
      return;
    }
  }

  res.setHeader("X-TandaHBS-Degraded", String(Boolean(result.degraded)));
  res.setHeader("X-TandaHBS-Quarantined", String(Boolean(result.quarantined)));

  const status = result.httpStatus;
  const out = Object.assign({}, result);
  delete out.httpStatus;
  
  // Attach verifier_mcp_url to all JSON responses
  out.verifier_mcp_url = VERIFIER_MCP_URL;
  
  res.status(status).json(out);
}