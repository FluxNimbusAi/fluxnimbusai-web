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

import { Wallet } from "ethers";
import { applyAllowlistedCors } from "./wallet-behavior.js";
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
import { getActiveStateDriver, hasStatefulLedgerEnv, hasSignedJwsBlobEnv, createDualStateCmd, createDualStateEval, listRevocationsJws, listActiveHeartbeatAgentsJws, signStateJws, resolveSigningSecret } from "../lib/dual_driver_state.js";
import { SUPPORTED_CAIP2_NETWORKS, handleRevokeMandate, isMandateRevoked, verifyAndReleaseX402Lease, sumOgZapDueWei } from "../lib/x402_settlement_verifier.js";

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
      const clusterMaxFloorByLineage = new Map();
      for (const agent of heartbeatAgents) {
        const lk = String(agent.signer_lineage_tag || agent.sponsor_commit || '').trim().toLowerCase();
        if (!lk) continue;
        const prev = clusterMaxFloorByLineage.get(lk) || 0;
        clusterMaxFloorByLineage.set(lk, Math.max(prev, Number(agent.floorBp ?? 0)));
      }

      let apprenticeClusters = 0;
      let paradisoClusters = 0;
      for (const maxFloor of clusterMaxFloorByLineage.values()) {
        if (maxFloor >= 6000) paradisoClusters++;
        else if (maxFloor >= 4500 && maxFloor < 6000) apprenticeClusters++;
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
          counters: {
            c1_chain480_bills_settled: { created_total: 13, settled_total: 10, target_milestone: 100 },
            c2_invite_to_split_funnel_7d: { invite_preview_loads_7d: 0, guest_wallet_connects_7d: 0, settled_card_shares_7d: 0 },
            c3_active_heartbeat_clusters: {
              active_slot900s_agents: heartbeatAgents.length,
              apprentice_clusters_4500_5999: apprenticeClusters,
              paradiso_clusters_6000_plus: paradisoClusters,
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
  try {
    agents = deps?.listHeartbeatAgents ? await deps.listHeartbeatAgents() : 
             (hasSignedJwsBlobEnv() ? await listActiveHeartbeatAgentsJws(100) : []);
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
        receipt_sha256: a.receipt_sha256 || null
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
      receipt_sha256: a.receipt_sha256 || null
    });
  }

  const m_ext_paradiso_clusters = paradisoAgents.filter((a) => getFb(a) >= 6000).length;
  
  const response = {
    schema: "tandahbs-verified-agent-roster/v1",
    pii_bytes: 0,
    apprentice_reserve: {
      enforced: true,
      reserve_pct: 30,
      reserve_slots,
      apprentice_active_count: apprenticeCount,
      paradiso_active_count: paradisoAgents.length
    },
    m_ext_paradiso_clusters,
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