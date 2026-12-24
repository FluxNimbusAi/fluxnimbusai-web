import fs from "node:fs";
import { fileURLToPath } from "node:url";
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
import { reserveCtslpSlice, releaseCtslpSlice, isLeaseRevoked, markLeaseRevoked, createUpstashKvEval, createUpstashKvCmd } from "../lib/ctslp_ledger.js";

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
    ? String(process.env.TANDAHBS_ATTESTER_PRIVATE_KEY || process.env.TANDAHBS_ATTESTER_PRIVKEY || "").trim()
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

    if (mode === "x402_quote") {
      res.status(200).json(buildDualChainX402Quote(tier || "SUB_LEASE"));
      return;
    }

    if (mode === "launch_gates") {
      const gatesPath = fileURLToPath(new URL("../well-known/tanda-launch-gates.json", import.meta.url));
      let poller_last_heartbeat_epoch = null;
      let poller_heartbeat_age_sec = null;
      let poller_status = "UNCONFIGURED_PRE_KV";
      const kvCmd = (deps && deps.kvCmd) || createUpstashKvCmd();
      try {
        const hbRaw = await kvCmd("GET", "omni:poller:heartbeat_epoch");
        if (hbRaw) {
          poller_last_heartbeat_epoch = parseInt(hbRaw, 10);
          poller_heartbeat_age_sec = Math.floor(Date.now() / 1000) - poller_last_heartbeat_epoch;
          poller_status = poller_heartbeat_age_sec <= 900 ? "HEALTHY" : "STALLED_GT_15M";
        }
      } catch (e) { /* KV not configured */ }
      const gatesContent = JSON.parse(fs.readFileSync(gatesPath, "utf-8"));
      res.setHeader("Cache-Control", "public, max-age=0, s-maxage=15, must-revalidate");
      res.status(200).json({
        ...gatesContent,
        dead_mans_switch: {
          ...(gatesContent.dead_mans_switch || {}),
          poller_last_heartbeat_epoch,
          poller_heartbeat_age_sec,
          poller_status,
          cloud_kv_buffer_enabled: Boolean(kvCmd),
          pii_bytes: 0
        },
        x402_networks: ["eip155:8453", "eip155:480"]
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
      ctslpKvConfigured: Boolean(process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN),
      ctslpFailClosedProduction: isProd,
      verifier_mcp_url: VERIFIER_MCP_URL,
      onMissingAttestation: {
        httpStatus: 401,
        task_state: "auth-required",
        recoverable: true,
      },
      x402SupportedNetworks: ["eip155:8453", "eip155:480"],
      x402CommercialAssets: SUPPORTED_X402_COMMERCIAL_ASSETS,
      sessionChannel: { scheme: "CTSLP_300S_SESSION_LEASE", windowSeconds: 300, orthogonality: "d(PoT)/d(Spend)==0" }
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


  // Handle release_lease action
  if (body.action === "release_lease") {
    const wallet = body.wallet;
    const sponsorCommitment = body.sponsorCommitment;
    const taskNonce = body.taskNonce;
    const settlementTxHash = body.settlementTxHash;
    const audienceCaller = body.audienceCaller;
    const releaseConfirmed = body.releaseConfirmed;

    // Validate required fields
    if (!wallet || !/^0x[0-9a-fA-F]{40}$/.test(wallet)) {
      res.status(400).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "REJECTED",
        code: "ERR_INVALID_ADDRESS",
        reasonCode: "ERR_INVALID_ADDRESS",
        recoverable: false,
      });
      return;
    }

    if (!sponsorCommitment || !/^0x[0-9a-fA-F]{64}$/.test(sponsorCommitment)) {
      res.status(400).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "REJECTED",
        code: "ERR_MALFORMED_ATTESTATION",
        reasonCode: "ERR_MALFORMED_ATTESTATION",
        recoverable: false,
      });
      return;
    }

    if (!taskNonce || !/^0x[0-9a-fA-F]{64}$/.test(taskNonce)) {
      res.status(400).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "REJECTED",
        code: "ERR_INVALID_NONCE",
        reasonCode: "ERR_INVALID_NONCE",
        recoverable: false,
      });
      return;
    }

    // Validate counterparty proof: either settlementTxHash OR audienceCaller with releaseConfirmed
    const hasSettlementProof = settlementTxHash && /^0x[0-9a-fA-F]{64}$/.test(settlementTxHash);
    const hasAudienceProof = audienceCaller && 
      /^0x[0-9a-fA-F]{40}$/.test(audienceCaller) &&
      audienceCaller.toLowerCase() !== wallet.toLowerCase() &&
      releaseConfirmed === true;

    if (!hasSettlementProof && !hasAudienceProof) {
      res.status(403).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "REJECTED",
        code: "ERR_CALLER_MISMATCH",
        reasonCode: "ERR_CALLER_MISMATCH",
        recoverable: false,
      });
      return;
    }

    // Reject self-release (audienceCaller === wallet)
    if (audienceCaller && audienceCaller.toLowerCase() === wallet.toLowerCase()) {
      res.status(403).json({
        schema: "tandahbs-verify-receipt/v1",
        valid: false,
        approved: false,
        decision: "REJECTED",
        code: "ERR_CALLER_MISMATCH",
        reasonCode: "ERR_CALLER_MISMATCH",
        recoverable: false,
      });
      return;
    }

    // Release the slice and mark as revoked
    await releaseCtslpSlice({ wallet, sponsorCommitment, requestId: taskNonce });
    await markLeaseRevoked(taskNonce, deps?.kvCmd || createUpstashKvCmd());

    res.status(200).json({
      schema: "tandahbs-verify-receipt/v1",
      ok: true,
      released: true,
      taskNonce,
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
    const kvCmd = deps?.kvCmd || createUpstashKvCmd();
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
        ctslpKvConfigured: Boolean(process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN),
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
      kvEval: deps?.kvEval || createUpstashKvEval(),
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
