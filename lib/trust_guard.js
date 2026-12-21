/**
 * TandaHBS Trust Guard: 7-step fail-closed EIP-712 TrustAttestationV2 verifier.
 *
 * Step order (HBS_Pass3.12b, aligned with packages/trust-guard):
 *   Missing attestation: HTTP 401 auth-required with recoverable=true.
 *   1. Parse and validate shape and chainId binding (480).
 *   2. Recover EIP-712 signer over the full struct before reading status.
 *   3. Require recovered signer in issuer allowlist and matching attestation.issuer.
 *   4. Bind authenticated caller to subject/wallet when caller is supplied.
 *   5. Enforce 300s max Sponsor Lease Delegation window and active clock bounds.
 *   6. Enforce single-use scoped nonce replay protection (TTL bound to expiry).
 *   7. Read status LAST (QUARANTINED=403 terminal, DEGRADED=409 recoverable, ACTIVE=200).
 */

import { createHash } from "node:crypto";
import { verifyTypedData } from "ethers";

export const CHAIN_ID_WORLD = 480;
export const MAX_LEASE_TTL_SECONDS = 300;
export const MAX_SEEN_NONCES = 16384;
export const MAX_VERIFIED_FLOOR_BP = 10000;
export const ERC8183_MIN_EVALUATOR_FLOOR_BP = 6000;
export const AUDIENCE_NONCE_PREFIX = "TANDAHBS_AUD_V1";
export const ERR_AUDIENCE_MISMATCH = "ERR_AUDIENCE_MISMATCH";
export const FOUNDER_EXCLUDED_ADDRESS = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
export const QUARANTINED_TEST_ADDRESS = "0x098b716b8aaf21512996dc57eb0615e2383e2f96";
export const DEFAULT_VERIFYING_CONTRACT = "0x0000000000000000000000000000000000000480";
export const NIMBUS_PRIMARY_ISSUER_ADDRESS = "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1";
export const FLUX_STANDBY_ISSUER_ADDRESS = "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3";

export const ATTESTATION_TYPES = {
  TrustAttestationV2: [
    { name: "subject", type: "address" },
    { name: "issuer", type: "address" },
    { name: "capacity", type: "uint256" },
    { name: "leaseStart", type: "uint40" },
    { name: "leaseExpiry", type: "uint40" },
    { name: "chainId", type: "uint256" },
    { name: "nonce", type: "bytes32" },
    { name: "status", type: "uint8" },
  ],
};

export const ATTESTATION_EXT_TYPES = {
  TrustAttestationV2: [
    { name: "wallet", type: "address" },
    { name: "issuer", type: "address" },
    { name: "agentCardHash", type: "bytes32" },
    { name: "taskNonce", type: "bytes32" },
    { name: "verifiedFloor", type: "uint16" },
    { name: "comfortCapUsd", type: "uint32" },
    { name: "iat", type: "uint64" },
    { name: "exp", type: "uint64" },
    { name: "chainId", type: "uint256" },
    { name: "status", type: "uint8" },
  ],
};

export const STATUS = Object.freeze({ ACTIVE: 0, DEGRADED: 1, QUARANTINED: 2 });

export const DECISION = Object.freeze({
  ALLOW: "ALLOW",
  AUTH_REQUIRED: "AUTH_REQUIRED",
  DEGRADED: "DEGRADED",
  QUARANTINED: "QUARANTINED",
});

export const CODE = Object.freeze({
  LEASE_ACTIVE: "LEASE_ACTIVE",
  ATTESTATION_REQUIRED: "ATTESTATION_REQUIRED",
  LEASE_NOT_YET_ACTIVE: "LEASE_NOT_YET_ACTIVE",
  LEASE_EXPIRED: "LEASE_EXPIRED",
  LEASE_TTL_EXCEEDED: "LEASE_TTL_EXCEEDED",
  ISSUER_STATUS_DEGRADED: "ISSUER_STATUS_DEGRADED",
  ATTESTATION_MALFORMED: "ATTESTATION_MALFORMED",
  SIGNATURE_INVALID: "SIGNATURE_INVALID",
  ISSUER_NOT_TRUSTED: "ISSUER_NOT_TRUSTED",
  ISSUER_MISMATCH: "ISSUER_MISMATCH",
  CALLER_MISMATCH: "CALLER_MISMATCH",
  CHAIN_MISMATCH: "CHAIN_MISMATCH",
  NONCE_REPLAYED: "NONCE_REPLAYED",
  ATTESTATION_QUARANTINED: "ATTESTATION_QUARANTINED",
});

export const DEGRADED_CODES = Object.freeze([CODE.ISSUER_STATUS_DEGRADED]);

export const QUARANTINED_CODES = Object.freeze([
  CODE.ATTESTATION_MALFORMED,
  CODE.SIGNATURE_INVALID,
  CODE.ISSUER_NOT_TRUSTED,
  CODE.ISSUER_MISMATCH,
  CODE.CALLER_MISMATCH,
  CODE.CHAIN_MISMATCH,
  CODE.LEASE_NOT_YET_ACTIVE,
  CODE.LEASE_EXPIRED,
  CODE.LEASE_TTL_EXCEEDED,
  CODE.NONCE_REPLAYED,
  CODE.ATTESTATION_QUARANTINED,
]);

export function domainFor(opts) {
  return {
    name: "TrustAttestationV2",
    version: "4",
    chainId: opts.chainId,
    verifyingContract: opts.verifyingContract,
  };
}

function isAddressLike(v) {
  return typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v);
}

function isBytes32(v) {
  return typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v);
}

function isUint(v) {
  if (typeof v === "bigint") return v >= 0n;
  if (typeof v === "number") return Number.isInteger(v) && v >= 0;
  if (typeof v === "string" && /^\d+$/.test(v)) return true;
  return false;
}

function missingAttestationResult() {
  return {
    schema: "tandahbs-verify-receipt/v1",
    valid: false,
    approved: false,
    httpStatus: 401,
    decision: DECISION.AUTH_REQUIRED,
    task_state: "auth-required",
    code: CODE.ATTESTATION_REQUIRED,
    reasonCode: "ERR_MISSING_ATTESTATION",
    reason: "signed EIP-712 TrustAttestationV2 required",
    recoverable: true,
    quarantined: false,
    degraded: false,
  };
}

function normalizeAttestation(raw) {
  const isExtended = raw.wallet !== undefined || raw.taskNonce !== undefined || raw.iat !== undefined || raw.exp !== undefined;
  if (isExtended) {
    return {
      isExtended: true,
      types: ATTESTATION_EXT_TYPES,
      typedMsg: {
        wallet: raw.wallet,
        issuer: raw.issuer,
        agentCardHash: raw.agentCardHash,
        taskNonce: raw.taskNonce,
        verifiedFloor: raw.verifiedFloor,
        comfortCapUsd: raw.comfortCapUsd,
        iat: raw.iat,
        exp: raw.exp,
        chainId: raw.chainId,
        status: raw.status,
      },
      subject: raw.wallet,
      issuer: raw.issuer,
      nonce: raw.taskNonce,
      capacity: raw.comfortCapUsd,
      leaseStart: raw.iat,
      leaseExpiry: raw.exp,
      chainId: raw.chainId,
      status: raw.status,
      requiredFields: [
        "wallet",
        "issuer",
        "agentCardHash",
        "taskNonce",
        "verifiedFloor",
        "comfortCapUsd",
        "iat",
        "exp",
        "chainId",
        "status",
      ],
    };
  }
  return {
    isExtended: false,
    types: ATTESTATION_TYPES,
    typedMsg: {
      subject: raw.subject,
      issuer: raw.issuer,
      capacity: raw.capacity,
      leaseStart: raw.leaseStart,
      leaseExpiry: raw.leaseExpiry,
      chainId: raw.chainId,
      nonce: raw.nonce,
      status: raw.status,
    },
    subject: raw.subject,
    issuer: raw.issuer,
    nonce: raw.nonce,
    capacity: raw.capacity,
    leaseStart: raw.leaseStart,
    leaseExpiry: raw.leaseExpiry,
    chainId: raw.chainId,
    status: raw.status,
    requiredFields: [
      "subject",
      "issuer",
      "capacity",
      "leaseStart",
      "leaseExpiry",
      "chainId",
      "nonce",
      "status",
    ],
  };
}

export function createTrustGuard(options) {
  const opts = options || {};
  const chainId = opts.chainId;
  const verifyingContract = opts.verifyingContract;
  const issuers = opts.issuers || [];
  const maxLeaseSeconds = typeof opts.maxLeaseSeconds === "number" ? opts.maxLeaseSeconds : MAX_LEASE_TTL_SECONDS;
  const now = typeof opts.now === "function" ? opts.now : function defaultNow() {
    return Math.floor(Date.now() / 1000);
  };
  const seenNonces = opts.seenNonces instanceof Map ? opts.seenNonces : new Map();

  if (chainId === undefined || chainId === null) {
    throw new Error("trust-guard: chainId is required");
  }
  if (!verifyingContract) {
    throw new Error("trust-guard: verifyingContract is required");
  }

  const issuerSet = new Set(issuers.map(function lowerIssuer(a) {
    return String(a).toLowerCase();
  }));
  const domain = domainFor({ chainId: chainId, verifyingContract: verifyingContract });

  function quarantine(code, reasonCode, reason, httpStatus) {
    return {
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      httpStatus: httpStatus || 403,
      decision: DECISION.QUARANTINED,
      code: code,
      reasonCode: reasonCode,
      reason: reason,
      recoverable: false,
      quarantined: code === CODE.ATTESTATION_QUARANTINED,
      degraded: false,
    };
  }

  function degraded(code, reasonCode, reason) {
    return {
      schema: "tandahbs-verify-receipt/v1",
      valid: false,
      approved: false,
      httpStatus: 409,
      decision: DECISION.DEGRADED,
      code: code,
      reasonCode: reasonCode,
      reason: reason,
      recoverable: true,
      quarantined: false,
      degraded: true,
    };
  }

  function pruneNonces(nowSec) {
    for (const entry of seenNonces.entries()) {
      if (entry[1] <= nowSec) {
        seenNonces.delete(entry[0]);
      }
    }
    while (seenNonces.size >= MAX_SEEN_NONCES) {
      const oldest = seenNonces.keys().next().value;
      if (oldest === undefined) break;
      seenNonces.delete(oldest);
    }
  }

  function resetNonces() {
    seenNonces.clear();
  }

  function verify(attestation, signature, verifyOpts) {
    const vOpts = verifyOpts || {};
    if (attestation === undefined || attestation === null) {
      return missingAttestationResult();
    }

    // Step 1: Parse and validate shape and chain binding (never read status early).
    if (typeof attestation !== "object" || Array.isArray(attestation)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_MALFORMED_ATTESTATION", "attestation must be an object", 403);
    }

    const norm = normalizeAttestation(attestation);
    for (const field of norm.requiredFields) {
      if (attestation[field] === undefined || attestation[field] === null) {
        return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_MALFORMED_ATTESTATION", "missing field: " + field, 403);
      }
    }
    if (!isAddressLike(norm.subject) || !isAddressLike(norm.issuer)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_ADDRESS", "subject and issuer must be 42-char 0x addresses", 403);
    }
    if (!isBytes32(norm.nonce)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_NONCE", "nonce must be bytes32", 403);
    }
    if (norm.isExtended) {
      if (!isBytes32(norm.typedMsg.agentCardHash)) {
        return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_AGENT_CARD_HASH", "agentCardHash must be bytes32", 403);
      }
      if (!isUint(norm.typedMsg.verifiedFloor) || BigInt(norm.typedMsg.verifiedFloor) > 100n) {
        return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_FLOOR", "verifiedFloor must be 0 to 100", 403);
      }
    }
    if (!isUint(norm.capacity) || BigInt(norm.capacity) <= 0n) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_CAPACITY", "capacity must be a positive uint", 403);
    }
    if (!isUint(norm.leaseStart) || !isUint(norm.leaseExpiry) || BigInt(norm.leaseStart) >= BigInt(norm.leaseExpiry)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_LEASE_WINDOW", "leaseStart must be less than leaseExpiry", 403);
    }
    if (!isUint(norm.chainId)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_CHAIN", "chainId must be a uint", 403);
    }
    if (!isUint(norm.status) || ![STATUS.ACTIVE, STATUS.DEGRADED, STATUS.QUARANTINED].includes(Number(norm.status))) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_STATUS", "status must be 0, 1, or 2", 403);
    }
    if (BigInt(norm.chainId) !== BigInt(chainId)) {
      return quarantine(
        CODE.CHAIN_MISMATCH,
        "ERR_CHAIN_SCOPE_MISMATCH",
        "attestation chainId " + String(norm.chainId) + " does not match expected " + String(chainId),
        403,
      );
    }

    // Step 2: Recover EIP-712 signer over full struct before trusting any field or status.
    if (typeof signature !== "string" || !/^0x[0-9a-fA-F]+$/.test(signature)) {
      return quarantine(CODE.SIGNATURE_INVALID, "ERR_INVALID_SIGNATURE", "missing or malformed EIP-712 signature", 403);
    }
    let recovered;
    try {
      recovered = verifyTypedData(domain, norm.types, norm.typedMsg, signature);
    } catch {
      return quarantine(CODE.SIGNATURE_INVALID, "ERR_INVALID_SIGNATURE", "EIP-712 signature could not be recovered", 403);
    }
    if (!recovered || recovered === "0x0000000000000000000000000000000000000000") {
      return quarantine(CODE.SIGNATURE_INVALID, "ERR_INVALID_SIGNATURE", "recovered signer is the zero address", 403);
    }

    // Step 3: Signer must be in allowlist and match attestation.issuer.
    if (!issuerSet.has(String(recovered).toLowerCase())) {
      return quarantine(
        CODE.ISSUER_NOT_TRUSTED,
        "ERR_ATTESTER_NOT_ALLOWED",
        "recovered signer is not an allowlisted issuer",
        403,
      );
    }
    if (String(recovered).toLowerCase() !== String(norm.issuer).toLowerCase()) {
      return quarantine(
        CODE.ISSUER_MISMATCH,
        "ERR_ATTESTER_MISMATCH",
        "recovered signer does not match attestation.issuer",
        403,
      );
    }

    // Step 4: Caller binding when authenticated caller is provided.
    if (vOpts.caller !== undefined && vOpts.caller !== null && String(vOpts.caller).trim() !== "") {
      const callerStr = String(vOpts.caller).trim();
      if (!isAddressLike(callerStr) || callerStr.toLowerCase() !== String(norm.subject).toLowerCase()) {
        return quarantine(
          CODE.CALLER_MISMATCH,
          "ERR_CALLER_MISMATCH",
          "authenticated caller does not match attestation subject",
          403,
        );
      }
    }

    // Step 5: Enforce max 300s Sponsor Lease Delegation TTL and active time window.
    const startSec = BigInt(norm.leaseStart);
    const expirySec = BigInt(norm.leaseExpiry);
    const ttlSec = expirySec-startSec;
    if (ttlSec > BigInt(maxLeaseSeconds)) {
      return quarantine(
        CODE.LEASE_TTL_EXCEEDED,
        "ERR_LEASE_TTL_EXCEEDED",
        "Sponsor Lease Delegation duration " + String(ttlSec) + "s exceeds max " + String(maxLeaseSeconds) + "s",
        403,
      );
    }
    const nowSec = typeof vOpts.nowSec === "number" && Number.isFinite(vOpts.nowSec)
      ? Math.floor(vOpts.nowSec)
      : Math.floor(now());
    const t = BigInt(nowSec);
    if (t < startSec) {
      return quarantine(
        CODE.LEASE_NOT_YET_ACTIVE,
        "ERR_LEASE_NOT_YET_ACTIVE",
        "Sponsor Lease Delegation starts at " + String(startSec) + "; now " + String(t),
        403,
      );
    }
    if (t >= expirySec) {
      return quarantine(
        CODE.LEASE_EXPIRED,
        "ERR_LEASE_EXPIRED",
        "Sponsor Lease Delegation expired at " + String(expirySec) + "; now " + String(t),
        403,
      );
    }

    // Step 6: Single-use scoped nonce replay protection.
    pruneNonces(nowSec);
    const nonceKey = String(norm.chainId) + ":" + String(norm.subject).toLowerCase() + ":" + String(norm.nonce).toLowerCase();
    if (seenNonces.has(nonceKey)) {
      return quarantine(
        CODE.NONCE_REPLAYED,
        "ERR_NONCE_ALREADY_SPENT",
        "attestation nonce already consumed within active lease window",
        409,
      );
    }

    // Step 7: Read issuer-signed status LAST.
    const statusNum = Number(norm.status);
    if (statusNum === STATUS.QUARANTINED) {
      return quarantine(
        CODE.ATTESTATION_QUARANTINED,
        "ERR_QUARANTINED_VETO",
        "issuer signed behavioral hold status QUARANTINED",
        403,
      );
    }
    if (statusNum === STATUS.DEGRADED) {
      return degraded(
        CODE.ISSUER_STATUS_DEGRADED,
        "HOLD_DEGRADED_REVIEW",
        "issuer signed DEGRADED status; request held pending issuer recovery",
      );
    }

    const consumeNonce = vOpts.consumeNonce !== false;
    if (consumeNonce) {
      seenNonces.set(nonceKey, Number(expirySec));
    }

    return {
      schema: "tandahbs-verify-receipt/v1",
      valid: true,
      approved: true,
      httpStatus: 200,
      decision: DECISION.ALLOW,
      code: CODE.LEASE_ACTIVE,
      reasonCode: "OK_STANDING_VERIFIED",
      reason: "valid TrustAttestationV2 lease, active 300s window, trusted issuer",
      recoverable: false,
      quarantined: false,
      degraded: false,
      subject: String(norm.subject).toLowerCase(),
      issuer: String(recovered).toLowerCase(),
      nonceConsumed: consumeNonce,
      ttlSeconds: Number(ttlSec),
    };
  }

  return { verify: verify, domain: domain, resetNonces: resetNonces, seenNonces: seenNonces };
}

export function prePaymentMiddleware(options) {
  const guard = createTrustGuard(options);
  return async function trustGuardMiddleware(ctx, next) {
    const attestation = ctx && (ctx.attestation !== undefined ? ctx.attestation : (ctx.request && ctx.request.body && ctx.request.body.attestation));
    const signature = ctx && (ctx.signature !== undefined ? ctx.signature : (ctx.request && ctx.request.body && ctx.request.body.signature));
    const caller = ctx && (ctx.caller !== undefined ? ctx.caller : (ctx.request && ctx.request.body && ctx.request.body.caller));
    if (!attestation || !signature) {
      const missing = missingAttestationResult();
      return {
        status: 401,
        headers: { "WWW-Authenticate": 'TandaHBS realm="tandahbs-poc/v1", error="auth-required"' },
        body: missing,
        recoverable: true,
      };
    }
    const decision = guard.verify(attestation, signature, { caller: caller });
    if (decision.decision === DECISION.ALLOW) {
      return next ? await next() : undefined;
    }
    return {
      status: decision.httpStatus,
      body: decision,
      recoverable: decision.recoverable,
    };
  };
}

function isAddressLikeTriad(v) {
  return typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v) && v.toLowerCase() !== "0x0000000000000000000000000000000000000000";
}

function isBoundedSafeInt(v, max) {
  if (typeof v === "bigint") return v >= 0n && v <= BigInt(max);
  if (typeof v === "number") return Number.isInteger(v) && v >= 0 && v <= max;
  if (typeof v === "string" && /^\d+$/.test(v)) return BigInt(v) <= BigInt(max);
  return false;
}

export function computeAudienceTaskNonce(audienceOrigin, rawNonce) {
  if (typeof audienceOrigin !== "string" || audienceOrigin.length === 0) {
    throw new TypeError("trust-guard: audienceOrigin must be a non-empty string");
  }
  if (typeof rawNonce !== "string" || rawNonce.length === 0) {
    throw new TypeError("trust-guard: rawNonce must be a non-empty string");
  }
  const preimage = AUDIENCE_NONCE_PREFIX + "|" + audienceOrigin + "|" + rawNonce;
  return createHash("sha256").update(preimage, "utf8").digest("hex");
}

export function verifyAudienceNonce(audienceOrigin, rawNonce, presentedNonce) {
  const expected = computeAudienceTaskNonce(audienceOrigin, rawNonce);
  const cleaned = typeof presentedNonce === "string" ? presentedNonce.replace(/^0x/i, "").toLowerCase() : "";
  if (cleaned !== expected.toLowerCase()) {
    return {
      ok: false,
      code: ERR_AUDIENCE_MISMATCH,
      expectedTaskNonce: expected,
      reason: "audience bound taskNonce mismatch for " + audienceOrigin,
    };
  }
  return {
    ok: true,
    code: "ERR_AUDIENCE_MATCH",
    expectedTaskNonce: expected,
    reason: "audience bound taskNonce verified",
  };
}

export function computeActuarialMargin(verifiedFloorBp, jobMicros, sliceMicros) {
  for (const [name, v] of [
    ["verifiedFloorBp", verifiedFloorBp],
    ["jobMicros", jobMicros],
    ["sliceMicros", sliceMicros],
  ]) {
    if (!isBoundedSafeInt(v, Number.MAX_SAFE_INTEGER)) {
      throw new RangeError("trust-guard: " + name + " must be a non-negative integer");
    }
  }
  if (Number(verifiedFloorBp) > MAX_VERIFIED_FLOOR_BP) {
    throw new RangeError("trust-guard: verifiedFloorBp must be within 0..10000");
  }
  const floorPct = Number(verifiedFloorBp) / 100;
  const rawMargin = Math.max(0, Number(sliceMicros)-Number(jobMicros));
  const penalty = Math.pow(Math.max(0, floorPct-12) / 88, 1.6);
  return rawMargin * (1-penalty);
}

export function verifyThreeSeatIndependence(client, provider, evaluator, jobMicros) {
  const seats = [client, provider, evaluator];
  if (!isBoundedSafeInt(jobMicros, Number.MAX_SAFE_INTEGER) || Number(jobMicros) <= 0) {
    return false;
  }
  for (const seat of seats) {
    if (!seat || typeof seat !== "object") return false;
    if (!isAddressLikeTriad(seat.wallet)) return false;
    if (typeof seat.sponsorCommitment !== "string" || seat.sponsorCommitment.trim() === "") return false;
    if (seat.clusterId === undefined || seat.clusterId === null || String(seat.clusterId).trim() === "") return false;
  }
  if (
    !isBoundedSafeInt(evaluator.verifiedFloorBp, MAX_VERIFIED_FLOOR_BP) ||
    Number(evaluator.verifiedFloorBp) < ERC8183_MIN_EVALUATOR_FLOOR_BP
  ) {
    return false;
  }
  const wallets = new Set(seats.map(function w(s) { return String(s.wallet).toLowerCase(); }));
  const commitments = new Set(seats.map(function c(s) { return String(s.sponsorCommitment).trim(); }));
  const clusters = new Set(seats.map(function cl(s) { return String(s.clusterId).trim(); }));
  return wallets.size === 3 && commitments.size === 3 && clusters.size === 3;
}

export function evaluateErc8183Triad(params) {
  const p = params && typeof params === "object" ? params : {};
  const client = p.client || {};
  const provider = p.provider || {};
  const evaluator = p.evaluator || {};
  const jobMicros = p.job_micros !== undefined ? p.job_micros : p.jobMicros;
  const reasons = [];

  const seatList = [client, provider, evaluator];
  const wallets = new Set();
  const commitments = new Set();
  const clusters = new Set();
  let shapesValid = true;
  for (const seat of seatList) {
    if (!seat || typeof seat !== "object" || !isAddressLikeTriad(seat.wallet)) {
      shapesValid = false;
    } else {
      wallets.add(String(seat.wallet).toLowerCase());
    }
    if (!seat || typeof seat.sponsorCommitment !== "string" || seat.sponsorCommitment.trim() === "") {
      shapesValid = false;
    } else {
      commitments.add(seat.sponsorCommitment.trim());
    }
    if (!seat || seat.clusterId === undefined || seat.clusterId === null || String(seat.clusterId).trim() === "") {
      shapesValid = false;
    } else {
      clusters.add(String(seat.clusterId).trim());
    }
  }
  if (!isBoundedSafeInt(jobMicros, Number.MAX_SAFE_INTEGER) || Number(jobMicros) <= 0) {
    shapesValid = false;
    reasons.push("ERR_INVALID_JOB_MICROS");
  }
  if (!shapesValid && !reasons.includes("ERR_INVALID_JOB_MICROS")) {
    reasons.push("ERR_MALFORMED_SEAT");
  }

  const evaluatorFloorBp = isBoundedSafeInt(evaluator.verifiedFloorBp, MAX_VERIFIED_FLOOR_BP)
    ? Number(evaluator.verifiedFloorBp)
    : -1;
  const evaluatorFloorOk = evaluatorFloorBp >= ERC8183_MIN_EVALUATOR_FLOOR_BP;
  if (!evaluatorFloorOk) {
    reasons.push("ERR_EVALUATOR_FLOOR_BELOW_6000_BP");
  }
  if (wallets.size !== 3 || commitments.size !== 3 || clusters.size !== 3) {
    reasons.push("ERR_SEAT_INDEPENDENCE_FAILED");
  }

  const independent = verifyThreeSeatIndependence(client, provider, evaluator, jobMicros);

  const audienceOrigin = typeof p.audience_origin === "string" ? p.audience_origin.trim() : "";
  const rawNonce = typeof p.raw_nonce === "string" ? p.raw_nonce.trim() : "";
  const presentedNonce = typeof p.presented_task_nonce === "string" ? p.presented_task_nonce.trim() : "";
  let audienceCheck = { ok: false, code: "ERR_AUDIENCE_INPUT_MISSING", expectedTaskNonce: null, reason: "audience_origin and raw_nonce required" };
  if (audienceOrigin && rawNonce) {
    const expected = computeAudienceTaskNonce(audienceOrigin, rawNonce);
    if (presentedNonce) {
      audienceCheck = verifyAudienceNonce(audienceOrigin, rawNonce, presentedNonce);
    } else {
      audienceCheck = { ok: true, code: "ERR_AUDIENCE_DERIVED", expectedTaskNonce: expected, reason: "derived audience bound taskNonce" };
    }
  }
  if (!audienceCheck.ok) {
    reasons.push(audienceCheck.code);
  }

  let clientMarginMicros = 0;
  let providerMarginMicros = 0;
  let marginsValid = false;
  try {
    const cFloor = client.verifiedFloorBp !== undefined ? client.verifiedFloorBp : 5000;
    const prFloor = provider.verifiedFloorBp !== undefined ? provider.verifiedFloorBp : 5000;
    const cSlice = client.sliceMicros !== undefined ? client.sliceMicros : jobMicros;
    const prSlice = provider.sliceMicros !== undefined ? provider.sliceMicros : jobMicros;
    clientMarginMicros = computeActuarialMargin(cFloor, jobMicros, cSlice);
    providerMarginMicros = computeActuarialMargin(prFloor, jobMicros, prSlice);
    marginsValid = true;
  } catch {
    reasons.push("ERR_INVALID_MARGIN_INPUT");
  }

  const bilateralMarginMicros = marginsValid ? Math.min(clientMarginMicros, providerMarginMicros) : 0;
  const approved = independent && audienceCheck.ok && marginsValid && reasons.length === 0;

  return {
    schema: "erc8183-triad-evaluation/v1",
    approved: approved,
    veto_code: approved ? null : (reasons[0] || "ERR_TRIAD_VETO"),
    reasons: reasons,
    three_seat_independent: independent,
    distinct_counts: {
      wallets: wallets.size,
      sponsor_commitments: commitments.size,
      clusters: clusters.size,
    },
    evaluator_floor_bp: evaluatorFloorBp >= 0 ? evaluatorFloorBp : 0,
    min_evaluator_floor_bp: ERC8183_MIN_EVALUATOR_FLOOR_BP,
    audience_binding: {
      prefix: AUDIENCE_NONCE_PREFIX,
      audience_origin: audienceOrigin || null,
      task_nonce: audienceCheck.expectedTaskNonce,
      verified: audienceCheck.ok,
      code: audienceCheck.code,
    },
    actuarial_margin: {
      job_micros: Number.isFinite(Number(jobMicros)) ? Number(jobMicros) : 0,
      client_margin_micros: Number(clientMarginMicros.toFixed(2)),
      provider_margin_micros: Number(providerMarginMicros.toFixed(2)),
      bilateral_margin_micros: Number(bilateralMarginMicros.toFixed(2)),
    },
    genesis_working_group: {
      id: "GWG-1",
      provider: FLUX_STANDBY_ISSUER_ADDRESS,
      evaluator: NIMBUS_PRIMARY_ISSUER_ADDRESS,
      patronage_beneficiary_wld: "0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8",
      chain_id: CHAIN_ID_WORLD,
    },
  };
}

