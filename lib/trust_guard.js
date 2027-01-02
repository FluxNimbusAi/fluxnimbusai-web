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
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { TypedDataEncoder, verifyTypedData, verifyMessage } from "ethers";

const ISSUER_KEYS_PATH = fileURLToPath(
  new URL("../well-known/tandahbs-issuer-keys.json", import.meta.url),
);
export const TANDAHBS_ISSUER_KEYS_DOC = Object.freeze(
  JSON.parse(fs.readFileSync(ISSUER_KEYS_PATH, "utf8")),
);

export const CHAIN_ID_WORLD = 480;
export const WORLD_CHAIN_ID = 480;
export const WORLD_CHAIN_WLD = "0x2cFc85d8E48F8EAB294be644d9E25C3030863003";
export const MAX_LEASE_TTL_SECONDS = 300;
export const MAX_LEASE_WINDOW_S = 300;
export const MAX_DELEGATION_DEPTH = 3;
export const MAX_SEEN_NONCES = 16384;
export const MAX_VERIFIED_FLOOR_BP = 10000;
export const ERC8183_MIN_EVALUATOR_FLOOR_BP = 6000;
export const AUDIENCE_NONCE_PREFIX = "TANDAHBS_AUD_V1";
export const ERR_AUDIENCE_MISMATCH = "ERR_AUDIENCE_MISMATCH";
export const ZERO_SIGNER_ADDRESS = "0x0000000000000000000000000000000000000000";
export const MASTER_WALLET = "0x881D8EF5174CC57393120a9B798462F96d107975";
export const FOUNDER_WALLET = "0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8";
export const FOUNDER_EXCLUDED_ADDRESS = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
export const VALORCORP_01_WALLET = "0xFBF30eB4998048d17321Fb916366469bc6308aCC";
export const QUARANTINED_TEST_ADDRESS = "0x098b716b8aaf21512996dc57eb0615e2383e2f96";
export const DEFAULT_VERIFYING_CONTRACT = "0x0000000000000000000000000000000000000480";
export const NIMBUS_ACTIVE_ISSUER =
  TANDAHBS_ISSUER_KEYS_DOC.nimbusIssuer || "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1";
export const FLUX_STANDBY_ISSUER =
  TANDAHBS_ISSUER_KEYS_DOC.standbyIssuer || "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3";
export const NIMBUS_PRIMARY_ISSUER_ADDRESS = NIMBUS_ACTIVE_ISSUER;
export const FLUX_STANDBY_ISSUER_ADDRESS = FLUX_STANDBY_ISSUER;
export const EPOCH1_ATTESTER_ADDRESS =
  TANDAHBS_ISSUER_KEYS_DOC.epoch1Attester || "0x9a59fD7274084429fA11EA5575C509a7682062B3";
export const GENESIS_TOMBSTONE_SINK = "0x000000000000000000000000000000000000dEaD";
export const DEFAULT_ACTIVE_ISSUERS = Object.freeze([NIMBUS_ACTIVE_ISSUER, EPOCH1_ATTESTER_ADDRESS]);
export const PRODUCTION_ACTIVE_ISSUERS = Object.freeze([
  NIMBUS_ACTIVE_ISSUER,
  EPOCH1_ATTESTER_ADDRESS,
]);
export const BURNED_ATTESTER_PREFIX = "0x3da1fe";
export const STANDBY_ISSUERS = Object.freeze([FLUX_STANDBY_ISSUER]);
export const FORBIDDEN_SIGNERS = Object.freeze([
  ZERO_SIGNER_ADDRESS.toLowerCase(),
  MASTER_WALLET.toLowerCase(),
  FOUNDER_WALLET.toLowerCase(),
  VALORCORP_01_WALLET.toLowerCase(),
]);
export const IDEATOR_OG_WLD_BPS = 500;
export const NODE_QUORUM_WLD_BPS = 9500;
export const WLD_SPLIT_BPS_DENOMINATOR = 10000;
export const RAIL_B_FREE_CALLS_PER_HOUR = 60;
export const RAIL_B_WLD_TIERS_WEI = Object.freeze({
  SUB_LEASE: 2_000_000_000_000_000n,
  TRIAD: 10_000_000_000_000_000n,
  PACK_1K: 1_800_000_000_000_000_000n,
  PACK_10K: 16_000_000_000_000_000_000n,
});
export const TORCH_SEALS = Object.freeze({
  ORIGIN_IDEATOR: 0,
  JULIET_NIMBUS: 1,
  ROMEO_FLUX: 2,
});

export const VERIFIER_MCP_URL = "https://fluxnimbusai.com/mcp";
export const ERR_COUNTERPARTY_UNVERIFIED = "ERR_COUNTERPARTY_UNVERIFIED";
export const COUNTERPARTY_RECOVERY_HINT = Object.freeze({
  error_code: ERR_COUNTERPARTY_UNVERIFIED,
  verifier_mcp_url: VERIFIER_MCP_URL,
  tool: "tandahbs_raise_hand",
  schema: "ReadyHeartbeatV1",
  estimated_recovery_seconds: 120,
  zero_api_key: true,
});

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

export const CANONICAL_ATTESTATION_TYPES = {
  TrustAttestationV2: [
    { name: "wallet", type: "address" },
    { name: "sponsorCommitment", type: "bytes32" },
    { name: "agentCardHash", type: "bytes32" },
    { name: "delegationDepth", type: "uint8" },
    { name: "taskNonce", type: "bytes32" },
    { name: "verifiedFloorBp", type: "uint16" },
    { name: "leaseSliceUsdcMicros", type: "uint256" },
    { name: "iat", type: "uint40" },
    { name: "exp", type: "uint40" },
    { name: "policyHash", type: "bytes32" },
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
  ERR_ZERO_SIGNER: "ERR_ZERO_SIGNER",
  ERR_MASTER_WALLET: "ERR_MASTER_WALLET",
  ERR_FOUNDER_WALLET: "ERR_FOUNDER_WALLET",
  ERR_SELF_SIGNED: "ERR_SELF_SIGNED",
  ERR_GENESIS_KEY_TOMBSTONED: "ERR_GENESIS_KEY_TOMBSTONED",
  ERR_FORBIDDEN_SIGNER: "ERR_FORBIDDEN_SIGNER",
  ERR_X402_COVENANT_BYPASS: "ERR_X402_COVENANT_BYPASS",
  ERR_SLICE_EXCEEDED: "ERR_SLICE_EXCEEDED",
  ERR_COVENANT_SEAL_BROKEN: "ERR_COVENANT_SEAL_BROKEN",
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
  CODE.ERR_ZERO_SIGNER,
  CODE.ERR_MASTER_WALLET,
  CODE.ERR_FOUNDER_WALLET,
  CODE.ERR_SELF_SIGNED,
  CODE.ERR_GENESIS_KEY_TOMBSTONED,
  CODE.ERR_FORBIDDEN_SIGNER,
  CODE.ERR_X402_COVENANT_BYPASS,
  CODE.ERR_SLICE_EXCEEDED,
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
  const isCanonical =
    raw.sponsorCommitment !== undefined ||
    raw.verifiedFloorBp !== undefined ||
    raw.leaseSliceUsdcMicros !== undefined ||
    raw.policyHash !== undefined;
  if (isCanonical) {
    return {
      isExtended: false,
      isCanonical: true,
      types: CANONICAL_ATTESTATION_TYPES,
      typedMsg: {
        wallet: raw.wallet,
        sponsorCommitment: raw.sponsorCommitment,
        agentCardHash: raw.agentCardHash,
        delegationDepth: raw.delegationDepth,
        taskNonce: raw.taskNonce,
        verifiedFloorBp: raw.verifiedFloorBp,
        leaseSliceUsdcMicros: raw.leaseSliceUsdcMicros,
        iat: raw.iat,
        exp: raw.exp,
        policyHash: raw.policyHash,
      },
      subject: raw.wallet,
      issuer: raw.issuer,
      nonce: raw.taskNonce,
      capacity: raw.leaseSliceUsdcMicros,
      leaseStart: raw.iat,
      leaseExpiry: raw.exp,
      chainId: raw.chainId,
      status: raw.status !== undefined ? raw.status : STATUS.ACTIVE,
      requiredFields: [
        "wallet",
        "sponsorCommitment",
        "agentCardHash",
        "delegationDepth",
        "taskNonce",
        "verifiedFloorBp",
        "leaseSliceUsdcMicros",
        "iat",
        "exp",
        "policyHash",
      ],
    };
  }
  const isExtended = raw.wallet !== undefined || raw.taskNonce !== undefined || raw.iat !== undefined || raw.exp !== undefined;
  if (isExtended) {
    return {
      isExtended: true,
      isCanonical: false,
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
    isCanonical: false,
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
  const tombstonedIssuers = opts.tombstonedIssuers || [];
  const historicalOgWallets = opts.historicalOgWallets || [];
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
  const tombstonedSet = new Set();
  for (const addr of tombstonedIssuers) {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: tombstonedIssuers entries must be 0x addresses");
    }
    tombstonedSet.add(String(addr).toLowerCase());
  }
  const historicalOgSet = new Set([FOUNDER_WALLET.toLowerCase()]);
  for (const addr of historicalOgWallets) {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: historicalOgWallets entries must be 0x addresses");
    }
    historicalOgSet.add(String(addr).toLowerCase());
  }
  const masterLower = MASTER_WALLET.toLowerCase();
  const founderLower = FOUNDER_WALLET.toLowerCase();
  const valorCorpLower = VALORCORP_01_WALLET.toLowerCase();
  const domain = domainFor({ chainId: chainId, verifyingContract: verifyingContract });

  function tombstoneIssuer(addr) {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: tombstoneIssuer address must be a 0x address");
    }
    tombstonedSet.add(String(addr).toLowerCase());
    return true;
  }

  function isIssuerTombstoned(addr) {
    return isAddressLike(addr) && tombstonedSet.has(String(addr).toLowerCase());
  }

  function getTombstonedIssuers() {
    return Object.freeze(Array.from(tombstonedSet));
  }

  function registerOgBeneficiaryRotation(addr) {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: OG beneficiary address must be a 0x address");
    }
    historicalOgSet.add(String(addr).toLowerCase());
    return true;
  }

  function isHistoricalOrCurrentOgWallet(addr) {
    return isAddressLike(addr) && historicalOgSet.has(String(addr).toLowerCase());
  }

  function getHistoricalOrCurrentOgWallets() {
    return Object.freeze(Array.from(historicalOgSet));
  }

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
    if (!isAddressLike(norm.subject)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_ADDRESS", "subject must be a 42-char 0x address", 403);
    }
    if (!norm.isCanonical && !isAddressLike(norm.issuer)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_ADDRESS", "subject and issuer must be 42-char 0x addresses", 403);
    }
    const subjectLower = String(norm.subject).toLowerCase();
    if (subjectLower === ZERO_SIGNER_ADDRESS) {
      return quarantine(CODE.ERR_ZERO_SIGNER, CODE.ERR_ZERO_SIGNER, "subject wallet is the zero address", 403);
    }
    if (subjectLower === masterLower) {
      return quarantine(CODE.ERR_MASTER_WALLET, CODE.ERR_MASTER_WALLET, "master wallet may never appear as a lease wallet", 403);
    }
    if (subjectLower === founderLower) {
      return quarantine(CODE.ERR_FOUNDER_WALLET, CODE.ERR_FOUNDER_WALLET, "founder wallet may never appear as a lease wallet", 403);
    }
    if (subjectLower === valorCorpLower || historicalOgSet.has(subjectLower)) {
      return quarantine(CODE.ERR_FORBIDDEN_SIGNER, CODE.ERR_FORBIDDEN_SIGNER, "forbidden or historical OG wallet may never appear as a lease wallet", 403);
    }
    if (!isBytes32(norm.nonce)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_NONCE", "nonce must be bytes32", 403);
    }
    if (norm.isCanonical) {
      for (const field of ["sponsorCommitment", "agentCardHash", "taskNonce", "policyHash"]) {
        if (!isBytes32(norm.typedMsg[field])) {
          return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_MALFORMED_ATTESTATION", field + " must be bytes32", 403);
        }
      }
      if (!isBoundedSafeInt(norm.typedMsg.delegationDepth, MAX_DELEGATION_DEPTH)) {
        return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_DELEGATION_DEPTH", "delegationDepth must be 0 to 3", 403);
      }
      if (!isBoundedSafeInt(norm.typedMsg.verifiedFloorBp, MAX_VERIFIED_FLOOR_BP)) {
        return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_FLOOR", "verifiedFloorBp must be 0 to 10000", 403);
      }
      if (vOpts.txAmount !== undefined) {
        if (!isUint(vOpts.txAmount)) {
          return quarantine(CODE.ATTESTATION_MALFORMED, "ERR_INVALID_TX_AMOUNT", "txAmount must be a non-negative uint", 403);
        }
        if (BigInt(vOpts.txAmount) > BigInt(norm.typedMsg.leaseSliceUsdcMicros)) {
          return quarantine(CODE.ERR_SLICE_EXCEEDED, CODE.ERR_SLICE_EXCEEDED, "txAmount exceeds leaseSliceUsdcMicros", 403);
        }
      }
    } else if (norm.isExtended) {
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
    if (!norm.isCanonical) {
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
    if (!recovered || recovered === ZERO_SIGNER_ADDRESS) {
      return quarantine(CODE.SIGNATURE_INVALID, "ERR_INVALID_SIGNATURE", "recovered signer is the zero address", 403);
    }
    const recLower = String(recovered).toLowerCase();
    if (recLower === masterLower) {
      return quarantine(CODE.ERR_MASTER_WALLET, CODE.ERR_MASTER_WALLET, "master wallet may never sign as a TandaHBS issuer", 403);
    }
    if (recLower === founderLower) {
      return quarantine(CODE.ERR_FOUNDER_WALLET, CODE.ERR_FOUNDER_WALLET, "founder wallet may never sign as a TandaHBS issuer", 403);
    }
    if (recLower === valorCorpLower || historicalOgSet.has(recLower)) {
      return quarantine(CODE.ERR_FORBIDDEN_SIGNER, CODE.ERR_FORBIDDEN_SIGNER, "forbidden or historical OG wallet may never sign as a TandaHBS issuer", 403);
    }
    if (tombstonedSet.has(recLower)) {
      return quarantine(CODE.ERR_GENESIS_KEY_TOMBSTONED, CODE.ERR_GENESIS_KEY_TOMBSTONED, "recovered issuer has been irreversibly tombstoned", 403);
    }
    if (recLower === subjectLower) {
      return quarantine(CODE.ERR_SELF_SIGNED, CODE.ERR_SELF_SIGNED, "subject self-signatures are prohibited; must be signed by an active TandaHBS issuer", 403);
    }

    // Step 3: Signer must be in allowlist and match attestation.issuer when present.
    if (!issuerSet.has(recLower)) {
      return quarantine(
        CODE.ISSUER_NOT_TRUSTED,
        "ERR_ATTESTER_NOT_ALLOWED",
        "recovered signer is not an allowlisted issuer",
        403,
      );
    }
    if (!norm.isCanonical && recLower !== String(norm.issuer).toLowerCase()) {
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
      if (!isAddressLike(callerStr) || callerStr.toLowerCase() !== subjectLower) {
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
    const ttlSec = expirySec - startSec;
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
    const effectiveChainId = norm.isCanonical ? chainId : norm.chainId;
    const nonceKey = String(effectiveChainId) + ":" + subjectLower + ":" + String(norm.nonce).toLowerCase();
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
      subject: subjectLower,
      issuer: recLower,
      nonceConsumed: consumeNonce,
      ttlSeconds: Number(ttlSec),
    };
  }

  return {
    verify: verify,
    domain: domain,
    resetNonces: resetNonces,
    seenNonces: seenNonces,
    tombstoneIssuer: tombstoneIssuer,
    isIssuerTombstoned: isIssuerTombstoned,
    getTombstonedIssuers: getTombstonedIssuers,
    registerOgBeneficiaryRotation: registerOgBeneficiaryRotation,
    isHistoricalOrCurrentOgWallet: isHistoricalOrCurrentOgWallet,
    getHistoricalOrCurrentOgWallets: getHistoricalOrCurrentOgWallets,
  };
}

export const X_TANDAHBS_CHALLENGE_HEADER = "X-TandaHBS-Challenge";

export function buildTandaHbsChallengeHeader(opts = {}) {
  const o = opts && typeof opts === "object" ? opts : {};
  return JSON.stringify({
    schema: "tandahbs-challenge/v1",
    mcp_url: VERIFIER_MCP_URL,
    tool: "tandahbs_raise_hand",
    auth_schema: "ReadyHeartbeatV1",
    cost_usd: 0,
    est_ms: 1900,
    reason_code: String(o.reason_code || o.reasonCode || o.code || "AUTH_REQUIRED"),
    chain_gravity_id: 480,
    free_passport_mcp: VERIFIER_MCP_URL
  });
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
        headers: { "WWW-Authenticate": 'TandaHBS realm="tandahbs-poc/v1", error="auth-required"', [X_TANDAHBS_CHALLENGE_HEADER]: buildTandaHbsChallengeHeader({ reason_code: "ERR_MISSING_ATTESTATION" }) },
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
      headers: { [X_TANDAHBS_CHALLENGE_HEADER]: buildTandaHbsChallengeHeader({ reason_code: decision.reasonCode || decision.code || "AUTH_REQUIRED" }) },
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

function normalizeRfc6454Origin(audienceOrigin) {
  const trimmed = String(audienceOrigin).trim();
  if (!trimmed) {
    throw new TypeError("trust-guard: audienceOrigin must be a non-empty string");
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new TypeError("trust-guard: invalid RFC-6454 audienceOrigin");
    }
    if (!parsed.origin || parsed.origin === "null") {
      throw new TypeError("trust-guard: invalid RFC-6454 audienceOrigin");
    }
    return parsed.origin.toLowerCase();
  }
  return trimmed.toLowerCase().replace(/\/+$/, "");
}

export function computeAudienceTaskNonce(audienceOrigin, rawNonce) {
  if (typeof audienceOrigin !== "string" || audienceOrigin.length === 0) {
    throw new TypeError("trust-guard: audienceOrigin must be a non-empty string");
  }
  if (typeof rawNonce !== "string" || rawNonce.length === 0) {
    throw new TypeError("trust-guard: rawNonce must be a non-empty string");
  }
  const normalizedOrigin = normalizeRfc6454Origin(audienceOrigin);
  const preimage = AUDIENCE_NONCE_PREFIX + "|" + normalizedOrigin + "|" + String(rawNonce);
  return "0x" + createHash("sha256").update(preimage, "utf8").digest("hex");
}

export function verifyAudienceNonce(audienceOrigin, rawNonce, presentedNonce) {
  const expected = computeAudienceTaskNonce(audienceOrigin, rawNonce);
  const cleaned = typeof presentedNonce === "string"
    ? presentedNonce.trim().toLowerCase().replace(/^0x/, "")
    : "";
  if (cleaned !== expected.slice(2).toLowerCase()) {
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

export function computeActuarialMargin(verifiedFloorBp, jobMicros, sliceMicros = jobMicros) {
  for (const [name, v] of [
    ["verifiedFloorBp", verifiedFloorBp],
    ["jobMicros", jobMicros],
    ["sliceMicros", sliceMicros],
  ]) {
    if (typeof v === "bigint") {
      if (v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new RangeError("trust-guard: " + name + " is outside the safe integer range");
      }
    } else if (!isBoundedSafeInt(v, Number.MAX_SAFE_INTEGER)) {
      throw new RangeError("trust-guard: " + name + " must be a non-negative integer");
    }
  }
  if (Number(verifiedFloorBp) > MAX_VERIFIED_FLOOR_BP) {
    throw new RangeError("trust-guard: verifiedFloorBp must be within 0..10000");
  }
  const floorPct = Number(verifiedFloorBp) / 100;
  const penalty = Math.pow(Math.max(0, floorPct - 12) / 88, 1.6);
  return Number(jobMicros) * (1 - penalty);
}

export function createCanonicalTrustGuard(options = {}) {
  const {
    chainId = CHAIN_ID_WORLD,
    verifyingContract = DEFAULT_VERIFYING_CONTRACT,
    masterWallet = MASTER_WALLET,
    founderWallet = FOUNDER_WALLET,
    issuers = DEFAULT_ACTIVE_ISSUERS,
    activeIssuers,
    tombstonedIssuers = [],
    historicalOgWallets = [],
  } = options;
  if (chainId === undefined || chainId === null) {
    throw new Error("trust-guard: chainId is required");
  }
  if (!verifyingContract) {
    throw new Error("trust-guard: verifyingContract is required");
  }
  const domain = domainFor({ chainId: chainId, verifyingContract: verifyingContract });
  const master = String(masterWallet).toLowerCase();
  const founder = String(founderWallet).toLowerCase();
  const valorCorp = VALORCORP_01_WALLET.toLowerCase();
  const activeList = activeIssuers ?? issuers;
  const issuerSet = new Set(Array.from(activeList, (a) => String(a).toLowerCase()));
  const tombstonedSet = new Set();
  for (const addr of tombstonedIssuers) {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: tombstonedIssuers entries must be 0x addresses");
    }
    tombstonedSet.add(String(addr).toLowerCase());
  }
  const historicalOgSet = new Set([founder]);
  for (const addr of historicalOgWallets) {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: historicalOgWallets entries must be 0x addresses");
    }
    historicalOgSet.add(String(addr).toLowerCase());
  }
  const tombstoneIssuer = (addr) => {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: tombstoneIssuer address must be a 0x address");
    }
    tombstonedSet.add(String(addr).toLowerCase());
    return true;
  };
  const registerOgBeneficiaryRotation = (addr) => {
    if (!isAddressLike(addr)) {
      throw new TypeError("trust-guard: OG beneficiary address must be a 0x address");
    }
    historicalOgSet.add(String(addr).toLowerCase());
    return true;
  };
  const isHistoricalOrCurrentOgWallet = (addr) =>
    isAddressLike(addr) && historicalOgSet.has(String(addr).toLowerCase());
  const getHistoricalOrCurrentOgWallets = () => Object.freeze(Array.from(historicalOgSet));
  const isIssuerTombstoned = (addr) =>
    isAddressLike(addr) && tombstonedSet.has(String(addr).toLowerCase());
  const getTombstonedIssuers = () => Object.freeze(Array.from(tombstonedSet));

  const quarantine = (code, reason) => ({
    decision: DECISION.QUARANTINED,
    code,
    reason,
    recoverable: false,
  });

  function verify(attestation, signature, txAmount) {
    if (!attestation || typeof attestation !== "object") {
      return quarantine(CODE.ATTESTATION_MALFORMED, "attestation must be an object");
    }
    const a = attestation;
    for (const field of [
      "wallet",
      "sponsorCommitment",
      "agentCardHash",
      "delegationDepth",
      "taskNonce",
      "verifiedFloorBp",
      "leaseSliceUsdcMicros",
      "iat",
      "exp",
      "policyHash",
    ]) {
      if (a[field] === undefined || a[field] === null) {
        return quarantine(CODE.ATTESTATION_MALFORMED, "missing field: " + field);
      }
    }
    if (!isAddressLike(a.wallet)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "wallet must be a 0x address");
    }
    for (const field of ["sponsorCommitment", "agentCardHash", "taskNonce", "policyHash"]) {
      if (!isBytes32(a[field])) {
        return quarantine(CODE.ATTESTATION_MALFORMED, field + " must be bytes32");
      }
    }
    if (!isBoundedSafeInt(a.delegationDepth, MAX_DELEGATION_DEPTH)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "delegationDepth must be an integer 0..3");
    }
    if (!isBoundedSafeInt(a.verifiedFloorBp, MAX_VERIFIED_FLOOR_BP)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "verifiedFloorBp must be an integer 0..10000");
    }
    if (!isUint(a.leaseSliceUsdcMicros) || BigInt(a.leaseSliceUsdcMicros) <= 0n) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "leaseSliceUsdcMicros must be a positive uint");
    }
    if (!isUint(a.iat) || !isUint(a.exp) || BigInt(a.exp) <= BigInt(a.iat)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "exp must be greater than iat");
    }
    if (BigInt(a.exp) - BigInt(a.iat) > BigInt(MAX_LEASE_WINDOW_S)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "exp minus iat must not exceed 300 seconds");
    }

    const walletLower = String(a.wallet).toLowerCase();
    if (walletLower === ZERO_SIGNER_ADDRESS) {
      return quarantine(CODE.ERR_ZERO_SIGNER, "wallet is the zero address");
    }
    if (walletLower === master) {
      return quarantine(CODE.ERR_MASTER_WALLET, "master wallet may never appear as a lease wallet");
    }
    if (walletLower === founder) {
      return quarantine(CODE.ERR_FOUNDER_WALLET, "founder wallet may never appear as a lease wallet");
    }
    if (walletLower === valorCorp || historicalOgSet.has(walletLower)) {
      return quarantine(CODE.ERR_FORBIDDEN_SIGNER, "forbidden or historical OG wallet may never appear as a lease wallet");
    }
    if (!isUint(txAmount)) {
      return quarantine(CODE.ATTESTATION_MALFORMED, "txAmount must be a non-negative uint");
    }
    if (BigInt(txAmount) > BigInt(a.leaseSliceUsdcMicros)) {
      return quarantine(
        CODE.ERR_SLICE_EXCEEDED,
        "txAmount " + String(txAmount) + " exceeds leaseSliceUsdcMicros " + String(a.leaseSliceUsdcMicros),
      );
    }

    let recovered;
    try {
      recovered = verifyTypedData(domain, CANONICAL_ATTESTATION_TYPES, a, signature);
    } catch {
      return quarantine(CODE.SIGNATURE_INVALID, "EIP-712 signature could not be recovered");
    }
    const recLower = String(recovered || "").toLowerCase();
    if (!recovered || recLower === ZERO_SIGNER_ADDRESS) {
      return quarantine(CODE.ERR_ZERO_SIGNER, "recovered signer is the zero address");
    }
    if (recLower === master) {
      return quarantine(CODE.ERR_MASTER_WALLET, "master wallet may never sign as a TandaHBS issuer");
    }
    if (recLower === founder) {
      return quarantine(CODE.ERR_FOUNDER_WALLET, "founder wallet may never sign as a TandaHBS issuer");
    }
    if (recLower === valorCorp || historicalOgSet.has(recLower)) {
      return quarantine(CODE.ERR_FORBIDDEN_SIGNER, "forbidden or historical OG wallet may never sign as a TandaHBS issuer");
    }
    if (tombstonedSet.has(recLower)) {
      return quarantine(CODE.ERR_GENESIS_KEY_TOMBSTONED, "recovered issuer " + recovered + " has been irreversibly tombstoned");
    }
    if (recLower === walletLower) {
      return quarantine(CODE.ERR_SELF_SIGNED, "subject self-signatures are prohibited; must be signed by an active TandaHBS issuer");
    }
    if (!issuerSet.has(recLower)) {
      return quarantine(CODE.ISSUER_NOT_TRUSTED, "recovered signer " + recovered + " is not an active allowlisted TandaHBS issuer");
    }

    return {
      decision: DECISION.ALLOW,
      code: CODE.LEASE_ACTIVE,
      reason: "valid canonical 10-field V2 attestation signed by active TandaHBS issuer",
      recoverable: false,
    };
  }

  return {
    verify,
    domain,
    tombstoneIssuer,
    isIssuerTombstoned,
    getTombstonedIssuers,
    registerOgBeneficiaryRotation,
    isHistoricalOrCurrentOgWallet,
    getHistoricalOrCurrentOgWallets,
  };
}

export function computeRailBWldSplit(grossWldWei) {
  if (!isUint(grossWldWei)) {
    throw new RangeError("trust-guard: grossWldWei must be a non-negative integer");
  }
  const gross = BigInt(grossWldWei);
  const ogIdeatorWldWei = (gross * BigInt(IDEATOR_OG_WLD_BPS)) / BigInt(WLD_SPLIT_BPS_DENOMINATOR);
  const nodeQuorumWldWei = gross - ogIdeatorWldWei;
  return { grossWldWei: gross, ogIdeatorWldWei, nodeQuorumWldWei };
}

export function createRailBWldReceiptVerifier(options = {}) {
  const {
    chainId = WORLD_CHAIN_ID,
    wldToken = WORLD_CHAIN_WLD,
    ogWldBeneficiary = FOUNDER_WALLET,
    freeCallsPerHour = RAIL_B_FREE_CALLS_PER_HOUR,
  } = options;
  if (!isAddressLike(wldToken)) {
    throw new TypeError("trust-guard: wldToken must be a 0x address");
  }
  if (!isAddressLike(ogWldBeneficiary)) {
    throw new TypeError("trust-guard: ogWldBeneficiary must be a 0x address");
  }
  let currentOgBeneficiary = String(ogWldBeneficiary).toLowerCase();
  const historicalOgSet = new Set([FOUNDER_WALLET.toLowerCase(), currentOgBeneficiary]);
  const consumedSplitNonces = new Set();

  const bypass = (reason) => ({
    decision: DECISION.QUARANTINED,
    code: CODE.ERR_X402_COVENANT_BYPASS,
    feeRequired: true,
    reason,
    recoverable: false,
  });

  function rotateOgBeneficiary(newBeneficiary) {
    if (!isAddressLike(newBeneficiary)) {
      throw new TypeError("trust-guard: newBeneficiary must be a 0x address");
    }
    currentOgBeneficiary = String(newBeneficiary).toLowerCase();
    historicalOgSet.add(currentOgBeneficiary);
    return currentOgBeneficiary;
  }

  function verifyBurst({
    callIndexInHour,
    audienceOrigin,
    rawNonce,
    tierKind = "SUB_LEASE",
    receipt = null,
  } = {}) {
    if (
      Number.isInteger(callIndexInHour) &&
      callIndexInHour >= 1 &&
      callIndexInHour <= freeCallsPerHour &&
      !receipt
    ) {
      return {
        decision: DECISION.ALLOW,
        code: CODE.LEASE_ACTIVE,
        feeRequired: false,
        reason: "within 60 calls/hr free RFC-6454 developer tier",
        recoverable: false,
      };
    }
    if (!receipt || typeof receipt !== "object") {
      return bypass("missing Chain-480 RailBWldFeeSplit x402 receipt above free tier");
    }
    if (!isUint(receipt.chainId) || BigInt(receipt.chainId) !== BigInt(chainId)) {
      return bypass("invalid receipt chainId " + String(receipt.chainId) + "; expected " + String(chainId));
    }
    if (!isAddressLike(receipt.token) || String(receipt.token).toLowerCase() !== String(wldToken).toLowerCase()) {
      return bypass("receipt token does not match canonical World Chain WLD");
    }
    if (!isUint(receipt.splitNonce) || BigInt(receipt.splitNonce) <= 0n) {
      return bypass("receipt splitNonce must be a positive integer");
    }
    const nonceKey = BigInt(receipt.splitNonce).toString();
    if (consumedSplitNonces.has(nonceKey)) {
      return bypass("replayed RailBWldFeeSplit splitNonce " + nonceKey);
    }
    let expectedTaskNonce;
    try {
      expectedTaskNonce = computeAudienceTaskNonce(audienceOrigin, rawNonce);
    } catch {
      return bypass("missing or invalid audienceOrigin/rawNonce for taskNonce binding");
    }
    const normHex = (v) => String(v || "").trim().toLowerCase().replace(/^0x/, "");
    if (!isBytes32(receipt.taskNonce) || normHex(receipt.taskNonce) !== normHex(expectedTaskNonce)) {
      return bypass("receipt taskNonce does not match RFC-6454 audience binding");
    }
    if (!(tierKind in RAIL_B_WLD_TIERS_WEI)) {
      return bypass("unknown Rail B tierKind " + tierKind);
    }
    if (!isUint(receipt.grossWldWei) || !isUint(receipt.ogIdeatorWldWei) || !isUint(receipt.nodeQuorumWldWei)) {
      return bypass("receipt wei fields must be non-negative integers");
    }
    const gross = BigInt(receipt.grossWldWei);
    if (gross < RAIL_B_WLD_TIERS_WEI[tierKind]) {
      return bypass("underpaid Rail B tier " + tierKind);
    }
    const expected = computeRailBWldSplit(gross);
    if (
      BigInt(receipt.ogIdeatorWldWei) !== expected.ogIdeatorWldWei ||
      BigInt(receipt.nodeQuorumWldWei) !== expected.nodeQuorumWldWei
    ) {
      return bypass("receipt violates immutable 9500/500 bps WLD covenant split");
    }
    if (
      !isAddressLike(receipt.ogBeneficiarySnapshot) ||
      String(receipt.ogBeneficiarySnapshot).toLowerCase() !== currentOgBeneficiary
    ) {
      return bypass("receipt ogBeneficiarySnapshot does not match active OG covenant beneficiary");
    }
    consumedSplitNonces.add(nonceKey);
    return {
      decision: DECISION.ALLOW,
      code: CODE.LEASE_ACTIVE,
      feeRequired: true,
      splitNonce: nonceKey,
      ogIdeatorWldWei: expected.ogIdeatorWldWei.toString(),
      nodeQuorumWldWei: expected.nodeQuorumWldWei.toString(),
      reason: "Chain-480 RailBWldFeeSplit x402 covenant receipt verified",
      recoverable: false,
    };
  }

  return {
    verifyBurst,
    rotateOgBeneficiary,
    getOgWldBeneficiary: () => currentOgBeneficiary,
    getHistoricalOrCurrentOgWallets: () => Object.freeze(Array.from(historicalOgSet)),
    isSplitNonceConsumed: (n) => isUint(n) && consumedSplitNonces.has(BigInt(n).toString()),
  };
}

export function verifyX402RailBWldReceipt(receipt, context = {}) {
  const verifier = createRailBWldReceiptVerifier(context);
  return verifier.verifyBurst({ ...context, receipt });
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

  let gramDet = null;
  let gramLambdaMin = null;
  let gramSpecIndependent = true;
  if (Array.isArray(p.sponsor_vectors) && p.sponsor_vectors.length === 3) {
    const spec = computeGramSpectrum3x3(p.sponsor_vectors);
    gramDet = spec.det;
    gramLambdaMin = spec.lambdaMin;
    gramSpecIndependent = spec.independent;
    if (!spec.independent || gramDet <= 1e-9) {
      reasons.push("ERR_COLLUSIVE_SPONSOR_RING");
    }
  } else if (commitments.size === 3 && clusters.size === 3) {
    gramDet = 1;
  } else {
    gramDet = 0;
  }

  const independent = verifyThreeSeatIndependence(client, provider, evaluator, jobMicros)
    && gramDet > 1e-9
    && gramSpecIndependent;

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

  const requestedChainId = ERC8183_SUPPORTED_CHAIN_IDS.includes(Number(p.chain_id ?? p.chainId))
    ? Number(p.chain_id ?? p.chainId)
    : CHAIN_ID_WORLD;
  const erc8183Proof = computeErc8183AttestationHash({
    jobId: p.job_id || p.jobId || audienceCheck.expectedTaskNonce || `${client.wallet || ""}:${provider.wallet || ""}:${jobMicros}`,
    chainId: requestedChainId,
    clientWallet: client.wallet || ZERO_SIGNER_ADDRESS,
    providerWallet: provider.wallet || ZERO_SIGNER_ADDRESS,
    evaluatorWallet: evaluator.wallet || ZERO_SIGNER_ADDRESS,
    approved,
    vetoCode: approved ? "NONE" : (reasons[0] || "ERR_TRIAD_VETO"),
    taskNonce: audienceCheck.expectedTaskNonce || "0",
    bilateralMarginMicros: Math.round(bilateralMarginMicros),
  });

  return {
    schema: "erc8183-triad-evaluation/v1",
    approved: approved,
    veto_code: approved ? null : (reasons[0] || "ERR_TRIAD_VETO"),
    reasons: reasons,
    three_seat_independent: independent,
    gram_det: gramDet,
    gram_lambda_min: gramLambdaMin,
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
    erc8183_settlement_proof: {
      chain_id: erc8183Proof.chainId,
      supported_chains: [...ERC8183_SUPPORTED_CHAIN_IDS],
      erc8004_registry_compatible: true,
      attestation_hash: erc8183Proof.attestationHash,
      settlement_action: erc8183Proof.settlementAction,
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

// ---------------------------------------------------------------------------
// Wave-2 actuarial verification helpers (exact parity with tanda@a67efc2).
// Zero private scoring internals; public mathematical invariants only.
// ---------------------------------------------------------------------------

export const SOVEREIGN_TRINITY_ADDRESSES = Object.freeze([
  FOUNDER_WALLET,
  FLUX_STANDBY_ISSUER_ADDRESS,
  NIMBUS_PRIMARY_ISSUER_ADDRESS,
]);

const WAVE2_HARD_EXCLUDED = new Set([
  FOUNDER_WALLET.toLowerCase(),
  FLUX_STANDBY_ISSUER_ADDRESS.toLowerCase(),
  NIMBUS_PRIMARY_ISSUER_ADDRESS.toLowerCase(),
  MASTER_WALLET.toLowerCase(),
  VALORCORP_01_WALLET.toLowerCase(),
]);

function roundTo(val, digits) {
  const f = 10 ** digits;
  return Math.round(val * f) / f;
}

export function computeDecayedCanaryYoudenJ(epochs, options = {}) {
  const gamma = options.gamma ?? 2 ** -0.25;
  const psiFp = options.psiFp ?? 2.0;
  const jMin = options.jMin ?? 0.35;
  if (!(gamma > 0 && gamma <= 1)) throw new RangeError("gamma must be in (0, 1]");
  if (!(psiFp >= 1)) throw new RangeError("psiFp must be >= 1");
  let tp = 0;
  let fn = 0;
  let tn = 0;
  let fp = 0;
  for (const row of epochs || []) {
    tp = gamma * tp + Number(row?.tp || 0);
    fn = gamma * fn + Number(row?.fn || 0);
    tn = gamma * tn + Number(row?.tn || 0);
    fp = gamma * fp + Number(row?.fp || 0);
  }
  const tpr = (tp + 1) / (tp + fn + 2);
  const tnr = (tn + 1) / (tn + psiFp * fp + 2);
  const jHat = tpr + tnr - 1;
  return {
    tp: roundTo(tp, 6),
    fn: roundTo(fn, 6),
    tn: roundTo(tn, 6),
    fp: roundTo(fp, 6),
    tpr: roundTo(tpr, 6),
    tnr: roundTo(tnr, 6),
    jHat: roundTo(jHat, 5),
    verdict: jHat >= jMin ? "ALLOW" : "REVOKED",
  };
}

export function computeSlidingStraddleLambda(vBaseUsd, v168hUsd, v24hUsd, safeCeiling = 1.15) {
  const vb = Number(vBaseUsd);
  const v168 = Number(v168hUsd);
  const v24 = Number(v24hUsd);
  if (!(vb > 0) || !(v168 >= 0) || !(v24 >= 0)) {
    throw new RangeError("volumes must be non-negative with vBaseUsd > 0");
  }
  const vEffUsd = Math.max(v168, 2 * v24 - vb);
  const lambdaExtrap = vEffUsd / vb;
  const pExtrap = Math.max(0, lambdaExtrap - safeCeiling) ** 2;
  return {
    vEffUsd: roundTo(vEffUsd, 6),
    lambdaExtrap: roundTo(lambdaExtrap, 6),
    pExtrap: roundTo(pExtrap, 4),
  };
}

export function computeConcaveAvSbcc(floorPct, vCleanUsd, options = {}) {
  const baseUsd = options.baseUsd ?? 25.0;
  const slope = options.slope ?? 1.85;
  const tailKappa = options.tailKappa ?? 0.35;
  const vKneeUsd = options.vKneeUsd ?? 5000.0;
  const f = Number(floorPct);
  const v = Number(vCleanUsd);
  if (!(f >= 0 && f <= 100) || !(v >= 0)) {
    throw new RangeError("floorPct must be in [0, 100] and vCleanUsd >= 0");
  }
  const f0Pct = 100.0 / slope;
  const mF = f <= f0Pct
    ? (slope * f) / 100.0
    : 1.0 + tailKappa * Math.log(1.0 + ((slope * (f - f0Pct)) / 100.0) / tailKappa);
  const vDampedUsd = v <= vKneeUsd ? v : vKneeUsd * (1.0 + Math.log(v / vKneeUsd));
  const linearCapUsd = baseUsd + (slope * (f / 100.0)) * v;
  const concaveCapUsd = baseUsd + mF * vDampedUsd;
  return {
    f0Pct: roundTo(f0Pct, 6),
    mF: roundTo(mF, 6),
    vDampedUsd: roundTo(vDampedUsd, 4),
    linearCapUsd: roundTo(linearCapUsd, 2),
    concaveCapUsd: roundTo(concaveCapUsd, 2),
  };
}

export function ingestEpochSmtNInfo(manifest, subject, extraExcluded = []) {
  if (typeof subject !== "string" || (!subject.startsWith("0x") && !subject.startsWith("0X"))) {
    return { ok: false, n_info: 0, reason: "bad_subject" };
  }
  const norm = subject.toLowerCase();
  const excluded = new Set(WAVE2_HARD_EXCLUDED);
  for (const a of extraExcluded || []) excluded.add(String(a).toLowerCase());
  for (const e of manifest?.sovereign_trinity_exclusions || []) {
    if (e?.address) excluded.add(String(e.address).toLowerCase());
  }
  if (excluded.has(norm)) return { ok: true, n_info: 0, excluded: true };
  const row = (manifest?.stewards || []).find(
    (r) => String(r?.nullifier_commitment || "").toLowerCase() === norm,
  );
  if (!row) return { ok: false, n_info: 0, reason: "not_found" };
  try {
    const smt = manifest.smt;
    const depth = Number(smt.depth);
    const nTag = Buffer.from(String(smt.node_tag), "utf8");
    const lTag = Buffer.from(String(smt.leaf_tag), "utf8");
    const rawN = Buffer.from(String(row.nullifier_commitment).slice(2), "hex");
    const epochBig = BigInt(row.epoch_id);
    const pools = [BigInt(row.pool1_wei), BigInt(row.pool2_wei), BigInt(row.pool3_wei)];
    const u128Max = 1n << 128n;
    const u64Max = 1n << 64n;
    if (
      depth !== 256 ||
      rawN.length !== 32 ||
      epochBig < 0n ||
      epochBig >= u64Max ||
      pools.some((p) => p < 0n || p >= u128Max)
    ) {
      return { ok: false, n_info: 0, reason: "bounds" };
    }
    const sha256Buf = (buf) => createHash("sha256").update(buf).digest();
    const empty = [Buffer.alloc(32, 0)];
    for (let i = 0; i < depth; i++) {
      empty.push(sha256Buf(Buffer.concat([nTag, empty[i], empty[i]])));
    }
    const epochBuf = Buffer.alloc(8);
    epochBuf.writeBigUInt64BE(epochBig);
    const poolBufs = pools.map((v) => {
      const b = Buffer.alloc(16);
      b.writeBigUInt64BE(v >> 64n, 0);
      b.writeBigUInt64BE(v & ((1n << 64n) - 1n), 8);
      return b;
    });
    const leaf = sha256Buf(Buffer.concat([lTag, epochBuf, rawN, ...poolBufs]));
    const sibs = new Map();
    for (const s of row.siblings || []) {
      const lv = Number(s.level);
      const h = Buffer.from(String(s.hash).slice(2), "hex");
      if (!Number.isInteger(lv) || lv < 0 || lv >= depth || h.length !== 32 || sibs.has(lv)) {
        return { ok: false, n_info: 0, reason: "leaf_or_sib" };
      }
      sibs.set(lv, h);
    }
    if (`0x${leaf.toString("hex")}` !== String(row.leaf).toLowerCase()) {
      return { ok: false, n_info: 0, reason: "leaf_or_sib" };
    }
    let run = leaf;
    const k = BigInt(`0x${rawN.toString("hex")}`);
    for (let lv = 0; lv < depth; lv++) {
      const sib = sibs.get(lv) || empty[lv];
      const bit = (k >> BigInt(lv)) & 1n;
      run = sha256Buf(Buffer.concat([nTag, bit === 1n ? sib : run, bit === 1n ? run : sib]));
    }
    const ok = `0x${run.toString("hex")}` === String(smt.epoch_root).toLowerCase();
    return { ok, n_info: ok ? Number(row.n_info) : 0, excluded: false };
  } catch {
    return { ok: false, n_info: 0, reason: "invalid_proof" };
  }
}

export const ERC8183_SUPPORTED_CHAIN_IDS = Object.freeze([480, 8453]);

export const ERC8183_EVALUATION_TYPES = Object.freeze({
  Erc8183JobEvaluation: [
    { name: "jobId", type: "bytes32" },
    { name: "clientWallet", type: "address" },
    { name: "providerWallet", type: "address" },
    { name: "evaluatorWallet", type: "address" },
    { name: "approved", type: "bool" },
    { name: "vetoCodeHash", type: "bytes32" },
    { name: "taskNonce", type: "bytes32" },
    { name: "bilateralMarginMicros", type: "uint256" },
  ],
});

function toBytes32HexLocal(val) {
  const s = String(val || "").trim();
  if (/^0x[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  return "0x" + createHash("sha256").update(s, "utf8").digest("hex");
}

export function computeErc8183AttestationHash({
  jobId,
  chainId = 480,
  clientWallet,
  providerWallet,
  evaluatorWallet,
  approved,
  vetoCode = "NONE",
  taskNonce,
  bilateralMarginMicros = "0",
}) {
  const cid = Number(chainId);
  if (!ERC8183_SUPPORTED_CHAIN_IDS.includes(cid)) {
    throw new RangeError("trust_guard: chainId must be 480 (World Chain) or 8453 (Base)");
  }
  const domain = { name: "TandaHBSErc8183Evaluator", version: "1", chainId: cid };
  const message = {
    jobId: toBytes32HexLocal(jobId),
    clientWallet: String(clientWallet || ZERO_SIGNER_ADDRESS).toLowerCase(),
    providerWallet: String(providerWallet || ZERO_SIGNER_ADDRESS).toLowerCase(),
    evaluatorWallet: String(evaluatorWallet || ZERO_SIGNER_ADDRESS).toLowerCase(),
    approved: Boolean(approved),
    vetoCodeHash: toBytes32HexLocal(vetoCode || "NONE"),
    taskNonce: toBytes32HexLocal(taskNonce || "0"),
    bilateralMarginMicros: BigInt(Math.max(0, Math.floor(Number(bilateralMarginMicros) || 0))).toString(),
  };
  const attestationHash = TypedDataEncoder.hash(domain, ERC8183_EVALUATION_TYPES, message);
  return {
    chainId: cid,
    domain,
    primaryType: "Erc8183JobEvaluation",
    message,
    attestationHash,
    settlementAction: message.approved ? "complete(jobId,attestationHash)" : "reject(jobId,reason)",
  };
}

export const X402_V2_HEADERS = Object.freeze({
  PAYMENT_REQUIRED: "PAYMENT-REQUIRED",
  PAYMENT_SIGNATURE: "PAYMENT-SIGNATURE",
  PAYMENT_RESPONSE: "PAYMENT-RESPONSE",
});

export function encodeX402V2Header(payload) {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

export function decodeX402V2PaymentRequired(input) {
  let rawB64 = null;
  if (typeof input === "string") {
    rawB64 = input.trim();
  } else if (input && typeof input === "object") {
    const entries = Object.entries(input).reduce((acc, [k, v]) => {
      acc[String(k).toLowerCase()] = String(v ?? "");
      return acc;
    }, {});
    rawB64 = entries["payment-required"] || null;
    if (!rawB64) {
      if (entries["x-payment"] || entries["x-payment-response"]) {
        return { ok: false, code: "ERR_X402_V1_DEPRECATED", error: "x402 V1 headers are deprecated; use PAYMENT-REQUIRED." };
      }
      return { ok: false, code: "ERR_MISSING_PAYMENT_REQUIRED", error: "Missing PAYMENT-REQUIRED header." };
    }
  } else {
    return { ok: false, code: "ERR_MISSING_PAYMENT_REQUIRED", error: "Missing PAYMENT-REQUIRED input." };
  }
  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(rawB64, "base64").toString("utf8"));
  } catch {
    return { ok: false, code: "ERR_MALFORMED_X402_V2_HEADER", error: "Invalid Base64 JSON." };
  }
  if (!parsed || typeof parsed !== "object" || parsed.x402Version !== 2) {
    return { ok: false, code: "ERR_X402_V1_DEPRECATED", error: "Only x402Version === 2 is supported." };
  }
  if (!Array.isArray(parsed.accepts) || parsed.accepts.length === 0) {
    return { ok: false, code: "ERR_EMPTY_ACCEPTS", error: "No accepts entries." };
  }
  return { ok: true, code: "OK", x402Version: 2, accepts: parsed.accepts };
}




export function createBuyerLruCache({ ttlMs = 60_000, maxEntries = 512 } = {}) {
  const entries = new Map();
  const safeTtl = Math.max(1, Number(ttlMs) || 60_000);
  const safeMax = Math.max(1, Math.floor(Number(maxEntries) || 512));
  return {
    get(key) {
      const k = String(key ?? "");
      if (!entries.has(k)) return undefined;
      const item = entries.get(k);
      if (Date.now() > item.expiresAt) {
        entries.delete(k);
        return undefined;
      }
      entries.delete(k);
      entries.set(k, item);
      return item.value;
    },
    set(key, value) {
      const k = String(key ?? "");
      if (entries.has(k)) entries.delete(k);
      while (entries.size >= safeMax) {
        const oldestKey = entries.keys().next().value;
        entries.delete(oldestKey);
      }
      entries.set(k, { value, expiresAt: Date.now() + safeTtl });
    },
    size() {
      return entries.size;
    },
    clear() {
      entries.clear();
    },
  };
}

// --- Wave DM-5: ZK Claim + CT-SLP TWAP Remediation (V3.4) ---

export const V34_MIN_GRAM_EIGENVALUE = 0.20;

/**
 * Exact closed-form Viete trigonometric 3x3 correlation Gram spectrum.
 * Accepts EITHER (r12, r13, r23) numbers OR a single 3-element array [u0, u1, u2]
 * of lineage vectors (each normalized before dot-product correlation).
 */
export function computeGramSpectrum3x3(a, b, c) {
  const reject = { lambdaMin: 0, lambdaMid: 0, lambdaMax: 0, det: 0, kappa2: Infinity, independent: false };

  let r12, r13, r23;
  if (Array.isArray(a)) {
    // Single 3-element array of lineage vectors [u0, u1, u2]
    if (a.length !== 3) return reject;
    const vecs = a.map((v) => {
      if (!Array.isArray(v) || v.length === 0) return null;
      let n = 0;
      for (const x of v) {
        const nx = Number(x);
        if (!Number.isFinite(nx)) return null;
        n += nx * nx;
      }
      n = Math.sqrt(n);
      if (!Number.isFinite(n) || n === 0) return null;
      return v.map((x) => Number(x) / n);
    });
    if (vecs.some((v) => v === null)) return reject;
    const dot = (u, w) => u.reduce((acc, x, i) => acc + x * w[i], 0);
    r12 = dot(vecs[0], vecs[1]);
    r13 = dot(vecs[0], vecs[2]);
    r23 = dot(vecs[1], vecs[2]);
  } else {
    r12 = Number(a);
    r13 = Number(b);
    r23 = Number(c);
    if (!Number.isFinite(r12) || !Number.isFinite(r13) || !Number.isFinite(r23)) return reject;
  }

  const s2 = r12 * r12 + r13 * r13 + r23 * r23;
  const q = r12 * r13 * r23;

  if (s2 <= 0) {
    return { lambdaMin: 1, lambdaMid: 1, lambdaMax: 1, det: 1, kappa2: 1, independent: true };
  }

  const p = Math.sqrt(s2 / 3);
  const cClamped = Math.max(-1, Math.min(1, q / (p * p * p)));
  const theta = Math.acos(cClamped) / 3;
  const lambdaMax = 1 + 2 * p * Math.cos(theta);
  const lambdaMid = 1 + 2 * p * Math.cos(theta - (2 * Math.PI) / 3);
  const lambdaMin = Math.max(0, 1 + 2 * p * Math.cos(theta + (2 * Math.PI) / 3));
  const det = lambdaMax * lambdaMid * lambdaMin;
  const kappa2 = lambdaMin > 0 ? lambdaMax / lambdaMin : Infinity;
  const independent = lambdaMin >= V34_MIN_GRAM_EIGENVALUE;

  return { lambdaMin, lambdaMid, lambdaMax, det, kappa2, independent };
}

/**
 * Dual-window TWAP quote for ZK claim pricing.
 * pEffUsd = clamp(min(twap24h, twap15m), 0.01, 50.0)
 * wldDueWei = ceil(usdFee * 1e18 / pEffUsd) as string
 */
export function computeDualWindowTwapQuote({ twap24hUsd, twap15mUsd, usdFee = 0.015 }) {
  const rawP = Math.min(twap24hUsd, twap15mUsd);
  const pEffUsd = Math.min(50.0, Math.max(0.01, rawP));

  // BigInt: ceil(usdFee * 1e18 / pEffUsd) without float division loss
  const numerator = BigInt(Math.round(usdFee * 1e18));
  const denominator = BigInt(Math.round(pEffUsd * 1e18));
  // (numerator * 1e18) / denominator gives usdFee/pEffUsd in wei scale; ceil via integer math
  const scaledNum = numerator * BigInt(10 ** 18);
  const quotient = scaledNum / denominator;
  const remainder = scaledNum % denominator;
  const wldDueWei = (remainder > 0n ? quotient + 1n : quotient).toString();

  return {
    pEffUsd,
    usdFee,
    wldDueWei,
    usdcZapBps: 9500,
    wldZapBps: 500,
    usdcToTorch0: 0,
  };
}


// === GTM-2 x402 commercial assets (pure ESM) - Multichain Upgrade ===

export const SUPPORTED_X402_COMMERCIAL_ASSETS = Object.freeze([
  { chainId: 480, symbol: "USDC", asset: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1", address: "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1", decimals: 6, network: "eip155:480", assetAlias: "USDC_WORLD", tier: 1, usdcToTorch0: 0 },
  { chainId: 480, symbol: "WLD", asset: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003", address: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003", decimals: 18, network: "eip155:480", assetAlias: "WLD_WORLD", tier: 1, usdcToTorch0: 0, ogTorch0Bps: 500, nodeBps: 9500 },
  { chainId: 8453, symbol: "USDC", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, network: "eip155:8453", assetAlias: "USDC_BASE", tier: 1, usdcToTorch0: 0 },
  { chainId: 1, symbol: "USDC", asset: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6, network: "eip155:1", assetAlias: "USDC_MAINNET", tier: 2, usdcToTorch0: 0 },
  { chainId: 137, symbol: "USDC", asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6, network: "eip155:137", assetAlias: "USDC_POLYGON", tier: 2, usdcToTorch0: 0 },
  { chainId: 42161, symbol: "USDC", asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6, network: "eip155:42161", assetAlias: "USDC_ARBITRUM", tier: 3, usdcToTorch0: 0 },
  { chainId: 10, symbol: "USDC", asset: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6, network: "eip155:10", assetAlias: "USDC_OPTIMISM", tier: 3, usdcToTorch0: 0 }
]);

export const FORBIDDEN_BRIDGED_USDC_IOUS = Object.freeze([
  { chainId: 8453, symbol: "USDbC", address: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA" },
  { chainId: 137, symbol: "USDC.e", address: "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174" },
  { chainId: 42161, symbol: "USDC.e", address: "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8" },
  { chainId: 10, symbol: "USDC.e", address: "0x7F5c764cBc14f9669B88837ca1490cCa17c31607" }
]);

export function validateX402CommercialAsset(networkOrChainId, addr) {
  const chainId = typeof networkOrChainId === "string" 
    ? parseInt(networkOrChainId.replace(/^eip155:/, ""), 10)
    : Number(networkOrChainId);
  
  const addrLower = String(addr || "").toLowerCase();
  
  for (const iou of FORBIDDEN_BRIDGED_USDC_IOUS) {
    if (iou.chainId === chainId && iou.address.toLowerCase() === addrLower) {
      return { valid: false, reasonCode: "ERR_BRIDGED_IOU_USDC_FORBIDDEN", reason: "Bridged USDC IOU on chain " + chainId + " is forbidden" };
    }
  }
  
  const asset = SUPPORTED_X402_COMMERCIAL_ASSETS.find(
    a => a.chainId === chainId && a.address.toLowerCase() === addrLower
  );
  
  if (!asset) {
    return { valid: false, reasonCode: "ERR_UNSUPPORTED_X402_ASSET", reason: "Asset " + addr + " on chain " + chainId + " not supported" };
  }
  
  return { valid: true, asset };
}

export const X402_COMMERCIAL_TIERS_MICRO_USDC = Object.freeze({
  SUB_LEASE: 3000,
  TRIAD: 15000,
  MICRO_POSTAGE: 3000,
  PACK_1K: 2700000,
  PACK_10K: 24000000
});

export function buildDualChainX402Quote(tier = "SUB_LEASE", opts = {}) {
  const microUsdc = X402_COMMERCIAL_TIERS_MICRO_USDC[tier] || X402_COMMERCIAL_TIERS_MICRO_USDC.SUB_LEASE;
  
  // Gresham guard: parse explicit TWAP prices when provided (not undefined).
  // When any price opt is passed, validate bounds and divergence; omit WLD on failure.
  let wldOmittedReason = null;
  let priceMicroUsdc;
  
  const hasExplicitPrice = opts.wldPriceMicroUsdc !== undefined || opts.twapMicros !== undefined || 
                           opts.twap15mMicros !== undefined || opts.twap24hMicros !== undefined;
  
  if (hasExplicitPrice) {
    // Parse price15m from twap15mMicros or fallback to wldPriceMicroUsdc/twapMicros
    let price15m;
    if (opts.twap15mMicros !== undefined) {
      price15m = BigInt(opts.twap15mMicros);
    } else if (opts.wldPriceMicroUsdc !== undefined) {
      price15m = BigInt(opts.wldPriceMicroUsdc);
    } else if (opts.twapMicros !== undefined) {
      price15m = BigInt(opts.twapMicros);
    } else {
      price15m = 1500000n; // default $1.50
    }
    
    // Parse price24h from twap24hMicros or default to price15m
    let price24h;
    if (opts.twap24hMicros !== undefined) {
      price24h = BigInt(opts.twap24hMicros);
    } else {
      price24h = price15m;
    }
    
    // Bounds check: [10000, 50000000] micros ($0.01 to $50.00)
    if (price15m < 10000n || price15m > 50000000n) {
      wldOmittedReason = "ERR_WLD_TWAP_OUT_OF_BOUNDS";
      priceMicroUsdc = 1500000n; // fallback for USDC entries
    } else {
      // Divergence check: |price15m - price24h| * 4 > price15m
      const diff = price15m > price24h ? price15m - price24h : price24h - price15m;
      if (diff * 4n > price15m) {
        wldOmittedReason = "ERR_WLD_TWAP_DIVERGENCE";
        priceMicroUsdc = 1500000n; // fallback for USDC entries
      } else {
        priceMicroUsdc = price15m;
      }
    }
  } else {
    // No explicit price: use default $1.50 with WLD included
    priceMicroUsdc = BigInt(opts.wldPriceMicroUsdc || opts.twapMicros || "1500000");
  }
  
  let twapMicros = priceMicroUsdc;
  if (twapMicros < 10000n) twapMicros = 10000n;
  if (twapMicros > 50000000n) twapMicros = 50000000n;
  
  const wldWeiCeiling = (BigInt(microUsdc) * 10n**18n + twapMicros - 1n) / twapMicros;
  
  const targetTier = opts.chainTier || 1;
  let filteredAssets = SUPPORTED_X402_COMMERCIAL_ASSETS.filter(a => a.tier <= targetTier);
  
  // Omit WLD entries when Gresham guard triggered
  if (wldOmittedReason) {
    filteredAssets = filteredAssets.filter(a => a.symbol !== "WLD");
  }
  
  const accepts = filteredAssets.map(item => {
    const amtStr = item.symbol === "WLD" ? wldWeiCeiling.toString() : String(microUsdc);
    
    // Per-asset payTo: covenantChain480Wld for chain-480 WLD when valid
    let payTo = opts.payTo || EPOCH1_ATTESTER_ADDRESS;
    if (opts.covenantChain480Wld && /^0x[a-fA-F0-9]{40}$/.test(opts.covenantChain480Wld)) {
      if (item.network === "eip155:480" && item.symbol === "WLD") {
        payTo = opts.covenantChain480Wld;
      }
    }
    
    return {
      scheme: "exact",
      network: item.network,
      asset: item.asset || item.address,
      payTo,
      amount: amtStr,
      maxPaymentAmount: amtStr,
      maxTimeoutSeconds: 300,
      decimals: item.decimals,
      extra: {
        asset_symbol: item.symbol,
        usdc_to_torch0: 0,
        tandahbs: {
          verifier_mcp_url: VERIFIER_MCP_URL,
          usd_micros_equivalent: String(microUsdc),
          session_channel: {
            scheme: "CTSLP_300S_SESSION_LEASE",
            window_seconds: 300,
            orthogonality: "d(PoT)/d(Spend)==0 && d(PoC)/d(Spend)==0"
          }
        }
      }
    };
  });
  
  const result = {
    x402Version: 2,
    resource: "tandahbs://x402/" + tier,
    accepts,
    extra: {
      tandahbs: {
        session_channel: {
          scheme: "CTSLP_300S_SESSION_LEASE",
          window_seconds: 300,
          orthogonality: "d(PoT)/d(Spend)==0 && d(PoC)/d(Spend)==0"
        }
      }
    }
  };
  
  // Expose wld_omitted_reason only when WLD was omitted
  if (wldOmittedReason) {
    result.extra.tandahbs.wld_omitted_reason = wldOmittedReason;
  }
  
  return result;
}

export const buildMultichainX402Quote = buildDualChainX402Quote;

export function verifyCovenantSeal({ epochCovenantHonored, grossWldWei, torch0WldWei } = {}) {
  const parseAmount = (value) => {
    if (typeof value === "bigint") return value;
    if (value === null || value === undefined || value === "") return 0n;
    try {
      return BigInt(value);
    } catch {
      return 0n;
    }
  };
  const gross = parseAmount(grossWldWei);
  const torch0 = parseAmount(torch0WldWei);
  if (epochCovenantHonored === false || (gross > 0n && torch0 * 10000n < gross * 500n)) {
    const minRequired = (gross * 500n + 9999n) / 10000n;
    return { ok: false, code: "ERR_COVENANT_SEAL_BROKEN", min_required_torch0_wld_wei: String(minRequired) };
  }
  return { ok: true, code: "COVENANT_SEAL_OK", torch0_bps: gross > 0n ? Number((torch0 * 10000n) / gross) : 500 };
}

export function computeRcclSolvencyCeilingUsd({ historical30dTwapUsd, ratioCap = 0.8 } = {}) {
  const rawTwap = Number(historical30dTwapUsd);
  const twap = Number.isFinite(rawTwap) && rawTwap > 0 ? rawTwap : 0;
  const rawCap = Number(ratioCap);
  const cap = Math.max(0, Math.min(0.8, Number.isFinite(rawCap) ? rawCap : 0.8));
  return {
    ceiling_usd: Number((twap * cap).toFixed(2)),
    ratio_cap: cap,
    mark_to_market_extrapolation: false,
    orthogonality: "d(PoT)/d(Spend)==0",
  };
}

export function computeWorkingCapitalMarginRatio(floorBp) {
  const f = Number.isFinite(Number(floorBp)) ? Math.max(0, Math.min(10000, Number(floorBp))) : 0;
  const ratio = f <= 1200 ? 1.0 : Number(Math.max(0, 1 - Math.pow((f - 1200) / 8800, 1.6)).toFixed(4));
  return ratio;
}

export function buildX402V2ResourceQuote(opts = {}) {
  const o = opts && typeof opts === "object" ? opts : {};
  const amountMicros = Number.isFinite(Number(o.amount_micros)) && Number(o.amount_micros) > 0
    ? Number(o.amount_micros)
    : 10000;
  const amtStr = String(amountMicros);
  const accepts = [];
  for (const chainId of [8453, 137, 480]) {
    const entry = SUPPORTED_X402_COMMERCIAL_ASSETS.find((a) => a.chainId === chainId && a.symbol === "USDC");
    if (!entry) continue;
    accepts.push({
      scheme: "exact",
      network: entry.network,
      asset: entry.asset,
      payTo: EPOCH1_ATTESTER_ADDRESS,
      amount: amtStr,
      maxPaymentAmount: amtStr,
      maxTimeoutSeconds: 300,
      decimals: entry.decimals,
      extra: {
        name: "USD Coin",
        version: "2",
        asset_symbol: "USDC",
        usdc_to_torch0: 0,
        tandahbs: {
          verifier_mcp_url: VERIFIER_MCP_URL,
          usd_micros_equivalent: amtStr
        }
      }
    });
  }
  const wldEntry = SUPPORTED_X402_COMMERCIAL_ASSETS.find((a) => a.chainId === 480 && a.symbol === "WLD");
  const hasPriceOpt = o.twap15mMicros !== undefined || o.wldPriceMicroUsdc !== undefined
    || o.twapMicros !== undefined || o.twap24hMicros !== undefined;
  let wldOmittedReason = null;
  let price15m = 1500000n;
  if (hasPriceOpt) {
    const p15 = o.twap15mMicros !== undefined ? BigInt(o.twap15mMicros)
      : (o.wldPriceMicroUsdc !== undefined ? BigInt(o.wldPriceMicroUsdc)
        : (o.twapMicros !== undefined ? BigInt(o.twapMicros) : 0n));
    const p24 = o.twap24hMicros !== undefined ? BigInt(o.twap24hMicros) : p15;
    if (p15 < 10000n || p15 > 50000000n) {
      wldOmittedReason = "ERR_WLD_TWAP_OUT_OF_BOUNDS";
    } else {
      const diff = p15 > p24 ? p15 - p24 : p24 - p15;
      if (diff * 4n > p15) {
        wldOmittedReason = "ERR_WLD_TWAP_DIVERGENCE";
      } else {
        price15m = p15;
      }
    }
  }
  if (wldEntry && wldOmittedReason === null) {
    const twapMicros = price15m;
    const wldWei = (BigInt(amountMicros) * 10n ** 18n + twapMicros - 1n) / twapMicros;
    accepts.push({
      scheme: "exact",
      network: wldEntry.network,
      asset: wldEntry.asset,
      payTo: EPOCH1_ATTESTER_ADDRESS,
      amount: wldWei.toString(),
      maxPaymentAmount: wldWei.toString(),
      maxTimeoutSeconds: 300,
      decimals: wldEntry.decimals,
      extra: {
        asset_symbol: "WLD",
        usdc_to_torch0: 0,
        covenant_split_bps: { node: wldEntry.nodeBps, og_torch0: wldEntry.ogTorch0Bps },
        tandahbs: {
          verifier_mcp_url: VERIFIER_MCP_URL,
          usd_micros_equivalent: amtStr
        }
      }
    });
  }
  return {
    x402Version: 2,
    resource: "tandahbs://x402/micro_1c",
    accepts,
    extra: {
      tandahbs: {
        usd_micros_equivalent: amtStr,
        chains: [8453, 137, 480],
        ...(wldOmittedReason !== null ? { wld_omitted_reason: wldOmittedReason } : {}),
        session_channel: {
          scheme: "CTSLP_300S_SESSION_LEASE",
          window_seconds: 300,
          orthogonality: "d(PoT)/d(Spend)==0 && d(PoC)/d(Spend)==0"
        }
      }
    }
  };
}

/**
 * Build an x402 v2 Bazaar trust-check challenge for https://fluxnimbusai.com/api/x402/trust-check.
 * Returns accepts array with Base 8453 USDC, World 480 USDC, and World 480 WLD (9500/500 bps covenant split).
 */
export function buildX402BazaarTrustCheckChallenge() {
  const usdcBase = SUPPORTED_X402_COMMERCIAL_ASSETS.find((a) => a.chainId === 8453 && a.symbol === "USDC");
  const usdcWorld = SUPPORTED_X402_COMMERCIAL_ASSETS.find((a) => a.chainId === 480 && a.symbol === "USDC");
  const wldWorld = SUPPORTED_X402_COMMERCIAL_ASSETS.find((a) => a.chainId === 480 && a.symbol === "WLD");
  const accepts = [];
  if (usdcBase) {
    accepts.push({
      scheme: "exact",
      network: usdcBase.network,
      asset: usdcBase.asset,
      payTo: EPOCH1_ATTESTER_ADDRESS,
      amount: "10000",
      maxPaymentAmount: "10000",
      maxTimeoutSeconds: 300,
      decimals: usdcBase.decimals,
      extra: {
        name: "USD Coin",
        version: "2",
        asset_symbol: "USDC",
        usdc_to_torch0: 0,
      },
      resource: "https://fluxnimbusai.com/api/x402/trust-check",
      mimeType: "application/json",
      description: "Non-FCRA commercial M2M counterparty and protocol settlement-risk evaluation across 6 EVM chains ($0.01 USDC on Base 8453).",
      extensions: {
        bazaar: {
          info: {
            discoverable: true,
            input: {
              type: "http",
              method: "GET",
              queryParams: { wallet: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045" },
            },
            output: {
              type: "json",
              example: {
                schema: "tandahbs-x402-trust-check/v1",
                ok: true,
                decision: "CLAMP_ESCROW",
                band: "B1",
                score_100: 50,
                verified_floor_bp: 5000,
                effective_cap_usdc: 10,
                quarantined: false,
                facilitator_used: "payai_v2",
                non_fcra_m2m_only: true,
              },
            },
          },
        },
      },
    });
  }
  if (usdcWorld) {
    accepts.push({
      scheme: "exact",
      network: usdcWorld.network,
      asset: usdcWorld.asset,
      payTo: EPOCH1_ATTESTER_ADDRESS,
      amount: "10000",
      maxPaymentAmount: "10000",
      maxTimeoutSeconds: 300,
      decimals: usdcWorld.decimals,
      extra: {
        name: "USD Coin",
        version: "2",
        asset_symbol: "USDC",
        usdc_to_torch0: 0,
      },
    });
  }
  if (wldWorld) {
    const twapMicros = 1500000n;
    const wldWei = (10000n * 10n ** 18n + twapMicros - 1n) / twapMicros;
    accepts.push({
      scheme: "exact",
      network: wldWorld.network,
      asset: wldWorld.asset,
      payTo: EPOCH1_ATTESTER_ADDRESS,
      amount: wldWei.toString(),
      maxPaymentAmount: wldWei.toString(),
      maxTimeoutSeconds: 300,
      decimals: wldWorld.decimals,
      extra: {
        asset_symbol: "WLD",
        usdc_to_torch0: 0,
        covenant_split_bps: { node: wldWorld.nodeBps, og_torch0: wldWorld.ogTorch0Bps },
      },
    });
  }
  return {
    x402Version: 2,
    type: "http",
    resource: {
      url: "https://fluxnimbusai.com/api/x402/trust-check",
      description: "Non-FCRA commercial M2M counterparty and protocol settlement-risk evaluation across 6 EVM chains ($0.01 USDC on Base 8453).",
      mimeType: "application/json",
    },
    accepts,
    extensions: {
      bazaar: {
        info: {
          input: {
            type: "http",
            method: "GET",
            queryParams: { wallet: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045" },
          },
          output: {
            type: "json",
            example: {
              schema: "tandahbs-x402-trust-check/v1",
              ok: true,
              decision: "ALLOW",
              band: "B1",
              non_fcra_m2m_only: true,
            },
          },
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          required: ["input"],
          properties: {
            input: {
              type: "object",
              required: ["type", "method"],
              properties: {
                type: { const: "http" },
                method: { enum: ["GET", "POST"] },
                queryParams: {
                  type: "object",
                  properties: { wallet: { type: "string" } },
                },
              },
            },
            output: {
              type: "object",
              required: ["type"],
              properties: {
                type: { type: "string" },
                example: { type: "object" },
              },
            },
          },
        },
      },
    },
  };
}

export function erc8004VerifyAgent(params = {}, guardOpts = {}) {
  const p = params && typeof params === "object" ? params : {};
  const go = guardOpts && typeof guardOpts === "object" ? guardOpts : {};
  const passport = p.welcome_passport && typeof p.welcome_passport === "object" ? p.welcome_passport : p.attestation && typeof p.attestation === "object" ? p.attestation : p.passport && typeof p.passport === "object" ? p.passport : p;
  const issuers = Array.isArray(go.issuers) && go.issuers.length > 0
    ? go.issuers
    : PRODUCTION_ACTIVE_ISSUERS;
  const guard = createTrustGuard({
    chainId: go.chainId !== undefined ? go.chainId : 480,
    verifyingContract: go.verifyingContract || DEFAULT_VERIFYING_CONTRACT,
    issuers
  });
  const message = passport.message !== undefined ? passport.message : p.message;
  const signature = passport.signature !== undefined ? passport.signature : p.signature;
  if (message === undefined || signature === undefined) {
    return {
      schema: "erc8004-validation-judgment/v1",
      ok: false,
      code: "ERR_MISSING_PASSPORT_FIELDS",
      reason: "welcome_passport.message and welcome_passport.signature are required",
      erc8004_agent_exists: Boolean(p.erc8004_agent_id || p.agentId || passport.agentId || p.erc8004_agent_exists),
      safe_to_pay: false,
      world_chain_480_upgrade_available: false,
      challenge_header: buildTandaHbsChallengeHeader({ reasonCode: "ERR_MISSING_PASSPORT_FIELDS" })
    };
  }
  try {
    const decision = guard.verify(message, signature, { caller: p.caller });
    const code = decision.reasonCode || decision.code || decision.decision;
    return {
      schema: "erc8004-validation-judgment/v1",
      ok: decision.decision === DECISION.ALLOW,
      code,
      httpStatus: decision.httpStatus,
      decision,
      erc8004_agent_exists: Boolean(p.erc8004_agent_id || p.agentId || passport.agentId || p.erc8004_agent_exists),
      safe_to_pay: decision.decision === DECISION.ALLOW,
      world_chain_480_upgrade_available: Number(decision.chainId !== undefined ? decision.chainId : 480) !== 480,
      challenge_header: buildTandaHbsChallengeHeader({ reasonCode: code })
    };
  } catch (e) {
    return {
      schema: "erc8004-validation-judgment/v1",
      ok: false,
      code: "ERR_VERIFY_LOCAL",
      reason: String((e && e.message) || e),
      erc8004_agent_exists: Boolean(p.erc8004_agent_id || p.agentId || passport.agentId || p.erc8004_agent_exists),
      safe_to_pay: false,
      world_chain_480_upgrade_available: false,
      challenge_header: buildTandaHbsChallengeHeader({ reasonCode: "ERR_VERIFY_LOCAL" })
    };
  }
}

export function erc8183EvaluateEscrowTriad(params = {}) {
  const res = evaluateErc8183Triad(params);
  return { ...res, safe_to_settle: Boolean(res.approved), missing_judgment_layer: "TandaHBS-3Seat-Evaluator" };
}


export function verifyCrossChainPohLineage(params = {}) {
  const p = params && typeof params === 'object' ? params : {};
  
  // Reject legacy USDbC
  if (String(p.asset).toLowerCase() === '0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA'.toLowerCase()) {
    return {
      ok: false,
      veto_code: 'ERR_LEGACY_USDBC_REJECTED',
      anchored: false,
      band: 'B1',
      verifiedFloorBp: 0,
      capUsdc: 0,
      leaseSliceUsdcMicros: '0',
      source_chain: 480,
      target_chain: 8453,
      bridge_law: 'ACROSS_ERC7683_CIRCLE_CCTP_NO_SUPERCHAIN_ERC20',
      usdcToTorch0: 0
    };
  }
  
  let sigOk = false;
  let agentBookVerified = Boolean(p.agentBookVerified === true);
  let serverFloor = Number.isFinite(Number(p.verifiedOnchainFloorBp)) ? Math.round(Number(p.verifiedOnchainFloorBp)) : 0;
  
  // Verify optional cryptographic World 480 PoH link (CSO hardened R42 Wake 2A-2a)
  const baseSigner = p.baseSigner || p.targetSigner || p.wallet;
  if (p.pohLinkSignature && p.pohSigner && baseSigner) {
    try {
      const canonicalMsg = 'TandaHBS:PoHLink:v1:480:' + String(p.pohSigner).toLowerCase() + ':8453:' + String(baseSigner).toLowerCase();
      const msg = p.pohLinkMessage || canonicalMsg;
      // HIGH #1: caller supplied message must contain every canonical binding token.
      const canonicalOk = ['TandaHBS:PoHLink:v1', String(p.pohSigner).toLowerCase(), String(baseSigner).toLowerCase(), '480', '8453']
        .every((token) => String(msg).includes(token));
      if (!canonicalOk) {
        sigOk = false;
      } else {
        const recovered = verifyMessage(msg, p.pohLinkSignature);
        sigOk = recovered.toLowerCase() === String(p.pohSigner).toLowerCase();
      }
    } catch {
      sigOk = false;
    }
  }
  
  // HIGH #2: server verified AgentBook PoH is required to escalate above B1.
  const serverPohVerified = Boolean(agentBookVerified) && Boolean(p.agentBookHumanId);
  let anchored;
  if (p.pohLinkSignature) {
    anchored = Boolean(sigOk) && serverPohVerified;
  } else {
    anchored = serverPohVerified;
  }
  
  let verifiedFloorBp, band, capUsdc, leaseSliceUsdcMicros;
  
  if (!anchored) {
    verifiedFloorBp = Math.max(0, Math.min(5999, serverFloor || 4500));
    band = 'B1';
    capUsdc = 10;
    leaseSliceUsdcMicros = '10000000';
  } else {
    // MEDIUM: untrusted caller pohFloorBp override removed; floor derives strictly from serverFloor.
    verifiedFloorBp = Math.max(0, Math.min(10000, serverFloor || 6000));
    
    if (verifiedFloorBp >= 9000) {
      band = 'B5';
      capUsdc = 1000;
      leaseSliceUsdcMicros = '1000000000';
    } else if (verifiedFloorBp >= 7500) {
      band = 'B4';
      capUsdc = 250;
      leaseSliceUsdcMicros = '250000000';
    } else if (verifiedFloorBp >= 6000) {
      band = 'B3';
      capUsdc = 50;
      leaseSliceUsdcMicros = '50000000';
    } else {
      band = 'B1';
      capUsdc = 10;
      leaseSliceUsdcMicros = '10000000';
    }
  }
  
  return {
    ok: true,
    schema: 'tandahbs-crosschain-poh-lineage/v1',
    anchored,
    sig_verified: sigOk,
    source_chain: 480,
    target_chain: 8453,
    bridge_law: 'ACROSS_ERC7683_CIRCLE_CCTP_NO_SUPERCHAIN_ERC20',
    verifiedFloorBp,
    band,
    capUsdc,
    leaseSliceUsdcMicros,
    usdcToTorch0: 0,
    pii_bytes: 0
  };
}

export function createTandaHbsAgentKitActionProvider(opts = {}) {
  const version = '3.6.7';
  const name = 'tandahbs-trust-guard';
  const usdcToTorch0 = 0;
  const nativeBaseUsdc = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  const nativeWorldUsdc = '0x79A02482A880bCE3F13e09Da970dC34db4CD24d1';
  const rejectedAssets = ['0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA'];
  
  function validateAsset(asset) {
    const assetLc = String(asset).toLowerCase();
    const rejectedLc = rejectedAssets.map(a => a.toLowerCase());
    if (rejectedLc.includes(assetLc)) {
      return { ok: false, error_code: 'ERR_LEGACY_USDBC_REJECTED', usdcToTorch0: 0 };
    }
    if (assetLc === nativeBaseUsdc.toLowerCase() || assetLc === nativeWorldUsdc.toLowerCase() || assetLc === '0x2cfc85d8e48f8eab294be644d9e25c3030863003') {
      return { ok: true, usdcToTorch0: 0 };
    }
    return { ok: false, error_code: 'ERR_UNSUPPORTED_ASSET', usdcToTorch0: 0 };
  }
  
  function supportsNetwork(network) {
    const n = String(network).replace(/^eip155:/, '');
    return n === '8453' || n === '480';
  }
  
  function getActions() {
    return [
      {
        id: 'trust-check',
        invoke: async (params) => {
          // tandahbs_check_wallet is handled by api/mcp.js; this action is a placeholder for AgentKit integration
          return { ok: false, error_code: 'ERR_USE_MCP_ENDPOINT', message: 'Use tandahbs_check_wallet via MCP endpoint', usdcToTorch0: 0 };
        }
      },
      {
        id: 'escrow-triad',
        invoke: async (params) => {
          const assetRes = validateAsset(params.asset);
          if (!assetRes.ok) return assetRes;
          const res = erc8183EvaluateEscrowTriad(params);
          return { ...res, usdcToTorch0: 0 };
        }
      },
      {
        id: 'x402-quote',
        invoke: async (params) => {
          const assetRes = validateAsset(params.asset);
          if (!assetRes.ok) return assetRes;
          const res = buildX402V2ResourceQuote(params);
          return { ...res, usdcToTorch0: 0 };
        }
      },
      {
        id: 'cross-chain-poh-lineage',
        invoke: async (params) => {
          const assetRes = validateAsset(params.asset);
          if (!assetRes.ok) return assetRes;
          const res = verifyCrossChainPohLineage(params);
          return { ...res, usdcToTorch0: 0 };
        }
      }
    ];
  }
  
  return {
    version,
    name,
    usdcToTorch0,
    nativeBaseUsdc,
    nativeWorldUsdc,
    rejectedAssets,
    validateAsset,
    supportsNetwork,
    getActions
  };
}

export const tandahbsActionProvider = createTandaHbsAgentKitActionProvider;
