import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { TypedDataEncoder, verifyTypedData } from "ethers";
import {
  applyAllowlistedCors,
  extractIpKey,
  hasValidInternalApiKey,
  inspectWalletBehavior,
  isCanaryHba,
} from "./wallet-behavior.js";
import {
  applyGradientMasking,
  createShieldBlockError,
  evaluateExtractionShield,
} from "../lib/cso_hbs_shield.js";
import {
  BURNED_ATTESTER_PREFIX,
  EPOCH1_ATTESTER_ADDRESS,
  FORBIDDEN_SIGNERS,
  PRODUCTION_ACTIVE_ISSUERS,
  TANDAHBS_ISSUER_KEYS_DOC,
  createTrustGuard,
} from "../lib/trust_guard.js";

const ADDRESS_RE = /^0x[a-f0-9]{40}$/;
const HEX64_RE = /^[a-f0-9]{64}$/;
const BAND_IDS = new Set(["B1", "B2", "B3", "B4", "B5"]);
const MAX_CIRCLE_SEATS = 8;
const MIN_CIRCLE_SEATS = 2;

export const ATTESTATION_CHAIN_BITS = [
  [1, 480, "World Chain"],
  [2, 1, "Ethereum"],
  [4, 8453, "Base"],
  [8, 42161, "Arbitrum One"],
  [16, 10, "OP Mainnet"],
  [32, 137, "Polygon PoS"],
];

export const ATTESTATION_CAUTION_BITS = [
  [1, "quarantined_dust_contract"],
  [2, "eip7702_delegation_caution"],
  [4, "swept_burner_posture"],
  [8, "extreme_automation_velocity"],
  [16, "public_sink_low_poh_usage"],
  [32, "unfunded_draft_abandonment"],
  [64, "single_peer_loop_pattern"],
  [128, "wts_sanctions_exploit_veto"],
];

export function canonicalizeJson(value) {
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalizeJson(v))).join(",")}]`;
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalizeJson(value[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(value);
}

function constantTimeHexEqual(aHex, bHex) {
  const a = String(aHex || "").trim().toLowerCase();
  const b = String(bHex || "").trim().toLowerCase();
  if (!HEX64_RE.test(a) || !HEX64_RE.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

function decodeChainBits(mask) {
  const safeMask = Number.isInteger(mask) && mask >= 0 ? mask : 0;
  return ATTESTATION_CHAIN_BITS.filter(([bit]) => (safeMask & bit) !== 0).map(
    ([, chain_id, name]) => ({ chain_id, name }),
  );
}

function decodeCautionBits(bitmap) {
  const safeMap = Number.isInteger(bitmap) && bitmap >= 0 ? bitmap : 0;
  return ATTESTATION_CAUTION_BITS.filter(([bit]) => (safeMap & bit) !== 0).map(
    ([, id]) => id,
  );
}

const V1_HARD_EIP712_TYPES = {
  TrustAttestationV1Hard: [
    { name: "subject", type: "address" },
    { name: "chainMask", type: "uint256" },
    { name: "headBlockRoot", type: "bytes32" },
    { name: "score100", type: "uint8" },
    { name: "confidenceBp", type: "uint16" },
    { name: "bandId", type: "string" },
    { name: "cautionBitmap", type: "uint32" },
    { name: "issuedAt", type: "uint64" },
    { name: "expiresAt", type: "uint64" },
    { name: "actuationNonce", type: "bytes32" },
    { name: "worldChainHeadBlock", type: "uint64" },
    { name: "maxReorgDepthBlocks", type: "uint16" },
    { name: "attesterEpoch", type: "uint32" },
  ],
};

const TIER_A_TORCH_SET = new Set([
  String(TANDAHBS_ISSUER_KEYS_DOC.activeIssuer || "").toLowerCase(),
  String(TANDAHBS_ISSUER_KEYS_DOC.standbyIssuer || "").toLowerCase(),
].filter(Boolean));

function classifyAttesterTier(addrLow) {
  if (!addrLow) return null;
  if (TIER_A_TORCH_SET.has(addrLow)) return "TIER_A_SOVEREIGN_TORCH";
  if (addrLow === String(EPOCH1_ATTESTER_ADDRESS || "").toLowerCase()) {
    return "TIER_B_DELEGATED_HOT_ATTESTER";
  }
  return "ALLOWLISTED_ATTESTER";
}

export function verifyTrustAttestation(rawInput, opts = {}) {
  const reasons = [];
  let parsedEnv = null;
  if (typeof rawInput === "string") {
    try {
      const loaded = JSON.parse(rawInput);
      if (loaded && typeof loaded === "object" && !Array.isArray(loaded)) {
        parsedEnv = loaded;
      }
    } catch {
      reasons.push("invalid_json");
    }
  } else if (rawInput && typeof rawInput === "object" && !Array.isArray(rawInput)) {
    parsedEnv = rawInput;
  }

  if (!parsedEnv) {
    if (!reasons.includes("invalid_json")) reasons.push("invalid_envelope_type");
    return {
      schema: "tandahbs-attestation-verification/v1",
      valid: false,
      tampered: true,
      digest_match: false,
      expected_digest_sha256: null,
      provided_digest_sha256: null,
      domain_ok: false,
      schema_ok: false,
      message_ok: false,
      expired: false,
      future_issued: false,
      remaining_ttl_sec: 0,
      seal_status: "not_checked",
      v1_hard_verified: null,
      recovered_attester: null,
      attester_tier: null,
      key_id: null,
      subject: null,
      score_100: null,
      confidence_0_1: null,
      band_id: null,
      active_chains: [],
      decoded_cautions: [],
      reasons,
    };
  }

  const schemaVal = String(parsedEnv.schema || "").trim();

  // Support TrustAttestationV2 (tandahbs-eip712-attestation/v4) or direct { attestation, signature }
  if (schemaVal === "tandahbs-eip712-attestation/v4" || (parsedEnv.attestation && parsedEnv.signature && !parsedEnv.typed_data && !parsedEnv.typedData)) {
    const allowed = Array.isArray(opts.allowedAttesters) && opts.allowedAttesters.length > 0
      ? opts.allowedAttesters
      : PRODUCTION_ACTIVE_ISSUERS;
    const guard = createTrustGuard({ issuers: allowed });
    const v2Res = guard.verify({
      attestation: parsedEnv.attestation || parsedEnv.message,
      signature: parsedEnv.signature,
      domain: parsedEnv.domain,
      now: opts.nowSec,
    });
    const rec = String(v2Res.recoveredSigner || v2Res.signer || "").toLowerCase() || null;
    if (rec && rec.startsWith(BURNED_ATTESTER_PREFIX)) {
      return {
        schema: "tandahbs-attestation-verification/v1",
        valid: false,
        tampered: true,
        digest_match: false,
        expected_digest_sha256: null,
        provided_digest_sha256: null,
        domain_ok: false,
        schema_ok: true,
        message_ok: false,
        expired: false,
        future_issued: false,
        remaining_ttl_sec: 0,
        seal_status: "not_checked",
        v1_hard_verified: false,
        recovered_attester: rec,
        attester_tier: null,
        key_id: null,
        subject: null,
        score_100: null,
        confidence_0_1: null,
        band_id: null,
        active_chains: [],
        decoded_cautions: [],
        reasons: ["burned_attester_forbidden"],
      };
    }
    return {
      schema: "tandahbs-attestation-verification/v1",
      valid: Boolean(v2Res.allowed || v2Res.decision === "ALLOW"),
      tampered: v2Res.decision === "QUARANTINED",
      digest_match: Boolean(v2Res.allowed || v2Res.decision === "ALLOW"),
      expected_digest_sha256: null,
      provided_digest_sha256: null,
      domain_ok: v2Res.code !== "CHAIN_MISMATCH",
      schema_ok: true,
      message_ok: v2Res.code !== "ATTESTATION_MALFORMED",
      expired: v2Res.code === "LEASE_EXPIRED",
      future_issued: v2Res.code === "LEASE_NOT_YET_ACTIVE",
      remaining_ttl_sec: 0,
      seal_status: "not_checked",
      v1_hard_verified: Boolean(v2Res.allowed || v2Res.decision === "ALLOW"),
      recovered_attester: rec,
      attester_tier: classifyAttesterTier(rec),
      key_id: null,
      subject: String(parsedEnv.attestation?.subject || "").toLowerCase() || null,
      score_100: null,
      confidence_0_1: null,
      band_id: null,
      active_chains: [],
      decoded_cautions: [],
      reasons: v2Res.allowed || v2Res.decision === "ALLOW" ? [] : [String(v2Res.code || "v2_rejected")],
    };
  }

  const schemaOk = schemaVal === "tandahbs-eip712-attestation/v3";
  if (!schemaOk) reasons.push("unsupported_schema");

  const typedData =
    parsedEnv.typed_data && typeof parsedEnv.typed_data === "object"
      ? parsedEnv.typed_data
      : parsedEnv.typedData && typeof parsedEnv.typedData === "object"
        ? parsedEnv.typedData
        : null;

  if (!typedData || Array.isArray(typedData)) {
    reasons.push("missing_typed_data");
    return {
      schema: "tandahbs-attestation-verification/v1",
      valid: false,
      tampered: true,
      digest_match: false,
      expected_digest_sha256: null,
      provided_digest_sha256: null,
      domain_ok: false,
      schema_ok: schemaOk,
      message_ok: false,
      expired: false,
      future_issued: false,
      remaining_ttl_sec: 0,
      seal_status: "not_checked",
      v1_hard_verified: null,
      recovered_attester: null,
      attester_tier: null,
      key_id: null,
      subject: null,
      score_100: null,
      confidence_0_1: null,
      band_id: null,
      active_chains: [],
      decoded_cautions: [],
      reasons,
    };
  }

  const canonicalBytes = Buffer.from(canonicalizeJson(typedData), "utf8");
  const expectedDigest = createHash("sha256").update(canonicalBytes).digest("hex");
  const providedRaw =
    typeof parsedEnv.digest_sha256 === "string"
      ? parsedEnv.digest_sha256
      : typeof parsedEnv.digestSha256 === "string"
        ? parsedEnv.digestSha256
        : "";
  const providedDigest = providedRaw.trim().toLowerCase();
  const digestMatch = Boolean(providedDigest) && constantTimeHexEqual(expectedDigest, providedDigest);
  const tampered = !digestMatch;
  if (tampered) reasons.push("digest_mismatch");

  const domain =
    typedData.domain && typeof typedData.domain === "object" ? typedData.domain : {};
  const primaryType = String(typedData.primaryType || "").trim();
  const domainChainId = Number(domain.chainId);
  const domainOk =
    primaryType === "TrustAttestation" &&
    String(domain.name || "") === "TandaHBS Trust Oracle" &&
    String(domain.version || "") === "3.0" &&
    domainChainId === 480;
  if (!domainOk) reasons.push("invalid_eip712_domain");

  const msg =
    typedData.message && typeof typedData.message === "object" ? typedData.message : {};
  const subject = String(msg.subject || "").trim().toLowerCase();
  const validSubject = ADDRESS_RE.test(subject);

  const rawBand = String(msg.bandId ?? msg.band ?? "").trim().toUpperCase();
  const validBand = BAND_IDS.has(rawBand);

  const rawScore = msg.score100 !== undefined ? msg.score100 : msg.trustScore100;
  const scoreIsNull = rawScore === null;
  const parsedScore = scoreIsNull ? null : Number(rawScore);
  const scoreOk =
    scoreIsNull ||
    (Number.isFinite(parsedScore) && Number.isInteger(parsedScore) && parsedScore >= 0 && parsedScore <= 100);

  const confidenceBp = Number(msg.confidenceBp);
  const chainMask = Number(msg.chainMask ?? 0);
  const cautionBitmap = Number(msg.cautionBitmap ?? 0);
  const issuedAt = Number(msg.issuedAt);
  const expiresAt = Number(msg.expiresAt);

  const numericOk =
    scoreOk &&
    Number.isInteger(confidenceBp) &&
    confidenceBp >= 0 &&
    confidenceBp <= 10000 &&
    Number.isInteger(chainMask) &&
    chainMask >= 0 &&
    Number.isInteger(cautionBitmap) &&
    cautionBitmap >= 0 &&
    Number.isInteger(issuedAt) &&
    issuedAt > 0 &&
    Number.isInteger(expiresAt) &&
    expiresAt >= issuedAt;

  const messageOk = validSubject && validBand && numericOk;
  if (!messageOk) reasons.push("invalid_message_fields");

  const nowSec =
    typeof opts.nowSec === "number" && Number.isFinite(opts.nowSec)
      ? Math.floor(opts.nowSec)
      : Math.floor(Date.now() / 1000);
  const expired = expiresAt > 0 && nowSec > expiresAt;
  const futureIssued = issuedAt > 0 && issuedAt > nowSec + 300;
  const remainingTtlSec = expiresAt > 0 ? Math.max(0, expiresAt - nowSec) : 0;
  if (expired) reasons.push("attestation_expired");
  if (futureIssued) reasons.push("issued_in_future");

  const hmacKey =
    typeof opts.hmacKey === "string"
      ? opts.hmacKey
      : typeof process !== "undefined" && typeof process.env?.TANDAHBS_EVIDENCE_PEPPER === "string"
        ? process.env.TANDAHBS_EVIDENCE_PEPPER
        : "";
  const rawSeal =
    typeof parsedEnv.oracle_seal === "string"
      ? parsedEnv.oracle_seal
      : typeof parsedEnv.oracleSeal === "string"
        ? parsedEnv.oracleSeal
        : "";
  const providedSeal = rawSeal.trim().toLowerCase();

  // Cryptographic EIP-712 TrustAttestationV1Hard verification when v1Hard proof is present.
  const v1Hard = parsedEnv.v1Hard && typeof parsedEnv.v1Hard === "object"
    ? parsedEnv.v1Hard
    : parsedEnv.v1_hard && typeof parsedEnv.v1_hard === "object"
      ? parsedEnv.v1_hard
      : null;
  let v1HardVerified = null;
  let recoveredAttester = null;
  let attesterTier = null;
  let keyId = null;

  if (v1Hard) {
    keyId = typeof v1Hard.keyId === "string" ? v1Hard.keyId : null;
    const claimedAttester = String(v1Hard.attester || "").trim().toLowerCase();
    const v1HardReasons = [];
    if (claimedAttester.startsWith(BURNED_ATTESTER_PREFIX)) {
      v1HardReasons.push("burned_attester_forbidden");
    }
    try {
      const v1Domain = {
        name: "TandaHBS Trust Oracle",
        version: "3.0",
        chainId: 480,
      };
      const v1Msg = {
        subject: String(msg.subject || ""),
        chainMask: BigInt(msg.chainMask ?? 0),
        headBlockRoot: String(msg.headBlockRoot || "0x" + "0".repeat(64)),
        score100: Number(parsedScore ?? 0),
        confidenceBp: Number(confidenceBp),
        bandId: String(rawBand),
        cautionBitmap: Number(cautionBitmap),
        issuedAt: BigInt(v1Hard.issuedAt ?? issuedAt),
        expiresAt: BigInt(v1Hard.expiresAt ?? expiresAt),
        actuationNonce: String(v1Hard.actuationNonce || "").toLowerCase(),
        worldChainHeadBlock: BigInt(v1Hard.worldChainHeadBlock ?? 0),
        maxReorgDepthBlocks: Number(v1Hard.maxReorgDepthBlocks ?? 64),
        attesterEpoch: Number(v1Hard.attesterEpoch ?? 1),
      };
      const expectedStructHash = TypedDataEncoder.hash(v1Domain, V1_HARD_EIP712_TYPES, v1Msg).toLowerCase().replace(/^0x/, "");
      const providedStructHash = String(v1Hard.eip712StructHash || "").trim().toLowerCase().replace(/^0x/, "");
      if (providedStructHash && !constantTimeHexEqual(expectedStructHash, providedStructHash)) {
        v1HardReasons.push("v1hard_struct_hash_mismatch");
      }
      const rec = verifyTypedData(v1Domain, V1_HARD_EIP712_TYPES, v1Msg, String(v1Hard.signature || "")).toLowerCase();
      recoveredAttester = rec;
      if (rec.startsWith(BURNED_ATTESTER_PREFIX)) {
        v1HardReasons.push("burned_attester_forbidden");
      }
      if (FORBIDDEN_SIGNERS.includes(rec)) {
        v1HardReasons.push("forbidden_attester_signer");
      }
      if (claimedAttester && rec !== claimedAttester) {
        v1HardReasons.push("recovered_attester_mismatch");
      }
      const docIssuers = Object.entries(TANDAHBS_ISSUER_KEYS_DOC.issuers || {})
        .filter(([, status]) => String(status).toUpperCase() === "ACTIVE")
        .map(([addr]) => String(addr).toLowerCase());
      const allowSet = new Set(
        Array.isArray(opts.allowedAttesters) && opts.allowedAttesters.length > 0
          ? opts.allowedAttesters.map((a) => String(a).toLowerCase())
          : [...docIssuers, EPOCH1_ATTESTER_ADDRESS.toLowerCase()],
      );
      if (!allowSet.has(rec)) {
        v1HardReasons.push("attester_not_allowlisted");
      }
      attesterTier = classifyAttesterTier(rec);
    } catch {
      v1HardReasons.push("invalid_v1hard_signature");
    }
    if (v1HardReasons.length > 0) {
      for (const r of v1HardReasons) {
        if (!reasons.includes(r)) reasons.push(r);
      }
      v1HardVerified = false;
    } else {
      v1HardVerified = true;
    }
  }

  let sealStatus = "not_checked";
  if (providedSeal && hmacKey) {
    const expectedSeal = createHmac("sha256", hmacKey).update(canonicalBytes).digest("hex");
    if (constantTimeHexEqual(expectedSeal, providedSeal)) {
      sealStatus = "verified";
    } else {
      sealStatus = "mismatch";
      reasons.push("oracle_seal_mismatch");
    }
  } else if (v1HardVerified === true) {
    sealStatus = "v1hard_ecdsa_verified";
  } else if (hmacKey) {
    sealStatus = "missing_seal";
    reasons.push("missing_oracle_seal");
  }

  const activeChains = decodeChainBits(chainMask);
  const decodedCautions = decodeCautionBits(cautionBitmap);

  const valid =
    schemaOk &&
    domainOk &&
    messageOk &&
    digestMatch &&
    !expired &&
    !futureIssued &&
    (sealStatus === "not_checked" || sealStatus === "verified" || sealStatus === "v1hard_ecdsa_verified") &&
    (v1HardVerified === null || v1HardVerified === true);

  return {
    schema: "tandahbs-attestation-verification/v1",
    valid,
    tampered: tampered || v1HardVerified === false,
    digest_match: digestMatch,
    expected_digest_sha256: expectedDigest,
    provided_digest_sha256: providedDigest || null,
    domain_ok: domainOk,
    schema_ok: schemaOk,
    message_ok: messageOk,
    expired,
    future_issued: futureIssued,
    remaining_ttl_sec: remainingTtlSec,
    seal_status: sealStatus,
    v1_hard_verified: v1HardVerified,
    recovered_attester: recoveredAttester,
    attester_tier: attesterTier,
    key_id: keyId,
    subject: validSubject ? subject : null,
    score_100: scoreIsNull ? null : scoreOk ? parsedScore : null,
    confidence_0_1:
      Number.isInteger(confidenceBp) && confidenceBp >= 0 && confidenceBp <= 10000
        ? Math.round((confidenceBp / 10000) * 10000) / 10000
        : null,
    band_id: validBand ? rawBand : null,
    active_chains: activeChains,
    decoded_cautions: decodedCautions,
    reasons,
  };
}

function normalizeRosterEntries(rawWallets) {
  if (typeof rawWallets === "string") {
    return rawWallets
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (Array.isArray(rawWallets)) {
    return rawWallets.map((s) => String(s || "").trim()).filter(Boolean);
  }
  return [];
}

function buildSeatRingDensity(seatEvals) {
  const uniqueAddrs = [...new Set(seatEvals.map((s) => s.address).filter(Boolean))];
  if (uniqueAddrs.length < 2) return 0;
  const uniqueSet = new Set(uniqueAddrs);
  const billGraphNeighbors = new Map();
  let internalRingSuspects = 0;

  for (const ev of seatEvals) {
    const wash = Boolean(ev.historic_insights?.circle_forensics?.wash_cycle_suspected);
    const recent = Array.isArray(ev.recent_bills) ? ev.recent_bills : [];
    const sameRosterPeers = new Set();
    let totalRecentCount = recent.length;
    for (const bill of recent) {
      const peer = String(bill?.counterparty || "").trim().toLowerCase();
      if (peer && peer !== ev.address && uniqueSet.has(peer)) {
        sameRosterPeers.add(peer);
      }
    }
    billGraphNeighbors.set(ev.address, sameRosterPeers);
    const closedRosterLoop =
      totalRecentCount >= 3 && sameRosterPeers.size >= 1 && sameRosterPeers.size === totalRecentCount;
    if (wash || closedRosterLoop) {
      internalRingSuspects += 1;
    }
  }
  return Math.min(1, internalRingSuspects / uniqueAddrs.length);
}

export const USDC_MICRO_FACTOR = 1_000_000n;
export const USDC_CENT_MICRO = 10_000n;
export const MAX_BILL_TOTAL_MICRO = 1_000_000_000_000n;

function makeInvalidAmountError(msg, code = "INVALID_BILL_AMOUNT") {
  const err = new Error(msg);
  err.statusCode = 400;
  err.code = code;
  return err;
}

export function parseUsdcToMicroBigInt(input, errCode = "INVALID_BILL_AMOUNT") {
  if (typeof input === "bigint") {
    if (input <= 0n || input > MAX_BILL_TOTAL_MICRO) {
      throw makeInvalidAmountError(
        "bill_total_usdc must be a positive finite amount up to 1,000,000 USDC.",
        errCode,
      );
    }
    return input;
  }

  let raw = "";
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input <= 0 || input > 1_000_000) {
      throw makeInvalidAmountError(
        "bill_total_usdc must be a positive finite amount up to 1,000,000 USDC.",
        errCode,
      );
    }
    raw = /[eE]/.test(String(input)) ? input.toFixed(6) : String(input);
  } else if (typeof input === "string") {
    raw = input.trim().replace(/^\$/, "").replace(/,/g, "");
  } else {
    throw makeInvalidAmountError(
      "bill_total_usdc must be a positive finite amount up to 1,000,000 USDC.",
      errCode,
    );
  }

  if (!/^\d+(?:\.\d+)?$/.test(raw)) {
    throw makeInvalidAmountError(
      "bill_total_usdc must be a positive finite amount up to 1,000,000 USDC.",
      errCode,
    );
  }

  const [wholeRaw, fracRaw = ""] = raw.split(".");
  const wholeBig = BigInt(wholeRaw);
  const padded7 = (fracRaw + "0000000").slice(0, 7);
  let fracMicro = BigInt(padded7.slice(0, 6));
  if (Number(padded7[6]) >= 5) {
    fracMicro += 1n;
  }
  const totalMicro = wholeBig * USDC_MICRO_FACTOR + fracMicro;
  if (totalMicro <= 0n || totalMicro > MAX_BILL_TOTAL_MICRO) {
    throw makeInvalidAmountError(
      "bill_total_usdc must be a positive finite amount up to 1,000,000 USDC.",
      errCode,
    );
  }
  return totalMicro;
}

export function formatMicroUsdc(micro, minFractionDigits = 2) {
  const big = BigInt(micro);
  const neg = big < 0n;
  const absVal = neg ? -big : big;
  const whole = absVal / USDC_MICRO_FACTOR;
  const fracFull = (absVal % USDC_MICRO_FACTOR).toString().padStart(6, "0");
  let trimmedFrac = fracFull.replace(/0+$/, "");
  if (trimmedFrac.length < minFractionDigits) {
    trimmedFrac = fracFull.slice(0, Math.max(trimmedFrac.length, minFractionDigits));
  }
  const sign = neg ? "-" : "";
  return trimmedFrac.length > 0 ? `${sign}${whole.toString()}.${trimmedFrac}` : `${sign}${whole.toString()}`;
}

export function allocateDeterministicMicroShares(totalMicroInput, count, seedHex = "") {
  const totalMicro = BigInt(totalMicroInput);
  if (!Number.isInteger(count) || count < 1 || count > 64) {
    throw makeInvalidAmountError("Allocation count must be an integer between 1 and 64.");
  }
  if (totalMicro <= 0n || totalMicro > MAX_BILL_TOTAL_MICRO) {
    throw makeInvalidAmountError(
      "bill_total_usdc must be a positive finite amount up to 1,000,000 USDC.",
    );
  }

  const bigCount = BigInt(count);
  const useCentUnits = totalMicro % USDC_CENT_MICRO === 0n;
  const unitMicro = useCentUnits ? USDC_CENT_MICRO : 1n;
  const totalUnits = totalMicro / unitMicro;
  const baseUnits = totalUnits / bigCount;
  const remCount = Number(totalUnits % bigCount);

  const cleanedHex = String(seedHex || "")
    .trim()
    .replace(/^0x/i, "")
    .replace(/[^a-fA-F0-9]/g, "");
  const seedWord = cleanedHex.length >= 8 ? Number.parseInt(cleanedHex.slice(0, 8), 16) : 0;
  const rotationOffset = Number.isFinite(seedWord) && seedWord >= 0 ? seedWord % count : 0;

  const sharesMicro = Array.from({ length: count }, () => baseUnits * unitMicro);
  for (let k = 0; k < remCount; k += 1) {
    const targetIdx = (rotationOffset + k) % count;
    sharesMicro[targetIdx] += unitMicro;
  }

  const recomputedTotal = sharesMicro.reduce((acc, v) => acc + v, 0n);
  if (recomputedTotal !== totalMicro) {
    throw new Error("Atomic micro-USDC sum invariant failed.");
  }

  return {
    sharesMicro,
    sharesFormatted: sharesMicro.map((m) => formatMicroUsdc(m, 2)),
    remainderCount: remCount,
    remainderUnitMicro: unitMicro,
    rotationStartSlot: rotationOffset + 1,
    exactSumVerified: true,
  };
}

export function classifySplitCeremonyTier(totalMicroInput) {
  const totalMicro = BigInt(totalMicroInput);
  if (totalMicro < 100n * USDC_MICRO_FACTOR) return "express_1tap_under_100";
  if (totalMicro < 500n * USDC_MICRO_FACTOR) return "guided_hold_confirm_100_to_499";
  return "macro_milestone_escrow_500_plus";
}

export async function evaluatePublicCircleRoster(inputs = {}, deps = {}) {
  const entries = normalizeRosterEntries(
    inputs.wallets ?? inputs.seats ?? inputs.addresses ?? inputs.participants,
  );
  if (entries.length < MIN_CIRCLE_SEATS || entries.length > MAX_CIRCLE_SEATS) {
    const err = new Error(
      `Circle pre-check requires between ${MIN_CIRCLE_SEATS} and ${MAX_CIRCLE_SEATS} wallets or World @usernames.`,
    );
    err.statusCode = 400;
    err.code = "INVALID_CIRCLE_ROSTER_SIZE";
    throw err;
  }

  const rawBillTotal =
    inputs.bill_total_usdc ?? inputs.billTotalUsdc ?? "100.00";
  const billTotalMicro = parseUsdcToMicroBigInt(rawBillTotal, "INVALID_BILL_AMOUNT");
  const billTotalExact = formatMicroUsdc(billTotalMicro, 2);
  const billTotalUsdc = Number(billTotalExact);

  let customSharesMicro = null;
  if (Array.isArray(inputs.seat_shares_usdc) && inputs.seat_shares_usdc.length > 0) {
    if (inputs.seat_shares_usdc.length !== entries.length) {
      const err = new Error("seat_shares_usdc length must match wallets length.");
      err.statusCode = 400;
      err.code = "INVALID_SEAT_SHARES";
      throw err;
    }
    customSharesMicro = inputs.seat_shares_usdc.map((v) => {
      if (typeof v !== "number" && typeof v !== "string") {
        throw makeInvalidAmountError(
          "All seat_shares_usdc entries must be positive numbers.",
          "INVALID_SEAT_SHARES",
        );
      }
      return parseUsdcToMicroBigInt(v, "INVALID_SEAT_SHARES");
    });
  }

  const isAuthenticatedRequester = Boolean(deps.authenticatedRequester);
  const shieldIpKey = deps.skipShield === true ? null : deps.ipKey || deps.ipCallerKey || deps.callerKey || null;
  let circleShieldDecision = null;
  if (shieldIpKey) {
    const shieldTargetKey = entries[0].toLowerCase();
    circleShieldDecision = evaluateExtractionShield({
      ipKey: shieldIpKey,
      target: shieldTargetKey,
      operation: "circle_precheck",
      source: typeof deps.source === "string" ? deps.source : "circle_oracle",
      isAuthenticated: isAuthenticatedRequester,
    });
    if (circleShieldDecision?.blocked) {
      throw createShieldBlockError(circleShieldDecision);
    }
  }

  const seatResults = await Promise.all(
    entries.map((entry, idx) =>
      inspectWalletBehavior(entry, {
        ...deps,
        skipShield: true,
        consumeQuota: idx === 0 ? deps.consumeQuota !== false : false,
        shieldOperation: "circle_precheck",
      }),
    ),
  );

  const nSeats = seatResults.length;
  let riskOrDelegateClones = 0;

  const maskedPreSeats = seatResults.map((ev, idx) => {
    const rawScore100 = Number(ev.trust_score?.score_100 ?? 50);
    const classification = String(ev.trust_score?.classification || "new");
    const vetoed =
      Boolean(ev.veto_zero) || rawScore100 <= 0 || classification.toLowerCase() === "quarantined";
    const canaryZero = Boolean(ev.canary_zero_tanda || isCanaryHba(ev.address));
    const score100 = vetoed ? 0 : rawScore100;
    const assurance01 = Number(ev.trust_score?.assurance_0_1 ?? 0.05);
    const ci90Halfwidth = Number(ev.trust_score?.ci90_halfwidth ?? 24.5);
    const lowerBound90 = vetoed
      ? 0
      : Math.round(Math.max(5, score100 - 0.5 * Math.max(0, ci90Halfwidth)) * 100) / 100;
    const bandId = String(ev.preview_band || "B1");
    const humanCapUsdc = vetoed ? 0 : Math.max(0, Number(ev.caps_usdc?.human ?? 50));
    const bistanderCapUsdc = vetoed ? 0 : Math.max(0, Number(ev.caps_usdc?.bistander ?? 25));
    const cautions = Array.isArray(ev.caution_indicators) ? ev.caution_indicators : [];
    const archetypeId = String(ev.historic_insights?.archetype_id || "fresh_clean_slate");
    if (
      cautions.length > 0 ||
      archetypeId === "eip7702_delegated_account" ||
      archetypeId === "quarantined_contract"
    ) {
      riskOrDelegateClones += 1;
    }

    const seatQueryToken = ev.world_handle || ev.address;
    const rawSeat = {
      slot: idx + 1,
      query_token: entries[idx],
      address: ev.address,
      world_handle: ev.world_handle || null,
      posture: ev.posture,
      veto_zero: vetoed,
      canary_zero_tanda: canaryZero,
      score_100: score100,
      assurance_0_1: Math.round(assurance01 * 10000) / 10000,
      ci90_halfwidth: Math.round(ci90Halfwidth * 100) / 100,
      lower_bound_90: lowerBound90,
      band_id: bandId,
      band_title: ev.band_title || "First Trust",
      classification,
      classification_label: ev.trust_score?.classification_label || "New Baseline",
      archetype_id: archetypeId,
      archetype_label: ev.historic_insights?.archetype_label || "Fresh Baseline",
      human_cap_usdc: humanCapUsdc,
      bistander_cap_usdc: bistanderCapUsdc,
      caution_count: cautions.length,
      cautions: cautions.map((c) => ({ id: c.id, label: c.label, severity: c.severity })),
      report_url: `/tandabill/trust/?q=${encodeURIComponent(seatQueryToken)}`,
      shareable_report_url: `https://fluxnimbusai.com/tandabill/trust/?q=${encodeURIComponent(seatQueryToken)}`,
      recommended_escrow_url: vetoed
        ? null
        : `https://app.tandabill.world/create?to=${encodeURIComponent(seatQueryToken)}`,
      attestation_digest_sha256: ev.trust_attestation?.digest_sha256 || null,
    };
    return applyGradientMasking(rawSeat, circleShieldDecision);
  });

  const rosterRootHashHex = createHash("sha256")
    .update(
      canonicalizeJson(
        [...maskedPreSeats]
          .sort((a, b) => a.address.localeCompare(b.address))
          .map((s) => ({ a: s.address, b: s.band_id, s: s.score_100 })),
      ),
    )
    .digest("hex");
  const rosterRoot = `0x${rosterRootHashHex}`;

  const equalAllocation = customSharesMicro
    ? null
    : allocateDeterministicMicroShares(billTotalMicro, nSeats, rosterRootHashHex);
  const seatSharesMicro = customSharesMicro
    ? customSharesMicro
    : equalAllocation
      ? equalAllocation.sharesMicro
      : [];
  const seatSharesSumMicro = seatSharesMicro.reduce((acc, v) => acc + v, 0n);
  const minSeatShareMicro = seatSharesMicro.reduce(
    (minV, v) => (v < minV ? v : minV),
    seatSharesMicro[0],
  );

  const seatsOut = maskedPreSeats.map((seat, idx) => {
    const shareMicro = seatSharesMicro[idx];
    const shareExact = formatMicroUsdc(shareMicro, 2);
    const shareUsdc = Number(shareExact);
    const humanCapNum = seat.veto_zero ? 0 : Math.max(0, Number(seat.human_cap_usdc ?? 50));
    const humanCapMicro =
      humanCapNum > 0 ? parseUsdcToMicroBigInt(humanCapNum) : 0n;
    const absorbsRoundingRemainder = equalAllocation
      ? equalAllocation.remainderCount > 0 && shareMicro > minSeatShareMicro
      : false;

    return {
      ...seat,
      seat_share_usdc: shareUsdc,
      seat_share_micro_usdc: shareMicro.toString(),
      seat_share_exact_usdc: shareExact,
      absorbs_rounding_remainder: absorbsRoundingRemainder,
      within_bill_cap: billTotalMicro <= humanCapMicro,
      within_share_cap: shareMicro <= humanCapMicro,
    };
  });

  const uniqueAddrs = [...new Set(seatResults.map((s) => s.address).filter(Boolean))].sort();
  const uniqueCount = Math.max(1, uniqueAddrs.length);
  const duplicateCount = nSeats - uniqueCount;
  const ringDensity = buildSeatRingDensity(seatResults);
  const cloneDensity = Math.min(1, Math.max(0, (duplicateCount + Math.max(0, riskOrDelegateClones - 1)) / nSeats));
  const effectiveIndependentSeats =
    Math.round(
      Math.max(1, uniqueCount * (1 - 0.65 * ringDensity) * (1 - 0.35 * cloneDensity)) * 1000,
    ) / 1000;
  const independenceRatio = Math.min(1, effectiveIndependentSeats / nSeats);

  const weakestCapUsdc = Math.min(
    ...seatsOut.map((s) => (s.veto_zero ? 0 : Number(s.human_cap_usdc ?? 50))),
  );
  const weakestCapMicro =
    weakestCapUsdc > 0 ? parseUsdcToMicroBigInt(weakestCapUsdc) : 0n;
  const cautionSeatCount = seatsOut.filter(
    (s) => s.caution_count > 0 || s.classification === "risky_caution",
  ).length;
  const vetoedSeatCount = seatsOut.filter((s) => s.veto_zero === true).length;
  const newSeatCount = seatsOut.filter((s) => s.classification === "new").length;

  const logLbSum = seatsOut.reduce((acc, s) => acc + Math.log(Math.max(5, s.lower_bound_90)), 0);
  const geomLb = Math.exp(logLbSum / nSeats);
  const withinComfortRatio = seatsOut.filter((s) => s.within_bill_cap).length / nSeats;

  let rawReadiness = Math.min(
    99,
    Math.max(5, 0.78 * geomLb + 14 * independenceRatio + 8 * withinComfortRatio),
  );
  const hasRiskOrCollusion =
    cautionSeatCount > 0 || vetoedSeatCount > 0 || duplicateCount > 0 || ringDensity >= 0.5;
  if (hasRiskOrCollusion) rawReadiness = Math.min(rawReadiness, 45);
  const readinessScore100 = Math.round(rawReadiness);

  let readinessVerdict = "ready_within_comfort";
  let suggestedMilestones = 1;

  if (hasRiskOrCollusion) {
    readinessVerdict = "caution_review_recommended";
  } else if (billTotalMicro > weakestCapMicro) {
    readinessVerdict = "milestone_split_recommended";
    const minFloorMicro = 25n * USDC_MICRO_FACTOR;
    const floorCapMicro = weakestCapMicro > minFloorMicro ? weakestCapMicro : minFloorMicro;
    suggestedMilestones = Math.max(
      2,
      Number((billTotalMicro + floorCapMicro - 1n) / floorCapMicro),
    );
  }

  const milestoneAllocation = allocateDeterministicMicroShares(
    billTotalMicro,
    suggestedMilestones,
    rosterRootHashHex,
  );
  const suggestedMilestoneUsdc = Number(milestoneAllocation.sharesFormatted[0]);

  const recommendations = [];
  if (vetoedSeatCount > 0) {
    recommendations.push(
      `${vetoedSeatCount} quarantined seat${vetoedSeatCount === 1 ? "" : "s"} blocked by a risk veto (sanctioned or exploit-linked wallet): remove ${vetoedSeatCount === 1 ? "it" : "them"} from the circle to enable split.`,
    );
  }
  if (duplicateCount > 0) {
    recommendations.push(
      `Duplicate wallet address detected (${duplicateCount} duplicate slot): keep one distinct wallet per seat for transparent Escrow settlement and claimSettlement().`,
    );
  }
  if (ringDensity >= 0.5) {
    recommendations.push(
      `Circular counterparty concentration flagged (effective independent seats ${effectiveIndependentSeats.toFixed(2)}/${nSeats}): closed self-transfers do not advance PSTI standing.`,
    );
  }
  if (cautionSeatCount > 0) {
    recommendations.push(
      `${cautionSeatCount} seat(s) carry verifiable risk caution signals: start with small splits and keep 72h refundExpired() self-rescue active.`,
    );
  }
  if (readinessVerdict === "milestone_split_recommended") {
    recommendations.push(
      `Healthy new or growing seat holds a $${weakestCapUsdc.toLocaleString("en-US")} USDC single-bill comfort guide (zero penalty for new accounts); split $${billTotalExact} into ${suggestedMilestones} milestones of $${milestoneAllocation.sharesFormatted[0]} USDC.`,
    );
  }
  if (recommendations.length === 0) {
    recommendations.push(
      `All ${nSeats} distinct seats fit within PSTI single-bill comfort bounds ($${weakestCapUsdc.toLocaleString("en-US")} USDC weakest-link cap, 0 bps protocol fee, 72h refundExpired() active).`,
    );
  }

  const issuedAtSec =
    typeof deps.issuedAt === "number" && Number.isFinite(deps.issuedAt)
      ? Math.floor(deps.issuedAt)
      : Math.floor(Date.now() / 60000) * 60;

  const typedData = {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
      ],
      CircleReadinessAttestation: [
        { name: "rosterRoot", type: "bytes32" },
        { name: "seatCount", type: "uint8" },
        { name: "effectiveIndependentSeatsX100", type: "uint16" },
        { name: "readinessScore100", type: "uint8" },
        { name: "verdict", type: "string" },
        { name: "billTotalUsdcMicro", type: "uint64" },
        { name: "weakestCapUsdcMicro", type: "uint64" },
        { name: "issuedAt", type: "uint64" },
        { name: "expiresAt", type: "uint64" },
      ],
    },
    primaryType: "CircleReadinessAttestation",
    domain: {
      name: "TandaHBS Trust Oracle",
      version: "3.0",
      chainId: 480,
    },
    message: {
      rosterRoot,
      seatCount: nSeats,
      effectiveIndependentSeatsX100: Math.round(effectiveIndependentSeats * 100),
      readinessScore100,
      verdict: readinessVerdict,
      billTotalUsdcMicro: Number(billTotalMicro),
      weakestCapUsdcMicro: Number(weakestCapMicro),
      issuedAt: issuedAtSec,
      expiresAt: issuedAtSec + 3600,
    },
  };

  const canonicalBytes = Buffer.from(canonicalizeJson(typedData), "utf8");
  const digestSha256 = createHash("sha256").update(canonicalBytes).digest("hex");
  const pepper =
    typeof process !== "undefined" && typeof process.env?.TANDAHBS_EVIDENCE_PEPPER === "string"
      ? process.env.TANDAHBS_EVIDENCE_PEPPER
      : "";
  const attestation = {
    schema: "tandahbs-circle-attestation/v1",
    typed_data: typedData,
    digest_sha256: digestSha256,
    ...(pepper
      ? { oracle_seal: createHmac("sha256", pepper).update(canonicalBytes).digest("hex") }
      : {}),
  };

  const walletsCsv = encodeURIComponent(
    seatsOut.map((s) => s.world_handle || s.address).join(","),
  );
  const amtParam = encodeURIComponent(String(billTotalUsdc));
  const shareableReportUrl = `https://fluxnimbusai.com/tandabill/trust/compare/?wallets=${walletsCsv}&amount=${amtParam}`;
  const recommendedEscrowUrl =
    vetoedSeatCount > 0
      ? null
      : `https://app.tandabill.world/create?to=${walletsCsv}&amount=${amtParam}`;

  return {
    schema: "tandahbs-circle-readiness/v1",
    seat_count: nSeats,
    unique_addresses: uniqueCount,
    duplicate_count: duplicateCount,
    ring_density_0_1: Math.round(ringDensity * 10000) / 10000,
    effective_independent_seats: effectiveIndependentSeats,
    bill_total_usdc: billTotalUsdc,
    bill_total_micro_usdc: billTotalMicro.toString(),
    bill_total_exact_usdc: billTotalExact,
    seat_shares_total_micro_usdc: seatSharesSumMicro.toString(),
    remainder_allocated_seats: equalAllocation ? equalAllocation.remainderCount : 0,
    remainder_rotation_start_slot: equalAllocation ? equalAllocation.rotationStartSlot : 1,
    exact_atomic_sum_verified: true,
    ceremony_tier: classifySplitCeremonyTier(billTotalMicro),
    privacy_shield: {
      peer_balances_exposed: false,
      default_visibility: "participants_only",
    },
    weakest_link_cap_usdc: weakestCapUsdc,
    vetoed_seat_count: vetoedSeatCount,
    caution_seat_count: cautionSeatCount,
    new_seat_count: newSeatCount,
    readiness_score_100: readinessScore100,
    readiness_verdict: readinessVerdict,
    suggested_milestone_count: suggestedMilestones,
    suggested_milestone_usdc: suggestedMilestoneUsdc,
    milestone_tranches_micro_usdc: milestoneAllocation.sharesMicro.map((m) => m.toString()),
    milestone_tranches_usdc: milestoneAllocation.sharesFormatted,
    recommended_escrow_url: recommendedEscrowUrl,
    shareable_report_url: shareableReportUrl,
    recommendations,
    seats: seatsOut,
    attestation,
    quota: seatResults[0]?.quota || null,
    escrow_protocol: {
      chain_id: 480,
      protocol_fee_bps: 0,
      settlement_fn: "claimSettlement()",
      self_rescue_fn: "refundExpired()",
      self_rescue_window_hours: 72,
      create_url: "https://app.tandabill.world/create",
    },
  };
}

async function readJsonBody(req) {
  if (req?.body && typeof req.body === "object") return req.body;
  if (typeof req?.body === "string") {
    return req.body.trim() ? JSON.parse(req.body) : {};
  }
  if (!req || typeof req.on !== "function") return {};
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 65536) {
      const err = new Error("Request body exceeds 64 KB limit.");
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

export default async function handler(req, res, deps = {}) {
  applyAllowlistedCors(req, res, "GET, POST, HEAD, OPTIONS");
  const method = String(req?.method || "GET").toUpperCase();
  if (method === "OPTIONS") {
    res.setHeader("Cache-Control", "no-store");
    res.status(204).end?.();
    return;
  }
  if (method !== "GET" && method !== "POST" && method !== "HEAD") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  const isAuthenticated = hasValidInternalApiKey(req);
  const ipCallerKey = `ip:${extractIpKey(req)}`;

  try {
    let payloadInput = {};
    if (method === "POST") {
      payloadInput = await readJsonBody(req);
    } else {
      const parsed = new URL(req?.url || "/", "https://fluxnimbusai.com");
      const rawAction = parsed.searchParams.get("action") || "";
      const rawAtt = parsed.searchParams.get("attestation") || "";
      const rawWallets = parsed.searchParams.getAll("wallets").join(",") || parsed.searchParams.get("wallets") || "";
      const rawBill = parsed.searchParams.get("bill_total_usdc");
      payloadInput = {
        action: rawAction,
        ...(rawAtt ? { attestation: rawAtt } : {}),
        ...(rawWallets ? { wallets: rawWallets } : {}),
        ...(rawBill !== null ? { bill_total_usdc: rawBill } : {}),
      };
    }

    const action = String(payloadInput?.action || "").toLowerCase();
    const hasAttestationField =
      action === "verify" ||
      action === "verify_attestation" ||
      payloadInput?.attestation !== undefined ||
      payloadInput?.typed_data !== undefined ||
      payloadInput?.typedData !== undefined;

    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");

    if (hasAttestationField) {
      const targetEnvelope = payloadInput?.attestation ?? payloadInput;
      const result = verifyTrustAttestation(targetEnvelope, {
        ...(typeof deps.nowSec === "number" ? { nowSec: deps.nowSec } : {}),
        ...(typeof deps.hmacKey === "string" ? { hmacKey: deps.hmacKey } : {}),
      });
      res.status(200).json(result);
      return;
    }

    const circleResult = await evaluatePublicCircleRoster(payloadInput, {
      authenticatedRequester: isAuthenticated,
      callerKey: ipCallerKey,
      ipCallerKey: isAuthenticated ? null : ipCallerKey,
      ipKey: ipCallerKey,
      source: String(payloadInput?.source || "circle_oracle"),
      ...(deps.fetch ? { fetch: deps.fetch } : {}),
      ...(deps.useCache !== undefined ? { useCache: deps.useCache } : {}),
      ...(typeof deps.issuedAt === "number" ? { issuedAt: deps.issuedAt } : {}),
    });
    res.status(200).json(circleResult);
  } catch (err) {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    const allowed = new Set([400, 404, 413, 429, 502]);
    const status = allowed.has(err?.statusCode) ? err.statusCode : err instanceof SyntaxError ? 400 : 500;
    const body = { error: status === 500 ? "circle evaluation failed" : err.message };
    if (err?.code) body.code = err.code;
    if (err?.tier) body.tier = err.tier;
    if (err?.quota) body.quota = err.quota;
    res.status(status).json(body);
  }
}
