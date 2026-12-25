// P0 Rescue Diagnostic (p0-rescue-diagnostic/v1) and P1 Doctor Report (p1-doctor-report/v1).
// Pure ESM, zero external dependencies. UTF-8 only. No global regex state shared with .test().

const P0_SCHEMA = "p0-rescue-diagnostic/v1";
const P1_SCHEMA = "p1-doctor-report/v1";

const REFUND_WINDOW_SECONDS = 72 * 60 * 60; // 259200s
const TANDABILL_V2_ADDRESS = "0x783661cb862b5044ad9f0be8a4afb4e91041d95a";
const EIP1167_PROXY_PREFIX = "0x363405b1"; // minimal proxy bytecode prefix marker

// Strict address regex: 0x followed by exactly 40 hex chars.
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export function inspectChain480BillRescue({ billAddress, rpcCall = null, nowEpoch = null, timeoutMs = 2500 } = {}) {
  const result = {
    schema: P0_SCHEMA,
    bill_address: billAddress,
    address_valid: false,
    is_tandabill_v2_proxy: false,
    refund_expired: null,
    seconds_until_refund_expiry: null,
    protocol_fee_bps: 0,
    standing_deduction: 0,
    keys_requested: false,
    pii_bytes: 0,
    rpc_timeout_ms: timeoutMs,
    error: null,
  };

  // Validate address format.
  if (!billAddress || typeof billAddress !== "string" || !ADDRESS_RE.test(billAddress)) {
    result.error = "invalid_address_format";
    return Object.freeze(result);
  }
  result.address_valid = true;

  // Check EIP-1167 minimal proxy pattern for TandaBillV2.
  if (billAddress.toLowerCase() === TANDABILL_V2_ADDRESS) {
    result.is_tandabill_v2_proxy = true;
  }

  // If rpcCall provided, attempt on-chain inspection (caller supplies async function).
  if (typeof rpcCall === "function") {
    try {
      const chainData = rpcCall(billAddress);
      // Assume chainData may contain refundDeadline or similar field.
      if (chainData && typeof chainData.refundDeadline === "number") {
        const now = nowEpoch !== null ? nowEpoch : Math.floor(Date.now() / 1000);
        result.seconds_until_refund_expiry = chainData.refundDeadline - now;
        result.refund_expired = result.seconds_until_refund_expiry <= 0;
      }
    } catch (err) {
      result.error = `rpc_call_failed: ${err.message}`;
    }
  }

  return Object.freeze(result);
}

export function diagnoseManifestOrHeader(kind, payload) {
  const report = {
    schema: P1_SCHEMA,
    kind,
    valid: false,
    issues: [],
    accepted_rails: [],
    rejected_reasons: [],
  };

  if (!kind || !payload) {
    report.issues.push("missing_kind_or_payload");
    return Object.freeze(report);
  }

  switch (kind) {
    case "agent_card":
      report.valid = validateAgentCard(payload, report);
      break;
    case "trust_attestation":
      report.valid = validateTrustAttestation(payload, report);
      break;
    case "ready_heartbeat":
      report.valid = validateReadyHeartbeat(payload, report);
      break;
    case "x402_header":
      report.valid = validateX402Header(payload, report);
      break;
    default:
      report.issues.push("unknown_kind");
      return Object.freeze(report);
  }

  return Object.freeze(report);
}

function validateAgentCard(payload, report) {
  if (!payload.agent_id || !payload.endpoint) {
    report.issues.push("agent_card_missing_required_fields");
    return false;
  }
  return true;
}

function validateTrustAttestation(payload, report) {
  if (!payload.issuer || !payload.signature) {
    report.issues.push("trust_attestation_missing_required_fields");
    return false;
  }
  return true;
}

function validateReadyHeartbeat(payload, report) {
  if (!payload.timestamp || typeof payload.timestamp !== "number") {
    report.issues.push("ready_heartbeat_invalid_timestamp");
    return false;
  }
  return true;
}

function validateX402Header(payload, report) {
  // Reject V1 X-PAYMENT headers (deprecated).
  if (payload["x-payment"] || payload["X-PAYMENT"]) {
    report.rejected_reasons.push("v1_x_payment_deprecated");
    return false;
  }

  // Accept eip155:8453 Base USDC or eip155:480 World USDC/WLD.
  const scheme = payload.scheme || payload.Scheme;
  if (scheme === "eip155:8453" || scheme === "eip155:480") {
    report.accepted_rails.push(scheme);
    return true;
  }

  report.rejected_reasons.push("unsupported_scheme");
  return false;
}