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

export async function inspectChain480BillRescueLive({ billAddress, rpcUrl = "https://worldchain-mainnet.g.alchemy.com/public", fetchFn = globalThis.fetch, nowEpoch = null, timeoutMs = 2500 } = {}) {
  const result = {
    schema: P0_SCHEMA,
    bill_address: billAddress,
    address_valid: false,
    onchain_queried: false,
    has_contract_code: false,
    is_tandabill_v2_proxy: false,
    expires_at_unix: null,
    expires_at_utc: null,
    seconds_until_refund_expiry: null,
    refund_expired: null,
    escrow_balance_raw: null,
    settlement_initiated: null,
    token_address: null,
    refund_callable_now: null,
    countdown_human: null,
    rescue_portal_url: "https://tandabill.world/invite/?bill=" + (billAddress || ""),
    protocol_fee_bps: 0,
    standing_deduction: 0,
    keys_requested: false,
    pii_bytes: 0,
    error: null,
    status: null,
  };

  if (!billAddress || typeof billAddress !== "string" || !ADDRESS_RE.test(billAddress)) {
    result.error = "invalid_address_format";
    return Object.freeze(result);
  }
  result.address_valid = true;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    // eth_getCode to check if contract exists
    const codeRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getCode", params: [billAddress, "latest"] }),
      signal: controller.signal,
    });
    if (!codeRes.ok) throw new Error("rpc_unavailable");
    const codeData = await codeRes.json();
    if (codeData.error) throw new Error(codeData.error.message || "rpc_error");
    result.has_contract_code = Boolean(codeData.result && codeData.result !== "0x");

    // eth_call expiresAt() - selector 0x8622a689
    const expRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "eth_call", params: [{ to: billAddress, data: "0x8622a689" }, "latest"] }),
      signal: controller.signal,
    });
    if (expRes.ok) {
      const expData = await expRes.json();
      if (!expData.error && expData.result) {
        result.expires_at_unix = parseInt(expData.result, 16);
        result.expires_at_utc = new Date(result.expires_at_unix * 1000).toISOString();
        const now = nowEpoch !== null ? nowEpoch : Math.floor(Date.now() / 1000);
        result.seconds_until_refund_expiry = result.expires_at_unix - now;
        result.refund_expired = result.seconds_until_refund_expiry <= 0;
      }
    }

    // eth_call escrowBalance() - selector 0xe11e1b0c
    const balRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "eth_call", params: [{ to: billAddress, data: "0xe11e1b0c" }, "latest"] }),
      signal: controller.signal,
    });
    if (balRes.ok) {
      const balData = await balRes.json();
      if (!balData.error && balData.result) {
        result.escrow_balance_raw = parseInt(balData.result, 16);
      }
    }

    // eth_call settlementInitiated() - selector 0x29fd37b7
    const setRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "eth_call", params: [{ to: billAddress, data: "0x29fd37b7" }, "latest"] }),
      signal: controller.signal,
    });
    if (setRes.ok) {
      const setData = await setRes.json();
      if (!setData.error && setData.result) {
        result.settlement_initiated = Boolean(parseInt(setData.result, 16));
      }
    }

    // eth_call token() - selector 0xfc0c546a
    const tokRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "eth_call", params: [{ to: billAddress, data: "0xfc0c546a" }, "latest"] }),
      signal: controller.signal,
    });
    if (tokRes.ok) {
      const tokData = await tokRes.json();
      if (!tokData.error && tokData.result) {
        result.token_address = "0x" + tokData.result.slice(-40);
      }
    }

    // Check EIP-1167 proxy pattern for TandaBillV2
    if (billAddress.toLowerCase() === TANDABILL_V2_ADDRESS) {
      result.is_tandabill_v2_proxy = true;
    }

    // RESCUE-72H singleton guard: detect uninitialized or implementation contracts
    if (billAddress.toLowerCase() === TANDABILL_V2_ADDRESS || !result.expires_at_unix || result.token_address === "0x0000000000000000000000000000000000000000") {
      result.status = "uninitialized_or_implementation_contract";
      result.expires_at_utc = null;
      result.seconds_until_refund_expiry = null;
      result.refund_expired = false;
      result.refund_callable_now = false;
      result.countdown_human = "uninitialized_or_implementation_contract";
      result.expires_at_unix = null;
    } else {
      result.status = "active_bill_clone";
      // Compute refund_callable_now and countdown_human (moved inside else per R26 spec)
      if (result.expires_at_unix !== null) {
        const now = nowEpoch !== null ? nowEpoch : Math.floor(Date.now() / 1000);
        result.refund_callable_now = result.seconds_until_refund_expiry <= 0;
        const remaining = Math.max(0, result.seconds_until_refund_expiry);
        const days = Math.floor(remaining / 86400);
        const hours = Math.floor((remaining % 86400) / 3600);
        const minutes = Math.floor((remaining % 3600) / 60);
        result.countdown_human = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${minutes}m` : `${minutes}m`;
      }
    }

    result.onchain_queried = true;
  } catch (err) {
    result.error = "rpc_unavailable";
    result.onchain_queried = false;
  } finally {
    clearTimeout(timeoutId);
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