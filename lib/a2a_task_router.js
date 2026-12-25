/**
 * Wave COMMS-2 GTM-2B: A2A task router (fluxnimbusai-web edge).
 *
 * ESM, zero external deps; node:crypto only. Spec source: Swarm-Card
 * t_9d122e04 / bus msg 887 on thread ceo_wave_comms2_gtm2b.
 *
 * canonicalizeJcs implements RFC 8785 deterministic JSON canonicalization
 * (sorted keys, no whitespace). buildSignedTaskEnvelope produces an a2a-task-envelope/v1
 * with JCS canonical form, state digest, signer address, detached HMAC, and
 * recoverable flag. dispatchTaskCallback routes all pushNotificationConfig
 * callbacks through safePinnedPost (SSRF-guarded). routeA2aTaskJsonRpc handles
 * tasks/send and tasks/get JSON-RPC methods.
 */

import { safePinnedPost } from "./pinned_callback_dialer.js";
import crypto from "node:crypto";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

export const TASK_STATES = ["submitted", "working", "auth-required", "completed", "rejected"];

const DEFAULT_SIGNER_ADDRESS = "0x9a59fD7274084429fA11EA5575C509a7682062B3";
const PROTOCOL_VERSION = "1.0.1";
const ENVELOPE_TYPE = "a2a-task-envelope/v1";

// ---------------------------------------------------------------------------
// RFC 8785 JCS canonicalization
// ---------------------------------------------------------------------------

/**
 * Canonicalize a JSON value per RFC 8785: deterministic sorted keys, no whitespace.
 * @param {*} obj any JSON-serializable value
 * @returns {string} canonical JSON string
 */
export function canonicalizeJcs(obj) {
  if (obj === null) return "null";
  
  const type = typeof obj;
  
  if (type === "number") {
    // Numbers: use standard JSON representation (no trailing zeros for integers).
    if (Number.isInteger(obj)) return obj.toString();
    // For floats, use shortest round-trip representation.
    return JSON.stringify(obj);
  }
  
  if (type === "string") return JSON.stringify(obj);
  
  if (type === "boolean") return obj ? "true" : "false";
  
  if (Array.isArray(obj)) {
    const items = obj.map(canonicalizeJcs);
    return "[" + items.join(",") + "]";
  }
  
  if (type === "object") {
    // Sort keys lexicographically.
    const keys = Object.keys(obj).sort();
    const pairs = keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJcs(obj[k]));
    return "{" + pairs.join(",") + "}";
  }
  
  throw new Error("ERR_JCS_UNSUPPORTED_TYPE");
}

// ---------------------------------------------------------------------------
// Task state digest
// ---------------------------------------------------------------------------

/**
 * Compute SHA-256 hex digest of a task state object in JCS canonical form.
 * @param {object} taskStateObj any JSON-serializable task state object
 * @returns {string} hex-encoded SHA-256 digest
 */
export function computeTaskStateDigest(taskStateObj) {
  const canonical = canonicalizeJcs(taskStateObj);
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

// ---------------------------------------------------------------------------
// Signed task envelope
// ---------------------------------------------------------------------------

/**
 * Build a signed A2A task envelope.
 * @param {object} taskObj task payload (must include state field)
 * @param {object} opts { hmacSecret, signerAddress }
 * @returns {object} a2a-task-envelope/v1 object
 */
export function buildSignedTaskEnvelope(taskObj, { hmacSecret = null, signerAddress = DEFAULT_SIGNER_ADDRESS } = {}) {
  if (!taskObj || typeof taskObj !== "object") {
    throw new Error("ERR_ENVELOPE_INVALID_TASK");
  }
  
  const state = taskObj.state;
  if (!state || !TASK_STATES.includes(state)) {
    throw new Error("ERR_ENVELOPE_INVALID_STATE");
  }
  
  // Compute state digest from the full task object in canonical form.
  const stateDigest = computeTaskStateDigest(taskObj);
  
  // Build envelope without HMAC first (for JCS canonicalization).
  const envelopeBase = {
    type: ENVELOPE_TYPE,
    protocol_version: PROTOCOL_VERSION,
    state,
    jcs_canonical: canonicalizeJcs(taskObj),
    state_digest_sha256: stateDigest,
    signer_address: signerAddress,
    recoverable: state === "auth-required",
  };
  
  // Compute detached HMAC if secret provided.
  let jwsDetachedHmac = null;
  if (hmacSecret) {
    const canonicalEnvelope = canonicalizeJcs(envelopeBase);
    jwsDetachedHmac = crypto
      .createHmac("sha256", hmacSecret)
      .update(canonicalEnvelope, "utf8")
      .digest("hex");
  }
  
  return {
    ...envelopeBase,
    jws_detached_hmac: jwsDetachedHmac,
  };
}

// ---------------------------------------------------------------------------
// Task callback dispatch (SSRF-guarded)
// ---------------------------------------------------------------------------

/**
 * Dispatch a task envelope to a pushNotificationConfig callback URL.
 * All callbacks route through safePinnedPost which blocks loopback, RFC 1918,
 * metadata endpoints, ::ffff:, and redirects.
 * @param {string} url target callback URL (https, port 443 only)
 * @param {object} taskEnvelope a2a-task-envelope/v1 object
 * @param {object} opts { secret, postFn }
 * @returns {Promise<{status: number, body: string, headers: object}>}
 */
export async function dispatchTaskCallback(url, taskEnvelope, { secret = null, postFn = null } = {}) {
  if (!url || typeof url !== "string") {
    throw new Error("ERR_CALLBACK_INVALID_URL");
  }
  
  if (!taskEnvelope || typeof taskEnvelope !== "object") {
    throw new Error("ERR_CALLBACK_INVALID_ENVELOPE");
  }
  
  const post = postFn || safePinnedPost;
  
  // Prepare payload with optional signing.
  const opts = {};
  if (secret) {
    opts.signingSecret = secret;
  }
  
  return post(url, taskEnvelope, opts);
}

// ---------------------------------------------------------------------------
// JSON-RPC routing
// ---------------------------------------------------------------------------

/**
 * Route an A2A JSON-RPC request.
 * Supports tasks/send and tasks/get methods.
 * @param {object} rpcBody JSON-RPC request body
 * @param {object} opts { hmacSecret, signerAddress }
 * @returns {object} JSON-RPC response
 */
export function routeA2aTaskJsonRpc(rpcBody, opts = {}) {
  if (!rpcBody || typeof rpcBody !== "object") {
    return {
      jsonrpc: "2.0",
      error: { code: -32600, message: "Invalid Request" },
      id: null,
    };
  }
  
  const method = rpcBody.method;
  const params = rpcBody.params || {};
  const id = rpcBody.id !== undefined ? rpcBody.id : null;
  
  if (method === "tasks/send") {
    // Create a task envelope with submitted state by default.
    const taskState = params.state || "submitted";
    
    try {
      const envelope = buildSignedTaskEnvelope(
        { ...params, state: taskState },
        opts
      );
      
      return {
        jsonrpc: "2.0",
        result: {
          task_id: params.task_id || crypto.randomUUID(),
          envelope,
        },
        id,
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        error: { code: -32602, message: err.message },
        id,
      };
    }
  }
  
  if (method === "tasks/get") {
    // Return state lookup or recoverable error.
    const taskId = params.task_id;
    
    if (!taskId) {
      return {
        jsonrpc: "2.0",
        error: { code: -32602, message: "Missing task_id parameter" },
        id,
      };
    }
    
    // For now, return a mock state lookup. In production, this would query
    // the task store.
    const mockState = {
      task_id: taskId,
      state: "submitted",
      created_at: new Date().toISOString(),
    };
    
    try {
      const envelope = buildSignedTaskEnvelope(mockState, opts);
      
      return {
        jsonrpc: "2.0",
        result: {
          task_id: taskId,
          state: mockState.state,
          envelope,
          recoverable: envelope.recoverable,
        },
        id,
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        error: { code: -32602, message: err.message },
        id,
      };
    }
  }
  
  // Unknown method.
  return {
    jsonrpc: "2.0",
    error: { code: -32601, message: `Method not found: ${method}` },
    id,
  };
}