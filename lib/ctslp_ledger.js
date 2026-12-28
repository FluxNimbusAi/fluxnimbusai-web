/**
 * CTS-LP (CTSLP) 300-second sliding-window budget ledger.
 *
 * Sponsor-commitment keyed micro-USDC reservation with a strict 300s window.
 * Fail-closed semantics: Redis-backed reservations are authoritative; when the
 * KV layer is unavailable and kvRequired=true, callers receive
 * ERR_CTSLP_LEDGER_UNAVAILABLE instead of a silent fallback.
 */

export const CTSLP_WINDOW_SECONDS = 300;
import { hasStatefulLedgerEnv, getActiveStateDriver, createDualStateCmd, createDualStateEval } from "./dual_driver_state.js";

const CTSLP_MEMORY_LEDGER = new Map();

/**
 * Creates an Upstash KV EVAL command helper.
 * Returns null if both KV_REST_API_URL/TOKEN and UPSTASH_REDIS_REST_URL/TOKEN are missing/invalid.
 */
export function createUpstashKvEval() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  
  // Fall back to dual-driver if Upstash not configured but blob JWS available
  if (!url || !token) {
    return createDualStateEval();
  }
  
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:') return null;
  } catch {
    return null;
  }

  return async (script, { keys, args }) => {
    const payload = ["EVAL", script, keys.length, ...keys, ...args];
    const resp = await fetch(url, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(1500),
    });
    if (!resp.ok) throw new Error(`KV EVAL failed: ${resp.status}`);
    const data = await resp.json();
    return data.result;
  };
}

/**
 * Creates an Upstash KV command helper for GET/SET EX.
 */
export function createUpstashKvCmd() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  
  // Fall back to dual-driver if Upstash not configured but blob JWS available
  if (!url || !token) {
    return createDualStateCmd();
  }
  
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:') return null;
  } catch {
    return null;
  }

  return async (cmd, ...args) => {
    const payload = [cmd, ...args];
    const resp = await fetch(url, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(1500),
    });
    if (!resp.ok) throw new Error(`KV CMD failed: ${resp.status}`);
    const data = await resp.json();
    return data.result;
  };
}

// In-memory released-nonce tombstone map for lease revocation.
const CTSLP_REVOKED_NONCES = new Map();

/**
 * Check if a lease nonce has been revoked.
 */
export async function isLeaseRevoked(taskNonce, kvCmd) {
  const key = `ctslp:revoked:${taskNonce.toLowerCase()}`;
  
  // Check in-memory first
  if (CTSLP_REVOKED_NONCES.has(key)) {
    return true;
  }
  
  // Check KV if available
  if (typeof kvCmd === 'function') {
    try {
      const result = await kvCmd('GET', key);
      if (result !== null && result !== undefined) {
        return true;
      }
    } catch {
      // Best effort
    }
  }
  
  return false;
}

/**
 * Mark a lease nonce as revoked.
 */
export async function markLeaseRevoked(taskNonce, kvCmd) {
  const key = `ctslp:revoked:${taskNonce.toLowerCase()}`;
  
  // Set in-memory tombstone
  CTSLP_REVOKED_NONCES.set(key, Date.now());
  
  // Set KV with TTL if available
  if (typeof kvCmd === 'function') {
    try {
      await kvCmd('SET', key, '1', 'EX', 305);
    } catch {
      // Best effort
    }
  }
}


/**
 * Upstash Redis Lua script keyed by KEYS[1] = ctslp:{wallet}:{sponsorCommitment}.
 * Members are "reqId:micros" strings with score = expiry timestamp (nowSec + window).
 */
export const CTSLP_RESERVE_LUA = `
local key = KEYS[1]
local nowSec = tonumber(ARGV[1])
local windowSec = tonumber(ARGV[2])
local capAvMicros = tonumber(ARGV[3])
local reqId = ARGV[4]
local reqMicros = tonumber(ARGV[5])

if not windowSec or windowSec <= 0 then return 'ERR_INVALID_NONCE' end
if not reqId or reqId == '' or string.find(reqId, ':') then return 'ERR_INVALID_NONCE' end
if not reqMicros or reqMicros < 1 or reqMicros > 9007199254740991 or reqMicros ~= math.floor(reqMicros) then return 'ERR_SLICE_EXCEEDED' end
if not capAvMicros or capAvMicros < 0 or capAvMicros > 9007199254740991 or capAvMicros ~= math.floor(capAvMicros) then return 'ERR_SLICE_EXCEEDED' end

redis.call('ZREMRANGEBYSCORE', key, '-inf', nowSec)

local members = redis.call('ZRANGE', key, 0, -1)
local active = 0
for i = 1, #members do
  local m = members[i]
  local prefix = reqId .. ':'
  local plen = string.len(prefix)
  if string.sub(m, 1, plen) == prefix then
    local colon = string.find(m, ':')
    if colon then
      local memberMicros = tonumber(string.sub(m, colon + 1))
      if memberMicros == reqMicros then
        return 'OK'
      else
        return 'ERR_IDEMPOTENCY_AMOUNT_MISMATCH'
      end
    end
  end
  local colon = string.find(m, ':')
  if colon then
    local micros = tonumber(string.sub(m, colon + 1))
    if micros then active = active + micros end
  end
end

if active + reqMicros > capAvMicros then
  return 'ERR_CTSLP_300S_BUDGET_EXHAUSTED'
end

redis.call('ZADD', key, nowSec + windowSec, reqId .. ':' .. reqMicros)
if redis.call('TTL', key) < 300 then redis.call('EXPIRE', key, 360) end
return 'OK'
`;

export const CTSLP_RELEASE_LUA = `
local key = KEYS[1]
local reqId = ARGV[1]
local prefix = reqId .. ':'
local plen = string.len(prefix)
local members = redis.call('ZRANGE', key, 0, -1)
local removed = 0
for i = 1, #members do
  local m = members[i]
  if string.sub(m, 1, plen) == prefix then
    redis.call('ZREM', key, m)
    removed = removed + 1
  end
end
return removed
`;

function validateInputs({ wallet, sponsorCommitment, requestId, amountMicros, capAvMicros }) {
  if (!wallet || typeof wallet !== "string") return "ERR_INVALID_ADDRESS";
  if (!sponsorCommitment || typeof sponsorCommitment !== "string") return "ERR_MALFORMED_ATTESTATION";
  if (!requestId || typeof requestId !== "string" || requestId.includes(":")) return "ERR_INVALID_NONCE";
  if (!Number.isSafeInteger(amountMicros) || amountMicros <= 0) return "ERR_SLICE_EXCEEDED";
  if (!Number.isSafeInteger(capAvMicros) || capAvMicros < 0) return "ERR_SLICE_EXCEEDED";
  return null;
}

export async function reserveCtslpSlice({
  wallet,
  sponsorCommitment,
  requestId,
  amountMicros,
  capAvMicros,
  nowSec,
  kvEval,
  kvRequired = false,
}) {
  const invalid = validateInputs({ wallet, sponsorCommitment, requestId, amountMicros, capAvMicros });
  if (invalid) return { ok: false, httpStatus: 400, code: invalid };

  // Fail-closed: when kvRequired=true but kvEval is missing, reject immediately
  if (kvRequired && typeof kvEval !== "function") {
    return { ok: false, httpStatus: 409, code: "ERR_CTSLP_LEDGER_UNAVAILABLE" };
  }

  if (!Number.isFinite(nowSec)) nowSec = Math.floor(Date.now() / 1000);

  const key = `ctslp:${wallet.toLowerCase()}:${sponsorCommitment.toLowerCase()}`;

  if (typeof kvEval === "function") {
    try {
      const result = await kvEval(CTSLP_RESERVE_LUA, {
        keys: [key],
        args: [nowSec, CTSLP_WINDOW_SECONDS, capAvMicros, requestId, amountMicros],
      });
      if (result === "ERR_CTSLP_300S_BUDGET_EXHAUSTED") {
        return { ok: false, httpStatus: 409, code: "ERR_CTSLP_300S_BUDGET_EXHAUSTED" };
      }
      if (result === "ERR_IDEMPOTENCY_AMOUNT_MISMATCH") {
        return { ok: false, httpStatus: 409, code: "ERR_IDEMPOTENCY_AMOUNT_MISMATCH" };
      }
      if (result === "ERR_INVALID_NONCE" || result === "ERR_SLICE_EXCEEDED") {
        return { ok: false, httpStatus: 400, code: result };
      }
      if (result === "ERR_LEASE_ALREADY_RELEASED" || result === "ERR_MANDATE_REVOKED") {
        return { ok: false, httpStatus: 403, code: result };
      }
      if (result !== "OK") {
        throw new Error(`Unexpected Lua result: ${result}`);
      }
      return { ok: true };
    } catch (err) {
      if (kvRequired) {
        return { ok: false, httpStatus: 409, code: "ERR_CTSLP_LEDGER_UNAVAILABLE" };
      }
      // Fall through to in-memory ledger.
    }
  }

  // In-memory sliding-300s fallback (also used when kvEval omitted).
  const bucket = CTSLP_MEMORY_LEDGER.get(key) || new Map();
  CTSLP_MEMORY_LEDGER.set(key, bucket);

  for (const [id, entry] of bucket.entries()) {
    if (entry.expiresAt <= nowSec) bucket.delete(id);
  }

  let active = 0;
  for (const [id, entry] of bucket.entries()) {
    if (entry.expiresAt <= nowSec) {
      bucket.delete(id);
    } else {
      active += entry.amountMicros;
    }
  }

  // Check for idempotency: same reqId with different amount
  const existing = bucket.get(requestId);
  if (existing && existing.expiresAt > nowSec) {
    if (existing.amountMicros === amountMicros) {
      return { ok: true };
    } else {
      return { ok: false, httpStatus: 409, code: "ERR_IDEMPOTENCY_AMOUNT_MISMATCH" };
    }
  }

  if (active + amountMicros > capAvMicros) {
    return { ok: false, httpStatus: 409, code: "ERR_CTSLP_300S_BUDGET_EXHAUSTED" };
  }

  bucket.set(requestId, { amountMicros, expiresAt: nowSec + CTSLP_WINDOW_SECONDS });
  return { ok: true };
}

export async function releaseCtslpSlice({ wallet, sponsorCommitment, requestId, kvEval, kvRem }) {
  const key = `ctslp:${wallet.toLowerCase()}:${sponsorCommitment.toLowerCase()}`;
  const bucket = CTSLP_MEMORY_LEDGER.get(key);
  if (bucket) {
    bucket.delete(requestId);
    if (bucket.size === 0) CTSLP_MEMORY_LEDGER.delete(key);
  }

  // Prefer kvEval with CTSLP_RELEASE_LUA for proper ZSET release; fall back to kvRem only when kvEval absent
  if (typeof kvEval === "function") {
    try {
      await kvEval(CTSLP_RELEASE_LUA, { keys: [key], args: [requestId] });
    } catch {
      // Cleanup is best-effort; memory ledger already updated.
    }
  } else if (typeof kvRem === "function") {
    try {
      await kvRem(key, requestId);
    } catch {
      // Cleanup is best-effort; memory ledger already updated.
    }
  }

  return { ok: true };
}

export function resetCtslpMemoryLedger() {
  CTSLP_MEMORY_LEDGER.clear();
  CTSLP_REVOKED_NONCES.clear();
}

/**
 * Returns true if either KV_REST_API_URL/TOKEN or UPSTASH_REDIS_REST_URL/TOKEN are both set.
 */
export function hasUpstashKvEnv() {
  return Boolean(
    (process.env.KV_REST_API_URL && process.env.KV_REST_API_TOKEN) ||
    (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN) ||
    hasStatefulLedgerEnv()
  );
}
