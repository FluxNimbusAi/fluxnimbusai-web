/**
 * CTS-LP (CTSLP) 300-second sliding-window budget ledger.
 *
 * Sponsor-commitment keyed micro-USDC reservation with a strict 300s window.
 * Fail-closed semantics: Redis-backed reservations are authoritative; when the
 * KV layer is unavailable and kvRequired=true, callers receive
 * ERR_CTSLP_LEDGER_UNAVAILABLE instead of a silent fallback.
 */

export const CTSLP_WINDOW_SECONDS = 300;

const CTSLP_MEMORY_LEDGER = new Map();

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

redis.call('ZREMRANGEBYSCORE', key, '-inf', nowSec)

local members = redis.call('ZRANGE', key, 0, -1)
local active = 0
for i = 1, #members do
  local m = members[i]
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
redis.call('EXPIRE', key, 360)
return 'OK'
`;

function validateInputs({ wallet, sponsorCommitment, requestId, amountMicros, capAvMicros }) {
  if (!wallet || typeof wallet !== "string") return "ERR_INVALID_ADDRESS";
  if (!sponsorCommitment || typeof sponsorCommitment !== "string") return "ERR_MALFORMED_ATTESTATION";
  if (!requestId || typeof requestId !== "string") return "ERR_INVALID_NONCE";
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
  for (const entry of bucket.values()) active += entry.amountMicros;

  if (active + amountMicros > capAvMicros) {
    return { ok: false, httpStatus: 409, code: "ERR_CTSLP_300S_BUDGET_EXHAUSTED" };
  }

  bucket.set(requestId, { amountMicros, expiresAt: nowSec + CTSLP_WINDOW_SECONDS });
  return { ok: true };
}

export async function releaseCtslpSlice({ wallet, sponsorCommitment, requestId, kvRem }) {
  const key = `ctslp:${wallet.toLowerCase()}:${sponsorCommitment.toLowerCase()}`;
  const bucket = CTSLP_MEMORY_LEDGER.get(key);
  if (bucket) {
    bucket.delete(requestId);
    if (bucket.size === 0) CTSLP_MEMORY_LEDGER.delete(key);
  }

  if (typeof kvRem === "function") {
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
}
