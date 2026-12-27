/**
 * lib/dual_driver_state.js
 * Pure Node stdlib (crypto + fetch) dual-driver state layer for TandaBill CTSLP.
 * Law S0 clean: no external deps, pure UTF-8 LF.
 */

"use strict";

import crypto from "node:crypto";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const JWS_HEADER = { alg: "HS256", typ: "TANDA-STATE-JWS+JWT" };
const BLOB_API = "https://blob.vercel-storage.com";
const HEARTBEAT_KEY = "omni:poller:heartbeat_epoch";
const HEARTBEAT_PATH = "dual-state/omni-poller-heartbeat-epoch.jws";

// ---------------------------------------------------------------------------
// Base64url helpers (no padding)
// ---------------------------------------------------------------------------

function b64uEncode(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecode(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + "=".repeat(pad), "base64");
}

// ---------------------------------------------------------------------------
// SHA-256 hex digest helper
// ---------------------------------------------------------------------------

function sha256hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

// ---------------------------------------------------------------------------
// Signing secret resolution
// ---------------------------------------------------------------------------

function resolveSigningSecret() {
  const raw = process.env.CTSLP_JWS_SIGNING_SECRET || process.env.GRADER_CAPABILITY_SECRET || "";
  return typeof raw === "string" ? raw.trim() : "";
}

// ---------------------------------------------------------------------------
// Environment capability detection
// ---------------------------------------------------------------------------

function hasUpstashKvEnv() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  return !!(url && token && /^https:\/\//.test(url));
}

function hasSignedJwsBlobEnv() {
  return !!(process.env.BLOB_READ_WRITE_TOKEN && resolveSigningSecret());
}

function hasStatefulLedgerEnv() {
  return hasUpstashKvEnv() || hasSignedJwsBlobEnv();
}

// ---------------------------------------------------------------------------
// Driver selection
// ---------------------------------------------------------------------------

function getActiveStateDriver() {
  if (hasUpstashKvEnv()) return "upstash_kv";
  if (hasSignedJwsBlobEnv()) return "signed_jws_blob_ledger";
  return "unconfigured";
}

// ---------------------------------------------------------------------------
// Key-to-blob-path mapping
// ---------------------------------------------------------------------------

function keyToBlobPath(key) {
  if (key === HEARTBEAT_KEY) return HEARTBEAT_PATH;
  if (key.startsWith("ctslp:revoked:") || key.startsWith("ctslp:mandate_revoked:")) {
    return "dual-state/revocations/" + sha256hex(key).slice(0, 32) + ".jws";
  }
  if (key.startsWith("ctslp:lease:")) {
    return "dual-state/leases/" + sha256hex(key).slice(0, 32) + ".jws";
  }
  return "dual-state/kv/" + sha256hex(key).slice(0, 32) + ".jws";
}

// ---------------------------------------------------------------------------
// JWS signing / verification (HS256)
// ---------------------------------------------------------------------------

function signStateJws({ key, val, seq = 1, iat, exp }, secret) {
  if (!secret) throw new Error("ERR_STATE_JWS_SIGNING_KEY_MISSING");
  const header = b64uEncode(JSON.stringify(JWS_HEADER));
  const payload = b64uEncode(JSON.stringify({ key, val, seq, iat, exp }));
  const sigInput = header + "." + payload;
  const sig = crypto.createHmac("sha256", secret).update(sigInput).digest();
  return sigInput + "." + b64uEncode(sig);
}

function verifyStateJws(token, secret, nowSec) {
  if (!token || typeof token !== "string") throw new Error("ERR_STATE_JWS_TAMPERED");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("ERR_STATE_JWS_TAMPERED");

  const [header, payload, sigB64u] = parts;
  const expectedSig = crypto.createHmac("sha256", secret).update(header + "." + payload).digest();
  const actualSig = b64uDecode(sigB64u);

  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    throw new Error("ERR_STATE_JWS_TAMPERED");
  }

  let parsed;
  try {
    parsed = JSON.parse(b64uDecode(payload).toString("utf8"));
  } catch (_) {
    throw new Error("ERR_STATE_JWS_TAMPERED");
  }

  if (parsed.exp && parsed.exp <= nowSec) return null; // expired
  return parsed;
}

// ---------------------------------------------------------------------------
// Vercel Blob JWS read/write helpers
// ---------------------------------------------------------------------------

async function blobPutJws(pathname, jws, token) {
  const url = BLOB_API + "/" + pathname;
  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: "Bearer " + token,
      "x-api-version": "7",
      "x-add-random-suffix": "0",
      "x-allow-overwrite": "1",
      "x-cache-control-max-age": "0",
      "Content-Type": "application/jose",
    },
    body: jws,
  });
  if (!res.ok) throw new Error("ERR_BLOB_PUT_FAILED:" + res.status);
  return res.json();
}

async function blobGetJws(pathname, token) {
  const queryPrefix = pathname === HEARTBEAT_PATH ? "dual-state/omni-poller-heartbeat" : pathname;
  const listUrl = BLOB_API + "?prefix=" + encodeURIComponent(queryPrefix) + "&limit=5";
  const listRes = await fetch(listUrl, {
    headers: { Authorization: "Bearer " + token, "x-api-version": "7" },
  });
  if (!listRes.ok) return null;
  const listing = await listRes.json();
  const blobs = Array.isArray(listing) ? listing : (listing && Array.isArray(listing.blobs) ? listing.blobs : []);
  let exact = blobs.find((b) => b.pathname === pathname);
  if (!exact && pathname === HEARTBEAT_PATH) {
    exact = blobs.find((b) => b.pathname === "dual-state/omni-poller-heartbeat_epoch.jws");
  }
  if (!exact) return null;
  const dlUrl = (exact.downloadUrl || exact.url) + "?ts=" + Date.now();
  const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache" } });
  if (!getRes.ok) return null;
  return getRes.text();
}

// ---------------------------------------------------------------------------
// Dual-state command helper (Upstash cmd or Blob JWS fallback)
// ---------------------------------------------------------------------------

function createDualStateCmd() {
  // Upstash KV path: delegate to @upstash/redis if configured
  if (hasUpstashKvEnv()) {
    const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
    const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
    return async function upstashCmd(cmd, ...args) {
      const res = await fetch(url, {
        method: "POST",
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
        body: JSON.stringify([cmd, ...args]),
      });
      if (!res.ok) throw new Error("ERR_UPSTASH_CMD:" + res.status);
      const data = await res.json();
      return data.result;
    };
  }

  // Signed JWS Blob ledger path
  if (hasSignedJwsBlobEnv()) {
    const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
    const secret = resolveSigningSecret();
    return async function blobCmd(cmd, ...args) {
      switch (cmd.toUpperCase()) {
        case "GET": {
          const key = args[0];
          const path = keyToBlobPath(key);
          const jws = await blobGetJws(path, blobToken);
          if (!jws) return null;
          try {
            const payload = verifyStateJws(jws, secret, Math.floor(Date.now() / 1000));
            return payload ? (typeof payload.val === "string" ? payload.val : JSON.stringify(payload.val)) : null;
          } catch (_) {
            return null;
          }
        }
        case "SET": {
          const key = args[0];
          const val = args[1];
          const hasNx = args.some((a) => String(a).toUpperCase() === "NX");
          // Find EX ttlSec: look for "EX" followed by number
          let exTtl = null;
          for (let i = 2; i < args.length - 1; i++) {
            if (String(args[i]).toUpperCase() === "EX") { exTtl = Number(args[i + 1]); break; }
          }
          const nowSec = Math.floor(Date.now() / 1000);
          if (hasNx) {
            const path = keyToBlobPath(key);
            const existing = await blobGetJws(path, blobToken);
            if (existing) {
              try {
                const existingPayload = verifyStateJws(existing, secret, nowSec);
                if (existingPayload) return "OK";
              } catch (_) { /* tampered/expired — proceed with write */ }
            }
          }
          const jws = signStateJws(
            { key, val, seq: 1, iat: nowSec, exp: exTtl ? nowSec + exTtl : undefined },
            secret
          );
          await blobPutJws(keyToBlobPath(key), jws, blobToken);
          return "OK";
        }
        case "DEL": {
          const key = args[0];
          // Write an expired JWS to mark deletion
          const nowSec = Math.floor(Date.now() / 1000);
          const jws = signStateJws(
            { key, val: null, seq: 1, iat: nowSec, exp: nowSec - 1 },
            secret
          );
          await blobPutJws(keyToBlobPath(key), jws, blobToken);
          return "OK";
        }
        case "EXISTS": {
          const key = args[0];
          const path = keyToBlobPath(key);
          const jws = await blobGetJws(path, blobToken);
          if (!jws) return 0;
          try {
            const payload = verifyStateJws(jws, secret, Math.floor(Date.now() / 1000));
            return payload ? 1 : 0;
          } catch (_) {
            return 0;
          }
        }
        default:
          throw new Error("ERR_UNSUPPORTED_CMD:" + cmd);
      }
    };
  }

  return null; // unconfigured
}

// ---------------------------------------------------------------------------
// Dual-state eval helper (Upstash EVAL or Blob JWS lease sliding-window)
// ---------------------------------------------------------------------------

function createDualStateEval() {
  // Upstash KV path: delegate EVAL to @upstash/redis REST if configured
  if (hasUpstashKvEnv()) {
    const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
    const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
    return async function upstashEval(script, opts) {
      const res = await fetch(url, {
        method: "POST",
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
        body: JSON.stringify(["EVAL", script, (opts.keys || []).length, ...(opts.keys || []), ...(opts.args || [])]),
      });
      if (!res.ok) throw new Error("ERR_UPSTASH_EVAL:" + res.status);
      const data = await res.json();
      return data.result;
    };
  }

  // Signed JWS Blob ledger path: sliding-300s lease reserve/release
  if (hasSignedJwsBlobEnv()) {
    const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
    const secret = resolveSigningSecret();
    return async function blobEval(script, opts) {
      const keys = opts.keys || [];
      const args = opts.args || [];
      const nowSec = Math.floor(Date.now() / 1000);

      // Detect release via ZREM|release pattern
      const isRelease = /ZREM|release/i.test(script);

      if (isRelease) {
        const key = keys[0];
        const reqId = String(args[0] || "");
        const path = keyToBlobPath(key);
        const existingJws = await blobGetJws(path, blobToken);
        let entries = {};
        if (existingJws) {
          try {
            const payload = verifyStateJws(existingJws, secret, nowSec);
            if (payload && payload.val && typeof payload.val === "object" && payload.val.entries) {
              entries = payload.val.entries;
            }
          } catch (_) { /* tampered — start fresh */ }
        }
        delete entries[reqId];
        const jws = signStateJws(
          { key, val: { entries }, seq: 1, iat: nowSec, exp: nowSec + 360 },
          secret
        );
        await blobPutJws(path, jws, blobToken);
        return 1;
      }

      // Reserve: sliding-window budget enforcement
      const key = keys[0];
      const nowArg = Number(args[0]) || nowSec;
      const winSec = Number(args[1]) || 300;
      const capAvMicros = Number(args[2]);
      const reqId = String(args[3] || "");
      const reqMicros = Number(args[4]);
      const path = keyToBlobPath(key);

      // Fetch existing entries (default {})
      let entries = {};
      const existingJws = await blobGetJws(path, blobToken);
      if (existingJws) {
        try {
          const payload = verifyStateJws(existingJws, secret, nowSec);
          if (payload && payload.val && typeof payload.val === "object" && payload.val.entries) {
            entries = payload.val.entries;
          }
        } catch (_) { /* tampered — start fresh */ }
      }

      // Prune expired entries
      for (const id of Object.keys(entries)) {
        if (entries[id].exp <= nowArg) delete entries[id];
      }

      // Idempotency check
      if (entries[reqId]) {
        return entries[reqId].micros === reqMicros ? "OK" : "ERR_IDEMPOTENCY_AMOUNT_MISMATCH";
      }

      // Sum active micros
      let activeSum = 0;
      for (const id of Object.keys(entries)) {
        activeSum += Number(entries[id].micros || 0);
      }

      // Budget exhaustion check
      if (activeSum + reqMicros > capAvMicros) {
        return "ERR_CTSLP_300S_BUDGET_EXHAUSTED";
      }

      // Set new entry
      entries[reqId] = { micros: reqMicros, exp: nowArg + winSec };
      const jws = signStateJws(
        { key, val: { entries }, seq: 1, iat: nowSec, exp: nowArg + 360 },
        secret
      );
      await blobPutJws(path, jws, blobToken);
      return "OK";
    };
  }

  return null; // unconfigured
}

// ---------------------------------------------------------------------------
// Revocation listing
// ---------------------------------------------------------------------------

async function listRevocationsJws(limit = 100) {
  if (!hasSignedJwsBlobEnv()) return [];
  const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
  const secret = resolveSigningSecret();
  const nowSec = Math.floor(Date.now() / 1000);

  const listUrl = BLOB_API + "?prefix=" + encodeURIComponent("dual-state/revocations/") + "&limit=" + limit;
  const listRes = await fetch(listUrl, {
    headers: { Authorization: "Bearer " + blobToken, "x-api-version": "7" },
  });
  if (!listRes.ok) return [];
  const listing = await listRes.json();
  const blobs = Array.isArray(listing) ? listing : (listing && Array.isArray(listing.blobs) ? listing.blobs : []);

  const records = [];
  for (const b of blobs) {
    try {
      const dlUrl = (b.downloadUrl || b.url) + "?ts=" + Date.now();
      const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache" } });
      if (!getRes.ok) continue;
      const jwsText = await getRes.text();
      const payload = verifyStateJws(jwsText, secret, nowSec);
      if (payload) records.push(payload);
    } catch (_) {
      // skip tampered or expired
    }
  }

  // Sort by iat descending
  records.sort((a, b) => (b.iat || 0) - (a.iat || 0));
  return records;
}

// ---------------------------------------------------------------------------
// CTSLP slice helpers (reserve/release parity wrappers)
// ---------------------------------------------------------------------------

async function reserveCtslpSlice(deps, key, nowArg, winSec, capAvMicros, reqId, reqMicros) {
  const evalFn = deps.evalFn;
  const script = "RESERVE ctslp slice";
  return evalFn(script, { keys: [key], args: [nowArg, winSec, capAvMicros, reqId, reqMicros] });
}

async function releaseCtslpSlice(deps, key, reqId) {
  const evalFn = deps.evalFn;
  const script = "ZREM release ctslp slice";
  return evalFn(script, { keys: [key], args: [reqId] });
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

export {
  JWS_HEADER,
  BLOB_API,
  HEARTBEAT_KEY,
  HEARTBEAT_PATH,
  b64uEncode,
  b64uDecode,
  resolveSigningSecret,
  hasUpstashKvEnv,
  hasSignedJwsBlobEnv,
  hasStatefulLedgerEnv,
  getActiveStateDriver,
  keyToBlobPath,
  signStateJws,
  verifyStateJws,
  blobPutJws,
  blobGetJws,
  createDualStateCmd,
  createDualStateEval,
  listRevocationsJws,
  reserveCtslpSlice,
  releaseCtslpSlice,
};