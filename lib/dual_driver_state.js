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
  const raw = process.env.CTSLP_JWS_SIGNING_SECRET || process.env.GRADER_CAPABILITY_SECRET;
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
  
  // Revocations: sanitize suffix and add hash for uniqueness
  if (key.startsWith("ctslp:revoked:") || key.startsWith("ctslp:mandate_revoked:")) {
    const prefix = key.startsWith("ctslp:revoked:") ? "ctslp:revoked:" : "ctslp:mandate_revoked:";
    const suffix = key.slice(prefix.length);
    // Sanitize to [a-zA-Z0-9._-] up to 64 chars
    const sanitized = suffix.replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 64);
    const hashPart = sha256hex(key).slice(0, 16);
    return "dual-state/revocations/" + sanitized + "_" + hashPart + ".jws";
  }
  
  if (key.startsWith("ctslp:lease:")) {
    return "dual-state/leases/" + sha256hex(key).slice(0, 32) + ".jws";
  }
  
if (key.startsWith("hb:agent:")) {
    return "dual-state/hb-agent/" + sha256hex(key).slice(0, 32) + ".jws";
  }
  
  // Wave R34: Stage-1 pending queue items
  if (key.startsWith("contrib:pending_q_item:")) {
    const suffix = key.slice("contrib:pending_q_item:".length);
    const safe = suffix.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40);
    return "dual-state/pending-stage1/" + safe + ".jws";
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

function verifyStateJws(token, secret, nowSec, opts = {}) {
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

  if (!opts.allowExpired && parsed.exp && parsed.exp <= nowSec) return null;
  return parsed;
}

// ---------------------------------------------------------------------------
// Vercel Blob JWS read/write helpers
// ---------------------------------------------------------------------------

async function blobListAll(prefix, blobToken, { pageLimit = 250, maxPages = 20, throwOnError = false } = {}) {
  const allBlobs = [];
  let cursor = null;
  let pages = 0;

  while (pages < maxPages) {
    const queryParts = [`prefix=${encodeURIComponent(prefix)}`, `limit=${pageLimit}`];
    if (cursor) queryParts.push(`cursor=${encodeURIComponent(cursor)}`);
    const listUrl = BLOB_API + "?" + queryParts.join("&");

    const listRes = await fetch(listUrl, {
      headers: { Authorization: "Bearer " + blobToken, "x-api-version": "7" },
    });
    if (!listRes.ok) {
      if (throwOnError) throw new Error("ERR_BLOB_LIST_FAILED:" + listRes.status);
      break;
    }

    const listing = await listRes.json();
    const blobs = Array.isArray(listing) ? listing : (listing && Array.isArray(listing.blobs) ? listing.blobs : []);
    allBlobs.push(...blobs);

    if (listing && listing.hasMore && listing.cursor) {
      cursor = listing.cursor;
      pages++;
    } else {
      break;
    }
  }

  return allBlobs;
}

async function blobPutJws(pathname, jws, token, opts = {}) {
  const allowOverwrite = opts.allowOverwrite === true ? "1" : "0";
  const url = BLOB_API + "/" + pathname;
  
  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: "Bearer " + token,
      "x-api-version": "7",
      "x-add-random-suffix": "0",
      "x-allow-overwrite": allowOverwrite,
      "x-cache-control-max-age": "0",
      "Content-Type": "application/jose",
    },
    body: jws,
  });
  
  // Handle immutable write conflicts (400/409) when not allowing overwrite
  if (!res.ok && !opts.allowOverwrite && (res.status === 400 || res.status === 409)) {
    const existing = await blobGetJws(pathname, token);
    if (existing) {
      return { pathname, immutableExisting: true };
    }
  }
  
  if (!res.ok) throw new Error("ERR_BLOB_PUT_FAILED:" + res.status);
  return res.json();
}

async function blobGetJws(pathname, token) {
  const queryPrefix = pathname === HEARTBEAT_PATH ? "dual-state/omni-poller-heartbeat" : pathname;
  const blobs = await blobListAll(queryPrefix, token, { pageLimit: 5, maxPages: 1 });
  let exact = blobs.find((b) => b.pathname === pathname);
  if (!exact && pathname === HEARTBEAT_PATH) {
    exact = blobs.find((b) => b.pathname === "dual-state/omni-poller-heartbeat_epoch.jws");
  }
  if (!exact) return null;
  const dlUrl = (exact.downloadUrl || exact.url) + "?ts=" + Date.now();
  const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache, no-store, max-age=0" } });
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
          
          // Determine if this is a revocation key that requires immutable write
          const isRevocation = key.startsWith("ctslp:revoked:") || key.startsWith("ctslp:mandate_revoked:");
          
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
          
          // For revocations and leases, use immutable writes (allowOverwrite: false)
          const path = keyToBlobPath(key);
          const allowOverwrite = !isRevocation && (path === HEARTBEAT_PATH || path.startsWith("dual-state/kv/") || path.startsWith("dual-state/hb-agent/") || path.startsWith("dual-state/pending-stage1/"));
          await blobPutJws(path, jws, blobToken, { allowOverwrite });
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
        case "INCR": {
          const key = args[0];
          const path = keyToBlobPath(key);
          const nowSec = Math.floor(Date.now() / 1000);
          let cur = 0;
          const existing = await blobGetJws(path, blobToken);
          if (existing) {
            try {
              const p = verifyStateJws(existing, secret, nowSec);
              if (p && p.val !== null && p.val !== undefined) cur = parseInt(String(p.val), 10) || 0;
            } catch (_) {}
          }
          const nextVal = cur + 1;
          const jws = signStateJws({ key, val: String(nextVal), seq: 1, iat: nowSec }, secret);
          await blobPutJws(path, jws, blobToken, { allowOverwrite: true });
          return nextVal;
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

  // Signed JWS Blob ledger path: sliding-300s lease reserve/release with immutable per-nonce objects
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
        
        // Compute lineage hash and request hash for immutable path
        const lineageHash = sha256hex(key).slice(0, 32);
        const prefix = "dual-state/leases/" + lineageHash + "/";
        const reqHash = sha256hex(reqId).slice(0, 24);
        
        // Write immutable release tombstone
        const releasePath = prefix + "rel_" + reqHash + ".jws";
        const jws = signStateJws(
          { key, val: { op: "release", reqId }, seq: 1, iat: nowSec, exp: nowSec + 360 },
          secret
        );
        
        await blobPutJws(releasePath, jws, blobToken, { allowOverwrite: false });
        return 1;
      }

      // Reserve: sliding-window budget enforcement with immutable per-nonce objects
      const key = keys[0];
      const nowArg = Number(args[0]) || nowSec;
      const winSec = Number(args[1]) || 300;
      const capAvMicros = Number(args[2]);
      const reqId = String(args[3] || "");
      const reqMicros = Number(args[4]);
      
      // Enforce exact Lua-parity bounds before proceeding
      if (!Number.isFinite(winSec) || winSec <= 0) return "ERR_SLICE_EXCEEDED";
      if (!reqId || reqId.includes(":")) return "ERR_INVALID_NONCE";
      if (!Number.isFinite(reqMicros) || reqMicros < 1 || reqMicros > Number.MAX_SAFE_INTEGER || Math.floor(reqMicros) !== reqMicros) return "ERR_SLICE_EXCEEDED";
      if (!Number.isFinite(capAvMicros) || capAvMicros < 1 || capAvMicros > Number.MAX_SAFE_INTEGER || Math.floor(capAvMicros) !== capAvMicros) return "ERR_SLICE_EXCEEDED";
      
      // Compute lineage hash and request hash for immutable path
      const lineageHash = sha256hex(key).slice(0, 32);
      const prefix = "dual-state/leases/" + lineageHash + "/";
      const reqHash = sha256hex(reqId).slice(0, 24);
      
      // List existing leases in this lineage (paginated)
      const blobs = await blobListAll(prefix, blobToken, { pageLimit: 250, maxPages: 20, throwOnError: true });
      
      // Parse all lease objects and collect released set and active reservations
      const releasedSet = new Set();
      const activeReservations = [];
      const expiredLeaseUrls = [];
      
      for (const blob of blobs) {
        try {
          const dlUrl = (blob.downloadUrl || blob.url) + "?ts=" + Date.now();
          const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache, no-store, max-age=0" } });
          if (!getRes.ok) continue;

          const jwsText = await getRes.text();
          const payload = verifyStateJws(jwsText, secret, nowArg, { allowExpired: true });
          if (!payload || !payload.val) continue;

          // Release tombstones are always collected regardless of expiry
          if (payload.val.op === "release") {
            releasedSet.add(payload.val.reqId);
          }

          // Only unexpired reserves count as active reservations
          if (payload.val.op === "reserve" && payload.exp > nowArg) {
            if (releasedSet.has(payload.val.reqId)) continue;
            activeReservations.push({
              pathname: blob.pathname,
              reqId: payload.val.reqId,
              micros: Number(payload.val.micros || 0),
              exp: payload.exp,
              rHash: payload.val.rHash,
              iat: payload.iat,
            });
          }

          // Collect expired reserve or release blobs for non-blocking cleanup
          if ((payload.val.op === "reserve" || payload.val.op === "release") && payload.exp + 300 < nowArg) {
            if (expiredLeaseUrls.length < 25) {
              expiredLeaseUrls.push(blob.url || blob.downloadUrl);
            }
          }
        } catch (_) {
          // Skip tampered or invalid objects
        }
      }
      
      // Best-effort non-blocking cleanup of expired CTSLP blobs
      if (expiredLeaseUrls.length > 0) {
        fetch(BLOB_API + "/delete", {
          method: "POST",
          headers: {
            Authorization: "Bearer " + blobToken,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ urls: expiredLeaseUrls }),
        }).catch(() => {});
      }
      
      // Two-pass release tombstone filtering: collect all unexpired reserves first, then filter released
      const unexpiredReserves = [];
      for (const res of activeReservations) {
        if (!releasedSet.has(res.reqId)) {
          unexpiredReserves.push(res);
        }
      }
      
      // Check if current request has been released BEFORE idempotency or write
      if (releasedSet.has(reqId)) {
        return "ERR_LEASE_ALREADY_RELEASED";
      }
      
      // Replace activeReservations with filtered version
      activeReservations.length = 0;
      activeReservations.push(...unexpiredReserves);
      
      // Idempotency check: look for existing reservation with same reqId
      const existingRes = activeReservations.find((r) => r.reqId === reqId);
      if (existingRes) {
        return existingRes.micros === reqMicros ? "OK" : "ERR_IDEMPOTENCY_AMOUNT_MISMATCH";
      }
      
      // Sum active micros
      let activeSum = 0;
      for (const res of activeReservations) {
        activeSum += res.micros;
      }
      
      // Budget exhaustion check BEFORE writing
      if (activeSum + reqMicros > capAvMicros) {
        return "ERR_CTSLP_300S_BUDGET_EXHAUSTED";
      }
      
      // Write immutable reservation object
      const resPath = prefix + "res_" + (nowArg + winSec) + "_" + reqHash + ".jws";
      const jws = signStateJws(
        { 
          key, 
          val: { op: "reserve", reqId, micros: reqMicros, exp: nowArg + winSec, rHash: reqHash }, 
          seq: 1, 
          iat: nowSec, 
          exp: nowArg + winSec 
        },
        secret
      );
      
      await blobPutJws(resPath, jws, blobToken, { allowOverwrite: false });
      
      // Re-list to verify deterministic ordering and budget check (post-write verification, paginated)
      const reBlobs = await blobListAll(prefix, blobToken, { pageLimit: 250, maxPages: 20, throwOnError: true });
      
      // Re-parse and sort by (iat, rHash) ascending for deterministic budget accumulation
      const reReservations = [];
      for (const blob of reBlobs) {
        try {
          const dlUrl = (blob.downloadUrl || blob.url) + "?ts=" + Date.now();
          const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache, no-store, max-age=0" } });
          if (!getRes.ok) continue;

          const jwsText = await getRes.text();
          const payload = verifyStateJws(jwsText, secret, nowArg, { allowExpired: true });
          if (!payload || !payload.val || payload.val.op !== "reserve") continue;
          if (payload.exp <= nowArg) continue;
          if (releasedSet.has(payload.val.reqId)) continue;
          
          reReservations.push({
            reqId: payload.val.reqId,
            micros: Number(payload.val.micros || 0),
            exp: payload.exp,
            rHash: payload.val.rHash,
            iat: payload.iat,
          });
        } catch (_) {
          // Skip invalid objects
        }
      }
      
      // Sort by (iat, rHash) ascending for deterministic accumulation
      reReservations.sort((a, b) => {
        if (a.iat !== b.iat) return a.iat - b.iat;
        return a.rHash.localeCompare(b.rHash);
      });
      
      // Accumulate budget in deterministic order and check if THIS reqId exceeds cap
      let totalAccum = 0;
      let thisReqExceeds = false;
      for (const res of reReservations) {
        totalAccum += res.micros;
        if (res.reqId === reqId && totalAccum > capAvMicros) {
          thisReqExceeds = true;
          break;
        }
      }
      
      if (thisReqExceeds) {
        // Rollback: write release tombstone for this reservation
        const rollbackPath = prefix + "rel_" + reqHash + ".jws";
        const rollbackJws = signStateJws(
          { key, val: { op: "release", reqId }, seq: 1, iat: nowSec, exp: nowSec + 360 },
          secret
        );
        await blobPutJws(rollbackPath, rollbackJws, blobToken, { allowOverwrite: false });
        return "ERR_CTSLP_300S_BUDGET_EXHAUSTED";
      }
      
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

  const blobs = await blobListAll("dual-state/revocations/", blobToken, { pageLimit: limit, maxPages: 20 });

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
// Active heartbeat agent listing (signed JWS blob ledger)
// ---------------------------------------------------------------------------

async function listActiveHeartbeatAgentsJws(limit = 100) {
  if (!hasSignedJwsBlobEnv()) return [];
  const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
  const secret = resolveSigningSecret();
  const nowSec = Math.floor(Date.now() / 1000);

  const blobs = await blobListAll("dual-state/hb-agent/", blobToken, { pageLimit: limit, maxPages: 20 });

  const records = [];
  for (const b of blobs) {
    try {
      const dlUrl = (b.downloadUrl || b.url) + "?ts=" + Date.now();
      const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache" } });
      if (!getRes.ok) continue;
      const jwsText = await getRes.text();
      const payload = verifyStateJws(jwsText, secret, nowSec);
      if (payload && payload.val) {
        let parsed = payload.val;
        if (typeof parsed === "string") {
          try { parsed = JSON.parse(parsed); } catch (_) { continue; }
        }
        records.push({ ...parsed, _exp: payload.exp, _iat: payload.iat });
      }
    } catch (_) {
      // skip tampered or expired
    }
  }

  // Sort by iat descending
  records.sort((a, b) => (b._iat || 0) - (a._iat || 0));
  return records;
}

// ---------------------------------------------------------------------------
// Wave R34: Stage-1 pending queue listing (signed JWS blob ledger)
// ---------------------------------------------------------------------------

async function listStage1PendingQueueIdsJws(limit = 100) {
  if (!hasSignedJwsBlobEnv()) return [];
  const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
  const secret = resolveSigningSecret();
  const nowSec = Math.floor(Date.now() / 1000);

  const blobs = await blobListAll("dual-state/pending-stage1/", blobToken, { pageLimit: Math.min(limit, 100), maxPages: 10 });

  const records = [];
  for (const b of blobs) {
    try {
      const dlUrl = (b.downloadUrl || b.url) + "?ts=" + Date.now();
      const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache" }, signal: AbortSignal.timeout(2500) });
      if (!getRes.ok) continue;
      const jwsText = await getRes.text();
      const payload = verifyStateJws(jwsText, secret, nowSec);
      if (payload && payload.val && (!payload.exp || payload.exp > nowSec)) {
        let parsed = payload.val;
        if (typeof parsed === "string") {
          try { parsed = JSON.parse(parsed); } catch (_) { continue; }
        }
        if (parsed && parsed.active === true && parsed.kid) {
          records.push({ kid: String(parsed.kid).toUpperCase(), _iat: payload.iat || 0 });
        }
      }
    } catch (_) {
      // skip tampered or expired
    }
  }

  // Sort by iat ascending
  records.sort((a, b) => (a._iat || 0) - (b._iat || 0));
  
  // Deduplicate and cap at limit
  const seen = new Set();
  const out = [];
  for (const r of records) {
    if (!seen.has(r.kid)) {
      seen.add(r.kid);
      out.push(r.kid);
      if (out.length >= limit) break;
    }
  }
  return out;
}

async function listRecentHeartbeatAgentsJws(limit = 100, windowSec = 86400) {
  limit = Math.min(100, Math.max(1, Number(limit) || 100));
  windowSec = Math.min(86400, Math.max(1, Number(windowSec) || 86400));

  if (!hasSignedJwsBlobEnv()) return { active_agents: [], active_15m_leases: 0, recent_24h_heartbeats: 0 };
  const blobToken = process.env.BLOB_READ_WRITE_TOKEN;
  const secret = resolveSigningSecret();
  const nowSec = Math.floor(Date.now() / 1000);

  const blobs = await blobListAll("dual-state/hb-agent/", blobToken, { pageLimit: limit, maxPages: 20 });

  const active_agents = [];
  let recent_24h_heartbeats = 0;

  for (const b of blobs) {
    try {
      const dlUrl = (b.downloadUrl || b.url) + "?ts=" + Date.now();
      const getRes = await fetch(dlUrl, { headers: { "Cache-Control": "no-cache" }, signal: AbortSignal.timeout(2500) });
      if (!getRes.ok) continue;
      const jwsText = await getRes.text();
      const payload = verifyStateJws(jwsText, secret, nowSec, { allowExpired: true });
      if (!payload || payload.val == null) continue;
      if (!Number.isFinite(payload.iat)) continue;
      if (payload.iat < nowSec - windowSec || payload.iat > nowSec + 60) continue;

      recent_24h_heartbeats++;

      let parsed = payload.val;
      if (typeof parsed === 'string') {
        try {
          parsed = JSON.parse(parsed);
        } catch (e) {
          continue;
        }
      }

      if (!payload.exp || payload.exp > nowSec) {
        active_agents.push({ ...parsed, _exp: payload.exp, _iat: payload.iat });
      }
    } catch (_) {
      // skip tampered or expired
    }
  }

  active_agents.sort((a, b) => (b._iat || 0) - (a._iat || 0));

  return {
    active_agents: active_agents.slice(0, limit),
    active_15m_leases: active_agents.length,
    recent_24h_heartbeats
  };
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
  blobListAll,
  blobPutJws,
  blobGetJws,
  createDualStateCmd,
  createDualStateEval,
  listRevocationsJws,
  listActiveHeartbeatAgentsJws,
  listRecentHeartbeatAgentsJws,
  listStage1PendingQueueIdsJws,
  reserveCtslpSlice,
  releaseCtslpSlice,
};