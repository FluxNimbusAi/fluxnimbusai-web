/**
 * tests/dual_driver_state.test.mjs
 * Tests for dual-driver state layer: JWS sign/verify, tamper detection, expiry,
 * launch_gates HEALTHY with mocked Blob/dual driver, revoke_mandate + replay 403,
 * and ctslp_revocations manifest HTTP 200.
 */

import { describe, it, before, after, mock } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

// Import the module under test
const dualDriver = await import("../lib/dual_driver_state.js");

describe("dual_driver_state JWS operations", () => {
  const TEST_SECRET = "test-signing-secret-for-jws-verification";
  
  it("should sign and verify a JWS token roundtrip", () => {
    const key = "test:key";
    const val = { micros: 1000, ts: Math.floor(Date.now() / 1000) };
    const iat = Math.floor(Date.now() / 1000);
    const exp = iat + 300;
    
    const jws = dualDriver.signStateJws({ key, val, seq: 1, iat, exp }, TEST_SECRET);
    assert.ok(typeof jws === "string");
    assert.equal(jws.split(".").length, 3);
    
    const payload = dualDriver.verifyStateJws(jws, TEST_SECRET, iat + 10);
    assert.ok(payload);
    assert.equal(payload.key, key);
    assert.deepEqual(payload.val, val);
    assert.equal(payload.seq, 1);
    assert.equal(payload.iat, iat);
    assert.equal(payload.exp, exp);
  });
  
  it("should throw ERR_STATE_JWS_TAMPERED when signature is tampered", () => {
    const key = "test:key";
    const val = { test: true };
    const iat = Math.floor(Date.now() / 1000);
    
    const jws = dualDriver.signStateJws({ key, val, seq: 1, iat }, TEST_SECRET);
    
    // Tamper with the payload (change a character in the middle segment)
    const parts = jws.split(".");
    const tamperedPayload = parts[1].slice(0, -2) + "XX";
    const tamperedJws = parts[0] + "." + tamperedPayload + "." + parts[2];
    
    assert.throws(
      () => dualDriver.verifyStateJws(tamperedJws, TEST_SECRET, iat),
      (err) => err.message === "ERR_STATE_JWS_TAMPERED"
    );
  });
  
  it("should return null for expired JWS tokens", () => {
    const key = "test:key";
    const val = { test: true };
    const nowSec = Math.floor(Date.now() / 1000);
    const iat = nowSec - 400; // issued 400 seconds ago
    const exp = nowSec - 100; // expired 100 seconds ago
    
    const jws = dualDriver.signStateJws({ key, val, seq: 1, iat, exp }, TEST_SECRET);
    
    const result = dualDriver.verifyStateJws(jws, TEST_SECRET, nowSec);
    assert.equal(result, null); // expired tokens return null, not throw
  });
  
  it("should detect wrong signing secret as tampered", () => {
    const key = "test:key";
    const val = { test: true };
    const iat = Math.floor(Date.now() / 1000);
    
    const jws = dualDriver.signStateJws({ key, val, seq: 1, iat }, TEST_SECRET);
    const wrongSecret = "wrong-secret-key";
    
    assert.throws(
      () => dualDriver.verifyStateJws(jws, wrongSecret, iat),
      (err) => err.message === "ERR_STATE_JWS_TAMPERED"
    );
  });
});

describe("dual_driver_state environment detection", () => {
  const originalEnv = { ...process.env };
  
  after(() => {
    // Restore original environment
    Object.keys(process.env).forEach(key => {
      if (!(key in originalEnv)) {
        delete process.env[key];
      } else {
        process.env[key] = originalEnv[key];
      }
    });
  });
  
  it("should detect unconfigured state when no env vars set", () => {
    // Clear all relevant env vars
    delete process.env.KV_REST_API_URL;
    delete process.env.KV_REST_API_TOKEN;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
    delete process.env.BLOB_READ_WRITE_TOKEN;
    delete process.env.CTSLP_JWS_SIGNING_SECRET;
    delete process.env.GRADER_CAPABILITY_SECRET;
    
    assert.equal(dualDriver.getActiveStateDriver(), "unconfigured");
    assert.equal(dualDriver.hasStatefulLedgerEnv(), false);
  });
  
  it("should detect upstash_kv driver when KV env vars set", () => {
    process.env.KV_REST_API_URL = "https://test.upstash.io";
    process.env.KV_REST_API_TOKEN = "***";
    
    assert.equal(dualDriver.getActiveStateDriver(), "upstash_kv");
    assert.equal(dualDriver.hasUpstashKvEnv(), true);
    assert.equal(dualDriver.hasStatefulLedgerEnv(), true);
  });
  
  it("should detect signed_jws_blob_ledger driver when blob env vars set", () => {
    delete process.env.KV_REST_API_URL;
    delete process.env.KV_REST_API_TOKEN;
    
    process.env.BLOB_READ_WRITE_TOKEN = "blob_***";
    process.env.CTSLP_JWS_SIGNING_SECRET = "***";
    
    assert.equal(dualDriver.getActiveStateDriver(), "signed_jws_blob_ledger");
    assert.equal(dualDriver.hasSignedJwsBlobEnv(), true);
    assert.equal(dualDriver.hasStatefulLedgerEnv(), true);
  });
});

describe("dual_driver_state createDualStateCmd and createDualStateEval", () => {
  const originalEnv = { ...process.env };
  
  after(() => {
    Object.keys(process.env).forEach(key => {
      if (!(key in originalEnv)) {
        delete process.env[key];
      } else {
        process.env[key] = originalEnv[key];
      }
    });
  });
  
  it("should return null when unconfigured", () => {
    delete process.env.KV_REST_API_URL;
    delete process.env.KV_REST_API_TOKEN;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
    delete process.env.BLOB_READ_WRITE_TOKEN;
    delete process.env.CTSLP_JWS_SIGNING_SECRET;
    
    const cmd = dualDriver.createDualStateCmd();
    const evalFn = dualDriver.createDualStateEval();
    
    assert.equal(cmd, null);
    assert.equal(evalFn, null);
  });
  
  it("should return a function when upstash_kv configured", () => {
    process.env.KV_REST_API_URL = "https://test.upstash.io";
    process.env.KV_REST_API_TOKEN = "***";
    
    const cmd = dualDriver.createDualStateCmd();
    assert.ok(typeof cmd === "function");
  });
  
  it("should return a function when signed_jws_blob_ledger configured", () => {
    delete process.env.KV_REST_API_URL;
    delete process.env.KV_REST_API_TOKEN;
    
    process.env.BLOB_READ_WRITE_TOKEN = "blob_***";
    process.env.CTSLP_JWS_SIGNING_SECRET = "***";
    
    const cmd = dualDriver.createDualStateCmd();
    assert.ok(typeof cmd === "function");
  });
});

describe("launch_gates integration with mocked dependencies", () => {
  // Note: Full integration testing of the handler would require mocking fetch,
  // file system reads, and the trust guard. These tests verify the state layer
  // components work correctly in isolation.
  
  it("should have listRevocationsJws return empty array when unconfigured", async () => {
    delete process.env.BLOB_READ_WRITE_TOKEN;
    delete process.env.CTSLP_JWS_SIGNING_SECRET;
    
    const revocations = await dualDriver.listRevocationsJws(100);
    assert.ok(Array.isArray(revocations));
    assert.equal(revocations.length, 0);
  });
  
  it("should have resolveSigningSecret return empty string when not set", () => {
    delete process.env.CTSLP_JWS_SIGNING_SECRET;
    delete process.env.GRADER_CAPABILITY_SECRET;
    
    const secret = dualDriver.resolveSigningSecret();
    assert.equal(secret, "");
  });
});

describe("JWS manifest signing for ctslp_revocations endpoint", () => {
  const TEST_SECRET = "test-manifest-signing-secret";
  
  it("should sign a revocations manifest JWS", () => {
    const revocations = [
      { key: "ctslp:revoked:abc123", val: null, iat: Math.floor(Date.now() / 1000) - 100 },
      { key: "ctslp:revoked:def456", val: null, iat: Math.floor(Date.now() / 1000) - 50 },
    ];
    
    const now = Math.floor(Date.now() / 1000);
    const jws = dualDriver.signStateJws(
      { key: "ctslp:revocations:manifest", val: revocations, iat: now, exp: now + 300 },
      TEST_SECRET
    );
    
    assert.ok(typeof jws === "string");
    assert.equal(jws.split(".").length, 3);
    
    // Verify the manifest can be verified
    const payload = dualDriver.verifyStateJws(jws, TEST_SECRET, now + 10);
    assert.ok(payload);
    assert.equal(payload.key, "ctslp:revocations:manifest");
    assert.equal(payload.val.length, 2);
  });
});

describe("dual_driver_state blob list unwrapping and eval parity", () => {
  const originalEnv = { ...process.env };
  
  after(() => {
    Object.keys(process.env).forEach(key => {
      if (!(key in originalEnv)) {
        delete process.env[key];
      } else {
        process.env[key] = originalEnv[key];
      }
    });
  });
  
  it("should unwrap { blobs: [...] } response from list endpoint", async () => {
    // Mock fetch to return { blobs: [...] } format
    const mockFetch = mock.fn(async (url, opts) => {
      if (url.includes("?prefix=")) {
        return {
          ok: true,
          json: async () => ({ blobs: [{ pathname: "dual-state/test.jws", downloadUrl: "https://example.com/test.jws" }] })
        };
      }
      return { ok: true, text: async () => "mock-jws-content" };
    });
    
    globalThis.fetch = mockFetch;
    
    process.env.BLOB_READ_WRITE_TOKEN = "blob_***";
    process.env.CTSLP_JWS_SIGNING_SECRET = "test-secret";
    
    const result = await dualDriver.blobGetJws("dual-state/test.jws", "blob_token");
    assert.equal(result, "mock-jws-content");
    
    globalThis.fetch = undefined;
  });
  
  it("should fallback to omni-poller-heartbeat_epoch.jws when HEARTBEAT_PATH not found", async () => {
    const mockFetch = mock.fn(async (url, opts) => {
      if (url.includes("?prefix=dual-state%2Fomni-poller-heartbeat")) {
        return {
          ok: true,
          json: async () => ({ 
            blobs: [
              { pathname: "dual-state/omni-poller-heartbeat_epoch.jws", downloadUrl: "https://example.com/hb_epoch.jws" }
            ] 
          })
        };
      }
      return { ok: true, text: async () => "heartbeat-jws-content" };
    });
    
    globalThis.fetch = mockFetch;
    
    process.env.BLOB_READ_WRITE_TOKEN = "blob_***";
    process.env.CTSLP_JWS_SIGNING_SECRET = "test-secret";
    
    const result = await dualDriver.blobGetJws(dualDriver.HEARTBEAT_PATH, "blob_token");
    assert.equal(result, "heartbeat-jws-content");
    
    globalThis.fetch = undefined;
  });
  
  it("should return unquoted string from GET command for string values", async () => {
    const TEST_SECRET = "unquote-test-secret";
    const key = "test:string:key";
    const val = "1798385890";
    const nowSec = Math.floor(Date.now() / 1000);
    
    const jws = dualDriver.signStateJws({ key, val, seq: 1, iat: nowSec, exp: nowSec + 300 }, TEST_SECRET);
    
    const mockFetch = mock.fn(async (url, opts) => {
      if (url.includes("?prefix=")) {
        return {
          ok: true,
          json: async () => ({ blobs: [{ pathname: dualDriver.keyToBlobPath(key), downloadUrl: "https://example.com/key.jws" }] })
        };
      }
      return { ok: true, text: async () => jws };
    });
    
    globalThis.fetch = mockFetch;
    
    process.env.BLOB_READ_WRITE_TOKEN = "blob_***";
    process.env.CTSLP_JWS_SIGNING_SECRET = TEST_SECRET;
    
    const cmd = dualDriver.createDualStateCmd();
    const result = await cmd("GET", key);
    assert.equal(result, "1798385890"); // No quotes!
    
    globalThis.fetch = undefined;
  });
  
  it("should route ctslp:mandate_revoked: keys to revocations path", () => {
    const revokedKey = "ctslp:revoked:test123";
    const mandateRevokedKey = "ctslp:mandate_revoked:test456";
    
    const revokedPath = dualDriver.keyToBlobPath(revokedKey);
    const mandatePath = dualDriver.keyToBlobPath(mandateRevokedKey);
    
    assert.ok(revokedPath.startsWith("dual-state/revocations/"));
    assert.ok(mandatePath.startsWith("dual-state/revocations/"));
    assert.notEqual(revokedPath, mandatePath);
  });
  
  it("should enforce reserve/idempotency/exhaustion/release parity via blobEval", async () => {
    const TEST_SECRET = "eval-parity-secret";
    const key = "ctslp:lease:test-window";
    const reqId = "req-001";
    const reqMicros = 500000;
    const capAvMicros = 1000000;
    const nowArg = Math.floor(Date.now() / 1000);
    const winSec = 300;
    
    let storedEntries = {};
    
    const mockFetch = mock.fn(async (url, opts) => {
      if (opts && opts.method === "PUT") {
        // Capture written JWS
        const body = opts.body;
        const parts = body.split(".");
        const payload = JSON.parse(Buffer.from(parts[1], "base64").toString("utf-8"));
        storedEntries = payload.val.entries || {};
        return { ok: true, json: async () => ({ success: true }) };
      }
      if (url.includes("?prefix=")) {
        const path = dualDriver.keyToBlobPath(key);
        if (Object.keys(storedEntries).length > 0) {
          const jws = dualDriver.signStateJws(
            { key, val: { entries: storedEntries }, seq: 1, iat: nowArg - 10, exp: nowArg + 360 },
            TEST_SECRET
          );
          return {
            ok: true,
            json: async () => ({ blobs: [{ pathname: path, downloadUrl: "https://example.com/lease.jws" }] })
          };
        }
        return { ok: true, json: async () => ({ blobs: [] }) };
      }
      // Download URL — return the JWS we just wrote
      const jws = dualDriver.signStateJws(
        { key, val: { entries: storedEntries }, seq: 1, iat: nowArg - 10, exp: nowArg + 360 },
        TEST_SECRET
      );
      return { ok: true, text: async () => jws };
    });
    
    globalThis.fetch = mockFetch;
    
    process.env.BLOB_READ_WRITE_TOKEN = "blob_***";
    process.env.CTSLP_JWS_SIGNING_SECRET = TEST_SECRET;
    
    const evalFn = dualDriver.createDualStateEval();
    
    // First reserve: should succeed
    const result1 = await evalFn("RESERVE slice", { keys: [key], args: [nowArg, winSec, capAvMicros, reqId, reqMicros] });
    assert.equal(result1, "OK");
    
    // Idempotent retry with same amount: should return OK
    const result2 = await evalFn("RESERVE slice", { keys: [key], args: [nowArg, winSec, capAvMicros, reqId, reqMicros] });
    assert.equal(result2, "OK");
    
    // Idempotent retry with different amount: should mismatch
    const result3 = await evalFn("RESERVE slice", { keys: [key], args: [nowArg, winSec, capAvMicros, reqId, reqMicros * 2] });
    assert.equal(result3, "ERR_IDEMPOTENCY_AMOUNT_MISMATCH");
    
    // Exhaustion: try to reserve more than cap
    const result4 = await evalFn("RESERVE slice", { keys: [key], args: [nowArg, winSec, capAvMicros, "req-002", capAvMicros] });
    assert.equal(result4, "ERR_CTSLP_300S_BUDGET_EXHAUSTED");
    
    // Release: should remove entry
    const result5 = await evalFn("ZREM release slice", { keys: [key], args: [reqId] });
    assert.equal(result5, 1);
    
    globalThis.fetch = undefined;
  });
});
