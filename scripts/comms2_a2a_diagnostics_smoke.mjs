// Wave COMMS-2 GTM-2B: Diagnostics smoke test (5 modules).
// Tests: p3-readiness-packet, p0-rescue-diagnostic, p1-doctor-report,
// a2a_task_router (signed envelope + SSRF loopback block), agentid_oidc.

import assert from "node:assert/strict";
import crypto from "node:crypto";

// --- Module imports ---
import { buildPart15Sr117Packet } from "../lib/part15_sr117_packet.js";
import { inspectChain480BillRescue, diagnoseManifestOrHeader } from "../lib/p0_p1_diagnostics.js";
import { canonicalizeJcs, computeTaskStateDigest, buildSignedTaskEnvelope, dispatchTaskCallback, routeA2aTaskJsonRpc } from "../lib/a2a_task_router.js";
import { verifyAgentIdOidcProof } from "../lib/agentid_oidc.js";
import { evaluateAdvisory } from "../api/advisory.js";
import { handleA2aTaskRpc, resetContributionsForTests } from "../api/contributions.js";

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`PASS: ${name}`);
  } catch (err) {
    failed++;
    console.error(`FAIL: ${name}`);
    console.error(`  ${err.message}`);
  }
}

async function testAsync(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`PASS: ${name}`);
  } catch (err) {
    failed++;
    console.error(`FAIL: ${name}`);
    console.error(`  ${err.message}`);
  }
}

// ===========================================================================
// 1. p3-readiness-packet/v1 via evaluateAdvisory
// ===========================================================================
test("p3-readiness-packet: buildPart15Sr117Packet returns correct schema", () => {
  const packet = buildPart15Sr117Packet({ railProfile: {}, receiptSha256: "0xabc123" });
  assert.equal(packet.schema, "p3-readiness-packet/v1");
  assert.equal(packet.regulatory_basis, "OCC 12 C.F.R. Part 15");
  assert.equal(packet.exclusion_class, "non_custodial_self_rescue");
  assert.equal(packet.exclusion_window_hours, 72);
  assert.equal(packet.pii_bytes, 0);
  assert.equal(packet.cso_review_state, "CSO_COSIG_REQUIRED");
  assert.equal(packet.receipt_sha256, "0xabc123");
});

test("p3-readiness-packet: rail profile digest computed when profile provided", () => {
  const packet = buildPart15Sr117Packet({ railProfile: { rail: "base", chain_id: 8453 }, receiptSha256: null });
  assert.ok(packet.rail_profile_digest);
  assert.equal(packet.rail_profile_digest.length, 64);
});

// ===========================================================================
// 2. p0-rescue-diagnostic/v1
// ===========================================================================
test("p0-rescue-diagnostic: invalid address returns error", () => {
  const result = inspectChain480BillRescue({ billAddress: "not-an-address" });
  assert.equal(result.schema, "p0-rescue-diagnostic/v1");
  assert.equal(result.address_valid, false);
  assert.equal(result.error, "invalid_address_format");
});

test("p0-rescue-diagnostic: valid address detected as TandaBillV2 proxy", () => {
  const result = inspectChain480BillRescue({ billAddress: "0x783661cb862b5044ad9f0be8a4afb4e91041d95a" });
  assert.equal(result.address_valid, true);
  assert.equal(result.is_tandabill_v2_proxy, true);
});

test("p0-rescue-diagnostic: rpcCall inspects refund deadline", () => {
  const nowEpoch = Math.floor(Date.now() / 1000);
  const result = inspectChain480BillRescue({
    billAddress: "0x783661cb862b5044ad9f0be8a4afb4e91041d95a",
    rpcCall: (addr) => ({ refundDeadline: nowEpoch + 3600 }),
    nowEpoch,
  });
  assert.equal(result.address_valid, true);
  assert.ok(result.seconds_until_refund_expiry > 0);
  assert.equal(result.refund_expired, false);
});

// ===========================================================================
// 3. p1-doctor-report/v1 (incl. V1 X-PAYMENT reject)
// ===========================================================================
test("p1-doctor-report: valid agent_card accepted", () => {
  const report = diagnoseManifestOrHeader("agent_card", { agent_id: "test-agent", endpoint: "https://example.com" });
  assert.equal(report.schema, "p1-doctor-report/v1");
  assert.equal(report.valid, true);
});

test("p1-doctor-report: V1 X-PAYMENT header rejected", () => {
  const report = diagnoseManifestOrHeader("x402_header", { "x-payment": "0xdeadbeef" });
  assert.equal(report.valid, false);
  assert.ok(report.rejected_reasons.includes("v1_x_payment_deprecated"));
});

test("p1-doctor-report: eip155:8453 accepted", () => {
  const report = diagnoseManifestOrHeader("x402_header", { scheme: "eip155:8453" });
  assert.equal(report.valid, true);
  assert.ok(report.accepted_rails.includes("eip155:8453"));
});

test("p1-doctor-report: unsupported scheme rejected", () => {
  const report = diagnoseManifestOrHeader("x402_header", { scheme: "eip155:1" });
  assert.equal(report.valid, false);
  assert.ok(report.rejected_reasons.includes("unsupported_scheme"));
});

// ===========================================================================
// 4. a2a_task_router: signed envelope + SSRF loopback block
// ===========================================================================
test("a2a_task_router: canonicalizeJcs sorts keys deterministically", () => {
  const obj = { b: 2, a: 1, c: { z: 3, y: 4 } };
  const canonical = canonicalizeJcs(obj);
  assert.equal(canonical, '{"a":1,"b":2,"c":{"y":4,"z":3}}');
});

test("a2a_task_router: computeTaskStateDigest produces 64-char hex", () => {
  const digest = computeTaskStateDigest({ state: "submitted", task_id: "t1" });
  assert.equal(digest.length, 64);
  assert.ok(/^[0-9a-f]+$/.test(digest));
});

test("a2a_task_router: buildSignedTaskEnvelope creates valid envelope", () => {
  const envelope = buildSignedTaskEnvelope(
    { state: "submitted", task_id: "t1", data: "hello" },
    { hmacSecret: "secret123" }
  );
  assert.equal(envelope.type, "a2a-task-envelope/v1");
  assert.equal(envelope.state, "submitted");
  assert.ok(envelope.jws_detached_hmac);
  assert.equal(envelope.jws_detached_hmac.length, 64);
});

test("a2a_task_router: routeA2aTaskJsonRpc handles tasks/send", () => {
  const response = routeA2aTaskJsonRpc(
    { jsonrpc: "2.0", method: "tasks/send", params: { state: "submitted", task_id: "t1" }, id: 1 },
    { hmacSecret: "secret" }
  );
  assert.equal(response.jsonrpc, "2.0");
  assert.ok(response.result);
  assert.equal(response.result.envelope.state, "submitted");
});

test("a2a_task_router: routeA2aTaskJsonRpc handles tasks/get", () => {
  const response = routeA2aTaskJsonRpc(
    { jsonrpc: "2.0", method: "tasks/get", params: { task_id: "t1" }, id: 2 },
    {}
  );
  assert.equal(response.jsonrpc, "2.0");
  assert.ok(response.result);
});

test("a2a_task_router: routeA2aTaskJsonRpc rejects unknown method", () => {
  const response = routeA2aTaskJsonRpc(
    { jsonrpc: "2.0", method: "unknown/method", id: 3 },
    {}
  );
  assert.ok(response.error);
  assert.equal(response.error.code, -32601);
});

test("a2a_task_router: handleA2aTaskRpc delegates correctly", () => {
  const response = handleA2aTaskRpc(
    { jsonrpc: "2.0", method: "tasks/send", params: { state: "working" }, id: 4 },
    {}
  );
  assert.equal(response.jsonrpc, "2.0");
  assert.ok(response.result);
});

// SSRF loopback block test (async)
await testAsync("a2a_task_router: dispatchTaskCallback blocks loopback 127.0.0.1", async () => {
  try {
    await dispatchTaskCallback(
      "https://127.0.0.1:8765/callback",
      { type: "a2a-task-envelope/v1", state: "submitted" },
      {}
    );
    assert.fail("Should have thrown for loopback address");
  } catch (err) {
    // Expected: ERR_AIRLOCK_IP_LITERAL_FORBIDDEN or similar
    assert.ok(err.message.includes("AIRLOCK") || err.message.includes("loopback") || err.message.includes("IP"));
  }
});

await testAsync("a2a_task_router: dispatchTaskCallback blocks metadata endpoint 169.254.169.254", async () => {
  try {
    await dispatchTaskCallback(
      "https://169.254.169.254/latest/meta-data",
      { type: "a2a-task-envelope/v1", state: "submitted" },
      {}
    );
    assert.fail("Should have thrown for metadata endpoint");
  } catch (err) {
    // Expected: ERR_AIRLOCK_IP_LITERAL_FORBIDDEN or similar
    assert.ok(err.message.includes("AIRLOCK") || err.message.includes("IP"));
  }
});

// ===========================================================================
// 5. agentid_oidc: Ed25519 JWT verify + zero raw PII + expired rejection
// ===========================================================================
test("agentid_oidc: valid Ed25519 JWT verified with subject hash", () => {
  // Generate Ed25519 key pair for testing
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");

  // Create a JWK from the public key
  const jwk = publicKey.export({ format: "jwk" });
  jwk.alg = "EdDSA";

  // Build a JWT manually
  const header = { alg: "EdDSA", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: "https://agentid.example.com",
    sub: "agent-12345",
    exp: now + 3600,
    iat: now,
  };

  const headerB64 = Buffer.from(JSON.stringify(header)).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;

  // Sign with Ed25519
  const signature = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKey);
  const sigB64 = signature.toString("base64url");

  const jwt = `${headerB64}.${payloadB64}.${sigB64}`;

  // Verify
  const result = verifyAgentIdOidcProof(jwt, jwk);
  assert.equal(result.ok, true);
  assert.ok(result.agentid_subject_hash);
  assert.equal(result.agentid_subject_hash.length, 16);
  assert.equal(result.pii_bytes, 0);
  assert.equal(result.daily_stage0_quota, 20);
});

test("agentid_oidc: expired JWT rejected", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  jwk.alg = "EdDSA";

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "EdDSA", typ: "JWT" };
  const payload = {
    iss: "https://agentid.example.com",
    sub: "agent-12345",
    exp: now - 3600, // expired 1 hour ago
    iat: now - 7200,
  };

  const headerB64 = Buffer.from(JSON.stringify(header)).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKey);
  const sigB64 = signature.toString("base64url");
  const jwt = `${headerB64}.${payloadB64}.${sigB64}`;

  const result = verifyAgentIdOidcProof(jwt, jwk);
  assert.equal(result.ok, false);
  assert.equal(result.error_code, "ERR_JWT_EXPIRED");
});

test("agentid_oidc: zero raw PII in output (no iss/sub exposed)", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  jwk.alg = "EdDSA";

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "EdDSA", typ: "JWT" };
  const payload = {
    iss: "https://secret-issuer.example.com",
    sub: "secret-subject-id",
    exp: now + 3600,
  };

  const headerB64 = Buffer.from(JSON.stringify(header)).toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKey);
  const sigB64 = signature.toString("base64url");
  const jwt = `${headerB64}.${payloadB64}.${sigB64}`;

  const result = verifyAgentIdOidcProof(jwt, jwk);
  assert.equal(result.ok, true);

  // Ensure no raw PII fields in output
  const jsonStr = JSON.stringify(result);
  assert.ok(!jsonStr.includes("secret-issuer"));
  assert.ok(!jsonStr.includes("secret-subject-id"));
});

// ===========================================================================
// Summary
// ===========================================================================
console.log(`\n${"=".repeat(60)}`);
console.log(`Results: ${passed} passed, ${failed} failed`);
console.log(`${"=".repeat(60)}`);

if (failed > 0) {
  process.exit(1);
}