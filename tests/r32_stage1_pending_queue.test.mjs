/**
 * R32 Stage-1 batch pending queue test (card t_32c1a001)
 * Proves:
 *  1. stage1_pull_pending verifies HMAC FIRST (401 ERR_STAGE1_HMAC_INVALID, never 400)
 *     for missing/invalid HMAC with kzn_id "" or "BAD".
 *  2. Valid HMAC + kzn_id "" on an empty queue returns 200 pending_count 0 items [].
 *  3. Valid KZN-START-001 submission enqueues; batch drain returns pending_count 1;
 *     stage1_verdict dequeues; batch drain then returns pending_count 0 while
 *     verifyClaimOrReceiptStatus still resolves STAGE1_GRADED_PASS.
 *  4. Valid HMAC + kzn_id "BAD" returns 400 INVALID_KZN_ID.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  evaluateContribution,
  handleStage1BrokerAction,
  verifyClaimOrReceiptStatus,
  resetContributionsForTests,
} from "../api/contributions.js";

const SECRET = "test-grader-secret-at-least-32-bytes-long!";

const mkStore = () => {
  const s = new Map();
  return async (c, k, v) => (c === "SET" ? (s.set(k, v), "OK") : c === "GET" ? (s.get(k) ?? null) : null);
};

const mockFetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) });

const mkPayload = (n, signer) => ({
  category: "code-security",
  handle: "r32test",
  reply_email: "r32@sink.invalid",
  title: "R32 stage1 queue check " + n,
  summary: "Valid starter challenge submission summary exceeding minimum character length requirement " + n,
  evidence: "https://fluxnimbusai.com/r32test/" + n,
  challenge_id: "KZN-START-001",
  solution_payload: "def evaluate_x402_vector(vec): return " + n,
  claimer_signer: signer,
  leaf_origin: "internal_swarm_dogfood",
});

const mkOpts = (store, callerKey) => ({ callerKey, dualCmd: store, graderSecret: SECRET, fetchFn: mockFetch });

const signPull = (kid, ts) =>
  createHmac("sha256", SECRET).update(JSON.stringify({ kzn_id: kid, mode: "stage1_pull_pending", ts }), "utf8").digest("hex");

test("stage1_pull_pending: invalid or missing HMAC with kzn_id '' or BAD returns 401 (never 400)", async () => {
  resetContributionsForTests();
  const opts = mkOpts(mkStore(), "ip:10.0.0.1");
  const ts = Math.floor(Date.now() / 1000);

  const rEmptyBadHmac = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "", ts, hmac_sha256: "0".repeat(64) },
    opts
  );
  assert.equal(rEmptyBadHmac.ok, false);
  assert.equal(rEmptyBadHmac.status, 401);
  assert.equal(rEmptyBadHmac.code, "ERR_STAGE1_HMAC_INVALID");
  assert.equal(rEmptyBadHmac.pii_bytes, 0);

  const rBadHmac = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "BAD", ts, hmac_sha256: "0".repeat(64) },
    opts
  );
  assert.equal(rBadHmac.ok, false);
  assert.equal(rBadHmac.status, 401);
  assert.equal(rBadHmac.code, "ERR_STAGE1_HMAC_INVALID");
  assert.equal(rBadHmac.pii_bytes, 0);

  const rMissingHmac = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "", ts },
    opts
  );
  assert.equal(rMissingHmac.ok, false);
  assert.equal(rMissingHmac.status, 401);
  assert.equal(rMissingHmac.code, "ERR_STAGE1_HMAC_INVALID");
  assert.equal(rMissingHmac.pii_bytes, 0);
});

test("stage1_pull_pending: valid HMAC with kzn_id '' on empty queue returns 200 pending_count 0", async () => {
  resetContributionsForTests();
  const opts = mkOpts(mkStore(), "ip:10.0.0.2");
  const ts = Math.floor(Date.now() / 1000);
  const res = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "", ts, hmac_sha256: signPull("", ts) },
    opts
  );
  assert.equal(res.ok, true);
  assert.equal(res.status, 200);
  assert.equal(res.pending_count, 0);
  assert.deepEqual(res.items, []);
  assert.equal(res.pii_bytes, 0);
});

test("stage1_pull_pending: valid HMAC with kzn_id BAD returns 400 INVALID_KZN_ID", async () => {
  resetContributionsForTests();
  const opts = mkOpts(mkStore(), "ip:10.0.0.3");
  const ts = Math.floor(Date.now() / 1000);
  const res = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "BAD", ts, hmac_sha256: signPull("BAD", ts) },
    opts
  );
  assert.equal(res.ok, false);
  assert.equal(res.status, 400);
  assert.equal(res.code, "INVALID_KZN_ID");
  assert.equal(res.pii_bytes, 0);
});

test("lifecycle: starter submission enqueues, verdict dequeues, status still resolves STAGE1_GRADED_PASS", async () => {
  resetContributionsForTests();
  const store = mkStore();
  const opts = mkOpts(store, "ip:10.0.0.4");
  const signer = "0x" + "d".repeat(40);

  // 1. Valid KZN-START-001 submission (leaf_origin internal_swarm_dogfood, wallet namespace)
  const r1 = await evaluateContribution(mkPayload(21, signer), opts);
  assert.equal(r1.ok, true);
  const kid = r1.receipt.kzn_id;
  assert.match(kid, /^KZN-\d{8}-[A-F0-9]{6}$/i);

  // 2. Batch drain picks up exactly the enqueued id
  const tsPull1 = Math.floor(Date.now() / 1000);
  const pull1 = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "", ts: tsPull1, hmac_sha256: signPull("", tsPull1) },
    opts
  );
  assert.equal(pull1.ok, true);
  assert.equal(pull1.status, 200);
  assert.equal(pull1.pending_count, 1);
  assert.equal(pull1.items.length, 1);
  assert.equal(pull1.items[0].kzn_id, kid);
  assert.equal(pull1.pii_bytes, 0);

  // 3. Stage-1 verdict push (HMAC over the canonical verdict preimage)
  const verdict = {
    ast_digest: "a".repeat(64),
    challenge_id: "KZN-START-001",
    error_code: null,
    graded_at: new Date().toISOString(),
    grader_version: "r32-test-1.0",
    kzn_id: kid,
    ok: true,
  };
  const tsVerdict = Math.floor(Date.now() / 1000) + 1;
  const sigVerdict = createHmac("sha256", SECRET)
    .update(JSON.stringify({ mode: "stage1_verdict", ts: tsVerdict, verdict }), "utf8")
    .digest("hex");
  const resVerdict = await handleStage1BrokerAction(
    { mode: "stage1_verdict", ts: tsVerdict, hmac_sha256: sigVerdict, verdict },
    opts
  );
  assert.equal(resVerdict.ok, true);
  assert.equal(resVerdict.status, 200);
  assert.equal(resVerdict.persisted, true);

  // 4. Batch drain after verdict: pending_count 0 (lazy prune), status still resolves STAGE1_GRADED_PASS
  const tsPull2 = Math.floor(Date.now() / 1000) + 2;
  const pull2 = await handleStage1BrokerAction(
    { mode: "stage1_pull_pending", kzn_id: "", ts: tsPull2, hmac_sha256: signPull("", tsPull2) },
    opts
  );
  assert.equal(pull2.ok, true);
  assert.equal(pull2.status, 200);
  assert.equal(pull2.pending_count, 0);
  assert.deepEqual(pull2.items, []);

  const status = await verifyClaimOrReceiptStatus({ kzn_id: kid }, { dualCmd: store });
  assert.equal(status.ok, true);
  assert.equal(status.stage_code, "STAGE1_GRADED_PASS");
});