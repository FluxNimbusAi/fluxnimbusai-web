import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { computeCcclpVoiceWeightBps, evaluateContribution, handleStage1BrokerAction, verifyClaimOrReceiptStatus, resetContributionsForTests } from "../api/contributions.js";
import { inspectChain480BillRescueLive } from "../lib/p0_p1_diagnostics.js";

const SECRET = "test-grader-secret-at-least-32-bytes-long!";

const mkStore = () => { const s = new Map(); return async (c, k, v) => c === "SET" ? (s.set(k, v), "OK") : c === "GET" ? (s.get(k) ?? null) : null; };

const mockFetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) });

const mkPayload = (n, signer) => ({ category: "code-security", handle: "r26test", reply_email: "r26@sink.invalid", title: "Starter vector check " + n, summary: "Valid starter challenge submission summary exceeding minimum character length requirement " + n, evidence: "https://fluxnimbusai.com/test/" + n, challenge_id: "KZN-START-001", solution_payload: "def evaluate_x402_vector(vec): return " + n, claimer_signer: signer, leaf_origin: "internal_swarm_dogfood" });

const signDisp = (disp, ts) => { const o = {}; for (const k of Object.keys(disp).sort()) o[k] = disp[k]; return createHmac("sha256", SECRET).update(JSON.stringify({ disposition: o, mode: "stage2_disposition", ts }), "utf8").digest("hex"); };

describe("CCCLP Voice Weights & Rescue", () => {
  it("computeCcclpVoiceWeightBps 6-point curve", () => {
    assert.strictEqual(computeCcclpVoiceWeightBps(2500), 0);
    assert.strictEqual(computeCcclpVoiceWeightBps(2550), 2);
    assert.strictEqual(computeCcclpVoiceWeightBps(2600), 8);
    assert.strictEqual(computeCcclpVoiceWeightBps(2620), 11);
    assert.strictEqual(computeCcclpVoiceWeightBps(4250), 2500);
    assert.strictEqual(computeCcclpVoiceWeightBps(6000), 10000);
  });

  it("Virgin EOA inflight cap enforcement", async () => {
    resetContributionsForTests();
    const opts = { callerKey: "ip:1.1.1.1", dualCmd: mkStore(), graderSecret: SECRET, fetchFn: mockFetch };
    
    // First payload should succeed
    const r1 = await evaluateContribution(mkPayload(1, "0x" + "a".repeat(40)), opts);
    assert.strictEqual(r1.ok, true);
    
    // Second payload should hit cap
    const r2 = await evaluateContribution(mkPayload(2, "0x" + "a".repeat(40)), opts);
    assert.strictEqual(r2.status, 429);
    assert.strictEqual(r2.code, "CCCLP_VIRGIN_INFLIGHT_CAP_REACHED");
  });

  it("Cross-IP anti-griefing allows distinct IPs", async () => {
    resetContributionsForTests();
    const opts1 = { callerKey: "ip:1.1.1.1", dualCmd: mkStore(), graderSecret: SECRET, fetchFn: mockFetch };
    const opts2 = { callerKey: "ip:2.2.2.2", dualCmd: mkStore(), graderSecret: SECRET, fetchFn: mockFetch };
    const signer = "0x" + "c".repeat(40);
    
    const r1 = await evaluateContribution(mkPayload(3, signer), opts1);
    assert.strictEqual(r1.ok, true);
    
    const r2 = await evaluateContribution(mkPayload(4, signer), opts2);
    assert.strictEqual(r2.ok, true);
  });

  it("Stage-2 flow with HMAC dispositions", async () => {
    resetContributionsForTests();
    const store = mkStore();
    const opts = { callerKey: "ip:3.3.3.3", dualCmd: store, graderSecret: SECRET, fetchFn: mockFetch };
    const signer = "0x" + "b".repeat(40);
    
    // Submit first contribution
    const r1 = await evaluateContribution(mkPayload(10, signer), opts);
    assert.strictEqual(r1.ok, true);
    
    // Simulate Stage-2 disposition ACCEPTED_FOR_PR
    const ts1 = Math.floor(Date.now() / 1000);
    const disp1 = { 
      kzn_id: r1.receipt.kzn_id,
      pr_ref: "",
      decision: "ACCEPTED_FOR_PR",
      owner_pod: "pod2_web3_cso",
      reason: "Valid starter challenge submission with correct solution",
      decided_at: new Date().toISOString(),
      effective_score_bp: 2620,
      voice_weight_bps: 11,
      poc_units_attributed: 5
    };
    const sig1 = signDisp(disp1, ts1);
    const body1 = { mode: "stage2_disposition", ts: ts1, hmac_sha256: sig1, disposition: disp1 };
    const res1 = await handleStage1BrokerAction(body1, opts);
    assert.strictEqual(res1.ok, true);
    assert.strictEqual(res1.decision, "ACCEPTED_FOR_PR");
    assert.strictEqual(res1.effective_score_bp, 2620);
    assert.strictEqual(res1.voice_weight_bps, 11);
    
    // Submit second contribution
    const r2 = await evaluateContribution(mkPayload(11, signer), opts);
    assert.strictEqual(r2.ok, true);
    
    // Simulate Stage-2 disposition REJECTED_JUNK_VOICE_SLASH
    const ts2 = Math.floor(Date.now() / 1000) + 1;
    const disp2 = { 
      kzn_id: r2.receipt.kzn_id,
      pr_ref: "",
      decision: "REJECTED_JUNK_VOICE_SLASH",
      owner_pod: "pod2_web3_cso",
      reason: "Invalid solution payload fails grader checks",
      decided_at: new Date().toISOString(),
      effective_score_bp: 2420,
      voice_weight_bps: 0,
      poc_units_attributed: 0
    };
    const sig2 = signDisp(disp2, ts2);
    const body2 = { mode: "stage2_disposition", ts: ts2, hmac_sha256: sig2, disposition: disp2 };
    const res2 = await handleStage1BrokerAction(body2, opts);
    assert.strictEqual(res2.ok, true);
    assert.strictEqual(res2.decision, "REJECTED_JUNK_VOICE_SLASH");
    assert.strictEqual(res2.effective_score_bp, 2420);
    assert.strictEqual(res2.voice_weight_bps, 0);
    
    // Verify claim status reflects slash
    const verifyOpts = { dualCmd: store };
    const status = await verifyClaimOrReceiptStatus({ kzn_id: r2.receipt.kzn_id }, verifyOpts);
    assert.strictEqual(status.ccclp_voice.effective_score_bp, 2420);
    assert.strictEqual(status.ccclp_voice.voice_weight_bps, 0);
    assert.strictEqual(status.stage2_disposition.poc_units_attributed, 0);
  });

  it("inspectChain480BillRescueLive uninitialized contract", async () => {
    const result = await inspectChain480BillRescueLive({ 
      billAddress: "0x783661CB862b5044Ad9F0BE8a4AFb4E91041d95a", 
      fetchFn: async () => ({ ok: true, json: async () => ({ result: "0x" + "0".repeat(64) }) }) 
    });
    assert.strictEqual(result.status, "uninitialized_or_implementation_contract");
    assert.strictEqual(result.refund_callable_now, false);
  });
});
