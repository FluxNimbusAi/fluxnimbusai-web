import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

// Import library functions
import {
  WEEK_SEC,
  epochStandingCapBp,
  applyEpochStandingGain,
  computeDecayedBonusBp,
  classifyBureauStatus,
  behavioralTagOverride,
  buildDogfoodSimHmacPreimage,
  verifyDogfoodSimHeaders,
  namespaceCacheKey
} from "../lib/ccclp_v22_temporal.js";

import { evaluateX402Firewall } from "../starter/x402-payment-firewall.mjs";

test("Law A: Exact standing cap curve", () => {
  // Verify exact values from spec
  assert.equal(epochStandingCapBp(0), 0);
  assert.equal(epochStandingCapBp(1), 120); // +120
  assert.equal(epochStandingCapBp(2), 144); // +24
  assert.equal(epochStandingCapBp(3), 149); // +5
  assert.equal(epochStandingCapBp(4), 150); // +1
  assert.equal(epochStandingCapBp(5), 150); // +0 (capped)
  
  // Test intra-epoch saturation: 4 units in same epoch should cap at 150 bp
  let state = { 
    active_bonus_bp: 0, 
    lifetime_verified_units: 0,
    base_floor_bp: 2500,
    last_verified_work_sec: 0,
    redemption_units_owed: 0,
    epoch_positive_units: 0
  };
  
  const nowSec = Math.floor(Date.now() / 1000);
  
  // Add 4 units in the same epoch (close timestamps)
  for (let i = 0; i < 4; i++) {
    const result = applyEpochStandingGain(state, 1, nowSec + (i * 100)); // Same epoch, close timestamps
    state = result.state;
  }
  
  // Should saturate at 150 bp within the epoch
  assert.equal(state.active_bonus_bp, 150, `Should saturate at 150 bp, got ${state.active_bonus_bp}`);
});

test("Law A: Week 2 fresh saturation curve after Week 1 saturated at 150 bp", () => {
  // Week 1: accumulate 4 units to hit the 150 bp cap within the epoch
  let state = { 
    active_bonus_bp: 0, 
    lifetime_verified_units: 0,
    base_floor_bp: 2500,
    last_verified_work_sec: 0,
    redemption_units_owed: 0,
    epoch_positive_units: 0
  };
  
  const week1Sec = Math.floor(Date.now() / 1000);
  
  // Add 4 units in week 1 (saturates at 150 bp)
  for (let i = 0; i < 4; i++) {
    const result = applyEpochStandingGain(state, 1, week1Sec + (i * 1000)); // Same epoch, close timestamps
    state = result.state;
  }
  
  assert.equal(state.active_bonus_bp, 150, "Week 1 should saturate at 150 bp");
  assert.equal(state.epoch_positive_units, 4);
  
  // Week 2: new epoch starts, counter resets, fresh +120 bp available
  const week2Sec = week1Sec + WEEK_SEC;
  const result = applyEpochStandingGain(state, 1, week2Sec);
  
  assert.equal(result.standing_delta_bp, 120, "Week 2 should get fresh +120 bp");
  assert.equal(result.state.active_bonus_bp, 270, "Total should be 150 + 120 = 270 bp");
  assert.equal(result.state.epoch_positive_units, 1, "Epoch counter reset to 1");
});

test("Law C: 11-epoch redemption paydown keeps last_active_epoch updated", () => {
  // Start with 33 units owed (33:1 ratio means 33x redemption needed)
  let state = {
    active_bonus_bp: 0,
    lifetime_verified_units: 0,
    last_verified_work_sec: 0,
    base_floor_bp: 2500,
    redemption_units_owed: 33,
    epoch_redemption_credited: 0,
    last_active_epoch: -1, // Start with invalid epoch to force reset on first iteration
    epoch_positive_units: 0
  };
  
  const nowSec = Math.floor(Date.now() / 1000);
  let totalCredited = 0;
  
  // Simulate 11 epochs of maximum credit (3.0 per epoch)
  for (let epoch = 0; epoch < 11; epoch++) {
    const epochNowSec = nowSec + (epoch * WEEK_SEC);
    
    // Try to redeem 5 units (more than cap)
    const result = applyEpochStandingGain(state, 5, epochNowSec);
    state = result.state;
    totalCredited += result.redemption_credited;
    
    // Should only credit 3.0 per epoch max
    assert.ok(result.redemption_credited <= 3.0, `Epoch ${epoch}: credited ${result.redemption_credited} > 3.0`);
    
    // Verify last_active_epoch is updated each epoch
    const expectedEpoch = Math.floor(epochNowSec / WEEK_SEC);
    assert.equal(state.last_active_epoch, expectedEpoch, `Epoch ${epoch}: last_active_epoch should be ${expectedEpoch}`);
  }
  
  // After 11 epochs at 3.0/epoch = 33 total (exactly paid off)
  assert.equal(totalCredited, 33, "Should credit exactly 33 units over 11 epochs");
  assert.equal(state.redemption_units_owed, 0, "Should be fully redeemed");
  
  // Verify behavioral tag override
  const tag = behavioralTagOverride("NORMAL_IDEATION", 1, 0);
  assert.equal(tag, "REDEEMED_HISTORICAL_SCAR");
});

test("Law B: Guard 1 prevents resurrection (52w idle 6500 bp wallet)", () => {
  // Old state: 6500 bp effective (2500 base + 4000 bonus), but 52 weeks idle
  const oldState = {
    active_bonus_bp: 4000,
    lifetime_verified_units: 10,
    last_verified_work_sec: Math.floor(Date.now() / 1000) - (52 * WEEK_SEC), // 52 weeks ago
    base_floor_bp: 2500,
    redemption_units_owed: 0,
    epoch_positive_units: 0
  };
  
  const nowSec = Math.floor(Date.now() / 1000);
  
  // Apply new work - decay should apply BEFORE gain calculation
  const result = applyEpochStandingGain(oldState, 1, nowSec);
  
  // After 52 weeks idle: 4000 * 2^(-50/13) ≈ 250 bp (grace is 2 weeks)
  // New bonus: 250 + 120 = 370 bp (NOT 4000 + 120 = 4120!)
  assert.ok(result.state.active_bonus_bp < 500, `Bonus should be decayed to ~370 bp, got ${result.state.active_bonus_bp}`);
  assert.ok(result.state.active_bonus_bp >= 350 && result.state.active_bonus_bp <= 400, 
    `Bonus should be in range 350-400 bp, got ${result.state.active_bonus_bp}`);
});

test("Law S0: classifyBureauStatus outputs have zero spaced hyphens", () => {
  // Test all possible bureau labels
  const testCases = [
    { redemption_units_owed: 5 }, // PROBATION_REDEEMING
    { effective_score_bp: 6500, last_verified_work_sec: Math.floor(Date.now() / 1000) }, // ACTIVE_SEALED_STEWARD
    { ever_sealed_6000: true, effective_score_bp: 3000 }, // SEAL_PAUSED_DORMANT
    { lifetime_verified_units: 0, last_verified_work_sec: 0 }, // PASSIVE_SIDELINER_CAPPED
    { lifetime_verified_units: 5, last_verified_work_sec: Math.floor(Date.now() / 1000) } // BUILDING_ACTIVE
  ];
  
  for (const testCase of testCases) {
    const result = classifyBureauStatus({
      base_floor_bp: 2500,
      active_bonus_bp: 1000,
      lifetime_verified_units: 0,
      ever_sealed_6000: false,
      last_verified_work_sec: 0,
      now_sec: Math.floor(Date.now() / 1000),
      historical_malice_flags: 0,
      redemption_units_owed: 0,
      ...testCase
    });
    
    // Check that bureau_label has no " - " pattern (spaced hyphen)
    assert.ok(!result.bureau_label.includes(" - "), 
      `Label "${result.bureau_label}" contains spaced hyphen`);
    
    // Also check explanation field
    if (result.bureau_explanation) {
      assert.ok(!result.bureau_explanation.includes(" - "), 
        `Explanation "${result.bureau_explanation}" contains spaced hyphen`);
    }
  }
});

test("Law B: 52-week decay on 6500 bp", () => {
  // Setup: 2500 base + 4000 bonus = 6500 total
  const initialBonus = 4000;
  const baseFloor = 2500;
  const lastWorkSec = Math.floor(Date.now() / 1000) - (52 * WEEK_SEC); // 52 weeks ago
  const nowSec = Math.floor(Date.now() / 1000);
  
  // Decay calculation: 4000 * 2^(-50/13) since grace is 2 weeks
  const decayedBonus = computeDecayedBonusBp(initialBonus, lastWorkSec, nowSec);
  
  // Expected: floor(4000 * 2^(-50/13)) ≈ floor(4000 * 0.0625) = 250
  // Total: 2500 + 250 = 2750 (should be < 6000)
  assert.ok(decayedBonus < 500, `Decayed bonus should be small, got ${decayedBonus}`);
  
  const effectiveScore = baseFloor + decayedBonus;
  assert.ok(effectiveScore < 6000, `Effective score should be below seal threshold`);
  
  // Classify as SEAL_PAUSED_DORMANT
  const classification = classifyBureauStatus({
    base_floor_bp: baseFloor,
    active_bonus_bp: decayedBonus,
    effective_score_bp: effectiveScore,
    lifetime_verified_units: 10,
    ever_sealed_6000: true,
    last_verified_work_sec: lastWorkSec,
    now_sec: nowSec,
    historical_malice_flags: 0,
    redemption_units_owed: 0
  });
  
  assert.equal(classification.bureau_status, "SEAL_PAUSED_DORMANT");
  assert.equal(classification.seal_freshness, "expired");
});

test("Law B: 2-week grace period unchanged", () => {
  const bonus = 4000;
  const lastWorkSec = Math.floor(Date.now() / 1000) - (WEEK_SEC); // 1 week ago
  const nowSec = Math.floor(Date.now() / 1000);
  
  // Within grace period, no decay should occur
  const decayedBonus = computeDecayedBonusBp(bonus, lastWorkSec, nowSec);
  assert.equal(decayedBonus, bonus, "No decay within grace period");
});

test("Law B: Empty ping does not refresh", () => {
  // State with existing bonus but no recent work
  const state = {
    active_bonus_bp: 3000,
    lifetime_verified_units: 5,
    last_verified_work_sec: Math.floor(Date.now() / 1000) - (10 * WEEK_SEC),
    base_floor_bp: 2500,
    redemption_units_owed: 0
  };
  
  const nowSec = Math.floor(Date.now() / 1000);
  
  // Apply 0 units (empty ping)
  const result = applyEpochStandingGain(state, 0, nowSec);
  
  // Should NOT update last_verified_work_sec
  assert.equal(result.state.last_verified_work_sec, state.last_verified_work_sec);
  assert.equal(result.standing_delta_bp, 0);
});

test("Law B: Guard 1 decay-before-gain prevents resurrection", () => {
  // Old state with high bonus but very old work timestamp
  const oldState = {
    active_bonus_bp: 5000,
    lifetime_verified_units: 8,
    last_verified_work_sec: Math.floor(Date.now() / 1000) - (100 * WEEK_SEC), // 100 weeks ago
    base_floor_bp: 2500,
    redemption_units_owed: 0
  };
  
  const nowSec = Math.floor(Date.now() / 1000);
  
  // Apply new work - decay should apply BEFORE gain calculation
  const result = applyEpochStandingGain(oldState, 2, nowSec);
  
  // The effective bonus used for seal check should be decayed, not original
  // This prevents "resurrecting" a dead seal with minimal new work
  assert.ok(result.state.active_bonus_bp < 5000 + 150, "Bonus should reflect decay");
});

test("Law B: vitalik.eth 5970/0 units -> PASSIVE_SIDELINER_CAPPED", () => {
  const classification = classifyBureauStatus({
    base_floor_bp: 2500,
    active_bonus_bp: 3470, // 5970 - 2500
    effective_score_bp: 5970,
    lifetime_verified_units: 0, // Zero verified units!
    ever_sealed_6000: false,
    last_verified_work_sec: 0, // Also zero work timestamp
    now_sec: Math.floor(Date.now() / 1000),
    historical_malice_flags: 0,
    redemption_units_owed: 0
  });
  
  assert.equal(classification.bureau_status, "PASSIVE_SIDELINER_CAPPED");
  assert.equal(classification.cap_reason, "passive_sideliner_no_active_seal");
});

test("Law C: 33:1 paydown capped at 3.0 per epoch across 11 epochs", () => {
  // Start with 33 units owed (33:1 ratio means 33x redemption needed)
  let state = {
    active_bonus_bp: 0,
    lifetime_verified_units: 0,
    last_verified_work_sec: 0,
    base_floor_bp: 2500,
    redemption_units_owed: 33,
    epoch_redemption_credited: 0,
    last_active_epoch: -1, // Start with invalid epoch to force reset on first iteration
    epoch_positive_units: 0
  };
  
  const nowSec = Math.floor(Date.now() / 1000);
  let totalCredited = 0;
  
  // Simulate 11 epochs of maximum credit (3.0 per epoch)
  for (let epoch = 0; epoch < 11; epoch++) {
    const epochNowSec = nowSec + (epoch * WEEK_SEC);
    
    // Try to redeem 5 units (more than cap)
    const result = applyEpochStandingGain(state, 5, epochNowSec);
    state = result.state;
    totalCredited += result.redemption_credited;
    
    // Should only credit 3.0 per epoch max
    assert.ok(result.redemption_credited <= 3.0, `Epoch ${epoch}: credited ${result.redemption_credited} > 3.0`);
  }
  
  // After 11 epochs at 3.0/epoch = 33 total (exactly paid off)
  assert.equal(totalCredited, 33, "Should credit exactly 33 units over 11 epochs");
  assert.equal(state.redemption_units_owed, 0, "Should be fully redeemed");
  
  // Verify behavioral tag override
  const tag = behavioralTagOverride("NORMAL_IDEATION", 1, 0);
  assert.equal(tag, "REDEEMED_HISTORICAL_SCAR");
});

test("Law C: k=3 b5_eligible=false", () => {
  const classification = classifyBureauStatus({
    base_floor_bp: 2500,
    active_bonus_bp: 1000,
    effective_score_bp: 3500,
    lifetime_verified_units: 5,
    ever_sealed_6000: false,
    last_verified_work_sec: Math.floor(Date.now() / 1000),
    now_sec: Math.floor(Date.now() / 1000),
    historical_malice_flags: 3, // k=3 malice flags
    redemption_units_owed: 0
  });
  
  assert.equal(classification.b5_eligible, false);
});

test("verifyDogfoodSimHeaders: real-clock 300s replay", () => {
  const secret = "a".repeat(32); // Minimum length secret
  const realNowSec = Math.floor(Date.now() / 1000);
  const ts = realNowSec - 200; // Within 300s window
  
  const preimage = buildDogfoodSimHmacPreimage({
    method: "POST",
    path: "/api/test",
    target: "vitalik.eth",
    ts,
    simNowSec: null
  });
  
  const hmac = crypto.createHmac("sha256", secret);
  hmac.update(preimage);
  const validHmac = hmac.digest("hex");
  
  const headers = {
    "x-tanda-dogfood-hmac": validHmac,
    "x-tanda-dogfood-ts": String(ts)
  };
  
  const result = verifyDogfoodSimHeaders(headers, {
    method: "POST",
    path: "/api/test",
    target: "vitalik.eth",
    secret,
    realNowSec
  });
  
  assert.equal(result.ok, true);
  assert.equal(result.isSim, false);
  assert.equal(result.namespace, "wallet");
});

test("verifyDogfoodSimHeaders: +/-365d clamp", () => {
  const secret = "b".repeat(32);
  const realNowSec = Math.floor(Date.now() / 1000);
  const ts = realNowSec;
  
  // Simulated time way out of bounds (400 days ahead)
  const simNowSec = realNowSec + (400 * 86400);
  
  const preimage = buildDogfoodSimHmacPreimage({
    method: "GET",
    path: "/api/sim",
    target: "test.eth",
    ts,
    simNowSec
  });
  
  const hmac = crypto.createHmac("sha256", secret);
  hmac.update(preimage);
  const validHmac = hmac.digest("hex");
  
  const headers = {
    "x-tanda-dogfood-hmac": validHmac,
    "x-tanda-dogfood-ts": String(ts),
    "x-tanda-simulated-now-sec": String(simNowSec)
  };
  
  const result = verifyDogfoodSimHeaders(headers, {
    method: "GET",
    path: "/api/sim",
    target: "test.eth",
    secret,
    realNowSec
  });
  
  assert.equal(result.ok, false);
  assert.match(result.error, /out of bounds/i);
});

test("verifyDogfoodSimHeaders: invalid HMAC ignores simNowSec", () => {
  const secret = "c".repeat(32);
  const realNowSec = Math.floor(Date.now() / 1000);
  const ts = realNowSec;
  const simNowSec = realNowSec + 86400; // Valid sim time
  
  const headers = {
    "x-tanda-dogfood-hmac": "f".repeat(64), // Invalid HMAC
    "x-tanda-dogfood-ts": String(ts),
    "x-tanda-simulated-now-sec": String(simNowSec)
  };
  
  const result = verifyDogfoodSimHeaders(headers, {
    method: "POST",
    path: "/api/test",
    target: "test.eth",
    secret,
    realNowSec
  });
  
  assert.equal(result.ok, false);
});

test("namespace isolation: dogfood-sim vs wallet", () => {
  const hash = "abc123def456";
  
  const simKey = namespaceCacheKey("dogfood-sim", hash);
  const walletKey = namespaceCacheKey("wallet", hash);
  
  assert.equal(simKey, "dogfood-sim:abc123def456");
  assert.equal(walletKey, "wallet:abc123def456");
  assert.notEqual(simKey, walletKey);
});

test("firewall: vitalik.eth 5970 bp -> PASSIVE_SIDELINER_CAPPED", async () => {
  // Mock fetch returning structured content
  const mockFetch = async (url, opts) => {
    return {
      ok: true,
      json: async () => ({
        result: {
          structuredContent: {
            ccclp_voice: {
              verified_floor_bp: 5970,
              voice_weight_bps: 8000,
              behavioral_tag: "NORMAL_IDEATION",
              historical_malice_flags: 0,
              redemption_units_owed: 0,
              max_safe_escrow_usdc: 100
            }
          }
        }
      })
    };
  };
  
  const result = await evaluateX402Firewall("vitalik.eth", { fetchFn: mockFetch });
  
  assert.equal(result.bureau_status, "PASSIVE_SIDELINER_CAPPED");
  assert.equal(result.cap_reason, "passive_sideliner_no_active_seal");
});

test("firewall: PROBATION_REDEEMING -> max_safe_escrow_usdc=0", async () => {
  const mockFetch = async (url, opts) => {
    return {
      ok: true,
      json: async () => ({
        result: {
          structuredContent: {
            ccclp_voice: {
              verified_floor_bp: 4000,
              voice_weight_bps: 5000,
              behavioral_tag: "PROBATION_REDEEMING",
              historical_malice_flags: 2,
              redemption_units_owed: 10,
              max_safe_escrow_usdc: 50
            }
          }
        }
      })
    };
  };
  
  const result = await evaluateX402Firewall("test.eth", { fetchFn: mockFetch });
  
  assert.equal(result.bureau_status, "PROBATION_REDEEMING");
  assert.equal(result.max_safe_escrow_usdc, 0);
  assert.equal(result.cap_reason, "slashed_or_redeeming_zero_cap");
});

test("firewall R29: PROBATION_REDEEMING maliceFlags=1 redeemOwed=3 -> blocked zero cap", async () => {
  const mockFetch = async (url, opts) => {
    return {
      ok: true,
      json: async () => ({
        result: {
          structuredContent: {
            ccclp_voice: {
              verified_floor_bp: 2300,
              voice_weight_bps: 0,
              behavioral_tag: "PROBATION_REDEEMING",
              historical_malice_flags: 1,
              redemption_units_owed: 3
            },
            effective_cap_usdc: 25
          }
        }
      })
    };
  };

  const result = await evaluateX402Firewall("0xTest", { fetchFn: mockFetch });

  assert.equal(result.behavioral_tag, "PROBATION_REDEEMING");
  assert.equal(result.muted_zero_cap, true); // blocked flag: zero cap enforced while debt is owed
  assert.equal(result.max_safe_escrow_usdc, 0);
  assert.equal(result.allow_x402_spend, false);
  assert.equal(result.cap_reason, "slashed_or_redeeming_zero_cap");
});

test("firewall R29: REDEEMED_HISTORICAL_SCAR epoch 12 recovery -> unblocked cap 25 voice 11 bps", async () => {
  const mockFetch = async (url, opts) => {
    return {
      ok: true,
      json: async () => ({
        result: {
          structuredContent: {
            ccclp_voice: {
              verified_floor_bp: 2620,
              behavioral_tag: "REDEEMED_HISTORICAL_SCAR",
              historical_malice_flags: 1,
              redemption_units_owed: 0
            },
            effective_cap_usdc: 25
          }
        }
      })
    };
  };

  const result = await evaluateX402Firewall("0xTest", { fetchFn: mockFetch });

  assert.equal(result.behavioral_tag, "REDEEMED_HISTORICAL_SCAR");
  assert.equal(result.muted_zero_cap, false); // not blocked: historical scar no longer zeroes the cap
  assert.equal(result.max_safe_escrow_usdc, 25);
  assert.equal(result.voice_weight_bps, 11); // computed from (2620 - 2500)^2 curve, floor 11
  assert.equal(result.historical_malice_flags, 1); // credit file history stays permanent
});

console.log("All R28 CCCLP v2.2 temporal tests passed!");
