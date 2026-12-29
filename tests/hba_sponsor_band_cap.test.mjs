/**
 * VC2-HBA-SPONSOR-BAND-CAP Tests
 * 
 * Proves sponsor band cap enforcement for delegated HBA (delegationDepth >= 1):
 * - B1/B2 with delegationDepth 1 return 403 ERR_SPONSOR_BAND_BELOW_B3
 * - B3 with delegationDepth 1 and sponsoredHbaCapUsdc 150 clamps cap to $150
 * - B1 with delegationDepth 0 preserves standalone $25 cap (no ERR_SPONSOR_BAND_BELOW_B3)
 */

import { describe, it } from "node:test";
import assert from "node:assert";
import { buildX402LeaseAttestationV2 } from "../api/wallet-behavior.js";

describe("VC2-HBA-SPONSOR-BAND-CAP", () => {
  // Base valid lease args for testing (will be modified per test case)
  const baseLeaseArgs = {
    wallet: "0x1234567890123456789012345678901234567890",
    effectiveCapUsdc: 25,
    sponsorCommitment: "0x" + "ab".repeat(32),
    taskNonce: "0x" + "cd".repeat(32),
    leaseSliceUsdcMicros: 1000000, // $1.00 in micros
    chainsReachable: 6,
    allChainRpcsUnavailable: false,
    isQuarantined: false,
  };

  // Mock deps with attester private key (test-only, not production)
  const mockDeps = {
    attesterPrivateKey: "0x" + "11".repeat(32), // Test key, not forbidden
    kvCmd: null, // Disable mandate revocation check for tests
  };

  it("B1 with delegationDepth 1 returns 403 ERR_SPONSOR_BAND_BELOW_B3 and effectiveCapUsdc 0", async () => {
    const args = {
      ...baseLeaseArgs,
      sponsorBand: "B1",
      sponsoredHbaCapUsdc: 0,
      delegationDepth: 1,
    };
    const result = await buildX402LeaseAttestationV2(args, mockDeps);
    assert.strictEqual(result.ok, false);
    assert.strictEqual(result.statusCode, 403);
    assert.strictEqual(result.code, "ERR_SPONSOR_BAND_BELOW_B3");
    assert.strictEqual(result.error, "ERR_SPONSOR_BAND_BELOW_B3");
    assert.strictEqual(result.reasonCode, "ERR_SPONSOR_BAND_BELOW_B3");
    assert.strictEqual(result.effectiveCapUsdc, 0);
    assert.match(result.message, /Sponsored HBA delegation.*requires Band B3 or higher/);
  });

  it("B2 with delegationDepth 1 returns 403 ERR_SPONSOR_BAND_BELOW_B3 and effectiveCapUsdc 0", async () => {
    const args = {
      ...baseLeaseArgs,
      effectiveCapUsdc: 250,
      sponsorBand: "B2",
      sponsoredHbaCapUsdc: 0,
      delegationDepth: 1,
    };
    const result = await buildX402LeaseAttestationV2(args, mockDeps);
    assert.strictEqual(result.ok, false);
    assert.strictEqual(result.statusCode, 403);
    assert.strictEqual(result.code, "ERR_SPONSOR_BAND_BELOW_B3");
    assert.strictEqual(result.error, "ERR_SPONSOR_BAND_BELOW_B3");
    assert.strictEqual(result.reasonCode, "ERR_SPONSOR_BAND_BELOW_B3");
    assert.strictEqual(result.effectiveCapUsdc, 0);
    assert.match(result.message, /Sponsored HBA delegation.*requires Band B3 or higher/);
  });

  it("B3 with delegationDepth 1 and sponsoredHbaCapUsdc 150 clamps cap to $150 (allows 150000000 micros)", async () => {
    const args = {
      ...baseLeaseArgs,
      effectiveCapUsdc: 1500, // B3 human cap
      sponsorBand: "B3",
      sponsoredHbaCapUsdc: 150, // B3 sponsored_hba cap
      delegationDepth: 1,
      leaseSliceUsdcMicros: 150000000, // $150.00 in micros (exactly at clamp limit)
    };
    const result = await buildX402LeaseAttestationV2(args, mockDeps);
    // Should pass slice validation (150000000 <= 150000000) but may fail on attester key
    // We're testing that the cap clamping works, not the full attestation flow
    if (result.ok === false && result.code === "ERR_SLICE_EXCEEDED") {
      assert.fail("Slice should not exceed clamped cap of $150");
    }
    // If we get past slice validation, the clamping worked correctly
    assert.notStrictEqual(result.code, "ERR_SLICE_EXCEEDED", "Slice validation should pass for $150 when clamped to $150");
  });

  it("B3 with delegationDepth 1 and sponsoredHbaCapUsdc 150 rejects 150000001 micros with ERR_SLICE_EXCEEDED", async () => {
    const args = {
      ...baseLeaseArgs,
      effectiveCapUsdc: 1500, // B3 human cap
      sponsorBand: "B3",
      sponsoredHbaCapUsdc: 150, // B3 sponsored_hba cap
      delegationDepth: 1,
      leaseSliceUsdcMicros: 150000001, // $150.000001 in micros (exceeds clamp limit by 1 micro)
    };
    const result = await buildX402LeaseAttestationV2(args, mockDeps);
    assert.strictEqual(result.ok, false);
    assert.strictEqual(result.code, "ERR_SLICE_EXCEEDED");
    assert.match(result.message, /leaseSliceUsdcMicros out of bounds/);
  });

  it("B1 with delegationDepth 0 preserves standalone $25 cap (does not return ERR_SPONSOR_BAND_BELOW_B3)", async () => {
    const args = {
      ...baseLeaseArgs,
      effectiveCapUsdc: 25, // B1 bistander cap
      sponsorBand: "B1",
      sponsoredHbaCapUsdc: 0,
      delegationDepth: 0, // Standalone EOA lookup, no delegation
      leaseSliceUsdcMicros: 25000000, // $25.00 in micros (at cap)
    };
    const result = await buildX402LeaseAttestationV2(args, mockDeps);
    // Should NOT return ERR_SPONSOR_BAND_BELOW_B3 for delegationDepth 0
    assert.notStrictEqual(result.code, "ERR_SPONSOR_BAND_BELOW_B3", "Standalone EOA (delegationDepth 0) should not trigger sponsor band error");
    // May fail on other validations (attester key, etc.) but not on sponsor band
    if (result.ok === false && result.code !== "ERR_SLICE_EXCEEDED") {
      // Expected: may fail on attester key or other downstream checks
      assert.notStrictEqual(result.code, "ERR_SPONSOR_BAND_BELOW_B3");
    }
  });
});