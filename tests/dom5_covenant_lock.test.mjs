import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isValidMandateNonce } from "../api/wallet-behavior.js";
import { buildDualChainX402Quote } from "../lib/trust_guard.js";
import { resetVerifierMemForTest, recordOgZapObligation, sumOgZapDueWei } from "../lib/x402_settlement_verifier.js";
import verifyReceiptHandler from "../api/verify-receipt.js";
import { verifyAndReleaseX402Lease } from "../lib/x402_settlement_verifier.js";
import { evaluateAndVerifyPostage } from "../lib/x402_postage_gate.js";
import { resetMcpPostageTrialForTests } from "../api/mcp.js";

describe("Domain 5 Covenant-Lock (CARD-DOM5-1)", () => {
  
  it("isValidMandateNonce rejects invalid values", () => {
    assert.equal(isValidMandateNonce({}), false);
    assert.equal(isValidMandateNonce([]), false);
    assert.equal(isValidMandateNonce(null), false);
    assert.equal(isValidMandateNonce(true), false);
    assert.equal(isValidMandateNonce(false), false);
    assert.equal(isValidMandateNonce(-1), false);
    assert.equal(isValidMandateNonce(1.5), false);
    assert.equal(isValidMandateNonce(NaN), false);
    assert.equal(isValidMandateNonce("abc"), false);
    assert.equal(isValidMandateNonce("-1"), false);
    assert.equal(isValidMandateNonce("9007199254740992"), false);
  });

  it("isValidMandateNonce accepts valid values", () => {
    assert.equal(isValidMandateNonce(undefined), true);
    assert.equal(isValidMandateNonce(0), true);
    assert.equal(isValidMandateNonce(42), true);
    assert.equal(isValidMandateNonce("42"), true);
  });

  it("buildDualChainX402Quote excludes WLD and includes USDC", () => {
    const q1 = buildDualChainX402Quote("SUB_LEASE", { chainTier: 3, twap15mMicros: "500" });
    assert.equal(q1.accepts.filter(a => a.extra?.asset_symbol === "WLD").length, 0);
    assert.ok(q1.accepts.filter(a => a.extra?.asset_symbol === "USDC").length >= 1);

    const q2 = buildDualChainX402Quote("SUB_LEASE", { chainTier: 3, twap15mMicros: "60000000" });
    assert.equal(q2.accepts.filter(a => a.extra?.asset_symbol === "WLD").length, 0);
    assert.ok(q2.accepts.filter(a => a.extra?.asset_symbol === "USDC").length >= 1);

    const q3 = buildDualChainX402Quote("SUB_LEASE", { chainTier: 3, twap15mMicros: "1500000", twap24hMicros: "1000000" });
    assert.equal(q3.accepts.filter(a => a.extra?.asset_symbol === "WLD").length, 0);
    assert.ok(q3.accepts.filter(a => a.extra?.asset_symbol === "USDC").length >= 1);
  });

  it("recordOgZapObligation and sumOgZapDueWei work correctly", async () => {
    resetVerifierMemForTest();
    
    const epoch = 1;
    const recipient = "0x9a59fD7274084429fA11EA5575C509a7682062B3";
    const txHash = "0x" + "ab".repeat(32);
    
    await recordOgZapObligation({ epoch, recipient, chainId: 8453, txHash, usdMicrosEquivalent: "3000", wldTwapMicros: "244600" }, { useBlob: false });
    const result2 = await recordOgZapObligation({ epoch, recipient, chainId: 8453, txHash, usdMicrosEquivalent: "3000", wldTwapMicros: "244600" }, { useBlob: false });
    
    assert.equal(result2.alreadyRecorded, true);
    assert.equal(result2.wldDueWei, "613246116107932");
    
    const sum = await sumOgZapDueWei({ epoch, recipient }, {});
    assert.equal(sum.totalWldDueWei, "613246116107932");
    assert.equal(sum.usdcToTorch0, 0);
  });

  it("verifyReceiptHandler returns correct HTTP response", async () => {
    resetVerifierMemForTest();
    
    await recordOgZapObligation({ epoch: 1, recipient: "0x9a59fD7274084429fA11EA5575C509a7682062B3", chainId: 8453, txHash: "0x" + "ab".repeat(32), usdMicrosEquivalent: "3000", wldTwapMicros: "244600" }, { useBlob: false });
    
    let capturedStatus = null;
    let capturedJson = null;
    const mockRes = {
      setHeader() {},
      status(code) { capturedStatus = code; return this; },
      json(data) { capturedJson = data; return this; }
    };
    
    await verifyReceiptHandler({ method: "GET", url: "/api/verify-receipt?mode=og_zap_due&epoch=1&recipient=0x9a59fD7274084429fA11EA5575C509a7682062B3", headers: {} }, mockRes);
    
    assert.equal(capturedStatus, 200);
    assert.equal(capturedJson.totalWldDueWei, "613246116107932");
  });

  it("verifyAndReleaseX402Lease Path-W Chain-480 WLD settlement", async () => {
    // Build log data: 5 words of 32 bytes each (320 hex chars)
    // tier=1, grossWei=2000000000000000, nodeWei=1900000000000000, ogWei=100000000000000, taskNonce=0x11..11
    const tierHex = BigInt(1).toString(16).padStart(64, "0");
    const grossWeiHex = BigInt(2000000000000000).toString(16).padStart(64, "0");
    const nodeWeiHex = BigInt(1900000000000000).toString(16).padStart(64, "0");
    const ogWeiHex = BigInt(100000000000000).toString(16).padStart(64, "0");
    const taskNonceHex = "11".repeat(32);
    
    const rpcCall = async () => ({
      status: "0x1",
      blockNumber: "0x10",
      logs: [{
        topics: [
          "0xf4b932b9ef97dde0c43338cf196953d1220585079f0ac0a87274c738890ba350",
          "0x" + "0".repeat(63) + "1",
          "0x" + "0".repeat(24) + "9a59fd7274084429fa11ea5575c509a7682062b3"
        ],
        data: "0x" + tierHex + grossWeiHex + nodeWeiHex + ogWeiHex + taskNonceHex
      }]
    });
    
    const result = await verifyAndReleaseX402Lease(
      {
        wallet: "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3",
        sponsorCommitment: "0x" + "22".repeat(32),
        taskNonce: "0x" + "11".repeat(32),
        settlementTxHash: "0x" + "cd".repeat(32),
        chainId: 480,
        tokenAddress: "0x2cFc85d8E48F8EAB294be644d9E25C3030863003",
        recipient: "0x9a59fD7274084429fA11EA5575C509a7682062B3",
        expectedAmount: "2000000000000000"
      },
      {
        kvCmd: async () => "OK",
        payTo: ["0x9a59fD7274084429fA11EA5575C509a7682062B3"],
        rpcCall
      }
    );
    
    assert.equal(result.httpStatus, 200);
    assert.equal(result.payload.settlement_mode, "PATH_W_COVENANT_SPLIT");
    assert.equal(result.payload.usdc_to_torch0, 0);
  });

  it("evaluateAndVerifyPostage returns 402 for commercial lease", () => {
    const result = evaluateAndVerifyPostage({
      intent: "COMMERCIAL_X402_LEASE",
      dailyCount: 6,
      actor: "HUMAN_UI",
      band: "B5",
      req: { headers: { origin: "https://fluxnimbusai.com" } }
    });
    
    assert.equal(result.allow, false);
    assert.equal(result.status, 402);
    assert.equal(typeof resetMcpPostageTrialForTests, "function");
  });

});
