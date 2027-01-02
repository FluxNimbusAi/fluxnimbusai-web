import { test } from "node:test";
import assert from "node:assert/strict";
import { Wallet } from "ethers";
import { verifyCrossChainPohLineage, createTandaHbsAgentKitActionProvider, buildTandaHbsChallengeHeader } from "../lib/trust_guard.js";

test("free_passport_mcp in challenge header", () => {
  const header = buildTandaHbsChallengeHeader({ reason_code: "AUTH_REQUIRED" });
  const parsed = JSON.parse(header);
  assert.equal(parsed.free_passport_mcp, "https://fluxnimbusai.com/mcp");
});

test("valid real Wallet.createRandom() PoH link -> B3/B4/B5", async () => {
  const pohWallet = Wallet.createRandom();
  const baseWallet = Wallet.createRandom();
  const msg = "TandaHBS:PoHLink:v1:480:" + pohWallet.address.toLowerCase() + ":8453:" + baseWallet.address.toLowerCase();
  const { hashMessage } = await import("ethers");
  const digest = hashMessage(msg);
  const sig = pohWallet.signingKey.sign(digest).serialized;
  
  const res = verifyCrossChainPohLineage({
    pohLinkSignature: sig,
    pohSigner: pohWallet.address,
    baseSigner: baseWallet.address,
    verifiedOnchainFloorBp: 6000,
    agentBookHumanId: "0xabc123",
    agentBookVerified: true,
  });
  
  assert.equal(res.ok, true);
  assert.equal(res.anchored, true);
  assert.equal(res.sig_verified, true);
  assert.ok(["B3", "B4", "B5"].includes(res.band));
  assert.ok(res.capUsdc >= 50);
});

test("forged/unanchored claiming floorBp 9500 -> clamped <6000 B1 cap 10", () => {
  const res = verifyCrossChainPohLineage({
    verifiedOnchainFloorBp: 9500,
    agentBookHumanId: null,
    agentBookVerified: false,
  });
  
  assert.equal(res.ok, true);
  assert.equal(res.anchored, false);
  assert.ok(res.verifiedFloorBp < 6000);
  assert.equal(res.band, "B1");
  assert.equal(res.capUsdc, 10);
  assert.equal(res.leaseSliceUsdcMicros, "10000000");
});

test("arbitrary signed string hello fails canonical check -> B1 unanchored", async () => {
  const pohWallet = Wallet.createRandom();
  const baseWallet = Wallet.createRandom();
  const { hashMessage } = await import("ethers");
  const digest = hashMessage("hello");
  const sig = pohWallet.signingKey.sign(digest).serialized;
  
  const res = verifyCrossChainPohLineage({
    pohLinkSignature: sig,
    pohLinkMessage: "hello",
    pohSigner: pohWallet.address,
    baseSigner: baseWallet.address,
    verifiedOnchainFloorBp: 9500,
    agentBookHumanId: "0xabc123",
    agentBookVerified: true,
  });
  
  assert.equal(res.sig_verified, false);
  assert.equal(res.anchored, false);
  assert.equal(res.band, "B1");
  assert.equal(res.capUsdc, 10);
  assert.equal(res.leaseSliceUsdcMicros, "10000000");
});

test("valid canonical signature from unverified random EOA stays clamped B1", async () => {
  const pohWallet = Wallet.createRandom();
  const baseWallet = Wallet.createRandom();
  const msg = "TandaHBS:PoHLink:v1:480:" + pohWallet.address.toLowerCase() + ":8453:" + baseWallet.address.toLowerCase();
  const { hashMessage } = await import("ethers");
  const digest = hashMessage(msg);
  const sig = pohWallet.signingKey.sign(digest).serialized;
  
  const res = verifyCrossChainPohLineage({
    pohLinkSignature: sig,
    pohSigner: pohWallet.address,
    baseSigner: baseWallet.address,
    verifiedOnchainFloorBp: 9500,
    agentBookHumanId: null,
    agentBookVerified: false,
  });
  
  assert.equal(res.sig_verified, true);
  assert.equal(res.anchored, false);
  assert.ok(res.verifiedFloorBp < 6000);
  assert.equal(res.band, "B1");
  assert.equal(res.capUsdc, 10);
  assert.equal(res.leaseSliceUsdcMicros, "10000000");
});

test("spoofed caller pohFloorBp 9500 ignored when anchored -> stays at serverFloor", async () => {
  const pohWallet = Wallet.createRandom();
  const baseWallet = Wallet.createRandom();
  const msg = "TandaHBS:PoHLink:v1:480:" + pohWallet.address.toLowerCase() + ":8453:" + baseWallet.address.toLowerCase();
  const { hashMessage } = await import("ethers");
  const digest = hashMessage(msg);
  const sig = pohWallet.signingKey.sign(digest).serialized;
  
  const res = verifyCrossChainPohLineage({
    pohLinkSignature: sig,
    pohSigner: pohWallet.address,
    baseSigner: baseWallet.address,
    verifiedOnchainFloorBp: 7500,
    pohFloorBp: 9500,
    agentBookHumanId: "0xabc123",
    agentBookVerified: true,
  });
  
  assert.equal(res.anchored, true);
  assert.equal(res.verifiedFloorBp, 7500);
  assert.equal(res.band, "B4");
  assert.equal(res.capUsdc, 250);
});

test("USDbC rejection in verifyCrossChainPohLineage", () => {
  const res = verifyCrossChainPohLineage({
    asset: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA",
  });
  
  assert.equal(res.ok, false);
  assert.equal(res.veto_code, "ERR_LEGACY_USDBC_REJECTED");
  assert.equal(res.usdcToTorch0, 0);
});

test("createTandaHbsAgentKitActionProvider native Base Circle USDC allow + usdcToTorch0 === 0", () => {
  const provider = createTandaHbsAgentKitActionProvider();
  
  assert.equal(provider.version, "3.6.7");
  assert.equal(provider.name, "tandahbs-trust-guard");
  assert.equal(provider.usdcToTorch0, 0);
  assert.equal(provider.nativeBaseUsdc, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  assert.equal(provider.nativeWorldUsdc, "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1");
  assert.deepEqual(provider.rejectedAssets, ["0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA"]);
  
  const baseRes = provider.validateAsset("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  assert.equal(baseRes.ok, true);
  assert.equal(baseRes.usdcToTorch0, 0);
  
  const worldRes = provider.validateAsset("0x79A02482A880bCE3F13e09Da970dC34db4CD24d1");
  assert.equal(worldRes.ok, true);
  assert.equal(worldRes.usdcToTorch0, 0);
  
  const usdbcRes = provider.validateAsset("0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca");
  assert.equal(usdbcRes.ok, false);
  assert.equal(usdbcRes.error_code, "ERR_LEGACY_USDBC_REJECTED");
  assert.equal(usdbcRes.usdcToTorch0, 0);
  
  const unsupportedRes = provider.validateAsset("0x1234567890123456789012345678901234567890");
  assert.equal(unsupportedRes.ok, false);
  assert.equal(unsupportedRes.error_code, "ERR_UNSUPPORTED_ASSET");
  assert.equal(unsupportedRes.usdcToTorch0, 0);
  
  assert.equal(provider.supportsNetwork("8453"), true);
  assert.equal(provider.supportsNetwork("eip155:8453"), true);
  assert.equal(provider.supportsNetwork("480"), true);
  assert.equal(provider.supportsNetwork("eip155:480"), true);
  assert.equal(provider.supportsNetwork("1"), false);
  
  const actions = provider.getActions();
  assert.ok(actions.length >= 4);
  const trustCheck = actions.find(a => a.id === "trust-check");
  const escrowTriad = actions.find(a => a.id === "escrow-triad");
  const x402Quote = actions.find(a => a.id === "x402-quote");
  const pohLineage = actions.find(a => a.id === "cross-chain-poh-lineage");
  assert.ok(trustCheck);
  assert.ok(escrowTriad);
  assert.ok(x402Quote);
  assert.ok(pohLineage);
});


// Wave R42: Zero-email KZN-START anti-flood gating tests
test("zero-email KZN-START-001 without solution_payload fails 400", async () => {
  const { evaluateContribution } = await import("../api/contributions.js");
  
  const result = await evaluateContribution({
    challenge_id: "KZN-START-001",
    claimer_signer: "0x1234567890123456789012345678901234567890",
    title: "Test contribution",
    summary: "Testing zero-email exemption requires solution_payload",
    // No solution_payload or submission field
  }, { sandbox: true });
  
  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  assert.equal(result.code, "INVALID_CONTRIBUTION_PAYLOAD");
});

test("invalid AST KZN-START-001 fails 422 ERR_CCCLP_EDGE_SCHEMA_PRECHECK with 0 dualCmd SET writes", async () => {
  const { evaluateContribution } = await import("../api/contributions.js");
  
  let setWriteCount = 0;
  const mockDualCmd = async (cmd, key, value, exSec) => {
    if (cmd === "SET") setWriteCount++;
    return null;
  };
  
  const result = await evaluateContribution({
    challenge_id: "KZN-START-001",
    claimer_signer: "0x1234567890123456789012345678901234567890",
    title: "Test contribution",
    summary: "Testing invalid AST payload for precheck validation",
    solution_payload: "def wrong_entrypoint(vec):\n  return 1", // Invalid entrypoint name
  }, { 
    sandbox: false,
    dualCmd: mockDualCmd,
    namespace: "wallet"
  });
  
  assert.equal(result.ok, false);
  assert.equal(result.status, 422);
  assert.equal(result.code, "ERR_CCCLP_EDGE_SCHEMA_PRECHECK");
  // Verify no dualCmd SET writes occurred (precheck runs before any state mutation)
  assert.equal(setWriteCount, 0);
});

test("malformed claim_commitment fails 400", async () => {
  const { evaluateContribution } = await import("../api/contributions.js");
  
  const result = await evaluateContribution({
    challenge_id: "KZN-START-001",
    claimer_signer: "0x1234567890123456789012345678901234567890",
    title: "Test contribution",
    summary: "Testing malformed claim_commitment",
    solution_payload: "def evaluate_x402_vector(vec):\n  return {}",
    claim_commitment: "invalid_not_hex", // Not a valid 0x-prefixed 64-hex string
  }, { sandbox: true });
  
  assert.equal(result.ok, false);
  assert.equal(result.status, 400);
  // Should fail on claim_commitment validation
  assert.ok(result.error.includes("claim_commitment") || result.code.includes("CLAIM"));
});

test("6th submission from same wallet/IP returns 429 contrib_daily_limit_reached via dualCmd fallback", async () => {
  const { evaluateContribution } = await import("../api/contributions.js");
  
  const callerKey = "ip:192.168.1.1";
  const rlStore = new Map();
  const rlKeysWritten = [];
  
  const mockDualCmd = async (cmd, key, value, exSec) => {
    if (cmd === "GET") {
      return rlStore.get(key) ?? null;
    }
    if (cmd === "SET") {
      rlStore.set(key, value);
      rlKeysWritten.push(key);
    }
    return null;
  };
  
  // Submit 5 times (should succeed)
  for (let i = 0; i < 5; i++) {
    const result = await evaluateContribution({
      challenge_id: "KZN-WP27-001",
      claimer_signer: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
      handle: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
      title: `Test contribution ${i}`,
      summary: "Valid contribution summary for quota test item " + i,
      reply_email: `user${i}@example.com`,
    }, {
      sandbox: false,
      callerKey,
      dualCmd: mockDualCmd,
      now: Date.now() + 100000 + i * 1000,
      idempotencyKey: "rl-test-" + i,
    });
    
    // First 5 should pass quota check (may fail on other validations)
    if (result.status === 429) {
      assert.fail(`Unexpected 429 on submission ${i + 1}`);
    }
  }
  
  // 6th submission should hit rate limit
  const sixthResult = await evaluateContribution({
    challenge_id: "KZN-WP27-001",
    claimer_signer: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    handle: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    title: "Test contribution 6",
    summary: "Submission 6 - should be rate limited",
    reply_email: "user6@example.com",
  }, {
    sandbox: false,
    callerKey,
    dualCmd: mockDualCmd,
    now: Date.now() + 100000 + 5 * 1000,
    idempotencyKey: "rl-test-6",
  });
  
  assert.equal(sixthResult.ok, false);
  assert.equal(sixthResult.status, 429);
  assert.equal(sixthResult.code, "contrib_daily_limit_reached");
  
  // Verify rate-limit state was persisted via dualCmd
  const rlKeys = rlKeysWritten.filter(k => k.includes("contrib:rl:"));
  assert.ok(rlKeys.length > 0, "Rate-limit state should be written via dualCmd");
});
