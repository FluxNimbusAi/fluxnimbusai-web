// tests/ex2a_revoke_hotfix.test.mjs
// DML5-B / EX2A hotfix verification suite (pure UTF-8, LF endings).
//
// Covers:
//   (a)  handler POST revoke_mandate -> 200 REVOKED, then release_lease Path 1
//        with a mocked Chain-480 USDC Transfer receipt -> 200 SETTLED
//   (b)  handleRevokeMandate rejects attacker signature (401 ERR_INVALID_SIGNATURE)
//        and malformed sponsorLc (400 ERR_INVALID_SPONSOR_ADDRESS)
//   (c)  isMandateRevoked true after handleRevokeMandate + resetVerifierMemForTest()
//   (d1) wrong sponsorSalt -> 403 ERR_SPONSOR_COMMITMENT_PREIMAGE_MISMATCH, 0 KV writes
//   (d2) stale revokeTimestamp (nowSec - 7200) -> 401 ERR_STALE_REVOKE_TIMESTAMP
//   (e)  VULN-KV-1: Path 2 forged audience signature -> 401 with 0 KV GETs
//   (f)  inspectCrossChainEip7702 delegate tiers (sweeper quarantine / audited /
//        behavioral bait-switch quarantine)
//   (g)  evaluateWildX402SellerCalibration caps per PSTI tier
//
// Run: node --test tests/ex2a_revoke_hotfix.test.mjs

import { describe, it, beforeEach } from "node:test";
import assert from "node:assert";
import { Wallet, id, toBeHex } from "ethers";
import handler from "../api/verify-receipt.js";
import {
  handleRevokeMandate,
  isMandateRevoked,
  resetVerifierMemForTest,
  computeSponsorCommitment,
  verifyAndReleaseX402Lease,
} from "../lib/x402_settlement_verifier.js";
import { inspectCrossChainEip7702 } from "../lib/multichain_identity.js";
import { evaluateWildX402SellerCalibration } from "../lib/quotient_hodge_6chain.js";
import { computeBuyerHillDiversity } from "../lib/quotient_hodge_6chain.js";
import { inspectWalletBehavior } from "../api/wallet-behavior.js";

// ---------------------------------------------------------------------------
// Local KV command helper: in-memory SET/GET/EVAL dispatcher with call counters.
// ---------------------------------------------------------------------------
function makeKv() {
  const store = new Map();
  const state = { getCount: 0, setCount: 0, evalCount: 0 };
  const kvCmd = async (cmd, ...args) => {
    const c = String(cmd).toUpperCase();
    if (c === "SET") {
      state.setCount += 1;
      store.set(String(args[0]), String(args[1]));
      return "OK";
    }
    if (c === "GET") {
      state.getCount += 1;
      const v = store.get(String(args[0]));
      return v === undefined ? null : v;
    }
    if (c === "EVAL") {
      state.evalCount += 1;
      return 0;
    }
    throw new Error("unsupported kv cmd: " + cmd);
  };
  return { kvCmd, state, store };
}

const SPONSOR_SALT = "0x" + "11".repeat(32);

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function revokeMessage(addrLc, commitmentLc, mandateNonce, revokeTimestamp) {
  return `TANDAHBS_REVOKE_MANDATE_V2|480|${addrLc}|${commitmentLc}|${mandateNonce}|${revokeTimestamp}`;
}

function mkRes() {
  const res = {
    statusCode: null,
    body: null,
    headers: {},
    setHeader(name, value) {
      res.headers[name] = value;
      return res;
    },
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(payload) {
      res.body = payload;
      return res;
    },
    end() {
      return res;
    },
  };
  return res;
}

describe("EX2A revoke hotfix (DML5-B)", () => {
  beforeEach(() => {
    resetVerifierMemForTest();
  });

  it("(a) handler revoke_mandate -> REVOKED, then release_lease Path 1 -> SETTLED", async () => {
    const kv = makeKv();
    const sponsor = Wallet.createRandom();
    const commitment = computeSponsorCommitment(SPONSOR_SALT, sponsor.address);
    const ts = nowSec();
    const msg = revokeMessage(sponsor.address.toLowerCase(), commitment.toLowerCase(), 8, ts);
    const signature = await sponsor.signMessage(msg);

    const res1 = mkRes();
    await handler(
      {
        method: "POST",
        headers: {},
        url: "/api/verify-receipt",
        body: JSON.stringify({
          action: "revoke_mandate",
          sponsorSalt: SPONSOR_SALT,
          sponsorCommitment: commitment,
          mandateNonce: 8,
          revokeTimestamp: ts,
          sponsorLc: sponsor.address,
          signature,
        }),
      },
      res1,
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(res1.statusCode, 200);
    assert.deepStrictEqual(res1.body, { ok: true, status: "REVOKED" });

    // Path 1: settlement tx with mocked Chain-480 USDC Transfer receipt.
    const recipient = Wallet.createRandom();
    const usdc480 = "0x79A02482A880bCE3F13e09Da970dC34db4CD24d1";
    const rpcCall = async (method) => {
      if (method === "eth_getTransactionReceipt") {
        return {
          status: "0x1",
          blockNumber: "0x64",
          logs: [
            {
              address: usdc480,
              topics: [
                id("Transfer(address,address,uint256)"),
                "0x" + "0".repeat(64),
                "0x" + recipient.address.slice(2).toLowerCase().padStart(64, "0"),
              ],
              data: toBeHex(1000000n, 32),
            },
          ],
        };
      }
      if (method === "eth_blockNumber") {
        return "0x70";
      }
      throw new Error("unexpected rpc method: " + method);
    };

    const res2 = mkRes();
    await handler(
      {
        method: "POST",
        headers: {},
        url: "/api/verify-receipt",
        body: JSON.stringify({
          action: "release_lease",
          chainId: 480,
          wallet: "0x1111111111111111111111111111111111111111",
          sponsorCommitment: "0x" + "22".repeat(32),
          taskNonce: "0x" + "33".repeat(32),
          settlementTxHash: "0x" + "44".repeat(32),
          tokenAddress: usdc480,
          recipient: recipient.address,
          expectedAmount: "1000000",
        }),
      },
      res2,
      { kvCmd: kv.kvCmd, rpcCall, payTo: [recipient.address] }
    );
    assert.strictEqual(res2.statusCode, 200);
    assert.deepStrictEqual(res2.body, { ok: true, status: "SETTLED" });
  });

  it("(b) handleRevokeMandate rejects attacker signature and malformed sponsorLc", async () => {
    const kv = makeKv();
    const victim = Wallet.createRandom();
    const attacker = Wallet.createRandom();
    const commitment = computeSponsorCommitment(SPONSOR_SALT, victim.address);
    const ts = nowSec();
    const msg = revokeMessage(victim.address.toLowerCase(), commitment.toLowerCase(), 8, ts);

    const badSig = await attacker.signMessage(msg);
    const r1 = await handleRevokeMandate(
      {
        sponsorSalt: SPONSOR_SALT,
        sponsorCommitment: commitment,
        mandateNonce: 8,
        revokeTimestamp: ts,
        sponsorLc: victim.address,
        signature: badSig,
      },
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(r1.httpStatus, 401);
    assert.strictEqual(r1.payload.code, "ERR_INVALID_SIGNATURE");
    assert.strictEqual(kv.state.setCount, 0);

    const goodSig = await victim.signMessage(msg);
    const r2 = await handleRevokeMandate(
      {
        sponsorSalt: SPONSOR_SALT,
        sponsorCommitment: commitment,
        mandateNonce: 8,
        revokeTimestamp: ts,
        sponsorLc: "not-an-address",
        signature: goodSig,
      },
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(r2.httpStatus, 400);
    assert.strictEqual(r2.payload.code, "ERR_INVALID_SPONSOR_ADDRESS");
    assert.strictEqual(kv.state.setCount, 0);
  });

  it("(c) isMandateRevoked returns true after revoke + resetVerifierMemForTest", async () => {
    const kv = makeKv();
    const sponsor = Wallet.createRandom();
    const commitment = computeSponsorCommitment(SPONSOR_SALT, sponsor.address);
    const ts = nowSec();
    const msg = revokeMessage(sponsor.address.toLowerCase(), commitment.toLowerCase(), 8, ts);
    const sig = await sponsor.signMessage(msg);

    const rev = await handleRevokeMandate(
      {
        sponsorSalt: SPONSOR_SALT,
        sponsorCommitment: commitment,
        mandateNonce: 8,
        revokeTimestamp: ts,
        sponsorLc: sponsor.address,
        signature: sig,
      },
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(rev.httpStatus, 200);
    assert.deepStrictEqual(rev.payload, { ok: true, status: "REVOKED" });

    resetVerifierMemForTest();
    assert.strictEqual(await isMandateRevoked(commitment, 8, kv.kvCmd), true);
    // Case-normalized commitment must resolve to the same revoked key.
    assert.strictEqual(await isMandateRevoked(commitment.toUpperCase(), 8, kv.kvCmd), true);
  });

  it("(d1) wrong sponsorSalt -> 403 preimage mismatch with 0 KV writes", async () => {
    const kv = makeKv();
    const sponsor = Wallet.createRandom();
    const realCommitment = computeSponsorCommitment(SPONSOR_SALT, sponsor.address);
    const wrongSalt = "0x" + "22".repeat(32);
    const ts = nowSec();
    const msg = revokeMessage(sponsor.address.toLowerCase(), realCommitment.toLowerCase(), 8, ts);
    const sig = await sponsor.signMessage(msg);

    const r = await handleRevokeMandate(
      {
        sponsorSalt: wrongSalt,
        sponsorCommitment: realCommitment,
        mandateNonce: 8,
        revokeTimestamp: ts,
        sponsorLc: sponsor.address,
        signature: sig,
      },
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(r.httpStatus, 403);
    assert.strictEqual(r.payload.code, "ERR_SPONSOR_COMMITMENT_PREIMAGE_MISMATCH");
    assert.strictEqual(kv.state.setCount, 0);
    assert.strictEqual(kv.state.getCount, 0);
  });

  it("(d2) stale revokeTimestamp -> 401 ERR_STALE_REVOKE_TIMESTAMP", async () => {
    const kv = makeKv();
    const sponsor = Wallet.createRandom();
    const commitment = computeSponsorCommitment(SPONSOR_SALT, sponsor.address);
    const staleTs = nowSec() - 7200;
    const msg = revokeMessage(sponsor.address.toLowerCase(), commitment.toLowerCase(), 8, staleTs);
    const sig = await sponsor.signMessage(msg);

    const r = await handleRevokeMandate(
      {
        sponsorSalt: SPONSOR_SALT,
        sponsorCommitment: commitment,
        mandateNonce: 8,
        revokeTimestamp: staleTs,
        sponsorLc: sponsor.address,
        signature: sig,
      },
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(r.httpStatus, 401);
    assert.strictEqual(r.payload.code, "ERR_STALE_REVOKE_TIMESTAMP");
    assert.strictEqual(kv.state.setCount, 0);
  });

  it("(e) VULN-KV-1: Path 2 forged audience signature -> 401 with 0 KV GETs", async () => {
    const kv = makeKv();
    const wallet = Wallet.createRandom();
    const audienceCaller = Wallet.createRandom();
    const taskNonce = "0x" + "55".repeat(32);
    // Forged: signed by a third party that is neither wallet nor audienceCaller.
    const forger = Wallet.createRandom();
    const audienceSignature = await forger.signMessage(
      `TANDAHBS_RELEASE_LEASE_V1|${taskNonce}|${wallet.address.toLowerCase()}`
    );

    const r = await verifyAndReleaseX402Lease(
      {
        wallet: wallet.address,
        sponsorCommitment: computeSponsorCommitment(SPONSOR_SALT, wallet.address),
        taskNonce,
        audienceCaller: audienceCaller.address,
        audienceSignature,
        releaseConfirmed: true,
      },
      { kvCmd: kv.kvCmd }
    );
    assert.strictEqual(r.httpStatus, 401);
    assert.strictEqual(r.payload.code, "ERR_INVALID_AUDIENCE_SIGNATURE");
    assert.strictEqual(kv.state.getCount, 0);
    assert.strictEqual(kv.state.setCount, 0);
  });

  it("(f) inspectCrossChainEip7702 delegate tiering", () => {
    const base = { sourceChain: 480, targetChain: 480, amountUsdc: 10 };

    // Zero-address delegate -> sweeper quarantine.
    const zero = inspectCrossChainEip7702({
      ...base,
      codeHex: "0xef0100" + "0".repeat(40),
    });
    assert.strictEqual(zero.tier, "SWEEPER_QUARANTINE");
    assert.strictEqual(zero.code, "ERR_EIP7702_SWEEPER_QUARANTINED");

    // Ronin bridge exploiter veto seed -> sweeper quarantine.
    const ronin = inspectCrossChainEip7702({
      ...base,
      codeHex: "0xef0100" + "098b716b8aaf21512996dc57eb0615e2383e2f96",
    });
    assert.strictEqual(ronin.tier, "SWEEPER_QUARANTINE");
    assert.strictEqual(ronin.code, "ERR_EIP7702_SWEEPER_QUARANTINED");

    // SafeL2 v1.4.1 -> audited, not suspicious.
    const safe = inspectCrossChainEip7702({
      ...base,
      codeHex: "0xef0100" + "29fcb43b46531bca003ddc8fcb67ffe91900c762",
    });
    assert.strictEqual(safe.tier, "AUDITED");
    assert.strictEqual(safe.suspicious, false);

    // SafeL2 + zero-reserve auto-sweep behavioral flag -> quarantine.
    const safeSweep = inspectCrossChainEip7702({
      ...base,
      codeHex: "0xef0100" + "29fcb43b46531bca003ddc8fcb67ffe91900c762",
      zeroReserveAutoSweep: true,
    });
    assert.strictEqual(safeSweep.tier, "SWEEPER_QUARANTINE");
    assert.strictEqual(safeSweep.code, "ERR_EIP7702_SWEEPER_QUARANTINED");

    // SafeL2 + cross-chain bait-switch behavioral flag -> quarantine.
    const safeBait = inspectCrossChainEip7702({
      ...base,
      codeHex: "0xef0100" + "29fcb43b46531bca003ddc8fcb67ffe91900c762",
      crossChainBaitSwitch: true,
    });
    assert.strictEqual(safeBait.tier, "SWEEPER_QUARANTINE");
    assert.strictEqual(safeBait.code, "ERR_EIP7702_SWEEPER_QUARANTINED");
  });

  it("(g) evaluateWildX402SellerCalibration caps", () => {
    const vAcycQuot = 50000;

    const b0 = evaluateWildX402SellerCalibration({ tier: "B0_QUARANTINED", vAcycQuot });
    assert.strictEqual(b0.effective_cap_usdc, 0);

    const b1 = evaluateWildX402SellerCalibration({ tier: "B1_COLD_UNPROVEN", vAcycQuot });
    assert.strictEqual(b1.effective_cap_usdc, 25);

    const b2 = evaluateWildX402SellerCalibration({ tier: "B2_VERIFIED_SELLER", vAcycQuot });
    assert.strictEqual(b2.effective_cap_usdc, 1500);

    const b3 = evaluateWildX402SellerCalibration({ tier: "B3_ANCHORED_SELLER", vAcycQuot });
    assert.strictEqual(b3.effective_cap_usdc, 5000);

    const b5 = evaluateWildX402SellerCalibration({
      tier: "B5_POH_CROWN",
      vAcycQuot,
      chainId: 480,
      pohVerified: true,
    });
    assert.strictEqual(b5.effective_cap_usdc, 15000);

    // B5 outside Chain-480 PoH -> quarantined to B0 with explicit code.
    const b5Base = evaluateWildX402SellerCalibration({
      tier: "B5_POH_CROWN",
      vAcycQuot,
      chainId: 8453,
      pohVerified: true,
    });
    assert.strictEqual(b5Base.tier, "B0_QUARANTINED");
    assert.strictEqual(b5Base.effective_cap_usdc, 0);
    assert.strictEqual(b5Base.code, "ERR_B5_REQUIRES_CHAIN480_POH");

    // Standalone agent cap overrides B5 crown cap.
    const b5Agent = evaluateWildX402SellerCalibration({
      tier: "B5_POH_CROWN",
      vAcycQuot,
      chainId: 480,
      pohVerified: true,
      isStandaloneAgent: true,
    });
    assert.strictEqual(b5Agent.effective_cap_usdc, 250);
  });

  it("(h) launch_gates mode without KV env -> UNCONFIGURED_PRE_KV, ctslp_kv_configured false", async () => {
    // Save original env
    const origUpstashUrl = process.env.UPSTASH_REDIS_REST_URL;
    const origUpstashToken = process.env.UPSTASH_REDIS_REST_TOKEN;
    const origKvUrl = process.env.KV_REST_API_URL;
    const origKvToken = process.env.KV_REST_API_TOKEN;

    try {
      // Unset KV env vars to simulate pre-KV state
      delete process.env.UPSTASH_REDIS_REST_URL;
      delete process.env.UPSTASH_REDIS_REST_TOKEN;
      delete process.env.KV_REST_API_URL;
      delete process.env.KV_REST_API_TOKEN;

      // Clear heartbeat cache
      globalThis.__tbHbCache = undefined;

      const res = mkRes();
      await handler(
        {
          method: "GET",
          url: "/api/verify-receipt?mode=launch_gates",
          query: { mode: "launch_gates" },
        },
        res,
        undefined
      );

      assert.strictEqual(res.statusCode, 200);
      assert.strictEqual(res.body.dead_mans_switch.poller_status, "UNCONFIGURED_PRE_KV");
      assert.strictEqual(res.body.conversion_funnel.schema, "conversion_funnel_v1");
      assert.strictEqual(res.body.conversion_funnel.counters.c5_metered_x402_velocity.ctslp_kv_configured, false);
    } finally {
      // Restore env
      if (origUpstashUrl !== undefined) process.env.UPSTASH_REDIS_REST_URL = origUpstashUrl;
      if (origUpstashToken !== undefined) process.env.UPSTASH_REDIS_REST_TOKEN = origUpstashToken;
      if (origKvUrl !== undefined) process.env.KV_REST_API_URL = origKvUrl;
      if (origKvToken !== undefined) process.env.KV_REST_API_TOKEN = origKvToken;
    }
  });


  it("hill diversity: uniform 20x50 -> 20.0; single 2000 -> 1.0; empty -> 0", () => {
    const uni = computeBuyerHillDiversity(Array(20).fill(50));
    assert.ok(Math.abs(uni - 20.0) < 1e-9, `uniform diversity ${uni} != 20`);
    const single = computeBuyerHillDiversity([2000]);
    assert.ok(Math.abs(single - 1.0) < 1e-9, `single diversity ${single} != 1`);
    assert.strictEqual(computeBuyerHillDiversity([]), 0);
  });

  it("(j) inspectWalletBehavior: B5 POH crown vs clamped guest; cold EOA d(PoT)/d(Balance)==0", async () => {
    const safeAddr = "0x4444444444444444444444444444444444444444";
    const coldAddr = "0x7777777777777777777777777777777777777777";
    const mkResp = (body) => ({ ok: true, status: 200, json: async () => body });
    let richBalance = false;
    const fetchImpl = async (url, opts) => {
      if (url.includes("bills-for")) {
        const addr = new URL(url).searchParams.get("address");
        if (addr && addr.toLowerCase() === safeAddr) {
          const bills = Array.from({ length: 65 }, (_, i) => ({
            bill_id: "0x" + (i + 1).toString(16).padStart(40, "0"),
            status: "executed",
            amount_units: "250000000",
            counterparty: "0x" + (i + 100).toString(16).padStart(40, "b"),
          }));
          return mkResp({ bills });
        }
        return mkResp({ bills: [] });
      }
      if (url.includes("usernames.worldcoin.org")) {
        return mkResp([]);
      }
      const reqs = JSON.parse(opts.body);
      const rows = reqs.map((req) => {
        const target = String((req.params && req.params[0]) || "").toLowerCase();
        let result = "0x";
        if (req.method === "eth_getCode") {
          result = target === safeAddr ? "0x60806040a619486e" : "0x";
        } else if (req.method === "eth_getBalance") {
          result = richBalance ? "0x8ac7230489e80000" : "0x0";
        } else if (req.method === "eth_getTransactionCount") {
          result = target === safeAddr ? "0xa" : "0x0";
        }
        return { jsonrpc: "2.0", id: req.id, result };
      });
      return mkResp(rows);
    };
    const baseOpts = { fetch: fetchImpl, useCache: false };
    const vTrue = await inspectWalletBehavior(safeAddr, { ...baseOpts, verified: true });
    assert.strictEqual(vTrue.cached, false);
    assert.strictEqual(vTrue.preview_band, "B5");
    assert.strictEqual(vTrue.effective_cap_usdc, 15000);
    const vFalse = await inspectWalletBehavior(safeAddr, { ...baseOpts, verified: false });
    assert.ok(vFalse.effective_cap_usdc <= 250, `guest cap ${vFalse.effective_cap_usdc} > 250`);
    richBalance = false;
    const coldA = await inspectWalletBehavior(coldAddr, { ...baseOpts, verified: false });
    richBalance = true;
    const coldB = await inspectWalletBehavior(coldAddr, { ...baseOpts, verified: false });
    assert.strictEqual(coldA.trust_score.score_100, coldB.trust_score.score_100);
    assert.ok(
      coldA.wild_x402_calibration && typeof coldA.wild_x402_calibration === "object",
      "wild_x402_calibration missing"
    );
  });

  it("(k) SafeL2 v1.4.1 delegation: clean -> AUDITED, sweep delta 1 -> SWEEPER_QUARANTINE", () => {
    const base = {
      codeHex: "0xef010029fcb43b46531bca003ddc8fcb67ffe91900c762",
      sourceChain: 480,
      targetChain: 480,
      amountUsdc: 10,
      nativeBalance: 0,
      usdcBalance: 0,
    };
    const clean = inspectCrossChainEip7702({ ...base, outboundSweepBlockDelta: null });
    assert.strictEqual(clean.tier, "AUDITED");
    assert.strictEqual(clean.suspicious, false);
    const swept = inspectCrossChainEip7702({ ...base, outboundSweepBlockDelta: 1 });
    assert.strictEqual(swept.tier, "SWEEPER_QUARANTINE");
  });

  it("(l) revoke with kvCmd null -> 503 KV_UNCONFIGURED_PRE_KV", async () => {
    const w = Wallet.createRandom();
    const sponsorSalt = "0x" + "11".repeat(32);
    const sponsorCommitment = computeSponsorCommitment(sponsorSalt, w.address);
    const mandateNonce = 8;
    const revokeTimestamp = nowSec();
    const msg = `TANDAHBS_REVOKE_MANDATE_V2|480|${w.address.toLowerCase()}|${sponsorCommitment.toLowerCase()}|${mandateNonce}|${revokeTimestamp}`;
    const signature = await w.signMessage(msg);
    const res = await handleRevokeMandate(
      {
        sponsorSalt,
        sponsorCommitment,
        mandateNonce,
        revokeTimestamp,
        sponsorLc: w.address,
        signature,
      },
      { kvCmd: null }
    );
    assert.strictEqual(res.httpStatus, 503);
    assert.strictEqual(res.payload.error, "KV_UNCONFIGURED_PRE_KV");
  });

});