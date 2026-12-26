import { describe, it } from "node:test";
import assert from "node:assert";
import { Wallet, id, toBeHex } from "ethers";
import handler from "../api/verify-receipt.js";
import { handleRevokeMandate, isMandateRevoked, resetVerifierMemForTest } from "../lib/x402_settlement_verifier.js";

const SPONSOR_LC = "TANDAHBS_REVOKE_MANDATE_V2|0x4edc9dd38117702303fb78ab0db8118b28ccfcd1|8|1798280000";
const SPONSOR_COMMITMENT = "0x" + "AbCd".repeat(16);

describe("EX2A revoke hotfix", () => {
  it("(a) handler returns REVOKED for revoke_mandate and SETTLED for release_lease Path 1", async () => {
    const origFetch = globalThis.fetch;
    const origUrl = process.env.UPSTASH_REDIS_REST_URL;
    const origToken = process.env.UPSTASH_REDIS_REST_TOKEN;

    try {
      process.env.UPSTASH_REDIS_REST_URL = "https://upstash-mock.local";
      process.env.UPSTASH_REDIS_REST_TOKEN = "mock";

      const mem = new Map();
      globalThis.fetch = async (url, opts) => {
        if (String(url).startsWith("https://upstash-mock.local")) {
          const body = JSON.parse(opts.body);
          const cmd = body[0].toUpperCase();
          if (cmd === "SET") {
            mem.set(body[1], body[2]);
            return { ok: true, status: 200, json: async () => ({ result: "OK" }) };
          }
          if (cmd === "GET") {
            return { ok: true, status: 200, json: async () => ({ result: mem.get(body[1]) ?? null }) };
          }
          if (cmd === "EVAL") {
            return { ok: true, status: 200, json: async () => ({ result: 0 }) };
          }
        }
        const body = JSON.parse(opts.body);
        if (body.method === "eth_getTransactionReceipt") {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              result: {
                status: "0x1",
                blockNumber: "0x64",
                logs: [
                  {
                    address: "0x79a02482a880bCE3F13e09Da970dC34db4CD24d1",
                    topics: [
                      id("Transfer(address,address,uint256)"),
                      "0x" + "0".repeat(64),
                      "0x0000000000000000000000004edc9dd38117702303fb78ab0db8118b28ccfcd1",
                    ],
                    data: toBeHex(1000000n, 32),
                  },
                ],
              },
            }),
          };
        }
        if (body.method === "eth_blockNumber") {
          return { ok: true, status: 200, json: async () => ({ result: "0x70" }) };
        }
        throw new Error("unexpected fetch: " + url);
      };

      const sponsorWallet = Wallet.createRandom();
      const lc = SPONSOR_LC.replace("0x4edc9dd38117702303fb78ab0db8118b28ccfcd1", sponsorWallet.address.toLowerCase());
      const sig = await sponsorWallet.signMessage(lc);

      let statusCode, body;
      let res = {
        status: (c) => { statusCode = c; return res; },
        json: (b) => { body = b; },
        setHeader: () => {},
        end: () => {},
      };
      await handler(
        { method: "POST", body: JSON.stringify({ action: "revoke_mandate", sponsorCommitment: SPONSOR_COMMITMENT, mandateNonce: 8, revokeTimestamp: 1798280000, sponsorLc: sponsorWallet.address, signature: sig }) },
        res,
        undefined
      );
      assert.strictEqual(statusCode, 200);
      assert.deepStrictEqual(body, { ok: true, status: "REVOKED" });

      res = {
        status: (c) => { statusCode = c; return res; },
        json: (b) => { body = b; },
        setHeader: () => {},
        end: () => {},
      };
      await handler(
        {
          method: "POST",
          body: JSON.stringify({
            action: "release_lease",
            chainId: 480,
            wallet: "0x1111111111111111111111111111111111111111",
            sponsorCommitment: "0x" + "22".repeat(32),
            taskNonce: "0x" + "33".repeat(32),
            settlementTxHash: "0x" + "44".repeat(32),
            tokenAddress: "0x79a02482a880bCE3F13e09Da970dC34db4CD24d1",
            recipient: "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1",
            expectedAmount: "1000000",
          }),
        },
        res,
        undefined
      );
      assert.strictEqual(statusCode, 200);
      assert.deepStrictEqual(body, { ok: true, status: "SETTLED" });
    } finally {
      globalThis.fetch = origFetch;
      if (origUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
      else process.env.UPSTASH_REDIS_REST_URL = origUrl;
      if (origToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
      else process.env.UPSTASH_REDIS_REST_TOKEN = origToken;
    }
  });

  it("(b) handleRevokeMandate rejects attacker signature and malformed sponsorLc", async () => {
    const victim = Wallet.createRandom();
    const attacker = Wallet.createRandom();
    const lc = `TANDAHBS_REVOKE_MANDATE_V2|${victim.address.toLowerCase()}|8|1798280000`;
    const badSig = await attacker.signMessage(lc);

    const r1 = await handleRevokeMandate({ sponsorCommitment: SPONSOR_COMMITMENT, mandateNonce: 8, revokeTimestamp: 1798280000, sponsorLc: victim.address, signature: badSig });
    assert.strictEqual(r1.httpStatus, 401);
    assert.strictEqual(r1.payload.code, "ERR_INVALID_SIGNATURE");

    const goodSig = await victim.signMessage(lc);
    const r2 = await handleRevokeMandate({ sponsorCommitment: SPONSOR_COMMITMENT, mandateNonce: 8, revokeTimestamp: 1798280000, sponsorLc: "not-an-address", signature: goodSig });
    assert.strictEqual(r2.httpStatus, 400);
    assert.strictEqual(r2.payload.code, "ERR_INVALID_SPONSOR_ADDRESS");
  });

  it("(c) isMandateRevoked returns true after handleRevokeMandate and reset", async () => {
    const sponsorWallet = Wallet.createRandom();
    const lc = `TANDAHBS_REVOKE_MANDATE_V2|${sponsorWallet.address.toLowerCase()}|8|1798280000`;
    const sig = await sponsorWallet.signMessage(lc);

    const store = new Map();
    const kvCmd = async (cmd, key, val) => cmd === "SET" ? (store.set(key, val), "OK") : (store.get(key) ?? null);

    const rev = await handleRevokeMandate({ sponsorCommitment: SPONSOR_COMMITMENT, mandateNonce: 8, revokeTimestamp: 1798280000, sponsorLc: sponsorWallet.address, signature: sig }, { kvCmd });
    assert.strictEqual(rev.httpStatus, 200);

    resetVerifierMemForTest();
    assert.strictEqual(await isMandateRevoked(SPONSOR_COMMITMENT, 8, kvCmd), true);
  });
});