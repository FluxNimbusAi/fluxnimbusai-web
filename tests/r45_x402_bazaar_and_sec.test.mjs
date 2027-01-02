import { test } from "node:test";
import assert from "node:assert/strict";
import verifyReceiptHandler from "../api/verify-receipt.js";
import { B5_MIN_BOUNDARY_CONDUCTANCE_PHI, inspectWalletBehavior, summarizeBillStats } from "../api/wallet-behavior.js";
import { buildX402BazaarTrustCheckChallenge } from "../lib/trust_guard.js";
import { sumOgZapDueWei, resetVerifierMemForTest } from "../lib/x402_settlement_verifier.js";

const CANARY_FLUX = "0x3339c511143da4c1654d6a5210a1bbacfa10e1f3";
const ATTESTER = "0x9a59fd7274084429fa11ea5575c509a7682062b3";

function makeMockRes() {
  const headers = {};
  let statusCode = 200;
  let jsonBody = null;
  return {
    headers,
    getStatus: () => statusCode,
    getBody: () => jsonBody,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) {
      statusCode = code;
      return {
        json(obj) { jsonBody = obj; return this; },
        end() { return this; },
      };
    },
  };
}

test("R45 (a): sumOgZapDueWei rejects spoofed pathname suffix without valid JWS HMAC", async () => {
  resetVerifierMemForTest();
  const prev = process.env.CTSLP_JWS_SIGNING_SECRET;
  process.env.CTSLP_JWS_SIGNING_SECRET = "test-secret-r45-spoof-32bytes-!!";
  const rec = "0x3333333333333333333333333333333333333333";
  try {
    const res = await sumOgZapDueWei(
      { epoch: 1, recipient: rec },
      { blobListAll: async () => [{ pathname: `dual-state/og-zap-due/1/${rec}/480_fake_000000000000de0b6b3a7640000.jws` }] }
    );
    assert.equal(res.totalWldDueWei, "0");
    assert.equal(res.recordCount, 0);
  } finally {
    if (prev === undefined) delete process.env.CTSLP_JWS_SIGNING_SECRET;
    else process.env.CTSLP_JWS_SIGNING_SECRET = prev;
  }
});

test("R45 (b): K_16 closed ring clamps B5 -> B4 while phi >= 0.20 allows B5", async () => {
  assert.equal(B5_MIN_BOUNDARY_CONDUCTANCE_PHI, 0.20);
  const host = "0x4444444444444444444444444444444444444444";
  const ringBills = Array.from({ length: 60 }, (_, i) => ({
    bill_id: "0x" + (i + 1).toString(16).padStart(40, "0"),
    status: "executed",
    amount_units: "300000000",
    counterparty: "0x" + ((i % 15) + 100).toString(16).padStart(40, "c"),
  }));
  const ringStats = summarizeBillStats(ringBills, host);
  assert.equal(ringStats.boundaryConductancePhi, 0);

  const mkResp = (body) => ({ ok: true, status: 200, json: async () => body });
  const makeFetch = (bills) => async (url, opts) => {
    if (url.includes("bills-for")) return mkResp({ bills });
    if (url.includes("usernames.worldcoin.org")) return mkResp([]);
    const reqs = JSON.parse(opts.body);
    return mkResp(reqs.map((req) => ({ jsonrpc: "2.0", id: req.id, result: req.method === "eth_getTransactionCount" ? "0xa" : "0x" })));
  };
  const clamped = await inspectWalletBehavior(host, { fetch: makeFetch(ringBills), useCache: false, verified: true });
  assert.equal(clamped.preview_band, "B4");
  assert.equal(clamped.b5_conductance_gate?.clamped_from_b5, true);

  const openExtBills = Array.from({ length: 60 }, (_, i) => ({
    bill_id: "0x" + (i + 1).toString(16).padStart(40, "0"),
    status: "executed",
    amount_units: "300000000",
    counterparty: "0x" + ((i % 15) + 200).toString(16).padStart(40, "d"),
    counterparty_external_b3_plus: i < 12,
  }));
  const extStats = summarizeBillStats(openExtBills, host);
  assert.equal(extStats.boundaryConductancePhi, 0.2);
  const allowed = await inspectWalletBehavior(host, { fetch: makeFetch(openExtBills), useCache: false, verified: true });
  assert.equal(allowed.preview_band, "B5");
  assert.equal(allowed.b5_conductance_gate?.passed, true);
});

test("R45 (c): x402 Bazaar challenge schema and HTTP 402 before 400 validation", async () => {
  const ch = buildX402BazaarTrustCheckChallenge();
  assert.equal(ch.x402Version, 2);
  assert.equal(ch.type, "http");
  assert.equal(ch.resource.url, "https://fluxnimbusai.com/api/x402/trust-check");
  const baseUsdc = ch.accepts.find((a) => a.network === "eip155:8453");
  assert.equal(baseUsdc.amount, "10000");
  assert.equal(baseUsdc.extra.name, "USD Coin");
  assert.equal(baseUsdc.extra.version, "2");
  assert.ok(ch.extensions.bazaar.info);
  assert.ok(ch.extensions.bazaar.schema);

  const res = makeMockRes();
  await verifyReceiptHandler({ method: "GET", url: "/api/verify-receipt?mode=x402_trust_check&wallet=invalid", headers: {} }, res);
  assert.equal(res.getStatus(), 402);
  assert.ok(res.getHeader("payment-required"));
});

test("R45 (d): canary pinned payer increments canary_24h, leaving paid_x402_calls_24h === 0", async () => {
  const kv = new Map();
  const kvCmd = async (op, k, v) => {
    if (op === "SET") { if (kv.has(k)) return null; kv.set(k, v); return "OK"; }
    if (op === "INCR") { const nv = (kv.get(k) || 0) + 1; kv.set(k, nv); return nv; }
    if (op === "GET") return kv.get(k) ?? null;
    return null;
  };
  const txHash = "0x" + "ab".repeat(32);
  const transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
  const mockFetch = async () => ({
    ok: true,
    json: async () => ({
      result: {
        status: "0x1",
        logs: [{
          address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
          topics: [
            transferTopic,
            "0x" + CANARY_FLUX.slice(2).padStart(64, "0"),
            "0x" + ATTESTER.slice(2).padStart(64, "0"),
          ],
          data: "0x" + (10000n).toString(16).padStart(64, "0"),
        }],
      },
    }),
  });
  const resTc = makeMockRes();
  await verifyReceiptHandler(
    { method: "GET", url: `/api/verify-receipt?mode=x402_trust_check&txHash=${txHash}&wallet=${CANARY_FLUX}`, headers: {} },
    resTc,
    { fetchImpl: mockFetch, kvCmd }
  );
  assert.equal(resTc.getStatus(), 200);
  assert.equal(resTc.getBody().payer_class, "canary_integration_verify");
  assert.ok(resTc.getHeader("payment-response"));

  const resLg = makeMockRes();
  await verifyReceiptHandler({ method: "GET", url: "/api/verify-receipt?mode=launch_gates", headers: {} }, resLg, { kvCmd });
  assert.equal(resLg.getStatus(), 200);
  const c5 = resLg.getBody().conversion_funnel.counters.c5_metered_x402_velocity;
  assert.equal(c5.paid_x402_calls_24h, 0);
  assert.equal(c5.canary_integration_x402_calls_24h, 1);
});
