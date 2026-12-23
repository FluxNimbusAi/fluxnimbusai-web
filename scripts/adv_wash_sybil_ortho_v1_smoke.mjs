import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_ACTIVE_ISSUERS,
  EPOCH1_ATTESTER_ADDRESS,
  NIMBUS_PRIMARY_ISSUER_ADDRESS,
  createBuyerLruCache,
} from "../lib/trust_guard.js";
import {
  inspectWalletBehavior,
  summarizeBillStats,
  verifyAnduinNetFlowInvariants,
} from "../api/wallet-behavior.js";
import mcpHandler from "../api/mcp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Issuer sync + DEFAULT_ACTIVE_ISSUERS includes Epoch-1 hot attester
const keysDoc = JSON.parse(fs.readFileSync(path.join(ROOT, "well-known/tandahbs-issuer-keys.json"), "utf8"));
assert.equal(keysDoc.activeIssuer, EPOCH1_ATTESTER_ADDRESS);
assert.deepEqual(Array.from(DEFAULT_ACTIVE_ISSUERS), [NIMBUS_PRIMARY_ISSUER_ADDRESS, EPOCH1_ATTESTER_ADDRESS]);

// 2. 60s buyer LRU cache (<80ms hot hit + expiry)
const lru = createBuyerLruCache({ ttlMs: 120, maxEntries: 2 });
lru.set("b1|w1", { score: 50 });
const t0 = performance.now();
assert.deepEqual(lru.get("b1|w1"), { score: 50 });
assert.ok(performance.now() - t0 < 80, "LRU hot hit must be <80ms");
lru.set("b2|w2", { score: 60 });
lru.set("b3|w3", { score: 70 });
assert.equal(lru.get("b1|w1"), undefined);
await new Promise((r) => setTimeout(r, 150));
assert.equal(lru.get("b3|w3"), undefined);

// 3. ADV_WASH_SYBIL_ORTHO_V1 vector 1: 3-cycle wash ring cancels to 0 net flow
const ring = verifyAnduinNetFlowInvariants({
  edges: [
    { from: "0x1111111111111111111111111111111111111111", to: "0x2222222222222222222222222222222222222222", amountUsd: 500 },
    { from: "0x2222222222222222222222222222222222222222", to: "0x3333333333333333333333333333333333333333", amountUsd: 500 },
    { from: "0x3333333333333333333333333333333333333333", to: "0x1111111111111111111111111111111111111111", amountUsd: 500 },
  ],
  anchors: ["0x1111111111111111111111111111111111111111"],
  sybilSplitVolumes: [100, 100, 100, 100],
  epochCount: 0,
  tokenBalanceUsd: 1_000_000,
});
assert.equal(ring.anchor_reachable_net_flow_usd, 0);
assert.equal(ring.internal_unanchored_residual_ignored, 0);
assert.equal(ring.canceled_directed_edges, 0);
assert.equal(ring.token_balance_pot_delta, 0);

// 4. ADV_WASH_SYBIL_ORTHO_V1 vector 2: unverified guest pool collapses 4 Sybils to 1 counterparty and concave credit <= 202.73
const sybilBills = [1, 2, 3, 4].map((i) => ({
  bill_id: `0x${i.toString(16).padStart(40, "a")}`,
  status: "executed",
  amount_units: "62500000",
  counterparty: `0x${i.toString(16).padStart(40, "b")}`,
  poh_verified: false,
}));
const stats = summarizeBillStats(sybilBills, "0x9999999999999999999999999999999999999999");
assert.equal(stats.effectiveCounterparties, 1);
assert.ok(stats.qualifiedStandingUsdc <= 202.73, `Expected <=202.73, got ${stats.qualifiedStandingUsdc}`);

// 5. Passive-dust zero-tx EOA remains classification="new", score=50, B1
const dustRes = await inspectWalletBehavior("0x7777777777777777777777777777777777777777", {
  useCache: false,
  fetch: async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org")) return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
    if (s.includes("bills-for")) return new Response(JSON.stringify({ bills: [] }), { status: 200, headers: { "content-type": "application/json" } });
    return new Response(JSON.stringify([
      { jsonrpc: "2.0", id: 1, result: "0x0" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
      { jsonrpc: "2.0", id: 3, result: "0xde0b6b3a7640000" },
      { jsonrpc: "2.0", id: 4, result: "0x" + (10_000_000_000n).toString(16).padStart(64, "0") },
    ]), { status: 200, headers: { "content-type": "application/json" } });
  },
});
assert.equal(dustRes.trust_score.classification, "new");
assert.equal(dustRes.trust_score.score_100, 50);
assert.equal(dustRes.preview_band, "B1");

console.log("ADV_WASH_SYBIL_ORTHO_V1_SMOKE GREEN (issuer+LRU+3cycle+guestPool+dustNew)");
