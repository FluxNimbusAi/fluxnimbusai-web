import assert from "node:assert/strict";
import handler, { inspectWalletBehavior } from "../api/wallet-behavior.js";

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// 1. Malformed handle or truncated 0x fails closed with 400
await assert.rejects(
  () => inspectWalletBehavior("bad handle !"),
  (err) => err?.statusCode === 400
);
await assert.rejects(
  () => inspectWalletBehavior("0x1234567890abcdef"),
  (err) => err?.statusCode === 400
);

// 2. Fresh zero-history wallet -> B1 baseline, never banned, reset_advantage = 0
{
  const res = await inspectWalletBehavior("0x0000000000000000000000000000000000000001", {
    fetch: async (url) => {
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(res.posture, "fresh_start");
  assert.equal(res.preview_band, "B1");
  assert.equal(res.caps_usdc.human, 50);
  assert.equal(res.anti_gaming.banned, false);
  assert.equal(res.anti_gaming.reset_advantage_usdc, 0);
  assert.equal(res.anti_gaming.reset_delta_human_usdc, 0);
}

// 3. Consistent contributor + D1 self-rescue + reverse World @username resolution
{
  const res = await inspectWalletBehavior("0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org/api/v1/query")) {
        return jsonResp([
          { username: "builder", address: "0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b" },
        ]);
      }
      if (s.includes("bills-for")) {
        return jsonResp({
          bills: [
            { bill_id: "0xc0901cfd785c31dcb7c4f93620f46ead11910222", status: "executed", counterparty: "0xf76b2c6ea85c30ef3562b471a1e33c8d57786d5f" },
            { bill_id: "0xabe5154c7dab3ef075abf656f4becabbd554208e", status: "executed", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
            { bill_id: "0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f", status: "executed", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
            { bill_id: "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe", status: "joined", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
          ],
        });
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x15" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(res.queried_as, "address");
  assert.equal(res.world_username, "builder");
  assert.equal(res.world_handle, "@builder");
  assert.equal(res.posture, "consistent_contributor");
  assert.equal(res.preview_band, "B2");
  assert.equal(res.caps_usdc.human, 250);
  assert.equal(res.metrics.bills_settled, 3);
  assert.equal(res.metrics.bills_refunded, 1);
  assert.equal(res.anti_gaming.reset_delta_human_usdc, 200);
  assert.equal(res.anti_gaming.self_rescue_penalty, 0);
  assert.equal(Array.isArray(res.standing_pillars), true);
  assert.equal(res.standing_pillars.length, 5);
  assert.equal(Array.isArray(res.next_steps), true);
  assert.equal(res.governance?.proprietary_weights, true);
}

// 3b. World @username forward resolution (with & without @) + unknown handle 404
{
  const mockFetch = async (url) => {
    const s = String(url);
    if (s.endsWith("/api/v1/alice")) {
      return jsonResp({
        username: "alice",
        address: "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8",
      });
    }
    if (s.includes("usernames.worldcoin.org/api/v1/")) {
      return jsonResp({ error: "not found" }, 404);
    }
    if (s.includes("bills-for")) return jsonResp({ bills: [] });
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0xa" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
    ]);
  };
  const byHandle = await inspectWalletBehavior("@alice", { fetch: mockFetch });
  assert.equal(byHandle.queried_as, "username");
  assert.equal(byHandle.world_username, "alice");
  assert.equal(byHandle.world_handle, "@alice");
  assert.equal(byHandle.address, "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8");
  assert.equal(byHandle.posture, "founder_excluded");

  await assert.rejects(
    () => inspectWalletBehavior("nonexistent_handle_xyz", { fetch: mockFetch }),
    (err) => err?.statusCode === 404 && err?.code === "username_not_found"
  );
}

// 4. Founder neutrality exclusion
{
  const res = await inspectWalletBehavior("0xb3d6c7745d84bcd845dbbc996994fe698dd171f8", {
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0xa" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(res.posture, "founder_excluded");
  assert.equal(res.preview_band, "B1");
}

// 5. Upstream failure degrades cleanly (no throw, degraded=true) + HTTP handler check
{
  const res = await inspectWalletBehavior("0x1111111111111111111111111111111111111111", {
    fetch: async () => {
      throw new Error("429 upstream");
    },
  });
  assert.equal(res.degraded, true);
  assert.equal(res.anti_gaming.banned, false);
  assert.equal(res.preview_band, "B1");

  let code = 0;
  let body = null;
  const mockRes = {
    setHeader() {},
    status(c) {
      code = c;
      return this;
    },
    json(j) {
      body = j;
    },
  };
  await handler({ method: "GET", query: { address: "bad handle !" } }, mockRes);
  assert.equal(code, 400);
  assert.match(body.error, /0x \+ 40 hex/);
}

// 6. Verify rewards/index.html supports @username, ?address=/username=, persists wallet, links adventure, and has zero dEaD strings
{
  const fs = await import("node:fs");
  const html = fs.readFileSync(new URL("../tandabill/rewards/index.html", import.meta.url), "utf8");
  assert.match(html, /params\.get\("address"\)/);
  assert.match(html, /params\.get\("username"\)/);
  assert.match(html, /tb_user_wallet/);
  assert.match(html, /app\.tandabill\.world\/profile/);
  assert.match(html, /app\.tandabill\.world\/try\?track=quick/);
  assert.match(html, /app\.tandabill\.world\/try\?track=epic/);
  assert.equal(/0000dead|0x0+dead|0000…dead/i.test(html), false, "rewards page must never display scary 0x0000...dEaD burn address");
  assert.match(html, /r-pillars/);
  assert.match(html, /r-next-steps/);
  assert.match(html, /Proprietary/i);
}

// 7. Live Chain 480 + World Username integration probe (skip only if OFFLINE=1)
if (process.env.OFFLINE !== "1") {
  const live = await inspectWalletBehavior("0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b");
  assert.equal(live.chain_id, 480);
  assert.equal(live.anti_gaming.banned, false);
  assert.equal(live.degraded, false);
  assert.ok(live.metrics.bills_settled >= 3, `expected >=3 settled bills, got ${live.metrics.bills_settled}`);
  assert.equal(live.metrics.bills_refunded >= 1, true, "expected D1 normalized to refunded");

  const byName = await inspectWalletBehavior("d3b0m3n");
  assert.equal(byName.address, "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8");
  assert.equal(byName.world_username, "d3b0m3n");
  assert.equal(byName.posture, "founder_excluded");

  console.log(`WALLET BEHAVIOR SMOKE GREEN (live B${live.preview_band === "B2" ? "2" : "1"} · settled=${live.metrics.bills_settled} · refunded=${live.metrics.bills_refunded} · d3b0m3n->${byName.address.slice(0, 10)}...)`);
} else {
  console.log("WALLET BEHAVIOR SMOKE GREEN (offline unit suite 7/7)");
}
