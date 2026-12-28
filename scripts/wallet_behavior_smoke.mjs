import assert from "node:assert/strict";
import handler, {
  CANARY_HBAS,
  DAILY_LOOKUP_LIMITS,
  inspectWalletBehavior,
  resetQuotaForTests,
} from "../api/wallet-behavior.js";
import trustOgHandler, { postureBadge, renderTrustOgPng } from "../api/trust-og.js";
import { normalizeClientIpToSubnet, scoreExtractionAnomaly } from "../lib/cso_hbs_shield.js";

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

resetQuotaForTests();

// 1. Malformed handle or truncated 0x fails closed with 400
await assert.rejects(
  () => inspectWalletBehavior("bad handle !"),
  (err) => err?.statusCode === 400
);
await assert.rejects(
  () => inspectWalletBehavior("0x1234567890abcdef"),
  (err) => err?.statusCode === 400
);

// 2. Fresh zero-history wallet -> B1 baseline, never banned, reset_advantage = 0, Fair Comfort + Background + SHA-256
{
  const res = await inspectWalletBehavior("0x0000000000000000000000000000000000000001", {
    fetch: async (url) => {
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
      ]);
    },
  });
  assert.equal(res.posture, "fresh_start");
  assert.equal(res.preview_band, "B1");
  assert.equal(res.trust_score.classification, "new");
  assert.equal(res.multichain_scan.chains_scanned, 6);
  assert.equal(res.caps_usdc.human, 50);
  assert.equal(res.anti_gaming.banned, false);
  assert.equal(res.anti_gaming.reset_advantage_usdc, 0);
  assert.equal(res.anti_gaming.reset_delta_human_usdc, 0);
  assert.equal(res.fair_escrow_guideline_usdc.verified_human_usdc, 50);
  assert.equal(res.fair_escrow_guideline_usdc.guest_bistander_usdc, 25);
  assert.equal(res.background_check.entity_type, "personal_wallet");
  assert.match(res.swarm_evaluation.evidence_sha256, /^[a-f0-9]{64}$/);
  assert.equal(res.swarm_evaluation.paywall, false);
  assert.equal(res.quota.daily_limit, DAILY_LOOKUP_LIMITS.open_guest);
}

// 3. Consistent contributor + D1 self-rescue + reverse World @username resolution + deterministic evidence hash
{
  const mockFetch = async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org/api/v1/query")) {
      return jsonResp([
        { username: "builder", address: "0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b" },
      ]);
    }
    if (s.includes("bills-for")) {
      return jsonResp({
        bills: [
          { bill_id: "0xc0901cfd785c31dcb7c4f93620f46ead11910222", status: "executed", amount_units: "100000000", counterparty: "0xf76b2c6ea85c30ef3562b471a1e33c8d57786d5f" },
          { bill_id: "0xabe5154c7dab3ef075abf656f4becabbd554208e", status: "executed", amount_units: "100000000", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
          { bill_id: "0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f", status: "executed", amount_units: "100000000", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
          { bill_id: "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe", status: "joined", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
        ],
      });
    }
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x15" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
    ]);
  };
  const res = await inspectWalletBehavior("0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b", { fetch: mockFetch });
  const resAgain = await inspectWalletBehavior("0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b", { fetch: mockFetch });
  assert.equal(res.queried_as, "address");
  assert.equal(res.world_username, "builder");
  assert.equal(res.world_handle, "@builder");
  assert.equal(res.posture, "consistent_contributor");
  assert.equal(res.trust_score.classification, "contribution_use");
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
  assert.equal(res.swarm_evaluation.evidence_sha256, resAgain.swarm_evaluation.evidence_sha256);
  assert.equal(res.fair_escrow_guideline_usdc.first_split_suggestion_usdc, 100);
  assert.equal(res.share.report_url, "https://fluxnimbusai.com/tandabill/trust/?q=%40builder");
}

// 3b. World @username forward resolution + B3..B5 scaling
{
  const makePeersBills = (n) =>
    Array.from({ length: n }, (_, i) => ({
      bill_id: `0x${(i + 1).toString(16).padStart(40, "a")}`,
      status: "executed",
      amount_units: "250000000",
      counterparty: `0x${(i + 100).toString(16).padStart(40, "b")}`,
    }));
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
    if (s.includes("bills-for") && s.includes("555555")) {
      return jsonResp({ bills: makePeersBills(25) });
    }
    if (s.includes("bills-for") && s.includes("444444")) {
      return jsonResp({ bills: makePeersBills(20) });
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
  assert.equal(byHandle.posture, "founder_excluded");

  const b3 = await inspectWalletBehavior("0x4444444444444444444444444444444444444444", { fetch: mockFetch });
  assert.equal(b3.preview_band, "B3");
  assert.equal(b3.caps_usdc.human, 1500);

  const b4 = await inspectWalletBehavior("0x5555555555555555555555555555555555555555", { fetch: mockFetch });
  assert.equal(b4.preview_band, "B4");
  assert.equal(b4.caps_usdc.human, 5000);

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

// 5. HBS Give-and-Take Daily Quota Enforcement + Own Wallet Exemption + Upstream Degradation
{
  resetQuotaForTests();
  const quietFetch = async (url) => {
    if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
    if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x1" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
    ]);
  };

  for (let i = 1; i <= DAILY_LOOKUP_LIMITS.open_guest; i++) {
    const target = `0x${i.toString(16).padStart(40, "1")}`;
    const r = await inspectWalletBehavior(target, { callerKey: "ip:guest_test", fetch: quietFetch });
    assert.equal(r.quota.daily_limit, 15);
    assert.equal(r.quota.used_24h, i);
  }
  await assert.rejects(
    () => inspectWalletBehavior("0x00000000000000000000000000000000000000ff", {
      callerKey: "ip:guest_test",
      fetch: quietFetch,
    }),
    (err) => err?.statusCode === 429 && err?.code === "hbs_daily_quota_reached"
  );

  // Connected B1 wallet unlocks 40/day and self-lookups remain exempt even if exhausted
  const reqWallet = "0x3150e2929fa8105fb0d6b267b6d0d508d8c576ed";
  const b1Res = await inspectWalletBehavior("0x00000000000000000000000000000000000000aa", {
    requester: reqWallet,
    callerKey: `w:${reqWallet}`,
    fetch: quietFetch,
  });
  assert.equal(b1Res.quota.requester_tier, "B1");
  assert.equal(b1Res.quota.daily_limit, 40);
  const selfRes = await inspectWalletBehavior(reqWallet, {
    requester: reqWallet,
    callerKey: `w:${reqWallet}`,
    fetch: quietFetch,
  });
  assert.equal(selfRes.quota.self_lookup_exempt, true);
  assert.equal(selfRes.quota.used_24h, 1);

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

  code = 0;
  body = null;
  await handler({ method: "GET", url: "/api/wallet-behavior?handle=bad+handle+!" }, mockRes);
  assert.equal(code, 400);
  assert.match(body.error, /0x \+ 40 hex/);

  const handleMockFetch = async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org/api/v1/samaltman")) {
      return jsonResp({ username: "samaltman", address: "0x7ea61cafc89b90b70d99380153037ce21b8fb20c" });
    }
    if (s.includes("usernames.worldcoin.org/api/v1/query")) {
      return jsonResp([{ username: "samaltman", address: "0x7ea61cafc89b90b70d99380153037ce21b8fb20c" }]);
    }
    if (s.includes("bills-for")) return jsonResp({ bills: [] });
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x15" },
      { jsonrpc: "2.0", id: 2, result: "0x60806040" },
      { jsonrpc: "2.0", id: 3, result: "0x0" },
    ]);
  };
  resetQuotaForTests();
  code = 0;
  body = null;
  await handler(
    { method: "GET", url: "/api/wallet-behavior?handle=samaltman" },
    mockRes,
    { fetch: handleMockFetch, useCache: false },
  );
  assert.equal(code, 200);
  assert.equal(body.address, "0x7ea61cafc89b90b70d99380153037ce21b8fb20c");
  assert.equal(body.world_handle, "@samaltman");

  code = 0;
  body = null;
  await handler(
    { method: "GET", query: { handle: "samaltman" } },
    mockRes,
    { fetch: handleMockFetch, useCache: false },
  );
  assert.equal(code, 200);
  assert.equal(body.address, "0x7ea61cafc89b90b70d99380153037ce21b8fb20c");
  assert.equal(body.world_handle, "@samaltman");
  resetQuotaForTests();
}

// 6. Verify rewards/index.html + trust/index.html + trust-og PNG render
{
  const fs = await import("node:fs");
  const rewardsHtml = fs.readFileSync(new URL("../tandabill/rewards/index.html", import.meta.url), "utf8");
  assert.match(rewardsHtml, /params\.get\("address"\)/);
  assert.match(rewardsHtml, /params\.get\("username"\)/);
  assert.match(rewardsHtml, /params\.get\("self"\)/);
  assert.match(rewardsHtml, /Public Counterparty Check/);
  assert.match(rewardsHtml, /tb_user_wallet/);
  assert.match(rewardsHtml, /app\.tandabill\.world\/profile/);
  assert.match(rewardsHtml, /app\.tandabill\.world\/try\?track=quick/);
  assert.match(rewardsHtml, /app\.tandabill\.world\/try\?track=epic/);
  assert.equal(/0000dead|0x0+dead|0000…dead/i.test(rewardsHtml), false);
  assert.match(rewardsHtml, /r-pillars/);
  assert.match(rewardsHtml, /r-next-steps/);
  assert.match(rewardsHtml, /Proprietary/i);

  const trustHtml = fs.readFileSync(new URL("../tandabill/trust/index.html", import.meta.url), "utf8");
  assert.match(trustHtml, /progress-ring/);
  assert.match(trustHtml, /@property --value/);
  assert.match(trustHtml, /quota-bar/);
  assert.match(trustHtml, /comfort-verdict/);
  assert.match(trustHtml, /id="trust-input"[\s\S]*value=""/);
  assert.match(trustHtml, /data-preset="@samaltman"/);
  assert.match(trustHtml, /data-preset="0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"/);
  assert.match(trustHtml, /rep-split-btn[\s\S]*split_with_url/);
  assert.equal(/@harry/i.test(trustHtml), false);
  assert.equal(/0000dead|0x0+dead|0000…dead/i.test(trustHtml), false);

  const homeHtml = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(homeHtml, /home-trust-cornerstone/);
  assert.match(homeHtml, /\/api\/wallet-behavior/);
  assert.match(homeHtml, /\/tandabill\/trust\//);
  assert.match(homeHtml, /id="home-trust-q"[\s\S]*value=""/);
  assert.match(homeHtml, /data-q="@samaltman"/);
  assert.equal(/@samaltman/i.test(homeHtml), true); // owner morning closeout t_9d121181: @samaltman preset restored on / (red-line (d) reversed by owner ruling)
  assert.equal(/54db644c/i.test(homeHtml + trustHtml), false); // owner hash token never ships on public HTML
  assert.match(homeHtml, /data-q="0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"/);
  assert.equal(/@harry/i.test(homeHtml), false);
  const bannedBrandRe = /kelley|kelly|blue book|\bkbb\b/i;
  assert.equal(bannedBrandRe.test(homeHtml), false);
  assert.equal(bannedBrandRe.test(trustHtml), false);
  assert.equal(bannedBrandRe.test(rewardsHtml), false);

  const png = await renderTrustOgPng("0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b", {
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x5" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x10" },
      ]);
    },
  });
  assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
}

// 6b. Multi-Chain Normal Use (PoH B1 invariant), Risky Caution Signals, & Zero IP Weight Leak
{
  const normalRes = await inspectWalletBehavior("0x3333333333333333333333333333333333333333", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("worldchain")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x0" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
          { jsonrpc: "2.0", id: 3, result: "0x0" },
          { jsonrpc: "2.0", id: 4, result: "0x0" },
          { jsonrpc: "2.0", id: 5, result: "0x0" },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x5" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x1000" },
      ]);
    },
  });
  assert.equal(normalRes.trust_score.classification, "normal_use");
  assert.equal(normalRes.preview_band, "B1");
  assert.equal(normalRes.caps_usdc.human, 50);
  assert.equal(normalRes.multichain_scan.chains_scanned, 6);
  assert.equal(normalRes.multichain_scan.chains_active, 5);
  assert.equal(
    normalRes.share.split_with_url,
    "https://app.tandabill.world/create?to=0x3333333333333333333333333333333333333333",
  );

  const dustRes = await inspectWalletBehavior("0x07fbbf42c9ab4c400932ff46ae6565f3d92f2142", {
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x1" },
        { jsonrpc: "2.0", id: 2, result: "0x60806040" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
      ]);
    },
  });
  assert.equal(dustRes.trust_score.classification, "risky_caution");
  assert.equal(dustRes.caution_indicators.some((c) => c.id === "quarantined_dust_contract"), true);

  const eip7702Res = await inspectWalletBehavior("0x4444444444444444444444444444444444444444", {
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x5" },
        { jsonrpc: "2.0", id: 2, result: "0xef01001111111111111111111111111111111111111111" },
        { jsonrpc: "2.0", id: 3, result: "0x100" },
      ]);
    },
  });
  assert.equal(eip7702Res.trust_score.classification, "risky_caution");
  assert.equal(eip7702Res.caution_indicators.some((c) => c.id === "eip7702_delegation_caution"), true);

  const burnerRes = await inspectWalletBehavior("0x6666666666666666666666666666666666666666", {
    minOutboundSweepBlockDelta: 1,
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x40" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
        { jsonrpc: "2.0", id: 4, result: "0x0" },
        { jsonrpc: "2.0", id: 5, result: "0x0" },
      ]);
    },
  });
  assert.equal(burnerRes.trust_score.classification, "risky_caution");
  assert.equal(burnerRes.caution_indicators.some((c) => c.id === "swept_burner_posture"), true);

  const paymasterNeutralZeroBalRes = await inspectWalletBehavior("0x6666666666666666666666666666666666666667", {
    minOutboundSweepBlockDelta: null,
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x40" },
        { jsonrpc: "2.0", id: 2, result: "0x0" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
        { jsonrpc: "2.0", id: 4, result: "0x0" },
        { jsonrpc: "2.0", id: 5, result: "0x0" },
      ]);
    },
  });
  assert.equal(paymasterNeutralZeroBalRes.caution_indicators.some((c) => c.id === "swept_burner_posture"), false);
  assert.equal(paymasterNeutralZeroBalRes.trust_score.classification, "normal_use");
  assert.ok(paymasterNeutralZeroBalRes.trust_score.score_100 >= 75);

  assert.equal(normalRes.two_part_score.independent_of_tandabill, true);
  assert.equal(normalRes.two_part_score.part1_wallet_usage.subcategories.length, 4);
  assert.equal(normalRes.two_part_score.part2_tandabill_usage.subcategories.length, 4);
  assert.equal(normalRes.two_part_score.part2_tandabill_usage.status, "uninitiated");
  assert.equal(normalRes.internal_hbs_rewards.poh_non_bypass_enforced, true);
  assert.equal(normalRes.internal_hbs_rewards.internal_band, "B1");
  assert.equal(normalRes.internal_hbs_rewards.earn_to_burn_bound, 2.4);

  // Seasoned Multi-Chain Veteran with 0 TandaBill bills earns 75+ Independent Trust Score while PoH stays B1
  const vetRes = await inspectWalletBehavior("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("worldchain")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x2a" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
          { jsonrpc: "2.0", id: 3, result: "0xde0b6b3a7640000" },
          { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
          { jsonrpc: "2.0", id: 5, result: "0xde0b6b3a7640000" },
          { jsonrpc: "2.0", id: 6, result: "0x10" },
          { jsonrpc: "2.0", id: 7, result: "0x20" },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x1f4" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0xde0b6b3a7640000" },
        { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
      ]);
    },
  });
  assert.equal(vetRes.trust_score.classification, "normal_use");
  assert.equal(vetRes.trust_score.independent_of_tandabill, true);
  assert.ok(vetRes.trust_score.score_100 >= 75, `expected veteran score >=75, got ${vetRes.trust_score.score_100}`);
  assert.equal(vetRes.two_part_score.part2_tandabill_usage.status, "uninitiated");
  assert.equal(vetRes.preview_band, "B1");
  assert.equal(vetRes.internal_hbs_rewards.poh_non_bypass_enforced, true);

  const sinkRes = await inspectWalletBehavior("0x9999999999999999999999999999999999999999", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("worldchain")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x0" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
          { jsonrpc: "2.0", id: 3, result: "0x0" },
          { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
          { jsonrpc: "2.0", id: 5, result: "0xde0b6b3a7640000" },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x258" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0xde0b6b3a7640000" },
        { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
      ]);
    },
  });
  assert.equal(sinkRes.trust_score.classification, "risky_caution");
  assert.equal(sinkRes.caution_indicators.some((c) => c.id === "public_sink_low_poh_usage"), true);

  for (const sample of [normalRes, vetRes, dustRes, eip7702Res, burnerRes, sinkRes]) {
    const serialized = JSON.stringify(sample);
    for (const secretKey of [
      "risk_deductions",
      "thresholds",
      "multichain_tx_log_scale",
      "settlement_log_weight",
      "TANDAHBS_PROPRIETARY_PROFILE",
      "part1_subweights",
      "part1_params",
      "part2_subweights",
      "part2_params",
      "internal_composite_weights",
      "class_weights",
      "participant_multipliers",
      "earn_to_burn_alpha_max",
    ]) {
      assert.equal(serialized.includes(secretKey), false, `IP parameter leaked: ${secretKey}`);
    }
  }

  // 6c. API-7 & GH-01 Regression: Unauthenticated requester/self-lookup/XFF spoofing blocked + custom env profile zero-leak
  resetQuotaForTests();
  const quietFetch = async (url) => {
    if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
    if (String(url).includes("bills-for")) {
      return jsonResp({
        bills: Array.from({ length: 60 }, (_, idx) => ({
          bill_id: `0x${(idx + 1).toString(16).padStart(40, "c")}`,
          status: "executed",
          amount_units: "300000000",
          counterparty: `0x${(idx + 200).toString(16).padStart(40, "d")}`,
        })),
      });
    }
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x2" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
    ]);
  };

  const makeHttpRes = () => {
    let statusCode = 0;
    let payload = null;
    return {
      setHeader() {},
      status(c) {
        statusCode = c;
        return this;
      },
      json(j) {
        payload = j;
        return this;
      },
      getStatus: () => statusCode,
      getBody: () => payload,
    };
  };

  // Anonymous caller tries: (a) rotating forged first X-Forwarded-For hop, (b) spoofing a B5 requester,
  // (c) rotating random requester wallets, and (d) self-lookup (?address=X&requester=X).
  // All 15 requests share the real last-hop IP bucket ("198.51.100.77") at open_guest=15, and #16 429s!
  const spoofedB5 = "0x8888888888888888888888888888888888888888";
  for (let i = 1; i <= DAILY_LOOKUP_LIMITS.open_guest; i += 1) {
    const target = `0x${i.toString(16).padStart(40, "7")}`;
    const fakeReq = i % 2 === 0 ? target : i % 3 === 0 ? spoofedB5 : `0x${i.toString(16).padStart(40, "e")}`;
    const r = makeHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-forwarded-for": `203.0.113.${i}, 198.51.100.77` },
        query: { address: target, requester: fakeReq },
      },
      r,
      { fetch: quietFetch, useCache: false },
    );
    assert.equal(r.getStatus(), 200);
    assert.equal(r.getBody().quota.requester_tier, "open_guest");
    assert.equal(r.getBody().quota.daily_limit, DAILY_LOOKUP_LIMITS.open_guest);
    assert.equal(r.getBody().quota.self_lookup_exempt, false);
    assert.equal(r.getBody().quota.used_24h, i);
  }

  // 16th lookup from same trusted IP fails with 429 even when attempting self-lookup + forged first XFF hop
  const blockedSelfSpoof = makeHttpRes();
  const selfSpoofTarget = "0x7777777777777777777777777777777777777099";
  await handler(
    {
      method: "GET",
      headers: { "x-forwarded-for": "203.0.113.250, 198.51.100.77" },
      query: { address: selfSpoofTarget, requester: selfSpoofTarget },
    },
    blockedSelfSpoof,
    { fetch: quietFetch, useCache: false },
  );
  assert.equal(blockedSelfSpoof.getStatus(), 429);
  assert.equal(blockedSelfSpoof.getBody().code, "hbs_daily_quota_reached");

  // Authenticated internal caller with valid HBS_INTERNAL_API_KEY unlocks requester tier; wrong key stays blocked on IP floor
  const prevApiKey = process.env.HBS_INTERNAL_API_KEY;
  const prevProfileEnv = process.env.TANDAHBS_PROPRIETARY_PROFILE_V1;
  try {
    process.env.HBS_INTERNAL_API_KEY = "unit-test-internal-hbs-gate";

    const wrongKeyRes = makeHttpRes();
    await handler(
      {
        method: "GET",
        headers: {
          "x-vercel-forwarded-for": "198.51.100.77",
          authorization: "Bearer wrong-key",
        },
        query: { address: selfSpoofTarget, requester: spoofedB5 },
      },
      wrongKeyRes,
      { fetch: quietFetch, useCache: false },
    );
    assert.equal(wrongKeyRes.getStatus(), 429);

    const validKeyRes = makeHttpRes();
    await handler(
      {
        method: "GET",
        headers: {
          "x-vercel-forwarded-for": "198.51.100.77",
          authorization: "Bearer unit-test-internal-hbs-gate",
        },
        query: { address: selfSpoofTarget, requester: spoofedB5 },
      },
      validKeyRes,
      { fetch: quietFetch, useCache: false },
    );
    assert.equal(validKeyRes.getStatus(), 200);
    assert.equal(validKeyRes.getBody().quota.requester_tier, "B5");
    assert.equal(validKeyRes.getBody().quota.daily_limit, DAILY_LOOKUP_LIMITS.B5);

    // GH-01: Custom encrypted profile sentinel weights & malformed penalty configs never echo to response
    process.env.TANDAHBS_PROPRIETARY_PROFILE_V1 = JSON.stringify({
      class_weights: {
        verified_human: 0.91337,
        guest_bistander: 0.31337,
        hba_sponsored: 0.11337,
        standalone_bot: 0.01337,
      },
      earn_to_burn_alpha_max: 1.7331,
      risk_deductions: { swept_burner_posture: 31.4159 },
      thresholds: { swept_burner_min_tx: 42 },
      internal_debug_note: "CONFIDENTIAL_CALIBRATION_VECTOR",
    });
    const secretProfileRes = await inspectWalletBehavior("0x1234567890abcdef1234567890abcdef12345678", {
      fetch: quietFetch,
    });
    const secretJson = JSON.stringify(secretProfileRes);
    for (const forbidden of [
      "0.91337",
      "0.31337",
      "0.11337",
      "0.01337",
      "1.7331",
      "31.4159",
      "CONFIDENTIAL_CALIBRATION_VECTOR",
      "internal_debug_note",
      "participant_multipliers",
    ]) {
      assert.equal(secretJson.includes(forbidden), false, `Confidential calibration value leaked: ${forbidden}`);
    }
    assert.equal(secretProfileRes.internal_hbs_rewards.earn_to_burn_bound, 2.4);

    // Malformed / corrupt penalty tables fail closed silently without leaking penalty key names
    process.env.TANDAHBS_PROPRIETARY_PROFILE_V1 = '{"risk_deductions":null,"thresholds":"corrupt"}';
    const fallbackRes = await inspectWalletBehavior("0xabcdefabcdefabcdefabcdefabcdefabcdefabcd", {
      fetch: quietFetch,
    });
    assert.equal(Number.isFinite(fallbackRes.trust_score.score_100), true);
  } finally {
    if (prevApiKey === undefined) delete process.env.HBS_INTERNAL_API_KEY;
    else process.env.HBS_INTERNAL_API_KEY = prevApiKey;
    if (prevProfileEnv === undefined) delete process.env.TANDAHBS_PROPRIETARY_PROFILE_V1;
    else process.env.TANDAHBS_PROPRIETARY_PROFILE_V1 = prevProfileEnv;
    resetQuotaForTests();
  }

  // 6c. Smart Contract / AA entity-aware hygiene & next_steps (FB-20261209-UX-29CCE0) + public stub IP shield
  const contractRes = await inspectWalletBehavior("0x7777777777777777777777777777777777777777", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("worldchain")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x2" },
          { jsonrpc: "2.0", id: 2, result: "0x60806040" },
          { jsonrpc: "2.0", id: 3, result: "0x0" },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(contractRes.is_contract, true);
  assert.match(
    contractRes.two_part_score.part1_wallet_usage.subcategories.find((c) => c.id === "hygiene_shield").detail,
    /Smart Contract \/ AA bytecode verified/,
  );
  assert.equal(
    contractRes.next_steps.some((step) => /Smart Contract \/ Account-Abstraction/i.test(step)),
    true,
  );

  // 6d. World App SafeProxy AA Nonce + Gasless Paymaster Neutrality
  const CANONICAL_SAFE_PROXY_RUNTIME =
    "0x608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fe";
  const CANONICAL_SAFE_L2_SLOT0 =
    "0x00000000000000000000000029fcb43b46531bca003ddc8fcb67ffe91900c762";

  const safeRes = await inspectWalletBehavior("0x7aa0000000000000000000000000000000000001", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("worldchain")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x1" },
          { jsonrpc: "2.0", id: 2, result: CANONICAL_SAFE_PROXY_RUNTIME },
          { jsonrpc: "2.0", id: 3, result: "0x0" },
          { jsonrpc: "2.0", id: 4, result: "0x0" },
          { jsonrpc: "2.0", id: 5, result: "0x0" },
          { jsonrpc: "2.0", id: 8, result: `0x${"0".repeat(62)}4b` },
          { jsonrpc: "2.0", id: 9, result: "0x" },
          { jsonrpc: "2.0", id: 10, result: "0x24edee4" },
          { jsonrpc: "2.0", id: 13, result: CANONICAL_SAFE_L2_SLOT0 },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(safeRes.is_contract, true);
  assert.equal(safeRes.chain480_tx_count, 75);
  assert.equal(safeRes.multichain_scan.networks[0].smart_account_txs, 75);
  assert.equal(safeRes.multichain_scan.networks[0].contract_subtype, "safe_proxy_aa");
  assert.equal(safeRes.caution_indicators.length, 0);
  assert.equal(safeRes.trust_score.classification, "normal_use");
  assert.ok(safeRes.trust_score.score_100 >= 58, `expected gasless Safe score >= 58 under v5.4 balance-orthogonal baseline, got ${safeRes.trust_score.score_100}`);
  assert.equal(
    safeRes.two_part_score.part1_wallet_usage.subcategories.find((c) => c.id === "economic_posture").score_100,
    50,
    "expected v5.4 balance-orthogonal economic_posture === 50",
  );
  assert.equal(safeRes.hbs_v54_parity?.hbs_engine_version, "5.4.0");
  assert.equal(safeRes.hbs_v54_parity?.eta_t, 1);
  assert.equal(safeRes.hbs_v54_parity?.d_pot_d_balance, 0);
  assert.equal(safeRes.hbs_v54_parity?.epost_usdc_credit_extrapolation, 0);
  assert.equal(safeRes.hbs_v54_parity?.stream_4epoch_threshold_ratio, 0.25);
  assert.ok(safeRes.trust_score.assurance_0_1 > 0.5, `expected assurance > 0.5, got ${safeRes.trust_score.assurance_0_1}`);

  // 6e. ERC-4337 EntryPoint v0.7 Nonce Fallback + EIP-1167 Minimal Proxy detection
  const cloneImpl = "783661cb862b5044ad9f0be8a4afb4e91041d95a";
  const epRes = await inspectWalletBehavior("0x7aa0000000000000000000000000000000000002", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("worldchain")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x0" },
          { jsonrpc: "2.0", id: 2, result: `0x363d3d373d3d3d363d73${cloneImpl}5af43d82803e903d91602b57fd5bf3` },
          { jsonrpc: "2.0", id: 3, result: "0x0" },
          { jsonrpc: "2.0", id: 8, result: "0x" },
          { jsonrpc: "2.0", id: 9, result: `0x${"0".repeat(62)}20` },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(epRes.chain480_tx_count, 32);
  assert.equal(epRes.multichain_scan.networks[0].contract_subtype, "eip1167_minimal_proxy");

  // 6f. F2 PoH Verification & Assurance Parity (verified flag strictly controls PoH lift)
  const pohMockFetch = async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
    if (s.includes("bills-for")) {
      return jsonResp({
        bills: [
          { bill_id: "0xc0901cfd785c31dcb7c4f93620f46ead11910999", status: "executed", amount_units: "50000000", counterparty: "0xf76b2c6ea85c30ef3562b471a1e33c8d57786d5f" },
        ],
      });
    }
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x5" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
      { jsonrpc: "2.0", id: 3, result: "0x100" },
    ]);
  };
  const unverifiedSettled = await inspectWalletBehavior("0x7aa0000000000000000000000000000000000003", {
    fetch: pohMockFetch,
    verified: false,
  });
  const verifiedSettled = await inspectWalletBehavior("0x7aa0000000000000000000000000000000000003", {
    fetch: pohMockFetch,
    verified: true,
  });
  const pohUnv = unverifiedSettled.two_part_score.part2_tandabill_usage.subcategories.find((c) => c.id === "poh_kaizen_mastery").score_100;
  const pohVer = verifiedSettled.two_part_score.part2_tandabill_usage.subcategories.find((c) => c.id === "poh_kaizen_mastery").score_100;
  assert.equal(pohVer - pohUnv, 18);

  const freshAssuranceRes = await inspectWalletBehavior("0x7aa0000000000000000000000000000000000004", {
    fetch: async (url) => {
      if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
      if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
      ]);
    },
  });
  assert.equal(freshAssuranceRes.trust_score.assurance_0_1, 0.05);

  // P2-RT-01: Positive-only CI stub verification (zero proprietary weights hardcoded in public tests)
  const fs = await import("node:fs");
  const engineSrc = fs.readFileSync(new URL("../api/wallet-behavior.js", import.meta.url), "utf8");
  assert.equal(engineSrc.includes("ci-stub-neutral-v2"), true);
  assert.equal(engineSrc.includes("exact kaizen_calibration"), false);
  const stubBlockMatch = /const _CI_STUB_PROFILE = Object\.freeze\(\{([\s\S]*?)\n\}\);/.exec(engineSrc);
  assert.ok(stubBlockMatch, "Expected _CI_STUB_PROFILE block in wallet-behavior.js");
  const stubBlock = stubBlockMatch[1];
  for (const [stubKey, expectedNeutralVal] of [
    ["tx_log_coef", "10.0"],
    ["settlement_log_coef", "15.0"],
    ["chain_breadth", "0.25"],
    ["alltime_depth", "0.25"],
    ["economic_posture", "0.25"],
    ["hygiene_shield", "0.25"],
    ["wallet_hbs", "0.5"],
    ["tandabill_activity", "0.5"],
    ["earn_to_burn_alpha_max", "2.0"],
  ]) {
    const keyRe = new RegExp(`\\b${stubKey}:\\s*([0-9]+(?:\\.[0-9]+)?)\\b`);
    const m = keyRe.exec(stubBlock);
    assert.ok(m, `Missing neutral stub key: ${stubKey}`);
    assert.equal(m[1], expectedNeutralVal, `Stub key ${stubKey} drifted from neutral CI stub`);
  }

  // 6d. Cross-repo TandaHBS band golden vectors (3/10/25/60 + PSTI clamp)
  const vectorsPayload = JSON.parse(
    fs.readFileSync(new URL("./hbs_band_vectors.json", import.meta.url), "utf8"),
  );
  assert.equal(vectorsPayload.schema, "tandahbs-band-vectors/v1");
  for (const vec of vectorsPayload.vectors) {
    const peersCount = Math.max(0, Number(vec.distinct_counterparties || 0));
    const settledCount = Math.max(0, Number(vec.settled_bills || 0));
    const refundCount = Math.max(0, Number(vec.victim_self_rescue_refunds || 0));
    const totalStandingUsdc = Math.max(0, Number(vec.earned_standing_usdc || 0));
    const perBillUnits =
      settledCount > 0 ? String(Math.floor((totalStandingUsdc * 1e6) / settledCount)) : "0";
    const bills = [];
    for (let i = 0; i < settledCount; i += 1) {
      const peerIdx = peersCount > 0 ? (i % peersCount) + 1 : 1;
      bills.push({
        bill_id: `0x${(i + 1).toString(16).padStart(40, "a")}`,
        status: "executed",
        amount_units: perBillUnits,
        counterparty: peersCount > 0 ? `0x${peerIdx.toString(16).padStart(40, "d")}` : null,
      });
    }
    for (let r = 0; r < refundCount; r += 1) {
      bills.push({
        bill_id: `0x${(1000 + r).toString(16).padStart(40, "e")}`,
        status: "refunded",
        counterparty: peersCount > 0 ? `0x${(1).toString(16).padStart(40, "d")}` : null,
      });
    }
    const vecRes = await inspectWalletBehavior(vec.address, {
      useCache: false,
      earnedStandingUsdc: totalStandingUsdc,
      fetch: async (url) => {
        const s = String(url);
        if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
        if (s.includes("bills-for")) return jsonResp({ bills });
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x5" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
        ]);
      },
    });
    assert.equal(
      vecRes.preview_band,
      vec.expected_band,
      `Golden vector ${vec.id}: expected ${vec.expected_band}, got ${vecRes.preview_band}`,
    );
  }
}

// 6d. CSO Behavioral AI Model-Extraction & Sybil-Grid Shield + Authenticated Telemetry
{
  resetQuotaForTests();
  const finePrecisionFetch = async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
    if (s.includes("bills-for")) return jsonResp({ bills: [] });
    if (s.includes("worldchain")) {
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x7" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x2386f26fc10000" },
        { jsonrpc: "2.0", id: 4, result: "0x17d7840" },
        { jsonrpc: "2.0", id: 5, result: "0x0" },
      ]);
    }
    if (s.includes("ethereum-rpc") || s.includes("base-rpc")) {
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0xb" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x2386f26fc10000" },
        { jsonrpc: "2.0", id: 4, result: "0x0" },
      ]);
    }
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x0" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
      { jsonrpc: "2.0", id: 3, result: "0x0" },
      { jsonrpc: "2.0", id: 4, result: "0x0" },
    ]);
  };

  const makeHttpRes = () => {
    let statusCode = 0;
    let payload = null;
    return {
      setHeader() {},
      status(c) {
        statusCode = c;
        return this;
      },
      json(j) {
        payload = j;
        return this;
      },
      getStatus: () => statusCode,
      getBody: () => payload,
    };
  };

  // Canonical Permit2 (0x000000000022...) is exempted from synthetic zero-padding penalty
  assert.equal(
    scoreExtractionAnomaly({
      ipKey: "organic-permit2-check",
      target: "0x000000000022d473030f116ddee9f6b43ac78ba3",
      dryRun: true,
    }),
    0,
  );

  // (1) Normal organic wallet lookup gets untouched full precision (tier: "clean")
  const organicAddr = "0x8a9c4b7f1e23d56c89a0f12b34c56d78e9012f3a";
  const organicHttp = makeHttpRes();
  await handler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "203.0.113.10" },
      query: { address: organicAddr },
    },
    organicHttp,
    { fetch: finePrecisionFetch, useCache: false },
  );
  assert.equal(organicHttp.getStatus(), 200);
  const organicBody = organicHttp.getBody();
  assert.equal(organicBody.cso_shield.tier, "clean");
  assert.equal(organicBody.cso_shield.gradient_masked, false);
  const rawFineScore = organicBody.trust_score.score_100;
  assert.notEqual(rawFineScore % 5, 0, `expected non-5-multiple raw score, got ${rawFineScore}`);
  const rawSubScores = organicBody.two_part_score.part1_wallet_usage.subcategories.map(
    (s) => s.score_100,
  );
  assert.ok(new Set(rawSubScores).size > 1, "expected differentiated subscores on clean lookup");

  // (2) Distributed multi-IP synthetic/sequential sweep triggers gradient_masked and then 429 cso_model_extraction_shield
  const sweepIps = ["198.51.100.11", "198.51.100.12", "198.51.100.13", "198.51.100.14"];
  const sweepOutcomes = [];
  for (let idx = 0; idx < sweepIps.length; idx += 1) {
    const seqAddr = `0x000000000000000000000000000000000000010${idx + 1}`;
    const r = makeHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": sweepIps[idx] },
        query: { address: seqAddr },
      },
      r,
      { fetch: finePrecisionFetch, useCache: false },
    );
    sweepOutcomes.push({ status: r.getStatus(), body: r.getBody() });
  }

  // Probe #1 is clean; Probe #3 enters gradient_masked (quantized 5pt steps, 0 subcategory delta); Probe #4 is blocked 429
  assert.equal(sweepOutcomes[0].status, 200);
  assert.equal(sweepOutcomes[0].body.cso_shield.tier, "clean");
  assert.equal(sweepOutcomes[0].body.trust_score.score_100, rawFineScore);

  const maskedProbe = sweepOutcomes[2];
  assert.equal(maskedProbe.status, 200);
  assert.equal(maskedProbe.body.cso_shield.tier, "gradient_masked");
  assert.equal(maskedProbe.body.cso_shield.gradient_masked, true);
  assert.equal(maskedProbe.body.trust_score.score_100 % 5, 0);
  assert.notEqual(maskedProbe.body.trust_score.score_100, rawFineScore);
  assert.equal(maskedProbe.body.two_part_score.part1_wallet_usage.score_100 % 5, 0);
  assert.equal(maskedProbe.body.internal_hbs_rewards.composite_score_100 % 5, 0);
  const maskedSubScores = maskedProbe.body.two_part_score.part1_wallet_usage.subcategories.map(
    (s) => s.score_100,
  );
  assert.equal(new Set(maskedSubScores).size, 1, "expected subcategory deltas suppressed");
  assert.equal(maskedProbe.body.preview_band, "B1");
  assert.notEqual(
    maskedProbe.body.swarm_evaluation.evidence_sha256,
    sweepOutcomes[0].body.swarm_evaluation.evidence_sha256,
  );
  assert.equal(
    maskedProbe.body.trust_attestation.typed_data.message.score100,
    maskedProbe.body.trust_score.score_100,
  );
  assert.notEqual(
    maskedProbe.body.trust_attestation.digest_sha256,
    sweepOutcomes[0].body.trust_attestation.digest_sha256,
  );

  const blockedProbe = sweepOutcomes[3];
  assert.equal(blockedProbe.status, 429);
  assert.equal(blockedProbe.body.error, "cso_model_extraction_shield");
  assert.equal(blockedProbe.body.code, "cso_model_extraction_shield");
  assert.equal(blockedProbe.body.tier, "blocked");

  // Organic user on an unrelated IP during an active attack still gets untouched clean precision
  const bystanderOrganic = makeHttpRes();
  await handler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "203.0.113.99" },
      query: { address: "0x4e9f2c81a7b3d056e19c4a82f73b6d0195c8e241" },
    },
    bystanderOrganic,
    { fetch: finePrecisionFetch, useCache: false },
  );
  assert.equal(bystanderOrganic.getStatus(), 200);
  assert.equal(bystanderOrganic.getBody().cso_shield.tier, "clean");
  assert.equal(bystanderOrganic.getBody().trust_score.score_100, rawFineScore);

  // (2b) REST alternating A-vs-B pivot boundary hunting (A -> B1 -> A -> B2 -> A -> B3) triggers gradient_masked then 429
  const restPivot = "0x9d1c4e82a7f3b056e19c4a82f73b6d0195c8e277";
  const restSequence = [
    restPivot,
    "0x0000000000000000000000000000000000000301",
    restPivot,
    "0x0000000000000000000000000000000000000302",
    restPivot,
    "0x0000000000000000000000000000000000000303",
  ];
  const restPivotStatuses = [];
  for (const addr of restSequence) {
    const r = makeHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": "198.51.100.55" },
        query: { address: addr },
      },
      r,
      { fetch: finePrecisionFetch, useCache: false },
    );
    restPivotStatuses.push({ status: r.getStatus(), body: r.getBody() });
  }
  assert.equal(
    restPivotStatuses.some((x) => x.status === 200 && x.body?.cso_shield?.tier === "gradient_masked"),
    true,
  );
  assert.equal(restPivotStatuses[restPivotStatuses.length - 1].status, 429);
  assert.equal(restPivotStatuses[restPivotStatuses.length - 1].body.error, "cso_model_extraction_shield");

  // (3) CSO-Guru Authenticated Shield Telemetry (?cso_telemetry=1) vs Unauthenticated Refusal
  const prevKey = process.env.HBS_INTERNAL_API_KEY;
  try {
    process.env.HBS_INTERNAL_API_KEY = "cso-telemetry-unit-gate";

    const unauthTelemetry = makeHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": "198.51.100.200" },
        query: { cso_telemetry: "1" },
      },
      unauthTelemetry,
    );
    assert.equal(unauthTelemetry.getStatus(), 403);
    assert.equal(unauthTelemetry.getBody().error, "cso_telemetry_unauthorized");
    assert.equal(unauthTelemetry.getBody().totalEvaluated, undefined);

    const wrongBearerTelemetry = makeHttpRes();
    await handler(
      {
        method: "GET",
        url: "/api/wallet-behavior?cso_telemetry=1",
        headers: {
          "x-vercel-forwarded-for": "198.51.100.200",
          authorization: "Bearer invalid-token",
        },
      },
      wrongBearerTelemetry,
    );
    assert.equal(wrongBearerTelemetry.getStatus(), 403);
    assert.equal(wrongBearerTelemetry.getBody().totalEvaluated, undefined);

    const authTelemetry = makeHttpRes();
    await handler(
      {
        method: "GET",
        url: "/api/wallet-behavior?cso_telemetry=1",
        headers: {
          "x-vercel-forwarded-for": "198.51.100.201",
          authorization: "Bearer cso-telemetry-unit-gate",
        },
      },
      authTelemetry,
    );
    assert.equal(authTelemetry.getStatus(), 200);
    const snap = authTelemetry.getBody();
    assert.equal(snap.totalEvaluated >= 6, true);
    assert.equal(snap.gradientMaskedCount >= 1, true);
    assert.equal(snap.blockedCount >= 1, true);
    assert.equal(Array.isArray(snap.recentThreatEvents), true);
    assert.equal(snap.recentThreatEvents.length >= 1, true);
    assert.equal(snap.recentThreatEvents[0].tag, "[CSO-HBS-SHIELD]");
    assert.equal(snap.recentThreatEvents[0].tier, "blocked");
    assert.match(snap.recentThreatEvents[0].ipHashPrefix, /^[0-9a-f]{8}$/);

    const snapStr = JSON.stringify(snap);
    for (const rawSecretOrIp of [
      "cso-telemetry-unit-gate",
      "198.51.100.11",
      "198.51.100.12",
      "198.51.100.13",
      "198.51.100.14",
      "203.0.113.10",
    ]) {
      assert.equal(snapStr.includes(rawSecretOrIp), false, `Telemetry leaked ${rawSecretOrIp}`);
    }
  } finally {
    if (prevKey === undefined) delete process.env.HBS_INTERNAL_API_KEY;
    else process.env.HBS_INTERNAL_API_KEY = prevKey;
    resetQuotaForTests();
  }
}

// 6e. GPO Wave 2: 30d Cadence, Non-Punitive Permit2, Hill Dust-Immunity, Fairness Audit & EIP-712 Digest Determinism
{
  resetQuotaForTests();
  const CANONICAL_SAFE_PROXY_RUNTIME =
    "0x608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fe";
  const CANONICAL_SAFE_L2_SLOT0 =
    "0x00000000000000000000000029fcb43b46531bca003ddc8fcb67ffe91900c762";
  const makeWave2Fetch = (permit2Hex) => async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
    if (s.includes("bills-for")) {
      return jsonResp({
        bills: [
          { bill_id: "0xc0901cfd785c31dcb7c4f93620f46ead11910555", status: "refunded", counterparty: "0xf76b2c6ea85c30ef3562b471a1e33c8d57786d5f" },
        ],
      });
    }
    if (s.includes("worldchain")) {
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x1" },
        { jsonrpc: "2.0", id: 2, result: CANONICAL_SAFE_PROXY_RUNTIME },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
        { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
        { jsonrpc: "2.0", id: 5, result: "0xde0b6b3a7640000" },
        { jsonrpc: "2.0", id: 6, result: "0x5" },
        { jsonrpc: "2.0", id: 7, result: "0x10" },
        { jsonrpc: "2.0", id: 8, result: `0x${"0".repeat(62)}2d` }, // Safe nonce 45
        { jsonrpc: "2.0", id: 9, result: "0x" },
        { jsonrpc: "2.0", id: 10, result: "0x24edee4" },
        { jsonrpc: "2.0", id: 11, result: "0x1e" }, // 30d archive nonce 30
        { jsonrpc: "2.0", id: 12, result: permit2Hex },
        { jsonrpc: "2.0", id: 13, result: CANONICAL_SAFE_L2_SLOT0 },
      ]);
    }
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x0" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
      { jsonrpc: "2.0", id: 3, result: "0x0" },
      { jsonrpc: "2.0", id: 4, result: "0x0" },
    ]);
  };

  const wZeroP2 = await inspectWalletBehavior("0x7bb0000000000000000000000000000000000001", {
    useCache: false,
    issuedAt: 1796800000,
    fetch: makeWave2Fetch(`0x${"0".repeat(64)}`),
  });
  const wUnlimP2 = await inspectWalletBehavior("0x7bb0000000000000000000000000000000000001", {
    useCache: false,
    issuedAt: 1796800000,
    fetch: makeWave2Fetch(`0x${"f".repeat(64)}`),
  });
  assert.equal(wZeroP2.trust_score.score_100, wUnlimP2.trust_score.score_100);
  assert.equal(wZeroP2.historic_insights.permit2_hygiene.status, "zero_or_revoked");
  assert.equal(wUnlimP2.historic_insights.permit2_hygiene.status, "unlimited_standing");
  assert.equal(wUnlimP2.historic_insights.permit2_hygiene.score_penalty, 0);
  assert.equal(wUnlimP2.historic_insights.permit2_hygiene.punitive, false);
  assert.equal(wZeroP2.historic_insights.archetype_id, "world_safe_smart_account");
  assert.equal(wZeroP2.historic_insights.cadence_480.available, true);
  assert.equal(wZeroP2.historic_insights.cadence_480.prior_1y, 5);
  assert.equal(wZeroP2.historic_insights.cadence_480.window_90_365d, 11);
  assert.equal(wZeroP2.historic_insights.cadence_480.window_30_90d, 14);
  assert.equal(wZeroP2.historic_insights.cadence_480.window_0_30d, 15);
  assert.equal(wZeroP2.multichain_scan.vintage_30d_active, true);
  assert.equal(wZeroP2.fairness_audit.human_override_possible, false);
  assert.equal(wZeroP2.fairness_audit.paid_boosts_possible, false);
  assert.equal(wZeroP2.fairness_audit.next_band_unlock.next_band_id, "B2");
  assert.equal(wZeroP2.fairness_audit.next_band_unlock.remaining_settled_bills, 3);
  assert.equal(wZeroP2.fairness_audit.next_band_unlock.remaining_distinct_peers, 1);
  assert.match(
    wZeroP2.fairness_audit.active_protections.find((p) => p.id === "a4_self_rescue_mercy").detail,
    /1 permissionless 72h/,
  );
  assert.match(wZeroP2.trust_attestation.digest_sha256, /^[a-f0-9]{64}$/);
  assert.equal(wZeroP2.trust_attestation.digest_sha256, wUnlimP2.trust_attestation.digest_sha256);

  // Hill Neff dust-poke immunity check (1000 ETH txs + 1 Polygon tx -> Hill Neff < 1.05)
  const dustPokeRes = await inspectWalletBehavior("0x7bb0000000000000000000000000000000000002", {
    useCache: false,
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("ethereum-rpc")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x3e8" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
          { jsonrpc: "2.0", id: 3, result: "0xde0b6b3a7640000" },
        ]);
      }
      if (s.includes("polygon")) {
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x1" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
          { jsonrpc: "2.0", id: 3, result: "0x10" },
        ]);
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.ok(dustPokeRes.multichain_scan.hill_effective_chains < 1.05, `expected Hill Neff < 1.05 under 1-tx dust poke, got ${dustPokeRes.multichain_scan.hill_effective_chains}`);
}

// 6f. CSO Pass-2 Red-Team Regressions (RT-WEB-02, RT-WEB-04, RT-WEB-05, RT-WEB-10, RT-WEB-12)
{
  resetQuotaForTests();

  // RT-WEB-04: Untrusted smart contract returning forged 7999 nonce() without canonical Safe singleton is rejected
  const spoofedNonceRes = await inspectWalletBehavior("0x8f2c9a1b4e7d3065c8a1f29b4d70e356a19c8b42", {
    useCache: false,
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x1" },
        { jsonrpc: "2.0", id: 2, result: "0x60806040527fa619486e00005af4affed0e0" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
        { jsonrpc: "2.0", id: 4, result: "0x0" },
        { jsonrpc: "2.0", id: 8, result: `0x${"0".repeat(60)}1f3f` }, // Forged 7999 nonce()
        { jsonrpc: "2.0", id: 9, result: `0x${"0".repeat(64)}` },
        { jsonrpc: "2.0", id: 13, result: `0x${"0".repeat(24)}deadbeefdeadbeefdeadbeefdeadbeefdeadbeef` },
        { jsonrpc: "2.0", id: 14, result: `0x${"0".repeat(64)}` },
      ]);
    },
  });
  assert.equal(spoofedNonceRes.multichain_scan.networks[0].smart_account_txs, 0);
  assert.equal(spoofedNonceRes.multichain_scan.networks[0].contract_subtype, "smart_contract");
  assert.equal(spoofedNonceRes.multichain_scan.total_verified_txs, 6);
  assert.ok(
    spoofedNonceRes.two_part_score.part1_wallet_usage.subcategories.find((c) => c.id === "economic_posture").score_100 <= 50,
    "Unverified contract must not receive paymaster-neutral economic uplift",
  );

  // RT-WEB-10: 60 dust micro-splits ($0.01 = 10000 units each, $0.60 total) across 15 peers clamp strictly to B1 via PSTI
  const dustSplitRes = await inspectWalletBehavior("0x7c8e9a1b4f2d3065e1a4c93b72d08f56a3e19c99", {
    useCache: false,
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("bills-for")) {
        return jsonResp({
          bills: Array.from({ length: 60 }, (_, idx) => ({
            bill_id: `0x${(idx + 1).toString(16).padStart(40, "9")}`,
            status: "executed",
            amount_units: "10000", // $0.01 USDC
            counterparty: `0x${((idx % 15) + 1).toString(16).padStart(40, "8")}`,
          })),
        });
      }
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x5" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
      ]);
    },
  });
  assert.equal(dustSplitRes.metrics.bills_settled, 60);
  assert.equal(dustSplitRes.preview_band, "B1");

  // RT-WEB-05: IPv6 /64 prefix & ::ffff: IPv4-mapped normalization collapses rotation into one bucket
  assert.equal(
    normalizeClientIpToSubnet("2001:db8:abcd:1234::1"),
    normalizeClientIpToSubnet("2001:0db8:abcd:1234:ffff:eeee:dddd:9999"),
  );
  assert.equal(
    normalizeClientIpToSubnet("::ffff:198.51.100.44"),
    normalizeClientIpToSubnet("198.51.100.44"),
  );
  assert.equal(normalizeClientIpToSubnet(""), "anon");

  resetQuotaForTests();
  const simpleFetch = async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org/api/v1/")) return jsonResp({ error: "not found" }, 404);
    if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
    if (s.includes("bills-for")) return jsonResp({ bills: [] });
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x7" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
      { jsonrpc: "2.0", id: 3, result: "0x2386f26fc10000" },
    ]);
  };
  const makeMockHttpRes = () => {
    const headers = {};
    let statusCode = 0;
    let body = null;
    return {
      setHeader(k, v) { headers[String(k).toLowerCase()] = v; },
      status(c) { statusCode = c; return this; },
      json(j) { body = j; return this; },
      send(b) { body = b; return this; },
      end() { return this; },
      getStatus: () => statusCode,
      getBody: () => body,
      getHeaders: () => headers,
    };
  };

  for (let i = 1; i <= DAILY_LOOKUP_LIMITS.open_guest; i += 1) {
    const r = makeMockHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": `2001:db8:cafe:4200::${i.toString(16)}` },
        query: { address: `0x${(i + 500).toString(16).padStart(40, "a")}` },
      },
      r,
      { fetch: simpleFetch, useCache: false },
    );
    assert.equal(r.getStatus(), 200);
  }
  const v6Over = makeMockHttpRes();
  await handler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "2001:0db8:cafe:4200:9999:8888:7777:6666" },
      query: { address: "0x8b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e" },
    },
    v6Over,
    { fetch: simpleFetch, useCache: false },
  );
  assert.equal(v6Over.getStatus(), 429);
  assert.equal(v6Over.getBody().code, "hbs_daily_quota_reached");

  // RT-WEB-12: Post-quota 30s dedupe no longer lets an exhausted IP enumerate arbitrary @usernames
  let hitWorldUsernamesPostQuota = false;
  const postQuotaHandleRes = makeMockHttpRes();
  await handler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "2001:db8:cafe:4200::abcd" },
      query: { username: "enumerated_victim_handle" },
    },
    postQuotaHandleRes,
    {
      useCache: false,
      fetch: async (url) => {
        if (String(url).includes("usernames.worldcoin.org")) hitWorldUsernamesPostQuota = true;
        return simpleFetch(url);
      },
    },
  );
  assert.equal(postQuotaHandleRes.getStatus(), 429);
  assert.equal(hitWorldUsernamesPostQuota, false);

  // RT-WEB-12: Unthrottled @username 404 misses cap at 8 per IP window -> 9th returns 429 username_lookup_throttled
  resetQuotaForTests();
  for (let i = 1; i <= 8; i += 1) {
    const missRes = makeMockHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": "198.51.100.212" },
        query: { username: `missing_user_${i}` },
      },
      missRes,
      { fetch: simpleFetch, useCache: false },
    );
    assert.equal(missRes.getStatus(), 404);
  }
  const throttledMiss = makeMockHttpRes();
  await handler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "198.51.100.212" },
      query: { username: "missing_user_9" },
    },
    throttledMiss,
    { fetch: simpleFetch, useCache: false },
  );
  assert.equal(throttledMiss.getStatus(), 429);
  assert.equal(throttledMiss.getBody().code, "username_lookup_throttled");

  // RT-WEB-12: 3-cycle alternating pivot (A -> B1 -> B2 -> A -> B3 -> B4 -> B5) triggers gradient_masked then 429
  resetQuotaForTests();
  const pivot3 = "0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b";
  const peers3 = [
    "0x1f2e3d4c5b6a798807162534435261708f9eadbc",
    "0x2e3f4a5b6c7d8e9f0123456789abcdef10293847",
    "0x3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4",
    "0x4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f",
    "0x5b6c7d8e9f0123456789abcdef0123456789abcd",
  ];
  const seq3Cycle = [pivot3, peers3[0], peers3[1], pivot3, peers3[2], peers3[3], peers3[4]];
  const cycle3Results = [];
  for (const addr of seq3Cycle) {
    const r = makeMockHttpRes();
    await handler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": "198.51.100.233" },
        query: { address: addr },
      },
      r,
      { fetch: simpleFetch, useCache: false },
    );
    cycle3Results.push({ status: r.getStatus(), body: r.getBody() });
  }
  assert.equal(
    cycle3Results.some((x) => x.status === 200 && x.body?.cso_shield?.tier === "gradient_masked"),
    true,
  );
  assert.equal(cycle3Results[cycle3Results.length - 1].status, 429);
  assert.equal(cycle3Results[cycle3Results.length - 1].body.code, "cso_model_extraction_shield");

  // RT-WEB-02: /api/trust-og enforces CSO shield and sets Cache-Control: private, no-store on masked/degraded renders
  resetQuotaForTests();
  const cleanOgRes = makeMockHttpRes();
  await trustOgHandler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "203.0.113.50" },
      query: { q: "0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b" },
    },
    cleanOgRes,
    { fetch: simpleFetch, useCache: false },
  );
  assert.equal(cleanOgRes.getStatus(), 200);
  assert.match(cleanOgRes.getHeaders()["cache-control"], /^public, max-age=120/);

  const ogSweepIps = ["198.51.100.71", "198.51.100.72", "198.51.100.73", "198.51.100.74"];
  const ogSweepRes = [];
  for (let idx = 0; idx < ogSweepIps.length; idx += 1) {
    const r = makeMockHttpRes();
    await trustOgHandler(
      {
        method: "GET",
        headers: { "x-vercel-forwarded-for": ogSweepIps[idx] },
        query: { q: `0x000000000000000000000000000000000000090${idx + 1}` },
      },
      r,
      { fetch: simpleFetch, useCache: false },
    );
    ogSweepRes.push(r);
  }
  assert.equal(ogSweepRes[2].getStatus(), 200);
  assert.equal(
    ogSweepRes[2].getHeaders()["cache-control"],
    "private, no-store",
    "Gradient-masked OG card must never emit public CDN Cache-Control",
  );
  assert.equal(ogSweepRes[3].getStatus(), 429);
  assert.equal(ogSweepRes[3].getHeaders()["cache-control"], "no-store");
  assert.equal(ogSweepRes[3].getBody().code, "cso_model_extraction_shield");

  // ?target= query param alias works identically via HTTP handler query
  resetQuotaForTests();
  const targetQueryRes = makeMockHttpRes();
  await handler(
    {
      method: "GET",
      headers: { "x-vercel-forwarded-for": "198.51.100.244" },
      query: { target: "0x111111111111111111111111111111111111aaaa" },
    },
    targetQueryRes,
    { fetch: simpleFetch, useCache: false },
  );
  assert.equal(targetQueryRes.getStatus(), 200);
  assert.equal(targetQueryRes.getBody().address, "0x111111111111111111111111111111111111aaaa");
  resetQuotaForTests();
}

// 6g. ERC-4337 EntryPoint v0.6 AA parity + Crown $TANDA River physics + FounderExcluded
{
  resetQuotaForTests();
  const resAa = await inspectWalletBehavior("0x111111111111111111111111111111111111aaaa", {
    verified: true,
    fetch: async (url, init) => {
      const s = String(url);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      const batch = JSON.parse(String(init?.body || "[]"));
      if (s.includes("worldchain") || s.includes("base-rpc")) {
        return jsonResp(
          batch.map((req) => {
            if (req.method === "eth_getTransactionCount") return { jsonrpc: "2.0", id: req.id, result: "0x0" };
            if (req.method === "eth_getCode") return { jsonrpc: "2.0", id: req.id, result: "0x60806040a619486e" };
            if (req.method === "eth_getBalance") return { jsonrpc: "2.0", id: req.id, result: "0x0" };
            const toLower = String(req.params?.[0]?.to || "").toLowerCase();
            if (toLower === "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789") {
              return { jsonrpc: "2.0", id: req.id, result: `0x${"0".repeat(62)}2a` };
            }
            if (toLower === "0x0000000071727de22e5e9d8baf0edac6f37da032") {
              return { jsonrpc: "2.0", id: req.id, result: `0x${"0".repeat(64)}` };
            }
            return { jsonrpc: "2.0", id: req.id, result: "0x" };
          }),
        );
      }
      return jsonResp(batch.map((req) => ({ jsonrpc: "2.0", id: req.id, result: "0x" })));
    },
  });
  assert.equal(resAa.is_contract, true);
  assert.equal(resAa.chain480_tx_count, 42);
  assert.equal(resAa.multichain_scan.networks[0].smart_account_txs, 42);
  assert.equal(resAa.caution_indicators.some((c) => c.id === "swept_burner_posture"), false);
  assert.equal(resAa.tanda_river_utility.schema, "tanda-river-utility/v1");
  assert.equal(resAa.tanda_river_utility.sacred_checkout_tanda_required, 0);
  assert.equal(resAa.tanda_river_utility.total_possible_ascent_tanda, 480);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.fixed_genesis_supply_tanda, 33_000_000);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.mint_function_present, false);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.pol_reserve_pct, 2);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.sovereign_agent_admin_keys, 0);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.schema, "crown-tanda-physics/v3.3");
  assert.equal(resAa.tanda_river_utility.crown_token_physics.emission_half_life_weeks, 208);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.expiry_burn_pct, 50);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.expiry_fp_reserve_pct, 50);
  assert.equal(resAa.tanda_river_utility.crown_token_physics.year_50_projection.effective_supply_tanda, 29_383_561.92);
  assert.equal(resAa.tanda_river_utility.what_if_scenarios.wash_loop_10x.wash_loop_net_gain, 0);

  const founderRes = await inspectWalletBehavior("0xb3d6c7745d84bcd845dbbc996994fe698dd171f8", {
    verified: true,
    fetch: async () => jsonResp([]),
  });
  assert.equal(founderRes.tanda_river_utility.founder_excluded, true);
  assert.equal(founderRes.tanda_river_utility.band, "B1");
  assert.equal(founderRes.tanda_river_utility.ascent_unlocked_tanda, 0);
  resetQuotaForTests();
}

// 6h. Door-A Cross-Site Split-Brain Parity: ?q=vitalik.eth, 0/100 Quarantined ($0 Cap) + Ronin, Canary HBAs (0 $TANDA), & A2A fields
{
  resetQuotaForTests();
  let hitWorldUsernamesForVitalik = false;
  const vitalikFetch = async (url) => {
    const s = String(url);
    if (s.includes("usernames.worldcoin.org")) {
      hitWorldUsernamesForVitalik = true;
      return jsonResp({ error: "not found" }, 404);
    }
    if (s.includes("bills-for")) return jsonResp({ bills: [] });
    if (s.includes("worldchain")) {
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x0" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x0" },
        { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
        { jsonrpc: "2.0", id: 5, result: "0xde0b6b3a7640000" },
      ]);
    }
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x258" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
      { jsonrpc: "2.0", id: 3, result: "0xde0b6b3a7640000" },
      { jsonrpc: "2.0", id: 4, result: "0x5f5e100" },
    ]);
  };

  let statusCode = 0;
  let body = null;
  const mockHttp = {
    setHeader() {},
    status(c) { statusCode = c; return this; },
    json(j) { body = j; return this; },
  };
  await handler(
    { method: "GET", url: "/api/wallet-behavior?q=vitalik.eth", query: { q: "vitalik.eth" } },
    mockHttp,
    { fetch: vitalikFetch, useCache: false },
  );
  assert.equal(statusCode, 200);
  assert.equal(hitWorldUsernamesForVitalik, false);
  assert.equal(body.address, "0xd8da6bf26964af9d7eed9e03e53415d37aa96045");
  assert.equal(body.world_username, "vitalik.eth");
  assert.equal(body.world_handle, "@vitalik.eth");
  assert.equal(body.trust_score.score_100, 64);
  assert.equal(body.veto_zero, false);
  assert.equal(body.caps_usdc.human, 50);
  assert.equal(body.recommended_escrow_url, "https://app.tandabill.world/create?to=%40vitalik.eth");
  assert.equal(body.shareable_report_url, "https://fluxnimbusai.com/tandabill/trust/?q=%40vitalik.eth");
  assert.equal(Array.isArray(body.reason_bullets) && body.reason_bullets.length === 3, true);
  assert.equal(postureBadge(body), "B1 · PUBLIC INFO · 64/100");

  // Ronin Bridge Exploiter (OFAC SDN) -> 0/100 Quarantined ($0 Cap), recommended_escrow_url === null, OG badge QUARANTINED · 0/100
  const roninAddr = "0x098B716B8Aaf21512996dC57EB0615e2383E2f96";
  const roninRes = await inspectWalletBehavior(roninAddr, {
    useCache: false,
    fetch: vitalikFetch,
  });
  assert.equal(roninRes.trust_score.score_100, 0);
  assert.equal(roninRes.trust_score.classification_label, "Quarantined ($0 Cap)");
  assert.equal(roninRes.veto_zero, true);
  assert.equal(roninRes.spend_cap_usdc, 0);
  assert.deepEqual(roninRes.caps_usdc, { human: 0, bistander: 0, sponsored_hba: 0, standalone_agent: 0 });
  assert.equal(roninRes.fair_escrow_guideline_usdc.verified_human_usdc, 0);
  assert.equal(roninRes.fair_escrow_guideline_usdc.guest_bistander_usdc, 0);
  assert.equal(roninRes.fair_escrow_guideline_usdc.first_split_suggestion_usdc, 0);
  assert.equal(roninRes.recommended_escrow_url, null);
  assert.equal(roninRes.share.split_with_url, null);
  assert.equal(roninRes.trust_engine.reason, "REASON_QUARANTINED");
  assert.equal(roninRes.tanda_river_utility.ascent_unlocked_tanda, 0);
  assert.equal(roninRes.tanda_river_utility.ascent_remaining_tanda, 0);
  assert.equal(roninRes.tanda_river_utility.total_possible_ascent_tanda, 0);
  assert.equal(postureBadge(roninRes), "QUARANTINED · 0/100");

  const roninPng = await renderTrustOgPng(roninAddr, { fetch: vitalikFetch });
  assert.equal(roninPng.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");

  // Canary HBAs -> permanently 0 $TANDA across River & internal rewards while escrow remains functional
  assert.deepEqual(CANARY_HBAS, [
    "0x3339c511143da4c1654d6a5210A1BBACFa10e1f3",
    "0x4edC9dd38117702303fB78Ab0Db8118b28cCfcD1",
    "0xb8723534bdFe0D2b0b35103d50AE6387839d0e5A",
    "0xf19E3F24040824D96fb95eb904d7c868f2E5db51",
  ]);
  for (const canaryAddr of CANARY_HBAS) {
    const canaryRes = await inspectWalletBehavior(canaryAddr, {
      useCache: false,
      verified: true,
      fetch: async (url) => {
        const s = String(url);
        if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
        if (s.includes("bills-for")) {
          return jsonResp({
            bills: Array.from({ length: 12 }, (_, idx) => ({
              bill_id: `0x${(idx + 1).toString(16).padStart(40, "a")}`,
              status: "executed",
              amount_units: "250000000",
              counterparty: `0x${(idx + 50).toString(16).padStart(40, "b")}`,
            })),
          });
        }
        return jsonResp([
          { jsonrpc: "2.0", id: 1, result: "0x10" },
          { jsonrpc: "2.0", id: 2, result: "0x" },
          { jsonrpc: "2.0", id: 3, result: "0x100" },
        ]);
      },
    });
    assert.equal(canaryRes.canary_zero_tanda, true);
    assert.equal(canaryRes.trust_engine.canary_zero_tanda, true);
    assert.equal(canaryRes.internal_hbs_rewards.composite_score_100, 0);
    assert.equal(canaryRes.internal_hbs_rewards.river_status, "canary_zero_tanda");
    assert.equal(canaryRes.tanda_river_utility.canary_hba_excluded, true);
    assert.equal(canaryRes.tanda_river_utility.ascent_unlocked_tanda, 0);
    assert.equal(canaryRes.tanda_river_utility.ascent_remaining_tanda, 0);
    assert.equal(canaryRes.tanda_river_utility.total_possible_ascent_tanda, 0);
    const wireStr = JSON.stringify(canaryRes);
    for (const rawLeak of ["1.2462", "LCB90_Q", "TAINT_DECAY_LAMBDA", "w_local"]) {
      assert.equal(wireStr.includes(rawLeak), false, `Wire leaked internal formula token: ${rawLeak}`);
    }
  }
  resetQuotaForTests();
}

// 6b. Secondary keyless public RPC failover + zero U+2014/U+2013 prose dashes
{
  const primaryHits = [];
  const fallbackHits = [];
  const res = await inspectWalletBehavior("0x0000000000000000000000000000000000000002", {
    fetch: async (url) => {
      const s = String(url);
      if (s.includes("bills-for")) return jsonResp({ bills: [] });
      if (s.includes("usernames.worldcoin.org")) return jsonResp([]);
      if (s.includes("publicnode.com") || s.includes("alchemy.com")) {
        primaryHits.push(s);
        return new Response("upstream down", { status: 503 });
      }
      fallbackHits.push(s);
      return jsonResp([
        { jsonrpc: "2.0", id: 1, result: "0x2" },
        { jsonrpc: "2.0", id: 2, result: "0x" },
        { jsonrpc: "2.0", id: 3, result: "0x100" },
      ]);
    },
  });
  assert.equal(primaryHits.length, 6, `expected 6 primary attempts, got ${primaryHits.length}`);
  assert.equal(fallbackHits.length, 6, `expected 6 secondary fallback hits, got ${fallbackHits.length}`);
  assert.equal(res.multichain_scan.chains_reachable, 6);
  const prose = [
    res.guidance || "",
    ...(Array.isArray(res.reason_bullets) ? res.reason_bullets : []),
    ...(Array.isArray(res.pillars) ? res.pillars.map((x) => x?.detail || "") : []),
  ].join("\n");
  assert.equal(/[—–]/.test(prose), false, "zero em/en dashes allowed in API prose");
}

// 7. Live Chain 480 + World Username integration probe (skip only if OFFLINE=1)
if (process.env.OFFLINE !== "1") {
  const live = await inspectWalletBehavior("0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b");
  assert.equal(live.chain_id, 480);
  assert.equal(live.anti_gaming.banned, false);
  assert.equal(live.degraded, false);
  assert.equal(live.multichain_scan.chains_scanned, 6);
  assert.ok(live.metrics.bills_settled >= 3, `expected >=3 settled bills, got ${live.metrics.bills_settled}`);
  assert.equal(live.metrics.bills_refunded >= 1, true, "expected D1 normalized to refunded");

  const sam = await inspectWalletBehavior("@samaltman");
  assert.equal(sam.address, "0x7ea61cafc89b90b70d99380153037ce21b8fb20c");
  assert.equal(sam.trust_score.classification, "normal_use");
  assert.equal(sam.is_contract, true);
  assert.ok((sam.chain480_tx_count ?? 0) >= 15, `expected sam Safe nonce >= 15, got ${sam.chain480_tx_count}`);
  assert.equal(sam.multichain_scan.networks[0].contract_subtype, "safe_proxy_aa");

  const vitalik = await inspectWalletBehavior("vitalik.eth");
  assert.equal(vitalik.world_handle, "@vitalik.eth");
  assert.equal(vitalik.trust_score.score_100, 64);
  assert.equal(vitalik.trust_score.classification, "risky_caution");
  assert.equal(vitalik.caution_indicators.some((c) => c.id === "public_sink_low_poh_usage"), true);
  assert.equal(vitalik.caution_indicators.some((c) => c.id === "eip7702_delegation_caution"), false);

  const byName = await inspectWalletBehavior("d3b0m3n");
  assert.equal(byName.address, "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8");
  assert.equal(byName.world_username, "d3b0m3n");
  assert.equal(byName.posture, "founder_excluded");

  console.log(`WALLET BEHAVIOR SMOKE GREEN (live B${live.preview_band === "B2" ? "2" : "1"} · @samaltman=${sam.trust_score.score_100}/100 · vitalik=${vitalik.trust_score.score_100}/100)`);
} else {

  // Standing wire assertions (ACEO-1112-A2)
  resetQuotaForTests();
  const cleanAddr = "0x1111111111111111111111111111111111111111";
  const mockFetchClean = async (url) => {
    if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
    if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x1" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
    ]);
  };
  const cleanResult = await inspectWalletBehavior(cleanAddr, { fetch: mockFetchClean });
  if (cleanResult.quarantined !== false) throw new Error("clean quarantined should be false");
  if (cleanResult.trust_score.quarantined !== false) throw new Error("clean trust_score.quarantined should be false");
  if (cleanResult.effective_cap_usdc !== 25) throw new Error(`clean effective_cap_usdc expected 25, got ${cleanResult.effective_cap_usdc}`);
  if (cleanResult.band.id !== "B1") throw new Error(`clean band.id expected B1, got ${cleanResult.band.id}`);
  if (cleanResult.band.poh_band !== "B1") throw new Error(`clean band.poh_band expected B1, got ${cleanResult.band.poh_band}`);
  if (cleanResult.band.effective_cap_usdc !== 25) throw new Error(`clean band.effective_cap_usdc expected 25, got ${cleanResult.band.effective_cap_usdc}`);

  const quarantinedAddr = "0x098b716b8aaf21512996dc57eb0615e2383e2f96";
  const mockFetchQuarantined = async (url) => {
    if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
    if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
    return jsonResp([
      { jsonrpc: "2.0", id: 1, result: "0x1" },
      { jsonrpc: "2.0", id: 2, result: "0x" },
    ]);
  };
  const quarResult = await inspectWalletBehavior(quarantinedAddr, { fetch: mockFetchQuarantined });
  if (quarResult.quarantined !== true) throw new Error("quarantined quarantined should be true");
  if (quarResult.trust_score.quarantined !== true) throw new Error("quarantined trust_score.quarantined should be true");
  if (quarResult.effective_cap_usdc !== 0) throw new Error(`quarantined effective_cap_usdc expected 0, got ${quarResult.effective_cap_usdc}`);
  if (quarResult.band.display_tier !== "quarantined") throw new Error(`quarantined band.display_tier expected quarantined, got ${quarResult.band.display_tier}`);
  if (quarResult.band.effective_cap_usdc !== 0) throw new Error(`quarantined band.effective_cap_usdc expected 0, got ${quarResult.band.effective_cap_usdc}`);

  // 0-of-6 RPC outage test
  const outageAddr = "0x2222222222222222222222222222222222222222";
  const mockFetchOutage = async (url) => {
    if (String(url).includes("usernames.worldcoin.org")) return jsonResp([]);
    if (String(url).includes("bills-for")) return jsonResp({ bills: [] });
    throw new Error("RPC unavailable");
  };
  const outageResult = await inspectWalletBehavior(outageAddr, {
    fetch: mockFetchOutage,
    x402Lease: {
      chainId: 8453,
      asset: "USDC",
      sponsorCommitment: "0x" + "a".repeat(64),
      taskNonce: "0x" + "b".repeat(64),
      delegationDepth: 1,
      ttlSeconds: 120,
      leaseSliceUsdcMicros: "1000000",
      agentCardHash: "0x" + "c".repeat(64),
      mandateNonce: 0,
    },
  });
  if (outageResult.degraded !== true) throw new Error(`outage degraded expected true, got ${outageResult.degraded}`);
  if (outageResult.effective_cap_usdc !== 0) throw new Error(`outage effective_cap_usdc expected 0, got ${outageResult.effective_cap_usdc}`);
  if (outageResult.x402_lease_attestation?.code !== "ERR_ALL_CHAIN_RPCS_UNAVAILABLE") throw new Error(`outage x402_lease_attestation.code expected ERR_ALL_CHAIN_RPCS_UNAVAILABLE, got ${outageResult.x402_lease_attestation?.code}`);

  console.log("WALLET BEHAVIOR SMOKE GREEN (offline unit suite + 6-chain classification/risk/zero-leak green)");
}
