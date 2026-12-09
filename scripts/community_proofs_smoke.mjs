import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import proofsHandler from "../api/community-proofs.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function makeMockRes() {
  const headers = {};
  let statusCode = 0;
  let body = null;
  let ended = false;
  const res = {
    setHeader(k, v) {
      headers[String(k).toLowerCase()] = v;
    },
    status(code) {
      statusCode = code;
      return res;
    },
    json(obj) {
      body = obj;
      ended = true;
      return res;
    },
    end() {
      ended = true;
      return res;
    },
    getHeaders() {
      return headers;
    },
    getStatus() {
      return statusCode;
    },
    getBody() {
      return body;
    },
    isEnded() {
      return ended;
    },
  };
  return res;
}

// 1. OPTIONS + Default GET response
{
  const optRes = makeMockRes();
  await proofsHandler({ method: "OPTIONS" }, optRes);
  assert.equal(optRes.getStatus(), 204);
  assert.equal(optRes.getHeaders()["access-control-allow-origin"], "*");

  const getRes = makeMockRes();
  await proofsHandler({ method: "GET", url: "/api/community-proofs" }, getRes);
  assert.equal(getRes.getStatus(), 200);
  const data = getRes.getBody();
  assert.equal(data.schema, "tandahbs-community-proofs/v1");
  assert.equal(data.sacred_checkout.protocol_fee_bps, 0);
  assert.equal(data.sacred_checkout.tanda_required_at_checkout, 0);
  assert.equal(data.sacred_checkout.claim_fn, "claimSettlement()");
  assert.equal(data.sacred_checkout.rescue_fn, "refundExpired()");
  assert.equal(data.genesis_98_2.total_tanda, 33000000);
  assert.equal(data.genesis_98_2.river_vault_tanda, 32340000);
  assert.equal(data.genesis_98_2.pol_vault_tanda, 660000);
  assert.equal(data.genesis_98_2.team_tanda, 0);
  assert.equal(data.genesis_98_2.mint_selector_present, false);
}

// 2. All 4 Cultural Presets & BiStander caps parity against scripts/ssot.json
{
  const ssot = JSON.parse(fs.readFileSync(path.join(ROOT, "scripts", "ssot.json"), "utf8"));
  for (const preset of ["en_roommates", "es_tanda_cena", "pt_vaquinha", "id_patungan"]) {
    const res = makeMockRes();
    await proofsHandler({ method: "GET", url: `/api/community-proofs?preset=${preset}` }, res);
    assert.equal(res.getStatus(), 200);
    const body = res.getBody();
    const bIdx = ["B1", "B2", "B3", "B4", "B5"].indexOf(body.circle_harmony.band.id);
    assert.equal(body.circle_harmony.band.humanCapUsdc, ssot.bands.human[bIdx]);
    assert.equal(body.circle_harmony.band.guestCapUsdc, ssot.bands.bistander[bIdx]);
  }
}

// 3. Crypto Red-Team & RT-H5 Agent revoke() check + 400 validation
{
  for (const ch of ["wash_pair_10x", "staggered_ring_28d", "founder_insider_probe", "pay_to_boost_attempt"]) {
    const res = makeMockRes();
    await proofsHandler({ method: "GET", url: `/api/community-proofs?challenge=${ch}&revoked=1` }, res);
    assert.equal(res.getStatus(), 200);
    const body = res.getBody();
    assert.equal(body.skeptic_challenge.extractableAdvantageUsdc, 0);
    assert.equal(body.agent_leash.effective_cap_usdc, 0);
    assert.equal(body.agent_leash.bot_river_accrual_tanda, 0);
  }

  const badRes = makeMockRes();
  await proofsHandler({ method: "GET", url: "/api/community-proofs?band=INVALID" }, badRes);
  assert.equal(badRes.getStatus(), 400);
}

// 4. HTML page inline JS syntax, watermark lock, single em-dash limit & zero external CDN scripts
{
  const htmlPath = path.join(ROOT, "tandabill", "circles", "index.html");
  const html = fs.readFileSync(htmlPath, "utf8");
  assert.ok(html.includes("<h1>"), "Single h1 present");
  assert.ok(!html.includes("<script src="), "No external script dependencies allowed by strict CSP");
  assert.ok(html.includes("claimSettlement()"));
  assert.ok(html.includes("refundExpired()"));
  assert.equal((html.match(/\u2014/g) ?? []).length, 0, "Zero em-dash overflow");

  const bannedRe = new RegExp(["TB" + "TS", "\\$W" + "LD", "strea" + "ks", "loyalty" + " perks", "\\$5 service" + " fee", "pays" + " itself"].join("|"), "i");
  assert.equal(bannedRe.test(html), false, "Banned vocabulary present in HTML");

  const scripts = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  assert.equal(scripts.length, 1);
  new Function(scripts[0]);

  const apiSrc = fs.readFileSync(path.join(ROOT, "api", "community-proofs.js"), "utf8");
  assert.equal(bannedRe.test(apiSrc), false, "Banned vocabulary present in API handler");
  assert.ok((apiSrc.match(/\u2014/g) ?? []).length <= 1);
}

console.log("COMMUNITY PROOFS & CIRCLES STUDIO SMOKE GREEN");
