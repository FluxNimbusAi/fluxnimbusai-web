/**
 * HBS_Pass3.12b verification smoke for fluxnimbusai-web:
 *  7-step trust-guard verify() via POST /api/verify-receipt:
 *      * missing attestation returns HTTP 401 with recoverable=true
 *      * forged QUARANTINED (bad sig and untrusted outsider sig) rejects 403 fail-closed
 *      * valid 300s ACTIVE lease returns 200; replayed nonce rejects 409 fail-closed
 *      * 301s Sponsor Lease Delegation TTL and expired 301s clock reject 403 fail-closed
 *      * issuer-signed QUARANTINED rejects 403 ATTESTATION_QUARANTINED
 *  GET /api/badge founder (50.0, founder_neutral, B1) and quarantine (0.0, true)
 *  well-known/agent-card.json v1.1.0 exposes all 8 MCP tools including tandabill_code_is_code_facts
 *  index.html has #070A10 body bg and zero off-pillar hex accents
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Wallet } from "ethers";
import verifyReceiptHandler from "../api/verify-receipt.js";
import badgeHandler from "../api/badge.js";
import walletBehaviorHandler from "../api/wallet-behavior.js";
import {
  ATTESTATION_TYPES,
  CHAIN_ID_WORLD,
  CODE,
  DECISION,
  DEFAULT_VERIFYING_CONTRACT,
  FOUNDER_EXCLUDED_ADDRESS,
  QUARANTINED_TEST_ADDRESS,
  STATUS,
  domainFor,
} from "../lib/trust_guard.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function makeRes() {
  const headers = new Map();
  let statusCode = 200;
  let body = null;
  const res = {
    setHeader: function setHeader(k, v) {
      headers.set(String(k).toLowerCase(), String(v));
    },
    getHeader: function getHeader(k) {
      return headers.get(String(k).toLowerCase());
    },
    status: function status(code) {
      statusCode = code;
      return res;
    },
    json: function json(payload) {
      body = payload;
      return res;
    },
    send: function send(payload) {
      body = payload;
      return res;
    },
    end: function end() {
      return res;
    },
    get statusCode() {
      return statusCode;
    },
    get body() {
      return body;
    },
    headers: headers,
  };
  return res;
}

const NOW = 1797750000;
const issuer = new Wallet("0x1111111111111111111111111111111111111111111111111111111111111111");
const outsider = new Wallet("0x2222222222222222222222222222222222222222222222222222222222222222");
const subject = new Wallet("0x3333333333333333333333333333333333333333333333333333333333333333");
const domain = domainFor({ chainId: CHAIN_ID_WORLD, verifyingContract: DEFAULT_VERIFYING_CONTRACT });

function baseAtt(overrides) {
  return Object.assign(
    {
      subject: subject.address,
      issuer: issuer.address,
      capacity: "250000000",
      leaseStart: NOW,
      leaseExpiry: NOW + 300,
      chainId: CHAIN_ID_WORLD,
      nonce: "0x" + "ab".repeat(32),
      status: STATUS.ACTIVE,
    },
    overrides || {},
  );
}

async function runTests() {
  const seenNonces = new Map();
  const deps = {
    issuers: [issuer.address],
    verifyingContract: DEFAULT_VERIFYING_CONTRACT,
    chainId: CHAIN_ID_WORLD,
    nowSec: NOW + 10,
    seenNonces: seenNonces,
  };

  // 1. Missing attestation returns HTTP 401 with recoverable=true
  {
    const res = makeRes();
    await verifyReceiptHandler({ method: "POST", headers: {}, body: {} }, res, deps);
    assert.equal(res.statusCode, 401, "missing attestation must return 401");
    assert.equal(res.body.recoverable, true, "missing attestation must be recoverable=true");
    assert.equal(res.body.decision, DECISION.AUTH_REQUIRED);
    assert.equal(res.body.task_state, "auth-required");
    assert.ok(String(res.getHeader("www-authenticate")).includes("auth-required"));
  }

  // 2a. Forged QUARANTINED payload (bad sig) rejects fail-closed before reading status
  {
    const att = baseAtt({ status: STATUS.QUARANTINED, nonce: "0x" + "01".repeat(32) });
    const res = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: "0x" + "00".repeat(65) } },
      res,
      deps,
    );
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.valid, false);
    assert.equal(res.body.recoverable, false);
    assert.equal(res.body.code, CODE.SIGNATURE_INVALID, "must verify sig before status");
  }

  // 2b. Forged QUARANTINED payload (untrusted outsider sig) rejects fail-closed
  {
    const att = baseAtt({ status: STATUS.QUARANTINED, nonce: "0x" + "02".repeat(32) });
    const forgedSig = await outsider.signTypedData(domain, ATTESTATION_TYPES, att);
    const res = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: forgedSig } },
      res,
      deps,
    );
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.recoverable, false);
    assert.equal(res.body.code, CODE.ISSUER_NOT_TRUSTED, "must check allowlist before status");
  }

  // 3. Valid 300s ACTIVE lease passes 200; replay of same nonce fails 409
  {
    const att = baseAtt({ nonce: "0x" + "03".repeat(32) });
    const sig = await issuer.signTypedData(domain, ATTESTATION_TYPES, att);
    const res1 = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: sig, caller: subject.address } },
      res1,
      deps,
    );
    assert.equal(res1.statusCode, 200);
    assert.equal(res1.body.valid, true);
    assert.equal(res1.body.approved, true);
    assert.equal(res1.body.nonceConsumed, true);

    const res2 = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: sig, caller: subject.address } },
      res2,
      deps,
    );
    assert.equal(res2.statusCode, 409, "replayed nonce must reject 409");
    assert.equal(res2.body.valid, false);
    assert.equal(res2.body.recoverable, false);
    assert.equal(res2.body.code, CODE.NONCE_REPLAYED);
  }

  // 4a. 301s Sponsor Lease Delegation TTL rejects fail-closed
  {
    const att = baseAtt({ leaseStart: NOW, leaseExpiry: NOW + 301, nonce: "0x" + "04".repeat(32) });
    const sig = await issuer.signTypedData(domain, ATTESTATION_TYPES, att);
    const res = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: sig } },
      res,
      deps,
    );
    assert.equal(res.statusCode, 403, "301s lease TTL must reject fail-closed");
    assert.equal(res.body.valid, false);
    assert.equal(res.body.recoverable, false);
    assert.equal(res.body.code, CODE.LEASE_TTL_EXCEEDED);
  }

  // 4b. 301s expired Sponsor Lease Delegation envelope rejects fail-closed
  {
    const att = baseAtt({ leaseStart: NOW, leaseExpiry: NOW + 300, nonce: "0x" + "05".repeat(32) });
    const sig = await issuer.signTypedData(domain, ATTESTATION_TYPES, att);
    const res = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: sig } },
      res,
      Object.assign({}, deps, { nowSec: NOW + 301 }),
    );
    assert.equal(res.statusCode, 403, "expired 301s lease must reject fail-closed");
    assert.equal(res.body.valid, false);
    assert.equal(res.body.recoverable, false);
    assert.equal(res.body.code, CODE.LEASE_EXPIRED);
  }

  // 5. Authentic issuer-signed QUARANTINED rejects 403 ATTESTATION_QUARANTINED
  {
    const att = baseAtt({ status: STATUS.QUARANTINED, nonce: "0x" + "06".repeat(32) });
    const sig = await issuer.signTypedData(domain, ATTESTATION_TYPES, att);
    const res = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: att, signature: sig } },
      res,
      deps,
    );
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.code, CODE.ATTESTATION_QUARANTINED);
    assert.equal(res.body.quarantined, true);
    assert.equal(res.body.recoverable, false);
  }

  // 6. GET /api/badge founder and quarantined headers
  {
    const rF = makeRes();
    await badgeHandler({ method: "GET", url: "/api/badge/" + FOUNDER_EXCLUDED_ADDRESS }, rF, { offline: true });
    assert.equal(rF.statusCode, 200);
    assert.equal(rF.getHeader("x-tandahbs-verified-floor"), "50.0");
    assert.equal(rF.getHeader("x-tandahbs-floor-basis"), "founder_neutral");
    assert.equal(rF.getHeader("x-tandahbs-band"), "B1");
    assert.equal(rF.getHeader("x-tandahbs-role"), "GENESIS_IDEATOR_OG");
    assert.equal(rF.getHeader("x-tandahbs-quarantined"), "false");
    assert.equal(rF.getHeader("x-tandahbs-degraded"), "false");
    assert.ok(String(rF.body).includes('fill="#171E2C"'));
    assert.ok(!/stroke=/i.test(String(rF.body)));

    const rQ = makeRes();
    await badgeHandler({ method: "GET", url: "/api/badge/" + QUARANTINED_TEST_ADDRESS }, rQ, { offline: true });
    assert.equal(rQ.statusCode, 200);
    assert.equal(rQ.getHeader("x-tandahbs-verified-floor"), "0.0");
    assert.equal(rQ.getHeader("x-tandahbs-quarantined"), "true");
    assert.equal(rQ.getHeader("x-tandahbs-degraded"), "false");
  }

  // 7. agent-card.json and agent.json v1.1.0 list all 8 MCP tools
  const expectedTools = [
    "tandahbs_check_wallet",
    "tandahbs_compare_wallets",
    "tandabill_prepare_escrow_split",
    "tandabill_code_is_code_facts",
    "tandabill_cyoa_quest_invite",
    "tandahbs_plan_standing_and_river_utility",
    "tandahbs_evaluate_circle_readiness",
    "tandahbs_verify_trust_attestation",
  ];
  for (const rel of ["well-known/agent-card.json", "well-known/agent.json"]) {
    const doc = JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
    assert.equal(doc.version, "1.1.0", rel + " version must be 1.1.0");
    const ids = (doc.skills || []).map(function pickId(s) {
      return s.id;
    });
    for (const tool of expectedTools) {
      assert.ok(ids.includes(tool), rel + " missing skill " + tool);
    }
    assert.ok(doc.endpoints.badge_api, rel + " missing badge_api");
    assert.ok(doc.endpoints.verify_receipt_api, rel + " missing verify_receipt_api");
  }

  // 8. Palette sanity on index.html
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.ok(html.includes("--ob-canvas: #070A10;"), "index.html canvas must be #070A10");
  assert.ok(!/#070B14|#090B10|#F43F5E|#10B981|#FDA4AF|#A7F3D0/i.test(html), "index.html contains off-pillar hex");
  assert.ok(html.includes("#mcp-console, #mcp-console *"), "index.html missing #mcp-console borderless rule");

  // 9. /api/wallet-behavior emits numeric X-TandaHBS-Verified-Floor on 200, 400, and 405 branches
  {
    const rFounder = makeRes();
    await walletBehaviorHandler(
      { method: "GET", url: "/api/wallet-behavior?address=" + FOUNDER_EXCLUDED_ADDRESS, headers: {} },
      rFounder,
      {
        useCache: false,
        fetch: async function mockFetch() {
          return { ok: true, status: 200, json: async function j() { return { result: "0x0" }; } };
        },
      },
    );
    assert.equal(rFounder.statusCode, 200);
    assert.equal(rFounder.getHeader("x-tandahbs-verified-floor"), "50.0");
    assert.equal(rFounder.getHeader("x-tandahbs-role"), "GENESIS_IDEATOR_OG");
    assert.equal(rFounder.getHeader("x-tandahbs-band"), "B1");
    assert.ok(String(rFounder.getHeader("x-tandahbs-floor-digest") || "").includes("="));

    const rInvalid = makeRes();
    await walletBehaviorHandler(
      { method: "GET", url: "/api/wallet-behavior?address=0xYourWallet", headers: {} },
      rInvalid,
      { useCache: false },
    );
    assert.ok(rInvalid.statusCode === 400 || rInvalid.statusCode === 404, "placeholder wallet must reject 400 or 404, got " + rInvalid.statusCode);
    assert.equal(rInvalid.getHeader("x-tandahbs-verified-floor"), "0.0");
    assert.equal(rInvalid.getHeader("x-tandahbs-floor-basis"), "unavailable");
    assert.ok(String(rInvalid.getHeader("access-control-expose-headers") || "").includes("X-TandaHBS-Verified-Floor"));

    const rMethod = makeRes();
    await walletBehaviorHandler({ method: "POST", url: "/api/wallet-behavior", headers: {} }, rMethod, {});
    assert.equal(rMethod.statusCode, 405);
    assert.equal(rMethod.getHeader("x-tandahbs-verified-floor"), "0.0");
  }

  console.log("VERIFY_RECEIPT_AND_HEX_SMOKE PASS (all 9 checks green)");
}

runTests().catch(function onErr(err) {
  console.error("VERIFY_RECEIPT_AND_HEX_SMOKE FAIL:", err);
  process.exit(1);
});
