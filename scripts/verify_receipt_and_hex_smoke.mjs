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
import hbsStandingHandler from "../api/hbs-standing.js";
import {
  ATTESTATION_TYPES,
  CANONICAL_ATTESTATION_TYPES,
  CHAIN_ID_WORLD,
  CODE,
  DECISION,
  DEFAULT_ACTIVE_ISSUERS,
  DEFAULT_VERIFYING_CONTRACT,
  FLUX_STANDBY_ISSUER_ADDRESS,
  FOUNDER_EXCLUDED_ADDRESS,
  FOUNDER_WALLET,
  IDEATOR_OG_WLD_BPS,
  MASTER_WALLET,
  NIMBUS_PRIMARY_ISSUER_ADDRESS,
  NODE_QUORUM_WLD_BPS,
  QUARANTINED_TEST_ADDRESS,
  RAIL_B_WLD_TIERS_WEI,
  SOVEREIGN_TRINITY_ADDRESSES,
  STATUS,
  VALORCORP_01_WALLET,
  WORLD_CHAIN_WLD,
  computeActuarialMargin,
  computeAudienceTaskNonce,
  computeConcaveAvSbcc,
  computeDecayedCanaryYoudenJ,
  computeRailBWldSplit,
  computeSlidingStraddleLambda,
  createCanonicalTrustGuard,
  createRailBWldReceiptVerifier,
  domainFor,
  evaluateErc8183Triad,
  ingestEpochSmtNInfo,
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

  // 7. agent-card.json and agent.json v1.1.0 list all 9 MCP tools
  const expectedTools = [
    "tandahbs_check_wallet",
    "tandahbs_compare_wallets",
    "tandabill_prepare_escrow_split",
    "tandabill_code_is_code_facts",
    "tandabill_cyoa_quest_invite",
    "tandahbs_plan_standing_and_river_utility",
    "tandahbs_evaluate_circle_readiness",
    "tandahbs_verify_trust_attestation",
    "evaluate_erc8183_triad",
  ];
  for (const rel of ["well-known/agent-card.json", "well-known/agent.json"]) {
    const doc = JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
    assert.equal(doc.version, "1.1.0", rel + " version must be 1.1.0");
    assert.equal(doc.standingEndpoint, "https://app.tandabill.world/api/hbs-standing", rel + " missing standingEndpoint");
    const ids = (doc.skills || []).map(function pickId(s) {
      return s.id;
    });
    for (const tool of expectedTools) {
      assert.ok(ids.includes(tool), rel + " missing skill " + tool);
    }
    assert.ok(doc.endpoints.badge_api, rel + " missing badge_api");
    assert.ok(doc.endpoints.verify_receipt_api, rel + " missing verify_receipt_api");
    assert.ok(doc.endpoints.hbs_standing, rel + " missing hbs_standing");
    assert.ok(doc.endpoints.issuer_keys, rel + " missing issuer_keys");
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

  // 10. A2A_Pass1.12: X-TandaHBS-Veto-Code, /api/hbs-standing proxy, issuer-keys, ERC-8183 triad, Town Square
  {
    const r401 = makeRes();
    await verifyReceiptHandler({ method: "POST", headers: {}, body: {} }, r401, deps);
    assert.equal(r401.statusCode, 401);
    assert.equal(r401.getHeader("x-tandahbs-veto-code"), "ERR_MISSING_ATTESTATION");

    const qAtt = baseAtt({ status: STATUS.QUARANTINED, nonce: "0x" + "09".repeat(32) });
    const qSig = await issuer.signTypedData(domain, ATTESTATION_TYPES, qAtt);
    const r403 = makeRes();
    await verifyReceiptHandler({ method: "POST", headers: {}, body: { attestation: qAtt, signature: qSig } }, r403, deps);
    assert.equal(r403.statusCode, 403);
    assert.match(String(r403.getHeader("x-tandahbs-veto-code") || ""), /^[A-Z0-9_]+$/);

    const rProxy = makeRes();
    await hbsStandingHandler(
      { method: "GET", url: "/api/hbs-standing?wallet=" + FOUNDER_EXCLUDED_ADDRESS, headers: {} },
      rProxy,
      { offline: true },
    );
    assert.equal(rProxy.statusCode, 200);
    assert.equal(rProxy.getHeader("x-tandahbs-verified-floor"), "50.0");

    const rProxyFwd = makeRes();
    let capturedUrl = "";
    await hbsStandingHandler(
      { method: "GET", url: "/api/hbs-standing?wallet=vitalik.eth", headers: {} },
      rProxyFwd,
      {
        fetch: async function mockFetch(u) {
          capturedUrl = String(u);
          return new Response(JSON.stringify({ address: "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", trustScore100: 64 }), {
            status: 200,
            headers: {
              "content-type": "application/json",
              "x-tandahbs-verified-floor": "59.7",
              "x-tandahbs-degraded": "false",
              "x-tandahbs-quarantined": "false",
            },
          });
        },
      },
    );
    assert.equal(capturedUrl, "https://app.tandabill.world/api/hbs-standing?wallet=vitalik.eth");
    assert.equal(rProxyFwd.getHeader("x-tandahbs-verified-floor"), "59.7");

    const keysDoc = JSON.parse(fs.readFileSync(path.join(ROOT, "well-known/tandahbs-issuer-keys.json"), "utf8"));
    assert.equal(keysDoc.activeIssuer, NIMBUS_PRIMARY_ISSUER_ADDRESS);
    assert.equal(keysDoc.standbyIssuer, FLUX_STANDBY_ISSUER_ADDRESS);
    assert.equal(keysDoc.issuers[NIMBUS_PRIMARY_ISSUER_ADDRESS], "ACTIVE");
    assert.equal(keysDoc.issuers[FLUX_STANDBY_ISSUER_ADDRESS], "STANDBY");

    const vcfg = JSON.parse(fs.readFileSync(path.join(ROOT, "vercel.json"), "utf8"));
    const rw = new Set((vcfg.rewrites || []).map(function rs(r) { return r.source; }));
    assert.ok(rw.has("/.well-known/tandahbs-issuer-keys.json"));
    assert.ok(rw.has("/tandahbs-poc-v1.json"));

    const expectedNonce = computeAudienceTaskNonce("https://fluxnimbusai.com", "0xraw");
    const triadOk = evaluateErc8183Triad({
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "0x" + "1".repeat(64), clusterId: "c1", verifiedFloorBp: 5000, sliceMicros: 2000000 },
      provider: { wallet: FLUX_STANDBY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "2".repeat(64), clusterId: "c2", verifiedFloorBp: 5000, sliceMicros: 2500000 },
      evaluator: { wallet: NIMBUS_PRIMARY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "3".repeat(64), clusterId: "c3", verifiedFloorBp: 6000 },
      job_micros: 1000000,
      audience_origin: "https://fluxnimbusai.com",
      raw_nonce: "0xraw",
      presented_task_nonce: expectedNonce,
    });
    assert.equal(triadOk.approved, true);
    assert.equal(triadOk.distinct_counts.clusters, 3);
    assert.ok(triadOk.actuarial_margin.bilateral_margin_micros > 0);

    const triadSharedCluster = evaluateErc8183Triad({
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "0x" + "1".repeat(64), clusterId: "c1" },
      provider: { wallet: FLUX_STANDBY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "2".repeat(64), clusterId: "c1" },
      evaluator: { wallet: NIMBUS_PRIMARY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "3".repeat(64), clusterId: "c3", verifiedFloorBp: 6500 },
      job_micros: 1000000,
      audience_origin: "https://fluxnimbusai.com",
      raw_nonce: "0xraw",
      presented_task_nonce: expectedNonce,
    });
    assert.equal(triadSharedCluster.approved, false);

    const triadLowEval = evaluateErc8183Triad({
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "0x" + "1".repeat(64), clusterId: "c1" },
      provider: { wallet: FLUX_STANDBY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "2".repeat(64), clusterId: "c2" },
      evaluator: { wallet: NIMBUS_PRIMARY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "3".repeat(64), clusterId: "c3", verifiedFloorBp: 5999 },
      job_micros: 1000000,
      audience_origin: "https://fluxnimbusai.com",
      raw_nonce: "0xraw",
      presented_task_nonce: expectedNonce,
    });
    assert.equal(triadLowEval.approved, false);

    const triadBadAudience = evaluateErc8183Triad({
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "0x" + "1".repeat(64), clusterId: "c1" },
      provider: { wallet: FLUX_STANDBY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "2".repeat(64), clusterId: "c2" },
      evaluator: { wallet: NIMBUS_PRIMARY_ISSUER_ADDRESS, sponsorCommitment: "0x" + "3".repeat(64), clusterId: "c3", verifiedFloorBp: 6000 },
      job_micros: 1000000,
      audience_origin: "https://other.example",
      raw_nonce: "0xraw",
      presented_task_nonce: expectedNonce,
    });
    assert.equal(triadBadAudience.approved, false);
    assert.equal(triadBadAudience.veto_code, "ERR_AUDIENCE_MISMATCH");

    assert.ok(html.includes('id="a2a-town-square"'), "index.html missing #a2a-town-square");
    assert.ok(html.includes('id="erc8183-triad-snippet"'), "index.html missing #erc8183-triad-snippet");
    assert.ok(html.includes("Working-CIC Guru v6"), "index.html missing Working-CIC Guru v6");
    assert.ok(html.includes("Live v5.2 (6 Chains)"), "index.html missing Live v5.2 (6 Chains)");
    assert.ok(html.includes("0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8"), "index.html missing @d3b0m3n patronage address");
  }

  // 11. KTP_P0_WIRE_AND_G9_PARITY.12: RFC-6454 0x taskNonce, gross jobMicros margin, canonical 10-field V2, Rail B WLD 9500/500
  {
    const n1 = computeAudienceTaskNonce("HTTPS://FluxNimbusAi.com/mcp/", "nonce-1");
    const n2 = computeAudienceTaskNonce("https://fluxnimbusai.com", "nonce-1");
    assert.ok(/^0x[0-9a-f]{64}$/.test(n1), "taskNonce must be 0x-prefixed lowercase bytes32");
    assert.equal(n1, n2, "RFC-6454 normalization must strip scheme casing, paths, and trailing slashes");

    const coldMargin = computeActuarialMargin(1200, 1_000_000, 1_000_000);
    assert.equal(coldMargin, 1_000_000, "cold 1200 bp must lock 100% of gross jobMicros");

    const activeTestIssuer = Wallet.createRandom();
    const standbyTestWallet = Wallet.createRandom();
    const subjectWallet = Wallet.createRandom();
    const canonDomain = domainFor({ chainId: CHAIN_ID_WORLD, verifyingContract: DEFAULT_VERIFYING_CONTRACT });
    const makeCanonAtt = (walletAddr) => ({
      wallet: walletAddr,
      sponsorCommitment: "0x" + "11".repeat(32),
      agentCardHash: "0x" + "22".repeat(32),
      delegationDepth: 1,
      taskNonce: n1,
      verifiedFloorBp: 6000,
      leaseSliceUsdcMicros: 500_000,
      iat: 1_700_000_000,
      exp: 1_700_000_300,
      policyHash: "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992",
    });

    assert.deepEqual(Array.from(DEFAULT_ACTIVE_ISSUERS), [NIMBUS_PRIMARY_ISSUER_ADDRESS]);
    const canonGuard = createCanonicalTrustGuard({
      chainId: CHAIN_ID_WORLD,
      verifyingContract: DEFAULT_VERIFYING_CONTRACT,
      activeIssuers: [activeTestIssuer.address],
    });
    const okAtt = makeCanonAtt(subjectWallet.address);
    const okSig = await activeTestIssuer.signTypedData(canonDomain, CANONICAL_ATTESTATION_TYPES, okAtt);
    assert.equal(canonGuard.verify(okAtt, okSig, 250_000).decision, DECISION.ALLOW);

    const standbySig = await standbyTestWallet.signTypedData(canonDomain, CANONICAL_ATTESTATION_TYPES, okAtt);
    assert.equal(canonGuard.verify(okAtt, standbySig, 250_000).code, CODE.ISSUER_NOT_TRUSTED);

    const selfSig = await subjectWallet.signTypedData(canonDomain, CANONICAL_ATTESTATION_TYPES, okAtt);
    assert.equal(canonGuard.verify(okAtt, selfSig, 250_000).code, CODE.ERR_SELF_SIGNED);

    assert.equal(canonGuard.verify(makeCanonAtt(FOUNDER_WALLET), okSig, 250_000).code, CODE.ERR_FOUNDER_WALLET);
    assert.equal(canonGuard.verify(makeCanonAtt(MASTER_WALLET), okSig, 250_000).code, CODE.ERR_MASTER_WALLET);
    assert.equal(canonGuard.verify(makeCanonAtt(VALORCORP_01_WALLET), okSig, 250_000).code, CODE.ERR_FORBIDDEN_SIGNER);

    canonGuard.tombstoneIssuer(activeTestIssuer.address);
    assert.equal(canonGuard.verify(okAtt, okSig, 250_000).code, CODE.ERR_GENESIS_KEY_TOMBSTONED);

    assert.equal(IDEATOR_OG_WLD_BPS, 500);
    assert.equal(NODE_QUORUM_WLD_BPS, 9500);
    const split = computeRailBWldSplit(RAIL_B_WLD_TIERS_WEI.SUB_LEASE);
    assert.equal(split.ogIdeatorWldWei + split.nodeQuorumWldWei, RAIL_B_WLD_TIERS_WEI.SUB_LEASE);
    assert.equal(split.ogIdeatorWldWei, 100_000_000_000_000n);
    const wldVerifier = createRailBWldReceiptVerifier();
    const paidReceipt = {
      chainId: CHAIN_ID_WORLD,
      token: WORLD_CHAIN_WLD,
      splitNonce: 101n,
      taskNonce: n1,
      grossWldWei: RAIL_B_WLD_TIERS_WEI.SUB_LEASE,
      ogIdeatorWldWei: split.ogIdeatorWldWei,
      nodeQuorumWldWei: split.nodeQuorumWldWei,
      ogBeneficiarySnapshot: FOUNDER_WALLET,
    };
    const rOk = wldVerifier.verifyBurst({
      callIndexInHour: 61,
      audienceOrigin: "https://fluxnimbusai.com",
      rawNonce: "nonce-1",
      tierKind: "SUB_LEASE",
      receipt: paidReceipt,
    });
    assert.equal(rOk.decision, DECISION.ALLOW);
    const rReplay = wldVerifier.verifyBurst({
      callIndexInHour: 62,
      audienceOrigin: "https://fluxnimbusai.com",
      rawNonce: "nonce-1",
      tierKind: "SUB_LEASE",
      receipt: paidReceipt,
    });
    assert.equal(rReplay.code, CODE.ERR_X402_COVENANT_BYPASS);
  }

  // 12. Wave CEO-1: Wave-2 actuarial helper parity (exact match with tanda@a67efc2)
  {
    assert.equal(SOVEREIGN_TRINITY_ADDRESSES.length, 3);
    const skilled = computeDecayedCanaryYoudenJ([{ tp: 36, fn: 4, tn: 38, fp: 2 }]);
    assert.equal(skilled.verdict, "ALLOW");
    assert.ok(skilled.jHat >= 0.35);
    const rogue = computeDecayedCanaryYoudenJ([{ tp: 40, fn: 0, tn: 0, fp: 40 }]);
    assert.equal(rogue.verdict, "REVOKED");
    assert.equal(rogue.jHat, -0.01161);
    assert.equal(computeDecayedCanaryYoudenJ([{ tp: 40, fn: 0, tn: 0, fp: 40 }], { psiFp: 1.0 }).jHat, 0);
    const straddle = computeSlidingStraddleLambda(100, 110, 130);
    assert.equal(straddle.vEffUsd, 160);
    assert.ok(straddle.pExtrap > 0);
    const honest = computeConcaveAvSbcc(47.4275, 1440);
    assert.equal(honest.linearCapUsd, 1288.47);
    const dust = computeConcaveAvSbcc(13.0811, 5);
    assert.equal(dust.linearCapUsd, 26.21);
    for (const addr of SOVEREIGN_TRINITY_ADDRESSES) {
      const excl = ingestEpochSmtNInfo({ smt: { depth: 256 }, stewards: [] }, addr);
      assert.deepEqual(excl, { ok: true, n_info: 0, excluded: true });
    }
    assert.equal(ingestEpochSmtNInfo({ smt: { depth: 256 }, stewards: [] }, "bad").ok, false);
  }

  console.log("VERIFY_RECEIPT_AND_HEX_SMOKE PASS (all 12 checks green)");
}

runTests().catch(function onErr(err) {
  console.error("VERIFY_RECEIPT_AND_HEX_SMOKE FAIL:", err);
  process.exit(1);
});
