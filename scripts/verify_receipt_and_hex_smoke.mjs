/**
 * HBS_Pass3.12b verification smoke for fluxnimbusai-web:
 *  7-step trust-guard verify() via POST /api/verify-receipt:
 *      * missing attestation returns HTTP 401 with recoverable=true
 *      * forged QUARANTINED (bad sig and untrusted outsider sig) rejects 403 fail-closed
 *      * valid 300s ACTIVE lease returns 200; replayed nonce rejects 409 fail-closed
 *      * 301s Sponsor Lease Delegation TTL and expired 301s clock reject 403 fail-closed
 *      * issuer-signed QUARANTINED rejects 403 ATTESTATION_QUARANTINED
 *  GET /api/badge founder (50.0, founder_neutral, B1) and quarantine (0.0, true)
 *  well-known/agent-card.json v3.3.4 exposes all 8 MCP tools including tandabill_code_is_code_facts
 *  index.html has #070A10 body bg and zero off-pillar hex accents
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { TypedDataEncoder, Wallet } from "ethers";
import verifyReceiptHandler from "../api/verify-receipt.js";
import badgeHandler from "../api/badge.js";
import walletBehaviorHandler, { verifyAnduinNetFlowInvariants } from "../api/wallet-behavior.js";
import hbsStandingHandler from "../api/hbs-standing.js";
import { verifyTrustAttestation } from "../api/trust-circle.js";
import {
  ATTESTATION_TYPES,
  CANONICAL_ATTESTATION_TYPES,
  ERC8183_SUPPORTED_CHAIN_IDS,
  PRODUCTION_ACTIVE_ISSUERS,
  X402_V2_HEADERS,
  decodeX402V2PaymentRequired,
  encodeX402V2Header,
  CHAIN_ID_WORLD,
  CODE,
  DECISION,
  DEFAULT_ACTIVE_ISSUERS,
  EPOCH1_ATTESTER_ADDRESS,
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
  computeGramSpectrum3x3,
  computeRailBWldSplit,
  computeSlidingStraddleLambda,
  createCanonicalTrustGuard,
  createRailBWldReceiptVerifier,
  domainFor,
  evaluateErc8183Triad,
  ingestEpochSmtNInfo,
} from "../lib/trust_guard.js";
import { resetCtslpMemoryLedger } from "../lib/ctslp_ledger.js";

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

  // 7. agent-card.json and agent.json v3.3.4 list all 9 MCP tools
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
    assert.equal(doc.version, "3.3.4", rel + " version must be 3.3.4");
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
    assert.equal(keysDoc.activeIssuer, EPOCH1_ATTESTER_ADDRESS);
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
    assert.ok(html.includes("Live v5.4.1 (6 Chains)"), "index.html missing Live v5.4.1 (6 Chains)");
    assert.ok(html.includes("0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8"), "index.html missing @d3b0m3n patronage address");

    const releaseManifest = JSON.parse(fs.readFileSync(path.join(ROOT, "well-known", "tanda-release.json"), "utf8"));
    assert.equal(releaseManifest.suite_version, "3.3.4");
    assert.equal(releaseManifest.hbs_engine_version, "5.4.1");
    assert.equal(releaseManifest.mcp_tool_count, 12);
    assert.equal(releaseManifest.covenant_stage, 2);

    const getRes = makeRes();
    await verifyReceiptHandler({ method: "GET", headers: {} }, getRes, {});
    assert.equal(getRes.statusCode, 200);
    assert.equal(getRes.body.activeAttester, "0x9a59fd7274084429fa11ea5575c509a7682062b3");
    assert.ok(getRes.body.supportedEnvelopes.includes("tandahbs-eip712-attestation/v3"));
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

    assert.deepEqual(Array.from(DEFAULT_ACTIVE_ISSUERS), [NIMBUS_PRIMARY_ISSUER_ADDRESS, EPOCH1_ATTESTER_ADDRESS]);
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

  // Check 13: Wave CEO-2C (v1Hard signature verification, ERC-8183 hash, x402 V2, Anduin net-flow)
  {
    assert.ok(PRODUCTION_ACTIVE_ISSUERS.includes("0x9a59fD7274084429fA11EA5575C509a7682062B3"));
    const signer = Wallet.createRandom();
    const nowSec = Math.floor(Date.now() / 1000);
    const typedData = {
      domain: { name: "TandaHBS Trust Oracle", version: "3.0", chainId: 480 },
      primaryType: "TrustAttestation",
      message: {
        subject: "0x1111111111111111111111111111111111111111",
        chainMask: 1,
        headBlockRoot: "0x" + "a".repeat(64),
        score100: 74,
        confidenceBp: 9000,
        bandId: "B3",
        cautionBitmap: 0,
        issuedAt: nowSec - 10,
        expiresAt: nowSec + 300,
      },
    };
    const canonical = JSON.stringify(typedData, Object.keys(typedData).sort());
    const stableJson = (v) => (v === null || typeof v !== "object" ? JSON.stringify(v) : Array.isArray(v) ? `[${v.map(stableJson).join(",")}]` : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stableJson(v[k])}`).join(",")}}`);
    const digestSha256 = createHash("sha256").update(stableJson(typedData), "utf8").digest("hex");
    assert.ok(canonical.length > 0);
    const v1Types = {
      TrustAttestationV1Hard: [
        { name: "subject", type: "address" },
        { name: "chainMask", type: "uint256" },
        { name: "headBlockRoot", type: "bytes32" },
        { name: "score100", type: "uint8" },
        { name: "confidenceBp", type: "uint16" },
        { name: "bandId", type: "string" },
        { name: "cautionBitmap", type: "uint32" },
        { name: "issuedAt", type: "uint64" },
        { name: "expiresAt", type: "uint64" },
        { name: "actuationNonce", type: "bytes32" },
        { name: "worldChainHeadBlock", type: "uint64" },
        { name: "maxReorgDepthBlocks", type: "uint16" },
        { name: "attesterEpoch", type: "uint32" },
      ],
    };
    const v1Msg = {
      subject: typedData.message.subject,
      chainMask: BigInt(typedData.message.chainMask),
      headBlockRoot: typedData.message.headBlockRoot,
      score100: typedData.message.score100,
      confidenceBp: typedData.message.confidenceBp,
      bandId: typedData.message.bandId,
      cautionBitmap: typedData.message.cautionBitmap,
      issuedAt: BigInt(typedData.message.issuedAt),
      expiresAt: BigInt(typedData.message.expiresAt),
      actuationNonce: "0x" + "b".repeat(64),
      worldChainHeadBlock: 39327396n,
      maxReorgDepthBlocks: 64,
      attesterEpoch: 1,
    };
    const structHash = TypedDataEncoder.hash(typedData.domain, v1Types, v1Msg);
    const signature = await signer.signTypedData(typedData.domain, v1Types, v1Msg);
    const env = {
      schema: "tandahbs-eip712-attestation/v3",
      typed_data: typedData,
      digest_sha256: digestSha256,
      v1Hard: {
        version: "tandahbs-eip712-v1-hard",
        attester: signer.address.toLowerCase(),
        keyId: "test-key",
        attesterEpoch: 1,
        issuedAt: typedData.message.issuedAt,
        expiresAt: typedData.message.expiresAt,
        actuationNonce: v1Msg.actuationNonce,
        worldChainHeadBlock: 39327396,
        maxReorgDepthBlocks: 64,
        eip712StructHash: structHash,
        signature,
      },
    };
    const okV1 = verifyTrustAttestation(env, { nowSec, allowedAttesters: [signer.address] });
    assert.equal(okV1.valid, true);
    assert.equal(okV1.v1_hard_verified, true);
    assert.equal(okV1.recovered_attester, signer.address.toLowerCase());

    const okCrossApp = verifyTrustAttestation(env, {
      nowSec,
      hmacKey: "prod-pepper-simulation",
      allowedAttesters: [signer.address],
    });
    assert.equal(okCrossApp.valid, true);
    assert.equal(okCrossApp.seal_status, "v1hard_ecdsa_verified");

    const badSeal = verifyTrustAttestation(
      { ...env, oracle_seal: "0".repeat(64) },
      { nowSec, hmacKey: "prod-pepper-simulation", allowedAttesters: [signer.address] },
    );
    assert.equal(badSeal.valid, false);
    assert.ok(badSeal.reasons.includes("oracle_seal_mismatch"));

    const burnedEnv = structuredClone(env);
    burnedEnv.v1Hard.attester = "0x3da1fe0000000000000000000000000000003a43";
    const badBurned = verifyTrustAttestation(burnedEnv, { nowSec, allowedAttesters: [signer.address] });
    assert.equal(badBurned.valid, false);
    assert.ok(badBurned.reasons.includes("burned_attester_forbidden"));

    const triad480 = evaluateErc8183Triad({
      chain_id: 480,
      job_id: "job-c2",
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "c1", clusterId: "k1", verifiedFloorBp: 7000 },
      provider: { wallet: "0x2222222222222222222222222222222222222222", sponsorCommitment: "c2", clusterId: "k2", verifiedFloorBp: 7000 },
      evaluator: { wallet: "0x3333333333333333333333333333333333333333", sponsorCommitment: "c3", clusterId: "k3", verifiedFloorBp: 7000 },
      job_micros: 1000000,
      audience_origin: "https://fluxnimbusai.com",
      raw_nonce: "abc",
    });
    const triad8453 = evaluateErc8183Triad({
      chain_id: 8453,
      job_id: "job-c2",
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "c1", clusterId: "k1", verifiedFloorBp: 7000 },
      provider: { wallet: "0x2222222222222222222222222222222222222222", sponsorCommitment: "c2", clusterId: "k2", verifiedFloorBp: 7000 },
      evaluator: { wallet: "0x3333333333333333333333333333333333333333", sponsorCommitment: "c3", clusterId: "k3", verifiedFloorBp: 7000 },
      job_micros: 1000000,
      audience_origin: "https://fluxnimbusai.com",
      raw_nonce: "abc",
    });
    assert.deepEqual([...ERC8183_SUPPORTED_CHAIN_IDS], [480, 8453]);
    assert.match(triad480.erc8183_settlement_proof.attestation_hash, /^0x[0-9a-f]{64}$/);
    assert.notEqual(triad480.erc8183_settlement_proof.attestation_hash, triad8453.erc8183_settlement_proof.attestation_hash);

    const b64 = encodeX402V2Header({ x402Version: 2, accepts: [{ payTo: "0x1111111111111111111111111111111111111111", amount: "100000" }] });
    assert.equal(decodeX402V2PaymentRequired({ [X402_V2_HEADERS.PAYMENT_REQUIRED]: b64 }).ok, true);
    assert.equal(decodeX402V2PaymentRequired({ "X-PAYMENT": "legacy" }).code, "ERR_X402_V1_DEPRECATED");

    const wash = verifyAnduinNetFlowInvariants({
      edges: [{ from: "0xa", to: "0xb", amountUsd: 50 }, { from: "0xb", to: "0xa", amountUsd: 50 }],
      anchors: ["0xanchor"],
      sybilSplitVolumes: [500, 500],
      epochCount: 0,
      tokenBalanceUsd: 1000000,
    });
    assert.equal(wash.ok, true);
    assert.equal(wash.anchor_reachable_net_flow_usd, 0);
    assert.equal(wash.sybil_subadditive, true);
    assert.equal(wash.reset_floor_zero_epochs, true);
    assert.equal(wash.token_balance_pot_delta, 0);
  }

  // 14. Wave DM-5: ZK claim v2 intake, CTSLP 300s ledger, Viete Gram spectrum & ERC-8183 collusive ring rejection
  {
    // a) computeGramSpectrum3x3(0.3, 0.1, 0.1).lambdaMin is ~0.70 (+/- 1e-6)
    const gramSpec = computeGramSpectrum3x3(0.3, 0.1, 0.1);
    assert.ok(Math.abs(gramSpec.lambdaMin - 0.70) < 1e-6, "Viete Gram lambdaMin must be ~0.70 for r=(0.3,0.1,0.1), got " + gramSpec.lambdaMin);

    // b) evaluateErc8183Triad rejects 2% decoy cartel (3 unit vectors with pairwise dot r=0.98)
    //    returning ERR_COLLUSIVE_SPONSOR_RING and gram_lambda_min < 0.20
    const decoyVecs = [
      [1, 0, 0],
      [0.98, Math.sqrt(1 - 0.98 * 0.98), 0],
      [0.98, 0, Math.sqrt(1 - 0.98 * 0.98)],
    ];
    const triadDecoy = evaluateErc8183Triad({
      chain_id: 480,
      job_id: "job-decoy",
      client: { wallet: "0x1111111111111111111111111111111111111111", sponsorCommitment: "c1", clusterId: "k1", verifiedFloorBp: 7000 },
      provider: { wallet: "0x2222222222222222222222222222222222222222", sponsorCommitment: "c2", clusterId: "k2", verifiedFloorBp: 7000 },
      evaluator: { wallet: "0x3333333333333333333333333333333333333333", sponsorCommitment: "c3", clusterId: "k3", verifiedFloorBp: 7000 },
      job_micros: 1000000,
      audience_origin: "https://fluxnimbusai.com",
      raw_nonce: "decoy-nonce",
      sponsor_vectors: decoyVecs,
    });
    assert.equal(triadDecoy.approved, false);
    assert.ok(triadDecoy.reasons.includes("ERR_COLLUSIVE_SPONSOR_RING"), "must reject collusive sponsor ring");
    assert.ok(triadDecoy.gram_lambda_min < 0.20, "gram_lambda_min must be < 0.20 for decoy cartel, got " + triadDecoy.gram_lambda_min);

    // c) POST /api/verify-receipt blocks multi-origin 300s burst exceeding capAvMicros with HTTP 409
    resetCtslpMemoryLedger();
    const leaseAtt = {
      wallet: subject.address,
      sponsorCommitment: "0x" + "a1".repeat(32),
      agentCardHash: "0x" + "a2".repeat(32),
      delegationDepth: 1,
      taskNonce: "0x" + "a3".repeat(32),
      verifiedFloorBp: 6000,
      leaseSliceUsdcMicros: 40_000_000,
      iat: NOW,
      exp: NOW + 300,
      policyHash: "0x" + "a4".repeat(32),
    };
    const leaseSig = await issuer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, leaseAtt);
    
    // First reserve should succeed (capAvMicros derived from floorBp bands)
    const res1 = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: leaseAtt, signature: leaseSig, caller: subject.address, capAvMicros: 50_000_000 } },
      res1,
      deps,
    );
    assert.equal(res1.statusCode, 200, "first CTSLP reserve must succeed");

    // Second reserve with distinct taskNonce: 40+40=80 > 50 -> 409 (multi-origin 300s burst cap)
    const leaseAtt2 = { ...leaseAtt, taskNonce: "0x" + "a5".repeat(32) };
    const leaseSig2 = await issuer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, leaseAtt2);
    const res2 = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: leaseAtt2, signature: leaseSig2, caller: subject.address, capAvMicros: 50_000_000 } },
      res2,
      deps,
    );
    assert.equal(res2.statusCode, 409, "multi-origin 300s burst must reject 409");
    assert.equal(res2.body.code, "ERR_CTSLP_300S_BUDGET_EXHAUSTED");

    // Create audience wallets for signing release_lease requests
    const audW1 = Wallet.createRandom();
    const audW2 = Wallet.createRandom();

    // Post-release reuse: release res1's taskNonce with counterparty proof (200), then replay on revoked nonce -> 403 ERR_LEASE_ALREADY_RELEASED
    const releaseRes1Body = {
      attestation: leaseAtt,
      signature: leaseSig,
      action: "release_lease",
      wallet: subject.address,
      sponsorCommitment: "0x" + "a1".repeat(32),
      taskNonce: "0x" + "a3".repeat(32),
      audienceCaller: audW1.address,
      audienceSignature: await audW1.signMessage("TANDAHBS_RELEASE_LEASE_V1|" + "0x" + "a3".repeat(32) + "|" + subject.address.toLowerCase()),
      releaseConfirmed: true,
    };
    const resReleaseRes1 = makeRes();
    await verifyReceiptHandler({ method: "POST", headers: {}, body: releaseRes1Body }, resReleaseRes1, deps);
    assert.equal(resReleaseRes1.statusCode, 200, "release_lease for res1 taskNonce must succeed");

    // Replay a fresh-signature check on the revoked taskNonce -> 403 ERR_LEASE_ALREADY_RELEASED
    // (same wallet+commitment; caller must match so guard passes and revoked tombstone fires)
    // Simulate cold serverless isolate: seenNonces empty, KV tombstone is source of truth
    const leaseAttReplay = { ...leaseAtt };
    const leaseSigReplay = await issuer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, leaseAttReplay);
    const resReplay = makeRes();
    await verifyReceiptHandler(
      { method: "POST", headers: {}, body: { attestation: leaseAttReplay, signature: leaseSigReplay, caller: subject.address } },
      resReplay,
      { ...deps, seenNonces: new Map() },
    );
    assert.equal(resReplay.statusCode, 403, "replay on released taskNonce must reject 403");
    assert.equal(resReplay.body.code, "ERR_LEASE_ALREADY_RELEASED");

    // d) release_lease action with counterparty proof (rejects self-release 403 ERR_CALLER_MISMATCH)
    const releaseBody = {
      attestation: leaseAtt,
      signature: leaseSig,
      action: "release_lease",
      wallet: subject.address,
      sponsorCommitment: "0x" + "b1".repeat(32),
      taskNonce: "0x" + "b2".repeat(32),
      audienceCaller: audW2.address,
      audienceSignature: await audW2.signMessage("TANDAHBS_RELEASE_LEASE_V1|" + "0x" + "b2".repeat(32) + "|" + subject.address.toLowerCase()),
      releaseConfirmed: true,
    };
    const resRelease = makeRes();
    await verifyReceiptHandler({ method: "POST", headers: {}, body: releaseBody }, resRelease, deps);
    assert.equal(resRelease.statusCode, 200, "release_lease with counterparty proof must succeed");

    // Self-release (audienceCaller === wallet) must reject 403 ERR_CALLER_MISMATCH
    const selfReleaseBody = { ...releaseBody, audienceCaller: subject.address };
    const resSelf = makeRes();
    await verifyReceiptHandler({ method: "POST", headers: {}, body: selfReleaseBody }, resSelf, deps);
    assert.equal(resSelf.statusCode, 403, "self-release must reject 403");
    assert.equal(resSelf.body.code, "ERR_CALLER_MISMATCH");

    // e) api/mcp.js tandabill_submit_feedback forwards claim_commitment_version "v2" without claim_secret echo
    const { handleMcpRpc } = await import("../api/mcp.js");
    const mcpV2Res = await handleMcpRpc({
      jsonrpc: "2.0",
      id: 900,
      method: "tools/call",
      params: {
        name: "tandabill_submit_feedback",
        arguments: {
          title: "DM-5 v2 ZK claim test",
          summary: "Testing client-ZK v2 intake with claim_commitment_version=v2 and no preimage fields.",
          lane: "KZN",
          role: "Scout",
          wallet: "0x5555555555555555555555555555555555555555",
          claim_commitment_version: "v2",
          claim_commitment: "0x" + "c1".repeat(32),
          sandbox: true,
        },
      },
    });
    assert.equal(mcpV2Res.response.result.isError, false);
    assert.equal(mcpV2Res.response.result.structuredContent.claim_commitment_version, "v2");
    assert.equal(mcpV2Res.response.result.structuredContent.claim_secret, undefined, "v2 intake must NOT echo claim_secret");

    // f) rejects claim_secret on submit with CLAIM_PREIMAGE_FORBIDDEN_ON_V2_INTAKE
    const mcpPreimageRes = await handleMcpRpc({
      jsonrpc: "2.0",
      id: 901,
      method: "tools/call",
      params: {
        name: "tandabill_submit_feedback",
        arguments: {
          title: "DM-5 preimage rejection test",
          summary: "Testing that claim_secret is rejected on v2 intake with CLAIM_PREIMAGE_FORBIDDEN_ON_V2_INTAKE.",
          lane: "KZN",
          role: "Scout",
          wallet: "0x6666666666666666666666666666666666666666",
          claim_commitment_version: "v2",
          claim_secret: "0x" + "d1".repeat(32),
          sandbox: true,
        },
      },
    });
    assert.equal(mcpPreimageRes.response.result.isError, true);
    assert.equal(mcpPreimageRes.response.result.structuredContent.code, "CLAIM_PREIMAGE_FORBIDDEN_ON_V2_INTAKE");
  }

  // 15. Wave DM-6: Fail-closed production CTSLP KV default tests
  {
    const origNodeEnv = process.env.NODE_ENV;
    const origVercelEnv = process.env.VERCEL_ENV;
    const origKvUrl = process.env.KV_REST_API_URL;
    const origKvToken = process.env.KV_REST_API_TOKEN;

    try {
      // (a) NODE_ENV="production" with no KV env vars returns HTTP 409 ERR_CTSLP_LEDGER_UNAVAILABLE
      process.env.NODE_ENV = "production";
      delete process.env.VERCEL_ENV;
      delete process.env.KV_REST_API_URL;
      delete process.env.KV_REST_API_TOKEN;
      resetCtslpMemoryLedger();

      const leaseAttA = {
        wallet: subject.address,
        sponsorCommitment: "0x" + "b1".repeat(32),
        agentCardHash: "0x" + "b2".repeat(32),
        delegationDepth: 1,
        taskNonce: "0x" + "b3".repeat(32),
        verifiedFloorBp: 6000,
        leaseSliceUsdcMicros: 40_000_000,
        iat: NOW,
        exp: NOW + 300,
        policyHash: "0x" + "b4".repeat(32),
      };
      const leaseSigA = await issuer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, leaseAttA);
      const resA = makeRes();
      await verifyReceiptHandler(
        { method: "POST", headers: {}, body: { attestation: leaseAttA, signature: leaseSigA, caller: subject.address, capAvMicros: 50_000_000 } },
        resA,
        deps,
      );
      assert.equal(resA.statusCode, 409, "production with no KV must return 409");
      assert.equal(resA.body.code, "ERR_CTSLP_LEDGER_UNAVAILABLE", "must fail-closed with ERR_CTSLP_LEDGER_UNAVAILABLE");

      // (b) NODE_ENV="production" with a mocked kvEval returning "OK" succeeds HTTP 200
      resetCtslpMemoryLedger();
      const mockKvEval = async function mockKvEval() {
        return "OK";
      };
      const leaseAttB = {
        wallet: subject.address,
        sponsorCommitment: "0x" + "c1".repeat(32),
        agentCardHash: "0x" + "c2".repeat(32),
        delegationDepth: 1,
        taskNonce: "0x" + "c3".repeat(32),
        verifiedFloorBp: 6000,
        leaseSliceUsdcMicros: 40_000_000,
        iat: NOW,
        exp: NOW + 300,
        policyHash: "0x" + "c4".repeat(32),
      };
      const leaseSigB = await issuer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, leaseAttB);
      const resB = makeRes();
      await verifyReceiptHandler(
        { method: "POST", headers: {}, body: { attestation: leaseAttB, signature: leaseSigB, caller: subject.address, capAvMicros: 50_000_000 } },
        resB,
        { ...deps, kvEval: mockKvEval },
      );
      assert.equal(resB.statusCode, 200, "production with mocked kvEval must succeed 200");

      // (c) NODE_ENV="test" (non-prod) still falls back to in-memory ledger when kvRequired is omitted
      process.env.NODE_ENV = "test";
      resetCtslpMemoryLedger();
      const leaseAttC = {
        wallet: subject.address,
        sponsorCommitment: "0x" + "d1".repeat(32),
        agentCardHash: "0x" + "d2".repeat(32),
        delegationDepth: 1,
        taskNonce: "0x" + "d3".repeat(32),
        verifiedFloorBp: 6000,
        leaseSliceUsdcMicros: 40_000_000,
        iat: NOW,
        exp: NOW + 300,
        policyHash: "0x" + "d4".repeat(32),
      };
      const leaseSigC = await issuer.signTypedData(domain, CANONICAL_ATTESTATION_TYPES, leaseAttC);
      const resC = makeRes();
      await verifyReceiptHandler(
        { method: "POST", headers: {}, body: { attestation: leaseAttC, signature: leaseSigC, caller: subject.address, capAvMicros: 50_000_000 } },
        resC,
        deps,
      );
      assert.equal(resC.statusCode, 200, "non-prod test env must fall back to in-memory ledger");

      // (d) GET /api/verify-receipt returns ctslpKvConfigured and ctslpFailClosedProduction booleans
      process.env.NODE_ENV = "production";
      process.env.VERCEL_ENV = "production";
      const resD = makeRes();
      await verifyReceiptHandler({ method: "GET", headers: {} }, resD, {});
      assert.equal(resD.statusCode, 200);
      assert.equal(typeof resD.body.ctslpKvConfigured, "boolean", "ctslpKvConfigured must be boolean");
      assert.equal(typeof resD.body.ctslpFailClosedProduction, "boolean", "ctslpFailClosedProduction must be boolean");
      assert.equal(resD.body.ctslpFailClosedProduction, true, "production env must set ctslpFailClosedProduction=true");

      // Test with KV configured
      process.env.KV_REST_API_URL = "https://test.upstash.io";
      process.env.KV_REST_API_TOKEN = "***";
      const resE = makeRes();
      await verifyReceiptHandler({ method: "GET", headers: {} }, resE, {});
      assert.equal(resE.body.ctslpKvConfigured, true, "with KV env vars set, ctslpKvConfigured must be true");

    } finally {
      // Restore original env vars
      if (origNodeEnv !== undefined) process.env.NODE_ENV = origNodeEnv;
      else delete process.env.NODE_ENV;
      if (origVercelEnv !== undefined) process.env.VERCEL_ENV = origVercelEnv;
      else delete process.env.VERCEL_ENV;
      if (origKvUrl !== undefined) process.env.KV_REST_API_URL = origKvUrl;
      else delete process.env.KV_REST_API_URL;
      if (origKvToken !== undefined) process.env.KV_REST_API_TOKEN = origKvToken;
      else delete process.env.KV_REST_API_TOKEN;
    }
  }

  console.log("VERIFY_RECEIPT_AND_HEX_SMOKE PASS (all 15 checks green)");
}

runTests().catch(function onErr(err) {
  console.error("VERIFY_RECEIPT_AND_HEX_SMOKE FAIL:", err);
  process.exit(1);
});

