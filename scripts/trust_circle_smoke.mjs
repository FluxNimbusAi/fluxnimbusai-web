import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import handler, {
  allocateDeterministicMicroShares,
  canonicalizeJson,
  classifySplitCeremonyTier,
  evaluatePublicCircleRoster,
  formatMicroUsdc,
  parseUsdcToMicroBigInt,
  verifyTrustAttestation,
} from "../api/trust-circle.js";
import { inspectWalletBehavior, resetQuotaForTests } from "../api/wallet-behavior.js";

const SEASONED_A = "0x2cf606f6ca5a5159816ac3c55eed64c672e54a1b";
const SEASONED_B = "0x3cf606f6ca5a5159816ac3c55eed64c672e54a1c";
const FRESH_B1 = "0x0000000000000000000000000000000000000001";

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeMockFetch() {
  return async (url, init) => {
    const u = String(url);
    if (u.includes("bills-for")) {
      if (u.toLowerCase().includes(FRESH_B1)) {
        return jsonResp({ bills: [] });
      }
      const lowerAddr = u.toLowerCase().includes(SEASONED_A) ? SEASONED_A : SEASONED_B;
      return jsonResp({
        bills: [
          {
            bill_id: `0x${lowerAddr.slice(2, 10)}00000000000000000000000000000001`,
            status: "executed",
            amount_units: "100000000",
            counterparty: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          },
          {
            bill_id: `0x${lowerAddr.slice(2, 10)}00000000000000000000000000000002`,
            status: "executed",
            amount_units: "150000000",
            counterparty: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          },
          {
            bill_id: `0x${lowerAddr.slice(2, 10)}00000000000000000000000000000003`,
            status: "executed",
            amount_units: "120000000",
            counterparty: "0xcccccccccccccccccccccccccccccccccccccccc",
          },
        ],
      });
    }
    if (u.includes("usernames.worldcoin.org")) {
      return jsonResp([]);
    }
    const body = JSON.parse(String(init?.body || "[]"));
    const addrHint = JSON.stringify(body).toLowerCase();
    const isFresh = addrHint.includes(FRESH_B1);
    return jsonResp(
      (Array.isArray(body) ? body : []).map((call) => {
        if (call.id === 1) return { jsonrpc: "2.0", id: 1, result: isFresh ? "0x0" : "0x1e" };
        if (call.id === 2) return { jsonrpc: "2.0", id: 2, result: "0x" };
        if (call.id === 3) {
          return { jsonrpc: "2.0", id: 3, result: isFresh ? "0x0" : "0x2386f26fc10000" };
        }
        return { jsonrpc: "2.0", id: call.id, result: "0x0" };
      }),
    );
  };
}

function makeMockRes() {
  const headers = {};
  let statusCode = 200;
  let body = null;
  let ended = false;
  return {
    setHeader(k, v) {
      headers[String(k).toLowerCase()] = String(v);
    },
    status(code) {
      statusCode = code;
      return this;
    },
    json(obj) {
      body = obj;
      ended = true;
      return this;
    },
    end() {
      ended = true;
      return this;
    },
    get result() {
      return { statusCode, headers, body, ended };
    },
  };
}

resetQuotaForTests();

const mockFetch = makeMockFetch();
const issuedAt = 1765000000;

// 1. EIP-712 TrustAttestation cryptographic verifier tests
{
  const scan = await inspectWalletBehavior(SEASONED_A, {
    skipShield: true,
    consumeQuota: false,
    useCache: false,
    issuedAt,
    fetch: mockFetch,
  });

  const att = scan.trust_attestation;
  assert.equal(att.schema, "tandahbs-eip712-attestation/v3");

  const validRes = verifyTrustAttestation(att, { nowSec: issuedAt + 120 });
  assert.equal(validRes.valid, true);
  assert.equal(validRes.tampered, false);
  assert.equal(validRes.digest_match, true);
  assert.equal(validRes.domain_ok, true);
  assert.equal(validRes.expired, false);
  assert.equal(validRes.subject, SEASONED_A);
  assert.ok(validRes.active_chains.length >= 1);

  // CamelCase envelope check
  const camelEnv = {
    schema: att.schema,
    typedData: structuredClone(att.typed_data),
    digestSha256: att.digest_sha256,
  };
  const camelRes = verifyTrustAttestation(JSON.stringify(camelEnv), { nowSec: issuedAt + 120 });
  assert.equal(camelRes.valid, true);

  // Tampering score100 must fail digest & validity
  const tampered = structuredClone(att);
  tampered.typed_data.message.score100 = 99;
  const tamperedRes = verifyTrustAttestation(tampered, { nowSec: issuedAt + 120 });
  assert.equal(tamperedRes.valid, false);
  assert.equal(tamperedRes.tampered, true);
  assert.equal(tamperedRes.digest_match, false);
  assert.ok(tamperedRes.reasons.includes("digest_mismatch"));

  // Expired TTL check
  const expiredRes = verifyTrustAttestation(att, { nowSec: issuedAt + 8000 });
  assert.equal(expiredRes.valid, false);
  assert.equal(expiredRes.expired, true);
  assert.ok(expiredRes.reasons.includes("attestation_expired"));

  // HMAC oracle_seal match and mismatch
  const hmacKey = "wave3-hmac-test-key";
  const canonical = canonicalizeJson(att.typed_data);
  const seal = createHmac("sha256", hmacKey).update(canonical, "utf8").digest("hex");
  const sealedOk = verifyTrustAttestation(
    { ...att, oracle_seal: seal },
    { nowSec: issuedAt + 120, hmacKey },
  );
  assert.equal(sealedOk.valid, true);
  assert.equal(sealedOk.seal_status, "verified");

  const sealedBad = verifyTrustAttestation(
    { ...att, oracle_seal: seal },
    { nowSec: issuedAt + 120, hmacKey: "wrong-hmac-key" },
  );
  assert.equal(sealedBad.valid, false);
  assert.equal(sealedBad.seal_status, "mismatch");
}

// 2. Circle roster pre-check tests
{
  // Reject < 2 and > 8 seats
  await assert.rejects(
    () => evaluatePublicCircleRoster({ wallets: [SEASONED_A], bill_total_usdc: 40 }, { skipShield: true, consumeQuota: false, useCache: false, fetch: mockFetch }),
    (err) => err?.statusCode === 400,
  );
  await assert.rejects(
    () =>
      evaluatePublicCircleRoster(
        { wallets: Array.from({ length: 9 }, () => SEASONED_A), bill_total_usdc: 40 },
        { skipShield: true, consumeQuota: false, useCache: false, fetch: mockFetch },
      ),
    (err) => err?.statusCode === 400,
  );

  // Healthy 2-seat circle on $40 bill -> ready_within_comfort
  const healthy = await evaluatePublicCircleRoster(
    { wallets: [SEASONED_A, SEASONED_B], bill_total_usdc: 40 },
    { skipShield: true, consumeQuota: false, useCache: false, issuedAt, fetch: mockFetch },
  );
  assert.equal(healthy.schema, "tandahbs-circle-readiness/v1");
  assert.equal(healthy.readiness_verdict, "ready_within_comfort");
  assert.equal(healthy.caution_seat_count, 0);
  assert.equal(healthy.duplicate_count, 0);
  assert.equal(healthy.effective_independent_seats, 2);
  assert.equal(healthy.attestation.schema, "tandahbs-circle-attestation/v1");
  assert.match(healthy.attestation.digest_sha256, /^[a-f0-9]{64}$/);

  // Healthy + Fresh B1 seat on $150 bill -> milestone_split_recommended, zero caution shaming
  const split = await evaluatePublicCircleRoster(
    { wallets: [SEASONED_A, FRESH_B1], bill_total_usdc: 150 },
    { skipShield: true, consumeQuota: false, useCache: false, issuedAt, fetch: mockFetch },
  );
  assert.equal(split.readiness_verdict, "milestone_split_recommended");
  assert.equal(split.caution_seat_count, 0);
  assert.ok(split.suggested_milestone_count >= 3);
  assert.ok(split.recommendations.join(" ").toLowerCase().includes("zero penalty"));

  // Duplicate wallet slot -> caution_review_recommended, score capped <= 45
  const dup = await evaluatePublicCircleRoster(
    { wallets: [SEASONED_A, SEASONED_A], bill_total_usdc: 40 },
    { skipShield: true, consumeQuota: false, useCache: false, issuedAt, fetch: mockFetch },
  );
  assert.equal(dup.duplicate_count, 1);
  assert.equal(dup.readiness_verdict, "caution_review_recommended");
  assert.ok(dup.readiness_score_100 <= 45);
}

// 3. HTTP handler tests (OPTIONS, POST verify_attestation, GET circle roster)
{
  resetQuotaForTests();

  const resOpt = makeMockRes();
  await handler({ method: "OPTIONS", headers: { origin: "https://fluxnimbusai.com" } }, resOpt);
  assert.equal(resOpt.result.statusCode, 204);

  const scan = await inspectWalletBehavior(SEASONED_A, {
    skipShield: true,
    consumeQuota: false,
    useCache: false,
    issuedAt,
    fetch: mockFetch,
  });
  const resVerify = makeMockRes();
  await handler(
    {
      method: "POST",
      headers: { origin: "https://fluxnimbusai.com" },
      body: { action: "verify_attestation", attestation: scan.trust_attestation },
    },
    resVerify,
    { nowSec: issuedAt + 120 },
  );
  assert.equal(resVerify.result.statusCode, 200);
  assert.equal(resVerify.result.headers["cache-control"], "no-store");
  assert.equal(resVerify.result.body.valid, true);

  const resGetCircle = makeMockRes();
  await handler(
    {
      method: "GET",
      headers: { origin: "https://fluxnimbusai.com", "x-real-ip": "203.0.113.77" },
      url: `/api/trust-circle?wallets=${SEASONED_A},${SEASONED_B}&bill_total_usdc=40`,
    },
    resGetCircle,
    { useCache: false, issuedAt, fetch: mockFetch },
  );
  assert.equal(resGetCircle.result.statusCode, 200);
  assert.equal(resGetCircle.result.headers["cache-control"], "no-store");
  assert.equal(resGetCircle.result.body.readiness_verdict, "ready_within_comfort");
}

// 4. Static CSP, Modern Web Guidance & Mini App bridge gate on tandabill/trust/compare/index.html
{
  const html = readFileSync("tandabill/trust/compare/index.html", "utf8");
  assert.ok(!/<script[^>]+src=["']https?:/i.test(html), "External script tags violate CSP");
  assert.ok(!/<link[^>]+rel=["']stylesheet["'][^>]+href=["']https?:/i.test(html), "External stylesheets violate CSP");
  assert.ok(html.includes('role="tablist"'));
  assert.ok(html.includes('role="tab"'));
  assert.ok(html.includes('role="tabpanel"'));
  assert.ok(!html.includes("aria-controls="), "Tabs must not carry unused aria-controls");
  assert.ok(html.includes("<search "));
  assert.ok(html.includes('inputmode="decimal"'));
  assert.ok(html.includes("https://app.tandabill.world/trust?tab=circle"));
  assert.ok(html.includes("share-circle-link-btn"));
  assert.ok(html.includes("50 / 250 / 1,500 / 5,000 / 15,000"));
  assert.ok(html.includes("25 / 100 / 300 / 500 / 500"));
  assert.ok(html.includes("claimSettlement()"));
  assert.ok(html.includes("min-block-size:48px"), "Primary buttons must meet Fitts >=48px touch target");
  assert.ok(html.includes('id="privacy-shield-pill"'), "Default Balance Privacy Shield pill required");
  assert.ok(html.includes('id="circle-proof-details"'), "<details> progressive disclosure required");
  assert.ok(html.includes('id="circle-penny-determinism"'), "Penny allocation strip required");
}

// 5. Wave 5 BigInt micro-USDC remainder determinism, ceremony tiers & privacy shield
{
  assert.equal(parseUsdcToMicroBigInt("100.00"), 100_000_000n);
  assert.equal(formatMicroUsdc(33_340_000n), "33.34");
  assert.throws(() => parseUsdcToMicroBigInt("0"));
  assert.throws(() => parseUsdcToMicroBigInt("1000001"));

  const alloc3 = allocateDeterministicMicroShares(100_000_000n, 3, "00000001abcdef00");
  assert.equal(alloc3.exactSumVerified, true);
  assert.equal(alloc3.remainderCount, 1);
  assert.equal(alloc3.rotationStartSlot, 2);
  assert.deepEqual(alloc3.sharesFormatted, ["33.33", "33.34", "33.33"]);
  assert.equal(
    alloc3.sharesMicro.reduce((a, b) => a + b, 0n),
    100_000_000n,
  );

  assert.equal(classifySplitCeremonyTier(40_000_000n), "express_1tap_under_100");
  assert.equal(classifySplitCeremonyTier(150_000_000n), "guided_hold_confirm_100_to_499");
  assert.equal(classifySplitCeremonyTier(500_000_000n), "macro_milestone_escrow_500_plus");

  const SEASONED_C = "0x4cf606f6ca5a5159816ac3c55eed64c672e54a1d";
  const threeSeats100 = await evaluatePublicCircleRoster(
    { wallets: [SEASONED_A, SEASONED_B, SEASONED_C], bill_total_usdc: "100.00" },
    { skipShield: true, consumeQuota: false, useCache: false, issuedAt, fetch: mockFetch },
  );
  assert.equal(threeSeats100.exact_atomic_sum_verified, true);
  assert.equal(threeSeats100.bill_total_micro_usdc, "100000000");
  assert.equal(threeSeats100.seat_shares_total_micro_usdc, "100000000");
  assert.equal(threeSeats100.remainder_allocated_seats, 1);
  assert.equal(threeSeats100.ceremony_tier, "guided_hold_confirm_100_to_499");
  assert.equal(threeSeats100.privacy_shield.peer_balances_exposed, false);
  assert.equal(threeSeats100.privacy_shield.default_visibility, "participants_only");
  assert.deepEqual(
    threeSeats100.seats.map((s) => s.seat_share_exact_usdc).sort(),
    ["33.33", "33.33", "33.34"],
  );
}

console.log("trust_circle_smoke: ALL ASSERTIONS PASSED");
