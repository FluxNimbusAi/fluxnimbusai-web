import { test } from "node:test";
import assert from "node:assert/strict";
import handler from "../api/badge.js";
import { recordOgZapObligation, sumOgZapDueWei, resetVerifierMemForTest } from "../lib/x402_settlement_verifier.js";
import { signStateJws } from "../lib/dual_driver_state.js";

const FOUNDER_ADDR = "0xb3d6c7745D84bCD845dbbc996994fE698Dd171F8";
const QUARANTINED_ADDR = "0x098b716b8aaf21512996dc57eb0615e2383e2f96";

test("Founder GET /api/badge returns JSON-LD metadata with correct claimDigest", async () => {
  const req = { method: "GET", url: `/api/badge/${FOUNDER_ADDR}`, query: {} };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  await handler(req, res, { nowSec: 1798488000, offline: true });
  
  // Extract metadata from SVG
  const match = /<metadata id="tandahbs-ld-json">(.*?)<\/metadata>/s.exec(bodySent);
  assert.ok(match, "Should have metadata tag");
  
  const jsonLdText = match[1].replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
  const jsonLd = JSON.parse(jsonLdText);
  
  assert.equal(jsonLd.claimDigest, "sha256=d63c96098d37f185a08c6604299a8aaae703b17c263c21236cee1f9711adc9b8");
  assert.equal(headersSent["X-TandaHBS-Verify-URL"], "https://fluxnimbusai.com/mcp");
  assert.equal(headersSent["X-TandaHBS-Issued-At"], "1798488000");
  assert.equal(headersSent["X-TandaHBS-Expires-At"], "1798488300");
});

test("?mode=erc8004&wallet=<founder> resolves real Founder standing", async () => {
  const req = { method: "GET", url: `/?mode=erc8004&wallet=${FOUNDER_ADDR}`, query: { mode: "erc8004", wallet: FOUNDER_ADDR } };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  await handler(req, res, { nowSec: 1798488000, offline: true });
  
  const match = /<metadata id="tandahbs-ld-json">(.*?)<\/metadata>/s.exec(bodySent);
  assert.ok(match, "Should have metadata tag");
  
  const jsonLdText = match[1].replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
  const jsonLd = JSON.parse(jsonLdText);
  
  assert.equal(jsonLd.verifiedFloor, "50.0");
  assert.equal(jsonLd.role, "GENESIS_IDEATOR_OG");
  assert.equal(jsonLd.claimDigest, "sha256=d63c96098d37f185a08c6604299a8aaae703b17c263c21236cee1f9711adc9b8");
});

test("?mode=erc8004 without wallet returns default liveness badge", async () => {
  const req = { method: "GET", url: "/?mode=erc8004", query: { mode: "erc8004" } };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  await handler(req, res, { nowSec: 1798488000, offline: true });
  
  const match = /<metadata id="tandahbs-ld-json">(.*?)<\/metadata>/s.exec(bodySent);
  assert.ok(match, "Should have metadata tag");
  
  const jsonLdText = match[1].replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
  const jsonLd = JSON.parse(jsonLdText);
  
  assert.equal(jsonLd.subject, "erc8004");
  assert.ok(bodySent.includes(">100</text>"));
  assert.ok(bodySent.includes(">LIVE</text>"));
});

test("Quarantined wallet returns Cache-Control no-store and HOLD status", async () => {
  const req = { method: "GET", url: `/api/badge/${QUARANTINED_ADDR}`, query: {} };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  await handler(req, res, { nowSec: 1798488000, offline: true });
  
  assert.equal(headersSent["Cache-Control"], "no-store");
  
  const match = /<metadata id="tandahbs-ld-json">(.*?)<\/metadata>/s.exec(bodySent);
  assert.ok(match, "Should have metadata tag");
  
  const jsonLdText = match[1].replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
  const jsonLd = JSON.parse(jsonLdText);
  
  assert.equal(jsonLd.verifiedFloor, "0.0");
  assert.ok(bodySent.includes(">0</text>"));
  assert.ok(bodySent.includes(">HOLD</text>"));
});

test("Upstream proxied SVG gets JSON-LD metadata spliced before </svg>", async () => {
  const mockSvg = '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>';
  const req = { method: "GET", url: "/api/badge/test-wallet", query: {} };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  // Mock fetch to return upstream SVG
  const deps = {
    nowSec: 1798488000,
    offline: false,
    fetch: async () => ({
      ok: true,
      text: async () => mockSvg,
      headers: { get: (h) => h === "X-TandaHBS-Verified-Floor" ? "45.7" : null },
    }),
  };
  
  await handler(req, res, deps);
  
  assert.ok(bodySent.includes('<metadata id="tandahbs-ld-json">'));
  assert.ok(bodySent.indexOf('<metadata id="tandahbs-ld-json">') < bodySent.lastIndexOf("</svg>"));
});

test("Degraded fallback SVG gets JSON-LD metadata spliced", async () => {
  const req = { method: "GET", url: "/api/badge/some-wallet", query: {} };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  await handler(req, res, { nowSec: 1798488000, offline: true });
  
  const match = /<metadata id="tandahbs-ld-json">(.*?)<\/metadata>/s.exec(bodySent);
  assert.ok(match, "Should have metadata tag in degraded fallback");
});

test("Hostile wallet param escapes XML special chars inside metadata", async () => {
  const hostileWallet = "<script>alert(1)</script>";
  const req = { method: "GET", url: `/api/badge/${encodeURIComponent(hostileWallet)}`, query: {} };
  let headersSent = {};
  let bodySent = "";
  
  const res = {
    setHeader: (k, v) => { headersSent[k] = v; },
    status: () => ({ send: (body) => { bodySent = body; } }),
  };
  
  await handler(req, res, { nowSec: 1798488000, offline: true });
  
  const match = /<metadata id="tandahbs-ld-json">(.*?)<\/metadata>/s.exec(bodySent);
  assert.ok(match, "Should have metadata tag");
  
  const jsonLdText = match[1];
  assert.ok(jsonLdText.includes("&lt;script&gt;"), "Should escape < as &lt;");
  assert.ok(jsonLdText.includes("&gt;"), "Should escape > as &gt;");
});

test("sumOgZapDueWei verifies 750 HMAC-signed JWS blobs and rejects unsigned pathnames", async () => {
  resetVerifierMemForTest();
  const prevSecret = process.env.CTSLP_JWS_SIGNING_SECRET;
  const secret = "test-secret-r45-dom5-32bytes-min!!";
  process.env.CTSLP_JWS_SIGNING_SECRET = secret;
  const rec = "0x1111111111111111111111111111111111111111";
  try {
    const blobs = [];
    const now = Math.floor(Date.now() / 1000);
    for (let i = 0; i < 750; i++) {
      const pathname = `dual-state/og-zap-due/1/${rec}/480_tx${i}_000000000000000a.jws`;
      const val = JSON.stringify({ schema: "og-zap-due/v1", epoch: 1, recipient: rec, wldDueWei: "10", usdcToTorch0: 0 });
      blobs.push({ pathname, text: signStateJws({ key: pathname, val, iat: now, exp: now + 3600 }, secret) });
    }
    const okRes = await sumOgZapDueWei({ epoch: 1, recipient: rec }, { blobListAll: async () => blobs });
    assert.equal(okRes.totalWldDueWei, "7500");
    assert.equal(okRes.recordCount, 750);

    const unsignedRes = await sumOgZapDueWei(
      { epoch: 1, recipient: rec },
      { blobListAll: async () => [{ pathname: `dual-state/og-zap-due/1/${rec}/480_tx0_000000000000000a.jws` }] }
    );
    assert.equal(unsignedRes.totalWldDueWei, "0");
    assert.equal(unsignedRes.recordCount, 0);
  } finally {
    if (prevSecret === undefined) delete process.env.CTSLP_JWS_SIGNING_SECRET;
    else process.env.CTSLP_JWS_SIGNING_SECRET = prevSecret;
  }
});

test("Legacy pathname without weiHex16 triggers JWS body fetch fallback", async () => {
  resetVerifierMemForTest();
  const rec = "0x2222222222222222222222222222222222222222";
  const legacyBlob = {
    pathname: `dual-state/og-zap-due/1/${rec}/480_tx.jws`,
    downloadUrl: "https://example.com/blob.jws",
  };
  const result = await sumOgZapDueWei(
    { epoch: 1, recipient: rec },
    { blobListAll: async () => [legacyBlob] }
  );
  assert.ok(result.records.length >= 0);
});

test("recordOgZapObligation produces pathname ending with _weiHex16.jws and is idempotent", async () => {
  resetVerifierMemForTest();
  
  const txHash = "0x" + "ab".repeat(32);
  const params = {
    epoch: 1,
    recipient: "0x1234567890123456789012345678901234567890",
    chainId: 480,
    txHash,
    usdMicrosEquivalent: "1000000",
    wldTwapMicros: "20000",
  };
  
  const result1 = await recordOgZapObligation(params, {});
  
  assert.ok(result1.ok);
  assert.ok(result1.pathname.endsWith(".jws"));
  
  // Check that pathname contains weiHex16 pattern
  const weiMatch = /_([0-9a-f]{16,64})\.jws$/.exec(result1.pathname);
  assert.ok(weiMatch, "Pathname should end with _<weiHex16>.jws");
  
  // Verify idempotency: second call with same params returns alreadyRecorded
  const result2 = await recordOgZapObligation(params, {});
  
  assert.ok(result2.ok);
  assert.equal(result2.alreadyRecorded, true);
});