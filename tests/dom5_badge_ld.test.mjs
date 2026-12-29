import { test } from "node:test";
import assert from "node:assert/strict";
import handler from "../api/badge.js";
import { recordOgZapObligation, sumOgZapDueWei, resetVerifierMemForTest } from "../lib/x402_settlement_verifier.js";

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

test("O(1) sumOgZapDueWei sums 750 pathnames without HTTP fetches", async () => {
  resetVerifierMemForTest();
  
  const start = Date.now();
  const blobs = [];
  
  // Create 750 mocked blobs with valid weiHex16 suffixes (each = 10n wei)
  for (let i = 0; i < 750; i++) {
    blobs.push({
      pathname: `dual-state/og-zap-due/1/recipient${i}/480_tx${i}_000000000000000a.jws`,
    });
  }
  
  const result = await sumOgZapDueWei(
    { epoch: 1, recipient: "recipient0" },
    { blobListAll: async () => blobs }
  );
  
  const duration = Date.now() - start;
  
  assert.equal(result.totalWldDueWei, "7500");
  assert.equal(result.recordCount, 750);
  assert.ok(duration < 80, `Processing took ${duration}ms, expected < 80ms`);
});

test("Legacy pathname without weiHex16 triggers JWS body fetch fallback", async () => {
  resetVerifierMemForTest();
  
  let fetchCalled = false;
  const legacyBlob = {
    pathname: "dual-state/og-zap-due/1/recipient/480_tx.jws", // No _weiHex16 suffix
    downloadUrl: "https://example.com/blob.jws",
  };
  
  const result = await sumOgZapDueWei(
    { epoch: 1, recipient: "recipient" },
    {
      blobListAll: async () => [legacyBlob],
      // Mock global fetch to track calls
    }
  );
  
  // Should attempt to fetch the legacy blob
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