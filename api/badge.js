/**
 * GET /api/badge and GET /api/badge/:wallet
 * Serves the borderless 380x88 #171E2C / #F7931A TandaHBS standing SVG badge
 * with full X-TandaHBS-* verification headers matching app.tandabill.world.
 */

import { createHash } from "node:crypto";
import { FOUNDER_EXCLUDED_ADDRESS, QUARANTINED_TEST_ADDRESS } from "../lib/trust_guard.js";

const FOUNDER_FLOOR = "50.0";
const FOUNDER_ROLE = "GENESIS_IDEATOR_OG";
const EXPOSE_HEADERS = "X-TandaHBS-Verified-Floor, X-TandaHBS-Floor-Basis, X-TandaHBS-Floor-Digest, X-TandaHBS-Band, X-TandaHBS-Role, X-TandaHBS-Degraded, X-TandaHBS-Quarantined, X-TandaHBS-Verify-URL, X-TandaHBS-Issued-At, X-TandaHBS-Expires-At";

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortSubject(raw) {
  const s = String(raw || "").trim() || "vitalik.eth";
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) {
    return s.slice(0, 6) + "..." + s.slice(-4);
  }
  return s.length > 22 ? s.slice(0, 22) : s;
}

function floorDigest(subject, floor, band, role) {
  const msg = String(subject).toLowerCase() + "|" + floor + "|" + band + "|" + role;
  return "sha256=" + createHash("sha256").update(msg, "utf8").digest("hex");
}

function spliceBadgeJsonLd(svg, { subject, floor, band, role, iat, exp }) {
  const subjectLc = String(subject || "").toLowerCase();
  const claimDigestMsg = "TANDAHBS_BADGE_V2|480|" + subjectLc + "|" + floor + "|" + band + "|" + role + "|" + iat + "|" + exp + "|https://fluxnimbusai.com/mcp";
  const claimDigest = "sha256=" + createHash("sha256").update(claimDigestMsg, "utf8").digest("hex");

  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "VerifiableCredential",
    subject: subjectLc,
    verifiedFloor: floor,
    band,
    role,
    issuedAt: iat,
    expiresAt: exp,
    verifyMcpUrl: "https://fluxnimbusai.com/mcp",
    verifyTool: "tandahbs_check_wallet",
    staleCommercialPolicy: "MUST_REVERIFY_VIA_MCP_IF_EXPIRED",
    claimDigest,
  });

  // Escape XML special characters in the JSON text
  const escapedJson = jsonLd
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");

  const metadataTag = '<metadata id="tandahbs-ld-json">' + escapedJson + "</metadata>";

  // Insert immediately before </svg>
  return svg.replace("</svg>", metadataTag + "</svg>");
}

function extractWallet(req) {
  const q = req && req.query ? req.query : {};
  if (q.wallet) return String(q.wallet).trim();
  if (q.q) return String(q.q).trim();
  if (q.address) return String(q.address).trim();
  const rawUrl = String((req && req.url) || "/api/badge");
  try {
    const parsed = new URL(rawUrl, "https://fluxnimbusai.com");
    const qp = parsed.searchParams.get("wallet") || parsed.searchParams.get("q") || parsed.searchParams.get("address");
    if (qp) return qp.trim();
    const m = /^\/api\/badge\/([^/?#]+)/.exec(parsed.pathname);
    if (m && m[1]) return decodeURIComponent(m[1]).trim();
  } catch {
    return "vitalik.eth";
  }
  return "vitalik.eth";
}

function buildFallbackSvg(opts) {
  const label = escapeXml(shortSubject(opts.label));
  const subtitle = escapeXml(opts.subtitle);
  const scoreText = escapeXml(String(opts.score));
  const statusTag = escapeXml(opts.statusTag);
  return [
    '<svg xmlns="http://www.w3.org/2000/svg" width="380" height="88" viewBox="0 0 380 88" role="img" aria-label="TandaHBS standing badge">',
    '<defs><clipPath id="tb-l"><rect x="16" y="10" width="248" height="68"/></clipPath></defs>',
    '<rect width="380" height="88" rx="14" fill="#171E2C"/>',
    '<g clip-path="url(#tb-l)">',
    '<text x="16" y="34" fill="#F1F5F9" font-family="system-ui,sans-serif" font-size="15" font-weight="700">' + label + "</text>",
    '<text x="16" y="58" fill="#94A3B8" font-family="system-ui,sans-serif" font-size="12" font-weight="500">' + subtitle + "</text>",
    "</g>",
    '<rect x="290" y="16" width="74" height="56" rx="10" fill="#F7931A" fill-opacity="0.12"/>',
    '<text x="327" y="42" text-anchor="middle" fill="#F7931A" font-family="system-ui,sans-serif" font-size="18" font-weight="800">' + scoreText + "</text>",
    '<text x="327" y="60" text-anchor="middle" fill="#F7931A" font-family="system-ui,sans-serif" font-size="9" font-weight="700">' + statusTag + "</text>",
    "</svg>",
  ].join("");
}

function buildErc8004Svg(opts) {
  const label = escapeXml(opts.label);
  const statusLine = escapeXml(opts.statusLine);
  const scoreText = escapeXml(String(opts.score));
  const statusTag = escapeXml(opts.statusTag);
  return [
    '<svg xmlns="http://www.w3.org/2000/svg" width="380" height="88" viewBox="0 0 380 88" role="img" aria-label="TandaHBS ERC-8004 liveness badge">',
    '<defs><clipPath id="tb-e"><rect x="16" y="10" width="248" height="68"/></clipPath></defs>',
    '<rect width="380" height="88" rx="14" fill="#171E2C"/>',
    '<g clip-path="url(#tb-e)">',
    '<text x="16" y="30" fill="#F1F5F9" font-family="system-ui,sans-serif" font-size="13" font-weight="700">' + label + "</text>",
    '<text x="16" y="52" fill="#94A3B8" font-family="system-ui,sans-serif" font-size="11" font-weight="500">' + statusLine + "</text>",
    "</g>",
    '<rect x="290" y="16" width="74" height="56" rx="10" fill="#F7931A" fill-opacity="0.12"/>',
    '<text x="327" y="42" text-anchor="middle" fill="#F7931A" font-family="system-ui,sans-serif" font-size="18" font-weight="800">' + scoreText + "</text>",
    '<text x="327" y="60" text-anchor="middle" fill="#F7931A" font-family="system-ui,sans-serif" font-size="9" font-weight="700">' + statusTag + "</text>",
    "</svg>",
  ].join("");
}

function setCommonHeaders(res, fields) {
  res.setHeader("Content-Type", "image/svg+xml; charset=utf-8");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Expose-Headers", EXPOSE_HEADERS);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", fields.cacheControl);
  res.setHeader("X-TandaHBS-Verified-Floor", fields.floor);
  res.setHeader("X-TandaHBS-Floor-Basis", fields.basis);
  res.setHeader("X-TandaHBS-Band", fields.band);
  res.setHeader("X-TandaHBS-Role", fields.role);
  res.setHeader("X-TandaHBS-Degraded", fields.degraded);
  res.setHeader("X-TandaHBS-Quarantined", fields.quarantined);
  res.setHeader("X-TandaHBS-Floor-Digest", fields.digest);
  res.setHeader("X-TandaHBS-Verify-URL", "https://fluxnimbusai.com/mcp");
  res.setHeader("X-TandaHBS-Issued-At", String(fields.iat));
  res.setHeader("X-TandaHBS-Expires-At", String(fields.exp));
}

export default async function handler(req, res, deps) {
  const method = String((req && req.method) || "GET").toUpperCase();
  if (method === "OPTIONS") {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
    res.setHeader("Access-Control-Expose-Headers", EXPOSE_HEADERS);
    res.status(204).end();
    return;
  }

  const q = req && req.query ? req.query : {};
  const parsedUrl = new URL(String((req && req.url) || "/api/badge"), "https://fluxnimbusai.com");

  const iat = Number.isInteger(deps?.nowSec) ? deps.nowSec : Math.floor(Date.now() / 1000);
  const exp = iat + 300;

  if (q.mode === "erc8004" || parsedUrl.searchParams.get("mode") === "erc8004") {
    // Check for explicit wallet parameter
    let explicitWallet = null;
    if (q.wallet || q.q || q.address) {
      explicitWallet = String(q.wallet || q.q || q.address).trim();
    } else {
      const qpWallet = parsedUrl.searchParams.get("wallet") || parsedUrl.searchParams.get("q") || parsedUrl.searchParams.get("address");
      if (qpWallet) {
        explicitWallet = qpWallet.trim();
      } else {
        const m = /^\/api\/badge\/([^/?#]+)/.exec(parsedUrl.pathname);
        if (m && m[1]) {
          explicitWallet = decodeURIComponent(m[1]).trim();
        }
      }
    }

    if (!explicitWallet) {
      // Default ERC-8004 liveness badge without wallet
      const svg = buildErc8004Svg({
        label: "TandaHBS",
        statusLine: "ERC-8004 Liveness",
        score: 100,
        statusTag: "LIVE",
      });
      setCommonHeaders(res, {
        cacheControl: "public, max-age=60",
        floor: "50.0",
        basis: "erc8004_liveness",
        band: "B1",
        role: "none",
        degraded: "false",
        quarantined: "false",
        digest: floorDigest("erc8004", "50.0", "B1", "none"),
        iat,
        exp,
      });
      res.status(200).send(spliceBadgeJsonLd(svg, { subject: "erc8004", floor: "50.0", band: "B1", role: "none", iat, exp }));
      return;
    }

    // Explicit wallet provided - resolve real standing
    const lower = explicitWallet.toLowerCase();
    const isFounder = lower === FOUNDER_EXCLUDED_ADDRESS;
    const isQuarantined = !isFounder && lower === QUARANTINED_TEST_ADDRESS;

    if (isFounder) {
      const svg = buildErc8004Svg({
        label: shortSubject(explicitWallet),
        statusLine: "Founder Neutrality | Floor 50.0",
        score: 50,
        statusTag: "STANDING",
      });
      setCommonHeaders(res, {
        cacheControl: "public, max-age=60, s-maxage=300",
        floor: FOUNDER_FLOOR,
        basis: "founder_neutral",
        band: "B1",
        role: FOUNDER_ROLE,
        degraded: "false",
        quarantined: "false",
        digest: floorDigest(lower, FOUNDER_FLOOR, "B1", FOUNDER_ROLE),
        iat,
        exp,
      });
      res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor: FOUNDER_FLOOR, band: "B1", role: FOUNDER_ROLE, iat, exp }));
      return;
    }

    if (isQuarantined) {
      const svg = buildErc8004Svg({
        label: shortSubject(explicitWallet),
        statusLine: "Behavioral Hold | Floor 0.0",
        score: 0,
        statusTag: "HOLD",
      });
      setCommonHeaders(res, {
        cacheControl: "no-store",
        floor: "0.0",
        basis: "quarantined",
        band: "B1",
        role: "none",
        degraded: "false",
        quarantined: "true",
        digest: floorDigest(lower, "0.0", "B1", "none"),
        iat,
        exp,
      });
      res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor: "0.0", band: "B1", role: "none", iat, exp }));
      return;
    }

    // Try upstream or fallback to starter/vitalik standing
    const isOffline = Boolean(
      (deps && deps.offline) ||
      (typeof process !== "undefined" && process.env && process.env.OFFLINE === "1"),
    );
    const fetchFn = (deps && deps.fetch) || (typeof fetch === "function" ? fetch : null);

    let floor = "45.7";
    let score = 50;
    let statusTag = "STANDING";
    let basis = "degraded";
    let degraded = "true";

    if (!isOffline && fetchFn) {
      try {
        const upstreamUrl = "https://app.tandabill.world/api/badge/" + encodeURIComponent(explicitWallet);
        const upstream = await fetchFn(upstreamUrl, {
          headers: { accept: "image/svg+xml" },
          signal: AbortSignal.timeout(2500),
        });
        if (upstream && upstream.ok) {
          const svgText = await upstream.text();
          if (svgText.includes("<svg")) {
            floor = upstream.headers.get("X-TandaHBS-Verified-Floor") || "0.0";
            basis = upstream.headers.get("X-TandaHBS-Floor-Basis") || "verified";
            degraded = upstream.headers.get("X-TandaHBS-Degraded") || "false";
            score = parseInt(floor, 10) || 50;
            statusTag = "STANDING";
            
            const svg = buildErc8004Svg({
              label: shortSubject(explicitWallet),
              statusLine: `Standing | Floor ${floor}`,
              score,
              statusTag,
            });
            setCommonHeaders(res, {
              cacheControl: degraded === "true" ? "public, max-age=30, s-maxage=60" : "public, max-age=60, s-maxage=300",
              floor,
              basis,
              band: "B1",
              role: "none",
              degraded,
              quarantined: "false",
              digest: floorDigest(lower, floor, "B1", "none"),
              iat,
              exp,
            });
            res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor, band: "B1", role: "none", iat, exp }));
            return;
          }
        }
      } catch {
        // Fall through to deterministic fallback below
      }
    }

    // Deterministic fallback
    const isVitalik = lower === "vitalik.eth" || lower === "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";
    if (isVitalik) {
      floor = "59.7";
      score = 64;
    }

    const svg = buildErc8004Svg({
      label: shortSubject(explicitWallet),
      statusLine: `Standing | Floor ${floor}`,
      score,
      statusTag,
    });
    setCommonHeaders(res, {
      cacheControl: "public, max-age=30, s-maxage=60",
      floor,
      basis,
      band: "B1",
      role: "none",
      degraded,
      quarantined: "false",
      digest: floorDigest(lower, floor, "B1", "none"),
      iat,
      exp,
    });
    res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor, band: "B1", role: "none", iat, exp }));
    return;
  }

  const rawWallet = extractWallet(req) || "vitalik.eth";
  const lower = rawWallet.toLowerCase();
  const isFounder = lower === FOUNDER_EXCLUDED_ADDRESS;
  const isQuarantined = !isFounder && lower === QUARANTINED_TEST_ADDRESS;

  const isOffline = Boolean(
    (deps && deps.offline) ||
    (typeof process !== "undefined" && process.env && process.env.OFFLINE === "1"),
  );
  const fetchFn = (deps && deps.fetch) || (typeof fetch === "function" ? fetch : null);

  if (!isOffline && fetchFn && !isFounder && !isQuarantined) {
    try {
      const upstreamUrl = "https://app.tandabill.world/api/badge/" + encodeURIComponent(rawWallet);
      const upstream = await fetchFn(upstreamUrl, {
        headers: { accept: "image/svg+xml" },
        signal: AbortSignal.timeout(2500),
      });
      if (upstream && upstream.ok) {
        const svg = await upstream.text();
        if (svg.includes("<svg")) {
          const floor = upstream.headers.get("X-TandaHBS-Verified-Floor") || "0.0";
          const basis = upstream.headers.get("X-TandaHBS-Floor-Basis") || "verified";
          const band = upstream.headers.get("X-TandaHBS-Band") || "B1";
          const role = upstream.headers.get("X-TandaHBS-Role") || "none";
          const degraded = upstream.headers.get("X-TandaHBS-Degraded") || "false";
          const quarantined = upstream.headers.get("X-TandaHBS-Quarantined") || "false";
          const digest = upstream.headers.get("X-TandaHBS-Floor-Digest") || floorDigest(lower, floor, band, role);
          setCommonHeaders(res, {
            cacheControl: degraded === "true" ? "public, max-age=30, s-maxage=60" : "public, max-age=60, s-maxage=300",
            floor: floor,
            basis: basis,
            band: band,
            role: role,
            degraded: degraded,
            quarantined: quarantined,
            digest: digest,
            iat,
            exp,
          });
          res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor, band, role, iat, exp }));
          return;
        }
      }
    } catch {
      // Deterministic offline fallback below.
    }
  }

  if (isFounder) {
    const svg = buildFallbackSvg({
      label: rawWallet,
      subtitle: "Founder Neutrality | Floor 50.0 | B1",
      score: 50,
      statusTag: "STANDING",
    });
    setCommonHeaders(res, {
      cacheControl: "public, max-age=60, s-maxage=300",
      floor: FOUNDER_FLOOR,
      basis: "founder_neutral",
      band: "B1",
      role: FOUNDER_ROLE,
      degraded: "false",
      quarantined: "false",
      digest: floorDigest(lower, FOUNDER_FLOOR, "B1", FOUNDER_ROLE),
      iat,
      exp,
    });
    res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor: FOUNDER_FLOOR, band: "B1", role: FOUNDER_ROLE, iat, exp }));
    return;
  }

  if (isQuarantined) {
    const svg = buildFallbackSvg({
      label: rawWallet,
      subtitle: "Behavioral Hold | Floor 0.0 | Review",
      score: 0,
      statusTag: "HOLD",
    });
    setCommonHeaders(res, {
      cacheControl: "no-store",
      floor: "0.0",
      basis: "quarantined",
      band: "B1",
      role: "none",
      degraded: "false",
      quarantined: "true",
      digest: floorDigest(lower, "0.0", "B1", "none"),
      iat,
      exp,
    });
    res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor: "0.0", band: "B1", role: "none", iat, exp }));
    return;
  }

  const isVitalik = lower === "vitalik.eth" || lower === "0xd8da6bf26964af9d7eed9e03e53415d37aa96045";
  const floor = isVitalik ? "59.7" : "45.7";
  const score = isVitalik ? 64 : 50;
  const svg = buildFallbackSvg({
    label: rawWallet,
    subtitle: isVitalik
      ? "Public Wallet | Floor 59.7"
      : "Starter Standing | Floor 45.7 | $50 Cap",
    score: score,
    statusTag: "STANDING",
  });
  setCommonHeaders(res, {
    cacheControl: "public, max-age=30, s-maxage=60",
    floor: floor,
    basis: "degraded",
    band: "B1",
    role: "none",
    degraded: "true",
    quarantined: "false",
    digest: floorDigest(lower, floor, "B1", "none"),
    iat,
    exp,
  });
  res.status(200).send(spliceBadgeJsonLd(svg, { subject: lower, floor, band: "B1", role: "none", iat, exp }));
}
