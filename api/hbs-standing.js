/**
 * GET /api/hbs-standing
 * Keyless proxy to https://app.tandabill.world/api/hbs-standing preserving ?wallet=
 * and all query parameters so external A2A callers and recerts never hit 404.
 * Falls back to local wallet-behavior evaluation when offline or upstream fails.
 */

import walletBehaviorHandler, { applyAllowlistedCors } from "./wallet-behavior.js";

const UPSTREAM_BASE = "https://app.tandabill.world/api/hbs-standing";
const FORWARD_HEADERS = [
  "x-tandahbs-verified-floor",
  "x-tandahbs-floor-basis",
  "x-tandahbs-floor-digest",
  "x-tandahbs-band",
  "x-tandahbs-role",
  "x-tandahbs-degraded",
  "x-tandahbs-quarantined",
  "x-tandahbs-veto-code",
];

function extractQueryString(req) {
  if (req && typeof req.url === "string" && req.url.includes("?")) {
    return req.url.slice(req.url.indexOf("?") + 1);
  }
  if (req && req.query && typeof req.query === "object") {
    const params = new URLSearchParams();
    for (const key of Object.keys(req.query)) {
      const val = req.query[key];
      if (Array.isArray(val)) {
        for (const item of val) params.append(key, String(item));
      } else if (val !== undefined && val !== null) {
        params.set(key, String(val));
      }
    }
    return params.toString();
  }
  return "";
}

function normalizeProxyQuery(qs) {
  const params = new URLSearchParams(qs);
  if (!params.get("address") && params.get("wallet")) {
    params.set("address", params.get("wallet"));
  }
  return params.toString();
}

export default async function handler(req, res, deps = {}) {
  applyAllowlistedCors(req, res, "GET, HEAD, OPTIONS");
  res.setHeader(
    "Access-Control-Expose-Headers",
    "X-TandaHBS-Verified-Floor, X-TandaHBS-Floor-Basis, X-TandaHBS-Floor-Digest, X-TandaHBS-Band, X-TandaHBS-Role, X-TandaHBS-Degraded, X-TandaHBS-Quarantined",
  );
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");

  const method = String((req && req.method) || "GET").toUpperCase();
  if (method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  if (method !== "GET" && method !== "HEAD") {
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  const rawQs = extractQueryString(req);
  const fetchFn = deps.fetch || (typeof fetch === "function" ? fetch : null);
  const offline = Boolean(deps.offline) || process.env.OFFLINE === "1";

  if (!offline && fetchFn) {
    try {
      const upstreamUrl = rawQs ? `${UPSTREAM_BASE}?${rawQs}` : UPSTREAM_BASE;
      const upstreamRes = await fetchFn(upstreamUrl, {
        method: "GET",
        headers: { accept: "application/json" },
      });
      if (upstreamRes && typeof upstreamRes.text === "function") {
        const bodyText = await upstreamRes.text();
        res.setHeader("Content-Type", upstreamRes.headers?.get?.("content-type") || "application/json; charset=utf-8");
        res.setHeader("X-TandaHBS-Proxy-Source", "app.tandabill.world");
        for (const h of FORWARD_HEADERS) {
          const val = upstreamRes.headers?.get?.(h);
          if (val !== null && val !== undefined && val !== "") {
            res.setHeader(h, String(val));
          }
        }
        try {
          res.status(upstreamRes.status || 200).json(JSON.parse(bodyText));
        } catch {
          res.status(upstreamRes.status || 200).send(bodyText);
        }
        return;
      }
    } catch {
      // Fall through cleanly to local wallet-behavior evaluator
    }
  }

  const fallbackQs = normalizeProxyQuery(rawQs);
  const fallbackReq = {
    method: method,
    url: fallbackQs ? `/api/wallet-behavior?${fallbackQs}` : "/api/wallet-behavior",
    headers: (req && req.headers) || {},
  };
  res.setHeader("X-TandaHBS-Proxy-Source", "local-fallback");
  await walletBehaviorHandler(fallbackReq, res, deps);
}
