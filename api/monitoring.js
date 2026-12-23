/**
 * V1-D F3b — Sentry monitoring tunnel (web edge, Vercel serverless).
 *
 * Contract (decree gm_20261216_flux_0216 / card t_9d121152):
 *   POST only                          -> 405 otherwise
 *   SENTRY_DSN unset/empty/malformed   -> 204 (inert sink)
 *   Body > 64 KiB                      -> 413
 *   Envelope header dsn host/projectId
 *     mismatch vs runtime DSN          -> 403 (anti-SSRF: egress target is
 *                                        ALWAYS derived from server env)
 *   > 30 req/min per IPv6 /64          -> 429
 *   Cookie / Authorization / X-Forwarded-For never forwarded
 *   Forward with a 5s timeout
 *
 * No SENTRY_DSN literal appears in this file — the DSN lives only in
 * runtime server env (owner rule). Handler follows the api/mcp.js shape:
 * `handler(req, res, deps = {})` with injectable fetch/env/now for tests.
 */

import {
  FORWARD_TIMEOUT_MS,
  MAX_BODY_BYTES,
  RATE_LIMIT,
  RATE_WINDOW_MS,
  RateLimiter,
  buildSentryAuthHeader,
  envelopeHeaderDsn,
  ipKey,
  parseSentryDsn,
  scrubEnvelope,
  stampEnvelopeDsn,
} from "../lib/sentry_scrubber.js";

// Best-effort per-instance fixed-window limiter (flood dampener, not a
// billing gate — serverless instances are independent).
const limiter = new RateLimiter(RATE_LIMIT, RATE_WINDOW_MS);

function readBody(req) {
  const b = req?.body;
  if (b === undefined || b === null) return "";
  if (typeof b === "string") return b;
  if (Buffer.isBuffer(b)) return b.toString("utf8");
  // Vercel may hand us an auto-parsed JSON body; re-serialize best-effort.
  return JSON.stringify(b);
}

function serverSecrets(env) {
  return [env.SENTRY_AUTH_TOKEN, env.MONITORING_TUNNEL_SECRET].filter(
    (v) => Boolean(v && String(v).trim()),
  );
}

/**
 * @param {{method?: string, headers?: Record<string, string>, body?: unknown}} req
 * @param {{status: Function, setHeader?: Function, json: Function, send: Function, end: Function}} res
 * @param {{env?: Record<string, string|undefined>, fetch?: Function, now?: Function}} [deps]
 */
export default async function handler(req, res, deps = {}) {
  const doFetch = deps.fetch ?? globalThis.fetch;
  const env = deps.env ?? process.env;

  const method = String(req?.method || "GET").toUpperCase();
  if (method !== "POST") {
    res.setHeader?.("Content-Type", "application/json; charset=utf-8");
    res.status(405).json({ error: "method_not_allowed" });
    return;
  }

  const dsnRaw = String(env.SENTRY_DSN ?? "").trim();
  if (!dsnRaw) {
    res.status(204).end();
    return;
  }
  const envDsn = parseSentryDsn(dsnRaw);
  if (!envDsn) {
    res.status(204).end();
    return;
  }

  // Cheap reject before reading the body; byte length is re-checked after
  // read for chunked bodies that omit content-length.
  const body = readBody(req);
  const declared = Number(req?.headers?.["content-length"] ?? "0");
  const byteLen = Buffer.byteLength(body, "utf8");
  if ((Number.isFinite(declared) && declared > MAX_BODY_BYTES) || byteLen > MAX_BODY_BYTES) {
    res.status(413).json({ error: "payload_too_large" });
    return;
  }

  // Anti-SSRF: if the envelope header claims a DSN, its host + projectId
  // must match the runtime DSN. Egress is always env-derived regardless.
  const headerDsn = envelopeHeaderDsn(body);
  if (headerDsn) {
    const claimed = parseSentryDsn(headerDsn);
    if (!claimed || claimed.host !== envDsn.host || claimed.projectId !== envDsn.projectId) {
      res.status(403).json({ error: "forbidden_envelope_target" });
      return;
    }
  }

  if (!limiter.allow(ipKey(req?.headers?.["x-forwarded-for"]))) {
    res.status(429).json({ error: "rate_limited" });
    return;
  }

  const scrubbed = scrubEnvelope(body, serverSecrets(env));
  const forwardBody = stampEnvelopeDsn(scrubbed, dsnRaw);
  const target = `${envDsn.origin}/api/${envDsn.projectId}/envelope/`;
  // Minimal header set: Cookie / Authorization / X-Forwarded-For are never
  // copied through, so stripping is structural, not best-effort.
  const sentryAuth = buildSentryAuthHeader(dsnRaw);
  const headers = {
    "content-type": req?.headers?.["content-type"] ?? "application/x-sentry-envelope",
    ...(sentryAuth ? { "x-sentry-auth": sentryAuth } : {}),
  };

  try {
    const upstream = await doFetch(target, {
      method: "POST",
      headers,
      body: forwardBody,
      signal: AbortSignal.timeout(FORWARD_TIMEOUT_MS),
    });
    const text = await upstream.text().catch(() => "");
    if (text) res.status(upstream.status).send(text);
    else res.status(upstream.status).end();
  } catch (err) {
    const timedOut = Boolean(err) && err.name === "TimeoutError";
    res
      .status(timedOut ? 504 : 502)
      .json({ error: timedOut ? "forward_timeout" : "forward_failed" });
  }
}