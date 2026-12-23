/**
 * V1-D F3b — Sentry monitoring-tunnel scrubber (fluxnimbusai-web edge).
 *
 * ESM, zero external deps; mirrors tanda-miniapp's src/lib/sentryScrubber.ts
 * line-for-line in behavior so both egress lanes redact identically.
 * Spec source: decree gm_20261216_flux_0216 / card t_9d121152.
 *
 * Redacts, in order: configured server secrets (literal values first — they
 * may contain hex the address RX would only partially match), 0x Ethereum
 * addresses, @handles. Token fields (SIWE / World-ID) are replaced wholesale
 * on JSON lines; a flat field<sep>value fallback covers non-JSON lines.
 */

export const REDACTED = "[REDACTED]";

export const MAX_BODY_BYTES = 64 * 1024;
export const RATE_LIMIT = 30;
export const RATE_WINDOW_MS = 60_000;
export const FORWARD_TIMEOUT_MS = 5_000;

/** SIWE / World-ID token fields whose values are scrubbed wholesale. */
export const TOKEN_FIELDS = [
  "nonce",
  "signedNonce",
  "initialPayloadJson",
  "signature",
  "idkitResponse",
  "merkle_root",
  "nullifier_hash",
  "proof",
];

/** 0x Ethereum address (40 hex) with a trailing word boundary. */
const ADDRESS_RX = /0x[a-fA-F0-9]{40}\b/g;

/** @handle (Telegram/X style, >=2 chars). */
const HANDLE_RX = /@[A-Za-z0-9_]{2,}/g;

/** Flat fallback for token fields on non-JSON lines: field<sep>value. */
const TOKEN_FALLBACK_RX = new RegExp(
  `\\b(${TOKEN_FIELDS.join("|")})\\b(\\s*[:=]\\s*)("[^"]*"|'[^']*'|[^,;\\s}\\]]+)`,
  "g",
);

/**
 * Redacts secrets, then 0x addresses, then @handles (order matters — see
 * module header).
 * @param {string} text
 * @param {string[]} [secrets]
 * @returns {string}
 */
export function scrubText(text, secrets = []) {
  let out = text;
  for (const secret of secrets) {
    if (secret) out = out.split(secret).join(REDACTED);
  }
  out = out.replace(ADDRESS_RX, REDACTED);
  out = out.replace(HANDLE_RX, REDACTED);
  out = scrubTokenFallback(out);
  return out;
}

function scrubTokenFallback(text) {
  return text.replace(TOKEN_FALLBACK_RX, `$1$2"${REDACTED}"`);
}

/**
 * Walks parsed JSON recursively: token-field keys are replaced wholesale,
 * string values are scrubbed, everything else passes through unchanged.
 */
function walkJson(value, secrets) {
  if (Array.isArray(value)) return value.map((v) => walkJson(v, secrets));
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = TOKEN_FIELDS.includes(k) ? REDACTED : walkJson(v, secrets);
    }
    return out;
  }
  if (typeof value === "string") return scrubText(value, secrets);
  return value;
}

function scrubLine(line, secrets) {
  const trimmed = line.trim();
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    try {
      return JSON.stringify(walkJson(JSON.parse(trimmed), secrets));
    } catch {
      // Malformed JSON line — fall through to string-level scrubbing.
    }
  }
  return scrubTokenFallback(scrubText(line, secrets));
}

/**
 * Scrubs a Sentry envelope (newline-delimited JSON header + items).
 * Structure is preserved: split/rejoin on "\n".
 * @param {string} raw
 * @param {string[]} [secrets]
 * @returns {string}
 */
export function scrubEnvelope(raw, secrets = []) {
  return raw
    .split("\n")
    .map((line) => scrubLine(line, secrets))
    .join("\n");
}

/**
 * Parses a Sentry DSN (https://<key>@<host>/<projectId>) into its egress
 * parts. Returns null for anything that is not a valid absolute DSN with a
 * host and a project id. The public key is never exposed.
 * @param {string} dsn
 * @returns {{origin: string, host: string, projectId: string} | null}
 */
export function parseSentryDsn(dsn) {
  try {
    const u = new URL(dsn);
    const projectId = u.pathname.replace(/^\/+/, "").split("/")[0];
    if (!u.host || !projectId) return null;
    return { origin: u.origin, host: u.host.toLowerCase(), projectId };
  } catch {
    return null;
  }
}

/**
 * Builds the Sentry Relay X-Sentry-Auth header from a runtime DSN.
 * Returns null if the DSN lacks a public key, host, or project id.
 * @param {string} dsn
 * @returns {string | null}
 */
export function buildSentryAuthHeader(dsn) {
  try {
    const u = new URL(dsn);
    const publicKey = decodeURIComponent(u.username || "").trim();
    const projectId = u.pathname.replace(/^\/+/, "").split("/")[0];
    if (!publicKey || !u.host || !projectId) return null;
    return `Sentry sentry_version=7, sentry_key=${publicKey}, sentry_client=tanda-monitoring-tunnel/1.0`;
  } catch {
    return null;
  }
}

/**
 * Restamps the validated runtime DSN onto line 1 of a scrubbed envelope so
 * headerless client crash envelopes authenticate and org hosts are never
 * corrupted by HANDLE_RX.
 * @param {string} scrubbed
 * @param {string} runtimeDsn
 * @returns {string}
 */
export function stampEnvelopeDsn(scrubbed, runtimeDsn) {
  const cleanDsn = String(runtimeDsn ?? "").trim();
  if (!parseSentryDsn(cleanDsn)) return scrubbed;
  const nlIdx = scrubbed.indexOf("\n");
  const firstLine = nlIdx === -1 ? scrubbed : scrubbed.slice(0, nlIdx);
  const rest = nlIdx === -1 ? "" : scrubbed.slice(nlIdx);
  try {
    const parsed = JSON.parse(firstLine.trim());
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return `${JSON.stringify({ ...parsed, dsn: cleanDsn })}${rest}`;
    }
  } catch {
    // Non-JSON first line passes through unchanged.
  }
  return scrubbed;
}

/**
 * Returns the `dsn` field from the envelope's first line (header), if any.
 * @param {string} raw
 * @returns {string | null}
 */
export function envelopeHeaderDsn(raw) {
  const firstLine = raw.split("\n", 1)[0] ?? "";
  try {
    const header = JSON.parse(firstLine);
    if (header && typeof header.dsn === "string") return header.dsn;
    return null;
  } catch {
    return null;
  }
}

/**
 * Client key for rate limiting: first XFF entry; IPv6 normalized to /64
 * (first four hextets), IPv4 passes through. Best-effort for an in-memory,
 * per-instance limiter.
 * @param {string} [raw]
 * @returns {string}
 */
export function ipKey(raw) {
  const first = String(raw ?? "")
    .split(",")[0]
    .trim()
    .replace(/%.*$/, "");
  if (!first) return "unknown";
  if (first.includes(":")) {
    return first.split(":").slice(0, 4).join(":").toLowerCase();
  }
  return first.toLowerCase();
}

/** In-memory fixed-window limiter: `limit` hits per `windowMs` per key. */
export class RateLimiter {
  constructor(limit = RATE_LIMIT, windowMs = RATE_WINDOW_MS, now = Date.now) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.now = now;
    this.buckets = new Map();
  }

  /** @param {string} key @returns {boolean} */
  allow(key) {
    const t = this.now();
    const bucket = this.buckets.get(key);
    if (!bucket || t >= bucket.resetAt) {
      this.buckets.set(key, { count: 1, resetAt: t + this.windowMs });
      return true;
    }
    if (bucket.count >= this.limit) return false;
    bucket.count += 1;
    return true;
  }
}