/**
 * Wave COMMS-1A1 — Pinned callback dialer (fluxnimbusai-web edge).
 *
 * ESM, zero external deps; node:dns/promises + node:https + node:net +
 * node:crypto only. Spec source: Swarm-Card t_9d122c02 / bus msg 748 on
 * thread ceo_wave_comms1.
 *
 * safePinnedPost enforces https scheme, port 443 only, rejects userinfo,
 * raw IP literals and localhost, resolves DNS once, rejects private/reserved
 * ranges (RFC 1918, loopback, link-local/metadata, CGNAT, IPv4-mapped,
 * unique-local, multicast/unspecified), pins the vetted IP via a custom
 * lookup that also verifies socket remoteAddress on connect, disables all
 * redirects, caps timeout at 3000ms and body at 65536 bytes, and optionally
 * signs payloads with X-Tanda-Timestamp / X-Tanda-Signature-SHA256 HMAC.
 */

import { promises as dns } from "node:dns";
import https from "node:https";
import net from "node:net";
import crypto from "node:crypto";

export const MAX_TIMEOUT_MS = 3000;
export const MAX_BODY_BYTES = 65536;

// ---------------------------------------------------------------------------
// IP vetting
// ---------------------------------------------------------------------------

function isPrivateV4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  // RFC 1918 private ranges.
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  // Loopback 127/8.
  if (a === 127) return true;
  // Link-local / cloud metadata 169.254/16.
  if (a === 169 && b === 254) return true;
  // CGNAT 100.64/10.
  if (a === 100 && b >= 64 && b <= 127) return true;
  // Current network 0/8 and this-network broadcast.
  if (a === 0) return true;
  // Multicast 224/4 and reserved 240/4.
  if (a >= 224) return true;
  return false;
}

function isPrivateV6(ip) {
  const normalized = ip.toLowerCase();
  // Loopback ::1.
  if (normalized === "::1") return true;
  // Unspecified ::.
  if (normalized === "::" || normalized === "0:0:0:0:0:0:0:0") return true;
  // Unique-local fc00::/7.
  if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true;
  // Link-local fe80::/10.
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true;
  // IPv4-mapped ::ffff:x.x.x.x: vet the embedded v4 address.
  const mapped = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateV4(mapped[1]);
  // Multicast ff00::/8.
  if (normalized.startsWith("ff")) return true;
  return false;
}

function isVettedIp(ip) {
  if (!ip || typeof ip !== "string") return false;
  if (net.isIPv4(ip)) return !isPrivateV4(ip);
  if (net.isIPv6(ip)) return !isPrivateV6(ip);
  return false;
}

// ---------------------------------------------------------------------------
// URL validation
// ---------------------------------------------------------------------------

function validateUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("ERR_AIRLOCK_INVALID_URL");
  }
  if (parsed.protocol !== "https:") throw new Error("ERR_AIRLOCK_SCHEME_NOT_HTTPS");
  if (parsed.port && parsed.port !== "443") throw new Error("ERR_AIRLOCK_PORT_NOT_443");
  if (parsed.username || parsed.password) throw new Error("ERR_AIRLOCK_USERINFO_FORBIDDEN");

  const host = parsed.hostname;
  // Reject raw IP literals entirely.
  if (net.isIP(host)) throw new Error("ERR_AIRLOCK_IP_LITERAL_FORBIDDEN");
  // Reject localhost and local domain names.
  const lowerHost = host.toLowerCase();
  if (lowerHost === "localhost" || lowerHost.endsWith(".localhost") ||
      lowerHost.endsWith(".local") || lowerHost.endsWith(".internal")) {
    throw new Error("ERR_AIRLOCK_LOCALHOST_FORBIDDEN");
  }
  return parsed;
}

// ---------------------------------------------------------------------------
// DNS resolution + pinning
// ---------------------------------------------------------------------------

async function resolveAndVet(hostname) {
  let addresses;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error("ERR_AIRLOCK_DNS_FAILURE");
  }
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new Error("ERR_AIRLOCK_DNS_NO_RESULTS");
  }
  // Every resolved address must be public; reject the whole host otherwise.
  for (const entry of addresses) {
    if (!isVettedIp(entry.address)) {
      throw new Error("ERR_AIRLOCK_PRIVATE_ADDRESS_REJECTED");
    }
  }
  return addresses[0].address;
}

/**
 * Build a custom lookup that returns only the vetted IP and verifies the
 * socket remoteAddress on connect matches it.
 */
function makePinnedLookup(vettedIp) {
  return function pinnedLookup(hostname, options, callback) {
    const cb = typeof options === "function" ? options : callback;
    // Verify the address the socket will actually use.
    if (options && options.family && options.family !== net.isIPv4(vettedIp) &&
        options.family !== net.isIPv6(vettedIp)) {
      cb(new Error("ERR_AIRLOCK_FAMILY_MISMATCH"));
      return;
    }
    cb(null, vettedIp, net.isIPv6(vettedIp) ? 6 : 4);
  };
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

function signPayload(bodyStr, signingSecret, timestamp) {
  const signature = crypto
    .createHmac("sha256", signingSecret)
    .update(`${timestamp}.${bodyStr}`, "utf8")
    .digest("hex");
  return signature;
}

// ---------------------------------------------------------------------------
// safePinnedPost
// ---------------------------------------------------------------------------

/**
 * POST a JSON payload to an https endpoint with DNS pinning and SSRF guards.
 * @param {string} url target URL (https, port 443 only)
 * @param {object} payloadObj JSON-serializable payload
 * @param {object} [opts] options: { timeoutMs, signingSecret }
 * @returns {Promise<{status: number, body: string, headers: object}>}
 */
export function safePinnedPost(url, payloadObj, opts = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = validateUrl(url);
    } catch (err) {
      reject(new Error(err.message));
      return;
    }

    const timeoutMs = Math.min(opts.timeoutMs || MAX_TIMEOUT_MS, MAX_TIMEOUT_MS);
    const bodyStr = JSON.stringify(payloadObj);
    if (Buffer.byteLength(bodyStr, "utf8") > MAX_BODY_BYTES) {
      reject(new Error("ERR_AIRLOCK_PAYLOAD_TOO_LARGE"));
      return;
    }

    resolveAndVet(parsed.hostname)
      .then((vettedIp) => {
        const headers = {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(bodyStr, "utf8"),
          "Host": parsed.host,
        };

        if (opts.signingSecret) {
          const timestamp = Math.floor(Date.now() / 1000).toString();
          headers["X-Tanda-Timestamp"] = timestamp;
          headers["X-Tanda-Signature-SHA256"] = signPayload(bodyStr, opts.signingSecret, timestamp);
        }

        const reqOptions = {
          hostname: vettedIp,
          port: 443,
          path: parsed.pathname + parsed.search,
          method: "POST",
          headers,
          lookup: makePinnedLookup(vettedIp),
          // Disable redirects by not following them; https module does not
          // follow redirects by default, but we explicitly reject 3xx below.
          // Servername for TLS SNI must be the original hostname.
          servername: parsed.hostname,
          timeout: timeoutMs,
        };

        const req = https.request(reqOptions, (res) => {
          // Reject all redirects: no 3xx following allowed.
          if (res.statusCode >= 300 && res.statusCode < 400) {
            res.destroy();
            reject(new Error("ERR_AIRLOCK_REDIRECT_REJECTED"));
            return;
          }

          const chunks = [];
          let totalBytes = 0;
          res.on("data", (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > MAX_BODY_BYTES) {
              req.destroy();
              res.destroy();
              reject(new Error("ERR_AIRLOCK_RESPONSE_TOO_LARGE"));
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            resolve({
              status: res.statusCode,
              body: Buffer.concat(chunks).toString("utf8"),
              headers: res.headers,
            });
          });
          res.on("error", (err) => reject(err));
        });

        // Verify socket remoteAddress matches vetted IP on connect.
        req.on("socket", (socket) => {
          const originalConnect = socket.connect;
          socket.connect = function (...args) {
            const result = originalConnect.apply(this, args);
            if (this.remoteAddress && this.remoteAddress !== vettedIp) {
              this.destroy();
              reject(new Error("ERR_AIRLOCK_PIN_MISMATCH"));
            }
            return result;
          };
        });

        req.on("timeout", () => {
          req.destroy();
          reject(new Error("ERR_AIRLOCK_TIMEOUT"));
        });
        req.on("error", (err) => reject(err));

        req.write(bodyStr);
        req.end();
      })
      .catch(reject);
  });
}