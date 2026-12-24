/**
 * Wave COMMS-1A2B2 — Security appeal endpoint (fluxnimbusai-web edge).
 *
 * ESM Vercel handler. POST-only; screens message via airlock_normalizer_v2,
 * recovers signer with ethers.verifyMessage, rate-limits per wallet hash at
 * 3 appeals / 24h, and returns a zero-PII JSON receipt (HTTP 202).
 */

import { verifyMessage } from "ethers";
import { createHash } from "node:crypto";
import { screenPayload, saltedHash16 } from "../lib/airlock_normalizer_v2.js";

const WALLET_RE = /^0x[a-fA-F0-9]{40}$/;
const SIGNATURE_RE = /^0x[0-9a-fA-F]+$/;
const MAX_BODY_BYTES = 8192;
const APPEAL_WINDOW_MS = 24 * 60 * 60 * 1000;
const APPEAL_MAX_PER_WINDOW = 3;

// In-memory rate-limit store: wallet_hash -> [timestamps]
const appealLedger = new Map();

function pruneWindow(walletHash) {
  const now = Date.now();
  const cutoff = now - APPEAL_WINDOW_MS;
  const entries = appealLedger.get(walletHash);
  if (!entries) return [];
  const fresh = entries.filter((ts) => ts > cutoff);
  if (fresh.length === 0) {
    appealLedger.delete(walletHash);
    return [];
  }
  appealLedger.set(walletHash, fresh);
  return fresh;
}

function checkRateLimit(walletHash) {
  const fresh = pruneWindow(walletHash);
  if (fresh.length >= APPEAL_MAX_PER_WINDOW) {
    return false;
  }
  fresh.push(Date.now());
  appealLedger.set(walletHash, fresh);
  return true;
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(payload);
}

async function readBody(req) {
  if (req?.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return req.body;
    const raw = String(req.body);
    if (Buffer.byteLength(raw, "utf8") > MAX_BODY_BYTES) {
      throw Object.assign(new Error("payload_too_large"), { code: 413 });
    }
    return JSON.parse(raw);
  }
  const chunks = [];
  let total = 0;
  for await (const ch of req) {
    const buf = typeof ch === "string" ? Buffer.from(ch) : ch;
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw Object.assign(new Error("payload_too_large"), { code: 413 });
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  return JSON.parse(raw);
}

export default async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.setHeader("Allow", "POST, OPTIONS");
    res.end();
    return;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, code: "ERR_METHOD_NOT_ALLOWED" });
    return;
  }

  let body;
  try {
    body = await readBody(req);
  } catch (err) {
    if (err && err.code === 413) {
      sendJson(res, 413, { ok: false, code: "ERR_PAYLOAD_TOO_LARGE" });
    } else {
      sendJson(res, 400, { ok: false, code: "ERR_BAD_REQUEST" });
    }
    return;
  }

  const wallet = typeof body?.wallet === "string" ? body.wallet.trim() : "";
  const message = typeof body?.message === "string" ? body.message : "";
  const signature = typeof body?.signature === "string" ? body.signature.trim() : "";

  if (!WALLET_RE.test(wallet) || message.length === 0 || !SIGNATURE_RE.test(signature)) {
    sendJson(res, 400, { ok: false, code: "ERR_INVALID_FIELDS" });
    return;
  }

  // Airlock screen before any state mutation.
  const screen = screenPayload({ message });
  if (screen.action === "block") {
    sendJson(res, screen.status || 422, { ok: false, code: screen.code || "ERR_AIRLOCK_BLOCKED" });
    return;
  }

  // Signer recovery.
  let recovered;
  try {
    recovered = verifyMessage(message, signature);
  } catch {
    recovered = null;
  }
  if (!recovered || recovered.toLowerCase() !== wallet.toLowerCase()) {
    sendJson(res, 401, { ok: false, code: "AUTH_REQUIRED" });
    return;
  }

  // Rate limit keyed by salted wallet hash (zero-PII).
  const walletHash = saltedHash16(wallet.toLowerCase(), "HMAC_PEPPER");
  if (!checkRateLimit(walletHash)) {
    sendJson(res, 429, { ok: false, code: "ERR_APPEAL_RATE_LIMITED" });
    return;
  }

  // Deterministic appeal id from wallet hash + timestamp (zero-PII).
  const appealId = createHash("sha256")
    .update(`${walletHash}:${Date.now()}`)
    .digest("hex")
    .slice(0, 16);

  sendJson(res, 202, {
    ok: true,
    schema: "tanda-security-appeal/v1",
    appeal_id: appealId,
    wallet_hash: walletHash,
    status: "QUEUED_HUMAN_GATE",
    pii_bytes: 0,
  });
}