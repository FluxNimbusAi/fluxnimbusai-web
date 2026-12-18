// Shared CORS preflight, RFC RateLimit headers, and deterministic KZN-YYYYMMDD-SHA6 receipt helpers.
import { createHash } from "node:crypto";
import { applyAllowlistedCors } from "./wallet-behavior.js";

export const API_VERSION = "2026-12";
export const EXPOSED_HEADERS = "RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, RateLimit, Retry-After, Idempotency-Key, X-API-Version";

export function applyRateLimitHeaders(res, { limit = 60, remaining = 59, resetSeconds = 3600 } = {}) {
  const safeLimit = Math.max(1, Number(limit) || 60);
  const safeRemaining = Math.max(0, Math.min(safeLimit, Number.isFinite(Number(remaining)) ? Number(remaining) : safeLimit - 1));
  const safeReset = Math.max(1, Number(resetSeconds) || 3600);
  res.setHeader("RateLimit-Limit", String(safeLimit));
  res.setHeader("RateLimit-Remaining", String(safeRemaining));
  res.setHeader("RateLimit-Reset", String(safeReset));
  res.setHeader("RateLimit", `"default";r=${safeRemaining};t=${safeReset}`);
  res.setHeader("X-API-Version", API_VERSION);
}

export function applyContributionsCors(req, res) {
  applyAllowlistedCors(req, res, "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Expose-Headers", EXPOSED_HEADERS);
  res.setHeader("Cache-Control", "no-store");
  if (String(req?.method || "").toUpperCase() === "OPTIONS") {
    res.status(204).end?.();
    return true;
  }
  return false;
}

export function mintDeterministicKznReceipt(payload, now = new Date()) {
  const dt = now instanceof Date ? now : new Date(now);
  const ymd = dt.toISOString().slice(0, 10).replace(/-/g, "");
  const canonical = JSON.stringify({
    lane: String(payload?.lane || "KZN").trim().toUpperCase(),
    email: String(payload?.reply_email || "").trim().toLowerCase(),
    handle: String(payload?.handle || "").trim(),
    impact_class: String(payload?.impact_class || payload?.category || "docs_i18n").trim(),
    summary: String(payload?.summary || "").trim().slice(0, 500),
    idempotency_key: String(payload?.idempotency_key || "").trim(),
  });
  const sha6 = createHash("sha256").update(canonical).digest("hex").slice(0, 6).toUpperCase();
  return `KZN-${ymd}-${sha6}`;
}
