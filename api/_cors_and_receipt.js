// Shared CORS preflight and deterministic KZN-YYYYMMDD-SHA6 receipt helpers.
import { createHash } from "node:crypto";
import { applyAllowlistedCors } from "./wallet-behavior.js";

export function applyContributionsCors(req, res) {
  applyAllowlistedCors(req, res, "GET, POST, OPTIONS");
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
  });
  const sha6 = createHash("sha256").update(canonical).digest("hex").slice(0, 6).toUpperCase();
  return `KZN-${ymd}-${sha6}`;
}
