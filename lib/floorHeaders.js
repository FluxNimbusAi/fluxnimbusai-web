// HBS_Pass3.12c (HUMAN_GATE Ruling 2): Node ESM port of tanda-miniapp
// src/lib/server/floorHeaders.ts so every return branch of /api/wallet-behavior
// emits numeric X-TandaHBS-Verified-Floor plus safety and digest headers.

import { createHash, createHmac } from "node:crypto";

export const FOUNDER_EXCLUDED_ADDRESS = "0xb3d6c7745d84bcd845dbbc996994fe698dd171f8";
export const FOUNDER_FLOOR = "50.0";
export const FOUNDER_ROLE = "GENESIS_IDEATOR_OG";
export const FLOOR_HEADER = "X-TandaHBS-Verified-Floor";
export const FLOOR_BASIS_HEADER = "X-TandaHBS-Floor-Basis";
export const FLOOR_DIGEST_HEADER = "X-TandaHBS-Floor-Digest";
export const BAND_HEADER = "X-TandaHBS-Band";
export const ROLE_HEADER = "X-TandaHBS-Role";
export const DEGRADED_HEADER = "X-TandaHBS-Degraded";
export const QUARANTINED_HEADER = "X-TandaHBS-Quarantined";
export const EXPOSED_HEADERS = [
  FLOOR_HEADER,
  FLOOR_BASIS_HEADER,
  FLOOR_DIGEST_HEADER,
  BAND_HEADER,
  ROLE_HEADER,
  DEGRADED_HEADER,
  QUARANTINED_HEADER,
  "RateLimit-Policy",
  "RateLimit-Limit",
  "RateLimit-Remaining",
].join(", ");

const ADDR_RE = /^0x[a-fA-F0-9]{40}$/;

export function floorDigest(address, floor, band, role) {
  const fields = "address|floor|band|role";
  const msg = `${String(address || "").toLowerCase()}|${floor}|${band}|${role}`;
  const pepper = process.env.TANDAHBS_EVIDENCE_PEPPER;
  if (pepper) {
    return {
      alg: "hmac-sha256",
      digest: createHmac("sha256", pepper).update(msg).digest("hex"),
      fields,
    };
  }
  return {
    alg: "sha256",
    digest: createHash("sha256").update(msg).digest("hex"),
    fields,
  };
}

export function isFounderExcluded(address) {
  return String(address || "").toLowerCase() === FOUNDER_EXCLUDED_ADDRESS;
}

function readHeader(res, name) {
  if (!res || typeof res.getHeader !== "function") return undefined;
  return res.getHeader(name);
}

function mergeExposedHeaders(existing) {
  const parts = String(existing || "")
    .split(",")
    .map(function trimPart(p) {
      return p.trim();
    })
    .filter(Boolean);
  for (const h of EXPOSED_HEADERS.split(",")) {
    const trimmed = h.trim();
    if (!parts.some(function match(p) { return p.toLowerCase() === trimmed.toLowerCase(); })) {
      parts.push(trimmed);
    }
  }
  return parts.join(", ");
}

/**
 * Apply the TandaHBS floor header contract onto a Node/Vercel response object.
 * The founder wallet is pinned to 50.0 / B1 / GENESIS_IDEATOR_OG unconditionally.
 * Error or missing floor branches emit numeric "0.0" with basis "unavailable".
 */
export function applyNodeFloorContract(res, ctx = {}) {
  if (!res || typeof res.setHeader !== "function") return res;
  const rawAddr = ctx.address ? String(ctx.address).trim() : "";
  const addr = ADDR_RE.test(rawAddr) ? rawAddr.toLowerCase() : "";
  const founder = isFounderExcluded(addr);
  const status = Number.isFinite(ctx.status) ? ctx.status : Number(res.statusCode || 200);

  let floorVal = ctx.floor !== undefined && ctx.floor !== null ? String(ctx.floor) : "";
  let basisVal = ctx.basis ? String(ctx.basis) : "";
  let bandVal = ctx.band ? String(ctx.band) : "";
  let roleVal = ctx.role ? String(ctx.role) : "";
  let degradedVal = ctx.degraded !== undefined ? String(Boolean(ctx.degraded)) : "";
  let quarantinedVal = ctx.quarantined !== undefined ? String(Boolean(ctx.quarantined)) : "";

  if (founder) {
    floorVal = FOUNDER_FLOOR;
    roleVal = FOUNDER_ROLE;
    bandVal = "B1";
    quarantinedVal = "false";
    if (!basisVal) basisVal = "founder_neutral";
  } else if (!floorVal || !/^\d+(?:\.\d+)?$/.test(floorVal)) {
    floorVal = "0.0";
    if (!basisVal) basisVal = "unavailable";
  }

  if (!basisVal) basisVal = status >= 400 ? "unavailable" : "verified";
  if (!bandVal) bandVal = status >= 400 ? "unavailable" : "B1";
  if (!roleVal) roleVal = "none";
  if (!degradedVal) degradedVal = status >= 500 ? "true" : "false";
  if (!quarantinedVal) quarantinedVal = "false";

  res.setHeader(FLOOR_HEADER, floorVal);
  res.setHeader(FLOOR_BASIS_HEADER, basisVal);
  res.setHeader(BAND_HEADER, bandVal);
  res.setHeader(ROLE_HEADER, roleVal);
  res.setHeader(DEGRADED_HEADER, degradedVal);
  res.setHeader(QUARANTINED_HEADER, quarantinedVal);
  res.setHeader(
    "Access-Control-Expose-Headers",
    mergeExposedHeaders(readHeader(res, "Access-Control-Expose-Headers")),
  );

  if (addr) {
    const d = floorDigest(addr, floorVal, bandVal, roleVal);
    res.setHeader(FLOOR_DIGEST_HEADER, `${d.alg}=${d.digest}`);
  }

  res.setHeader("X-Content-Type-Options", "nosniff");
  if (!readHeader(res, "Cache-Control")) {
    res.setHeader("Cache-Control", "no-store");
  }
  return res;
}
