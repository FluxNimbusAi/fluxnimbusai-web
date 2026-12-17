// TandaHBS Trust Bureau Share Card OG generator (1200x630 PNG)
// GET /api/trust-og?q=<@username|0x...> -> scannable unbiased AI Swarm standing & Fair Escrow badge.
import { createHash } from "node:crypto";
import fs from "node:fs";
import satori from "satori";
import { Resvg } from "@resvg/resvg-js";
import { CANONICAL_EXEMPT_ADDRESSES } from "../lib/cso_hbs_shield.js";
import { qrSvg } from "../lib/qrSvg.js";
import { extractIpKey, inspectWalletBehavior, registerTestResetHook } from "./wallet-behavior.js";

const DEFAULT_SHOWCASE = "0x2cF606F6cA5a5159816AC3C55eed64c672e54a1b";
const FONT = Promise.resolve(fs.readFileSync(new URL("./fonts/Inter-Regular.ttf", import.meta.url)).buffer);

const OG_RATE_WINDOW_MS = 10 * 60 * 1000;
const OG_RATE_MAX_DISTINCT = 24;
const MAX_OG_RATE_BUCKETS = 2048;
const CANONICAL_EXEMPT_HANDLES = new Set(["builder", "harry", "samaltman", "vitalik.eth"]);
// O1-N1b: founder handle never stored raw — SHA-256 hash-compare only
// (matches api/wallet-behavior.js createHash("sha256") pattern).
const EXEMPT_HANDLE_SHA256 = new Set([
  "5ab516b1c511b93567119f56ff8800a2527b9fa09b2b9d5782bd78495095b010", // sha256("@samaltman")
  "54db644cb8034cff93fae5bafeb7e83cedbd7b5b5c6ae43a05be3d41b8c53f45", // owner morning closeout t_9d121181: founder handle hash-allow
]);
const _ogRateBuckets = new Map();

registerTestResetHook(() => {
  _ogRateBuckets.clear();
});

export function resetTrustOgRateForTests() {
  _ogRateBuckets.clear();
}

function isExemptOgTarget(rawQuery) {
  const q = String(rawQuery || "").trim().toLowerCase();
  if (!q) return true;
  if (CANONICAL_EXEMPT_ADDRESSES.has(q)) return true;
  const handle = q.replace(/^@+/, "");
  return (
    CANONICAL_EXEMPT_HANDLES.has(handle) ||
    EXEMPT_HANDLE_SHA256.has(createHash("sha256").update(String(handle)).digest("hex"))
  );
}

function enforceTrustOgRateFloor(ipKey, query, now = Date.now()) {
  if (!ipKey || isExemptOgTarget(query)) return;
  const normalizedTarget = String(query || "").trim().toLowerCase();
  const prev = _ogRateBuckets.get(ipKey);
  const active = new Map();
  if (prev) {
    for (const [target, ts] of prev.entries()) {
      if (now - ts < OG_RATE_WINDOW_MS) {
        active.set(target, ts);
      }
    }
  }
  if (!active.has(normalizedTarget) && active.size >= OG_RATE_MAX_DISTINCT) {
    _ogRateBuckets.set(ipKey, active);
    const err = new Error("OG badge render rate limit reached — retry in a few minutes.");
    err.statusCode = 429;
    err.code = "trust_og_rate_limited";
    throw err;
  }
  active.set(normalizedTarget, now);
  if (_ogRateBuckets.has(ipKey)) {
    _ogRateBuckets.delete(ipKey);
  } else if (_ogRateBuckets.size >= MAX_OG_RATE_BUCKETS) {
    const oldest = _ogRateBuckets.keys().next().value;
    if (oldest !== undefined) _ogRateBuckets.delete(oldest);
  }
  _ogRateBuckets.set(ipKey, active);
}

function shortAddr(addr) {
  const s = String(addr || "");
  return s.length > 16 ? `${s.slice(0, 8)}...${s.slice(-6)}` : s;
}

function isHardQuarantined(data) {
  return Boolean(
    data?.veto_zero === true ||
      data?.trust_score?.score_100 === 0 ||
      data?.posture === "quarantined_contract",
  );
}

function isAdvisoryOnlyCaution(data) {
  if (isHardQuarantined(data)) return false;
  const cautions = Array.isArray(data?.caution_indicators) ? data.caution_indicators : [];
  if (cautions.length === 0) return false;
  return cautions.every((c) => c?.severity === "advisory");
}

export function postureBadge(data) {
  const score = data?.trust_score?.score_100;
  const tag = typeof score === "number" ? ` · ${score}/100` : "";
  if (isHardQuarantined(data)) return `QUARANTINED${tag || " · 0/100"}`;
  if (data.posture === "founder_excluded") return `B1 · FOUNDER NEUTRAL${tag}`;
  if (isAdvisoryOnlyCaution(data)) return `${data.preview_band} · PUBLIC INFO${tag}`;
  if (data?.trust_score?.classification === "risky_caution") return `${data.preview_band} · CAUTION${tag}`;
  if (data.preview_band !== "B1") return `${data.preview_band} · CONTRIBUTION${tag}`;
  if (data.metrics.bills_settled > 0) return `${data.preview_band} · BUILDING${tag}`;
  if (data?.trust_score?.classification === "normal_use") return `${data.preview_band} · NORMAL USE${tag}`;
  return `${data.preview_band} · NEW${tag}`;
}

function cardTree(data) {
  const hardQuarantined = isHardQuarantined(data);
  const elevatedCaution =
    !hardQuarantined &&
    !isAdvisoryOnlyCaution(data) &&
    data?.trust_score?.classification === "risky_caution";
  const badgeColor = hardQuarantined || elevatedCaution ? "#ff7b9c" : data.preview_band !== "B1" ? "#7ee2a8" : "#38bdf8";
  const badgeBorder = hardQuarantined || elevatedCaution ? "#5c2233" : data.preview_band !== "B1" ? "#1f4733" : "#1f3a52";
  const col = (c) => ({
    type: "span",
    props: {
      style: {
        fontSize: c.s,
        color: c.c || "#e6edf3",
        letterSpacing: c.l || 0,
        ...(c.lh ? { lineHeight: c.lh } : {}),
      },
      children: c.t,
    },
  });

  const subjectLine = data.world_handle
    ? `${data.world_handle}  (${shortAddr(data.address)})`
    : shortAddr(data.address);

  const clsLabel = data?.trust_score?.classification_label || "Sovereign AI Trust";
  const chainsActive = data?.multichain_scan?.chains_active ?? 0;
  const chainsScanned = data?.multichain_scan?.chains_scanned ?? 6;
  const p1 = data?.two_part_score?.part1_wallet_usage?.score_100 ?? data?.trust_score?.score_100 ?? 50;
  const p2 = data?.two_part_score?.part2_tandabill_usage?.score_100 ?? 0;
  const irScore = data?.internal_hbs_rewards?.composite_score_100 ?? p1;
  const irBand = data?.internal_hbs_rewards?.internal_band || data.preview_band;
  const canaryZero = Boolean(data?.canary_zero_tanda || data?.tanda_river_utility?.canary_hba_excluded);
  const assurancePct = typeof data?.trust_score?.assurance_0_1 === "number" ? Math.round(data.trust_score.assurance_0_1 * 100) : null;
  const archetypeLbl = data?.historic_insights?.archetype_label || "";
  const comfortHeadline = hardQuarantined
    ? "Quarantined ($0 Cap) · Escrow Split Disabled"
    : `Fair Escrow Comfort: up to ${data.caps_usdc.human.toLocaleString("en-US")} USDC`;
  const tandaTag = hardQuarantined
    ? "$TANDA 0 (Quarantined)"
    : canaryZero
      ? "$TANDA 0 (Canary HBA)"
      : `$TANDA ${irScore}/100 (${irBand})`;
  const subLine = `${clsLabel} · Wallet ${p1}/100 · Coop ${p2}/100 · ${tandaTag}`;
  const metricsLine = `${chainsActive}/${chainsScanned} chains active${assurancePct !== null ? ` · Assurance ${assurancePct}%` : ""}${archetypeLbl ? ` · ${archetypeLbl}` : ""}`;
  const evidenceLine = `${data.metrics.bills_settled} settled · ${data.metrics.distinct_counterparties} peers · Guest ${data.caps_usdc.bistander.toLocaleString("en-US")} USDC · SHA-256 ${data.swarm_evaluation.evidence_sha256.slice(0, 12)}...`;
  const evalIso = typeof data?.evaluated_at === "string" && data.evaluated_at.length >= 16 ? data.evaluated_at : new Date().toISOString();
  const evalUtc = `${evalIso.slice(0, 16).replace("T", " ")} UTC`;
  const attestMode = data?.trust_attestation?.signature ? "EIP-712 Signed" : "Snapshot · Re-verify at checkout";
  const footerLine = `fluxnimbusai.com/tandabill/trust · ${evalUtc} · ${attestMode}`;

  return {
    type: "div",
    props: {
      style: {
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        background: "linear-gradient(160deg,#0d1117 0%,#101823 60%,#0d1420 100%)",
        color: "#e6edf3",
        fontFamily: "Inter",
        padding: "44px 64px 52px 64px",
        boxSizing: "border-box",
      },
      children: [
        {
          type: "div",
          props: {
            style: { display: "flex", alignItems: "center", gap: "18px" },
            children: [
              {
                type: "div",
                props: {
                  style: {
                    width: "54px",
                    height: "54px",
                    borderRadius: "16px",
                    background: "linear-gradient(135deg,#00AEEF 0%,#FF3E8A 100%)",
                    padding: "3px",
                    display: "flex",
                  },
                  children: [
                    {
                      type: "div",
                      props: {
                        style: {
                          width: "48px",
                          height: "48px",
                          borderRadius: "13px",
                          background: "#0b0d13",
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "center",
                        },
                        children: [
                          {
                            type: "span",
                            props: {
                              style: { fontSize: "26px", color: "#00AEEF", fontWeight: "700", lineHeight: 1 },
                              children: "T",
                            },
                          },
                        ],
                      },
                    },
                  ],
                },
              },
              col({ t: "TandaHBS Trust Score  ·  Sovereign AI Swarm", s: 26, c: "#c7d2dc" }),
              {
                type: "div",
                props: {
                  style: {
                    display: "flex",
                    alignItems: "center",
                    marginLeft: "auto",
                    fontSize: "22px",
                    color: badgeColor,
                    border: `2px solid ${badgeBorder}`,
                    borderRadius: "999px",
                    padding: "8px 22px",
                  },
                  children: [col({ t: postureBadge(data), s: 22, c: badgeColor })],
                },
              },
            ],
          },
        },
        {
          type: "div",
          props: {
            style: { display: "flex", flexDirection: "column", marginTop: "28px", gap: "12px" },
            children: [
              col({ t: subjectLine, s: 38, c: "#38bdf8", lh: 1.15 }),
              col({ t: comfortHeadline, s: 50, c: "#e6edf3", lh: 1.15 }),
              col({ t: subLine, s: 24, c: "#9fb0c0", lh: 1.3 }),
            ],
          },
        },
        {
          type: "div",
          props: {
            style: {
              display: "flex",
              flexDirection: "column",
              gap: "8px",
              marginTop: "auto",
              maxWidth: "840px",
            },
            children: [
              { type: "div", props: { style: { display: "flex" }, children: [col({ t: metricsLine, s: 21, c: "#7d8fa1" })] } },
              { type: "div", props: { style: { display: "flex" }, children: [col({ t: evidenceLine, s: 21, c: "#9fb0c0" })] } },
              { type: "div", props: { style: { display: "flex", marginTop: "4px" }, children: [col({ t: footerLine, s: 22, c: "#e6edf3" })] } },
            ],
          },
        },
      ],
    },
  };
}

export async function renderTrustOgCard(rawQuery, deps = {}, width = 1200) {
  const query = String(rawQuery || "").trim() || DEFAULT_SHOWCASE;
  if (deps.ipKey) {
    enforceTrustOgRateFloor(deps.ipKey, query, deps.now);
  }
  const data = await inspectWalletBehavior(query, {
    ...deps,
    callerKey: null,
    consumeQuota: false,
  });
  const font = await FONT;
  const svg = await satori(cardTree(data), {
    width: 1200,
    height: 630,
    fonts: [{ name: "Inter", data: font, weight: 400, style: "normal" }],
  });
  const q = qrSvg(data.share.report_url, { modulePx: 4 });
  const qrX = 1200 - 64 - q.size;
  const qrY = 630 - 54 - q.size;
  const withQr = svg.replace(
    "</svg>",
    `<g transform="translate(${qrX},${qrY})"><rect x="-10" y="-10" width="${q.size + 20}" height="${q.size + 20}" rx="14" fill="#ffffff"/>${q.svg}</g></svg>`,
  );
  const png = Buffer.from(new Resvg(withQr, { fitTo: { mode: "width", value: width } }).render().asPng());
  return {
    png,
    gradientMasked: Boolean(data?.cso_shield?.gradient_masked),
    degraded: Boolean(data?.degraded),
  };
}

export async function renderTrustOgPng(rawQuery, deps = {}, width = 1200) {
  const { png } = await renderTrustOgCard(rawQuery, deps, width);
  return png;
}

export default async function handler(req, res, deps = {}) {
  let raw = "";
  if (req?.query && typeof req.query === "object") {
    raw = String(req.query.q || req.query.address || req.query.wallet || req.query.username || "");
  }
  if (!raw && typeof req?.url === "string") {
    try {
      const parsed = new URL(req.url, "https://fluxnimbusai.com");
      raw =
        parsed.searchParams.get("q") ||
        parsed.searchParams.get("address") ||
        parsed.searchParams.get("wallet") ||
        parsed.searchParams.get("username") ||
        "";
    } catch {
      raw = "";
    }
  }
  const ipKey = `ip:${extractIpKey(req)}`;
  try {
    const { png, gradientMasked, degraded } = await renderTrustOgCard(raw, {
      ...deps,
      ipKey,
      source: "trust-og",
    });
    res.setHeader("Content-Type", "image/png");
    res.setHeader(
      "Cache-Control",
      gradientMasked || degraded
        ? "private, no-store"
        : "public, max-age=120, s-maxage=300, stale-while-revalidate=600",
    );
    res.status(200).send(png);
  } catch (err) {
    res.setHeader("Cache-Control", "no-store");
    const allowed = new Set([400, 404, 429, 502]);
    const status = allowed.has(err?.statusCode) ? err.statusCode : 500;
    const payload = { error: status === 500 ? "render_failed" : err.message };
    if (err?.code) payload.code = err.code;
    if (err?.tier) payload.tier = err.tier;
    res.status(status).json(payload);
  }
}
