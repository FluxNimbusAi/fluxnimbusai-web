// Settled Card OG generator (v1) - ADR-ESC-001 Proof of Value surface
// GET /api/og?bill=B|C|DF1|<0x_settled_address> -> 1200x630 PNG share card for a SETTLED mainnet bill.
// Data law (swarm): every figure copied from proofs/mainnet480_settlement_receipts.json
// (FluxNimbusAi/tanda) and RPC-verified txs - never from memory. Regenerate
// BILL dataset via scripts when new bills settle; unknown bill -> 404, never a fake.
import satori from "satori";
import { Resvg } from "@resvg/resvg-js";
import { qrSvg } from "../lib/qrSvg.js"; // wave-9: zero-dep pure-JS ISO-18004 SVG QR

import fs from "fs";
const FONT = Promise.resolve(fs.readFileSync(new URL("./fonts/Inter-Regular.ttf", import.meta.url)).buffer);

// ground truth, 2026-12-08, chain 480 (files: proofs/mainnet480_settlement_receipts.json + proofs/mainnet480_d1_refund_receipt.json)
const BILLS = {
  B: { headline: "Dinner, split 2 ways. $0.10\u00A0each :  settled in USDC.", sub: "Nobody chased anybody. It just settled.",
       tx: "0x42a0...adbb", block: 38531701, seats: "2 of 2 seats confirmed", when: "settled in full", badge: "SETTLED" },
  C: { headline: "The trip tab, squared. $0.04\u00A0each :  settled in WLD.", sub: "Held by the bill itself, not by a person.",
       tx: "0xdd72...a603", block: 38531729, seats: "2 of 2 seats confirmed", when: "settled in full", badge: "SETTLED" },
  DF1: { headline: "Lunch split 2 ways. $0.25\u00A0each :  settled in USDC.", sub: "Claimed per seat via claimSettlement(). Nobody chased anybody.",
       tx: "0x614b...54f8", block: 38589365, seats: "2 of 2 seats confirmed", when: "settled in full", badge: "SETTLED" },
  D1: { headline: "72h self-rescue proven. 0.10\u00A0USDC returned in full.", sub: "Returned via permissionless refundExpired() on Chain 480. Zero custody.",
       tx: "0xa5f9...d0fc", block: 38666680, seats: "Escrow drained · 0.10 USDC refunded", when: "self-rescued", badge: "REFUNDED" },
  STUDIO: { headline: "FluxNimbusAi: Sovereign AI Studio & TandaHBS Oracle", sub: "Whitepaper v3.6.1 (50/50 Proofs) · 12 Zero-Key MCP Tools · $0.00 Split Fee",
       tx: "PoH Root", block: "480", seats: "6-Chain 7-Asset x402 Leases", when: "live", badge: "MCP 1.1.0" },
};

const ADDR = {
  B: "0xabe5154c7dab3ef075abf656f4becabbd554208e",
  C: "0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f",
  DF1: "0xc0901cfd785c31dcb7c4f93620f46ead11910222",
  D1: "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe",
  STUDIO: "https://fluxnimbusai.com/mcp",
};

const ALIASES = {
  "DF-1": "DF1",
  "D-1": "D1",
  "0XABE5154C7DAB3EF075ABF656F4BECABBD554208E": "B",
  "0XB9004D09003B1BE5EE6D0D6D5A9F2781A956283F": "C",
  "0XC0901CFD785C31DCB7C4F93620F46EAD11910222": "DF1",
  "0XFC584EB1E11F32BD9794FF5CAC67486D6E33E7FE": "D1",
};

function resolveBillKey(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "DF1";
  const key = trimmed.toUpperCase();
  const canonical = ALIASES[key] || key;
  return BILLS[canonical] ? canonical : null;
}

function tree(b) {
  const isRefund = b.badge === "REFUNDED";
  const badgeColor = isRefund ? "#38bdf8" : "#7ee2a8";
  const badgeBorder = isRefund ? "#1f3a52" : "#1f3a2f";
  const col = c => ({ type: "span", props: { style: { fontSize: c.s, color: c.c || "#e6edf3", letterSpacing: c.l || 0, ...(c.lh ? { lineHeight: c.lh } : {}) }, children: c.t } });
  return { type: "div", props: { style: { width: "100%", height: "100%", display: "flex", flexDirection: "column", background: "linear-gradient(160deg,#0d1117 0%,#101823 60%,#0d1420 100%)", color: "#e6edf3", fontFamily: "Inter", padding: "44px 64px", boxSizing: "border-box" }, children: [
    { type: "div", props: { style: { display: "flex", alignItems: "center", gap: "18px" }, children: [
      { type: "div", props: { style: { width: "54px", height: "54px", borderRadius: "16px", background: "linear-gradient(135deg,#ff4d8d 0%,#38bdf8 100%)", padding: "3px", display: "flex" }, children: [ { type: "div", props: { style: { width: "48px", height: "48px", borderRadius: "13px", background: "#0b0d13", display: "flex", alignItems: "center", justifyContent: "center" }, children: [ { type: "span", props: { style: { fontSize: "26px", color: "#ff4d8d", fontWeight: "700", lineHeight: 1 }, children: "T" } } ] } } ] } },
      col({ t: "TandaBill", s: 34, l: 1 }),
      { type: "div", props: { style: { display: "flex", alignItems: "center", marginLeft: "auto", fontSize: "26px", color: badgeColor, border: "2px solid " + badgeBorder, borderRadius: "999px", padding: "10px 26px" }, children: [col({ t: b.badge || "SETTLED", s: 26, c: badgeColor })] } } ] } },
    { type: "div", props: { style: { display: "flex", flexDirection: "column", marginTop: "32px", gap: "14px" }, children: [
      col({ t: b.headline, s: 60, lh: 1.15 }), col({ t: b.sub, s: 29, c: "#9fb0c0", lh: 1.28 }) ] } },
    { type: "div", props: { style: { display: "flex", flexDirection: "column", gap: "8px", marginTop: "auto", maxWidth: "860px" }, children: [
      { type: "div", props: { style: { display: "flex" }, children: [col({ t: b.seats + " \u00b7 block " + String(b.block) + " \u00b7 tx " + b.tx, s: 23, c: "#7d8fa1" })] } },
      { type: "div", props: { style: { display: "flex" }, children: [col({ t: "Fee paid to TandaBill: $0.00 (0 bps)", s: 23, c: "#9fb0c0" })] } },
      { type: "div", props: { style: { display: "flex" }, children: [col({ t: "Per-seat claimSettlement() \u00b7 72h refundExpired() self-rescue", s: 21, c: "#6e8092" })] } },
      { type: "div", props: { style: { display: "flex", marginTop: "4px" }, children: [col({ t: "tandabill.world \u00b7 scan the code, verify the chain", s: 23, c: "#e6edf3" })] } },
    ] } },
  ] } };
}

// Single source of render truth: the live endpoint AND scripts/render_cards.mjs
// call this same function, so committed artifacts can never drift from prod bytes
// again (root cause of the 2026-12-05 vis5 manual re-pin).
export async function renderCardPng(bill, width = 1200) {
  const key = resolveBillKey(bill);
  if (!key) throw new Error("unknown bill");
  const font = await FONT;
  const svg = await satori(tree(BILLS[key]), { width: 1200, height: 630, fonts: [{ name: "Inter", data: font, weight: 400, style: "normal" }] });
  // Wave-9 QR panel: the card links straight to the on-chain proof page for THIS bill.
  // qrSvg = pure ISO-18004 (byte mode, ECC-L, mask 0), zero deps, jsQR-decode verified.
  const q = qrSvg(key === "STUDIO" ? "https://fluxnimbusai.com/mcp" : "https://worldscan.org/address/" + (ADDR[key] || String(key)), { modulePx: 4 });
  const qrX = 1200 - 64 - q.size, qrY = 630 - 48 - q.size;
  const withQr = svg.replace("</svg>", `<g transform="translate(${qrX},${qrY})"><rect x="-10" y="-10" width="${q.size + 20}" height="${q.size + 20}" rx="14" fill="#ffffff"/>${q.svg}</g></svg>`);
  return Buffer.from(new Resvg(withQr, { fitTo: { mode: "width", value: width } }).render().asPng());
}

export default async function handler(req, res) {
  let key;
  if (!String(req.query.bill || "").trim() && String(req.query.mode || "").toLowerCase() === "studio") {
    key = "STUDIO";
  } else {
    key = resolveBillKey(req.query.bill);
  }
  if (!key) { res.status(404).json({ error: "no settled bill by that id" }); return; }
  try {
    const png = await renderCardPng(key, 1200);
    res.setHeader("Content-Type", "image/png");
    res.setHeader("Cache-Control", "public, max-age=600, s-maxage=3600, stale-while-revalidate=86400");
    res.status(200).send(png);
  } catch (e) { res.status(500).json({ error: "render_failed" }); }
}
