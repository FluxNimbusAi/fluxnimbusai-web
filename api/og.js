// Settled Card OG generator (v2) — Living Receipt + ISO-18004 SVG QR + Chain-480 proof pills
// GET /api/og?bill=B|C|DF1|<0x_settled_address> -> 1200x630 PNG share card for a SETTLED mainnet bill.
// Data law (swarm): every figure copied from proofs/mainnet480_settlement_receipts.json
// (FluxNimbusAi/tanda) and RPC-verified txs — never from memory. Unknown bill -> 404, never a fake.
import satori from "satori";
import { Resvg } from "@resvg/resvg-js";
import fs from "fs";

const FONT = Promise.resolve(fs.readFileSync(new URL("./fonts/Inter-Regular.ttf", import.meta.url)).buffer);

// ground truth, 2026-12-06, chain 480 (file: proofs/mainnet480_settlement_receipts.json)
const BILLS = {
  B: {
    address: "0xabe5154c7dab3ef075abf656f4becabbd554208e",
    headline: "Dinner, split 2 ways. $0.10\u00A0each \u2014 settled in USDC.",
    sub: "Nobody chased anybody. It just settled.",
    seats: "2 / 2 confirmed",
    block: "38,531,701",
    tx: "0x42a0...adbb",
    fee: "$0.00 (0 bps)",
  },
  C: {
    address: "0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f",
    headline: "The trip tab, squared. $0.04\u00A0each \u2014 settled in WLD.",
    sub: "Held by the bill itself, not by a person.",
    seats: "2 / 2 confirmed",
    block: "38,531,729",
    tx: "0xdd72...a603",
    fee: "$0.00 (0 bps)",
  },
  DF1: {
    address: "0xc0901cFD785c31DCB7c4f93620f46EAd11910222",
    headline: "Lunch split 2 ways. $0.25\u00A0each \u2014 settled in USDC.",
    sub: "Claimed per seat via claimSettlement(). Nobody chased anybody.",
    seats: "2 / 2 confirmed",
    block: "38,589,365",
    tx: "0x614b...54f8",
    fee: "$0.00 (0 bps)",
  },
};

const ALIASES = {
  "DF-1": "DF1",
  "0XABE5154C7DAB3EF075ABF656F4BECABBD554208E": "B",
  "0XB9004D09003B1BE5EE6D0D6D5A9F2781A956283F": "C",
  "0XC0901CFD785C31DCB7C4F93620F46EAD11910222": "DF1",
};

function resolveBillKey(raw) {
  const key = String(raw || "").trim().toUpperCase();
  const canonical = ALIASES[key] || key;
  return BILLS[canonical] ? canonical : null;
}

// Pure-JS ISO/IEC 18004 Byte-mode QR encoder (Versions 1..5, EC Level L, single RS block)
const QR_VERSIONS_L = [
  { ver: 1, size: 21, total: 26, ec: 7, data: 19 },
  { ver: 2, size: 25, total: 44, ec: 10, data: 34 },
  { ver: 3, size: 29, total: 70, ec: 15, data: 55 },
  { ver: 4, size: 33, total: 100, ec: 20, data: 80 },
  { ver: 5, size: 37, total: 134, ec: 26, data: 108 },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_EXP[i + 255] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
}

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecCount) {
  let g = [1];
  for (let i = 0; i < ecCount; i++) {
    const next = new Array(g.length + 1).fill(0);
    const root = GF_EXP[i];
    for (let j = 0; j < g.length; j++) {
      next[j] ^= g[j];
      next[j + 1] ^= gfMul(g[j], root);
    }
    g = next;
  }
  return g;
}

function rsEncodeBlock(dataBytes, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(dataBytes.length + ecCount);
  rem.set(dataBytes);
  for (let i = 0; i < dataBytes.length; i++) {
    const factor = rem[i];
    if (factor !== 0) {
      for (let j = 0; j < gen.length; j++) {
        rem[i + j] ^= gfMul(gen[j], factor);
      }
    }
  }
  return rem.slice(dataBytes.length);
}

function encodeQrCodewords(bytes, spec) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, 8);
  for (const byte of bytes) pushBits(byte, 8);
  const maxBits = spec.data * 8;
  for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(spec.data);
  for (let i = 0; i < bits.length / 8; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    data[i] = b;
  }
  const padBytes = [0xec, 0x11];
  for (let i = bits.length / 8, p = 0; i < spec.data; i++, p++) {
    data[i] = padBytes[p % 2];
  }
  const ec = rsEncodeBlock(data, spec.ec);
  const out = new Uint8Array(spec.total);
  out.set(data);
  out.set(ec, data.length);
  return out;
}

function buildFunctionGrid(ver, size) {
  const grid = Array.from({ length: size }, () => new Int8Array(size));
  const reserved = Array.from({ length: size }, () => new Uint8Array(size));

  const setFixed = (r, c, v) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      grid[r][c] = v ? 1 : 0;
      reserved[r][c] = 1;
    }
  };

  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inInner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        const dark = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 && (inOuter || inInner);
        setFixed(r, c, dark);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  if (ver >= 2) {
    const center = size - 7;
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
        setFixed(center + dr, center + dc, dark);
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    setFixed(6, i, i % 2 === 0);
    setFixed(i, 6, i % 2 === 0);
  }

  // Dark module
  setFixed(size - 8, 8, 1);

  // Reserve format info strips
  for (let i = 0; i < 9; i++) {
    if (i !== 6) reserved[8][i] = 1;
    if (i !== 6) reserved[i][8] = 1;
  }
  for (let i = size - 8; i < size; i++) {
    reserved[8][i] = 1;
    if (i >= size - 7) reserved[i][8] = 1;
  }

  return { grid, reserved };
}

function qrMaskFn(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function qrFormatBits(mask) {
  const data = (0b01 << 3) | mask; // EC level L = 01
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function writeFormatInfo(grid, size, mask) {
  const fmt = qrFormatBits(mask);
  for (let i = 0; i < 15; i++) {
    const bit = (fmt >> i) & 1;
    // Around top-left finder
    if (i < 6) grid[i][8] = bit;
    else if (i < 8) grid[i + 1][8] = bit;
    else if (i === 8) grid[8][7] = bit;
    else grid[8][14 - i] = bit;
    // Top-right & bottom-left copies
    if (i < 8) grid[8][size - 1 - i] = bit;
    else grid[size - 15 + i][8] = bit;
  }
}

function penaltyScore(grid, size) {
  let pen = 0;
  // N1: horizontal & vertical runs >= 5
  for (let r = 0; r < size; r++) {
    let runColor = grid[r][0], runLen = 1;
    let cColor = grid[0][r], cLen = 1;
    for (let c = 1; c < size; c++) {
      if (grid[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) pen += 3 + (runLen - 5);
        runColor = grid[r][c];
        runLen = 1;
      }
      if (grid[c][r] === cColor) {
        cLen++;
      } else {
        if (cLen >= 5) pen += 3 + (cLen - 5);
        cColor = grid[c][r];
        cLen = 1;
      }
    }
    if (runLen >= 5) pen += 3 + (runLen - 5);
    if (cLen >= 5) pen += 3 + (cLen - 5);
  }
  // N2: 2x2 same-color blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = grid[r][c];
      if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) pen += 3;
    }
  }
  // N3: finder-like patterns 1:1:3:1:1 with 4 white modules on either side
  const hasFinderLike = (line) => {
    let count = 0;
    for (let i = 0; i <= size - 11; i++) {
      const a = line[i] === 1 && line[i + 1] === 0 && line[i + 2] === 1 && line[i + 3] === 1 &&
        line[i + 4] === 1 && line[i + 5] === 0 && line[i + 6] === 1 &&
        line[i + 7] === 0 && line[i + 8] === 0 && line[i + 9] === 0 && line[i + 10] === 0;
      const b = line[i] === 0 && line[i + 1] === 0 && line[i + 2] === 0 && line[i + 3] === 0 &&
        line[i + 4] === 1 && line[i + 5] === 0 && line[i + 6] === 1 && line[i + 7] === 1 &&
        line[i + 8] === 1 && line[i + 9] === 0 && line[i + 10] === 1;
      if (a || b) count++;
    }
    return count;
  };
  const colBuf = new Int8Array(size);
  for (let r = 0; r < size; r++) {
    pen += 40 * hasFinderLike(grid[r]);
    for (let c = 0; c < size; c++) colBuf[c] = grid[c][r];
    pen += 40 * hasFinderLike(colBuf);
  }
  // N4: dark ratio deviation
  let dark = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) dark += grid[r][c];
  }
  const pct = (dark * 100) / (size * size);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  pen += k * 10;
  return pen;
}

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_VERSIONS_L.find((s) => bytes.length + 2 <= s.data);
  if (!spec) throw new Error(`QR payload too long: ${bytes.length} bytes`);
  const codewords = encodeQrCodewords(bytes, spec);
  const { grid: baseGrid, reserved } = buildFunctionGrid(spec.ver, spec.size);

  // Place codeword bits in bottom-up/top-down 2-col zigzag
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let col = spec.size - 1; col >= 1; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < spec.size; step++) {
      const r = upward ? spec.size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (!reserved[r][c]) {
          let bit = 0;
          if (bitIdx < totalBits) {
            bit = (codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
            bitIdx++;
          }
          baseGrid[r][c] = bit;
        }
      }
    }
    upward = !upward;
  }

  let bestMask = 0;
  let bestScore = Infinity;
  let bestGrid = null;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = baseGrid.map((row) => new Int8Array(row));
    for (let r = 0; r < spec.size; r++) {
      for (let c = 0; c < spec.size; c++) {
        if (!reserved[r][c] && qrMaskFn(mask, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    writeFormatInfo(candidate, spec.size, mask);
    const score = penaltyScore(candidate, spec.size);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestGrid = candidate;
    }
  }
  return { size: spec.size, mask: bestMask, grid: bestGrid };
}

function qrSvgElement(url, pxSize) {
  const { size, grid } = encodeQrMatrix(url);
  const q = 4;
  const vb = size + q * 2;
  let d = "";
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (grid[r][c] === 1) {
        const start = c;
        while (c < size && grid[r][c] === 1) c++;
        const run = c - start;
        d += `M${start + q} ${r + q}h${run}v1h-${run}z`;
      } else {
        c++;
      }
    }
  }
  return {
    type: "svg",
    props: {
      width: String(pxSize),
      height: String(pxSize),
      viewBox: `0 0 ${vb} ${vb}`,
      children: [
        { type: "rect", props: { x: "0", y: "0", width: String(vb), height: String(vb), rx: "2", fill: "#ffffff" } },
        { type: "path", props: { d, fill: "#0b0d13" } },
      ],
    },
  };
}

function proofPill(label, value, accent = "#e6edf3") {
  return {
    type: "div",
    props: {
      style: {
        display: "flex",
        flexDirection: "column",
        flex: "1",
        background: "#111927",
        border: "1px solid #243244",
        borderRadius: "16px",
        padding: "14px 20px",
        gap: "4px",
      },
      children: [
        { type: "span", props: { style: { fontSize: "17px", color: "#8fa2b7" }, children: label } },
        { type: "span", props: { style: { fontSize: "25px", color: accent }, children: value } },
      ],
    },
  };
}

function tree(b) {
  const col = c => ({ type: "span", props: { style: { fontSize: c.s, color: c.c || "#e6edf3", letterSpacing: c.l || 0 }, children: c.t } });
  const shortAddr = `${b.address.slice(0, 6)}...${b.address.slice(-4)}`;
  const scanUrl = `https://worldscan.org/address/${b.address}`;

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
        padding: "52px 58px",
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
                  style: { width: "54px", height: "54px", borderRadius: "16px", background: "linear-gradient(135deg,#ff4d8d 0%,#38bdf8 100%)", padding: "3px", display: "flex" },
                  children: [
                    {
                      type: "div",
                      props: {
                        style: { width: "48px", height: "48px", borderRadius: "13px", background: "#0b0d13", display: "flex", alignItems: "center", justifyContent: "center" },
                        children: [{ type: "span", props: { style: { fontSize: "26px", color: "#ff4d8d", lineHeight: 1 }, children: "T" } }],
                      },
                    },
                  ],
                },
              },
              col({ t: "TandaBill \u00B7 Chain 480", s: 32, l: 0.5 }),
              {
                type: "div",
                props: {
                  style: { display: "flex", alignItems: "center", marginLeft: "auto", fontSize: "22px", color: "#7ee2a8", border: "2px solid #1f3a2f", borderRadius: "999px", padding: "9px 22px" },
                  children: [col({ t: "SETTLED \u00B7 LIVING RECEIPT", s: 22, c: "#7ee2a8" })],
                },
              },
            ],
          },
        },
        {
          type: "div",
          props: {
            style: { display: "flex", flexDirection: "column", marginTop: "36px", gap: "14px" },
            children: [
              col({ t: b.headline, s: 52 }),
              col({ t: b.sub, s: 28, c: "#9fb0c0" }),
            ],
          },
        },
        {
          type: "div",
          props: {
            style: { display: "flex", alignItems: "stretch", justifyContent: "space-between", gap: "26px", marginTop: "auto" },
            children: [
              {
                type: "div",
                props: {
                  style: { display: "flex", flexDirection: "column", flex: "1", justifyContent: "space-between", gap: "14px" },
                  children: [
                    {
                      type: "div",
                      props: {
                        style: { display: "flex", gap: "14px" },
                        children: [
                          proofPill("Seats", b.seats, "#e6edf3"),
                          proofPill("Block", b.block, "#38bdf8"),
                        ],
                      },
                    },
                    {
                      type: "div",
                      props: {
                        style: { display: "flex", gap: "14px" },
                        children: [
                          proofPill("Settlement Tx", b.tx, "#f7931a"),
                          proofPill("Protocol Fee", b.fee, "#7ee2a8"),
                        ],
                      },
                    },
                    {
                      type: "div",
                      props: {
                        style: { display: "flex", alignItems: "center", justifyContent: "space-between", paddingTop: "2px" },
                        children: [
                          col({ t: "tandabill.world \u00B7 fluxnimbusai.com", s: 21, c: "#9fb0c0" }),
                          col({ t: "Zero custody \u00B7 claimSettlement()", s: 21, c: "#7a8c9e" }),
                        ],
                      },
                    },
                  ],
                },
              },
              {
                type: "div",
                props: {
                  style: {
                    display: "flex",
                    flexDirection: "column",
                    alignItems: "center",
                    justifyContent: "center",
                    background: "#111927",
                    border: "1px solid #243244",
                    borderRadius: "20px",
                    padding: "14px 16px",
                    gap: "8px",
                  },
                  children: [
                    qrSvgElement(scanUrl, 168),
                    col({ t: `worldscan.org \u00B7 ${shortAddr}`, s: 15, c: "#9fb0c0" }),
                  ],
                },
              },
            ],
          },
        },
      ],
    },
  };
}

// Single source of render truth: live endpoint AND scripts/render_cards.mjs call this same function.
export async function renderCardPng(bill, width = 1200) {
  const key = resolveBillKey(bill);
  if (!key) throw new Error("unknown bill");
  const font = await FONT;
  const svg = await satori(tree(BILLS[key]), { width: 1200, height: 630, fonts: [{ name: "Inter", data: font, weight: 400, style: "normal" }] });
  return Buffer.from(new Resvg(svg, { fitTo: { mode: "width", value: width } }).render().asPng());
}

export default async function handler(req, res) {
  const key = resolveBillKey(req.query.bill);
  if (!key) { res.status(404).json({ error: "no settled bill by that id" }); return; }
  try {
    const png = await renderCardPng(key, 1200);
    res.setHeader("Content-Type", "image/png");
    res.setHeader("Cache-Control", "public, max-age=600, s-maxage=3600, stale-while-revalidate=86400");
    res.status(200).send(png);
  } catch (e) { res.status(500).json({ error: "render_failed" }); }
}
