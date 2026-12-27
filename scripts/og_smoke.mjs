// Smoke test for /api/og: calls the REAL handler (no browser, no Vercel) and
// asserts what production must return: 200 + PNG magic for settled bills, 404
// for unknown ids. This exists because build-only CI passed while the handler
// 500d on every request (satori display:flex AOA + variable-font tensile crash).
import { mkdirSync, writeFileSync } from "fs";
import { inflateSync } from "zlib";
mkdirSync(".vercel", { recursive: true }); writeFileSync(".vercel/project.json", JSON.stringify({ projectId: "prj_smoke", orgId: "team_smoke", projectName: "smoke" }));
const mod = await import("../api/og.js");
const handler = mod.default;
const trustMod = await import("../api/trust-og.js");
const renderTrustOgPng = trustMod.renderTrustOgPng;

function decodePngRgba(buf) {
  const sig = "89504e470d0a1a0a";
  if (buf.subarray(0, 8).toString("hex") !== sig) throw new Error("bad PNG signature");
  let off = 8, width = 0, height = 0, bitDepth = 0, colorType = 0;
  const idat = [];
  while (off + 8 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.subarray(off + 4, off + 8).toString("ascii");
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === "IDAT") {
      idat.push(data);
    } else if (type === "IEND") {
      break;
    }
    off += 12 + len;
  }
  if (width !== 1200 || height !== 630 || bitDepth !== 8 || colorType !== 6) {
    throw new Error(`unexpected PNG format ${width}x${height} depth=${bitDepth} color=${colorType}`);
  }
  const raw = inflateSync(Buffer.concat(idat));
  const bpp = 4, stride = width * bpp, rgba = Buffer.alloc(height * stride);
  const paeth = (a, b, c) => {
    const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
    return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
  };
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const rowIn = y * (stride + 1) + 1;
    const rowOut = y * stride;
    for (let i = 0; i < stride; i++) {
      const x = raw[rowIn + i];
      const a = i >= bpp ? rgba[rowOut + i - bpp] : 0;
      const b = y > 0 ? rgba[rowOut - stride + i] : 0;
      const c = (y > 0 && i >= bpp) ? rgba[rowOut - stride + i - bpp] : 0;
      let val = x;
      if (filter === 1) val = (x + a) & 0xff;
      else if (filter === 2) val = (x + b) & 0xff;
      else if (filter === 3) val = (x + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) val = (x + paeth(a, b, c)) & 0xff;
      else if (filter !== 0) throw new Error(`unsupported PNG filter ${filter}`);
      rgba[rowOut + i] = val;
    }
  }
  return { width, height, rgba };
}

function assertLayoutSafe(bill, pngBuf) {
  const { width, rgba } = decodePngRgba(pngBuf);
  let maxBottomChannel = 0;
  for (let y = 612; y < 630; y++) {
    for (let x = 0; x < width; x++) {
      const i = (y * width + x) * 4;
      const ch = Math.max(rgba[i], rgba[i + 1], rgba[i + 2]);
      if (ch > maxBottomChannel) maxBottomChannel = ch;
    }
  }
  if (maxBottomChannel >= 60) {
    throw new Error(`bottom edge clipping detected for bill=${bill} (maxCh=${maxBottomChannel} in y=612..629)`);
  }
  let hasWhite = false, hasDark = false;
  for (let y = 400; y < 595; y++) {
    for (let x = 960; x < 1150; x++) {
      const i = (y * width + x) * 4;
      const r = rgba[i], g = rgba[i + 1], b = rgba[i + 2];
      if (r > 245 && g > 245 && b > 245) hasWhite = true;
      if (r < 25 && g < 25 && b < 25) hasDark = true;
    }
  }
  if (!hasWhite || !hasDark) {
    throw new Error(`QR panel contrast check failed for bill=${bill} (white=${hasWhite}, dark=${hasDark})`);
  }
}

function call(bill) {
  return new Promise((resolve) => {
    const res = { code: 200, body: null, status(c) { this.code = c; return this; }, send(b) { this.body = b; resolve(this); }, json(o) { this.body = o; resolve(this); }, setHeader() {} };
    handler({ query: { bill } }, res);
  });
}
let fail = 0;
const checkedBills = new Set(["B", "C", "DF1", "D1"]);
for (const bill of [undefined, "", "B", "C", "DF1", "df-1", "0xc0901cfd785c31dcb7c4f93620f46ead11910222", "D1", "d-1", "0xfc584eb1e11f32bd9794ff5cac67486d6e33e7fe"]) {
  const r = await call(bill);
  const png = r.body && r.body.length > 8 && r.body[0] === 0x89 && r.body[1] === 0x50;
  if (r.code !== 200 || !png) { console.error(`FAIL bill=${String(bill)} status=${r.code} png=${png}`); fail = 1; continue; }
  if (checkedBills.has(bill)) {
    try { assertLayoutSafe(bill, r.body); } catch (e) { console.error("FAIL", e.message); fail = 1; continue; }
  }
  console.log(`PASS bill=${String(bill)} 200 PNG ${(r.body.length / 1024).toFixed(1)} KB`);
}
const nf = await call("ZZZ");
if (nf.code !== 404) { console.error(`FAIL unknown-bill status=${nf.code} (want 404)`); fail = 1; } else console.log("PASS unknown bill -> 404");

// Deterministic offline check for /api/trust-og
const mockJson = (obj) => new Response(JSON.stringify(obj), { status: 200, headers: { "content-type": "application/json" } });
const trustPng = await renderTrustOgPng("@harry", {
  fetch: async (url) => {
    const s = String(url);
    if (s.includes("/api/v1/harry")) return mockJson({ username: "harry", address: "0xb94da2a9cf4aee2be9efa8bfe8a6e781576154c5" });
    if (s.includes("bills-for")) return mockJson({ bills: [] });
    return mockJson([{ jsonrpc: "2.0", id: 1, result: "0x1" }, { jsonrpc: "2.0", id: 2, result: "0x" }]);
  },
});
assertLayoutSafe("trust:@harry", trustPng);
console.log(`PASS trust-og @harry 200 PNG ${(trustPng.length / 1024).toFixed(1)} KB`);

// CARD-VP-2: mode=studio resolves STUDIO card (no bill param)
const studioRes = await new Promise((resolve) => {
  const res = { code: 200, body: null, status(c) { this.code = c; return this; }, send(b) { this.body = b; resolve(this); }, json(o) { this.body = o; resolve(this); }, setHeader() {} };
  handler({ query: { mode: "studio" } }, res);
});
if (studioRes.code !== 200 || !(studioRes.body && studioRes.body.length > 8 && studioRes.body[0] === 0x89 && studioRes.body[1] === 0x50)) {
  console.error("FAIL mode=studio status=" + studioRes.code); fail = 1;
} else {
  try { assertLayoutSafe("STUDIO", studioRes.body); console.log("PASS mode=studio 200 PNG " + (studioRes.body.length / 1024).toFixed(1) + " KB"); }
  catch (e) { console.error("FAIL mode=studio layout", e.message); fail = 1; }
}

if (fail) process.exit(1);
console.log("OG SMOKE GREEN");
