// Card artifact generator v2 — emits ALL settled-card variants + a sha256 MANIFEST.
// v1 only produced the two 1200x630 cards, so small-size digests were hand-made
// once and drifted silently (2026-12-05 vis5 re-pin). Now: 1200 renders go through
// the REAL handler (same code path as GET /api/og), 401 variants through the shared
// renderCardPng export, and every write self-hashes into MANIFEST.json so any audit
// can re-derive canonical bytes with one command:  node scripts/render_cards.mjs
import handler, { renderCardPng } from "../api/og.js";
import fs from "fs";
import path from "path";
import crypto from "crypto";

const outDir = "docs/artifacts/settled-card-v0";
const SLUG = { B: "card-B-usdc", C: "card-C-wld", DF1: "card-DF1-usdc" };
const BILL_KEYS = ["B", "C", "DF1"];
const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const pngDims = (buf) => ({ w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) });
const files = [];

// 1200x630 via the live handler contract (proves endpoint==artifact, incl. 404 guard)
for (const bill of BILL_KEYS) {
  const res = {
    code: null, headers: {}, body: null, jsonBody: null,
    status(c) { this.code = c; return this; },
    setHeader(k, v) { this.headers[k] = v; },
    send(buf) { this.body = buf; },
    json(o) { this.jsonBody = o; },
  };
  await handler({ query: { bill } }, res);
  if (!res.body) { console.log(bill, "FAIL", res.code, res.jsonBody); process.exit(1); }
  const { w, h } = pngDims(res.body);
  const name = `${SLUG[bill]}.png`;
  fs.writeFileSync(path.join(outDir, name), res.body);
  files.push({ file: name, width: w, height: h, bytes: res.body.length, sha256: sha(res.body), source: "handler@1200 (== GET /api/og)" });
}

// small variants via the shared render export (no second copy of the design)
for (const bill of BILL_KEYS) {
  const png = await renderCardPng(bill, 401);
  const { w, h } = pngDims(png);
  const name = `${SLUG[bill]}_${w}x${h}.png`;
  fs.writeFileSync(path.join(outDir, name), png);
  files.push({ file: name, width: w, height: h, bytes: png.length, sha256: sha(png), source: "renderCardPng@401" });
}

fs.writeFileSync(
  path.join(outDir, "MANIFEST.json"),
  JSON.stringify({ schema: "settled-card-manifest/v1", generated_at: new Date().toISOString(), generator: "scripts/render_cards.mjs", files }, null, 1) + "\n"
);
for (const f of files) console.log(f.file, f.width + "x" + f.height, f.bytes, f.sha256.slice(0, 16) + "...");
console.log("MANIFEST.json written — artifacts and prod bytes now share one source of truth");
