// Smoke test for /api/og: calls the REAL handler (no browser, no Vercel) and
// asserts what production must return: 200 + PNG magic for settled bills, 404
// for unknown ids. This exists because build-only CI passed while the handler
// 500d on every request (satori display:flex AOA + variable-font tensile crash).
import { mkdirSync, writeFileSync } from "fs";
mkdirSync(".vercel", { recursive: true }); writeFileSync(".vercel/project.json", JSON.stringify({ projectId: "prj_smoke", orgId: "team_smoke", projectName: "smoke" }));
const mod = await import("../api/og.js");
const handler = mod.default;
function call(bill) {
  return new Promise((resolve) => {
    const res = { code: 200, body: null, status(c) { this.code = c; return this; }, send(b) { this.body = b; resolve(this); }, json(o) { this.body = o; resolve(this); }, setHeader() {} };
    handler({ query: { bill } }, res);
  });
}
let fail = 0;
for (const bill of ["B", "C", "DF1", "df-1", "0xc0901cfd785c31dcb7c4f93620f46ead11910222"]) {
  const r = await call(bill);
  const png = r.body && r.body.length > 8 && r.body[0] === 0x89 && r.body[1] === 0x50;
  if (r.code !== 200 || !png) { console.error(`FAIL bill=${bill} status=${r.code} png=${png}`); fail = 1; }
  else console.log(`PASS bill=${bill} 200 PNG ${(r.body.length / 1024).toFixed(1)} KB`);
}
const nf = await call("ZZZ");
if (nf.code !== 404) { console.error(`FAIL unknown-bill status=${nf.code} (want 404)`); fail = 1; } else console.log("PASS unknown bill -> 404");
if (fail) process.exit(1);
console.log("OG SMOKE GREEN");
