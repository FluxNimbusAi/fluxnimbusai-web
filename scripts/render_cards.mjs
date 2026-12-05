import handler from "../api/og.js";
import fs from "fs";
import path from "path";

function mockRes(bill) {
  return {
    code: null, headers: {}, body: null, json: null,
    status(c) { this.code = c; return this; },
    setHeader(k, v) { this.headers[k] = v; },
    send(buf) { this.body = buf; },
    _j(obj) { this.json = obj; },
  };
}
// res.status(200).send(png) works; res.status(404).json(...) needs json()
const outDir = "docs/artifacts/settled-card-v0";
for (const bill of ["B", "C"]) {
  const res = new mockRes(bill);
  res.json = function (o) { this.jsonBody = o; };
  await handler({ query: { bill } }, res);
  if (!res.body) { console.log(bill, "FAIL", res.code, res.jsonBody); continue; }
  fs.writeFileSync(path.join(outDir, `card-${bill.toLowerCase()}-${bill === "B" ? "usdc" : "wld"}.png`), res.body);
  console.log(bill, "wrote", res.body.length, "bytes");
}
console.log("done");
