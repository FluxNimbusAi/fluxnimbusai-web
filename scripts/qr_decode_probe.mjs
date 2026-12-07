import { renderCardPng } from "../api/og.js";
import { execFileSync } from "child_process";
import { mkdtempSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";

const EXPECTED = {
  B: "https://worldscan.org/address/0xabe5154c7dab3ef075abf656f4becabbd554208e",
  C: "https://worldscan.org/address/0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f",
  DF1: "https://worldscan.org/address/0xc0901cfd785c31dcb7c4f93620f46ead11910222",
};

let pngjsMod = null;
let jsQRMod = null;
try {
  pngjsMod = await import("pngjs");
  jsQRMod = (await import("jsqr")).default;
} catch {
  // Optional dev deps absent in clean npm ci checkouts; fall back to zbarimg CLI.
}

const scratch = mkdtempSync(path.join(tmpdir(), "og-qr-probe-"));
let fail = 0;
try {
  for (const [bill, expectedUrl] of Object.entries(EXPECTED)) {
    const png = await renderCardPng(bill, 1200);
    let decoded = null;
    if (pngjsMod && jsQRMod) {
      const im = pngjsMod.PNG.sync.read(png);
      const r = jsQRMod(new Uint8ClampedArray(im.data), im.width, im.height);
      decoded = r && r.data ? r.data.trim() : null;
    } else {
      const tmpPng = path.join(scratch, `${bill}.png`);
      writeFileSync(tmpPng, png);
      decoded = execFileSync("zbarimg", ["--quiet", "--raw", tmpPng], { encoding: "utf8" }).trim();
    }
    const ok = decoded === expectedUrl;
    console.log(`${ok ? "PASS" : "FAIL"} bill=${bill} qr=${decoded}`);
    if (!ok) fail = 1;
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
process.exit(fail);
