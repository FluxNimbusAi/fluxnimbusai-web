#!/usr/bin/env node
/**
 * Smoke & static integrity check for /tandabill/welcome/ (VPGU Web Companion).
 * Verifies inline JS syntax via new Function() (parity with html-js-check.yml),
 * SSOT purity, subpage containment, zero innerHTML clears, [hidden] law, and
 * Modern Web Guidance interactive controls.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const htmlPath = path.join(ROOT, "tandabill", "welcome", "index.html");
const html = fs.readFileSync(htmlPath, "utf8");

const scripts = [
  ...html.matchAll(
    /<script\b(?![^>]*\btype=["'](?:application\/ld\+json|importmap)["'])(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi,
  ),
].map((m) => m[1]);

let jsValid = scripts.length === 1;
let jsError = "";
for (const body of scripts) {
  try {
    new Function(body);
  } catch (err) {
    jsValid = false;
    jsError = err.message;
  }
}

const checks = [
  { name: "1. Single classic inline script parses cleanly", ok: jsValid, detail: jsError },
  {
    name: "2. Zero external script src or iframe & single canonical miniapp ID",
    ok:
      !/<script[^>]+src=|<iframe/i.test(html) &&
      html.includes("app_d3f03e8bce15b7c4580069bf4ea882c2") &&
      !html.includes("app_e691f66620f3537878f639160a0e31f7"),
  },
  {
    name: "3. Subpage containment (.skip-link, aria-current=page, breadcrumb, data-lang-link)",
    ok:
      html.includes('class="skip-link"') &&
      html.includes('aria-current="page"') &&
      html.includes('class="breadcrumb"') &&
      html.includes("data-lang-link"),
  },
  {
    name: "4. Modern Web Guidance interactive controls & CSS cascade protections",
    ok:
      html.includes("[hidden] { display: none !important; }") &&
      html.includes('type="range"') &&
      html.includes('role="tablist"') &&
      html.includes('hidden="until-found"') &&
      html.includes("beforematch") &&
      html.includes("replaceChildren") &&
      !html.includes("innerHTML") &&
      !html.includes("self=1"),
  },
  {
    name: "5. SSOT / C6 / Copy Watermark / Voice purity (<= 1 em-dash)",
    ok:
      !/\$WLD|TBTS|\bstreaks\b|\bloyalty perks\b|Kelley|KBB|\bguaranteed\b|\brisk-free\b|sepolia|4801|testnet|agentmail\.to/i.test(
        html,
      ) &&
      (html.match(/—/g) ?? []).length <= 1 &&
      html.includes("support@fluxnimbusai.com") &&
      html.includes("claimSettlement()") &&
      html.includes("refundExpired()"),
  },
];

let failed = 0;
for (const c of checks) {
  console.log(`${c.ok ? "PASS" : "FAIL"}: ${c.name}${c.detail ? ` (${c.detail})` : ""}`);
  if (!c.ok) failed += 1;
}
console.log(`VPGU WELCOME HUB SMOKE: ${checks.length - failed}/${checks.length} PASS`);
process.exit(failed === 0 ? 0 : 1);
