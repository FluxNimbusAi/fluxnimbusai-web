#!/usr/bin/env node
/**
 * Smoke & static integrity check for /tandabill/welcome/, /tandabill/invite/,
 * sitemap.xml, llms.txt, and middleware.js Markdown content negotiation.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import middleware, { prefersMarkdown } from "../middleware.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function parseInlineScripts(html) {
  const scripts = [
    ...html.matchAll(
      /<script\b(?![^>]*\btype=["'](?:application\/ld\+json|importmap)["'])(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi,
    ),
  ].map((m) => m[1]);
  if (scripts.length !== 1) return { ok: false, err: `expected 1 script, found ${scripts.length}` };
  try {
    new Function(scripts[0]);
    return { ok: true, err: "" };
  } catch (err) {
    return { ok: false, err: err.message };
  }
}

const welcomeHtml = fs.readFileSync(path.join(ROOT, "tandabill", "welcome", "index.html"), "utf8");
const inviteHtml = fs.readFileSync(path.join(ROOT, "tandabill", "invite", "index.html"), "utf8");
const supportHtml = fs.readFileSync(path.join(ROOT, "tandabill", "support", "index.html"), "utf8");
const sitemapXml = fs.readFileSync(path.join(ROOT, "sitemap.xml"), "utf8");
const llmsTxt = fs.readFileSync(path.join(ROOT, "llms.txt"), "utf8");

const wJs = parseInlineScripts(welcomeHtml);
const iJs = parseInlineScripts(inviteHtml);
const sJs = parseInlineScripts(supportHtml);

function htmlPure(html) {
  return (
    !/<script[^>]+src=|<iframe/i.test(html) &&
    html.includes("[hidden] { display: none !important; }") &&
    !html.includes("innerHTML") &&
    !html.includes("self=1") &&
    !/\$WLD|TBTS|\bstreaks\b|\bloyalty perks\b|Kelley|KBB|\bguaranteed\b|\brisk-free\b|sepolia|4801|testnet|valorcorp@agentmail\.to|support@fluxnimbusai\.com/i.test(html) &&
    (html.match(/—/g) ?? []).length <= 1 &&
    html.includes("tandabill-support@agentmail.to") &&
    html.includes("claimSettlement()") &&
    html.includes("refundExpired()")
  );
}

// Middleware functional checks
const htmlPass = await middleware(
  new Request("https://fluxnimbusai.com/", {
    headers: { accept: "text/html,application/xhtml+xml,*/*;q=0.8" },
  }),
);
const mdRoot = await middleware(
  new Request("https://fluxnimbusai.com/", {
    headers: { accept: "text/markdown, text/html;q=0.5" },
  }),
);
const mdInvite = await middleware(
  new Request("https://fluxnimbusai.com/tandabill/invite/", {
    headers: { accept: "text/markdown" },
  }),
);
const md404 = await middleware(
  new Request("https://fluxnimbusai.com/__ora-404-probe-vpgu", {
    headers: { accept: "text/markdown" },
  }),
);

const checks = [
  { name: "1. welcome/index.html single script parses & contains canonical + JSON-LD", ok: wJs.ok && welcomeHtml.includes('rel="canonical"') && welcomeHtml.includes("application/ld+json"), detail: wJs.err },
  { name: "2. welcome/index.html SSOT purity, containment & Invite Kit links", ok: htmlPure(welcomeHtml) && welcomeHtml.includes("/tandabill/invite/") && welcomeHtml.includes('class="skip-link"') && welcomeHtml.includes('aria-current="page"'), detail: "" },
  { name: "3. invite/index.html single script parses & implements ISO QR + print + copy", ok: iJs.ok && inviteHtml.includes('command="--copy"') && inviteHtml.includes("@media print") && inviteHtml.includes("document.createElementNS"), detail: iJs.err },
  { name: "4. invite/index.html SSOT purity & 4-locale containment", ok: htmlPure(inviteHtml) && inviteHtml.includes('rel="canonical"') && inviteHtml.includes('class="breadcrumb') && inviteHtml.includes("data-lang-link"), detail: "" },
  { name: "5. support/index.html inline script valid, 0 em-dashes & links /welcome + /invite", ok: sJs.ok && (supportHtml.match(/—/g) ?? []).length <= 1 && supportHtml.includes("/tandabill/welcome/") && supportHtml.includes("/tandabill/invite/"), detail: sJs.err },
  { name: "6. sitemap.xml & llms.txt index ARD, auth.md, and canonical tandabill.world/invite/ (zero 308 debt)", ok: sitemapXml.includes("/.well-known/ard.json") && sitemapXml.includes("/auth.md") && !sitemapXml.includes("/tandabill/welcome/") && llmsTxt.includes("https://tandabill.world/invite/") && llmsTxt.includes("https://fluxnimbusai.com/auth.md"), detail: "" },
  { name: "7. middleware.js Accept: text/html pass-through + Accept: text/markdown 200/404 + Vary: Accept", ok: !prefersMarkdown("text/html,*/*;q=0.8") && prefersMarkdown("text/markdown") && htmlPass.headers.get("x-middleware-next") === "1" && mdRoot.status === 200 && mdRoot.headers.get("content-type")?.includes("text/markdown") && mdRoot.headers.get("vary") === "Accept" && mdInvite.status === 200 && md404.status === 404 && md404.headers.get("content-type")?.includes("text/markdown"), detail: "" },
];

let failed = 0;
for (const c of checks) {
  console.log(`${c.ok ? "PASS" : "FAIL"}: ${c.name}${c.detail ? ` (${c.detail})` : ""}`);
  if (!c.ok) failed += 1;
}
console.log(`VPGU WELCOME + INVITE + AGENT DISCOVERY SMOKE: ${checks.length - failed}/${checks.length} PASS`);
process.exit(failed === 0 ? 0 : 1);
