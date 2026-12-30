#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import middleware from "../middleware.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
const vercel = JSON.parse(fs.readFileSync(path.join(ROOT, "vercel.json"), "utf8"));

// 1. Obsidian Chapters Studio visual structure & Case Study #01 + MCP 1.1.0 + Advisory
for (const token of [
  'data-testid="studio-chapter-01"',
  'data-testid="studio-chapter-02"',
  'data-testid="studio-chapter-03"',
  'data-testid="studio-chapter-04"',
  "#070A10",
  "#0F141F",
  "max-width: 1080px",
  "On-Chain Behavioral Analytics Console",
  "TRAIN-2 PAUSED_NO_GO",
  "https://fluxnimbusai.com/mcp",
  "/.well-known/glama.json",
  "/server.json",
  "tandahbs_check_wallet",
  "tandahbs_verify_trust_attestation",
  "Signed off: FluxNimbusAi",
  'id="advisory-form"',
  'id="adv-email"',
  'name="reply_email"',
  "mcp-config-card",
  "tandabill-support@agentmail.to",
]) {
  assert.equal(html.includes(token), true, `index.html missing required Wave 3 token: ${token}`);
}

// 2. Zero pure-white tokens, zero world.org redirects, zero banned P2P brands, zero Part-1 IP leaks, zero dashes, zero bouncing support email or raw private inbox exposure
assert.equal(/text-white\b|#fff\b|#ffffff\b|color:\s*white\b/i.test(html), false, "index.html must not contain pure-white color tokens");
assert.equal(/world\.org/i.test(html), false, "index.html must not link into world.org");
assert.equal(/wa\.me|whatsapp|cash app|\$cashtag/i.test(html), false, "index.html must contain zero Sprint U2 banned brand strings");
assert.equal(/\b(?:PCHIP|Mondrian)\b|0\.24\b|0\.32\b/.test(html), false, "index.html must not leak Part-1 Private Enclave weights");
assert.equal(/[\u2014\u2013]|&mdash;|&ndash;|&#8212;|&#8211;/i.test(html), false, "index.html must obey Supreme Law S0 (zero em/en-dashes)");
assert.equal(/support@fluxnimbusai\.com|valorcorp@agentmail\.to/i.test(html), false, "index.html must not expose bouncing support@fluxnimbusai.com or private valorcorp@agentmail.to");

// 3. Two-Domain 308 Permanent Redirects & Preserved Endpoints in vercel.json
const redirects = vercel.redirects || [];
const has308 = (src, dst) => redirects.some((r) => r.source === src && r.destination === dst && r.statusCode === 308);
assert.equal(has308("/tandabill", "https://tandabill.world/"), true, "Missing 308 redirect for /tandabill");
assert.equal(has308("/tandabill/", "https://tandabill.world/"), true, "Missing 308 redirect for /tandabill/");
assert.equal(has308("/tandabill/:path*", "https://tandabill.world/:path*"), true, "Missing 308 redirect for /tandabill/:path*");

const rewrites = new Set((vercel.rewrites || []).map((r) => r.source));
for (const kept of ["/mcp", "/.well-known/glama.json", "/mcp/.well-known/glama.json", "/.well-known/mcp/server-card.json", "/.well-known/mcp/server.json"]) {
  assert.equal(rewrites.has(kept), true, `Missing preserved rewrite: ${kept}`);
}
assert.equal(fs.readFileSync(path.join(ROOT, "4f8a2e9c71d34b60a5e819c2d70f3b84.txt"), "utf8").trim(), "4f8a2e9c71d34b60a5e819c2d70f3b84");
const glama = JSON.parse(fs.readFileSync(path.join(ROOT, "well-known/glama.json"), "utf8"));
assert.deepEqual(glama.maintainers, ["FluxNimbusAi", "d3b0m3n"]);
const scRaw = fs.readFileSync(path.join(ROOT, "well-known", "mcp", "server-card.json"), "utf8");
assert.equal(/\$(?:TANDA|WLD|USDC)\b/.test(scRaw), false, "server-card.json must contain zero dollar-prefixed tickers");

// 4. Middleware matcher preserves endpoints & root Accept: text/markdown returns Wave 3 studio doc
import { config as mwConfig } from "../middleware.js";
const matcherBody = mwConfig.matcher[0];
const negMatch = matcherBody.match(/^\/\(\(\?!(.+)\)\.\*\)$/);
assert.ok(negMatch, "middleware matcher must use negative lookahead");
const excludedRe = new RegExp(`^/(${negMatch[1]})`);
for (const skipPath of ["/mcp", "/.well-known/glama.json", "/server.json", "/api/live", "/4f8a2e9c71d34b60a5e819c2d70f3b84.txt"]) {
  assert.equal(excludedRe.test(skipPath), true, `middleware must exclude ${skipPath}`);
}

const mdRes = await middleware(new Request("https://fluxnimbusai.com/", { headers: { accept: "text/markdown" } }));
assert.equal(mdRes.status, 200);
const mdBody = await mdRes.text();
assert.ok(mdBody.includes("Streamable HTTP MCP 1.1.0") && mdBody.includes("TRAIN-2 PAUSED_NO_GO"));
assert.equal(/[\u2014\u2013]/.test(mdBody), false, "middleware / Markdown must obey Law S0");
assert.equal(/\$(?:TANDA|WLD|USDC)\b/.test(mdBody), false, "middleware / Markdown must use plain tickers");
const agentsMd = fs.readFileSync(path.join(ROOT, "agents.md"), "utf8");
for (const reqTok of ["ReadyHeartbeatV1", "720s", "900s", "12m_renewal", "c3_5_cluster", "First_100_Bills"]) {
  assert.equal(agentsMd.includes(reqTok), true, `agents.md missing onboarding token: ${reqTok}`);
}

console.log("WAVE 3 OBSIDIAN STUDIO, 308 BIFURCATION & MCP SMOKE GREEN");
