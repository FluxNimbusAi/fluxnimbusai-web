/**
 * MCP registry pack verifier.
 *
 * Checks server.json, well-known/glama.json, and well-known/mcp/server-card.json:
 * valid JSON, repository.id parity, Streamable HTTP transport URL parity, zero
 * dead Smithery or PulseMCP references, and Law S0 hygiene (no unicode dashes,
 * no spaced prose hyphens, no raw owner handles). Exit 0 clean, 1 violations.
 */
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const EXPECTED_NAME = "io.github.FluxNimbusAi/tandahbs-trust-bureau";
const EXPECTED_REPO_ID = "1481283061";
const EXPECTED_URL = "https://fluxnimbusai.com/mcp";
const FILES = [
  "server.json",
  "package.json",
  "well-known/glama.json",
  "well-known/mcp/server-card.json",
];

// Law S0 detectors built without literal banned glyphs in source.
const UNICODE_DASH_RE = /[\u2014\u2013]/;
const SPACED_HYPHEN_RE = /\u0020-\u0020/;
const OWNER_HANDLE_RE = /@[dD]3[bB]0[mM]3[nN]/;
// Dead third-party registry references (Smithery, PulseMCP in any casing).
const DEAD_REF_RES = [/smithery/i, /pulse[\s_-]?mcp/i];
// Supply-chain guard: forbid npm/npx mcp-publisher (unrelated npm collision package).
const NPM_COLLISION_RE = /\b(?:npx\s+(?:-[a-z]+\s+)*mcp-publisher|npm\s+(?:install|i)\s+(?:-[^\s]+\s+)*mcp-publisher)\b/i;

const violations = [];

function checkFile(rel) {
  const path = join(ROOT, rel);
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    violations.push(`${rel}: unreadable (${e.message})`);
    return null;
  }
  let doc = null;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    violations.push(`${rel}: invalid JSON (${e.message})`);
  }
  if (UNICODE_DASH_RE.test(text)) violations.push(`${rel}: Law S0 violation: unicode dash`);
  if (SPACED_HYPHEN_RE.test(text)) violations.push(`${rel}: Law S0 violation: spaced prose hyphen`);
  if (OWNER_HANDLE_RE.test(text)) violations.push(`${rel}: Law S0 violation: raw owner handle`);
  for (const re of DEAD_REF_RES) {
    if (re.test(text)) violations.push(`${rel}: dead registry reference matched ${re.source}`);
  }
  if (NPM_COLLISION_RE.test(text)) {
    violations.push(`${rel}: supply-chain collision violation: forbidden npm/npx mcp-publisher`);
  }
  return doc;
}

const docs = {};
for (const rel of FILES) docs[rel] = checkFile(rel);

// 3-file exact org-case parity: server.json.name, package.json.mcpName, server-card.json.name
const server = docs["server.json"];
if (server && typeof server === "object") {
  if (server.name !== EXPECTED_NAME) {
    violations.push(`server.json: name is ${JSON.stringify(server.name)}, expected exact org-case ${EXPECTED_NAME}`);
  }
  const repoId = server.repository && server.repository.id;
  if (repoId !== EXPECTED_REPO_ID) {
    violations.push(`server.json: repository.id is ${JSON.stringify(repoId)}, expected ${EXPECTED_REPO_ID}`);
  }
  const remotes = Array.isArray(server.remotes) ? server.remotes : [];
  const streamRemote = remotes.find((r) => r && r.type === "streamable-http");
  if (!streamRemote || streamRemote.url !== EXPECTED_URL) {
    violations.push("server.json: missing streamable-http remote at the expected URL");
  }
}

const pkg = docs["package.json"];
if (pkg && typeof pkg === "object") {
  if (pkg.mcpName !== EXPECTED_NAME) {
    violations.push(`package.json: mcpName is ${JSON.stringify(pkg.mcpName)}, expected exact org-case ${EXPECTED_NAME}`);
  }
}

// server-card.json specifics: exact org-case name + transport parity.
const card = docs["well-known/mcp/server-card.json"];
if (card && typeof card === "object") {
  if (card.name !== EXPECTED_NAME) {
    violations.push(`server-card.json: name is ${JSON.stringify(card.name)}, expected exact org-case ${EXPECTED_NAME}`);
  }
  const transport = card.transport || {};
  if (transport.type !== "streamable-http" || transport.url !== EXPECTED_URL) {
    violations.push("server-card.json: transport is not streamable-http at the expected URL");
  }
}

// glama.json must at least parse and carry maintainers.
const glama = docs["well-known/glama.json"];
if (glama && typeof glama === "object") {
  if (!Array.isArray(glama.maintainers) || glama.maintainers.length === 0) {
    violations.push("glama.json: maintainers list missing or empty");
  }
}

// Supply-chain scan across GitHub Actions workflows.
try {
  const wfDir = join(ROOT, ".github", "workflows");
  for (const name of readdirSync(wfDir)) {
    if (!name.endsWith(".yml") && !name.endsWith(".yaml")) continue;
    const text = readFileSync(join(wfDir, name), "utf8");
    if (NPM_COLLISION_RE.test(text)) {
      violations.push(`.github/workflows/${name}: supply-chain collision violation: forbidden npm/npx mcp-publisher`);
    }
  }
} catch {
  // No workflows dir in isolated test root
}

if (violations.length > 0) {
  console.error("MCP registry pack FAILED:");
  for (const v of violations) console.error("* " + v);
  process.exit(1);
}
console.log(JSON.stringify({
  ok: true,
  files: FILES.length,
  namespace: EXPECTED_NAME,
  repository_id: EXPECTED_REPO_ID,
  transport_url: EXPECTED_URL,
  dead_refs: 0,
  supply_chain_guard: "clean",
  law_s0: "clean",
}));
