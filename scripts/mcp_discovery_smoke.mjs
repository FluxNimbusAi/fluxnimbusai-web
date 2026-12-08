import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import mcpHandler, { handleMcpRpc, TOOLS, SERVER_CARD } from "../api/mcp.js";
import { resetQuotaForTests } from "../api/wallet-behavior.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeMockRes() {
  const headers = {};
  let statusCode = 0;
  let body = null;
  let ended = false;
  const res = {
    setHeader(k, v) {
      headers[String(k).toLowerCase()] = v;
    },
    status(code) {
      statusCode = code;
      return res;
    },
    json(obj) {
      body = obj;
      ended = true;
      return res;
    },
    send(text) {
      body = text;
      ended = true;
      return res;
    },
    end() {
      ended = true;
      return res;
    },
    getHeaders() {
      return headers;
    },
    getStatus() {
      return statusCode;
    },
    getBody() {
      return body;
    },
    isEnded() {
      return ended;
    },
  };
  return res;
}

const HARRY_ADDR = "0xb94da2a9cf4aee2be9efa8bfe8a6e781576154c5";
const PEER_B_ADDR = "0x2cf606f6ca5a5159816ac3c55eed64c672e54a1b";

const mockFetch = async (url) => {
  const s = String(url);
  if (s.includes("usernames.worldcoin.org/api/v1/harry")) {
    return jsonResp({ username: "harry", address: HARRY_ADDR });
  }
  if (s.includes("usernames.worldcoin.org/api/v1/query")) {
    return jsonResp([{ username: "builder", address: PEER_B_ADDR }]);
  }
  if (s.includes("usernames.worldcoin.org/api/v1/")) {
    return jsonResp({ error: "not found" }, 404);
  }
  if (s.includes("bills-for") && s.includes(PEER_B_ADDR)) {
    return jsonResp({
      bills: [
        { bill_id: "0xc0901cfd785c31dcb7c4f93620f46ead11910222", status: "executed", counterparty: "0xf76b2c6ea85c30ef3562b471a1e33c8d57786d5f" },
        { bill_id: "0xabe5154c7dab3ef075abf656f4becabbd554208e", status: "executed", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
        { bill_id: "0xb9004d09003b1be5ee6d0d6d5a9f2781a956283f", status: "executed", counterparty: "0xdb96ca9fbccd91defc27f3b3fd998c9d56ae22ac" },
      ],
    });
  }
  if (s.includes("bills-for")) {
    return jsonResp({ bills: [] });
  }
  return jsonResp([
    { jsonrpc: "2.0", id: 1, result: "0x12" },
    { jsonrpc: "2.0", id: 2, result: "0x" },
  ]);
};

// 1. Validate static discovery files & SHA-256 parity
const requiredFiles = [
  "well-known/agent.json",
  "well-known/ai-catalog.json",
  "well-known/mcp/server-card.json",
  "server.json",
  "well-known/api-catalog.json",
  "well-known/agent-skills/index.json",
  "skills/tandahbs-trust-bureau/SKILL.md",
  "openapi.json",
  "llms.txt",
  "llms-full.txt",
  "robots.txt",
  "sitemap.xml",
];
for (const rel of requiredFiles) {
  const full = path.join(ROOT, rel);
  assert.equal(fs.existsSync(full), true, `Missing discovery file: ${rel}`);
  if (rel.endsWith(".json")) {
    JSON.parse(fs.readFileSync(full, "utf8"));
  }
}

const skillBytes = fs.readFileSync(path.join(ROOT, "skills/tandahbs-trust-bureau/SKILL.md"));
const skillSha = createHash("sha256").update(skillBytes).digest("hex");
const skillsIdx = JSON.parse(fs.readFileSync(path.join(ROOT, "well-known/agent-skills/index.json"), "utf8"));
assert.equal(skillsIdx.skills[0].sha256, skillSha);
assert.equal(skillsIdx.skills[0].digest, `sha256:${skillSha}`);

const vercelCfg = JSON.parse(fs.readFileSync(path.join(ROOT, "vercel.json"), "utf8"));
const rewriteSources = new Set((vercelCfg.rewrites || []).map((r) => r.source));
for (const expectedRoute of [
  "/mcp",
  "/.well-known/agent.json",
  "/.well-known/ai-catalog.json",
  "/.well-known/mcp/server-card.json",
  "/.well-known/api-catalog",
  "/.well-known/agent-skills/index.json",
]) {
  assert.equal(rewriteSources.has(expectedRoute), true, `Missing vercel.json rewrite: ${expectedRoute}`);
}

// 2. HTTP discovery & negotiation on /mcp
{
  const optRes = makeMockRes();
  await mcpHandler({ method: "OPTIONS", headers: {} }, optRes);
  assert.equal(optRes.getStatus(), 204);
  assert.equal(optRes.getHeaders()["access-control-allow-origin"], "*");

  const jsonRes = makeMockRes();
  await mcpHandler({ method: "GET", headers: { accept: "application/json" } }, jsonRes);
  assert.equal(jsonRes.getStatus(), 200);
  assert.equal(jsonRes.getBody().name, SERVER_CARD.name);

  const mdRes = makeMockRes();
  await mcpHandler({ method: "GET", headers: { accept: "text/markdown" } }, mdRes);
  assert.equal(mdRes.getStatus(), 200);
  assert.match(mdRes.getHeaders()["content-type"], /text\/markdown/);
  assert.match(mdRes.getBody(), /Code is Code Verification/);

  const sseRes = makeMockRes();
  await mcpHandler({ method: "GET", headers: { accept: "text/event-stream" } }, sseRes);
  assert.equal(sseRes.getStatus(), 405);
}

// 3. MCP JSON-RPC lifecycle + all 4 tools + resources + prompts
resetQuotaForTests();
{
  const notifRes = makeMockRes();
  await mcpHandler({ method: "POST", headers: {}, body: { jsonrpc: "2.0", method: "notifications/initialized" } }, notifRes, { fetch: mockFetch });
  assert.equal(notifRes.getStatus(), 202);

  const initRes = await handleMcpRpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } });
  assert.equal(initRes.response.result.protocolVersion, "2025-03-26");
  assert.equal(initRes.response.result.serverInfo.name, "tandahbs-trust-bureau");

  const listRes = await handleMcpRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(listRes.response.result.tools.length, TOOLS.length);
  for (const t of listRes.response.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
  }

  const checkRes = await handleMcpRpc(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "tandahbs_check_wallet", arguments: { query: "@harry" } } },
    { fetch: mockFetch, ipKey: "mcp-smoke-ip" },
  );
  const checked = checkRes.response.result.structuredContent;
  assert.match(checkRes.response.result.content[0].text, /\*\*TandaHBS Trust Score:\*\* \d+\/100/);
  assert.match(checkRes.response.result.content[0].text, /\*\*6-Chain Zero-API Scan:\*\*/);
  assert.equal(checked.address, HARRY_ADDR);
  assert.equal(checked.governance.code_is_code, true);
  assert.equal(checked.governance.human_score_override_possible, false);
  assert.match(checked.swarm_evaluation.evidence_sha256, /^[a-f0-9]{64}$/);

  const cmpRes = await handleMcpRpc(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "tandahbs_compare_wallets", arguments: { wallet_a: "@harry", wallet_b: PEER_B_ADDR } } },
    { fetch: mockFetch, ipKey: "mcp-smoke-ip" },
  );
  assert.equal(cmpRes.response.result.structuredContent.wallet_a.address, HARRY_ADDR);
  assert.equal(cmpRes.response.result.structuredContent.wallet_b.address, PEER_B_ADDR);

  const trancheRes = await handleMcpRpc(
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "tandabill_prepare_escrow_split", arguments: { counterparty: "@harry", amount_usdc: 120, participant_mode: "verified_human" } },
    },
    { fetch: mockFetch, ipKey: "mcp-smoke-ip" },
  );
  assert.equal(trancheRes.response.result.structuredContent.recommendation, "split_into_tranches");
  assert.equal(trancheRes.response.result.structuredContent.recommended_tranches, 3);

  const singleRes = await handleMcpRpc(
    {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "tandabill_prepare_escrow_split", arguments: { counterparty: "@harry", amount_usdc: 25, participant_mode: "verified_human" } },
    },
    { fetch: mockFetch, ipKey: "mcp-smoke-ip" },
  );
  assert.equal(singleRes.response.result.structuredContent.recommendation, "within_comfort_cap");
  assert.equal(singleRes.response.result.structuredContent.recommended_tranches, 1);

  const codeFactsRes = await handleMcpRpc({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { name: "tandabill_code_is_code_facts", arguments: {} },
  });
  assert.equal(codeFactsRes.response.result.structuredContent.code_is_code, true);
  assert.equal(codeFactsRes.response.result.structuredContent.founder_ideation_boundary.founder_excluded, true);
  assert.equal(codeFactsRes.response.result.structuredContent.contracts_chain_480.chain_id, 480);

  const badInputRes = await handleMcpRpc(
    { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "tandahbs_check_wallet", arguments: { query: "bad handle !" } } },
    { fetch: mockFetch },
  );
  assert.equal(badInputRes.response.result.isError, true);

  const unknownTool = await handleMcpRpc({
    jsonrpc: "2.0",
    id: 9,
    method: "tools/call",
    params: { name: "nonexistent_tool", arguments: {} },
  });
  assert.equal(unknownTool.response.error.code, -32602);

  const resRead = await handleMcpRpc({
    jsonrpc: "2.0",
    id: 10,
    method: "resources/read",
    params: { uri: "tandahbs://governance/code-is-code.md" },
  });
  assert.match(resRead.response.result.contents[0].text, /Code is Code/);

  const promptGet = await handleMcpRpc({
    jsonrpc: "2.0",
    id: 11,
    method: "prompts/get",
    params: { name: "check_counterparty_before_escrow", arguments: { counterparty: "@harry", amount_usdc: 50 } },
  });
  assert.match(promptGet.response.result.messages[0].content.text, /@harry/);

  const cyoaRes = await handleMcpRpc({
    jsonrpc: "2.0",
    id: 12,
    method: "tools/call",
    params: { name: "tandabill_cyoa_quest_invite", arguments: { persona: "agent" } },
  });
  assert.equal(
    cyoaRes.response.result.structuredContent.quest_url,
    "https://app.tandabill.world/try?invited=1&persona=agent",
  );
  assert.equal(cyoaRes.response.result.structuredContent.wallet_required, false);

  const cyoaPrompt = await handleMcpRpc({
    jsonrpc: "2.0",
    id: 13,
    method: "prompts/get",
    params: { name: "try_cyoa_quest_and_feedback", arguments: { persona: "venture" } },
  });
  assert.match(cyoaPrompt.response.result.messages[0].content.text, /tandabill_cyoa_quest_invite/);
}

console.log("MCP & DISCOVERY SMOKE GREEN");
