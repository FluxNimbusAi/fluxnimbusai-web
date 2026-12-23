#!/usr/bin/env node
/**
 * 40-URL Multi-Host IndexNow Pinger for FluxNimbusAi / TandaBill / TandaHBS.
 * Supports `--dry-run` (offline validation) or live POST to https://api.indexnow.org/indexnow.
 */
import assert from "node:assert/strict";

export const INDEXNOW_KEY = "4f8a2e9c71d34b60a5e819c2d70f3b84";
export const INDEXNOW_ENDPOINT = "https://api.indexnow.org/indexnow";

export const HOST_URL_BATCHES = [
  {
    host: "fluxnimbusai.com",
    keyLocation: `https://fluxnimbusai.com/${INDEXNOW_KEY}.txt`,
    urlList: [
      "https://fluxnimbusai.com/",
      "https://fluxnimbusai.com/mcp",
      "https://fluxnimbusai.com/.well-known/ard.json",
      "https://fluxnimbusai.com/.well-known/agent.json",
      "https://fluxnimbusai.com/.well-known/mcp/server-card.json",
      "https://fluxnimbusai.com/auth.md",
      "https://fluxnimbusai.com/pricing.md",
      "https://fluxnimbusai.com/agents.md",
      "https://fluxnimbusai.com/llms.txt",
      "https://fluxnimbusai.com/llms-full.txt",
      "https://fluxnimbusai.com/openapi.json",
      "https://fluxnimbusai.com/server.json",
      "https://fluxnimbusai.com/tandabuild/",
    ],
  },
  {
    host: "tandabill.world",
    keyLocation: `https://tandabill.world/${INDEXNOW_KEY}.txt`,
    urlList: [
      "https://tandabill.world/",
      "https://tandabill.world/trust/",
      "https://tandabill.world/proofs/",
      "https://tandabill.world/learn/",
      "https://tandabill.world/invite/",
      "https://tandabill.world/whitepaper/",
      "https://tandabill.world/monograph/",
      "https://tandabill.world/v3-flagship/",
      "https://tandabill.world/agents.md",
      "https://tandabill.world/llms.txt",
      "https://tandabill.world/llms-full.txt",
      "https://tandabill.world/auth.md",
      "https://tandabill.world/pricing.md",
      "https://tandabill.world/.well-known/agent.json",
      "https://tandabill.world/.well-known/ard.json",
      "https://tandabill.world/.well-known/ai-catalog.json",
    ],
  },
  {
    host: "app.tandabill.world",
    keyLocation: `https://app.tandabill.world/${INDEXNOW_KEY}.txt`,
    urlList: [
      "https://app.tandabill.world/",
      "https://app.tandabill.world/learn",
      "https://app.tandabill.world/create",
      "https://app.tandabill.world/save",
      "https://app.tandabill.world/profile",
      "https://app.tandabill.world/agents.md",
      "https://app.tandabill.world/llms.txt",
      "https://app.tandabill.world/.well-known/agent.json",
      "https://app.tandabill.world/.well-known/agent-skills/index.json",
      "https://app.tandabill.world/openapi.json",
      "https://app.tandabill.world/privacy",
      "https://app.tandabill.world/terms",
    ],
  },
];

export function buildPayloads() {
  let total = 0;
  const payloads = HOST_URL_BATCHES.map((entry) => {
    assert.match(INDEXNOW_KEY, /^[0-9a-f]{32}$/);
    assert.ok(entry.urlList.length > 0);
    for (const url of entry.urlList) {
      assert.ok(url.startsWith(`https://${entry.host}/`), `Host mismatch for ${url}`);
    }
    total += entry.urlList.length;
    return {
      host: entry.host,
      key: INDEXNOW_KEY,
      keyLocation: entry.keyLocation,
      urlList: entry.urlList,
    };
  });
  assert.equal(total, 41, `Expected 41 total URLs, got ${total}`);
  return payloads;
}

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const payloads = buildPayloads();
  if (dryRun) {
    console.log(
      JSON.stringify({
        ok: true,
        mode: "dry-run",
        hosts: payloads.map((p) => ({ host: p.host, count: p.urlList.length })),
        total_urls: payloads.reduce((acc, p) => acc + p.urlList.length, 0),
      }),
    );
    return;
  }

  const results = [];
  for (const payload of payloads) {
    const resp = await fetch(INDEXNOW_ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify(payload),
    });
    results.push({
      host: payload.host,
      count: payload.urlList.length,
      status: resp.status,
      ok: resp.ok,
    });
  }
  console.log(JSON.stringify({ ok: results.every((r) => r.ok), results }, null, 2));
  if (!results.every((r) => r.ok)) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
