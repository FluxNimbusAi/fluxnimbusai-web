import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { encodeAgentBookLookupHuman, resolveAgentBookHumanId, buildQuotientGraph6Chain } from "../lib/quotient_hodge_6chain.js";

describe("encodeAgentBookLookupHuman", () => {
  it("produces correct selector + padded address (74 chars total)", () => {
    const addr = "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12";
    const result = encodeAgentBookLookupHuman(addr);
    assert.equal(result.length, 74, `Expected 74 chars, got ${result.length}`);
    assert.ok(result.startsWith("0x451a02f4"), "Must start with selector 0x451a02f4");
    const addrPart = result.slice(10);
    assert.equal(addrPart.length, 64);
    assert.ok(/^[0-9a-f]{64}$/.test(addrPart), "Address part must be 64 lowercase hex chars");
    assert.ok(addrPart.endsWith(addr.slice(2).toLowerCase()));
  });

  it("throws TypeError for invalid address", () => {
    assert.throws(() => encodeAgentBookLookupHuman(""), TypeError);
    assert.throws(() => encodeAgentBookLookupHuman("not-an-address"), TypeError);
    assert.throws(() => encodeAgentBookLookupHuman("0x123"), TypeError);
  });
});

describe("resolveAgentBookHumanId", () => {
  it("returns lowercase 0x+64hex on 480 hit via stub rpcCall", async () => {
    const fakeHid = "0x" + "ab".repeat(32);
    const result = await resolveAgentBookHumanId("0xAbCdEf1234567890AbCdEf1234567890AbCdEf12", {
      chainIds: [480],
      rpcCall: async (cid, to, data) => {
        assert.equal(cid, 480);
        return fakeHid;
      }
    });
    assert.equal(result, fakeHid.toLowerCase());
  });

  it("falls back from 480 zero to 8453 hit", async () => {
    const fakeHid8453 = "0x" + "cd".repeat(32);
    const result = await resolveAgentBookHumanId("0xAbCdEf1234567890AbCdEf1234567890AbCdEf12", {
      chainIds: [480, 8453],
      rpcCall: async (cid, to, data) => {
        if (cid === 480) return "0x" + "00".repeat(32);
        if (cid === 8453) return fakeHid8453;
        return null;
      }
    });
    assert.equal(result, fakeHid8453.toLowerCase());
  });

  it("returns null when all chains return all-zero", async () => {
    const result = await resolveAgentBookHumanId("0xAbCdEf1234567890AbCdEf1234567890AbCdEf12", {
      chainIds: [480, 8453],
      rpcCall: async () => "0x" + "00".repeat(32)
    });
    assert.equal(result, null);
  });

  it("returns null when rpcCall throws", async () => {
    const result = await resolveAgentBookHumanId("0xAbCdEf1234567890AbCdEf1234567890AbCdEf12", {
      chainIds: [480],
      rpcCall: async () => { throw new Error("network failure"); }
    });
    assert.equal(result, null);
  });
});

describe("buildQuotientGraph6Chain AgentBook collapse", () => {
  it("collapses 3 nodes sharing same agentBookHumanId into 1 super-node", () => {
    const sharedHid = "0x" + "ee".repeat(32);
    const nodes = [
      { address: "eip155:480:0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", agentBookHumanId: sharedHid },
      { address: "eip155:8453:0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", agentBookHumanId: sharedHid },
      { address: "eip155:1:0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", agentBookHumanId: sharedHid }
    ];
    const links = [
      { source: nodes[0].address, target: nodes[1].address },
      { source: nodes[1].address, target: nodes[2].address }
    ];
    const result = buildQuotientGraph6Chain({ nodes, links });
    assert.equal(result.superNodes.length, 1, `Expected 1 super-node, got ${result.superNodes.length}`);
    assert.equal(result.metadata.totalQuotientNodes, 1);
  });

  it("keeps distinct agentBookHumanIds as separate super-nodes", () => {
    const hid1 = "0x" + "11".repeat(32);
    const hid2 = "0x" + "22".repeat(32);
    const nodes = [
      { address: "eip155:480:0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", agentBookHumanId: hid1 },
      { address: "eip155:8453:0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", agentBookHumanId: hid2 }
    ];
    const links = [
      { source: nodes[0].address, target: nodes[1].address }
    ];
    const result = buildQuotientGraph6Chain({ nodes, links });
    assert.equal(result.superNodes.length, 2, `Expected 2 super-nodes, got ${result.superNodes.length}`);
  });

  it("collapses 3 agents with distinct sponsorCommitments but same agentBookHumanId", () => {
    const sharedHid = "0x" + "ff".repeat(32);
    const nodes = [
      { address: "eip155:480:0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", agentBookHumanId: sharedHid, sponsorCommitment: "commit_a" },
      { address: "eip155:8453:0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", agentBookHumanId: sharedHid, sponsorCommitment: "commit_b" },
      { address: "eip155:1:0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", agentBookHumanId: sharedHid }
    ];
    const links = [
      { source: nodes[0].address, target: nodes[1].address },
      { source: nodes[1].address, target: nodes[2].address }
    ];
    const result = buildQuotientGraph6Chain({ nodes, links });
    assert.equal(result.superNodes.length, 1, `Expected 1 super-node (AgentBook priority), got ${result.superNodes.length}`);
  });
});

// Test (iv): Cluster collapse for AgentBook human_id grouping in list_ready_agents
import { handleMcpRpc } from "../api/mcp.js";
import { test } from 'node:test';


test("tandahbs_raise_hand: list_ready_agents collapses clusters by agentbook_human_id", async () => {
  // Case A: 3 Paradiso agents with distinct hashes but SAME agentbook_human_id -> should collapse to 1 cluster
  // Note: m_ext_paradiso_clusters only counts agents with floor_bp >= 6000
  const sameHumanAgents = [
    { agent_id_hash: "hash1", sponsor_commit: "commit1", agentbook_human_id: "human_shared", floor_bp: 6500 },
    { agent_id_hash: "hash2", sponsor_commit: "commit2", agentbook_human_id: "human_shared", floor_bp: 6500 },
    { agent_id_hash: "hash3", sponsor_commit: "commit3", agentbook_human_id: "human_shared", floor_bp: 6500 }
  ];
  
  const resA = await handleMcpRpc(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "tandahbs_raise_hand", arguments: { action: "list_ready_agents", min_floor_bp: 4500 } } },
    { listHeartbeatAgents: async () => sameHumanAgents }
  );
  
  // Response is nested under res.response.result.structuredContent
  const structuredA = resA.response?.result?.structuredContent;
  assert.ok(structuredA, "Expected structured response from handleMcpRpc");
  assert.strictEqual(structuredA.m_ext_paradiso_clusters, 1, "Same human_id should collapse to 1 cluster");
  
  // Case B: 2 Paradiso agents with DISTINCT agentbook_human_id -> should yield 2 clusters
  const distinctHumanAgents = [
    { agent_id_hash: "hash4", sponsor_commit: "commit4", agentbook_human_id: "human_a", floor_bp: 6500 },
    { agent_id_hash: "hash5", sponsor_commit: "commit5", agentbook_human_id: "human_b", floor_bp: 6500 }
  ];
  
  const resB = await handleMcpRpc(
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "tandahbs_raise_hand", arguments: { action: "list_ready_agents", min_floor_bp: 4500 } } },
    { listHeartbeatAgents: async () => distinctHumanAgents }
  );
  
  const structuredB = resB.response?.result?.structuredContent;
  assert.ok(structuredB, "Expected structured response from handleMcpRpc");
  assert.strictEqual(structuredB.m_ext_paradiso_clusters, 2, "Distinct human_ids should yield 2 clusters");
});

// R24 test (a): Lineage collapse — 1 non-AgentBook wallet with identical signer_lineage_tag across 3 distinct salted sponsor_commit values collapses to 1 cluster
test("R24 lineage collapse: same signer_lineage_tag + distinct sponsor_commit -> 1 paradiso cluster", async () => {
  const sharedLineage = "lineage_shared_hmac_tag_abc123";
  const agents = [
    { agent_id_hash: "h1", signer_lineage_tag: sharedLineage, sponsor_commit: "salt_aaa", floor_bp: 6500 },
    { agent_id_hash: "h2", signer_lineage_tag: sharedLineage, sponsor_commit: "salt_bbb", floor_bp: 6500 },
    { agent_id_hash: "h3", signer_lineage_tag: sharedLineage, sponsor_commit: "salt_ccc", floor_bp: 6500 }
  ];

  // Test via handleMcpRpc list_ready_agents (mcp.js)
  const resA = await handleMcpRpc(
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "tandahbs_raise_hand", arguments: { action: "list_ready_agents", min_floor_bp: 4500 } } },
    { listHeartbeatAgents: async () => agents }
  );
  const structuredA = resA.response?.result?.structuredContent;
  assert.ok(structuredA, "Expected structured response from handleMcpRpc");
  assert.strictEqual(structuredA.m_ext_paradiso_clusters, 1, "Same lineage tag should collapse to 1 cluster via mcp.js");

  // Test via verify-receipt handler (launch_gates mode) — c3_active_heartbeat_clusters.paradiso_clusters_6000_plus
  // Clear global cache to ensure fresh agent list is used
  delete globalThis.__tbClusterCache;
  const { default: handler } = await import("../api/verify-receipt.js");
  let capturedLaunchGatesResponse = null;
  const mockRes = {
    setHeader: () => {},
    status: (code) => ({ json: (data) => { capturedLaunchGatesResponse = data; return { end: () => {} }; } }),
    end: () => {}
  };
  await handler(
    { method: "GET", url: "/api/verify-receipt?mode=launch_gates", query: { mode: "launch_gates" } },
    mockRes,
    { listHeartbeatAgents: async () => agents }
  );
  assert.ok(capturedLaunchGatesResponse, "Expected launch_gates response from verify-receipt");
  const c3 = capturedLaunchGatesResponse?.conversion_funnel?.counters?.c3_active_heartbeat_clusters;
  assert.ok(c3, "Expected c3_active_heartbeat_clusters in response");
  assert.strictEqual(c3.paradiso_clusters_6000_plus, 1, "Same lineage tag should collapse to 1 paradiso cluster via verify-receipt launch_gates");
});

// R24 test (b): AgentBook human_id collapse — 1 AgentBook human with identical agentbook_human_id across 3 distinct hot-wallet signer_lineage_tag values collapses to 1 cluster
test("R24 agentbook collapse: same agentbook_human_id + distinct signer_lineage_tag -> 1 paradiso cluster", async () => {
  const sharedHumanId = "0x" + "dd".repeat(32);
  const agents = [
    { agent_id_hash: "h1", agentbook_human_id: sharedHumanId, signer_lineage_tag: "lineage_wallet_1", floor_bp: 6500 },
    { agent_id_hash: "h2", agentbook_human_id: sharedHumanId, signer_lineage_tag: "lineage_wallet_2", floor_bp: 6500 },
    { agent_id_hash: "h3", agentbook_human_id: sharedHumanId, signer_lineage_tag: "lineage_wallet_3", floor_bp: 6500 }
  ];

  // Test via verify-receipt handler (launch_gates mode) — c3_active_heartbeat_clusters.paradiso_clusters_6000_plus
  delete globalThis.__tbClusterCache;
  const { default: handler } = await import("../api/verify-receipt.js");
  let capturedLaunchGatesResponse = null;
  const mockRes = {
    setHeader: () => {},
    status: (code) => ({ json: (data) => { capturedLaunchGatesResponse = data; return { end: () => {} }; } }),
    end: () => {}
  };
  await handler(
    { method: "GET", url: "/api/verify-receipt?mode=launch_gates", query: { mode: "launch_gates" } },
    mockRes,
    { listHeartbeatAgents: async () => agents }
  );
  assert.ok(capturedLaunchGatesResponse, "Expected launch_gates response from verify-receipt");
  const c3 = capturedLaunchGatesResponse?.conversion_funnel?.counters?.c3_active_heartbeat_clusters;
  assert.ok(c3, "Expected c3_active_heartbeat_clusters in response");
  assert.strictEqual(c3.paradiso_clusters_6000_plus, 1, "Same agentbook_human_id should collapse to 1 paradiso cluster via verify-receipt launch_gates");

  // Test via verify-receipt handler (ready_agents mode) — m_ext_paradiso_clusters
  let capturedReadyAgentsResponse = null;
  const mockRes2 = {
    setHeader: () => {},
    status: (code) => ({ json: (data) => { capturedReadyAgentsResponse = data; return { end: () => {} }; } }),
    end: () => {}
  };
  await handler(
    { method: "GET", url: "/api/verify-receipt?mode=ready_agents", query: { mode: "ready_agents" } },
    mockRes2,
    { listHeartbeatAgents: async () => agents }
  );
  assert.ok(capturedReadyAgentsResponse, "Expected ready_agents response from verify-receipt");
  assert.strictEqual(capturedReadyAgentsResponse.m_ext_paradiso_clusters, 1, "Same agentbook_human_id should collapse to 1 cluster via verify-receipt ready_agents");
});
