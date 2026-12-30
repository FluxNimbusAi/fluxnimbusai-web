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
