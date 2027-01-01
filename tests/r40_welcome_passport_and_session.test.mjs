// R40 Step 4: Welcome Passport (TrustAttestationV2/v4), covenant session flow UI,
// and idempotent og:covenant:staged:v1 staging.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { Wallet } from "ethers";
import { handleMcpRpc } from "../api/mcp.js";
import { createTrustGuard, DEFAULT_VERIFYING_CONTRACT, BURNED_ATTESTER_PREFIX } from "../lib/trust_guard.js";

const TEST_AGENT = "r40-passport-test-agent";
const TEST_SPONSOR_COMMIT = "0x1234567890abcdef1234567890abcdef12345678";
const TEST_BUCKET_MASK = "0xff";
const TEST_HEAD_CID = "QmR40PassportTestHeadCid1";
const TEST_SLOT_900S = 900;
const TEST_FLOOR_BP = 6500;

const HB_DOMAIN = { name: "TandaHBS", version: "1", chainId: 480 };
const HB_TYPES = {
  ReadyHeartbeatV1: [
    { name: "agent", type: "string" },
    { name: "sponsorCommit", type: "string" },
    { name: "bucketMask", type: "string" },
    { name: "slot900s", type: "uint64" },
    { name: "headCid", type: "string" },
    { name: "floorBp", type: "uint16" },
  ],
};
const HB_TYPED_MSG = {
  agent: TEST_AGENT,
  sponsorCommit: TEST_SPONSOR_COMMIT,
  bucketMask: TEST_BUCKET_MASK,
  slot900s: TEST_SLOT_900S,
  headCid: TEST_HEAD_CID,
  floorBp: TEST_FLOOR_BP,
};

function makeHeartbeatArgs(signer, signature) {
  return {
    agent: TEST_AGENT,
    sponsorCommit: TEST_SPONSOR_COMMIT,
    bucketMask: TEST_BUCKET_MASK,
    slot900s: TEST_SLOT_900S,
    headCid: TEST_HEAD_CID,
    floorBp: TEST_FLOOR_BP,
    signature,
    signerAddress: signer.address.toLowerCase(),
  };
}

async function signHeartbeat(signer) {
  return await signer.signTypedData(HB_DOMAIN, HB_TYPES, HB_TYPED_MSG);
}

function freshAttesterWallet() {
  for (let i = 0; i < 64; i++) {
    const w = Wallet.createRandom();
    if (!w.address.toLowerCase().startsWith(BURNED_ATTESTER_PREFIX.toLowerCase())) return w;
  }
  throw new Error("no ephemeral attester wallet avoiding the burned prefix");
}

const stubCtx = {
  inspectWalletBehavior: async () => ({
    verified_floor_bp: TEST_FLOOR_BP,
    multichain_scan: { chains_reachable: 1 },
  }),
  agentBookRpcCall: false,
  listHeartbeatAgents: async () => [],
};

describe("R40 welcome passport (TrustAttestationV2/v4)", () => {
  it("issues a passport that verifies offline with the test attester as sole allowed issuer", async () => {
    const attester = freshAttesterWallet();
    const signer = Wallet.createRandom();
    const signature = await signHeartbeat(signer);
    const res = await handleMcpRpc(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "tandahbs_raise_hand", arguments: makeHeartbeatArgs(signer, signature) },
      },
      { ...stubCtx, attesterPrivateKey: attester.privateKey },
    );
    const sc = res.response?.result?.structuredContent;
    assert.ok(sc, "expected structuredContent from tandahbs_raise_hand");
    const wp = sc.welcome_passport;
    assert.ok(wp, "expected welcome_passport on structuredContent");
    assert.equal(wp.schema, "TrustAttestationV2/v4");
    assert.equal(wp.band, "B1");
    assert.ok(wp.effectiveCapUsdc <= 10, "effectiveCapUsdc must not exceed 10");
    assert.equal(wp.issuer, attester.address);
    assert.equal(wp.message.wallet, signer.address.toLowerCase());
    assert.equal(wp.message.delegationDepth, 0);
    assert.match(wp.message.taskNonce, /^0x[0-9a-f]{64}$/);
    assert.match(wp.message.sponsorCommitment, /^0x[0-9a-f]{64}$/);
    assert.equal(wp.message.policyHash, "0x1a36eef1bbff87463f9853de058ff32b586ba5e9c02a386cf9f45507d2f07992");
    assert.equal(wp.message.leaseSliceUsdcMicros, "10000000");

    const guard = createTrustGuard({
      chainId: 480,
      verifyingContract: DEFAULT_VERIFYING_CONTRACT,
      issuers: [attester.address],
    });
    const t0 = performance.now();
    const vres = guard.verify(wp.message, wp.signature);
    const elapsedMs = performance.now() - t0;
    assert.equal(vres.valid, true, "passport must pass all verification steps: " + JSON.stringify(vres));
    assert.equal(vres.approved, true);
    assert.equal(vres.subject, signer.address.toLowerCase());
    assert.equal(vres.issuer, attester.address.toLowerCase());
    assert.ok(elapsedMs < 5, "offline verify must complete in under 5ms, took " + elapsedMs + "ms");
  });

  it("returns welcome_passport null cleanly when no attester key is configured", async () => {
    delete process.env.TANDAHBS_ATTESTER_PRIVKEY;
    delete process.env.TANDAHBS_ATTESTER_PRIVATE_KEY;
    const signer = Wallet.createRandom();
    const signature = await signHeartbeat(signer);
    const res = await handleMcpRpc(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "tandahbs_raise_hand", arguments: makeHeartbeatArgs(signer, signature) },
      },
      { ...stubCtx },
    );
    const sc = res.response?.result?.structuredContent;
    assert.ok(sc, "expected structuredContent from tandahbs_raise_hand");
    assert.equal(sc.welcome_passport, null);
  });
});

describe("R40 covenant stager UI (ui=1)", () => {
  it("serves HTML that uses createSession with constraints and never presets createSession", async () => {
    const { default: handler } = await import("../api/verify-receipt.js");
    let sentHtml = null;
    const mockRes = {
      setHeader: () => {},
      status: (code) => ({
        send: (html) => { sentHtml = html; return { end: () => {} }; },
        json: (data) => ({ end: () => {} }),
        end: () => {},
      }),
      end: () => {},
    };
    await handler(
      {
        method: "GET",
        url: "/api/verify-receipt?mode=stage_og_covenant_proof&ui=1",
        query: { mode: "stage_og_covenant_proof", ui: "1" },
        headers: {},
      },
      mockRes,
      {},
    );
    assert.ok(sentHtml, "expected ui=1 HTML payload");
    assert.ok(sentHtml.includes("createSession"), "HTML must reference IDKitBundle.createSession");
    assert.ok(sentHtml.includes(".constraints("), "session flow must chain .constraints(");
    const csStart = sentHtml.indexOf("createSession(");
    const csStmt = sentHtml.slice(csStart, sentHtml.indexOf(";", csStart) + 1);
    assert.ok(csStmt.includes(".constraints("), "createSession statement must chain .constraints(");
    assert.ok(!csStmt.includes(".preset("), "createSession must never be chained with .preset(");
    assert.ok(
      sentHtml.includes(".preset(window.IDKitBundle.proofOfHuman())"),
      "uniqueness fallback must keep the .preset() flow",
    );
  });
});

describe("R40 covenant staging idempotency (og:covenant:staged:v1)", () => {
  const savedEnv = {};
  const URL_ENV_KEY = "KV_REST_API_URL";
  const TOKEN_ENV_KEY = "KV_REST_API_TOKEN";
  before(() => {
    savedEnv.url = process.env[URL_ENV_KEY];
    savedEnv.token = process.env[TOKEN_ENV_KEY];
    process.env[URL_ENV_KEY] = "https://mock-kv.example.test";
    process.env[TOKEN_ENV_KEY] = "test-only-placeholder-value";
  });
  after(() => {
    if (savedEnv.url === undefined) delete process.env[URL_ENV_KEY];
    else process.env[URL_ENV_KEY] = savedEnv.url;
    if (savedEnv.token === undefined) delete process.env[TOKEN_ENV_KEY];
    else process.env[TOKEN_ENV_KEY] = savedEnv.token;
  });

  const STAGED_KEY = "og:covenant:staged:v1";
  const existingRecord = JSON.stringify({
    nullifierHash: "111",
    externalNullifierHash: "0x" + "ab".repeat(32),
    originPohNullifierHash: "111",
    create2_address: "0xexistingcreate2address",
    session_id: "sess_existing",
    rail1Ok: true,
    rail2Ok: false,
    timestamp: 123,
  });

  function makeRes() {
    let captured = null;
    const res = {
      setHeader: () => {},
      status: (code) => ({ json: (data) => { captured = { code, data }; return { end: () => {} }; } }),
      end: () => {},
    };
    return { res, getCaptured: () => captured };
  }

  const proofBody = {
    nullifier_hash: "7777",
    proof: ["1", "2", "3", "4", "5", "6", "7", "8"],
    root: "999",
  };

  it("preserves an existing staged record and returns already_staged without overwriting", async () => {
    const { default: handler } = await import("../api/verify-receipt.js");
    const store = new Map([[STAGED_KEY, existingRecord]]);
    let setCalls = 0;
    const kvCmd = async (cmd, key, ...rest) => {
      if (cmd === "GET") return { result: store.has(key) ? store.get(key) : null };
      if (cmd === "SET") { setCalls += 1; store.set(key, rest[0]); return "OK"; }
      return null;
    };
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({ json: async () => ({ success: true }) });
    try {
      const { res, getCaptured } = makeRes();
      await handler(
        {
          method: "POST",
          url: "/api/verify-receipt?mode=stage_og_covenant_proof",
          query: { mode: "stage_og_covenant_proof" },
          headers: {},
          body: { ...proofBody, session_id: "sess_fresh" },
        },
        res,
        { kvCmd, rpcCall: async () => ({ result: "0x1" }) },
      );
      const cap = getCaptured();
      assert.ok(cap, "expected a JSON response");
      assert.equal(cap.data.ok, true);
      assert.equal(cap.data.already_staged, true);
      assert.equal(cap.data.session_id, "sess_existing");
      assert.equal(cap.data.create2_address, "0xexistingcreate2address");
      assert.equal(setCalls, 0, "must not overwrite an existing staged record");
      assert.equal(store.get(STAGED_KEY), existingRecord);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("overwrites the staged record when force_restage is true", async () => {
    const { default: handler } = await import("../api/verify-receipt.js");
    const store = new Map([[STAGED_KEY, existingRecord]]);
    let setCalls = 0;
    const kvCmd = async (cmd, key, ...rest) => {
      if (cmd === "GET") return { result: store.has(key) ? store.get(key) : null };
      if (cmd === "SET") { setCalls += 1; store.set(key, rest[0]); return "OK"; }
      return null;
    };
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => ({ json: async () => ({ success: true }) });
    try {
      const { res, getCaptured } = makeRes();
      await handler(
        {
          method: "POST",
          url: "/api/verify-receipt?mode=stage_og_covenant_proof",
          query: { mode: "stage_og_covenant_proof" },
          headers: {},
          body: { ...proofBody, session_id: "sess_fresh", force_restage: true },
        },
        res,
        { kvCmd, rpcCall: async () => ({ result: "0x1" }) },
      );
      const cap = getCaptured();
      assert.ok(cap, "expected a JSON response");
      assert.equal(cap.data.ok, true);
      assert.equal(cap.data.already_staged, undefined);
      assert.equal(setCalls, 1, "force_restage must write the staged record once");
      const rec = JSON.parse(store.get(STAGED_KEY));
      assert.equal(rec.session_id, "sess_fresh");
      assert.notEqual(rec.create2_address, "0xexistingcreate2address");
      assert.equal(rec.nullifierHash, "7777");
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});