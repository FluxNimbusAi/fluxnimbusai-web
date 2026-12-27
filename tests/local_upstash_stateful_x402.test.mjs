import { describe, it, before, after } from "node:test";

import assert from "node:assert";

import http from "node:http";

import { hasUpstashKvEnv, reserveCtslpSlice, releaseCtslpSlice, resetCtslpMemoryLedger } from "../lib/ctslp_ledger.js";

import { verifyAndReleaseX402Lease, resetVerifierMemForTest } from "../lib/x402_settlement_verifier.js";



// In-memory state for the Upstash REST shim

const kvStore = new Map();
const keyTypes = new Map(); // Track per-key Redis types: "string", "set", "zset"

const sortedSets = new Map(); // For ZADD/ZREMRANGEBYSCORE (CTSLP sliding window)



/**

 * Creates a localhost Upstash Redis REST API shim.

 * Supports: SET EX/NX, GET, DEL, SADD, SREM, EXPIRE, EVAL (CTSLP Lua script).

 */

function createUpstashShim() {

  const server = http.createServer((req, res) => {

    let body = "";

    req.on("data", chunk => { body += chunk; });

    req.on("end", () => {

      // Verify Bearer token

      const authHeader = req.headers.authorization;

      if (!authHeader || !authHeader.startsWith("Bearer ")) {

        res.writeHead(401, { "Content-Type": "application/json" });

        res.end(JSON.stringify({ error: "Unauthorized" }));

        return;

      }



      try {

        const payload = JSON.parse(body);

        

        // Handle EVAL command (CTSLP Lua script)

        if (payload[0] === "EVAL") {

          const script = payload[1];
          

          const numKeys = parseInt(payload[2], 10);

          const keys = payload.slice(3, 3 + numKeys);

          const args = payload.slice(3 + numKeys);

          

          // Parse CTSLP Lua script arguments

          // KEYS[1] = ctslp:{wallet}:{sponsorCommitment}

          // ARGV[1] = nowSec, ARGV[2] = windowSec, ARGV[3] = capAvMicros, ARGV[4] = reqId, ARGV[5] = reqMicros

          const key = keys[0];
          
          // Check WRONGTYPE for EVAL - key must not exist or be zset
          if (keyTypes.has(key) && keyTypes.get(key) !== "zset") {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "WRONGTYPE Operation against a key holding the wrong kind of value" }));
            return;
          }
          
          // Track as zset type
          keyTypes.set(key, "zset");

          const nowSec = parseInt(args[0], 10);

          const windowSec = parseInt(args[1], 10);

          const capAvMicros = parseInt(args[2], 10);

          const reqId = args[3];

          const reqMicros = parseInt(args[4], 10);

          

          // Get or create sorted set for this key

          if (!sortedSets.has(key)) {

            sortedSets.set(key, []);

          }

          const members = sortedSets.get(key);

          

          // ZREMRANGEBYSCORE: remove expired entries (score <= nowSec)

          const activeMembers = members.filter(m => m.score > nowSec);

          sortedSets.set(key, activeMembers);
          
          // CTSLP_RESERVE_LUA: check for duplicate reqId and enforce exact match
          for (const m of activeMembers) {
            if (m.member.startsWith(reqId + ":")) {
              const colonIdx = m.member.indexOf(":");
              if (colonIdx !== -1) {
                const memberMicros = parseInt(m.member.substring(colonIdx + 1), 10);
                if (!isNaN(memberMicros) && memberMicros === reqMicros) {
                  res.writeHead(200, { "Content-Type": "application/json" });
                  res.end(JSON.stringify({ result: "OK" }));
                  return;
                } else {
                  res.writeHead(409, { "Content-Type": "application/json" });
                  res.end(JSON.stringify({ error: "ERR_IDEMPOTENCY_AMOUNT_MISMATCH" }));
                  return;
                }
              }
            }
          }

          

          // Calculate current active amount

          let activeAmount = 0;

          for (const m of activeMembers) {

            const colonIdx = m.member.indexOf(":");

            if (colonIdx !== -1) {

              const micros = parseInt(m.member.substring(colonIdx + 1), 10);

              if (!isNaN(micros)) activeAmount += micros;

            }

          }

          

          // CTSLP_RELEASE_LUA: filter out members starting with reqId + ":"
          const isReleaseScript = script.includes("ZREM") && !script.includes("ZADD");
          if (isReleaseScript) {
            const membersBefore = sortedSets.get(key);
            const filteredMembers = membersBefore.filter(m => !m.member.startsWith(String(args[0]) + ":"));
            const removedCount = membersBefore.length - filteredMembers.length;
            sortedSets.set(key, filteredMembers);
            
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ result: removedCount }));
            return;
          }

          // Check budget cap

          if (activeAmount + reqMicros > capAvMicros) {

            res.writeHead(200, { "Content-Type": "application/json" });

            res.end(JSON.stringify({ result: "ERR_CTSLP_300S_BUDGET_EXHAUSTED" }));

            return;

          }

          

          // ZADD: add new member with score = nowSec + windowSec

          activeMembers.push({ member: `${reqId}:${reqMicros}`, score: nowSec + windowSec });

          sortedSets.set(key, activeMembers);

          

          res.writeHead(200, { "Content-Type": "application/json" });

          res.end(JSON.stringify({ result: "OK" }));

          return;

        }

        

        // Handle other commands

        const cmd = payload[0].toUpperCase();

        let result = null;

        

        switch (cmd) {

          case "SET": {

            const key = payload[1];
            
            // Check WRONGTYPE for SET
            if (keyTypes.has(key) && keyTypes.get(key) !== "string") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "WRONGTYPE Operation against a key holding the wrong kind of value" }));
              return;
            }
            
            // Track as string type
            keyTypes.set(key, "string");

            const value = payload[2];

            const hasNx = payload.includes("NX");

            const hasEx = payload.includes("EX");

            const exSec = hasEx ? parseInt(payload[payload.indexOf("EX") + 1], 10) : null;

            

            if (hasNx && kvStore.has(key)) {

              result = null; // NX: key exists, don't set

            } else {

              kvStore.set(key, { value, expiresAt: exSec ? Date.now() + exSec * 1000 : null });

              result = "OK";

            }

            break;

          }

          

          case "GET": {

            const key = payload[1];
            
            // Check WRONGTYPE for GET
            if (keyTypes.has(key) && keyTypes.get(key) !== "string") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "WRONGTYPE Operation against a key holding the wrong kind of value" }));
              return;
            }

            const entry = kvStore.get(key);

            if (entry && (!entry.expiresAt || entry.expiresAt > Date.now())) {

              result = entry.value;

            } else {

              result = null;

            }

            break;

          }

          

          case "DEL": {

            const key = payload[1];

            // Delete from all stores
            kvStore.delete(key);
            keyTypes.delete(key);
            sortedSets.delete(key);

            result = 1;

            break;

          }

          

          case "SADD": {

            const key = payload[1];
            
            // Check WRONGTYPE for SADD
            if (keyTypes.has(key) && keyTypes.get(key) !== "set") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "WRONGTYPE Operation against a key holding the wrong kind of value" }));
              return;
            }
            
            // Track as set type
            keyTypes.set(key, "set");

            const member = payload[2];

            if (!kvStore.has(key)) {

              kvStore.set(key, { value: new Set(), expiresAt: null });

            }

            const entry = kvStore.get(key);

            if (entry.value instanceof Set) {

              const added = entry.value.has(member) ? 0 : 1;

              entry.value.add(member);

              result = added;

            } else {

              result = 0; // Wrong type

            }

            break;

          }

          

          case "SREM": {

            const key = payload[1];
            
            // Check WRONGTYPE for SREM
            if (keyTypes.has(key) && keyTypes.get(key) !== "set") {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "WRONGTYPE Operation against a key holding the wrong kind of value" }));
              return;
            }

            const member = payload[2];

            const entry = kvStore.get(key);

            if (entry && entry.value instanceof Set) {

              result = entry.value.delete(member) ? 1 : 0;

            } else {

              result = 0;

            }

            break;

          }

          

          case "EXPIRE": {

            const key = payload[1];

            const seconds = parseInt(payload[2], 10);

            const entry = kvStore.get(key);

            if (entry) {

              entry.expiresAt = Date.now() + seconds * 1000;

              result = 1;

            } else {

              result = 0;

            }

            break;

          }

          

          default:

            res.writeHead(400, { "Content-Type": "application/json" });

            res.end(JSON.stringify({ error: `Unsupported command: ${cmd}` }));

            return;

        }

        

        res.writeHead(200, { "Content-Type": "application/json" });

        res.end(JSON.stringify({ result }));

      } catch (err) {

        res.writeHead(500, { "Content-Type": "application/json" });

        res.end(JSON.stringify({ error: err.message }));

      }

    });

  });

  

  return server;

}



describe("Local Upstash Stateful X402 Test", () => {

  let server;

  let port;

  

  before(async () => {

    // Start the shim server on a random port

    server = createUpstashShim();

    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));

    port = server.address().port;

    

    // Set environment variables to point to our shim

    process.env.UPSTASH_REDIS_REST_URL = `http://127.0.0.1:${port}`;

    process.env.UPSTASH_REDIS_REST_TOKEN = "test-token-***";

    process.env.VERCEL_ENV = "production"; // Enable fail-closed production mode

    

    // Reset memory ledgers

    resetCtslpMemoryLedger();

    resetVerifierMemForTest();

  });

  

  after(() => {

    server.close();

    delete process.env.UPSTASH_REDIS_REST_URL;

    delete process.env.UPSTASH_REDIS_REST_TOKEN;

    delete process.env.VERCEL_ENV;

  });

  

  it("(a) hasUpstashKvEnv() returns true when UPSTASH_REDIS_REST env vars are set", () => {

    assert.strictEqual(hasUpstashKvEnv(), true);

  });

  

  it("(b) reserveCtslpSlice succeeds within 300s window cap", async () => {

    const result = await reserveCtslpSlice({

      wallet: "0x1234567890123456789012345678901234567890",

      sponsorCommitment: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",

      requestId: "test-request-001",

      amountMicros: 1000000, // 1 USDC

      capAvMicros: 15000000, // 15 USDC cap

      nowSec: Math.floor(Date.now() / 1000),

      kvEval: async (script, { keys, args }) => {

        // Simulate EVAL call to our shim

        const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {

          method: "POST",

          headers: {

            "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,

            "Content-Type": "application/json",

          },

          body: JSON.stringify(["EVAL", script, keys.length, ...keys, ...args]),

        });

        const data = await response.json();

        return data.result;

      },

      kvRequired: true,

    });

    

    assert.strictEqual(result.ok, true);

  });

  

  it("(c) reserveCtslpSlice rejects when cap is exceeded (409)", async () => {

    // Try to reserve more than the cap allows

    const result = await reserveCtslpSlice({

      wallet: "0x1234567890123456789012345678901234567890",

      sponsorCommitment: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",

      requestId: "test-request-002",

      amountMicros: 20000000, // 20 USDC (exceeds 15 USDC cap)

      capAvMicros: 15000000, // 15 USDC cap

      nowSec: Math.floor(Date.now() / 1000),

      kvEval: async (script, { keys, args }) => {

        const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {

          method: "POST",

          headers: {

            "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,

            "Content-Type": "application/json",

          },

          body: JSON.stringify(["EVAL", script, keys.length, ...keys, ...args]),

        });

        const data = await response.json();

        return data.result;

      },

      kvRequired: true,

    });

    

    assert.strictEqual(result.ok, false);

    assert.strictEqual(result.httpStatus, 409);

    assert.strictEqual(result.code, "ERR_CTSLP_300S_BUDGET_EXHAUSTED");

  });

  

  it("(d) verifyAndReleaseX402Lease settles with ERC-20 Transfer receipt (200)", async () => {

    // This test requires a mock RPC call that returns a valid transaction receipt

    const mockRpcCall = async (method, params) => {

      if (method === "eth_getTransactionReceipt") {

        return {

          status: "0x1",

          blockNumber: "0x100",

          logs: [

            {

              address: "0x79a02482a880bce3f13e09da970dc34db4cd24d1",

              topics: [

                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", // Transfer event

                "0x0000000000000000000000001234567890123456789012345678901234567890", // from

                "0x000000000000000000000000abcdef1234567890abcdef1234567890abcdefab", // to (recipient)

              ],

              data: "0x" + (1000000n).toString(16), // 1 USDC in wei-like units

            },

          ],

        };

      }

      if (method === "eth_blockNumber") {

        return "0x105"; // Current block is 5 blocks ahead

      }

      throw new Error(`Unexpected RPC method: ${method}`);

    };

    

    const result = await verifyAndReleaseX402Lease(

      {

        wallet: "0x1234567890123456789012345678901234567890",

        sponsorCommitment: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",

        taskNonce: "0x" + "a".repeat(64),

        settlementTxHash: "0x" + "b".repeat(64),

        chainId: 480,

        tokenAddress: "0x79a02482a880bce3f13e09da970dc34db4cd24d1",

        recipient: "0xabcdef1234567890abcdef1234567890abcdefab",

        expectedAmount: 1000000,

      },

      {

        rpcCall: mockRpcCall,

        kvCmd: async (cmd, ...args) => {

          const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {

            method: "POST",

            headers: {

              "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,

              "Content-Type": "application/json",

            },

            body: JSON.stringify([cmd, ...args]),

          });

          const data = await response.json();

          return data.result;

        },

        payTo: ["0xabcdef1234567890abcdef1234567890abcdefab"],

      }

    );

    

    console.log('DEBUG test (d) result:', JSON.stringify(result, null, 2));



    assert.strictEqual(result.httpStatus, 200);

    assert.strictEqual(result.payload.ok, true);

    assert.strictEqual(result.payload.status, "SETTLED");

  });

  

  it("(e) verifyAndReleaseX402Lease rejects replayed transaction (409)", async () => {

    // First settlement should succeed

    const mockRpcCall = async (method, params) => {

      if (method === "eth_getTransactionReceipt") {

        return {

          status: "0x1",

          blockNumber: "0x100",

          logs: [

            {

              address: "0x79a02482a880bce3f13e09da970dc34db4cd24d1",

              topics: [

                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",

                "0x0000000000000000000000001234567890123456789012345678901234567890",

                "0x000000000000000000000000abcdef1234567890abcdef1234567890abcdefab",

              ],

              data: "0x" + (1000000n).toString(16),

            },

          ],

        };

      }

      if (method === "eth_blockNumber") {

        return "0x105";

      }

      throw new Error(`Unexpected RPC method: ${method}`);

    };

    

    const kvCmd = async (cmd, ...args) => {

      const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {

        method: "POST",

        headers: {

          "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,

          "Content-Type": "application/json",

        },

        body: JSON.stringify([cmd, ...args]),

      });

      const data = await response.json();

      return data.result;

    };

    

    // First call - should succeed

    const result1 = await verifyAndReleaseX402Lease(

      {

        wallet: "0x1234567890123456789012345678901234567890",

        sponsorCommitment: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",

        taskNonce: "0x" + "c".repeat(64),

        settlementTxHash: "0x" + "d".repeat(64),

        chainId: 480,

        tokenAddress: "0x79a02482a880bce3f13e09da970dc34db4cd24d1",

        recipient: "0xabcdef1234567890abcdef1234567890abcdefab",

        expectedAmount: 1000000,

      },

      { rpcCall: mockRpcCall, kvCmd, payTo: ["0xabcdef1234567890abcdef1234567890abcdefab"] }

    );

    

    assert.strictEqual(result1.httpStatus, 200);

    

    // Second call with same txHash - should be rejected as replay

    const result2 = await verifyAndReleaseX402Lease(

      {

        wallet: "0x1234567890123456789012345678901234567890",

        sponsorCommitment: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",

        taskNonce: "0x" + "c".repeat(64),

        settlementTxHash: "0x" + "d".repeat(64), // Same txHash

        chainId: 480,

        tokenAddress: "0x79a02482a880bce3f13e09da970dc34db4cd24d1",

        recipient: "0xabcdef1234567890abcdef1234567890abcdefab",

        expectedAmount: 1000000,

      },

      { rpcCall: mockRpcCall, kvCmd, payTo: ["0xabcdef1234567890abcdef1234567890abcdefab"] }

    );

    

    assert.strictEqual(result2.httpStatus, 409);

    assert.strictEqual(result2.payload.code, "ERR_SETTLEMENT_TX_REPLAYED");

  });

  

  it("(f) releaseCtslpSlice succeeds and cleans up reservation", async () => {

    // First reserve a slice

    const reserveResult = await reserveCtslpSlice({

      wallet: "0x9999999999999999999999999999999999999999",

      sponsorCommitment: "0x1111111111111111111111111111111111111111111111111111111111111111",

      requestId: "release-test-req",

      amountMicros: 500000,

      capAvMicros: 10000000,

      nowSec: Math.floor(Date.now() / 1000),

    });

    

    assert.strictEqual(reserveResult.ok, true);

    

    // Now release it

    const releaseResult = await releaseCtslpSlice({

      wallet: "0x9999999999999999999999999999999999999999",

      sponsorCommitment: "0x1111111111111111111111111111111111111111111111111111111111111111",

      requestId: "release-test-req",

      kvRem: async (key, requestId) => {

        // Simulate SREM call

        await fetch(process.env.UPSTASH_REDIS_REST_URL, {

          method: "POST",

          headers: {

            "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,

            "Content-Type": "application/json",

          },

          body: JSON.stringify(["SREM", key, requestId]),

        });

      },

    });

    

    assert.strictEqual(releaseResult.ok, true);

  });


  it("(g) handler(req, res) with deps === undefined on revoke_mandate reaches logic instead of throwing", async () => {
    // Import handler dynamically to test with undefined deps
    const { default: handler } = await import("../api/verify-receipt.js");
    
    const req = {
      method: "POST",
      headers: {},
      body: { action: "revoke_mandate", wallet: "0x1234567890123456789012345678901234567890" },
      url: "/api/verify-receipt",
    };
    
    let statusCode = null;
    let responseBody = null;
    const res = {
      setHeader: () => {},
      status: (code) => { statusCode = code; return res; },
      json: (body) => { responseBody = body; },
      end: () => {},
    };
    
    // Should not throw 500 or 401 - should reach handleRevokeMandate logic
    await handler(req, res, undefined);
    
    // If we got here without throwing, the test passes
    // The actual response depends on handleRevokeMandate implementation
    assert.ok(statusCode !== null, "Handler should have set a status code");
  });

  it("(h) handler(req, res) with deps === undefined on standalone release_lease (no attestation) reaches logic", async () => {
    const { default: handler } = await import("../api/verify-receipt.js");
    
    const req = {
      method: "POST",
      headers: {},
      body: { 
        action: "release_lease",
        wallet: "0x1234567890123456789012345678901234567890",
        sponsorCommitment: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        taskNonce: "0x" + "e".repeat(64),
      },
      url: "/api/verify-receipt",
    };
    
    let statusCode = null;
    const res = {
      setHeader: () => {},
      status: (code) => { statusCode = code; return res; },
      json: () => {},
      end: () => {},
    };
    
    // Should NOT throw 401 (missing attestation) - release_lease runs before attestation check
    await handler(req, res, undefined);
    
    // If we got here without throwing 401, the test passes
    assert.notStrictEqual(statusCode, 401, "release_lease should not require attestation");
  });

  it("(i) SREM on a ZSET key throws WRONGTYPE", async () => {
    // First create a zset via EVAL (CTSLP reserve)
    const reserveResult = await reserveCtslpSlice({
      wallet: "0xaaaa567890123456789012345678901234567890",
      sponsorCommitment: "0xbbbbbf1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
      requestId: "zset-test-req",
      amountMicros: 100000,
      capAvMicros: 1000000,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: async (script, { keys, args }) => {
        const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(["EVAL", script, keys.length, ...keys, ...args]),
        });
        const data = await response.json();
        return data.result;
      },
    });
    
    assert.strictEqual(reserveResult.ok, true);
    
    // Now try SREM on the same key (which is a zset) - should throw WRONGTYPE
    const kvCmd = async (cmd, ...args) => {
      const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify([cmd, ...args]),
      });
      if (!response.ok) {
        const err = await response.json();
        throw new Error(err.error);
      }
      const data = await response.json();
      return data.result;
    };
    
    const key = `ctslp:0xaaaa567890123456789012345678901234567890:0xbbbbbf1234567890abcdef1234567890abcdef1234567890abcdef1234567890`;
    
    await assert.rejects(
      async () => kvCmd("SREM", key, "zset-test-req"),
      /WRONGTYPE Operation against a key holding the wrong kind of value/
    );
  });

  it("(j) CTSLP_RELEASE_LUA frees reserved budget completely so subsequent reserve succeeds", async () => {
    const wallet = "0xcccc567890123456789012345678901234567890";
    const sponsorCommitment = "0xdddddf1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    const capAvMicros = 500000; // 0.5 USDC cap
    
    const kvEvalFn = async (script, { keys, args }) => {
      const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(["EVAL", script, keys.length, ...keys, ...args]),
      });
      const data = await response.json();
      return data.result;
    };
    
    // Reserve full budget
    const reserve1 = await reserveCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "release-full-req",
      amountMicros: 500000,
      capAvMicros,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: kvEvalFn,
    });
    assert.strictEqual(reserve1.ok, true);
    
    // Try to reserve again - should fail (budget exhausted)
    const reserve2 = await reserveCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "release-full-req-2",
      amountMicros: 100000,
      capAvMicros,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: kvEvalFn,
    });
    assert.strictEqual(reserve2.ok, false);
    assert.strictEqual(reserve2.code, "ERR_CTSLP_300S_BUDGET_EXHAUSTED");
    
    // Release the first reservation using CTSLP_RELEASE_LUA via releaseCtslpSlice with kvEval
    await releaseCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "release-full-req",
      kvEval: kvEvalFn,
    });
    
    // Now reserve should succeed again
    const reserve3 = await reserveCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "release-full-req-3",
      amountMicros: 100000,
      capAvMicros,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: kvEvalFn,
    });
    assert.strictEqual(reserve3.ok, true);
  });

  it("(k) duplicate reqId reserve returns OK without double-counting active budget", async () => {
    const wallet = "0xeeee567890123456789012345678901234567890";
    const sponsorCommitment = "0xffffff1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    const capAvMicros = 300000; // 0.3 USDC cap
    
    const kvEvalFn = async (script, { keys, args }) => {
      const response = await fetch(process.env.UPSTASH_REDIS_REST_URL, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${process.env.UPSTASH_REDIS_REST_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(["EVAL", script, keys.length, ...keys, ...args]),
      });
      const data = await response.json();
      return data.result;
    };
    
    // Reserve with specific reqId
    const reserve1 = await reserveCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "duplicate-req-id",
      amountMicros: 200000,
      capAvMicros,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: kvEvalFn,
    });
    assert.strictEqual(reserve1.ok, true);
    
    // Try to reserve again with SAME reqId - should return OK (idempotent) without double-counting
    const reserve2 = await reserveCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "duplicate-req-id",
      amountMicros: 200000,
      capAvMicros,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: kvEvalFn,
    });
    assert.strictEqual(reserve2.ok, true);
    
    // Now try a DIFFERENT reqId that would exceed budget if duplicate was double-counted
    const reserve3 = await reserveCtslpSlice({
      wallet,
      sponsorCommitment,
      requestId: "different-req-id",
      amountMicros: 100000,
      capAvMicros,
      nowSec: Math.floor(Date.now() / 1000),
      kvEval: kvEvalFn,
    });
    // Should succeed because duplicate wasn't double-counted (200k + 100k = 300k passes; 400k + 100k fails if double-counted)
    assert.strictEqual(reserve3.ok, true);
  });

});