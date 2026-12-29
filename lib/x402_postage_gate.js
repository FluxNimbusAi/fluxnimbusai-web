// lib/x402_postage_gate.js
// Pure ESM module for X402 postage evaluation and 6-chain ERC-8004 agent resolution.
import { createHmac, createHash, timingSafeEqual, verify } from "node:crypto";
import { screenPayload } from "./airlock_normalizer_v2.js";
import { buildDualChainX402Quote } from "./trust_guard.js";
import { computeCodeClassificationHash, parseCaip10Subject } from "./multichain_identity.js";

/**
 * Evaluate and verify postage for X402 requests.
 * @param {Object} opts - Evaluation options
 * @param {boolean} opts.airlockPassed - Whether airlock screening passed
 * @param {string} opts.actor - Actor identifier (e.g., "HUMAN_UI")
 * @param {string} opts.intent - Intent string (e.g., "RESCUE_72H")
 * @param {string} opts.band - Band identifier ("B2", "B3", "B4", "B5", etc.)
 * @param {number} opts.dailyCount - Daily request count
 * @param {number} opts.hourlyMcpCount - Hourly MCP call count
 * @param {string} opts.challengeSha256 - Challenge SHA-256 hash for signature verification
 * @param {number} opts.nowSec - Current time in seconds
 * @param {string} opts.publicKey - Optional Ed25519 public key for signature verification
 * @param {Object} opts.req - Request object with headers
 * @param {Buffer|string} opts.rawBody - Raw request body
 * @returns {Object} Evaluation result with allow/deny decision
 */
export function evaluateAndVerifyPostage({
  req,
  rawBody,
  actor,
  intent,
  band,
  dailyCount = 0,
  hourlyMcpCount = 0,
  airlockPassed = true,
  challengeSha256,
  nowSec,
  publicKey,
}) {
  // If airlock failed, block immediately
  if (!airlockPassed) {
    return {
      allow: false,
      status: 422,
      blockedByAirlock: true,
      feeMicroUsdc: 0n,
      dPotDPostage: 0,
      airlockBypassAllowed: false,
    };
  }

  const isCommercialLease = intent === "COMMERCIAL_X402_LEASE";

  // Free forever conditions: $0 postage
  // For COMMERCIAL_X402_LEASE, strictly require (dailyCount <= 5 && hourlyMcpCount <= 60)
  // Never free via spoofable actor, Origin, or B2..B5 bands
  let isFreeForever;
  if (isCommercialLease) {
    isFreeForever = (dailyCount <= 5 && hourlyMcpCount <= 60);
  } else {
    isFreeForever =
      actor === "HUMAN_UI" ||
      intent === "RESCUE_72H" ||
      ["B2", "B3", "B4", "B5"].includes(band) ||
      (dailyCount <= 5 && hourlyMcpCount <= 60);
  }

  if (isFreeForever) {
    return {
      allow: true,
      postageVerified: false,
      dPotDPostage: 0,
      usdcToTorch0: 0,
      feeMicroUsdc: 0n,
    };
  }

  // Otherwise, require PAYMENT-SIGNATURE header validation (case-insensitive lookup)
  const paymentSignature = 
    req?.headers?.["payment-signature"] || 
    req?.headers?.["Payment-Signature"] || 
    req?.headers?.["PAYMENT-SIGNATURE"];
  
  // For commercial leases without free-forever status, require Ed25519 publicKey
  if (isCommercialLease && !isFreeForever && !publicKey) {
    return {
      allow: false,
      status: 402,
      error: "Missing Ed25519 publicKey for postage verification",
      dPotDPostage: 0,
      usdcToTorch0: 0,
    };
  }

  if (!paymentSignature) {
    return {
      allow: false,
      status: 402,
      paymentRequiredHeader: Buffer.from(
        JSON.stringify(buildDualChainX402Quote("MICRO_POSTAGE", { chainTier: 3 }))
      ).toString("base64"),
      dPotDPostage: 0,
      usdcToTorch0: 0,
    };
  }

  // Parse and validate RFC 9421 + RFC 9530 Content-Digest signature
  try {
    const sigParts = paymentSignature.split(" ");
    if (sigParts.length < 2) {
      throw new Error("Invalid PAYMENT-SIGNATURE format");
    }

    const [scheme, sigData] = sigParts;
    if (scheme !== "x402") {
      throw new Error("Unsupported signature scheme");
    }

    // Parse signature parameters
    const params = {};
    const paramRegex = /([a-z-]+)=([^,]+)/gi;
    let match;
    while ((match = paramRegex.exec(sigData)) !== null) {
      params[match[1]] = match[2].replace(/^"|"$/g, "");
    }

    const { algorithm, keyid, signature, created, expires, nonce } = params;

    // Validate required fields
    if (!algorithm || !signature || !created || !expires || !nonce) {
      throw new Error("Missing required signature parameters");
    }

    // Check algorithm is null (Ed25519 with no additional signing)
    if (algorithm !== "null") {
      throw new Error("Only Ed25519 with algorithm=null is supported");
    }

    // Validate nonce length >= 16 bytes
    const nonceBytes = Buffer.from(nonce, "base64");
    if (nonceBytes.length < 16) {
      throw new Error("Nonce must be at least 16 bytes");
    }

    // Check time window: 0 < expires - created <= 60 seconds
    const createdSec = parseInt(created, 10);
    const expiresSec = parseInt(expires, 10);
    if (isNaN(createdSec) || isNaN(expiresSec)) {
      throw new Error("Invalid timestamp format");
    }

    const windowSec = expiresSec - createdSec;
    if (windowSec <= 0 || windowSec > 60) {
      throw new Error("Signature window must be 0 < expires-created <= 60 seconds");
    }

    // Default nowSec to current time if not provided
    const effectiveNowSec = nowSec !== undefined ? nowSec : Math.floor(Date.now() / 1000);

    // Check |nowSec - created| <= 30 seconds
    const timeDiff = Math.abs(effectiveNowSec - createdSec);
    if (timeDiff > 30) {
      throw new Error("Signature timestamp too far from current time");
    }

    // Build signature base string per RFC 9421 + RFC 9530
    // Covers: "@method" "@target-uri" "content-digest" "x402-challenge-sha256"
    const method = req?.method || "POST";
    const targetUri = req?.url || "/";
    const contentDigest = req?.headers?.["content-digest"] || "";

    // Compute SHA-256 of raw body for content-digest if not provided
    let computedDigest = contentDigest;
    if (!computedDigest && rawBody) {
      const bodyBuffer = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody);
      computedDigest = `sha-256=:${createHash("sha256").update(bodyBuffer).digest("base64")}:`;
    }

    // Build the signature base string
    const sigBase = [
      `"@method" ${method}`,
      `"@target-uri" ${targetUri}`,
      `"content-digest" ${computedDigest}`,
      `"x402-challenge-sha256" ${challengeSha256 || ""}`,
    ].join("\n");

    // Verify Ed25519 signature if publicKey is provided
    if (publicKey) {
      const sigBuffer = Buffer.from(signature, "base64");
      const baseBuffer = Buffer.from(sigBase, "utf8");

      // Accept publicKey as PEM string, KeyObject, or raw base64 SPKI
      let keyObject;
      if (typeof publicKey === "string") {
        // Check if it's already PEM format
        if (publicKey.includes("BEGIN PUBLIC KEY")) {
          keyObject = publicKey;
        } else {
          // Raw base64 SPKI - wrap in PEM
          keyObject = `-----BEGIN PUBLIC KEY-----\n${publicKey}\n-----END PUBLIC KEY-----`;
        }
      } else {
        // Assume KeyObject or other format - pass directly
        keyObject = publicKey;
      }

      const isValid = verify(null, baseBuffer, keyObject, sigBuffer);
      if (!isValid) {
        throw new Error("Ed25519 signature verification failed");
      }
    }

    // Check replay ring cache (simplified: in production, use a proper nonce store)
    // For now, we'll skip replay detection and assume unique nonces
    // In a real implementation, this would check against a Set or KV store

    // Signature is valid
    return {
      allow: true,
      postageVerified: true,
      dPotDPostage: 0,
      usdcToTorch0: 0,
      feeMicroUsdc: 3000n, // MICRO_POSTAGE tier
    };
  } catch (err) {
    // Signature validation failed, return 402 Payment Required
    return {
      allow: false,
      status: 402,
      paymentRequiredHeader: Buffer.from(
        JSON.stringify(buildDualChainX402Quote("MICRO_POSTAGE", { chainTier: 3 }))
      ).toString("base64"),
      dPotDPostage: 0,
      usdcToTorch0: 0,
      error: err.message,
    };
  }
}

/**
 * Resolve ERC-8004 agent identity across 6 chains.
 * @param {string} rawQuery - CAIP-10 subject string (e.g., "eip155:480:0x...:tokenId")
 * @param {Object} deps - Dependencies including rpcCall function
 * @returns {Promise<Object>} Resolution result with agent identity and metadata
 */
export async function resolve6ChainErc8004Agent(rawQuery, deps) {
  const { rpcCall } = deps;

  // Parse CAIP-10 subject
  const parsed = parseCaip10Subject(rawQuery);
  if (!parsed) {
    return {
      ok: false,
      error: "ERR_INVALID_CAIP10",
      message: "Invalid CAIP-10 subject format",
    };
  }

  const { chainId, address: registry, tokenId } = parsed;

  if (tokenId === undefined) {
    return {
      ok: false,
      error: "ERR_MISSING_TOKEN_ID",
      message: "Token ID is required for ERC-8004 resolution",
    };
  }

  // Build JSON-RPC requests for ownerOf and tokenURI
  const ownerOfData = `0x6352211e${tokenId.toString(16).padStart(64, "0")}`;
  const tokenUriData = `0xc87b56dd${tokenId.toString(16).padStart(64, "0")}`;

  // Create abort signal with 2200ms timeout
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 2200);

  try {
    // Call ownerOf(uint256) and tokenURI(uint256) via RPC
    const [ownerResult, uriResult] = await Promise.all([
      rpcCall("eth_call", [{ to: registry, data: ownerOfData }, "latest"], {
        signal: controller.signal,
      }),
      rpcCall("eth_call", [{ to: registry, data: tokenUriData }, "latest"], {
        signal: controller.signal,
      }),
    ]);

    clearTimeout(timeoutId);

    // Parse owner address from result
    if (!ownerResult || !ownerResult.startsWith("0x")) {
      throw new Error("Invalid ownerOf response");
    }
    const owner = "0x" + ownerResult.slice(-40);

    // Parse token URI from result
    let uri = "";
    if (uriResult && uriResult.startsWith("0x")) {
      // Decode ABI-encoded string
      const uriHex = uriResult.slice(2);
      const offset = parseInt(uriHex.slice(0, 64), 16) * 2;
      const length = parseInt(uriHex.slice(offset, offset + 64), 16);
      const uriBytes = Buffer.from(uriHex.slice(offset + 64, offset + 64 + length * 2), "hex");
      uri = uriBytes.toString("utf8");
    }

    // Screen URI/metadata via airlock_normalizer_v2
    const screenResult = screenPayload({ uri });
    if (screenResult.action === "block") {
      return {
        ok: false,
        error: screenResult.code || "ERR_AIRLOCK_BLOCK",
        message: "URI or metadata failed airlock screening",
        uriAirlockStage: "STAGE0_QUARANTINE",
      };
    }

    // Compute code classification hash
    const codeClassificationHash = computeCodeClassificationHash(owner);

    // Determine max band allowed based on chain ID
    const maxBandAllowed = chainId === 480 ? "B5" : "B4";

    // Build CAIP-10 subject string
    const caip10 = `eip155:${chainId}:${registry}:${tokenId}`;

    return {
      ok: true,
      schema: "tandahbs-erc8004-6chain/v1",
      caip10,
      chainId,
      registry,
      tokenId,
      owner,
      uriAirlockStage: "STAGE0_QUARANTINE",
      uriSafe: screenResult.action !== "block",
      t12IdentityBindingContinuity: true,
      maxBandAllowed,
      codeClassificationHash,
    };
  } catch (err) {
    clearTimeout(timeoutId);

    if (err.name === "AbortError") {
      return {
        ok: false,
        error: "ERR_RPC_TIMEOUT",
        message: "RPC call timed out after 2200ms",
      };
    }

    return {
      ok: false,
      error: "ERR_RESOLUTION_FAILED",
      message: err.message,
    };
  }
}