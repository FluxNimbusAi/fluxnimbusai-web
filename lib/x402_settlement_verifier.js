// lib/x402_settlement_verifier.js
// Pure ESM module for X402 settlement verification and lease release logic.
import { validateX402CommercialAsset, EPOCH1_ATTESTER_ADDRESS, NIMBUS_PRIMARY_ISSUER_ADDRESS } from './trust_guard.js';
import { verifyMessage, verifyTypedData } from 'ethers';
import crypto from 'node:crypto';

// V2 sponsor-mandate revocation domain (EIP-712) and commitment derivation.
export const REVOKE_MANDATE_V2_DOMAIN = Object.freeze({ name: "TandaHBS Sponsor Mandate", version: "2", chainId: 480 });
export const REVOKE_MANDATE_V2_TYPES = Object.freeze({
  RevokeSponsorMandateV2: [
    { name: "sponsorChain480", type: "address" },
    { name: "sponsorCommitment", type: "bytes32" },
    { name: "mandateNonce", type: "uint64" },
    { name: "revokeTimestamp", type: "uint64" }
  ]
});

/**
 * Derive the sponsor commitment: sha256(saltHex || sponsorAddr) over the raw
 * lowercase-hex preimage with no 0x prefixes. Returns "0x" + 64-hex digest.
 */
export function computeSponsorCommitment(saltHex, sponsorAddr) {
  const cleanSalt = String(saltHex ?? "").replace(/^0x/i, "").toLowerCase();
  const cleanAddr = String(sponsorAddr ?? "").replace(/^0x/i, "").toLowerCase();
  const preimage = Buffer.from(cleanSalt + cleanAddr, "hex");
  return "0x" + crypto.createHash("sha256").update(preimage).digest("hex");
}

export const SUPPORTED_CAIP2_NETWORKS = Object.freeze([
  "eip155:480",
  "eip155:8453",
  "eip155:1",
  "eip155:137",
  "eip155:42161",
  "eip155:10"
]);

export const FINALITY_POLICY_BY_CAIP2 = Object.freeze({
  "eip155:1": { minBlocks: 2, retryAfterSec: 24 },
  "eip155:137": { minBlocks: 5, requireFinalizedOver250Usd: true, retryAfterSec: 10 },
  "eip155:480": { minBlocks: 3, retryAfterSec: 6 },
  "eip155:8453": { minBlocks: 3, retryAfterSec: 6 },
  "eip155:42161": { minBlocks: 3, retryAfterSec: 6 },
  "eip155:10": { minBlocks: 3, retryAfterSec: 6 }
});

// Module-level fallback Sets for in-memory state tracking
const _revokedMandatesMem = new Set();
const _settledTxMem = new Set();

/**
 * Create a chain-specific JSON-RPC caller with environment variable preference and public fallbacks.
 * @param {number|string} chainId - The chain ID (e.g., 480, 8453)
 * @returns {Function} RPC call function accepting (method, params, options)
 */
export function createChainRpcCaller(chainId) {
  const envKey = `TANDAHBS_RPC_URL_${chainId}`;
  const envUrl = process.env[envKey];
  
  // Public fallback endpoints per chain
  const fallbacks = {
    480: [
      "https://worldchain-mainnet.g.alchemy.com/public",
      "https://480.rpc.thirdweb.com",
      "https://worldchain.drpc.org"
    ],
    8453: [
      "https://base-rpc.publicnode.com",
      "https://mainnet.base.org",
      "https://base.drpc.org"
    ],
    1: [
      "https://ethereum-rpc.publicnode.com",
      "https://eth.drpc.org",
      "https://cloudflare-eth.com"
    ],
    137: [
      "https://polygon-bor-rpc.publicnode.com",
      "https://1rpc.io/matic",
      "https://polygon.drpc.org"
    ],
    42161: [
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arb1.arbitrum.io/rpc",
      "https://arbitrum.drpc.org"
    ],
    10: [
      "https://optimism-rpc.publicnode.com",
      "https://mainnet.optimism.io",
      "https://1rpc.io/op"
    ]
  };

  const endpoints = envUrl ? [envUrl] : (fallbacks[chainId] || []);
  
  return async (method, params, options = {}) => {
    if (!endpoints.length) throw new Error(`No RPC endpoint available for chain ${chainId}`);
    
    // Try each endpoint with timeout
    for (const url of endpoints) {
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 1800);
        
        const response = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: Date.now(),
            method,
            params
          }),
          signal: controller.signal || options.signal
        });
        
        clearTimeout(timeoutId);
        
        if (!response.ok) continue;
        
        const data = await response.json();
        if (data.error) throw new Error(data.error.message || 'RPC error');
        return data.result;
      } catch (err) {
        // Try next endpoint on failure
        continue;
      }
    }
    
    throw new Error(`All RPC endpoints failed for chain ${chainId}`);
  };
}

/**
 * Reset internal memory sets (for testing purposes)
 */
export function resetVerifierMemForTest() {
  _revokedMandatesMem.clear();
  _settledTxMem.clear();
}

/**
 * Handle mandate revocation request
 * @param {Object} body - The request body containing sponsorship details
 * @param {Object} deps - Dependencies including kvCmd and verifyMandateSig
 * @returns {Object} HTTP response object with status and payload
 */
export async function handleRevokeMandate(body = {}, deps = {}) {
  const { sponsorCommitment, sponsorSalt, mandateNonce, revokeTimestamp, signature, sponsorLc } = body;
  const { kvCmd, verifyMandateSig } = deps;

  // Require 64-hex sponsor salt (0x prefix optional) - else 400
  if (!sponsorSalt || !/^(?:0x)?[0-9a-fA-F]{64}$/.test(String(sponsorSalt))) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_SPONSOR_SALT", code: "ERR_INVALID_SPONSOR_SALT", reasonCode: "ERR_INVALID_SPONSOR_SALT", message: "Invalid sponsor salt format" } };
  }

  // Validate bytes32 sponsorCommitment (0x + 64 hex chars)
  if (!sponsorCommitment || !/^0x[a-fA-F0-9]{64}$/.test(sponsorCommitment)) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_SPONSOR_COMMITMENT", code: "ERR_INVALID_SPONSOR_COMMITMENT", reasonCode: "ERR_INVALID_SPONSOR_COMMITMENT", message: "Invalid sponsor commitment format" } };
  }

  // Validate integer mandateNonce >= 0
  if (!Number.isInteger(mandateNonce) || mandateNonce < 0) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_MANDATE_NONCE", code: "ERR_INVALID_MANDATE_NONCE", reasonCode: "ERR_INVALID_MANDATE_NONCE", message: "Mandate nonce must be a non-negative integer" } };
  }

  // Hotfix EX2A: normalize sponsor address and bind signature recovery to it.
  const sponsorAddrLc = String(sponsorLc || "").toLowerCase();
  if (!/^0x[a-f0-9]{40}$/.test(sponsorAddrLc)) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_SPONSOR_ADDRESS", code: "ERR_INVALID_SPONSOR_ADDRESS", reasonCode: "ERR_INVALID_SPONSOR_ADDRESS", message: "Invalid sponsor address format" } };
  }

  // Commitment preimage check: sha256(salt||addr) must equal sponsorCommitment
  // (constant-time, 32-byte buffers). Mismatch => 403 with 0 KV writes, 0 PII stored.
  const commitmentLc = String(sponsorCommitment || "").toLowerCase();
  const expectedCommitmentLc = computeSponsorCommitment(sponsorSalt, sponsorAddrLc);
  const a = Buffer.from(expectedCommitmentLc.slice(2), "hex");
  const b = Buffer.from(commitmentLc.slice(2), "hex");
  if (a.length !== 32 || b.length !== 32 || !crypto.timingSafeEqual(a, b)) {
    return { httpStatus: 403, payload: { error: "ERR_SPONSOR_COMMITMENT_PREIMAGE_MISMATCH", code: "ERR_SPONSOR_COMMITMENT_PREIMAGE_MISMATCH", reasonCode: "ERR_SPONSOR_COMMITMENT_PREIMAGE_MISMATCH", message: "Sponsor commitment does not match salt+address preimage", pii_bytes: 0 } };
  }

  // Freshness: integer revokeTimestamp within +-300s of now - else 401
  if (!Number.isInteger(revokeTimestamp) || Math.abs(revokeTimestamp - Math.floor(Date.now() / 1000)) > 300) {
    return { httpStatus: 401, payload: { error: "ERR_STALE_REVOKE_TIMESTAMP", code: "ERR_STALE_REVOKE_TIMESTAMP", reasonCode: "ERR_STALE_REVOKE_TIMESTAMP", message: "Revoke timestamp outside +-300s window" } };
  }

  // Verify commitment-bound signature: EIP-191 string or EIP-712 typed data.
  const messageToVerify = `TANDAHBS_REVOKE_MANDATE_V2|480|${sponsorAddrLc}|${commitmentLc}|${mandateNonce}|${revokeTimestamp}`;
  let sigValid = false;

  try {
    if (body.signatureType === "eip712") {
      const recovered = await verifyTypedData(REVOKE_MANDATE_V2_DOMAIN, REVOKE_MANDATE_V2_TYPES, {
        sponsorChain480: sponsorAddrLc,
        sponsorCommitment: commitmentLc,
        mandateNonce: Number(mandateNonce),
        revokeTimestamp: Number(revokeTimestamp)
      }, signature);
      sigValid = typeof recovered === "string" && recovered.toLowerCase() === sponsorAddrLc;
    } else if (verifyMandateSig) {
      sigValid = await verifyMandateSig(messageToVerify, signature);
    } else {
      const recovered = await verifyMessage(messageToVerify, signature);
      sigValid = typeof recovered === "string" && recovered.toLowerCase() === sponsorAddrLc;
    }
  } catch (err) {
    return { httpStatus: 401, payload: { error: "ERR_INVALID_SIGNATURE", code: "ERR_INVALID_SIGNATURE", reasonCode: "ERR_INVALID_SIGNATURE", message: "Signature verification failed" } };
  }

  if (!sigValid) {
    return { httpStatus: 401, payload: { error: "ERR_INVALID_SIGNATURE", code: "ERR_INVALID_SIGNATURE", reasonCode: "ERR_INVALID_SIGNATURE", message: "Signature verification failed" } };
  }

  // Hotfix EX2A: key revocation by sponsorCommitment (canonical lowercase), matching isMandateRevoked.

  // Store in KV with SET NX EX 691200 (8 days)
  if (typeof kvCmd !== "function") {
    return { httpStatus: 503, payload: { ok: false, error: "KV_UNCONFIGURED_PRE_KV", code: "KV_UNCONFIGURED_PRE_KV", reasonCode: "KV_UNCONFIGURED_PRE_KV", message: "Durable revocation KV store is not configured yet" } };
  }
  const kvKey = `ctslp:mandate_revoked:${commitmentLc}:${mandateNonce}`;
  try {
    await kvCmd('SET', kvKey, '1', 'EX', 691200, 'NX');
    _revokedMandatesMem.add(`${commitmentLc}:${mandateNonce}`);
  } catch (err) {
    // If key already exists (NX failure), that's acceptable - it means already revoked
    if (!err.message.includes('already exists')) {
      return { httpStatus: 500, payload: { error: "ERR_KV_STORAGE_FAILED", code: "ERR_KV_STORAGE_FAILED", reasonCode: "ERR_KV_STORAGE_FAILED", message: err.message } };
    }
  }

  return { httpStatus: 200, payload: { ok: true, status: "REVOKED" } };
}

/**
 * Check if a mandate has been revoked
 * @param {string} sponsorCommitment - The sponsor commitment hash
 * @param {number} mandateNonce - The mandate nonce
 * @param {Function} kvCmd - KV command function
 * @returns {Promise<boolean>} True if revoked, false otherwise
 */
export async function isMandateRevoked(sponsorCommitment, mandateNonce, kvCmd) {
  // Hotfix EX2A: normalize commitment so lookup matches handleRevokeMandate storage keys.
  const commitmentLc = String(sponsorCommitment || "").toLowerCase();

  // Check in-memory set first
  const memKey = `${commitmentLc}:${mandateNonce}`;
  if (_revokedMandatesMem.has(memKey)) {
    return true;
  }

  // Check KV store
  try {
    const result = await kvCmd('GET', `ctslp:mandate_revoked:${commitmentLc}:${mandateNonce}`);
    return result === '1';
  } catch (err) {
    // If KV fails, fall back to memory only
    return false;
  }
}

/**
 * Verify and release X402 lease
 * @param {Object} body - The request body containing settlement or audience details
 * @param {Object} deps - Dependencies including rpcCall, kvCmd, payTo allowlist
 * @returns {Object} HTTP response object
 */
export async function verifyAndReleaseX402Lease(body = {}, deps = {}) {
  const { wallet, sponsorCommitment, taskNonce, settlementTxHash, audienceCaller, audienceSignature, releaseConfirmed } = body;
  const { rpcCall, kvCmd, payTo = [], allowUnsignedAudienceForTest = false } = deps;

  // Validate wallet address (0x + 40 hex chars)
  if (!wallet || !/^0x[a-fA-F0-9]{40}$/.test(wallet)) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_WALLET", code: "ERR_INVALID_WALLET", reasonCode: "ERR_INVALID_WALLET", message: "Invalid wallet address format" } };
  }

  // Validate sponsorCommitment (0x + 64 hex chars)
  if (!sponsorCommitment || !/^0x[a-fA-F0-9]{64}$/.test(sponsorCommitment)) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_SPONSOR_COMMITMENT", code: "ERR_INVALID_SPONSOR_COMMITMENT", reasonCode: "ERR_INVALID_SPONSOR_COMMITMENT", message: "Invalid sponsor commitment format" } };
  }

  // Validate taskNonce (0x + 64 hex chars)
  if (!taskNonce || !/^0x[a-fA-F0-9]{64}$/.test(taskNonce)) {
    return { httpStatus: 400, payload: { error: "ERR_INVALID_TASK_NONCE", code: "ERR_INVALID_TASK_NONCE", reasonCode: "ERR_INVALID_TASK_NONCE", message: "Invalid task nonce format" } };
  }

  // VULN-KV-1: revocation check (a KV GET) is deferred until AFTER authentication -
  // Path-1 receipt/allowlist validation or Path-2 audience signature recovery -
  // so unauthenticated floods burn 0 Redis GETs.

  // Path 1: Settlement transaction provided
  if (settlementTxHash) {
    // Validate bytes32 txHash
    if (!/^0x[a-fA-F0-9]{64}$/.test(settlementTxHash)) {
      return { httpStatus: 400, payload: { error: "ERR_INVALID_TX_HASH", code: "ERR_INVALID_TX_HASH", reasonCode: "ERR_INVALID_TX_HASH", message: "Invalid transaction hash format" } };
    }

    // Extract chainId from context or body (assuming it's provided)
    const chainId = body.chainId;
    if (![480, 8453, 1, 137, 42161, 10].includes(chainId)) {
      return { httpStatus: 400, payload: { error: "ERR_UNSUPPORTED_CHAIN", message: `Unsupported chain ID: ${chainId}` } };
    }

    // Default rpcCall if not provided in deps
    const effectiveRpcCall = deps.rpcCall || createChainRpcCaller(chainId);

    // Extract and validate canonical token address and recipient
    const tokenAddrLc = String(body.tokenAddress || body.tokenAddrLc || "").toLowerCase();
    const recipientLc = String(body.recipient || body.recipientLc || "").toLowerCase();
    const txHashLc = settlementTxHash.toLowerCase();
    
    // Validate commercial asset using (chainId, tokenAddrLc)
    const assetValidation = validateX402CommercialAsset(chainId, tokenAddrLc);
    if (!assetValidation.valid) {
      return { httpStatus: 400, payload: { error: assetValidation.reasonCode || "ERR_INVALID_ASSET", code: assetValidation.reasonCode || "ERR_INVALID_ASSET", reasonCode: assetValidation.reasonCode || "ERR_INVALID_ASSET", message: assetValidation.reason } };
    }

    // Validate recipient is in allowlist (using already-extracted recipientLc from above)
    const allowedRecipients = [EPOCH1_ATTESTER_ADDRESS.toLowerCase(), NIMBUS_PRIMARY_ISSUER_ADDRESS.toLowerCase(), ...payTo.map(p => String(p).toLowerCase())];
    if (!allowedRecipients.includes(recipientLc?.toLowerCase())) {
      return { httpStatus: 403, payload: { error: "ERR_RECIPIENT_MISMATCH", code: "ERR_RECIPIENT_MISMATCH", reasonCode: "ERR_RECIPIENT_MISMATCH", message: "Recipient not in allowlist" } };
    }

    // Verify receipt status and Transfer event (using already-extracted tokenAddrLc from above)
    let expectedAmount;
    try {
      expectedAmount = BigInt(body.expectedAmount ?? 0);
    } catch {
      expectedAmount = -1n;
    }
    if (expectedAmount <= 0n) {
      return { httpStatus: 400, payload: { error: "ERR_INVALID_EXPECTED_AMOUNT", code: "ERR_INVALID_EXPECTED_AMOUNT", reasonCode: "ERR_INVALID_EXPECTED_AMOUNT", message: "expectedAmount must be a positive integer" } };
    }
    
    try {
      // Create abort signal with 2500ms timeout
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 2500);

      // Call RPC to get transaction receipt
      const receiptResponse = await effectiveRpcCall('eth_getTransactionReceipt', [settlementTxHash], { signal: controller.signal });
      clearTimeout(timeoutId);

      if (!receiptResponse || !receiptResponse.status) {
        return { httpStatus: 400, payload: { error: "ERR_RECEIPT_NOT_FOUND", code: "ERR_RECEIPT_NOT_FOUND", reasonCode: "ERR_RECEIPT_NOT_FOUND", message: "Transaction receipt not found" } };
      }

      // Check status is 0x1 (success)
      if (receiptResponse.status !== '0x1') {
        return { httpStatus: 400, payload: { error: "ERR_TRANSACTION_FAILED", code: "ERR_TRANSACTION_FAILED", reasonCode: "ERR_TRANSACTION_FAILED", message: "Transaction did not succeed" } };
      }

      // Look for ERC-20 Transfer event: verify topic[0], log.address, and recipient in topics
      const transferTopic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
      const paddedRecipient = "0x" + recipientLc.slice(2).padStart(64, "0");
      
      const transferEvent = receiptResponse.logs?.find(log => {
        // Check topic[0] matches Transfer event signature
        if (log.topics?.[0] !== transferTopic) return false;
        
        // Check log address matches token address
        if (log.address?.toLowerCase() !== tokenAddrLc) return false;
        
        // Check recipient appears at topics[2] (ERC-20 Transfer event: indexed 'to' address)
        const recipientMatch = log.topics?.[2]?.toLowerCase() === paddedRecipient.toLowerCase();

        return recipientMatch;
      });

      if (!transferEvent) {
        return { httpStatus: 400, payload: { error: "ERR_TRANSFER_EVENT_NOT_FOUND", code: "ERR_TRANSFER_EVENT_NOT_FOUND", reasonCode: "ERR_TRANSFER_EVENT_NOT_FOUND", message: "ERC-20 Transfer event not found" } };
      }

      // Verify transfer amount >= expectedAmount
      const transferAmount = BigInt(transferEvent.data);
      if (transferAmount < expectedAmount) {
        return { httpStatus: 400, payload: { error: "ERR_INSUFFICIENT_TRANSFER", message: `Transfer amount ${transferAmount} is less than expected ${expectedAmount}` } };
      }

      // VULN-KV-1: mandate revocation check only AFTER schema/allowlist/RPC
      // Transfer receipt validation passed (authenticated request).
      const revokedP1 = await isMandateRevoked(sponsorCommitment, body.mandateNonce || 0, kvCmd);
      if (revokedP1) {
        return { httpStatus: 403, payload: { error: "ERR_MANDATE_REVOKED", code: "ERR_MANDATE_REVOKED", reasonCode: "ERR_MANDATE_REVOKED", message: "The sponsorship mandate has been revoked" } };
      }

      // Check finality policy
      const caip2Key = `eip155:${chainId}`;
      const finalityPolicy = FINALITY_POLICY_BY_CAIP2[caip2Key];
      
      if (finalityPolicy) {
        // Get latest block number from RPC for accurate confirmation count
        const headHex = await effectiveRpcCall("eth_blockNumber", []);
        const currentBlock = headHex ? BigInt(headHex) : BigInt(receiptResponse.blockNumber);
        const receiptBlock = BigInt(receiptResponse.blockNumber);
        const confirmations = currentBlock >= receiptBlock ? (currentBlock - receiptBlock + 1n) : 1n;
        
        // For Polygon, check if amount > $250 requires finalized status
        const effectiveUsdMicros = transferAmount > expectedAmount ? transferAmount : expectedAmount;
        if (finalityPolicy.requireFinalizedOver250Usd && effectiveUsdMicros > 250000000n) {
          // Check finalized block to determine if transaction is final
          const finBlock = await effectiveRpcCall("eth_getBlockByNumber", ["finalized", false], { signal: controller.signal });
          
          // Return PENDING_FINALITY only if finalized block not available or receipt block > finalized block
          if (!finBlock?.number || receiptBlock > BigInt(finBlock.number)) {
            return { 
              httpStatus: 202, 
              payload: { 
                ok: false, 
                status: "PENDING_FINALITY", 
                code: "PENDING_FINALITY",
                retry_after_sec: finalityPolicy.retryAfterSec 
              } 
            };
          }
          // If finalized and receiptBlock <= finBlock.number, continue to min blocks check
        }

        // Check minimum blocks requirement
        if (confirmations < BigInt(finalityPolicy.minBlocks)) {
          return { 
            httpStatus: 202, 
            payload: { 
              ok: false, 
              status: "PENDING_FINALITY", 
              code: "PENDING_FINALITY",
              retry_after_sec: finalityPolicy.retryAfterSec 
            } 
          };
        }
      }

      // Lock the settlement transaction using canonical keys
      const lockKey = `x402:settled:${chainId}:${tokenAddrLc}:${txHashLc}:${recipientLc}`;
      
      // Check in-memory cache first (fast path)
      if (_settledTxMem.has(lockKey)) {
        return { httpStatus: 409, payload: { error: "ERR_SETTLEMENT_TX_REPLAYED", code: "ERR_SETTLEMENT_TX_REPLAYED", reasonCode: "ERR_SETTLEMENT_TX_REPLAYED", message: "This transaction has already been processed" } };
      }
      
      // Try to set in KV with NX (only if not exists)
      try {
        const kvRes = await kvCmd("SET", lockKey, taskNonce, "NX", "EX", "2592000");
        
        // Upstash SET NX returns "OK" on success, null on collision (key already exists)
        if (kvRes === false || kvRes === null) {
          return { httpStatus: 409, payload: { error: "ERR_SETTLEMENT_TX_REPLAYED", code: "ERR_SETTLEMENT_TX_REPLAYED", reasonCode: "ERR_SETTLEMENT_TX_REPLAYED", message: "This transaction has already been processed" } };
        }
        
        // Success - add to memory set for fast future checks
        _settledTxMem.add(lockKey);
      } catch (err) {
        // Handle KV errors that indicate duplicate key
        if (err.message && err.message.includes("already exists")) {
          return { httpStatus: 409, payload: { error: "ERR_SETTLEMENT_TX_REPLAYED", code: "ERR_SETTLEMENT_TX_REPLAYED", reasonCode: "ERR_SETTLEMENT_TX_REPLAYED", message: "This transaction has already been processed" } };
        }
        throw err; // Re-throw unexpected errors
      }

      return { httpStatus: 200, payload: { ok: true, status: "SETTLED" } };

    } catch (err) {
      if (err.name === 'AbortError') {
        return { httpStatus: 408, payload: { error: "ERR_RPC_TIMEOUT", code: "ERR_RPC_TIMEOUT", reasonCode: "ERR_RPC_TIMEOUT", message: "RPC call timed out" } };
      }
      return { httpStatus: 500, payload: { error: "ERR_VERIFICATION_FAILED", code: "ERR_VERIFICATION_FAILED", reasonCode: "ERR_VERIFICATION_FAILED", message: err.message } };
    }

  } else {
    // Path 2: Audience caller release
    // Reject self-release (wallet === audienceCaller)
    if (wallet.toLowerCase() === audienceCaller?.toLowerCase()) {
      return { httpStatus: 403, payload: { error: "ERR_CALLER_MISMATCH", code: "ERR_CALLER_MISMATCH", reasonCode: "ERR_CALLER_MISMATCH", message: "Self-release is not allowed" } };
    }

    // Require releaseConfirmed === true
    if (releaseConfirmed !== true) {
      return { httpStatus: 400, payload: { error: "ERR_RELEASE_NOT_CONFIRMED", code: "ERR_RELEASE_NOT_CONFIRMED", reasonCode: "ERR_RELEASE_NOT_CONFIRMED", message: "Release must be confirmed" } };
    }

    // Verify audience signature unless allowUnsignedAudienceForTest is true
    if (!allowUnsignedAudienceForTest) {
      const messageToVerify = `TANDAHBS_RELEASE_LEASE_V1|${taskNonce}|${wallet.toLowerCase()}`;
      
      try {
        const recoveredAddress = await verifyMessage(messageToVerify, audienceSignature);
        if (recoveredAddress.toLowerCase() !== audienceCaller?.toLowerCase()) {
          return { httpStatus: 401, payload: { error: "ERR_INVALID_AUDIENCE_SIGNATURE", code: "ERR_INVALID_AUDIENCE_SIGNATURE", reasonCode: "ERR_INVALID_AUDIENCE_SIGNATURE", message: "Audience signature verification failed" } };
        }
      } catch (err) {
        return { httpStatus: 401, payload: { error: "ERR_SIGNATURE_VERIFICATION_FAILED", code: "ERR_SIGNATURE_VERIFICATION_FAILED", reasonCode: "ERR_SIGNATURE_VERIFICATION_FAILED", message: err.message } };
      }
    }

    // VULN-KV-1: mandate revocation check only AFTER audience signature recovery
    // matched audienceCaller (authenticated request) - 0 Redis GETs for floods.
    const revokedP2 = await isMandateRevoked(sponsorCommitment, body.mandateNonce || 0, kvCmd);
    if (revokedP2) {
      return { httpStatus: 403, payload: { error: "ERR_MANDATE_REVOKED", code: "ERR_MANDATE_REVOKED", reasonCode: "ERR_MANDATE_REVOKED", message: "The sponsorship mandate has been revoked" } };
    }

    return { httpStatus: 200, payload: { ok: true, status: "LEASE_RELEASED" } };
  }
}
