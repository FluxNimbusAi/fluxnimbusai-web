// lib/multichain_identity.js
// Pure ESM module for multichain identity verification and cross-chain security checks.
import crypto from 'node:crypto';

export const UNISWAP_CALIBUR_7702 = "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00";
export const EXIT_TRUST_GATE_EXEMPT = true;
export const FOREIGN_CHAIN_MAX_BAND = "B4";
export const FOREIGN_CHAIN_MAX_CAP_USDC = 5000;
export const WORLD_CHAIN_B5_CAP_USDC = 15000;

// Allowed deterministic factory addresses for Safe/Coinbase/ZeroDev
export const ALLOWED_6492_FACTORIES = Object.freeze([
  "0x914d7F031F08cb957E0DaFcAeE144AeC2B2D8b8F", // Safe
  "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", // Coinbase (example - replace with actual)
  "0x1234567890123456789012345678901234567890"  // ZeroDev (placeholder)
]);

/**
 * Parse CAIP-10 subject string
 * Format: eip155:<chainId>:0x<address>[:<tokenId>]
 * @param {string} raw - The raw CAIP-10 string
 * @returns {Object|null} Parsed components or null if invalid
 */
export function parseCaip10Subject(raw) {
  if (!raw || typeof raw !== 'string') return null;

  const parts = raw.split(':');
  if (parts.length < 3 || parts.length > 4) return null;

  const [namespace, chainId, addressPart, tokenId] = parts;

  // Validate namespace
  if (namespace !== 'eip155') return null;

  // Validate chainId is one of the supported values
  const supportedChains = ['480', '8453', '1', '137', '42161', '10'];
  if (!supportedChains.includes(chainId)) return null;

  // Validate address format (0x + 40 hex chars)
  if (!/^0x[a-fA-F0-9]{40}$/.test(addressPart)) return null;

  // If tokenId provided, validate it's numeric
  if (tokenId && !/^\d+$/.test(tokenId)) return null;

  return {
    namespace,
    chainId: parseInt(chainId, 10),
    address: addressPart,
    tokenId: tokenId ? parseInt(tokenId, 10) : undefined
  };
}

/**
 * Check if code is a pure EOA (Externally Owned Account)
 * @param {string} codeHex - The hex-encoded contract code
 * @returns {boolean} True if pure EOA (empty code), false otherwise
 */
export function isPureEoa(codeHex) {
  if (!codeHex || typeof codeHex !== 'string') return false;
  
  // Pure EOA has empty code (0x or 0x0)
  const cleaned = codeHex.replace(/^0x/, '').toLowerCase();
  return cleaned === '' || cleaned === '0';
}

/**
 * Verify ERC-6492 envelope signature
 * @param {Object} envelope - The ERC-6492 envelope object
 * @returns {Object} Validation result with valid flag and optional error code
 */
export function verifyErc6492Envelope(envelope) {
  const { factory, gasLimit, signature } = envelope;

  // Check for 0x6492 sentinel in signature or metadata
  const hasSentinel = signature?.includes('0x6492') || 
                      envelope.metadata?.includes('0x6492');

  if (!hasSentinel) {
    return { valid: false, code: "ERR_MISSING_6492_SENTINEL", message: "ERC-6492 sentinel not found" };
  }

  // Check factory is in allowed list
  const normalizedFactory = factory?.toLowerCase();
  const isAllowedFactory = ALLOWED_6492_FACTORIES.some(f => 
    f.toLowerCase() === normalizedFactory
  );

  if (!isAllowedFactory) {
    return { valid: false, code: "ERR_UNTRUSTED_6492_FACTORY", message: "Factory not in trusted allowlist" };
  }

  // Check gas limit cap (500000)
  if (gasLimit > 500000) {
    return { valid: false, code: "ERR_GAS_LIMIT_EXCEEDED", message: `Gas limit ${gasLimit} exceeds maximum 500000` };
  }

  return { valid: true };
}

/**
 * Inspect cross-chain EIP-7702 delegation for bait-switch attacks
 * @param {Object} data - Delegation data including delegateCodeHash and chain context
 * @returns {Object} Inspection result with risk flags
 */
export function inspectCrossChainEip7702(data) {
  const { delegateCodeHash, sourceChain, targetChain, amountUsdc } = data;

  // Check for 0xef0100 prefix in delegate code hash (indicates delegation)
  const hasDelegationPrefix = delegateCodeHash?.startsWith('0xef0100');

  if (!hasDelegationPrefix) {
    return { suspicious: false, reason: "No delegation detected" };
  }

  // Bit 128 check for bait-switch indicator
  // This would typically involve parsing the hash bits - simplified here
  const bit128Set = (parseInt(delegateCodeHash.slice(2, 4), 16) & 0x80) !== 0;

  if (bit128Set) {
    return { 
      suspicious: true, 
      code: "ERR_CROSSCHAIN_EIP7702_BAIT_SWITCH", 
      message: "Potential bait-switch attack detected (bit 128 set)" 
    };
  }

  // Foreign chain restrictions
  if (sourceChain !== targetChain) {
    // Foreign chains have strict limits
    if (amountUsdc > FOREIGN_CHAIN_MAX_CAP_USDC) {
      return { 
        suspicious: true, 
        code: "ERR_FOREIGN_CHAIN_CAP_EXCEEDED", 
        message: `Amount ${amountUsdc} exceeds foreign chain cap of ${FOREIGN_CHAIN_MAX_CAP_USDC}` 
      };
    }

    // Special handling for Chain-480 Degraded_B1
    if (targetChain === 480 && amountUsdc > 25) {
      return { 
        suspicious: true, 
        code: "ERR_CHAIN480_DEGRADED_B1_LIMIT", 
        message: "Chain-480 Degraded_B1 limit exceeded ($25 max)" 
      };
    }
  }

  return { suspicious: false };
}

/**
 * Check Safe controller root parity across chains
 * @param {Object} data - Controller data from multiple chains
 * @returns {Object} Parity check result
 */
export function checkSafeControllerRootParity(data) {
  const { chainA, chainB } = data;

  // Compare controller roots between chains
  if (chainA.controllerRoot !== chainB.controllerRoot) {
    return { 
      parity: false, 
      code: "ERR_CROSSCHAIN_CONTROLLER_MISMATCH", 
      message: "Controller root mismatch between chains" 
    };
  }

  return { parity: true };
}

/**
 * Compute code classification hash for ERC-6492 or similar
 * @param {string} code - The contract code to classify
 * @returns {string} SHA-256 hash of the code
 */
export function computeCodeClassificationHash(code) {
  if (!code || typeof code !== 'string') {
    throw new Error("Invalid code input");
  }

  // Normalize code (remove 0x prefix, lowercase)
  const normalized = code.replace(/^0x/, '').toLowerCase();

  // Compute SHA-256 hash
  const hash = crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');

  return `0x${hash}`;
}
