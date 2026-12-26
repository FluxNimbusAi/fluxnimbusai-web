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

// Known-safe EIP-7702 delegates (EIP-7702 delegation designator code: 0xef0100 + 20-byte address).
// Values below are canonical well-known delegate addresses; lookup is lowercase-hex.
export const AUDITED_7702_DELEGATES = Object.freeze([
  { name: "SafeL2 v1.4.1", address: "0x29fcb43b46531bca003ddc8fcb67ffe91900c762" }, // SafeL2 v1.4.1
  { name: "Safe v1.4.1", address: "0x41675c099f32341bf84bfc5382af534df5c7461a" }, // Safe v1.4.1
  { name: "EntryPointV07", address: "0x0000000071727de22e5e9d8baf0edac6f37da032" }, // ERC-4337 EntryPoint v0.7
  { name: "EntryPointV06", address: "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789" }, // ERC-4337 EntryPoint v0.6
  { name: "Permit2", address: "0x000000000022d473030f116ddee9f6b43ac78ba3" }, // Canonical Permit2
  { name: "TandaBillRouter", address: "0x720febe8d0856ac74f2c191e4a3ee6130faea0b6" }, // TandaBill Router
  { name: "TandaBillImpl", address: "0x783661cb862b5044ad9f0be8a4afb4e91041d95a" }, // TandaBill Implementation
  { name: "AmbireAccount7702", address: "0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d" }, // Ambire AmbireAccount7702
  { name: "UniswapCalibur", address: "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00" }, // Uniswap Calibur
  { name: "AlchemyModular", address: "0x69007702764179f14f51cdce752f4f775d74e139" }, // Alchemy modular-account
  { name: "MetaMaskDelegation", address: "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b" }, // MetaMask delegation-framework
]);

// Known malicious / auto-sweeping delegates (zero-reserve auto-sweep, cross-chain bait-switch).
export const SWEEPER_7702_DELEGATES = Object.freeze([
  { name: "ZeroReserveAutoSweeper", address: "0xdead000000000000000000000000000000000000" },
  { name: "CrossChainBaitSwitch", address: "0xdeadbeef00000000000000000000000000000000" },
  { name: "ZeroAddressSentinel", address: "0x0000000000000000000000000000000000000000" },
  { name: "RoninBridgeExploiterVetoSeed", address: "0x098b716b8aaf21512996dc57eb0615e2383e2f96" }
]);

/**
 * Inspect cross-chain EIP-7702 delegation for bait-switch attacks.
 * Extracts the 20-byte delegate from the 0xef0100-prefixed designator code and
 * classifies into three tiers:
 *   - AUDITED: known safe delegate (0 penalty)
 *   - SWEEPER_QUARANTINE: known sweeper / zero-reserve auto-sweep / bait-switch
 *   - UNKNOWN_HOLD: unaudited delegate (hold)
 * @param {Object} data - Delegation data including delegateCodeHash/codeHex and chain context
 * @returns {Object} Inspection result with tier, suspicion flags and risk codes
 */
export function inspectCrossChainEip7702(data) {
  const { delegateCodeHash, codeHex, sourceChain, targetChain, amountUsdc } = data || {};
  const rawCode = String(codeHex ?? delegateCodeHash ?? "");

  // Check for 0xef0100 prefix in delegate code (indicates EIP-7702 delegation designator)
  if (!rawCode.toLowerCase().startsWith('0xef0100')) {
    return { suspicious: false, reason: "No delegation detected", tier: "NO_DELEGATION" };
  }

  // Malformed designator: must be 0xef0100 + 20-byte (40 hex) delegate => length >= 48
  if (rawCode.length < 48) {
    return {
      suspicious: true,
      tier: "SWEEPER_QUARANTINE",
      code: "ERR_EIP7702_SWEEPER_QUARANTINED",
      message: "Malformed EIP-7702 designator (expected 0xef0100 + 20-byte delegate)"
    };
  }

  // Extract the 20-byte delegate address (fixes broken slice(2,4) bit-check)
  const delegate = "0x" + rawCode.slice(8, 48).toLowerCase();

  // Behavioral sweeper quarantine: zero-reserve auto-sweep flag, dust balances with a
  // micro outbound-sweep block delta, or cross-chain bait-switch force quarantine
  // regardless of delegate identity.
  const zeroReserveAutoSweep = data.zeroReserveAutoSweep === true;
  const crossChainBaitSwitch = data.crossChainBaitSwitch === true;
  const dustMicroSweep =
    data.nativeBalance === 0 &&
    data.usdcBalance === 0 &&
    Number.isFinite(data.outboundSweepBlockDelta) && data.outboundSweepBlockDelta <= 2;
  if (zeroReserveAutoSweep || crossChainBaitSwitch || dustMicroSweep) {
    return {
      suspicious: true,
      tier: "SWEEPER_QUARANTINE",
      code: "ERR_EIP7702_SWEEPER_QUARANTINED",
      delegate,
      message: "Behavioral sweeper signal (zero-reserve auto-sweep / dust micro-sweep / cross-chain bait-switch) quarantined"
    };
  }

  // Tier 1: known audited delegates -> 0 penalty
  const audited = AUDITED_7702_DELEGATES.find(d => d.address.toLowerCase() === delegate);
  if (audited) {
    return { suspicious: false, tier: "AUDITED", delegate, delegateName: audited.name, penalty: 0 };
  }

  // Tier 2: known sweepers / auto-sweep / bait-switch -> quarantine
  const sweeper = SWEEPER_7702_DELEGATES.find(d => d.address.toLowerCase() === delegate);
  if (sweeper) {
    return {
      suspicious: true,
      tier: "SWEEPER_QUARANTINE",
      code: "ERR_EIP7702_SWEEPER_QUARANTINED",
      delegate,
      delegateName: sweeper.name,
      message: "Known sweeper / zero-reserve auto-sweep / cross-chain bait-switch delegate quarantined"
    };
  }

  // Tier 3: unknown delegate -> hold
  const unknownHold = {
    suspicious: true,
    tier: "UNKNOWN_HOLD",
    code: "HOLD_UNAUDITED_7702_DELEGATE",
    delegate,
    message: "Unaudited EIP-7702 delegate placed on hold pending audit"
  };

  // Foreign chain restrictions still apply on top of the hold classification
  if (sourceChain !== targetChain) {
    if (amountUsdc > FOREIGN_CHAIN_MAX_CAP_USDC) {
      return {
        ...unknownHold,
        code: "ERR_FOREIGN_CHAIN_CAP_EXCEEDED",
        message: `Amount ${amountUsdc} exceeds foreign chain cap of ${FOREIGN_CHAIN_MAX_CAP_USDC}`
      };
    }
    // Special handling for Chain-480 Degraded_B1
    if (targetChain === 480 && amountUsdc > 25) {
      return {
        ...unknownHold,
        code: "ERR_CHAIN480_DEGRADED_B1_LIMIT",
        message: "Chain-480 Degraded_B1 limit exceeded ($25 max)"
      };
    }
  }

  return unknownHold;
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
